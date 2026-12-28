;; heks-vps - a minimal Void Linux web server configuration in Guile Scheme
;;
;; SPDX-License-Identifier: MIT
;; Copyright © Josep Bigorra <jjbigorra@gmail.com>

;;; Commentary:
;;
;; The maintenance jobs of `(heks-vps maintenance)`, implemented in
;; Guile on top of `(heks-vps runtime)' and `(heks-vps core)'.  Each job
;; logs through `run-job', writes its Prometheus textfile atomically,
;; and uses argv based process calls only.  File, metric and default
;; helpers come from `(heks-vps core)' so the renderer and the jobs share
;; one implementation.

;;; Code:

(define-module (heks-vps maintenance-runtime)
  #:use-module (ice-9 format)
  #:use-module (ice-9 optargs)
  #:use-module (ice-9 rdelim)
  #:use-module (ice-9 regex)
  #:use-module (ice-9 ftw)
  #:use-module (srfi srfi-1)
  #:use-module (srfi srfi-11)
  #:use-module (srfi srfi-13)
  #:use-module ((heks-vps runtime) #:prefix rt:)
  #:use-module ((heks-vps core) #:prefix core:)
  #:export (disk-report
            disk-guard
            disk-guard-steps
            xbps-clean
            prune-old-files
            nix-gc
            guix-gc
            fstrim
            podman-prune
            cache-clean
            tmp-clean
            log-clean
            build-clone-prune
            symbanta-events-retention
            verify-backups))

(define (read-archive-counts file)
  (filter-map
   (lambda (line)
     (let ((parts (string-tokenize line)))
       (and (pair? parts)
            (pair? (cdr parts))
            (cons (car parts) (cadr parts)))))
   (core:read-lines-safe file)))

(define (backup-project-names backup-root)
  "Return the sorted project directories under BACKUP-ROOT."
  (if (core:directory? backup-root)
      (sort (filter (lambda (name)
                      (and (not (member name '("." "..")))
                           (not (string=? name "archive"))
                           (core:directory? (string-append backup-root "/" name))))
                    (scandir backup-root))
            string<?)
      '()))

(define (encrypted-archive-entries entries)
  (filter (lambda (entry) (string-suffix? ".enc" (cdr entry))) entries))

(define (newest-entry entries)
  (car (sort entries
             (lambda (a b) (> (stat:mtime (car a)) (stat:mtime (car b)))))))

(define (backup-accounting-bytes entries)
  (apply + (cons 0
                 (map (lambda (entry) (stat:size (car entry)))
                      (filter (lambda (entry)
                                (or (string-suffix? ".enc" (cdr entry))
                                    (and (string-suffix? ".sha256" (cdr entry))
                                         (string-contains (cdr entry) ".enc"))))
                              entries)))))

(define (newest-archive-timestamp entries)
  (if (null? entries)
      0
      (stat:mtime (car (newest-entry entries)))))

(define (emit-backup-metrics metric-port backup-root)
  (format metric-port "# HELP heks_vps_backup_archive_count Number of encrypted archives kept locally, per project.~%")
  (format metric-port "# TYPE heks_vps_backup_archive_count gauge~%")
  (format metric-port "# HELP heks_vps_backup_bytes Bytes of the encrypted archives and their checksums, per project.~%")
  (format metric-port "# TYPE heks_vps_backup_bytes gauge~%")
  (format metric-port "# HELP heks_vps_backup_newest_timestamp_seconds Modification time of the newest archive of a project, or 0 when there is none.~%")
  (format metric-port "# TYPE heks_vps_backup_newest_timestamp_seconds gauge~%")
  (for-each
   (lambda (project)
     (let* ((directory (string-append backup-root "/" project))
            (entries (if (core:directory? directory)
                         (core:regular-file-entries directory)
                         '()))
            (archives (encrypted-archive-entries entries))
            (count (length archives))
            (bytes (backup-accounting-bytes entries))
            (newest (newest-archive-timestamp archives)))
       (format metric-port
               "heks_vps_backup_archive_count{project=\"~a\"} ~a~%"
               (core:escape-label project) count)
       (format metric-port
               "heks_vps_backup_bytes{project=\"~a\"} ~a~%"
               (core:escape-label project) bytes)
       (format metric-port
               "heks_vps_backup_newest_timestamp_seconds{project=\"~a\"} ~a~%"
               (core:escape-label project) newest)))
   (backup-project-names backup-root)))

(define* (disk-report #:key
                      (log-file "/var/log/heks-vps/disk-report.log")
                      (backup-root core:default-backup-root)
                      (gfs-marker-directory core:default-gfs-marker-directory)
                      (metrics-directory core:default-metrics-directory)
                      (directories (core:disk-report-directories backup-root)))
  (rt:run-job
   log-file
   (lambda ()
     (core:mkdir-p metrics-directory)
     (let ((port (open-output-string)))
       (emit-backup-metrics port backup-root)
       (format port "# HELP heks_vps_dir_bytes Bytes used by a directory the stack owns.~%")
       (format port "# TYPE heks_vps_dir_bytes gauge~%")
       (for-each
        (lambda (path)
          (when (file-exists? path)
            (format port "heks_vps_dir_bytes{path=\"~a\"} ~a~%"
                    (core:escape-label path) (core:tree-bytes path))))
        directories)
       (format port "# HELP heks_vps_disk_report_timestamp_seconds When the disk report last ran.~%")
       (format port "# TYPE heks_vps_disk_report_timestamp_seconds gauge~%")
       (format port "heks_vps_disk_report_timestamp_seconds ~a~%" (core:current-epoch))
       (format port "# HELP heks_vps_gfs_last_success_timestamp_seconds When the GFS retention run last succeeded (0 when it never has).~%")
       (format port "# TYPE heks_vps_gfs_last_success_timestamp_seconds gauge~%")
       (format port "heks_vps_gfs_last_success_timestamp_seconds ~a~%"
               (core:first-token-number (string-append gfs-marker-directory "/last-success") 0))
       (format port "# HELP heks_vps_archive_backups Long-term archives kept on the Storage Box, per project.~%")
       (format port "# TYPE heks_vps_archive_backups gauge~%")
       (for-each
        (lambda (entry)
          (format port "heks_vps_archive_backups{project=\"~a\"} ~a~%"
                  (core:escape-label (car entry)) (cdr entry)))
        (read-archive-counts (string-append gfs-marker-directory "/archive-counts")))
       (format port "# HELP heks_vps_backup_upload_last_success_timestamp_seconds When the backup tree was last mirrored to the Storage Box (0 when it never has).~%")
       (format port "# TYPE heks_vps_backup_upload_last_success_timestamp_seconds gauge~%")
       (format port "heks_vps_backup_upload_last_success_timestamp_seconds ~a~%"
               (core:first-token-number (string-append gfs-marker-directory "/last-upload") 0))
       (format port "# HELP heks_vps_monitoring_offload_last_success_timestamp_seconds When the monitoring data was last copied to the Storage Box (0 when it never has).~%")
       (format port "# TYPE heks_vps_monitoring_offload_last_success_timestamp_seconds gauge~%")
       (format port "heks_vps_monitoring_offload_last_success_timestamp_seconds ~a~%"
               (core:first-token-number (string-append gfs-marker-directory "/monitoring-last-offload") 0))
       (core:write-file-atomic
        (string-append metrics-directory "/heks_vps_disk.prom")
        (get-output-string port)
        #:mode #o644)
       0))))

(define (disk-usage mount)
  "Return (USED-PERCENT FREE-BYTES DEVICE) for MOUNT, or #f when `df` cannot say."
  (let-values (((code output) (rt:run-capture (list "df" "-P" "-k" mount))))
    (and (zero? code) (core:df-usage output))))

(define (reserved-space device)
  "Return (RESERVED-BYTES FILESYSTEM-BYTES) for DEVICE, or #f.

Read from `tune2fs`: a filesystem that is not ext2/3/4, a `tune2fs` that is not
installed and a device `df` did not name as a path are all #f rather than a
failure - what this feeds is a metric, and a host without the tool is a host
with nothing to say about the reserve, not a host with a broken job."
  (let ((tune2fs (or (core:find-in-path "tune2fs")
                     (and (core:file-executable? "/usr/sbin/tune2fs")
                          "/usr/sbin/tune2fs"))))
    (and tune2fs
         (string? device)
         (string-prefix? "/dev/" device)
         (let-values (((code output) (rt:run-capture
                                      (list tune2fs "-l" device))))
           (and (zero? code) (core:tune2fs-reserved-bytes output))))))

;; What the disk guard may delete when `/` is over its threshold, in the order
;; it tries them.  Everything here is either a cache the machine rebuilds or a
;; file nothing reads any more: the packages a medium carried, the images no
;; container is running, the kernels nothing will boot again, the two package
;; stores nothing is served from, the logs already rotated and the files in
;; /tmp nobody has touched today.  None of it is data, which is what makes
;; deleting it under pressure the right answer - the alternative is a
;; filesystem that is full and a host that cannot write its own log.
(define* (disk-guard-steps #:key
                          (caches core:default-disk-guard-caches)
                          (podman-users core:default-podman-users)
                          (log-directories core:default-log-directories)
                          (tmp-directories core:default-tmp-directories))
  "Return the (NAME . THUNK) pairs the disk guard runs, in order."
  (list
   (cons "package-caches"
         (lambda ()
           (for-each (lambda (path)
                       (when (core:directory? path)
                         (format #t "disk-guard: removing ~a (~a bytes)~%"
                                 path (core:tree-bytes path))
                         (core:rm-rf path)))
                     caches)))
   ;; A kernel the host no longer runs is a vmlinuz and an initramfs of some
   ;; two hundred megabytes in /boot, and Void's post-remove hook regenerates
   ;; grub.cfg after `vkpurge' takes the files, so the menu loses the entry
   ;; with the kernel.  `all' is every kernel but the running one.
   (cons "old-kernels"
         (lambda ()
           (let ((vkpurge (or (core:find-in-path "vkpurge")
                              (and (core:file-executable? "/usr/bin/vkpurge")
                                   "/usr/bin/vkpurge"))))
             (if (not vkpurge)
                 (format #t "disk-guard: vkpurge is not installed, skipped~%")
                 (let ((status (rt:run-command (list vkpurge "rm" "all"))))
                   (unless (zero? status)
                     (format #t "disk-guard: vkpurge reported exit ~a~%" status)))))))
   (cons "podman-unused"
         (lambda ()
           (for-each (lambda (user)
                       (podman-prune-user! user
                                           (list "system" "prune"
                                                 "--force" "--build")))
                     podman-users)))
   ;; The nightly store jobs, asked for early: a store that grew during the day
   ;; is the biggest thing on this disk that nothing is serving from.
   (cons "store-gc"
         (lambda ()
           (nix-gc #:log-file "/var/log/heks-vps/nix-gc.log")
           (guix-gc #:log-file "/var/log/heks-vps/guix-gc.log")))
   (cons "rotated-logs"
         (lambda ()
           (for-each (lambda (directory)
                       (clean-logs-under! directory (core:current-epoch)))
                     log-directories)))
   (cons "tmp"
         (lambda ()
           (let ((cutoff (- (core:current-epoch) 86400)))
             (for-each (lambda (directory)
                         (clean-old-files-under! directory cutoff))
                       tmp-directories))))))

(define* (disk-guard #:key
                     (log-file "/var/log/heks-vps/disk-guard.log")
                     (mount core:default-disk-guard-mount)
                     (threshold 85)
                     (target 75)
                     (metrics-directory core:default-metrics-directory)
                     (measure #f)
                     (steps #f))
  "Reclaim space when MOUNT is over THRESHOLD, and write down what happened.

The scheduled cleanups keep the disk small; this is the one that acts on the
state of the filesystem rather than on a clock.  Every hour it reads MOUNT and,
when the use is over THRESHOLD percent, runs the reclaim steps in order and
stops as soon as the use is back under TARGET - so a host that is merely busy
has nothing deleted from it, and a host that is filling gives up its caches
before it gives up anything a person would miss.

The metrics it writes are what an alert can be built on: the use and the free
bytes after the run, whether the run had to act and how much it reclaimed, when
it last ran, and the reserved blocks the filesystem keeps for root - the room
left for the account that writes a boot configuration when every other writer
has been told the disk is full."
  (rt:run-job
   log-file
   (lambda ()
     (let* ((measure* (or measure (lambda () (disk-usage mount))))
            (steps* (or steps (disk-guard-steps)))
            (start (measure*)))
       (if (not start)
           (begin (format (current-error-port)
                          "disk-guard: cannot read ~a's usage~%" mount)
                  1)
           (let* ((percent (car start))
                  (triggered (> percent threshold)))
             (format #t "disk-guard: ~a at ~a% used, ~a bytes free; threshold ~a%, target ~a%~%"
                     mount percent (cadr start) threshold target)
             (let loop ((left (if triggered steps* '()))
                        (now start)
                        (reclaimed 0)
                        (ran '()))
               (if (or (null? left) (<= (car now) target))
                   (let* ((reserve (reserved-space (caddr now)))
                          (still-above (> (car now) threshold))
                          (content
                           (format #f "\
# HELP heks_vps_disk_used_percent Percentage of the filesystem in use, as `df' reports it, after the disk guard ran.
# TYPE heks_vps_disk_used_percent gauge
heks_vps_disk_used_percent{mountpoint=\"~a\"} ~a
# HELP heks_vps_disk_free_bytes Bytes available to a writer on the filesystem, after the disk guard ran.
# TYPE heks_vps_disk_free_bytes gauge
heks_vps_disk_free_bytes{mountpoint=\"~a\"} ~a
# HELP heks_vps_disk_guard_triggered 1 when the disk guard found the filesystem over its threshold on its last run.
# TYPE heks_vps_disk_guard_triggered gauge
heks_vps_disk_guard_triggered ~a
# HELP heks_vps_disk_guard_above_threshold 1 when the filesystem was still over the threshold after the guard had run every step.
# TYPE heks_vps_disk_guard_above_threshold gauge
heks_vps_disk_guard_above_threshold ~a
# HELP heks_vps_disk_guard_reclaimed_bytes Bytes the disk guard freed on its last run.
# TYPE heks_vps_disk_guard_reclaimed_bytes gauge
heks_vps_disk_guard_reclaimed_bytes ~a
# HELP heks_vps_disk_guard_last_run_timestamp_seconds When the disk guard last finished a run.
# TYPE heks_vps_disk_guard_last_run_timestamp_seconds gauge
heks_vps_disk_guard_last_run_timestamp_seconds ~a
# HELP heks_vps_disk_reserved_bytes Bytes the filesystem keeps for root, which no other account may use (0 when it keeps none, or is not one tune2fs reads).
# TYPE heks_vps_disk_reserved_bytes gauge
heks_vps_disk_reserved_bytes ~a
"
                                   mount (car now)
                                   mount (cadr now)
                                   (if triggered 1 0)
                                   (if still-above 1 0)
                                   reclaimed
                                   (core:current-epoch)
                                   (if reserve (car reserve) 0))))
                     (core:mkdir-p metrics-directory)
                     (core:write-file-atomic
                      (string-append metrics-directory
                                     "/heks_vps_disk_guard.prom")
                      content
                      #:mode #o644)
                     (format #t "disk-guard: finished at ~a% used, ~a bytes freed by ~a step~a~%"
                             (car now) reclaimed (length ran)
                             (if (= 1 (length ran)) "" "s"))
                     0)
                   (let* ((step (car left))
                          (before (cadr now)))
                     (format #t "disk-guard: running ~a~%" (car step))
                     (catch #t
                            (cdr step)
                            (lambda (key . args)
                              (format #t "disk-guard: ~a failed: ~a ~s~%"
                                      (car step) key args)))
                     (let ((after (or (measure*) now)))
                       (format #t "disk-guard: ~a: ~a% used, ~a bytes free~%"
                               (car step) (car after) (cadr after))
                       (loop (cdr left)
                             after
                             (+ reclaimed (max 0 (- (cadr after) before)))
                             (cons (car step) ran))))))))))))

(define* (xbps-clean #:key
                     (log-file "/var/log/heks-vps/xbps-clean.log")
                     (metrics-directory core:default-metrics-directory)
                     (cache-directory core:default-xbps-cache-directory))
  (rt:run-job
   log-file
   (lambda ()
     (format #t "== xbps package cache ========================================~%")
     (let ((status (rt:run-command (list "xbps-remove" "-y" "-O" "-O"))))
       (unless (zero? status)
         (format #t "xbps-remove -O failed (exit ~a)~%" status)))
     (format #t "== xbps orphaned packages ====================================~%")
     (let ((status (rt:run-command (list "xbps-remove" "-y" "-o"))))
       (unless (zero? status)
         (format #t "xbps-remove -o failed (exit ~a)~%" status)))
     (rt:run-command (list "df" "-h" cache-directory))
     (rt:run-command (list "du" "-sh" cache-directory))
     (core:mkdir-p metrics-directory)
     (let ((content
            (format #f "# HELP heks_vps_xbps_cache_bytes Bytes in /var/cache/xbps, measured after the last package-cache cleanup.~%# TYPE heks_vps_xbps_cache_bytes gauge~%heks_vps_xbps_cache_bytes ~a~%# HELP heks_vps_xbps_clean_timestamp_seconds When the XBPS cache cleanup last finished.~%# TYPE heks_vps_xbps_clean_timestamp_seconds gauge~%heks_vps_xbps_clean_timestamp_seconds ~a~%"
                    (core:tree-bytes cache-directory) (core:current-epoch))))
       (core:write-file-atomic
        (string-append metrics-directory "/heks_vps_xbps.prom")
        content
        #:mode #o644))
     0)))

(define (prune-old-files directory cutoff)
  "Delete the regular files under DIRECTORY whose mtime is older than CUTOFF.

Return the number of files deleted.  Build logs are the one part of a package
store that no collector collects: Nix and Guix keep a file per derivation
under their own log directory, and it is the derivation that a garbage
collection deletes, not the log its build wrote.  Nothing reads an old build
log, so a directory of them is a directory of files that only grow."
  (let ((st (catch #t (lambda () (lstat directory)) (lambda args #f))))
    (if (not (and st (eq? (stat:type st) 'directory)))
        0
        (let ((deleted 0))
          (let walk ((path directory))
            (for-each
             (lambda (name)
               (unless (member name '("." ".."))
                 (let* ((child (string-append path "/" name))
                        (info (catch #t (lambda () (lstat child))
                                (lambda args #f))))
                   (when info
                     (case (stat:type info)
                       ((directory) (walk child))
                       ((regular)
                        (when (< (stat:mtime info) cutoff)
                          (catch #t
                            (lambda ()
                              (delete-file child)
                              (set! deleted (+ deleted 1))
                              (format #t "removed ~a~%" child))
                            (lambda (key . args)
                              (format #t "cannot remove ~a: ~a~%" child key)))))
                       (else #f))))))
             (catch #t (lambda () (scandir path)) (lambda args '()))))
          deleted))))

(define* (nix-gc #:key
                 (log-file "/var/log/heks-vps/nix-gc.log")
                 (days core:default-clean-days))
  "Collect the Nix store's garbage aggressively, or say nix is not installed.

`nix-collect-garbage -d' is the whole of the store's own collection: `-d'
deletes every generation of every profile except the current one, and the
paths those generations held become garbage the same run collects.  The store
is a build cache - nothing this server runs is served from `/nix' - so no
generation of it is worth keeping, and the default that keeps old generations
forever is the one that fills the disk.

`nix-store --optimise' afterwards hard-links the files that several store paths
carry identical copies of, which is the space a store that builds the same
thing twice pays twice.  The build logs under `/nix/var/log/nix/drvs' are older
than DAYS and are removed: a log is written by the build and read by nobody
once it is that old.

A missing nix is not a failure: the job is in the cron on every host, and says
so in its log."
  (rt:run-job
   log-file
   (lambda ()
     (format #t "== nix store ==================================================~%")
     (let ((collect (or (core:find-in-path "nix-collect-garbage")
                        (and (core:file-executable? "/usr/bin/nix-collect-garbage")
                             "/usr/bin/nix-collect-garbage")))
           (store-gc (or (core:find-in-path "nix-store")
                         (and (core:file-executable? "/usr/bin/nix-store")
                              "/usr/bin/nix-store"))))
       (cond
        (collect
         (let ((status (rt:run-command (list collect "-d"))))
           (unless (zero? status)
             (format #t "nix-collect-garbage -d failed (exit ~a)~%" status))
           (when (and (not (zero? status)) store-gc)
             (rt:run-command (list store-gc "--gc")))))
        (store-gc
         (rt:run-command (list store-gc "--gc")))
        (else
         (format #t "nix is not installed, skipped~%")))
       (when store-gc
         (format #t "== nix store optimisation ====================================~%")
         (let ((status (rt:run-command (list store-gc "--optimise"))))
           (unless (zero? status)
             (format #t "nix-store --optimise reported an error (exit ~a)~%"
                     status)))
         (let ((deleted (prune-old-files
                         "/nix/var/log/nix/drvs"
                         (- (core:current-epoch) (* days 86400)))))
           (format #t "removed ~a build log file(s) older than ~a day(s)~%"
                   deleted days)))
       0))))

(define* (guix-gc #:key
                  (log-file "/var/log/heks-vps/guix-gc.log")
                  (days core:default-clean-days))
  "Collect the Guix store's garbage aggressively, or say Guix is not installed.

`guix gc' is the store's own collector, and every part of its job is asked for
here.  `--delete-generations' with no pattern deletes every generation of every
profile except the current one - the same answer as `nix-collect-garbage -d' -
and the paths those generations held are collected by `--collect-garbage'.
`--optimize' hard-links the files two store paths carry identical copies of.

That is the whole store, not the part a build left over: nothing this server
serves comes out of `/gnu', which is what makes wiping a generation safe, and
what makes a store that keeps one worth the disk it takes.  What is served is
in the image a containerised daemon runs from, which is a copy of the closure
it needs and not a reference to this store.

The build logs are in `/var/log/guix/drvs' and are what no garbage collection
reaches: a derivation's log outlives the derivation.  Those older than DAYS are
removed.

It answers through the same daemon a build does, so a host whose daemon is not
running reports a failure here rather than deleting nothing quietly - which is
the sentence a person needs, because a store that grows is a disk that fills."
  (rt:run-job
   log-file
   (lambda ()
     (format #t "== guix store =================================================~%")
     (let ((guix (or (core:find-in-path "guix")
                     (and (core:file-executable? "/usr/local/bin/guix")
                          "/usr/local/bin/guix"))))
       (if (not guix)
           (format #t "guix is not installed, skipped~%")
           (begin
             (let ((status (rt:run-command
                            (list guix "gc"
                                  "--collect-garbage"
                                  "--delete-generations"
                                  "--optimize"))))
               (unless (zero? status)
                 (format #t "guix gc failed (exit ~a)~%" status)))
             (let ((deleted (prune-old-files
                             "/var/log/guix"
                             (- (core:current-epoch) (* days 86400)))))
               (format #t "removed ~a build log file(s) older than ~a day(s)~%"
                       deleted days)))))
     0)))

(define* (fstrim #:key (log-file "/var/log/heks-vps/fstrim.log"))
  "Discard the blocks the filesystems have freed, or say there is no fstrim.

A VPS's disk is usually a thin volume on the host: a file deleted inside the
guest is space the host only gets back when the guest says so.  `fstrim -av'
walks every mounted filesystem the kernel supports and skips the ones it does
not - a tmpfs, an overlay, a CIFS mount - saying so per line, which is why the
output is kept rather than checked: a filesystem that cannot be trimmed is not
a failure."
  (rt:run-job
   log-file
   (lambda ()
     (format #t "== fstrim ====================================================~%")
     (let ((fstrim (or (core:find-in-path "fstrim")
                       (and (core:file-executable? "/usr/bin/fstrim")
                            "/usr/bin/fstrim"))))
       (if (not fstrim)
           (format #t "fstrim is not installed, skipped~%")
           (let ((status (rt:run-command (list fstrim "--all" "--verbose"))))
             (unless (zero? status)
               (format #t "fstrim reported an error (exit ~a)~%" status)))))
     0)))

(define (podman-prune-user! user args)
  "Run `podman ARGS` as USER in its own home, and answer whether it ran.

An account that is not there is named and skipped; a podman that answers
non-zero is reported rather than raised - an account with no session and no
podman state is a state that will not prune, and neither the weekly prune nor
the disk guard should be the place that finds that out the hard way."
  (let ((account (catch #t (lambda () (getpwnam user)) (lambda args #f))))
    (if (not account)
        (begin (format #t "podman: user ~a does not exist, skipped~%" user) #f)
        (let* ((uid (passwd:uid account))
               (home (passwd:dir account))
               (env-list (list (string-append "HOME=" home)
                               (string-append "XDG_RUNTIME_DIR=/run/user/"
                                              (number->string uid))
                               "PATH=/usr/local/bin:/usr/bin:/bin:/usr/sbin:/sbin")))
          (format #t "== podman: ~a ================================================~%"
                  user)
          ;; `env -C HOME': this job runs from cron as root with `/root` as its
          ;; working directory, and podman refuses to start where the account
          ;; cannot read (`cannot chdir to /root`).
          (let ((status (rt:run-command
                         (append (list "sudo" "-u" user "env" "-C" home)
                                 env-list
                                 (list "podman" "system" "df")))))
            (unless (zero? status)
              (format #t "podman system df failed (exit ~a)~%" status)))
          (let ((status (rt:run-command
                         (append (list "sudo" "-u" user "env" "-C" home)
                                 env-list
                                 (cons "podman" args)))))
            (unless (zero? status)
              (format #t "podman prune skipped (no session or no podman state), exit ~a~%"
                      status))
            (zero? status))))))

(define* (podman-prune #:key
                       (log-file "/var/log/heks-vps/podman-prune.log")
                       (users core:default-podman-users))
  (rt:run-job
   log-file
   (lambda ()
     (for-each
      (lambda (user)
        (podman-prune-user! user
                            (list "system" "prune"
                                  "--force" "--build"
                                  "--filter" "until=168h")))
      users)
     (format #t "== done ======================================================~%")
     0)))

(define* (cache-clean #:key
                      (log-file "/var/log/heks-vps/cache-clean.log")
                      (users core:default-cache-users)
                      (caches core:default-cache-paths))
  (rt:run-job
   log-file
   (lambda ()
     (for-each
      (lambda (user)
        (let ((account (catch #t (lambda () (getpwnam user)) (lambda args #f))))
          (if (not account)
              (format #t "cache-clean: user ~a does not exist, skipped~%" user)
              (let ((home (passwd:dir account)))
                (if (not (core:directory? home))
                    (format #t "cache-clean: user ~a has no home directory, skipped~%"
                            user)
                    (for-each
                     (lambda (cache)
                       (let ((path (string-append home "/" cache)))
                         (when (file-exists? path)
                           (let ((size (core:tree-bytes path)))
                             (core:rm-rf path)
                             (format #t "~a: removed ~a (~a bytes)~%"
                                     user path size)))))
                     caches))))))
      users)
     0)))

(define (clean-old-files-under! directory cutoff)
  "Delete the entries of DIRECTORY whose mtime is before CUTOFF.

Sockets are left alone: a socket in /tmp is a program that is running, and
removing the name of one breaks it.  The directory itself is never removed -
only what is in it, and only one level of it."
  (when (core:directory? directory)
    (for-each
     (lambda (name)
       (unless (member name '("." ".." ".X11-unix" ".ICE-unix"
                              ".XIM-unix" ".font-unix"))
         (let* ((path (string-append directory "/" name))
                (st (catch #t (lambda () (lstat path)) (lambda args #f))))
           (when (and st
                      (not (eq? (stat:type st) 'socket))
                      (< (stat:mtime st) cutoff))
             (format #t "removed ~a~%" path)
             (core:rm-rf path)))))
     (scandir directory))))

(define* (tmp-clean #:key
                    (log-file "/var/log/heks-vps/tmp-clean.log")
                    (directories core:default-tmp-directories)
                    (days core:default-clean-days))
  (rt:run-job
   log-file
   (lambda ()
     (let ((cutoff (- (core:current-epoch) (* days 86400))))
       (for-each
        (lambda (directory)
          (when (core:directory? directory)
            (format #t "== ~a =======================================================~%"
                    directory)
            (clean-old-files-under! directory cutoff)))
        directories))
     0)))

(define (clean-log-name? name)
  (or (string-suffix? ".zst" name)
      (string-suffix? ".gz" name)
      (string-suffix? ".bz2" name)
      (string-suffix? ".xz" name)
      (and (regexp-exec (make-regexp "\\.log\\.[0-9]+$") name) #t)))

(define (clean-logs-under! directory cutoff)
  (let ((st (catch #t (lambda () (lstat directory)) (lambda args #f))))
    (when (and st (eq? (stat:type st) 'directory))
      (for-each
       (lambda (name)
         (unless (member name '("." ".."))
           (let* ((path (string-append directory "/" name))
                  (entry (catch #t (lambda () (lstat path)) (lambda args #f))))
             (when entry
               (case (stat:type entry)
                 ((directory) (clean-logs-under! path cutoff))
                 ((regular)
                  (when (and (clean-log-name? name)
                             (< (stat:mtime entry) cutoff))
                    (catch #t
                      (lambda ()
                        (delete-file path)
                        (format #t "removed ~a~%" path))
                      (lambda (key . args)
                        (format #t "log-clean: cannot remove ~a: ~a~%" path key)))))
                 (else #f))))))
       (scandir directory)))))

(define* (log-clean #:key
                    (log-file "/var/log/heks-vps/log-clean.log")
                    (directories core:default-log-directories)
                    (days core:default-clean-days))
  (rt:run-job
   log-file
   (lambda ()
     (let ((cutoff (- (core:current-epoch) (* days 86400))))
       (for-each
        (lambda (directory)
          (when (core:directory? directory)
            (format #t "== ~a =======================================================~%"
                    directory)
            (clean-logs-under! directory cutoff)))
        directories))
     0)))

(define (version-tokens text)
  (let loop ((chars (string->list text)) (current '()) (tokens '()))
    (if (null? chars)
        (reverse (if (null? current)
                     tokens
                     (cons (list->string (reverse current)) tokens)))
        (let ((character (car chars)))
          (if (char-numeric? character)
              (loop (cdr chars) (cons character current) tokens)
              (loop (cdr chars)
                    '()
                    (if (null? current)
                        tokens
                        (cons (list->string (reverse current)) tokens))))))))

(define (version-string< a b)
  (let loop ((left (version-tokens a)) (right (version-tokens b)))
    (cond
     ((and (null? left) (null? right)) #f)
     ((null? left) #t)
     ((null? right) #f)
     (else
      (let* ((x (car left))
             (y (car right))
             (nx (string->number x))
             (ny (string->number y)))
        (cond
         ((and nx ny)
          (if (= nx ny)
              (loop (cdr left) (cdr right))
              (< nx ny)))
         ((string=? x y) (loop (cdr left) (cdr right)))
         (else (string<? x y))))))))

(define (find-target-dirs checkout depth)
  "Return directories named target below CHECKOUT up to DEPTH levels."
  (let loop ((path checkout) (level 0))
    (if (> level depth)
        '()
        (let ((st (catch #t (lambda () (lstat path)) (lambda args #f))))
          (if (not (and st (eq? (stat:type st) 'directory)))
              '()
              (append
               (if (and (> level 0) (string=? (basename path) "target"))
                   (list path)
                   '())
               (append-map
                (lambda (name)
                  ;; `unless' would hand append-map #<unspecified> for
                  ;; "." and "..", which append cannot walk.
                  (if (member name '("." ".."))
                      '()
                      (loop (string-append path "/" name) (+ level 1))))
                (scandir path))))))))

(define* (build-clone-prune #:key
                            (log-file "/var/log/heks-vps/build-clone-prune.log")
                            (clone-root "/etc/byggsteg/job-clone")
                            (keep-tags core:default-clone-keep-tags))
  (rt:run-job
   log-file
   (lambda ()
     (if (not (core:directory? clone-root))
         (begin
           (format #t "build-clone-prune: ~a does not exist, skipped~%" clone-root)
           0)
         (let ((before (core:tree-bytes clone-root)))
           (for-each
            (lambda (project-name)
              (unless (member project-name '("." ".."))
                (let ((project (string-append clone-root "/" project-name)))
                  (when (core:directory? project)
                    (let* ((children
                            (filter (lambda (name)
                                      (and (not (member name '("." "..")))
                                           (core:directory? (string-append project "/" name))))
                                    (scandir project)))
                           (versions
                            (sort (filter (lambda (name)
                                            (regexp-exec (make-regexp "^v?[0-9]") name))
                                          children)
                                  version-string<))
                           (kept (list-tail versions
                                            (max 0 (- (length versions)
                                                      keep-tags)))))
                      (for-each
                       (lambda (checkout-name)
                         (unless (or (string=? checkout-name "trunk")
                                     (member checkout-name kept))
                           (let ((checkout (string-append project "/" checkout-name)))
                             (for-each
                              (lambda (target)
                                (format #t "build-clone-prune: removing ~a~%" target)
                                (core:rm-rf target))
                              (find-target-dirs checkout 4)))))
                       children))))))
            (scandir clone-root))
           (let ((after (core:tree-bytes clone-root)))
             (format #t "build-clone-prune: reclaimed ~a bytes~%"
                     (max 0 (- before after))))
           0)))))

(define (retention-unit-seconds unit)
  "Return the number of seconds in one UNIT of a retention window."
  (let ((unit (string-downcase unit)))
    (cond ((member unit '("sec" "secs" "second" "seconds" "s")) 1)
          ((member unit '("min" "mins" "minute" "minutes" "m")) 60)
          ((member unit '("hour" "hours" "h")) 3600)
          ((member unit '("day" "days" "d")) 86400)
          ((member unit '("week" "weeks" "w")) 604800)
          ((member unit '("month" "months")) 2592000)
          ((member unit '("year" "years" "y")) 31536000)
          (else (error "symbanta retention: unknown unit" unit)))))

(define (retention-seconds retention)
  "Return the retention window RETENTION (like \"1 month\") in seconds."
  (let ((tokens (string-tokenize (string-downcase (or retention "")))))
    (if (< (length tokens) 2)
        (error "symbanta retention: cannot read a window" retention)
        (* (or (string->number (car tokens)) 1)
           (retention-unit-seconds (cadr tokens))))))

(define* (retention-cutoff-micros retention #:optional (now (core:current-epoch)))
  "Return the microsecond instant before which events are older than RETENTION.

symbanta's SQLite schema stores instants as microseconds since the epoch
(`SymbantaSqliteDialect' binds them that way), so a cutoff is arithmetic on
that integer rather than a database date function."
  (- (* now 1000000) (* (retention-seconds retention) 1000000)))

(define (symbanta-scalar query sql)
  (let-values (((code output) (query sql)))
    (if (zero? code) (core:trim output) "0")))

(define (finish-symbanta-metrics! query table retention deleted batches metrics-directory cutoff)
  (format #t "symbanta events: ~a row(s) older than ~a deleted in ~a batch(es)~%"
          deleted retention batches)
  (when (> deleted 0)
    (let-values (((code output)
                  (query "VACUUM;")))
      (unless (zero? code)
        (error "VACUUM failed" code output))))
  (let* ((rows (symbanta-scalar query (format #f "SELECT count(*) FROM ~a;" table)))
         (oldest-micros (or (string->number
                             (symbanta-scalar
                              query
                              (format #f "SELECT coalesce(min(created_at), 0) FROM ~a;"
                                      table)))
                            0))
         (oldest (quotient oldest-micros 1000000))
         (bytes (symbanta-scalar
                 query
                 "SELECT (SELECT * FROM pragma_page_count()) * (SELECT * FROM pragma_page_size());"))
         (expired (symbanta-scalar
                   query
                   (format #f "SELECT count(*) FROM ~a WHERE created_at < ~a;"
                           table cutoff))))
    (core:mkdir-p metrics-directory)
    (core:write-file-atomic
     (string-append metrics-directory "/heks_vps_symbanta.prom")
     (format #f "# HELP heks_vps_symbanta_events_rows Rows in the symbanta events table.~%# TYPE heks_vps_symbanta_events_rows gauge~%heks_vps_symbanta_events_rows ~a~%# HELP heks_vps_symbanta_events_bytes Bytes the symbanta SQLite database occupies.~%# TYPE heks_vps_symbanta_events_bytes gauge~%heks_vps_symbanta_events_bytes ~a~%# HELP heks_vps_symbanta_events_oldest_timestamp_seconds Creation time of the oldest event kept (0 when the table is empty).~%# TYPE heks_vps_symbanta_events_oldest_timestamp_seconds gauge~%heks_vps_symbanta_events_oldest_timestamp_seconds ~a~%# HELP heks_vps_symbanta_events_expired Rows still older than the retention window; 0 means the window holds.~%# TYPE heks_vps_symbanta_events_expired gauge~%heks_vps_symbanta_events_expired ~a~%# HELP heks_vps_symbanta_retention_deleted_rows Rows the last retention run deleted.~%# TYPE heks_vps_symbanta_retention_deleted_rows gauge~%heks_vps_symbanta_retention_deleted_rows ~a~%# HELP heks_vps_symbanta_retention_timestamp_seconds When the retention job last finished.~%# TYPE heks_vps_symbanta_retention_timestamp_seconds gauge~%heks_vps_symbanta_retention_timestamp_seconds ~a~%"
             rows bytes oldest expired deleted (core:current-epoch))
     #:mode #o644)
    0))

(define* (symbanta-events-retention #:key
                                    (log-file "/var/log/heks-vps/symbanta-events-retention.log")
                                    (database core:default-symbanta-database)
                                    (table core:default-symbanta-table)
                                    (retention core:default-symbanta-retention)
                                    (batch-size core:default-symbanta-batch-size)
                                    (max-batches core:default-symbanta-max-batches)
                                    (metrics-directory core:default-metrics-directory))
  (rt:run-job
   log-file
   (lambda ()
     (define (query sql)
       ;; sqlite3 creates a missing database file, so the guard below keeps a
       ;; host without one from leaving a stray empty file; `.timeout' is the
       ;; dot-command (not the PRAGMA, which echoes its value into the output)
       ;; so a running daemon's writer can take its turn mid-batch.
       (rt:run-capture
        (list "sqlite3" "-cmd" ".timeout 5000" database sql)))
     (if (not (file-exists? database))
         (begin
           (format #t "symbanta retention: ~a is not there yet; nothing to do~%"
                   database)
           0)
         (let ((cutoff (retention-cutoff-micros retention)))
           (let loop ((batches 0) (deleted 0))
             (if (>= batches max-batches)
                 (finish-symbanta-metrics! query table retention deleted batches
                                           metrics-directory cutoff)
                 (let-values
                     (((code output)
                       (query
                        (format #f "DELETE FROM ~a WHERE id IN (SELECT id FROM ~a WHERE created_at < ~a LIMIT ~a); SELECT changes();"
                                table table cutoff batch-size))))
                   (unless (zero? code)
                     (error "symbanta retention delete failed" code output))
                   (let ((n (or (string->number (core:trim output)) 0)))
                     (when (> n 0)
                       (format #t "deleted ~a row(s), ~a so far~%"
                               n (+ deleted n)))
                     (if (< n batch-size)
                         (finish-symbanta-metrics! query table retention
                                                   (+ deleted n) (+ batches 1)
                                                   metrics-directory cutoff)
                         (loop (+ batches 1) (+ deleted n))))))))))))

(define* (verify-backups #:key
                         (log-file "/var/log/heks-vps/verify-backups.log")
                         (backup-root core:default-backup-root)
                         (password-file #f)
                         (metrics-directory core:default-metrics-directory))
  (rt:run-job
   log-file
   (lambda ()
     (let* ((password (or password-file
                          (string-append (or (getenv "HOME") "/root")
                                         "/.backup-password")))
            (work (format #f "/tmp/heks-vps-verify-~a" (getpid)))
            (verified '())
            (failed 0))
       (core:mkdir-p work #o700)
       (dynamic-wind
         (lambda () #t)
         (lambda ()
           (for-each
            (lambda (project)
              (let* ((directory (string-append backup-root "/" project))
                     (entries (if (core:directory? directory)
                                  (encrypted-archive-entries
                                   (core:regular-file-entries directory))
                                  '())))
                (if (null? entries)
                        (begin
                          (format (current-error-port) "~a: no archive to verify~%" project)
                          (set! failed 1))
                        (let* ((newest (string-append directory "/"
                                                      (cdr (newest-entry entries))))
                               (sidecar (string-append newest ".sha256"))
                               (checksum-ok #t))
                          (if (file-exists? sidecar)
                              (let ((cwd (getcwd)))
                                (dynamic-wind
                                  (lambda () (chdir directory))
                                  (lambda ()
                                    (let-values (((code output)
                                                  (rt:run-capture
                                                   (list "sha256sum" "--quiet" "-c"
                                                         (basename sidecar)))))
                                      (unless (zero? code)
                                        (format (current-error-port)
                                                "~a: CHECKSUM MISMATCH for ~a~%"
                                                project newest)
                                        (set! checksum-ok #f))))
                                  (lambda () (chdir cwd))))
                              (format (current-error-port)
                                      "~a: ~a has no .sha256 sidecar (written by an older job)~%"
                                      project newest))
                          (if (not checksum-ok)
                              (set! failed 1)
                              (let* ((decrypted (string-append work "/" project ".decrypted"))
                                     (status (rt:run-command
                                              (list "openssl" "enc" "-d"
                                                    "-aes-256-cbc" "-salt"
                                                    "-pbkdf2" "-iter" "100000"
                                                    "-in" newest "-out" decrypted
                                                    "-pass" (string-append "file:" password)))))
                                (if (not (zero? status))
                                    (begin
                                      (format (current-error-port)
                                              "~a: FAILED to decrypt or read ~a~%"
                                              project newest)
                                      (set! failed 1))
                                    (let* ((check-status
                                            (let-values
                                                (((code output)
                                                  (cond
                                                   ((string-suffix? ".tar.gz.enc" newest)
                                                    (rt:run-capture (list "tar" "-tzf" decrypted)))
                                                   ((string-suffix? ".sql.gz.enc" newest)
                                                    (rt:run-capture (list "gzip" "-t" decrypted)))
                                                   (else (values 0 "")))))
                                              code)))
                                      (if (zero? check-status)
                                          (begin
                                            (format #t "~a: OK ~a~%" project newest)
                                            (set! verified
                                                  (cons (cons project (core:current-epoch)) verified)))
                                          (begin
                                            (format (current-error-port)
                                                    "~a: FAILED to read decrypted ~a~%"
                                                    project newest)
                                            (set! failed 1)))))
                                (catch #t
                                  (lambda ()
                                    (when (file-exists? decrypted) (delete-file decrypted)))
                                  (lambda args #f))))))))
            (backup-project-names backup-root))
           (core:mkdir-p metrics-directory)
           (let ((port (open-output-string)))
             (format port "# HELP heks_vps_backup_verified_timestamp_seconds When the newest archive of a project was last decrypted and read back successfully.~%")
             (format port "# TYPE heks_vps_backup_verified_timestamp_seconds gauge~%")
             (for-each
              (lambda (entry)
                (format port "heks_vps_backup_verified_timestamp_seconds{project=\"~a\"} ~a~%"
                        (core:escape-label (car entry)) (cdr entry)))
              (reverse verified))
             (core:write-file-atomic
              (string-append metrics-directory "/heks_vps_backup_verify.prom")
              (get-output-string port)
              #:mode #o644))
           (if (zero? failed) 0 1))
         (lambda () (core:rm-rf work)))))))

;;; maintenance-runtime.scm ends here
