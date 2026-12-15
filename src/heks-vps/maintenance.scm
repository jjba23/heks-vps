;; heks-vps - a minimal Void Linux web server configuration in Guile Scheme
;;
;; SPDX-License-Identifier: MIT
;; Copyright © Josep Bigorra <jjbigorra@gmail.com>

;;; Commentary:
;;
;; Disk hygiene and metrics for a Void Linux server.  Package-store
;; cleanup uses an XBPS cache and orphan cleanup (Nix garbage collection
;; remains as an optional job for hosts that still have /nix).  The other
;; maintenance is here: podman prune, user cache cleanup, /tmp cleanup,
;; old log rotations, Rust target pruning in Byggsteg checkouts, symbanta
;; events retention, backup verification, GFS retention, and the hourly
;; disk report that feeds node exporter's textfile collector.
;;
;; Every job script generated here is a small Guile Scheme program that
;; calls `(heks-vps maintenance-runtime)', installed under
;; /etc/heks-vps/lib/heks-vps/.

;;; Code:

(define-module (heks-vps maintenance)
  #:use-module (ice-9 format)
  #:use-module (ice-9 optargs)
  #:use-module (srfi srfi-1)
  #:use-module (srfi srfi-13)
  #:use-module ((heks-vps settings) #:prefix set:)
  #:use-module (heks-vps prelude)
  #:use-module (heks-vps plan)
  #:use-module (heks-vps jobs)
  #:use-module (heks-vps gfs)
  #:export (disk-report-script
            xbps-clean-script
            nix-gc-script
            podman-prune-script
            cache-clean-script
            tmp-clean-script
            log-clean-script
            build-clone-prune-script
            symbanta-events-retention-script
            verify-backups-script
            maintenance-entries))

(define* (disk-report-script #:key (backup-root (set:backup-root)))
  (let ((directories
         (list "/var/lib/prometheus" "/var/lib/loki"
               "/var/lib/tempo" "/var/lib/alloy"
               "/var/lib/grafana" "/var/log"
               "/etc/byggsteg/job-clone" "/root/.cache"
               "/root/.m2" "/home/joe/.cache"
               "/var/cache/xbps" backup-root)))
    (scheme-script
     (format #f "(use-modules (heks-vps maintenance-runtime))
(exit (disk-report #:log-file ~s
                   #:backup-root ~s
                   #:gfs-marker-directory ~s
                   #:metrics-directory ~s
                   #:directories '~s))
"
             (service-log-file 'disk-report)
             backup-root
             (set:gfs-marker-directory)
             (set:metrics-directory)
             directories))))

(define (xbps-clean-script)
  (scheme-script
   (format #f "(use-modules (heks-vps maintenance-runtime))
(exit (xbps-clean #:log-file ~s
                  #:metrics-directory ~s
                  #:cache-directory \"/var/cache/xbps\"))
"
           (service-log-file 'xbps-clean)
           (set:metrics-directory))))

(define (nix-gc-script)
  (scheme-script
   (format #f "(use-modules (heks-vps maintenance-runtime))
(exit (nix-gc #:log-file ~s))
"
           (service-log-file 'nix-gc))))

(define* (podman-prune-script #:key (users '("joe" "byggsteg-runner")))
  (scheme-script
   (format #f "(use-modules (heks-vps maintenance-runtime))
(exit (podman-prune #:log-file ~s
                    #:users '~s))
"
           (service-log-file 'podman-prune)
           users)))

(define* (cache-clean-script #:key
                             (users '("joe" "byggsteg-runner" "root"))
                             (caches '(".npm/_cacache"
                                       ".cache/pip"
                                       ".cache/yarn"
                                       ".cache/node-gyp"
                                       ".cargo/registry"
                                       ".cargo/git")))
  (scheme-script
   (format #f "(use-modules (heks-vps maintenance-runtime))
(exit (cache-clean #:log-file ~s
                   #:users '~s
                   #:caches '~s))
"
           (service-log-file 'cache-clean)
           users caches)))

(define* (tmp-clean-script #:key
                           (directories '("/tmp" "/var/tmp"))
                           (days 7))
  (scheme-script
   (format #f "(use-modules (heks-vps maintenance-runtime))
(exit (tmp-clean #:log-file ~s
                 #:directories '~s
                 #:days ~a))
"
           (service-log-file 'tmp-clean)
           directories days)))

(define* (log-clean-script #:key
                           (directories '("/var/log"))
                           (days 7))
  (scheme-script
   (format #f "(use-modules (heks-vps maintenance-runtime))
(exit (log-clean #:log-file ~s
                 #:directories '~s
                 #:days ~a))
"
           (service-log-file 'log-clean)
           directories days)))

(define* (build-clone-prune-script #:key
                                   (clone-root (set:clone-root))
                                   (keep-tags 2))
  (scheme-script
   (format #f "(use-modules (heks-vps maintenance-runtime))
(exit (build-clone-prune #:log-file ~s
                         #:clone-root ~s
                         #:keep-tags ~a))
"
           (service-log-file 'build-clone-prune)
           clone-root keep-tags)))

(define* (symbanta-events-retention-script #:key
                                           (database "app_db")
                                           (table "public.events")
                                           (retention "1 month")
                                           (batch-size 5000)
                                           (max-batches 400))
  (scheme-script
   (format #f "(use-modules (heks-vps maintenance-runtime))
(exit (symbanta-events-retention #:log-file ~s
                                 #:database ~s
                                 #:table ~s
                                 #:retention ~s
                                 #:batch-size ~a
                                 #:max-batches ~a
                                 #:metrics-directory ~s))
"
           (service-log-file 'symbanta-events-retention)
           database table retention batch-size max-batches
           (set:metrics-directory))))

(define* (verify-backups-script #:key
                                (backup-root (set:backup-root))
                                (password-file #f))
  (scheme-script
   (if password-file
       (format #f "(use-modules (heks-vps maintenance-runtime))
(exit (verify-backups #:log-file ~s
                      #:backup-root ~s
                      #:password-file ~s
                      #:metrics-directory ~s))
"
               (service-log-file 'verify-backups)
               backup-root password-file (set:metrics-directory))
       (format #f "(use-modules (heks-vps maintenance-runtime))
(exit (verify-backups #:log-file ~s
                      #:backup-root ~s
                      #:metrics-directory ~s))
"
               (service-log-file 'verify-backups)
               backup-root (set:metrics-directory)))))

(define (gfs-backup-script)
  (scheme-script
   (format #f "(use-modules (heks-vps runtime))
(setenv \"HEKS_VPS_GFS_MARKER_DIRECTORY\" ~s)
(exit (run-job ~s
               (lambda ()
                 (run-command (list \"/usr/local/bin/heks-vps\"
                                    \"gfs\" \"--apply\")))))
"
           (set:gfs-marker-directory)
           (service-log-file 'gfs-backup))))

(define (cron-header)
  (string-append
   "SHELL=/bin/sh\n"
   "PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin\n"
   "MAILTO=\"\"\n"))

(define (cron-line schedule user command)
  (format #f "~a ~a ~a\n" schedule user command))

(define (maintenance-entries)
  (let* ((jobs
          (list
           (cons "disk-report" "7 * * * *")
           (cons "xbps-clean" "0 3 * * 0")
           (cons "nix-gc" "30 3 * * 0")
           (cons "verify-backups" "0 4 * * 0")
           (cons "podman-prune" "0 4 * * 6")
           (cons "cache-clean" "30 4 * * 6")
           (cons "tmp-clean" "45 4 * * *")
           (cons "log-clean" "15 4 * * *")
           (cons "build-clone-prune" "20 5 * * 0")
           (cons "symbanta-events-retention" "20 3 * * *")))
         (script-entries
          (list
           (file-entry "/etc/heks-vps/jobs/disk-report.scm"
                       (disk-report-script)
                       #:mode #o755)
           (file-entry "/etc/heks-vps/jobs/xbps-clean.scm"
                       (xbps-clean-script)
                       #:mode #o755)
           (file-entry "/etc/heks-vps/jobs/nix-gc.scm"
                       (nix-gc-script)
                       #:mode #o755)
           (file-entry "/etc/heks-vps/jobs/verify-backups.scm"
                       (verify-backups-script)
                       #:mode #o755)
           (file-entry "/etc/heks-vps/jobs/podman-prune.scm"
                       (podman-prune-script)
                       #:mode #o755)
           (file-entry "/etc/heks-vps/jobs/cache-clean.scm"
                       (cache-clean-script)
                       #:mode #o755)
           (file-entry "/etc/heks-vps/jobs/tmp-clean.scm"
                       (tmp-clean-script)
                       #:mode #o755)
           (file-entry "/etc/heks-vps/jobs/log-clean.scm"
                       (log-clean-script)
                       #:mode #o755)
           (file-entry "/etc/heks-vps/jobs/build-clone-prune.scm"
                       (build-clone-prune-script)
                       #:mode #o755)
           (file-entry "/etc/heks-vps/jobs/symbanta-events-retention.scm"
                       (symbanta-events-retention-script)
                       #:mode #o755)
           (file-entry "/etc/heks-vps/jobs/gfs-backup.scm"
                       (gfs-backup-script)
                       #:mode #o755)))
         (gfs-marker (set:gfs-marker-directory))
         (cron (string-join
                (append
                 (list (cron-header))
                 (map (lambda (job)
                        (cron-line (cdr job) "root"
                                   (format #f "/etc/heks-vps/jobs/~a.scm"
                                           (car job))))
                      jobs)
                 (list
                  (cron-line "45 2 * * *" (set:backup-user)
                             "/etc/heks-vps/jobs/gfs-backup.scm")))
                "")))
    (append
     script-entries
     (list
      (directory-entry (set:metrics-directory) #:mode #o755)
      (directory-entry gfs-marker #:mode #o755
                       #:owner (set:backup-user) #:group "users")
      (directory-entry "/var/lib/heks-vps" #:mode #o755)
      (file-entry "/etc/cron.d/heks-vps-maintenance" cron #:mode #o640)
      (file-entry (service-log-file 'gfs-backup)
                  ""
                  #:mode #o664
                  #:owner (set:backup-user) #:group "users")))))

;;; maintenance.scm ends here
