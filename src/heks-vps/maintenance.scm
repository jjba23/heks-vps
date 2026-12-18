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
;; /etc/heks-vps/lib/heks-vps/.  The defaults and shared helpers live in
;; `(heks-vps core)' so the renderer and the installed runtime agree.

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
  #:use-module (heks-vps containers)
  #:use-module (heks-vps gfs)
  #:use-module ((heks-vps core) #:prefix core:)
  #:export (disk-report-script
            disk-guard-script
            xbps-clean-script
            nix-gc-script
            guix-gc-script
            fstrim-script
            podman-prune-script
            cache-clean-script
            tmp-clean-script
            log-clean-script
            build-clone-prune-script
            symbanta-events-retention-script
            verify-backups-script
            maintenance-entries))

(define (maintenance-call procedure arguments)
  (call-script 'maintenance-runtime procedure arguments))

(define* (disk-report-script #:key (backup-root (set:backup-root)))
  (let ((directories (core:disk-report-directories backup-root)))
    (maintenance-call
     "disk-report"
     (format #f "#:log-file ~s~%  #:backup-root ~s~%  #:gfs-marker-directory ~s~%  #:metrics-directory ~s~%  #:directories '~s"
             (service-log-file 'disk-report)
             backup-root
             (set:gfs-marker-directory)
             (set:metrics-directory)
             directories))))

(define (disk-guard-script)
  (maintenance-call
   "disk-guard"
   (format #f "#:log-file ~s~%  #:mount ~s~%  #:threshold ~a~%  #:target ~a~%  #:metrics-directory ~s"
           (service-log-file 'disk-guard)
           core:default-disk-guard-mount
           (set:disk-guard-threshold)
           (set:disk-guard-target)
           (set:metrics-directory))))

(define (xbps-clean-script)
  (maintenance-call
   "xbps-clean"
   (format #f "#:log-file ~s~%  #:metrics-directory ~s~%  #:cache-directory ~s"
           (service-log-file 'xbps-clean)
           (set:metrics-directory)
           core:default-xbps-cache-directory)))

(define (nix-gc-script)
  (maintenance-call
   "nix-gc"
   (format #f "#:log-file ~s~%  #:days ~a"
           (service-log-file 'nix-gc)
           core:default-clean-days)))

(define (guix-gc-script)
  (maintenance-call
   "guix-gc"
   (format #f "#:log-file ~s~%  #:days ~a"
           (service-log-file 'guix-gc)
           core:default-clean-days)))

(define (fstrim-script)
  (maintenance-call "fstrim"
                    (format #f "#:log-file ~s" (service-log-file 'fstrim))))

;; The accounts whose Podman storage is pruned are the ones the plan gives
;; subordinate id ranges to (`(heks-vps containers)'), read when the plan is
;; rendered: a host that renames its admin or runner account prunes that
;; account's storage and not a name this module guessed.
(define* (podman-prune-script #:key (users (podman-users)))
  (maintenance-call
   "podman-prune"
   (format #f "#:log-file ~s~%  #:users '~s"
           (service-log-file 'podman-prune)
           users)))

;; Likewise the caches that are cleaned belong to the accounts this host
;; creates, and to root.
(define* (cache-clean-script
          #:key
          (users (append (podman-users) (list "root")))
          (caches core:default-cache-paths))
  (maintenance-call
   "cache-clean"
   (format #f "#:log-file ~s~%  #:users '~s~%  #:caches '~s"
           (service-log-file 'cache-clean)
           users caches)))

(define* (tmp-clean-script
          #:key
          (directories core:default-tmp-directories)
          (days core:default-clean-days))
  (maintenance-call
   "tmp-clean"
   (format #f "#:log-file ~s~%  #:directories '~s~%  #:days ~a"
           (service-log-file 'tmp-clean)
           directories days)))

(define* (log-clean-script
          #:key
          (directories core:default-log-directories)
          (days core:default-clean-days))
  (maintenance-call
   "log-clean"
   (format #f "#:log-file ~s~%  #:directories '~s~%  #:days ~a"
           (service-log-file 'log-clean)
           directories days)))

(define* (build-clone-prune-script
          #:key
          (clone-root (set:clone-root))
          (keep-tags core:default-clone-keep-tags))
  (maintenance-call
   "build-clone-prune"
   (format #f "#:log-file ~s~%  #:clone-root ~s~%  #:keep-tags ~a"
           (service-log-file 'build-clone-prune)
           clone-root keep-tags)))

(define* (symbanta-events-retention-script
          #:key
          (database core:default-symbanta-database)
          (table core:default-symbanta-table)
          (retention core:default-symbanta-retention)
          (batch-size core:default-symbanta-batch-size)
          (max-batches core:default-symbanta-max-batches))
  (maintenance-call
   "symbanta-events-retention"
   (format #f "#:log-file ~s~%  #:database ~s~%  #:table ~s~%  #:retention ~s~%  #:batch-size ~a~%  #:max-batches ~a~%  #:metrics-directory ~s"
           (service-log-file 'symbanta-events-retention)
           database table retention batch-size max-batches
           (set:metrics-directory))))

(define* (verify-backups-script
          #:key
          (backup-root (set:backup-root))
          (password-file #f))
  (let ((arguments
         (if password-file
             (format #f "#:log-file ~s~%  #:backup-root ~s~%  #:password-file ~s~%  #:metrics-directory ~s"
                     (service-log-file 'verify-backups)
                     backup-root password-file (set:metrics-directory))
             (format #f "#:log-file ~s~%  #:backup-root ~s~%  #:metrics-directory ~s"
                     (service-log-file 'verify-backups)
                     backup-root (set:metrics-directory)))))
    (maintenance-call "verify-backups" arguments)))

(define (gfs-backup-script)
  (module-script
   'runtime
   (format #f "(setenv \"HEKS_VPS_GFS_MARKER_DIRECTORY\" ~s)
(exit (run-job ~s
               (lambda ()
                 (run-command (list \"/usr/local/bin/heks-vps\"
                                    \"gfs\" \"--apply\")))))"
           (set:gfs-marker-directory)
           (service-log-file 'gfs-backup))))

;; Each entry is (job-name schedule user script-procedure).
(define (maintenance-jobs)
  (append
   (list
   (list "disk-report" "7 * * * *" "root" disk-report-script)
   (list "xbps-clean" "0 3 * * 0" "root" xbps-clean-script)
   ;; Both store jobs run daily, not weekly, and collect the whole store: the
   ;; two stores are what builds and CI/CD run from - nothing this server
   ;; serves is started out of `/nix' or `/gnu', the containerised daemons run
   ;; from their own images - so a generation kept "just in case" is only disk.
   ;; A day is the longest a store left alone should grow, and a store that is
   ;; collected every night is one whose size is this night's builds.
   (list "nix-gc" "30 3 * * *" "root" nix-gc-script)
   ;; Both store jobs are in the cron whether or not the host has the store:
   ;; like `nix-gc' they say "not installed, skipped" and exit, and a job that
   ;; appears only after a setting is flipped is a cron entry nobody looks for.
   (list "guix-gc" "40 3 * * *" "root" guix-gc-script)
   ;; Blocks the filesystem has freed are blocks the host's thin volume still
   ;; counts until they are discarded: this is what gives the VPS its space
   ;; back, and it is weekly because a trim is a courtesy to the host and not
   ;; a job the machine needs.
   (list "fstrim" "30 4 * * 0" "root" fstrim-script)
   (list "verify-backups" "0 4 * * 0" "root" verify-backups-script)
   (list "podman-prune" "0 4 * * 6" "root" podman-prune-script)
   (list "cache-clean" "30 4 * * 6" "root" cache-clean-script)
   (list "tmp-clean" "45 4 * * *" "root" tmp-clean-script)
   (list "log-clean" "15 4 * * *" "root" log-clean-script)
   (list "build-clone-prune" "20 5 * * 0" "root" build-clone-prune-script)
   (list "symbanta-events-retention" "20 3 * * *" "root"
         symbanta-events-retention-script)
   (list "gfs-backup" "45 2 * * *" (set:backup-user) gfs-backup-script))
   ;; The disk guard is the one maintenance job a setting can leave out: it
   ;; deletes caches without being asked when `/` is over its threshold, and a
   ;; host that would rather keep its caches than have them reclaimed turns it
   ;; off.  It runs a quarter of an hour after the disk report that measures
   ;; the same filesystem, and when the disk is comfortable it deletes nothing.
   (if (set:disk-guard?)
       (list (list "disk-guard" "22 * * * *" "root" disk-guard-script))
       '())))

(define (maintenance-entries)
  (let* ((jobs (maintenance-jobs))
         (script-entries
          (map (lambda (job)
                 (file-entry (job-script-path (car job))
                             ((cadddr job))
                             #:mode #o755))
               jobs))
         (gfs-marker (set:gfs-marker-directory))
         (cron (string-join
                (cons (cron-header)
                      (map (lambda (job)
                             (cron-line (cadr job) (caddr job)
                                        (job-script-path (car job))))
                           jobs))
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
