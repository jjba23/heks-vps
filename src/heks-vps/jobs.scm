;; heks-vps - a minimal Void Linux web server configuration in Guile Scheme
;;
;; SPDX-License-Identifier: MIT
;; Copyright © Josep Bigorra <jjbigorra@gmail.com>

;;; Commentary:
;;
;; Backup, mirror, restart and upgrade jobs, scheduled with cronie.  The
;; archive is built in three safe steps by `(heks-vps runtime)': a
;; consistent capture (SQLite `.backup' snapshot or pg_dumpall), an
;; encrypted `.part' file renamed to `.enc' only after openssl succeeds,
;; and a sha256 sidecar.  Pruning deletes only regular archives and their
;; sidecars.  Every generated job is a Guile Scheme script that calls the
;; installed runtime module; no job is a shell script string.

;;; Code:

(define-module (heks-vps jobs)
  #:use-module (ice-9 format)
  #:use-module (ice-9 optargs)
  #:use-module (srfi srfi-1)
  #:use-module (srfi srfi-13)
  #:use-module ((heks-vps settings) #:prefix set:)
  #:use-module (heks-vps prelude)
  #:use-module (heks-vps plan)
  #:use-module (heks-vps gfs)
  #:use-module (heks-vps monitoring)
  #:use-module ((heks-vps core) #:prefix core:)
  #:export (backup-root
            make-backups-script
            make-dump-backups-script
            clean-backups-script
            backup-project-spec
            backup-jobs
            backup-upload-script
            restart-apps-script
            auto-upgrade-script
            containerized-app-specs
            migration-app-specs
            migrate-apps-script
            pull-app-images-script
            jobs-entries))

(define (backup-root)
  (set:backup-root))

(define* (make-backups-script #:key
                              (log-file #f)
                              pwd
                              dest-dir
                              name
                              (includes '())
                              (sqlite-dbs '()))
  "Return a Guile Scheme script that archives, encrypts and stores a backup."
  (call-script 'runtime "backup-project"
               (format #f "#:log-file ~s~%  #:pwd ~s~%  #:dest-dir ~s~%  #:name ~s~%  #:includes '~s~%  #:sqlite-dbs '~s"
                       (or log-file "/var/log/heks-vps/backup.log")
                       pwd dest-dir name includes sqlite-dbs)))

(define* (make-dump-backups-script #:key
                                   (log-file #f)
                                   dest-dir
                                   name
                                   command-argv
                                   suffix)
  "Return a Guile Scheme script that stores a database dump as a backup."
  (call-script 'runtime "dump-backup"
               (format #f "#:log-file ~s~%  #:dest-dir ~s~%  #:name ~s~%  #:command-argv '~s~%  #:suffix ~s"
                       (or log-file "/var/log/heks-vps/backup.log")
                       dest-dir name command-argv suffix)))

(define* (clean-backups-script #:key
                               (log-file #f)
                               pwd
                               keep-amount
                               (keep-days #f)
                               (pattern "*.enc"))
  "Return a Guile Scheme script that prunes the archives in PWD."
  (call-script 'runtime "prune-backups"
               (format #f "#:log-file ~s~%  #:pwd ~s~%  #:keep-amount ~a~%  #:keep-days ~s~%  #:pattern ~s"
                       (or log-file "/var/log/heks-vps/prune.log")
                       pwd keep-amount keep-days pattern)))

(define (backup-project-spec project clone)
  "Return the backup spec for PROJECT: (PWD ARCHIVE INCLUDES SQLITE
BACKUP-CRON PRUNE-CRON KEEP DAYS).  Unknown projects back up their checkout."
  (cond
   ;; A containerized application's database is in its /etc state directory,
   ;; not in its checkout: a backup that looked in the checkout would archive
   ;; an empty directory and call it a backup.
   ;;
   ;; `upload' is wikimusic's own state beside the database - the image links
   ;; /etc/wikimusic/upload into /app/pub/img/upload - and it was the one part
   ;; of the deployment no archive held: a restored wikimusic came back with
   ;; its database and none of the files its users had uploaded.  The tar is
   ;; taken with the state directory as the working directory, so `upload' is
   ;; the path it reads.
   ;;
   ;; `env.scm' travels with the database: it is the deployment's own file, not
   ;; the project's - the keys an instance seals its sessions with, and for
   ;; pingwing the SMTP account its mail leaves through - and a restore that
   ;; brought the database back without it brings back a different deployment.
   ;; A project whose state directory has no `env.scm' (torikomi's is one on a
   ;; fresh host) loses nothing: the backup job says it left the name out.
   ((string=? project "wikimusic")
    (list (core:app-state-directory "wikimusic")
          "wikimusic-backup" '("upload" "env.scm") '("wikimusic.db")
          "0 */12 * * *" "15 * * * *" 6 45))
   ((string=? project "byggsteg")
    (list (core:app-state-directory "byggsteg")
          "byggsteg-backup" '("env.scm") '("byggsteg.db")
          "45 */12 * * *" "50 * * * *" 6 45))
   ((string=? project "static-sites")
    (let ((web-root (string-trim-right (set:web-root) #\/)))
      (list (dirname web-root)
            "static-sites-backup" (list (basename web-root)) '()
            "0 */12 * * *" "10 * * * *" 6 90)))
   ((string=? project "lucidplan")
    (list (core:app-state-directory "lucidplan")
          "lucidplan-backup" '("env.scm") '("lucidplan.db")
          "15 */12 * * *" "25 * * * *" 6 45))
   ((string=? project "torikomi")
    (list (core:app-state-directory "torikomi")
          "torikomi-backup" '("sunk" "env.scm") '()
          "30 */12 * * *" "35 * * * *" 6 90))
   ((string=? project "pingwing")
    (list (core:app-state-directory "pingwing")
          "pingwing-backup" '("env.scm") '("pingwing.db")
          "45 */12 * * *" "55 * * * *" 6 45))
   ;; The containerized projects with no SQLite database of their own: what
   ;; they own is the deployment's file - `env.scm' - and it lives in their
   ;; state directory like the others', not in the checkout the fallback below
   ;; would archive.  A state directory with nothing in it is refused by
   ;; `backup-project' with a sentence rather than a tar that writes an empty
   ;; archive.
   ((string=? project "symbanta")
    (list (core:app-state-directory "symbanta")
          "symbanta-backup" '("env.scm") '()
          "20 */12 * * *" "18 * * * *" 6 45))
   ((string=? project "ggg")
    (list (core:app-state-directory "ggg")
          "ggg-backup" '("env.scm") '()
          "5 */12 * * *" "8 * * * *" 6 45))
   (else
    (list (join-path clone project "trunk")
          (format #f "~a-backup" project)
          '(".") '()
          "10 */12 * * *" "5 * * * *" 6 45))))

;; Each entry: (job-name schedule script)
(define (backup-jobs)
  (let ((root (backup-root))
        (clone (set:clone-root))
        (projects (delete-duplicates (set:backup-projects))))
    (append-map
     (lambda (project)
       (assert-name project "backup project")
       (let ((job-name (string->symbol (format #f "backup-~a" project)))
             (prune-name (string->symbol (format #f "prune-~a" project)))
             (dest (format #f "~a/~a" root project)))
         (if (string=? project "postgres")
             (list
              (list job-name "30 */12 * * *"
                    (make-dump-backups-script
                     #:log-file (service-log-file job-name)
                     #:dest-dir dest
                     #:name "postgres-backup"
                     ;; `-h /run/postgresql`: the cluster listens on that socket
                     ;; (`unix_socket_directories` in the rendered
                     ;; postgresql.conf) and libpq looks in /tmp, so the dump
                     ;; failed with `connection to server on socket
                     ;; "/tmp/.s.PGSQL.5432" failed'.
                     #:command-argv '("sudo" "-u" "postgres"
                                      "/usr/bin/pg_dumpall" "-h" "/run/postgresql"
                                      "--clean" "--if-exists")
                     #:suffix "sql.gz"))
              (list prune-name "40 * * * *"
                    (clean-backups-script
                     #:log-file (service-log-file prune-name)
                     #:pwd dest #:keep-amount 6 #:keep-days 45)))
             (let* ((spec (backup-project-spec project clone))
                    (pwd (car spec))
                    (archive-name (cadr spec))
                    (includes (caddr spec))
                    (sqlite-dbs (cadddr spec))
                    (backup-cron (list-ref spec 4))
                    (prune-cron (list-ref spec 5))
                    (keep (list-ref spec 6))
                    (days (list-ref spec 7)))
               (list
                (list job-name backup-cron
                      (make-backups-script
                       #:log-file (service-log-file job-name)
                       #:pwd pwd #:dest-dir dest
                       #:name archive-name #:includes includes
                       #:sqlite-dbs sqlite-dbs))
                (list prune-name prune-cron
                      (clean-backups-script
                       #:log-file (service-log-file prune-name)
                       #:pwd dest #:keep-amount keep
                       #:keep-days days)))))))
     projects)))

(define (backup-upload-script)
  (call-script 'runtime "backup-upload"
               (format #f "#:log-file ~s~%  #:backup-root ~s~%  #:storage-ssh-alias ~s~%  #:storage-remote-root ~s~%  #:marker-directory ~s"
                       (service-log-file 'backup-upload)
                       (backup-root)
                       (set:storage-ssh-alias)
                       (set:storage-remote-root)
                       (set:gfs-marker-directory))))

(define (monitoring-offload-script)
  "Return the job script that copies the monitoring data to the Storage Box."
  (call-script 'runtime "monitoring-offload"
               (format #f "#:log-file ~s~%  #:sources '~s~%  #:storage-ssh-alias ~s~%  #:storage-remote-root ~s~%  #:marker-directory ~s"
                       (service-log-file 'monitoring-offload)
                       (monitoring-offload-sources)
                       (set:storage-ssh-alias)
                       (set:monitoring-offload-root)
                       (set:gfs-marker-directory))))

;; Whether the plan carries the monitoring offload job: a host with the stack
;; off has nothing to copy, and one that turned the copy off said so.
(define (monitoring-offload-enabled?)
  (and (set:enable-monitoring?)
       (set:monitoring-offload?)))

;; The migration step of each containerized daemon whose image carries one,
;; as (DAEMON PROJECT) pairs.  A daemon in `disabled-app-daemons' is not
;; migrated, and one that is not in `containerized-apps' runs from its
;; checkout and applies no container migrations.
(define (migration-app-specs)
  "Return the (DAEMON PROJECT) pairs whose images apply SQL migrations."
  (filter-map
   (lambda (daemon)
     (let ((name (car daemon))
           (project (cadr daemon)))
       (and (member name (set:containerized-apps))
            (pair? (core:app-container-migration-arguments project))
            (list name project))))
   (core:enabled-app-daemons (set:disabled-app-daemons))))

(define (migrate-apps-script)
  "Return the job script that applies the containerized daemons' migrations."
  (call-script 'runtime "migrate-app-daemons"
               (format #f "#:log-file ~s~%  #:apps '~s~%  #:user ~s"
                       (service-log-file 'migrate-app-daemons)
                       (migration-app-specs)
                       (set:admin-user))))

(define (restart-apps-script)
  ;; The daemons this host runs, which is `core:app-daemons' minus the ones in
  ;; `disabled-app-daemons': restarting a service that is not in the plan is a
  ;; line in the log about a directory that does not exist.  The migrations of
  ;; the images they run are applied first: a release can bring a schema its
  ;; new code reads, and the new code must not start before the database has
  ;; it.
  (call-script 'runtime "restart-app-daemons"
               (format #f "#:log-file ~s~%  #:daemons '~s~%  #:migrations '~s~%  #:user ~s"
                       (service-log-file 'restart-app-daemons)
                       (map car (core:enabled-app-daemons
                                 (set:disabled-app-daemons)))
                       (migration-app-specs)
                       (set:admin-user))))

;; Each entry is (name project source image): what the image of a
;; containerized daemon is pulled from.  A daemon in `containerized-apps'
;; whose project publishes no image is skipped, and the daemon itself waits
;; for the image rather than running from its checkout.
(define (containerized-app-specs)
  "Return the image specs of the daemons in `containerized-apps'."
  (filter-map
   (lambda (daemon)
     (let ((name (car daemon))
           (project (cadr daemon)))
       (and (member name (set:containerized-apps))
            (let ((source (core:app-container-registry-image project)))
              (and source
                   (list name
                         project
                         source
                         (core:app-container-image project)))))))
   (core:enabled-app-daemons (set:disabled-app-daemons))))

(define (image-pull-specs)
  "Return every (NAME PROJECT SOURCE IMAGE) the hourly job pulls.

The containerized application daemons' published images and, when monitoring
is enabled, the upstream images the monitoring stack runs from: one job
fills the admin account's rootless Podman storage for both."
  (append (containerized-app-specs)
          (if (set:enable-monitoring?)
              (monitoring-container-pull-specs)
              '())))

(define (pull-app-images-script)
  "Return the job script that pulls the container images this host runs."
  (call-script 'runtime "pull-app-images"
               (format #f "#:log-file ~s~%  #:apps '~s~%  #:user ~s"
                       (service-log-file 'pull-app-images)
                       (image-pull-specs)
                       (set:admin-user))))

(define (auto-upgrade-script)
  (call-script 'runtime "auto-upgrade"
               (format #f "#:log-file ~s~%  #:checkout-directory ~s~%  #:repository ~s~%  #:branch ~s"
                       (service-log-file 'auto-upgrade)
                       (set:checkout-directory)
                       (set:heks-vps-repository)
                       (set:heks-vps-branch))))

(define* (jobs-entries)
  "Return the job script files and the heks-vps cron.d file."
  (let* ((jobs (backup-jobs))
         (job-scripts
          (append
           (map (lambda (entry)
                  (let ((name (car entry))
                        (script (caddr entry)))
                    (file-entry (job-script-path name)
                                script
                                #:mode #o755)))
                jobs)
           (list
            (file-entry (job-script-path 'backup-upload)
                        (backup-upload-script)
                        #:mode #o755)
            (file-entry (job-script-path 'restart-app-daemons)
                        (restart-apps-script)
                        #:mode #o755)
            (file-entry (job-script-path 'migrate-app-daemons)
                        (migrate-apps-script)
                        #:mode #o755)
            (file-entry (job-script-path 'auto-upgrade)
                        (auto-upgrade-script)
                        #:mode #o755)
            (file-entry (job-script-path 'pull-app-images)
                        (pull-app-images-script)
                        #:mode #o755))
           (if (monitoring-offload-enabled?)
               (list (file-entry (job-script-path 'monitoring-offload)
                                 (monitoring-offload-script)
                                 #:mode #o755))
               '())))
         (cron-lines
          (append
           (list (cron-header))
           (map (lambda (entry)
                  (cron-line (cadr entry) "root"
                             (job-script-path (car entry))))
                jobs)
           (list
            (cron-line "58 * * * *" (set:backup-user)
                       (job-script-path 'backup-upload))
            (cron-line "0 * * * *" "root"
                       (job-script-path 'restart-app-daemons))
            (cron-line "*/5 * * * *" "root"
                       (job-script-path 'radio-health))
            (cron-line "20 4 * * *" "root"
                       (job-script-path 'radio-scan))
            ;; Hourly rather than daily: a machine installed from a medium has
            ;; no image yet, and the daemons that need one wait for it.  The
            ;; job pulls the published image into the admin account's Podman
            ;; storage; the daemon is restarted with it the next hour.
            (cron-line "12 * * * *" "root"
                       (job-script-path 'pull-app-images))
            ;; Every quarter of an hour, and cheap when there is nothing to
            ;; do: the job asks the checkout for the newest release and, when
            ;; the tree is already it and the packages were updated within the
            ;; week, exits without a package update, an apply or a reboot.  A
            ;; release published to the forge is a host that has it within the
            ;; quarter hour; a week without one still brings the packages.
            (cron-line "*/15 * * * *" "root"
                       (job-script-path 'auto-upgrade)))
           ;; Once a day, clear of the hours the backup jobs and the GFS run
           ;; use: the copy is incremental, so a run that finds nothing new
           ;; costs a directory listing on both ends.
           (if (monitoring-offload-enabled?)
               (list (cron-line "40 3 * * *" "root"
                                (job-script-path 'monitoring-offload)))
               '()))))
    (append
     job-scripts
     (list (directory-entry (backup-root) #:mode #o755)
           (directory-entry "/etc/heks-vps/jobs" #:mode #o755)
           (directory-entry "/etc/cron.d" #:mode #o755)
           (file-entry "/etc/cron.d/heks-vps"
                       (string-join cron-lines "")
                       #:mode #o640)
           (file-entry (service-log-file 'backup-upload)
                       ""
                       #:mode #o664
                       #:owner (set:backup-user) #:group "users")))))

;;; jobs.scm ends here
