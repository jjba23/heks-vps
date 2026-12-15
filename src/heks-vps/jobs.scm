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
  #:export (backup-root
            make-backups-script
            make-dump-backups-script
            clean-backups-script
            backup-jobs
            backup-upload-script
            restart-apps-script
            auto-upgrade-script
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
  (scheme-script
   (format #f "(use-modules (heks-vps runtime))
(exit (backup-project #:log-file ~s
                      #:pwd ~s
                      #:dest-dir ~s
                      #:name ~s
                      #:includes '~s
                      #:sqlite-dbs '~s))
"
           (or log-file "/var/log/heks-vps/backup.log")
           pwd dest-dir name includes sqlite-dbs)))

(define* (make-dump-backups-script #:key
                                   (log-file #f)
                                   dest-dir
                                   name
                                   command-argv
                                   suffix)
  "Return a Guile Scheme script that stores a database dump as a backup."
  (scheme-script
   (format #f "(use-modules (heks-vps runtime))
(exit (dump-backup #:log-file ~s
                   #:dest-dir ~s
                   #:name ~s
                   #:command-argv '~s
                   #:suffix ~s))
"
           (or log-file "/var/log/heks-vps/backup.log")
           dest-dir name command-argv suffix)))

(define* (clean-backups-script #:key
                               (log-file #f)
                               pwd
                               keep-amount
                               (keep-days #f)
                               (pattern "*.enc"))
  "Return a Guile Scheme script that prunes the archives in PWD."
  (scheme-script
   (format #f "(use-modules (heks-vps runtime))
(exit (prune-backups #:log-file ~s
                     #:pwd ~s
                     #:keep-amount ~a
                     #:keep-days ~s
                     #:pattern ~s))
"
           (or log-file "/var/log/heks-vps/prune.log")
           pwd keep-amount keep-days pattern)))

(define (project-backup job-name project archive-name checkout includes sqlite-dbs)
  (list job-name project archive-name checkout includes sqlite-dbs))

;; Each entry: (job-name schedule script)
(define (backup-jobs)
  (let ((root (backup-root))
        (clone (set:clone-root)))
    (let* ((wikimusic-pwd (join-path clone "wikimusic" "trunk"))
           (byggsteg-pwd (join-path clone "byggsteg" "trunk"))
           (lucidplan-pwd (join-path clone "lucidplan" "trunk"))
           (pingwing-pwd (join-path clone "pingwing" "trunk"))
           (backup (lambda (name pwd archive db)
                     (format #f "~a/~a" root name)))
           (b (lambda (job-name schedule pwd dest name includes sqlite)
                (list job-name schedule
                      (make-backups-script
                       #:log-file (service-log-file job-name)
                       #:pwd pwd #:dest-dir dest
                       #:name name #:includes includes
                       #:sqlite-dbs sqlite))))
           (p (lambda (job-name schedule dest keep days)
                (list job-name schedule
                      (clean-backups-script
                       #:log-file (service-log-file job-name)
                       #:pwd dest #:keep-amount keep
                       #:keep-days days)))))
      (list
       ;; Wikimusic
       (b 'backup-wikimusic "0 */12 * * *" wikimusic-pwd
          (backup "wikimusic" wikimusic-pwd "wikimusic-backup" "wikimusic.db")
          "wikimusic-backup" '() '("wikimusic.db"))
       (p 'prune-wikimusic "15 * * * *"
          (format #f "~a/wikimusic" root) 6 45)
       ;; Byggsteg
       (b 'backup-byggsteg "45 */12 * * *" byggsteg-pwd
          (format #f "~a/byggsteg" root) "byggsteg-backup" '() '("byggsteg.db"))
       (p 'prune-byggsteg "50 * * * *"
          (format #f "~a/byggsteg" root) 6 45)
       ;; Static sites
       (b 'backup-static-sites "0 */12 * * *" "/srv"
          (format #f "~a/static-sites" root) "static-sites-backup" '("http") '())
       (p 'prune-static-sites "10 * * * *"
          (format #f "~a/static-sites" root) 6 90)
       ;; LucidPlan
       (b 'backup-lucidplan "15 */12 * * *" lucidplan-pwd
          (format #f "~a/lucidplan" root) "lucidplan-backup" '() '("lucidplan.db"))
       (p 'prune-lucidplan "25 * * * *"
          (format #f "~a/lucidplan" root) 6 45)
       ;; Torikomi
       (b 'backup-torikomi "30 */12 * * *" "/srv"
          (format #f "~a/torikomi" root) "torikomi-backup" '("torikomi") '())
       (p 'prune-torikomi "35 * * * *"
          (format #f "~a/torikomi" root) 6 90)
       ;; PingWing
       (b 'backup-pingwing "45 */12 * * *" pingwing-pwd
          (format #f "~a/pingwing" root) "pingwing-backup" '() '("pingwing.db"))
       (p 'prune-pingwing "55 * * * *"
          (format #f "~a/pingwing" root) 6 45)
       ;; PostgreSQL
       (list 'backup-postgres "30 */12 * * *"
             (make-dump-backups-script
              #:log-file (service-log-file 'backup-postgres)
              #:dest-dir (format #f "~a/postgres" root)
              #:name "postgres-backup"
              #:command-argv '("sudo" "-u" "postgres"
                               "/usr/bin/pg_dumpall" "--clean" "--if-exists")
              #:suffix "sql.gz"))
       (p 'prune-postgres "40 * * * *"
          (format #f "~a/postgres" root) 6 45)))))

(define (backup-upload-script)
  (scheme-script
   (format #f "(use-modules (heks-vps runtime))
(exit (backup-upload #:log-file ~s
                     #:backup-root ~s
                     #:storage-ssh-alias ~s
                     #:storage-remote-root ~s
                     #:marker-directory ~s))
"
           (service-log-file 'backup-upload)
           (backup-root)
           (set:storage-ssh-alias)
           (set:storage-remote-root)
           (set:gfs-marker-directory))))

(define (restart-apps-script)
  (scheme-script
   (format #f "(use-modules (heks-vps runtime))
(exit (restart-app-daemons #:log-file ~s))
"
           (service-log-file 'restart-app-daemons))))

(define (auto-upgrade-script)
  (scheme-script
   (format #f "(use-modules (heks-vps runtime))
(exit (auto-upgrade #:log-file ~s
                    #:checkout-directory ~s))
"
           (service-log-file 'auto-upgrade)
           (set:checkout-directory))))

(define (cron-header)
  (string-append
   "SHELL=/bin/sh\n"
   "PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin\n"
   "MAILTO=\"\"\n"))

(define (cron-line schedule user command)
  (format #f "~a ~a ~a\n" schedule user command))

(define* (jobs-entries)
  "Return the job script files and the heks-vps cron.d file."
  (let* ((jobs (backup-jobs))
         (job-scripts
          (append
           (map (lambda (entry)
                  (let ((name (car entry))
                        (script (caddr entry)))
                    (file-entry (format #f "/etc/heks-vps/jobs/~a.scm" name)
                                script
                                #:mode #o755)))
                jobs)
           (list
            (file-entry "/etc/heks-vps/jobs/backup-upload.scm"
                        (backup-upload-script)
                        #:mode #o755)
            (file-entry "/etc/heks-vps/jobs/restart-app-daemons.scm"
                        (restart-apps-script)
                        #:mode #o755)
            (file-entry "/etc/heks-vps/jobs/auto-upgrade.scm"
                        (auto-upgrade-script)
                        #:mode #o755))))
         (cron-lines
          (append
           (list (cron-header))
           (map (lambda (entry)
                  (cron-line (cadr entry) "root"
                             (format #f "/etc/heks-vps/jobs/~a.scm"
                                     (car entry))))
                jobs)
           (list
            (cron-line "58 * * * *" (set:backup-user)
                       "/etc/heks-vps/jobs/backup-upload.scm")
            (cron-line "0 * * * *" "root"
                       "/etc/heks-vps/jobs/restart-app-daemons.scm")
            (cron-line "*/5 * * * *" "root"
                       "/etc/heks-vps/jobs/radio-health.scm")
            (cron-line "20 4 * * *" "root"
                       "/etc/heks-vps/jobs/radio-scan.scm")
            (cron-line "0 0 * * 1" "root"
                       "/etc/heks-vps/jobs/auto-upgrade.scm")))))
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
