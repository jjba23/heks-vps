;; heks-vps - a minimal Void Linux web server configuration in Guile Scheme
;;
;; SPDX-License-Identifier: MIT
;; Copyright © Josep Bigorra <jjbigorra@gmail.com>

;;; Commentary:
;;
;; The maintenance jobs of `(heks-vps maintenance)`, implemented in
;; Guile on top of `(heks-vps runtime)'.  Each job logs through
;; `run-job', writes its Prometheus textfile atomically, and uses argv
;; based process calls only.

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
  #:export (disk-report
            xbps-clean
            nix-gc
            podman-prune
            cache-clean
            tmp-clean
            log-clean
            build-clone-prune
            symbanta-events-retention
            verify-backups))

(define (now)
  (car (gettimeofday)))

(define (escape-label text)
  (string-concatenate
   (map (lambda (character)
          (case character
            ((#\\) "\\\\")
            ((#\") "\\\"")
            ((#\newline) "\\n")
            (else (string character))))
        (string->list (or text "")))))

(define (directory? path)
  (catch #t
    (lambda ()
      (and (file-exists? path)
           (eq? (stat:type (stat path)) 'directory)))
    (lambda args #f)))

(define (regular-files directory)
  "Return (STAT . NAME) pairs for the regular files directly in DIRECTORY."
  (filter-map
   (lambda (name)
     (and (not (member name '("." "..")))
          (let ((st (catch #t
                      (lambda () (lstat (string-append directory "/" name)))
                      (lambda args #f))))
            (and st (eq? (stat:type st) 'regular) (cons st name)))))
   (scandir directory)))

(define (tree-bytes path)
  "Return the apparent byte size of PATH and everything below it."
  (catch #t
    (lambda ()
      (let ((st (lstat path)))
        (case (stat:type st)
          ((directory)
           (+ (stat:size st)
              (apply + (cons 0
                             (map (lambda (name)
                                    (unless (member name '("." ".."))
                                      (tree-bytes (string-append path "/" name))))
                                  (scandir path))))))
          (else (stat:size st)))))
    (lambda args 0)))

(define (first-token-number file default)
  (let ((line (rt:read-first-line file)))
    (or (and line (string->number (car (string-split (string-trim-both line) #\space))))
        default)))

(define (read-archive-counts file)
  (filter-map
   (lambda (line)
     (let ((parts (string-tokenize line)))
       (and (pair? parts)
            (pair? (cdr parts))
            (cons (car parts) (cadr parts)))))
   (rt:read-lines-safe file)))

(define (emit-backup-metrics metric-port backup-root)
  (format metric-port "# HELP heks_vps_backup_archive_count Number of encrypted archives kept locally, per project.~%")
  (format metric-port "# TYPE heks_vps_backup_archive_count gauge~%")
  (format metric-port "# HELP heks_vps_backup_bytes Bytes of the encrypted archives and their checksums, per project.~%")
  (format metric-port "# TYPE heks_vps_backup_bytes gauge~%")
  (format metric-port "# HELP heks_vps_backup_newest_timestamp_seconds Modification time of the newest archive of a project, or 0 when there is none.~%")
  (format metric-port "# TYPE heks_vps_backup_newest_timestamp_seconds gauge~%")
  (when (directory? backup-root)
    (for-each
     (lambda (project)
       (unless (or (member project '("." "..")) (string=? project "archive"))
         (let* ((directory (string-append backup-root "/" project))
                (entries (if (directory? directory)
                             (regular-files directory)
                             '()))
                (archives (filter (lambda (entry)
                                    (string-suffix? ".enc" (cdr entry)))
                                  entries))
                (count (length archives))
                (bytes (apply + (cons 0
                                      (map (lambda (entry)
                                             (stat:size (car entry)))
                                           (filter (lambda (entry)
                                                     (or (string-suffix? ".enc" (cdr entry))
                                                         (and (string-suffix? ".sha256" (cdr entry))
                                                              (string-contains (cdr entry) ".enc"))))
                                                   entries)))))
                (newest (apply max (cons 0
                                         (map (lambda (entry)
                                                (stat:mtime (car entry)))
                                              archives)))))
           (format metric-port
                   "heks_vps_backup_archive_count{project=\"~a\"} ~a~%"
                   (escape-label project) count)
           (format metric-port
                   "heks_vps_backup_bytes{project=\"~a\"} ~a~%"
                   (escape-label project) bytes)
           (format metric-port
                   "heks_vps_backup_newest_timestamp_seconds{project=\"~a\"} ~a~%"
                   (escape-label project) newest))))
     (sort (filter (lambda (name)
                     (and (not (member name '("." "..")))
                          (directory? (string-append backup-root "/" name))))
                   (scandir backup-root))
           string<?))))

(define* (disk-report #:key
                      (log-file "/var/log/heks-vps/disk-report.log")
                      (backup-root "/heks-vps-backups")
                      (gfs-marker-directory "/var/lib/heks-vps/gfs")
                      (metrics-directory "/var/lib/prometheus/node-exporter")
                      (directories '("/var/lib/prometheus" "/var/lib/loki"
                                     "/var/lib/tempo" "/var/lib/alloy"
                                     "/var/lib/grafana" "/var/log"
                                     "/etc/byggsteg/job-clone" "/root/.cache"
                                     "/root/.m2" "/home/joe/.cache"
                                     "/var/cache/xbps")))
  (rt:run-job
   log-file
   (lambda ()
     (rt:mkdir-p metrics-directory)
     (let ((port (open-output-string)))
       (emit-backup-metrics port backup-root)
       (format port "# HELP heks_vps_dir_bytes Bytes used by a directory the stack owns.~%")
       (format port "# TYPE heks_vps_dir_bytes gauge~%")
       (for-each
        (lambda (path)
          (when (file-exists? path)
            (format port "heks_vps_dir_bytes{path=\"~a\"} ~a~%"
                    (escape-label path) (tree-bytes path))))
        directories)
       (format port "# HELP heks_vps_disk_report_timestamp_seconds When the disk report last ran.~%")
       (format port "# TYPE heks_vps_disk_report_timestamp_seconds gauge~%")
       (format port "heks_vps_disk_report_timestamp_seconds ~a~%" (now))
       (format port "# HELP heks_vps_gfs_last_success_timestamp_seconds When the GFS retention run last succeeded (0 when it never has).~%")
       (format port "# TYPE heks_vps_gfs_last_success_timestamp_seconds gauge~%")
       (format port "heks_vps_gfs_last_success_timestamp_seconds ~a~%"
               (first-token-number (string-append gfs-marker-directory "/last-success") 0))
       (format port "# HELP heks_vps_archive_backups Long-term archives kept on the Storage Box, per project.~%")
       (format port "# TYPE heks_vps_archive_backups gauge~%")
       (for-each
        (lambda (entry)
          (format port "heks_vps_archive_backups{project=\"~a\"} ~a~%"
                  (escape-label (car entry)) (cdr entry)))
        (read-archive-counts (string-append gfs-marker-directory "/archive-counts")))
       (format port "# HELP heks_vps_backup_upload_last_success_timestamp_seconds When the backup tree was last mirrored to the Storage Box (0 when it never has).~%")
       (format port "# TYPE heks_vps_backup_upload_last_success_timestamp_seconds gauge~%")
       (format port "heks_vps_backup_upload_last_success_timestamp_seconds ~a~%"
               (first-token-number (string-append gfs-marker-directory "/last-upload") 0))
       (rt:write-file-atomic
        (string-append metrics-directory "/heks_vps_disk.prom")
        (get-output-string port)
        #:mode #o644)
       0))))

(define* (xbps-clean #:key
                     (log-file "/var/log/heks-vps/xbps-clean.log")
                     (metrics-directory "/var/lib/prometheus/node-exporter")
                     (cache-directory "/var/cache/xbps"))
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
     (rt:mkdir-p metrics-directory)
     (let ((content
            (format #f "# HELP heks_vps_xbps_cache_bytes Bytes in /var/cache/xbps, measured after the last package-cache cleanup.~%# TYPE heks_vps_xbps_cache_bytes gauge~%heks_vps_xbps_cache_bytes ~a~%# HELP heks_vps_xbps_clean_timestamp_seconds When the XBPS cache cleanup last finished.~%# TYPE heks_vps_xbps_clean_timestamp_seconds gauge~%heks_vps_xbps_clean_timestamp_seconds ~a~%"
                    (tree-bytes cache-directory) (now))))
       (rt:write-file-atomic
        (string-append metrics-directory "/heks_vps_xbps.prom")
        content
        #:mode #o644))
     0)))

(define* (nix-gc #:key (log-file "/var/log/heks-vps/nix-gc.log"))
  (rt:run-job
   log-file
   (lambda ()
     (format #t "== nix store ==================================================~%")
     (let ((collect (or (rt:find-in-path "nix-collect-garbage")
                        (and (rt:file-executable? "/usr/bin/nix-collect-garbage")
                             "/usr/bin/nix-collect-garbage")))
           (store-gc (or (rt:find-in-path "nix-store")
                         (and (rt:file-executable? "/usr/bin/nix-store")
                              "/usr/bin/nix-store"))))
       (cond
        (collect
         (let ((status (rt:run-command (list collect "-d"))))
           (when (and (not (zero? status)) store-gc)
             (rt:run-command (list store-gc "--gc")))))
        (store-gc
         (rt:run-command (list store-gc "--gc")))
        (else
         (format #t "nix is not installed, skipped~%")))
       0))))

(define* (podman-prune #:key
                       (log-file "/var/log/heks-vps/podman-prune.log")
                       (users '("joe" "byggsteg-runner")))
  (rt:run-job
   log-file
   (lambda ()
     (for-each
      (lambda (user)
        (let ((account (catch #t (lambda () (getpwnam user)) (lambda args #f))))
          (if (not account)
              (format #t "podman: user ~a does not exist, skipped~%" user)
              (let* ((uid (passwd:uid account))
                     (home (passwd:dir account))
                     (env-list (list (string-append "HOME=" home)
                                     (string-append "XDG_RUNTIME_DIR=/run/user/" (number->string uid))
                                     "PATH=/usr/local/bin:/usr/bin:/bin:/usr/sbin:/sbin")))
                (format #t "== podman: ~a ================================================~%"
                        user)
                (let ((status (rt:run-command
                               (append (list "sudo" "-u" user "env") env-list
                                       (list "podman" "system" "df")))))
                  (unless (zero? status)
                    (format #t "podman system df failed (exit ~a)~%" status)))
                (let ((status (rt:run-command
                               (append (list "sudo" "-u" user "env") env-list
                                       (list "podman" "system" "prune"
                                             "--force" "--build"
                                             "--filter" "until=168h")))))
                  (unless (zero? status)
                    (format #t "podman prune skipped (no session or no podman state), exit ~a~%" status)))))))
      users)
     (format #t "== done ======================================================~%")
     0)))

(define* (cache-clean #:key
                      (log-file "/var/log/heks-vps/cache-clean.log")
                      (users '("joe" "byggsteg-runner" "root"))
                      (caches '(".npm/_cacache"
                                ".cache/pip"
                                ".cache/yarn"
                                ".cache/node-gyp"
                                ".cargo/registry"
                                ".cargo/git")))
  (rt:run-job
   log-file
   (lambda ()
     (for-each
      (lambda (user)
        (let ((account (catch #t (lambda () (getpwnam user)) (lambda args #f))))
          (if (not account)
              (format #t "cache-clean: user ~a does not exist, skipped~%" user)
              (let ((home (passwd:dir account)))
                (if (not (directory? home))
                    (format #t "cache-clean: user ~a has no home directory, skipped~%"
                            user)
                    (for-each
                     (lambda (cache)
                       (let ((path (string-append home "/" cache)))
                         (when (file-exists? path)
                           (let ((size (tree-bytes path)))
                             (rt:rm-rf path)
                             (format #t "~a: removed ~a (~a bytes)~%"
                                     user path size)))))
                     caches))))))
      users)
     0)))

(define* (tmp-clean #:key
                    (log-file "/var/log/heks-vps/tmp-clean.log")
                    (directories '("/tmp" "/var/tmp"))
                    (days 7))
  (rt:run-job
   log-file
   (lambda ()
     (for-each
      (lambda (directory)
        (when (directory? directory)
          (format #t "== ~a =======================================================~%"
                  directory)
          (let ((cutoff (- (now) (* days 86400))))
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
                     (rt:rm-rf path)))))
             (scandir directory)))))
      directories)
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
                    (directories '("/var/log"))
                    (days 7))
  (rt:run-job
   log-file
   (lambda ()
     (let ((cutoff (- (now) (* days 86400))))
       (for-each
        (lambda (directory)
          (when (directory? directory)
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
                  (unless (member name '("." ".."))
                    (loop (string-append path "/" name) (+ level 1))))
                (scandir path))))))))

(define* (build-clone-prune #:key
                            (log-file "/var/log/heks-vps/build-clone-prune.log")
                            (clone-root "/etc/byggsteg/job-clone")
                            (keep-tags 2))
  (rt:run-job
   log-file
   (lambda ()
     (if (not (directory? clone-root))
         (begin
           (format #t "build-clone-prune: ~a does not exist, skipped~%" clone-root)
           0)
         (let ((before (tree-bytes clone-root)))
           (for-each
            (lambda (project-name)
              (unless (member project-name '("." ".."))
                (let ((project (string-append clone-root "/" project-name)))
                  (when (directory? project)
                    (let* ((children
                            (filter (lambda (name)
                                      (and (not (member name '("." "..")))
                                           (directory? (string-append project "/" name))))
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
                                (rt:rm-rf target))
                              (find-target-dirs checkout 4)))))
                       children))))))
            (scandir clone-root))
           (let ((after (tree-bytes clone-root)))
             (format #t "build-clone-prune: reclaimed ~a bytes~%"
                     (max 0 (- before after))))
           0)))))

(define (symbanta-scalar query sql)
  (let-values (((code output) (query sql)))
    (if (zero? code) (trim output) "0")))

(define (finish-symbanta-metrics! query table retention deleted batches metrics-directory)
  (format #t "symbanta events: ~a row(s) older than ~a deleted in ~a batch(es)~%"
          deleted retention batches)
  (when (> deleted 0)
    (let-values (((code output)
                  (query (format #f "VACUUM (ANALYZE) ~a;" table))))
      (unless (zero? code)
        (error "VACUUM failed" code output))))
  (let* ((rows (symbanta-scalar query (format #f "SELECT count(*) FROM ~a;" table)))
         (oldest (symbanta-scalar
                  query
                  (format #f "SELECT coalesce(extract(epoch from min(created_at))::bigint, 0) FROM ~a;"
                          table)))
         (bytes (symbanta-scalar
                 query
                 (format #f "SELECT pg_total_relation_size('~a');" table)))
         (expired (symbanta-scalar
                   query
                   (format #f "SELECT count(*) FROM ~a WHERE created_at < now() - interval '~a';"
                           table retention))))
    (rt:mkdir-p metrics-directory)
    (rt:write-file-atomic
     (string-append metrics-directory "/heks_vps_postgres.prom")
     (format #f "# HELP heks_vps_postgres_events_rows Rows in the symbanta events table.~%# TYPE heks_vps_postgres_events_rows gauge~%heks_vps_postgres_events_rows ~a~%# HELP heks_vps_postgres_events_bytes Heap and index bytes of the events table.~%# TYPE heks_vps_postgres_events_bytes gauge~%heks_vps_postgres_events_bytes ~a~%# HELP heks_vps_postgres_events_oldest_timestamp_seconds Creation time of the oldest event kept (0 when the table is empty).~%# TYPE heks_vps_postgres_events_oldest_timestamp_seconds gauge~%heks_vps_postgres_events_oldest_timestamp_seconds ~a~%# HELP heks_vps_postgres_events_expired Rows still older than the retention window; 0 means the window holds.~%# TYPE heks_vps_postgres_events_expired gauge~%heks_vps_postgres_events_expired ~a~%# HELP heks_vps_postgres_retention_deleted_rows Rows the last retention run deleted.~%# TYPE heks_vps_postgres_retention_deleted_rows gauge~%heks_vps_postgres_retention_deleted_rows ~a~%# HELP heks_vps_postgres_retention_timestamp_seconds When the retention job last finished.~%# TYPE heks_vps_postgres_retention_timestamp_seconds gauge~%heks_vps_postgres_retention_timestamp_seconds ~a~%"
             rows bytes oldest expired deleted (now))
     #:mode #o644)
    0))

(define* (symbanta-events-retention #:key
                                    (log-file "/var/log/heks-vps/symbanta-events-retention.log")
                                    (database "app_db")
                                    (table "public.events")
                                    (retention "1 month")
                                    (batch-size 5000)
                                    (max-batches 400)
                                    (metrics-directory "/var/lib/prometheus/node-exporter"))
  (rt:run-job
   log-file
   (lambda ()
     (define (query sql)
       (rt:run-capture
        (list "sudo" "-u" "postgres" "psql" "-q" "-tA"
              "-v" "ON_ERROR_STOP=1" "-d" database "-c" sql)))
     (let loop ((batches 0) (deleted 0))
       (if (>= batches max-batches)
           (finish-symbanta-metrics! query table retention deleted batches metrics-directory)
           (let-values
               (((code output)
                 (query
                  (format #f "SET lock_timeout = '5s'; WITH doomed AS (DELETE FROM ~a WHERE id IN (SELECT id FROM ~a WHERE created_at < now() - interval '~a' LIMIT ~a) RETURNING 1) SELECT count(*) FROM doomed;"
                          table table retention batch-size))))
             (unless (zero? code)
               (error "symbanta retention delete failed" code output))
             (let ((n (or (string->number (trim output)) 0)))
               (when (> n 0)
                 (format #t "deleted ~a row(s), ~a so far~%"
                         n (+ deleted n)))
               (if (< n batch-size)
                   (finish-symbanta-metrics! query table retention
                                             (+ deleted n) (+ batches 1)
                                             metrics-directory)
                   (loop (+ batches 1) (+ deleted n))))))))))

(define* (verify-backups #:key
                         (log-file "/var/log/heks-vps/verify-backups.log")
                         (backup-root "/heks-vps-backups")
                         (password-file #f)
                         (metrics-directory "/var/lib/prometheus/node-exporter"))
  (rt:run-job
   log-file
   (lambda ()
     (let* ((password (or password-file
                          (string-append (or (getenv "HOME") "/root")
                                         "/.backup-password")))
            (work (format #f "/tmp/heks-vps-verify-~a" (getpid)))
            (verified '())
            (failed 0))
       (rt:mkdir-p work #o700)
       (dynamic-wind
         (lambda () #t)
         (lambda ()
           (when (directory? backup-root)
             (for-each
              (lambda (project)
                (unless (or (member project '("." "..")) (string=? project "archive"))
                  (let* ((directory (string-append backup-root "/" project))
                         (entries (if (directory? directory)
                                      (filter (lambda (entry)
                                                (string-suffix? ".enc" (cdr entry)))
                                              (regular-files directory))
                                      '())))
                    (if (null? entries)
                        (begin
                          (format (current-error-port) "~a: no archive to verify~%" project)
                          (set! failed 1))
                        (let* ((newest-entry
                                (car (sort entries
                                           (lambda (a b)
                                             (> (stat:mtime (car a))
                                                (stat:mtime (car b)))))))
                               (newest (string-append directory "/" (cdr newest-entry)))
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
                                                  (cons (cons project (now)) verified)))
                                          (begin
                                            (format (current-error-port)
                                                    "~a: FAILED to read decrypted ~a~%"
                                                    project newest)
                                            (set! failed 1)))))
                                (catch #t
                                  (lambda ()
                                    (when (file-exists? decrypted) (delete-file decrypted)))
                                  (lambda args #f)))))))))
              (sort (filter (lambda (name)
                              (and (not (member name '("." "..")))
                                   (not (string=? name "archive"))
                                   (directory? (string-append backup-root "/" name))))
                            (scandir backup-root))
                    string<?)))
           (rt:mkdir-p metrics-directory)
           (let ((port (open-output-string)))
             (format port "# HELP heks_vps_backup_verified_timestamp_seconds When the newest archive of a project was last decrypted and read back successfully.~%")
             (format port "# TYPE heks_vps_backup_verified_timestamp_seconds gauge~%")
             (for-each
              (lambda (entry)
                (format port "heks_vps_backup_verified_timestamp_seconds{project=\"~a\"} ~a~%"
                        (escape-label (car entry)) (cdr entry)))
              (reverse verified))
             (rt:write-file-atomic
              (string-append metrics-directory "/heks_vps_backup_verify.prom")
              (get-output-string port)
              #:mode #o644))
           (if (zero? failed) 0 1))
         (lambda () (rt:rm-rf work)))))))

;;; maintenance-runtime.scm ends here
