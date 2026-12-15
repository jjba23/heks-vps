;; heks-vps - a minimal Void Linux web server configuration in Guile Scheme
;;
;; SPDX-License-Identifier: MIT
;; Copyright © Josep Bigorra <jjbigorra@gmail.com>

;;; Commentary:
;;
;; The runtime library installed with the generated configuration under
;; /etc/heks-vps/lib/heks-vps/.  Every generated runit run script, job
;; and helper is a small Guile script that calls these procedures.  All
;; host process work is argv based: no shell script strings are generated
;; or executed through an interpreter.  File descriptors are redirected
;; with dup2 to give jobs and services their log files.
;;
;; This module depends only on Guile's standard library and
;; `(heks-vps cve)' (for its small JSON reader used by the radio health
;; check), so installing those two files is enough for the runtime.

;;; Code:

(define-module (heks-vps runtime)
  #:use-module (ice-9 format)
  #:use-module (ice-9 optargs)
  #:use-module (ice-9 popen)
  #:use-module (ice-9 rdelim)
  #:use-module (ice-9 regex)
  #:use-module (ice-9 textual-ports)
  #:use-module (srfi srfi-1)
  #:use-module (srfi srfi-11)
  #:use-module (srfi srfi-13)
  #:use-module (ice-9 ftw)
  #:use-module (heks-vps cve)
  #:export (wait->exit
            run-capture
            capture-lines
            run-with-stdin-file
            run-command
            run-command-logged
            run-job
            redirect-to-log!
            read-first-line
            read-lines-safe
            read-file-safe
            write-file-atomic
            mkdir-p
            rm-rf
            copy-tree
            copy-file-mode
            chown-recursive
            file-executable?
            find-in-path
            sha256-of-file
            configure-host
            clone-applications
            run-nginx-service
            run-icecast-service
            run-mpd-service
            run-postgresql-service
            run-network-service
            run-node-exporter-service
            run-app-daemon
            run-supervised-service
            run-grafana-service
            run-podman-api-service
            make-logs-readable!
            reload-nginx
            backup-project
            dump-backup
            prune-backups
            backup-upload
            restart-services
            restart-app-daemons
            auto-upgrade
            certbot-initial
            certbot-renew
            install-maak
            install-monitoring-binaries
            create-accounts
            enable-sshd-include
            radio-health
            radio-scan))

(define (trim text)
  (string-trim-both (or text "")))

(define (current-epoch)
  (car (gettimeofday)))

(define (wait->exit status)
  "Return an exit code from Guile's encoded wait STATUS.
system* and close-pipe return a wait status shifted left by eight when a
child exits normally, so comparing the raw value with zero works only for
success.  This normalises success to 0 and every failure to a positive
small integer."
  (if (not (integer? status))
      1
      (let ((code (catch #t (lambda () (status:exit-val status))
                    (lambda args #f))))
        (cond ((and (integer? code) (zero? code)) 0)
              ((and (integer? code) (> code 0) (<= code 255)) code)
              ((zero? status) 0)
              (else 1)))))

(define (read-file-safe path)
  "Return PATH's contents, or the empty string when it cannot be read."
  (catch #t
    (lambda ()
      (if (file-exists? path)
          (call-with-input-file path get-string-all)
          ""))
    (lambda args "")))

(define (read-lines-safe path)
  "Return PATH's lines, or the empty list when it cannot be read."
  (catch #t
    (lambda ()
      (if (file-exists? path)
          (call-with-input-file path
            (lambda (port)
              (let loop ((lines '()))
                (let ((line (read-line port)))
                  (if (eof-object? line)
                      (reverse lines)
                      (loop (cons line lines)))))))
          '()))
    (lambda args '())))

(define (read-first-line path)
  "Return the first line of PATH without CR or trailing newline, or #f."
  (let ((lines (read-lines-safe path)))
    (and (pair? lines)
         (string-join (string-split (car lines) #\return) ""))))

(define* (write-file-atomic path content #:key (mode #o644))
  "Write CONTENT to PATH through a temporary file in the same directory."
  (mkdir-p (dirname path))
  (let ((temporary (format #f "~a.tmp.~a" path (getpid))))
    (call-with-output-file temporary
      (lambda (port) (display content port)))
    (chmod temporary mode)
    (rename-file temporary path)))

(define (directory? path)
  (catch #t
    (lambda ()
      (and (file-exists? path)
           (eq? (stat:type (stat path)) 'directory)))
    (lambda args #f)))

(define* (mkdir-p path #:optional (mode #o755))
  "Create PATH and its parents with MODE."
  (when (or (string-null? path) (string=? path "/"))
    (values))
  (unless (or (string-null? path) (string=? path "/"))
    (catch #t
      (lambda ()
        (if (directory? path)
            #t
            (begin
              (mkdir-p (dirname path) mode)
              (catch #t
                (lambda () (mkdir path mode))
                (lambda args
                  (unless (directory? path)
                    (error "cannot create directory" path)))))))
      (lambda args
        (unless (directory? path)
          (error "cannot create directory" path)))))
  path)

(define (rm-rf path)
  "Remove PATH recursively.  Missing paths are ignored."
  (let ((st (catch #t (lambda () (lstat path)) (lambda args #f))))
    (when st
      (if (eq? (stat:type st) 'directory)
          (begin
            (for-each (lambda (name)
                        (unless (member name '("." ".."))
                          (rm-rf (string-append path "/" name))))
                      (scandir path))
            (catch #t (lambda () (rmdir path)) (lambda args #f)))
          (catch #t (lambda () (delete-file path)) (lambda args #f)))))
  (values))

(define (copy-file-mode source destination mode)
  (mkdir-p (dirname destination))
  (when (and (file-exists? destination)
             (eq? (stat:type (lstat destination)) 'directory))
    (rm-rf destination))
  (copy-file source destination)
  (chmod destination mode))

(define (copy-tree source destination)
  "Copy SOURCE to DESTINATION recursively, preserving regular modes and links."
  (let ((st (lstat source)))
    (case (stat:type st)
      ((directory)
       (mkdir-p destination (logand #o7777 (stat:mode st)))
       (for-each (lambda (name)
                   (unless (member name '("." ".."))
                     (copy-tree (string-append source "/" name)
                                (string-append destination "/" name))))
                 (scandir source)))
      ((symlink)
       (let ((target (readlink source)))
         (when (catch #t (lambda () (lstat destination) #t) (lambda args #f))
           (catch #t (lambda () (delete-file destination)) (lambda args #f)))
         (mkdir-p (dirname destination))
         (symlink target destination)))
      (else
       (copy-file-mode source destination (logand #o7777 (stat:mode st)))))
    destination))

(define (safe-owner-ids owner group)
  (list
   (if (or (not owner) (string=? owner "root"))
       0
       (let ((pw (catch #t (lambda () (getpwnam owner)) (lambda args #f))))
         (if pw (passwd:uid pw) 0)))
   (if (or (not group) (string=? group "root"))
       0
       (let ((gr (catch #t (lambda () (getgrnam group)) (lambda args #f))))
         (if gr (group:gid gr) 0)))))

(define (chown-recursive path owner group)
  "chown PATH and everything below it to OWNER:GROUP, ignoring errors."
  (let ((ids (safe-owner-ids owner group)))
    (let loop ((current path))
      (catch #t
        (lambda ()
          (chown current (car ids) (cadr ids))
          (let ((st (lstat current)))
            (when (eq? (stat:type st) 'directory)
              (for-each (lambda (name)
                          (unless (member name '("." ".."))
                            (loop (string-append current "/" name))))
                        (scandir current)))))
        (lambda args #f))))
  (values))

(define (file-executable? path)
  (catch #t
    (lambda ()
      (let ((st (stat path)))
        (and (eq? (stat:type st) 'regular)
             (not (zero? (logand (stat:mode st) #o111))))))
    (lambda args #f)))

(define (find-in-path program)
  "Return PROGRAM's first executable in PATH, or #f."
  (let ((path (string-split (or (getenv "PATH") "") #\:)))
    (let loop ((dirs path))
      (if (null? dirs)
          #f
          (let ((candidate (string-append (if (string-null? (car dirs)) "." (car dirs))
                                          "/" program)))
            (if (file-executable? candidate)
                candidate
                (loop (cdr dirs))))))))

(define (sha256-of-file path)
  "Return the lower-case SHA-256 of PATH using sha256sum, or #f."
  (let-values (((code output)
                (run-capture (list "sha256sum" "--" path))))
    (if (zero? code)
        (let* ((line (car (string-split output #\newline)))
               (token (car (string-split (trim line) #\space))))
          (and (> (string-length token) 0) (string-downcase token)))
        #f)))

;;; ====== Processes and logging ======

(define (run-capture argv)
  "Run ARGV without a shell and return (values EXIT-CODE OUTPUT)."
  (catch #t
    (lambda ()
      (let ((port (apply open-pipe* OPEN_READ argv)))
        (let ((output (get-string-all port)))
          (values (wait->exit (close-pipe port)) output))))
    (lambda (key . args)
      (format (current-error-port) "heks-vps: cannot run ~s: ~a~%" argv key)
      (values 127 ""))))

(define (capture-lines argv)
  (let-values (((code output) (run-capture argv)))
    (values code (string-split output #\newline))))

(define (run-with-stdin-file path argv)
  "Run ARGV with PATH as stdin.  Return the exit code."
  (let ((fd (open-fdes path O_RDONLY))
        (saved (dup 0)))
    (dynamic-wind
      (lambda ()
        (dup2 fd 0)
        (when (> fd 2) (close-fdes fd)))
      (lambda () (wait->exit (apply system* argv)))
      (lambda ()
        (dup2 saved 0)
        (close-fdes saved)))))

(define (run-command argv)
  "Run ARGV without a shell and return its exit code."
  (wait->exit (apply system* argv)))

(define (redirect-to-log! log-file)
  "Point stdout and stderr at LOG-FILE (append) for the rest of the process."
  (mkdir-p (dirname log-file))
  (let ((fd (open-fdes log-file (logior O_WRONLY O_CREAT O_APPEND) #o644)))
    (dup2 fd 1)
    (dup2 fd 2)
    (when (> fd 2) (close-fdes fd)))
  (values))

(define (with-log-output log-file thunk)
  "Run THUNK with stdout and stderr appended to LOG-FILE, then restore them."
  (let ((fd (open-fdes log-file (logior O_WRONLY O_CREAT O_APPEND) #o644)))
    (let ((saved-out (dup 1))
          (saved-err (dup 2)))
      (dynamic-wind
        (lambda ()
          (dup2 fd 1)
          (dup2 fd 2)
          (when (> fd 2) (close-fdes fd)))
        thunk
        (lambda ()
          (force-output (current-output-port))
          (force-output (current-error-port))
          (dup2 saved-out 1)
          (dup2 saved-err 2)
          (close-fdes saved-out)
          (close-fdes saved-err))))))

(define* (run-job log-file thunk)
  "Run THUNK as a cron/job entry point.  With LOG-FILE, append stdout and
stderr there.  Return a normalized exit code; exceptions become 1."
  (define (execute)
    (catch #t
      thunk
      (lambda (key . args)
        (format (current-error-port) "heks-vps: job failed: ~a ~s~%" key args)
        1)))
  (let ((result
         (if log-file
             (catch #t
               (lambda () (with-log-output log-file execute))
               (lambda (key . args)
                 (format (current-error-port)
                         "heks-vps: cannot open log ~a: ~a~%" log-file key)
                 (execute)))
             (execute))))
    (force-output (current-output-port))
    (force-output (current-error-port))
    (if (and (integer? result) (<= 0 result 255))
        result
        (if (zero? result) 0 1))))

(define* (run-command-logged log-file argv #:key (env '()))
  "Run ARGV with its output appended to LOG-FILE and return the exit code."
  (run-job log-file
           (lambda ()
             (for-each (lambda (pair)
                         (setenv (car pair) (cdr pair)))
                       env)
             (run-command argv))))

;;; ====== Host identity and application checkouts ======

(define (normalize-locale-name name)
  (let* ((clean (trim (or name "en_US.UTF-8")))
         (dot (string-index clean #\.))
         (language (if dot (substring clean 0 dot) clean))
         (codeset (if dot (substring clean (+ dot 1)) "UTF-8")))
    (format #f "~a.~a"
            language
            (string-upcase
             (if (member (string-downcase codeset) '("utf8" "utf-8"))
                 "UTF-8"
                 codeset)))))

(define (uncomment-locales-file path locales)
  "Uncomment the libc-locales lines for LOCALES in PATH.  Return #t when
the file changed."
  (if (not (file-exists? path))
      #f
      (let* ((wanted (map normalize-locale-name locales))
             (lines (read-lines-safe path))
             (changed #f)
             (rx (make-regexp "^#?([A-Za-z_]+\\.[A-Za-z0-9-]+)[ \t]+"))
             (new-lines
              (map (lambda (line)
                     (let* ((trimmed (trim line))
                            (match (regexp-exec rx trimmed)))
                       (if (and match
                                (member (normalize-locale-name
                                         (match:substring match 1))
                                        wanted)
                                (string-prefix? "#" trimmed))
                           (begin
                             (set! changed #t)
                             (string-append
                              (string-join
                               (string-split (substring trimmed 1) #\space)
                               " ")
                              "\n"))
                           (string-append line "\n"))))
                   lines)))
        (when changed
          (write-file-atomic path (string-join new-lines "")))
        changed)))

(define* (configure-host #:key
                         hostname
                         timezone
                         locale
                         (locales '("en_US.UTF-8"))
                         (log-file #f)
                         (hostname-file "/etc/hostname")
                         (hosts-file "/etc/hosts")
                         (localtime-file "/etc/localtime")
                         (locale-conf-file "/etc/locale.conf")
                         (libc-locales-file "/etc/default/libc-locales"))
  "Apply hostname, timezone, locale and hosts entries on the running host."
  (run-job
   log-file
   (lambda ()
     (write-file-atomic hostname-file (format #f "~a~%" hostname) #:mode #o644)
     (write-file-atomic
      hosts-file
      (format #f "127.0.0.1\tlocalhost\n::1\tlocalhost\n127.0.1.1\t~a\n" hostname)
      #:mode #o644)
     (let ((target (format #f "/usr/share/zoneinfo/~a" timezone)))
       (unless (file-exists? target)
         (error "unknown timezone" timezone))
       (let ((st (catch #t (lambda () (lstat localtime-file)) (lambda args #f))))
         (when st
           (catch #t (lambda () (delete-file localtime-file)) (lambda args #f))))
       (symlink target localtime-file))
     (write-file-atomic locale-conf-file
                        (format #f "LANG=~a\n" (normalize-locale-name locale))
                        #:mode #o644)
     (let ((changed (uncomment-locales-file libc-locales-file locales)))
       (if (and changed (file-executable? (or (find-in-path "xbps-reconfigure") "")))
           (let ((status (run-command (list "xbps-reconfigure" "-f" "glibc-locales"))))
             (format #t "configure-host: glibc-locales reconfigured (exit ~a)~%"
                     status)
             (if (zero? status) 0 1))
           (begin
             (format #t "configure-host: ~a (~a, ~a)~%"
                     hostname timezone (normalize-locale-name locale))
             0))))))

(define* (clone-applications #:key
                             (clone-root "/etc/byggsteg/job-clone")
                             (repositories '())
                             (log-file #f))
  "Clone each (NAME . URL) into CLONE-ROOT/NAME/trunk when missing."
  (run-job
   log-file
   (lambda ()
     (umask #o002)
     (mkdir-p clone-root #o2775)
     (let loop ((rest repositories) (failures 0))
       (if (null? rest)
           (begin
             (format #t "clone-applications: ~a failure(s)~%" failures)
             (if (zero? failures) 0 1))
           (let* ((entry (car rest))
                  (name (car entry))
                  (url (cdr entry))
                  (destination (string-append clone-root "/" name "/trunk")))
             (cond
              ((directory? (string-append destination "/.git"))
               (catch #t
                 (lambda ()
                   (run-command (list "git" "-C" destination "remote"
                                      "set-url" "origin" url)))
                 (lambda args #f))
               (format #t "clone-applications: ~a already exists~%" name)
               (loop (cdr rest) failures))
              ((file-exists? destination)
               (format (current-error-port)
                       "clone-applications: ~a exists but is not a git checkout~%"
                       destination)
               (loop (cdr rest) (+ failures 1)))
              (else
               (mkdir-p (dirname destination))
               (let ((status (run-command (list "git" "clone" url destination))))
                 (if (zero? status)
                     (begin
                       (format #t "clone-applications: cloned ~a~%" name)
                       (loop (cdr rest) failures))
                     (begin
                       (format (current-error-port)
                               "clone-applications: git clone failed for ~a (exit ~a)~%"
                               name status)
                       (loop (cdr rest) (+ failures 1)))))))))))))

;;; ====== runit service runners ======

(define (env-list assignments)
  "Convert a list of KEY=VALUE strings or (KEY . VALUE) pairs to pairs."
  (map (lambda (entry)
         (cond ((pair? entry) entry)
               ((string? entry)
                (let ((eq (string-index entry #\=)))
                  (if eq
                      (cons (substring entry 0 eq) (substring entry (+ eq 1)))
                      (cons entry ""))))
               (else (cons (format #f "~s" entry) ""))))
       assignments))

(define* (drop-exec user argv #:key nice)
  "Replace this process with ARGV under chpst, optionally as USER and
under nice.  Used by runit run scripts so runsv supervises the daemon
directly."
  (let* ((args (append
                (if user (list "-u" user) '())
                (if nice (list "nice" "-n" (number->string nice)) '())
                argv)))
    (apply execlp "chpst" "chpst" args)))

(define* (run-supervised-service #:key
                                 log-file
                                 (user #f)
                                 (env '())
                                 (nice #f)
                                 (directory #f)
                                 (before #f)
                                 argv)
  "Set the environment, run BEFORE, redirect logging and exec ARGV via
chpst.  This is the shared tail of every runit run script."
  (when before
    (catch #t before (lambda args #f)))
  (for-each (lambda (pair)
              (setenv (car pair) (cdr pair)))
            (env-list env))
  (when directory (chdir directory))
  (redirect-to-log! log-file)
  (drop-exec (and user
                  (if (string-index user #\:)
                      user
                      (format #f "~a:~a" user user)))
             argv
             #:nice nice))

(define* (run-nginx-service #:key (log-file "/var/log/heks-vps/nginx.log"))
  (mkdir-p "/run/nginx")
  (for-each (lambda (directory) (mkdir-p directory))
            '("/var/lib/nginx/client_body" "/var/lib/nginx/proxy"
              "/var/lib/nginx/fastcgi" "/var/lib/nginx/uwsgi"
              "/var/lib/nginx/scgi"))
  (redirect-to-log! log-file)
  (drop-exec #f (list "/usr/bin/nginx" "-g" "daemon off;")))

(define* (run-icecast-service #:key (log-file "/var/log/heks-vps/icecast.log"))
  (redirect-to-log! log-file)
  (drop-exec "icecast:icecast"
             (list "/usr/bin/icecast" "-c" "/etc/icecast.xml")))

(define* (run-mpd-service #:key (log-file "/var/log/heks-vps/mpd.log"))
  (mkdir-p "/var/lib/mpd/playlists")
  (mkdir-p "/run/mpd")
  (chown-recursive "/var/lib/mpd" "mpd" "mpd")
  (chown-recursive "/run/mpd" "mpd" "mpd")
  (redirect-to-log! log-file)
  (drop-exec "mpd:mpd"
             (list "/usr/bin/mpd" "--no-daemon" "/etc/mpd.conf")))

(define* (run-postgresql-service #:key
                                 (log-file "/var/log/heks-vps/postgresql.log")
                                 (data-directory "/var/lib/postgresql/heks-vps")
                                 (conf-file "/etc/postgresql/heks-vps.conf"))
  (mkdir-p "/run/postgresql")
  (mkdir-p data-directory)
  (chown-recursive "/run/postgresql" "postgres" "postgres")
  (chown-recursive data-directory "postgres" "postgres")
  (chmod data-directory #o700)
  (redirect-to-log! log-file)
  (unless (file-exists? (string-append data-directory "/PG_VERSION"))
    (format #t "postgresql: initialising cluster in ~a~%" data-directory)
    (let ((status (run-command
                   (list "chpst" "-u" "postgres:postgres" "/usr/bin/initdb"
                         "-D" data-directory
                         "--encoding=UTF8" "--locale=C.UTF-8"
                         "--auth-local=trust" "--auth-host=scram-sha-256"))))
      (unless (zero? status)
        (format (current-error-port)
                "postgresql: initdb failed (exit ~a)~%" status)
        (exit 1))))
  (drop-exec "postgres:postgres"
             (list "/usr/bin/postgres" "-D" data-directory
                   "-c" (string-append "config_file=" conf-file))))

(define* (run-network-service #:key
                              (log-file "/var/log/heks-vps/network.log")
                              (sysctl-conf "/etc/sysctl.d/99-heks-vps.conf")
                              (ipv4-rules "/etc/iptables/iptables.rules")
                              (ipv6-rules "/etc/iptables/ip6tables.rules"))
  (redirect-to-log! log-file)
  (let ((st (run-command (list "sysctl" "-p" sysctl-conf))))
    (unless (zero? st)
      (format #t "heks-vps-network: sysctl -p reported an error (exit ~a)~%" st)))
  (when (file-exists? ipv4-rules)
    (let ((st (run-with-stdin-file ipv4-rules (list "iptables-restore"))))
      (unless (zero? st)
        (format #t "heks-vps-network: iptables-restore reported an error (exit ~a)~%" st))))
  (when (file-exists? ipv6-rules)
    (let ((st (run-with-stdin-file ipv6-rules (list "ip6tables-restore"))))
      (unless (zero? st)
        (format #t "heks-vps-network: ip6tables-restore reported an error (exit ~a)~%" st))))
  (drop-exec #f (list "/usr/bin/sleep" "infinity")))

(define* (run-node-exporter-service #:key
                                    (log-file "/var/log/heks-vps/node-exporter.log")
                                    (textfile-dir "/var/lib/prometheus/node-exporter"))
  (redirect-to-log! log-file)
  (drop-exec "_node_exporter:_node_exporter"
             (list "/usr/bin/node_exporter"
                   "--web.listen-address=127.0.0.1:9100"
                   (string-append "--collector.textfile.directory=" textfile-dir))))

(define* (run-app-daemon #:key
                         log-file
                         directory
                         (extra-env '()))
  (unless (directory? directory)
    (format (current-error-port)
            "checkout ~a is missing~%" directory)
    (exit 1))
  (umask #o002)
  (run-supervised-service
   #:log-file log-file
   #:user "root:users"
   #:directory directory
   #:env (append
          (list '("LANG" . "en_US.utf8")
                '("LC_CTYPE" . "en_US.utf8")
                '("SSL_CERT_FILE" . "/etc/ssl/certs/ca-certificates.crt")
                '("GIT_SSL_CAINFO" . "/etc/ssl/certs/ca-certificates.crt")
                '("PATH" . "/usr/local/bin:/usr/bin:/bin:/usr/sbin:/sbin")
                '("HOME" . "/root"))
          (env-list extra-env))
   #:argv (list "maak" "production-server")))

(define (make-logs-readable!)
  "Make every daemon log under /var/log/heks-vps readable by Alloy."
  (catch #t
    (lambda ()
      (run-command (list "chmod" "-R" "a+rX" "/var/log/heks-vps")))
    (lambda args #f))
  (values))

(define* (run-grafana-service #:key
                              log-file
                              (smtp-file "/etc/secrets/grafana-smtp")
                              (env '())
                              argv)
  "Read the optional Grafana SMTP secret and exec Grafana.  Line 1 is
the host, line 2 the user, line 3 the password and line 4 the sender
address; an invalid sender keeps SMTP disabled."
  (let* ((lines (read-lines-safe smtp-file))
         (line (lambda (n) (if (> (length lines) n) (list-ref lines n) "")))
         (strip-cr (lambda (text)
                     (string-join (string-split text #\return) "")))
         (raw-host (strip-cr (line 0)))
         (user (strip-cr (line 1)))
         (password (strip-cr (line 2)))
         (candidate (trim (strip-cr (line 3))))
         (host (trim raw-host))
         (enabled "false")
         (sender "grafana@heks-vps.invalid")
         (email-rx
          (make-regexp
           "^[A-Za-z0-9_%+-]+(\\.[A-Za-z0-9_%+-]+)*@([A-Za-z0-9]([A-Za-z0-9-]*[A-Za-z0-9])?\\.)+[A-Za-z]{2,}$")))
    (when (file-exists? smtp-file)
      (if (regexp-exec email-rx candidate)
          (begin
            (set! sender candidate)
            (when (> (string-length host) 0) (set! enabled "true")))
          (format (current-error-port)
                  "grafana: warning: line 4 of ~a must be a plain e-mail address (got '~a'). SMTP is disabled and grafana@heks-vps.invalid is used as the sender.~%"
                  smtp-file candidate)))
    (run-supervised-service
     #:log-file log-file
     #:user "grafana"
     #:nice 10
     #:env (append
            (list '("HOME" . "/var/lib/grafana")
                  '("GOMAXPROCS" . "1")
                  '("GOMEMLIMIT" . "320MiB")
                  (cons "GF_SMTP_ENABLED" enabled)
                  (cons "GF_SMTP_HOST" host)
                  (cons "GF_SMTP_USER" user)
                  (cons "GF_SMTP_PASSWORD" password)
                  (cons "GF_SMTP_FROM_ADDRESS" sender)
                  '("GF_SMTP_FROM_NAME" . "heks-vps"))
            (env-list env))
     #:argv argv)))

(define* (run-podman-api-service #:key
                                 log-file
                                 user
                                 (podman "/usr/bin/podman"))
  "Run the rootless Podman Docker-compatible API for USER inside a
private cgroup.  Everything the old bash wrapper did with mkdir, chown,
mount, loginctl and cgroup.procs is done here in Scheme."
  (let* ((account (getpwnam user))
         (uid (passwd:uid account))
         (gid (passwd:gid account))
         (home (passwd:dir account))
         (runtime-dir (format #f "/run/user/~a" uid))
         (socket-dir (string-append runtime-dir "/podman"))
         (socket (string-append socket-dir "/podman.sock"))
         (cgroup (string-append "/sys/fs/cgroup/podman-api-" user)))
    (mkdir-p runtime-dir #o700)
    (mkdir-p socket-dir #o700)
    (catch #t (lambda () (chown runtime-dir uid gid)) (lambda args #f))
    (catch #t (lambda () (chown socket-dir uid gid)) (lambda args #f))
    (chmod runtime-dir #o700)
    (chmod socket-dir #o700)
    (catch #t
      (lambda () (run-command (list "loginctl" "enable-linger" user)))
      (lambda args #f))
    (catch #t
      (lambda () (run-command (list "mount" "--make-rshared" "/")))
      (lambda args #f))
    (mkdir-p cgroup)
    (catch #t (lambda () (chown cgroup uid gid)) (lambda args #f))
    (chmod cgroup #o755)
    (for-each
     (lambda (name)
       (let ((file (string-append cgroup "/" name)))
         (when (file-exists? file)
           (catch #t (lambda () (chown file uid gid)) (lambda args #f))
           (catch #t (lambda () (chmod file #o644)) (lambda args #f)))))
     '("cgroup.procs" "cgroup.subtree_control" "cgroup.threads"))
    (run-supervised-service
     #:log-file log-file
     #:user (format #f "~a:users" user)
     #:env (list (cons "HOME" home)
                 (cons "XDG_RUNTIME_DIR" runtime-dir)
                 (cons "DOCKER_HOST" (string-append "unix://" socket))
                 '("PATH" . "/usr/local/bin:/usr/bin:/bin:/usr/sbin:/sbin"))
     #:before (lambda ()
                (let* ((file (string-append cgroup "/cgroup.procs"))
                       (fd (catch #t
                             (lambda ()
                               (open-fdes file (logior O_WRONLY) #o644))
                             (lambda args #f))))
                  (when fd
                    (let ((port (fdopen fd "w")))
                      (display (getpid) port)
                      (force-output port)
                      (close-port port)))))
     #:argv (list podman "system" "service" "--time=0"
                  (string-append "unix://" socket)))))

(define* (reload-nginx #:key (pid-file "/run/nginx/nginx.pid"))
  "Send SIGHUP to the PID in PID-FILE when nginx is running."
  (let ((line (read-first-line pid-file)))
    (when line
      (let ((pid (string->number (trim line))))
        (when (and pid (> pid 0))
          (catch #t
            (lambda () (kill pid SIGHUP))
            (lambda (key . args)
              (format (current-error-port)
                      "nginx-reload: cannot signal pid ~a: ~a~%" pid key)))))))
  (values))

;;; ====== Backups, pruning and upload ======

(define (wildcard-match? pattern name)
  "Match NAME against a shell glob PATTERN supporting * and ?."
  (let* ((length (string-length pattern))
         (regex
         (string-concatenate
          (map (lambda (character)
                 (cond ((char=? character #\*) ".*")
                       ((char=? character #\?) ".")
                       (else
                        (let ((text (string character)))
                          (if (member character
                                      '(#\. #\( #\) #\+ #\? #\^ #\$ #\[ #\] #\{ #\} #\| #\\ #\*))
                              (string-append "\\" text)
                              text)))))
               (string->list pattern))))
         (rx (make-regexp (string-append "^" regex "$"))))
    (and (regexp-exec rx name) #t)))

(define (archive-password-file explicit)
  (or explicit
      (string-append (or (getenv "HOME") "/root") "/.backup-password")))

(define (encrypt-and-store! archive-path dest-dir archive-name password-file)
  "Encrypt ARCHIVE-PATH into DEST-DIR/ARCHIVE-NAME.enc with its sha256
sidecar.  The archive name already carries its suffix (for example
wikimusic-backup-123.tar.gz)."
  (let* ((encrypted-name (string-append archive-name ".enc"))
         (part-path (string-append dest-dir "/" encrypted-name ".part"))
         (final-path (string-append dest-dir "/" encrypted-name))
         (sidecar-path (string-append dest-dir "/" encrypted-name ".sha256")))
    (unless (file-exists? password-file)
      (error "backup password file is missing" password-file))
    (catch #t
      (lambda () (when (file-exists? part-path) (delete-file part-path)))
      (lambda args #f))
    (let ((status
           (run-command
            (list "openssl" "enc" "-aes-256-cbc" "-salt" "-pbkdf2"
                  "-iter" "100000"
                  "-in" archive-path
                  "-out" part-path
                  "-pass" (string-append "file:" password-file)))))
      (unless (zero? status)
        (catch #t (lambda () (delete-file part-path)) (lambda args #f))
        (error "openssl encryption failed" archive-name status)))
    (rename-file part-path final-path)
    (let* ((original-cwd (getcwd))
           (digest ""))
      (dynamic-wind
        (lambda () (chdir dest-dir))
        (lambda ()
          (let-values (((code output)
                        (run-capture (list "sha256sum" "--" encrypted-name))))
            (unless (zero? code)
              (error "sha256sum failed" encrypted-name code))
            (set! digest output)))
        (lambda () (chdir original-cwd)))
      (write-file-atomic sidecar-path digest #:mode #o644))))

(define* (backup-project #:key
                         (log-file #f)
                         pwd
                         dest-dir
                         name
                         (includes '())
                         (sqlite-dbs '())
                         (password-file #f))
  "Archive PWD's INCLUDES (and SQLite snapshots), encrypt and store."
  (run-job
   log-file
   (lambda ()
     (mkdir-p dest-dir)
     (unless (directory? pwd)
       (error "backup: directory does not exist" pwd))
     (let* ((now (current-epoch))
            (archive-name (format #f "~a-~a.tar.gz" name now))
            (work (format #f "/tmp/heks-vps-backup-~a-~a" (getpid) now))
            (work-archive (string-append work "/" archive-name))
            (password (archive-password-file password-file)))
       (mkdir-p work #o700)
       (dynamic-wind
         (lambda () #t)
         (lambda ()
           (for-each
            (lambda (db)
              (let* ((source (string-append pwd "/" db))
                     (snapshot (string-append work "/" db)))
                (unless (file-exists? source)
                  (error "sqlite database does not exist" source))
                (let ((status (run-command
                               (list "sqlite3" source
                                     (string-append ".backup " snapshot)))))
                  (unless (zero? status)
                    (error "sqlite backup failed" db status)))
                (let-values (((code output)
                              (run-capture (list "sqlite3" snapshot
                                                 "PRAGMA quick_check"))))
                  (unless (and (zero? code)
                               (string=? (trim output) "ok"))
                    (error "sqlite quick_check failed" db (trim output))))))
            sqlite-dbs)
           (let* ((tar-argv
                   (append (list "tar" "-czf" work-archive)
                           includes
                           (if (null? sqlite-dbs)
                               '()
                               (append (list "-C" work) sqlite-dbs))))
                  (original-cwd (getcwd)))
             (dynamic-wind
               (lambda () (chdir pwd))
               (lambda ()
                 (let ((status (run-command tar-argv)))
                   (unless (zero? status)
                     (error "tar failed" name status)))
                 (encrypt-and-store! work-archive dest-dir archive-name password))
               (lambda () (chdir original-cwd))))
           (format #t "backup: stored ~a/~a.enc~%" dest-dir archive-name)
           0)
         (lambda ()
           (rm-rf work)))))))

(define* (dump-backup #:key
                      (log-file #f)
                      dest-dir
                      name
                      command-argv
                      suffix
                      (password-file #f))
  "Run COMMAND-ARGV, gzip its output, encrypt and store it."
  (run-job
   log-file
   (lambda ()
     (mkdir-p dest-dir)
     (let* ((now (current-epoch))
            (archive-name (format #f "~a-~a.~a" name now suffix))
            (work (format #f "/tmp/heks-vps-backup-~a-~a" (getpid) now))
            (raw (string-append work "/dump.raw"))
            (compressed (string-append work "/" archive-name))
            (password (archive-password-file password-file)))
       (mkdir-p work #o700)
       (dynamic-wind
         (lambda () #t)
         (lambda ()
           (let* ((port (apply open-pipe* OPEN_READ command-argv))
                  (out (open-output-file raw)))
             (let loop ()
               (let ((chunk (get-string-n port 65536)))
                 (unless (eof-object? chunk)
                   (display chunk out)
                   (loop))))
             (close-port out)
             (let ((status (wait->exit (close-pipe port))))
               (unless (zero? status)
                 (error "backup dump command failed" command-argv status))))
           (let ((size (stat:size (stat raw))))
             (when (zero? size)
               (error "backup dump was empty" name)))
           (let ((saved (dup 1))
                 (out-fd (open-fdes compressed
                                    (logior O_WRONLY O_CREAT O_TRUNC) #o600)))
             (dynamic-wind
               (lambda ()
                 (dup2 out-fd 1)
                 (close-fdes out-fd))
               (lambda ()
                 (let ((status (run-command (list "gzip" "-9" "-c" raw))))
                   (unless (zero? status)
                     (error "gzip failed" name status))))
               (lambda ()
                 (force-output (current-output-port))
                 (dup2 saved 1)
                 (close-fdes saved))))
           (encrypt-and-store! compressed dest-dir archive-name password)
           (format #t "backup: stored ~a/~a.enc~%" dest-dir archive-name)
           0)
         (lambda ()
           (rm-rf work)))))))

(define (delete-archive-file directory name)
  (let ((archive (string-append directory "/" name))
        (sidecar (string-append directory "/" name ".sha256")))
    (catch #t
      (lambda ()
        (when (file-exists? archive)
          (delete-file archive)
          (format #t "removed ~a~%" archive)))
      (lambda (key . args)
        (format (current-error-port) "prune: cannot remove ~a: ~a~%" archive key)))
    (catch #t
      (lambda ()
        (when (file-exists? sidecar) (delete-file sidecar)))
      (lambda args #f))))

(define (regular-file-entries directory)
  "Return (STAT . NAME) pairs for the regular files directly in DIRECTORY."
  (filter-map
   (lambda (name)
     (and (not (member name '("." "..")))
          (let ((st (catch #t
                      (lambda () (lstat (string-append directory "/" name)))
                      (lambda args #f))))
            (and st (eq? (stat:type st) 'regular) (cons st name)))))
   (scandir directory)))

(define* (prune-backups #:key
                        (log-file #f)
                        pwd
                        keep-amount
                        (keep-days #f)
                        (pattern "*.enc"))
  (run-job
   log-file
   (lambda ()
     (unless (directory? pwd)
       (error "prune: directory does not exist" pwd))
     (let* ((now (current-epoch))
            (entries (regular-file-entries pwd))
            (archives
             (sort (filter-map
                    (lambda (entry)
                      (let ((name (cdr entry)))
                        (and (wildcard-match? pattern name)
                             (cons (stat:mtime (car entry)) name))))
                    entries)
                   (lambda (a b) (> (car a) (car b)))))
            (drop (list-tail archives (min keep-amount (length archives)))))
       (for-each (lambda (entry) (delete-archive-file pwd (cdr entry)))
                 drop)
       (when keep-days
         (for-each
          (lambda (entry)
            (when (> (- now (car entry)) (* keep-days 86400))
              (delete-archive-file pwd (cdr entry))))
          archives))
       (for-each
        (lambda (entry)
          (let ((name (cdr entry))
                (st (car entry)))
            (when (and (or (wildcard-match? "*.tar.gz" name)
                           (wildcard-match? "*.sql.gz" name)
                           (wildcard-match? "*.part" name))
                       (> (- now (stat:mtime st)) 86400))
              (catch #t
                (lambda ()
                  (delete-file (string-append pwd "/" name))
                  (format #t "removed ~a/~a~%" pwd name))
                (lambda args #f)))))
        entries)
       (let ((remaining
              (length (filter (lambda (entry)
                                (wildcard-match? pattern (cdr entry)))
                              (regular-file-entries pwd)))))
         (format #t "~a: ~a archive(s) kept~%" pwd remaining))
       0))))

(define* (backup-upload #:key
                        (log-file #f)
                        backup-root
                        storage-ssh-alias
                        storage-remote-root
                        marker-directory)
  (run-job
   log-file
   (lambda ()
     (mkdir-p marker-directory)
     (let ((status
            (run-command
             (list "rsync" "-av" "--delete" "--timeout=600"
                   "--partial-dir=.rsync-partial"
                   "--exclude" "/archive"
                   "--exclude" ".rsync-partial"
                   "-e"
                   "ssh -o BatchMode=yes -o ConnectTimeout=30 -o ServerAliveInterval=30 -o ServerAliveCountMax=4"
                   (string-append (string-trim-right backup-root #\/) "/")
                   (format #f "~a:~a" storage-ssh-alias storage-remote-root)))))
       (unless (zero? status)
         (error "rsync upload failed" status))
       (write-file-atomic (string-append marker-directory "/last-upload")
                          (format #f "~a\n" (current-epoch))
                          #:mode #o644)
       (format #t "backup-upload: mirrored ~a to ~a:~a~%"
               backup-root storage-ssh-alias storage-remote-root)
       0))))

(define* (restart-services #:key (log-file #f) (services '()))
  (run-job
   log-file
   (lambda ()
     (for-each
      (lambda (service)
        (let ((status (run-command (list "sv" "restart" service))))
          (format #t "restart ~a: exit ~a~%" service status)))
      services)
     0)))

(define* (restart-app-daemons #:key
                              (log-file "/var/log/heks-vps/restart-app-daemons.log")
                              (daemons '("byggsteg-daemon" "lucidplan-daemon"
                                         "ggg-daemon" "wikimusic-daemon"
                                         "pingwing-daemon" "torikomi-daemon"
                                         "symbanta-api-daemon")))
  (restart-services #:log-file log-file #:services daemons))

(define* (auto-upgrade #:key
                       (log-file "/var/log/heks-vps/auto-upgrade.log")
                       checkout-directory
                       (marker-file "/var/lib/heks-vps/last-upgrade"))
  (run-job
   log-file
   (lambda ()
     (unless (directory? checkout-directory)
       (error "auto-upgrade: checkout directory does not exist" checkout-directory))
     (let ((original (getcwd)))
       (dynamic-wind
         (lambda () (chdir checkout-directory))
         (lambda ()
           (let ((status (run-command (list "git" "pull" "--ff-only"))))
             (unless (zero? status)
               (format (current-error-port)
                       "auto-upgrade: git pull failed, continuing with the installed tree~%"))))
         (lambda () (chdir original))))
     (let ((status (run-command (list "xbps-install" "-Suy"))))
       (unless (zero? status)
         (error "auto-upgrade: xbps-install -Suy failed" status)))
     (let ((launcher (string-append (string-trim-right checkout-directory #\/)
                                    "/bin/heks-vps")))
       (setenv "HEKS_VPS_ROOT" checkout-directory)
       (let ((status (run-command (list launcher "apply"))))
         (unless (zero? status)
           (error "auto-upgrade: heks-vps apply failed" status))))
     (write-file-atomic marker-file
                        (format #f "~a\n" (current-epoch))
                        #:mode #o644)
     (format #t "auto-upgrade: upgraded and wrote ~a; rebooting~%" marker-file)
     (run-command (list "reboot"))
     0)))

;;; ====== Certbot ======

(define* (certbot-initial #:key
                          (log-file #f)
                          web-root
                          email
                          certs
                          (hook "/etc/letsencrypt/renewal-hooks/deploy/nginx-reload.scm")
                          (reload-script "/etc/heks-vps/nginx-reload.scm"))
  (run-job
   log-file
   (lambda ()
     (mkdir-p "/etc/letsencrypt/renewal-hooks/deploy")
     (when (file-exists? reload-script)
       (copy-file-mode reload-script hook #o755))
     (let ((version-status (run-command (list "certbot" "--version"))))
       (if (not (zero? version-status))
           (begin
             (format (current-error-port) "certbot is not installed~%")
             1)
           (let loop ((remaining certs) (status 0))
             (if (null? remaining)
                 status
                 (let* ((cert (car remaining))
                        (cert-name (car cert))
                        (domains (cdr cert))
                        (argv (append
                               (list "certbot" "certonly" "--webroot"
                                     "-w" web-root
                                     "--cert-name" cert-name
                                     "--non-interactive" "--agree-tos"
                                     "--keep-until-expiring"
                                     "--email" email)
                               (append-map (lambda (domain)
                                             (list "-d" domain))
                                           domains)
                               (list "--deploy-hook" hook))))
                   (format #t "certbot: requesting ~a~%" cert-name)
                   (let ((run-status (run-command argv)))
                     (if (zero? run-status)
                         (loop (cdr remaining) status)
                         (begin
                           (format (current-error-port)
                                   "certbot: request failed for ~a (exit ~a)~%"
                                   cert-name run-status)
                           (loop (cdr remaining) 1))))))))))))

(define* (certbot-renew #:key
                        (log-file "/var/log/heks-vps/certbot.log")
                        web-root
                        (hook "/etc/heks-vps/nginx-reload.scm"))
  (run-command-logged
   log-file
   (list "certbot" "renew" "--quiet" "--webroot" "-w" web-root
         "--deploy-hook" hook)))

;;; ====== Installers and account setup ======

(define* (install-maak #:key
                       (log-file #f)
                       (version "1.6.11")
                       (checksum "df4480b36b12ee2819c062b22e71832c2d2915b18e57e6f80a0397b9629fb9f8")
                       (url #f))
  "Install the pinned maak task runner into /usr/local unless present."
  (run-job
   log-file
   (lambda ()
     (if (or (find-in-path "maak") (file-executable? "/usr/local/bin/maak"))
         (begin
           (format #t "maak is already installed~%")
           0)
         (let* ((url (or url
                         (format #f "https://github.com/jjba23/maak/archive/refs/tags/v~a.tar.gz"
                                 version)))
                (work (format #f "/tmp/heks-vps-maak-~a" (getpid)))
                (tarball (string-append work "/maak.tar.gz"))
                (source (format #f "~a/maak-~a" work version)))
           (mkdir-p work #o700)
           (dynamic-wind
             (lambda () #t)
             (lambda ()
               (let ((status (run-command (list "curl" "-fsSL" url "-o" tarball))))
                 (unless (zero? status)
                   (error "maak download failed" status)))
               (let ((actual (sha256-of-file tarball)))
                 (unless (equal? actual (string-downcase checksum))
                   (error "maak checksum mismatch" actual checksum)))
               (let ((status (run-command (list "tar" "-xzf" tarball "-C" work))))
                 (unless (zero? status)
                   (error "maak archive extraction failed" status)))
               (mkdir-p "/usr/local/bin")
               (mkdir-p "/usr/local/share/guile/site/3.0")
               (mkdir-p "/usr/local/share/resources")
               (copy-file-mode (string-append source "/scripts/maak")
                               "/usr/local/bin/maak" #o755)
               (rm-rf "/usr/local/share/guile/site/3.0/maak")
               (copy-tree (string-append source "/src/maak")
                          "/usr/local/share/guile/site/3.0/maak")
               (copy-file-mode (string-append source "/resources/help.txt")
                               "/usr/local/share/resources/help.txt" #o644)
               (format #t "maak installed~%")
               0)
             (lambda () (rm-rf work))))))))

(define* (install-monitoring-binaries #:key (log-file #f) specs)
  "Install the pinned monitoring release archives in SPECS.  Each spec
with a checksum is a (name . alist) pair in a list."
  (define (spec-field spec key)
    (let ((pair (assoc key (cdr spec))))
      (and pair (cdr pair))))
  (define (installed-path name)
    (case name
      ((prometheus) "/usr/local/bin/prometheus")
      ((loki) "/usr/local/bin/loki")
      ((grafana) "/usr/local/lib/heks-vps/grafana/bin/grafana")
      ((alloy) "/usr/local/bin/alloy")
      ((tempo) "/usr/local/bin/tempo")
      (else #f)))
  (run-job
   log-file
   (lambda ()
     (mkdir-p "/usr/local/bin")
     (mkdir-p "/usr/local/lib/heks-vps")
     (let ((work (format #f "/tmp/heks-vps-monitoring-~a" (getpid))))
       (mkdir-p work #o700)
       (dynamic-wind
         (lambda () #t)
         (lambda ()
           (for-each
            (lambda (entry)
              (let* ((spec (car entry))
                     (checksum (cdr entry))
                     (name (car spec))
                     (installed (installed-path name))
                     (url (spec-field spec 'url))
                     (archive (spec-field spec 'archive))
                     (prefix (or (spec-field spec 'prefix) ""))
                     (binary (spec-field spec 'binary))
                     (install-as (or (spec-field spec 'install-as) (symbol->string name)))
                     (binaries (spec-field spec 'binaries))
                     (archive-path (string-append
                                    work "/"
                                    (format #f "~a.~a" (symbol->string name)
                                            (if (equal? archive "zip") "zip" "tar.gz"))))
                     (extract-dir (string-append work "/" (symbol->string name))))
                (unless (and installed (file-executable? installed))
                  (format #t "monitoring: downloading ~a~%" name)
                  (let ((status (run-command (list "curl" "-fsSL" url "-o" archive-path))))
                    (unless (zero? status)
                      (error "monitoring download failed" name status)))
                  (let ((actual (sha256-of-file archive-path)))
                    (unless (equal? actual (string-downcase checksum))
                      (error "monitoring checksum mismatch" name actual checksum)))
                  (mkdir-p extract-dir #o755)
                  (let ((status
                         (if (equal? archive "zip")
                             (run-command (list "unzip" "-oq" archive-path "-d" extract-dir))
                             (run-command (list "tar" "-xzf" archive-path "-C" extract-dir)))))
                    (unless (zero? status)
                      (error "monitoring archive extraction failed" name status)))
                  (case name
                    ((prometheus)
                     (for-each
                      (lambda (program)
                        (let ((source (string-append extract-dir "/" prefix "/" program)))
                          (copy-file-mode source
                                          (string-append "/usr/local/bin/" program)
                                          #o755)))
                      binaries))
                    ((loki alloy)
                     (copy-file-mode (string-append extract-dir "/" binary)
                                     (string-append "/usr/local/bin/" install-as)
                                     #o755))
                    ((tempo)
                     (for-each
                      (lambda (program)
                        (copy-file-mode
                         (string-append extract-dir "/" prefix "/" program)
                         (string-append "/usr/local/bin/" program)
                         #o755))
                      binaries))
                    ((grafana)
                     (let ((source (string-append extract-dir "/" prefix))
                           (destination "/usr/local/lib/heks-vps/grafana"))
                       (rm-rf destination)
                       (copy-tree source destination)
                       (run-command (list "chmod" "-R" "u+rwX,go+rX" destination))))
                    (else #f)))
                (format #t "monitoring: ~a is installed~%" name)))
            specs)
           (format #t "monitoring binaries are installed~%")
           0)
         (lambda () (rm-rf work)))))))

(define (group-exists? name)
  (catch #t (lambda () (getgrnam name) #t) (lambda args #f)))

(define (user-exists? name)
  (catch #t (lambda () (getpwnam name) #t) (lambda args #f)))

(define (ensure-group name)
  (unless (group-exists? name)
    (let ((status (run-command (list "groupadd" "-r" name))))
      (when (or (not (zero? status)) (not (group-exists? name)))
        (let ((fallback (run-command (list "groupadd" name))))
          (unless (zero? fallback)
            (error "cannot create group" name fallback)))))))

(define (ensure-system-user name group home)
  (unless (user-exists? name)
    (let ((status (run-command
                   (list "useradd" "-r" "-g" group "-d" home "-M"
                         "-s" "/sbin/nologin" name))))
      (unless (zero? status)
        (error "cannot create system account" name status))))
  (ensure-group group))

(define (ensure-login-user name shell home)
  (unless (user-exists? name)
    (let ((status (run-command
                   (list "useradd" "-m" "-g" "users" "-d" home
                         "-s" shell name))))
      (unless (zero? status)
        (error "cannot create login account" name status))))
  (mkdir-p home)
  (let* ((pw (getpwnam name))
         (users-group (catch #t (lambda () (getgrnam "users")) (lambda args #f)))
         (gid (if users-group (group:gid users-group) (passwd:gid pw))))
    (chown-recursive home name (if users-group "users" "root"))
    (catch #t (lambda () (chown home (passwd:uid pw) gid)) (lambda args #f))))

(define* (create-accounts #:key
                          (log-file #f)
                          admin-user
                          runner-user
                          backup-user)
  "Create service groups and accounts, login accounts and directory
ownership for a fresh Void host."
  (run-job
   log-file
   (lambda ()
     (for-each ensure-group
               '("users" "cgroup" "postgres" "mpd" "icecast" "prometheus"
                 "loki" "grafana" "alloy" "tempo" "_node_exporter"))
     (for-each (lambda (entry)
                 (ensure-system-user (car entry) (cadr entry) (caddr entry)))
               '(("postgres" "postgres" "/var/lib/postgresql")
                 ("mpd" "mpd" "/var/lib/mpd")
                 ("icecast" "icecast" "/var/lib/icecast")
                 ("prometheus" "prometheus" "/var/lib/prometheus")
                 ("loki" "loki" "/var/lib/loki")
                 ("grafana" "grafana" "/var/lib/grafana")
                 ("alloy" "alloy" "/var/lib/alloy")
                 ("tempo" "tempo" "/var/lib/tempo")
                 ("_node_exporter" "_node_exporter" "/var/lib/node_exporter")))
     (ensure-login-user admin-user "/bin/bash" (string-append "/home/" admin-user))
     (ensure-login-user runner-user "/sbin/nologin" (string-append "/home/" runner-user))
     (ensure-login-user backup-user "/sbin/nologin" (string-append "/home/" backup-user))
     (for-each (lambda (name)
                 (catch #t
                   (lambda ()
                     (run-command (list "usermod" "-a" "-G" "cgroup" name)))
                   (lambda args #f)))
               (list admin-user runner-user))
     (for-each (lambda (directory) (mkdir-p directory))
               '("/run/postgresql" "/run/mpd" "/run/nginx"))
     (chown-recursive "/run/postgresql" "postgres" "postgres")
     (chown-recursive "/run/mpd" "mpd" "mpd")
     (chown-recursive "/var/lib/prometheus" "prometheus" "prometheus")
     (chown-recursive "/var/lib/loki" "loki" "loki")
     (chown-recursive "/var/lib/grafana" "grafana" "grafana")
     (chown-recursive "/var/log/grafana" "grafana" "grafana")
     (chown-recursive "/var/lib/alloy" "alloy" "alloy")
     (chown-recursive "/var/lib/tempo" "tempo" "tempo")
     (chown-recursive "/var/lib/postgresql" "postgres" "postgres")
     (chown-recursive "/var/lib/mpd" "mpd" "mpd")
     (chown-recursive "/var/log/icecast" "icecast" "icecast")
     (chown-recursive "/var/log/heks-vps" "root" "alloy")
     (when (directory? "/var/log/heks-vps")
       (catch #t (lambda () (chmod "/var/log/heks-vps" #o2755)) (lambda args #f)))
     (when (file-exists? "/root/.backup-password")
       (catch #t (lambda () (chmod "/root/.backup-password" #o600)) (lambda args #f)))
     (for-each
      (lambda (name)
        (let ((ssh-dir (string-append "/home/" name "/.ssh")))
          (mkdir-p ssh-dir #o700)
          (chown-recursive ssh-dir name "users")
          (catch #t (lambda () (chmod ssh-dir #o700)) (lambda args #f))))
      (list backup-user runner-user))
     (for-each
      (lambda (config)
        (let ((path (car config))
              (user (cadr config))
              (group (caddr config))
              (mode (cadddr config)))
          (when (file-exists? path)
            (catch #t
              (lambda ()
                (let ((account (getpwnam user))
                      (group-entry (getgrnam group)))
                  (when (and account group-entry)
                    (chown path (passwd:uid account) (group:gid group-entry))
                    (chmod path mode))))
              (lambda args #f)))))
      '(("/etc/mpd.conf" "mpd" "mpd" #o640)
        ("/etc/icecast.xml" "icecast" "icecast" #o640)
        ("/etc/grafana/grafana.ini" "grafana" "grafana" #o640)
        ("/etc/postgresql/heks-vps.conf" "postgres" "postgres" #o640)
        ("/etc/postgresql/pg_hba.conf" "postgres" "postgres" #o640)))
     (let ((backup-account (getpwnam backup-user))
           (users-entry (getgrnam "users")))
       (for-each
        (lambda (name)
          (let ((path (string-append "/var/log/heks-vps/" name)))
            (when (file-exists? path)
              (catch #t
                (lambda ()
                  (chown path (passwd:uid backup-account)
                         (if users-entry (group:gid users-entry)
                             (passwd:gid backup-account)))
                  (chmod path #o664))
                (lambda args #f)))))
        '("backup-upload.log" "gfs-backup.log")))
     (format #t "create-accounts: accounts and directory ownership are in place~%")
     0)))

(define* (enable-sshd-include #:key
                              (log-file #f)
                              (config "/etc/ssh/sshd_config")
                              (dropin-dir "/etc/ssh/sshd_config.d"))
  (run-job
   log-file
   (lambda ()
     (mkdir-p dropin-dir)
     (when (file-exists? config)
       (let* ((lines (read-lines-safe config))
              (rx (make-regexp
                   "^[ \t]*Include[ \t]+/etc/ssh/sshd_config\\.d/\\*\\.conf"))
              (present? (any (lambda (line) (regexp-exec rx line)) lines)))
         (unless present?
           (let* ((content (string-join (cons "Include /etc/ssh/sshd_config.d/*.conf"
                                              lines)
                                        "\n"))
                  (content (string-append content "\n"))
                  (temporary (string-append config ".heks-new")))
             (call-with-output-file temporary
               (lambda (port) (display content port)))
             (chmod temporary #o600)
             (rename-file temporary config)))))
     (format #t "enable-sshd-include: sshd includes ~a/*.conf~%" dropin-dir)
     0)))

;;; ====== Radio health and scan ======

(define (json-value object key)
  (and (list? object)
       (let ((pair (assoc key object)))
         (and pair (cdr pair)))))

(define (json-single-or-list value)
  "Return the objects of VALUE whether it is one JSON object or a list
of objects.  parse-json represents both objects and arrays as lists;
an object's first element is a pair whose car is a string."
  (cond ((not (list? value)) '())
        ((null? value) '())
        ((and (pair? (car value)) (string? (caar value))) (list value))
        (else (filter (lambda (item) (and (list? item) (pair? item)))
                      value))))

(define (extract-mount listenurl)
  "Return the mount name from an Icecast listenurl, or #f."
  (if (not (string? listenurl))
      #f
      (let* ((without-query (car (string-split listenurl #\?)))
             (trimmed (string-trim-right without-query #\/))
             (parts (string-split trimmed #\/)))
        (and (pair? parts)
             (not (string-null? (car (reverse parts))))
             (car (reverse parts))))))

(define (icecast-sources status-json)
  "Return an alist of (mount . source-alist) from Icecast status JSON."
  (let* ((data (catch #t (lambda () (parse-json status-json)) (lambda args '())))
         (stats (json-value data "icestats"))
         (raw (json-value stats "source"))
         (sources (json-single-or-list raw)))
    (filter-map
     (lambda (source)
       (let* ((url (json-value source "listenurl"))
              (mount (extract-mount url)))
         (and mount (cons mount source))))
     sources)))

(define (number->string-value value)
  (cond ((number? value) (number->string value))
        ((string? value) value)
        (else "0")))

(define (json-integer value)
  (cond ((number? value) (inexact->exact (truncate value)))
        ((string? value) (or (string->number (trim value)) 0))
        (else 0)))

(define (port-open? host port)
  "Return #t when a TCP connection to HOST:PORT succeeds."
  (catch #t
    (lambda ()
      (let ((sock (socket PF_INET SOCK_STREAM 0)))
        (dynamic-wind
          (lambda () #t)
          (lambda ()
            (connect sock (make-socket-address AF_INET host port))
            #t)
          (lambda () (catch #t (lambda () (close sock)) (lambda args #f))))))
    (lambda args #f)))

(define (mpc-command mpd-password host port . args)
  (setenv "MPD_HOST" (format #f "~a@~a" mpd-password host))
  (let-values (((code output)
                (run-capture (append (list "mpc" "-p" (number->string port))
                                     args))))
    (values code output)))

(define (first-output-line output)
  (let ((lines (string-split output #\newline)))
    (and (pair? lines) (string-trim-both (car lines)))))

(define (mpd-songs-count mpd-password host port)
  (let-values (((code output) (mpc-command mpd-password host port "stats")))
    (if (not (zero? code))
        #f
        (let ((line (find (lambda (entry)
                            (string-prefix? "Songs:" (trim entry)))
                          (string-split output #\newline))))
          (if line
              (let* ((colon (string-index line #\:))
                     (value (and colon (string->number
                                        (trim (substring line (+ colon 1)))))))
                value)
              #f)))))

(define (write-facts path sources listeners)
  (catch #t
    (lambda ()
      (write-file-atomic path
                         (format #f "sources=~a\nlisteners=~a\n"
                                 sources listeners)
                         #:mode #o644))
    (lambda args #f)))

(define (parse-int-file path default)
  (let ((line (read-first-line path)))
    (or (and line (string->number (trim line))) default)))

(define* (radio-health #:key
                       (log-file "/var/log/heks-vps/radio-health.log")
                       (icecast-url "http://127.0.0.1:6690")
                       (mpd-host "127.0.0.1")
                       (mpd-port 6600)
                       (mount-point "/mnt/wolkenschlosslagerung")
                       (secrets-directory "/etc/secrets")
                       (streams '("radio.opus" "radio-low.opus" "radio.mp3"))
                       (state-directory "/var/lib/heks-vps/radio")
                       (metrics-directory "/var/lib/prometheus/node-exporter")
                       (restart-after 3)
                       (reload-command (list "sv" "restart")))
  "Check the radio stack, publish Prometheus textfile metrics, resume an
empty queue and restart Icecast/MPD after consecutive failures."
  (run-job
   log-file
   (lambda ()
     (let* ((expected streams)
            (state-failures (string-append state-directory "/failures"))
            (facts-file (string-append state-directory "/facts"))
            (metrics-file (string-append metrics-directory "/heks_vps_radio.prom"))
            (library-mounted (if (zero? (run-command (list "mountpoint" "-q" mount-point))) 1 0))
            (mpd-up (if (port-open? mpd-host mpd-port) 1 0))
            (icecast-json (let-values (((code output)
                                       (run-capture (list "curl" "-fsS" "--max-time" "5"
                                                          (string-append icecast-url "/status-json.xsl")))))
                            (if (zero? code) output "")))
            (icecast-up (if (> (string-length (string-trim-both icecast-json)) 0) 1 0))
            (found (if (= icecast-up 1) (icecast-sources icecast-json) '()))
            (sources-total 0)
            (listeners-total 0))
       (mkdir-p state-directory)
       (mkdir-p metrics-directory)
       (let ((metric-port (open-output-string)))
         (format metric-port "# HELP heks_vps_radio_source_connected Whether a source is connected to the mount.~%")
         (format metric-port "# TYPE heks_vps_radio_source_connected gauge~%")
         (format metric-port "# HELP heks_vps_radio_listeners Listeners currently connected to the mount.~%")
         (format metric-port "# TYPE heks_vps_radio_listeners gauge~%")
         (format metric-port "# HELP heks_vps_radio_listener_peak Highest listener count since the source connected.~%")
         (format metric-port "# TYPE heks_vps_radio_listener_peak gauge~%")
         (format metric-port "# HELP heks_vps_radio_bitrate_kbps Bitrate of the mount, in kbit/s.~%")
         (format metric-port "# TYPE heks_vps_radio_bitrate_kbps gauge~%")
         (for-each
          (lambda (mount)
            (let* ((source (assoc mount found))
                   (connected (if source 1 0))
                   (listeners (if source (json-integer (json-value (cdr source) "listeners")) 0))
                   (peak (if source (json-integer (json-value (cdr source) "listener_peak")) 0))
                   (bitrate (if source
                                (number->string-value
                                 (or (json-value (cdr source) "ice-bitrate")
                                     (json-value (cdr source) "bitrate")
                                     0))
                                "0")))
              (when source
                (set! sources-total (+ sources-total 1))
                (set! listeners-total (+ listeners-total listeners)))
              (format metric-port "heks_vps_radio_source_connected{mount=\"~a\"} ~a~%" mount connected)
              (format metric-port "heks_vps_radio_listeners{mount=\"~a\"} ~a~%" mount listeners)
              (format metric-port "heks_vps_radio_listener_peak{mount=\"~a\"} ~a~%" mount peak)
              (format metric-port "heks_vps_radio_bitrate_kbps{mount=\"~a\"} ~a~%" mount bitrate)))
          expected)
         (write-facts facts-file sources-total listeners-total)
         (let* ((mpd-password (read-first-line (string-append secrets-directory "/mpd-admin")))
                (mpc-available (and (find-in-path "mpc") #t))
                (mpd-state (if (and mpd-password mpc-available)
                               (let-values (((code output)
                                             (mpc-command mpd-password mpd-host mpd-port
                                                          "status" "%state%")))
                                 (if (zero? code) (first-output-line output) ""))
                               ""))
                (mpd-songs (if (and mpd-password mpc-available)
                               (mpd-songs-count mpd-password mpd-host mpd-port)
                               #f))
                (mpd-playing (cond ((string=? mpd-state "playing") 1)
                                   ((member mpd-state '("paused" "stopped")) 0)
                                   (else #f)))
                (was-playing (if (equal? mpd-state "playing") 1 0))
                (resume-attempted 0))
           (format metric-port "# HELP heks_vps_radio_up Whether Icecast answered on its status endpoint.~%")
           (format metric-port "# TYPE heks_vps_radio_up gauge~%")
           (format metric-port "heks_vps_radio_up ~a~%" icecast-up)
           (format metric-port "# HELP heks_vps_mpd_up Whether MPD accepts connections.~%")
           (format metric-port "# TYPE heks_vps_mpd_up gauge~%")
           (format metric-port "heks_vps_mpd_up ~a~%" mpd-up)
           (format metric-port "# HELP heks_vps_radio_library_mounted Whether the music library is mounted.~%")
           (format metric-port "# TYPE heks_vps_radio_library_mounted gauge~%")
           (format metric-port "heks_vps_radio_library_mounted ~a~%" library-mounted)
           (format metric-port "# HELP heks_vps_radio_listeners_total Listeners across the expected mounts.~%")
           (format metric-port "# TYPE heks_vps_radio_listeners_total gauge~%")
           (format metric-port "heks_vps_radio_listeners_total ~a~%" listeners-total)
           (when mpd-playing
             (format metric-port "# HELP heks_vps_mpd_playing Whether MPD is playing (absent when it cannot be asked).~%")
             (format metric-port "# TYPE heks_vps_mpd_playing gauge~%")
             (format metric-port "heks_vps_mpd_playing ~a~%" mpd-playing))
           (when mpd-songs
             (format metric-port "# HELP heks_vps_mpd_songs Songs in the MPD database (absent when MPD cannot be asked).~%")
             (format metric-port "# TYPE heks_vps_mpd_songs gauge~%")
             (format metric-port "heks_vps_mpd_songs ~a~%" mpd-songs))
           (format metric-port "# HELP heks_vps_radio_check_timestamp_seconds When the radio check last ran.~%")
           (format metric-port "# TYPE heks_vps_radio_check_timestamp_seconds gauge~%")
           (format metric-port "heks_vps_radio_check_timestamp_seconds ~a~%" (current-epoch))
           (when (and (= library-mounted 1) mpd-songs (= mpd-songs 0) mpd-password mpc-available)
             (format (current-error-port)
                     "radio check: MPD database is empty, running an update~%")
             (mpc-command mpd-password mpd-host mpd-port "update" "--wait"))
           (when (and (= library-mounted 1) (= mpd-up 1) mpd-password mpc-available)
             (when (member mpd-state '("paused" "stopped"))
               (let-values (((code output)
                             (mpc-command mpd-password mpd-host mpd-port
                                          "status" "%length%")))
                 (let ((queued (and (zero? code) (first-output-line output))))
                   (if (and (equal? queued "0")
                            mpd-songs
                            (> mpd-songs 0))
                       (begin
                         (format (current-error-port)
                                 "radio check: the queue is empty, queuing the library~%")
                         (mpc-command mpd-password mpd-host mpd-port "add" "/")
                         (mpc-command mpd-password mpd-host mpd-port "repeat" "on")
                         (format (current-error-port)
                                 "radio check: starting playback~%")
                         (mpc-command mpd-password mpd-host mpd-port "play" "1")
                         (set! resume-attempted 1))
                       (format (current-error-port)
                               "radio check: MPD is ~a, leaving the player alone~%"
                               mpd-state))))))
           (when (= resume-attempted 1)
             (sleep 1)
             (set! mpd-state
                   (let-values (((code output)
                                 (mpc-command mpd-password mpd-host mpd-port
                                              "status" "%state%")))
                     (if (zero? code) (first-output-line output) ""))))
           (let* ((failures (parse-int-file state-failures 0))
                  (expected-total (length expected))
                  (broken? (or
                            (= icecast-up 0)
                            (= mpd-up 0)
                            (and (= was-playing 1) (= library-mounted 1)
                                 (< sources-total expected-total))
                            (and (= resume-attempted 1)
                                 (not (string=? mpd-state "playing")))))
                  (failures (if broken? (+ failures 1) 0)))
             (if broken?
                 (format (current-error-port)
                         "radio check: bad (icecast=~a mpd=~a mounted=~a sources=~a/~a) consecutive=~a~%"
                         icecast-up mpd-up library-mounted
                         sources-total expected-total failures)
                 (format (current-error-port) "radio check: ok~%"))
             (write-file-atomic state-failures
                                (format #f "~a\n" failures)
                                #:mode #o644)
             (when (>= failures restart-after)
               (format (current-error-port)
                       "radio check: restarting icecast after ~a bad checks~%"
                       failures)
               (catch #t
                 (lambda () (run-command (append reload-command '("icecast"))))
                 (lambda args #f))
               (sleep 3)
               (if (or (= mpd-up 0) (= was-playing 1))
                   (begin
                     (format (current-error-port) "radio check: restarting mpd~%")
                     (catch #t
                       (lambda () (run-command (append reload-command '("mpd"))))
                       (lambda args #f)))
                   (format (current-error-port)
                           "radio check: not restarting mpd, the player is ~a~%"
                           (if (string-null? mpd-state) "unknown" mpd-state)))
               (write-file-atomic state-failures "0\n" #:mode #o644)))
           (write-file-atomic metrics-file (get-output-string metric-port) #:mode #o644)
           0))))))

(define* (radio-scan #:key
                     (log-file "/var/log/heks-vps/mpd-scan.log")
                     (mpd-host "127.0.0.1")
                     (mpd-port 6600)
                     (mount-point "/mnt/wolkenschlosslagerung")
                     (secrets-directory "/etc/secrets"))
  (run-job
   log-file
   (lambda ()
     (if (not (zero? (run-command (list "mountpoint" "-q" mount-point))))
         (begin
           (format (current-error-port)
                   "mpd-scan: ~a is not mounted, skipping the scan~%" mount-point)
           0)
         (let* ((password-file (string-append secrets-directory "/mpd-admin"))
                (password (read-first-line password-file)))
           (if (not password)
               (begin
                 (format (current-error-port)
                         "mpd-scan: cannot read ~a~%" password-file)
                 1)
               (begin
                 (setenv "MPD_HOST" (format #f "~a@~a" password mpd-host))
                 (mpc-command password mpd-host mpd-port "update" "--wait")
                 (let-values (((code output)
                               (mpc-command password mpd-host mpd-port "stats")))
                   (for-each (lambda (line)
                               (when (> (string-length line) 0)
                                 (format #t "mpd-scan: ~a~%" line)))
                             (string-split output #\newline))
                   0))))))))

;;; runtime.scm ends here
