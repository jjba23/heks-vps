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
;; This module depends only on Guile's standard library, `(heks-vps core)'
;; (shared file, host and service helpers) and `(heks-vps cve)' (for its
;; small JSON reader used by the radio health check), so installing those
;; three files is enough for the runtime.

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
  #:use-module (heks-vps core)
  #:re-export (read-first-line
               read-lines-safe
               read-file-safe
               write-file-atomic
               mkdir-p
               rm-rf
               copy-file-mode
               chown-recursive
               file-executable?
               find-in-path)
  #:export (wait->exit
            run-capture
            capture-lines
            run-with-stdin-file
            run-with-input-text
            run-command
            run-command-logged
            run-job
            redirect-to-log!
            copy-tree
            sha256-of-file
            configure-host
            git-clone-argv
            clone-applications
            run-nginx-service
            run-icecast-service
            run-mpd-service
            run-postgresql-service
            run-network-service
            run-node-exporter-service
            run-app-daemon
            run-app-daemon-container
            build-app-images
            run-supervised-service
            prepare-owned-directories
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
            upgrade-checkout
            auto-upgrade
            certbot-request-argv
            certbot-initial
            certbot-renew
            certificate-ready?
            certificates-ready?
            certificate-state
            activate-nginx-config
            install-collection-tools
            install-guix
            install-monitoring-binaries
            create-accounts
            account-ownership-specs
            apply-account-ownership-spec
            enable-sshd-include
            radio-health
            radio-scan))

(define copy-tree copy-tree-recursive)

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

(define (run-with-input-text text argv)
  "Run ARGV with TEXT on its standard input.  Return the exit code.

The text travels through a pipe and never touches a file, so nothing
about the filesystem - a /tmp that is not yet mounted, mounted over, or
full - can leave the child reading an empty script.  A program that
reads its script from stdin and exits early closes the pipe first; that
EPIPE is not an error to report, the exit status is the answer."
  (let ((port (catch #t
                (lambda () (apply open-pipe* OPEN_WRITE argv))
                (lambda args #f))))
    (if (not port)
        127
        (begin
          (catch #t
            (lambda ()
              (display text port)
              (force-output port))
            (lambda args #f))
          (wait->exit (catch #t (lambda () (close-pipe port))
                        (lambda args 1)))))))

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
                         (hostname-file hostname-path)
                         (hosts-file hosts-path)
                         (localtime-file localtime-path)
                         (locale-conf-file locale-conf-path)
                         (libc-locales-file libc-locales-path))
  "Apply hostname, timezone, locale and hosts entries on the running host."
  (run-job
   log-file
   (lambda ()
     (write-file-atomic hostname-file (hostname-file-text hostname) #:mode #o644)
     (write-file-atomic hosts-file (hosts-file-text hostname) #:mode #o644)
     (let ((target (localtime-target-path timezone)))
       (unless (file-exists? target)
         (error "unknown timezone" timezone))
       (let ((st (catch #t (lambda () (lstat localtime-file)) (lambda args #f))))
         (when st
           (catch #t (lambda () (delete-file localtime-file)) (lambda args #f))))
       (symlink target localtime-file))
     (write-file-atomic locale-conf-file (locale-file-text locale) #:mode #o644)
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

(define* (git-clone-argv url destination #:key (depth #f))
  "Return the argv that clones URL into DESTINATION.

The two `-c' settings are the stall guard.  A clone whose remote stops
answering mid-transfer is a clone that never returns, and an unattended
install has nobody to notice: one run sat on a repository for half an hour
with the disk untouched.  After a minute below a kilobyte a second git gives
up, the job logs the failure and the next repository is tried, because a
checkout that did not arrive is a non-fatal step and a checkout that blocks
is the whole install.

DEPTH is a `--depth' for a shallow clone: an offline medium carries each
application checkout as one, so it needs the files and the commit, not the
history."
  (append (list "git"
                "-c" "http.lowSpeedLimit=1000"
                "-c" "http.lowSpeedTime=60"
                "clone")
          (if depth (list "--depth" (number->string depth)) '())
          (list url destination)))

(define* (clone-applications #:key
                             (clone-root "/etc/byggsteg/job-clone")
                             (repositories '())
                             (owner #f)
                             (owner-group "users")
                             (chown-project chown-recursive)
                             (log-file #f)
                             (cache-directory offline-cache-directory))
  "Clone each (NAME . URL) into CLONE-ROOT/NAME/trunk when missing.
When OWNER is set, give each project directory to OWNER:OWNER-GROUP.

An offline medium carries a tarball of each checkout at
<cache-directory>/apps/<name>.tar.gz - a shallow clone with its `.git', made
when the medium was built - and that is unpacked instead of a clone: the same
directory, with the same origin, that a clone would have left."
  (run-job
   log-file
   (lambda ()
     (umask #o002)
     (mkdir-p clone-root #o2775)
     (let ((give-project
            (lambda (project-directory)
              (when (and owner (directory? project-directory))
                (chown-project project-directory owner owner-group)))))
       (let loop ((rest repositories) (failures 0))
         (if (null? rest)
             (begin
               (format #t "clone-applications: ~a failure(s)~%" failures)
               (if (zero? failures) 0 1))
             (let* ((entry (car rest))
                    (name (car entry))
                    (url (cdr entry))
                    (project-directory (string-append clone-root "/" name))
                    (destination (string-append project-directory "/trunk")))
               (cond
                ((directory? (string-append destination "/.git"))
                 ;; The checkout belongs to the admin user - the handoff below
                 ;; gives it to them - while `apply' and the cron job run as
                 ;; root, and git refuses to touch a repository whose owner is
                 ;; not the caller: without `safe.directory' the refresh was
                 ;; `fatal: detected dubious ownership in repository at ...',
                 ;; swallowed, and a repository whose URL changed stayed on the
                 ;; old one.  The directory is one this tree created and owns
                 ;; the handing over of, so the caller may read it.
                 (let ((status
                        (catch #t
                          (lambda ()
                            (run-command (list "git" "-c" "safe.directory=*"
                                               "-C" destination "remote"
                                               "set-url" "origin" url)))
                          (lambda args 1))))
                   (unless (zero? status)
                     (format (current-error-port)
                             "clone-applications: could not point ~a at ~a (exit ~a)~%"
                             name url status)))
                 (give-project project-directory)
                 (format #t "clone-applications: ~a already exists~%" name)
                 (loop (cdr rest) failures))
                ((file-exists? destination)
                 (format (current-error-port)
                         "clone-applications: ~a exists but is not a git checkout~%"
                         destination)
                 (loop (cdr rest) (+ failures 1)))
                (else
                 (mkdir-p project-directory)
                 (let ((carried (and cache-directory
                                     (string-append cache-directory "/apps/"
                                                    name ".tar.gz"))))
                   (if (and carried (file-exists? carried))
                       (begin
                         (mkdir-p destination)
                         (let ((status (run-command
                                        (list "tar" "-xzf" carried "-C" destination))))
                           (if (zero? status)
                               (begin
                                 (give-project project-directory)
                                 (format #t "clone-applications: ~a unpacked from the carried archive~%"
                                         name)
                                 (loop (cdr rest) failures))
                               (begin
                                 (format (current-error-port)
                                         "clone-applications: could not unpack the carried archive for ~a (exit ~a)~%"
                                         name status)
                                 (loop (cdr rest) (+ failures 1))))))
                       (let ((status (run-command (git-clone-argv url destination))))
                         (if (zero? status)
                             (begin
                               (give-project project-directory)
                               (format #t "clone-applications: cloned ~a~%" name)
                               (loop (cdr rest) failures))
                             (begin
                               (format (current-error-port)
                                       "clone-applications: git clone failed for ~a (exit ~a)~%"
                                       name status)
                               (loop (cdr rest) (+ failures 1))))))))))))))))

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

(define* (prepare-owned-directories directories #:key (owner #f) (group #f))
  "Create DIRECTORIES and give them OWNER:GROUP recursively when set."
  (for-each (lambda (directory)
              (mkdir-p directory)
              (when (and owner group)
                (chown-recursive directory owner group)))
            directories)
  (values))

(define* (run-nginx-service #:key (log-file "/var/log/heks-vps/nginx.log"))
  (mkdir-p "/run/nginx")
  (prepare-owned-directories
   '("/var/lib/nginx/client_body" "/var/lib/nginx/proxy"
     "/var/lib/nginx/fastcgi" "/var/lib/nginx/uwsgi"
     "/var/lib/nginx/scgi")
   #:owner "nginx" #:group "nginx")
  (redirect-to-log! log-file)
  (drop-exec #f (list "/usr/bin/nginx" "-g" "daemon off;")))

(define* (run-icecast-service #:key (log-file "/var/log/heks-vps/icecast.log"))
  (prepare-owned-directories '("/run/icecast")
                             #:owner "icecast" #:group "icecast")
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

(define (data-directory-usable? directory)
  "Return #t when DIRECTORY exists and the postgres account owns it.

PostgreSQL checks the same thing and refuses to start, with a message about
`data directory ... has wrong ownership'; checking here says which directory
and why in the service's own log instead."
  (let ((account (catch #t (lambda () (getpwnam "postgres")) (lambda args #f)))
        (info (catch #t (lambda () (stat directory)) (lambda args #f))))
    (if (and account info)
        (= (stat:uid info) (passwd:uid account))
        #f)))

(define* (run-postgresql-service #:key
                                 (log-file "/var/log/heks-vps/postgresql.log")
                                 (data-directory postgresql-data-directory)
                                 (conf-file postgresql-conf-file)
                                 (required-mount #f)
                                 (mount-wait-seconds 180))
  ;; A data directory on a network mount is only a data directory while the
  ;; mount is there: unmounted, the same path is an empty directory on the
  ;; local disk, `initdb' would make a cluster in it, and the mount would then
  ;; cover that cluster for good.  So the service waits for the mount and
  ;; refuses to start without it - runsv retries, and the log says which mount
  ;; it is waiting for rather than a cluster appearing in the wrong place.
  (when (and required-mount
             (not (wait-for-mount required-mount
                                  #:seconds mount-wait-seconds)))
    (format (current-error-port)
            "postgresql: ~a is not mounted after ~a seconds; not starting (and not creating a cluster on the local disk under ~a)~%"
            required-mount mount-wait-seconds data-directory)
    (exit 1))
  (mkdir-p "/run/postgresql")
  (mkdir-p data-directory)
  (chown-recursive "/run/postgresql" "postgres" "postgres")
  ;; Ownership and mode are set where the filesystem allows it and checked
  ;; either way: on CIFS they are the mount's `uid=' and `file_mode=', chown
  ;; and chmod are refused, and a cluster whose directory is not the postgres
  ;; account's is one PostgreSQL refuses with a sentence of its own.
  (catch #t
    (lambda ()
      (chown-recursive data-directory "postgres" "postgres")
      (chmod data-directory #o700))
    (lambda args #f))
  (unless (data-directory-usable? data-directory)
    (format (current-error-port)
            "postgresql: ~a is not owned by the postgres account, and PostgreSQL refuses a data directory that is not its own.  On a CIFS mount that is the mount's uid= option: mount it with uid=postgres,gid=postgres, or mount the database's subdirectory on its own, or point postgresql-data-directory at a local path.~%"
            data-directory)
    (exit 1))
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
                              (sysctl-conf network-sysctl-conf)
                              (ipv4-rules network-ipv4-rules)
                              (ipv6-rules network-ipv6-rules))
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
                                    (textfile-dir default-metrics-directory))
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

;;; ====== Containerised application daemons ======
;;
;; An application daemon can run in a Podman container instead of as
;; `maak production-server' in its checkout.  What the container replaces is
;; the environment, not the code: the checkout is bind-mounted at the path it
;; has on the host, so a `git pull' is live without an image rebuild, and what
;; the image carries is the dependency closure the application's `guix shell'
;; would have assembled - copied, not referenced, so the host's `/gnu/store'
;; can be collected while the daemon runs.
;;
;; The image is built from the application's own `manifest.scm' and
;; `channels.scm' in one job that says what the image is: the closure of a
;; `guix shell' profile, tarred from `/gnu/store' with a `/bin' of symlinks to
;; the profile's binaries, imported into the admin account's rootless Podman.
;; `guix pack -f docker' would be the shorter way and cannot pack this
;; manifest: its profile refuses two Guile versions that a channel package
;; propagates, while `guix shell' accepts the same profile - so the closure
;; comes from the shell, which is also the environment `maak production-server'
;; ran in and therefore the one known to work.
;;
;; The env file beside the image is what that shell set, minus the parts that
;; are the host's: the `PATH', the `GUILE_*' load paths and `GUIX_LOCPATH' the
;; profile's locales need.  `(heks-vps runtime)' passes it to the container
;; with `--env-file', and reads the profile path out of it to name the program.

(define (read-env-pairs path)
  "Return the KEY=VALUE lines of PATH as (KEY . VALUE) pairs."
  (filter-map
   (lambda (line)
     (let ((equals (string-index line #\=)))
       (and equals
            (> equals 0)
            (cons (substring line 0 equals) (substring line (+ equals 1))))))
   (read-lines-safe path)))

(define (env-pair-value pairs key)
  (let ((entry (assoc key pairs)))
    (and entry (cdr entry))))

(define (profile-from-env-file path)
  "Return the Guix profile a container's env file points at, or #f.

The PATH a `guix shell' sets begins with `<profile>/bin'; the profile is where
the application's program lives inside the image the env file belongs to."
  (let* ((pairs (read-env-pairs path))
         (path-value (env-pair-value pairs "PATH"))
         (first (and path-value (string? path-value)
                     (car (string-split path-value #\:)))))
    (and first
         (string-suffix? "/bin" first)
         (> (string-length first) 4)
         (substring first 0 (- (string-length first) 4)))))

(define* (podman-as-user user thunk)
  "Call THUNK with the environment a rootless Podman needs for USER.

THUNK is handed a procedure that prefixes an argv list with the `chpst' that
runs it as USER.  HOME and XDG_RUNTIME_DIR are what tell a rootless Podman
where its storage and its runtime directory are, and neither is the same for
every account."
  (let* ((account (catch #t (lambda () (getpwnam user)) (lambda args #f))))
    (if (not account)
        (begin
          (format (current-error-port) "no account named ~a~%" user)
          #f)
        (let* ((uid (passwd:uid account))
               (gid (passwd:gid account))
               (home (passwd:dir account))
               (runtime-dir (format #f "/run/user/~a" uid))
               (env-list
                (list (format #f "HOME=~a" home)
                      (format #f "XDG_RUNTIME_DIR=~a" runtime-dir)
                      "PATH=/usr/local/bin:/usr/bin:/bin:/usr/sbin:/sbin")))
          (thunk (lambda (argv) (append (list "chpst" "-u" (format #f "~a:~a" user gid)
                                               "env")
                                        env-list argv)))))))

(define (podman-user-dirs user)
  "Create USER's XDG runtime directory and return it, or #f.

A rootless Podman needs `/run/user/<uid>' to exist and to be the account's
own.  The `podman-api-<user>' service creates the same directory for its own
socket; a host where that service has not started yet is a host where the
daemon's run script has to, or Podman refuses to store anything."
  (let ((account (catch #t (lambda () (getpwnam user)) (lambda args #f))))
    (if (not account)
        #f
        (let* ((uid (passwd:uid account))
               (gid (passwd:gid account))
               (runtime-dir (format #f "/run/user/~a" uid))
               (socket-dir (string-append runtime-dir "/podman")))
          (mkdir-p runtime-dir #o700)
          (mkdir-p socket-dir #o700)
          (catch #t (lambda () (chown runtime-dir uid gid)) (lambda args #f))
          (catch #t (lambda () (chown socket-dir uid gid)) (lambda args #f))
          (catch #t (lambda () (chmod runtime-dir #o700)) (lambda args #f))
          (catch #t (lambda () (chown socket-dir uid gid)) (lambda args #f))
          socket-dir))))

(define* (run-app-daemon-container #:key
                                   log-file
                                   name
                                   image
                                   command
                                   directory
                                   user
                                   (mounts '())
                                   (extra-env '())
                                   (state-directory "/var/lib/heks-vps/containers")
                                   (wait-seconds 60))
  "Run the application daemon NAME in the Podman container IMAGE.

The container is rootless, run as USER (the admin account), and shares the
host's network: the application listens on the same loopback port nginx proxies
to, and the port is not published twice.  `--userns=keep-id' is what makes the
container's files USER's files - a checkout and its SQLite database are the
same owner inside and out - and it is also what lets the Podman client inside
the container talk to the API socket we mount, because the socket's owner is
the uid the client has there.

DIRECTORY is the checkout the daemon runs from, mounted at the path it has on
the host; MOUNTS is what else it needs from the host at the same path - the
clone root (a container that starts build containers names paths in it) and
the state directory itself (its env file and its home).  The host's account
database is mounted read-only so a `getpwuid' on the container's own uid answers
instead of returning #f.

The env file is the application's `guix shell' environment, written by
`build-app-images'; COMMAND is relative to the image's profile.  Until the
image exists the daemon waits rather than exiting: a runit service that exits
is restarted every second, and the log of a machine whose image is still being
built should say what it is waiting for once a minute, not sixty times."
  (unless (directory? directory)
    (format (current-error-port) "checkout ~a is missing~%" directory)
    (exit 1))
  (let* ((env-file (string-append state-directory "/env"))
         (account (catch #t (lambda () (getpwnam user)) (lambda args #f))))
    (if (not account)
        (begin
          (format (current-error-port)
                  "~a: user ~a does not exist; not starting~%" name user)
          (exit 1))
        (let* ((uid (passwd:uid account))
               (gid (passwd:gid account))
               (home (passwd:dir account))
               (runtime-dir (format #f "/run/user/~a" uid))
               (socket-dir (string-append runtime-dir "/podman"))
               (socket (string-append socket-dir "/podman.sock"))
               (home-dir (string-append state-directory "/home"))
               (container-name (format #f "heks-vps-~a" name))
               (image-present?
                (lambda ()
                  (catch #t
                    (lambda ()
                      (podman-as-user
                       user
                       (lambda (argv)
                         (zero? (run-command
                                 (argv (list "podman" "image" "exists" image)))))))
                    (lambda args #f)))))
          (podman-user-dirs user)
          (mkdir-p home-dir)
          (catch #t (lambda () (chown home-dir uid gid)) (lambda args #f))
          (let wait ()
            (cond
             ((not (file-exists? env-file))
              (format #t "~a: the image ~a has not been built yet (no ~a); waiting ~a seconds - the build-app-images job builds it~%"
                      name image env-file wait-seconds)
              (sleep wait-seconds)
              (wait))
             ((not (image-present?))
              (format #t "~a: waiting for the image ~a to be loaded into ~a's Podman storage~%"
                      name image user)
              (sleep wait-seconds)
              (wait))))
          (let ((profile (profile-from-env-file env-file)))
            (if (not profile)
                (begin
                  (format (current-error-port)
                          "~a: ~a has no PATH naming a Guix profile~%"
                          name env-file)
                  (exit 1))
                (let* ((program (string-append profile "/" (car command)))
                       (all-mounts
                        (delete-duplicates
                         (append (list directory state-directory)
                                 mounts
                                 (list socket-dir))))
                       (argv (append
                              (list "podman" "run" "--rm" "--replace"
                                    "--name" container-name
                                    "--userns=keep-id"
                                    "--network=host"
                                    "--tmpfs" "/tmp:rw,mode=1777"
                                    "--env-file" env-file)
                              ;; DOCKER_HOST is what a job's container client
                              ;; and testcontainers read; CONTAINER_HOST is
                              ;; what the Podman client reads.  Both name the
                              ;; socket whose account this container's user is.
                              (list "--env" (format #f "DOCKER_HOST=unix://~a" socket)
                                    "--env" (format #f "CONTAINER_HOST=unix://~a" socket))
                              (append-map
                               (lambda (entry)
                                 (list "--env"
                                       (if (pair? entry)
                                           (format #f "~a=~a" (car entry) (cdr entry))
                                           entry)))
                               (env-list extra-env))
                              (list "--workdir" directory)
                              (append-map
                               (lambda (path)
                                 (list "--volume" (format #f "~a:~a" path path)))
                               all-mounts)
                              (list "--volume" "/etc/passwd:/etc/passwd:ro"
                                    "--volume" "/etc/group:/etc/group:ro"
                                    "--entrypoint" program)
                              (list image)
                              (cdr command))))
                  (umask #o002)
                  (run-supervised-service
                   #:log-file log-file
                   #:user (format #f "~a:~a" user gid)
                   #:directory directory
                   #:env (list (cons "HOME" home)
                               (cons "XDG_RUNTIME_DIR" runtime-dir)
                               '("PATH" . "/usr/local/bin:/usr/bin:/bin:/usr/sbin:/sbin"))
                   #:argv argv))))))))

(define (run-capture-in directory argv)
  "Run ARGV with working directory DIRECTORY and capture its output."
  (let ((cwd (getcwd)))
    (dynamic-wind
      (lambda () (chdir directory))
      (lambda () (run-capture argv))
      (lambda () (chdir cwd)))))

(define (env-file-text pairs profile home)
  "Return the env file a containerised daemon is started with.

PAIRS are the variables a `guix shell' set for the application's manifest;
PROFILE is the profile it built and HOME the state directory the container
writes its auto-compiled files to.  Only the variables that name something
inside the image are kept - the load paths and the DBD path - because the
others name the host (its `PATH', its `GUIX_LOCPATH', its user's profile) and a
container that reads them reads a path that is not there.  The locale is
`C.UTF-8', which glibc carries without a locale archive; an application that
asks for a locale by name gets one from `glibc-locales' in its image, which the
profile's `lib/locale' then holds."
  (let* ((load-path (env-pair-value pairs "GUILE_LOAD_PATH"))
         (compiled (env-pair-value pairs "GUILE_LOAD_COMPILED_PATH"))
         (extensions (env-pair-value pairs "GUILE_EXTENSIONS_PATH"))
         (dbd (env-pair-value pairs "GUILE_DBD_PATH"))
         (locale-directory (string-append profile "/lib/locale"))
         (lines
          (append
           (list (format #f "PATH=~a/bin:/usr/local/bin:/usr/bin:/bin:/usr/sbin:/sbin"
                         profile))
           (if load-path (list (format #f "GUILE_LOAD_PATH=~a" load-path)) '())
           (if compiled
               (list (format #f "GUILE_LOAD_COMPILED_PATH=~a" compiled))
               '())
           (if extensions
               (list (format #f "GUILE_EXTENSIONS_PATH=~a" extensions))
               '())
           (if dbd (list (format #f "GUILE_DBD_PATH=~a" dbd)) '())
           (if (directory? locale-directory)
               (list (format #f "GUIX_LOCPATH=~a" locale-directory))
               '())
           (list "LANG=C.UTF-8"
                 "LC_CTYPE=C.UTF-8"
                 (format #f "HOME=~a" home)))))
    (string-append (string-join lines "\n") "\n")))

(define (symlink-bin-directory profile destination)
  "Fill DESTINATION with symlinks to every program in PROFILE's bin.

The image is a Guix store closure, so its programs live in store paths and the
root filesystem has no `/bin' at all.  An application that shells out - GNU
Artanis runs `mkdir -p' - needs `/bin/sh' by that name, so the image gets a
`/bin' of symlinks to the profile's programs, which is what `guix pack -S
/bin=bin' would have written."
  (mkdir-p destination)
  (for-each
   (lambda (name)
     (let ((target (string-append profile "/bin/" name))
           (link (string-append destination "/" name)))
       (catch #t
         (lambda ()
           (when (file-exists? link) (delete-file link))
           (symlink target link))
         (lambda args #f))))
   (catch #t
     (lambda ()
       (filter (lambda (name) (not (member name '("." ".."))))
               (scandir (string-append profile "/bin"))))
     (lambda args '()))))

(define* (build-app-images #:key
                           (log-file "/var/log/heks-vps/build-app-images.log")
                           (apps '())
                           (user "joe")
                           (state-directory "/var/lib/heks-vps/containers")
                           (guix "/usr/local/bin/guix"))
  "Build the images of the containerised application daemons in APPS.

Each entry is (NAME PROJECT DIRECTORY COMMAND PACKAGES): the daemon's name for
the log, the project whose image it is, its checkout, the command its image
runs and the packages its image carries beyond its manifest.  Returns 0 when
every image is built (or already current) and 1 when one is not, so a cron log
says which.

The image is the closure of `guix time-machine -C channels.scm -- shell -m
manifest.scm PACKAGES -- env' - the very environment `maak production-server'
runs in - tarred out of `/gnu/store' with a `/bin' of symlinks and imported
into USER's rootless Podman storage.  The env that shell printed is written
beside the image, and the profile it names doubles as the image's version: when
the profile is the one the image was built from, and the image is still in
Podman's storage, nothing is rebuilt - a manifest that has not changed costs a
`guix shell' evaluation and no copying of two gigabytes.

The intermediate root filesystem tarball is deleted as soon as `podman import'
has read it: it is the same size as the image and no second copy of either is
worth a VPS's disk."
  (run-job
   log-file
   (lambda ()
     (format #t "== application images =========================================~%")
     (let ((failed 0))
       (for-each
        (lambda (app)
          (let ((name (car app))
                (project (cadr app))
                (directory (caddr app))
                (command (cadddr app))
                (packages (car (cddddr app))))
            (catch #t
              (lambda ()
                (unless (zero? (build-app-image #:name name
                                                #:project project
                                                #:directory directory
                                                #:command command
                                                #:packages packages
                                                #:user user
                                                #:state-directory state-directory
                                                #:guix guix))
                  (set! failed 1)))
              (lambda (key . args)
                (format (current-error-port)
                        "~a: image build failed: ~a ~s~%" name key args)
                (set! failed 1)))))
        apps)
       failed))))

(define (parse-env-lines text)
  "Return the KEY=VALUE lines of TEXT as (KEY . VALUE) pairs."
  (filter-map
   (lambda (line)
     (let ((equals (string-index line #\=)))
       (and equals
            (> equals 0)
            (cons (substring line 0 equals) (substring line (+ equals 1))))))
   (string-split text #\newline)))

(define* (build-app-image #:key
                          name
                          project
                          directory
                          command
                          packages
                          user
                          state-directory
                          guix)
  "Build one application's container image and return 0, or 1 on failure."
  (let* ((state (string-append state-directory "/" project))
         (env-file (string-append state "/env"))
         (profile-file (string-append state "/profile"))
         (tar-file (string-append state "/rootfs.tar"))
         (bin-directory (string-append state "/bin"))
         (home-directory (string-append state "/home"))
         (image (format #f "localhost/heks-vps-~a:latest" project))
         (manifest (string-append directory "/manifest.scm"))
         (channels (string-append directory "/channels.scm")))
    (cond
     ((not (directory? directory))
      (format #t "~a: ~a is not there yet, skipped~%" name directory)
      0)
     ((not (file-exists? manifest))
      (format #t "~a: ~a has no manifest.scm, skipped~%" name directory)
      0)
     (else
      (format #t "== ~a: ~a ==============================================~%"
              name image)
      (let-values (((code output)
                    (run-capture-in
                     directory
                     (append (list guix "time-machine" "-C" channels
                                   "--" "shell" "-m" manifest)
                             packages
                             (list "--" "env")))))
        (if (not (zero? code))
            (begin
              (format #t "guix shell failed (exit ~a):~%~a~%" code output)
              1)
            (let* ((pairs (parse-env-lines output))
                   (path-value (env-pair-value pairs "PATH"))
                   (first (and path-value (string? path-value)
                               (car (string-split path-value #\:))))
                   (profile (and first
                                 (string-suffix? "/bin" first)
                                 (> (string-length first) 4)
                                 (substring first 0
                                            (- (string-length first) 4))))
                   (recorded (if (file-exists? profile-file)
                                 (string-trim-both
                                  (or (read-first-line profile-file) ""))
                                 "")))
              (if (not profile)
                  (begin
                    (format #t "guix shell did not name a profile in PATH:~%~a~%"
                            output)
                    1)
                  (begin
                    (mkdir-p state)
                    (write-file-atomic
                     env-file
                     (env-file-text pairs profile home-directory)
                     #:mode #o644)
                    (mkdir-p home-directory)
                    (let ((account (catch #t (lambda () (getpwnam user))
                                     (lambda args #f))))
                      (if (not account)
                          (begin
                            (format (current-error-port)
                                    "~a: user ~a does not exist~%" name user)
                            1)
                          (begin
                            (catch #t
                              (lambda ()
                                (chown home-directory
                                       (passwd:uid account)
                                       (passwd:gid account)))
                              (lambda args #f))
                            (if (and (string=? recorded profile)
                                     (zero? (podman-image-exists user image)))
                                (begin
                                  (format #t "~a: image ~a is already built from ~a~%"
                                          name image profile)
                                  0)
                                (build-image-from-profile!
                                 #:name name
                                 #:image image
                                 #:profile profile
                                 #:user user
                                 #:tar-file tar-file
                                 #:bin-directory bin-directory
                                 #:profile-file profile-file
                                 #:guix guix))))))))))))))

(define (podman-image-exists user image)
  "Return 0 when IMAGE is in USER's Podman storage, 1 otherwise."
  (catch #t
    (lambda ()
      (podman-as-user
       user
       (lambda (argv)
         (run-command (argv (list "podman" "image" "exists" image))))))
    (lambda args 1)))

(define* (build-image-from-profile! #:key
                                    name
                                    image
                                    profile
                                    user
                                    tar-file
                                    bin-directory
                                    profile-file
                                    guix)
  "Tar PROFILE's closure with a `/bin', import it as IMAGE and record PROFILE.

Returns 0 when the image was imported and 1 when it was not.  The recording is
what makes the next run skip the rebuild; it is written last, so an interrupted
build is a build that runs again."
  (let-values (((code closure) (run-capture (list guix "gc" "-R" profile))))
    (if (not (zero? code))
        (begin
          (format #t "guix gc -R ~a failed (exit ~a):~%~a~%"
                  profile code closure)
          1)
        (let* ((paths (filter (lambda (path)
                                (> (string-length path) 1))
                              (map string-trim-both
                                   (string-split closure #\newline))))
               (relative (map (lambda (path)
                                (if (string-prefix? "/" path)
                                    (substring path 1)
                                    path))
                              paths))
               (window 100)
               (create-status 0)
               (append-status 0))
          (format #t "~a: ~a store paths in the closure of ~a~%"
                  name (length relative) profile)
          (symlink-bin-directory profile bin-directory)
          ;; `tar' is given the closure in windows: an argv is not a file, and
          ;; a store with thousands of paths in one is a command line the
          ;; kernel refuses.
          (let ((first? #t))
            (let loop ((rest relative))
              (if (null? rest)
                  #t
                  (let* ((chunk (take (min window (length rest)) rest))
                         (status
                          (if first?
                              (run-command
                               (append (list "tar" "-C" "/" "-cf" tar-file)
                                       chunk))
                              (run-command
                               (append (list "tar" "-C" "/" "-rf" tar-file)
                                       chunk)))))
                    (when first? (set! first? #f))
                    (if (zero? status)
                        (loop (drop rest (length chunk)))
                        (begin (set! create-status status) #f))))))
          (when (zero? create-status)
            (set! append-status
                  (run-command
                   (list "tar" "-rf" tar-file "--owner=0" "--group=0"
                         "--numeric-owner" "-C" (dirname bin-directory) "bin"))))
          (if (or (not (zero? create-status)) (not (zero? append-status)))
              (begin
                (format #t "~a: could not write ~a (exit ~a/~a)~%"
                        name tar-file create-status append-status)
                (catch #t (lambda () (when (file-exists? tar-file)
                                       (delete-file tar-file)))
                  (lambda args #f))
                1)
              (let ((imported
                     (catch #t
                       (lambda ()
                         (podman-as-user
                          user
                          (lambda (argv)
                            (format #t "~a: importing ~a into ~a's Podman storage~%"
                                    name image user)
                            (run-command
                             (argv (list "podman" "import" tar-file image))))))
                       (lambda (key . args)
                         (format (current-error-port)
                                 "~a: podman import failed: ~a ~s~%"
                                 name key args)
                         1))))
                (catch #t
                  (lambda ()
                    (when (file-exists? tar-file) (delete-file tar-file)))
                  (lambda args #f))
                (if (not (zero? imported))
                    (begin
                      (format #t "~a: podman import failed (exit ~a)~%"
                              name imported)
                      1)
                    (begin
                      (write-file-atomic profile-file
                                         (string-append profile "\n")
                                         #:mode #o644)
                      (format #t "~a: image ~a built from ~a~%"
                              name image profile)
                      0))))))))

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

(define* (reload-nginx #:key
                       (pid-file "/run/nginx/nginx.pid")
                       (start? #f)
                       (runner run-command))
  "Send SIGHUP to nginx when it is running.  When START? is true and
nginx is not running, start its runit service.  Return an exit status."
  (let* ((line (read-first-line pid-file))
         (pid (and line (string->number (trim line)))))
    (cond
     ((and pid (> pid 0))
      (catch #t
        (lambda ()
          (kill pid SIGHUP)
          0)
        (lambda (key . args)
          (format (current-error-port)
                  "nginx-reload: cannot signal pid ~a: ~a~%" pid key)
          (if start?
              (catch #t
                (lambda () (runner (list "sv" "start" "nginx")))
                (lambda args 127))
              1))))
     (start?
      (catch #t
        (lambda () (runner (list "sv" "start" "nginx")))
        (lambda args 127)))
     (else 0))))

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
  "Restart every service named in SERVICES.  Returns 0.

A name is a string, and a symbol is spelled as one rather than handed to
`execlp` as a symbol: the monitoring services used to be named with
symbols, so the first of them ended the job with `wrong-type-arg
(expecting string): prometheus`.  A service that is not supervised - the
whole list, on a machine just installed that has not booted yet - makes
`sv` exit 1, which is reported and is not a failure of this job."
  (run-job
   log-file
   (lambda ()
     (for-each
      (lambda (service)
        (let* ((name (if (string? service) service (format #f "~a" service)))
               (status (run-command (list "sv" "restart" name))))
          (format #t "restart ~a: exit ~a~%" name status)))
      services)
     0)))

(define* (restart-app-daemons #:key
                              (log-file "/var/log/heks-vps/restart-app-daemons.log")
                              (daemons (app-daemon-names)))
  (restart-services #:log-file log-file #:services daemons))

(define (git-in directory . arguments)
  "Return (values STATUS OUTPUT) of git ARGUMENTS run in DIRECTORY."
  (run-capture (append (list "git" "-C" directory) arguments)))

(define (worktree-matches-commit? directory commit index-file)
  "Return #t when DIRECTORY's tracked files are exactly COMMIT's tree.

The index is a scratch one - INDEX-FILE - so nothing in the checkout moves
while a candidate is tried, and `update-index --refresh' is what makes the
comparison about content: an index that has just been read has no stat cache,
so git reports every file as modified until the stats are refreshed.  Files
the commit does not carry - `reports/', `dist/', a log - are not part of the
comparison, which is what makes them harmless here and is why this finds the
commit a snapshot was copied from."
  (when (file-exists? index-file) (delete-file index-file))
  (let ((previous (getenv "GIT_INDEX_FILE")))
    (dynamic-wind
      (lambda () (setenv "GIT_INDEX_FILE" index-file))
      (lambda ()
        (let-values (((read-status _) (git-in directory "read-tree" commit)))
          (and (zero? read-status)
               (begin
                 (git-in directory "update-index" "--refresh")
                 (let-values (((status _)
                               (git-in directory "diff-files" "--quiet")))
                   (zero? status))))))
      (lambda ()
        (if previous
            (setenv "GIT_INDEX_FILE" previous)
            (unsetenv "GIT_INDEX_FILE"))
        (when (file-exists? index-file) (delete-file index-file))))))

(define (checkout-base-commit directory hint branch depth)
  "Return a commit of DIRECTORY whose tree is what is on disk, or #f.

HINT is the commit the ISO was built from, recorded by the provisioner; a tree
that is not that commit's tree is searched through the branch's history, so an
ISO from before the record existed, or one cut from another branch, still
finds the commit it was copied from.  A tree that matches no commit has
changes of its own, and adopting it would lose them - the caller says so."
  (define index-file (string-append directory "/.git/heks-vps-index"))
  (define (usable? revision)
    (let-values (((status _) (git-in directory "cat-file" "-e"
                                     (string-append revision "^{commit}"))))
      (and (zero? status)
           (worktree-matches-commit? directory revision index-file)
           revision)))
  (or (and hint (> (string-length hint) 0) (usable? hint))
      (let-values (((status output)
                    (git-in directory "rev-list" branch "--max-count"
                            (number->string depth))))
        (if (not (zero? status))
            #f
            (let loop ((candidates (string-split output #\newline)))
              (if (null? candidates)
                  #f
                  (or (usable? (car candidates))
                      (loop (cdr candidates)))))))))

(define (checkout-revision directory)
  "Return a short description of DIRECTORY's HEAD, or \"unknown\"."
  (let-values (((status output)
                (git-in directory "describe" "--tags" "--always" "--dirty")))
    (if (zero? status)
        (string-trim-both output)
        "unknown")))

;; The sentence a snapshot that matches no commit is refused with.  Such a tree
;; was edited after it was copied - or the ISO was built from a checkout with
;; uncommitted changes - and adopting it would replace those files with the
;; branch's.  The paths are not listed because an index that no commit has
;; filled reports every file as untracked; the operator has a checkout to look
;; at and a `git status' to run once the history is there.
(define dirty-tree-message
  "the checkout's files are not the tree of any commit in its history, so it has changes of its own; commit them or discard them before upgrading")

(define* (upgrade-checkout #:key
                           (directory (or (getenv "HEKS_VPS_ROOT")
                                          "/etc/byggsteg/job-clone/heks-vps/trunk"))
                           (repository #f)
                           (branch "main")
                           (commit-file "/etc/heks-vps/iso-commit")
                           (search-depth 300))
  "Bring DIRECTORY to the latest commit of REPOSITORY's BRANCH.

Returns (values STATUS MESSAGE): 0 and what happened, or 1 and why not.

The checkout an unattended install leaves behind was copied from the medium
and has no history, so `git pull' could never update it.  This adopts it: it
initialises the repository, fetches the branch, finds the commit the copy was
made from - the one the ISO recorded, or one whose tree is exactly what is on
disk - and points the branch at it, which makes the update to the latest
commit a fast-forward.  A tree that matches no commit, and a checkout whose
local changes would be overwritten, are refused with the paths in the message
rather than silently replaced."
  (define (result status message) (values status message))
  (let* ((git-directory (string-append directory "/.git"))
         ;; A copy from the medium has no `.git` at all; one whose adoption was
         ;; interrupted has a repository with no commits yet - both are a
         ;; snapshot still to be hooked onto the branch's history.
         (fresh? (or (not (directory? git-directory))
                     (not (zero? (let-values (((status _)
                                               (git-in directory "rev-parse"
                                                       "--verify" "--quiet" "HEAD")))
                                    status)))))
         (remote (string-append "origin/" branch)))
    (cond
     ((not (directory? directory))
      (result 1 (format #f "no checkout at ~a" directory)))
     ((not (and repository (string? repository) (> (string-length repository) 0)))
      (result 1 "no repository is configured (heks-vps-repository)"))
     (else
      (when fresh?
        (unless (directory? git-directory)
          (git-in directory "init" "--quiet"))
        (git-in directory "symbolic-ref" "HEAD"
                (string-append "refs/heads/" branch))
        (let-values (((status _) (git-in directory "remote" "add" "origin"
                                         repository)))
          (unless (zero? status)
            (git-in directory "remote" "set-url" "origin" repository))))
      (let-values (((fetched _) (git-in directory "fetch" "--quiet" "origin"
                                        branch)))
        (if (not (zero? fetched))
            (result 1 (format #f "cannot fetch ~a ~a" repository branch))
            (let ((adopted
                   (if (not fresh?)
                       (cons #t "reused")
                       (let ((base (checkout-base-commit
                                    directory
                                    (string-trim-both (read-file-safe commit-file))
                                    remote search-depth)))
                         (if base
                             (begin
                               (git-in directory "reset" "--quiet" "--mixed" base)
                               (cons #t "adopted"))
                             (cons #f dirty-tree-message))))))
              (if (not (car adopted))
                  (result 1 (cdr adopted))
                  (let ((before (checkout-revision directory)))
                    (let-values (((merged _)
                                  (git-in directory "merge" "--quiet"
                                          "--ff-only" remote)))
                      (if (not (zero? merged))
                          (result 1 (format #f "cannot fast-forward ~a to ~a: the checkout has local changes or a diverged history (git -C ~a status says which)"
                                            branch remote directory))
                          (let ((after (checkout-revision directory)))
                            (result 0
                                    (if (string=? before after)
                                        (format #f "already at ~a" after)
                                        (format #f "~a -> ~a" before after)))))))))))))))

(define* (auto-upgrade #:key
                       (log-file "/var/log/heks-vps/auto-upgrade.log")
                       checkout-directory
                       (repository #f)
                       (branch "main")
                       (commit-file "/etc/heks-vps/iso-commit")
                       (marker-file "/var/lib/heks-vps/last-upgrade")
                       (command-runner run-command)
                       (now (current-epoch)))
  (run-job
   log-file
   (lambda ()
     (unless (directory? checkout-directory)
       (error "auto-upgrade: checkout directory does not exist" checkout-directory))
     (let-values (((status message)
                   (upgrade-checkout #:directory checkout-directory
                                     #:repository repository
                                     #:branch branch
                                     #:commit-file commit-file)))
       (if (zero? status)
           (format #t "auto-upgrade: heks-vps ~a~%" message)
           (format (current-error-port)
                   "auto-upgrade: heks-vps not updated (~a), continuing with the installed tree~%"
                   message)))
     (let ((status (command-runner (list "xbps-install" "-Suy"))))
       (unless (zero? status)
         (error "auto-upgrade: xbps-install -Suy failed" status)))
     (let ((launcher (string-append (string-trim-right checkout-directory #\/)
                                    "/bin/heks-vps")))
       (setenv "HEKS_VPS_ROOT" checkout-directory)
       (let ((status (command-runner (list launcher "apply"))))
         (unless (zero? status)
           (error "auto-upgrade: heks-vps apply failed" status))))
     (write-file-atomic marker-file
                        (format #f "~a\n" now)
                        #:mode #o644)
     (format #t "auto-upgrade: upgraded and wrote ~a; rebooting~%" marker-file)
     (command-runner (list "reboot"))
     0)))

;;; ====== Certbot and HTTPS ======

(define* (certificate-ready? cert-name #:key
                             (cert-dir "/etc/letsencrypt/live"))
  "Return #t when CERT-NAME has a certificate chain and private key."
  (let ((directory (string-append (string-trim-right cert-dir #\/) "/"
                                  cert-name)))
    (and (file-exists? (string-append directory "/fullchain.pem"))
         (file-exists? (string-append directory "/privkey.pem")))))

(define* (certificates-ready? cert-names #:key
                              (cert-dir "/etc/letsencrypt/live"))
  "Return #t when every name in CERT-NAMES has certificate files."
  (every (lambda (cert-name)
           (certificate-ready? cert-name #:cert-dir cert-dir))
         cert-names))

(define* (certificate-state cert-name #:key
                            (cert-dir "/etc/letsencrypt/live")
                            (runner run-command)
                            (renew-within-days 30))
  "Return valid, expiring, expired, missing or unknown for CERT-NAME."
  (if (not (certificate-ready? cert-name #:cert-dir cert-dir))
      'missing
      (let ((fullchain
             (string-append (string-trim-right cert-dir #\/) "/" cert-name
                            "/fullchain.pem")))
        (let ((not-expired
               (catch #t
                 (lambda ()
                   (runner (list "openssl" "x509" "-checkend" "0"
                                 "-noout" "-in" fullchain)))
                 (lambda args 127))))
          (cond
           ((= not-expired 127) 'unknown)
           ((not (zero? not-expired)) 'expired)
           (else
            (let ((outside-window
                   (catch #t
                     (lambda ()
                       (runner (list "openssl" "x509" "-checkend"
                                     (number->string
                                      (* renew-within-days 86400))
                                     "-noout" "-in" fullchain)))
                     (lambda args 127))))
              (cond
               ((= outside-window 127) 'unknown)
               ((zero? outside-window) 'valid)
               (else 'expiring)))))))))

(define* (activate-nginx-config #:key
                                (certs '())
                                (full-config "/etc/heks-vps/nginx-full.conf")
                                (bootstrap-config "/etc/heks-vps/nginx-bootstrap.conf")
                                (target-config "/etc/nginx/nginx.conf")
                                (cert-dir "/etc/letsencrypt/live")
                                (runner run-command)
                                (reload? #t)
                                (pid-file "/run/nginx/nginx.pid"))
  "Select the full or bootstrap nginx config, validate it and install it.
Return an exit status.  When RELOAD? is true, reload or start nginx."
  (let* ((ready? (certificates-ready? certs #:cert-dir cert-dir))
         (source (if ready? full-config bootstrap-config))
         (label (if ready? "full" "bootstrap")))
    (if (not (file-exists? source))
        (begin
          (format (current-error-port)
                  "nginx-config: missing ~a config ~a~%" label source)
          1)
        (let ((test-status
               (catch #t
                 (lambda () (runner (list "nginx" "-t" "-c" source)))
                 (lambda args 127))))
          (if (not (zero? test-status))
              (begin
                (format (current-error-port)
                        "nginx-config: ~a config failed validation (exit ~a): ~a~%"
                        label test-status source)
                1)
              (let ((content (read-file-safe source)))
                (if (not content)
                    (begin
                      (format (current-error-port)
                              "nginx-config: cannot read ~a~%" source)
                      1)
                    (begin
                      (unless (equal? (read-file-safe target-config) content)
                        (write-file-atomic target-config content #:mode #o644))
                      (format #t
                              "nginx-config: ~a config active in ~a (certs ~a)~%"
                              label target-config
                              (if ready? "ready" "pending"))
                      (if reload?
                          (reload-nginx #:pid-file pid-file
                                        #:start? #t
                                        #:runner runner)
                          0)))))))))

(define* (certbot-request-argv cert-name domains #:key
                               web-root
                               email
                               (staging? #f)
                               (dry-run? #f))
  "Return the certbot argv that requests one certificate."
  (append
   (list "certbot" "certonly" "--webroot"
         "-w" web-root
         "--cert-name" cert-name
         "--non-interactive" "--agree-tos"
         "--no-eff-email"
         "--keep-until-expiring"
         "--expand"
         "--email" email)
   (if staging? (list "--test-cert") '())
   (if dry-run? (list "--dry-run") '())
   (append-map (lambda (domain) (list "-d" domain)) domains)))

(define* (certbot-initial #:key
                          (log-file #f)
                          web-root
                          email
                          certs
                          (staging? #f)
                          (dry-run? #f)
                          (runner run-command)
                          (cert-dir "/etc/letsencrypt/live")
                          (full-config "/etc/heks-vps/nginx-full.conf")
                          (bootstrap-config "/etc/heks-vps/nginx-bootstrap.conf")
                          (target-config "/etc/nginx/nginx.conf")
                          (activate? #t)
                          (pid-file "/run/nginx/nginx.pid"))
  (run-job
   log-file
   (lambda ()
     (define (activate)
       (activate-nginx-config
        #:certs (map car certs)
        #:full-config full-config
        #:bootstrap-config bootstrap-config
        #:target-config target-config
        #:cert-dir cert-dir
        #:runner runner
        #:reload? #t
        #:pid-file pid-file))
     (let ((version-status
            (catch #t
              (lambda () (runner (list "certbot" "--version")))
              (lambda args 127))))
       (if (not (zero? version-status))
           (begin
             (format (current-error-port) "certbot is not installed~%")
             1)
           (let ((existing
                  (filter (lambda (cert)
                            (certificate-ready? (car cert)
                                                #:cert-dir cert-dir))
                          certs)))
             (if (and staging? (not dry-run?) (pair? existing))
                 (begin
                   (format (current-error-port)
                           "certbot: refusing staging request for existing certificate(s): ~a; use --dry-run or remove them~%"
                           (string-join (map car existing) ", "))
                   1)
                 (let ((ready-status (if activate? (activate) 0)))
                   (if (not (zero? ready-status))
                       (begin
                         (format (current-error-port)
                                 "certbot: nginx is not ready for ACME challenges (exit ~a)~%"
                                 ready-status)
                         1)
                       (let loop ((remaining certs) (status 0))
                         (if (null? remaining)
                             (if activate?
                                 (let ((config-status (activate)))
                                   (if (zero? status) config-status 1))
                                 status)
                             (let* ((cert (car remaining))
                                    (cert-name (car cert))
                                    (domains (cdr cert))
                                    (argv (certbot-request-argv
                                           cert-name domains
                                           #:web-root web-root
                                           #:email email
                                           #:staging? staging?
                                           #:dry-run? dry-run?)))
                               (format #t "certbot: requesting ~a~%" cert-name)
                               (let ((run-status
                                      (catch #t
                                        (lambda () (runner argv))
                                        (lambda args 127))))
                                 (if (zero? run-status)
                                     (loop (cdr remaining) status)
                                     (begin
                                       (format (current-error-port)
                                               "certbot: request failed for ~a (exit ~a)~%"
                                               cert-name run-status)
                                       (loop (cdr remaining) 1))))))))))))))))

(define* (certbot-renew #:key
                        (log-file "/var/log/heks-vps/certbot.log")
                        web-root
                        (dry-run? #f)
                        (runner run-command))
  (run-job
   log-file
   (lambda ()
     (runner
      (append (list "certbot" "renew" "--quiet" "--non-interactive"
                    "--webroot" "-w" web-root)
              (if dry-run? (list "--dry-run") '()))))))

;;; ====== Installers and account setup ======

(define (tool-field spec key)
  "Return KEY's value in the tool SPEC, or #f."
  (let ((entry (assq key spec)))
    (and entry (cdr entry))))

(define* (install-tool! spec work prefix #:key
                        (cache-directory offline-cache-directory))
  "Install one collection tool from its pinned release archive.

SPEC is the alist `(heks-vps packages)' renders into the job script: the
release - name, version, checksum, url - and the layout of the program in its
own archive.  WORK is a scratch directory and PREFIX is where the launcher and
the library land; `@PREFIX@' in one of the spec's rewrites is that prefix, so a
launcher that has to be told where its library went is told the right path
wherever the tool is installed.

An offline medium carries the archive at <cache-directory>/tools/<name>.tar.gz
and it is used instead of downloading; whichever file is used, the checksum
from the template is the one it must match.

A tool whose launcher is already on PATH, or already in PREFIX, is left alone:
a machine that has one from somewhere else - a distribution package, a Guix
profile, a checkout on PATH - is not a machine that needs a second copy, and
the copy this tree installs would be the older one.  That is the same rule the
task runner has always been installed under."
  (let* ((name (tool-field spec 'name))
         (version (tool-field spec 'version))
         (checksum (tool-field spec 'checksum))
         (url (tool-field spec 'url))
         (launcher (tool-field spec 'launcher))
         (library (tool-field spec 'library))
         (extras (or (tool-field spec 'extras) '()))
         (rewrites (or (tool-field spec 'rewrites) '()))
         (launcher-path (string-append prefix "/" (cadr launcher))))
    (if (or (find-in-path name) (file-executable? launcher-path))
        (begin
          (format #t "~a is already installed~%" name)
          #t)
        (let* ((tarball (string-append work "/" name ".tar.gz"))
               (carried (and cache-directory
                             (string-append cache-directory "/tools/"
                                            name ".tar.gz")))
               (extract (string-append work "/" name))
               ;; GitHub packs a tag without its leading v, which is the
               ;; directory `${pkgname}-${version}' names.
               (source (string-append extract "/" name "-" version)))
          (mkdir-p extract #o755)
          (if (and carried (file-exists? carried))
              (begin
                (format #t "~a: using the carried archive ~a~%" name carried)
                (copy-file-mode carried tarball #o600))
              (let ((status (run-command (list "curl" "-fsSL" url "-o" tarball))))
                (unless (zero? status)
                  (error "tool download failed" name status))))
          (let ((actual (sha256-of-file tarball)))
            (unless (equal? actual (string-downcase checksum))
              (error "tool checksum mismatch" name actual checksum)))
          (let ((status (run-command (list "tar" "-xzf" tarball "-C" extract))))
            (unless (zero? status)
              (error "tool archive extraction failed" name status)))
          (unless (directory? source)
            (error "tool archive holds no such directory" name source))
          (mkdir-p (dirname launcher-path))
          (let ((text (fold (lambda (rewrite current)
                              (string-replace-all
                               current
                               (car rewrite)
                               (string-replace-all (cdr rewrite)
                                                   "@PREFIX@" prefix)))
                            (read-file-safe (string-append source "/"
                                                           (car launcher)))
                            rewrites)))
            (write-file-atomic launcher-path text #:mode #o755))
          (let ((destination (string-append prefix "/" (cadr library))))
            (rm-rf destination)
            (mkdir-p (dirname destination))
            (copy-tree (string-append source "/" (car library)) destination))
          (for-each
           (lambda (extra)
             (let ((from (string-append source "/" (car extra)))
                   (to (string-append prefix "/" (cdr extra))))
               (if (directory? from)
                   (begin
                     (rm-rf to)
                     (mkdir-p (dirname to))
                     (copy-tree from to))
                   (begin
                     (mkdir-p (dirname to))
                     (copy-file-mode from to #o644)))))
           extras)
          (format #t "~a ~a installed~%" name version)
          #t))))

(define* (install-collection-tools #:key
                                   (log-file #f)
                                   (tools '())
                                   (prefix "/usr/local")
                                   (cache-directory offline-cache-directory))
  "Install the collection's Guile tools from their pinned release archives.

Each tool in TOOLS is a spec from `(heks-vps packages)', which read the release
out of `packaging/void/<name>/template': the same archive an xbps-src build of
that template builds, fetched here and verified against the same checksum.  A
host without an xbps-src checkout and root to bootstrap one still gets maak,
sift, mutastructura and bewaking; a host that wants them as packages builds the
templates.

The download, the checksum and the extraction are one tool's, in a directory of
its own, so a failure names the tool it was working on."
  (run-job
   log-file
   (lambda ()
     (if (null? tools)
         (begin
           (format #t "no collection tools to install~%")
           0)
         (let ((work (format #f "/tmp/heks-vps-tools-~a" (getpid))))
           (mkdir-p work #o700)
           (dynamic-wind
             (lambda () #t)
             (lambda ()
               (for-each (lambda (spec)
                           (install-tool! spec work prefix
                                          #:cache-directory cache-directory))
                         tools)
               (format #t "collection tools are installed~%")
               0)
             (lambda () (rm-rf work))))))))

(define* (install-guix #:key
                       (log-file #f)
                       (version "1.5.0")
                       (checksum "aa41025489c5061543e9c48873eaa829b900b2da75d40f9648913622f5f47817")
                       (url #f)
                       (archive #f)
                       (profile-file #f)
                       (profile-text #f))
  "Install Guix's binary installation into /gnu and /var/guix.

Void's repository carries no guix, so this is the installation Guix publishes
for a foreign distribution: an archive of the store with the daemon, the
root profile and the database already built, verified against the digest the
settings pin and unpacked where Guix's own instructions put it - /gnu for the
store and /var/guix for the database and profiles.

The archive is looked for at ARCHIVE first and downloaded only when it is not
there.  That is the medium's half of this job: a live ISO that carries Guix
copies the archive into this path on the machine being installed, so the
install needs no network for a store it already has on the medium.  The digest
is checked either way - a file on disk is not trusted because it is on disk.

What the archive does not do is the half a distribution's init would: the
build accounts, the authorised substitute keys and the two symlinks in
/usr/local/bin.  Those are here, and the runit service that starts the daemon
is rendered by `(heks-vps stores)'.  The installer skips a host that already
has /var/guix/db/db.sqlite: a store is not something to unpack twice.

PROFILE-FILE is the /etc/profile.d snippet that gives a login shell the
store's locales, and PROFILE-TEXT is what goes in it.  It is written here
rather than staged by the plan because profile.d is shell - the one shell file
this tree writes, and only because Void's /etc/profile sources
`/etc/profile.d/*.sh' and nothing else.  It is written whether or not there is
a store to unpack: a host that already has Guix still needs the snippet
re-applied when its settings change."
  (run-job
   log-file
   (lambda ()
     ;; Guix is a Guile program, and the store it unpacks carries Guile's
     ;; sources without the compiled forms: `guix archive --authorize' then
     ;; auto-compiles the standard library book by book.  On a VM that was
     ;; twenty minutes of compiler warnings in the log for four lines of
     ;; work, and it is not what this job is doing.
     (setenv "GUILE_AUTO_COMPILE" "0")
     (when (and profile-file profile-text)
       (write-file-atomic profile-file profile-text #:mode #o644))
     (if (file-exists? "/var/guix/db/db.sqlite")
         (begin
           (format #t "guix is already installed~%")
           0)
         (let* ((urls (if url (list url) (guix-archive-urls version)))
                (wanted (string-downcase checksum))
                (work (format #f "/tmp/heks-vps-guix-~a" (getpid)))
                (tarball (string-append work "/guix-binary.tar.xz"))
                (carried? (and archive (file-exists? archive)))
                (profile "/var/guix/profiles/per-user/root/current-guix"))
           (mkdir-p work #o700)
           (dynamic-wind
             (lambda () #t)
             (lambda ()
               (if carried?
                   (begin
                     (format #t "guix: unpacking the archive the medium carried (~a)~%"
                             archive)
                     (copy-file-mode archive tarball #o600))
                   ;; The mirrors are tried in order and a mirror that serves
                   ;; something other than the pinned archive is skipped: a
                   ;; store is installed from the bytes whose SHA-256 matched,
                   ;; not from the first URL that answered.
                   (let loop ((remaining urls))
                     (if (null? remaining)
                         (error "guix download failed" (length urls))
                         (let* ((url (car remaining))
                                (status (run-command
                                         (list "curl" "-fsSL" url "-o" tarball))))
                           (cond
                            ((not (zero? status))
                             (format #t "guix: ~a failed (exit ~a), trying the next mirror~%"
                                     url status)
                             (catch #t
                               (lambda ()
                                 (when (file-exists? tarball)
                                   (delete-file tarball)))
                               (lambda args #f))
                             (loop (cdr remaining)))
                            ((equal? (sha256-of-file tarball) wanted)
                             (format #t "guix: downloaded from ~a~%" url))
                            (else
                             (format #t "guix: ~a did not serve the pinned archive, trying the next mirror~%"
                                     url)
                             (catch #t
                               (lambda ()
                                 (when (file-exists? tarball)
                                   (delete-file tarball)))
                               (lambda args #f))
                             (loop (cdr remaining))))))))
               (let ((actual (sha256-of-file tarball)))
                 (unless (equal? actual (string-downcase checksum))
                   (error "guix checksum mismatch" actual checksum)))
               (let ((status (run-command (list "tar" "-xJf" tarball "-C" work))))
                 (unless (zero? status)
                   (error "guix archive extraction failed" status)))
               (mkdir-p "/gnu")
               (mkdir-p "/var")
               (copy-tree (string-append work "/gnu") "/gnu")
               (copy-tree (string-append work "/var/guix") "/var/guix")
               (mkdir-p "/var/empty" #o555)
               (ensure-group "guixbuild")
               (let loop ((index 1))
                 (when (<= index 10)
                   (ensure-system-user (format #f "guix-builder~a" index)
                                       "guixbuild" "/var/empty")
                   (loop (+ index 1))))
               ;; The substitute servers' signing keys are what let the daemon
               ;; fetch a prebuilt path instead of building it: without them
               ;; every `guix install' compiles the world.
               (let ((keys (string-append profile "/share/guix")))
                 (if (directory? keys)
                     (for-each
                      (lambda (name)
                        (when (string-suffix? ".pub" name)
                          (let ((status (run-with-stdin-file
                                         (string-append keys "/" name)
                                         (list (string-append profile "/bin/guix")
                                               "archive" "--authorize"))))
                            (format #t "guix: authorised ~a (exit ~a)~%"
                                    name status))))
                      (sort (catch #t (lambda () (scandir keys))
                                   (lambda args '()))
                            string<?))
                     (format #t "guix: no substitute keys under ~a~%" keys)))
               (mkdir-p "/usr/local/bin")
               (for-each
                (lambda (program)
                  (run-command (list "ln" "-sf"
                                     (string-append profile "/bin/" program)
                                     (string-append "/usr/local/bin/" program))))
                '("guix" "guix-daemon"))
               ;; The carried archive has done its job: 130 MiB of it in
               ;; /var/cache is disk a small VPS does not have to spare, and a
               ;; second run of this job would not use it - the store is there.
               (when (and carried? (file-exists? archive))
                 (rm-rf archive)
                 (format #t "guix: removed the carried archive ~a~%" archive))
               (format #t "guix ~a installed~%" version)
               0)
             (lambda () (rm-rf work))))))))

(define* (install-monitoring-binaries #:key (log-file #f) specs
                                      (cache-directory offline-cache-directory))
  "Install the pinned monitoring release archives in SPECS.  Each spec
with a checksum is a (name . alist) pair in a list.

An offline medium carries the archives at
<cache-directory>/monitoring/<name>.<zip|tar.gz>; one that is there is used
instead of downloading, and the pinned checksum is still the one it must
match."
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
                  (let ((carried (and cache-directory
                                      (string-append
                                       cache-directory "/monitoring/"
                                       (symbol->string name)
                                       (if (equal? archive "zip")
                                           ".zip"
                                           ".tar.gz")))))
                    (if (and carried (file-exists? carried))
                        (begin
                          (format #t "monitoring: using the carried archive ~a~%"
                                  carried)
                          (copy-file-mode carried archive-path #o600))
                        (begin
                          (format #t "monitoring: downloading ~a~%" name)
                          (let ((status (run-command
                                         (list "curl" "-fsSL" url "-o" archive-path))))
                            (unless (zero? status)
                              (error "monitoring download failed" name status))))))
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

(define (ownership-id-pair owner group)
  (let ((pw (catch #t (lambda () (getpwnam owner)) (lambda args #f)))
        (gr (catch #t (lambda () (getgrnam group)) (lambda args #f))))
    (and pw gr (cons (passwd:uid pw) (group:gid gr)))))

(define* (account-ownership-specs backup-user runner-user
                                  clone-root checkout-directory
                                  gfs-marker-directory
                                  #:optional (postgresql-data-directory #f))
  "Return the ownership specs applied by create-accounts.
Each spec is (OP PATH OWNER GROUP MODE); OP is chown-tree, chown-dir,
chown-file or chmod.  POSTGRESQL-DATA-DIRECTORY, when given, is the cluster's
own directory: on the Storage Box the chown is refused by the mount and is
ignored, on the local disk it is what gives the cluster to the postgres
account and mode 0700."
  (append
   (map (lambda (entry)
          (list 'chown-tree (car entry) (cadr entry) (caddr entry) #f))
        '(("/run/postgresql" "postgres" "postgres")
          ("/run/mpd" "mpd" "mpd")
          ("/var/lib/prometheus" "prometheus" "prometheus")
          ("/var/lib/loki" "loki" "loki")
          ("/var/lib/grafana" "grafana" "grafana")
          ("/var/log/grafana" "grafana" "grafana")
          ("/var/lib/alloy" "alloy" "alloy")
          ("/var/lib/tempo" "tempo" "tempo")
          ("/var/lib/postgresql" "postgres" "postgres")
          ("/var/lib/mpd" "mpd" "mpd")
          ("/var/lib/icecast" "icecast" "icecast")
          ("/var/log/icecast" "icecast" "icecast")))
   (list (list 'chown-tree "/var/log/heks-vps" "root" "alloy" #o2755)
         (list 'chown-dir "/etc/byggsteg" "root" "users" #o2775)
         (list 'chown-dir clone-root "root" "users" #o2775))
   (if checkout-directory
       (list (list 'chown-tree checkout-directory "root" "root" #f))
       '())
   (list (list 'chmod "/root/.backup-password" #f #f #o600))
   (map (lambda (name)
          (list 'chown-tree (string-append "/home/" name "/.ssh")
                name "users" #o700))
        (list backup-user runner-user))
   (map (lambda (config)
          (list 'chown-file (car config) (cadr config) (caddr config)
                (cadddr config)))
        '(("/etc/mpd.conf" "mpd" "mpd" #o640)
          ("/etc/icecast.xml" "icecast" "icecast" #o640)
          ("/etc/grafana/grafana.ini" "grafana" "grafana" #o640)
          ("/etc/postgresql/heks-vps.conf" "postgres" "postgres" #o640)
          ("/etc/postgresql/pg_hba.conf" "postgres" "postgres" #o640)))
   (list (list 'chown-file "/var/log/heks-vps/backup-upload.log"
               backup-user "users" #o664)
         (list 'chown-file "/var/log/heks-vps/gfs-backup.log"
               backup-user "users" #o664)
         (list 'chown-tree gfs-marker-directory backup-user "users" #o755))
   ;; The two package stores are the one ownership this job checks rather than
   ;; creates: nix's install script and Guix's installer make them, and a store
   ;; whose group is wrong is a build that runs as root.  Only the top directory
   ;; is looked at - a recursive chown of /nix/store is hundreds of thousands of
   ;; files on every apply - and a host without the store has no such directory,
   ;; which the spec's application skips.
   (list (list 'chown-dir "/nix/store" "root" "nixbld" #o1775)
         (list 'chown-dir "/gnu/store" "root" "guixbuild" #o1775))
   (if postgresql-data-directory
       (list (list 'chown-tree postgresql-data-directory
                   "postgres" "postgres" #o700))
       '())))

(define (apply-account-ownership-spec spec)
  "Apply one ownership spec to the host, ignoring missing paths and errors."
  (let ((op (car spec))
        (path (cadr spec))
        (owner (caddr spec))
        (group (cadddr spec))
        (mode (list-ref spec 4)))
    (catch #t
      (lambda ()
        (case op
          ((chown-tree)
           (when (directory? path)
             (chown-recursive path owner group)
             (when mode (chmod path mode))))
          ((chown-dir)
           (when (directory? path)
             (let ((ids (ownership-id-pair owner group)))
               (when ids
                 (chown path (car ids) (cdr ids))
                 (when mode (chmod path mode))))))
          ((chown-file)
           (when (file-exists? path)
             (let ((ids (ownership-id-pair owner group)))
               (when ids
                 (chown path (car ids) (cdr ids))
                 (when mode (chmod path mode))))))
          ((chmod)
           (when (file-exists? path)
             (chmod path mode)))
          (else #f)))
      (lambda args #f))))

(define* (create-accounts #:key
                          (log-file #f)
                          admin-user
                          runner-user
                          backup-user
                          (clone-root "/etc/byggsteg/job-clone")
                          (checkout-directory #f)
                          (gfs-marker-directory "/var/lib/heks-vps/gfs")
                          (postgresql-data-directory #f))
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
     (for-each (lambda (name)
                 (mkdir-p (string-append "/home/" name "/.ssh") #o700))
               (list backup-user runner-user))
     (for-each apply-account-ownership-spec
               (account-ownership-specs backup-user runner-user
                                        clone-root checkout-directory
                                        gfs-marker-directory
                                        postgresql-data-directory))
     (format #t "create-accounts: accounts and directory ownership are in place~%")
     0)))

(define* (enable-sshd-include #:key
                              (log-file #f)
                              (config sshd-config-path)
                              (dropin-dir sshd-dropin-dir))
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
           (let* ((failures (first-token-number state-failures 0))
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
