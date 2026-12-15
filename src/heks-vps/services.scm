;; heks-vps - a minimal Void Linux web server configuration in Guile Scheme
;;
;; SPDX-License-Identifier: MIT
;; Copyright © Josep Bigorra <jjbigorra@gmail.com>

;;; Commentary:
;;
;; Void Linux uses runit: a service is a directory under /etc/sv with an
;; executable `run', and it is enabled by a symlink in
;; /etc/runit/runsvdir/default (normally also visible as /var/service).
;; Every run script is a small Guile Scheme program that calls the
;; installed `(heks-vps runtime)' module; runsv supervises the daemon
;; directly because the runtime execs it with execlp after redirecting
;; the log file descriptors.

;;; Code:

(define-module (heks-vps services)
  #:use-module (ice-9 format)
  #:use-module (srfi srfi-1)
  #:use-module (srfi srfi-13)
  #:use-module ((heks-vps settings) #:prefix set:)
  #:use-module (heks-vps prelude)
  #:use-module (heks-vps plan)
  #:use-module (heks-vps radio)
  #:use-module (heks-vps containers)
  #:use-module (heks-vps monitoring)
  #:use-module (heks-vps firewall)
  #:export (app-daemons
            package-services
            postgresql-conf-text
            postgresql-hba-text
            sshd-dropin-text
            runit-run-script
            service-run-scripts
            services-entries))

;;; ====== Application daemons ======

;; (service-name project-directory extra-environment)
(define app-daemons
  '(("byggsteg-daemon" "byggsteg"
     ("BYGGSTEG_CONTAINER_RUNTIME=podman"
      "BYGGSTEG_CONTAINER_USER=byggsteg-runner"
      "CARGO_INCREMENTAL=0"
      "CARGO_PROFILE_DEV_DEBUG=0"
      "CARGO_PROFILE_TEST_DEBUG=0"))
    ("torikomi-daemon" "torikomi" ())
    ("lucidplan-daemon" "lucidplan" ())
    ("symbanta-api-daemon" "symbanta" ())
    ("wikimusic-daemon" "wikimusic" ())
    ("pingwing-daemon" "pingwing" ())
    ("ggg-daemon" "ggg" ())))

(define (app-daemon-run-script name project extra-env)
  (scheme-script
   (format #f "(use-modules (heks-vps runtime))
(run-app-daemon #:log-file ~s
                #:directory ~s
                #:extra-env '~s)
"
           (service-log-file name)
           (join-path (set:clone-root) project "trunk")
           extra-env)))

;;; ====== PostgreSQL ======

(define (postgresql-conf-text)
  (format #f "listen_addresses = '127.0.0.1'
port = 5432
unix_socket_directories = '/run/postgresql'
hba_file = '/etc/postgresql/pg_hba.conf'
max_connections = 100
shared_buffers = 256MB
effective_cache_size = 768MB
maintenance_work_mem = 64MB
work_mem = 4MB
wal_level = replica
checkpoint_completion_target = 0.9
log_destination = 'stderr'
logging_collector = off
log_min_duration_statement = 1000
log_line_prefix = '%m [%p] '
timezone = '~a'
password_encryption = scram-sha-256
" (set:timezone)))

(define (postgresql-hba-text)
  "local all all trust
host all all 127.0.0.1/32 scram-sha-256
host all all ::1/128 scram-sha-256
")

(define (postgresql-run-script)
  (scheme-script
   (format #f "(use-modules (heks-vps runtime))
(run-postgresql-service #:log-file ~s
                        #:data-directory \"/var/lib/postgresql/heks-vps\"
                        #:conf-file \"/etc/postgresql/heks-vps.conf\")
"
           (service-log-file 'postgresql))))

;;; ====== SSH ======

(define (sshd-dropin-text)
  (format #f "Port ~a
PasswordAuthentication no
KbdInteractiveAuthentication no
PermitRootLogin prohibit-password
PubkeyAuthentication yes
X11Forwarding no
MaxStartups 12:30:60
MaxAuthTries 4
LoginGraceTime 20
PrintMotd no
ClientAliveInterval 120
ClientAliveCountMax 3
"
          (set:ssh-port)))

;;; ====== Custom runit services ======

(define (nginx-run-script)
  (scheme-script
   (format #f "(use-modules (heks-vps runtime))
(run-nginx-service #:log-file ~s)
"
           (service-log-file 'nginx))))

(define (icecast-run-script)
  (scheme-script
   (format #f "(use-modules (heks-vps runtime))
(run-icecast-service #:log-file ~s)
"
           (service-log-file 'icecast))))

(define (mpd-run-script)
  (scheme-script
   (format #f "(use-modules (heks-vps runtime))
(run-mpd-service #:log-file ~s)
"
           (service-log-file 'mpd))))

(define (network-run-script)
  (scheme-script
   (format #f "(use-modules (heks-vps runtime))
(run-network-service #:log-file ~s
                     #:sysctl-conf \"/etc/sysctl.d/99-heks-vps.conf\"
                     #:ipv4-rules \"/etc/iptables/iptables.rules\"
                     #:ipv6-rules \"/etc/iptables/ip6tables.rules\")
"
           (service-log-file 'network))))

(define (node-exporter-run-script)
  (scheme-script
   (format #f "(use-modules (heks-vps runtime))
(run-node-exporter-service #:log-file ~s
                           #:textfile-dir ~s)
"
           (service-log-file 'node-exporter)
           (set:metrics-directory))))

(define (enable-sshd-include-script)
  (scheme-script
   (format #f "(use-modules (heks-vps runtime))
(exit (enable-sshd-include #:log-file ~s
                           #:config \"/etc/ssh/sshd_config\"
                           #:dropin-dir \"/etc/ssh/sshd_config.d\"))
"
           (service-log-file 'enable-sshd-include))))

(define (service-run-scripts)
  "Return the (name . script) pairs of every custom runit service."
  (append
   (list
    (cons "nginx" (nginx-run-script))
    (cons "icecast" (icecast-run-script))
    (cons "mpd" (mpd-run-script))
    (cons "postgresql" (postgresql-run-script))
    (cons "heks-vps-network" (network-run-script))
    (cons "heks-vps-node-exporter" (node-exporter-run-script)))
   (map (lambda (daemon)
          (cons (car daemon)
                (app-daemon-run-script (car daemon) (cadr daemon) (caddr daemon))))
        app-daemons)
   (if (set:enable-monitoring?)
       (monitoring-service-scripts)
       '())
   (podman-api-service-scripts)))

(define (runit-run-script name)
  (let ((entry (assoc name (service-run-scripts))))
    (and entry (cdr entry))))

;; Package services that come with their own /etc/sv directory.
(define package-services
  '("sshd" "crond" "socklog-unix" "nanoklogd" "openntpd" "dbus" "elogind" "dhcpcd"))

;;; ====== Plan entries ======

(define (services-entries)
  (let* ((scripts (service-run-scripts))
         (service-entries
          (append-map
           (lambda (entry)
             (let ((name (car entry)))
               (list
                (directory-entry (format #f "/etc/sv/~a" name) #:mode #o755)
                (file-entry (format #f "/etc/sv/~a/run" name)
                            (cdr entry)
                            #:mode #o755)
                (symlink-entry (format #f "/etc/runit/runsvdir/default/~a" name)
                               (format #f "/etc/sv/~a" name)))))
           scripts))
         (package-links
          (map (lambda (name)
                 (symlink-entry (format #f "/etc/runit/runsvdir/default/~a" name)
                                (format #f "/etc/sv/~a" name)))
               package-services)))
    (append
     service-entries
     package-links
     (list
      (directory-entry "/etc/sv" #:mode #o755)
      (directory-entry "/etc/runit/runsvdir/default" #:mode #o755)
      (directory-entry (set:log-directory) #:mode #o2755
                       #:owner "root" #:group "alloy")
      (directory-entry "/etc/postgresql" #:mode #o755)
      (directory-entry "/var/lib/postgresql" #:mode #o755
                       #:owner "postgres" #:group "postgres")
      (directory-entry "/var/lib/postgresql/heks-vps" #:mode #o700
                       #:owner "postgres" #:group "postgres")
      (file-entry "/etc/postgresql/heks-vps.conf"
                  (postgresql-conf-text)
                  #:mode #o640 #:owner "postgres" #:group "postgres")
      (file-entry "/etc/postgresql/pg_hba.conf"
                  (postgresql-hba-text)
                  #:mode #o640 #:owner "postgres" #:group "postgres")
      (directory-entry "/etc/ssh/sshd_config.d" #:mode #o755)
      (file-entry "/etc/ssh/sshd_config.d/heks-vps.conf"
                  (sshd-dropin-text)
                  #:mode #o644)
      (directory-entry "/etc/nginx" #:mode #o755)
      (directory-entry "/var/log/nginx" #:mode #o755)
      (directory-entry "/var/cache/nginx" #:mode #o755)
      (file-entry "/etc/heks-vps/jobs/enable-sshd-include.scm"
                  (enable-sshd-include-script)
                  #:mode #o755)))))

;;; services.scm ends here
