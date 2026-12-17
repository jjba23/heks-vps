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
;; the log file descriptors.  Shared service data comes from
;; `(heks-vps core)'.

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
  #:use-module (heks-vps stores)
  #:use-module ((heks-vps core) #:prefix core:)
  #:export (app-daemons
            package-services
            postgresql-conf-text
            postgresql-hba-text
            sshd-dropin-text
            runit-run-script
            service-run-scripts
            services-entries))

;;; ====== Application daemons ======

;; The canonical list lives in `(heks-vps core)' so the runtime restart
;; job and these runit services use the same daemons.  A daemon named in
;; `disabled-app-daemons' is not one of this host's services at all: no /etc/sv
;; directory, no run script, no enable link, and nothing to restart.
(define (app-daemons)
  (core:enabled-app-daemons (set:disabled-app-daemons)))

(define (containerized-daemon? name)
  "Return #t when the daemon NAME runs in a Podman container."
  (and (member name (set:containerized-apps)) #t))

(define (container-state-directory project)
  "Return the directory a containerized PROJECT's image state lives in."
  (string-append "/var/lib/heks-vps/containers/" project))

(define (app-daemon-container-run-script name project)
  "Return the run script of a daemon that runs in its project's image.

The script names the image the pull job has loaded and what the container
mounts: the checkout, whose env.scm and SQLite database the daemon loads, the
clone root, so the clones, artifacts and Artanis' prv/ directory survive a
replaced container, and the state mounts the project's own image reads
(`core:app-container-mounts') - /etc/byggsteg for byggsteg, the checkout at
/etc/<project> for the Artanis applications.  A state mount whose host side is
\".\" is the checkout, whose path only this script knows.  The socket of the
account's Podman API service is mounted by the runtime, which is the only place
that knows the account's uid."
  (let ((checkout (join-path (set:clone-root) project "trunk")))
    (call-script
     'runtime "run-app-daemon-container"
     (format #f "#:log-file ~s~%  #:name ~s~%  #:image ~s~%  #:directory ~s~%  #:user ~s~%  #:state-directory ~s~%  #:mounts '~s~%  #:extra-env '~s~%  #:arguments '~s~%  #:privileged? ~a"
             (service-log-file name)
             name
             (core:app-container-image project)
             checkout
             (set:admin-user)
             (container-state-directory project)
             (append (list (set:clone-root))
                     (map (lambda (mount)
                            (if (string=? (car mount) ".")
                                (string-append checkout ":" (cdr mount))
                                (string-append (car mount) ":" (cdr mount))))
                          (core:app-container-mounts project))
                     ;; The host's package stores and their daemon sockets, for
                     ;; a project whose jobs build with them (byggsteg: nix and
                     ;; guix at the same path on both sides).
                     (core:app-container-host-mount-paths project))
             (core:app-container-environment project)
             (core:app-container-argv-tail project)
             (if (core:app-container-privileged? project) "#t" "#f")))))

(define (app-daemon-run-script name project extra-env)
  (if (containerized-daemon? name)
      (app-daemon-container-run-script name project)
      ;; A daemon that runs from its checkout runs it as the admin account,
      ;; which owns the checkout: as root it wrote root-owned build output
      ;; into an admin-owned tree and git refused the repository outright
      ;; (`repository path ... is not owned by current user').
      (call-script 'runtime "run-app-daemon"
                   (format #f "#:log-file ~s~%  #:directory ~s~%  #:user ~s~%  #:extra-env '~s"
                           (service-log-file name)
                           (join-path (set:clone-root) project "trunk")
                           (set:admin-user)
                           extra-env))))

(define (simple-service-script service procedure)
  (call-script 'runtime procedure
               (format #f "#:log-file ~s" (service-log-file service))))

;;; ====== PostgreSQL ======

(define (postgresql-conf-text)
  (format #f "listen_addresses = '127.0.0.1'
port = 5432
unix_socket_directories = '/run/postgresql'
hba_file = '/etc/postgresql/pg_hba.conf'
max_connections = 100
shared_buffers = ~a
effective_cache_size = ~a
maintenance_work_mem = ~a
work_mem = ~a
wal_level = replica
checkpoint_completion_target = 0.9
# The write-ahead log lives on the Storage Box with the cluster, so it is
# sized for PostgreSQL rather than for a small local disk: a gigabyte before a
# checkpoint is forced and a quarter of that kept between them, with the
# full-page images compressed.  Fewer checkpoints is less write amplification,
# and the space is one the VPS is not paying for.
max_wal_size = ~a
min_wal_size = ~a
wal_compression = on
log_destination = 'stderr'
logging_collector = off
log_min_duration_statement = 1000
log_line_prefix = '%m [%p] '
timezone = '~a'
password_encryption = scram-sha-256
"
          (set:postgresql-shared-buffers)
          (set:postgresql-effective-cache-size)
          (set:postgresql-maintenance-work-mem)
          (set:postgresql-work-mem)
          (set:postgresql-max-wal-size)
          (set:postgresql-min-wal-size)
          (set:timezone)))

(define (postgresql-hba-text)
  "local all all trust
host all all 127.0.0.1/32 scram-sha-256
host all all ::1/128 scram-sha-256
")

(define (on-storage-mount? directory)
  "Return #t when DIRECTORY lives on the Storage Box mount."
  (let ((mount (string-trim-right (set:storage-mount) #\/))
        (path (string-trim-right directory #\/)))
    (or (string=? path mount)
        (string-prefix? (string-append mount "/") path))))

(define (postgresql-data-entry)
  "Return the plan entry for the cluster's directory, when it is local.

On the Storage Box the directory belongs to the CIFS mount: its owner and mode
come from the mount's options, `chmod' on it is refused, and a directory the
filesystem will not take is a staging step that fails on a correct host."
  (let ((data (set:postgresql-data-directory)))
    (if (on-storage-mount? data)
        '()
        (list (directory-entry data #:mode #o700
                               #:owner "postgres" #:group "postgres")))))

(define (postgresql-run-script)
  (let ((data (set:postgresql-data-directory)))
    (call-script 'runtime "run-postgresql-service"
                 (format #f "#:log-file ~s~%  #:data-directory ~s~%  #:conf-file ~s~a"
                         (service-log-file 'postgresql)
                         data
                         core:postgresql-conf-file
                         ;; When the cluster is on the Storage Box the run
                         ;; script waits for the mount before it touches the
                         ;; path: an unmounted path is an empty local directory
                         ;; that `initdb' would happily fill.  The directory
                         ;; itself is what it waits for, and the runtime reads
                         ;; that as "this path or a directory above it is a
                         ;; mount": the box can be mounted on the cluster's own
                         ;; subdirectory - which is what this host does, since
                         ;; the music library beside it wants looser permissions
                         ;; than PostgreSQL accepts - or, on a host with one
                         ;; mount, at the storage mount above it.
                         (if (on-storage-mount? data)
                             (format #f "~%  #:required-mount ~s"
                                     (string-trim-right data #\/))
                             "")))))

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
  (simple-service-script 'nginx "run-nginx-service"))

(define (icecast-run-script)
  (simple-service-script 'icecast "run-icecast-service"))

(define (mpd-run-script)
  (simple-service-script 'mpd "run-mpd-service"))

(define (network-run-script)
  (call-script 'runtime "run-network-service"
               (format #f "#:log-file ~s~%  #:sysctl-conf ~s~%  #:ipv4-rules ~s~%  #:ipv6-rules ~s"
                       (service-log-file 'network)
                       core:network-sysctl-conf
                       core:network-ipv4-rules
                       core:network-ipv6-rules)))

(define (node-exporter-run-script)
  (call-script 'runtime "run-node-exporter-service"
               (format #f "#:log-file ~s~%  #:textfile-dir ~s"
                       (service-log-file 'node-exporter)
                       (set:metrics-directory))))

(define (storage-run-script)
  ;; Void's boot mounts fstab entries with `mount -a -O no_netdev', so an entry
  ;; that needs the network - the Storage Box, whether CIFS or sshfs - is left
  ;; for whoever comes after: this service.  It mounts what fstab has and is not
  ;; mounted yet, and looks again every few minutes, which is also what puts a
  ;; dropped sshfs mount back.
  (call-script 'runtime "run-storage-service"
               (format #f "#:log-file ~s" (service-log-file 'storage))))

(define (enable-sshd-include-script)
  (call-script 'runtime "enable-sshd-include"
               (format #f "#:log-file ~s~%  #:config ~s~%  #:dropin-dir ~s"
                       (service-log-file 'enable-sshd-include)
                       core:sshd-config-path
                       core:sshd-dropin-dir)))

(define (service-run-scripts)
  "Return the (name . script) pairs of every custom runit service."
  (append
   (list
    (cons "nginx" (nginx-run-script))
    (cons "icecast" (icecast-run-script))
    (cons "mpd" (mpd-run-script))
    (cons "postgresql" (postgresql-run-script))
    (cons "heks-vps-network" (network-run-script))
    (cons "heks-vps-storage" (storage-run-script))
    (cons "heks-vps-node-exporter" (node-exporter-run-script)))
   (map (lambda (daemon)
          (cons (car daemon)
                (app-daemon-run-script (car daemon) (cadr daemon) (caddr daemon))))
        (app-daemons))
   (if (set:enable-monitoring?)
       (monitoring-service-scripts)
       '())
   ;; Guix has no runit service of its own: the binary installation writes a
   ;; systemd unit and a sysvinit script, and Void has neither init.  The
   ;; daemon is a service this tree renders, so it is supervised like the
   ;; rest of them.
   (if (set:enable-guix?)
       (list (cons "guix-daemon" (guix-daemon-run-script)))
       '())
   (podman-api-service-scripts)))

(define (runit-run-script name)
  (let ((entry (assoc name (service-run-scripts))))
    (and entry (cdr entry))))

;; Package services that come with their own /etc/sv directory.  Void's nix
;; package ships /etc/sv/nix-daemon with the nixbld accounts and the store
;; directories its install script creates, so a host that installs nix has the
;; service already and only needs it enabled.  A host with `enable-nix?' off
;; has no such directory, and a link to one that does not exist is a service
;; runsv reports as missing on every boot.
(define (package-services)
  "Return the package services this host enables."
  (append '("sshd" "crond" "socklog-unix" "nanoklogd" "openntpd" "dbus"
            "elogind" "dhcpcd")
          (if (set:enable-nix?) '("nix-daemon") '())))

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
               (package-services)))
         ;; A daemon in `disabled-app-daemons' was a service of an earlier
         ;; apply: its enable link and its /etc/sv directory have to go, or
         ;; runsv keeps starting a service the plan no longer renders.  Only
         ;; names that are daemons are removed - a typo in the setting does not
         ;; delete an unrelated service.
         (disabled-entries
          (append-map
           (lambda (name)
             (list (absent-entry (format #f "/etc/runit/runsvdir/default/~a" name))
                   (absent-entry (format #f "/etc/sv/~a" name))))
           (filter (lambda (name) (member name (core:app-daemon-names)))
                   (set:disabled-app-daemons)))))
    (append
     service-entries
     package-links
     disabled-entries
     ;; The cluster's directory is staged only when it is on the local disk;
     ;; on the Storage Box the run script creates it after it has waited for
     ;; the mount.
     (postgresql-data-entry)
     (list
      (directory-entry "/etc/sv" #:mode #o755)
      (directory-entry "/etc/runit/runsvdir/default" #:mode #o755)
      (directory-entry (set:log-directory) #:mode #o2755
                       #:owner "root" #:group "alloy")
      (directory-entry "/etc/postgresql" #:mode #o755)
      (directory-entry "/var/lib/postgresql" #:mode #o755
                       #:owner "postgres" #:group "postgres")
      (file-entry core:postgresql-conf-file
                  (postgresql-conf-text)
                  #:mode #o640 #:owner "postgres" #:group "postgres")
      (file-entry "/etc/postgresql/pg_hba.conf"
                  (postgresql-hba-text)
                  #:mode #o640 #:owner "postgres" #:group "postgres")
      (directory-entry core:sshd-dropin-dir #:mode #o755)
      (file-entry (join-path core:sshd-dropin-dir "heks-vps.conf")
                  (sshd-dropin-text)
                  #:mode #o644)
      (directory-entry "/etc/nginx" #:mode #o755)
      (directory-entry "/var/log/nginx" #:mode #o755)
      (directory-entry "/var/cache/nginx" #:mode #o755)
      (file-entry (job-script-path 'enable-sshd-include)
                  (enable-sshd-include-script)
                  #:mode #o755)))))

;;; services.scm ends here
