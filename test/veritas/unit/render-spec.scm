;; heks-vps - unit tests for the text renderers
;;
;; SPDX-License-Identifier: MIT
;; Copyright © Josep Bigorra <jjbigorra@gmail.com>

;;; Commentary:
;;
;; Every renderer is pure text.  These tests pin down the wolk-jjba
;; functionality that must survive the port to Void Linux: the nginx
;; security and radio settings, the firewall without Minecraft, the
;; backups and prune jobs without Minecraft, the radio streams, the
;; symbanta SQLite backup, the XBPS maintenance and the secrets contract.

;;; Code:

(define-module (veritas unit render-spec)
  #:use-module (veritas veritas)
  #:use-module (ice-9 format)
  #:use-module (ice-9 optargs)
  #:use-module (ice-9 ftw)
  #:use-module (ice-9 popen)
  #:use-module (ice-9 textual-ports)
  #:use-module (srfi srfi-1)
  #:use-module (srfi srfi-11)
  #:use-module (srfi srfi-13)
  #:use-module ((heks-vps settings) #:prefix set:)
  #:use-module (heks-vps plan)
  #:use-module (heks-vps config)
  #:use-module (heks-vps nginx)
  #:use-module (heks-vps certbot)
  #:use-module (heks-vps firewall)
  #:use-module (heks-vps radio)
  #:use-module (heks-vps jobs)
  #:use-module (heks-vps maintenance)
  #:use-module ((heks-vps maintenance-runtime) #:prefix mr:)
  #:use-module (heks-vps secrets)
  #:use-module (heks-vps gfs)
  #:use-module (heks-vps services)
  #:use-module (heks-vps host)
  #:use-module ((heks-vps core) #:prefix core:)
  #:use-module (heks-vps apps)
  #:use-module (heks-vps provision)
  #:use-module (heks-vps iso)
  #:use-module (heks-vps grub)
  #:use-module (heks-vps packages)
  #:use-module (heks-vps monitoring)
  #:use-module (heks-vps stores)
  #:use-module (heks-vps shell)
  #:use-module ((heks-vps htpasswd) #:prefix htpasswd:)
  #:use-module (heks-vps containers)
  #:use-module (heks-vps install)
  #:use-module ((heks-vps runtime) #:prefix rt:)
  #:use-module ((heks-vps cli) #:prefix cli:)
  #:use-module (veritas temp)
  #:export (spec))

(define (contains? text needle)
  (and (string-contains text needle) #t))

(define (tree-files root)
  (let loop ((directory root) (result '()))
    (if (not (file-exists? directory))
        result
        (let walk ((names (sort (filter (lambda (name)
                                         (not (member name '("." ".."))))
                                       (catch #t (lambda () (scandir directory))
                                         (lambda args '())))
                               string<?))
                   (result result))
          (if (null? names)
              result
              (let* ((path (string-append directory "/" (car names)))
                     (st (catch #t (lambda () (lstat path)) (lambda args #f))))
                (cond
                 ((not st) (walk (cdr names) result))
                 ((eq? (stat:type st) 'directory)
                  (walk (cdr names) (loop path result)))
                 (else (walk (cdr names) (cons path result))))))))))

(define (read-entry path entries)
  (let ((entry (find (lambda (entry)
                      (and (eq? (entry-kind entry) 'file)
                           (string=? (entry-path entry) path)))
                    entries)))
    (and entry (entry-content entry))))

(define (nginx-suite)
  (suite "nginx"
    #:concurrent? #f
    (test "TLS, HTTP/2 and HTTP/3 Are Configured"
      (let ((conf (nginx-conf-text)))
        (assert-true (contains? conf "listen 443 ssl;")
          #:name "HTTPS is configured")
        (assert-true (contains? conf "listen 443 quic;")
          #:name "QUIC is configured")
        (assert-true (contains? conf "http2 on;")
          #:name "HTTP/2 is enabled")
        (assert-true (contains? conf "Alt-Svc")
          #:name "The HTTP/3 advertisement is present")))
    (test "The Security Headers Are Present"
      (let ((conf (nginx-conf-text)))
        (assert-true (contains? conf "Strict-Transport-Security")
          #:name "HSTS is sent")
        (assert-true (contains? conf "X-Content-Type-Options")
          #:name "No-sniff is sent")))
    (test "The Radio Is Proxied"
      (let ((conf (nginx-conf-text)))
        (assert-true (contains? conf "upstream radio-icecast")
          #:name "The Icecast upstream is declared")
        (assert-true (contains? conf "/radio/")
          #:name "The radio paths are proxied")))
    (test "The Dashboard Is Proxied To Its Container"
      ;; The dashboard is its own image now: an nginx carrying the Vite bundle
      ;; on 127.0.0.1:50056.  `symbanta.<primary>' proxies to it instead of
      ;; serving /srv/symbanta.<primary> from the host's disk.
      (let ((conf (nginx-conf-text)))
        (assert-true (contains? conf "upstream symbanta-dashboard-proxy")
          #:name "The dashboard upstream is declared")
        (assert-true (contains? conf "server 127.0.0.1:50056;")
          #:name "on the loopback port the image's nginx listens on")
        (assert-true (contains? conf "proxy_pass http://symbanta-dashboard-proxy")
          #:name "The vhost proxies to it")
        (assert-equal #:expect #f
          #:got (contains? conf (format #f "/srv/symbanta.~a" (set:primary-domain)))
          #:name "and /srv/symbanta.<primary> is no longer a web root")))
    (test "The Directories Nginx Serves From Are the Admin Account's"
      ;; A project's deploy writes the site it built into them: jointhefreeworld's
      ;; `maak deploy' ends in `cp -r public/* /srv/http/jointhefreeworld.org/'.
      ;; The entries are chowned when they are staged, and `apply' stages the
      ;; whole plan again after `xbps-install' - so a root-owned entry here put
      ;; root back on the web root a minute after `create-accounts' had given
      ;; it to the deploy's account.
      (let* ((served (cons (set:web-root) (nginx-static-roots)))
             (directories (filter (lambda (entry)
                                    (and (eq? (entry-kind entry) 'directory)
                                         (member (entry-path entry) served)))
                                  (nginx-entries))))
        (assert-true (> (length directories) 1)
          #:name "nginx's plan entries include the directories it serves from")
        (for-each
         (lambda (entry)
           (assert-equal #:expect (set:admin-user)
             #:got (entry-owner entry)
             #:name (format #f "~a belongs to the admin account"
                            (entry-path entry)))
           (assert-equal #:expect "users"
             #:got (entry-group entry)
             #:name (format #f "~a's group is users" (entry-path entry))))
         directories)
        (assert-true
         (if (member (set:web-root) (map entry-path directories)) #t #f)
         #:name "The web root a deploy writes into is one of them")))
    (test "Minimal nginx Keeps Only the Core Vhosts"
      (let ((full (nginx-conf-text))
            (minimal (nginx-conf-text #:minimal-conf #t)))
        (assert-true (contains? full "byggsteg.jointhefreeworld.org")
          #:name "The full config has the application vhosts")
        (assert-equal #:expect #f
          #:got (contains? minimal "byggsteg.jointhefreeworld.org")
          #:name "The minimal config omits them")
        (assert-true (contains? minimal "prometheus.jointhefreeworld.org")
          #:name "But keeps the metrics vhost")
        (assert-true (contains? minimal "listen 443 ssl;")
          #:name "The minimal config still has TLS server blocks")
        (assert-true (contains? minimal
                                (format #f "server_name ~a"
                                        (set:primary-domain)))
          #:name "The main site is served by the minimal config")))
    (test "Every Certificate Is Declared"
      (let ((certs (nginx-certificates)))
        (assert-true (any (lambda (cert)
                            (string=? (car cert) "jointhefreeworld.org"))
                          certs)
          #:name "The main domain has a certificate")
        (assert-true (any (lambda (cert)
                            (equal? (cdr cert)
                                    '("jointhefreeworld.org" "www.jointhefreeworld.org")))
                          certs)
          #:name "The main certificate carries the www alias")))
    (test "www Aliases and Web Root Follow Settings"
      (parameterize ((set:nginx-sites '("example.org" "ex2.org" "ex2.org:www"))
                     (set:web-root "/srv/custom-http"))
        (let ((certs (nginx-certificates))
              (conf (nginx-conf-text #:minimal-conf #f)))
          (assert-equal #:expect '("example.org")
            #:got (cdr (assoc "example.org" certs))
            #:name "A bare site gets no www alias")
          (assert-equal #:expect '("ex2.org" "www.ex2.org")
            #:got (cdr (assoc "ex2.org" certs))
            #:name "A :www site gets its alias")
          (assert-true (contains? conf "server_name example.org ex2.org www.ex2.org;")
            #:name "The HTTP server block lists each alias once")
          (assert-true (contains? conf "server_name ex2.org;")
            #:name "The site block binds the bare domain")
          (assert-true (contains? conf "server_name www.ex2.org;")
            #:name "A separate block binds the www alias")
          (assert-true (contains? conf "return 301 https://ex2.org$request_uri;")
            #:name "The www alias redirects to the bare domain")
          (assert-equal #:expect #f #:got (contains? conf "www.example.org")
            #:name "A bare site gets no www server block")
          (assert-true (contains? conf "root /srv/custom-http;")
            #:name "The challenge and metrics roots follow web-root")
          (assert-equal #:expect #f #:got (contains? conf "/srv/http")
            #:name "No default web root is left behind"))))))

(define (firewall-suite)
  (suite "Firewall and sysctl"
    #:concurrent? #f
    (test "Minecraft's Port Is Gone"
      (let ((v4 (iptables-rules-v4))
            (v6 (iptables-rules-v6)))
        (assert-equal #:expect #f #:got (contains? v4 "25565")
          #:name "IPv4 has no Minecraft port")
        (assert-equal #:expect #f #:got (contains? v6 "25565")
          #:name "IPv6 has no Minecraft port")))
    (test "SSH, HTTP, HTTPS and Radio Are Open"
      (let ((v4 (iptables-rules-v4))
            (v6 (iptables-rules-v6)))
        (for-each (lambda (needle)
                    (assert-true (contains? v4 needle)
                      #:name (format #f "IPv4 accepts ~a" needle)))
                  '("--dport 2323 -j ACCEPT"
                    "--dport 80 -j ACCEPT"
                    "--dport 443 -j ACCEPT"
                    "--dport 6600 -j ACCEPT"
                    "--dport 6690 -j ACCEPT"))
        (assert-true (contains? v6 "--dport 2323 -j ACCEPT")
          #:name "IPv6 accepts SSH")))
    (test "The Hardening List Is Applied"
      (let ((conf (sysctl-conf-text)))
        (assert-true (contains? conf "kernel.kptr_restrict = 2")
          #:name "kptr_restrict is set")
        (assert-true (contains? conf "kernel.unprivileged_bpf_disabled = 1")
          #:name "unprivileged BPF is disabled")
        (assert-true (contains? conf "net.ipv4.tcp_syncookies = 1")
          #:name "SYN cookies are enabled")))))

(define (radio-suite)
  (suite "Radio"
    #:concurrent? #f
    (test "Two Streams Are Encoded"
      (assert-equal #:expect '("radio.opus" "radio-low.opus")
        #:got (map car radio-streams)
        #:name "Opus high and Opus low"))
    (test "Every Stream Uses an Encoder Void's MPD Carries"
      ;; Void's mpd package builds `null vorbis opus twolame wave flac' and no
      ;; `lame': a stream naming an encoder the host does not have makes mpd
      ;; refuse the whole configuration (`No such encoder: lame').
      (let ((available '("null" "vorbis" "opus" "twolame" "wave" "flac")))
        (for-each (lambda (stream)
                    (assert-true (if (member (cadr stream) available) #t #f)
                      #:name (format #f "~a encodes with ~a, which Void's mpd has"
                                     (car stream) (cadr stream))))
                  radio-streams)))
    (test "MPD Sends to Both Mounts"
      (let ((conf (radio-mpd-config-text #:source-password "src"
                                          #:admin-password "adm"
                                          #:read-password "read")))
        (for-each (lambda (mount)
                    (assert-true (contains? conf (format #f "mount \"/~a\"" mount))
                      #:name (format #f "MPD encodes ~a" mount)))
                  '("radio.opus" "radio-low.opus"))
        (assert-true (not (contains? conf "encoder \"lame\""))
          #:name "No output asks for the lame encoder")))
    (test "MPD Passwords Are Escaped"
      (let ((conf (radio-mpd-config-text #:source-password "src"
                                          #:admin-password "a\"b\\c"
                                          #:read-password "r\"q")))
        (assert-true (contains? conf "password \"a\\\"b\\\\c@read,add,control,admin\"")
          #:name "Quotes and backslashes in the admin password are escaped")
        (assert-true (contains? conf "password \"r\\\"q@read,add,control\"")
          #:name "Quotes in the read password are escaped")))
    (test "Each Daemon Can Read Its Own Configuration"
      ;; The plan is what stages the files, so the plan says whose they are:
      ;; staged as root:root 0640 mpd answered `Failed to open
      ;; "/etc/mpd.conf": Permission denied' and icecast `I/O error:
      ;; Permission denied: /etc/icecast.xml' on every start.
      (let* ((entries (radio-entries #:source-password "src"
                                     #:admin-password "adm"
                                     #:mpd-password "m"
                                     #:read-password "r"))
             (file (lambda (path)
                     (find (lambda (entry)
                             (and (eq? (entry-kind entry) 'file)
                                  (string=? (entry-path entry) path)))
                           entries))))
        (for-each
         (lambda (spec)
           (let* ((path (car spec))
                  (owner (cadr spec))
                  (group (caddr spec))
                  (entry (file path)))
             (assert-equal #:expect owner #:got (entry-owner entry)
               #:name (format #f "~a belongs to ~a" path owner))
             (assert-equal #:expect group #:got (entry-group entry)
               #:name (format #f "and its group is ~a" group))
             (assert-equal #:expect #o640 #:got (entry-mode entry)
               #:name (format #f "~a is mode 0640" path))))
         '(("/etc/mpd.conf" "mpd" "mpd")
           ("/etc/icecast.xml" "icecast" "icecast")))))
    (test "Icecast Reads the Passwords and Port"
      (let ((xml (icecast-config-text #:source-password "src"
                                       #:admin-password "adm")))
        (assert-true (contains? xml "<source-password>src</source-password>")
          #:name "The source password is rendered")
        (assert-true (contains? xml "<port>6690</port>")
          #:name "Icecast listens on 6690")))
    (test "The Health Check Is a Guile Runtime Job"
      (let ((script (radio-health-script)))
        (assert-true (contains? script "#!/usr/bin/env -S guile")
          #:name "The health check has a Guile shebang")
        (assert-true (contains? script "(heks-vps runtime)")
          #:name "The health check calls the runtime module")
        (assert-true (contains? script "radio-health")
          #:name "The runtime radio check is called")
        (assert-true (contains? script "#:restart-after 3")
          #:name "The restart threshold is passed")
        (assert-equal #:expect #f #:got (contains? script "#!/bin/sh")
          #:name "No shell script is generated")))))

(define (jobs-suite)
  (suite "Backups and maintenance"
    #:concurrent? #f
    (test "The Backup List Has No Minecraft"
      (let ((names (map car (backup-jobs))))
        (assert-equal #:expect #f
          #:got (any (lambda (name)
                       (and (string-contains (symbol->string name) "minecraft") #t))
                     names)
          #:name "No backup job is named minecraft")
        (assert-true (if (memq 'backup-wikimusic names) #t #f)
          #:name "WikiMusic is backed up")
        (assert-true (if (memq 'backup-symbanta names) #t #f)
          #:name "symbanta is backed up")
        (assert-true (if (memq 'backup-torikomi names) #t #f)
          #:name "Torikomi is backed up")))
    (test "Backup Jobs Follow backup-projects"
      (parameterize ((set:backup-projects '("wikimusic" "custom-app")))
        (let* ((jobs (backup-jobs))
               (names (map car jobs))
               (script (caddr (assoc 'backup-custom-app jobs))))
          (assert-equal #:expect
            '(backup-wikimusic prune-wikimusic backup-custom-app prune-custom-app)
            #:got names
            #:name "Only the configured projects get backup and prune jobs")
          (assert-equal #:expect #f
            #:got (if (memq 'backup-symbanta names) #t #f)
            #:name "Unconfigured projects get no jobs")
          (assert-true (contains? script "/custom-app/trunk")
            #:name "An unknown project backs up its checkout")
          (assert-true (contains? script "\".\"")
            #:name "An unknown project includes its whole checkout")
          (for-each
           (lambda (bad)
             (assert-true
              (catch #t
                (lambda ()
                  (parameterize ((set:backup-projects (list bad)))
                    (backup-jobs))
                  #f)
                (lambda args #t))
              #:name (format #f "Reject backup project name ~s" bad)))
           '(".." "../evil" "with space" "line\nbreak" "semi;colon"
             "-leading")))))
    (test "Auto-Upgrade Runs as Root on the Checkout"
      (let ((script (auto-upgrade-script)))
        (assert-true (contains? script
                                (format #f "#:checkout-directory ~s"
                                        (set:checkout-directory)))
          #:name "The cron job names the checkout directory")
        (assert-equal #:expect #f #:got (contains? script "#:admin-user")
          #:name "The root job does not run an admin-owned checkout")
        (assert-true
         (contains? (read-entry "/etc/cron.d/heks-vps" (jobs-entries))
                    "*/15 * * * * root /etc/heks-vps/jobs/auto-upgrade.scm")
         #:name "The job asks every quarter of an hour for a new release")))
    (test "symbanta's Database Is Backed Up From Its State Directory"
      (let ((script (caddr (assoc 'backup-symbanta (backup-jobs)))))
        (assert-true (contains? script "backup-project")
          #:name "The Scheme runtime archive job is called")
        (assert-true (contains? script "\"symbanta.db\"")
          #:name "The SQLite database is snapshotted with `.backup'")
        (assert-true (contains? script "\"/etc/symbanta\"")
          #:name "from the state directory the image mounts")
        (assert-equal #:expect #f #:got (contains? script "pg_dumpall")
          #:name "No PostgreSQL dump: the database is a SQLite file")
        (assert-equal #:expect #f #:got (contains? script "#!/bin/sh")
          #:name "The job is not a shell script")))
    (test "The Cron Files Are Produced"
      (let ((jobs (jobs-entries)))
        (assert-equal #:expect 1
          #:got (length (filter (lambda (entry)
                                  (and (eq? (entry-kind entry) 'file)
                                       (string=? (entry-path entry) "/etc/cron.d/heks-vps")))
                                jobs))
          #:name "One heks-vps cron file is produced")))
    (test "The Upload Runs as Backer-Upper"
      (let ((cron (read-entry "/etc/cron.d/heks-vps" (jobs-entries))))
        (assert-true (contains? cron "58 * * * * backer-upper")
          #:name "backup-upload is scheduled hourly as backer-upper")
        (assert-true (contains? cron "backup-upload.scm")
          #:name "The upload Scheme script is scheduled")
        (assert-equal #:expect #f #:got (contains? cron ">>")
          #:name "Cron does not use shell redirection")))
    (test "The Upload Never Deletes From the Storage Box"
      (let ((argv (rt:backup-upload-argv "/heks-vps-backups"
                                         "wolkenschlosslagerung"
                                         "heks-vps-backups")))
        (assert-equal #:expect #f #:got (member "--delete" argv)
          #:name "rsync runs without --delete: the box is a store, not a mirror")
        (assert-equal #:expect #f #:got (member "--delete-excluded" argv)
          #:name "and nothing else in the argv deletes either")
        (assert-equal #:expect #t #:got (and (member "/archive" argv) #t)
          #:name "the archive tree the GFS run owns is excluded")
        (assert-equal #:expect "/heks-vps-backups/"
          #:got (list-ref argv (- (length argv) 2))
          #:name "the trailing slash keeps rsync from nesting the directory")))
    (test "Maintenance Replaces Guix GC with XBPS Cleanup"
      (let ((xbps (xbps-clean-script))
            (entries (maintenance-entries)))
        (assert-true (contains? xbps "heks-vps maintenance-runtime")
          #:name "The maintenance runtime is called")
        (assert-true (contains? xbps "xbps-clean")
          #:name "The xbps cleanup job is called")
        (assert-true (contains? xbps "/var/cache/xbps")
          #:name "The XBPS cache path is passed")
        (assert-true
         (any (lambda (entry)
                (and (eq? (entry-kind entry) 'file)
                     (string=? (entry-path entry) "/etc/cron.d/heks-vps-maintenance")))
              entries)
          #:name "The maintenance cron file is rendered")))
    (test "GFS Markers Use the Shared Atomic Writer"
      (let ((directory (make-temporary-directory "heks-vps-gfs-marker")))
        (dynamic-wind
          (lambda () #t)
          (lambda ()
            (assert-true
             (write-run-marker '(("wikimusic" . 2))
                               #:directory directory #:now 1234)
             #:name "The marker is written")
            (assert-equal #:expect "1234\n"
              #:got (call-with-input-file
                        (string-append directory "/last-success")
                        get-string-all)
              #:name "The last-success timestamp is recorded")
            (assert-equal #:expect "wikimusic 2\n"
              #:got (call-with-input-file
                        (string-append directory "/archive-counts")
                        get-string-all)
              #:name "The archive counts are recorded"))
          (lambda () (remove-directory-tree directory)))))
    (test "GFS Runs From the Maintenance Cron File"
      (let* ((entries (maintenance-entries))
             (cron (find (lambda (entry)
                           (and (eq? (entry-kind entry) 'file)
                                (string=? (entry-path entry) "/etc/cron.d/heks-vps-maintenance")))
                         entries))
             (job (read-entry "/etc/heks-vps/jobs/gfs-backup.scm" entries)))
        (assert-true (contains? (entry-content cron) "/etc/heks-vps/jobs/gfs-backup.scm")
          #:name "GFS retention is scheduled")
        (assert-true (contains? job "(heks-vps runtime)")
          #:name "The GFS job is a Scheme runtime script")
        (assert-true (contains? job "gfs")
          #:name "It runs the gfs --apply command")))
    (test "Maintenance Runtime Verifies a Valid Encrypted Archive"
      (let* ((directory (make-temporary-directory "heks-vps-verify-spec"))
             (source (string-append directory "/source"))
             (backup-root (string-append directory "/backups"))
             (project (string-append backup-root "/demo"))
             (metrics-directory (string-append directory "/metrics"))
             (archive-tar (string-append directory "/demo.tar.gz"))
             (archive (string-append project "/demo.tar.gz.enc"))
             (password-file (string-append directory "/password")))
        (dynamic-wind
          (lambda () #t)
          (lambda ()
            (core:mkdir-p source)
            (core:mkdir-p project)
            (core:write-file-atomic (string-append source "/hello.txt") "hello\n")
            (core:write-file-atomic password-file "test-secret\n")
            (assert-equal #:expect 0
              #:got (rt:run-command
                     (list "tar" "-czf" archive-tar "-C" source "hello.txt"))
              #:name "The test archive is created")
            (assert-equal #:expect 0
              #:got (rt:run-command
                     (list "openssl" "enc" "-aes-256-cbc" "-salt"
                           "-pbkdf2" "-iter" "100000"
                           "-in" archive-tar "-out" archive
                           "-pass" (string-append "file:" password-file)))
              #:name "The test archive is encrypted")
            (let-values (((hash-code hash-output)
                          (rt:run-capture (list "sha256sum" archive))))
              (assert-equal #:expect 0 #:got hash-code
                #:name "The test archive is hashed")
              (core:write-file-atomic
               (string-append archive ".sha256")
               (format #f "~a  demo.tar.gz.enc\n"
                       (car (string-split (string-trim-both hash-output) #\space)))))
            (let ((status
                   (parameterize ((current-output-port (open-output-string))
                                  (current-error-port (open-output-string)))
                     (mr:verify-backups
                      #:log-file #f
                      #:backup-root backup-root
                      #:password-file password-file
                      #:metrics-directory metrics-directory))))
              (assert-equal #:expect 0 #:got status
                #:name "A valid archive verifies"))
            (assert-true
             (contains? (core:read-file-safe
                         (string-append metrics-directory
                                        "/heks_vps_backup_verify.prom"))
                        "heks_vps_backup_verified_timestamp_seconds{project=\"demo\"} ")
             #:name "The verification metric names the project"))
          (lambda () (remove-directory-tree directory)))))
    (test "A Backup Archives the Deployment's env.scm and Leaves Out What Is Not There"
      (let* ((directory (make-temporary-directory "heks-vps-backup-includes"))
             (state (string-append directory "/state"))
             (dest (string-append directory "/backups"))
             (password-file (string-append directory "/password"))
             (plain (string-append directory "/plain.tar.gz"))
             (output (open-output-string)))
        (dynamic-wind
          (lambda () #t)
          (lambda ()
            (core:mkdir-p state)
            (core:write-file-atomic (string-append state "/env.scm")
                                    "(define demo-secret \"s\")\n")
            (core:write-file-atomic (string-append state "/demo.db")
                                    "database\n")
            (core:write-file-atomic password-file "test-secret\n")
            (assert-equal #:expect 0
              #:got (parameterize ((current-output-port output)
                                   (current-error-port output))
                      (rt:backup-project
                       #:log-file #f
                       #:pwd state
                       #:dest-dir dest
                       #:name "demo-backup"
                       #:includes '("env.scm" "no-such-file.scm")
                       #:sqlite-dbs '()
                       #:password-file password-file))
              #:name "The backup succeeds even though one include is missing")
            (assert-true (contains? (get-output-string output)
                                    "has no no-such-file.scm, left out")
              #:name "and it says which name it left out")
            (let* ((archive-name (car (sort (scandir
                                             dest
                                             (lambda (name)
                                               (not (member name
                                                            '("." "..")))))
                                            string<?)))
                   (archive (string-append dest "/" archive-name)))
              (assert-equal #:expect 0
                #:got (rt:run-command
                       (list "openssl" "enc" "-d" "-aes-256-cbc" "-salt"
                             "-pbkdf2" "-iter" "100000"
                             "-in" archive "-out" plain
                             "-pass" (string-append "file:" password-file)))
                #:name "The archive decrypts with the deployment's password")
              (let-values (((code listing)
                            (rt:run-capture (list "tar" "-tzf" plain))))
                (assert-equal #:expect 0 #:got code
                  #:name "The decrypted archive lists")
                (assert-true (if (string-contains listing "env.scm") #t #f)
                  #:name "The deployment's env.scm is in the archive")
                (assert-true (if (string-contains listing "no-such-file.scm")
                                 #f #t)
                  #:name "and the name that was not there is not")))
            ;; A state directory with nothing in it is not an archive with
            ;; nothing in it: the job fails and says why.
            (let ((empty (string-append directory "/empty"))
                  (nothing-output (open-output-string)))
              (core:mkdir-p empty)
              (assert-equal #:expect 1
                #:got (parameterize ((current-output-port nothing-output)
                                     (current-error-port nothing-output))
                        (rt:backup-project
                         #:log-file #f
                         #:pwd empty
                         #:dest-dir dest
                         #:name "empty-backup"
                         #:includes '("env.scm")
                         #:sqlite-dbs '()
                         #:password-file password-file))
                #:name "A directory with nothing to archive fails the backup")
              (assert-true (contains? (get-output-string nothing-output)
                                      "nothing to archive")
                #:name "and the failure names what was missing")))
          (lambda () (remove-directory-tree directory)))))))

(define (secrets-gfs-suite)
  (suite "Secrets and GFS"
    #:concurrent? #f
    (test "Base64 Matches RFC 4648"
      (assert-equal #:expect "Zm9vYmFy" #:got (base64-encode-string "foobar")
        #:name "foobar")
      (assert-equal #:expect "Zm9v" #:got (base64-encode-string "foo")
        #:name "Padding with one =")
      (assert-equal #:expect "Zm8=" #:got (base64-encode-string "fo")
        #:name "Padding with two ="))
    (test "auth.json Carries the Registry Login"
      (let ((json (registry-auth-json "docker.io" "jjba23" "token")))
        (assert-true (contains? json "\"docker.io\"")
          #:name "The registry is named")
        (assert-true (contains? json (base64-encode-string "jjba23:token"))
          #:name "The auth field is base64 of user:token")))
    (test "A Fresh Archive Is Kept as Son"
      (let ((archive (cons 1000000000 "wikimusic-1000000000.tar.gz.enc")))
        (let-values (((kept deleted)
                      (gfs-plan (list archive) #:now 1000000000)))
          (assert-equal #:expect (list (list archive 'son))
            #:got kept
            #:name "The only archive is kept")
          (assert-equal #:expect '() #:got deleted
            #:name "Nothing is deleted"))))
    (test "An Expired Archive Is Deleted"
      (let* ((now 1000000000)
             (old (cons (- now (* 400 86400))
                        "old-1.tar.gz.enc")))
        (let-values (((kept deleted)
                      (gfs-plan (list old) #:now now)))
          (assert-true (null? kept)
            #:name "An archive older than a year is not kept")
          (assert-equal #:expect (list old) #:got deleted
            #:name "And it is in the delete list"))))
    (test "The Mirror Is Only Pruned of What the Archive Tree Holds"
      (let* ((now 1000000000)
             (old (cons (- now (* 10 86400)) "wikimusic-old.tar.gz.enc"))
             (fresh (cons (- now (* 2 86400)) "wikimusic-fresh.tar.gz.enc")))
        (assert-equal #:expect (list old)
          #:got (mirror-prune-plan (list fresh old) (list old)
                                   #:now now #:keep-days 7)
          #:name "An archive past the window that the archive tree holds leaves the mirror")
        (assert-equal #:expect '()
          #:got (mirror-prune-plan (list fresh old) '() #:now now #:keep-days 7)
          #:name "An archive the archive tree does not hold stays in the mirror")
        (assert-equal #:expect '()
          #:got (mirror-prune-plan (list fresh) (list fresh)
                                   #:now now #:keep-days 7)
          #:name "A fresh archive stays in the mirror even when it was promoted")))
    (test "A Retention Run With Pruning Off Deletes Nothing"
      (let* ((now 1000000000)
             (old-name (format #f "wikimusic-~a.tar.gz.enc"
                               (- now (* 400 86400))))
             (mirror-directory "heks-vps-backups/wikimusic")
             (deleted '())
             (copied '())
             (remote (make-remote
                      (lambda (directory)
                        (if (string=? directory mirror-directory)
                            (list old-name)
                            '()))
                      (lambda (from to)
                        (set! copied (cons (cons from to) copied))
                        0)
                      (lambda (paths)
                        (set! deleted (append deleted paths))
                        0)
                      (lambda (directory) #t)))
             (port (open-output-string)))
        (run-gfs! remote #:projects '("wikimusic") #:root "heks-vps-backups"
                  #:apply? #t #:now now #:port port
                  #:prune? #f #:mirror-keep-days #f)
        (assert-equal #:expect '() #:got deleted
          #:name "No archive is deleted from the box")
        (assert-true (pair? copied)
          #:name "The newest archive is still promoted into the archive tree")
        (assert-true (contains? (get-output-string port) "gfs-prune? is #f")
          #:name "The report says the archive was kept although it is past its window")))
    (test "A Retention Run With Pruning On Deletes the Expired Archive"
      (let* ((now 1000000000)
             (old-name (format #f "wikimusic-~a.tar.gz.enc"
                               (- now (* 400 86400))))
             (mirror-directory "heks-vps-backups/wikimusic")
             (archive-directory "heks-vps-backups/archive/wikimusic")
             (deleted '())
             (remote (make-remote
                      (lambda (directory)
                        (cond ((string=? directory mirror-directory)
                               (list old-name))
                              ((string=? directory archive-directory)
                               (list old-name))
                              (else '())))
                      (lambda (from to) 0)
                      (lambda (paths)
                        (set! deleted (append deleted paths))
                        0)
                      (lambda (directory) #t)))
             (port (open-output-string)))
        (run-gfs! remote #:projects '("wikimusic") #:root "heks-vps-backups"
                  #:apply? #t #:now now #:port port
                  #:prune? #t #:mirror-keep-days #f)
        (assert-equal #:expect (let ((path (string-append archive-directory
                                                          "/" old-name)))
                                 (list path (string-append path ".sha256")))
          #:got deleted
          #:name "The expired archive and its checksum leave the archive tree")
        (assert-true (contains? (get-output-string port) "[DELETE]")
          #:name "The report names the deletion")))
    (test "The Report Names the Son Window It Was Given"
      ;; The window is a setting; a report that says "< 7 days old" on a host
      ;; that keeps a month of sons argues with its own plan.
      (let* ((now 1000000000)
             (name (format #f "wikimusic-~a.tar.gz.enc" now))
             (remote (make-remote
                      (lambda (directory)
                        (if (string=? directory "heks-vps-backups/wikimusic")
                            (list name)
                            '()))
                      (lambda (from to) 0)
                      (lambda (paths) 0)
                      (lambda (directory) #t)))
             (port (open-output-string)))
        (run-gfs! remote #:projects '("wikimusic") #:root "heks-vps-backups"
                  #:apply? #f #:now now #:port port
                  #:son-days 30 #:prune? #t #:mirror-keep-days #f)
        (assert-true (contains? (get-output-string port) "son (< 30 days old)")
          #:name "the sentence names the window it was given, not the default 7")))
    (test "The SSH Drop-In Locks SSH Down"
      (let ((conf (sshd-dropin-text)))
        (assert-true (contains? conf "PasswordAuthentication no")
          #:name "Passwords are disabled")
        (assert-true (contains? conf "PermitRootLogin prohibit-password")
          #:name "Root only uses a key")
        (assert-true (contains? conf "X11Forwarding no")
          #:name "X11 forwarding is off")
        (assert-true (contains? conf "Port 2323")
          #:name "SSH listens on 2323")))))

(define (parity-iso-suite)
  (suite "Parity and ISO"
    #:concurrent? #f
    (test "Host Identity Entries Are Generated in Scheme"
      (let* ((entries (host-entries))
             (script (read-entry "/etc/heks-vps/jobs/configure-host.scm" entries)))
        (assert-true (if (read-entry "/etc/hostname" entries) #t #f)
          #:name "The hostname file is planned")
        (assert-true
         (if (find (lambda (entry)
                     (and (eq? (entry-kind entry) 'symlink)
                          (string=? (entry-path entry) "/etc/localtime")))
                   entries)
             #t #f)
          #:name "The timezone symlink is planned")
        (assert-true (contains? script "(heks-vps runtime)")
          #:name "The configure-host job calls the runtime")
        (assert-true (contains? script "configure-host")
          #:name "It applies the host identity")))
    (test "Host Logic Is Shared and Applied by the Runtime"
      (let* ((directory (make-temporary-directory "heks-vps-host-spec"))
             (hostname-file (string-append directory "/hostname"))
             (hosts-file (string-append directory "/hosts"))
             (localtime-file (string-append directory "/localtime"))
             (locale-conf-file (string-append directory "/locale.conf"))
             (libc-locales-file (string-append directory "/libc-locales"))
             (old-path (getenv "PATH")))
        (dynamic-wind
          (lambda () #t)
          (lambda ()
            (call-with-output-file libc-locales-file
              (lambda (port)
                (display "# en_US.UTF-8 UTF-8\n# es_ES.UTF-8 UTF-8\n# de_DE.UTF-8 UTF-8\n"
                         port)))
            (setenv "PATH" "/nonexistent-heks-vps-bin")
            (let ((status
                   (parameterize ((current-output-port (open-output-string)))
                     (rt:configure-host
                      #:hostname "heks-test"
                      #:timezone "UTC"
                      #:locale "en_US.utf8"
                      #:locales '("en_US.UTF-8" "es_ES.utf8")
                      #:log-file #f
                      #:hostname-file hostname-file
                      #:hosts-file hosts-file
                      #:localtime-file localtime-file
                      #:locale-conf-file locale-conf-file
                      #:libc-locales-file libc-locales-file))))
              (assert-equal #:expect 0 #:got status
                #:name "The runtime applies the host configuration")
              (assert-equal #:expect "heks-test\n"
                #:got (call-with-input-file hostname-file get-string-all)
                #:name "The hostname file uses the shared text helper")
              (assert-true
               (contains? (call-with-input-file hosts-file get-string-all)
                          "127.0.1.1\theks-test\n")
                #:name "The hosts file uses the shared text helper")
              (assert-equal #:expect "LANG=en_US.UTF-8\n"
                #:got (call-with-input-file locale-conf-file get-string-all)
                #:name "The locale file normalizes the codeset")
              (assert-equal #:expect "/usr/share/zoneinfo/UTC"
                #:got (readlink localtime-file)
                #:name "The timezone link uses the shared target helper")
              (let ((locales (call-with-input-file libc-locales-file get-string-all)))
                (assert-true (contains? locales "en_US.UTF-8 UTF-8\n")
                  #:name "The requested en_US locale is enabled")
                (assert-true (contains? locales "es_ES.UTF-8 UTF-8\n")
                  #:name "The requested es_ES locale is enabled")
                (assert-true (contains? locales "# de_DE.UTF-8 UTF-8\n")
                  #:name "Other locales stay commented"))))
          (lambda ()
            (if old-path (setenv "PATH" old-path) (unsetenv "PATH"))
            (remove-directory-tree directory)))))
    (test "Shared Core Helpers Keep One Implementation"
      (let* ((directory (make-temporary-directory "heks-vps-core-spec"))
             (value-file (string-append directory "/nested/value.txt")))
        (dynamic-wind
          (lambda () #t)
          (lambda ()
            (core:write-file-atomic value-file "42 seconds\n")
            (assert-equal #:expect 42
              #:got (core:first-token-number value-file 0)
              #:name "The shared token reader parses the first number")
            (assert-equal #:expect "42 seconds"
              #:got (rt:read-first-line value-file)
              #:name "Runtime re-exports the shared file reader")
            (assert-equal #:expect "a\\\"b\\nc"
              #:got (core:escape-label "a\"b\nc")
              #:name "The shared metric label escaper escapes quotes and newlines")
            (assert-true (equal? (app-daemons) core:app-daemons)
              #:name "Services and core share the application daemon list")
            (assert-true (equal? (app-daemons) (core:enabled-app-daemons '()))
              #:name "With nothing disabled the services are the whole list")
            (assert-equal #:expect (map car (app-daemons))
              #:got (core:app-daemon-names)
              #:name "Runtime restart names come from the same daemon list")
            (assert-equal #:expect '("joe" "byggsteg-runner")
              #:got core:default-podman-users
              #:name "Maintenance defaults are defined in one place"))
          (lambda () (remove-directory-tree directory)))))
    (test "Application Checkouts Mirror Wolk"
      (let* ((entries (apps-entries))
             (script (read-entry "/etc/heks-vps/jobs/clone-applications.scm" entries)))
        (assert-true (> (length (application-repositories)) 20)
          #:name "The full application repository list is configured")
        (assert-true
          (contains? (cdr (assoc "byggsteg" (application-repositories)))
                     "github.com/jjba23/byggsteg")
          #:name "A project mirrored on GitHub is cloned from GitHub")
        (assert-true
          (contains? (cdr (assoc "consceal" (application-repositories)))
                     "codeberg.org")
          #:name "A project not mirrored on GitHub stays on Codeberg")
        (assert-true (contains? script "(heks-vps runtime)")
          #:name "The clone job calls the runtime")
        (assert-true (contains? script "clone-applications")
          #:name "It clones missing checkouts")
        (assert-true (contains? script
                                (format #f "#:owner ~s" (set:admin-user)))
          #:name "It hands cloned projects to the admin user")))
    (test "ISO Include Tree Contains the Guile Provision Service"
      (let* ((root (make-temporary-directory "heks-vps-iso-include"))
             (ssh-key "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAITestKey test@example"))
        (dynamic-wind
          (lambda () #t)
          (lambda ()
            (let ((count (render-iso root #:ssh-keys (list ssh-key)
                                     #:target-disk "auto"
                                     #:after-action 'poweroff)))
              (assert-true (> count 50)
                #:name "The ISO include tree is complete")
              (let ((run (call-with-input-file
                            (string-append root "/etc/sv/heks-vps-provision/run")
                            get-string-all)))
                (assert-true (contains? run "#!/usr/bin/env -S guile")
                  #:name "The live provision run script is Guile")
                (assert-true (contains? run "(heks-vps provision)")
                  #:name "It calls the provision module"))
              (assert-equal #:expect "/etc/sv/heks-vps-provision"
                #:got (readlink (string-append
                                 root "/etc/runit/runsvdir/default/heks-vps-provision"))
                #:name "The live service is enabled in runit")
              (let ((conf (call-with-input-file
                            (string-append root "/heks-vps/provision.conf")
                            get-string-all)))
                (assert-true (contains? conf "after_action=poweroff")
                  #:name "The after action is rendered into the ISO")
                (assert-true (contains? conf "kernel=linux")
                  #:name "The kernel is rendered into the ISO")
                (assert-equal #:expect #f #:got (contains? conf "offline=1")
                  #:name "Offline mode is off unless the setting asks for it"))
              (let ((keys (call-with-input-file
                            (string-append root "/heks-vps/authorized_keys")
                            get-string-all)))
                (assert-true (contains? keys ssh-key)
                  #:name "The SSH key is included"))
              (assert-equal
                #:expect (format #f "~a\n" (iso-version))
                #:got (call-with-input-file
                          (string-append root "/heks-vps/iso-version")
                        get-string-all)
                #:name "The ISO records the tree it was built from")
              (let ((commit (string-trim-both
                             (call-with-input-file
                                 (string-append root "/heks-vps/commit")
                               get-string-all))))
                ;; The commit is what `upgrade-checkout' adopts as the base of
                ;; the new system's git history; a checkout with no git - a
                ;; tarball, a sandbox - writes an empty record instead of
                ;; refusing to render.
                (assert-true (if (or (string-null? commit)
                                     (and (member (string-length commit) '(40 64))
                                          (every (lambda (c)
                                                   (or (char-numeric? c)
                                                       (memv c '(#\a #\b #\c #\d #\e #\f))))
                                                 (string->list commit))))
                                 #t #f)
                  #:name "The ISO records the commit its checkout is at"))
              (assert-true
               (file-exists? (string-append
                              root "/usr/local/share/heks-vps/bin/heks-vps"))
               #:name "The checkout is copied into the ISO")
              ;; The copy is compared against the commit's tree when the
              ;; installed host adopts it, so a tracked directory left out of
              ;; the copy makes the tree match no commit and `heks-vps
              ;; upgrade' refuses it as having changes of its own.
              (assert-true
               (file-exists? (string-append
                              root "/usr/local/share/heks-vps/test/veritas/unit/render-spec.scm"))
               #:name "The copy carries the tracked test directory the checkout is compared with")
              (assert-true
               (file-exists? (string-append
                              root "/usr/local/lib/heks-vps/provision.scm"))
               #:name "The provision library is installed for the live system")
              ;; The boot theme: its text is a module the live system loads to
              ;; write into the machine it installs, and its picture is a
              ;; picture - copied byte for byte rather than through the plan.
              (assert-true
               (file-exists? (string-append
                              root "/usr/local/lib/heks-vps/grub.scm"))
               #:name "The boot theme module is installed for the live system")
              (let* ((source (string-append
                              (canonicalize-path
                               (string-append (iso-source-directory) "/../.."))
                              "/resources/grub/matrix.png"))
                     (rendered (string-append
                                root
                                "/usr/local/share/heks-vps/resources/grub/matrix.png")))
                (assert-true (file-exists? rendered)
                  #:name "The boot menu's picture is carried in the include tree")
                (assert-equal #:expect (rt:sha256-of-file source)
                  #:got (rt:sha256-of-file rendered)
                  #:name "and is the checkout's picture, byte for byte"))
              (assert-true
               (file-exists? (string-append
                              root "/usr/local/lib/heks-vps/core.scm"))
               #:name "The shared core library is installed for the live system")
              (assert-true
               (zero? (system* "guile" "--no-auto-compile"
                               "-L" (string-append root "/usr/local/lib")
                               "-c" "(use-modules (heks-vps core) (heks-vps runtime) (heks-vps provision) (heks-vps cve))"))
               #:name "The rendered ISO runtime library loads without the checkout")
              (assert-true
               (zero? (system* "guile" "--no-auto-compile"
                               "-L" (string-append root "/usr/local/lib")
                               "-c"
                               (string-append
                                "(use-modules (heks-vps provision))"
                                "(unless (string=? \"ok\""
                                " ((@@ (heks-vps provision) capture)"
                                " (list \"/bin/echo\" \"ok\")))"
                                " (exit 1))")))
               #:name "The live provision helpers run with only the ISO runtime library")
              (let ((shell-files
                     (filter (lambda (path) (string-suffix? ".sh" path))
                             (tree-files root))))
                (assert-equal #:expect '() #:got shell-files
                  #:name "No shell script is included in the ISO"))))
          (lambda () (remove-directory-tree root)))))
    (test "The Boot Theme Is a Green Menu Over the Rain"
      (let ((theme (grub-theme))
            (defaults (grub-defaults)))
        (assert-equal #:expect "/boot/grub/themes/heks/theme.txt"
          #:got (grub-theme-path)
          #:name "The theme sits in the heks directory, as heks-linux's does")
        (assert-equal #:expect "/boot/grub/themes/heks/matrix.png"
          #:got (grub-background-path)
          #:name "and its picture is the one beside it")
        (assert-true (contains? theme "desktop-image: \"matrix.png\"")
          #:name "The theme draws that picture behind the menu")
        (assert-true (contains? theme "title-color: \"#39ff88\"")
          #:name "The title is the palette's phosphor green")
        (assert-true (contains? theme "+ boot_menu {")
          #:name "The menu is a boot_menu component")
        (assert-true (contains? theme "selected_item_color = \"#dfefe6\"")
          #:name "The selected entry is the light ink")
        (assert-true (contains? theme "e edits an entry")
          #:name "The keys a person reaches for are named under the menu")
        (assert-true
         (contains? defaults
                    "GRUB_THEME=\"/boot/grub/themes/heks/theme.txt\"")
         #:name "/etc/default/grub points GRUB at the theme")
        (assert-true (contains? defaults "GRUB_COLOR_NORMAL=\"light-green/black\"")
          #:name "and gives the text menu the theme's colours")
        (assert-true (contains? defaults "GRUB_DISABLE_SUBMENU=y")
          #:name "and keeps the menu flat")
        (assert-true
         (file-exists?
          (string-append
           (canonicalize-path (string-append (iso-source-directory) "/../.."))
           "/" (grub-background-source)))
         #:name "The checkout carries the picture the theme and the medium draw")))
    (test "The ISO Carries the Chosen Kernel and Offline Mode"
      (let ((root (make-temporary-directory "heks-vps-iso-offline-conf")))
        (dynamic-wind
          (lambda () #t)
          (lambda ()
            (parameterize ((set:kernel-package "linux-mainline")
                           (set:iso-offline? #t))
              (render-iso root #:target-disk "auto" #:after-action 'reboot)
              (let ((conf (call-with-input-file
                              (string-append root "/heks-vps/provision.conf")
                            get-string-all)))
                (assert-true (contains? conf "kernel=linux-mainline")
                  #:name "The chosen kernel is written for the provisioner")
                (assert-true (contains? conf "offline=1")
                  #:name "Offline mode is written for the provisioner"))))
          (lambda () (remove-directory-tree root)))))
    (test "Configured SSH Key Files Reach the Medium"
      (let* ((directory (make-temporary-directory "heks-vps-iso-keys"))
             (key "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIConfiguredKey wolk@example")
             (key-file (string-append directory "/wolk_id.pub"))
             (with-keys (string-append directory "/iso-with-keys"))
             (without (string-append directory "/iso-without")))
        (dynamic-wind
          (lambda () #t)
          (lambda ()
            (call-with-output-file key-file
              (lambda (port) (display (string-append key "\n") port)))
            (parameterize ((set:iso-ssh-key-files (list key-file)))
              (render-iso with-keys #:target-disk "auto" #:after-action 'reboot)
              (assert-true
               (contains? (call-with-input-file
                              (string-append with-keys "/heks-vps/authorized_keys")
                            get-string-all)
                          key)
               #:name "The key in a configured file is installed by the medium"))
            (let ((err (open-output-string)))
              (parameterize ((set:iso-ssh-key-files
                              (list (string-append directory "/missing.pub")))
                             (current-error-port err))
                (render-iso without #:target-disk "auto" #:after-action 'reboot)
                (assert-true
                 (contains? (get-output-string err) "missing.pub")
                 #:name "A configured key file that is not there is reported")
                (assert-true
                 (file-exists? (string-append without "/heks-vps/authorized_keys"))
                 #:name "And the render still happens"))))
          (lambda () (remove-directory-tree directory)))))
    (test "ISO Build Options Work Before the Root Check"
      (let ((out (open-output-string))
            (err (open-output-string)))
        (parameterize ((current-output-port out)
                       (current-error-port err))
          (assert-equal #:expect 0
            #:got (build-iso-command (list "--help"))
            #:name "--help returns success")
          (assert-true (contains? (get-output-string out)
                                  "Usage: heks-vps iso build")
            #:name "--help prints the build usage")
          (assert-equal #:expect 2
            #:got (build-iso-command (list "--after" "nonsense"))
            #:name "A bad --after value is rejected")
                     (assert-equal #:expect 2
                      #:got (build-iso-command (list "--bogus"))
                      #:name "An unknown option is rejected"))))
              (test "ISO Artefact Version Carries the Tree's Tag or Commit"
                (assert-equal #:expect "5.6.0"
                  #:got (iso-artefact-version "v5.6.0")
                  #:name "A tag's leading v is the tag's spelling, not the version's")
                (assert-equal #:expect "5.5.8"
                  #:got (iso-artefact-version "5.5.8")
                  #:name "A tag written without a v is taken as it is")
                (assert-equal #:expect "5.6.0-3-gbe1de47"
                  #:got (iso-artefact-version "v5.6.0-3-gbe1de47")
                  #:name "A build after a tag says how far after it is")
                (assert-equal #:expect "5.6.0-dirty"
                  #:got (iso-artefact-version "v5.6.0-dirty")
                  #:name "A modified tree says so")
                (assert-equal #:expect "nightly-2026-01"
                  #:got (iso-artefact-version "vnightly/2026-01")
                  #:name "A character a filename cannot hold becomes a hyphen")
                (assert-equal #:expect #f #:got (iso-artefact-version "")
                  #:name "An empty answer has no version")
                (assert-equal #:expect #f #:got (iso-artefact-version #f)
                  #:name "A missing answer has no version")
                (let ((base (make-temporary-directory "heks-vps-iso-version")))
                  (dynamic-wind
                    (lambda () #t)
                    (lambda ()
                      (let ((tagged (string-append base "/tagged"))
                            (plain (string-append base "/plain")))
                        (core:mkdir-p (string-append tagged "/.git"))
                        (core:mkdir-p plain)
                                      ;; asked of a real git: without one on PATH there is no
                                      ;; describe answer to read, which is the fallback case.
                                                    (when (rt:find-in-path "git")
                                                      (assert-equal #:expect "3.2.2-4-gabc1234"
                                                        #:got (iso-git-version
                                                               #:directory tagged
                                                               #:runner (lambda (argv)
                                                                          (values 0 (string-append
                                                                                     "v3.2.2-4-gabc1234\n"))))
                                                        #:name "git describe's answer names the ISO's tree")
                                                      (assert-equal #:expect #f
                                                        #:got (iso-git-version
                                                               #:directory tagged
                                                               #:runner (lambda (argv) (values 128 "")))
                                                        #:name "A failed describe gives no version"))
                        (assert-equal #:expect #f
                          #:got (iso-git-version #:directory plain)
                          #:name "A directory that is not a checkout has no version")
                        (parameterize ((iso-version "3.2.2-4-gabc1234"))
                          (assert-equal #:expect "dist/heks-vps-3.2.2-4-gabc1234.iso"
                            #:got (iso-default-output)
                            #:name "The default ISO name carries the version"))))
                    (lambda () (remove-directory-tree base)))))
    (test "Read-Only Render Works Without Secrets"
      (let ((directory (make-temporary-directory "heks-vps-no-secrets")))
        (dynamic-wind
          (lambda () #t)
          (lambda ()
            (parameterize ((set:secrets-directory directory))
              (assert-equal #:expect 4
                #:got (length (missing-generated-secrets))
                #:name "All four missing radio secrets are reported")
              (assert-equal #:expect "REPLACE-ME-mpd-admin"
                #:got (with-missing-secrets-placeholder
                       (lambda () (read-secret "mpd-admin")))
                #:name "Rendering uses a placeholder instead of failing")))
          (lambda () (remove-directory-tree directory)))))
    (test "Provision Helpers Render Disk Configuration"
      (assert-equal #:expect "/dev/sda2"
        #:got (partition-path "/dev/sda" 2)
        #:name "SATA partitions are numbered directly")
      (assert-equal #:expect "/dev/nvme0n1p1"
        #:got (partition-path "/dev/nvme0n1" 1)
        #:name "NVMe partitions get a p")
      (assert-true (contains? (sfdisk-script #t) "C12A7328")
        #:name "UEFI gets an EFI system partition")
      (assert-true (contains? (sfdisk-script #f) "label: dos")
        #:name "BIOS gets a DOS label")
      (assert-true (contains? (fstab-text "root-uuid" "efi-uuid") "umask=0077")
        #:name "The EFI partition is mounted with a safe umask"))
    (test "Runtime Helpers Work Without a Shell"
      (let* ((directory (make-temporary-directory "heks-vps-runtime-spec"))
             (log (string-append directory "/prune.log")))
        (dynamic-wind
          (lambda () #t)
          (lambda ()
            (let ((archive (string-append directory "/a.tar.gz.enc")))
              (call-with-output-file archive (lambda (p) (display "x" p)))
              (call-with-output-file (string-append archive ".sha256")
                (lambda (p) (display "x" p))))
            (assert-equal #:expect 0
              #:got (rt:prune-backups #:log-file log #:pwd directory
                                      #:keep-amount 0 #:keep-days #f)
              #:name "Pruning runs in Scheme")
            (assert-equal #:expect #f
              #:got (file-exists? (string-append directory "/a.tar.gz.enc"))
              #:name "The pruned archive is gone")
            (assert-equal #:expect #f
              #:got (file-exists? (string-append directory "/a.tar.gz.enc.sha256"))
              #:name "Its checksum sidecar is gone")
            (assert-equal #:expect 3 #:got (rt:wait->exit 768)
              #:name "Encoded wait statuses decode to exit codes")
            (let-values (((lines status) (run-output (list "/bin/echo" "hello"))))
              (assert-equal #:expect '("hello") #:got lines
                #:name "GFS run-output uses argv")
              (assert-equal #:expect 0 #:got status
                #:name "GFS run-output reports success")))
          (lambda () (remove-directory-tree directory)))))))

(define (certbot-suite)
  (suite "Certbot and HTTPS"
    #:concurrent? #f
    (test "The Bootstrap Config Serves ACME Without TLS"
      (parameterize ((set:web-root "/srv/custom-http"))
        (let ((conf (nginx-bootstrap-conf-text)))
          (assert-true (contains? conf "listen 80 default_server;")
            #:name "The bootstrap listens on HTTP")
          (assert-true (contains? conf "/.well-known/acme-challenge/")
            #:name "The ACME challenge path is served")
          (assert-true (contains? conf "location ^~ /.well-known/acme-challenge/")
            #:name "The ACME location keeps its nginx modifier")
          (assert-true (contains? conf "root /srv/custom-http;")
            #:name "The challenge root follows web-root")
          (assert-equal #:expect #f #:got (contains? conf "ssl_certificate")
            #:name "The bootstrap has no certificate directives")
          (assert-true (contains? conf "return 503")
            #:name "Other requests get a clear pending response"))))
    (test "Nginx Entries Include Bootstrap and Full Configs"
      (let* ((entries (nginx-entries))
             (paths (map entry-path
                         (filter (lambda (entry)
                                   (eq? (entry-kind entry) 'file))
                                 entries))))
        (assert-true (if (member "/etc/nginx/nginx.conf" paths) #t #f)
          #:name "The active nginx config is staged")
        (assert-true (if (member "/etc/heks-vps/nginx-full.conf" paths) #t #f)
          #:name "The full TLS config is staged")
        (assert-true (if (member "/etc/heks-vps/nginx-bootstrap.conf" paths) #t #f)
          #:name "The bootstrap config is staged")))
    (test "Certbot Request Command Has Safe Defaults"
      (let* ((argv (rt:certbot-request-argv
                    "example.org" '("example.org" "www.example.org")
                    #:web-root "/srv/http"
                    #:email "admin@example.org"))
             (text (string-join argv " ")))
        (assert-true (contains? text "certonly --webroot")
          #:name "The webroot plugin is used")
        (assert-true (if (member "--expand" argv) #t #f)
          #:name "A changed domain list can expand the certificate")
        (assert-true (if (member "--no-eff-email" argv) #t #f)
          #:name "The EFF mailing list is not requested")
        (assert-equal #:expect #f
          #:got (if (member "--deploy-hook" argv) #t #f)
          #:name "The directory deploy hook is not duplicated")
        (assert-equal #:expect #f
          #:got (if (member "--test-cert" argv) #t #f)
          #:name "Production is the default CA")
        (assert-true (contains? text "-d example.org -d www.example.org")
          #:name "Every configured domain is requested")))
    (test "Certbot Staging and Dry Run Are Explicit"
      (let ((argv (rt:certbot-request-argv
                   "example.org" '("example.org")
                   #:web-root "/srv/http"
                   #:email "admin@example.org"
                   #:staging? #t #:dry-run? #t)))
        (assert-true (if (member "--test-cert" argv) #t #f)
          #:name "Staging uses the test certificate authority")
        (assert-true (if (member "--dry-run" argv) #t #f)
          #:name "Dry run is passed to certbot")))
    (test "Certbot Main Routes Root Checks"
      (if (zero? (getuid))
          (assert-true #t #:name "Root routing check skipped for root")
          (let ((err (open-output-string)))
            (parameterize ((current-error-port err))
              (assert-equal #:expect 1
                #:got (cli:main #:argv '("heks-vps" "certbot" "request")
                                #:port (open-output-string))
                #:name "The main command routes request")
              (assert-equal #:expect 1
                #:got (cli:main #:argv '("heks-vps" "certbot" "renew")
                                #:port (open-output-string))
                #:name "The main command routes renew"))
            (assert-true (contains? (get-output-string err) "run as root")
              #:name "The main command reports the root requirement"))))
    (test "Certbot Request Refuses Non-Root"
      (let ((err (open-output-string)))
        (parameterize ((current-error-port err))
          (assert-equal #:expect 1
            #:got (cli:certbot-request-command '() (open-output-string)
                                               #:root? #f)
            #:name "A non-root request fails"))
        (assert-true (contains? (get-output-string err) "run as root")
          #:name "The root requirement is explained")))
    (test "Certbot Request Rejects Unknown Certificates"
      (let ((err (open-output-string))
            (calls '()))
        (parameterize ((current-error-port err)
                       (set:nginx-sites '("example.org")))
          (assert-equal #:expect 2
            #:got (cli:certbot-request-command
                   '("--cert" "missing.org") (open-output-string)
                   #:root? #t
                   #:request (lambda args
                              (set! calls (cons args calls))
                              0))
            #:name "An unknown certificate is rejected"))
        (assert-true (contains? (get-output-string err)
                                "unknown certificate(s): missing.org")
          #:name "The unknown certificate is named")
        (assert-equal #:expect 0 #:got (length calls)
          #:name "No request runs for an unknown certificate")))
    (test "Certbot Request Selects One Certificate"
      (let ((calls '()))
        (parameterize ((set:nginx-sites '("example.org" "other.org")))
          (assert-equal #:expect 0
            #:got (cli:certbot-request-command
                   '("--cert" "other.org") (open-output-string)
                   #:root? #t
                   #:request
                   (lambda* (#:key log-file web-root email certs staging?
                                   dry-run? cert-dir)
                     (set! calls certs)
                     0))
            #:name "A selected certificate request succeeds"))
        (assert-equal #:expect '("other.org") #:got (map car calls)
          #:name "Only the selected certificate is requested")))
    (test "Certbot Renew Refuses Non-Root"
      (let ((err (open-output-string)))
        (parameterize ((current-error-port err))
          (assert-equal #:expect 1
            #:got (cli:certbot-renew-command '() (open-output-string)
                                             #:root? #f)
            #:name "A non-root renewal fails"))
        (assert-true (contains? (get-output-string err) "run as root")
          #:name "The renewal root requirement is explained")))
    (test "Certbot Renew Passes Dry Run"
      (let ((seen #f))
        (parameterize ((set:web-root "/srv/test"))
          (assert-equal #:expect 0
            #:got (cli:certbot-renew-command
                   '("--dry-run") (open-output-string)
                   #:root? #t
                   #:renew
                   (lambda* (#:key log-file web-root dry-run?)
                     (set! seen (list log-file web-root dry-run?))
                     0))
            #:name "A root renewal succeeds"))
        (assert-equal #:expect '(#f "/srv/test" #t) #:got seen
          #:name "The renewal dry run and web root are passed")))
    (test "The Renewal Hook Activates the Full Config"
      (let ((script (nginx-reload-script)))
        (assert-true (contains? script "activate-nginx-config")
          #:name "The hook selects the active nginx config")
        (assert-true (contains? script "/etc/heks-vps/nginx-full.conf")
          #:name "The hook knows the full config")
        (assert-true (contains? script "/etc/heks-vps/nginx-bootstrap.conf")
          #:name "The hook knows the bootstrap config")
        (assert-equal #:expect #f #:got (contains? script "#!/bin/sh")
          #:name "The hook is not a shell script")))
    (test "The Initial Job Passes Certificate Settings"
      (parameterize ((set:certbot-staging? #t)
                     (set:certbot-certificate-directory "/srv/certs"))
        (let ((script (certbot-initial-script)))
          (assert-true (contains? script "certbot-initial")
            #:name "The initial job calls the runtime")
          (assert-true (contains? script "#:staging? #t")
            #:name "The staging setting is passed")
          (assert-true (contains? script "/srv/certs")
            #:name "The certificate directory is passed")
          (assert-true (contains? script "nginx-bootstrap.conf")
            #:name "The bootstrap config path is passed"))))
    (test "The Certbot CLI Help Lists Commands"
      (let ((out (open-output-string)))
        (assert-equal #:expect 0
          #:got (cli:main #:argv '("heks-vps" "certbot" "--help")
                          #:port out)
          #:name "Certbot help succeeds")
        (assert-true (contains? (get-output-string out) "request [OPTIONS]")
          #:name "The help lists certificate requests")
        (assert-true (contains? (get-output-string out) "status")
          #:name "The help lists certificate status")))
    (test "Certbot Status Reports Missing Certificates"
      (let ((directory (make-temporary-directory "heks-vps-certbot-status")))
        (dynamic-wind
          (lambda () #t)
          (lambda ()
            (parameterize ((set:nginx-sites '("example.org"))
                           (set:certbot-certificate-directory directory))
              (let ((out (open-output-string)))
                (assert-equal #:expect 1
                  #:got (cli:main #:argv '("heks-vps" "certbot" "status")
                                  #:port out)
                  #:name "Missing certificates make status fail")
                (assert-true (contains? (get-output-string out) "example.org")
                  #:name "The configured certificate is listed")
                (assert-true (contains? (get-output-string out) "missing")
                  #:name "The missing state is shown"))))
          (lambda () (remove-directory-tree directory)))))
    (test "Certbot Entries Include Activation and Renewal"
      (let* ((entries (certbot-entries))
             (paths (map entry-path
                         (filter (lambda (entry)
                                   (eq? (entry-kind entry) 'file))
                                 entries)))
             (cron (read-entry "/etc/cron.d/heks-vps-certbot" entries)))
        (assert-true
         (if (member "/etc/heks-vps/jobs/activate-nginx-config.scm" paths)
             #t #f)
         #:name "The activation job is installed")
        (assert-true
         (if (member "/etc/letsencrypt/renewal-hooks/deploy/nginx-reload.scm"
                     paths)
             #t #f)
         #:name "The directory deploy hook is installed")
        (assert-true (contains? cron "certbot-renew.scm")
          #:name "Renewal is scheduled")
        (assert-equal #:expect #f #:got (contains? cron ">>")
          #:name "Cron does not use shell redirection")))))

(define (char-hex-digit? character)
  "Return #t when CHARACTER is a lower-case hexadecimal digit."
  (if (or (char-numeric? character)
          (memv character '(#\a #\b #\c #\d #\e #\f)))
      #t
      #f))

(define (tools-and-stores-suite)
  (suite "Collection tools and stores"
    #:concurrent? #f #:shuffle? #f
    (test "Every Tool Has a Void Template and a Spec"
      (let ((specs (collection-tool-specs))
            (names (collection-tool-names)))
        (assert-equal #:expect '("bewaking" "maak" "mutastructura" "sift")
          #:got names
          #:name "The four collection tools are declared")
        (assert-equal #:expect (length names) #:got (length specs)
          #:name "Each one has an install spec")
        (for-each
         (lambda (spec)
           (let ((name (cdr (assq 'name spec)))
                 (version (cdr (assq 'version spec)))
                 (checksum (cdr (assq 'checksum spec)))
                 (url (cdr (assq 'url spec))))
             (assert-true (if (and (string? checksum)
                                   (= (string-length checksum) 64)
                                   (string-every char-hex-digit? checksum))
                              #t
                              #f)
               #:name (format #f "~a pins a sha256 digest" name))
             (assert-true (and (string-prefix? "https://github.com/jjba23/" url)
                               (string-suffix? ".tar.gz" url)
                               (contains? url version))
               #:name (format #f "~a fetches the archive of ~a" name version))
             (assert-true
              (file-exists?
               (string-append "packaging/void/" name "/template"))
              #:name (format #f "~a has a Void template" name))))
         specs)))
    (test "The Tools Install Job Carries the Pinned Releases"
      (let* ((entries (install-entries))
             (job (find (lambda (entry)
                          (and (eq? (entry-kind entry) 'file)
                               (string=? (entry-path entry)
                                         "/etc/heks-vps/jobs/install-tools.scm")))
                        entries))
             (commands (map entry-argv (filter (lambda (entry)
                                                 (eq? (entry-kind entry) 'command))
                                               (install-commands)))))
        (assert-true (and job #t) #:name "The install-tools job is rendered")
        (assert-true (and job (contains? (entry-content job) "install-collection-tools"))
          #:name "It calls the collection tool installer")
        (assert-true
         (every (lambda (spec)
                  (contains? (entry-content job) (cdr (assq 'checksum spec))))
                (collection-tool-specs))
          #:name "Every pinned checksum is in the job")
        (assert-true (if (any (lambda (argv)
                                (and argv
                                     (member "/etc/heks-vps/jobs/install-tools.scm"
                                             argv)))
                              commands)
                         #t #f)
          #:name "apply runs the tool installer")
        (assert-equal #:expect 0
          #:got (length (filter (lambda (entry)
                                  (and (eq? (entry-kind entry) 'file)
                                       (string=? (entry-path entry)
                                                 "/etc/heks-vps/jobs/install-maak.scm")))
                                entries))
          #:name "The maak-only job is gone, replaced by the tool installer")))
    (test "The Package Lists Carry the Tooling"
      (let ((packages (system-packages))
            (live (live-packages)))
        (for-each
         (lambda (name)
           (assert-true (if (member name packages) #t #f)
             #:name (format #f "~a is installed on the host" name)))
         '("guile" "nix" "bat" "btop" "direnv" "fd" "fzf" "less" "mg" "yq"
           "7zip" "github-cli" "nftables" "gcc" "cargo" "rust" "llvm" "ninja"
           "pandoc" "pkg-config" "just"))
        (assert-equal #:expect (length packages)
          #:got (length (delete-duplicates packages string=?))
          #:name "The package list has no duplicates")
        (assert-true (if (member "guile" live) #t #f)
          #:name "The live medium carries guile")
        (assert-true (if (member "less" live) #t #f)
          #:name "The live medium carries the console tools")
        (assert-true (if (member "nix" live) #t #f)
          #:name "The live medium carries Void's nix package")
        (assert-equal #:expect #f
          #:got (if (member "nix"
                            (parameterize ((set:enable-nix? #f))
                              (live-packages)))
                    #t #f)
          #:name "and does not carry it when `enable-nix?' is off")
        (assert-equal #:expect #f #:got (if (member "gcc" live) #t #f)
          #:name "The live medium does not carry the development toolchain")
        ;; The container run scripts pass `--init'; podman needs catatonit for
        ;; it and a host without the package cannot start a container at all.
        (assert-true (if (member "catatonit" packages) #t #f)
          #:name "catatonit is installed: `podman run --init' needs it")))
    (test "The Container Run Options Ask for an Init"
      ;; Without `--init' the application is PID 1 and SIGTERM is ignored, so
      ;; the container never stops and `sv restart' times out every hour.
      (let ((options (rt:podman-run-options "heks-vps-x" #:userns? #t))
            (monitoring (rt:podman-run-options "heks-vps-y" #:userns? #t
                                               #:user "1000:100")))
        (for-each
         (lambda (needed)
           (assert-true (if (member needed options) #t #f)
             #:name (format #f "The run options carry ~a" needed)))
         '("podman" "run" "--rm" "--replace" "--init" "--name"
           "--userns=keep-id" "--network=host"))
        (assert-true (if (member "--init" monitoring) #t #f)
          #:name "The monitoring containers get an init too")
        (assert-true (if (member "1000:100" monitoring) #t #f)
          #:name "and their own uid:gid")
        (assert-equal #:expect #f
          #:got (if (member "--user" options) #t #f)
          #:name "An application container has no --user: keep-id is its account")))
    (test "A Container Gets a Home It Owns"
      ;; Podman leaves HOME at the host /etc/passwd entry's directory - which
      ;; the image does not have - or at /tmp, which is a tmpfs owned by root.
      ;; Nix refuses a HOME it does not own and falls back to the passwd one
      ;; anyway: `nix develop' in a byggsteg job on symbanta died in the
      ;; fetcher with `creating directory "/home/joe/.cache/nix/fetcher-locks":
      ;; Permission denied'.  The state directory's `home' is the container's
      ;; own, created and owned by the account it runs as.
      (assert-equal #:expect "/var/lib/heks-vps/containers/byggsteg/home"
        #:got (rt:container-home-directory "/var/lib/heks-vps/containers/byggsteg")
        #:name "The container's home sits in its state directory")
      (assert-equal #:expect '("--env" "HOME=/var/lib/heks-vps/containers/byggsteg/home")
        #:got (rt:container-home-args "/var/lib/heks-vps/containers/byggsteg")
        #:name "and is what the container is started with")
      (let ((script (read-entry "/etc/sv/byggsteg-daemon/run" (services-entries))))
        (assert-true (contains? script
                                "#:state-directory \"/var/lib/heks-vps/containers/byggsteg\"")
          #:name "byggsteg's run script names the state directory that home is in")
        (assert-true (contains? script "#:privileged? #t")
          #:name "and it is still the privileged container its builds need")))
    (test "The Nix Socket Is Reachable Where a Store Nix Looks For It"
      ;; Void's nix-daemon binds /var/nix/daemon-socket/socket; a nix from a
      ;; store profile (`nix profile install nixpkgs#nix', the one that runs
      ;; inside byggsteg's container) looks in /nix/var/nix/daemon-socket.
      (let* ((entries (stores-entries))
             (link (find (lambda (entry)
                           (and (eq? (entry-kind entry) 'symlink)
                                (string=? (entry-path entry)
                                          "/nix/var/nix/daemon-socket")))
                         entries)))
        (assert-true (if link #t #f)
          #:name "The plan links /nix/var/nix/daemon-socket")
        (assert-equal #:expect "/var/nix/daemon-socket"
          #:got (and link (entry-target link))
          #:name "to the socket the daemon binds")))
    (test "The Nonfree Packages Carry Their Repository and the Local One Wins"
      (assert-equal #:expect '() #:got (proprietary-package-list)
        #:name "With no nonfree packages asked for, the list is empty")
      (parameterize ((set:proprietary-packages '("nvidia")))
        (let ((packages (system-packages)))
          (assert-true (if (member "void-repo-nonfree" packages) #t #f)
            #:name "A nonfree package brings void-repo-nonfree with it")
          (assert-true (if (member "nvidia" packages) #t #f)
            #:name "And the package itself is in the system list")))
      (let ((old (getenv "HEKS_VPS_XBPS_REPOSITORY")))
        (dynamic-wind
          (lambda () (unsetenv "HEKS_VPS_XBPS_REPOSITORY"))
          (lambda ()
            (assert-equal #:expect '("xbps-install" "-S" "--yes")
              #:got (list-head (install-packages-argv) 3)
              #:name "Without a carried repository the argv is unchanged")
            (setenv "HEKS_VPS_XBPS_REPOSITORY" "/var/cache/heks-vps/xbps")
            (assert-equal
              #:expect '("xbps-install" "-S" "--yes" "-i" "-R"
                         "/var/cache/heks-vps/xbps")
              #:got (list-head (install-packages-argv) 6)
              #:name "With one, xbps reads only it and ignores xbps.d"))
          (lambda ()
            (if old
                (setenv "HEKS_VPS_XBPS_REPOSITORY" old)
                (unsetenv "HEKS_VPS_XBPS_REPOSITORY"))))))
    (test "The Live Medium Carries the Guix Archive"
      (let* ((directory (make-temporary-directory "heks-vps-guix-archive"))
             (archive (string-append directory "/downloaded.tar.xz")))
        (dynamic-wind
          (lambda () #t)
          (lambda ()
            (core:write-file-atomic archive "fake guix archive\n" #:mode #o644)
            (assert-equal #:expect '()
              #:got (guix-archive-entries #:archive archive)
              #:name "Nothing is carried while `enable-guix?' is off")
            (parameterize ((set:enable-guix? #t))
              (assert-equal #:expect '()
                #:got (guix-archive-entries #:archive #f)
                #:name "No archive at hand means nothing is carried")
              (assert-equal #:expect '("/heks-vps/guix")
                #:got (map entry-path (guix-archive-entries #:archive archive))
                #:name "A carried archive gets its directory on the medium")
              (assert-equal #:expect 0
                #:got (copy-guix-archive! directory #:archive #f)
                #:name "There is nothing to copy without an archive")
              (assert-equal #:expect 1
                #:got (copy-guix-archive! directory #:archive archive)
                #:name "The archive is copied into the rendered tree")
              (let ((copied (string-append
                             directory
                             "/heks-vps/guix/guix-binary-1.5.0.x86_64-linux.tar.xz")))
                (assert-equal #:expect "fake guix archive\n"
                  #:got (call-with-input-file copied get-string-all)
                  #:name "The copy is the archive, byte for byte")
                (assert-equal #:expect #o644
                  #:got (logand (stat:mode (stat copied)) #o7777)
                  #:name "and is readable by the provisioner"))
              (assert-true
               (if (find (lambda (entry)
                           (string=? (entry-path entry) "/heks-vps/guix"))
                         (iso-include-entries #:guix-archive archive))
                   #t #f)
               #:name "The include tree carries it with `--guix-archive'")))
          (lambda () (remove-directory-tree directory)))))
    (test "The Nix Configuration Follows the Settings"
      (let ((conf (nix-conf-text)))
        (assert-true (contains? conf "experimental-features = nix-command flakes")
          #:name "Flakes are enabled")
        (assert-true (contains? conf "build-users-group = nixbld")
          #:name "The build users are named")
        (assert-true (contains? conf (format #f "trusted-users = root ~a ~a"
                                            (set:admin-user) (set:runner-user)))
          #:name "The admin and the runner are trusted")
        (assert-true (contains? conf "substituters = https://cache.nixos.org")
          #:name "The binary cache is a substituter")
        (assert-true (contains? conf "auto-optimise-store = true")
          #:name "The store is optimised")
        (assert-true (contains? conf "sandbox = false")
          #:name "The sandbox is off on a host without user namespaces")
        (assert-true
         (contains? (parameterize ((set:nix-sandbox? #t)) (nix-conf-text))
                    "sandbox = true")
         #:name "and follows the setting when it is turned on"))
      (let* ((entries (stores-entries))
             (commands (map entry-argv (filter (lambda (entry)
                                                 (eq? (entry-kind entry) 'command))
                                               (install-commands)))))
        (assert-equal #:expect "# Generated by heks-vps; edit (heks-vps settings) instead.\nexperimental-features = nix-command flakes\nbuild-users-group = nixbld\ntrusted-users = root joe byggsteg-runner\nsubstituters = https://cache.nixos.org\nauto-optimise-store = true\nsandbox = false\nbuild-use-sandbox = false\n"
          #:got (entry-content
                 (find (lambda (entry)
                         (string=? (entry-path entry) "/etc/nix/nix.conf"))
                       entries))
          #:name "The staged nix.conf is the rendered one")
        (assert-true (if (member "nix-daemon" (package-services)) #t #f)
          #:name "The nix-daemon service is enabled")
        (assert-equal #:expect #f
          #:got (if (any (lambda (argv)
                           (and argv (contains? (string-join argv " ")
                                                "install-guix.scm")))
                         commands)
                    #t #f)
          #:name "Guix installs nothing while `enable-guix?' is off"))
      (let ((entries (parameterize ((set:enable-nix? #f)) (stores-entries))))
        (assert-equal #:expect #f
          #:got (find (lambda (entry)
                        (string=? (entry-path entry) "/etc/nix/nix.conf"))
                      entries)
          #:name "A host without Nix has no nix.conf")
        (assert-equal #:expect #f
          #:got (parameterize ((set:enable-nix? #f))
                  (if (member "nix" (system-packages)) #t #f))
          #:name "A host without Nix installs no nix package")
        (assert-equal #:expect #f
          #:got (parameterize ((set:enable-nix? #f))
                  (if (member "nix-daemon" (package-services)) #t #f))
          #:name "A host without Nix enables no nix-daemon link")))
    (test "Guix Renders Its Service, Installer and Profile"
      (parameterize ((set:enable-guix? #t))
        (let* ((entries (stores-entries))
               (run (guix-daemon-run-script))
               (installer (find (lambda (entry)
                                  (string=? (entry-path entry)
                                            "/etc/heks-vps/jobs/install-guix.scm"))
                                entries)))
          (assert-true (and installer #t)
            #:name "The Guix installer job is rendered")
          (assert-true (contains? (entry-content installer) (set:guix-version))
            #:name "The installer pins the configured Guix version")
          (assert-true (contains? (entry-content installer)
                                  (set:guix-binary-checksum))
            #:name "The installer pins the archive digest")
          (assert-true
           (contains? (entry-content installer)
                      (string-append "/var/cache/heks-vps/guix-binary-"
                                     (set:guix-version)
                                     ".x86_64-linux.tar.xz"))
           #:name "The installer looks for the archive the medium carried first")
          (assert-true (contains? run "guix-daemon")
            #:name "The daemon run script starts guix-daemon")
          (assert-true (contains? run "--build-users-group=guixbuild")
            #:name "The daemon builds as the guixbuild group")
          (assert-true (contains? (entry-content installer) "GUIX_LOCPATH")
            #:name "The installer job carries the GUIX_LOCPATH snippet")
          (assert-true (contains? (entry-content installer)
                                  "/etc/profile.d/heks-vps-guix.sh")
            #:name "and names the file it writes it to")
          (assert-equal #:expect '()
            #:got (filter (lambda (entry)
                            (and (eq? (entry-kind entry) 'file)
                                 (string-suffix? ".sh" (entry-path entry))))
                          entries)
            #:name "No shell file is staged, even with Guix enabled")
          (assert-true (if (member "guix-daemon"
                                 (map car (service-run-scripts)))
                           #t #f)
            #:name "The guix-daemon service is supervised")
          ;; The pinned channel list, where `guix pull' looks for it, for the
          ;; two accounts that pull: root and the admin.
          (let ((channels
                 (filter (lambda (entry)
                           (string-suffix? "/.config/guix/channels.scm"
                                           (entry-path entry)))
                         entries)))
            (assert-equal #:expect 2 #:got (length channels)
              #:name "The channel list is staged for root and the admin account")
            (for-each
             (lambda (entry)
               (assert-equal #:expect (guix-channels-text)
                 #:got (entry-content entry)
                 #:name "and it is this repository's own pinned list")
               (assert-true (contains? (entry-content entry)
                                       "make-channel-introduction")
                 #:name "with the introduction that authenticates it")
               (assert-true (contains? (entry-content entry)
                                       "83BC 6E1C 8726 B8C2 97F8  D16E 24F4 6738 CE11 4AF6")
                 #:name "pinning the jointhefreeworld channel's key")
               (assert-true (contains? (entry-content entry)
                                       "jointhefreeworld")
                 #:name "for the collection itself"))
             channels)
            (assert-equal #:expect (set:admin-user)
              #:got (entry-owner (car (filter (lambda (entry)
                                                (string-prefix? "/home/"
                                                                (entry-path entry)))
                                              channels)))
              #:name "The admin account owns its copy")
            (assert-equal #:expect "root"
              #:got (entry-owner (car (filter (lambda (entry)
                                                (string-prefix? "/root/"
                                                                (entry-path entry)))
                                              channels)))
              #:name "and root owns the one `guix pull' as root reads")))
        (assert-true
         (any (lambda (entry)
                (and (eq? (entry-kind entry) 'symlink)
                     (string=? (entry-path entry)
                               "/etc/runit/runsvdir/default/guix-daemon")))
              (services-entries))
         #:name "The guix-daemon service is enabled")))
    (test "The Store Directories Are Measured and Collected"
      (let ((directories (core:disk-report-directories "/heks-vps-backups"))
            (cron (entry-content
                   (find (lambda (entry)
                           (string=? (entry-path entry)
                                     "/etc/cron.d/heks-vps-maintenance"))
                         (maintenance-entries)))))
        (assert-true (if (member "/nix" directories) #t #f)
          #:name "The Nix store is measured by the disk report")
        (assert-true (if (member "/gnu" directories) #t #f)
          #:name "The Guix store is measured by the disk report")
        (assert-true (contains? cron "/etc/heks-vps/jobs/nix-gc.scm")
          #:name "The Nix store is collected")
        (assert-true (contains? cron "30 3 * * *")
          #:name "The Nix store is collected every night")
        (assert-true (contains? cron "/etc/heks-vps/jobs/guix-gc.scm")
          #:name "The Guix store is collected")
        (assert-true (contains? cron "40 3 * * *")
          #:name "The Guix store is collected every night")))))

(define (containers-suite)
  (suite "Containers"
    #:concurrent? #f #:shuffle? #f
    (test "The Subordinate Id Ranges Are Declared for Rootless Podman"
      (let ((subuid (read-entry "/etc/subuid" (containers-entries)))
            (subgid (read-entry "/etc/subgid" (containers-entries))))
        (assert-equal #:expect "joe:100000:65536\nbyggsteg-runner:165536:65536\n"
          #:got subuid
          #:name "One range per account, from the plan's own text")
        (assert-equal #:expect subuid #:got subgid
          #:name "uids and gids are mapped the same way")
        (for-each
         (lambda (path)
           (let ((entry (find (lambda (candidate)
                                (and (eq? (entry-kind candidate) 'file)
                                     (string=? (entry-path candidate) path)))
                              (containers-entries))))
             (assert-equal #:expect #o644 #:got (entry-mode entry)
               #:name (format #f "~a is 0644" path))
             (assert-equal #:expect "root" #:got (entry-owner entry)
               #:name (format #f "~a is root's, as newuidmap requires" path))))
         '("/etc/subuid" "/etc/subgid"))))
    (test "Every Account That Runs Containers Has a Range"
      (let* ((ranges (podman-user-ranges))
             (api-users (map (lambda (entry)
                               (string-drop (car entry)
                                            (string-length "podman-api-")))
                             (podman-api-service-scripts))))
        (assert-equal #:expect api-users #:got (map car ranges)
          #:name "The ranged accounts are the ones with a Podman API socket")
        (for-each
         (lambda (range)
           (assert-true (>= (caddr range) 65536)
             #:name (format #f "~a maps a whole 16-bit id space" (car range)))
           (assert-true (> (cadr range) 60000)
             #:name (format #f "~a's range is above the host's own ids"
                            (car range))))
         ranges)
        (let loop ((rest (cdr ranges)) (seen (car ranges)))
          (unless (null? rest)
            (let ((start (cadr (car rest)))
                  (seen-end (+ (cadr seen) (caddr seen))))
              (assert-true (>= start seen-end)
                #:name (format #f "~a starts after the range before it"
                               (car (car rest))))
              (loop (cdr rest) (car rest)))))))
    (test "The Ranges Follow the Settings"
      (let ((moved (parameterize ((set:podman-subuid-base 300000)
                                  (set:podman-subuid-count 100000))
                     (podman-subid-text))))
        (assert-equal #:expect "joe:300000:100000\nbyggsteg-runner:400000:100000"
          #:got moved
          #:name "A host that moves the base or resizes the blocks says so in config.scm"))
      (let ((renamed (parameterize ((set:admin-user "alice")
                                    (set:runner-user "builder"))
                       (podman-subid-text))))
        (assert-equal #:expect "alice:100000:65536\nbuilder:165536:65536"
          #:got renamed
          #:name "and the accounts are the ones config.scm names")))
    (test "A Range Podman Cannot Map Is Refused When Rendering"
      (let ((too-small (catch #t
                         (lambda ()
                           (parameterize ((set:podman-subuid-count 1000))
                             (podman-subid-text))
                           #f)
                         (lambda (key . args) args)))
            (inside-host (catch #t
                           (lambda ()
                             (parameterize ((set:podman-subuid-base 2000))
                               (podman-subid-text))
                             #f)
                           (lambda (key . args) args))))
        (assert-true (if too-small #t #f)
          #:name "A range smaller than the id space Podman maps is refused")
        (assert-true (if inside-host #t #f)
          #:name "A range inside the host's own ids is refused")))
    (test "The Prune Jobs Follow the Configured Accounts"
      (let ((prune (parameterize ((set:admin-user "alice")
                                  (set:runner-user "builder"))
                     (podman-prune-script)))
            (caches (parameterize ((set:admin-user "alice")
                                   (set:runner-user "builder"))
                      (cache-clean-script))))
        (assert-true (contains? prune "#:users '(\"alice\" \"builder\")")
          #:name "Podman prune names the accounts this host creates")
        (assert-true (contains? caches "#:users '(\"alice\" \"builder\" \"root\")")
          #:name "Cache cleanup names them and root")))
    (test "Byggsteg Runs in a Podman Container"
      (let ((script (read-entry "/etc/sv/byggsteg-daemon/run" (services-entries)))
            ;; Every daemon of this host has an image now; the checkout path is
            ;; what a host whose project publishes nothing falls back to, so the
            ;; test asks for a host that keeps symbanta on its checkout.
            (other (parameterize ((set:containerized-apps
                                   '("byggsteg-daemon" "wikimusic-daemon"
                                     "lucidplan-daemon" "torikomi-daemon"
                                     "pingwing-daemon" "ggg-daemon")))
                     (read-entry "/etc/sv/symbanta-api-daemon/run"
                                 (services-entries))))
            (ggg (read-entry "/etc/sv/ggg-daemon/run" (services-entries))))
        (assert-true (contains? script "run-app-daemon-container")
          #:name "The daemon runs in a container")
        ;; byggsteg builds in containers: its own documentation asks a container
        ;; that runs podman inside it for --privileged, and a job's clone, its
        ;; artifacts and the runtime its builds start in need the reach.
        (assert-true (contains? script "#:privileged? #t")
          #:name "byggsteg's container is privileged: it builds in containers")
        (assert-true (contains? script "run-app-daemon-container")
          #:name "and it is still the application's own image")
        ;; byggsteg's jobs are the projects' own maak tasks, and those run nix
        ;; develop (symbanta) and guix time-machine (guile-dokgen, ggg): the
        ;; stores and their daemon sockets are the host's, mounted at the same
        ;; path, and PATH finds both CLIs.
        (for-each
         (lambda (mount)
           (assert-true (contains? script mount)
             #:name (format #f "byggsteg's container mounts ~a" mount)))
         '("/nix" "/var/nix" "/gnu" "/var/guix" "/usr/local/bin/guix"))
        ;; A project's deploy writes the site it built: jointhefreeworld's
        ;; `maak deploy' ends in `cp -r public/* /srv/http/jointhefreeworld.org/'
        ;; and the container had no /srv at all.
        (assert-true (contains? script (format #f "~s" (set:web-root)))
          #:name "byggsteg's container mounts the web root, where a deploy writes")
        (assert-true (contains? script "PATH=/nix/var/nix/profiles/default/bin:")
          #:name "its PATH starts with the nix profile")
        (assert-true (contains? script "SSL_CERT_FILE=/etc/ssl/certs/ca-certificates.crt")
          #:name "and it has a trust store to fetch substitutes with")
        ;; ggg's image is its CLI, so the server flags are the arguments.
        (assert-true (contains? ggg "run-app-daemon-container")
          #:name "ggg runs in its published image")
        (assert-true (contains? ggg "localhost/heks-vps-ggg:latest")
          #:name "under the local tag the pull job fills")
        (assert-true
         (contains? (read-entry "/etc/heks-vps/jobs/pull-app-images.scm"
                                (jobs-entries))
                    "ghcr.io/jjba23/ggg:latest")
         #:name "and the pull job fetches the image ghcr.io publishes")
        (assert-true (contains? ggg
                                "#:arguments '(\"--serve\" \"--host\" \"127.0.0.1\" \"--port\" \"50055\")")
          #:name "started with the server flags on the port nginx proxies")
        (assert-true (contains? ggg "#:privileged? #f")
          #:name "and without privileges it does not need")
        (assert-true (contains? script "localhost/heks-vps-byggsteg:latest")
          #:name "The run script names the image")
        (assert-true (contains? script "BYGGSTEG_ENV=/etc/byggsteg/env.scm")
          #:name "The container loads the deployment's env.scm from its state directory")
        (assert-true (contains? script "BYGGSTEG_DB=/etc/byggsteg/byggsteg.db")
          #:name "And the deployment's byggsteg SQLite database from the same place")
        (assert-true (contains? script "BYGGSTEG_CONTAINER_RUNTIME=podman")
          #:name "Its builds still run in containers")
        (assert-equal #:expect #f
          #:got (contains? script "byggsteg-runner")
          #:name "It does not name an account to switch to inside the container")
        (assert-true (contains? script
                                (format #f "#:user ~s" (set:admin-user)))
          #:name "The container is the admin account's")
        (assert-true (contains? script "/etc/byggsteg:/etc/byggsteg")
          #:name "The deployment's state root is mounted where its image reads it")
        (assert-true (contains? other "run-app-daemon ")
          #:name "A daemon that is not containerized still runs from its checkout")
        (assert-equal #:expect #f
          #:got (contains? other "run-app-daemon-container")
          #:name "and not in a container")
        (assert-true (contains? other (format #f "#:user ~s" (set:admin-user)))
          #:name "It runs as the admin account, which owns the checkout")
        (assert-equal #:expect #f
          #:got (contains? other "#:user \"root\"")
          #:name "and not as root, whose git refuses an admin-owned repository")))
    (test "The Server's Shell Is Minimal and Lispy"
      ;; The bash configuration is the one .sh file this tree stages: Void's
      ;; /etc/bash/bashrc sources /etc/bash/bashrc.d/*.sh for every interactive
      ;; shell, so root and the admin account get the same prompt.
      (let ((text shell-rc-text))
        (assert-equal #:expect "/etc/bash/bashrc.d/heks-vps.sh"
          #:got shell-rc-path
          #:name "It is staged where Void's bashrc looks")
        (for-each
         (lambda (piece)
           (assert-true (contains? text piece)
             #:name (format #f "The rc carries ~s" piece)))
         '("[[ $- != *i* ]] && return"
           "shopt -u promptvars"
           "HISTSIZE=50000"
           "PS1="
           "PROMPT_COMMAND=_hv_prompt"
           "about ()"
           "svs ()"
           "ports ()"
           "logs ()"
           "cdvps ()"))
        (assert-true (contains? text (string (integer->char #x3bb)))
          #:name "The prompt wears the lambda")
        (assert-true (contains? text (string (integer->char #x256d)))
          #:name "and is drawn as the two-line frame heks-bash uses")
        (assert-true (contains? text "(display \"hello from the metal\")")
          #:name "The greeting is Lisp")
        (for-each
         (lambda (left-out)
           (assert-equal #:expect #f #:got (contains? text left-out)
             #:name (format #f "and does not carry the workstation helper ~a" left-out)))
         '("notify ()" "json ()" "calc ()" "serve ()" "ble.sh" "EDITOR=smart_emacsclient"))))
    (test "The Basic-Auth File Is Easy To Manage"
      ;; /srv/.htpasswd is the operator's: the plan never renders it, and
      ;; `heks-vps htpasswd' is what writes it (openssl passwd -apr1, the
      ;; password on stdin and never on a command line).
      (let ((generated (htpasswd:random-password)))
        (assert-equal #:expect 24 #:got (string-length generated)
          #:name "--random generates a 24-character password")
        (assert-equal #:expect #f
          #:got (if (string-any (lambda (c) (memv c '(#\+ #\/ #\=))) generated)
                    #t #f)
          #:name "with nothing in it that reads badly in a terminal"))
      (let ((hash (htpasswd:htpasswd-hash "correct horse battery staple")))
        (assert-true (if (and hash (string-prefix? "$apr1$" hash)) #t #f)
          #:name "openssl makes an apr1 hash for nginx")
        (assert-equal #:expect #f
          #:got (htpasswd:htpasswd-hash "x" #:runner (lambda () ""))
          #:name "a hash that is not apr1 is refused"))
      (assert-equal #:expect '("joe" "ci")
        #:got (map car (htpasswd:htpasswd-entries
                        "# a comment\njoe:$apr1$aaa$bbb\n\nci:$apr1$ccc$ddd\n"))
        #:name "The file is one user:hash per line, comments and blanks aside")
      (assert-equal #:expect "joe:$apr1$new\nci:$apr1$ccc$ddd\n"
        #:got (htpasswd:htpasswd-upsert-text
               "joe:$apr1$old\nci:$apr1$ccc$ddd\n" "joe" "$apr1$new")
        #:name "Adding a user that is there replaces its hash, in place")
      (assert-equal #:expect "joe:$apr1$old\nnew:$apr1$x\n"
        #:got (htpasswd:htpasswd-upsert-text "joe:$apr1$old\n" "new" "$apr1$x")
        #:name "and one that is not is appended")
      (assert-equal #:expect "ci:$apr1$ccc$ddd\n"
        #:got (htpasswd:htpasswd-remove-text
               "joe:$apr1$aaa$bbb\nci:$apr1$ccc$ddd\n" "joe")
        #:name "Removing a user leaves the others alone")
      (assert-true (contains? (nginx-conf-text)
                              "auth_basic_user_file /srv/.htpasswd;")
        #:name "The admin vhosts point nginx at the file")
      (assert-true (contains?
                    (parameterize ((set:basic-auth-file "/etc/custom.htpasswd"))
                      (nginx-conf-text))
                    "auth_basic_user_file /etc/custom.htpasswd;")
        #:name "and at whichever path `basic-auth-file' names"))
    (test "A Disabled Daemon Is Not a Service"
      ;; ggg's production-server runs `guix time-machine'; on a host with
      ;; `enable-guix?' off the service exited every second.  Disabling the
      ;; daemon takes it out of the plan rather than leaving a runit service
      ;; that can only fail.
      (let* ((entries (parameterize ((set:disabled-app-daemons '("ggg-daemon")))
                        (services-entries)))
             (restart (parameterize ((set:disabled-app-daemons '("ggg-daemon")))
                        (read-entry "/etc/heks-vps/jobs/restart-app-daemons.scm"
                                    (jobs-entries))))
             (paths (map entry-path (plan-files entries))))
        (assert-equal #:expect #f
          #:got (if (member "/etc/sv/ggg-daemon/run" paths) #t #f)
          #:name "The disabled daemon has no run script")
        (assert-equal #:expect #f
          #:got (if (find (lambda (entry)
                            (and (eq? (entry-kind entry) 'symlink)
                                 (string=? (entry-path entry)
                                           "/etc/runit/runsvdir/default/ggg-daemon")))
                          entries)
                    #t #f)
          #:name "and no enable link")
        (assert-true (contains? restart
                                "#:daemons '(\"byggsteg-daemon\" \"torikomi-daemon\" \"lucidplan-daemon\" \"symbanta-api-daemon\" \"symbanta-dashboard-daemon\" \"wikimusic-daemon\" \"pingwing-daemon\")")
          #:name "The hourly restart names the daemons this host runs")
        (assert-equal #:expect #f
          #:got (contains? restart "ggg-daemon")
          #:name "and not the disabled one")
        (assert-true (contains? (read-entry "/etc/sv/symbanta-api-daemon/run" entries)
                                "run-app-daemon")
          #:name "The daemons that stay are still services")
        ;; The plan writes and never deletes, so the service an earlier apply
        ;; created has to be removed by an entry of its own: runsv would keep
        ;; starting a daemon the plan no longer renders.
        (for-each
         (lambda (path)
           (assert-true
            (if (find (lambda (entry)
                        (and (eq? (entry-kind entry) 'absent)
                             (string=? (entry-path entry) path)))
                      entries)
                #t #f)
            #:name (format #f "~a is removed from the host" path)))
         '("/etc/runit/runsvdir/default/ggg-daemon" "/etc/sv/ggg-daemon"))
        (assert-equal #:expect 0
          #:got (length (filter (lambda (entry)
                                  (and (eq? (entry-kind entry) 'absent)
                                       (string=? (entry-path entry)
                                                 "/etc/runit/runsvdir/default/nginx")))
                                entries))
          #:name "A service the plan still renders is not removed")))
    (test "The Artanis Daemons Run From Their Published Images"
      (let ((wikimusic (read-entry "/etc/sv/wikimusic-daemon/run" (services-entries)))
            (lucidplan (read-entry "/etc/sv/lucidplan-daemon/run" (services-entries)))
            (torikomi (read-entry "/etc/sv/torikomi-daemon/run" (services-entries)))
            (pingwing (read-entry "/etc/sv/pingwing-daemon/run" (services-entries))))
        (assert-true (contains? wikimusic "run-app-daemon-container")
          #:name "wikimusic runs in its image")
        (assert-true (contains? wikimusic "localhost/heks-vps-wikimusic:latest")
          #:name "under the local tag the pull job fills")
        (assert-true (contains? wikimusic "/etc/wikimusic:/etc/wikimusic")
         #:name "with its state directory mounted where its image links env.scm and the database from")
        (assert-equal #:expect #f
          #:got (contains? wikimusic "/etc/byggsteg/job-clone/wikimusic/trunk:/etc/wikimusic")
          #:name "and not the checkout, which a pull may replace")
        (assert-equal #:expect #f
          #:got (contains? wikimusic "BYGGSTEG_")
          #:name "and none of byggsteg's environment")
        (for-each
         (lambda (entry)
           (let ((project (car entry))
                 (script (cdr entry)))
             (assert-true (contains? script "run-app-daemon-container")
               #:name (format #f "~a runs in its image" project))
             (assert-true
              (contains? script (format #f "/etc/~a:/etc/~a" project project))
              #:name (format #f "~a's state directory is mounted at /etc/~a" project project))))
         (list (cons "lucidplan" lucidplan) (cons "torikomi" torikomi)
               (cons "pingwing" pingwing)))))
    (test "Container Images Migrate Before a Daemon Restarts"
      ;; A release can bring a schema its new code reads: the image's own
      ;; `migrate' entry point applies it with the image about to run, before
      ;; the daemon is restarted.  An image that migrates itself or keeps no
      ;; SQLite database has no step here.
      (assert-equal #:expect '("migrate")
        #:got (core:app-container-migration-arguments "wikimusic")
        #:name "wikimusic's migrations are applied with the image's own mutastructura")
      (for-each
       (lambda (project)
         (assert-equal #:expect '("migrate")
           #:got (core:app-container-migration-arguments project)
           #:name (format #f "~a's image ships the same migrate command" project)))
       '("byggsteg" "lucidplan"))
      (for-each
       (lambda (project)
         (assert-equal #:expect '()
           #:got (core:app-container-migration-arguments project)
           #:name (format #f "~a has no separate migration step" project)))
       '("symbanta" "torikomi" "pingwing" "ggg"))
      (let* ((entries (jobs-entries))
             (restart (read-entry "/etc/heks-vps/jobs/restart-app-daemons.scm"
                                  entries))
             (migrate-script (read-entry "/etc/heks-vps/jobs/migrate-app-daemons.scm"
                                         entries)))
        (assert-true
         (contains? restart "#:migrations '((\"byggsteg-daemon\" \"byggsteg\") (\"lucidplan-daemon\" \"lucidplan\") (\"wikimusic-daemon\" \"wikimusic\"))")
         #:name "the hourly restart names exactly the daemons whose images migrate")
        (assert-true (if migrate-script #t #f)
          #:name "a job runs the migrations on their own, without a restart")
        (assert-true (contains? migrate-script "migrate-app-daemons")
          #:name "the migration job calls the runtime")
        (assert-true (contains? migrate-script "(\"wikimusic-daemon\" \"wikimusic\")")
          #:name "and names the applications whose images migrate")
        (assert-true (contains? migrate-script (format #f "#:user ~s" (set:admin-user)))
          #:name "as the admin account whose rootless Podman holds the images"))
      (let ((restart (parameterize ((set:disabled-app-daemons '("wikimusic-daemon")))
                       (read-entry "/etc/heks-vps/jobs/restart-app-daemons.scm"
                                   (jobs-entries)))))
        (assert-equal #:expect #f
          #:got (contains? restart "wikimusic-daemon")
          #:name "a disabled daemon is not among the migrated ones")))
    (test "Every Containerized Application Has Its Own State Directory"
      (let* ((entries (apps-entries))
             (state-dir (lambda (path)
                          (find (lambda (entry)
                                  (and (eq? (entry-kind entry) 'directory)
                                       (string=? (entry-path entry) path)))
                                entries)))
             (script (read-entry "/etc/heks-vps/jobs/app-state.scm" entries)))
        (for-each
         (lambda (project)
           (let ((entry (state-dir (format #f "/etc/~a" project))))
             (assert-true (if entry #t #f)
               #:name (format #f "/etc/~a is a directory the plan stages" project))
             (assert-equal #:expect #o750 #:got (entry-mode entry)
               #:name (format #f "/etc/~a is not readable by other accounts"
                               project))
             (assert-equal #:expect (set:admin-user) #:got (entry-owner entry)
               #:name (format #f "/etc/~a belongs to the account its container runs as"
                               project))))
         '("byggsteg" "wikimusic" "lucidplan" "torikomi" "pingwing"))
        (assert-true (contains? script "prepare-app-state")
          #:name "The job that seeds them calls the runtime")
        (for-each
         (lambda (project)
           (assert-true
            (contains? script
                       (format #f "/etc/byggsteg/job-clone/~a/trunk\" \"/etc/~a\""
                               project project))
            #:name (format #f "~a's checkout and state directory are named" project)))
         '("byggsteg" "wikimusic" "lucidplan" "torikomi" "pingwing"))
        (assert-true (contains? script (format #f "#:owner ~s" (set:admin-user)))
          #:name "The state directories are given to the admin account")
        (let ((sunk (state-dir "/etc/torikomi/sunk")))
          (assert-true (if sunk #t #f)
            #:name "torikomi's sunk directory is staged inside its state directory")
          (assert-equal #:expect (set:admin-user) #:got (entry-owner sunk)
            #:name "and belongs to the account its container runs as"))))
    (test "Backups Read a Database From Its State Directory"
      (for-each
       (lambda (expected)
         (let* ((project (car expected))
                (spec (backup-project-spec project "/srv/clone")))
           (assert-equal #:expect (cdr expected)
             #:got (car spec)
             #:name (format #f "~a's backup reads from where its database lives"
                            project))))
       '(("wikimusic" . "/etc/wikimusic")
         ("byggsteg" . "/etc/byggsteg")
         ("lucidplan" . "/etc/lucidplan")
         ("torikomi" . "/etc/torikomi")
         ("pingwing" . "/etc/pingwing")
         ("symbanta" . "/etc/symbanta")
         ("ggg" . "/etc/ggg")
         ;; A project that is in no container list keeps its state in its
         ;; checkout, which is what the fallback archives.
         ("custom-app" . "/srv/clone/custom-app/trunk")))
      (assert-equal #:expect '("wikimusic.db")
        #:got (cadddr (backup-project-spec "wikimusic" "/srv/clone"))
        #:name "and still backs up the database file itself")
      (assert-equal #:expect '("symbanta.db")
        #:got (cadddr (backup-project-spec "symbanta" "/srv/clone"))
        #:name "symbanta's SQLite database is backed up, not a PostgreSQL dump")
      (assert-equal #:expect '("upload" "env.scm")
        #:got (caddr (backup-project-spec "wikimusic" "/srv/clone"))
        #:name "wikimusic's backup archives the files its users uploaded, beside the database")
      (assert-equal #:expect '("sunk" "env.scm")
        #:got (caddr (backup-project-spec "torikomi" "/srv/clone"))
        #:name "torikomi's backup archives the files it sunk from its state directory")
      (for-each
       (lambda (project)
         (assert-true (if (member "env.scm"
                                  (caddr (backup-project-spec project
                                                              "/srv/clone")))
                          #t #f)
           #:name (format #f "~a's env.scm is backed up with its state" project)))
       '("wikimusic" "byggsteg" "lucidplan" "torikomi" "pingwing"
         "symbanta" "ggg")))
    (test "The Image Job Pulls What the Daemons Run"
      (let* ((entries (jobs-entries))
             (script (read-entry "/etc/heks-vps/jobs/pull-app-images.scm" entries))
             (cron (read-entry "/etc/cron.d/heks-vps" entries)))
        (assert-true (contains? script "(heks-vps runtime)")
          #:name "The job script calls the runtime")
        (assert-true (contains? script "pull-app-images")
          #:name "It pulls the application images")
        (assert-true (contains? script "\"byggsteg\"")
          #:name "Byggsteg's image is pulled")
        (assert-true (contains? script "ghcr.io/jjba23/byggsteg:latest")
          #:name "From its published registry reference")
        (assert-true (contains? script "localhost/heks-vps-byggsteg:latest")
          #:name "Into the local tag the daemon runs")
        (for-each
         (lambda (entry)
           (let ((project (car entry))
                 (source (cdr entry)))
             (assert-true (contains? script source)
               #:name (format #f "~a's published image is pulled from ~a"
                              project source))
             (assert-true
              (contains? script (format #f "localhost/heks-vps-~a:latest" project))
              #:name (format #f "into the local tag ~a's daemon runs" project))))
         '(("byggsteg" . "ghcr.io/jjba23/byggsteg:latest")
           ("symbanta" . "ghcr.io/jjba23/symbanta:latest")
           ("symbanta-dashboard" . "ghcr.io/jjba23/symbanta-dashboard:latest")
           ("wikimusic" . "ghcr.io/jjba23/wikimusic:latest")
           ("lucidplan" . "ghcr.io/jjba23/lucidplan:latest")
           ("torikomi" . "ghcr.io/jjba23/torikomi:latest")
           ("pingwing" . "ghcr.io/jjba23/pingwing:latest")))
        (assert-true (contains? cron "/etc/heks-vps/jobs/pull-app-images.scm")
          #:name "The job is in the cron")
        (assert-true (contains? cron "12 * * * *")
          #:name "Every hour, so a fresh install gets its image")))
    (test "Container Image Data Lives in Core"
      (assert-equal #:expect "localhost/heks-vps-byggsteg:latest"
        #:got (core:app-container-image "byggsteg")
        #:name "The image is local to the host and named after the project")
      (for-each
       (lambda (project)
         (assert-equal
          #:expect (format #f "ghcr.io/jjba23/~a:latest" project)
          #:got (core:app-container-registry-image project)
          #:name (format #f "~a is pulled from GitHub Packages, where its container workflow publishes it" project)))
       '("byggsteg" "symbanta" "symbanta-dashboard" "wikimusic" "lucidplan"
         "torikomi" "pingwing" "ggg"))
      (assert-equal #:expect #f
        #:got (core:app-container-registry-image "olive-css")
        #:name "A project that publishes no image has none to pull")
      (assert-equal #:expect '("--serve" "--host" "127.0.0.1" "--port" "50055")
        #:got (core:app-container-argv-tail "ggg")
        #:name "ggg's image is its CLI, so it is started with the server flags")
      (assert-equal #:expect '()
        #:got (core:app-container-argv-tail "byggsteg")
        #:name "an image whose entrypoint needs no arguments gets none")
      (assert-equal #:expect #t
        #:got (core:app-container-privileged? "byggsteg")
        #:name "byggsteg's container runs privileged: it builds in containers")
      (assert-equal #:expect #f
        #:got (core:app-container-privileged? "ggg")
        #:name "and a badge server does not")
      (assert-equal #:expect '(("/etc/byggsteg" . "/etc/byggsteg"))
        #:got (core:app-container-mounts "byggsteg")
        #:name "byggsteg mounts its deployment state at /etc/byggsteg")
      (assert-equal #:expect '(("/etc/wikimusic" . "/etc/wikimusic"))
        #:got (core:app-container-mounts "wikimusic")
        #:name "wikimusic mounts its own /etc state directory")
      (assert-equal #:expect "/etc/lucidplan"
        #:got (core:app-state-directory "lucidplan")
        #:name "each application has one /etc subdirectory for its state")
      (assert-equal #:expect '()
        #:got (core:app-container-mounts "ggg")
        #:name "A project with no image has no state to mount")
      (assert-true
        (if (member "BYGGSTEG_ENV=/etc/byggsteg/env.scm"
                    (core:app-container-environment "byggsteg"))
            #t #f)
        #:name "The daemon is told where its env.scm is, in its /etc state directory")
      (assert-true
        (if (member "BYGGSTEG_DB=/etc/byggsteg/byggsteg.db"
                    (core:app-container-environment "byggsteg"))
            #t #f)
        #:name "And where its SQLite database is")
      (for-each
       (lambda (name)
         (assert-true (if (member name (set:containerized-apps)) #t #f)
           #:name (format #f "~a is containerized by default" name)))
       '("byggsteg-daemon" "wikimusic-daemon" "lucidplan-daemon"
         "torikomi-daemon" "pingwing-daemon"))
      (parameterize ((set:containerized-apps '()))
        (let ((script (read-entry "/etc/sv/byggsteg-daemon/run" (services-entries))))
          (assert-equal #:expect #f
            #:got (contains? script "run-app-daemon-container")
            #:name "Clearing the setting runs it on the host again"))))
    (test "Store Cleanup Prunes What No Collector Reaches"
      (let* ((directory (make-temporary-directory "heks-vps-prune"))
             (old (string-append directory "/old.log"))
             (fresh (string-append directory "/fresh.log"))
             (nested (string-append directory "/sub/new.log")))
        (dynamic-wind
          (lambda () #t)
          (lambda ()
            (core:mkdir-p (string-append directory "/sub"))
            (call-with-output-file old (lambda (port) (display "old" port)))
            (call-with-output-file fresh (lambda (port) (display "fresh" port)))
            (call-with-output-file nested (lambda (port) (display "new" port)))
            (assert-true (zero? (system* "touch" "-d" "30 days ago" old))
              #:name "The old file is backdated")
            (let ((deleted (mr:prune-old-files directory
                                               (- (core:current-epoch)
                                                  (* 7 86400)))))
              (assert-equal #:expect 1 #:got deleted
                #:name "Only the old file is deleted")
              (assert-equal #:expect #f #:got (file-exists? old)
                #:name "The old build log is gone")
              (assert-true (file-exists? fresh)
                #:name "The fresh one is kept")
              (assert-true (file-exists? nested)
                #:name "A nested fresh one is kept"))
            (assert-equal #:expect 0
              #:got (mr:prune-old-files "/nonexistent-heks-vps" 0)
              #:name "A directory that is not there is not an error"))
          (lambda () (remove-directory-tree directory)))))
    (test "The Store Jobs Ask For Everything Their Collectors Can Give"
      (let ((nix (read-entry "/etc/heks-vps/jobs/nix-gc.scm" (maintenance-entries)))
            (guix (read-entry "/etc/heks-vps/jobs/guix-gc.scm" (maintenance-entries))))
        (assert-true (contains? nix "nix-gc")
          #:name "The Nix job calls the runtime")
        (assert-true (contains? nix "#:days 7")
          #:name "It is told how long a build log is kept")
        (assert-true (contains? guix "guix-gc")
          #:name "The Guix job calls the runtime")
        (assert-true (contains? guix "#:days 7")
          #:name "It is told how long a build log is kept")))))

(define (disk-space-suite)
  (suite "Disk space"
    #:concurrent? #f #:shuffle? #f
    (test "Prometheus Keeps Seven Days of Metrics"
      (let ((script (read-entry "/etc/sv/prometheus/run"
                                (services-entries))))
        (assert-true (contains? script "--storage.tsdb.retention.time=7d")
          #:name "The metric store is bounded in time")
        (assert-true (contains? script "--storage.tsdb.retention.size=2GB")
          #:name "and in size")
        (assert-true
         (contains? (parameterize ((set:prometheus-retention "14d"))
                      (read-entry "/etc/sv/prometheus/run"
                                  (services-entries)))
                    "--storage.tsdb.retention.time=14d")
         #:name "and follows the setting")))
    (test "The Monitoring Data Outlives Its Retention on the Storage Box"
      (let* ((grafana-argv (rt:monitoring-offload-argv "/var/lib/grafana"
                                                      "wolkenschlosslagerung"
                                                      "heks-vps-monitoring/grafana"
                                                      '("/plugins")))
            (loki-argv (rt:monitoring-offload-argv "/var/lib/loki"
                                                   "wolkenschlosslagerung"
                                                   "heks-vps-monitoring/loki"
                                                   '()))
            (entries (jobs-entries))
            (script (read-entry "/etc/heks-vps/jobs/monitoring-offload.scm"
                                entries))
            (cron (read-entry "/etc/cron.d/heks-vps" entries)))
        (assert-equal #:expect #f #:got (member "--delete" grafana-argv)
          #:name "The copy runs without --delete: the box keeps what the retention dropped")
        (assert-true (if (member "--mkpath" loki-argv) #t #f)
          #:name "and with --mkpath, so a first run creates the box's root itself")
        (assert-true (if (member "/plugins" (cdr (member "--exclude"
                                                         grafana-argv)))
                         #t #f)
          #:name "Grafana's unpacked plugin bundle is left out of the copy")
        (assert-equal #:expect #f #:got (member "/plugins" loki-argv)
          #:name "and the services that have none exclude nothing")
        (assert-equal #:expect "/var/lib/loki/"
          #:got (list-ref loki-argv (- (length loki-argv) 2))
          #:name "the trailing slash keeps rsync from nesting the directory")
        (assert-equal #:expect "wolkenschlosslagerung:heks-vps-monitoring/loki/"
          #:got (list-ref loki-argv (- (length loki-argv) 1))
          #:name "and each service lands under its own directory on the box")
        (assert-true (contains? script "monitoring-offload")
          #:name "The offload is a job of its own")
        (assert-true (contains? script (format #f "~s" (set:storage-ssh-alias)))
          #:name "It copies to the box over the alias the backups use")
        (assert-true (contains? script (format #f "~s" (set:monitoring-offload-root)))
          #:name "into the root the setting names")
        (for-each
         (lambda (service)
           (assert-true (contains? script (format #f "/var/lib/~a" service))
             #:name (format #f "~a's hot directory is copied" service)))
         '("prometheus" "loki" "tempo" "grafana" "alloy"))
        (assert-true
         (contains? cron
                    (string-append "40 3 * * * root "
                                   "/etc/heks-vps/jobs/monitoring-offload.scm"))
         #:name "It runs once a day from the heks-vps cron file")
        (let ((off (parameterize ((set:monitoring-offload? #f))
                     (jobs-entries))))
          (assert-equal #:expect #f
            #:got (find (lambda (entry)
                          (string=? (entry-path entry)
                                    "/etc/heks-vps/jobs/monitoring-offload.scm"))
                        off)
            #:name "Turning the offload off leaves its job out of the plan")
          (assert-equal #:expect #f
            #:got (contains? (read-entry "/etc/cron.d/heks-vps" off)
                             "monitoring-offload.scm")
            #:name "and its cron line with it"))))
    (test "The Monitoring Stack Runs in Rootless Podman Containers"
      (let ((scripts
             (map (lambda (name)
                    (cons name (read-entry (format #f "/etc/sv/~a/run" name)
                                           (services-entries))))
                  '("prometheus" "loki" "grafana" "tempo" "alloy")))
            (pull (read-entry "/etc/heks-vps/jobs/pull-app-images.scm"
                              (jobs-entries)))
            (plan (monitoring-entries)))
        (for-each
         (lambda (entry)
           (let ((name (car entry))
                 (script (cdr entry)))
             (assert-true
              (contains? script
                         (if (string=? name "grafana")
                             "run-grafana-container"
                             "run-monitoring-container"))
              #:name (format #f "~a runs in its Podman container" name))
             (assert-true
              (contains? script (format #f "#:image \"localhost/heks-vps-~a:latest\"" name))
              #:name (format #f "~a runs the image the pull job loads" name))
             (assert-true
              (contains? script (format #f "#:user ~s" (set:admin-user)))
              #:name (format #f "~a runs as the admin account" name))
             (assert-true (contains? script "#:mounts")
              #:name (format #f "~a mounts its host configuration and data" name))))
         scripts)
        (assert-true
         (contains? (cdr (assoc "prometheus" scripts))
                    "/etc/heks-vps/monitoring/prometheus.yml:/etc/heks-vps/monitoring/prometheus.yml:ro")
         #:name "Prometheus reads its rendered configuration read-only")
        (assert-true
         (contains? (cdr (assoc "prometheus" scripts))
                    "/var/lib/prometheus:/var/lib/prometheus")
         #:name "and writes its TSDB to the host data directory")
        (assert-true
         (contains? (cdr (assoc "loki" scripts))
                    "/var/lib/loki:/var/lib/loki")
         #:name "Loki keeps its chunks and index on the host")
        (assert-true
         (contains? (cdr (assoc "tempo" scripts))
                    "/var/lib/tempo:/var/lib/tempo")
         #:name "Tempo keeps its blocks and WAL on the host")
        (assert-true
         (contains? (cdr (assoc "alloy" scripts)) "/var/log:/var/log:ro")
         #:name "Alloy tails the host's logs read-only")
        (assert-true
         (contains? (cdr (assoc "alloy" scripts)) "make-logs-readable!")
         #:name "and makes the runit logs readable before it starts")
        (assert-true
         (contains? (cdr (assoc "grafana" scripts)) "#:smtp-file")
         #:name "Grafana reads its SMTP secret before the container starts")
        (assert-true
         (contains? (cdr (assoc "grafana" scripts))
                    "/etc/heks-vps/grafana:/etc/heks-vps/grafana:ro")
         #:name "Grafana provisions datasources and dashboards from the host")
        (for-each
         (lambda (entry)
           (let ((name (car entry))
                 (source (cadr entry)))
             (assert-true (contains? pull source)
               #:name (format #f "The image job pulls ~a from ~a" name source))
             (assert-true
              (contains? pull (format #f "localhost/heks-vps-~a:latest" name))
              #:name (format #f "into the local tag ~a's container runs" name))))
         '(("prometheus" "docker.io/prom/prometheus:v3.15.0")
           ("loki" "docker.io/grafana/loki:3.7.8")
           ("grafana" "docker.io/grafana/grafana:13.2.4")
           ("tempo" "docker.io/grafana/tempo:3.1.0")
           ("alloy" "docker.io/grafana/alloy:v1.21.0")))
        (assert-equal #:expect #f
          #:got (read-entry "/etc/heks-vps/jobs/install-monitoring.scm" plan)
          #:name "No tarball installer job remains: the stack is containers")
        (let ((dir (lambda (path)
                     (find (lambda (entry)
                             (and (eq? (entry-kind entry) 'directory)
                                  (string=? (entry-path entry) path)))
                           plan))))
          (for-each
           (lambda (path)
             (let ((entry (dir path)))
               (assert-equal #:expect (set:admin-user) #:got (entry-owner entry)
                 #:name (format #f "~a belongs to the admin account" path))))
           '("/var/lib/prometheus" "/var/lib/loki" "/var/lib/grafana"
             "/var/lib/alloy" "/var/lib/tempo")))))
    (test "The Monitoring Configuration Is Rendered in Guile"
      (assert-true
       (contains? (prometheus-conf-text)
                  (format #f "targets: ['127.0.0.1:~a']"
                          (monitoring-port 'prometheus)))
       #:name "Prometheus scrapes the configured port")
      (assert-true
       (contains? (prometheus-conf-text)
                  (format #f "targets: ['127.0.0.1:~a']"
                          (monitoring-port 'node-exporter)))
       #:name "including node_exporter's")
      (assert-true
       (contains? (loki-conf-text) "retention_period: 168h")
       #:name "Loki keeps a week of logs")
      (assert-true
       (contains? (tempo-conf-text) "block_retention: 72h")
       #:name "Tempo keeps three days of traces")
      (assert-true
       (contains? (tempo-conf-text)
                  (format #f "endpoint: 127.0.0.1:~a"
                          (monitoring-port 'tempo-otlp-grpc)))
       #:name "Tempo listens for OTLP on its own port")
      (let ((alloy (alloy-conf-text)))
        (assert-true
         (contains? alloy (format #f "http://127.0.0.1:~a/loki/api/v1/push"
                                  (monitoring-port 'loki)))
         #:name "Alloy pushes logs to the configured Loki port")
        (assert-true
         (contains? alloy (format #f "http://127.0.0.1:~a/api/v1/write"
                                  (monitoring-port 'prometheus)))
         #:name "and remote-writes metrics to Prometheus")
        (assert-equal #:expect #f #:got (contains? alloy "{{")
          #:name "Every host-specific token in the Alloy config is filled in"))
      (let ((datasources (grafana-datasources-text)))
        (assert-true
         (contains? datasources (format #f "url: http://127.0.0.1:~a"
                                        (monitoring-port 'loki)))
         #:name "Grafana's datasources use the stack's ports"))
      (assert-true
       (contains? (grafana-contact-points-text)
                  (format #f "addresses: ~a" (set:admin-email)))
       #:name "Grafana alerts go to the configured admin email")
      (assert-true
       (contains? (parameterize ((set:admin-email "ops@example.org"))
                    (grafana-contact-points-text))
                  "addresses: ops@example.org")
       #:name "and follow the setting")
      (assert-true
       (contains? (grafana-ini-text)
                  (format #f "http_port = ~a" (monitoring-port 'grafana)))
       #:name "Grafana listens on its configured port")
      (assert-true
       (contains? (grafana-ini-text)
                  "default_home_dashboard_path = /etc/heks-vps/grafana/dashboards/json/host-cpu-memory.json")
       #:name "and its home dashboard points at the rendered dashboards directory")
      (let ((ini (grafana-ini-text)))
        (assert-true (contains? ini "[database]")
          #:name "Grafana's store names its backend instead of inheriting a default")
        (assert-true (contains? ini "type = sqlite3")
          #:name "which is SQLite: this host runs no database server")
        (assert-true (contains? ini "path = /var/lib/grafana/grafana.db")
          #:name "and the file is in the data directory the plan stages")
        (assert-equal #:expect #f
          #:got (contains? ini "postgres")
          #:name "with no PostgreSQL anywhere in it")))
    (test "The Disk Guard Reclaims When / Is Over Its Threshold"
      (let* ((entries (maintenance-entries))
             (cron (entry-content
                    (find (lambda (entry)
                            (string=? (entry-path entry)
                                      "/etc/cron.d/heks-vps-maintenance"))
                          entries)))
             (script (read-entry "/etc/heks-vps/jobs/disk-guard.scm" entries)))
        (assert-true (contains? script "disk-guard")
          #:name "The disk guard is a job of its own")
        (assert-true (contains? script "#:threshold 85")
          #:name "It acts at the threshold the settings name")
        (assert-true (contains? script "#:target 75")
          #:name "and reclaims back under the target")
        (assert-true (contains? script "/var/log/heks-vps/disk-guard.log")
          #:name "It logs where every other job does")
        (assert-true (contains? cron "22 * * * * root /etc/heks-vps/jobs/disk-guard.scm")
          #:name "and runs every hour from the maintenance cron")
        (assert-true
         (contains? (parameterize ((set:disk-guard-threshold 70)
                                   (set:disk-guard-target 60))
                      (read-entry "/etc/heks-vps/jobs/disk-guard.scm"
                                  (maintenance-entries)))
                    "#:threshold 70")
         #:name "A host moves the threshold in its config.scm")
        (let ((off (parameterize ((set:disk-guard? #f)) (maintenance-entries))))
          (assert-equal #:expect #f
            #:got (find (lambda (entry)
                          (string=? (entry-path entry)
                                    "/etc/heks-vps/jobs/disk-guard.scm"))
                        off)
            #:name "Turning the guard off leaves its job out of the plan")
          (assert-equal #:expect #f
            #:got (contains? (read-entry "/etc/cron.d/heks-vps-maintenance" off)
                             "disk-guard.scm")
            #:name "and its cron line with it"))
        ;; `df -P -k` and `tune2fs -l`, read as numbers.
        (assert-equal #:expect '(32 50176000000 "/dev/sda2")
          #:got (core:df-usage "Filesystem     1024-blocks     Used Available Capacity Mounted on\n/dev/sda2         76854704 23000000    49000000      32% /\n")
          #:name "df's last line gives the use, the free bytes and the device")
        (assert-equal #:expect #f #:got (core:df-usage "one line only\n")
          #:name "and a df that printed no filesystem is not a reading")
        (assert-equal #:expect '(1073741824 75161927680)
          #:got (core:tune2fs-reserved-bytes "Block count:              18350080\nReserved block count:      262144\nBlock size:               4096\n")
          #:name "tune2fs says how much of the filesystem is kept for root")
        (assert-equal #:expect #f
          #:got (core:tune2fs-reserved-bytes "Filesystem volume name:   <none>\n")
          #:name "and a filesystem it says nothing about has no reserve")
        ;; The steps, in the order they run, and what one of them does.
        (let ((cache (make-temporary-directory "heks-vps-disk-guard")))
          (assert-equal #:expect '("package-caches" "old-kernels" "podman-unused"
                                   "store-gc" "rotated-logs" "tmp")
            #:got (map car (mr:disk-guard-steps))
            #:name "The caches go first, the stores before the logs and /tmp")
          (dynamic-wind
            (lambda () #t)
            (lambda ()
              (core:write-file-atomic (string-append cache "/an.xbps") "x\n")
              ((cdr (assoc "package-caches"
                           (mr:disk-guard-steps #:caches (list cache)))))
              (assert-equal #:expect #f #:got (core:directory? cache)
                #:name "The package-caches step removes the cache directory"))
            (lambda () (remove-directory-tree cache))))
        ;; The loop: it stops as soon as the use is back under the target.
        (let* ((directory (make-temporary-directory "heks-vps-disk-guard-run"))
               (metrics (string-append directory "/metrics"))
               (states (list (list 90 100 #f)
                             (list 84 300 #f)
                             (list 70 500 #f)
                             (list 10 900 #f)))
               (ran '()))
          (dynamic-wind
            (lambda () #t)
            (lambda ()
              (let ((status
                     (parameterize ((current-output-port (open-output-string))
                                    (current-error-port (open-output-string)))
                       (mr:disk-guard
                        #:log-file #f
                        #:threshold 85
                        #:target 75
                        #:metrics-directory metrics
                        #:measure (lambda ()
                                    (let ((state (car states)))
                                      (set! states (cdr states))
                                      state))
                        #:steps (list (cons "first"
                                            (lambda () (set! ran (cons "first" ran))))
                                      (cons "second"
                                            (lambda () (set! ran (cons "second" ran))))
                                      (cons "third"
                                            (lambda () (set! ran (cons "third" ran)))))))))
                (assert-equal #:expect 0 #:got status
                  #:name "The guard's run answers 0")
                (assert-equal #:expect '("first" "second")
                  #:got (reverse ran)
                  #:name "It runs the steps in order and stops under the target")
                (let ((content (core:read-file-safe
                                (string-append metrics
                                               "/heks_vps_disk_guard.prom"))))
                  (assert-true (contains? content "heks_vps_disk_guard_triggered 1")
                    #:name "The run says it had to act")
                  (assert-true (contains? content "heks_vps_disk_guard_above_threshold 0")
                    #:name "and that it is no longer above the threshold")
                  (assert-true (contains? content "heks_vps_disk_used_percent{mountpoint=\"/\"} 70")
                    #:name "with the use it left behind")
                  (assert-true (contains? content "heks_vps_disk_guard_reclaimed_bytes 400")
                    #:name "and the bytes it freed"))))
            (lambda () (remove-directory-tree directory))))))
    (test "The Development Toolchain Is a Switch"
      (let ((with (system-packages))
            (without (parameterize ((set:enable-dev-toolchain? #f))
                       (system-packages))))
        (for-each
         (lambda (name)
           (assert-true (if (member name with) #t #f)
             #:name (format #f "~a is installed by default" name))
           (assert-equal #:expect #f
             #:got (if (member name without) #t #f)
             #:name (format #f "~a is skipped without the toolchain" name)))
         '("gcc" "rust" "cargo" "llvm" "gradle" "pandoc" "ninja"))
        (for-each
         (lambda (name)
           (assert-true (if (member name without) #t #f)
             #:name (format #f "~a stays without the toolchain" name)))
         '("guile" "just" "github-cli" "nginx" "sqlite"))))
    (test "The Freed Blocks Are Discarded Weekly"
      (let ((cron (entry-content
                   (find (lambda (entry)
                           (string=? (entry-path entry)
                                     "/etc/cron.d/heks-vps-maintenance"))
                         (maintenance-entries)))))
        (assert-true (contains? cron "/etc/heks-vps/jobs/fstrim.scm")
          #:name "fstrim is scheduled")
        (assert-true (contains? cron "30 4 * * 0")
          #:name "weekly")))))

(define (config-suite)
  (suite "config"
    #:concurrent? #f
    (test "The Emitters Own The Punctuation And The Indentation"
      (assert-equal #:expect "listen 443 ssl;\n"
        #:got (nginx-text (directive "listen" "443 ssl"))
        #:name "A directive ends with the semicolon the nginx emitter owns")
      (assert-equal #:expect "gzip on\n"
        #:got (block-text (directive "gzip" "on"))
        #:name "and the block emitter leaves it off")
      (assert-equal #:expect "type = sqlite3\n"
        #:got (ini-text (setting "type" "sqlite3"))
        #:name "A setting is `key = value'")
      (assert-equal #:expect "host =\n"
        #:got (ini-text (setting "host" ""))
        #:name "and a setting with no value ends at the equals sign")
      (assert-equal #:expect "# Generated by heks-vps\n"
        #:got (ini-text (comment "Generated by heks-vps"))
        #:name "A comment carries its own marker")
      (assert-equal #:expect "\n"
        #:got (ini-text (blank))
        #:name "A blank node is an empty line"))
    (test "A Block Indents What Is Inside It"
      (let ((text (nginx-text
                   (block "server"
                          (directive "listen" "443 ssl")
                          (block "location /" (directive "deny" "all"))))))
        (assert-equal #:expect "server {\n  listen 443 ssl;\n  location / {\n    deny all;\n  }\n}\n"
          #:got text
          #:name "Two spaces a level, the brace at the header's depth")))
    (test "A Section Indents Its Settings As Deeply As Its Name"
      (assert-equal
       #:expect "[database]\ntype = sqlite3\npath = /var/lib/grafana/grafana.db\n"
       #:got (ini-text
              (section "database"
                       (setting "type" "sqlite3")
                       (setting "path" "/var/lib/grafana/grafana.db")))
       #:name "The name and its settings share a depth"))
    (test "`nodes' Splices Lists And Drops #f"
      (assert-equal #:expect 3
        #:got (length (nodes (directive "a")
                             (if #f (directive "b") #f)
                             (list (directive "c") (directive "d"))))
        #:name "A conditional and a list are both just nodes")
      (assert-equal #:expect "a;\nd;\n"
        #:got (nginx-text (nodes (directive "a")
                                 (if #f (directive "b") #f)
                                 (if #t (directive "d") #f)))
        #:name "and what `#f' produced is not printed"))
    (test "The Emitters Print What The Rendered Files Carry"
      (assert-true (contains? (nginx-conf-text) "\n  server {\n    listen 80;\n")
        #:name "nginx's own server block is two spaces in, its listens four")
      (assert-true
       (contains? (nginx-conf-text)
                  "\n  upstream byggsteg-proxy {\n    server 127.0.0.1:50002;\n    keepalive 64;\n    keepalive_timeout 60s;\n  }\n")
       #:name "and an upstream's brace is at its own depth")
      (assert-true (contains? (grafana-ini-text) "\n[database]\ntype = sqlite3\n")
        #:name "Grafana's ini is sections of settings")
      (assert-true (contains? (sysctl-conf-text) "\nnet.ipv4.tcp_rfc1337 = 1\n")
        #:name "sysctl is the same grammar without the sections")
      (assert-true (contains? (podman-containers-conf-text) "\n[engine]\n")
        #:name "Podman's configuration too"))))

(define (spec)
  (veritas-run #:concurrent? #f #:shuffle? #f
    (nginx-suite)
    (certbot-suite)
    (firewall-suite)
    (radio-suite)
    (jobs-suite)
    (secrets-gfs-suite)
    (parity-iso-suite)
    (tools-and-stores-suite)
    (disk-space-suite)
    (containers-suite)
    (config-suite)))

;;; render-spec.scm ends here
