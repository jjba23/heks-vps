;; heks-vps - full staged install test
;;
;; SPDX-License-Identifier: MIT
;; Copyright © Josep Bigorra <jjbigorra@gmail.com>

;;; Commentary:
;;
;; Render the complete machine into a temporary root.  This is the test
;; that catches a module that throws while being rendered, a service
;; without a run script, a missing monitoring asset, a shell script with
;; a syntax error, and any leftover Minecraft configuration.

;;; Code:

(define-module (veritas unit install-spec)
  #:use-module (veritas veritas)
  #:use-module (veritas temp)
  #:use-module (ice-9 format)
  #:use-module (ice-9 ftw)
  #:use-module (ice-9 rdelim)
  #:use-module (ice-9 popen)
  #:use-module (ice-9 textual-ports)
  #:use-module (srfi srfi-1)
  #:use-module (srfi srfi-13)
  #:use-module ((heks-vps settings) #:prefix set:)
  #:use-module ((heks-vps core) #:prefix core:)
  #:use-module (heks-vps plan)
  #:use-module (heks-vps install)
  #:use-module (heks-vps services)
  #:use-module (heks-vps shell)
  #:export (spec))

(define (contains? text needle)
  (and (string-contains text needle) #t))

(define (write-fixture-secrets directory)
  (mkdir directory #o700)
  (for-each (lambda (name)
              (let ((path (format #f "~a/~a" directory name)))
                (call-with-output-file path
                  (lambda (port)
                    (format port "fixture-~a~%" name)))
                (chmod path #o600)))
            '("mpd-admin" "mpd-read" "icecast-source" "icecast-admin"
              "dockerhub-token")))

(define (staged-files root)
  "Return every regular file below ROOT, not following symlinks."
  (let loop ((directory root) (files '()))
    (if (not (file-exists? directory))
        files
        (let ((entries (scandir directory)))
          (if (not entries)
              files
              (let walk ((entries (filter (lambda (name)
                                            (not (member name '("." ".."))))
                                          entries))
                         (files files))
                (if (null? entries)
                    files
                    (let* ((name (car entries))
                           (path (string-append directory "/" name))
                           (type (stat:type (lstat path))))
                      (walk (cdr entries)
                            (cond
                             ((eq? type 'directory) (loop path files))
                             ((eq? type 'regular) (cons path files))
                             (else files)))))))))))

(define (read-all path)
  (call-with-input-file path get-string-all))

(define (read-all-utf8 path)
  "Read PATH as UTF-8, whatever the locale this test runs under says.

A plan entry is written as UTF-8 on purpose (the shell configuration's prompt
is drawn with a sigil and a box), and a machine without the locale installed
reads a file back as ASCII - the test says which encoding it means."
  (call-with-input-file path
    (lambda (port)
      (set-port-encoding! port "UTF-8")
      (get-string-all port))))

(define (guile-syntax-ok? path)
  (zero? (system* "guile" "--no-auto-compile" "-c"
                  (format #f "(call-with-input-file ~s (lambda (p) (let r () (let ((x (read p))) (unless (eof-object? x) (r))))))"
                          path))))

(define (guile-script? path)
  (and (file-exists? path)
       (eq? (stat:type (stat path)) 'regular)
       (let ((port (open-input-file path)))
         (let ((start (get-string-n port 2)))
           (close-port port)
           (equal? start "#!")))))

(define (staged-plan-ok? root)
  (and        (file-exists? (string-append root "/etc/nginx/nginx.conf"))
       (file-exists? (string-append root "/etc/heks-vps/nginx-full.conf"))
       (file-exists? (string-append root "/etc/heks-vps/nginx-bootstrap.conf"))
       (file-exists? (string-append root "/etc/heks-vps/jobs/activate-nginx-config.scm"))
       (file-exists? (string-append root "/etc/heks-vps/jobs/certbot-initial.scm"))
       (file-exists? (string-append root "/etc/mpd.conf"))
       (file-exists? (string-append root "/etc/icecast.xml"))
       (file-exists? (string-append root "/etc/grafana/grafana.ini"))
       (file-exists? (string-append root "/etc/logrotate.d/heks-vps"))
       (file-exists? (string-append root "/etc/sv/alloy/run"))
       (file-exists? (string-append root "/etc/sv/byggsteg-daemon/run"))
       (file-exists? (string-append root "/etc/sv/podman-api-joe/run"))
       (file-exists? (string-append root "/etc/cron.d/heks-vps"))
       (file-exists? (string-append root "/etc/cron.d/heks-vps-maintenance"))
       (file-exists? (string-append root "/etc/cron.d/heks-vps-security"))
       (file-exists? (string-append root "/etc/heks-vps/monitoring/prometheus.yml"))
       (file-exists? (string-append root "/etc/heks-vps/lib/heks-vps/core.scm"))
       (file-exists? (string-append root "/usr/local/bin/heks-vps"))))

(define (spec)
  (let ((fixture (make-temporary-directory "heks-vps-install-spec"))
        (secrets (string-append (make-temporary-directory "heks-vps-secrets-spec")
                                "/secrets")))
    (dynamic-wind
      (lambda () #t)
      (lambda ()
        (write-fixture-secrets secrets)
        (let ((root (string-append fixture "/stage")))
          (veritas-run #:concurrent? #f #:shuffle? #f
            (suite "The complete staged machine"
              #:concurrent? #f #:shuffle? #f
              (test "The Plan Stages Without Throwing"
                (let ((count (parameterize ((set:secrets-directory secrets))
                               (stage-plan! (install-plan) #:root root))))
                  (assert-true (> count 100)
                    #:name "A substantial tree was staged")
                  (assert-true (staged-plan-ok? root)
                    #:name "The core configuration files are present")))
              (test "Every Service Has a Run Script and an Enable Link"
                (let ((services '("nginx" "icecast" "mpd" "postgresql"
                                  "heks-vps-network" "heks-vps-storage"
                                  "heks-vps-node-exporter"
                                  "byggsteg-daemon" "torikomi-daemon"
                                  "lucidplan-daemon" "symbanta-api-daemon"
                                  "wikimusic-daemon" "pingwing-daemon"
                                  "ggg-daemon" "prometheus" "loki" "grafana"
                                  "tempo" "alloy" "podman-api-joe"
                                  "podman-api-byggsteg-runner"))
                      (links '("sshd" "crond" "socklog-unix" "nanoklogd"
                               "openntpd" "dbus" "elogind" "dhcpcd"
                               "nix-daemon")))
                  (for-each
                   (lambda (name)
                     (assert-true
                      (file-exists? (format #f "~a/etc/sv/~a/run" root name))
                      #:name (format #f "~a has a run script" name))
                     (assert-equal
                      #:expect (format #f "/etc/sv/~a" name)
                      #:got (readlink (format #f "~a/etc/runit/runsvdir/default/~a"
                                              root name))
                      #:name (format #f "~a is enabled" name)))
                   services)
                  (for-each
                   (lambda (name)
                     (assert-equal
                      #:expect (format #f "/etc/sv/~a" name)
                      #:got (readlink (format #f "~a/etc/runit/runsvdir/default/~a"
                                              root name))
                      #:name (format #f "package service ~a is enabled" name)))
                   links)))
              (test "Every Generated Script Is Guile Scheme and Parses"
                (let* ((all (staged-files root))
                       ;; The server's bash configuration is the one .sh file
                       ;; the plan stages: it *is* bash, and Void's
                       ;; /etc/bash/bashrc sources /etc/bash/bashrc.d/*.sh.
                       (shell-files (filter (lambda (path)
                                              (and (string-suffix? ".sh" path)
                                                   (not (string=? path
                                                                  (string-append
                                                                   root shell-rc-path)))))
                                            all))
                       (scripts (filter (lambda (path)
                                          (and (not (string-prefix? "/var/cache" path))
                                               (or (guile-script? path)
                                                   (string-suffix? ".scm" path))))
                                        all)))
                  (assert-equal #:expect '() #:got shell-files
                    #:name "No .sh file is staged except the shell configuration")
                  (assert-true (file-exists? (string-append root shell-rc-path))
                    #:name "The bash configuration is staged where Void's bashrc looks")
                  (assert-true
                   (zero? (system* "bash" "-n" (string-append root shell-rc-path)))
                   #:name "and bash parses it")
                  (assert-true
                   (contains? (read-all-utf8 (string-append root shell-rc-path))
                              (string (integer->char #x3bb)))
                   #:name "it is UTF-8: the prompt wears the sigil")
                  (assert-true (> (length scripts) 40)
                    #:name "The Guile scripts were found")
                  (for-each (lambda (path)
                              (assert-true (guile-syntax-ok? path)
                                #:name (format #f "guile read ~a"
                                               (string-drop path (string-length root)))))
                            scripts)))
              (test "No Minecraft and No Old Namespace Remain"
                (let* ((text (string-join
                             (map read-all
                                  (filter (lambda (path)
                                            (or (string-suffix? ".scm" path)
                                                (string-suffix? ".sh" path)
                                                (string-suffix? ".conf" path)
                                                (string-suffix? ".yml" path)
                                                (string-suffix? ".json" path)
                                                (string-suffix? ".rules" path)
                                                (string-suffix? ".xml" path)
                                                (string=? (basename path) "run")
                                                (string-prefix? (string-append root "/etc/cron.d/")
                                                                path)))
                                          (staged-files root)))
                             "\n"))
                      (lower (string-downcase text)))
                  (assert-equal #:expect #f
                    #:got (contains? lower "minecraft")
                    #:name "No staged file mentions Minecraft")
                  (assert-equal #:expect #f
                    #:got (contains? lower "25565")
                    #:name "No staged file opens the Minecraft port")
                  (assert-equal #:expect #f
                    #:got (contains? lower "wolk_security")
                    #:name "No old wolk metric prefix remains")))
              (test "The Secrets and Monitoring Assets Are Wired"
                (assert-true
                 (contains? (read-all (format #f "~a/etc/cron.d/heks-vps-secrets" root))
                            "secrets-apply.scm")
                  #:name "secrets-apply is on cron")
                (assert-true
                 (contains? (read-all (format #f "~a/etc/heks-vps/grafana/provisioning/datasources/datasources.yml" root))
                            "uid: prometheus")
                  #:name "Grafana provisions Prometheus")
                (assert-true
                 (contains? (read-all (format #f "~a/etc/heks-vps/monitoring/alloy.alloy" root))
                            "/var/log/socklog/*/current")
                  #:name "Alloy tails Void's socklog files"))
              (test "Account and Clone Jobs Pass Ownership Settings"
                (let ((accounts (read-all (format #f "~a/etc/heks-vps/jobs/create-accounts.scm" root)))
                      (clone (read-all (format #f "~a/etc/heks-vps/jobs/clone-applications.scm" root))))
                  (assert-true (contains? accounts "#:clone-root")
                    #:name "create-accounts receives the clone root")
                  (assert-true (contains? accounts "#:checkout-directory")
                    #:name "create-accounts receives the checkout directory")
                  (assert-true (contains? accounts "#:gfs-marker-directory")
                    #:name "create-accounts receives the GFS marker directory")
                  (assert-true
                   (contains? accounts
                              (format #f "#:subid-text ~s"
                                      (read-all (format #f "~a/etc/subuid" root))))
                   #:name "create-accounts receives the same subordinate id ranges the plan wrote")
                  (assert-true (contains? clone "#:owner")
                    #:name "clone-applications receives the admin owner")))
              (test "Nginx Activation and Certificate Jobs Run in Order"
                (parameterize ((set:secrets-directory secrets))
                  (let* ((commands (map entry-argv (plan-commands (install-plan))))
                         (index (lambda (path)
                                  (list-index (lambda (argv)
                                                (string=? (car argv) path))
                                              commands)))
                         (activate (index "/etc/heks-vps/jobs/activate-nginx-config.scm"))
                         (nginx-test (index "/usr/sbin/nginx"))
                         (restart (index "/etc/heks-vps/jobs/restart-all.scm"))
                         (certbot (index "/etc/heks-vps/jobs/certbot-initial.scm")))
                    (assert-true
                     (and activate nginx-test restart certbot
                          (< activate nginx-test restart certbot))
                     #:name "Activation, nginx test, restart and initial certificates run in order"))))
              (test "Automatic Initial Certificates Can Be Disabled"
                (parameterize ((set:secrets-directory secrets)
                               (set:certbot-auto-initial? #f))
                  (let ((commands
                         (map (lambda (entry) (car (entry-argv entry)))
                              (plan-commands (install-plan)))))
                    (assert-equal #:expect #f
                      #:got (if (member "/etc/heks-vps/jobs/certbot-initial.scm"
                                        commands)
                                #t #f)
                      #:name "No initial certificate command is queued"))))
              (test "The Collection Tools and the Nix Store Are Staged"
                (assert-true
                 (file-exists?
                  (format #f "~a/etc/heks-vps/jobs/install-tools.scm" root))
                 #:name "The collection tool job is staged")
                (assert-equal #:expect #f
                  #:got (file-exists?
                         (format #f "~a/etc/heks-vps/jobs/install-maak.scm" root))
                  #:name "The maak-only job is gone")
                (assert-true
                 (contains?
                  (read-all (format #f "~a/etc/heks-vps/jobs/install-tools.scm" root))
                  "\"maak\"")
                 #:name "The tool job names maak")
                (assert-true
                 (contains? (read-all (format #f "~a/etc/nix/nix.conf" root))
                            "experimental-features = nix-command flakes")
                 #:name "The Nix configuration is staged")
                (assert-equal #:expect "/etc/sv/nix-daemon"
                  #:got (readlink
                         (format #f "~a/etc/runit/runsvdir/default/nix-daemon" root))
                  #:name "The nix-daemon service is enabled")
                (assert-equal #:expect #f
                  #:got (file-exists?
                         (format #f "~a/etc/heks-vps/jobs/install-guix.scm" root))
                  #:name "Guix is not staged while `enable-guix?' is off"))
              (test "A Host With Guix Stages Its Service and Installer"
                (let ((guix-root (string-append fixture "/guix-stage")))
                  (parameterize ((set:secrets-directory secrets)
                                 (set:enable-guix? #t))
                    (stage-plan! (install-plan) #:root guix-root))
                  (assert-true
                   (file-exists?
                    (format #f "~a/etc/heks-vps/jobs/install-guix.scm" guix-root))
                   #:name "The Guix installer job is staged")
                  (assert-true
                   (file-exists? (format #f "~a/etc/sv/guix-daemon/run" guix-root))
                   #:name "The guix-daemon run script is staged")
                  (assert-equal #:expect "/etc/sv/guix-daemon"
                    #:got (readlink
                           (format #f "~a/etc/runit/runsvdir/default/guix-daemon"
                                   guix-root))
                    #:name "The guix-daemon service is enabled")
                  (assert-true
                   (contains?
                    (read-all
                     (format #f "~a/etc/heks-vps/jobs/install-guix.scm" guix-root))
                    "GUIX_LOCPATH")
                   #:name "The installer job carries the login shell's locales")
                  (assert-equal #:expect '()
                    #:got (filter (lambda (path)
                                    (and (string-suffix? ".sh" path)
                                         (not (string=? path
                                                        (string-append
                                                         guix-root shell-rc-path)))))
                                  (staged-files guix-root))
                    #:name "No shell file is staged, even with Guix enabled, but the shell configuration")
                  (assert-true
                   (guile-syntax-ok?
                    (format #f "~a/etc/sv/guix-daemon/run" guix-root))
                   #:name "The daemon run script parses as Guile")))
              (test "A Copied Tree Keeps the Times It Was Copied From"
                ;; Guile loads a module's compiled `.go' only while it is no
                ;; older than the `.scm' it was compiled from (`more-recent?'
                ;; in ice-9/boot-9.scm), and a Guix store stamps every file it
                ;; holds with one time - `lib/.../*.go' beside its
                ;; `share/.../*.scm'.  `copy-file' stamped the destination with
                ;; the clock of the copy instead, and a walk writes `lib'
                ;; before `share', so every compiled module came out older than
                ;; its source: Guile then tried to recompile its own compiler,
                ;; which is what stopped `guix' from booting in a byggsteg job.
                (let* ((source (string-append fixture "/copy-times/source"))
                       (copy (string-append fixture "/copy-times/copy"))
                       (compiled (string-append source "/lib/mod.go"))
                       (module (string-append source "/share/mod.scm"))
                       (stamped (string-append source "/etc/stamped")))
                  (core:write-file-atomic compiled "compiled\n" #:mode #o644)
                  (core:write-file-atomic module "source\n" #:mode #o644)
                  (core:write-file-atomic stamped "other\n" #:mode #o644)
                  ;; The store's own time on both halves of the module ...
                  (utime compiled 1 1 0 0)
                  (utime module 1 1 0 0)
                  ;; ... and a time of its own on a third file, to tell a copy
                  ;; that carries times from one that stamps everything alike.
                  (utime stamped 1234567890 1234567890 123456789 987654321)
                  (utime source 1 1 0 0)
                  (core:copy-tree-recursive source copy)
                  (let ((go (stat (string-append copy "/lib/mod.go")))
                        (scm (stat (string-append copy "/share/mod.scm")))
                        (other (stat (string-append copy "/etc/stamped"))))
                    (assert-true (>= (stat:mtime go) (stat:mtime scm))
                      #:name "The compiled module is no older than its source")
                    (assert-equal #:expect 1 #:got (stat:mtime go)
                      #:name "The store's time is the copy's, to the second")
                    (assert-equal #:expect 0 #:got (stat:mtimensec go)
                      #:name "and to the nanosecond")
                    (assert-equal #:expect 1234567890 #:got (stat:mtime other)
                      #:name "A file's own time is carried, not the copy's clock")
                    (assert-equal #:expect 987654321 #:got (stat:mtimensec other)
                      #:name "nanoseconds included")
                    (assert-equal #:expect 1 #:got (stat:mtime (stat copy))
                      #:name "A directory keeps its time after its children are written"))))
              (test "Every Service Is Named With a String"
                (let ((names (map car (service-run-scripts))))
                  (assert-equal #:expect '()
                    #:got (filter (lambda (name) (not (string? name))) names)
                    #:name "No service is named with a symbol")
                  (for-each (lambda (name)
                              (assert-true (if (member name names) #t #f)
                                #:name (format #f "~a is a service" name)))
                            '("nginx" "prometheus" "loki" "grafana" "tempo"
                              "alloy"))
                  (assert-true
                   (parameterize ((set:enable-guix? #t))
                     (if (member "guix-daemon"
                                 (map car (service-run-scripts)))
                         #t #f))
                   #:name "guix-daemon joins them when Guix is enabled"))
                (assert-true
                 (contains? (read-all
                             (format #f "~a/etc/heks-vps/jobs/restart-all.scm" root))
                            "\"prometheus\"")
                 #:name "The restart job carries the monitoring services as strings"))
              (test "A Generated Script's Output Is Line Buffered"
                (let ((scripts (filter guile-script? (staged-files root))))
                  (assert-true (> (length scripts) 40)
                    #:name "The installed scripts were found")
                  (for-each
                   (lambda (path)
                     (assert-true
                      (contains? (read-all path)
                                 "(setvbuf (current-output-port) 'line)")
                      #:name (format #f "~a buffers its output by line"
                                     (string-drop path (string-length root)))))
                   scripts)))
              (test "Applying Answers With a Status and Not a Command Count"
                (let* ((port (open-output-string))
                       (ok (parameterize ((current-output-port port))
                             (apply-commands!
                              (list (command-entry (list "true"))
                                    (command-entry (list "true")))
                              #:port port)))
                       (tolerated (parameterize ((current-output-port port))
                                    (apply-commands!
                                     (list (command-entry (list "true"))
                                           (command-entry (list "false")
                                                          #:fatal? #f)
                                           (command-entry (list "true")))
                                     #:port port))))
                  (assert-equal #:expect 0 #:got ok
                    #:name "Two successful commands answer 0, not 2")
                  (assert-equal #:expect 0 #:got tolerated
                    #:name "A non-fatal command that fails is not a failure of the run")))
              (test "An Absent Entry Removes What an Earlier Apply Wrote"
                ;; A daemon the plan no longer renders (disabled-app-daemons)
                ;; was a service of an earlier apply: the plan cannot just stop
                ;; writing it, runsv would keep starting it from the /etc/sv
                ;; directory and enable link that are already there.
                (let* ((root (string-append fixture "/absent"))
                       (link (string-append
                              root "/etc/runit/runsvdir/default/ggg-daemon"))
                       (service (string-append root "/etc/sv/ggg-daemon")))
                  (core:mkdir-p (string-append root "/etc/runit/runsvdir/default"))
                  (core:mkdir-p service)
                  (call-with-output-file (string-append service "/run")
                    (lambda (port) (display "old run script\n" port)))
                  (symlink "/etc/sv/ggg-daemon" link)
                  (stage-plan!
                   (list (absent-entry "/etc/runit/runsvdir/default/ggg-daemon")
                         (absent-entry "/etc/sv/ggg-daemon"))
                   #:root root)
                  (assert-true (not (file-exists? link))
                    #:name "The enable link is gone")
                  (assert-true (not (file-exists? service))
                    #:name "The service directory and its run script are gone")
                  (assert-equal #:expect 1
                    #:got (stage-plan!
                           (list (absent-entry "/etc/sv/never-existed"))
                           #:root root)
                    #:name "Removing what is not there is not an error")))
              (test "The CLI Wrapper Points at the Checkout"
                (assert-true
                 (contains? (read-all (format #f "~a/usr/local/bin/heks-vps" root))
                            "/etc/byggsteg/job-clone/heks-vps/trunk/bin/heks-vps")
                  #:name "The installed wrapper runs the checkout's CLI"))
              (test "The Package Command Re-Stages What It Overwrote"
                ;; `xbps-install' unpacks Void's own /etc/sv/nginx/run and
                ;; /etc/sv/mpd/run over the plan's, and its install scripts
                ;; create directories owned by nobody:nogroup.  The command
                ;; that installs the packages is the one marked `restage?',
                ;; and the pass after it puts the plan's copies back.
                (let* ((plan (parameterize ((set:secrets-directory secrets))
                               (install-plan)))
                       (package-command
                        (find (lambda (item)
                                (and (eq? (entry-kind item) 'command)
                                     (string=? (car (entry-argv item))
                                               "/usr/bin/xbps-install")))
                              plan))
                       (other-commands
                        (remove (lambda (item)
                                  (and (eq? (entry-kind item) 'command)
                                       (string=? (car (entry-argv item))
                                                 "/usr/bin/xbps-install")))
                                (plan-commands plan))))
                  (assert-true (if package-command #t #f)
                    #:name "The package install is a command in the plan")
                  (assert-true (entry-restage? package-command)
                    #:name "The package install is marked for a re-stage")
                  (for-each
                   (lambda (item)
                     (assert-true (not (entry-restage? item))
                       #:name (format #f "~a does not re-stage"
                                      (string-join (entry-argv item) " "))))
                   other-commands)
                  (let* ((restage-root
                          (string-append fixture "/restage"))
                         (tiny (list (file-entry "/etc/thing" "planned\n")))
                         (overwriting
                          (command-entry
                           (list "sh" "-c"
                                 (format #f "printf 'package\\n' > ~a/etc/thing"
                                         restage-root))
                           #:restage? #t))
                         (port (open-output-string)))
                    (stage-plan! tiny #:root restage-root)
                    (parameterize ((current-output-port port))
                      (apply-commands!
                       (append tiny (list overwriting))
                       #:port port #:root restage-root))
                    (assert-equal #:expect "planned\n"
                      #:got (read-all (format #f "~a/etc/thing" restage-root))
                      #:name "The plan's file is back after the re-stage")
                    (let ((kept-root (string-append fixture "/kept"))
                          (keeping (command-entry
                                    (list "sh" "-c"
                                          (format #f "printf 'package\\n' > ~a/etc/thing"
                                                  (string-append fixture "/kept")))
                                    #:restage? #f)))
                      (stage-plan! tiny #:root kept-root)
                      (parameterize ((current-output-port port))
                        (apply-commands!
                         (append tiny (list keeping))
                         #:port port #:root kept-root))
                      (assert-equal #:expect "package\n"
                        #:got (read-all (format #f "~a/etc/thing" kept-root))
                        #:name "A command without the mark leaves the file alone")))))))))
      (lambda ()
        (remove-directory-tree fixture)
        (remove-directory-tree (dirname secrets))))))

;;; install-spec.scm ends here
