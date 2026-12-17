;; heks-vps - a minimal Void Linux web server configuration in Guile Scheme
;;
;; SPDX-License-Identifier: MIT
;; Copyright © Josep Bigorra <jjbigorra@gmail.com>

;;; Commentary:
;;
;; Assemble the full install plan for a Void Linux web server.  The plan
;; is pure data until `stage-plan!' or `apply-plan!' runs it:
;;
;;   heks-vps stage --root /tmp/preview   write the files for inspection
;;   sudo heks-vps apply                  write them to / and run the commands
;;
;; Every generated run script, job and helper is a Guile Scheme script
;; installed next to the runtime library under /etc/heks-vps/lib/heks-vps.
;; Commands are argv lists, never shell strings.  Accounts and directory
;; ownership are created first, then packages and the collection's own tools
;; - maak, sift, mutastructura and bewaking - are installed, host identity is
;; applied and the services are restarted.

;;; Code:

(define-module (heks-vps install)
  #:use-module (ice-9 format)
  #:use-module (ice-9 optargs)
  #:use-module (srfi srfi-1)
  #:use-module (srfi srfi-13)
  #:use-module ((heks-vps settings) #:prefix set:)
  #:use-module (heks-vps prelude)
  #:use-module (heks-vps plan)
  #:use-module (heks-vps packages)
  #:use-module (heks-vps nginx)
  #:use-module (heks-vps certbot)
  #:use-module (heks-vps firewall)
  #:use-module (heks-vps radio)
  #:use-module (heks-vps jobs)
  #:use-module (heks-vps maintenance)
  #:use-module (heks-vps containers)
  #:use-module (heks-vps monitoring)
  #:use-module (heks-vps security)
  #:use-module (heks-vps host)
  #:use-module (heks-vps apps)
  #:use-module (heks-vps services)
  #:use-module (heks-vps shell)
  #:use-module (heks-vps stores)
  #:export (accounts-script
            install-tools-script
            cli-wrapper-text
            install-entries
            install-commands
            install-plan
            stage-install
            apply-install))

(define (source-directory)
  (dirname (or (current-filename)
               (string-append (or (getenv "HEKS_VPS_SOURCE") ".")
                              "/src/heks-vps/install.scm"))))

(define (accounts-script)
  ;; The subordinate id ranges travel with the accounts because the accounts
  ;; are what makes shadow's `useradd' allocate a block of its own: the job
  ;; writes the plan's /etc/subuid and /etc/subgid after the accounts exist.
  (call-script 'runtime "create-accounts"
               (format #f "#:log-file ~s~%  #:admin-user ~s~%  #:runner-user ~s~%  #:backup-user ~s~%  #:clone-root ~s~%  #:checkout-directory ~s~%  #:gfs-marker-directory ~s~%  #:postgresql-data-directory ~s~%  #:web-root ~s~%  #:subid-text ~s"
                       (service-log-file 'create-accounts)
                       (set:admin-user)
                       (set:runner-user)
                       (set:backup-user)
                       (set:clone-root)
                       (set:checkout-directory)
                       (set:gfs-marker-directory)
                       (set:postgresql-data-directory)
                       (set:web-root)
                       (string-append (podman-subid-text) "\n"))))

(define (install-tools-script)
  "Return the job script that installs the collection's own tools.

The releases are the ones `packaging/void' names, read when this plan is
rendered: the job carries them as literals, so the script on the host does not
need the checkout to know what to fetch or what to check it against."
  (call-script 'runtime "install-collection-tools"
               (format #f "#:log-file ~s~%  #:tools '~s"
                       (service-log-file 'install-tools)
                       (collection-tool-specs))))

(define (cli-wrapper-text)
  (scheme-script
   (format #f "(let ((launcher ~s))
  (apply execl launcher launcher (cdr (command-line))))
"
           (join-path (set:checkout-directory) "bin" "heks-vps"))))

(define (restart-all-script)
  (let* ((services
          (append (map car (service-run-scripts))
                  (package-services))))
    (call-script 'runtime "restart-services"
                 (format #f "#:log-file ~s~%  #:services '~s"
                         (service-log-file 'restart-all)
                         (delete-duplicates services)))))

(define (runtime-lib-entries)
  (let ((source (source-directory)))
    (list
     (directory-entry "/etc/heks-vps/lib" #:mode #o755)
     (directory-entry "/etc/heks-vps/lib/heks-vps" #:mode #o755)
     (file-entry "/etc/heks-vps/lib/heks-vps/core.scm"
                 (read-file (join-path source "core.scm"))
                 #:mode #o644)
     (file-entry "/etc/heks-vps/lib/heks-vps/runtime.scm"
                 (read-file (join-path source "runtime.scm"))
                 #:mode #o644)
     (file-entry "/etc/heks-vps/lib/heks-vps/maintenance-runtime.scm"
                 (read-file (join-path source "maintenance-runtime.scm"))
                 #:mode #o644)
     (file-entry "/etc/heks-vps/lib/heks-vps/cve.scm"
                 (read-file (join-path source "cve.scm"))
                 #:mode #o644))))

(define (install-entries)
  (append
   (list
    (directory-entry "/usr/local/bin" #:mode #o755)
    (directory-entry "/var/lib/prometheus/node-exporter" #:mode #o755)
    (file-entry "/etc/heks-vps/jobs/create-accounts.scm"
                (accounts-script)
                #:mode #o755)
    (file-entry "/etc/heks-vps/jobs/install-tools.scm"
                (install-tools-script)
                #:mode #o755)
    (file-entry "/etc/heks-vps/jobs/restart-all.scm"
                (restart-all-script)
                #:mode #o755)
    (file-entry "/usr/local/bin/heks-vps"
                (cli-wrapper-text)
                #:mode #o755))
   (runtime-lib-entries)))

(define (install-commands)
  (append
   (list
    (command-entry (list "/etc/heks-vps/jobs/create-accounts.scm"))
    ;; The packages bring files of their own at paths the plan also writes -
    ;; Void's nginx and mpd ship `/etc/sv/<name>/run' - and their install
    ;; scripts create directories with whatever ownership the package recorded
    ;; (/var/log/icecast arrived as nobody:nogroup).  staging the plan again
    ;; after them is what makes the plan's copies the ones that stay: without
    ;; it the host ran Void's nginx run script, which does not create
    ;; /run/nginx, so nginx exited on every start with `open()
    ;; "/run/nginx/nginx.pid" failed', and icecast could not open its log.
    (let ((argv (install-packages-argv)))
      (command-entry (cons "/usr/bin/xbps-install" (cdr argv))
                     #:restage? #t))
    (command-entry (list "/etc/heks-vps/jobs/install-tools.scm")))
   (stores-commands)
   (append
    (list
     (command-entry (list "/etc/heks-vps/jobs/enable-sshd-include.scm")
                    #:fatal? #f)
     (command-entry (list "/etc/heks-vps/jobs/configure-host.scm")
                    #:fatal? #f)
     (command-entry (list "/etc/heks-vps/jobs/clone-applications.scm")
                    #:fatal? #f)
     ;; After the checkouts exist: a database or an env.scm still in one is
     ;; moved into the application's /etc state directory, which its image
     ;; mounts.  Before the restart below, so the daemon comes back on the new
     ;; path.
     (command-entry (list "/etc/heks-vps/jobs/app-state.scm")
                    #:fatal? #f)
     (command-entry (list "/etc/heks-vps/jobs/secrets-apply.scm")
                    #:fatal? #f)
     (command-entry (list "/etc/heks-vps/jobs/activate-nginx-config.scm")
                    #:fatal? #f)
     (command-entry (list "/usr/sbin/nginx" "-t") #:fatal? #f)
     (command-entry (list "/etc/heks-vps/jobs/restart-all.scm")
                    #:fatal? #f))
    (if (set:certbot-auto-initial?)
        (list (command-entry (list "/etc/heks-vps/jobs/certbot-initial.scm")
                             #:fatal? #f))
        '()))))

(define (install-plan)
  "Return the complete plan for the host."
  (append
   (nginx-entries)
   (certbot-entries)
   firewall-entries
   sysctl-entries
   (host-entries)
   (stores-entries)
   (apps-entries)
   (radio-entries)
   (jobs-entries)
   (maintenance-entries)
   (containers-entries)
   (if (set:enable-monitoring?) (monitoring-entries) '())
   (security-entries)
   (shell-entries)
   (services-entries)
   (install-entries)
   (install-commands)))

(define* (stage-install #:key (root ""))
  (stage-plan! (install-plan) #:root root))

(define* (apply-install #:key (port (current-output-port)))
  "Apply the host's install plan under `/'.  Returns 0 when it applied."
  (apply-plan! (install-plan) #:port port))

;;; install.scm ends here
