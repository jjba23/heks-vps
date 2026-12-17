;; heks-vps - a minimal Void Linux web server configuration in Guile Scheme
;;
;; SPDX-License-Identifier: MIT
;; Copyright © Josep Bigorra <jjbigorra@gmail.com>

;;; Commentary:
;;
;; Command line for heks-vps.  The same CLI is used from a checkout and
;; installed as /usr/local/bin/heks-vps on the server.

;;; Code:

(define-module (heks-vps cli)
  #:declarative? #f
  #:use-module (ice-9 format)
  #:use-module (ice-9 optargs)
  #:use-module (ice-9 textual-ports)
  #:use-module (srfi srfi-1)
  #:use-module (srfi srfi-11)
  #:use-module (srfi srfi-13)
  #:use-module ((heks-vps settings) #:prefix set:)
  #:use-module (heks-vps prelude)
  #:use-module (heks-vps plan)
  #:use-module (heks-vps install)
  #:use-module ((heks-vps secrets) #:prefix secrets:)
  #:use-module ((heks-vps gfs) #:prefix gfs:)
  #:use-module ((heks-vps security) #:prefix security:)
  #:use-module ((heks-vps apps) #:prefix apps:)
  #:use-module ((heks-vps runtime) #:prefix runtime:)
  #:use-module ((heks-vps iso) #:prefix iso:)
  #:use-module ((heks-vps certbot) #:prefix certbot:)
  #:use-module ((heks-vps htpasswd) #:prefix htpasswd:)
  #:export (usage
            main
            certbot-request-command
            certbot-renew-command))

(define usage
  "Usage: heks-vps COMMAND [ARGS]

Render and install the Void Linux web-server configuration.

  render [PATH]         list the install plan, or print one planned file
  stage [--root DIR]    write the plan under DIR (default /tmp/heks-vps-stage)
  apply                 write the plan to / and run its commands (root)
    secrets bootstrap      generate the radio passwords in the secrets directory
    secrets-apply [ARGS]  derive auth.json files (see secrets-apply --help)
    htpasswd COMMAND      manage the basic-auth file (list | add USER | remove USER)
  apps clone            clone or update the application checkouts
  certbot status        show configured certificates and their state
  certbot request [OPTS] request certificates from Let's Encrypt (root)
  certbot renew [OPTS]  renew certificates and reload nginx (root)
  iso render [DIR]      write the live ISO include tree for inspection
  iso build [OPTIONS]   build the unattended provisioning ISO (root)
  gfs [ARGS]            run GFS retention on the Storage Box (see gfs --help)
  audit                 run the security audit and write its textfile
  upgrade [--no-apply]  fetch the latest heks-vps and apply it (root)
  version               print the version
  help                  this text

Environment:
  HEKS_VPS_SECRETS      secrets directory (default /etc/secrets)
  HEKS_VPS_ROOT         checkout root used to find config.scm
")

(define (option-value arguments flag)
  (let loop ((rest arguments))
    (cond ((null? rest) #f)
          ((string=? (car rest) flag)
           (and (pair? (cdr rest)) (cadr rest)))
          ((string-prefix? (string-append flag "=") (car rest))
           (string-drop (car rest) (+ 1 (string-length flag))))
          (else (loop (cdr rest))))))

(define (strip-options arguments)
  (let loop ((rest arguments) (kept '()))
    (cond ((null? rest) (reverse kept))
          ((member (car rest) '("--root"))
           (loop (if (pair? (cdr rest)) (cddr rest) '()) kept))
          ((string-prefix? "--root=" (car rest))
           (loop (cdr rest) kept))
          (else (loop (cdr rest) (cons (car rest) kept))))))

(define (load-user-config!)
  "Load config.scm from the checkout when HEKS_VPS_ROOT names one."
  (let* ((root (getenv "HEKS_VPS_ROOT"))
         (file (and root (join-path root "config.scm"))))
    (when (and file (file-exists? file))
      (load file))
    (let ((override (getenv "HEKS_VPS_SECRETS")))
      (when override
        (set:secrets-directory override)))))

(define (render-command arguments port)
  ;; A plan entry is UTF-8 text - the shell configuration's prompt wears a
  ;; lambda and a box frame - and a machine without the locale installed
  ;; prints those as question marks unless the port says UTF-8, the way
  ;; `stage-entry!' writes it.
  (catch #t (lambda () (set-port-encoding! port "UTF-8")) (lambda args #f))
  (let* ((missing (secrets:missing-generated-secrets))
         (plan (if (null? missing)
                   (install-plan)
                   (begin
                     (format (current-error-port)
                             "heks-vps render: missing secret(s) in ~a: ~a; using placeholders (run `heks-vps secrets bootstrap` before stage or apply)~%"
                             (set:secrets-directory)
                             (string-join missing ", "))
                     (secrets:with-missing-secrets-placeholder
                      (lambda () (install-plan))))))
         (paths (strip-options arguments)))
    (cond
     ((null? paths)
      (for-each
       (lambda (item)
         (case (entry-kind item)
           ((command)
            (format port "command ~a~%" (string-join (entry-argv item) " ")))
           ((symlink)
            (format port "symlink ~a -> ~a~%"
                    (entry-path item) (entry-target item)))
           (else
            (format port "~a ~a~%" (entry-kind item) (entry-path item)))))
       plan)
      0)
     (else
      (let* ((wanted (car paths))
             (item (find (lambda (candidate)
                           (and (not (eq? (entry-kind candidate) 'command))
                                (string=? (entry-path candidate) wanted)))
                         plan)))
        (if item
            (begin
              (case (entry-kind item)
                ((file) (display (entry-content item) port))
                ((symlink) (format port "~a -> ~a~%" wanted (entry-target item)))
                (else (format port "~a is a ~a~%" wanted (entry-kind item))))
              (force-output port)
              0)
            (begin
              (format (current-error-port)
                      "heks-vps render: ~a is not in the install plan~%" wanted)
              1)))))))

(define (stage-command arguments port)
  (let ((root (or (option-value arguments "--root")
                  "/tmp/heks-vps-stage")))
    (let ((count (stage-plan! (install-plan) #:root root)))
      (format port "heks-vps: staged ~a entries under ~a~%" count root)
      0)))

(define (apply-command arguments port)
  ;; `apply-plan!' answers with a status and not with how many commands ran:
  ;; the launcher exits with what `main' returns, so when it answered with the
  ;; count a completed `apply' exited 11 and the ISO provisioner - which runs
  ;; the target's `apply' with a non-zero exit as fatal - stopped the install
  ;; at the last step.  See its docstring.
  (apply-plan! (install-plan) #:port port))

(define (secrets-bootstrap-command port)
  (let ((directory (set:secrets-directory)))
    (unless (file-exists? directory)
      (mkdir directory #o700)
      (chmod directory #o700))
    (secrets:ensure-generated-secrets! #:directory directory #:port port)
    (catch #t
      (lambda ()
        (secrets:apply-secrets #:directory directory #:dry-run? #f #:port port)
        0)
      (lambda (key . args)
        (format (current-error-port)
                "secrets: generated the radio passwords, but could not derive container logins: ~a~%"
                key)
        0))))

(define (secrets-command arguments port)
  (cond
   ((and (pair? arguments) (string=? (car arguments) "bootstrap"))
    (secrets-bootstrap-command port))
   ((and (pair? arguments) (string=? (car arguments) "apply"))
    (secrets:main #:argv (cons "secrets-apply"
                               (cons "--apply" (cdr arguments)))
                  #:port port))
   (else
    (secrets:main #:argv (cons "secrets-apply" arguments) #:port port))))

(define (apps-command arguments port)
  (cond
   ((and (pair? arguments) (string=? (car arguments) "clone"))
    (let ((status (runtime:clone-applications
                   #:clone-root (set:clone-root)
                   #:repositories (apps:application-repositories)
                   #:owner (set:admin-user))))
      (format port "heks-vps: application clone finished with status ~a~%"
              status)
      status))
   (else
    (format (current-error-port) "heks-vps: unknown apps subcommand~%")
    2)))

(define certbot-usage
  "Usage: heks-vps certbot COMMAND [ARGS]

Manage Let's Encrypt certificates for the domains in `nginx-sites`.

  status                show each configured certificate and its state
  request [OPTIONS]     request all configured certificates (root)
  renew [OPTIONS]       renew certificates due soon (root)

Request options:
  --dry-run             test without keeping a certificate
  --staging             use the Let's Encrypt staging CA (--test-cert)
  --cert NAME           request only this configured certificate (repeatable)

Renew options:
  --dry-run             test renewal without changing certificates

Environment:
  HEKS_VPS_ROOT         checkout root used to find config.scm
")

(define (certbot-state-label state)
  (case state
    ((valid) "valid")
    ((expiring) "expires soon")
    ((expired) "expired")
    ((missing) "missing")
    (else "unknown")))

(define (certbot-status-command arguments port)
  (cond
   ((and (pair? arguments)
         (member (car arguments) '("--help" "-h")))
    (display certbot-usage port)
    0)
   ((pair? arguments)
    (format (current-error-port)
            "heks-vps certbot status: unknown option: ~a~%" (car arguments))
    2)
   (else
    (let* ((cert-dir (set:certbot-certificate-directory))
           (results
            (map (lambda (cert)
                   (cons cert
                         (runtime:certificate-state
                          (car cert) #:cert-dir cert-dir)))
                 (certbot:certbot-certificates))))
      (for-each
       (lambda (result)
         (let ((cert (car result))
               (state (cdr result)))
           (format port "~a\t~a\t~a~%"
                   (car cert)
                   (string-join (cdr cert) ",")
                   (certbot-state-label state))))
       results)
      (if (every (lambda (result)
                   (memq (cdr result) '(valid expiring)))
                 results)
          0
          1)))))

(define (certbot-request-options arguments)
  (let loop ((rest arguments) (selected '()) (staging? #f) (dry-run? #f)
             (help? #f))
    (cond
     ((null? rest) (list 'ok (reverse selected) staging? dry-run? help?))
     ((member (car rest) '("--help" "-h"))
      (loop (cdr rest) selected staging? dry-run? #t))
     ((string=? (car rest) "--staging")
      (loop (cdr rest) selected #t dry-run? help?))
     ((string=? (car rest) "--dry-run")
      (loop (cdr rest) selected staging? #t help?))
     ((string=? (car rest) "--cert")
      (if (pair? (cdr rest))
          (loop (cddr rest) (cons (cadr rest) selected)
                staging? dry-run? help?)
          (list 'error "missing value for --cert")))
     ((string-prefix? "--cert=" (car rest))
      (let ((name (string-drop (car rest) 7)))
        (if (string-null? name)
            (list 'error "missing value for --cert")
            (loop (cdr rest) (cons name selected)
                  staging? dry-run? help?))))
     (else (list 'error (format #f "unknown option: ~a" (car rest)))))))

(define* (certbot-request-command arguments port #:key
                                   (root? (zero? (getuid)))
                                   (request runtime:certbot-initial))
  (let ((options (certbot-request-options arguments)))
    (if (eq? (car options) 'error)
        (begin
          (format (current-error-port)
                  "heks-vps certbot request: ~a~%" (cadr options))
          (display certbot-usage (current-error-port))
          2)
        (let ((selected (cadr options))
              (staging? (caddr options))
              (dry-run? (cadddr options))
              (help? (car (cddddr options))))
          (cond
           (help?
            (display certbot-usage port)
            0)
           ((not root?)
            (format (current-error-port)
                    "heks-vps certbot request: run as root~%")
            1)
           (else
            (let* ((certs (certbot:certbot-certificates))
                   (names (map car certs))
                   (unknown (filter (lambda (name)
                                      (not (member name names)))
                                    selected)))
              (if (pair? unknown)
                  (begin
                    (format (current-error-port)
                            "heks-vps certbot request: unknown certificate(s): ~a~%"
                            (string-join unknown ", "))
                    2)
                  (let ((chosen (if (null? selected)
                                    certs
                                    (filter (lambda (cert)
                                              (member (car cert) selected))
                                            certs))))
                    (request
                     #:log-file #f
                     #:web-root (set:web-root)
                     #:email (set:admin-email)
                     #:certs chosen
                     #:staging? (or staging? (set:certbot-staging?))
                     #:dry-run? dry-run?
                     #:cert-dir (set:certbot-certificate-directory)))))))))))

(define (certbot-renew-options arguments)
  (let loop ((rest arguments) (dry-run? #f) (help? #f))
    (cond
     ((null? rest) (list 'ok dry-run? help?))
     ((member (car rest) '("--help" "-h"))
      (loop (cdr rest) dry-run? #t))
     ((string=? (car rest) "--dry-run")
      (loop (cdr rest) #t help?))
     (else (list 'error (format #f "unknown option: ~a" (car rest)))))))

(define* (certbot-renew-command arguments port #:key
                                 (root? (zero? (getuid)))
                                 (renew runtime:certbot-renew))
  (let ((options (certbot-renew-options arguments)))
    (if (eq? (car options) 'error)
        (begin
          (format (current-error-port)
                  "heks-vps certbot renew: ~a~%" (cadr options))
          (display certbot-usage (current-error-port))
          2)
        (let ((dry-run? (cadr options))
              (help? (caddr options)))
          (cond
           (help?
            (display certbot-usage port)
            0)
           ((not root?)
            (format (current-error-port)
                    "heks-vps certbot renew: run as root~%")
            1)
           (else
            (renew
             #:log-file #f
             #:web-root (set:web-root)
             #:dry-run? dry-run?)))))))

(define (certbot-command arguments port)
  (cond
   ((or (null? arguments)
        (member (car arguments) '("--help" "-h")))
    (display certbot-usage port)
    0)
   ((string=? (car arguments) "status")
    (certbot-status-command (cdr arguments) port))
   ((string=? (car arguments) "request")
    (certbot-request-command (cdr arguments) port))
   ((string=? (car arguments) "renew")
    (certbot-renew-command (cdr arguments) port))
   (else
    (format (current-error-port)
            "heks-vps certbot: unknown command: ~a~%" (car arguments))
    (display certbot-usage (current-error-port))
    2)))

(define (upgrade-command arguments port)
  "Fetch the latest heks-vps into the checkout and apply it.

The command is the manual half of the weekly `auto-upgrade': the unattended
install left a copy of the medium with no git history, and `upgrade-checkout'
adopts it so the fetch is a fast-forward.  After the tree moves the checkout's
own `bin/heks-vps apply' runs - the new tree's, not this process's, which was
loaded before the pull - so what the upgrade installs is what the upgrade
fetched."
  (let* ((root (or (getenv "HEKS_VPS_ROOT")
                   (set:checkout-directory)))
         (before heks-vps-version))
    (let-values (((status message)
                  (runtime:upgrade-checkout
                   #:directory root
                   #:repository (set:heks-vps-repository)
                   #:branch (set:heks-vps-branch))))
      (format port "heks-vps: ~a~%" message)
      (force-output port)
      (cond
       ((not (zero? status)) status)
       ((member "--no-apply" arguments)
        (format port "heks-vps: fetched; run `heks-vps apply' to install it~%")
        0)
       (else
        (let ((launcher (join-path root "bin" "heks-vps")))
          (format port "heks-vps: applying ~a~%" root)
          (force-output port)
          (let ((status (system* launcher "apply")))
            (if (zero? status)
                (begin
                  (format port "heks-vps: upgraded from ~a~%" before)
                  0)
                status))))))))

(define (iso-command arguments port)
  (cond
   ((and (pair? arguments) (string=? (car arguments) "render"))
    (let ((directory (or (and (pair? (cdr arguments)) (cadr arguments))
                         (join-path "/tmp" "heks-vps-iso"))))
      (let ((count (iso:render-iso directory)))
        (format port "heks-vps: rendered ~a ISO include entries under ~a~%"
                count directory)
        0)))
   ((and (pair? arguments) (string=? (car arguments) "build"))
    ;; A build that cannot start says why in one line instead of as a Guile
    ;; backtrace.  The failures here are the build host's - no curl, a digest
    ;; that does not match the pinned release, a clone that did not answer -
    ;; and each one already has a sentence written for it.
    (catch #t
      (lambda () (iso:build-iso-command (cdr arguments) #:port port))
      (lambda (key . args)
        ;; `(error MESSAGE IRRITANT ...)' arrives as
        ;; (misc-error #f "~A ~S ..." (MESSAGE IRRITANT ...) #f), so the
        ;; sentence and what it is about are the third element.
        (if (not (eq? key 'misc-error))
            (apply throw key args)
            (let* ((parts (if (>= (length args) 3) (list-ref args 2) '()))
                   (message (if (pair? parts) (car parts) "build failed"))
                   (rest (if (pair? parts) (cdr parts) '()))
                   (prefix "iso build: "))
              (format (current-error-port) "heks-vps iso build: ~a~a~%"
                      (if (string-prefix? prefix message)
                          (substring message (string-length prefix))
                          message)
                      (if (null? rest) "" (format #f " (~s)" rest)))
              1)))))
   (else
    (format (current-error-port) "heks-vps: usage: heks-vps iso render [DIR] | iso build [OPTIONS]~%")
    2)))

(define* (main #:key (argv (command-line)) (port (current-output-port)))
  "Run the heks-vps command line and return its exit status."
  (load-user-config!)
  (let ((arguments (cdr argv)))
    (cond
     ((or (null? arguments)
          (member (car arguments) '("help" "--help" "-h")))
      (display usage port)
      (force-output port)
      0)
     ((member (car arguments) '("version" "--version" "-V"))
      (format port "heks-vps ~a~%" heks-vps-version)
      0)
     ((string=? (car arguments) "render")
      (render-command (cdr arguments) port))
     ((string=? (car arguments) "stage")
      (stage-command (cdr arguments) port))
     ((string=? (car arguments) "apply")
      (apply-command (cdr arguments) port))
     ((string=? (car arguments) "secrets")
      (secrets-command (cdr arguments) port))
     ((string=? (car arguments) "secrets-apply")
      (secrets:main #:argv (cons "secrets-apply" (cdr arguments)) #:port port))
     ((string=? (car arguments) "htpasswd")
      (htpasswd:htpasswd-main #:argv (cons "htpasswd" (cdr arguments))
                              #:port port))
     ((string=? (car arguments) "apps")
      (apps-command (cdr arguments) port))
     ((string=? (car arguments) "iso")
      (iso-command (cdr arguments) port))
     ((string=? (car arguments) "certbot")
      (certbot-command (cdr arguments) port))
     ((string=? (car arguments) "gfs")
      (gfs:main #:argv (cons "gfs" (cdr arguments)) #:port port))
     ((string=? (car arguments) "audit")
      (security:audit-main #:port port))
     ((string=? (car arguments) "upgrade")
      (upgrade-command (cdr arguments) port))
     (else
      (format (current-error-port)
              "heks-vps: unknown command: ~a~%~a~a" (car arguments) usage)
      2))))

;;; cli.scm ends here
