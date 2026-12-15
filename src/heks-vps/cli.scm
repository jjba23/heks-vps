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
  #:export (usage
            main))

(define usage
  "Usage: heks-vps COMMAND [ARGS]

Render and install the Void Linux web-server configuration.

  render [PATH]         list the install plan, or print one planned file
  stage [--root DIR]    write the plan under DIR (default /tmp/heks-vps-stage)
  apply                 write the plan to / and run its commands (root)
  secrets bootstrap     generate the radio passwords in the secrets directory
  secrets-apply [ARGS]  derive auth.json files (see secrets-apply --help)
  apps clone            clone or update the application checkouts
  iso render [DIR]      write the live ISO include tree for inspection
  iso build [OPTIONS]   build the unattended provisioning ISO (root)
  gfs [ARGS]            run GFS retention on the Storage Box (see gfs --help)
  audit                 run the security audit and write its textfile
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
    (iso:build-iso-command (cdr arguments) #:port port))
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
     ((string=? (car arguments) "apps")
      (apps-command (cdr arguments) port))
     ((string=? (car arguments) "iso")
      (iso-command (cdr arguments) port))
     ((string=? (car arguments) "gfs")
      (gfs:main #:argv (cons "gfs" (cdr arguments)) #:port port))
     ((string=? (car arguments) "audit")
      (security:audit-main #:port port))
     (else
      (format (current-error-port)
              "heks-vps: unknown command: ~a~%~a~a" (car arguments) usage)
      2))))

;;; cli.scm ends here
