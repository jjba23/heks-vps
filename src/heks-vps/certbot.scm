;; heks-vps - a minimal Void Linux web server configuration in Guile Scheme
;;
;; SPDX-License-Identifier: MIT
;; Copyright © Josep Bigorra <jjbigorra@gmail.com>

;;; Commentary:
;;
;; Certbot certificates and the nginx reload deploy hook.  The cert
;; list is derived from the vhost list in `(heks-vps nginx)` so a site
;; cannot have a vhost without a certificate or the other way round.
;; `sift` is requested before its vhost exists.  The hook, the initial
;; request job and the twice-daily renew job are Guile Scheme.

;;; Code:

(define-module (heks-vps certbot)
  #:use-module (ice-9 format)
  #:use-module (srfi srfi-1)
  #:use-module (srfi srfi-13)
  #:use-module (heks-vps nginx)
  #:use-module (heks-vps plan)
  #:use-module (heks-vps prelude)
  #:use-module ((heks-vps settings) #:prefix set:)
  #:export (certbot-certificates
            certbot-command
            nginx-reload-script
            certbot-entries))

(define (certbot-certificates)
  "Return the (CERT-NAME . DOMAINS) list requested from Let's Encrypt."
  (nginx-certificates))

(define (domains-with-www domain)
  (append (list domain) (list (format #f "www.~a" domain))))

(define (certbot-command cert-name domains)
  "Return the argv list that requests one certificate."
  (append
   (list "certbot" "certonly" "--webroot"
         "-w" (set:web-root)
         "--cert-name" cert-name
         "--non-interactive" "--agree-tos"
         "--keep-until-expiring"
         "--email" (set:admin-email))
   (append-map (lambda (domain) (list "-d" domain)) domains)
   (list "--deploy-hook"
         "/etc/letsencrypt/renewal-hooks/deploy/nginx-reload.scm")))

(define nginx-reload-script
  (scheme-script
   "(use-modules (heks-vps runtime))
(exit (begin (reload-nginx) 0))
"))

(define (initial-certbot-script)
  (scheme-script
   (format #f "(use-modules (heks-vps runtime))
(exit (certbot-initial #:log-file ~s
                       #:web-root ~s
                       #:email ~s
                       #:certs '~s
                       #:hook \"/etc/letsencrypt/renewal-hooks/deploy/nginx-reload.scm\"
                       #:reload-script \"/etc/heks-vps/nginx-reload.scm\"))
"
           (service-log-file 'certbot-initial)
           (set:web-root)
           (set:admin-email)
           (certbot-certificates))))

(define (certbot-renew-script)
  (scheme-script
   (format #f "(use-modules (heks-vps runtime))
(exit (certbot-renew #:log-file ~s
                     #:web-root ~s
                     #:hook \"/etc/heks-vps/nginx-reload.scm\"))
"
           (service-log-file 'certbot)
           (set:web-root))))

(define (certbot-entries)
  (append
   (list
    (file-entry "/etc/heks-vps/nginx-reload.scm"
                nginx-reload-script
                #:mode #o755)
    (directory-entry "/etc/letsencrypt/renewal-hooks/deploy"
                     #:mode #o755)
    (file-entry "/etc/letsencrypt/renewal-hooks/deploy/nginx-reload.scm"
                nginx-reload-script
                #:mode #o755)
    (file-entry "/etc/heks-vps/jobs/certbot-initial.scm"
                (initial-certbot-script)
                #:mode #o755)
    (file-entry "/etc/heks-vps/jobs/certbot-renew.scm"
                (certbot-renew-script)
                #:mode #o755))
   (list
    (file-entry
     "/etc/cron.d/heks-vps-certbot"
     (format #f
             "SHELL=/bin/sh\nPATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin\n# Renew certificates twice a day; the deploy hook reloads nginx.\n17 3,15 * * * root /etc/heks-vps/jobs/certbot-renew.scm\n")
     #:mode #o644))))

;;; certbot.scm ends here
