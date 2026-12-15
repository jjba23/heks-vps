;; heks-vps - a minimal Void Linux web server configuration in Guile Scheme
;;
;; SPDX-License-Identifier: MIT
;; Copyright © Josep Bigorra <jjbigorra@gmail.com>

;;; Commentary:
;;
;; Certbot certificates and the nginx config activation hook.  The cert
;; list is derived from the vhost list in `(heks-vps nginx)` so a site
;; cannot have a vhost without a certificate or the other way round.
;; `sift` is requested before its vhost exists.  Until every certificate
;; exists, nginx serves an HTTP-only bootstrap config for ACME challenges
;; and the initial job switches to the full TLS config when it finishes.
;; The hook, the activation job, the initial request job and the
;; twice-daily renew job are Guile Scheme.

;;; Code:

(define-module (heks-vps certbot)
  #:use-module (ice-9 format)
  #:use-module (heks-vps nginx)
  #:use-module (heks-vps plan)
  #:use-module (heks-vps prelude)
  #:use-module ((heks-vps settings) #:prefix set:)
  #:export (certbot-certificates
            nginx-reload-script
            activate-nginx-config-script
            certbot-initial-script
            certbot-renew-script
            certbot-entries))

(define (certbot-certificates)
  "Return the (CERT-NAME . DOMAINS) list requested from Let's Encrypt."
  (nginx-certificates))

(define* (nginx-activation-script #:key log-file (reload? #t))
  (scheme-script
   (format #f "(use-modules (heks-vps runtime))
(exit (run-job ~s
       (lambda ()
         (activate-nginx-config
          #:certs '~s
          #:full-config ~s
          #:bootstrap-config ~s
          #:target-config \"/etc/nginx/nginx.conf\"
          #:cert-dir ~s
          #:reload? ~s))))
"
           log-file
           (map car (certbot-certificates))
           nginx-full-config-path
           nginx-bootstrap-config-path
           (set:certbot-certificate-directory)
           reload?)))

(define (nginx-reload-script)
  (nginx-activation-script #:log-file #f #:reload? #t))

(define (activate-nginx-config-script)
  (nginx-activation-script
   #:log-file (service-log-file 'activate-nginx-config)
   #:reload? #f))

(define (certbot-initial-script)
  (scheme-script
   (format #f "(use-modules (heks-vps runtime))
(exit (certbot-initial #:log-file ~s
                       #:web-root ~s
                       #:email ~s
                       #:certs '~s
                       #:staging? ~s
                       #:full-config ~s
                       #:bootstrap-config ~s
                       #:target-config \"/etc/nginx/nginx.conf\"
                       #:cert-dir ~s))
"
           (service-log-file 'certbot-initial)
           (set:web-root)
           (set:admin-email)
           (certbot-certificates)
           (set:certbot-staging?)
           nginx-full-config-path
           nginx-bootstrap-config-path
           (set:certbot-certificate-directory))))

(define (certbot-renew-script)
  (scheme-script
   (format #f "(use-modules (heks-vps runtime))
(exit (certbot-renew #:log-file ~s
                     #:web-root ~s))
"
           (service-log-file 'certbot)
           (set:web-root))))

(define (certbot-entries)
  (append
   (list
    (directory-entry "/etc/letsencrypt/renewal-hooks/deploy"
                     #:mode #o755)
    (file-entry "/etc/letsencrypt/renewal-hooks/deploy/nginx-reload.scm"
                (nginx-reload-script)
                #:mode #o755)
    (file-entry "/etc/heks-vps/jobs/activate-nginx-config.scm"
                (activate-nginx-config-script)
                #:mode #o755)
    (file-entry "/etc/heks-vps/jobs/certbot-initial.scm"
                (certbot-initial-script)
                #:mode #o755)
    (file-entry "/etc/heks-vps/jobs/certbot-renew.scm"
                (certbot-renew-script)
                #:mode #o755))
   (list
    (file-entry
     "/etc/cron.d/heks-vps-certbot"
     (format #f
             "SHELL=/bin/sh\nPATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin\n# Renew certificates twice a day; the deploy hook activates the full nginx config and reloads nginx.\n17 3,15 * * * root /etc/heks-vps/jobs/certbot-renew.scm\n")
     #:mode #o644))))

;;; certbot.scm ends here
