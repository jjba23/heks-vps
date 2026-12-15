;; heks-vps - a minimal Void Linux web server configuration in Guile Scheme
;;
;; SPDX-License-Identifier: MIT
;; Copyright © Josep Bigorra <jjbigorra@gmail.com>

;;; Commentary:
;;
;; Host identity: hostname, timezone, locale and the hosts file.  Every
;; value comes from `(heks-vps settings)`.  The plan stages the files;
;; the configure-host job also enables the configured locales in Void's
;; /etc/default/libc-locales and reconfigures glibc-locales.

;;; Code:

(define-module (heks-vps host)
  #:use-module (ice-9 format)
  #:use-module (ice-9 optargs)
  #:use-module (srfi srfi-1)
  #:use-module (srfi srfi-13)
  #:use-module ((heks-vps settings) #:prefix set:)
  #:use-module (heks-vps prelude)
  #:use-module (heks-vps plan)
  #:export (normalize-locale
            hostname-text
            localtime-target
            locale-conf-text
            hosts-text
            configure-host-script
            host-entries))

(define (normalize-locale name)
  "Return NAME with the codeset written the way glibc-locales expects.
en_US.utf8 becomes en_US.UTF-8; a name without a codeset gets .UTF-8."
  (let* ((clean (trim (or name "en_US.UTF-8")))
         (dot (string-index clean #\.))
         (language (if dot (substring clean 0 dot) clean))
         (codeset (if dot (substring clean (+ dot 1)) "UTF-8")))
    (format #f "~a.~a"
            language
            (string-upcase
             (cond ((string=? (string-downcase codeset) "utf8") "UTF-8")
                   ((string=? (string-downcase codeset) "utf-8") "UTF-8")
                   (else codeset))))))

(define (hostname-text)
  (format #f "~a~%" (set:hostname)))

(define (localtime-target)
  (format #f "/usr/share/zoneinfo/~a" (set:timezone)))

(define (locale-conf-text)
  (format #f "LANG=~a~%" (normalize-locale (set:locale))))

(define (hosts-text)
  (format #f "127.0.0.1\tlocalhost\n::1\tlocalhost\n127.0.1.1\t~a\n"
          (set:hostname)))

(define (configure-host-script)
  "Return the Scheme job that writes the host identity and enables locales."
  (scheme-script
   (format #f "(use-modules (heks-vps runtime))
(exit (configure-host
       #:hostname ~s
       #:timezone ~s
       #:locale ~s
       #:locales '~s
       #:log-file \"/var/log/heks-vps/configure-host.log\"))
"
           (set:hostname)
           (set:timezone)
           (set:locale)
           (set:locales))))

(define (host-entries)
  (list
   (file-entry "/etc/hostname" (hostname-text) #:mode #o644)
   (file-entry "/etc/hosts" (hosts-text) #:mode #o644)
   (symlink-entry "/etc/localtime" (localtime-target))
   (file-entry "/etc/locale.conf" (locale-conf-text) #:mode #o644)
   (file-entry "/etc/heks-vps/jobs/configure-host.scm"
               (configure-host-script)
               #:mode #o755)))

;;; host.scm ends here
