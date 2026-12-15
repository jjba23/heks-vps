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
  #:use-module ((heks-vps core) #:prefix core:)
  #:export (normalize-locale
            hostname-text
            localtime-target
            locale-conf-text
            hosts-text
            configure-host-script
            host-entries))

(define normalize-locale core:normalize-locale-name)

(define (hostname-text)
  (core:hostname-file-text (set:hostname)))

(define (localtime-target)
  (core:localtime-target-path (set:timezone)))

(define (locale-conf-text)
  (core:locale-file-text (set:locale)))

(define (hosts-text)
  (core:hosts-file-text (set:hostname)))

(define (configure-host-script)
  "Return the Scheme job that writes the host identity and enables locales."
  (call-script 'runtime "configure-host"
               (format #f "#:hostname ~s~%       #:timezone ~s~%       #:locale ~s~%       #:locales '~s~%       #:log-file ~s"
                       (set:hostname)
                       (set:timezone)
                       (set:locale)
                       (set:locales)
                       (service-log-file 'configure-host))))

(define (host-entries)
  (list
   (file-entry core:hostname-path (hostname-text) #:mode #o644)
   (file-entry core:hosts-path (hosts-text) #:mode #o644)
   (symlink-entry core:localtime-path (localtime-target))
   (file-entry core:locale-conf-path (locale-conf-text) #:mode #o644)
   (file-entry (job-script-path 'configure-host)
               (configure-host-script)
               #:mode #o755)))

;;; host.scm ends here
