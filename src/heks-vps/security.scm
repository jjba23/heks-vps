;; heks-vps - a minimal Void Linux web server configuration in Guile Scheme
;;
;; SPDX-License-Identifier: MIT
;; Copyright © Josep Bigorra <jjbigorra@gmail.com>

;;; Commentary:
;;
;; The daily security audit: one job, one Prometheus textfile, no agent.
;; It asks five questions:
;;
;;   is this machine up to date?   age since /var/lib/heks-vps/last-upgrade
;;   does a CVE affect me?        CISA KEV against `xbps-query -l`
;;   is SSH still locked down?    sshd -T, the effective configuration
;;   did anything open up?        /etc/shadow and /etc/sudoers modes
;;   is the audit itself alive?   a timestamp
;;
;; The program runs as root (sshd -T reads host keys and /etc/sudoers is
;; root-only) and writes one textfile to node exporter's textfile dir.
;; Suspicious-log rules live in monitoring/alerting/security-rules.yml.

;;; Code:

(define-module (heks-vps security)
  #:use-module (ice-9 format)
  #:use-module (ice-9 optargs)
  #:use-module (ice-9 popen)
  #:use-module (ice-9 textual-ports)
  #:use-module (srfi srfi-1)
  #:use-module (srfi srfi-13)
  #:use-module (srfi srfi-19)
  #:use-module ((heks-vps settings) #:prefix set:)
  #:use-module (heks-vps prelude)
  #:use-module (heks-vps plan)
  #:use-module (heks-vps cve)
  #:export (audit-main
            fetch-feed
            security-metrics-text
            security-entries))

(define (run-output program . arguments)
  "Run PROGRAM with ARGUMENTS and return (status . output)."
  (let* ((port (catch #t
                 (lambda () (apply open-pipe* OPEN_READ program arguments))
                 (lambda args #f))))
    (if (not port)
        (cons 127 "")
        (let ((output (get-string-all port))
              (status (close-pipe port)))
          (let ((code (status:exit-val status)))
            (cons (if (integer? code) code 1) output))))))

(define (log template . arguments)
  (apply format (current-error-port) template arguments))

(define (metric name type help value)
  (list (format #f "# HELP ~a ~a~%" name help)
        (format #f "# TYPE ~a ~a~%" name type)
        (format #f "~a ~a~%" name value)))

(define (sshd-weak-settings sshd-config)
  (let ((lines (map string-trim-both (string-split sshd-config #\newline))))
    (filter (lambda (setting)
              (let ((needle (string-append setting " yes")))
                (any (lambda (line)
                       (or (string=? line needle)
                           (string-prefix? (string-append needle " ") line)))
                     lines)))
            '("passwordauthentication" "permitrootlogin"
              "permitemptypasswords" "kbdinteractiveauthentication"
              "x11forwarding"))))

(define (mode-exposed? path)
  (catch #t
    (lambda ()
      (if (file-exists? path)
          (not (zero? (logand (stat:mode (stat path)) #o007)))
          #f))
    (lambda args #f)))

(define (system-update-age)
  "Age in seconds since /var/lib/heks-vps/last-upgrade, or -1."
  (let ((file "/var/lib/heks-vps/last-upgrade"))
    (catch #t
      (lambda ()
        (if (file-exists? file)
            (max 0 (- (car (gettimeofday)) (stat:mtime (stat file))))
            -1))
      (lambda args -1))))

(define* (security-metrics-text #:key
                                (feed-text #f)
                                (feed-up? #f)
                                (packages '())
                                (sshd-config "")
                                (since-date #f)
                                (now (now-seconds)))
  "Return the Prometheus textfile content for one audit."
  (let* ((since (or since-date
                    (date->string
                     (time-utc->date
                      (make-time time-utc 0 (- now (* kev-window-days 86400))))
                     "~Y-~m-~d")))
         (matches (if (and feed-up? feed-text (pair? packages))
                      (catch #t
                        (lambda () (kev-matches feed-text packages #:since since))
                        (lambda (key . args)
                          (log "security-audit: could not parse the CVE feed: ~a~%"
                               key)
                          '()))
                      '()))
         (weak (sshd-weak-settings sshd-config))
         (exposed (filter mode-exposed? '("/etc/shadow" "/etc/sudoers")))
         (age (system-update-age)))
    (for-each (lambda (match)
                (log "security-audit: ~a is exploited in the wild and names ~a~%"
                     (car match) (cdr match)))
              matches)
    (for-each (lambda (setting)
                (log "security-audit: sshd still allows ~a~%" setting))
              weak)
    (for-each (lambda (path)
                (log "security-audit: ~a is readable by others~%" path))
              exposed)
    (string-join
     (append
      (metric "heks_vps_security_audit_timestamp_seconds" "gauge"
              "When the security audit last finished." now)
      (metric "heks_vps_system_update_age_seconds" "gauge"
              "Age in seconds of the running system update; -1 when it cannot be read."
              age)
      (metric "heks_vps_cve_feed_up" "gauge"
              "1 when the known-exploited catalogue could be fetched."
              (if feed-up? 1 0))
      (metric "heks_vps_cve_kev_matches" "gauge"
              "Recently published exploited vulnerabilities naming a package this host runs."
              (length matches))
      (append-map (lambda (match)
                    (list (format #f "heks_vps_cve_kev_match{cve=\"~a\",package=\"~a\"} 1~%"
                                  (car match) (cdr match))))
                  matches)
      (metric "heks_vps_security_sshd_weak_settings" "gauge"
              "Weak settings in sshd's effective configuration."
              (length weak))
      (append-map (lambda (setting)
                    (list (format #f "heks_vps_security_sshd_weak{setting=\"~a\"} 1~%"
                                  setting)))
                  weak)
      (metric "heks_vps_security_permissions_ok" "gauge"
              "1 when /etc/shadow and /etc/sudoers are not readable or writable by other users."
              (if (null? exposed) 1 0)))
     "")))

(define* (fetch-feed urls #:key (runner run-output))
  "Return (STATUS . OUTPUT) of the first URL in URLS that answers.

CISA's own site answers a VPS with `403 Access Denied' from its CDN, so the
catalogue is tried at the mirror CISA publishes too; each failure is logged
with the URL it came from, because a feed that never loads is a CVE check that
never runs."
  (let loop ((remaining urls) (last (cons 127 "")))
    (if (null? remaining)
        last
        (let ((result (runner "curl" "-fsS" "--max-time" "90"
                              (car remaining))))
          (if (zero? (car result))
              result
              (begin
                (log "security-audit: ~a did not answer (exit ~a): ~a~%"
                     (car remaining) (car result)
                     (string-trim-both (cdr result)))
                (loop (cdr remaining) result)))))))

(define* (audit-main #:key (port (current-output-port)))
  "Run the daily security audit and return its exit status."
  (setenv "SSL_CERT_FILE" "/etc/ssl/certs/ca-certificates.crt")
  (let* ((feed (fetch-feed kev-feed-urls))
         (feed-up? (zero? (car feed)))
         (feed-text (if feed-up? (cdr feed) #f)))
    (unless feed-up?
      (log "security-audit: could not fetch CISA's catalogue from any feed (~a): ~a~%"
           (car feed) (cdr feed)))
    (let* ((pkg (run-output "xbps-query" "-l"))
           (packages (if (zero? (car pkg))
                         (installed-package-names (cdr pkg))
                         '()))
           (sshd (run-output "/usr/sbin/sshd" "-T"))
           (sshd-config (if (zero? (car sshd)) (cdr sshd) "")))
      (unless (zero? (car pkg))
        (log "security-audit: xbps-query -l failed (exit ~a): ~a~%"
             (car pkg) (cdr pkg)))
      (unless (zero? (car sshd))
        (log "security-audit: sshd -T failed (exit ~a): ~a~%"
             (car sshd) (cdr sshd)))
      (let* ((metrics-directory (set:metrics-directory))
             (metrics-file (join-path metrics-directory "heks_vps_security.prom"))
             (content (security-metrics-text
                       #:feed-text feed-text
                       #:feed-up? feed-up?
                       #:packages packages
                       #:sshd-config sshd-config)))
        (catch #t
          (lambda ()
            (write-file-atomic metrics-file content #:mode #o644)
            (or port (current-output-port))
            0)
          (lambda (key . args)
            (log "security-audit: could not write ~a: ~a~%" metrics-file key)
            1))))))

(define (security-audit-script)
  (scheme-script
   (format #f "(use-modules (heks-vps runtime))
(exit (run-command-logged ~s (list \"/usr/local/bin/heks-vps\" \"audit\")))
"
           (service-log-file 'security-audit))))

(define (security-entries)
  (list
   (file-entry "/etc/heks-vps/jobs/security-audit.scm"
               (security-audit-script)
               #:mode #o755)
   (file-entry "/etc/cron.d/heks-vps-security"
               "SHELL=/bin/sh\nPATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin\nMAILTO=\"\"\n20 5 * * * root /etc/heks-vps/jobs/security-audit.scm\n"
               #:mode #o640)
   (directory-entry (set:metrics-directory) #:mode #o755)))

;;; security.scm ends here
