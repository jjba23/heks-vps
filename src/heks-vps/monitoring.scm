;; heks-vps - a minimal Void Linux web server configuration in Guile Scheme
;;
;; SPDX-License-Identifier: MIT
;; Copyright © Josep Bigorra <jjbigorra@gmail.com>

;;; Commentary:
;;
;; Native observability stack for a Void Linux host: Prometheus, Loki,
;; Grafana, Grafana Alloy and Tempo, run as runit services, with the
;; upstream binaries installed under /usr/local.  The assets in
;; src/heks-vps/monitoring/ are copied to /etc on apply.  Every run
;; script and installer generated here is Guile Scheme calling the
;; installed runtime module.
;;
;; Ports (all on localhost; nginx terminates TLS):
;;
;;   Prometheus 127.0.0.1:59090
;;   Loki       127.0.0.1:53100
;;   Grafana    127.0.0.1:53000
;;   Tempo      127.0.0.1:53200 (HTTP), 53201 (gRPC), 14317/14318 (OTLP)
;;   Alloy      127.0.0.1:12345 (debug UI), 4317/4318 (OTLP)
;;   node_exporter 127.0.0.1:9100

;;; Code:

(define-module (heks-vps monitoring)
  #:use-module (ice-9 format)
  #:use-module (ice-9 optargs)
  #:use-module (srfi srfi-1)
  #:use-module (srfi srfi-13)
  #:use-module ((heks-vps settings) #:prefix set:)
  #:use-module (heks-vps prelude)
  #:use-module (heks-vps plan)
  #:use-module (heks-vps packages)
  #:export (monitoring-service-names
            monitoring-asset-root
            grafana-ini-text
            grafana-provider-text
            monitoring-logrotate-text
            monitoring-service-scripts
            monitoring-archive-entries
            monitoring-binary-install-script
            monitoring-entries))

(define monitoring-service-names
  '(prometheus loki grafana tempo alloy))

(define (monitoring-asset-root)
  (join-path (dirname (or (current-filename)
                          (string-append (or (getenv "HEKS_VPS_SOURCE") ".")
                                         "/src/heks-vps/monitoring.scm")))
             "monitoring"))

(define (asset-text relative)
  (read-file (join-path (monitoring-asset-root) relative)))

(define* (grafana-ini-text #:key
                           (provisioning "/etc/heks-vps/grafana/provisioning")
                           (domain (format #f "grafana.~a" (set:primary-domain))))
  (string-append
   "[server]\nhttp_addr = 127.0.0.1\nhttp_port = 53000\n"
   (format #f "domain = ~a\n" domain)
   (format #f "root_url = https://~a/\n" domain)
   "enforce_domain = true\n"
   "[paths]\ndata = /var/lib/grafana\n"
   "logs = /var/log/grafana\n"
   "plugins = /var/lib/grafana/plugins\n"
   (format #f "provisioning = ~a\n" provisioning)
   "[dashboards]\n"
   (format #f "default_home_dashboard_path = ~a/dashboards/json/host-cpu-memory.json\n"
           provisioning)
   "[unified_alerting]\nenabled = true\n"
   "[auth.anonymous]\nenabled = false\n"
   "[users]\nallow_sign_up = false\nallow_org_create = false\n"
   "[snapshots]\nexternal_enabled = false\n"
   "[smtp]\n"
   "enabled = false\n"
   "host =\n"
   "user =\n"
   "password =\n"
   "from_address = grafana@heks-vps.invalid\n"
   "from_name = heks-vps\n"
   "startTLS_policy = OpportunisticStartTLS\n"
   "[log]\nmode = console\nlevel = info\n"
   "[analytics]\nreporting_enabled = false\n"
   "check_for_updates = false\n"
   "[security]\n"
   (format #f "csrf_trusted_origins = ~a\n"
           (string-join (set:domains-for domain) " "))
   "csrf_additional_headers = X-Forwarded-Host\n"
   "cookie_samesite = lax\n"
   "cookie_secure = true\n"
   "strict_transport_security = true\n"
   "x_content_type_options = true\n"
   "hide_version = true\n"
   "disable_gravatar = true\n"))

(define (grafana-provider-text)
  (format #f "apiVersion: 1\nproviders:\n  - name: heks-vps\n    orgId: 1\n    folder: heks-vps\n    type: file\n    disableDeletion: true\n    updateIntervalSeconds: 30\n    allowUiUpdates: false\n    options:\n      path: ~a\n"
          "/etc/heks-vps/grafana/dashboards/json"))

(define (monitoring-logrotate-text)
  "/var/log/heks-vps/*.log /var/log/grafana/*.log {
  size 20M
  rotate 7
  compress
  delaycompress
  missingok
  notifempty
  copytruncate
}
")

;;; ====== Service run scripts ======

(define (prometheus-run-script)
  (scheme-script
   (format #f "(use-modules (heks-vps runtime))
(run-supervised-service
 #:log-file ~s
 #:user \"prometheus\"
 #:nice 10
 #:env '((\"HOME\" . \"/var/lib/prometheus\")
        (\"GOMAXPROCS\" . \"2\")
        (\"GOMEMLIMIT\" . \"448MiB\"))
 #:argv '(\"/usr/local/bin/prometheus\"
          \"--config.file=/etc/heks-vps/monitoring/prometheus.yml\"
          \"--storage.tsdb.path=/var/lib/prometheus\"
          \"--storage.tsdb.retention.time=~a\"
          \"--storage.tsdb.retention.size=~a\"
          \"--web.listen-address=127.0.0.1:59090\"
          \"--web.max-connections=40\"
          \"--query.max-concurrency=2\"
          \"--query.timeout=2m\"
          \"--query.max-samples=10000000\"
          \"--log.level=warn\"
          \"--web.enable-remote-write-receiver\"))
"
           (service-log-file 'prometheus)
           (set:prometheus-retention)
           (set:prometheus-retention-size))))

(define (loki-run-script)
  (scheme-script
   (format #f "(use-modules (heks-vps runtime))
(run-supervised-service
 #:log-file ~s
 #:user \"loki\"
 #:nice 10
 #:env '((\"HOME\" . \"/var/lib/loki\")
        (\"GOMAXPROCS\" . \"2\")
        (\"GOMEMLIMIT\" . \"512MiB\"))
 #:argv '(\"/usr/local/bin/loki\"
          \"-config.file=/etc/heks-vps/monitoring/loki.yml\"
          \"-log.level=warn\"))
"
           (service-log-file 'loki))))

(define (tempo-run-script)
  (scheme-script
   (format #f "(use-modules (heks-vps runtime))
(run-supervised-service
 #:log-file ~s
 #:user \"tempo\"
 #:nice 10
 #:env '((\"HOME\" . \"/var/lib/tempo\")
        (\"GOMAXPROCS\" . \"1\")
        (\"GOMEMLIMIT\" . \"192MiB\"))
 #:argv '(\"/usr/local/bin/tempo\"
          \"-config.file=/etc/heks-vps/monitoring/tempo.yml\"))
"
           (service-log-file 'tempo))))

(define (alloy-run-script)
  (scheme-script
   (format #f "(use-modules (heks-vps runtime))
(make-logs-readable!)
(run-supervised-service
 #:log-file ~s
 #:user \"alloy\"
 #:nice 10
 #:env '((\"HOME\" . \"/var/lib/alloy\")
        (\"GOMAXPROCS\" . \"1\")
        (\"GOMEMLIMIT\" . \"256MiB\"))
 #:argv '(\"/usr/local/bin/alloy\"
          \"run\"
          \"--storage.path=/var/lib/alloy\"
          \"--server.http.listen-addr=127.0.0.1:12345\"
          \"--disable-reporting\"
          \"/etc/heks-vps/monitoring/alloy.alloy\"))
"
           (service-log-file 'alloy))))

(define (grafana-run-script)
  (scheme-script
   (format #f "(use-modules (heks-vps runtime))
(run-grafana-service
 #:log-file ~s
 #:smtp-file \"/etc/secrets/grafana-smtp\"
 #:argv '(\"/usr/local/lib/heks-vps/grafana/bin/grafana\"
          \"server\"
          \"--homepath=/usr/local/lib/heks-vps/grafana\"
          \"--config=/etc/grafana/grafana.ini\"))
"
           (service-log-file 'grafana))))

(define (monitoring-service-scripts)
  "Return the (name . script) pairs of the monitoring runit services.

The names are strings, like every other service `service-run-scripts'
returns: they become a directory name, `sv restart <name>' and an entry in
the install log, and a symbol among them is not a name any of those can be
handed - `restart-all' died with `wrong-type-arg (expecting string):
prometheus' on the first monitoring service of every apply."
  `(("prometheus" . ,(prometheus-run-script))
    ("loki" . ,(loki-run-script))
    ("grafana" . ,(grafana-run-script))
    ("tempo" . ,(tempo-run-script))
    ("alloy" . ,(alloy-run-script))))

;;; ====== Installing the upstream binaries ======

;; The SHA-256 of each pinned monitoring release archive, by name.
(define monitoring-checksums
  '((prometheus . "2a542df32eac02ee17b9d844fb2aa1de00dafa5476579ba8a3ba862e9d572ea0")
    (loki . "62aea42c9cba52cd1642b3666ab37019a0ce4c24ab50b07e85dccc8d812f7d61")
    (grafana . "c48765988fd88572607e4ea670251af8a8e64ab3e360d0f3cf67a6f3587b92ab")
    (alloy . "2348c2342ab09dd865c33135aa28347618c41faf964149649e66b553eb4cbab3")
    (tempo . "9604ab46348270a42954801bba91cd65335e16568ef886bdf71b988fdcb7ac4e")))

(define (monitoring-archive-entries)
  "Return (NAME FILENAME URL SHA256) for each pinned monitoring archive.

FILENAME is what the installer looks for under <cache>/monitoring/ (the name
and the archive's extension, as `install-monitoring-binaries' writes it in its
scratch directory)."
  (filter-map
   (lambda (spec)
     (let ((name (car spec)))
       (and (assoc name monitoring-checksums)
            (let* ((field (lambda (key)
                            (let ((entry (assoc key (cdr spec))))
                              (and entry (cdr entry)))))
                   (url (field 'url))
                   (archive (field 'archive)))
              (list name
                    (format #f "~a.~a" (symbol->string name) archive)
                    url
                    (cdr (assoc name monitoring-checksums)))))))
   (monitoring-package-specs)))

(define (monitoring-binary-install-script)
  "Return a Guile Scheme script that downloads the pinned monitoring
archives when they are not already installed, verifying each SHA-256."
  (let ((specs (filter-map
                (lambda (spec)
                  (let ((name (car spec)))
                    (and (assoc name monitoring-checksums)
                         (cons spec (cdr (assoc name monitoring-checksums))))))
                (monitoring-package-specs))))
    (scheme-script
     (format #f "(use-modules (heks-vps runtime))
(exit (install-monitoring-binaries #:log-file ~s
                                  #:specs '~s))
"
             (service-log-file 'install-monitoring)
             specs))))

;;; ====== Plan entries ======

(define (monitoring-asset-entries)
  (let ((assets
         '(("prometheus.yml" . "/etc/heks-vps/monitoring/prometheus.yml")
           ("loki.yml" . "/etc/heks-vps/monitoring/loki.yml")
           ("tempo.yml" . "/etc/heks-vps/monitoring/tempo.yml")
           ("alloy.alloy" . "/etc/heks-vps/monitoring/alloy.alloy")
           ("datasources.yml" . "/etc/heks-vps/grafana/provisioning/datasources/datasources.yml")
           ("alerting/alert-rules.yml" . "/etc/heks-vps/grafana/provisioning/alerting/alert-rules.yml")
           ("alerting/security-rules.yml" . "/etc/heks-vps/grafana/provisioning/alerting/security-rules.yml")
           ("alerting/contact-points.yml" . "/etc/heks-vps/grafana/provisioning/alerting/contact-points.yml")
           ("alerting/notification-policies.yml" . "/etc/heks-vps/grafana/provisioning/alerting/notification-policies.yml")
           ("dashboards/host-cpu-memory.json" . "/etc/heks-vps/grafana/dashboards/json/host-cpu-memory.json")
           ("dashboards/network-http.json" . "/etc/heks-vps/grafana/dashboards/json/network-http.json")
           ("dashboards/radio.json" . "/etc/heks-vps/grafana/dashboards/json/radio.json")
           ("dashboards/runit-daemons-health.json" . "/etc/heks-vps/grafana/dashboards/json/runit-daemons-health.json")
           ("dashboards/runit-daemons-logs.json" . "/etc/heks-vps/grafana/dashboards/json/runit-daemons-logs.json")
           ("dashboards/storage-retention.json" . "/etc/heks-vps/grafana/dashboards/json/storage-retention.json"))))
    (map (lambda (entry)
           (file-entry (cdr entry)
                       (asset-text (car entry))
                       #:mode #o644))
         assets)))

(define (monitoring-entries)
  (append
   (monitoring-asset-entries)
   (list
    (directory-entry "/etc/heks-vps" #:mode #o755)
    (directory-entry "/etc/heks-vps/monitoring" #:mode #o755)
    (directory-entry "/etc/heks-vps/grafana/provisioning" #:mode #o755)
    (directory-entry "/etc/heks-vps/grafana/provisioning/datasources" #:mode #o755)
    (directory-entry "/etc/heks-vps/grafana/provisioning/alerting" #:mode #o755)
    (directory-entry "/etc/heks-vps/grafana/provisioning/dashboards" #:mode #o755)
    (directory-entry "/etc/heks-vps/grafana/provisioning/plugins" #:mode #o755)
    (directory-entry "/etc/heks-vps/grafana/dashboards/json" #:mode #o755)
    (directory-entry "/etc/grafana" #:mode #o755)
    (directory-entry "/var/lib/prometheus" #:mode #o755
                     #:owner "prometheus" #:group "prometheus")
    (directory-entry "/var/lib/loki" #:mode #o755
                     #:owner "loki" #:group "loki")
    (directory-entry "/var/lib/grafana" #:mode #o755
                     #:owner "grafana" #:group "grafana")
    (directory-entry "/var/lib/grafana/plugins" #:mode #o755
                     #:owner "grafana" #:group "grafana")
    (directory-entry "/var/log/grafana" #:mode #o755
                     #:owner "grafana" #:group "grafana")
    (directory-entry "/var/lib/alloy" #:mode #o755
                     #:owner "alloy" #:group "alloy")
    (directory-entry "/var/lib/tempo" #:mode #o755
                     #:owner "tempo" #:group "tempo")
    (directory-entry "/var/lib/tempo/blocks" #:mode #o755
                     #:owner "tempo" #:group "tempo")
    (directory-entry "/var/lib/tempo/wal" #:mode #o755
                     #:owner "tempo" #:group "tempo")
    (directory-entry "/var/lib/tempo/work" #:mode #o755
                     #:owner "tempo" #:group "tempo")
    (directory-entry "/var/lib/tempo/live-store" #:mode #o755
                     #:owner "tempo" #:group "tempo")
    (directory-entry "/var/lib/tempo/live-store/wal" #:mode #o755
                     #:owner "tempo" #:group "tempo")
    (file-entry "/etc/grafana/grafana.ini"
                (grafana-ini-text)
                #:mode #o640)
    (file-entry "/etc/heks-vps/grafana/provisioning/dashboards/provider.yml"
                (grafana-provider-text)
                #:mode #o644)
    (file-entry "/etc/logrotate.d/heks-vps"
                (monitoring-logrotate-text)
                #:mode #o644)
    (file-entry "/etc/heks-vps/jobs/install-monitoring.scm"
                (monitoring-binary-install-script)
                #:mode #o755))))

;;; monitoring.scm ends here
