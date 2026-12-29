;; heks-vps - a minimal Void Linux web server configuration in Guile Scheme
;;
;; SPDX-License-Identifier: MIT
;; Copyright © Josep Bigorra <jjbigorra@gmail.com>

;;; Commentary:
;;
;; Native observability stack for a Void Linux host: Prometheus, Loki,
;; Grafana, Grafana Alloy and Tempo, each in the upstream image's rootless
;; Podman container under the admin account, with the service configuration
;; rendered here in Guile Scheme and the dashboards and alert rules kept as
;; data under src/heks-vps/monitoring/.  node_exporter is the host's own
;; exporter: it is a Void package run by this tree's own runit service.
;;
;; Every service's ports, data directory, arguments, mounts, environment and
;; image live in the tables below, and the run scripts, configuration files
;; and image-pull job are generated from them.  The containers share the
;; host's network, so every listener stays on the loopback address nginx
;; proxies to and the configuration files name the same addresses inside and
;; outside the container.
;;
;; Ports (all on localhost; nginx terminates TLS):
;;
;;   Prometheus 127.0.0.1:59090
;;   Loki       127.0.0.1:53100 (HTTP), 9096 (gRPC)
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
  #:use-module ((heks-vps core) #:prefix core:)
  #:use-module (heks-vps prelude)
  #:use-module (heks-vps plan)
  #:use-module (heks-vps config)
  #:export (monitoring-service-names
            monitoring-asset-root
            monitoring-ports
            monitoring-port
            monitoring-container-images
            monitoring-container-image
            monitoring-container-registry-image
            monitoring-container-pull-specs
            prometheus-conf-text
            loki-conf-text
            tempo-conf-text
            alloy-conf-text
            grafana-database-path
            grafana-ini-text
            grafana-provider-text
            grafana-datasources-text
            grafana-contact-points-text
            monitoring-logrotate-text
            monitoring-offload-sources
            monitoring-service-scripts
            monitoring-entries))

(define monitoring-service-names
  '("prometheus" "loki" "grafana" "tempo" "alloy"))

;; Every port the stack listens on, on the loopback address.  The
;; configuration renderers and the container argument tables both read
;; these, so a port is one number rather than a string repeated in four
;; files (and nginx's upstream table names the same services).
(define monitoring-ports
  '((prometheus . 59090)
    (node-exporter . 9100)
    (loki . 53100)
    (loki-grpc . 9096)
    (grafana . 53000)
    (tempo-http . 53200)
    (tempo-grpc . 53201)
    (tempo-otlp-grpc . 14317)
    (tempo-otlp-http . 14318)
    (alloy . 12345)
    (alloy-otlp-grpc . 4317)
    (alloy-otlp-http . 4318)))

(define (monitoring-port name)
  "Return the loopback port the monitoring service NAME listens on."
  (let ((entry (assoc name monitoring-ports)))
    (if entry
        (cdr entry)
        (error "monitoring: no port is named for" name))))

;; What the offload job copies to the Storage Box, as (NAME DIRECTORY
;; EXCLUDES): the hot directories the containers write and the patterns that
;; are scratch rather than data.  The retention each service is given is what
;; keeps these small, and it works by deleting - so the copy is what still has
;; last month's log line after Loki (168h), Prometheus (7d) and Tempo (72h)
;; have dropped it.  Grafana's `plugins' is the image's plugin bundle unpacked
;; into the data directory - hundreds of megabytes of the same files on every
;; host - so it is left out: copying the box's own copy of the image is not
;; archiving anything.
(define (monitoring-offload-sources)
  "Return the (NAME DIRECTORY EXCLUDES) triples the offload job copies."
  '(("prometheus" "/var/lib/prometheus" ())
    ("loki" "/var/lib/loki" ())
    ("tempo" "/var/lib/tempo" ())
    ("grafana" "/var/lib/grafana" ("/plugins"))
    ("alloy" "/var/lib/alloy" ())))

;; The upstream images the stack runs, pinned to the releases this tree was
;; last exercised against.  Each is the project's own official image from
;; Docker Hub; `pull-app-images' pulls them into the admin account's rootless
;; Podman storage under the local tag `monitoring-container-image' names, the
;; same way it pulls the application daemons' published images.
(define monitoring-container-images
  '(("prometheus" . "docker.io/prom/prometheus:v3.15.0")
    ("loki" . "docker.io/grafana/loki:3.7.8")
    ("grafana" . "docker.io/grafana/grafana:13.2.4")
    ("tempo" . "docker.io/grafana/tempo:3.1.0")
    ("alloy" . "docker.io/grafana/alloy:v1.21.0")))

(define (monitoring-container-registry-image name)
  "Return the registry reference the monitoring service NAME is pulled from."
  (let ((entry (assoc name monitoring-container-images)))
    (and entry (cdr entry))))

(define (monitoring-container-image name)
  "Return the local image tag the monitoring service NAME runs from."
  (format #f "localhost/heks-vps-~a:latest" name))

(define (monitoring-container-pull-specs)
  "Return the (NAME PROJECT SOURCE IMAGE) entries `pull-app-images' pulls.

The shape is the one the application daemons' images use, so one hourly job
fills the admin account's Podman storage for both."
  (map (lambda (entry)
         (list (car entry)
               (car entry)
               (cdr entry)
               (monitoring-container-image (car entry))))
       monitoring-container-images))

(define (monitoring-asset-root)
  (join-path (dirname (or (current-filename)
                          (string-append (or (getenv "HEKS_VPS_SOURCE") ".")
                                         "/src/heks-vps/monitoring.scm")))
             "monitoring"))

(define (asset-text relative)
  (read-file (join-path (monitoring-asset-root) relative)))

(define (render-lines lines)
  "Render LINES (a list of strings) as a text file ending in a newline."
  (string-append (string-join lines "\n") "\n"))

;; Replace {{name}} tokens in TEMPLATE with the values of ALIST.  The
;; monitoring assets that are not YAML (Alloy's River configuration) keep
;; their shape as an asset and take their host-specific numbers from here.
(define (render-template template alist)
  (fold (lambda (entry text)
          (core:string-replace-all
           text
           (format #f "{{~a}}" (car entry))
           (format #f "~a" (cdr entry))))
        template
        alist))

;;; ====== Prometheus ======

;; Retention is passed on the command line from prometheus-retention and
;; prometheus-retention-size: the config file has no retention block that
;; could disagree with them.
(define (prometheus-conf-text)
  "Return the Prometheus configuration."
  (render-lines
   (list
    "# heks-vps - my Lisp machine cloud server"
    "#"
    "# SPDX-License-Identifier: MIT"
    "# Copyright © Josep Bigorra <jjbigorra@gmail.com>"
    ""
    "global:"
    "  # Half the samples of a 15s interval, for a dashboard nobody reads"
    "  # faster than 30s anyway; scraping is the cost that grows with"
    "  # targets rather than with what is wrong with the machine."
    "  scrape_interval: 30s"
    "  # Alert rules are evaluated once a minute: every rule's `for:` is"
    "  # measured in minutes, so a faster loop only costs CPU."
    "  evaluation_interval: 60s"
    "  # A target that has not answered in ten seconds is down, not slow."
    "  scrape_timeout: 10s"
    ""
    "scrape_configs:"
    "  - job_name: prometheus"
    "    # A scrape that suddenly returns ten times the series returns"
    "    # nothing instead: a cardinality mistake becomes a gap in one graph,"
    "    # not an out-of-memory kill."
    "    sample_limit: 4000"
    "    static_configs:"
    (format #f "      - targets: ['127.0.0.1:~a']"
            (monitoring-port 'prometheus))
    ""
    "  - job_name: node"
    "    # node exporter's size depends on the hardware (a series per CPU,"
    "    # disk and interface) plus the textfile collector's backup and store"
    "    # metrics, so the budget is generous - but not unlimited."
    "    sample_limit: 12000"
    "    static_configs:"
    (format #f "      - targets: ['127.0.0.1:~a']"
            (monitoring-port 'node-exporter))
    ""
    "  - job_name: loki"
    "    sample_limit: 4000"
    "    static_configs:"
    (format #f "      - targets: ['127.0.0.1:~a']"
            (monitoring-port 'loki))
    ""
    "  # Alloy's own health and pipeline metrics (component health, dropped"
    "  # log lines, OTLP throughput)."
    "  - job_name: alloy"
    "    sample_limit: 4000"
    "    static_configs:"
    (format #f "      - targets: ['127.0.0.1:~a']"
            (monitoring-port 'alloy))
    ""
    "  # Tempo's own health metrics."
    "  - job_name: tempo"
    "    sample_limit: 4000"
    "    static_configs:"
    (format #f "      - targets: ['127.0.0.1:~a']"
            (monitoring-port 'tempo-http)))))

;;; ====== Loki ======

(define loki-retention-period "168h")
(define loki-retention-reject-age "168h")

(define (loki-conf-text)
  "Return the Loki configuration."
  (render-lines
   (list
    "# heks-vps - my Lisp machine cloud server"
    "#"
    "# SPDX-License-Identifier: MIT"
    "# Copyright © Josep Bigorra <jjbigorra@gmail.com>"
    ""
    "auth_enabled: false"
    ""
    "server:"
    "  http_listen_address: 127.0.0.1"
    (format #f "  http_listen_port: ~a" (monitoring-port 'loki))
    "  grpc_listen_address: 127.0.0.1"
    (format #f "  grpc_listen_port: ~a" (monitoring-port 'loki-grpc))
    ""
    "# Loki phones home by default (a usage report every few hours).  It"
    "# costs CPU and DNS and tells a third party what this machine logs"
    "# about.  Off."
    "analytics:"
    "  reporting_enabled: false"
    ""
    "common:"
    "  instance_addr: 127.0.0.1"
    "  path_prefix: /var/lib/loki"
    "  storage:"
    "    filesystem:"
    "      chunks_directory: /var/lib/loki/chunks"
    "      rules_directory: /var/lib/loki/rules"
    "  replication_factor: 1"
    "  ring:"
    "    kvstore:"
    "      store: inmemory"
    ""
    "schema_config:"
    "  configs:"
    "    - from: 2024-04-01"
    "      store: tsdb"
    "      object_store: filesystem"
    "      schema: v13"
    "      index:"
    "        prefix: index_"
    "        period: 24h"
    ""
    "# Seven days of logs: the useful window for debugging a daemon is hours"
    "# to days, and the long-term archive is the encrypted backup on the"
    "# Storage Box, not this directory.  The limits are what keeps Loki a"
    "# good citizen on a small machine: ingestion caps turn a runaway"
    "# exporter into dropped lines that Alloy counts; the stream and query"
    "# limits bound cardinality and the memory a single wide query may use."
    "limits_config:"
    (format #f "  retention_period: ~a" loki-retention-period)
    "  split_queries_by_interval: 24h"
    "  ingestion_rate_mb: 4"
    "  ingestion_burst_size_mb: 8"
    "  max_streams_per_user: 5000"
    "  max_global_streams_per_user: 5000"
    "  max_query_series: 1000"
    "  max_entries_limit_per_query: 5000"
    "  max_query_parallelism: 2"
    "  query_timeout: 2m"
    "  reject_old_samples: true"
    (format #f "  reject_old_samples_max_age: ~a"
            loki-retention-reject-age)
    ""
    "# Bigger chunks mean fewer index entries and better compression.  A"
    "# chunk is sealed at the target size, after half an hour idle, or at"
    "# two hours of age."
    "ingester:"
    "  chunk_target_size: 2097152"
    "  chunk_idle_period: 30m"
    "  max_chunk_age: 2h"
    ""
    "# Two concurrent queries, each cut off after two minutes, the same"
    "# budget Prometheus is given on its command line."
    "querier:"
    "  max_concurrent: 2"
    ""
    "compactor:"
    "  working_directory: /var/lib/loki/compactor"
    "  retention_enabled: true"
    "  delete_request_store: filesystem"
    "  # A window to notice a mistaken retention setting before chunks are"
    "  # removed from disk."
    "  retention_delete_delay: 2h")))

;;; ====== Tempo ======

(define tempo-block-retention "72h")

(define (tempo-conf-text)
  "Return the Tempo configuration."
  (render-lines
   (list
    "# heks-vps - my Lisp machine cloud server"
    "#"
    "# SPDX-License-Identifier: MIT"
    "# Copyright © Josep Bigorra <jjbigorra@gmail.com>"
    ""
    "# Single-binary Grafana Tempo: trace storage for the OTLP pipeline."
    "# Alloy forwards traces here over OTLP/gRPC on its non-default port"
    "# (the standard 4317 belongs to Alloy's own receiver).  Storage is"
    "# local; traces are the bulkiest signal per useful minute, so they are"
    "# kept for three days."
    ""
    "# Lets Grafana stream search results instead of waiting for a full"
    "# response."
    "stream_over_http_enabled: true"
    ""
    "server:"
    "  http_listen_address: 127.0.0.1"
    (format #f "  http_listen_port: ~a" (monitoring-port 'tempo-http))
    "  grpc_listen_address: 127.0.0.1"
    (format #f "  grpc_listen_port: ~a" (monitoring-port 'tempo-grpc))
    "  log_level: info"
    ""
    "memberlist:"
    "  bind_addr: ['127.0.0.1']"
    ""
    "distributor:"
    "  receivers:"
    "    otlp:"
    "      protocols:"
    "        grpc:"
    (format #f "          endpoint: 127.0.0.1:~a"
            (monitoring-port 'tempo-otlp-grpc))
    "        http:"
    (format #f "          endpoint: 127.0.0.1:~a"
            (monitoring-port 'tempo-otlp-http))
    ""
    "# Tempo 3 removed the `ingester' and `compactor' sections: the"
    "# in-process live store writes blocks, and the backend scheduler runs"
    "# compaction and retention.  Its scratch directories are kept under"
    "# the data directory the container mounts."
    "live_store:"
    "  max_trace_idle: 10s"
    "  max_block_duration: 5m"
    "  shutdown_marker_dir: /var/lib/tempo/live-store"
    "  wal:"
    "    path: /var/lib/tempo/live-store/wal"
    ""
    "backend_scheduler:"
    "  local_work_path: /var/lib/tempo/work"
    "  provider:"
    "    compaction:"
    "      compaction:"
    (format #f "        block_retention: ~a" tempo-block-retention)
    ""
    "storage:"
    "  trace:"
    "    backend: local"
    "    local:"
    "      path: /var/lib/tempo/blocks"
    "    wal:"
    "      path: /var/lib/tempo/wal"
    ""
    "usage_report:"
    "  reporting_enabled: false")))

;;; ====== Grafana ======

;; Grafana's store: a SQLite file in the data directory the plan stages for
;; the admin account.  There is no database server on this host to point at.
(define grafana-database-path "/var/lib/grafana/grafana.db")

(define* (grafana-ini-text #:key
                           (provisioning "/etc/heks-vps/grafana/provisioning")
                           (dashboards "/etc/heks-vps/grafana/dashboards/json")
                           (domain (format #f "grafana.~a" (set:primary-domain))))
  "Return /etc/grafana/grafana.ini.

Every section the stack sets is a `section' of `setting's; the ones left at
their defaults are not written, because Grafana's own default is what they
are.  `[database]' is the exception and names its backend: this host has no
database server, Grafana's store is a SQLite file in the data directory the
plan stages, and sqlite3 is Grafana's own default - the rendered value is
here so that a change to that default cannot move the store somewhere else
without the plan saying so."
  (ini-text
   (section "server"
            (setting "http_addr" "127.0.0.1")
            (setting "http_port" (monitoring-port 'grafana))
            (setting "domain" domain)
            (setting "root_url" (format #f "https://~a/" domain))
            (setting "enforce_domain" "true"))
   (section "paths"
            (setting "data" "/var/lib/grafana")
            (setting "logs" "/var/log/grafana")
            (setting "plugins" "/var/lib/grafana/plugins")
            (setting "provisioning" provisioning))
   (section "database"
            (setting "type" "sqlite3")
            (setting "path" grafana-database-path))
   (section "dashboards"
            (setting "default_home_dashboard_path"
                     (format #f "~a/host-cpu-memory.json" dashboards)))
   (section "unified_alerting"
            (setting "enabled" "true"))
   (section "auth.anonymous"
            (setting "enabled" "false"))
   (section "users"
            (setting "allow_sign_up" "false")
            (setting "allow_org_create" "false"))
   (section "snapshots"
            (setting "external_enabled" "false"))
   ;; Grafana sends mail only through the contact point that names an SMTP
   ;; host; the credentials arrive in the environment, not in this file.
   (section "smtp"
            (setting "enabled" "false")
            (setting "host" "")
            (setting "user" "")
            (setting "password" "")
            (setting "from_address" "grafana@heks-vps.invalid")
            (setting "from_name" "heks-vps")
            (setting "startTLS_policy" "OpportunisticStartTLS"))
   (section "log"
            (setting "mode" "console")
            (setting "level" "info"))
   (section "analytics"
            (setting "reporting_enabled" "false")
            (setting "check_for_updates" "false"))
   (section "security"
            (setting "csrf_trusted_origins"
                     (string-join (set:domains-for domain) " "))
            (setting "csrf_additional_headers" "X-Forwarded-Host")
            (setting "cookie_samesite" "lax")
            (setting "cookie_secure" "true")
            (setting "strict_transport_security" "true")
            (setting "x_content_type_options" "true")
            (setting "hide_version" "true")
            (setting "disable_gravatar" "true"))))

(define (grafana-provider-text)
  (format #f "apiVersion: 1\nproviders:\n  - name: heks-vps\n    orgId: 1\n    folder: heks-vps\n    type: file\n    disableDeletion: true\n    updateIntervalSeconds: 30\n    allowUiUpdates: false\n    options:\n      path: ~a\n"
          "/etc/heks-vps/grafana/dashboards/json"))

(define (grafana-datasources-text)
  "Return the datasource provisioning file: Prometheus, Loki and Tempo."
  (render-lines
   (list
    "# heks-vps - my Lisp machine cloud server"
    "#"
    "# SPDX-License-Identifier: MIT"
    "# Copyright © Josep Bigorra <jjbigorra@gmail.com>"
    ""
    "apiVersion: 1"
    ""
    "# The uids are referenced by the provisioned dashboards in"
    "# monitoring/dashboards/, so they are part of the interface: change a uid"
    "# here and the dashboards have to change with it."
    ""
    "datasources:"
    "  - name: Prometheus"
    "    uid: prometheus"
    "    type: prometheus"
    "    access: proxy"
    (format #f "    url: http://127.0.0.1:~a" (monitoring-port 'prometheus))
    "    isDefault: true"
    "    editable: true"
    ""
    "  - name: Loki"
    "    uid: loki"
    "    type: loki"
    "    access: proxy"
    (format #f "    url: http://127.0.0.1:~a" (monitoring-port 'loki))
    "    editable: true"
    ""
    "  - name: Tempo"
    "    uid: tempo"
    "    type: tempo"
    "    access: proxy"
    (format #f "    url: http://127.0.0.1:~a" (monitoring-port 'tempo-http))
    "    editable: true"
    "    jsonData:"
    "      # Jump from a span straight to the daemon logs that share its"
    "      # trace id, and from logs back to the trace."
    "      tracesToLogsV2:"
    "        datasourceUid: loki"
    "        filterByTraceID: true"
    "        filterBySpanID: false"
    "        customQuery: false"
    "      lokiSearch:"
    "        datasourceUid: loki"
    "      nodeGraph:"
    "        enabled: true"
    ""
    "# Grafana matches a provisioned data source by uid only, and it never"
    "# adopts one it provisioned earlier under a different uid: it looks the"
    "# uid up, does not find it, and gives up with"
    "#"
    "#   Datasource provisioning error: data source not found"
    "#"
    "# which fails the provisioning module and, through it, the HTTP server."
    "# Deleting leftovers by name before the sources above are inserted lets"
    "# the pinned uids win; names that are not there are skipped silently."
    "deleteDatasources:"
    "  - name: Prometheus"
    "    orgId: 1"
    "  - name: Loki"
    "    orgId: 1")))

(define (grafana-contact-points-text)
  "Return the alerting contact points, addressed to ~admin-email~."
  (render-lines
   (list
    "# heks-vps - my Lisp machine cloud server"
    "#"
    "# SPDX-License-Identifier: MIT"
    "# Copyright © Josep Bigorra <jjbigorra@gmail.com>"
    ""
    "apiVersion: 1"
    ""
    "# The address is the admin email in config.scm; the SMTP credentials are"
    "# read from /etc/secrets/grafana-smtp when Grafana starts."
    "contactPoints:"
    "  - orgId: 1"
    "    name: heks-vps email"
    "    receivers:"
    "      - uid: heks-vps-email"
    "        type: email"
    "        settings:"
    (format #f "          addresses: ~a" (set:admin-email))
    "          singleEmail: false"
    "        disableResolveMessage: false")))

;;; ====== Alloy ======

(define (alloy-conf-text)
  "Return the Alloy River configuration, with this host's ports filled in.

The River configuration body is the asset `monitoring/alloy.alloy' - its
syntax is Alloy's own and is not YAML - but every host-specific number in it
is a {{token}} filled from `monitoring-ports' here, so the ports live in one
place for the config, the containers and nginx."
  (render-template
   (asset-text "alloy.alloy")
   (list (cons 'prometheus-port (monitoring-port 'prometheus))
         (cons 'loki-port (monitoring-port 'loki))
         (cons 'tempo-otlp-grpc (monitoring-port 'tempo-otlp-grpc))
         (cons 'alloy-port (monitoring-port 'alloy))
         (cons 'alloy-otlp-grpc (monitoring-port 'alloy-otlp-grpc))
         (cons 'alloy-otlp-http (monitoring-port 'alloy-otlp-http)))))

(define (monitoring-logrotate-text)
  "Return the logrotate file the monitoring stack's own logs rotate by.

`copytruncate' and not a signal: Grafana and the services beside it hold
their log files open, so the rotation copies and empties rather than asking a
process that is not nginx's to reopen a file."
  (block-text
   (block "/var/log/heks-vps/*.log /var/log/grafana/*.log"
          (directive "size" "20M")
          (directive "rotate" "7")
          (directive "compress")
          (directive "delaycompress")
          (directive "missingok")
          (directive "notifempty")
          (directive "copytruncate"))))

;;; ====== Container specifications ======

(define (monitoring-container-arguments name)
  "Return the arguments the monitoring container NAME runs with."
  (cond
   ((string=? name "prometheus")
    (list "--config.file=/etc/heks-vps/monitoring/prometheus.yml"
          "--storage.tsdb.path=/var/lib/prometheus"
          (format #f "--storage.tsdb.retention.time=~a"
                  (set:prometheus-retention))
          (format #f "--storage.tsdb.retention.size=~a"
                  (set:prometheus-retention-size))
          (format #f "--web.listen-address=127.0.0.1:~a"
                  (monitoring-port 'prometheus))
          "--web.max-connections=40"
          "--query.max-concurrency=2"
          "--query.timeout=2m"
          "--query.max-samples=10000000"
          "--log.level=warn"
          "--web.enable-remote-write-receiver"))
   ((string=? name "loki")
    (list "-config.file=/etc/heks-vps/monitoring/loki.yml"
          "-log.level=warn"))
   ((string=? name "tempo")
    (list "-config.file=/etc/heks-vps/monitoring/tempo.yml"))
   ((string=? name "alloy")
    (list "run"
          "--storage.path=/var/lib/alloy"
          (format #f "--server.http.listen-addr=127.0.0.1:~a"
                  (monitoring-port 'alloy))
          "--disable-reporting"
          "/etc/heks-vps/monitoring/alloy.alloy"))
   ((string=? name "grafana")
    (list "server"
          "--homepath=/usr/share/grafana"
          "--config=/etc/grafana/grafana.ini"))
   (else (error "monitoring: no arguments for container" name))))

(define (monitoring-container-mounts name)
  "Return the HOST:CONTAINER[:OPTION] mounts of the monitoring container NAME."
  (cond
   ((string=? name "prometheus")
    '("/etc/heks-vps/monitoring/prometheus.yml:/etc/heks-vps/monitoring/prometheus.yml:ro"
      "/var/lib/prometheus:/var/lib/prometheus"))
   ((string=? name "loki")
    '("/etc/heks-vps/monitoring/loki.yml:/etc/heks-vps/monitoring/loki.yml:ro"
      "/var/lib/loki:/var/lib/loki"))
   ((string=? name "tempo")
    '("/etc/heks-vps/monitoring/tempo.yml:/etc/heks-vps/monitoring/tempo.yml:ro"
      "/var/lib/tempo:/var/lib/tempo"))
   ((string=? name "alloy")
    '("/etc/heks-vps/monitoring/alloy.alloy:/etc/heks-vps/monitoring/alloy.alloy:ro"
      "/var/lib/alloy:/var/lib/alloy"
      "/var/log:/var/log:ro"))
   ((string=? name "grafana")
    '("/etc/grafana/grafana.ini:/etc/grafana/grafana.ini:ro"
      "/etc/heks-vps/grafana:/etc/heks-vps/grafana:ro"
      "/var/lib/grafana:/var/lib/grafana"
      "/var/log/grafana:/var/log/grafana"))
   (else (error "monitoring: no mounts for container" name))))

(define (monitoring-container-env name)
  "Return the environment of the monitoring container NAME."
  (cond
   ((string=? name "prometheus")
    '(("HOME" . "/tmp") ("GOMAXPROCS" . "2") ("GOMEMLIMIT" . "448MiB")))
   ((string=? name "loki")
    '(("HOME" . "/tmp") ("GOMAXPROCS" . "2") ("GOMEMLIMIT" . "512MiB")))
   ((string=? name "tempo")
    '(("HOME" . "/tmp") ("GOMAXPROCS" . "1") ("GOMEMLIMIT" . "192MiB")))
   ((string=? name "alloy")
    '(("HOME" . "/tmp") ("GOMAXPROCS" . "1") ("GOMEMLIMIT" . "256MiB")))
   ((string=? name "grafana")
    '(("HOME" . "/tmp") ("GOMAXPROCS" . "1") ("GOMEMLIMIT" . "320MiB")))
   (else (error "monitoring: no environment for container" name))))

;;; ====== Service run scripts ======

(define (monitoring-run-script name)
  "Return the Guile runit run script of the monitoring container NAME."
  (let ((common (format #f " #:log-file ~s~%  #:name ~s~%  #:image ~s~%  #:user ~s~%  #:mounts '~s~%  #:arguments '~s~%  #:env '~s"
                        (service-log-file (string->symbol name))
                        name
                        (monitoring-container-image name)
                        (set:admin-user)
                        (monitoring-container-mounts name)
                        (monitoring-container-arguments name)
                        (monitoring-container-env name))))
    (scheme-script
     (if (string=? name "grafana")
         (format #f "(use-modules (heks-vps runtime))
(run-grafana-container~a~%  #:smtp-file \"/etc/secrets/grafana-smtp\"~%  #:state-directory ~s)
"
                 common "/var/lib/heks-vps/containers")
         (format #f "(use-modules (heks-vps runtime))
~a(run-monitoring-container~a~%  #:state-directory ~s)
"
                 (if (string=? name "alloy")
                     "(make-logs-readable!)\n"
                     "")
                 common
                 "/var/lib/heks-vps/containers")))))

(define (monitoring-service-scripts)
  "Return the (name . script) pairs of the monitoring runit services.

The names are strings, like every other service `service-run-scripts'
returns: they become a directory name, `sv restart <name>' and an entry in
the install log."
  (map (lambda (name)
         (cons name (monitoring-run-script name)))
       monitoring-service-names))

;;; ====== Plan entries ======

(define (monitoring-asset-entries)
  (let ((assets
         '(("alerting/alert-rules.yml" . "/etc/heks-vps/grafana/provisioning/alerting/alert-rules.yml")
           ("alerting/security-rules.yml" . "/etc/heks-vps/grafana/provisioning/alerting/security-rules.yml")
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
  (let ((admin (set:admin-user)))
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
      ;; The data directories are the admin account's: that is the account
      ;; the rootless monitoring containers run as, and the one whose files
      ;; they write.  node_exporter stays the host's own and reads its
      ;; textfile directory from here.
      (directory-entry "/var/lib/prometheus" #:mode #o755
                       #:owner admin #:group "users")
      (directory-entry "/var/lib/loki" #:mode #o755
                       #:owner admin #:group "users")
      (directory-entry "/var/lib/grafana" #:mode #o755
                       #:owner admin #:group "users")
      (directory-entry "/var/lib/grafana/plugins" #:mode #o755
                       #:owner admin #:group "users")
      (directory-entry "/var/log/grafana" #:mode #o755
                       #:owner admin #:group "users")
      (directory-entry "/var/lib/alloy" #:mode #o755
                       #:owner admin #:group "users")
      (directory-entry "/var/lib/tempo" #:mode #o755
                       #:owner admin #:group "users")
      (directory-entry "/var/lib/tempo/blocks" #:mode #o755
                       #:owner admin #:group "users")
      (directory-entry "/var/lib/tempo/wal" #:mode #o755
                       #:owner admin #:group "users")
      (directory-entry "/var/lib/tempo/work" #:mode #o755
                       #:owner admin #:group "users")
      (directory-entry "/var/lib/tempo/live-store" #:mode #o755
                       #:owner admin #:group "users")
      (directory-entry "/var/lib/tempo/live-store/wal" #:mode #o755
                       #:owner admin #:group "users")
      (directory-entry "/var/lib/heks-vps/containers/monitoring"
                       #:mode #o700
                       #:owner admin #:group "users")
      (file-entry "/etc/grafana/grafana.ini"
                  (grafana-ini-text)
                  #:mode #o640 #:owner admin #:group "users")
      (file-entry "/etc/heks-vps/monitoring/prometheus.yml"
                  (prometheus-conf-text)
                  #:mode #o644)
      (file-entry "/etc/heks-vps/monitoring/loki.yml"
                  (loki-conf-text)
                  #:mode #o644)
      (file-entry "/etc/heks-vps/monitoring/tempo.yml"
                  (tempo-conf-text)
                  #:mode #o644)
      (file-entry "/etc/heks-vps/monitoring/alloy.alloy"
                  (alloy-conf-text)
                  #:mode #o644)
      (file-entry "/etc/heks-vps/grafana/provisioning/datasources/datasources.yml"
                  (grafana-datasources-text)
                  #:mode #o644)
      (file-entry "/etc/heks-vps/grafana/provisioning/alerting/contact-points.yml"
                  (grafana-contact-points-text)
                  #:mode #o644)
      (file-entry "/etc/heks-vps/grafana/provisioning/dashboards/provider.yml"
                  (grafana-provider-text)
                  #:mode #o644)
      (file-entry "/etc/logrotate.d/heks-vps"
                  (monitoring-logrotate-text)
                  #:mode #o644)))))

;;; monitoring.scm ends here
