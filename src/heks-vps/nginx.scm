;; heks-vps - a minimal Void Linux web server configuration in Guile Scheme
;;
;; SPDX-License-Identifier: MIT
;; Copyright © Josep Bigorra <jjbigorra@gmail.com>

;;; Commentary:
;;
;; The nginx renderer.  Every server block gets the same performance and
;; security baseline: HTTP/2 + HTTP/3, gzip, static-asset
;; caching, HSTS and the other headers, dotfile denial, per-IP connection
;; and request limits, and proxy headers that keep Host, client IP and
;; WebSocket upgrades intact.
;;
;; The renderer is pure text: `nginx-conf-text` returns `/etc/nginx/nginx.conf`
;; and `nginx-static-roots` lists the directories that must exist.  No
;; site or daemon is touched here.

;;; Code:

(define-module (heks-vps nginx)
  #:use-module (ice-9 format)
  #:use-module (ice-9 optargs)
  #:use-module (srfi srfi-1)
  #:use-module (srfi srfi-13)
  #:use-module ((heks-vps settings) #:prefix set:)
  #:use-module (heks-vps prelude)
  #:use-module (heks-vps plan)
  #:export (access-log-format
            nginx-upstreams
            nginx-certificates
            nginx-static-roots
            nginx-conf-text
            nginx-bootstrap-conf-text
            nginx-full-config-path
            nginx-bootstrap-config-path
            nginx-entries
            make-static-site-conf
            make-reverse-proxied-service-conf
            radio-stream-locations))

(define http-2-3-settings
  (list "http2 on;"
        "quic_retry on;"
        "quic_gso on;"
        "add_header Alt-Svc 'h3=\":443\"; ma=86400' always;"))

(define ssl-settings
  (list "ssl_session_timeout 1d;"
        "ssl_session_cache shared:SSL:10m;"
        "ssl_session_tickets on;"
        "ssl_protocols TLSv1.2 TLSv1.3;"
        "ssl_prefer_server_ciphers off;"
        "ssl_ecdh_curve X25519:prime256v1:secp384r1;"
        "ssl_early_data on;"))

(define security-settings
  (list "add_header Strict-Transport-Security \"max-age=31536000; includeSubDomains\" always;"
        "add_header X-Content-Type-Options \"nosniff\" always;"
        "add_header X-Frame-Options \"DENY\" always;"
        "add_header X-XSS-Protection \"0\" always;"
        "add_header Referrer-Policy \"strict-origin-when-cross-origin\" always;"
        "add_header Permissions-Policy \"accelerometer=(), camera=(), geolocation=(), gyroscope=(), magnetometer=(), microphone=(), payment=(), usb=()\" always;"
        "add_header Content-Security-Policy \"frame-ancestors 'none';\" always;"))

(define access-log-format
  (string-append
   "\"ts=$time_iso8601 host=$host remote=$remote_addr "
   "method=$request_method path=\\\"$uri\\\" proto=$server_protocol "
   "conn=$connection creq=$connection_requests "
   "reused=$ssl_session_reused "
   "status=$status bytes=$body_bytes_sent req_bytes=$request_length "
   "duration=$request_time "
   "uct=\\\"$upstream_connect_time\\\" uht=\\\"$upstream_header_time\\\" "
   "urt=\\\"$upstream_response_time\\\" upstream=\\\"$upstream_addr\\\" "
   "cache=\\\"$upstream_cache_status\\\" "
   "ua=\\\"$http_user_agent\\\"\""))

(define gzip-settings
  (list "gzip on;"
        "gzip_static on;"
        "gzip_vary on;"
        "gzip_comp_level 5;"
        "gzip_min_length 512;"
        "gzip_proxied no-cache no-store private expired auth;"
        "gzip_types text/plain text/css text/xml text/javascript application/javascript application/json application/xml application/manifest+json application/wasm image/svg+xml;"))

(define no-store-settings
  (list "open_file_cache off;"
        "add_header Cache-Control \"no-store, no-cache, must-revalidate, max-age=0\" always;"
        "add_header Pragma \"no-cache\" always;"
        "add_header Expires \"0\" always;"))

(define reverse-proxy-headers
  (list "proxy_http_version 1.1;"
        "proxy_set_header Host $host;"
        "proxy_set_header X-Real-IP $remote_addr;"
        "proxy_set_header X-Forwarded-For $remote_addr;"
        "proxy_set_header X-Forwarded-Proto $scheme;"
        "proxy_set_header X-Forwarded-Host $host;"
        "proxy_set_header X-Forwarded-Port $server_port;"
        "proxy_set_header Upgrade $http_upgrade;"
        "proxy_set_header Connection $connection_upgrade;"
        "proxy_set_header Early-Data $ssl_early_data;"))

(define dotfile-location
  "    location ~ /\\.(?!well-known) {\n      deny all;\n    }")

(define* (render-location name body #:key (indent "    "))
  (format #f "~alocation ~a {\n~a\n~a}"
          indent name
          (string-join (map (lambda (line)
                              (if (string-null? line)
                                  ""
                                  (format #f "~a  ~a" indent line)))
                            body)
                       "\n")
          indent))

(define* (render-server clients)
  (string-join
   (append
    (list "server {")
    (map (lambda (line) (format #f "  ~a" line)) clients)
    (list "}"))
   "\n"))

(define* (static-assets-cache-location #:key (proxy-pass #f) (cors? #f))
  (render-location
   "~* \\.(css|m?js|cjs|json|wasm|map|webmanifest|xml|txt|svg|jpe?g|png|gif|ico|cur|webp|avif|heic|heif|woff2?|ttf|otf|eot|mp4|webm|ogv|mp3|ogg|wav|flac|m4a|aac|pdf|zip|gz)$"
   (append
    (list "access_log off;"
          "log_not_found off;"
          "limit_req zone=static_rate_limited burst=200 nodelay;"
          "limit_req_status 429;"
          "add_header Cache-Control \"public, max-age=172800, must-revalidate\" always;")
    (if cors? (list "add_header Access-Control-Allow-Origin * always;") '())
    security-settings
    (list "add_header Alt-Svc 'h3=\":443\"; ma=86400' always;")
    (if proxy-pass (list proxy-pass) '()))))

(define (with-www-for domain)
  "Return #t when DOMAIN has a `www.` alias in `nginx-sites`."
  (pair? (cdr (set:domains-for domain))))

(define (site-certificate-name domain)
  domain)

(define* (www-redirect-conf domain #:key (cert-dir (set:certbot-certificate-directory)))
  "Return a server block that redirects www.DOMAIN to DOMAIN."
  (render-server
   (append
    (map (lambda (listen-spec) (format #f "listen ~a;" listen-spec))
         '("443 ssl" "443 quic"))
    http-2-3-settings
    (list (format #f "server_name www.~a;" domain)
          (format #f "ssl_certificate ~a/~a/fullchain.pem;" cert-dir domain)
          (format #f "ssl_certificate_key ~a/~a/privkey.pem;" cert-dir domain)
          (format #f "return 301 https://~a$request_uri;" domain))
    ssl-settings
    security-settings)))

(define* (make-static-site-conf #:key
                                domain
                                (listen '("443 ssl" "443 quic"))
                                (root (set:web-root))
                                (name-in-root-path? #t)
                                (cert-dir (set:certbot-certificate-directory))
                                (with-www? #t)
                                (with-rate-limit? #t)
                                (with-gzip? #t)
                                (with-listdir? #f)
                                (with-cors? #t)
                                (with-static-asset-cache? #t)
                                (with-no-store? #f)
                                (locations '())
                                (root-location "try_files $uri $uri/ =404;")
                                (raw-content '()))
  (let* ((server-name (list domain))
         (served-root (if name-in-root-path?
                          (format #f "~a/~a" root domain)
                          root))
         (cert-name (site-certificate-name domain))
         (cache-assets? (and with-static-asset-cache?
                             (not with-no-store?)
                             with-gzip?))
         (server-lines
          (append
           (map (lambda (listen-spec) (format #f "listen ~a;" listen-spec))
                listen)
           http-2-3-settings
           (list (format #f "server_name ~a;" (string-join server-name " "))
                 (format #f "ssl_certificate ~a/~a/fullchain.pem;" cert-dir cert-name)
                 (format #f "ssl_certificate_key ~a/~a/privkey.pem;" cert-dir cert-name)
                 (format #f "root ~a;" served-root)
                 "client_max_body_size 1m;"
                 "limit_conn conn_per_ip 50;"
                 "limit_conn_status 429;")
           (if with-rate-limit?
               (list "limit_req zone=static_rate_limited burst=200 nodelay;"
                     "limit_req_status 429;")
               '())
           (if with-gzip? '() (list "gzip off;"))
           (if with-listdir? (list "autoindex on;") '())
           ssl-settings
           security-settings
           (if with-no-store? no-store-settings '())
           raw-content)))
    (let ((main
           (render-server
            (append
             server-lines
             (list dotfile-location)
             (if cache-assets?
                 (list (static-assets-cache-location #:cors? with-cors?))
                 '())
             locations
             (list (render-location "/" (list root-location)))))))
      (if with-www?
          (string-append main "\n\n"
                         (www-redirect-conf domain #:cert-dir cert-dir))
          main))))

(define* (make-reverse-proxied-service-conf #:key
                                            domain
                                            upstream-name
                                            (listen '("443 ssl" "443 quic"))
                                            (raw-content '())
                                            (root (set:web-root))
                                            (cert-dir (set:certbot-certificate-directory))
                                            (with-www? #t)
                                            (with-rate-limit? #t)
                                            (with-admin-lockdown? #f)
                                            (with-static-asset-cache? #t)
                                            (with-cors? #f)
                                            (with-gzip? #t)
                                            (locations '()))
  (let* ((server-name (list domain))
         (cert-name (site-certificate-name domain))
         (limit-conn (if with-admin-lockdown?
                         (list "limit_conn conn_per_ip 10;"
                               "limit_conn_status 429;")
                         (list "limit_conn conn_per_ip 50;"
                               "limit_conn_status 429;")))
         (rate-limit (cond (with-admin-lockdown?
                            (list "limit_req zone=admin_rate_limited burst=60 nodelay;"
                                  "limit_req_status 429;"))
                           (with-rate-limit?
                            (list "limit_req zone=proxy_rate_limited burst=200 nodelay;"
                                  "limit_req_status 429;"))
                           (else '())))
         (body-size (if with-admin-lockdown?
                        (list "client_max_body_size 2m;")
                        (list "client_max_body_size 20M;"))))
    (let ((main
           (render-server
            (append
             (map (lambda (listen-spec) (format #f "listen ~a;" listen-spec)) listen)
             http-2-3-settings
             (list (format #f "server_name ~a;" (string-join server-name " "))
                   (format #f "ssl_certificate ~a/~a/fullchain.pem;" cert-dir cert-name)
                   (format #f "ssl_certificate_key ~a/~a/privkey.pem;" cert-dir cert-name)
                   (format #f "root ~a;" root))
             body-size
             limit-conn
             (if with-gzip? '() (list "gzip off;"))
             rate-limit
             ssl-settings
             security-settings
             reverse-proxy-headers
             raw-content
             (list dotfile-location)
             (if with-static-asset-cache?
                 (list (static-assets-cache-location
                        #:proxy-pass (format #f "proxy_pass http://~a;" upstream-name)
                        #:cors? with-cors?))
                 '())
             locations
             (list (render-location
                    "/"
                    (list (format #f "proxy_pass http://~a;" upstream-name)
                          "proxy_connect_timeout 10s;"
                          "proxy_send_timeout 60s;"
                          "proxy_read_timeout 60s;"
                          "proxy_buffering on;")))))))
      (if with-www?
          (string-append main "\n\n"
                         (www-redirect-conf domain #:cert-dir cert-dir))
          main))))

(define* (radio-stream-locations #:key (upstream "radio-icecast"))
  (list
   (render-location
    "^~ /radio/"
    (append
     (list (format #f "proxy_pass http://~a/;" upstream)
           "proxy_http_version 1.1;"
           "proxy_set_header Host $host;"
           "proxy_set_header X-Real-IP $remote_addr;"
           "proxy_set_header X-Forwarded-For $remote_addr;"
           "proxy_set_header X-Forwarded-Proto $scheme;"
           "proxy_set_header Connection \"\";"
           "proxy_buffering off;"
           "proxy_request_buffering off;"
           "proxy_connect_timeout 10s;"
           "proxy_send_timeout 3600s;"
           "proxy_read_timeout 3600s;"
           "proxy_ignore_client_abort on;"
           "gzip off;"
           "add_header Cache-Control \"no-store\" always;"
           "add_header Access-Control-Allow-Origin \"*\" always;"
           "add_header Access-Control-Allow-Methods \"GET, HEAD, OPTIONS\" always;"
           "add_header Access-Control-Expose-Headers \"Content-Type, Content-Length, Accept-Ranges\" always;")
     security-settings
     (list "add_header Alt-Svc 'h3=\":443\"; ma=86400' always;")))))

(define (admin-basic-auth)
  "Return the basic-auth directives the admin vhosts carry.

The file is `basic-auth-file' - /srv/.htpasswd unless the operator moved it -
and it is the operator's: `heks-vps htpasswd add USER' writes it and the plan
never does, or a render would overwrite the passwords."
  (list "auth_basic \"Restricted\";"
        (format #f "auth_basic_user_file ~a;" (set:basic-auth-file))))

(define upstream-servers
  '(("radio-icecast" . ("127.0.0.1:6690"))
    ("byggsteg-proxy" . ("127.0.0.1:50002"))
    ("lucidplan-proxy" . ("127.0.0.1:50025"))
    ("symbanta-api-proxy" . ("127.0.0.1:8080"))
    ("symbanta-dashboard-proxy" . ("127.0.0.1:50056"))
    ("grafana-proxy" . ("127.0.0.1:53000"))
    ("ggg-proxy" . ("127.0.0.1:50055"))
    ("prometheus-proxy" . ("127.0.0.1:59090"))
    ("prometheus-exporter-proxy" . ("127.0.0.1:9100"))
    ("pingwing-proxy" . ("127.0.0.1:50077"))
    ("torikomi-proxy" . ("127.0.0.1:50027"))
    ("wikimusic-proxy" . ("127.0.0.1:50050"))))

(define (nginx-upstreams)
  (map (lambda (entry)
         (format #f "upstream ~a {\n  server ~a;\n~a}"
                 (car entry)
                 (car (cdr entry))
                 (if (string=? (car entry) "radio-icecast")
                     ""
                     "  keepalive 64;\n  keepalive_timeout 60s;\n")))
       upstream-servers))

(define (site-domains)
  "Return the unique base domains of nginx-sites, in order."
  (delete-duplicates
   (map (lambda (site)
          (if (string-suffix? ":www" site)
              (substring site 0 (- (string-length site) 4))
              site))
        (set:nginx-sites))
   string=?))

(define (main-site? domain)
  (or (string=? domain (set:primary-domain))
      (string=? domain (set:secondary-domain))))

(define (proxy-upstream-for domain)
  (let ((primary (set:primary-domain)))
    (cond
     ((string=? domain (format #f "byggsteg.~a" primary)) "byggsteg-proxy")
     ((string=? domain (format #f "lucidplan.~a" primary)) "lucidplan-proxy")
     ((string=? domain (format #f "torikomi.~a" primary)) "torikomi-proxy")
     ((string=? domain (format #f "api.symbanta.~a" primary)) "symbanta-api-proxy")
     ;; The dashboard is its own image now (`ghcr.io/jjba23/symbanta-dashboard',
     ;; an nginx carrying the Vite bundle), so `symbanta.<primary>' is a proxy
     ;; like the other applications instead of /srv/symbanta.<primary> on disk.
     ((string=? domain (format #f "symbanta.~a" primary)) "symbanta-dashboard-proxy")
     ((string=? domain (format #f "grafana.~a" primary)) "grafana-proxy")
     ((string=? domain (format #f "prometheus.~a" primary)) "prometheus-proxy")
     ((string=? domain (format #f "prometheus-exporter.~a" primary))
      "prometheus-exporter-proxy")
     ((string=? domain (format #f "wikimusic.~a" primary)) "wikimusic-proxy")
     ((string=? domain (format #f "ggg.~a" primary)) "ggg-proxy")
     ((string=? domain (format #f "pingwing.~a" primary)) "pingwing-proxy")
     (else #f))))

(define (nginx-minimal-domain? domain)
  "Return #t when DOMAIN is one of the vhosts a minimal configuration keeps.

A minimal configuration (`minimal-nginx?') is what a host serves while it is
being built and what it keeps afterwards when the applications are not its
business: the main sites - which is where the radio streams are locations -
and the monitoring endpoints.  The application vhosts and the static app sites
are what such a host is saying it does not serve."
  (or (main-site? domain)
      (member (proxy-upstream-for domain)
              '("prometheus-proxy"
                "prometheus-exporter-proxy"
                "grafana-proxy"))))

(define (nginx-domains minimal-conf)
  "Return the domains a configuration renders vhosts for."
  (let ((domains (site-domains)))
    (if minimal-conf
        (filter nginx-minimal-domain? domains)
        domains)))

(define (certbot-vhost-name domain)
  (format #f "~a" domain))

(define* (certbot-nginx-conf #:key (minimal-conf (set:minimal-nginx?)))
  (let ((domains (nginx-domains minimal-conf)))
    (string-append
     "server {\n"
     "  listen 80;\n"
     "  listen [::]:80;\n"
     (format #f "  server_name ~a;\n"
             (string-join
              (append-map (lambda (domain) (set:domains-for domain))
                          domains)
              " "))
   (format #f "  root ~a;\n" (set:web-root))
   "  limit_conn conn_per_ip 20;\n"
   "  limit_conn_status 429;\n"
   "  limit_req zone=static_rate_limited burst=50 nodelay;\n"
   "  limit_req_status 429;\n"
   "  location ^~ /.well-known {\n"
   (format #f "    root ~a;\n" (set:web-root))
   "  }\n"
     "  location / {\n"
     "    return 301 https://$host$request_uri;\n"
     "  }\n"
     "}")))

(define (metrics-nginx-conf)
  (format #f
          "server {\n  listen 81 default_server;\n  listen [::]:81 default_server;\n  root ~a;\n  location / {\n    try_files $uri $uri/ =404;\n  }\n  location /nginx_status {\n    stub_status;\n    allow 127.0.0.1;\n    deny all;\n  }\n}"
          (format #f "~a/~a" (set:web-root) (set:primary-domain))))

(define (static-site-block domain)
  (let* ((primary (set:primary-domain))
         (is-visus (string=? domain (format #f "visus-aeternus.~a" primary)))
         (is-wip (string=? domain (format #f "wip-site.~a" primary)))
         (is-main (string=? domain primary))
         (root (cond (is-visus "/srv/torikomi")
                     (else (set:web-root))))
         (name-in-root? (not is-visus))
         (extra (append
                 (if is-main
                     (cons (render-location
                            "/articles/"
                            '("rewrite ^/articles/(.*)$ /blog/articles/$1 last;"))
                           (radio-stream-locations))
                     '())
                 '())))
    (make-static-site-conf
     #:domain domain
     #:root root
     #:name-in-root-path? name-in-root?
     #:with-www? (with-www-for domain)
     #:with-listdir? is-visus
     #:with-no-store? is-wip
     ;; The SPA fallback that `symbanta.<primary>' wants is the dashboard
     ;; image's own (`packaging/container/nginx.conf'), which is why that vhost
     ;; is a proxy now; a static site here has files or it has nothing.
     #:root-location "try_files $uri $uri/ =404;"
     #:locations extra)))

(define (proxy-site-block domain)
  (let* ((primary (set:primary-domain))
         (upstream (proxy-upstream-for domain))
         (admin? (or (string=? upstream "grafana-proxy")
                     (string=? upstream "prometheus-proxy")
                     (string=? upstream "prometheus-exporter-proxy")))
         (basic-auth? (or (string=? upstream "prometheus-proxy")
                          (string=? upstream "prometheus-exporter-proxy")
                          (string=? upstream "torikomi-proxy")
                          (string=? upstream "pingwing-proxy"))))
    (make-reverse-proxied-service-conf
     #:domain domain
     #:upstream-name upstream
     #:with-www? (with-www-for domain)
     #:with-admin-lockdown? admin?
     #:raw-content (if basic-auth? (admin-basic-auth) '()))))

(define* (nginx-server-blocks #:key (minimal-conf (set:minimal-nginx?)))
  "Return the rendered server blocks, app vhosts included unless MINIMAL-CONF."
  (let ((base (list (certbot-nginx-conf #:minimal-conf minimal-conf)
                          (metrics-nginx-conf)))
        (app (map (lambda (domain)
                    (let ((upstream (proxy-upstream-for domain)))
                      (cond
                       ((main-site? domain) (static-site-block domain))
                       (upstream (proxy-site-block domain))
                       ((string=? domain
                                  (format #f "sift.~a"
                                         (set:primary-domain)))
                        ;; sift gets a certificate before its vhost exists
                        #f)
                       (else (static-site-block domain)))))
                  (nginx-domains minimal-conf))))
    ;; sift is reserved for a future vhost; remove the #f sentinel.
    (append base (filter identity app))))

(define (nginx-static-roots)
  "Return every directory the configured vhosts serve from."
  (let* ((primary (set:primary-domain))
         (domains (site-domains))
         (roots (append
                 (map (lambda (domain)
                        (cond
                         ((main-site? domain) (format #f "~a/~a" (set:web-root) domain))
                         ((string=? domain (format #f "visus-aeternus.~a" primary))
                          "/srv/torikomi")
                         ((proxy-upstream-for domain) (set:web-root))
                         (else (format #f "~a/~a" (set:web-root) domain))))
                      domains)
                 (list (set:web-root)))))
    (delete-duplicates roots string=?)))

(define (nginx-certificates)
  "Return the list of (CERT-NAME DOMAIN...) for every configured site.
Includes sift, which is requested before its vhost exists."
  (map (lambda (domain)
         (cons domain (set:domains-for domain)))
       (site-domains)))

(define* (nginx-top-level-lines #:key (bootstrap? #f))
  (append
   (list "# Generated by heks-vps; do not edit by hand.")
   (if bootstrap?
       (list "# HTTP-only bootstrap while Let's Encrypt certificates are pending.")
       '())
   (list
    "worker_processes auto;"
    "worker_rlimit_nofile 16384;"
    "pcre_jit on;"
    "pid /run/nginx/nginx.pid;"
    "error_log /var/log/nginx/error.log warn;"
    ""
    "events {"
    "  worker_connections 8192;"
    "  multi_accept on;"
    "}"
    ""
    "http {")))

(define (nginx-common-http-lines)
  (list
   "  include /etc/nginx/mime.types;"
   "  default_type application/octet-stream;"
   "  charset utf-8;"
   (format #f "  log_format heks_vps ~a;" access-log-format)
   "  access_log /var/log/nginx/access.log heks_vps;"
   "  error_log /var/log/nginx/error.log warn;"
   "  sendfile on;"
   "  tcp_nopush on;"
   "  tcp_nodelay on;"
   "  keepalive_timeout 65s;"
   "  server_tokens off;"
   "  client_max_body_size 20M;"
   "  client_body_temp_path /var/lib/nginx/client_body;"
   "  proxy_temp_path /var/lib/nginx/proxy;"
   "  fastcgi_temp_path /var/lib/nginx/fastcgi;"
   "  uwsgi_temp_path /var/lib/nginx/uwsgi;"
   "  scgi_temp_path /var/lib/nginx/scgi;"))

(define* (nginx-conf-text #:key (minimal-conf (set:minimal-nginx?)))
  "Return the complete /etc/nginx/nginx.conf text."
  (string-join
   (append
    (nginx-top-level-lines)
    (nginx-common-http-lines)
    (list
     "  keepalive_requests 2000;"
     "  reset_timedout_connection on;"
     "  client_body_timeout 30s;"
     "  client_header_timeout 30s;"
     "  send_timeout 30s;"
     "  client_body_buffer_size 256k;"
     "  types_hash_max_size 2048;"
     "  server_names_hash_bucket_size 64;"
     "  server_names_hash_max_size 512;"
     "  open_file_cache max=20000 inactive=30s;"
     "  open_file_cache_valid 60s;"
     "  open_file_cache_min_uses 2;"
     "  open_file_cache_errors on;"
     "  proxy_http_version 1.1;"
     "  proxy_connect_timeout 10s;"
     "  proxy_send_timeout 60s;"
     "  proxy_read_timeout 60s;"
     "  proxy_buffer_size 16k;"
     "  proxy_buffers 16 16k;"
     "  proxy_busy_buffers_size 64k;"
     "  proxy_headers_hash_max_size 1024;"
     "  proxy_headers_hash_bucket_size 128;"
     "  proxy_hide_header X-Powered-By;"
     "  proxy_hide_header X-AspNet-Version;"
     "  map $http_upgrade $connection_upgrade {"
     "    default upgrade;"
     "    ''      '';"
     "  }"
     "  limit_conn_zone $binary_remote_addr zone=conn_per_ip:20m;"
     "  limit_req_zone $binary_remote_addr zone=proxy_rate_limited:32m rate=50r/s;"
     "  limit_req_zone $binary_remote_addr zone=static_rate_limited:32m rate=100r/s;"
     "  limit_req_zone $binary_remote_addr zone=admin_rate_limited:16m rate=10r/s;"
     "  limit_req_log_level warn;"
     "  limit_conn_log_level warn;")
    (map (lambda (line) (format #f "  ~a" line)) gzip-settings)
    (map (lambda (upstream) (format #f "  ~a" upstream)) (nginx-upstreams))
    (map (lambda (block)
           (string-join (map (lambda (line) (format #f "  ~a" line))
                             (string-split block #\newline))
                        "\n"))
         (nginx-server-blocks #:minimal-conf minimal-conf))
    (list "}"))
   "\n"))

(define nginx-full-config-path "/etc/heks-vps/nginx-full.conf")
(define nginx-bootstrap-config-path "/etc/heks-vps/nginx-bootstrap.conf")

(define (nginx-bootstrap-conf-text)
  "Return an HTTP-only nginx config used until every certificate exists."
  (string-join
   (append
    (nginx-top-level-lines #:bootstrap? #t)
    (nginx-common-http-lines)
    (list
     ""
     "  server {"
     "    listen 80 default_server;"
     "    listen [::]:80 default_server;"
     "    server_name _;"
     (format #f "    root ~a;" (set:web-root))
     "    location ^~ /.well-known/acme-challenge/ {"
     "      default_type \"text/plain\";"
     "      try_files $uri =404;"
     "    }"
     "    location / {"
     "      default_type \"text/plain\";"
     "      add_header Retry-After 60 always;"
     "      return 503 \"HTTPS certificate setup is pending. Run heks-vps certbot request as root.\";"
     "    }"
     "  }"
     "}"))
   "\n"))

(define* (nginx-entries #:key (minimal-conf (set:minimal-nginx?)))
  "Return the plan entries for nginx and the directories it serves from."
  (let ((full (nginx-conf-text #:minimal-conf minimal-conf))
        (bootstrap (nginx-bootstrap-conf-text)))
    (append
     ;; The directories nginx serves from are the admin account's, because a
     ;; project's deploy writes the site it built into them: jointhefreeworld's
     ;; `maak deploy' ends in `cp -r public/* /srv/http/jointhefreeworld.org/'
     ;; and ran as that account.  This entry is what *keeps* them so: a
     ;; directory entry is chowned when it is staged, and `apply' stages the
     ;; whole plan again after `xbps-install' - `create-accounts' had given
     ;; /srv/http to the admin account a minute earlier and the re-stage put
     ;; root back on it, so the next deploy would have found it root's again.
     (map (lambda (dir)
            (directory-entry dir #:mode #o755
                             #:owner (set:admin-user) #:group "users"))
          (cons (set:web-root) (nginx-static-roots)))
     (list (file-entry "/etc/nginx/nginx.conf"
                       full
                       #:mode #o644)
           (file-entry nginx-full-config-path
                       full
                       #:mode #o644)
           (file-entry nginx-bootstrap-config-path
                       bootstrap
                       #:mode #o644)
           (file-entry "/etc/logrotate.d/heks-vps-nginx"
                     (string-append
                      "/var/log/nginx/*.log {\n"
                      "  size 20M\n"
                      "  rotate 7\n"
                      "  compress\n"
                      "  delaycompress\n"
                      "  missingok\n"
                      "  notifempty\n"
                      "  sharedscripts\n"
                      "  postrotate\n"
                      "    [ -f /run/nginx/nginx.pid ] && kill -USR1 $(cat /run/nginx/nginx.pid)\n"
                      "  endscript\n"
                      "}\n")
                     #:mode #o644)
         (directory-entry "/var/lib/nginx" #:mode #o755)
         (directory-entry "/var/lib/nginx/client_body" #:mode #o755
                          #:owner "nginx" #:group "nginx")
         (directory-entry "/var/lib/nginx/proxy" #:mode #o755
                          #:owner "nginx" #:group "nginx")
         (directory-entry "/var/lib/nginx/fastcgi" #:mode #o755
                          #:owner "nginx" #:group "nginx")
         (directory-entry "/var/lib/nginx/uwsgi" #:mode #o755
                          #:owner "nginx" #:group "nginx")
         (directory-entry "/var/lib/nginx/scgi" #:mode #o755
                          #:owner "nginx" #:group "nginx")
         (directory-entry "/var/log/nginx" #:mode #o755)))))

;;; nginx.scm ends here
