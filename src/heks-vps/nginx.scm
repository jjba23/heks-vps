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
;; The configuration is a tree of `(heks-vps config)' nodes - a server is a
;; `block' of `directive's - and `nginx-text' prints it.  Nothing here writes
;; a semicolon, a brace or a line of spaces: a setting is a directive, a
;; group of settings is a block, and the indentation follows the nesting.
;;
;; The renderer is pure: `nginx-conf-text` returns `/etc/nginx/nginx.conf`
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
  #:use-module (heks-vps config)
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

;;; ====== The shared baseline ======

(define http-2-3-settings
  (nodes (directive "http2" "on")
         (directive "quic_retry" "on")
         (directive "quic_gso" "on")
         (directive "add_header" "Alt-Svc" "'h3=\":443\"; ma=86400'" "always")))

(define ssl-settings
  (nodes (directive "ssl_session_timeout" "1d")
         (directive "ssl_session_cache" "shared:SSL:10m")
         (directive "ssl_session_tickets" "on")
         (directive "ssl_protocols" "TLSv1.2 TLSv1.3")
         (directive "ssl_prefer_server_ciphers" "off")
         (directive "ssl_ecdh_curve" "X25519:prime256v1:secp384r1")
         (directive "ssl_early_data" "on")))

(define security-settings
  (nodes (directive "add_header" "Strict-Transport-Security"
                    "\"max-age=31536000; includeSubDomains\"" "always")
         (directive "add_header" "X-Content-Type-Options" "\"nosniff\"" "always")
         (directive "add_header" "X-Frame-Options" "\"DENY\"" "always")
         (directive "add_header" "X-XSS-Protection" "\"0\"" "always")
         (directive "add_header" "Referrer-Policy"
                    "\"strict-origin-when-cross-origin\"" "always")
         (directive "add_header" "Permissions-Policy"
                    "\"accelerometer=(), camera=(), geolocation=(), gyroscope=(), magnetometer=(), microphone=(), payment=(), usb=()\""
                    "always")
         (directive "add_header" "Content-Security-Policy"
                    "\"frame-ancestors 'none';\"" "always")))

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
  (nodes (directive "gzip" "on")
         (directive "gzip_static" "on")
         (directive "gzip_vary" "on")
         (directive "gzip_comp_level" "5")
         (directive "gzip_min_length" "512")
         (directive "gzip_proxied" "no-cache no-store private expired auth")
         (directive "gzip_types"
                    "text/plain text/css text/xml text/javascript application/javascript application/json application/xml application/manifest+json application/wasm image/svg+xml")))

(define no-store-settings
  (nodes (directive "open_file_cache" "off")
         (directive "add_header" "Cache-Control"
                    "\"no-store, no-cache, must-revalidate, max-age=0\"" "always")
         (directive "add_header" "Pragma" "\"no-cache\"" "always")
         (directive "add_header" "Expires" "\"0\"" "always")))

(define proxy-http-version
  (directive "proxy_http_version" "1.1"))

(define reverse-proxy-headers
  (nodes proxy-http-version
         (directive "proxy_set_header" "Host" "$host")
         (directive "proxy_set_header" "X-Real-IP" "$remote_addr")
         (directive "proxy_set_header" "X-Forwarded-For" "$remote_addr")
         (directive "proxy_set_header" "X-Forwarded-Proto" "$scheme")
         (directive "proxy_set_header" "X-Forwarded-Host" "$host")
         (directive "proxy_set_header" "X-Forwarded-Port" "$server_port")
         (directive "proxy_set_header" "Upgrade" "$http_upgrade")
         (directive "proxy_set_header" "Connection" "$connection_upgrade")
         (directive "proxy_set_header" "Early-Data" "$ssl_early_data")))

(define dotfile-location
  (block "location ~ /\\.(?!well-known)"
         (directive "deny" "all")))

(define static-assets-pattern
  "~* \\.(css|m?js|cjs|json|wasm|map|webmanifest|xml|txt|svg|jpe?g|png|gif|ico|cur|webp|avif|heic|heif|woff2?|ttf|otf|eot|mp4|webm|ogv|mp3|ogg|wav|flac|m4a|aac|pdf|zip|gz)$")

;;; ====== The pieces a server block is made of ======

(define (location path . children)
  "Return the location block for PATH with CHILDREN as its body."
  (apply block (string-append "location " path) children))

(define (listen-directives listen)
  "Return one `listen' directive per spec in LISTEN."
  (map (lambda (listen-spec) (directive "listen" listen-spec)) listen))

(define (server-name-directive domain)
  (directive "server_name" domain))

(define (certificate-directives cert-dir cert-name)
  (nodes (directive "ssl_certificate"
                    (format #f "~a/~a/fullchain.pem" cert-dir cert-name))
         (directive "ssl_certificate_key"
                    (format #f "~a/~a/privkey.pem" cert-dir cert-name))))

(define (rate-limit-directives zone burst)
  "Return the request-limit pair for ZONE allowing BURST requests through."
  (nodes (directive "limit_req" (format #f "zone=~a" zone)
                    (format #f "burst=~a" burst) "nodelay")
         (directive "limit_req_status" "429")))

(define (connection-limit-directives limit)
  (nodes (directive "limit_conn" "conn_per_ip" limit)
         (directive "limit_conn_status" "429")))

(define* (static-assets-cache-location #:key (proxy-pass #f) (cors? #f))
  "Return the location block that serves static files with a long cache.

PROXY-PASS, when given, is the directive that hands the request upstream - a
proxied site caches its assets the same way a static one does."
  (location
   static-assets-pattern
   (nodes (directive "access_log" "off")
          (directive "log_not_found" "off")
          (directive "limit_req" "zone=static_rate_limited" "burst=200" "nodelay")
          (directive "limit_req_status" "429")
          (directive "add_header" "Cache-Control"
                     "\"public, max-age=172800, must-revalidate\"" "always")
          (if cors? (directive "add_header" "Access-Control-Allow-Origin" "*" "always") #f)
          security-settings
          (directive "add_header" "Alt-Svc" "'h3=\":443\"; ma=86400'" "always")
          proxy-pass)))

(define* (www-redirect-conf domain #:key (cert-dir (set:certbot-certificate-directory)))
  "Return the server block that redirects www.DOMAIN to DOMAIN."
  (block "server"
         (listen-directives '("443 ssl" "443 quic"))
         http-2-3-settings
         (directive "server_name" (format #f "www.~a" domain))
         (certificate-directives cert-dir domain)
         (directive "return" "301" (format #f "https://~a$request_uri" domain))
         ssl-settings
         security-settings))

(define (with-www-for domain)
  "Return #t when DOMAIN has a `www.` alias in `nginx-sites`."
  (pair? (cdr (set:domains-for domain))))

(define (site-certificate-name domain)
  domain)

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
                                (root-location (nodes (directive "try_files" "$uri"
                                                                 "$uri/" "=404")))
                                (raw-content '()))
  "Return the server block - and, with WITH-WWW?, the redirect beside it - of a
site served from disk."
  (let* ((served-root (if name-in-root-path?
                          (format #f "~a/~a" root domain)
                          root))
         (cert-name (site-certificate-name domain))
         (cache-assets? (and with-static-asset-cache?
                             (not with-no-store?)
                             with-gzip?)))
    (nodes
     (block "server"
            (listen-directives listen)
            http-2-3-settings
            (server-name-directive domain)
            (certificate-directives cert-dir cert-name)
            (directive "root" served-root)
            (directive "client_max_body_size" "1m")
            (connection-limit-directives "50")
            (if with-rate-limit?
                (rate-limit-directives "static_rate_limited" "200")
                #f)
            (if with-gzip? #f (directive "gzip" "off"))
            (if with-listdir? (directive "autoindex" "on") #f)
            ssl-settings
            security-settings
            (if with-no-store? no-store-settings #f)
            raw-content
            dotfile-location
            (if cache-assets?
                (static-assets-cache-location #:cors? with-cors?)
                #f)
            locations
            (location "/" root-location))
     (if with-www?
         (www-redirect-conf domain #:cert-dir cert-dir)
         #f))))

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
  "Return the server block - and, with WITH-WWW?, the redirect beside it - of a
site whose requests go to UPSTREAM-NAME."
  (let* ((cert-name (site-certificate-name domain))
         (limit-conn (connection-limit-directives
                      (if with-admin-lockdown? "10" "50")))
         (rate-limit (cond (with-admin-lockdown?
                            (rate-limit-directives "admin_rate_limited" "60"))
                           (with-rate-limit?
                            (rate-limit-directives "proxy_rate_limited" "200"))
                           (else #f)))
         (body-size (if with-admin-lockdown?
                        (directive "client_max_body_size" "2m")
                        (directive "client_max_body_size" "20M")))
         (proxy-pass (directive "proxy_pass"
                                (format #f "http://~a" upstream-name))))
    (nodes
     (block "server"
            (listen-directives listen)
            http-2-3-settings
            (server-name-directive domain)
            (certificate-directives cert-dir cert-name)
            (directive "root" root)
            body-size
            limit-conn
            (if with-gzip? #f (directive "gzip" "off"))
            rate-limit
            ssl-settings
            security-settings
            reverse-proxy-headers
            raw-content
            dotfile-location
            (if with-static-asset-cache?
                (static-assets-cache-location #:proxy-pass proxy-pass
                                              #:cors? with-cors?)
                #f)
            locations
            (location "/"
                      (nodes proxy-pass
                             (directive "proxy_connect_timeout" "10s")
                             (directive "proxy_send_timeout" "60s")
                             (directive "proxy_read_timeout" "60s")
                             (directive "proxy_buffering" "on"))))
     (if with-www?
         (www-redirect-conf domain #:cert-dir cert-dir)
         #f))))

(define* (radio-stream-locations #:key (upstream "radio-icecast"))
  "Return the location block that hands the radio streams to Icecast.

Streaming is the one place a proxy is told to get out of the way: no
buffering on either side, an hour of read and send timeout, and a length
whose absence is the answer to a `Content-Length' the client does not get."
  (list
   (location
    "^~ /radio/"
    (nodes (directive "proxy_pass" (format #f "http://~a/" upstream))
           proxy-http-version
           (directive "proxy_set_header" "Host" "$host")
           (directive "proxy_set_header" "X-Real-IP" "$remote_addr")
           (directive "proxy_set_header" "X-Forwarded-For" "$remote_addr")
           (directive "proxy_set_header" "X-Forwarded-Proto" "$scheme")
           (directive "proxy_set_header" "Connection" "\"\"")
           (directive "proxy_buffering" "off")
           (directive "proxy_request_buffering" "off")
           (directive "proxy_connect_timeout" "10s")
           (directive "proxy_send_timeout" "3600s")
           (directive "proxy_read_timeout" "3600s")
           (directive "proxy_ignore_client_abort" "on")
           (directive "gzip" "off")
           (directive "add_header" "Cache-Control" "\"no-store\"" "always")
           (directive "add_header" "Access-Control-Allow-Origin" "\"*\"" "always")
           (directive "add_header" "Access-Control-Allow-Methods"
                      "\"GET, HEAD, OPTIONS\"" "always")
           (directive "add_header" "Access-Control-Expose-Headers"
                      "\"Content-Type, Content-Length, Accept-Ranges\"" "always")
           security-settings
           (directive "add_header" "Alt-Svc" "'h3=\":443\"; ma=86400'" "always")))))

(define (admin-basic-auth)
  "Return the basic-auth directives the admin vhosts carry.

The file is `basic-auth-file' - /srv/.htpasswd unless the operator moved it -
and it is the operator's: `heks-vps htpasswd add USER' writes it and the plan
never does, or a render would overwrite the passwords."
  (nodes (directive "auth_basic" "\"Restricted\"")
         (directive "auth_basic_user_file" (set:basic-auth-file))))

;;; ====== Upstreams and the vhosts that use them ======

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
  "Return the upstream blocks, one per server this host proxies to.

Every upstream but Icecast keeps connections open: Icecast answers a stream
request itself, so a pooled connection would only hold a slot."
  (map (lambda (entry)
         (block (string-append "upstream " (car entry))
                (directive "server" (car (cdr entry)))
                (if (string=? (car entry) "radio-icecast")
                    #f
                    (nodes (directive "keepalive" "64")
                           (directive "keepalive_timeout" "60s")))))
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
  "Return the plain-HTTP server block that answers certificate challenges and
sends everything else to https."
  (let ((domains (nginx-domains minimal-conf)))
    (block "server"
           (listen-directives '("80" "[::]:80"))
           (directive "server_name"
                      (string-join
                       (append-map (lambda (domain) (set:domains-for domain))
                                   domains)
                       " "))
           (directive "root" (set:web-root))
           (connection-limit-directives "20")
           (rate-limit-directives "static_rate_limited" "50")
           (location "^~ /.well-known" (directive "root" (set:web-root)))
           (location "/" (directive "return" "301"
                                    "https://$host$request_uri")))))

(define (metrics-nginx-conf)
  "Return the loopback-only server block on port 81 that publishes nginx's own
status to the exporter."
  (block "server"
         (directive "listen" "81" "default_server")
         (directive "listen" "[::]:81" "default_server")
         (directive "root" (format #f "~a/~a" (set:web-root)
                                   (set:primary-domain)))
         (location "/" (directive "try_files" "$uri" "$uri/" "=404"))
         (location "/nginx_status"
                   (directive "stub_status")
                   (directive "allow" "127.0.0.1")
                   (directive "deny" "all"))))

(define (static-site-block domain)
  (let* ((primary (set:primary-domain))
         (is-visus (string=? domain (format #f "visus-aeternus.~a" primary)))
         (is-wip (string=? domain (format #f "wip-site.~a" primary)))
         (is-main (string=? domain primary))
         (root (cond (is-visus "/srv/torikomi")
                     (else (set:web-root))))
         (name-in-root? (not is-visus))
         (extra (nodes
                 (if is-main
                     (nodes (location "/articles/"
                                      (directive "rewrite"
                                                 "^/articles/(.*)$"
                                                 "/blog/articles/$1"
                                                 "last"))
                            (radio-stream-locations))
                     #f))))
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
  "Return the server blocks, app vhosts included unless MINIMAL-CONF."
  (let ((base (nodes (certbot-nginx-conf #:minimal-conf minimal-conf)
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
    (append base (filter identity (flatten app)))))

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

;;; ====== The file the whole configuration is ======

(define* (nginx-top-level-nodes #:key (bootstrap? #f))
  "Return the directives that come before the `http' block."
  (nodes
   (comment "Generated by heks-vps; do not edit by hand.")
   (if bootstrap?
       (comment "HTTP-only bootstrap while Let's Encrypt certificates are pending.")
       #f)
   (directive "worker_processes" "auto")
   (directive "worker_rlimit_nofile" "16384")
   (directive "pcre_jit" "on")
   (directive "pid" "/run/nginx/nginx.pid")
   (directive "error_log" "/var/log/nginx/error.log" "warn")
   (blank)
   (block "events"
          (directive "worker_connections" "8192")
          (directive "multi_accept" "on"))
   (blank)))

(define (nginx-common-http-nodes)
  "Return the directives every `http' block of this host starts with."
  (nodes
   (directive "include" "/etc/nginx/mime.types")
   (directive "default_type" "application/octet-stream")
   (directive "charset" "utf-8")
   (directive "log_format" "heks_vps" access-log-format)
   (directive "access_log" "/var/log/nginx/access.log" "heks_vps")
   (directive "error_log" "/var/log/nginx/error.log" "warn")
   (directive "sendfile" "on")
   (directive "tcp_nopush" "on")
   (directive "tcp_nodelay" "on")
   (directive "keepalive_timeout" "65s")
   (directive "server_tokens" "off")
   (directive "client_max_body_size" "20M")
   (directive "client_body_temp_path" "/var/lib/nginx/client_body")
   (directive "proxy_temp_path" "/var/lib/nginx/proxy")
   (directive "fastcgi_temp_path" "/var/lib/nginx/fastcgi")
   (directive "uwsgi_temp_path" "/var/lib/nginx/uwsgi")
   (directive "scgi_temp_path" "/var/lib/nginx/scgi")))

(define (nginx-http-tuning-nodes)
  "Return the caches, timeouts and rate-limit zones the `http' block sets."
  (nodes
   (directive "keepalive_requests" "2000")
   (directive "reset_timedout_connection" "on")
   (directive "client_body_timeout" "30s")
   (directive "client_header_timeout" "30s")
   (directive "send_timeout" "30s")
   (directive "client_body_buffer_size" "256k")
   (directive "types_hash_max_size" "2048")
   (directive "server_names_hash_bucket_size" "64")
   (directive "server_names_hash_max_size" "512")
   (directive "open_file_cache" "max=20000" "inactive=30s")
   (directive "open_file_cache_valid" "60s")
   (directive "open_file_cache_min_uses" "2")
   (directive "open_file_cache_errors" "on")
   proxy-http-version
   (directive "proxy_connect_timeout" "10s")
   (directive "proxy_send_timeout" "60s")
   (directive "proxy_read_timeout" "60s")
   (directive "proxy_buffer_size" "16k")
   (directive "proxy_buffers" "16" "16k")
   (directive "proxy_busy_buffers_size" "64k")
   (directive "proxy_headers_hash_max_size" "1024")
   (directive "proxy_headers_hash_bucket_size" "128")
   (directive "proxy_hide_header" "X-Powered-By")
   (directive "proxy_hide_header" "X-AspNet-Version")
   (block "map $http_upgrade $connection_upgrade"
          (directive "default" "upgrade")
          (directive "''" "''"))
   (directive "limit_conn_zone" "$binary_remote_addr" "zone=conn_per_ip:20m")
   (directive "limit_req_zone" "$binary_remote_addr"
              "zone=proxy_rate_limited:32m" "rate=50r/s")
   (directive "limit_req_zone" "$binary_remote_addr"
              "zone=static_rate_limited:32m" "rate=100r/s")
   (directive "limit_req_zone" "$binary_remote_addr"
              "zone=admin_rate_limited:16m" "rate=10r/s")
   (directive "limit_req_log_level" "warn")
   (directive "limit_conn_log_level" "warn")))

(define* (nginx-conf-text #:key (minimal-conf (set:minimal-nginx?)))
  "Return the complete /etc/nginx/nginx.conf text."
  (nginx-text
   (nginx-top-level-nodes)
   (block "http"
          (nginx-common-http-nodes)
          (nginx-http-tuning-nodes)
          gzip-settings
          (nginx-upstreams)
          (nginx-server-blocks #:minimal-conf minimal-conf))))

(define nginx-full-config-path "/etc/heks-vps/nginx-full.conf")
(define nginx-bootstrap-config-path "/etc/heks-vps/nginx-bootstrap.conf")

(define (nginx-bootstrap-conf-text)
  "Return an HTTP-only nginx config used until every certificate exists."
  (nginx-text
   (nginx-top-level-nodes #:bootstrap? #t)
   (block "http"
          (nginx-common-http-nodes)
          (blank)
          (block "server"
                 (listen-directives '("80 default_server" "[::]:80 default_server"))
                 (directive "server_name" "_")
                 (directive "root" (set:web-root))
                 (location "^~ /.well-known/acme-challenge/"
                           (directive "default_type" "\"text/plain\"")
                           (directive "try_files" "$uri" "=404"))
                 (location "/"
                           (directive "default_type" "\"text/plain\"")
                           (directive "add_header" "Retry-After" "60" "always")
                           (directive "return" "503"
                                      "\"HTTPS certificate setup is pending. Run heks-vps certbot request as root.\""))))))

(define (nginx-logrotate-text)
  "Return the logrotate file nginx's access and error logs are rotated by."
  (block-text
   (block "/var/log/nginx/*.log"
          (directive "size" "20M")
          (directive "rotate" "7")
          (directive "compress")
          (directive "delaycompress")
          (directive "missingok")
          (directive "notifempty")
          (directive "sharedscripts")
          (directive "postrotate")
          (directive "[ -f /run/nginx/nginx.pid ] && kill -USR1 $(cat /run/nginx/nginx.pid)")
          (directive "endscript"))))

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
                       (nginx-logrotate-text)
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
