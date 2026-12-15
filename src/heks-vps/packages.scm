;; heks-vps - a minimal Void Linux web server configuration in Guile Scheme
;;
;; SPDX-License-Identifier: MIT
;; Copyright © Josep Bigorra <jjbigorra@gmail.com>

;;; Commentary:
;;
;; The Void Linux package list and the pinned upstream monitoring
;; binaries.  Void's repository carries most of the server; Prometheus,
;; Loki, Grafana, Alloy and Tempo are installed from upstream release
;; artifacts, pinned by version,
;; because those packages are either absent or lag behind on Void.

;;; Code:

(define-module (heks-vps packages)
  #:use-module (ice-9 format)
  #:use-module (srfi srfi-1)
  #:use-module (srfi srfi-13)
  #:export (system-packages
            monitoring-binaries
            monitoring-package-specs
            install-packages-argv
            xbps-package-name?))

;; Base system and server packages.  Every name is used by a service or
;; job in this tree.
(define base-packages
  '("bash"
    "ca-certificates"
    "certbot"
    "cifs-utils"
    "coreutils"
    "cronie"
    "curl"
    "dbus"
    "dhcpcd"
    "elogind"
    "emacs-nox"
    "findutils"
    "fuse-overlayfs"
    "git"
    "glibc-locales"
    "gnupg"
    "grep"
    "gzip"
    "htop"
    "icecast"
    "iproute2"
    "iptables"
    "jq"
    "logrotate"
    "make"
    "mpc"
    "mpd"
    "ncurses"
    "nginx"
    "node_exporter"
    "openntpd"
    "openssh"
    "openssl"
    "pastebinit"
    "patch"
    "podman"
    "postgresql"
    "postgresql-client"
    "procps-ng"
    "python3"
    "ripgrep"
    "rsync"
    "run-parts"
    "runit-iptables"
    "screen"
    "shadow"
    "slirp4netns"
    "sqlite"
    "sudo"
    "socklog-void"
    "tar"
    "tmux"
    "tzdata"
    "unzip"
    "vim"
    "wget"
    "xz"
    "zip"
    "zstd"))

(define extra-packages
  '("guile"
    "just"
    "passt"
    "podman-compose"))

(define (xbps-package-name? name)
  (and (string? name)
       (> (string-length name) 0)
       (not (string-prefix? "-" name))
       (string-every (lambda (c)
                       (or (char-alphabetic? c)
                           (char-numeric? c)
                           (memv c '(#\. #\- #\_ #\+))))
                     name)))

(define (system-packages)
  "Return the sorted, duplicate-free Void package list."
  (sort (delete-duplicates (append base-packages extra-packages)
                           string=?)
        string<?))

(define (install-packages-argv)
  "Return the argv that installs the system package list with xbps."
  (append (list "xbps-install" "-S" "--yes")
          (system-packages)))

;; Each monitoring entry is an alist:
;;   name      binary name
;;   version   pinned upstream release
;;   url       release archive
;;   archive   tar.gz or zip
;;   install   (source-inside-archive . destination-on-host) pairs
(define monitoring-binaries
  `((prometheus
     (version . "3.15.0")
     (url . "https://github.com/prometheus/prometheus/releases/download/v3.15.0/prometheus-3.15.0.linux-amd64.tar.gz")
     (archive . "tar.gz")
     (prefix . "prometheus-3.15.0.linux-amd64")
     (binaries . ("prometheus" "promtool")))
    (loki
     (version . "3.7.8")
     (url . "https://github.com/grafana/loki/releases/download/v3.7.8/loki-linux-amd64.zip")
     (archive . "zip")
     (binary . "loki-linux-amd64")
     (install-as . "loki"))
    (grafana
     (version . "13.2.4")
     (url . "https://dl.grafana.com/oss/release/grafana-13.2.4.linux-amd64.tar.gz")
     (archive . "tar.gz")
     (prefix . "grafana-13.2.4")
     (binaries . ("grafana"))
     (assets . (("conf" "conf") ("public" "public")
                ("plugins-bundled" "plugins-bundled")
                ("VERSION" "VERSION"))))
    (alloy
     (version . "1.21.0")
     (url . "https://github.com/grafana/alloy/releases/download/v1.21.0/alloy-linux-amd64.zip")
     (archive . "zip")
     (binary . "alloy-linux-amd64")
     (install-as . "alloy"))
    (tempo
     (version . "3.1.0")
     (url . "https://github.com/grafana/tempo/releases/download/v3.1.0/tempo_3.1.0_linux_amd64.tar.gz")
     (archive . "tar.gz")
     (prefix . "")
     (binaries . ("tempo" "tempo-cli")))))

(define (monitoring-package-specs)
  "Return monitoring-binaries, as a public accessor."
  monitoring-binaries)

;;; packages.scm ends here
