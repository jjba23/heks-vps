;; heks-vps - a minimal Void Linux web server configuration in Guile Scheme
;;
;; SPDX-License-Identifier: MIT
;; Copyright © Josep Bigorra <jjbigorra@gmail.com>

;;; Commentary:
;;
;; The Void Linux package list, the pinned upstream monitoring binaries and
;; the collection's own tools.
;;
;; Void's repository carries most of the server; Prometheus, Loki, Grafana,
;; Alloy and Tempo are installed from upstream release artifacts, pinned by
;; version, because those packages are either absent or lag behind on Void.
;; Maak, sift, mutastructura and bewaking are absent from it altogether: they
;; are this collection's own programs, and `packaging/void/<name>/template` is
;; where the release of each one is named - the xbps-src recipe for a Void
;; host that builds it, and the version and checksum `heks-vps apply' reads to
;; fetch the same archive.
;;
;; The lists are short on purpose.  xbps has no recommends and no metapackage,
;; so what is written here is the whole of what the machine receives from its
;; distribution: a name left out is a program that is not installed.

;;; Code:

(define-module (heks-vps packages)
  #:use-module (ice-9 format)
  #:use-module (ice-9 textual-ports)
  #:use-module (srfi srfi-1)
  #:use-module (srfi srfi-13)
  #:use-module ((heks-vps settings) #:prefix set:)
  #:use-module (heks-vps prelude)
  #:export (system-packages
            proprietary-package-list
            core-utility-packages
            dev-utility-packages
            live-packages
            monitoring-binaries
            monitoring-package-specs
            install-packages-argv
            xbps-package-name?
            collection-tool-names
            collection-tool-specs
            collection-tool-archive-entries))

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
    "emacs"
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

;; The console a person is left with when a service does not come up.
;;
;; These are the command line tools heks-linux's own `heks-linux-cli-xbps'
;; names, minus the ones `base-packages' already carries: a shell is only as
;; good as what it can reach for.  `less' is the pager `journalctl'-style
;; output and `man' pages need, `fd' and `fzf' are how a checkout is searched,
;; `gh' is how an issue is read, `yq' is YAML's half of what jq does for JSON,
;; `7zip' and `unzip' are the archives nothing else opens, and `mg' is Emacs in
;; a terminal for a console that has no session to open a frame on.
;;
;; `bubblewrap' and `nftables' are here because a machine that sandboxes a
;; build or filters its packets needs the tool to exist, `direnv' because the
;; repositories' own `.envrc' files are what pin their toolchains, and `fyi'
;; because the jobs this tree ships notify through it.
(define core-utility-packages
  '("7zip"
    "bat"
    "btop"
    "bubblewrap"
    "cmatrix"
    "direnv"
    "ed"
    "fastfetch"
    "fd"
    "fyi"
    "fzf"
    "gifsicle"
    "github-cli"
    "less"
    "mg"
    "nftables"
    "onefetch"
    "yq"))

;; The utilities that are a development machine's without being a toolchain:
;; the interpreter every job in this tree runs under, the task runner, the two
;; rootless-Podman companions, and `gh'.  Small, and a host wants them whether
;; or not it compiles anything.
;;
;; `guile' is not optional here: every generated run script, cron job and hook
;; is Guile Scheme, so it is named in this list of development tools because it
;; is also the first thing a development machine wants.
(define dev-utility-packages
  '("github-cli"
    "guile"
    "just"
    "passt"
    "podman-compose"))

;; The toolchain itself: what the application checkouts compile with, and what
;; a VPS pays for in disk whether or not a build ever runs.  `gcc', `cargo' and
;; `rust' are what the Byggsteg checkouts build with, `llvm' carries clang and
;; clangd on Void (they have no template of their own), `ninja' is the backend
;; CMake drives, `pkg-config' is what every configure step asks, and `pandoc'
;; and `gradle' are what documentation and the Java projects are built with -
;; the last one brings a JDK with it.
;;
;; It is about 1.5 GiB unpacked, which is the largest single thing on the
;; server that nothing needs at run time.  `enable-dev-toolchain?' is the
;; switch: a host that only runs the built applications sets it to #f, and the
;; list above - guile and the utilities - stays.
(define dev-toolchain-packages
  '("cargo"
    "gcc"
    "gradle"
    "llvm"
    "ninja"
    "pandoc"
    "pkg-config"
    "rust"))

(define (dev-toolchain-list)
  "Return the toolchain packages, or nothing when the host runs without them."
  (if (set:enable-dev-toolchain?) dev-toolchain-packages '()))

;; Plain `xbps-install' names for the packages that are neither a server
;; dependency nor a tool a person reaches for.
(define extra-packages '())

(define (nix-package-list)
  "Return `nix' when this host carries the Nix store, or nothing.
Void packages nix with its own runit service and the nixbld accounts; a host
that set `enable-nix?' to #f is a host that asked for XBPS alone."
  (if (set:enable-nix?) '("nix") '()))

(define (proprietary-package-list)
  "Return the nonfree packages this host installs, with their repository.

`proprietary-packages' is the list of packages from Void's nonfree repository
(`nvidia', `broadcom-wl-dkms', `linux-firmware-nvidia', ...); a list that is
not empty also names `void-repo-nonfree', the package that adds that
repository to the machine's xbps.d - so the packages it carries stay
updatable, and an offline medium knows to resolve their closure with the
nonfree repository beside the main one.  An empty list is the XBPS main
repository alone."
  (let ((packages (set:proprietary-packages)))
    (if (null? packages)
        '()
        (append '("void-repo-nonfree") packages))))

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
  (sort (delete-duplicates
         (append base-packages
                 core-utility-packages
                 dev-utility-packages
                 (dev-toolchain-list)
                 extra-packages
                 (nix-package-list)
                 (proprietary-package-list))
         string=?)
        string<?))

(define (install-packages-argv)
  "Return the argv that installs the system package list with xbps.

When HEKS_VPS_XBPS_REPOSITORY names a local repository directory - the offline
medium's, which the provisioner copied into the target's cache - the install
reads that repository only: `-R DIR' puts it first and `-i' ignores the
repository files in xbps.d, so no remote mirror is contacted and a machine
without a network is installed from the medium.  The target's own xbps.d still
names the configured remote repository, which is what its later upgrades use.
Without the variable the argv is the same as it has always been."
  (let ((local (getenv "HEKS_VPS_XBPS_REPOSITORY")))
    (append (list "xbps-install" "-S" "--yes")
            (if (and (string? local) (positive? (string-length local)))
                (list "-i" "-R" local)
                '())
            (system-packages))))

(define (live-packages)
  "Return the Void packages the live medium carries.

The medium exists to partition a disk and run the provisioning service, and
that service is Guile, so guile is the one package it cannot start without.
The console tools travel with it: a medium that boots to a prompt with a
driver problem is a medium whose rescue is `fd', `less', `jq' and the rest of
the list above.  The development toolchain does not - it is what the installed
system gets from `heks-vps apply', and a medium carrying gcc and rust would be
a gigabyte larger for programs nobody runs while provisioning.

`nix' is the exception, and it is on the medium for the reason the stores are
carried at all: Void packages it with the runit service and the store
directories its own install script makes, so a host that boots the medium has
the Nix command without the network, and the machine it provisions gets the
store from the same package.  Guix is not a Void package - its binary archive
travels in the include tree instead, see `(heks-vps iso)'."
  (append '("guile")
          (if (set:enable-nix?) '("nix") '())
          core-utility-packages))

;;; ====== The collection's own tools ======

;; Maak, sift, mutastructura and bewaking are the author's programs, and Void's
;; repository carries none of them - the `sift' it does carry is a code search
;; tool, a different program with the same name.  `packaging/void/<name>' holds
;; the xbps-src recipe of each, and that template is the one place the release
;; is named: `version' and `checksum' are read from it here, so the archive
;; `heks-vps apply' downloads and the archive `xbps-src pkg' builds are the same
;; one, and bumping a tool is editing its template.
;;
;; These four are Guile Scheme, so installing one is copying its modules into
;; Guile's site directory and its launcher into the prefix the launcher resolves
;; its library from.  `collection-tool-layouts' says where each program keeps
;; those in its own tree, and what the launcher has to be told once it no longer
;; sits beside its sources.

(define (collection-tool-names)
  "Return the names of the collection's tools this tree packages.

A procedure rather than a list, like `system-packages' and `live-packages': a
caller asks what the checkout packages now, and a template removed from
`packaging/void' is a tool that stops being installed."
  '("bewaking" "maak" "mutastructura" "sift"))

(define (source-directory)
  (dirname (or (current-filename)
               (join-path (or (getenv "HEKS_VPS_SOURCE") ".")
                          "src" "heks-vps" "packages.scm"))))

(define (project-root)
  "Return the checkout this module was loaded from."
  (catch #t
    (lambda () (canonicalize-path (join-path (source-directory) ".." "..")))
    (lambda args (getcwd))))

(define (template-path name)
  "Return the Void template of NAME in this checkout."
  (join-path (project-root) "packaging" "void" name "template"))

(define (template-lines path)
  "Return the assignment lines of the Void template at PATH.

A template is a comment block, then one `name=value' per line, then shell
functions.  The assignments are what a reader outside xbps-src needs - the
package, its version, where the archive comes from and its digest - and the
`do_build' line is where they end."
  (catch #t
    (lambda ()
      (let ((text (read-file path)))
        (let loop ((lines (string-split (or text "") #\newline)) (found '()))
          (if (null? lines)
              (reverse found)
              (let ((line (trim (car lines))))
                (cond
                 ((or (string-prefix? "do_build" line)
                      (string-prefix? "do_install" line))
                  (reverse found))
                 ((or (string-null? line)
                      (string-prefix? "#" line))
                  (loop (cdr lines) found))
                 (else (loop (cdr lines) (cons line found)))))))))
    (lambda args '())))

(define (template-fields path)
  "Return the `name=value' assignments of the template at PATH as an alist."
  (filter-map
   (lambda (line)
     (let ((equals (string-index line #\=)))
       (and equals
            (cons (trim (substring line 0 equals))
                  (let ((value (trim (substring line (+ equals 1)))))
                    (if (and (string-prefix? "\"" value)
                             (string-suffix? "\"" value)
                             (> (string-length value) 1))
                        (substring value 1 (- (string-length value) 1))
                        value))))))
   (template-lines path)))

(define (expand-template-variables text fields)
  "Expand the ${NAME} references TEXT makes into FIELDS' values.

`distfiles' is written as `${homepage}/archive/...' so that the recipe says
once where the project lives; a caller that wants a URL to hand to curl wants
the line xbps-src would evaluate."
  (let loop ((words (list text)) (remaining fields))
    (if (null? remaining)
        (car words)
        (let* ((field (car remaining))
               (needle (string-append "${" (car field) "}")))
          (loop (map (lambda (word)
                       (string-replace-all word needle (cdr field)))
                     words)
                (cdr remaining))))))

(define (template-field fields name)
  (let ((entry (assoc name fields)))
    (and entry (cdr entry))))

(define (template-source name)
  "Return the release the Void template of NAME declares, as an alist.

The four fields are the template's own: `pkgname' names the package, `version'
is the release, and `distfiles' and `checksum' are where that release is
fetched from and what its digest is.  A template missing any of them is an
error rather than a tool that installs whatever the network answers with."
  (let* ((path (template-path name))
         (fields (template-fields path)))
    (if (or (null? fields)
            (not (template-field fields "version"))
            (not (template-field fields "checksum")))
        (error "packages: the Void template names no release" path)
        `((name . ,(or (template-field fields "pkgname") name))
          (version . ,(template-field fields "version"))
          (checksum . ,(string-downcase (template-field fields "checksum")))
          (url . ,(expand-template-variables
                   (template-field fields "distfiles") fields))))))

;; How each tool is laid out in its own archive, and what its launcher has to
;; say once it is installed.
;;
;;   launcher   archive path and destination below the prefix, for the command
;;   library    archive directory and destination below the prefix, for Guile
;;   extras     what the launcher reads at run time - help screens, the
;;              migrations a database starts from - each a file or a directory
;;   rewrites   (needle . replacement) applied to the launcher's text
;;
;; The rewrites are the installed path of a launcher that found its sources
;; beside itself in a checkout: sift loads `$here/../src' and bewaking
;; `$here/src', neither of which exists under a prefix; mutastructura reads
;; `share/resources' and would have maak's help screen there too, so its own
;; name is put in the path.  `@PREFIX@' in a replacement is where the installer
;; is putting the tool, so the same spec installs under /usr/local and under a
;; directory a test owns.  Maak's launcher resolves its prefix from its own
;; location already and needs no rewrite.
(define collection-tool-layouts
  '(("maak"
     (launcher "scripts/maak" "bin/maak")
     (library "src/maak" "share/guile/site/3.0/maak")
     (extras ("resources/help.txt" . "share/resources/help.txt"))
     (rewrites))
    ("sift"
     (launcher "bin/sift" "bin/sift")
     (library "src/sift" "share/guile/site/3.0/sift")
     (extras)
     (rewrites ("$here/../src" . "@PREFIX@/share/guile/site/3.0")))
    ("mutastructura"
     (launcher "scripts/mutastructura" "bin/mutastructura")
     (library "src/mutastructura" "share/guile/site/3.0/mutastructura")
     (extras ("resources/help.txt" . "share/mutastructura/resources/help.txt")
             ("resources/application-migrations"
              . "share/mutastructura/resources/application-migrations"))
     (rewrites ("share/resources" . "share/mutastructura/resources")))
    ("bewaking"
     (launcher "bin/bewaking" "bin/bewaking")
     (library "src/bewaking" "share/guile/site/3.0/bewaking")
     (extras)
     (rewrites ("$here/src" . "@PREFIX@/share/guile/site/3.0")))))

(define (collection-tool-spec name)
  "Return the install spec of the collection tool NAME."
  (let ((layout (assoc name collection-tool-layouts)))
    (if (not layout)
        (error "packages: no layout for a collection tool" name)
        (append (template-source name) (cdr layout)))))

(define (collection-tool-specs)
  "Return the install specs of every tool `packaging/void' names.

Sorted by name, so a host installing them installs the same order twice, and
read from the templates at call time: a template added there is a tool this
tree installs without a second list to update."
  (map collection-tool-spec (collection-tool-names)))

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

(define (collection-tool-archive-entries)
  "Return (NAME FILENAME URL SHA256) for each tool's pinned release archive.

An offline medium carries these four archives and the install job uses them
instead of downloading; the filename is the one the installer unpacks under
<cache>/tools/, and the digest is the template's own."
  (map (lambda (spec)
         (let ((field (lambda (key)
                        (let ((entry (assoc key spec)))
                          (and entry (cdr entry))))))
           (list (field 'name)
                 (string-append (field 'name) ".tar.gz")
                 (field 'url)
                 (field 'checksum))))
       (collection-tool-specs)))

;;; packages.scm ends here
