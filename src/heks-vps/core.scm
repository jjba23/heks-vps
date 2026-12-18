;; heks-vps - a minimal Void Linux web server configuration in Guile Scheme
;;
;; SPDX-License-Identifier: MIT
;; Copyright © Josep Bigorra <jjbigorra@gmail.com>

;;; Commentary:
;;
;; Shared low-level helpers for the runtime library and the renderers.
;; This module depends only on Guile's standard library so it can be
;; installed under /etc/heks-vps/lib/heks-vps/ next to `(heks-vps
;; runtime)' and `(heks-vps maintenance-runtime)'.  Host file text and
;; paths, application daemon data, service paths and maintenance defaults
;; live here so the renderers and the installed jobs cannot drift apart.

;;; Code:

(define-module (heks-vps core)
  #:use-module (ice-9 format)
  #:use-module (ice-9 ftw)
  #:use-module (ice-9 optargs)
  #:use-module (ice-9 rdelim)
  #:use-module (ice-9 textual-ports)
  #:use-module (srfi srfi-1)
  #:use-module (srfi srfi-13)
  #:export (trim
            current-epoch
            mounted-points
            wait-for-mount
            wait-for-resolver
            escape-label
            first-token-number
            string-replace-all
            read-file-safe
            read-lines-safe
            read-first-line
            write-file-atomic
            directory?
            mkdir-p
            rm-rf
            copy-file-mode
            copy-tree-recursive
            ownership-paths
            chown-recursive
            file-executable?
            find-in-path
            regular-file-entries
            tree-bytes
            normalize-locale-name
            hostname-file-text
            hosts-file-text
            localtime-target-path
            locale-file-text
            hostname-path
            hosts-path
            localtime-path
            locale-conf-path
            libc-locales-path
            postgresql-data-directory
            postgresql-conf-file
            network-sysctl-conf
            network-ipv4-rules
            network-ipv6-rules
            sshd-config-path
            sshd-dropin-dir
            guix-archive-directory
            guix-archive-cache-directory
            offline-cache-directory
            guix-archive-filename
            guix-archive-mirrors
            guix-archive-urls
            guix-archive-url
            app-daemons
            app-daemon-names
            enabled-app-daemons
            app-containers
            app-container-registry-image
            app-container-mounts
            app-state-directory
            app-state-subdirectories
            app-container-state-mounts
            app-container-image
            app-container-environment
            app-container-arguments
            app-container-argv-tail
            app-container-migration-arguments
            app-container-host-mounts
            app-container-host-mount-paths
            app-container-privileged
            app-container-privileged?
            default-podman-users
            default-cache-users
            default-cache-paths
            default-tmp-directories
            default-log-directories
            default-clean-days
            default-clone-keep-tags
            default-symbanta-database
            default-symbanta-table
            default-symbanta-retention
            default-symbanta-batch-size
            default-symbanta-max-batches
            default-xbps-cache-directory
            default-backup-root
            default-metrics-directory
            default-gfs-marker-directory
            default-disk-guard-mount
            default-disk-guard-caches
            df-usage
            tune2fs-reserved-bytes
            disk-report-directories))

;;; ====== Text and file helpers ======

(define (trim text)
  (string-trim-both (or text "")))

(define (current-epoch)
  (car (gettimeofday)))

(define* (mounted-points #:key (file "/proc/mounts"))
  "Return the mount points listed in FILE, as /proc spells them."
  (filter-map (lambda (line)
                (let ((parts (string-tokenize line)))
                  (and (>= (length parts) 2) (cadr parts))))
              (read-lines-safe file)))

(define (mount-covers? path mount-points)
  "Return #t when one of MOUNT-POINTS is PATH or a directory above it.

A path is on a mounted filesystem when the mount is at the path itself - the
database's own subdirectory mounted on its own - or at a directory above it:
the Storage Box's Samba share can be mounted at
`/mnt/wolkenschlosslagerung/heks-vps/postgresql' or the whole box at
`/mnt/wolkenschlosslagerung', and which one an operator wrote into /etc/fstab
is not the service's to know.

The root filesystem covers everything and proves nothing, so `/` is not a
mount that answers this question."
  (let ((path (string-trim-right path #\/)))
    (and (not (string-null? path))
         (any (lambda (mount)
                (let ((mount (string-trim-right mount #\/)))
                  (and (not (string-null? mount))
                       (or (string=? mount path)
                           (string-prefix? (string-append mount "/") path)))))
              mount-points))))

(define* (wait-for-mount mount-point #:key
                         (seconds 180)
                         (file "/proc/mounts")
                         (sleeper sleep))
  "Wait until MOUNT-POINT is on a mounted filesystem in FILE; return #t, or
#f after SECONDS.

A service whose data lives on a network mount needs this: runit starts it
after the services it depends on and not after the mount, and a data
directory that is not mounted yet is an empty directory - the cluster would
be initialised on the local disk and the mount would cover it later.

MOUNT-POINT is covered by a mount at the path itself or at a directory above
it (`mount-covers?'), which is what lets the same script wait for a mount of
the whole box or of the database's own subdirectory."
  (let loop ((remaining seconds))
    (cond
     ((mount-covers? mount-point (mounted-points #:file file)) #t)
     ((<= remaining 0) #f)
     (else (sleeper 2) (loop (- remaining 2))))))

(define (resolv-conf-resolver? line)
  "Return #t when LINE of a resolv.conf names a nameserver address."
  (let ((parts (string-tokenize line)))
    (and (pair? parts)
         (string=? (car parts) "nameserver")
         (pair? (cdr parts)))))

(define* (wait-for-resolver #:key
                            (file "/etc/resolv.conf")
                            (seconds 60)
                            (sleeper sleep))
  "Wait until FILE names a nameserver; return #t, or #f after SECONDS.

Podman copies the host's /etc/resolv.conf into a container when the container
starts, and runit starts this host's container services at boot, in parallel
with dhcpcd - which writes /etc/resolv.conf when its lease arrives.  A
container started before that keeps an empty resolv.conf for its whole life:
every name asked for inside it fails with `Could not resolve host', which is
how byggsteg's job on heks-vps could not reach github.com.

A nameserver line with no address is not a resolver yet, and dhcpcd rewrites
the file in place (`cat new > /etc/resolv.conf'), so a wait that asked only
for the file to exist would be answered by a half-written one."
  ;; shortcut: a nameserver that changes on a later lease is not seen by a
  ;; container that is already running; restart the container services then.
  (let loop ((remaining seconds))
    (cond
     ((any resolv-conf-resolver? (read-lines-safe file)) #t)
     ((<= remaining 0) #f)
     (else (sleeper 2) (loop (- remaining 2))))))

(define (escape-label text)
  "Escape TEXT for use as a Prometheus label value."
  (string-concatenate
   (map (lambda (character)
          (case character
            ((#\\) "\\\\")
            ((#\") "\\\"")
            ((#\newline) "\\n")
            (else (string character))))
        (string->list (or text "")))))

(define (string-replace-all text from to)
  "Replace every occurrence of FROM in TEXT with TO.

The needle is literal text rather than a pattern, because it is a piece of a
launcher's own source: a path with a dot in it - `$here/../src' - is not a
regular expression, and reading it as one would replace the wrong line."
  (let ((from-length (string-length from)))
    (if (or (string-null? from) (string-null? (or text "")))
        (or text "")
        (let loop ((position 0) (pieces '()))
          (let ((hit (string-contains text from position)))
            (if hit
                (loop (+ hit from-length)
                      (cons (string-append (substring text position hit) to)
                            pieces))
                (apply string-append
                       (reverse (cons (substring text position) pieces)))))))))

(define (read-file-safe path)
  "Return PATH's contents, or the empty string when it cannot be read."
  (catch #t
    (lambda ()
      (if (file-exists? path)
          (call-with-input-file path get-string-all)
          ""))
    (lambda args "")))

(define (read-lines-safe path)
  "Return PATH's lines, or the empty list when it cannot be read."
  (catch #t
    (lambda ()
      (if (file-exists? path)
          (call-with-input-file path
            (lambda (port)
              (let loop ((lines '()))
                (let ((line (read-line port)))
                  (if (eof-object? line)
                      (reverse lines)
                      (loop (cons line lines)))))))
          '()))
    (lambda args '())))

(define (read-first-line path)
  "Return the first line of PATH without CR or trailing newline, or #f."
  (let ((lines (read-lines-safe path)))
    (and (pair? lines)
         (string-join (string-split (car lines) #\return) ""))))

(define (first-token-number path default)
  "Return the first number in PATH's first line, or DEFAULT."
  (let ((line (read-first-line path)))
    (or (and line
             (let ((parts (string-tokenize line)))
               (and (pair? parts) (string->number (car parts)))))
        default)))

(define* (write-file-atomic path content #:key (mode #o644))
  "Write CONTENT to PATH through a temporary file in the same directory."
  (mkdir-p (dirname path))
  (let ((temporary (format #f "~a.tmp.~a" path (getpid))))
    (call-with-output-file temporary
      (lambda (port) (display content port)))
    (chmod temporary mode)
    (rename-file temporary path)))

(define (directory? path)
  (catch #t
    (lambda ()
      (and (file-exists? path)
           (eq? (stat:type (stat path)) 'directory)))
    (lambda args #f)))

(define* (mkdir-p path #:optional (mode #o755))
  "Create PATH and its parents with MODE."
  (when (or (string-null? path) (string=? path "/"))
    (values))
  (unless (or (string-null? path) (string=? path "/"))
    (catch #t
      (lambda ()
        (if (directory? path)
            #t
            (begin
              (mkdir-p (dirname path) mode)
              (catch #t
                (lambda () (mkdir path mode))
                (lambda args
                  (unless (directory? path)
                    (error "cannot create directory" path)))))))
      (lambda args
        (unless (directory? path)
          (error "cannot create directory" path)))))
  path)

(define (rm-rf path)
  "Remove PATH recursively.  Missing paths are ignored."
  (let ((st (catch #t (lambda () (lstat path)) (lambda args #f))))
    (when st
      (if (eq? (stat:type st) 'directory)
          (begin
            (for-each (lambda (name)
                        (unless (member name '("." ".."))
                          (rm-rf (string-append path "/" name))))
                      (scandir path))
            (catch #t (lambda () (rmdir path)) (lambda args #f)))
          (catch #t (lambda () (delete-file path)) (lambda args #f)))))
  (values))

;; A copy carries the times it was made from, and in one case that is the
;; difference between a tree that runs and one that does not.  `copy-file'
;; stamps the destination with the clock of the copy, while Guile decides
;; whether to load a module's compiled `.go' or recompile it from its `.scm'
;; by comparing their mtimes (`more-recent?' in ice-9/boot-9.scm: the
;; compiled file has to be no older than the source).  The Guix store is such
;; a tree - every package carries its compiled modules beside their sources,
;; and every store file's time is the store's own, 1970-01-01 00:00:01 UTC -
;; and a walk copies `lib/guile/3.0/ccache/*.go' before `share/guile/3.0/*.scm'
;; simply because `lib' sorts before `share'.  Every module then looked stale,
;; and Guile tried to recompile its own compiler: `variable is unbound', `no
;; such language tree-il', and minutes of it before the script it was given
;; ever started (a byggsteg job on heks-vps, in /gnu/store/...-guile-3.0.9).
;; So a copied file keeps the source's access and modification times.
(define (set-file-times path st)
  "Give PATH the access and modification times STAT carries, to the nanosecond."
  (utime path
         (stat:atime st) (stat:mtime st)
         (stat:atimensec st) (stat:mtimensec st)))

(define (copy-file-mode source destination mode)
  (mkdir-p (dirname destination))
  (when (and (file-exists? destination)
             (eq? (stat:type (lstat destination)) 'directory))
    (rm-rf destination))
  (copy-file source destination)
  (chmod destination mode)
  (set-file-times destination (stat source)))

(define (copy-tree-recursive source destination)
  "Copy SOURCE to DESTINATION recursively, preserving regular modes, links and
timestamps."
  (let ((st (lstat source)))
    (case (stat:type st)
      ((directory)
       (mkdir-p destination (logand #o7777 (stat:mode st)))
       (for-each (lambda (name)
                   (unless (member name '("." ".."))
                     (copy-tree-recursive (string-append source "/" name)
                                          (string-append destination "/" name))))
                 (scandir source))
       ;; After the children: writing them into it moved its own mtime.
       (set-file-times destination st))
      ((symlink)
       ;; A link's own time is not carried: `utime' follows it, and stamping
       ;; the target with the link's time would undo the target's own copy.
       (let ((target (readlink source)))
         (when (catch #t (lambda () (lstat destination) #t) (lambda args #f))
           (catch #t (lambda () (delete-file destination)) (lambda args #f)))
         (mkdir-p (dirname destination))
         (symlink target destination)))
      (else
       (copy-file-mode source destination (logand #o7777 (stat:mode st)))))
    destination))

(define (safe-owner-ids owner group)
  (list
   (if (or (not owner) (string=? owner "root"))
       0
       (let ((pw (catch #t (lambda () (getpwnam owner)) (lambda args #f))))
         (if pw (passwd:uid pw) 0)))
   (if (or (not group) (string=? group "root"))
       0
       (let ((gr (catch #t (lambda () (getgrnam group)) (lambda args #f))))
         (if gr (group:gid gr) 0)))))

(define (ownership-paths path)
  "Return PATH and its descendants, leaving out symbolic links."
  (let loop ((current path))
    (let ((st (catch #t (lambda () (lstat current)) (lambda args #f))))
      (cond
       ((not st) '())
       ((eq? (stat:type st) 'symlink) '())
       ((eq? (stat:type st) 'directory)
        (cons current
              (append-map
               (lambda (name)
                 (if (member name '("." ".."))
                     '()
                     (loop (string-append current "/" name))))
               (catch #t (lambda () (scandir current)) (lambda args '())))))
       (else (list current))))))

(define (chown-recursive path owner group)
  "chown PATH and everything below it to OWNER:GROUP, ignoring errors.
Symbolic links are not followed and keep their ownership."
  (let ((ids (safe-owner-ids owner group)))
    (for-each (lambda (current)
                (catch #t
                  (lambda () (chown current (car ids) (cadr ids)))
                  (lambda args #f)))
              (ownership-paths path)))
  (values))

(define (file-executable? path)
  (catch #t
    (lambda ()
      (let ((st (stat path)))
        (and (eq? (stat:type st) 'regular)
             (not (zero? (logand (stat:mode st) #o111))))))
    (lambda args #f)))

(define (find-in-path program)
  "Return PROGRAM's first executable in PATH, or #f."
  (let ((path (string-split (or (getenv "PATH") "") #\:)))
    (let loop ((dirs path))
      (if (null? dirs)
          #f
          (let ((candidate (string-append (if (string-null? (car dirs)) "."
                                             (car dirs))
                                          "/" program)))
            (if (file-executable? candidate)
                candidate
                (loop (cdr dirs))))))))

(define (regular-file-entries directory)
  "Return (STAT . NAME) pairs for the regular files directly in DIRECTORY."
  (filter-map
   (lambda (name)
     (and (not (member name '("." "..")))
          (let ((st (catch #t
                      (lambda () (lstat (string-append directory "/" name)))
                      (lambda args #f))))
            (and st (eq? (stat:type st) 'regular) (cons st name)))))
   (scandir directory)))

(define (tree-bytes path)
  "Return the apparent byte size of PATH and everything below it."
  (catch #t
    (lambda ()
      (let ((st (lstat path)))
        (case (stat:type st)
          ((directory)
           (+ (stat:size st)
              (fold (lambda (name total)
                      (if (member name '("." ".."))
                          total
                          (+ total (tree-bytes (string-append path "/" name)))))
                    0
                    (scandir path))))
          (else (stat:size st)))))
    (lambda args 0)))

;;; ====== Host identity files ======

(define (normalize-locale-name name)
  "Return NAME with the codeset written the way glibc-locales expects.
en_US.utf8 becomes en_US.UTF-8; a name without a codeset gets .UTF-8."
  (let* ((clean (trim (or name "en_US.UTF-8")))
         (dot (string-index clean #\.))
         (language (if dot (substring clean 0 dot) clean))
         (codeset (if dot (substring clean (+ dot 1)) "UTF-8")))
    (format #f "~a.~a"
            language
            (string-upcase
             (if (member (string-downcase codeset) '("utf8" "utf-8"))
                 "UTF-8"
                 codeset)))))

(define (hostname-file-text hostname)
  (format #f "~a~%" hostname))

(define (hosts-file-text hostname)
  (format #f "127.0.0.1\tlocalhost\n::1\tlocalhost\n127.0.1.1\t~a\n"
          hostname))

(define (localtime-target-path timezone)
  (format #f "/usr/share/zoneinfo/~a" timezone))

(define (locale-file-text locale)
  (format #f "LANG=~a~%" (normalize-locale-name locale)))

(define hostname-path "/etc/hostname")
(define hosts-path "/etc/hosts")
(define localtime-path "/etc/localtime")
(define locale-conf-path "/etc/locale.conf")
(define libc-locales-path "/etc/default/libc-locales")

(define postgresql-data-directory "/var/lib/postgresql/heks-vps")
(define postgresql-conf-file "/etc/postgresql/heks-vps.conf")
(define network-sysctl-conf "/etc/sysctl.d/99-heks-vps.conf")
(define network-ipv4-rules "/etc/iptables/iptables.rules")
(define network-ipv6-rules "/etc/iptables/ip6tables.rules")
(define sshd-config-path "/etc/ssh/sshd_config")
(define sshd-dropin-dir "/etc/ssh/sshd_config.d")

;; Guix's binary installation, and the two places the same archive lives: on
;; the medium `iso render' writes it under `guix-archive-directory', and the
;; live provisioner copies it into the new system's cache so `install-guix'
;; finds it there instead of downloading 130 MiB while the machine is being
;; installed.  Both paths are here because the renderer, the provisioner and
;; the install job are three programs that must agree on them.
(define guix-archive-directory "/heks-vps/guix")
(define guix-archive-cache-directory "/var/cache/heks-vps")

;; The directory the offline medium's payload is copied into on the target,
;; beside the Guix archive that already lands there: `xbps' (the local
;; repository), `tools' and `apps' (the tool release archives and checkout
;; tarballs).  The install jobs look in these directories first and only
;; download what is not carried.
(define offline-cache-directory "/var/cache/heks-vps")

(define (guix-archive-filename version)
  "Return the file name Guix publishes its binary installation under."
  (format #f "guix-binary-~a.x86_64-linux.tar.xz" version))

;; Where the Guix binary installation is fetched from, in the order the
;; downloader tries them.  `ftpmirror.gnu.org' is GNU's redirector: it answers
;; with the mirror near the caller, which is the fast one without anybody
;; naming it.  `mirrors.kernel.org' is a fast mirror in its own right and
;; serves the same tree directly.  `ftp.gnu.org' is the canonical host and the
;; last resort - the one that was slow enough to look like a hang at
;; "downloading Guix" for twenty minutes.  A mirror that fails, or serves a
;; file whose digest is not the pinned one, is skipped for the next; the
;; archive itself is verified by its SHA-256 whichever of them answered, so a
;; mirror is trusted for speed and not for content.
(define guix-archive-mirrors
  '("https://ftpmirror.gnu.org/guix/"
    "https://mirrors.kernel.org/gnu/guix/"
    "https://ftp.gnu.org/gnu/guix/"))

(define (guix-archive-urls version)
  "Return the URLs the Guix binary installation for VERSION is tried from."
  (map (lambda (base)
         (string-append base (guix-archive-filename version)))
       guix-archive-mirrors))

(define (guix-archive-url version)
  "Return the first URL of the Guix binary installation for VERSION."
  (car (guix-archive-urls version)))

;;; ====== Shared service and maintenance data ======

;; (service-name project-directory extra-environment)
;;
;; `symbanta-api-daemon' is the analytics API and `symbanta-dashboard-daemon'
;; the browser bundle that reads it: two projects, two images, two services -
;; the dashboard used to be a directory of static files nginx served from /srv.
(define app-daemons
  '(("byggsteg-daemon" "byggsteg"
     ("BYGGSTEG_CONTAINER_RUNTIME=podman"
      "BYGGSTEG_CONTAINER_USER=byggsteg-runner"
      "CARGO_INCREMENTAL=0"
      "CARGO_PROFILE_DEV_DEBUG=0"
      "CARGO_PROFILE_TEST_DEBUG=0"))
    ("torikomi-daemon" "torikomi" ())
    ("lucidplan-daemon" "lucidplan" ())
    ("symbanta-api-daemon" "symbanta" ())
    ("symbanta-dashboard-daemon" "symbanta-dashboard" ())
    ("wikimusic-daemon" "wikimusic" ())
    ("pingwing-daemon" "pingwing" ())
    ("ggg-daemon" "ggg" ())))

(define (app-daemon-names)
  (map car app-daemons))

(define (enabled-app-daemons disabled)
  "Return the entries of `app-daemons' that are not in DISABLED.

DISABLED is `(disabled-app-daemons)': daemons this host does not run, because
the toolchain they need is not on it."
  (filter (lambda (daemon) (not (member (car daemon) disabled)))
          app-daemons))

;; Containerized application daemons.  One entry per project whose daemon runs
;; in a Podman container: (project registry-image), where registry-image is the
;; published, self-contained image the daemon's image is pulled from.  The
;; image carries its own entrypoint and environment (byggsteg's is `/app/serve'
;; with the pinned profile inside it), so the host needs neither Guix nor the
;; project's manifest to run it: a job pulls the release into the admin
;; account's Podman storage under the local tag `app-container-image' names.
;;
;; Every project here publishes to GitHub Packages: its own `container'
;; workflow builds the `Containerfile' on a push to trunk and pushes a `v*'
;; tag to `ghcr.io/jjba23/<project>:<version>' and `:latest', so the reference
;; here is the same one the project's README names.  A project that publishes
;; nowhere has no entry here and its daemon runs from its checkout.
;;
;; symbanta is two of them: the API (`symbanta', Spring Boot on a JRE) and the
;; dashboard (`symbanta-dashboard', a Vite bundle in an nginx), which nginx on
;; this host proxies to on `symbanta.<primary>' where it used to serve
;; /srv/symbanta.<primary> from disk.
;;
;; ggg published nowhere until its 2.5.0 image: its server was `maak
;; production-server', which runs `guix time-machine', which is why a host
;; with `enable-guix?' off could not run it at all.  The Guix requirement was
;; the build's, not the server's - the image carries the compiled release, so
;; ggg is a container like the rest now.
(define app-containers
  '(("byggsteg" "ghcr.io/jjba23/byggsteg:latest")
    ("symbanta" "ghcr.io/jjba23/symbanta:latest")
    ("symbanta-dashboard" "ghcr.io/jjba23/symbanta-dashboard:latest")
    ("wikimusic" "ghcr.io/jjba23/wikimusic:latest")
    ("lucidplan" "ghcr.io/jjba23/lucidplan:latest")
    ("torikomi" "ghcr.io/jjba23/torikomi:latest")
    ("pingwing" "ghcr.io/jjba23/pingwing:latest")
    ("ggg" "ghcr.io/jjba23/ggg:latest")))

(define (app-container-registry-image project)
  "Return the registry reference a containerized PROJECT's image is pulled from."
  (let ((entry (assoc project app-containers)))
    (and entry (cadr entry))))

;; Where an application keeps the state that is its deployment's and not its
;; source: one /etc subdirectory per project - /etc/byggsteg, /etc/wikimusic,
;; /etc/lucidplan, /etc/torikomi, /etc/pingwing - holding `env.scm' (the keys
;; an instance seals sessions with) and its SQLite database (torikomi has no
;; database; its `sunk/' directory is the state it serves).  The state does
;; not live in the checkout: a `git pull' cannot take it with it, a replaced
;; image does not have to be told where it is, and the images look there
;; anyway - wikimusic's links `env.scm', `wikimusic.db' and its upload
;; directory from /etc/wikimusic into /app, byggsteg's reads /etc/byggsteg,
;; lucidplan's links `env.scm' and `lucidplan.db' there, pingwing's links
;; `env.scm' and `pingwing.db', and torikomi's links `env.scm' and `sunk/'.
;; `prepare-app-state' creates the directories and moves a database and an
;; `env.scm' that are still in a checkout into them, once.
(define (app-state-directory project)
  "Return the /etc directory a containerized PROJECT keeps its state in."
  (string-append "/etc/" project))

;; Subdirectories of an application's state directory the plan stages as well,
;; so a containerised image that mounts the directory has the shape it links
;; into `/app' from the first start instead of creating it inside the mount:
;; torikomi writes the files it sinks into `/etc/torikomi/sunk' and the backup
;; job archives that directory.
(define (app-state-subdirectories project)
  "Return the subdirectories the plan stages inside PROJECT's state directory."
  (cond ((string=? project "torikomi") '("sunk"))
        (else '())))

;; What a containerized project's image mounts of that state, as
;; (HOST . CONTAINER) pairs.  The paths are the same on both sides - the image
;; reads the directory its entrypoint was written for - and a project absent
;; from this list is one whose state stays in its checkout.
(define app-container-state-mounts
  '(("byggsteg" ("/etc/byggsteg" . "/etc/byggsteg"))
    ("wikimusic" ("/etc/wikimusic" . "/etc/wikimusic"))
    ("lucidplan" ("/etc/lucidplan" . "/etc/lucidplan"))
    ("torikomi" ("/etc/torikomi" . "/etc/torikomi"))
    ("pingwing" ("/etc/pingwing" . "/etc/pingwing"))))

(define (app-container-mounts project)
  "Return the (HOST . CONTAINER) state mounts of containerized PROJECT.

\".\" as the host is the project's checkout, which the caller resolves: only
it knows the clone root."
  (let ((entry (assoc project app-container-state-mounts)))
    (if entry (cdr entry) '())))

(define (app-container-image project)
  "Return the image tag of a containerized PROJECT, local to this host."
  (format #f "localhost/heks-vps-~a:latest" project))

;; What a containerized daemon is told about containers, per project.  The same
;; environment a bare daemon runs with is not the environment a containerized
;; one is: `BYGGSTEG_CONTAINER_USER=byggsteg-runner' names the account whose
;; rootless Podman runs the builds, and a daemon inside a container is that
;; account's own guest - it has nobody to switch to.  So the variable is empty
;; (the containers are the account byggsteg runs as) and the runtime points
;; the Podman client at the socket the admin account's service serves, which
;; is the same uid the container's user is mapped to.
;;
;; The state stays on the host, in the project's own /etc subdirectory:
;; BYGGSTEG_ENV and BYGGSTEG_DB point the server at /etc/byggsteg/env.scm and
;; /etc/byggsteg/byggsteg.db, which is also where the image would look.
;; byggsteg's PATH carries the nix profile (`nix profile install nixpkgs#nix'
;; lands in /nix/var/nix/profiles/default/bin) and /usr/local/bin, where guix's
;; launcher is; SSL_CERT_FILE is what lets both fetch from their substituters
;; inside the image.  The image's PATH is Alpine's, and a job that runs `guix
;; time-machine' or `nix develop' needs these first.
(define app-container-environments
  '(;; The API reads its datasource from the environment Spring Boot names.
  ;; `127.0.0.1' and not `localhost': the container shares the host's network
  ;; namespace, so that is the cluster PostgreSQL listens on, and the IPv4
  ;; literal cannot resolve to ::1 first on a host that listens on 127.0.0.1
  ;; only.  User and password are the image's own defaults
  ;; (`postgres'/`postgres_password', the pair the cluster has).
  ("symbanta" "SPRING_DATASOURCE_URL=jdbc:postgresql://127.0.0.1:5432/app_db"
   ;; Spring Boot binds 0.0.0.0 unless told otherwise; the container shares
   ;; the host's network namespace, so that would be a listener the firewall
   ;; is the only thing keeping shut.  `server.address' puts it on loopback
   ;; with the rest of the stack.
   "SERVER_ADDRESS=127.0.0.1")
    ("byggsteg" "BYGGSTEG_CONTAINER_RUNTIME=podman"
     "BYGGSTEG_CONTAINER_USER="
     "BYGGSTEG_ENV=/etc/byggsteg/env.scm"
     "BYGGSTEG_DB=/etc/byggsteg/byggsteg.db"
     "CARGO_INCREMENTAL=0"
     "CARGO_PROFILE_DEV_DEBUG=0"
     "CARGO_PROFILE_TEST_DEBUG=0"
     "PATH=/nix/var/nix/profiles/default/bin:/home/joe/.nix-profile/bin:/usr/local/bin:/usr/local/sbin:/usr/bin:/bin:/usr/sbin:/sbin"
     "SSL_CERT_FILE=/etc/ssl/certs/ca-certificates.crt")))

(define (app-container-environment project)
  "Return the extra environment of a containerized PROJECT's daemon."
  (let ((entry (assoc project app-container-environments)))
    (if entry (cdr entry) '())))

;; Paths a containerized project's container gets from the host at the same path
;; on both sides, beyond what the plan mounts for it.
;;
;; byggsteg *builds* there: its jobs are the projects' own `maak' tasks, and
;; those run `nix develop' (symbanta) and `guix time-machine' (guile-dokgen's
;; manual, ggg) - commands that are the host's, not the image's.  A store path
;; carries its own loader, so a nix from /nix/store and a guix from /gnu/store
;; run inside an Alpine container as long as their stores are mounted at the
;; same paths, and both CLIs talk to the daemon whose socket lives in their
;; state directory.  /var/nix is Void's nix state directory (the daemon's socket
;; is /var/nix/daemon-socket/socket there), /var/guix is guix's, and the guix
;; launcher is the host's symlink into /gnu/store.
;;
;; A host with `enable-guix?' off has no /gnu or /var/guix: podman would create
;; empty mountpoints, which is harmless - and an image that needs one gets it
;; the day the store appears.  What the container cannot get this way is a nix
;; from Void's package: that one is a glibc binary of the host's and does not
;; run on the image's musl.  `nix profile install nixpkgs#nix' puts a nix into
;; /nix/store, which is the one that travels.
(define app-container-host-mounts
  '(("byggsteg" "/nix" "/var/nix" "/gnu" "/var/guix" "/usr/local/bin/guix"
     ;; The web root is where a project's deploy puts what it built:
     ;; jointhefreeworld's `maak deploy' ends in `cp -r public/*
     ;; /srv/http/jointhefreeworld.org/', and a job that ran twelve minutes to
     ;; that line met `/srv/http/jointhefreeworld.org/: No such file or
     ;; directory' - the container had no /srv at all.  What it writes there
     ;; nginx serves, so the mount is the plain path on both sides;
     ;; `create-accounts' hands the tree to the admin account, which is whose
     ;; files a job's are inside the container (`--userns=keep-id').
     "/srv/http")))

(define (app-container-host-mount-paths project)
  "Return the host paths containerized PROJECT's container mounts as they are."
  (let ((entry (assoc project app-container-host-mounts)))
    (if entry (cdr entry) '())))

;; What a containerized project's image is *started with*, after the image name.
;; Most images carry an ENTRYPOINT that needs no arguments; ggg's is `ggg'
;; itself, so it wants the server's flags - the same ones the README's
;; container example passes, on the loopback address and the port nginx's
;; `ggg-proxy' upstream already names (127.0.0.1:50055).  An entry here is
;; (PROJECT ARGUMENT ...).
(define app-container-arguments
  '(("ggg" "--serve" "--host" "127.0.0.1" "--port" "50055")))

(define (app-container-argv-tail project)
  "Return the arguments a containerized PROJECT's image is started with."
  (let ((entry (assoc project app-container-arguments)))
    (if entry (cdr entry) '())))

;; What a containerized project's image is given to apply its SQL migrations.
;; The Artanis images ship `/app/serve migrate', which runs the image's own
;; mutastructura with `--out-of-order'.  An image that migrates itself on
;; start (pingwing) or keeps no SQLite database (torikomi, symbanta, ggg) has
;; no entry here.
(define app-container-migrations
  '(("byggsteg" "migrate")
    ("wikimusic" "migrate")
    ("lucidplan" "migrate")))

(define (app-container-migration-arguments project)
  "Return the arguments that apply a containerized PROJECT's migrations, or '()."
  (let ((entry (assoc project app-container-migrations)))
    (if entry (cdr entry) '())))

;; The projects whose container needs more than an ordinary container's
;; privileges: byggsteg builds in containers, and its own documentation names
;; the two ways to give it a runtime - `privileged: true' (podman in podman,
;; the image carries podman) or a mounted Docker socket.  This tree mounts the
;; admin account's rootless Podman socket and runs the container privileged:
;; the daemon's jobs clone, build and write into the deployment's own
;; directories, which a container without that does not reach.
(define app-container-privileged '("byggsteg"))

(define (app-container-privileged? project)
  "Return #t when containerized PROJECT's container runs with --privileged."
  (and (member project app-container-privileged) #t))

(define default-podman-users '("joe" "byggsteg-runner"))
(define default-cache-users '("joe" "byggsteg-runner" "root"))
(define default-cache-paths
  '(".npm/_cacache" ".cache/pip" ".cache/yarn" ".cache/node-gyp"
    ".cargo/registry" ".cargo/git"))
(define default-tmp-directories '("/tmp" "/var/tmp"))
(define default-log-directories '("/var/log"))
(define default-clean-days 7)
(define default-clone-keep-tags 2)
(define default-symbanta-database "app_db")
(define default-symbanta-table "public.events")
(define default-symbanta-retention "1 month")
(define default-symbanta-batch-size 5000)
(define default-symbanta-max-batches 400)
(define default-xbps-cache-directory "/var/cache/xbps")
(define default-backup-root "/heks-vps-backups")
(define default-metrics-directory "/var/lib/prometheus/node-exporter")
(define default-gfs-marker-directory "/var/lib/heks-vps/gfs")

;; The filesystem the disk guard watches, and the caches it may delete when
;; that filesystem is over its threshold.  One mount: everything this host
;; writes is under `/`, and a VPS has no second volume to fill.  The caches are
;; the two the machine rebuilds on demand - the offline repository and release
;; archives a medium carried into /var/cache/heks-vps, which nothing reads
;; after the install, and the XBPS package cache.
(define default-disk-guard-mount "/")
(define default-disk-guard-caches
  '("/var/cache/heks-vps" "/var/cache/xbps"))

(define (df-usage text)
  "Return (USED-PERCENT FREE-BYTES DEVICE) from `df -P -k` output TEXT, or #f.

The last line is the filesystem that was asked about.  `-P` is the portable
form: one line per filesystem, the columns fixed.  The percentage is `df`'s own
capacity figure, which counts the blocks a writer can reach rather than the
blocks the filesystem was made with, and the free bytes are the available ones
- the two numbers a guard acting before a disk is full compares against a
threshold.  DEVICE is the filesystem's own name, which is how the reserved
blocks are looked up."
  (let* ((lines (filter (lambda (line)
                          (not (string-null? (string-trim-both line))))
                        (string-split text #\newline)))
         (fields (and (pair? (cdr lines))
                      (string-tokenize (string-trim-both (car (reverse lines)))))))
    (if (not (and fields (>= (length fields) 5)))
        #f
        (let* ((tail (take-right fields 5))
               (total (string->number (list-ref tail 0)))
               (used (string->number (list-ref tail 1)))
               (free (string->number (list-ref tail 2)))
               (capacity (string->number (string-trim (list-ref tail 3) #\%)))
               (device (car fields)))
          (if (not (and total used free))
              #f
              (list (or capacity
                        (let ((whole (+ used free)))
                          (if (zero? whole)
                              0
                              (inexact->exact (round (* 100 (/ used whole)))))))
                    (* free 1024)
                    device))))))

(define (tune2fs-field text label)
  "Return the number on LABEL's line of `tune2fs -l` TEXT, or #f.

`tune2fs -l` prints `Block count: 19660800` and `Reserved block count: 983040`:
the label is the first words of the line, the number is the last token on it."
  (let ((line (find (lambda (line)
                      (string-prefix? label (string-trim-both line)))
                    (string-split text #\newline))))
    (and line
         (let ((tokens (string-tokenize line)))
           (and (pair? tokens)
                (string->number (car (reverse tokens))))))))

(define (tune2fs-reserved-bytes text)
  "Return (RESERVED-BYTES FILESYSTEM-BYTES) from `tune2fs -l` TEXT, or #f.

The reserved blocks are the room ext2/3/4 keeps for root: what a filesystem
every other account finds full still has for the one account that can write a
boot configuration, a service definition and a log.  A filesystem with none has
no such room, and this is how a host learns that before the day it needs it."
  (let ((blocks (tune2fs-field text "Block count"))
        (reserved (tune2fs-field text "Reserved block count"))
        (size (tune2fs-field text "Block size")))
    (and blocks reserved size
         (list (* reserved size) (* blocks size)))))

(define (disk-report-directories backup-root)
  "Return the directories the hourly disk report measures.

The two package stores are in the list whether or not this host has them: a
path that is not there is skipped, and a store that appears later is measured
without a second edit.  A store that fills a disk is the one growth in this
list that has no ceiling of its own - backups are retained, caches are cleaned,
`/nix' and `/gnu' only grow until something collects them.  `/boot' is here for
a second reason: every kernel the package manager adds leaves an initramfs of
two hundred megabytes beside the one before it, and none of that is collected
by anything but `vkpurge'."
  (append '("/var/lib/prometheus" "/var/lib/loki" "/var/lib/tempo"
            "/var/lib/alloy" "/var/lib/grafana" "/var/log"
            "/etc/byggsteg/job-clone" "/root/.cache" "/root/.m2"
            "/home/joe/.cache" "/home/joe/.local/share/containers"
            "/var/lib/heks-vps/containers"
            "/var/cache/xbps" "/var/cache/heks-vps" "/boot" "/nix" "/gnu")
          (list backup-root)))

;;; core.scm ends here
