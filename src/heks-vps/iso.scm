;; heks-vps - a minimal Void Linux web server configuration in Guile Scheme
;;
;; SPDX-License-Identifier: MIT
;; Copyright © Josep Bigorra <jjbigorra@gmail.com>

;;; Commentary:
;;
;; Build an unattended provisioning ISO.  `iso render' writes an include
;; tree for the Void live ISO builder (void-mklive) containing the live
;; provisioning runit service, its Guile runtime library, this checkout
;; and the per-build provisioning configuration.  `iso build' renders
;; that tree, checks out the pinned void-mklive commit and invokes it.
;;
;; The ISO is named after the tree it was built from: `git describe
;; --tags --dirty' answers with the tag on a release and with
;; `<tag>-<commits>-g<hash>' after it, the same answer the heks-linux
;; media carry.  The name says which tree made the ISO, and the same
;; string is written into the medium as /heks-vps/iso-version so a
;; booted live system can say it too.
;;
;; The resulting ISO boots a live Void system.  The included runit
;; service runs `(heks-vps provision)' which partitions the target disk,
;; installs Void, applies this configuration and installs GRUB, then
;; reboots or powers off.  Building the ISO needs root because mklive
;; mounts and chroots; rendering and testing the tree does not.

;;; Code:

(define-module (heks-vps iso)
  #:use-module (ice-9 format)
  #:use-module (ice-9 optargs)
  #:use-module (ice-9 ftw)
  #:use-module (srfi srfi-1)
  #:use-module (srfi srfi-11)
  #:use-module (srfi srfi-13)
  #:use-module ((heks-vps settings) #:prefix set:)
  #:use-module (heks-vps prelude)
  #:use-module (heks-vps packages)
  #:use-module ((heks-vps core) #:prefix core:)
  #:use-module (heks-vps plan)
  #:use-module (heks-vps provision)
  #:use-module (heks-vps grub)
  #:use-module ((heks-vps runtime) #:prefix rt:)
  #:export (iso-source-directory
            iso-artefact-version
            iso-git-version
            iso-version
            iso-version-text
            iso-commit-hash
            iso-default-output
            configured-ssh-keys
            iso-include-entries
            iso-kernel-arguments
            guix-archive-entries
            copy-guix-archive!
            copy-boot-background!
            render-iso
            carry-guix-archive!
            offline-target-packages
            carry-xbps-repository!
            carry-verified-downloads!
            carry-app-checkouts!
            carry-offline-payload!
            build-iso-command))

(define mklive-url "https://github.com/void-linux/void-mklive.git")
(define mklive-commit "92e580a90a5e806649f95b772650f03a598c9f35")

;; What the live medium is told on the kernel command line, beyond the
;; `heks.auto=1' that starts the unattended install.
;;
;; The two consoles are for the machines this medium is for: a VPS answers on
;; a serial port and nothing else, and a machine with a screen answers on tty0.
;; The kernel prints to both, but it gives /dev/console to the *last* of them -
;; so this list alone put the provisioning log, which the runit service writes
;; to /dev/console, on the serial port, and a VM with a screen booted to a plain
;; Void login prompt and nothing of the install.  (heks-vps provision) writes
;; the log to every console named here for that reason (see its
;; `console-devices'), and VGA stays first so the order says which machine this
;; is most likely to be.
(define (iso-kernel-arguments)
  "Return the kernel arguments the live medium boots with."
  '("console=tty0" "console=ttyS0,115200" "heks.auto=1"))

(define (iso-source-directory)
  (dirname (or (current-filename)
               (string-append (or (getenv "HEKS_VPS_SOURCE") ".")
                              "/src/heks-vps/iso.scm"))))

(define (project-root)
  (canonicalize-path
   (join-path (iso-source-directory) ".." "..")))

;;; ====== Which tree the ISO came from ======

(define (iso-artefact-version described)
  "Return DESCRIBED, a `git describe' answer, as a version.

The leading v of a tag goes: it is the tag's spelling, not the version's.
Anything a filename cannot hold is folded to a hyphen, and an empty or
missing answer is #f - a tree with no git, or one with no tags in it, has
no version to give and the caller falls back."
  (let* ((trimmed (trim (or described "")))
         (version (if (string-prefix? "v" trimmed)
                      (substring trimmed 1)
                      trimmed)))
    (and (not (string-null? version))
         (string-map (lambda (character)
                       (if (or (char-alphabetic? character)
                               (char-numeric? character)
                               (memv character '(#\. #\- #\_)))
                           character
                           #\-))
                     version))))

(define* (iso-git-version #:key
                          (directory (project-root))
                          (runner rt:run-capture))
  "Return the version the checkout at DIRECTORY is at, or #f.

`git describe --tags --dirty' answers with the tag itself when HEAD is on
one, with <tag>-<commits>-g<hash> when it is not, and with a -dirty suffix
for a modified tree, so an ISO's name is never a claim its contents do not
meet.  A directory that is not a git checkout - the read-only copy the ISO
installs, a tarball of this project, a sandbox with no repository - answers
nothing and is not an error."
  (let ((root (catch #t
                (lambda () (canonicalize-path directory))
                (lambda args #f))))
    (if (or (not root)
            (not (rt:find-in-path "git"))
            (not (file-exists? (join-path root ".git"))))
        #f
        ;; A repository with no tags answers `fatal: No names found, cannot
        ;; describe anything.' on stderr, and this runs whenever `(heks-vps
        ;; iso)' is loaded - which is every heks-vps command.
        (let-values (((code output)
                      (rt:with-quiet-stderr
                       (lambda ()
                         (runner (list "git" "-C" root "describe"
                                       "--tags" "--dirty"))))))
          (and (zero? code) (iso-artefact-version output))))))

;; The version every ISO this module renders is named after.  It is a
;; parameter, so a build rendered from a tree that carries no git history
;; - the checkout the live ISO installs, a test - can name it explicitly.
(define iso-version
  (make-parameter (or (iso-git-version) heks-vps-version)))

(define (iso-version-text)
  "Return the text of the ISO's recorded version, /heks-vps/iso-version."
  (format #f "~a~%" (iso-version)))

(define* (iso-commit-hash #:key (directory (project-root)))
  "Return the commit the checkout at DIRECTORY is at, or #f.

Written into the medium as /heks-vps/commit and copied into the new system by
the provisioner, so a machine installed from an ISO can say which commit it
was cut from and adopt that commit as the base of its own git history - which
is what makes `heks-vps upgrade' a fast-forward after an unattended install
instead of a checkout that cannot pull."
  (let ((root (catch #t
                (lambda () (canonicalize-path directory))
                (lambda args #f))))
    (and root
         (file-exists? (join-path root ".git"))
         (rt:find-in-path "git")
         (let-values (((code output)
                       (rt:with-quiet-stderr
                        (lambda ()
                          (rt:run-capture (list "git" "-C" root "rev-parse"
                                                "HEAD"))))))
           (and (zero? code)
                (let ((hash (string-trim-both output)))
                  (and (> (string-length hash) 0) hash)))))))

(define (iso-commit-text)
  "Return the text of the medium's commit record, /heks-vps/commit."
  (format #f "~a\n" (or (iso-commit-hash) "")))

(define (iso-default-output)
  "Return the ISO path used when --output is not given."
  (join-path "dist" (format #f "heks-vps-~a.iso" (iso-version))))

;; What the medium's copy of the checkout leaves out.  Everything named here is
;; something the repository does not track - build output, a work tree, a cache
;; - because the copy is compared against the commit's tree when the installed
;; host adopts it (`upgrade-checkout'): `git diff-files' against the recorded
;; commit reports a tracked file the copy is missing as a difference, and a
;; copy that differs from the commit it claims to be is a copy `heks-vps
;; upgrade' refuses as having changes of its own.  `test' was in this list
;; once, while it is tracked (six files, a few hundred kilobytes), and the
;; first ISO install could not be upgraded at all: `the checkout's files are
;; not the tree of any commit in its history'.
(define (skip-checkout-entry? name)
  (member name '(".git" ".freebuff" ".jj" "reports" "dist" "result"
                 ".direnv" "target" "node_modules" ".cache")))

;; A plan entry's content is text written through a UTF-8 port, so a picture
;; cannot travel through one: `read-file' on the boot menu's matrix.png raises
;; a decoding error, and a file read and written that way would not be the same
;; bytes anyway.  The checkout's pictures are copied into the tree byte for
;; byte instead - see `copy-boot-background!'.
(define (picture-entry? name)
  (any (lambda (suffix) (string-suffix? suffix name))
       '(".png" ".jpg" ".jpeg" ".gif" ".webp" ".ico")))

(define (checkout-file-entries root)
  "Return plan file entries that copy the checkout under ROOT."
  (let loop ((relative "") (result '()))
    (let* ((directory (if (string-null? relative)
                          root
                          (join-path root relative)))
           (names (sort (filter (lambda (name)
                                  (not (member name '("." ".."))))
                                (catch #t (lambda () (scandir directory))
                                  (lambda args '())))
                        string<?)))
      (fold
       (lambda (name result)
         (if (skip-checkout-entry? name)
             result
             (let* ((rel (if (string-null? relative)
                             name
                             (join-path relative name)))
                    (full (join-path root rel))
                    (st (catch #t (lambda () (lstat full)) (lambda args #f))))
               (if (not st)
                   result
                   (case (stat:type st)
                     ((directory)
                      (loop rel
                            (cons (directory-entry
                                   (join-path "/usr/local/share/heks-vps" rel)
                                   #:mode #o755)
                                  result)))
                     ((regular)
                      (if (picture-entry? rel)
                          result
                          (cons (file-entry
                                 (join-path "/usr/local/share/heks-vps" rel)
                                 (read-file full)
                                 #:mode (let ((mode (logand (stat:mode st) #o777)))
                                          (if (zero? mode) #o644 mode)))
                                result)))
                     (else result))))))
       result
       names))))

(define* (guix-archive-entries #:key (archive (set:guix-archive)))
  "Return the include entries that make room for Guix's binary installation.

The medium carries the archive rather than the store: the live root is an
overlay on the squashfs and a store unpacked into it would be hundreds of
megabytes of RAM, while the archive is one compressed file that the
provisioner copies into the new system, where `install-guix' unpacks it.  So a
machine provisioned from the medium has Guix without the network, and the live
system is not asked to hold a store it does not build in.

The archive is not one of the plan's file entries.  A plan entry's content is
text written through a UTF-8 port, and 130 MiB of compressed store is not
text: read and written that way it comes out one byte different and no longer
the archive whose digest the installer checks.  `copy-guix-archive!' copies it
byte for byte into the rendered tree, and this is the directory it lands in.

Nothing is carried when `enable-guix?' is off - a medium whose target does not
want a store has no reason to be 130 MiB bigger - or when no archive is at
hand: `iso render' stays a pure render, and `iso build' is what fetches one."
  (if (not (and (set:enable-guix?) archive (file-exists? archive)))
      '()
      (list (directory-entry core:guix-archive-directory #:mode #o755))))

(define* (copy-guix-archive! directory #:key (archive (set:guix-archive)))
  "Copy ARCHIVE into the rendered include tree under DIRECTORY.

Returns 1 when an archive was copied and 0 when there was none to copy.  The
name it is copied to is the pinned release's, whatever the file was called
where it was read from: it is the name `install-guix' looks for in the new
system's cache, and the digest is the pinned release's or `iso build' says so."
  (if (not (and (set:enable-guix?) archive (file-exists? archive)))
      0
      (let ((destination
             (join-path directory core:guix-archive-directory
                        (core:guix-archive-filename (set:guix-version)))))
        (rt:mkdir-p (dirname destination))
        (rt:copy-file-mode archive destination #o644)
        1)))

(define* (copy-boot-background! directory
                                #:key (source (grub-background-source)))
  "Copy the boot menu's picture into the rendered include tree, byte for byte.

It is a picture and not text, so it does not travel through the plan - see
`picture-entry?'.  It lands where the checkout copy is rooted,
/usr/local/share/heks-vps: the live system has it there, the checkout the
provisioner copies into the new machine carries it there, and
`install-bootloader!' reads it from there to put beside the theme it writes.

Returns 1 when there was a picture to copy and 0 when the checkout has none: a
tree without one still renders, and GRUB then draws the menu on black."
  (let ((source-path (if (string-prefix? "/" source)
                         source
                         (join-path (project-root) source))))
    (if (not (file-exists? source-path))
        0
        (let ((destination (join-path directory "/usr/local/share/heks-vps"
                                      source)))
          (rt:mkdir-p (dirname destination))
          (rt:copy-file-mode source-path destination #o644)
          1))))

(define* (configured-ssh-keys #:key (port (current-error-port)))
  "Return the public keys the files in `iso-ssh-key-files' hold.

Each file is read as lines and its keys are the keys the medium authorizes for
root and the admin account, beside the ones `ssh-authorized-keys' spells out
and the ones `--ssh-key FILE' names for one build.  A file that is missing or
unreadable is reported on PORT and skipped: rendering a tree on a machine that
does not have the host's key - a CI run, another checkout - is still a render,
and the keys belong to the host rather than to the tree."
  (append-map
   (lambda (path)
     (cond
      ((not (file-exists? path))
       (format port "heks-vps: ISO SSH key file ~a does not exist, skipped~%"
               path)
       '())
      (else
       (catch #t
         (lambda () (rt:read-lines-safe path))
         (lambda (key . args)
           (format port "heks-vps: cannot read ISO SSH key file ~a: ~a~%"
                   path key)
           '())))))
   (set:iso-ssh-key-files)))

(define* (iso-include-entries #:key
                             (ssh-keys '())
                             (target-disk (set:iso-target-disk))
                             (after-action (set:iso-after-action))
                             (repository (set:iso-repository))
                             (guix-archive (set:guix-archive)))
  "Return the install plan entries for the ISO include tree."
  (let* ((source (iso-source-directory))
         (provision-run
          (scheme-script
           "(use-modules (heks-vps provision))
(provision-service-main)
" #:lib "/usr/local/lib"))
         (all-keys (append (set:ssh-authorized-keys)
                           (configured-ssh-keys)
                           ssh-keys))
         (key-text (authorized-keys-text all-keys)))
    (append
     (list
      (directory-entry "/etc/sv/heks-vps-provision" #:mode #o755)
      (file-entry "/etc/sv/heks-vps-provision/run"
                  provision-run
                  #:mode #o755)
      (directory-entry "/etc/runit/runsvdir/default" #:mode #o755)
      (symlink-entry "/etc/runit/runsvdir/default/heks-vps-provision"
                     "/etc/sv/heks-vps-provision")
      (directory-entry "/usr/local/lib/heks-vps" #:mode #o755)
      (file-entry "/usr/local/lib/heks-vps/core.scm"
                  (read-file (join-path source "core.scm"))
                  #:mode #o644)
      (file-entry "/usr/local/lib/heks-vps/runtime.scm"
                  (read-file (join-path source "runtime.scm"))
                  #:mode #o644)
      (file-entry "/usr/local/lib/heks-vps/cve.scm"
                  (read-file (join-path source "cve.scm"))
                  #:mode #o644)
      (file-entry "/usr/local/lib/heks-vps/provision.scm"
                  (read-file (join-path source "provision.scm"))
                  #:mode #o644)
      ;; The provisioner writes the boot theme into the system it installs, so
      ;; the theme's text comes with it; the picture it draws is the checkout's
      ;; (see `copy-boot-background!').
      (file-entry "/usr/local/lib/heks-vps/grub.scm"
                  (read-file (join-path source "grub.scm"))
                  #:mode #o644)
      (directory-entry "/usr/local/share/heks-vps" #:mode #o755)
      (directory-entry "/heks-vps" #:mode #o755)
      (file-entry "/heks-vps/provision.conf"
                  (provision-config-text
                   #:target-disk target-disk
                   #:after-action after-action
                   #:admin-user (set:admin-user)
                   #:repository repository
                   #:kernel-package (set:kernel-package)
                   #:offline? (set:iso-offline?))
                  #:mode #o644)
      (file-entry "/heks-vps/authorized_keys"
                  key-text
                  #:mode #o600)
      (file-entry "/heks-vps/iso-version"
                  (iso-version-text)
                  #:mode #o644)
      (file-entry "/heks-vps/commit"
                  (iso-commit-text)
                  #:mode #o644))
     (guix-archive-entries #:archive guix-archive)
     (checkout-file-entries (project-root)))))

(define* (render-iso directory #:key
                     (ssh-keys '())
                     (target-disk (set:iso-target-disk))
                     (after-action (set:iso-after-action))
                     (repository (set:iso-repository))
                     (guix-archive (set:guix-archive)))
  "Write the ISO include tree under DIRECTORY and return its entry count.

Two files are copied beside the plan rather than staged through it, because a
plan entry's content is text and neither of them is: the Guix archive - see
`guix-archive-entries' - and the picture the boot menu draws behind its
entries, which `copy-boot-background!' puts where the checkout copy keeps it.
Each counts as one entry when it is there."
  (let* ((plan (iso-include-entries #:ssh-keys ssh-keys
                                    #:target-disk target-disk
                                    #:after-action after-action
                                    #:repository repository
                                    #:guix-archive guix-archive))
         (count (stage-plan! plan #:root directory)))
    (+ count
       (copy-guix-archive! directory #:archive guix-archive)
       (copy-boot-background! directory))))

(define (parse-iso-build-options arguments)
  "Return an alist of iso build options or an error string."
  (let loop ((rest arguments) (options '()))
    (if (null? rest)
        (reverse options)
        (let ((argument (car rest))
              (more (cdr rest)))
          (cond
           ((member argument '("--help" "-h"))
            (cons (cons 'help #t) options))
           ((member argument '("--output" "-o" "--disk" "--repository" "-r"
                               "--ssh-key" "--after" "--work-dir"
                               "--cache-dir" "--guix-archive"))
            (if (null? more)
                (format #f "missing value for ~a" argument)
                (let* ((key (case (string->symbol argument)
                              ((--output -o) 'output)
                              ((--repository -r) 'repository)
                              ((--disk) 'disk)
                              ((--ssh-key) 'ssh-key)
                              ((--after) 'after)
                              ((--work-dir) 'work-dir)
                              ((--cache-dir) 'cache-dir)
                              ((--guix-archive) 'guix-archive)
                              (else (string->symbol argument))))
                       (value (car more)))
                  (if (and (eq? key 'after)
                           (not (member value '("reboot" "poweroff" "none"))))
                      "--after must be reboot, poweroff or none"
                      (loop (cdr more)
                            (cons (cons key value) options))))))
           ((string-prefix? "--output=" argument)
            (loop more (cons (cons 'output (string-drop argument 9)) options)))
           ((string-prefix? "--disk=" argument)
            (loop more (cons (cons 'disk (string-drop argument 7)) options)))
           ((string-prefix? "--repository=" argument)
            (loop more (cons (cons 'repository (string-drop argument 13)) options)))
           ((string-prefix? "--after=" argument)
            (let ((value (string-drop argument 8)))
              (if (member value '("reboot" "poweroff" "none"))
                  (loop more (cons (cons 'after value) options))
                  "--after must be reboot, poweroff or none")))
           ((string-prefix? "--ssh-key=" argument)
            (loop more (cons (cons 'ssh-key (string-drop argument 10)) options)))
           ((string-prefix? "--work-dir=" argument)
            (loop more (cons (cons 'work-dir (string-drop argument 11)) options)))
           ((string-prefix? "--cache-dir=" argument)
            (loop more (cons (cons 'cache-dir (string-drop argument 12)) options)))
           ((string-prefix? "--guix-archive=" argument)
            (loop more (cons (cons 'guix-archive (string-drop argument 15)) options)))
           (else
            (format #f "unknown option: ~a" argument)))))))

(define (option-ref options key default)
  (let ((entry (assoc key (reverse options))))
    (if entry (cdr entry) default)))

(define (read-key-file path)
  (if (not (file-exists? path))
      (error "iso build: SSH key file does not exist" path)
      (rt:read-lines-safe path)))

(define* (carry-guix-archive! #:key
                              (archive #f)
                              (work "/tmp/heks-vps-iso")
                              (command-runner rt:run-command)
                              (port (current-output-port)))
  "Return the Guix binary archive the medium should carry, or #f.

ARCHIVE is the file the caller already has - `--guix-archive' or the
`guix-archive' setting - and it is used as it is.  Without one, the pinned
release is downloaded into WORK - the build cache, so a build after the first
only verifies the archive it already has - because a build has the network for
void-mklive and for XBPS, and asking for a 130 MiB download by hand before
every build is the step this removes.

The download is a thing a person watches for minutes, so it says where it is
going and lets curl draw its own progress, and it is a thing a connection can
lose halfway, so it is written to `<path>.part' and resumed by the next run
(`--continue-at -'), a connection below 1 KiB/s for a minute is dropped and
tried again (`--speed-limit' with `--retry'), and the file is renamed into
place only after its digest matched.  A file at `<path>' is therefore either
the verified archive or one the operator put there - never a half-download
that every later build would reject on its digest.

The mirrors in `guix-archive-mirrors' are tried in order - ftpmirror.gnu.org
(GNU's redirector), mirrors.kernel.org, then ftp.gnu.org - and a mirror that
fails or serves a file whose digest is not the pinned one is skipped for the
next; a partial download is resumed from whichever mirror answers, because
they all serve the same archive.

Either way the digest is the pinned one.  A local file is not a reason to skip
the check: it is the reason the check can be made without the network."
  (if (not (set:enable-guix?))
      #f
      (let* ((name (core:guix-archive-filename (set:guix-version)))
             (wanted (string-downcase (set:guix-binary-checksum)))
             (path (or archive (join-path work "guix" name)))
             (partial (string-append path ".part"))
             (urls (core:guix-archive-urls (set:guix-version))))
        (define (verify file)
          (let ((actual (rt:sha256-of-file file)))
            (unless (equal? actual wanted)
              (error (format #f "iso build: ~a does not match the pinned digest (sha256 ~a); remove it or pass --guix-archive FILE with a verified copy"
                             file actual)
                     actual wanted))
            file))
        (cond
         ((or archive (file-exists? path))
          (unless (file-exists? path)
            (error "iso build: the Guix archive does not exist" path))
          (verify path)
          (format port "heks-vps: carrying Guix ~a from ~a~%"
                  (set:guix-version) path)
          path)
         (else
          (rt:mkdir-p (dirname path))
          (unless (rt:find-in-path "curl")
            (error "iso build: curl is needed to fetch the Guix archive; install curl, or pass --guix-archive FILE to carry a copy you already have"))
          (format port "heks-vps: downloading Guix ~a~%  ~a~%"
                  (set:guix-version)
                  (if (file-exists? partial)
                      (format #f "resuming the partial download at ~a" partial)
                      (format #f "into ~a; curl shows its progress below, a stalled connection is dropped after 60 seconds and retried" partial)))
          (force-output port)
          (let loop ((remaining urls) (tried '()))
            (if (null? remaining)
                (error (format #f "iso build: cannot download the Guix archive from any mirror (~a); ~a - or pass --guix-archive FILE to carry a copy you already have"
                               (string-join (reverse tried) ", ")
                               (if (file-exists? partial)
                                   (format #f "the partial download is kept at ~a and the next run resumes it" partial)
                                   "nothing was kept"))
                       (length tried))
                (let* ((url (car remaining))
                       (status
                        (begin
                          (format port "  ~a ~a~%"
                                  (if (file-exists? partial) "resuming from" "trying")
                                  url)
                          (force-output port)
                          (command-runner
                           (list "curl" "--fail" "--location" "--show-error"
                                 "--progress-bar"
                                 "--connect-timeout" "30"
                                 "--speed-limit" "1024" "--speed-time" "60"
                                 "--retry" "3" "--retry-delay" "5"
                                 "--continue-at" "-"
                                 "--output" partial
                                 url)))))
                  (cond
                   ((not (zero? status))
                    ;; The partial file is kept: the next mirror - or the next
                    ;; run - resumes the same bytes, because every mirror serves
                    ;; the same archive.
                    (loop (cdr remaining)
                          (cons (format #f "~a (curl exit ~a)" url status) tried)))
                   ((equal? (rt:sha256-of-file partial) wanted)
                    (when (file-exists? path)
                      (catch #t (lambda () (delete-file path)) (lambda args #f)))
                    (rename-file partial path)
                    (format port "heks-vps: downloaded Guix ~a from ~a and verified its digest~%"
                            (set:guix-version) url)
                    path)
                   (else
                    ;; A mirror served something else: never leave it at
                    ;; `.part' for the next run to fail its digest on.
                    (format port "heks-vps: ~a did not serve the pinned archive; trying the next mirror~%"
                            url)
                    (catch #t
                      (lambda ()
                        (when (file-exists? partial) (delete-file partial)))
                      (lambda args #f))
                    (loop (cdr remaining)
                          (cons (format #f "~a (wrong digest)" url) tried))))))))))))

;;; ====== The offline medium ======
;;
;; A medium built with `iso-offline?' carries what the install would otherwise
;; ask a network for: the target's packages as a local XBPS repository, the
;; release archives of the collection's tools and a tarball of each
;; application checkout.  The Guix archive is carried either way when
;; `enable-guix?'.  The provisioner copies those directories into the target's
;; /var/cache/heks-vps and the install jobs look there first, so a machine with
;; no network is provisioned to the end - the container images (application and
;; monitoring) are fetched by `pull-app-images' once the machine has a network,
;; `certbot-initial' is the one step that still wants a route, and both have
;; always been non-fatal.

(define (offline-target-packages kernel-package)
  "Return the packages the target's install and its first apply need.

The base install's list - `base-system', the kernel, dracut, grub, guile and
the UEFI GRUB (the medium does not know which firmware the target will boot
under, so both) - and `system-packages', which is what `apply' installs:
`nix' when enabled, the toolchain, the nonfree packages and the rest.
Duplicates are dropped: the closure the repository is resolved from does not
care which list named a package."
  (delete-duplicates
   (append (list "base-system" kernel-package "dracut" "grub" "guile"
                 "grub-x86_64-efi")
           (system-packages))
   string=?))

(define (sync-repository! source destination command-runner)
  "Copy the repository SOURCE into DESTINATION, linking files when it can.

The offline repository is kept in the build cache between builds and the medium
needs it under its own include tree: a hard link is the same bytes with no
copy, and a destination on another filesystem (or one that cannot be linked)
gets a copy instead."
  (rt:rm-rf destination)
  (rt:mkdir-p destination)
  (for-each
   (lambda (entry)
     (let* ((name (cdr entry))
            (from (join-path source name))
            (to (join-path destination name)))
       (catch #t
         (lambda () (link from to))
         (lambda args (rt:copy-file-mode from to #o644)))))
   (core:regular-file-entries source))
  (values))

(define* (carry-xbps-repository! #:key
                                 (destination "/heks-vps/xbps")
                                 (work "/tmp/heks-vps-iso")
                                 (cache-directory #f)
                                 (repository (set:iso-repository))
                                 (kernel-package (set:kernel-package))
                                 (proprietary (set:proprietary-packages))
                                 (keys-directory "/var/db/xbps/keys")
                                 (xbps-install (rt:find-in-path "xbps-install"))
                                 (xbps-rindex (rt:find-in-path "xbps-rindex"))
                                 (command-runner rt:run-command)
                                 (attempts 3)
                                 (port (current-output-port)))
  "Download the target's package closure into DESTINATION as an XBPS repository.

The closure is resolved for an empty root - `xbps-install -r' on a fresh
directory - so it is the set a machine starts from and not whatever the build
host happens to have installed.  `-D' downloads without installing, `-i'
keeps the build host's own repositories out of it, `-c' puts every downloaded
`.xbps' into the repository directory and `xbps-rindex -a' indexes that
directory as a local repository (`<arch>-repodata').  The build host's XBPS
keys are copied into the empty root first, so the repository's signature is
verified instead of the run stopping at a key-import prompt.

A transaction that fails is tried again, up to ATTEMPTS times, each time from
a fresh index.  Void's rolling repository moves several times a day and a CDN
edge can serve an index whose packages are not all in its pool yet: the run
then reports `failed to download <pkg> signature ... Not Found' and exits, and
one retry resolves the newer closure.  What is never retried is a repository
the keys do not match or no network at all - the sentence the last failure
raises says which repository it was and that the mirror may be behind.

With CACHE-DIRECTORY the repository itself lives there between builds: the
packages an earlier build downloaded are `-c' `xbps-install''s cache, so a
later build downloads only the versions that changed, versions the repository
has moved past are dropped by `xbps-rindex -r', and the medium's include tree
is filled from the cache (hard-linked when the two are on one filesystem).

With nonfree packages asked for (`proprietary-packages'), the nonfree
repository is added beside the configured one.  Returns the number of
packages carried.

XBPS-INSTALL and XBPS-RINDEX default to the two programs on PATH, looked up
when the call is made; a test that injects a command runner names them
itself, so the ordering and the argv are exercised on a machine that is not
Void."
  (let ((install xbps-install)
        (rindex xbps-rindex))
    (unless (and install rindex)
      (error "iso build: xbps-install and xbps-rindex are needed to carry an offline repository; build the medium on a Void host"))
    (let* ((root (join-path work "xbps-root"))
           (cached? (and cache-directory #t))
           (repo (if cached? cache-directory destination))
           (packages (offline-target-packages kernel-package)))
      (define (fresh-root!)
        "Lay down the empty root the closure is resolved against, and REPO."
        (rt:rm-rf root)
        (rt:mkdir-p (join-path root "var/db/xbps"))
        (unless cached?
          (rt:rm-rf repo))
        (rt:mkdir-p repo)
        (rt:copy-tree keys-directory (join-path root "var/db/xbps/keys")))
      (if (not (core:directory? keys-directory))
          (error (format #f "iso build: no XBPS repository keys at ~a; run `xbps-install -S' once on the build host so the repository it downloads from can be verified" keys-directory)))
      (format port "heks-vps: downloading the target's package closure (~a package(s) named)~%"
              (length packages))
      (when cached?
        (format port "heks-vps: reusing the packages already in ~a; only what changed is downloaded~%"
                repo))
      (force-output port)
      (let resolve ((attempt 1))
        (fresh-root!)
        (let ((status
               (command-runner
                (append (list install "-S" "-y" "-D" "-i"
                              "-r" root "-c" repo
                              "-R" repository)
                        (if (null? proprietary)
                            '()
                            (list "-R" (string-append
                                        (string-trim-right repository #\/)
                                        "/nonfree")))
                        packages))))
          (rt:rm-rf root)
          (cond
           ((zero? status) #t)
           ((< attempt attempts)
            (format port
                    "heks-vps: the closure did not download (xbps-install exit ~a); resolving it again from a fresh index (attempt ~a of ~a) - a mirror that is mid-sync serves an index of packages its pool does not have yet~%"
                    status (+ attempt 1) attempts)
            (force-output port)
            (resolve (+ attempt 1)))
           (else
            (error (format #f "iso build: could not download the target package closure from ~a (xbps-install exit ~a, ~a attempt(s)); a mirror whose index is ahead of its pool does this, so try another repository with --repository URL or as iso-repository (repo-fastly, repo-de and repo-fi are usually faster too), or run the build again once the mirror has caught up"
                           repository status attempts))))))
      (let* ((files (filter (lambda (name) (string-suffix? ".xbps" name))
                            (catch #t
                              (lambda () (scandir repo))
                              (lambda args '()))))
             (index-status (if (null? files)
                               1
                               (command-runner
                                (append (list rindex "-a")
                                        (map (lambda (name)
                                               (join-path repo name))
                                             files))))))
        (unless (and (pair? files) (zero? index-status))
          (error "iso build: could not index the offline repository" (length files)))
        (when cached?
          ;; A rolling repository has moved to newer versions: drop the ones no
          ;; package index asks for any more so the cache neither grows without
          ;; end nor carries two versions of a package on the medium.
          (command-runner (list rindex "-r" repo)))
        (unless (any (lambda (name) (string-suffix? "-repodata" name))
                     (scandir repo))
          (error "iso build: the offline repository has no repodata" repo))
        (when cached?
          (sync-repository! repo destination command-runner))
        (format port "heks-vps: carried the target's package closure as a local repository in ~a~%"
                destination)
        (length files)))))

(define* (carry-verified-downloads! entries destination-directory
                                    #:key
                                    (cache-directory #f)
                                    (command-runner rt:run-command)
                                    (port (current-output-port)))
  "Download ENTRIES into DESTINATION-DIRECTORY, each verified by its SHA-256.

Each entry is (NAME FILENAME URL SHA256).  A file already there whose digest
matches is kept; anything else is downloaded to FILENAME.part (resumable, with
curl's progress bar and the same stall guard as the Guix archive) and renamed
into place only after its digest matched.  The digest is what makes a release
archive from GitHub or a CDN trusted for content, as it is when the install
job fetches one itself.

With CACHE-DIRECTORY the verified archives live there between builds and are
copied into DESTINATION-DIRECTORY from it: a build whose cache already holds a
release fetches nothing, and a fresh work directory costs a copy rather than
the download.  The digest is checked either way.  Returns the number of
entries."
  (let ((cache (or cache-directory destination-directory)))
    (rt:mkdir-p destination-directory)
    (rt:mkdir-p cache)
    (for-each
     (lambda (entry)
       (let* ((name (car entry))
              (filename (cadr entry))
              (url (caddr entry))
              (digest (string-downcase (cadddr entry)))
              (cached (join-path cache filename))
              (path (join-path destination-directory filename))
              (partial (string-append cached ".part")))
         (define (deliver!)
           "Copy the verified archive into the medium's include tree."
           (unless (string=? cached path)
             (rt:copy-file-mode cached path #o644)))
         (if (and (file-exists? cached)
                  (equal? (rt:sha256-of-file cached) digest))
             (begin
               (deliver!)
               (format port "heks-vps: carrying ~a from ~a~%" name path)
               (force-output port))
             (begin
               (format port "heks-vps: downloading ~a from ~a~%" name url)
               (force-output port)
               (let ((status (command-runner
                              (list "curl" "--fail" "--location" "--show-error"
                                    "--progress-bar"
                                    "--connect-timeout" "30"
                                    "--speed-limit" "1024" "--speed-time" "60"
                                    "--retry" "3" "--retry-delay" "5"
                                    "--continue-at" "-"
                                    "--output" partial
                                    url))))
                 (unless (zero? status)
                   (error (format #f "iso build: cannot download ~a from ~a (curl exit ~a); the partial file is kept at ~a"
                                  name url status partial)
                          status))
                 (let ((actual (rt:sha256-of-file partial)))
                   (unless (equal? actual digest)
                     (catch #t (lambda () (delete-file partial)) (lambda args #f))
                     (error (format #f "iso build: ~a does not match the pinned digest (sha256 ~a)"
                                    name actual)
                            actual digest)))
                 (when (file-exists? cached)
                   (catch #t (lambda () (delete-file cached)) (lambda args #f)))
                 (rename-file partial cached)
                 (deliver!))))))
     entries)
    (length entries)))

(define* (carry-app-checkouts! repositories destination #:key
                                (work "/tmp/heks-vps-iso")
                                (cache-directory #f)
                                (command-runner rt:run-command)
                                (port (current-output-port)))
  "Carry each application checkout as a tarball in DESTINATION.

Each tarball is a shallow clone with its `.git' - the files and the commit,
not the history - which the target's `apps clone' unpacks instead of cloning.
A checkout that cannot be cloned or archived is reported and skipped: the
install's own clone step is non-fatal for the same reason, and a medium that
is missing one application is still a medium.  Returns the number carried.

With CACHE-DIRECTORY each repository is a shallow checkout kept there between
builds: a build after the first updates that checkout to the commit the remote
answers with (`git fetch --depth 1') instead of cloning the repository again,
so only what changed travels.  The tarball is still made from the checkout, and
a checkout that cannot be fetched is reported and skipped like a clone that
failed."
  (rt:mkdir-p destination)
  (when cache-directory (rt:mkdir-p cache-directory))
  (let loop ((rest repositories) (carried 0) (failed 0))
    (if (null? rest)
        (begin
          (format port "heks-vps: carried ~a application checkout(s)~a~%"
                  carried
                  (if (> failed 0)
                      (format #f " (~a could not be carried)" failed)
                      ""))
          carried)
        (let* ((name (caar rest))
               (url (cdar rest))
               (tarball (join-path destination (string-append name ".tar.gz")))
               (cached? (and cache-directory #t))
               (checkout (if cached?
                             (join-path cache-directory name)
                             (join-path work "apps" name)))
               (clone-failed
                (if (and cached?
                         (core:directory? (string-append checkout "/.git")))
                    ;; Already a checkout: point it at the URL this tree names
                    ;; and bring it to the commit the remote answers with.  The
                    ;; cached clone is this build's own, so git may read it as
                    ;; root without the safe.directory refusal.
                    (let* ((safe (list "git" "-c" "safe.directory=*" "-C" checkout))
                           (set-url (command-runner
                                     (append safe (list "remote" "set-url"
                                                        "origin" url))))
                           (fetch (if (zero? set-url)
                                      (command-runner
                                       (append
                                        (list "git"
                                              "-c" "http.lowSpeedLimit=1000"
                                              "-c" "http.lowSpeedTime=60"
                                              "-c" "safe.directory=*"
                                              "-C" checkout)
                                        (list "fetch" "--depth" "1" "origin"
                                              "HEAD")))
                                      1))
                           (reset (if (zero? fetch)
                                      (command-runner
                                       (append safe (list "reset" "--hard"
                                                          "FETCH_HEAD")))
                                      1)))
                      (if (zero? reset)
                          (begin
                            (command-runner (append safe (list "clean" "-fdx")))
                            #f)
                          reset))
                    (begin
                      (rt:rm-rf checkout)
                      (rt:mkdir-p (dirname checkout))
                      (let ((clone-status
                             (command-runner
                              (rt:git-clone-argv url checkout #:depth 1))))
                        (if (zero? clone-status)
                            #f
                            (begin
                              (rt:rm-rf checkout)
                              clone-status)))))))
          (if clone-failed
              (begin
                (format (current-error-port)
                        "heks-vps: could not clone ~a from ~a (exit ~a); not carried~%"
                        name url clone-failed)
                (loop (cdr rest) carried (+ failed 1)))
              (let ((tar-status (command-runner
                                 (list "tar" "-czf" tarball "-C" checkout "."))))
                (unless cached? (rt:rm-rf checkout))
                (if (zero? tar-status)
                    (loop (cdr rest) (+ carried 1) failed)
                    (begin
                      (format (current-error-port)
                              "heks-vps: could not archive ~a (exit ~a); not carried~%"
                              name tar-status)
                      (catch #t
                        (lambda ()
                          (when (file-exists? tarball) (delete-file tarball)))
                        (lambda args #f))
                      (loop (cdr rest) carried (+ failed 1))))))))))

(define* (carry-offline-payload! #:key
                                 (include "/tmp/heks-vps-iso/include")
                                 (work "/tmp/heks-vps-iso")
                                 (cache-directory #f)
                                 (repository (set:iso-repository))
                                 (kernel-package (set:kernel-package))
                                 (command-runner rt:run-command)
                                 (port (current-output-port)))
  "Put everything the install needs on the medium, under INCLUDE.

Writes, under <include>/heks-vps/: `xbps' (the local repository), `tools'
(the pinned collection-tool release archives) and `apps' (the checkout
tarballs).  Returns 0; a failure to carry something is an error except for an
application checkout, which is reported and skipped.

With CACHE-DIRECTORY what each of those carries comes from its own directory
under the build cache (`xbps', `downloads', `apps') when it is already there,
so only what changed is fetched from the network."
  (let ((base (join-path include "heks-vps"))
        (cache (lambda (name)
                 (and cache-directory (join-path cache-directory name)))))
    (rt:mkdir-p base)
    (carry-xbps-repository!
     #:destination (join-path base "xbps")
     #:work work
     #:cache-directory (cache "xbps")
     #:repository repository
     #:kernel-package kernel-package
     #:command-runner command-runner
     #:port port)
    (carry-verified-downloads! (collection-tool-archive-entries)
                               (join-path base "tools")
                               #:cache-directory (cache "downloads")
                               #:command-runner command-runner
                               #:port port)
    (carry-app-checkouts! (set:application-repositories)
                          (join-path base "apps")
                          #:work work
                          #:cache-directory (cache "apps")
                          #:command-runner command-runner
                          #:port port)
    (format port "heks-vps: the medium carries what the install needs; provisioning it needs no network~%")
    0))

(define* (build-iso-command arguments #:key
                            (port (current-output-port))
                            (uid (getuid))
                            (command-runner rt:run-command)
                            (default-work-dir
                             (format #f "/tmp/heks-vps-iso-~a" (getpid))))
  "Run the ISO build command and return its exit status."
  (let ((parsed (parse-iso-build-options arguments)))
    (cond
     ((and (list? parsed) (assoc 'help parsed))
      (display "Usage: heks-vps iso build [OPTIONS]\n\nWith no options the build takes its disk, after-action, repository and SSH\nkeys from config.scm (iso-target-disk, iso-after-action, iso-repository,\niso-ssh-key-files), so `sudo maak iso-build' needs nothing after it.\n\n  -o, --output FILE       ISO output path (default dist/heks-vps-<version>.iso,\n                          the version being `git describe --tags --dirty')\n      --disk DEVICE       target disk on the new machine (default auto)\n      --repository URL    Void XBPS repository\n      --ssh-key FILE      add a public key file for root and the admin user,\n                          beside the keys in iso-ssh-key-files\n      --after ACTION      reboot, poweroff or none (default reboot)\n      --work-dir DIR      keep build files under DIR\n      --cache-dir DIR     keep what builds reuse (void-mklive's XBPS caches, the\n                          Guix archive, release archives, application checkouts\n                          and the offline repository) under DIR\n                          (default: iso-cache-directory)\n      --guix-archive FILE carry this Guix binary archive instead of downloading\n                          the pinned release (only with `enable-guix?')\n"
               port)
      0)
     ((string? parsed)
      (format (current-error-port) "heks-vps iso build: ~a~%" parsed)
      2)
     (else
      (if (not (zero? uid))
          (begin
            (format (current-error-port)
                    "heks-vps iso build: run as root (mklive mounts and chroots)~%")
            1)
          (let* ((output (option-ref parsed 'output (iso-default-output)))
                 (disk (option-ref parsed 'disk (set:iso-target-disk)))
                 (repository (option-ref parsed 'repository (set:iso-repository)))
                 (after-string (option-ref parsed 'after
                                           (symbol->string (set:iso-after-action))))
                 (after (string->symbol after-string))
                 (key-files (filter-map
                             (lambda (entry)
                               (and (eq? (car entry) 'ssh-key) (cdr entry)))
                             parsed))
                 (keys (append-map read-key-file key-files))
                 (guix-option (option-ref parsed 'guix-archive (set:guix-archive)))
                 (guix-file (and guix-option
                                 (if (string-prefix? "/" guix-option)
                                     guix-option
                                     (join-path (getcwd) guix-option))))
                 (work-option (option-ref parsed 'work-dir default-work-dir))
                 (work (if (string-prefix? "/" work-option)
                           work-option
                           (join-path (getcwd) work-option)))
                 (cache-option (option-ref parsed 'cache-dir #f))
                 (cache-root
                  (if cache-option
                      (if (string-prefix? "/" cache-option)
                          cache-option
                          (join-path (getcwd) cache-option))
                      (set:iso-cache-directory)))
                 (include (join-path work "include"))
                 (cache (join-path cache-root "cache"))
                 (host-cache (join-path cache-root "host-cache"))
                 (mklive-dir (join-path work "mklive"))
                 (output-path (if (string-prefix? "/" output)
                                  output
                                  (join-path (getcwd) output)))
                 (keep-work? (assoc 'work-dir parsed)))
            (if (not (member after '(reboot poweroff none)))
                (begin
                  (format (current-error-port)
                          "heks-vps iso build: --after must be reboot, poweroff or none~%")
                  2)
                (begin
                  (rt:mkdir-p (dirname output-path))
                  (rt:mkdir-p work)
                  (rt:mkdir-p cache-root)
                  (let* ((guix-archive (carry-guix-archive!
                                        #:archive guix-file
                                        #:work cache-root
                                        #:command-runner command-runner
                                        #:port port))
                         (count (render-iso include
                                           #:ssh-keys keys
                                           #:target-disk disk
                                           #:after-action after
                                           #:repository repository
                                           #:guix-archive guix-archive)))
                    (format port "heks-vps: rendered ~a ISO include entries under ~a~%"
                            count include)
                    (format port "heks-vps: build cache is ~a~%" cache-root)
                    (when (set:iso-offline?)
                      (format port "heks-vps: carrying the offline payload (packages, tools, application checkouts)~%")
                      (force-output port)
                      (carry-offline-payload! #:include include
                                              #:work work
                                              #:cache-directory cache-root
                                              #:repository repository
                                              #:kernel-package (set:kernel-package)
                                              #:command-runner command-runner
                                              #:port port)))
                  (if (or (file-exists? mklive-dir)
                          (zero? (command-runner
                                  (list "git" "clone" "--depth" "1" mklive-url
                                        mklive-dir))))
                      #t
                      (error "heks-vps iso build: cannot clone void-mklive"))
                  (unless (zero? (command-runner
                                  (list "git" "-C" mklive-dir "fetch" "--depth" "1"
                                        "origin" mklive-commit)))
                    (command-runner (list "git" "-C" mklive-dir "fetch" "origin")))
                  (let ((status (command-runner
                                 (list "git" "-C" mklive-dir "checkout" mklive-commit))))
                    (unless (zero? status)
                      (error "heks-vps iso build: cannot check out pinned void-mklive")))
                  (format port "heks-vps: building ~a from heks-vps ~a with void-mklive ~a~%"
                          output-path (iso-version) mklive-commit)
                  (let* ((original (getcwd))
                         ;; void-mklive's own variable, and the one the medium's
                         ;; boot menu is themed through: it is the picture its
                         ;; GRUB menu draws behind the entries
                         ;; (`background_image') and the one its ISOLINUX menu
                         ;; draws as its background.  It is the rain the installed
                         ;; system's theme draws, so a medium and the machine it
                         ;; installs boot over the same picture; the medium's
                         ;; menu itself stays void-mklive's own, the way
                         ;; heks-linux's medium does, and the full theme is what
                         ;; the machine it installs gets.
                         (splash (join-path (project-root) (grub-background-source)))
                         (old-splash (getenv "SPLASH_IMAGE"))
                         (build-status
                          (dynamic-wind
                            (lambda ()
                              (chdir mklive-dir)
                              (setenv "SPLASH_IMAGE" splash))
                            (lambda ()
                              (format port "heks-vps: the boot menu draws ~a~%"
                                      splash)
                              (command-runner
                               (list "bash" (join-path mklive-dir "mklive.sh")
                                     "-a" "x86_64"
                                     "-o" output-path
                                     "-I" include
                                     "-c" cache
                                     "-H" host-cache
                                     ;; One argument: `void-mklive' splits the
                                     ;; package list on whitespace.  Guile runs
                                     ;; the live provisioning service and the
                                     ;; rest is the console a medium that boots
                                     ;; with a driver problem is rescued with -
                                     ;; see `live-packages'.
                                     "-p" (string-join (live-packages) " ")
                                     "-S" "dhcpcd"
                                     "-C" (string-join (iso-kernel-arguments) " ")
                                     "-T" (format #f "heks-vps provision ~a"
                                                  (iso-version))
                                     "-r" repository)))
                            (lambda ()
                              (chdir original)
                              (if old-splash
                                  (setenv "SPLASH_IMAGE" old-splash)
                                  (unsetenv "SPLASH_IMAGE"))))))
                    (if (zero? build-status)
                        (format port "heks-vps: wrote ~a~%" output-path)
                        (format (current-error-port)
                                "heks-vps iso build: void-mklive failed (exit ~a)~%"
                                build-status))
                    (if (and (zero? build-status) (not keep-work?))
                        (rt:rm-rf work)
                        (format port "heks-vps: kept work directory ~a~%" work))
                    build-status)))))))))

;;; iso.scm ends here
