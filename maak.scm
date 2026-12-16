;; heks-vps - repository tasks for maak
;;
;; SPDX-License-Identifier: MIT
;; Copyright © Josep Bigorra <jjbigorra@gmail.com>

;;; Commentary:
;;
;; Tasks for the heks-vps checkout.  Run `maak` with no arguments to list
;; them, or `maak TASK [ARGS]`.  Every task changes to the checkout root
;; before it runs, so `maak -C src render` works the same as `maak render`.
;;
;; The tests use Veritas from /usr/share/guile/site/3.0 when it is
;; installed there, or from $VERITAS_SOURCE (default /tmp/veritas/src) in
;; another checkout.  Staging tasks create temporary fixture secrets when
;; neither $HEKS_VPS_SECRETS nor all four files in /etc/secrets exist.

;;; Code:

(define-module (maak)
  #:declarative? #t
  #:use-module (ice-9 format)
  #:use-module (ice-9 ftw)
  #:use-module (ice-9 regex)
  #:use-module (ice-9 textual-ports)
  #:use-module (srfi srfi-1)
  #:use-module (srfi srfi-13)
  #:use-module ((maak maak) #:select (run log-info log-error task-error
                                           list-tasks))
  #:use-module ((maak shell) #:select (capture which))
  #:export (default test check render stage iso-render iso-build secrets
            audit version version-check release fmt help))

;;; ====== Repository helpers ======

(define (repository-root)
  "Return the directory holding this maak file."
  (or (and=> (current-filename) dirname)
      (getcwd)))

(unless (string=? (getcwd) (repository-root))
  (chdir (repository-root)))

(define (read-text path)
  "Read PATH as UTF-8, independent of the process locale."
  (call-with-input-file path
    (lambda (port)
      (set-port-encoding! port "UTF-8")
      (get-string-all port))))

(define (write-text path text)
  "Write TEXT to PATH as UTF-8, independent of the process locale."
  (call-with-output-file path
    (lambda (port)
      (set-port-encoding! port "UTF-8")
      (display text port)))
  path)

(define (remove-tree path)
  (catch #t
    (lambda ()
      (cond
       ((not (file-exists? path)) #t)
       ((eq? (stat:type (lstat path)) 'directory)
        (for-each (lambda (name)
                    (unless (member name '("." ".."))
                      (remove-tree (string-append path "/" name))))
                  (scandir path))
        (rmdir path))
       (else (delete-file path)))
      #t)
    (lambda args #f)))

(define (tree-files root)
  "Return every regular file below ROOT."
  (if (not (file-exists? root))
      '()
      (append-map
       (lambda (name)
         (let ((path (string-append root "/" name)))
           (cond
            ((member name '("." "..")) '())
            ((eq? (stat:type (lstat path)) 'directory)
             (tree-files path))
            ((eq? (stat:type (lstat path)) 'regular)
             (list path))
            (else '()))))
       (sort (catch #t (lambda () (scandir root)) (lambda args '()))
             string<?))))

(define fixture-secret-names
  '("mpd-admin" "mpd-read" "icecast-source" "icecast-admin"))

(define (secrets-present-in? directory)
  (every (lambda (name)
           (file-exists? (string-append directory "/" name)))
         fixture-secret-names))

(define (create-fixture-secrets)
  (let ((directory (format #f "/tmp/heks-vps-maak-secrets-~a-~a"
                           (getpid) (current-time))))
    (mkdir directory #o700)
    (for-each
     (lambda (name)
       (let ((path (string-append directory "/" name)))
         (call-with-output-file path
           (lambda (port) (format port "fixture-~a~%" name)))
         (chmod path #o600)))
     fixture-secret-names)
    directory))

(define (run-with-secrets thunk)
  "Run THUNK with fixture secrets when no real secrets are available."
  (if (or (getenv "HEKS_VPS_SECRETS")
          (secrets-present-in? "/etc/secrets"))
      (thunk)
      (let ((fixture (create-fixture-secrets))
            (previous (getenv "HEKS_VPS_SECRETS")))
        (dynamic-wind
          (lambda () (setenv "HEKS_VPS_SECRETS" fixture))
          thunk
          (lambda ()
            (if previous
                (setenv "HEKS_VPS_SECRETS" previous)
                (unsetenv "HEKS_VPS_SECRETS"))
            (remove-tree fixture))))))

;;; ====== Version and release helpers ======

(define package-name "heks-vps")
(define version-source "src/heks-vps/prelude.scm")
(define version-pattern
  "\\(define heks-vps-version \"([0-9]+\\.[0-9]+\\.[0-9]+)\"\\)")
(define changelog-file "CHANGELOG.org")

(define (current-version)
  (let ((found (string-match version-pattern
                             (read-text version-source))))
    (if found
        (match:substring found 1)
        (task-error "Could not find heks-vps-version in ~a"
                    #:args (list version-source)))))

(define (valid-version? version)
  (and (string? version)
       (string-match "^[0-9]+\\.[0-9]+\\.[0-9]+$" version)
       #t))

(define (has-version-heading? text version)
  (let ((needle (string-append "* v" version)))
    (let loop ((start 0))
      (let ((hit (string-contains text needle start)))
        (if (not hit)
            #f
            (let* ((after (+ hit (string-length needle)))
                   (next (if (< after (string-length text))
                             (string-ref text after)
                             #\newline)))
              (if (member next '(#\space #\tab #\newline #\return))
                  #t
                  (loop (+ hit 1)))))))))

(define (ensure-changelog! version notes)
  (let* ((text (if (file-exists? changelog-file)
                   (read-text changelog-file)
                   "#+TITLE: Changelog\n\n"))
         (notes-text (if notes
                         (string-trim-both
                          (if (file-exists? notes) (read-text notes) notes))
                         #f)))
    (if (has-version-heading? text version)
        text
        (begin
          (when (or (not notes-text) (string-null? notes-text))
            (task-error "CHANGELOG.org has no entry for v~a"
                        #:args (list version)
                        #:hint "Pass release notes: maak release VERSION \"notes\""))
          (let* ((date (string-trim-both (capture "date +%Y-%m-%d")))
                 (body (if (string-prefix? "-" notes-text)
                           notes-text
                           (string-append "- " notes-text)))
                 (entry (format #f "* v~a — ~a\n~a\n\n" version date body))
                 (first-heading (string-contains text "\n* "))
                 (updated (if first-heading
                              (string-append
                               (substring text 0 (+ first-heading 1))
                               entry
                               (substring text (+ first-heading 1)))
                              (string-append text entry))))
            (write-text changelog-file updated)
            updated)))))

(define (changelog-section version)
  (if (not (file-exists? changelog-file))
      #f
      (let* ((text (read-text changelog-file))
             (needle (string-append "* v" version))
             (hit (string-contains text needle)))
        (if (not hit)
            #f
            (let* ((line-end (or (string-index text #\newline hit)
                                 (string-length text)))
                   (rest (if (< line-end (string-length text))
                             (substring text (+ line-end 1))
                             ""))
                   (next (let loop ((position 0))
                           (let ((newline (string-index rest #\newline position)))
                             (if (not newline)
                                 #f
                                 (let ((after (+ newline 1)))
                                   (if (and (< after (string-length rest))
                                            (char=? (string-ref rest after) #\*))
                                       newline
                                       (loop after))))))))
              (string-trim-both
               (if next (substring rest 0 next) rest)))))))

(define (write-version! version)
  (let* ((text (read-text version-source))
         (found (string-match version-pattern text)))
    (if (not found)
        (task-error "Could not find heks-vps-version in ~a"
                    #:args (list version-source))
        (let ((updated (string-append
                        (substring text 0 (match:start found 1))
                        version
                        (substring text (match:end found 1)))))
          (unless (string=? text updated)
            (write-text version-source updated))))))

;;; ====== Tasks ======

(define (default)
  "List the available tasks."
  (list-tasks))

(define (help)
  "List the available tasks."
  (list-tasks))

(define (version)
  "Print the version recorded in the checkout."
  (log-info "~a ~a" package-name (current-version)))

(define (version-check)
  "Check that prelude.scm and CHANGELOG.org agree on the version."
  (let ((version (current-version)))
    (unless (and (file-exists? changelog-file)
                 (has-version-heading? (read-text changelog-file) version))
      (task-error "CHANGELOG.org has no entry for v~a"
                  #:args (list version)
                  #:hint "Add one, or run `maak release' with notes."))
    (log-info "~a ~a matches prelude.scm and CHANGELOG.org."
              package-name version)))

(define (veritas-source-directory)
  (let ((candidates
         (append (if (getenv "VERITAS_SOURCE")
                     (list (getenv "VERITAS_SOURCE"))
                     '())
                 (list "/tmp/veritas/src" "/usr/share/guile/site/3.0"))))
    (or (find (lambda (directory)
                (file-exists? (string-append directory "/veritas/veritas.scm")))
              candidates)
        (task-error "Veritas was not found"
                    #:hint "Install Veritas into /usr/share/guile/site/3.0 or set VERITAS_SOURCE to its src directory."))))

(define (test)
  "Run the Veritas unit suites in separate Guile processes."
  (let ((veritas (veritas-source-directory))
        (specs '("cve-security-spec" "render-spec" "install-spec"
                 "root-paths-spec" "provision-spec")))
    (for-each
     (lambda (spec)
       (log-info "Running ~a" spec)
       (run (list "env" "GUILE_AUTO_COMPILE=0" "guile" "--no-auto-compile"
                  "-L" "src" "-L" "test" "-L" veritas
                  "-L" "/usr/share/guile/site/3.0"
                  "-c" (format #f "((@ (veritas unit ~a) spec))" spec))))
     specs)))

(define (source-module-names)
  "Return the module names discovered in src/heks-vps."
  (map (lambda (filename) (string-drop-right filename 4))
       (filter (lambda (filename) (string-suffix? ".scm" filename))
               (sort (scandir "src/heks-vps") string<?))))

(define (module-load-check)
  "Load every module under src/heks-vps in a fresh Guile process."
  (for-each
   (lambda (module)
     (log-info "Loading (heks-vps ~a)" module)
     (run (list "env" "GUILE_AUTO_COMPILE=0" "guile" "--no-auto-compile"
                "-L" "src" "-c"
                (format #f "(use-modules (heks-vps ~a))" module))))
   (source-module-names)))

(define (parse-repository-file path)
  "Read PATH with Guile's reader to check its Scheme syntax."
  (log-info "Parsing ~a" path)
  (run (list "env" "GUILE_AUTO_COMPILE=0" "guile" "--no-auto-compile"
             "-c"
             (format #f "(call-with-input-file ~s (lambda (p) (let r () (let ((x (read p))) (unless (eof-object? x) (r))))))"
                     path))))

(define (parse-repository-files)
  (for-each parse-repository-file
            '("config.scm" "maak.scm" "bin/heks-vps")))

(define (render . args)
  "List the install plan or print one planned file.
Arguments are passed to `bin/heks-vps render`."
  (run (append (list "./bin/heks-vps" "render") args)))

(define (stage . args)
  "Stage the install plan under /tmp/heks-vps-stage by default.
Arguments are passed to `bin/heks-vps stage`.  Fixture secrets are used when
no real secrets directory is present."
  (run-with-secrets
   (lambda ()
     (run (append (list "./bin/heks-vps" "stage") args)))))

(define (iso-render . args)
  "Render the live ISO include tree (no root needed).
With no arguments this renders what `config.scm' says: the target disk, the
after-action, the Void repository and every public key file in
`iso-ssh-key-files'.  A directory argument writes the tree there instead of
under /tmp/heks-vps-iso; arguments after `--' are passed to
`bin/heks-vps iso render'."
  (run (append (list "./bin/heks-vps" "iso" "render") args)))

(define (iso-build . args)
  "Build the unattended provisioning ISO (needs root).
With no arguments this builds what `config.scm' says - `iso-target-disk'
(auto), `iso-after-action' (reboot), the Void repository and the public keys
in `iso-ssh-key-files' - so `sudo maak iso-build' is the whole instruction and
the medium needs nothing typed after it.

Arguments after `--' are passed to `bin/heks-vps iso build' and override those
for one build:

  sudo maak iso-build -- --disk /dev/sda --after poweroff --ssh-key ~/.ssh/other.pub"
  (run (append (list "./bin/heks-vps" "iso" "build") args)))

(define (secrets . args)
  "Run a secrets subcommand, usually `maak secrets bootstrap`."
  (run (append (list "./bin/heks-vps" "secrets") args)))

(define (audit)
  "Run the security audit and write its Prometheus textfile."
  (run (list "./bin/heks-vps" "audit")))

(define (check)
  "Run the test suites, load every module, parse the repository Scheme files,
a render smoke check, an ISO include render and the version check."
  (test)
  (module-load-check)
  (parse-repository-files)
  (run (list "./bin/heks-vps" "render") #:dev-null? #t)
  (let ((directory (format #f "/tmp/heks-vps-check-iso-~a" (getpid))))
    (dynamic-wind
      (lambda () #t)
      (lambda ()
        (run (list "./bin/heks-vps" "iso" "render" directory)
             #:dev-null? #t))
      (lambda () (remove-tree directory))))
  (version-check))

(define (fmt)
  "Format every Scheme file with `guix style -f`."
  (let ((guix (which "guix")))
    (unless guix
      (task-error "guix is not installed"
                  #:hint "Install GNU Guix to run `maak fmt`."))
    (for-each
     (lambda (file)
       (log-info "Formatting ~a" file)
       (run (list guix "style" "-f" file)))
     (append (tree-files "src")
             (tree-files "test")
             (list "config.scm" "maak.scm")))))

(define (git-tag-exists? tag)
  (not (string-null?
        (string-trim-both
         (capture (format #f "git tag --list ~a" tag))))))

(define (remote-tag-exists? tag)
  (catch #t
    (lambda ()
      (not (string-null?
            (string-trim-both
             (capture (format #f "git ls-remote --tags origin refs/tags/~a"
                              tag))))))
    (lambda args
      (task-error "release: cannot check remote tags"
                  #:hint "Check the origin remote and network access."))))

(define (gh-ready?)
  (and (which "gh")
       (catch #t
         (lambda () (capture "gh auth status >/dev/null 2>&1") #t)
         (lambda args #f))))

(define (release . args)
  "Cut and publish a release.
Usage: maak release [VERSION [NOTES]]
VERSION defaults to the version in src/heks-vps/prelude.scm.  NOTES is a
sentence or the path of a notes file and fills a missing CHANGELOG entry and
the GitHub release.  The worktree must be clean.  The task runs the full
check, commits, tags vVERSION, pushes the branch and tag, and creates the
GitHub release with gh."
  (when (not (string-null? (string-trim-both (capture "git status --porcelain"))))
    (task-error "release: the worktree is not clean"
                #:hint "Commit or stash your changes first."))
  (let* ((version (if (pair? args) (car args) (current-version)))
         (notes (if (and (pair? args) (pair? (cdr args)))
                    (cadr args)
                    #f)))
    (unless (valid-version? version)
      (task-error "release: ~a is not a version of the form X.Y.Z"
                  #:args (list version)))
    (let ((tag (format #f "v~a" version)))
      (when (git-tag-exists? tag)
        (task-error "release: ~a already exists"
                    #:args (list tag)
                    #:hint "Bump the version and try again."))
      (when (remote-tag-exists? tag)
        (task-error "release: ~a already exists on origin"
                    #:args (list tag)
                    #:hint "Fetch tags or bump the version."))
      (unless (gh-ready?)
        (task-error "release: gh is not installed or not authenticated"
                    #:hint "Install GitHub CLI and run `gh auth login`."))
      (write-version! version)
      (ensure-changelog! version notes)
      (version-check)
      (check)
      (run (list "git" "add" version-source changelog-file))
      (run (list "git" "commit" "--allow-empty"
                 "-m" (format #f "chore: Release v~a" version)))
      (run (list "git" "tag" "-a" tag
                 "-m" (format #f "~a ~a" package-name version)))
      (let* ((branch (string-trim-both
                      (capture "git rev-parse --abbrev-ref HEAD")))
             (body (or (changelog-section version)
                       notes
                       (format #f "~a ~a" package-name version))))
        (run (list "git" "push" "origin" branch))
        (run (list "git" "push" "origin" tag))
        (run (list "gh" "release" "create" tag
                   "--verify-tag"
                   "--title" (format #f "~a ~a" package-name version)
                   "--notes" body))
        (log-info "Released ~a ~a." package-name version)))))

;;; maak.scm ends here
