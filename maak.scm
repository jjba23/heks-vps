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
;; The gate - the suites, the module loads, the parse of the tree's own
;; Scheme and the renders - runs in the shell `channels.scm' and `manifest.scm'
;; pin, through `guix time-machine --channels=channels.scm -- shell -m
;; manifest.scm': the Guile and the Veritas that judge this tree are the
;; releases the channel names, not whatever the machine has installed.  The
;; tasks that act on a host - `stage', `iso-build', `secrets', `audit' - run
;; the checkout's own launcher, because they run where no Guix is pinned.
;;
;; Staging tasks create temporary fixture secrets when neither
;; $HEKS_VPS_SECRETS nor all four files in /etc/secrets exist.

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
                                           list-tasks dry-run?))
  #:use-module ((maak shell) #:select (capture which))
  #:use-module ((maak shell) #:select (home-dir require-command shell-quote
                                          with-directory write-file))
  #:use-module ((maak dsl) #:select (mkdir-p with-load-path time-machine
                                            time-machine-manifest-shell))
  #:export (default test check render stage iso-render iso-build secrets
            audit demo-gif version version-check release fmt help backup-fetch))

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

;;; ====== Storage Box backups ======

;; The Storage Box answers on the SSH alias config.scm names, behind a
;; restricted shell: `ls' and `scp' are allowed and shell syntax is not, so
;; every remote command here is one `ls' word list and the filtering happens in
;; Guile.  Nothing in this section reads a backup: the archives stay encrypted
;; and the passphrase (/root/.backup-password) never leaves the host.

(define storage-settings-module '(heks-vps settings))
(define storage-ssh-options '("-o" "BatchMode=yes" "-o" "ConnectTimeout=20"))
(define storage-archive-directory "archive")
(define storage-local-directory "Downloads/heks-vps-backups")

(define (heks-vps-setting name)
  "Return the current value of the (heks-vps settings) parameter NAME.

The module is resolved from src/ rather than imported: importing it into this
one would put two hundred settings names in the namespace maak lists tasks
from."
  (let* ((interface (with-load-path (list "src")
                      (lambda ()
                        (resolve-interface storage-settings-module))))
         (variable (module-variable interface name)))
    (unless variable
      (task-error "~a has no setting named ~a"
                  #:args (list storage-settings-module name)))
    ((variable-ref variable))))

(define (load-heks-vps-config!)
  "Load config.scm so the settings carry what the checkout declares.

Settings are SRFI-39 parameters, so loading config.scm is enough for every
reader - this file included - to see the Storage Box alias, the remote backup
root and `backup-projects' the way the checkout configures them.  It is loaded
in a private module so its own `use-modules' does not import the whole settings
module here."
  (let ((file (string-append (repository-root) "/config.scm")))
    (unless (file-exists? file)
      (task-error "config.scm was not found in ~a"
                  #:args (list (repository-root))))
    (with-load-path (list "src")
      (lambda ()
        (save-module-excursion
         (lambda ()
           (set-current-module (make-fresh-user-module))
           ;; primitive-load rather than load: this module is declarative, and
           ;; the compiler warns that load may define at run time.
           (primitive-load file)))))))

(define (storage-command alias remote)
  "Return the shell line that runs REMOTE on the Storage Box behind ALIAS."
  (string-join (append (list "ssh") storage-ssh-options
                       (list (shell-quote alias) (shell-quote remote)))
               " "))

(define* (storage-list alias path #:key (newest-first? #f))
  "Return the entry names of PATH on the Storage Box as a list of strings.

PATH #f lists the box's home directory.  With NEWEST-FIRST? the box lists the
directory by modification time, newest first (`ls -t'), which is how the newest
archive of a project is picked.  A path the box does not have answers with the
empty list: ls prints its complaint and exits non-zero, and neither of those is
an entry."
  (let* ((words (filter (lambda (word) (not (string-null? word)))
                        (list (if newest-first? "-t" "")
                              (if path (shell-quote path) ""))))
         (remote (string-join (cons "ls" words) " "))
         (output (capture (storage-command alias remote)
                          #:error? #t #:allow-failure? #t)))
    (remove (lambda (line)
              (or (string-null? line)
                  (string-prefix? "total " line)
                  (string-contains line "cannot access")
                  (string-contains line "No such file")))
            (map string-trim-both (string-split output #\newline)))))

(define (detect-storage-root alias configured)
  "Return the backup root the Storage Box behind ALIAS carries.

That is CONFIGURED when the box has a directory of that name, otherwise the
single `*-backups' directory in the box's home: config.scm's
`storage-remote-root' says heks-vps-backups while the box answers to
wolk-jjba-backups, and a reader that names the directory the box really has is
more use than one that refuses for a stale setting.  #f when the box has
neither."
  (let ((home (storage-list alias #f)))
    (cond
     ((member configured home) configured)
     (else
      (let ((candidates (filter (lambda (name)
                                  (string-suffix? "-backups" name))
                                home)))
        (and (pair? candidates) (car candidates)))))))

(define (newest-storage-archive alias root project)
  "Return the name of PROJECT's newest archive on the Storage Box, or #f.

The box lists `ls -t', so the first `.enc' entry of ROOT/PROJECT is the latest
backup the project has there; the `.sha256' sidecar beside it is what the
transfer is checked against.  The GFS generational copies under ROOT/archive
are older by construction and are never fetched."
  (find (lambda (name) (string-suffix? ".enc" name))
        (storage-list alias (format #f "~a/~a" root project)
                      #:newest-first? #t)))

(define (archive-epoch name)
  "Return the epoch stamp the backup jobs put in the archive NAME, or #f."
  (let ((found (string-match "[0-9]{9,}" name)))
    (and found (string->number (match:substring found 0)))))

(define (archive-stamp name)
  "Return the epoch in NAME as a UTC timestamp, or ~?~ when it carries none."
  (let ((epoch (archive-epoch name)))
    (if epoch
        (strftime "%Y-%m-%d %H:%M UTC" (gmtime epoch))
        "?")))

(define (verified-copy? directory sidecar)
  "Return #t when DIRECTORY's copy passes `sha256sum -c' against SIDECAR."
  (let ((check (with-directory
                   directory
                 (lambda ()
                   (capture (format #f "sha256sum -c ~a" (shell-quote sidecar))
                            #:allow-failure? #t)))))
    (and (string-contains check ": OK") #t)))

(define (fetch-storage-archive! alias root project archive directory)
  "Copy PROJECT's ARCHIVE and its .sha256 sidecar from the box into DIRECTORY.

The sidecar comes first and a copy already in DIRECTORY that it accepts is not
transferred again, so a re-run costs the sidecars rather than the archives.
Returns #t when `sha256sum -c' accepts the copy and #f when it does not: a
transfer cut short fails here instead of being reported as a backup that
arrived."
  (let* ((sidecar (string-append archive ".sha256"))
         (target (string-append directory "/" project))
         (copy (format #f "~a/~a" target archive))
         (source (lambda (name) (format #f "~a:~a/~a/~a" alias root project name))))
    (mkdir-p target)
    (run (list "scp" "-p" "-q" "-o" "BatchMode=yes" (source sidecar) target))
    (if (and (file-exists? copy) (verified-copy? target sidecar))
        (begin
          (log-info "~a: the copy in ~a already verifies" archive target)
          #t)
        (begin
          (run (list "scp" "-p" "-q" "-o" "BatchMode=yes" (source archive) target))
          (verified-copy? target sidecar)))))

(define (fetch-project-backup! alias root project directory)
  "Fetch PROJECT's newest archive into DIRECTORY and return one manifest row.

The row is (project archive stamp bytes state), where state is ~verified~,
~checksum-failed~ or ~missing~: one row per project, so the manifest says what
happened to a project that did not arrive too."
  (let ((archive (newest-storage-archive alias root project)))
    (if (not archive)
        (begin
          (log-error "~a: no backup archive on the box" project)
          (list project "-" "?" 0 "missing"))
        (begin
          (log-info "~a: ~a" project archive)
          (let* ((verified? (fetch-storage-archive! alias root project archive
                                                    directory))
                 (path (format #f "~a/~a/~a" directory project archive))
                 (bytes (if (file-exists? path) (stat:size (stat path)) 0)))
            (if verified?
                (begin
                  (log-info "~a: verified, ~a bytes" archive bytes)
                  (list project archive (archive-stamp archive) bytes "verified"))
                (begin
                  (log-error "~a: the copy does not match its .sha256 sidecar"
                             archive)
                  (list project archive (archive-stamp archive) bytes
                        "checksum-failed"))))))))

(define (manifest-line row)
  "Return ROW as one line of the fetched-backups manifest."
  (format #f "~a ~a ~a ~a  ~a~%"
          (string-pad-right (car row) 14)
          (string-pad-right (cadr row) 56)
          (string-pad-right (caddr row) 21)
          (string-pad (number->string (cadddr row)) 12)
          (car (cddddr row))))

(define backup-fetch-option-flags '("--dest" "--alias" "--remote-root"))

(define (split-backup-arguments args)
  "Return (options . projects) for the arguments backup-fetch was given.

OPTIONS is an alist of the --dest, --alias and --remote-root flags, in both
the `--flag VALUE' and the `--flag=VALUE' shapes; every other word is a
project name."
  (let loop ((rest args) (options '()) (projects '()))
    (cond
     ((null? rest) (cons (reverse options) (reverse projects)))
     ((member (car rest) backup-fetch-option-flags)
      (if (pair? (cdr rest))
          (loop (cddr rest)
                (cons (cons (car rest) (cadr rest)) options)
                projects)
          (task-error "backup-fetch: ~a needs a value"
                      #:args (list (car rest)))))
     ((and (string-prefix? "--" (car rest))
           (string-index (car rest) #\=)
           (member (substring (car rest) 0 (string-index (car rest) #\=))
                   backup-fetch-option-flags))
      (let ((equal (string-index (car rest) #\=)))
        (loop (cdr rest)
              (cons (cons (substring (car rest) 0 equal)
                          (substring (car rest) (+ equal 1)))
                    options)
              projects)))
     ((string-prefix? "-" (car rest))
      (task-error "backup-fetch: unknown option ~a"
                  #:args (list (car rest))
                  #:hint "Usage: maak backup-fetch [--dest DIR] [--alias NAME] [--remote-root PATH] [PROJECT...]"))
     (else (loop (cdr rest) options (cons (car rest) projects))))))

(define (backup-fetch . args)
  "Fetch the newest backup of every project from the Storage Box into ~/Downloads.

The SSH alias and the backup root come from config.scm (storage-ssh-alias,
storage-remote-root) and the projects from backup-projects, so a project that
list no longer names - minecraft, which is discontinued - is not fetched even
though the box still carries its old archives, and a project the list names
that has nothing on the box is an error rather than a silence.

A project's newest archive is the first entry the box's `ls -t' returns under
<root>/<project>/; it is copied with its .sha256 sidecar into
~/Downloads/heks-vps-backups/<project>/, checked with `sha256sum -c', and
~/Downloads/heks-vps-backups/MANIFEST.txt records every row, including the ones
that did not arrive.  A copy that is already there and verifies is not
transferred again, so re-running costs the sidecars and not the archives.  The
archives stay encrypted: the passphrase is the host's, not this task's.

  maak backup-fetch                      every project in backup-projects
  maak backup-fetch wikimusic symbanta   only the projects named
  maak backup-fetch -- --dest DIR        copy somewhere other than ~/Downloads
  maak backup-fetch -- --alias NAME      another SSH alias (default: config.scm's)
  maak backup-fetch -- --remote-root PATH  another directory on the box

The flags go after `--', the way maak hands a task's own options to the task
instead of reading them as its own."
  (let* ((parsed (split-backup-arguments args))
         (options (car parsed))
         (requested (cdr parsed)))
    (require-command "ssh")
    (require-command "scp")
    (require-command "sha256sum")
    (load-heks-vps-config!)
    (let* ((alias (or (assoc-ref options "--alias")
                      (heks-vps-setting 'storage-ssh-alias)))
           (configured-root (or (assoc-ref options "--remote-root")
                                (heks-vps-setting 'storage-remote-root)))
           (directory (or (assoc-ref options "--dest")
                          (string-append (home-dir) "/"
                                         storage-local-directory)))
           (projects (heks-vps-setting 'backup-projects)))
      (if (dry-run?)
          (log-info "would read the newest archive per project from ~a:~a and copy it into ~a"
                    alias configured-root directory)
          (let* ((root (detect-storage-root alias configured-root))
                 (wanted (if (pair? requested) requested projects)))
            (unless root
              (task-error "no backup root found on the Storage Box behind ~a"
                          #:args (list alias)
                          #:hint (format #f "Run `ssh ~a ls' to see what it carries, and name the directory with --remote-root." alias)))
            (unless (string=? root configured-root)
              (log-info "config.scm's storage-remote-root says ~a and the box carries ~a; reading ~a"
                        configured-root root root))
            (for-each
             (lambda (project)
               (unless (member project projects)
                 (task-error "~a is not in backup-projects"
                             #:args (list project)
                             #:hint "Only the projects config.scm's backup-projects names are backed up; minecraft was retired from it.")))
             requested)
            (for-each
             (lambda (name)
               (unless (member name projects)
                 (log-info "~a: on the box, not in backup-projects - skipped"
                           name)))
             (remove (lambda (name)
                       (string=? name storage-archive-directory))
                     (storage-list alias root)))
            (mkdir-p directory)
            (let* ((rows (map (lambda (project)
                                (fetch-project-backup! alias root project
                                                       directory))
                              wanted))
                   (failed (remove (lambda (row)
                                     (string=? "verified" (car (cddddr row))))
                                   rows)))
              (write-file (string-append directory "/MANIFEST.txt")
                          (string-append
                           (format #f "# heks-vps backups from ~a:~a into ~a~%"
                                   alias root directory)
                           (string-join (map manifest-line rows) "")))
              (unless (null? failed)
                (task-error "backup-fetch: ~a did not arrive: ~a"
                            #:args (list (length failed)
                                         (string-join (map car failed) ", "))
                            #:hint "MANIFEST.txt records what happened to each; run `maak backup-fetch' again."))
              (log-info "Fetched ~a backup(s) into ~a; the manifest is ~a/MANIFEST.txt"
                        (length rows) directory directory)))))))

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

;; Guile as this repository pins it: the interpreter is the one `channels.scm'
;; and `manifest.scm' name, reached through `guix time-machine' so the pinned
;; Guix is what resolves the pin.  `GUILE_AUTO_COMPILE=0' and
;; `--no-auto-compile' keep a gate from writing .go files into the checkout it
;; is judging.
(define* (pinned-guile cmd-parts #:key (verbose? #f) (dev-null? #f))
  "Run CMD-PARTS as `guile' in the shell channels.scm and manifest.scm pin.

Each part is quoted for the shell because the runner joins them into one
command line, and a `-c' expression carries parentheses the shell would
otherwise read itself."
  (time-machine-manifest-shell
   (append (list "guile" "--no-auto-compile")
           (map shell-quote cmd-parts))
   #:env '("GUILE_AUTO_COMPILE=0")
   #:verbose? verbose?
   #:dev-null? dev-null?))

(define (test)
  "Run the Veritas unit suites in the pinned shell, one process each.

Every spec is a Guile process of its own, so a suite that raises takes only
itself down and the log says which one it was.  Veritas and Guile are the
releases `channels.scm' pins: the suite that judges a change is the suite the
build would run, not the one on the machine that happens to be typing."
  (let ((specs '("cve-security-spec" "render-spec" "install-spec"
                 "root-paths-spec" "provision-spec")))
    (for-each
     (lambda (spec)
       (log-info "Running ~a" spec)
       (pinned-guile (list "-L" "src" "-L" "test"
                           "-c" (format #f "((@ (veritas unit ~a) spec))"
                                        spec))
                     #:verbose? #t))
     specs)))

(define (source-module-names)
  "Return the module names discovered in src/heks-vps."
  (map (lambda (filename) (string-drop-right filename 4))
       (filter (lambda (filename) (string-suffix? ".scm" filename))
               (sort (scandir "src/heks-vps") string<?))))

(define (module-load-check)
  "Load every module under src/heks-vps, in one pinned Guile process.

One process and not one per module: starting the pinned shell is the
expensive part, and the log names each module before it is loaded, so a
module that fails is still the one the log was last about."
  (let ((modules (source-module-names)))
    (log-info "Loading ~a modules" (length modules))
    (pinned-guile
     (list "-L" "src" "-c"
           (string-concatenate
            (map (lambda (module)
                   (format #f "(use-modules (heks-vps ~a))~%" module))
                 modules))))))

(define (parse-repository-files)
  "Read the repository's own Scheme files with Guile's reader, in one process.

`config.scm' and `maak.scm' are read by the Guile the pin names, and the
launcher is read too: a file that does not parse is a task that fails before
it runs, and the reader is the one that would fail on it."
  (let ((files '("config.scm" "maak.scm" "bin/heks-vps" "manifest.scm"
                 "docs/img/make-demo.scm")))
    (log-info "Parsing ~a" (string-join files ", "))
    (pinned-guile
     (list "-c"
           (string-concatenate
            (map (lambda (path)
                   (format #f "(call-with-input-file ~s (lambda (p) (let r () (let ((x (read p))) (unless (eof-object? x) (r))))))~%"
                           path))
                 files))))))

(define (render . args)
  "List the install plan or print one planned file.
Arguments are passed to `bin/heks-vps render`."
  (pinned-guile (append (list "-s" "bin/heks-vps" "render") args)))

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
  (pinned-guile (append (list "-s" "bin/heks-vps" "iso" "render") args)))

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

(define (demo-gif . args)
  "Render docs/img/demo.gif: the terminal the README opens with.

The picture is drawn by docs/img/make-demo.scm - a Guile script whose session
is data - with ImageMagick for the frames and gifsicle for the optimisation,
so it needs `magick' and `gifsicle' on PATH and a monospace font on disk.
Arguments are passed through: `maak demo-gif -- --out /tmp/demo.gif'."
  (require-command "magick")
  (require-command "gifsicle")
  (run (append (list "guile" "--no-auto-compile" "docs/img/make-demo.scm") args)))

(define (check)
  "Run the test suites, load every module, parse the repository Scheme files,
a render smoke check, an ISO include render and the version check.

The gate asks in the pinned shell, so what it proves is what the pin does: the
suites and the renders run in the Guile, the Veritas and the libraries
`channels.scm' names, whether or not the machine that runs the gate has them."
  (test)
  (module-load-check)
  (parse-repository-files)
  (pinned-guile (list "-s" "bin/heks-vps" "render") #:dev-null? #t)
  (let ((directory (format #f "/tmp/heks-vps-check-iso-~a" (getpid))))
    (dynamic-wind
      (lambda () #t)
      (lambda ()
        (pinned-guile (list "-s" "bin/heks-vps" "iso" "render" directory)
                      #:dev-null? #t))
      (lambda () (remove-tree directory))))
  (version-check))

(define (fmt)
  "Format every Scheme file with `guix style -f`, from the pinned Guix.

The formatter is the pin's: `guix style' writes the tree the way the Guix that
`channels.scm' names would write it, so two machines formatting the same
commit produce the same file."
  (unless (which "guix")
    (task-error "guix is not installed"
                #:hint "Install GNU Guix to run `maak fmt`."))
  (for-each
   (lambda (file)
     (log-info "Formatting ~a" file)
     (time-machine (list "style" "-f" file)))
   (append (tree-files "src")
           (tree-files "test")
           (list "config.scm" "maak.scm" "manifest.scm"))))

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
