;; heks-vps - a minimal Void Linux web server configuration in Guile Scheme
;;
;; SPDX-License-Identifier: MIT
;; Copyright © Josep Bigorra <jjbigorra@gmail.com>

;;; Commentary:
;;
;; Grandfather-Father-Son retention for the archives that live on the
;; Hetzner Storage Box, on top of the hourly upload.
;;
;;   <root>/<project>/          the mirror (rsync from the host, add-only)
;;   <root>/archive/<project>/  the long-term tree owned by this script
;;
;; The upload never deletes: an archive leaves the box only through a run of
;; this script, which knows what else holds a copy.  The last archive of a
;; week and of a month is promoted, then the archive tree is pruned:
;;
;;   son         everything up to 7 days old
;;   father      one archive per ISO week, up to 28 days
;;   grandfather one archive per month, up to 365 days
;;   everything else is deleted
;;
;; The windows are settings (`(heks-vps settings)': `gfs-son-days',
;; `gfs-father-days', `gfs-grandfather-days'), `gfs-prune?' is the switch that
;; turns the deleting off altogether, and `gfs-mirror-keep-days' decides
;; whether the mirror itself is pruned - and only ever of an archive that is
;; already in the archive tree.
;;
;; Pure parsing, classification and planning let the unit tests run the
;; whole retention policy against an in-memory filesystem.

;;; Code:

(define-module (heks-vps gfs)
  #:use-module (ice-9 format)
  #:use-module (ice-9 optargs)
  #:use-module (ice-9 popen)
  #:use-module (ice-9 rdelim)
  #:use-module (ice-9 regex)
  #:use-module (srfi srfi-1)
  #:use-module (srfi srfi-9)
  #:use-module (srfi srfi-13)
  #:use-module (srfi srfi-19)
  #:use-module ((heks-vps settings) #:prefix settings:)
  #:use-module (heks-vps prelude)
  #:export (default-projects
            gfs-marker-directory
            archive-timestamp
            archive?
            parse-archives
            week-slot
            month-slot
            age-in-days
            gfs-plan
            promotion-plan
            mirror-prune-plan
            merge-archives
            format-report
            run-gfs!
            write-run-marker
            make-remote
            remote?
            remote-list-files
            remote-copy-file
            remote-delete-files
            remote-make-directory
            ssh-remote
            run-output
            main))

(define (gfs-marker-directory)
  (or (getenv "HEKS_VPS_GFS_MARKER_DIRECTORY")
      (settings:gfs-marker-directory)))

(define (default-projects)
  (settings:backup-projects))

(define %archive-name-rx
  (make-regexp "-([0-9]+)\\.[^/]+\\.enc$"))

(define (archive-timestamp name)
  "Return the epoch second encoded in NAME, or #f when NAME is not an archive."
  (let ((match (regexp-exec %archive-name-rx name)))
    (and match
         (string->number (match:substring match 1)))))

(define (archive? name)
  (and (archive-timestamp name) #t))

(define (parse-archives names)
  "Return the archives in NAMES as (TIMESTAMP . NAME), newest first."
  (sort (filter-map (lambda (name)
                      (and (archive-timestamp name)
                           (cons (archive-timestamp name) name)))
                    names)
        (lambda (a b) (> (car a) (car b)))))

(define (age-in-days now timestamp)
  (max 0 (quotient (- now timestamp) 86400)))

(define (week-slot timestamp)
  "Return an integer equal for two timestamps in the same ISO week."
  (quotient (+ (quotient timestamp 86400) 3) 7))

(define (month-slot timestamp)
  "Return a string like \"2026-10\" for TIMESTAMP."
  (date->string (time-utc->date (make-time time-utc 0 timestamp)) "~Y-~m"))

(define (week-label timestamp)
  (date->string (time-utc->date (make-time time-utc 0 timestamp)) "~Y-W~W"))

(define (date-label timestamp)
  (date->string (time-utc->date (make-time time-utc 0 timestamp))
                "~Y-~m-~d ~H:~M"))

(define* (gfs-plan archives #:key
                    (now (car (gettimeofday)))
                    (son-days 7)
                    (father-days 28)
                    (grandfather-days 365))
  "Return (values KEPT DELETED) for ARCHIVES, newest first.
KEPT is a list of (ARCHIVE REASON); REASON is `son`, `father` or
`grandfather`.  DELETED is a list of archives."
  (let loop ((rest archives)
             (weeks '())
             (months '())
             (kept '())
             (deleted '()))
    (if (null? rest)
        (values (reverse kept) (reverse deleted))
        (let* ((archive (car rest))
               (timestamp (car archive))
               (age (age-in-days now timestamp))
               (week (week-slot timestamp))
               (month (month-slot timestamp))
               (reason (cond ((<= age son-days) 'son)
                             ((and (<= age father-days)
                                   (not (memv week weeks)))
                              'father)
                             ((and (<= age grandfather-days)
                                   (not (member month months)))
                              'grandfather)
                             (else 'expired))))
          (loop (cdr rest)
                (cons week weeks)
                (cons month months)
                (if (eq? reason 'expired)
                    kept
                    (cons (list archive reason) kept))
                (if (eq? reason 'expired)
                    (cons archive deleted)
                    deleted))))))

(define* (promotion-plan mirror archive)
  "Return the archives from MIRROR that should be copied to the archive tree."
  (if (null? mirror)
      '()
      (let* ((newest (car mirror))
             (timestamp (car newest))
             (week (week-slot timestamp))
             (month (month-slot timestamp))
             (weeks (map (lambda (entry) (week-slot (car entry))) archive))
             (months (map (lambda (entry) (month-slot (car entry))) archive)))
        (if (or (not (memv week weeks))
                (not (member month months)))
            (list newest)
            '()))))

(define* (mirror-prune-plan mirror archive #:key
                             (now (car (gettimeofday)))
                             (keep-days 7))
  "Return the mirror archives that may be deleted from MIRROR.

An archive leaves the mirror only when it is older than KEEP-DAYS and the
same archive name is already in ARCHIVE, the archive tree: the mirror is what
the host last uploaded, and deleting a mirror archive the long-term tree does
not hold would be a way to lose the only copy of it.  When the host is away
longer than KEEP-DAYS its newest archive is promoted on the next run and the
ones behind it stay in the mirror until they are promoted too."
  (filter (lambda (entry)
            (and (> (age-in-days now (car entry)) keep-days)
                 (member (cdr entry) (map cdr archive))))
          mirror))

(define (archive-paths directory entry)
  "Return the archive ENTRY names inside DIRECTORY and its checksum sidecar.

Both go: an archive without its `.sha256' is one `verify-backups' cannot
check, and a sidecar without its archive is a line that names nothing."
  (let ((path (format #f "~a/~a" directory (cdr entry))))
    (list path (string-append path ".sha256"))))

(define (merge-archives promotions archive)
  (sort (append promotions archive)
        (lambda (a b) (> (car a) (car b)))))

(define* (format-report port project kept deleted promotions
                        #:optional (mirror-deleted '())
                        #:key (son-days (settings:gfs-son-days)))
  (format port "~a~%" project)
  (for-each (lambda (entry)
              (let ((archive (car entry))
                    (reason (cadr entry)))
                (format port "  [KEEP]   ~a (~a) ~a~%"
                        (cdr archive)
                        (date-label (car archive))
                        (case reason
                          ;; The window is a setting, so the sentence naming it
                          ;; is formatted from SON-DAYS and not written down:
                          ;; "son (< 7 days old)" on a host that keeps a month
                          ;; of sons is a report that argues with its own plan.
                          ((son) (format #f "son (< ~a days old)" son-days))
                          ((father) (format #f "father (week ~a)"
                                            (week-label (car archive))))
                          ((grandfather) (format #f "grandfather (month ~a)"
                                                 (month-slot (car archive))))
                          ((pruning-off)
                           "past its window, kept: gfs-prune? is #f")
                          (else (symbol->string reason))))))
            kept)
  (for-each (lambda (archive)
              (format port "  [PROMOTE] ~a (~a) -> archive/~%"
                      (cdr archive)
                      (date-label (car archive))))
            promotions)
  (for-each (lambda (archive)
              (format port "  [DELETE] ~a (~a) expired~%"
                      (cdr archive)
                      (date-label (car archive))))
            deleted)
  (for-each (lambda (archive)
              (format port "  [DELETE] ~a (~a) from the mirror, already in archive/~%"
                      (cdr archive)
                      (date-label (car archive))))
            mirror-deleted))

;;; ====== Remotes ======

(define-record-type <remote>
  (make-remote listing copying deleting making-directory)
  remote?
  (listing remote-listing)
  (copying remote-copying)
  (deleting remote-deleting)
  (making-directory remote-making-directory))

(define (remote-list-files remote directory)
  "Return the names in DIRECTORY on REMOTE, or '() when it does not exist."
  ((remote-listing remote) directory))

(define (remote-copy-file remote from to)
  ((remote-copying remote) from to))

(define (remote-delete-files remote paths)
  ((remote-deleting remote) paths))

(define (remote-make-directory remote directory)
  ((remote-making-directory remote) directory))

(define (remote-quote text)
  "Quote one argument for the remote shell ssh runs on the Storage Box."
  (string-append "'"
                 (string-join (string-split (or text "") #\') "'\\''")
                 "'"))

(define (run-output argv)
  "Run ARGV without a local shell, return (values LINES EXIT-STATUS)."
  (let* ((port (apply open-pipe* OPEN_READ argv))
         (lines (let loop ((acc '()))
                  (let ((line (read-line port)))
                    (if (eof-object? line)
                        (reverse acc)
                        (loop (cons line acc))))))
         (status (close-pipe port)))
    (values (filter (lambda (line) (not (string-null? line))) lines)
            (or (status:exit-val status) 1))))

(define* (ssh-remote #:key
                     (alias (settings:storage-ssh-alias))
                     (options '())
                     (list-timeout 60))
  "Return a remote that runs the small Storage Box command set over SSH.
ssh necessarily runs its remote command through the remote login shell;
this process itself uses argv only, never a local shell."
  (define (ssh command)
    (append
     (list "timeout" (number->string list-timeout) "ssh")
     options
     (list alias command)))
  (make-remote
   (lambda (directory)
     (call-with-values
         (lambda ()
           (run-output
            (ssh (format #f "ls -1 ~a" (remote-quote directory)))))
       (lambda (lines status)
         (cond ((zero? status) lines)
               ((memv status '(1 2)) '())
               ((= status 124)
                (throw 'gfs-error
                       (format #f "ls timed out on the Storage Box: ~a"
                               directory)))
               ((= status 255)
                (throw 'gfs-error
                       (format #f "cannot reach the Storage Box over ssh: ~a"
                               alias)))
               (else
                (throw 'gfs-error
                       (format #f "ls failed on the Storage Box (exit ~a): ~a"
                               status directory)))))))
   (lambda (from to)
     (call-with-values
         (lambda ()
           (run-output
            (ssh (format #f "cp ~a ~a"
                         (remote-quote from) (remote-quote to)))))
       (lambda (output status) status)))
   (lambda (paths)
     (unless (null? paths)
       (call-with-values
           (lambda ()
             (run-output
              (ssh (format #f "rm -f ~a"
                           (string-join (map remote-quote paths) " ")))))
         (lambda (output status)
           (unless (zero? status)
             (throw 'gfs-error
                    (format #f "rm failed on the Storage Box (exit ~a)"
                            status)))))))
   (lambda (directory)
     (call-with-values
         (lambda ()
           (run-output (ssh (format #f "mkdir -p ~a"
                                    (remote-quote directory)))))
       (lambda (output status)
         (unless (zero? status)
           (throw 'gfs-error
                  (format #f "mkdir failed on the Storage Box (exit ~a): ~a"
                          status directory))))))))

;;; ====== The run ======

(define* (run-gfs! remote #:key
                   (projects (default-projects))
                   (root (settings:storage-remote-root))
                   (apply? #t)
                   (now (car (gettimeofday)))
                   (port (current-output-port))
                   (son-days (settings:gfs-son-days))
                   (father-days (settings:gfs-father-days))
                   (grandfather-days (settings:gfs-grandfather-days))
                   (prune? (settings:gfs-prune?))
                   (mirror-keep-days (settings:gfs-mirror-keep-days)))
  "Run the retention policy for every project on REMOTE.
Return (values COUNTS FAILURES).

PRUNE? #f plans the archive tree but deletes nothing from it, and
MIRROR-KEEP-DAYS #f leaves the mirror alone; both are what a host that wants
the box to only ever grow sets in config.scm."
  (format port "--- GFS retention on ~a (dry run: ~a, prune: ~a, mirror keep: ~a) ---~%"
          root
          (if apply? "no" "yes")
          (if prune? "yes" "no")
          (if mirror-keep-days
              (format #f "~a days" mirror-keep-days)
              "forever"))
  (let loop ((remaining projects)
             (counts '())
             (failures '()))
    (if (null? remaining)
        (begin
          (format port "~%Summary: ~a project(s), ~a archive(s) kept, ~a failure(s).~%"
                  (length projects)
                  (apply + (cons 0 (map cdr counts)))
                  (length failures))
          (values (reverse counts) (reverse failures)))
        (let ((project (car remaining)))
          (catch #t
            (lambda ()
              (let* ((mirror-directory (format #f "~a/~a" root project))
                     (archive-directory (format #f "~a/archive/~a" root project))
                     (mirror (parse-archives
                              (remote-list-files remote mirror-directory)))
                     (archive (parse-archives
                               (remote-list-files remote archive-directory)))
                     (promotions (promotion-plan mirror archive)))
                (when apply?
                  (for-each
                   (lambda (entry)
                     (remote-make-directory remote archive-directory)
                     (let ((source (format #f "~a/~a"
                                           mirror-directory (cdr entry)))
                           (target (format #f "~a/~a"
                                           archive-directory (cdr entry))))
                       (unless (zero? (remote-copy-file remote source target))
                         (throw 'gfs-error
                                (format #f "cannot copy ~a to the archive tree"
                                        (cdr entry))))
                       (unless (zero? (remote-copy-file
                                       remote
                                       (string-append source ".sha256")
                                       (string-append target ".sha256")))
                         (throw 'gfs-error
                                (format #f "cannot copy checksum for ~a"
                                        (cdr entry))))))
                   promotions))
                (let* ((archive* (merge-archives promotions archive))
                       (plan (call-with-values
                                 (lambda ()
                                   (gfs-plan archive*
                                             #:now now
                                             #:son-days son-days
                                             #:father-days father-days
                                             #:grandfather-days
                                             grandfather-days))
                               list))
                       (kept (car plan))
                       (expired (cadr plan))
                       ;; `gfs-prune?' off: the policy still names what is
                       ;; past its window, and nothing leaves the box.
                       (deleted (if prune? expired '()))
                       (kept (if prune?
                                 kept
                                 (append kept
                                         (map (lambda (entry)
                                                (list entry 'pruning-off))
                                              expired))))
                       (mirror-deleted
                        (if mirror-keep-days
                            (mirror-prune-plan mirror archive*
                                               #:now now
                                               #:keep-days mirror-keep-days)
                            '())))
                  (when apply?
                    (remote-delete-files
                     remote
                     (append
                      (append-map
                       (lambda (entry) (archive-paths archive-directory entry))
                       deleted)
                      (append-map
                       (lambda (entry) (archive-paths mirror-directory entry))
                       mirror-deleted))))
                  (format-report port project kept deleted promotions
                                 mirror-deleted #:son-days son-days)
                  (loop (cdr remaining)
                        (cons (cons project (length kept)) counts)
                        failures))))
            (lambda (key . args)
              (format (current-error-port)
                      "gfs-backup: ~a failed: ~a~%"
                      project
                      (if (eq? key 'gfs-error)
                          (if (null? args) key (car args))
                          (format #f "~a ~s" key args)))
              (loop (cdr remaining) counts (cons project failures))))))))

;;; ====== Markers for the metrics ======

(define (lines-text lines)
  (if (null? lines)
      ""
      (string-append (string-join lines "\n") "\n")))

(define* (write-run-marker counts #:key
                           (directory (gfs-marker-directory))
                           (now (car (gettimeofday))))
  "Record that a retention run succeeded at NOW and how many archives each
project keeps in DIRECTORY."
  (catch #t
    (lambda ()
      (write-file-atomic (format #f "~a/last-success" directory)
                         (format #f "~a\n" now))
      (write-file-atomic (format #f "~a/archive-counts" directory)
                         (lines-text
                          (map (lambda (entry)
                                 (format #f "~a ~a"
                                         (car entry) (cdr entry)))
                               counts)))
      #t)
    (lambda (key . args)
      (format (current-error-port)
              "gfs-backup: warning: cannot write the run marker in ~a: ~a~%"
              directory key)
      #f)))

;;; ====== Command line ======

(define %usage
  "Usage: gfs-backup [--apply] [--dry-run] [--root DIR] [--ssh ALIAS] [PROJECT...]

Grandfather-Father-Son retention for the archives on the Hetzner Storage
Box.  Promotes the newest archive of each project into
<root>/archive/<project>/ once per week and once per month, then prunes
that tree:

  son         everything up to 7 days old
  father      one archive per week, up to 28 days
  grandfather one archive per month, up to 365 days

Nothing is copied or deleted unless --apply is given; the default is a
dry run that prints the plan.  The environment variables HEKS_VPS_GFS_ROOT
and HEKS_VPS_STORAGE_BOX (the ssh alias) override the defaults.

The windows and the deleting itself are settings in config.scm:
`gfs-son-days', `gfs-father-days' and `gfs-grandfather-days' are the
windows, `gfs-prune?' #f keeps every archive in archive/ and deletes
nothing, and `gfs-mirror-keep-days' (off by default) is how long an
archive stays in the mirror once the archive tree holds a copy of it.
The hourly upload never deletes: the box is a store, not a mirror.
")

(define (option-value arguments flag)
  (let loop ((rest arguments))
    (cond ((null? rest) #f)
          ((string=? (car rest) flag)
           (and (pair? (cdr rest)) (cadr rest)))
          ((string-prefix? (string-append flag "=") (car rest))
           (string-drop (car rest) (+ 1 (string-length flag))))
          (else (loop (cdr rest))))))

(define (positional-arguments arguments)
  (let loop ((rest arguments) (projects '()))
    (cond ((null? rest) (reverse projects))
          ((member (car rest) '("--root" "--ssh"))
           (loop (if (pair? (cdr rest)) (cddr rest) '()) projects))
          ((string-prefix? "--" (car rest)) (loop (cdr rest) projects))
          (else (loop (cdr rest) (cons (car rest) projects))))))

(define* (main #:key (argv (command-line)) (port (current-output-port)))
  "Run the command line in ARGV and return the process exit status."
  (let* ((arguments (cdr argv))
         (help? (or (member "--help" arguments) (member "-h" arguments)))
         (apply? (and (member "--apply" arguments) #t))
         (root (or (option-value arguments "--root")
                   (getenv "HEKS_VPS_GFS_ROOT")
                   (settings:storage-remote-root)))
         (alias (or (option-value arguments "--ssh")
                    (getenv "HEKS_VPS_STORAGE_BOX")
                    (settings:storage-ssh-alias)))
         (projects (positional-arguments arguments)))
    (cond
     (help?
      (display %usage port)
      (newline port)
      0)
     ((and (member "--dry-run" arguments) apply?)
      (format (current-error-port)
              "gfs-backup: --apply and --dry-run are mutually exclusive~%")
      2)
     (else
      (catch #t
        (lambda ()
          (let* ((remote (ssh-remote #:alias alias))
                 (projects (if (null? projects)
                               (default-projects)
                               projects)))
            (call-with-values
                (lambda ()
                  (run-gfs! remote
                            #:projects projects
                            #:root root
                            #:apply? (and apply? #t)
                            #:port port))
              (lambda (counts failures)
                (when (and apply? (null? failures))
                  (write-run-marker counts))
                (if (null? failures)
                    0
                    (begin
                      (format (current-error-port)
                              "gfs-backup: failed project(s): ~a~%"
                              (string-join failures " "))
                      1))))))
        (lambda (key . args)
          (format (current-error-port) "gfs-backup: ~a~%"
                  (if (eq? key 'gfs-error)
                      (if (null? args) key (car args))
                      (format #f "~a ~s" key args)))
          1))))))

;;; gfs.scm ends here
