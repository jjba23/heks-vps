;; heks-vps - a minimal Void Linux web server configuration in Guile Scheme
;;
;; SPDX-License-Identifier: MIT
;; Copyright © Josep Bigorra <jjbigorra@gmail.com>

;;; Commentary:
;;
;; Grandfather-Father-Son retention for the archives that live on the
;; Hetzner Storage Box, on top of the hourly rsync mirror.
;;
;;   <root>/<project>/          the mirror (rsync --delete from the host)
;;   <root>/archive/<project>/  the long-term tree owned by this script
;;
;; The last archive of a week and of a month is promoted, then the
;; archive tree is pruned:
;;
;;   son         everything up to 7 days old
;;   father      one archive per ISO week, up to 28 days
;;   grandfather one archive per month, up to 365 days
;;   everything else is deleted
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

(define (merge-archives promotions archive)
  (sort (append promotions archive)
        (lambda (a b) (> (car a) (car b)))))

(define (format-report port project kept deleted promotions)
  (format port "~a~%" project)
  (for-each (lambda (entry)
              (let ((archive (car entry))
                    (reason (cadr entry)))
                (format port "  [KEEP]   ~a (~a) ~a~%"
                        (cdr archive)
                        (date-label (car archive))
                        (case reason
                          ((son) "son (< 7 days old)")
                          ((father) (format #f "father (week ~a)"
                                            (week-label (car archive))))
                          ((grandfather) (format #f "grandfather (month ~a)"
                                                 (month-slot (car archive))))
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
            deleted))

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
                   (son-days 7)
                   (father-days 28)
                   (grandfather-days 365))
  "Run the retention policy for every project on REMOTE.
Return (values COUNTS FAILURES)."
  (format port "--- GFS retention on ~a (dry run: ~a) ---~%"
          root
          (if apply? "no" "yes"))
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
                       (kept (call-with-values
                                 (lambda ()
                                   (gfs-plan archive*
                                             #:now now
                                             #:son-days son-days
                                             #:father-days father-days
                                             #:grandfather-days
                                             grandfather-days))
                               list))
                       (deleted (cadr kept))
                       (kept (car kept)))
                  (when apply?
                    (remote-delete-files
                     remote
                     (append-map
                      (lambda (entry)
                        (let ((path (format #f "~a/~a"
                                            archive-directory (cdr entry))))
                          (list path (string-append path ".sha256"))))
                      deleted)))
                  (format-report port project kept deleted promotions)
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
