;; heks-vps - a minimal Void Linux web server configuration in Guile Scheme
;;
;; SPDX-License-Identifier: MIT
;; Copyright © Josep Bigorra <jjbigorra@gmail.com>

;;; Commentary:
;;
;; Small shared helpers.  They are pure text and path functions, plus
;; atomic file writing; anything that changes the host lives in
;; `(heks-vps install)`.

;;; Code:

(define-module (heks-vps prelude)
  #:use-module (ice-9 format)
  #:use-module (ice-9 optargs)
  #:use-module (ice-9 rdelim)
  #:use-module (ice-9 textual-ports)
  #:use-module (srfi srfi-1)
  #:use-module (srfi srfi-13)
  #:use-module (srfi srfi-19)
  #:use-module ((heks-vps settings) #:prefix settings:)
  #:use-module ((heks-vps core) #:prefix core:)
  #:export (heks-vps-version
            join-path
            log-path
            config-path
            state-path
            trim
            read-file
            write-file-atomic
            file-lines
            lines->string
            bool->yes-no
            now-seconds
            format-cron
            service-log-file
            job-script-path
            project-checkout
            xml-escape
            string-replace-all
            ensure-string
            assert-name
            scheme-shebang
            scheme-script
            module-script
            call-script
            cron-header
            cron-line))

(define heks-vps-version "3.22.1")

(define (join-path . parts)
  "Join path PARTS with a single slash, dropping empty pieces."
  (let ((pieces (filter (lambda (piece)
                          (and (string? piece) (> (string-length piece) 0)))
                        parts)))
    (if (null? pieces)
        ""
        (let ((first (car pieces)))
          (let loop ((rest (cdr pieces))
                     (result first))
            (if (null? rest)
                result
                (let* ((piece (car rest))
                       (left (if (string-suffix? "/" result)
                                 (string-drop-right result 1)
                                 result))
                       (right (if (string-prefix? "/" piece)
                                  (string-drop piece 1)
                                  piece)))
                  (loop (cdr rest)
                        (string-append left "/" right)))))))))

(define (log-path name)
  (join-path "/var/log/heks-vps" name))

(define (config-path . parts)
  (apply join-path "/etc/heks-vps" parts))

(define (state-path . parts)
  (apply join-path "/var/lib/heks-vps" parts))

(define (trim text)
  (core:trim text))

(define (read-file path)
  (call-with-input-file path get-string-all))

(define* (write-file-atomic path content #:key (mode #o644))
  "Write CONTENT to PATH through a temporary file in the same directory."
  (core:write-file-atomic path content #:mode mode))

(define (file-lines path)
  (call-with-input-file path
    (lambda (port)
      (let loop ((lines '()))
        (let ((line (read-line port)))
          (if (eof-object? line)
              (reverse lines)
              (loop (cons line lines))))))))

(define (lines->string lines)
  (if (null? lines)
      ""
      (string-append (string-join lines "\n") "\n")))

(define* (scheme-shebang #:key (lib "/etc/heks-vps/lib"))
  "Return the Guile shebang line for an installed Scheme script.
The trailing !# closes the #! ... !# block comment the kernel shebang
line opens; without it Guile reports an unterminated comment.

The two `setvbuf' lines that follow are what make an installed script say
what it is doing while it is doing it.  Guile block-buffers a port that is
not a terminal, and every job this tree installs runs with its output on a
pipe when the installer runs it: a job's lines sat in a 4 KB buffer and
reached the log and the consoles only when the job exited, so an install
that was unpacking the Guix archive or fetching an application looked like
a frozen screen for minutes at a time.  Line buffering is per line, on both
streams: the installer logs a command's standard error through the same
pipe."
  (format #f "#!/usr/bin/env -S guile --no-auto-compile -L ~a -C ~a -s\n!#\n(setvbuf (current-output-port) 'line)\n(setvbuf (current-error-port) 'line)\n"
          lib lib))

(define* (scheme-script body #:key (lib "/etc/heks-vps/lib"))
  "Return BODY as an executable Guile script."
  (string-append (scheme-shebang #:lib lib)
                 (if (string-suffix? "\n" body)
                     body
                     (string-append body "\n"))))

(define* (module-script module body #:key (lib "/etc/heks-vps/lib"))
  "Return BODY as a Guile script that imports `(heks-vps MODULE)'."
  (scheme-script (format #f "(use-modules (heks-vps ~a))~%~a" module body)
                 #:lib lib))

(define* (call-script module procedure arguments
                      #:key (lib "/etc/heks-vps/lib"))
  "Return a script that exits with PROCEDURE called with ARGUMENTS text.
ARGUMENTS is already formatted Scheme keyword arguments, for example
\"#:log-file \"/var/log/job.log\"\""
  (module-script module
                 (format #f "(exit (~a~a~a))"
                         procedure
                         (if (and (string? arguments)
                                  (> (string-length arguments) 0))
                             " "
                             "")
                         (or arguments ""))
                 #:lib lib))

(define (cron-header)
  (string-append
   "SHELL=/bin/sh\n"
   "PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin\n"
   "MAILTO=\"\"\n"))

(define (cron-line schedule user command)
  (format #f "~a ~a ~a\n" schedule user command))

(define (bool->yes-no value)
  (if value "yes" "no"))

(define (now-seconds)
  (core:current-epoch))

(define (format-cron minute hour day month weekday)
  (format #f "~a ~a ~a ~a ~a" minute hour day month weekday))

(define (service-log-file service)
  (log-path (format #f "~a.log" service)))

(define (job-script-path job)
  (join-path (config-path "jobs") (format #f "~a.scm" job)))

(define (project-checkout project)
  (join-path "/etc/byggsteg/job-clone" project "trunk"))

(define (xml-escape text)
  "Return TEXT with the five XML metacharacters escaped."
  (string-replace-all
   (string-replace-all
    (string-replace-all
     (string-replace-all
      (string-replace-all (or text "") "&" "&amp;")
      "<" "&lt;")
     ">" "&gt;")
    "\"" "&quot;")
   "'" "&apos;"))

(define (string-replace-all text from to)
  "Replace every occurrence of FROM in TEXT with TO."
  (let ((from-length (string-length from)))
    (if (= from-length 0)
        text
        (let loop ((position 0) (pieces '()))
          (let ((hit (string-contains text from position)))
            (if hit
                (loop (+ hit from-length)
                      (cons (string-append (substring text position hit) to)
                            pieces))
                (apply string-append
                       (reverse (cons (substring text position) pieces)))))))))

(define (ensure-string value what)
  (unless (string? value)
    (error (format #f "expected a string for ~a" what) value))
  value)

(define %name-first-chars
  (string->list "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789"))

(define %name-chars
  (append %name-first-chars (string->list "._-")))

(define (assert-name value what)
  "Check that VALUE is a safe single path or service component."
  (ensure-string value what)
  (when (or (string-null? value)
            (not (memv (string-ref value 0) %name-first-chars))
            (string-index value (lambda (c) (not (memv c %name-chars)))))
    (error (format #f "invalid ~a name" what) value))
  value)

;;; prelude.scm ends here
