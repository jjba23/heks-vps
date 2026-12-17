;;
;; SPDX-License-Identifier: MIT
;; Copyright © Josep Bigorra <jjbigorra@gmail.com>

;;; Commentary:
;;
;; The basic-auth file the admin vhosts ask for (/srv/.htpasswd by default):
;; one `user:hash` per line, the hash being crypt(3) apr1 - what nginx reads
;; from `auth_basic_user_file'.
;;
;; The file is the operator's, not the plan's: `heks-vps apply' never writes it
;; (a render would overwrite the passwords), which is why the tree had a
;; documented path but nothing that made one.  This module is the easy way:
;;
;;   heks-vps htpasswd add joe            # prompts, no echo
;;   heks-vps htpasswd add joe --random   # generates one and prints it
;;   heks-vps htpasswd list               # the names, never the hashes
;;   heks-vps htpasswd remove joe
;;
;; Void carries `openssl' and no `htpasswd' binary, so the hash is
;; `openssl passwd -apr1 -stdin': the password travels on standard input and
;; never on a command line, where every account on the machine could read it
;; out of `ps'.
;;
;; nginx reads the file on every request, so a change needs no reload.

;;; Code:

(define-module (heks-vps htpasswd)
  #:use-module (ice-9 format)
  #:use-module (ice-9 optargs)
  #:use-module (ice-9 textual-ports)
  #:use-module ((ice-9 binary-ports) #:select (get-bytevector-n))
  #:use-module (rnrs bytevectors)
  #:use-module (srfi srfi-1)
  #:use-module (srfi srfi-13)
  #:use-module ((heks-vps settings) #:prefix set:)
  #:use-module (heks-vps prelude)
  #:use-module ((heks-vps core) #:prefix core:)
  #:use-module ((heks-vps secrets) #:prefix secrets:)
  #:export (htpasswd-file
            random-password
            htpasswd-hash
            htpasswd-entries
            htpasswd-users
            htpasswd-upsert-text
            htpasswd-remove-text
            htpasswd-main))

(define (htpasswd-file)
  "Return the basic-auth file the admin vhosts point nginx at."
  (set:basic-auth-file))

;;; ====== The file ======

(define (htpasswd-entries text)
  "Return ((USER . LINE) ...) for TEXT, in file order.

A line is `user:hash'; blank lines and lines that begin with # are kept out
and a line with no colon is not a user.  The hash - and anything else after
the first colon - stays in the line untouched."
  (filter-map
   (lambda (line)
     (let ((trimmed (string-trim-both line)))
       (and (not (string-null? trimmed))
            (not (string-prefix? "#" trimmed))
            (let ((colon (string-index trimmed #\:)))
              (and colon
                   (cons (substring trimmed 0 colon) trimmed))))))
   (string-split text #\newline)))

(define* (htpasswd-users #:key (file (htpasswd-file)))
  "Return the user names in the basic-auth FILE, or '() when there is none."
  (let ((text (core:read-file-safe file)))
    (if (or (not text) (string-null? text))
        '()
        (map car (htpasswd-entries text)))))

(define (htpasswd-text entries)
  "Return the file text of ENTRIES, one `user:hash' per line."
  (if (null? entries)
      ""
      (string-append (string-join (map cdr entries) "\n") "\n")))

(define (htpasswd-upsert-text text user hash)
  "Return TEXT with USER's line replaced by `USER:HASH' (or added)."
  (let* ((entries (htpasswd-entries text))
         (line (string-append user ":" hash))
         (known (find (lambda (entry) (string=? (car entry) user)) entries)))
    (if known
        (htpasswd-text
         (map (lambda (entry)
                (if (string=? (car entry) user) (cons user line) entry))
              entries))
        (htpasswd-text (append entries (list (cons user line)))))))

(define (htpasswd-remove-text text user)
  "Return TEXT without USER's line."
  (htpasswd-text
   (remove (lambda (entry) (string=? (car entry) user))
           (htpasswd-entries text))))

;;; ====== The hash ======

(define (random-password)
  "Return a password no one has to type."
  ;; 18 bytes of /dev/urandom in the base64 alphabet: 24 characters, and the
  ;; '/' and '+' of base64 read badly in a terminal, so they become '_' and
  ;; '-'.
  (let* ((port (catch #t (lambda () (open-input-file "/dev/urandom"))
                      (lambda args #f)))
         (bytes (and port (get-bytevector-n port 18))))
    (when port (close-port port))
    (let ((encoded (catch #t
                     (lambda ()
                       (secrets:base64-encode-bytes (or bytes #vu8())))
                     (lambda args ""))))
      (string-map (lambda (c)
                    (cond ((char=? c #\/) #\_)
                          ((char=? c #\+) #\-)
                          ((char=? c #\=) #\x)
                          (else c)))
                  encoded))))

(define (openssl-password-to-file scheme in-file out-file)
  "Hash IN-FILE's first line with `openssl passwd -SCHEME -stdin' into OUT-FILE.

The redirection is the shell's: `system*' hands the child whatever ports the
calling process has (a string port under a test runner has no descriptor at
all), while `<` and `>` are the child shell's own.  The paths are this module's
own - a pid and a suffix - and the password never appears in the command."
  (zero? (system* "/bin/sh" "-c"
                  (format #f "openssl passwd -~a -stdin < ~a > ~a 2>/dev/null"
                          scheme in-file out-file))))

(define* (htpasswd-hash password #:key (scheme "apr1") (runner #f))
  "Return PASSWORD's apr1 crypt(3) hash, or #f when openssl could not make it.

The password is written to a private temporary file and handed to
`openssl passwd -apr1 -stdin' as its standard input - not as an argument, which
`ps' would show to every account on the machine."
  (let* ((base (string-append "/tmp/heks-vps-htpasswd-" (number->string (getpid))))
         (in-file (string-append base ".in"))
         (out-file (string-append base ".out"))
         (run (or runner
                  (lambda ()
                    (openssl-password-to-file scheme in-file out-file)
                    (or (core:read-file-safe out-file) "")))))
    (core:write-file-atomic in-file (string-append password "\n") #:mode #o600)
    (let* ((output (catch #t run (lambda args "")))
           (hash (string-trim-both (or output ""))))
      (for-each (lambda (path)
                  (catch #t (lambda () (delete-file path)) (lambda args #f)))
                (list in-file out-file))
      (and (> (string-length hash) 0)
           (string-prefix? (string-append "$" scheme "$") hash)
           hash))))

;;; ====== The command line ======

(define htpasswd-usage
  "Usage: heks-vps htpasswd COMMAND [USER] [OPTIONS]

Manage the basic-auth file the admin vhosts use (prometheus, exporter,
torikomi, pingwing) - /srv/.htpasswd unless `basic-auth-file' says otherwise.

  list                  print the user names
  add USER [--random]   add USER or replace its password; --random generates
                        one and prints it instead of prompting
  remove USER           delete USER

The file is written readable by the nginx worker (mode 0644, root:root) and
nginx reads it on every request, so nothing needs reloading.  Run as root.
")

(define (htpasswd-fail template . arguments)
  (apply format (current-error-port) template arguments)
  1)

(define* (htpasswd-main #:key (argv '("htpasswd")) (port (current-output-port))
                        (root? (zero? (getuid)))
                        (prompt getpass)
                        #:rest unused)
  "Run the htpasswd command line and return its exit status."
  (let* ((arguments (cdr argv))
         (file (htpasswd-file))
         (command (and (pair? arguments) (car arguments)))
         (user (and (pair? arguments) (pair? (cdr arguments)) (cadr arguments)))
         (random? (and (member "--random" arguments) #t)))
    (cond
     ((or (not command) (member command '("help" "--help" "-h")))
      (display htpasswd-usage port)
      0)
     ((string=? command "list")
      (for-each (lambda (name) (format port "~a~%" name))
                (htpasswd-users #:file file))
      0)
     ((not root?)
      (htpasswd-fail "heks-vps htpasswd: run as root (~a is root's)~%" file))
     ((string=? command "remove")
      (if (not user)
          (htpasswd-fail "heks-vps htpasswd remove: name a user~%")
          (let* ((text (or (core:read-file-safe file) ""))
                 (users (map car (htpasswd-entries text))))
            (if (not (member user users))
                (htpasswd-fail "heks-vps htpasswd: ~a is not in ~a~%" user file)
                (begin
                  (core:write-file-atomic file (htpasswd-remove-text text user)
                                          #:mode #o644)
                  (format port "heks-vps htpasswd: removed ~a from ~a~%"
                          user file)
                  0)))))
     ((string=? command "add")
      (cond
       ((not user)
        (htpasswd-fail "heks-vps htpasswd add: name a user~%"))
       (else
        (let* ((password (if random?
                             (random-password)
                             (prompt (format #f "Password for ~a: " user))))
               (hash (and password (> (string-length password) 0)
                          (htpasswd-hash password))))
          (cond
           ((not (and password (> (string-length password) 0)))
            (htpasswd-fail "heks-vps htpasswd: no password given~%"))
           ((not hash)
            (htpasswd-fail "heks-vps htpasswd: openssl could not hash the password~%"))
           (else
            (let ((text (or (core:read-file-safe file) "")))
              (core:write-file-atomic file (htpasswd-upsert-text text user hash)
                                      #:mode #o644)
              (catch #t (lambda () (chown file 0 0)) (lambda args #f))
              (format port "heks-vps htpasswd: ~a is in ~a~%"
                      user file)
              (when random?
                (format port "password: ~a~%" password))
              (format port "~a~%"
                      (if (string=? file (htpasswd-file))
                          "reload nothing: nginx reads the file on every request"
                          "done"))
              0)))))))
     (else
      (htpasswd-fail "heks-vps htpasswd: unknown command: ~a~%~a"
                     command htpasswd-usage)))))

;;; htpasswd.scm ends here
