;; heks-vps - a minimal Void Linux web server configuration in Guile Scheme
;;
;; SPDX-License-Identifier: MIT
;; Copyright © Josep Bigorra <jjbigorra@gmail.com>

;;; Commentary:
;;
;; The secrets contract: one root-only file per secret in `/etc/secrets`
;; (or `$HEKS_VPS_SECRETS`), mode 0600.  The radio passwords are read
;; while the configuration is rendered; registry credentials are derived
;; into each account's `~/.config/containers/auth.json`.
;;
;; This module is plain Guile: it is imported by the security and job
;; scripts as well as by the CLI, so it must not depend on anything but
;; Guile's standard library and this project.

;;; Code:

(define-module (heks-vps secrets)
  #:use-module (ice-9 format)
  #:use-module (ice-9 optargs)
  #:use-module (ice-9 rdelim)
  #:use-module (ice-9 textual-ports)
  #:use-module ((ice-9 binary-ports) #:select (get-bytevector-n))
  #:use-module (rnrs bytevectors)
  #:use-module (srfi srfi-1)
  #:use-module (srfi srfi-9)
  #:use-module (srfi srfi-13)
  #:use-module (heks-vps settings)
  #:use-module (heks-vps prelude)
  #:export (secret-path
            secret-present?
            read-secret
            secret-token
            generated-secrets
            missing-generated-secrets
            with-missing-secrets-placeholder
            ensure-generated-secrets!
            registry-credential
            registry-credential?
            registry-credential-registry
            registry-credential-username
            registry-credential-secret
            heks-vps-registries
            base64-encode-bytes
            base64-encode-string
            random-secret
            registry-auth-json
            apply-secrets
            main))

;;; ====== The canonical copy ======

(define* (secret-path name #:optional (directory (secrets-directory)))
  "Return the path of the secret NAME in DIRECTORY."
  (format #f "~a/~a" directory name))

(define* (secret-present? name #:optional (directory (secrets-directory)))
  "Return #t when the secret NAME exists in DIRECTORY."
  (file-exists? (secret-path name directory)))

(define allow-missing-secrets (make-parameter #f))

(define (with-missing-secrets-placeholder thunk)
  "Call THUNK with placeholder values for missing secrets.
Used by read-only rendering so a fresh checkout can render files before
`secrets bootstrap` has created the real radio passwords."
  (parameterize ((allow-missing-secrets #t))
    (thunk)))

(define (read-secret name)
  "Return the first line of the secret file NAME.
Signal an error naming the missing file and the bootstrap command, unless
a read-only renderer asked for placeholder secrets."
  (let ((path (secret-path name)))
    (if (file-exists? path)
        (call-with-input-file path read-line)
        (if (allow-missing-secrets)
            (string-append "REPLACE-ME-" name)
            (error
             (string-append
              "missing secret: " path "\n"
              "The radio reads four secrets from " (secrets-directory)
              ": mpd-admin, mpd-read, icecast-source and icecast-admin.\n"
              "Run `heks-vps secrets bootstrap` on the machine to generate and install\n"
              "them, or push them from the machine you keep them on."))))))

(define* (secret-token name #:key (directory (secrets-directory)))
  "Return the first line of the secret NAME, trimmed, or #f if absent."
  (let ((path (secret-path name directory)))
    (and (file-exists? path)
         (call-with-input-file path
           (lambda (port)
             (let ((line (read-line port)))
               (and (not (eof-object? line))
                    (let ((trimmed (string-trim-both line)))
                      (and (not (string-null? trimmed)) trimmed)))))))))

(define generated-secrets
  '("mpd-admin" "mpd-read" "icecast-source" "icecast-admin"))

(define* (missing-generated-secrets #:optional (directory (secrets-directory)))
  "Return the generated secret names that are absent from DIRECTORY."
  (filter (lambda (name) (not (secret-present? name directory)))
          generated-secrets))

(define* (ensure-generated-secrets! #:key (directory (secrets-directory))
                                    (port (current-output-port)))
  "Create any missing generated secret in DIRECTORY with mode 0600.
Return the list of secret names that were created."
  (if (not (file-exists? directory))
      (begin
        (format port "secrets: ~a does not exist, nothing bootstrapped~%" directory)
        '())
      (let loop ((names generated-secrets) (created '()))
        (if (null? names)
            (reverse created)
            (let* ((name (car names))
                   (path (secret-path name directory)))
              (if (file-exists? path)
                  (loop (cdr names) created)
                  (begin
                    (call-with-output-file path
                      (lambda (out)
                        (display (random-secret) out)
                        (newline out)))
                    (chmod path #o600)
                    (format port "secrets: created ~a~%" path)
                    (loop (cdr names) (cons name created)))))))))

;;; ====== Registry credentials ======

(define-record-type <registry-credential>
  (make-registry-credential registry username secret)
  registry-credential?
  (registry registry-credential-registry)
  (username registry-credential-username)
  (secret registry-credential-secret))

(define* (registry-credential #:key registry username secret)
  (unless (and registry username secret)
    (error "registry-credential needs #:registry, #:username and #:secret"))
  (make-registry-credential registry username secret))

(define heks-vps-registries
  (list (registry-credential #:registry "docker.io"
                             #:username "jjba23"
                             #:secret "dockerhub-token")))

;;; ====== base64 and auth.json ======

(define base64-alphabet
  "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/")

(define (base64-digit value)
  (string-ref base64-alphabet value))

(define (base64-encode-bytes bytes)
  "Return BYTES, a bytevector, in base64 with padding."
  (let ((length (bytevector-length bytes)))
    (let loop ((index 0) (chunks '()))
      (if (>= index length)
          (apply string-append (reverse chunks))
          (let* ((b0 (bytevector-u8-ref bytes index))
                 (has-second? (< (+ index 1) length))
                 (has-third? (< (+ index 2) length))
                 (b1 (if has-second? (bytevector-u8-ref bytes (+ index 1)) 0))
                 (b2 (if has-third? (bytevector-u8-ref bytes (+ index 2)) 0))
                 (group (+ (* b0 65536) (* b1 256) b2)))
            (loop (+ index 3)
                  (cons (string (base64-digit (quotient group 262144))
                                (base64-digit
                                 (quotient (modulo group 262144) 4096))
                                (if has-second?
                                    (base64-digit
                                     (quotient (modulo group 4096) 64))
                                    #\=)
                                (if has-third?
                                    (base64-digit (modulo group 64))
                                    #\=))
                        chunks)))))))

(define (base64-encode-string text)
  "Return TEXT, encoded as UTF-8, in base64 with padding."
  (base64-encode-bytes (string->utf8 text)))

(define* (random-secret #:key (bytes 32))
  "Return BYTES bytes of /dev/urandom, in base64."
  (let ((data (call-with-input-file "/dev/urandom"
                (lambda (port) (get-bytevector-n port bytes)))))
    (unless (and (bytevector? data) (= (bytevector-length data) bytes))
      (error "could not read enough bytes from /dev/urandom"))
    (base64-encode-bytes data)))

(define (json-special-character? character)
  (memv character (list #\" #\\ #\newline #\return #\tab)))

(define (registry-auth-json registry username token)
  "Return the auth.json body that logs USERNAME in to REGISTRY with TOKEN."
  (for-each (lambda (value what)
              (when (string-any json-special-character? value)
                (error
                 (format #f
                         "refusing to write a registry credential: ~a contains ~s, which JSON would need escaped"
                         what value))))
            (list registry username)
            '("the registry" "the username"))
  (format #f "{\"auths\": {\"~a\": {\"auth\": \"~a\"}}}~%"
          registry
          (base64-encode-string (string-append username ":" token))))

;;; ====== Derived files ======

(define (default-user-info user)
  (let ((entry (getpwnam user)))
    (and entry
         (list (passwd:uid entry) (passwd:gid entry) (passwd:dir entry)))))

(define (make-owner-directory directory uid gid)
  (unless (file-exists? directory)
    (make-owner-directory (dirname directory) uid gid)
    (mkdir directory #o700)
    (chown directory uid gid)
    (chmod directory #o700)))

(define* (install-derived-file file content uid gid #:key (mode #o600))
  (if (and (file-exists? file)
           (string=? (call-with-input-file file get-string-all) content))
      'unchanged
      (let ((temporary (string-append file ".new")))
        (call-with-output-file temporary
          (lambda (port) (display content port)))
        (chmod temporary mode)
        (chown temporary uid gid)
        (rename-file temporary file)
        'written)))

(define* (registry-auth-files credential
                               #:key
                               directory
                               (users (list (admin-user) (runner-user)))
                               (user-info default-user-info)
                               (dry-run? #f)
                               (port (current-output-port)))
  "Write auth.json for CREDENTIAL into every account in USERS."
  (let ((token (secret-token (registry-credential-secret credential)
                             #:directory directory)))
    (and token
         (let* ((registry (registry-credential-registry credential))
                (content (registry-auth-json
                          registry
                          (registry-credential-username credential)
                          token)))
           (map (lambda (user)
                  (let ((info (user-info user)))
                    (if (not info)
                        (begin
                          (format port "~a: no account ~a, skipped~%"
                                  registry user)
                          (cons user 'no-such-user))
                        (let* ((uid (first info))
                               (gid (second info))
                               (home (third info))
                               (file (string-append
                                      home "/.config/containers/auth.json")))
                          (if dry-run?
                              (begin
                                (format port "~a: would write ~a~%"
                                        registry file)
                                (cons file 'would-write))
                              (begin
                                (make-owner-directory (dirname file) uid gid)
                                (let ((status (install-derived-file
                                               file content uid gid)))
                                  (format port "~a: ~a ~a~%"
                                          registry status file)
                                  (cons file status))))))))
                users)))))

(define* (apply-secrets #:key
                        (directory (secrets-directory))
                        (registries heks-vps-registries)
                        (users (list (admin-user) (runner-user)))
                        (user-info default-user-info)
                        (dry-run? #f)
                        (port (current-output-port)))
  "Write every file derived from the secrets in DIRECTORY."
  (map (lambda (credential)
         (let* ((registry (registry-credential-registry credential))
                (name (registry-credential-secret credential))
                (files (registry-auth-files credential
                                           #:directory directory
                                           #:users users
                                           #:user-info user-info
                                           #:dry-run? dry-run?
                                           #:port port)))
           (if files
               (list (cons 'registry registry)
                     (cons 'secret name)
                     (cons 'status 'applied)
                     (cons 'files files))
               (begin
                 (format port "~a: no ~a, nothing to derive~%"
                         registry (secret-path name directory))
                 (list (cons 'registry registry)
                       (cons 'secret name)
                       (cons 'status 'missing)
                       (cons 'files '()))))))
       registries))

;;; ====== Command line ======

(define secrets-apply-usage
  "Usage: secrets-apply [--apply] [--dry-run] [--directory DIR] [--user NAME]...

Write the files derived from the secrets: one ~/.config/containers/auth.json
per account named with --user (joe and byggsteg-runner by default).

  --apply, -a          write the files (the default is a dry run)
  --dry-run, -n        only say what would be written
  --directory, -d DIR  read the secrets from DIR (default /etc/secrets,
                       or $HEKS_VPS_SECRETS)
  --user, -u NAME      an account that gets a copy; repeatable
  --help, -h           this text

It exits 0 even when a secret is absent.
")

(define* (main #:key (argv (command-line)) (port (current-output-port)))
  "Run the secrets-apply command line and return its exit status."
  (let loop ((arguments (cdr argv))
             (directory (secrets-directory))
             (users '())
             (apply? #f))
    (cond
      ((null? arguments)
       (let ((users (if (null? users)
                        (list (admin-user) (runner-user))
                        users)))
         (unless apply?
           (format port "secrets-apply: dry run, nothing will be written~%"))
         (apply-secrets #:directory directory
                        #:users users
                        #:dry-run? (not apply?)
                        #:port port)
         0))
      ((member (car arguments) '("--apply" "-a"))
       (loop (cdr arguments) directory users #t))
      ((member (car arguments) '("--dry-run" "-n"))
       (loop (cdr arguments) directory users #f))
      ((member (car arguments) '("--directory" "-d"))
       (if (null? (cdr arguments))
           (begin
             (format (current-error-port)
                     "secrets-apply: --directory needs a directory~%")
             1)
           (loop (cddr arguments) (cadr arguments) users apply?)))
      ((member (car arguments) '("--user" "-u"))
       (if (null? (cdr arguments))
           (begin
             (format (current-error-port)
                     "secrets-apply: --user needs an account name~%")
             1)
           (loop (cddr arguments) directory
                 (append users (list (cadr arguments)))
                 apply?)))
      ((member (car arguments) '("--help" "-h"))
       (display secrets-apply-usage port)
       0)
      (else
       (format (current-error-port)
               "secrets-apply: unknown argument: ~a~%~a"
               (car arguments)
               secrets-apply-usage)
       1))))

;;; secrets.scm ends here
