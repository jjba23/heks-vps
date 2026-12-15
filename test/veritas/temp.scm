;; heks-vps - temporary directories for the test suite
;;
;; SPDX-License-Identifier: MIT
;; Copyright © Josep Bigorra <jjbigorra@gmail.com>

;;; Code:

(define-module (veritas temp)
  #:use-module (ice-9 format)
  #:use-module (ice-9 ftw)
  #:export (make-temporary-directory remove-directory-tree))

(define counter 0)

(define* (make-temporary-directory prefix #:key (root #f) (mode #o700))
  "Create and return a new, private, uniquely named directory."
  (let ((root (or root (getenv "TMPDIR") "/tmp")))
    (let loop ((attempt 0))
      (when (> attempt 100)
        (error "could not create a temporary directory for a fixture in" root))
      (set! counter (+ counter 1))
      (let ((path (format #f "~a/~a-~a-~a-~a"
                          root prefix (getpid) (current-time) counter)))
        (if (file-exists? path)
            (loop (+ attempt 1))
            (catch 'system-error
              (lambda ()
                (mkdir path mode)
                path)
              (lambda (key . arguments)
                (if (file-exists? path)
                    (loop (+ attempt 1))
                    (apply throw key arguments)))))))))

(define (remove-directory-tree path)
  "Delete PATH and everything below it, best effort, without following links."
  (catch #t
    (lambda ()
      (cond
       ((not (file-exists? path)) #t)
       ((eq? 'directory (stat:type (lstat path)))
        (for-each (lambda (name)
                    (unless (member name '("." ".."))
                      (remove-directory-tree (string-append path "/" name))))
                  (scandir path))
        (rmdir path))
       (else (delete-file path)))
      #t)
    (lambda arguments #f)))

;;; temp.scm ends here
