;; heks-vps - a minimal Void Linux web server configuration in Guile Scheme
;;
;; SPDX-License-Identifier: MIT
;; Copyright © Josep Bigorra <jjbigorra@gmail.com>

;;; Commentary:
;;
;; Which published vulnerabilities affect the packages this machine runs.
;; The source is CISA's Known Exploited Vulnerabilities catalogue, one
;; JSON document.  Matching is by lower-case word: both
;; the installed package names and the vendor/product pair are split into
;; words, and a package matches when one of its words is one of the
;; product's words.  This is deliberately coarse and favours a false
;; positive over a missed exploited vulnerability.
;;
;; Guile 3.0 has no JSON module in its standard library, so a small,
;; strict RFC 8259 parser is included below.  Nothing here touches the
;; machine: the audit program fetches the feed and passes text in.

;;; Code:

(define-module (heks-vps cve)
  #:use-module (ice-9 format)
  #:use-module (ice-9 optargs)
  #:use-module (ice-9 regex)
  #:use-module (ice-9 rdelim)
  #:use-module (ice-9 textual-ports)
  #:use-module (srfi srfi-1)
  #:use-module (srfi srfi-11)
  #:use-module (srfi srfi-13)
  #:export (kev-window-days
            kev-feed-url
            kev-feed-mirror-url
            kev-feed-urls
            parse-json
            installed-package-names
            package-words
            kev-matches))

(define kev-window-days 30)

(define kev-feed-url
  "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json")

;; The audit tries these in order and keeps the first that answers.  CISA's own
;; site is behind a CDN that answers a datacenter address - a VPS, which is
;; what this tree deploys on - with `403 Access Denied', so the same catalogue
;; as CISA publishes it in kev-data on GitHub is the second try: the audit then
;; has a feed where it used to write `heks_vps_cve_feed_up 0' every day.
(define kev-feed-mirror-url
  "https://raw.githubusercontent.com/cisagov/kev-data/main/known_exploited_vulnerabilities.json")

(define kev-feed-urls
  (list kev-feed-url kev-feed-mirror-url))

(define minimum-word-length 3)

(define %json-number-rx
  (make-regexp "^-?(0|[1-9][0-9]*)(\\.[0-9]+)?([eE][+-]?[0-9]+)?"))

;;; ====== A small JSON reader ======

(define (json-error message)
  (error (string-append "invalid JSON: " message)))

(define (json-skip-whitespace text position)
  (let ((length (string-length text)))
    (let loop ((p position))
      (if (and (< p length)
               (memv (string-ref text p) '(#\space #\tab #\newline #\return)))
          (loop (+ p 1))
          p))))

(define (hex-digit-value c)
  (cond ((and (char>=? c #\0) (char<=? c #\9)) (- (char->integer c) 48))
        ((and (char>=? c #\a) (char<=? c #\f)) (- (char->integer c) 87))
        ((and (char>=? c #\A) (char<=? c #\F)) (- (char->integer c) 55))
        (else (json-error "bad \\u escape"))))

(define (read-hex4 text position)
  (when (> (+ position 4) (string-length text))
    (json-error "short \\u escape"))
  (let loop ((i 0) (value 0))
    (if (= i 4)
        value
        (loop (+ i 1)
              (+ (* value 16)
                 (hex-digit-value (string-ref text (+ position i))))))))

(define (parse-json-string text position)
  "Read a JSON string starting after the opening quote.
Return (values STRING NEXT-POSITION)."
  (let ((length (string-length text)))
    (let loop ((p position) (chunks '()))
      (if (>= p length)
          (json-error "unterminated string")
          (let ((c (string-ref text p)))
            (cond
             ((char=? c #\")
              (values (apply string-append (reverse chunks)) (+ p 1)))
             ((char=? c #\\)
              (if (>= (+ p 1) length)
                  (json-error "unterminated escape")
                  (let ((e (string-ref text (+ p 1))))
                    (cond
                     ((char=? e #\u)
                      (let ((code (read-hex4 text (+ p 2))))
                        (loop (+ p 6)
                              (cons (string (integer->char code)) chunks))))
                     (else
                      (let ((decoded (case e
                                       ((#\") "\"")
                                       ((#\\) "\\")
                                       ((#\/) "/")
                                       ((#\b) "\b")
                                       ((#\f) "\f")
                                       ((#\n) "\n")
                                       ((#\r) "\r")
                                       ((#\t) "\t")
                                       (else #f))))
                        (if decoded
                            (loop (+ p 2) (cons decoded chunks))
                            (json-error "unknown escape"))))))))
             ((< (char->integer c) 32)
              (json-error "unescaped control character"))
             (else
              (loop (+ p 1) (cons (string c) chunks)))))))))

(define (parse-json-number text position)
  (let ((match (regexp-exec %json-number-rx (substring text position))))
    (unless match
      (json-error "invalid number"))
    (let* ((token (match:substring match 0))
           (end (+ position (match:end match 0)))
           (value (string->number token)))
      (unless (number? value)
        (json-error "invalid number"))
      (values value end))))

(define (parse-json-value text position)
  (let ((p (json-skip-whitespace text position)))
    (when (>= p (string-length text))
      (json-error "unexpected end"))
    (let ((c (string-ref text p)))
      (cond
       ((char=? c #\") (parse-json-string text (+ p 1)))
       ((char=? c #\{)
        (let loop ((q (json-skip-whitespace text (+ p 1))) (members '()))
          (when (>= q (string-length text))
            (json-error "unterminated object"))
          (if (char=? (string-ref text q) #\})
              (values (reverse members) (+ q 1))
              (let-values (((key q1) (parse-json-string text (+ q 1))))
                (let ((colon (json-skip-whitespace text q1)))
                  (unless (and (< colon (string-length text))
                               (char=? (string-ref text colon) #\:))
                    (json-error "expected :"))
                  (let-values (((value q2) (parse-json-value text (+ colon 1))))
                    (let ((next (json-skip-whitespace text q2)))
                      (when (>= next (string-length text))
                        (json-error "unterminated object"))
                      (cond
                       ((char=? (string-ref text next) #\,)
                        (let ((after (json-skip-whitespace text (+ next 1))))
                          (when (and (< after (string-length text))
                                     (char=? (string-ref text after) #\}))
                            (json-error "trailing comma in object"))
                          (loop after (cons (cons key value) members))))
                       ((char=? (string-ref text next) #\})
                        (values (reverse (cons (cons key value) members))
                                (+ next 1)))
                       (else (json-error "expected , or }"))))))))))
       ((char=? c #\[)
        (let loop ((q (json-skip-whitespace text (+ p 1))) (items '()))
          (when (>= q (string-length text))
            (json-error "unterminated array"))
          (if (char=? (string-ref text q) #\])
              (values (reverse items) (+ q 1))
              (let-values (((value q1) (parse-json-value text q)))
                (let ((next (json-skip-whitespace text q1)))
                  (when (>= next (string-length text))
                    (json-error "unterminated array"))
                  (cond
                   ((char=? (string-ref text next) #\,)
                    (let ((after (json-skip-whitespace text (+ next 1))))
                      (when (and (< after (string-length text))
                                 (char=? (string-ref text after) #\]))
                        (json-error "trailing comma in array"))
                      (loop after (cons value items))))
                   ((char=? (string-ref text next) #\])
                    (values (reverse (cons value items)) (+ next 1)))
                   (else (json-error "expected , or ]"))))))))
       ((string-prefix? "true" (substring text p))
        (values #t (+ p 4)))
       ((string-prefix? "false" (substring text p))
        (values #f (+ p 5)))
       ((string-prefix? "null" (substring text p))
        (values 'null (+ p 4)))
       ((or (char=? c #\-) (char-numeric? c))
        (parse-json-number text p))
       (else (json-error "unexpected character"))))))

(define (parse-json text)
  "Parse TEXT as JSON: objects become alists, arrays lists."
  (unless (string? text)
    (json-error "document must be a string"))
  (let-values (((value next-position) (parse-json-value text 0)))
    (let ((end (json-skip-whitespace text next-position)))
      (unless (= end (string-length text))
        (json-error "trailing data"))
      value)))

;;; ====== Package matching ======

(define (field object key)
  "Return KEY's value from OBJECT, a decoded JSON object, or #f."
  (and (list? object)
       (or (assoc-ref object key)
           (assoc-ref object (string->symbol key)))))

(define (elements value)
  (cond ((vector? value) (vector->list value))
        ((list? value) value)
        (else '())))

(define (words text)
  "Return the lower-case words of TEXT, split on everything else."
  (map string-downcase
       (string-tokenize
        (string-map (lambda (character)
                      (if (or (char-alphabetic? character)
                              (char-numeric? character))
                          character
                          #\space))
                    (or text "")))))

(define (package-words name)
  "Return the words NAME can be recognised by in a vendor product."
  (remove (lambda (word) (< (string-length word) minimum-word-length))
          (words name)))

(define (xbps-package-name token)
  "Turn `bash-5.2.037_1' into `bash'."
  (let ((match (string-match "^(.*)-[0-9][^-]*$" token)))
    (if match
        (match:substring match 1)
        token)))

(define (installed-package-names installed-text)
  "Return every package name in `xbps-query -l` output."
  (let loop ((lines (string-split installed-text #\newline)) (names '()))
    (if (null? lines)
        (reverse (delete-duplicates names))
        (let* ((line (car lines))
               (fields (string-tokenize line)))
          (if (and (>= (length fields) 2)
                   (string=? (car fields) "ii"))
              (let ((name (xbps-package-name (cadr fields))))
                (if (string-null? name)
                    (loop (cdr lines) names)
                    (loop (cdr lines) (cons name names))))
              (loop (cdr lines) names))))))

(define* (kev-matches feed-text names #:key (since "1970-01-01"))
  "Return the (CVE . package) pairs in FEED-TEXT that concern NAMES.
Only catalogue entries added on or after SINCE (ISO date) are considered."
  (let* ((feed (parse-json feed-text))
         (entries (elements (field feed "vulnerabilities")))
         (packages (map (lambda (name) (cons name (package-words name)))
                        (delete-duplicates names))))
    (delete-duplicates
     (append-map
      (lambda (entry)
        (let ((cve (field entry "cveID"))
              (added (field entry "dateAdded"))
              (product (string-append (or (field entry "vendorProject") "")
                                      " "
                                      (or (field entry "product") ""))))
          (if (and (string? cve)
                   (string? added)
                   (string>=? added since))
              (let ((product-words (package-words product)))
                (filter-map (lambda (package)
                              (and (any (lambda (word)
                                          (member word product-words))
                                        (cdr package))
                                   (cons cve (car package))))
                            packages))
              '())))
      entries))))

;;; cve.scm ends here
