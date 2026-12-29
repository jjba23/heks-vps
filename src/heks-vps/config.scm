;; heks-vps - a minimal Void Linux web server configuration in Guile Scheme
;;
;; SPDX-License-Identifier: MIT
;; Copyright © Josep Bigorra <jjbigorra@gmail.com>

;;; Commentary:
;;
;; Configuration files as data.
;;
;; A rendered configuration file is a tree of nodes, not a list of lines:
;;
;;   (directive "listen" "443 ssl")   nginx:      listen 443 ssl;
;;                                    block file: listen 443 ssl
;;   (block "server" node ...)        server {
;;                                      node ...
;;                                    }
;;   (setting "type" "sqlite3")       ini:        type = sqlite3
;;   (section "database" node ...)    ini:        [database]
;;                                                  node ...
;;   (comment "text")                 # text
;;   (raw "text")                     text, printed exactly
;;   (blank)                          an empty line
;;
;; The callers say what the configuration *is* - a server, its listens, its
;; headers - and the emitters here own the punctuation and the indentation.
;; Nothing outside this module writes a `;', a `{', a `\' or a run of spaces
;; to put a configuration line together.
;;
;; `nodes' builds a node list out of the pieces a configuration is made of,
;; dropping the `#f' a conditional produces, so a caller writes:
;;
;;   (nodes (directive "gzip" "on")
;;          (if cors? (directive "add_header" "Access-Control-Allow-Origin" "*") #f))
;;
;; Indentation is two spaces per level and is the emitter's business alone: a
;; node is printed at the depth of the block it is in, whatever the caller did.

;;; Code:

(define-module (heks-vps config)
  #:use-module (ice-9 format)
  #:use-module (ice-9 optargs)
  #:use-module (srfi srfi-1)
  #:use-module (srfi srfi-13)
  #:export (directive
            block
            setting
            section
            comment
            raw
            blank
            nodes
            flatten
            nginx-text
            block-text
            ini-text))

;;; ====== Nodes ======

;; A node is a list whose head is the symbol naming its kind.  The arguments
;; are not copied or checked here: an emitter formats them with `~a', so a
;; port number or a symbol prints as well as a string does.

(define (node? item)
  "Return #t when ITEM is one node and not a list of them."
  (and (pair? item) (symbol? (car item))))

(define (nodes . items)
  "Return ITEMS as one list of nodes.

A node is kept, a list of nodes is spliced, `#f' and the empty list are
dropped - so a conditional needs no `if' around a list: `(if P (list (blank))
'())' is `(if P (blank) #f)'."
  (append-map (lambda (item)
                (cond
                 ((not item) '())
                 ((node? item) (list item))
                 ((list? item) item)
                 (else (error "not a config node" item))))
              items))

(define (flatten items)
  "Return ITEMS as one list of nodes, splicing the lists and dropping the #f's."
  (apply nodes items))

(define (directive name . arguments)
  "Return the node for `NAME ARGUMENT ...'.

`nginx-text' terminates it with a semicolon; `block-text' prints it as it is
(logrotate, mpd's configuration)."
  (cons 'directive (cons name arguments)))

(define (block header . children)
  "Return the node for `HEADER { CHILD ... }' at the depth it is printed at.

CHILDREN are flattened the way `nodes' flattens: a block's body is a list of
nodes, and the list a conditional produces or a shared baseline is spliced
rather than nested."
  (cons 'block (cons header (apply nodes children))))

(define (setting key value)
  "Return the node for `KEY = VALUE' (ini, sysctl, nix.conf)."
  (list 'setting key value))

(define (section name . children)
  "Return the node for `[NAME]' followed by CHILD ..., each printed at the name's depth."
  (cons 'section (cons name (apply nodes children))))

(define (comment text)
  "Return the node that prints TEXT behind a comment marker."
  (list 'comment text))

(define (raw text)
  "Return the node that prints TEXT exactly, with no indentation and no marker."
  (list 'raw text))

(define (blank)
  "Return the node that prints an empty line."
  (list 'blank))

;;; ====== Emitters ======

(define (as-text value)
  "Return VALUE as the text an emitter prints."
  (if (string? value) value (format #f "~a" value)))

(define (indent depth text)
  (if (zero? depth)
      text
      (string-append (make-string depth #\space) text)))

(define* (node-lines node #:key (depth 0) (terminator ";"))
  "Return NODE as a list of lines, each indented to DEPTH spaces.

TERMINATOR ends a directive: `;' for nginx, nothing for a file whose
directives are bare words."
  (case (car node)
    ((blank) (list ""))
    ((raw) (string-split (cadr node) #\newline))
    ((comment) (list (indent depth (string-append "# " (as-text (cadr node))))))
    ((directive)
     (list (indent depth
                   (string-append (string-join (map as-text (cdr node)) " ")
                                  terminator))))
    ((setting)
     (let ((key (as-text (cadr node)))
           (value (as-text (caddr node))))
       (list (indent depth
                     (if (string-null? value)
                         (format #f "~a =" key)
                         (format #f "~a = ~a" key value))))))
    ((section)
     (append (list (indent depth (format #f "[~a]" (as-text (cadr node)))))
             (append-map (lambda (child)
                           (node-lines child
                                       #:depth depth
                                       #:terminator terminator))
                         (cddr node))))
    ((block)
     (append (list (indent depth (string-append (as-text (cadr node)) " {")))
             (append-map (lambda (child)
                           (node-lines child
                                       #:depth (+ depth 2)
                                       #:terminator terminator))
                         (cddr node))
             (list (indent depth "}"))))
    (else (error "unknown config node" node))))

(define* (text-of items #:key (terminator ";"))
  "Return ITEMS as a text file: every node printed, the lines joined by a
newline and the file ending in one."
  (string-append
   (string-join
    (append-map (lambda (node)
                  (node-lines node #:terminator terminator))
                (flatten items))
    "\n")
   "\n"))

(define (nginx-text . items)
  "Return ITEMS as nginx configuration text.

A directive ends with a semicolon and a block is `header {' / children /
`}', two spaces deeper per level."
  (text-of items #:terminator ";"))

(define (block-text . items)
  "Return ITEMS as text for a configuration whose directives are bare words.

logrotate and mpd's configuration are braces and words: `header {' with the
children two spaces in and `}' under it, and no terminator."
  (text-of items #:terminator ""))

(define (ini-text . items)
  "Return ITEMS as an ini-style text file: `[section]', `key = value', comments.

`/etc/sysctl.d', `/etc/nix/nix.conf' and Podman's `/etc/containers/*.conf' are
the same grammar without the sections."
  (text-of items #:terminator ";"))

;;; config.scm ends here
