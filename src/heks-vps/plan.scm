;; heks-vps - a minimal Void Linux web server configuration in Guile Scheme
;;
;; SPDX-License-Identifier: MIT
;; Copyright © Josep Bigorra <jjbigorra@gmail.com>

;;; Commentary:
;;
;; The install plan.  Rendering never writes to the host: every module
;; returns entries describing files, directories, symlinks and commands.
;; `stage-plan' writes the entries under a root directory (which is how
;; the tests inspect a complete machine, and how an operator can preview
;; one with `heks-vps stage --root DIR'); `apply-plan!' writes them under
;; `/` and runs the command entries in order.

;;; Code:

(define-module (heks-vps plan)
  #:use-module (ice-9 format)
  #:use-module (ice-9 optargs)
  #:use-module (ice-9 ftw)
  #:use-module (srfi srfi-1)
  #:use-module (srfi srfi-9)
  #:use-module (srfi srfi-13)
  #:use-module (heks-vps prelude)
  #:export (entry
            file-entry
            directory-entry
            symlink-entry
            absent-entry
            command-entry
            entry?
            entry-kind
            entry-path
            entry-content
            entry-mode
            entry-owner
            entry-group
            entry-target
            entry-argv
            entry-fatal?
            entry-restage?
            plan-files
            plan-commands
            stage-plan!
            apply-plan!
            apply-commands!
            path-under
            root-required!))

(define-record-type <entry>
  (%entry kind path content mode owner group target argv fatal? restage?)
  entry?
  (kind entry-kind)
  (path entry-path)
  (content entry-content)
  (mode entry-mode)
  (owner entry-owner)
  (group entry-group)
  (target entry-target)
  (argv entry-argv)
  (fatal? entry-fatal?)
  (restage? entry-restage?))

(define* (entry kind path #:key content mode owner group target argv
                (fatal? #t) (restage? #f))
  (%entry kind path content mode owner group target argv fatal? restage?))

(define* (file-entry path content #:key (mode #o644) (owner "root") (group "root"))
  (entry 'file path #:content content #:mode mode
         #:owner owner #:group group))

(define* (directory-entry path #:key (mode #o755) (owner "root") (group "root"))
  (entry 'directory path #:mode mode #:owner owner #:group group))

(define (symlink-entry path target)
  (entry 'symlink path #:target target))

(define (absent-entry path)
  "Return the entry that removes PATH from the host.

The plan writes and only writes - with one exception: a path it no longer
renders has to leave the host, or what was there stays.  A daemon named in
`disabled-app-daemons' is exactly that: its `/etc/sv/<name>' directory and its
enable link were written by an earlier apply, and removing them from the plan
alone would leave runsv supervising a service the plan no longer knows."
  (entry 'absent path))

(define (remove-path! path)
  "Remove PATH - a file, a symlink or a directory tree.  Missing is fine."
  (let ((st (catch #t (lambda () (lstat path)) (lambda args #f))))
    (when st
      (if (eq? (stat:type st) 'directory)
          (begin
            (for-each (lambda (name)
                        (unless (member name '("." ".."))
                          (remove-path! (string-append path "/" name))))
                      (catch #t (lambda () (scandir path)) (lambda args '())))
            (catch #t (lambda () (rmdir path)) (lambda args #f)))
          (catch #t (lambda () (delete-file path)) (lambda args #f)))))
  (values))

(define* (command-entry argv #:key (fatal? #t) (restage? #f))
  "Return the command entry for ARGV.

RESTAGE? marks a command that installs or replaces files under the paths the
plan writes - `xbps-install' unpacks a package's own `/etc/sv/<name>/run' over
the run script the plan rendered there, and a package's install script creates
directories with the ownership its builder recorded.  A marked command is
followed by one more pass of `stage-plan!', so what the plan says wins over
what the package said."
  (entry 'command (car argv) #:argv argv #:fatal? fatal? #:restage? restage?))

(define (plan-files plan)
  (filter (lambda (item) (not (eq? (entry-kind item) 'command))) plan))

(define (plan-commands plan)
  (filter (lambda (item) (eq? (entry-kind item) 'command)) plan))

(define (path-under root path)
  "Return PATH under ROOT, refusing anything that would escape ROOT."
  (let* ((clean-root (if (or (string=? root "") (string=? root "/"))
                         ""
                         (string-trim-right root #\/)))
         (clean-path (if (string-prefix? "/" path)
                         path
                         (string-append "/" path))))
    (when (string-contains clean-path "/../")
      (error "path escapes root" path))
    (string-append clean-root clean-path)))

(define (mkdir-parents directory)
  (unless (or (string-null? directory)
              (string=? directory "/")
              (file-exists? directory))
    (mkdir-parents (dirname directory))
    (mkdir directory #o755)))

(define (resolve-owner name)
  (if (or (not name) (string=? name "root"))
      (list 0 0)
      (let ((entry (catch #t
                     (lambda () (getpwnam name))
                     (lambda args #f))))
        (if entry
            (list (passwd:uid entry) (passwd:gid entry))
            (let ((group (catch #t
                           (lambda () (getgrnam name))
                           (lambda args #f))))
              (if group
                  (list 0 (group:gid group))
                  (list 0 0)))))))

(define (resolve-owner-and-group owner group)
  (let ((uid (if owner (car (resolve-owner owner)) 0))
        (gid (if group
                 (let ((entry (catch #t
                                (lambda () (getgrnam group))
                                (lambda args #f))))
                   (if entry (group:gid entry) 0))
                 0)))
    (list uid gid)))

(define (chown-if-root path owner group)
  (when (zero? (getuid))
    (let ((ids (resolve-owner-and-group owner group)))
      (false-if-exception (chown path (car ids) (cadr ids))))))

(define (stage-entry! root item)
  (let ((path (path-under root (entry-path item))))
    (case (entry-kind item)
      ((directory)
       (mkdir-parents path)
       (unless (file-exists? path) (mkdir path (entry-mode item)))
       (chmod path (entry-mode item))
       (chown-if-root path (entry-owner item) (entry-group item)))
      ((file)
       (mkdir-parents (dirname path))
       (when (file-exists? path)
         (unless (eq? (stat:type (stat path)) 'regular)
           (error "cannot write a file over a non-file" path)))
       (let ((temporary (format #f "~a.heks-new.~a" path (getpid))))
         ;; UTF-8 whatever the ambient locale says: a plan entry's content is
         ;; UTF-8 text (the shell configuration's prompt is drawn with box and
         ;; sign characters), and a cron job or an ISO build runs with LANG
         ;; unset, where the default port encoding turns every one of them into
         ;; a question mark.
         (call-with-output-file temporary
           (lambda (port)
             (set-port-encoding! port "UTF-8")
             (display (entry-content item) port)))
         (chmod temporary (entry-mode item))
         (chown-if-root temporary (entry-owner item) (entry-group item))
         (rename-file temporary path)))
      ((symlink)
       (mkdir-parents (dirname path))
       (let ((current (catch #t
                        (lambda () (readlink path))
                        (lambda args #f))))
         (unless (equal? current (entry-target item))
           (when (or (file-exists? path) current)
             (delete-file path))
           (symlink (entry-target item) path)))
       (chown-if-root path (entry-owner item) (entry-group item)))
      ((absent)
       (remove-path! path))
      (else
       (error "unknown plan entry kind" (entry-kind item))))))

(define* (stage-plan! plan #:key (root ""))
  "Stage every file, directory and symlink in PLAN under ROOT.
Return the number of entries staged."
  (let loop ((remaining plan) (count 0))
    (if (null? remaining)
        count
        (let ((item (car remaining)))
          (if (eq? (entry-kind item) 'command)
              (loop (cdr remaining) count)
              (begin
                (stage-entry! root item)
                (loop (cdr remaining) (+ count 1))))))))

(define (root-required!)
  (unless (zero? (getuid))
    (format (current-error-port)
            "heks-vps apply: run as root (current uid ~a)~%" (getuid))
    (exit 1)))

(define* (apply-commands! plan #:key (port (current-output-port)) (root ""))
  "Run the command entries of PLAN in order.  Return 0 when they all ran.

The answer is a status and not a count, because it is what `apply' exits
with: with a count, a completed install plan made `heks-vps apply' exit 11
- the detail is in `apply-plan!'.  A failing non-fatal command is reported
and skipped; a failing fatal command is reported, stops the rest and exits
1.

A command that carries `restage?' gets one more pass of `stage-plan!' after
it, under ROOT: `xbps-install' unpacks the packages' own files - the
`/etc/sv/nginx/run' and `/etc/sv/mpd/run' Void ships, and the directories a
package's install script creates - over what the plan staged before the
command ran."
  (let loop ((remaining (plan-commands plan)))
    (if (null? remaining)
        0
        (let* ((item (car remaining))
               (argv (entry-argv item)))
          (format port "heks-vps: running ~a~%" (string-join argv " "))
          (let ((status (apply system* argv)))
            (if (and (integer? status) (zero? status))
                (begin
                  (when (entry-restage? item)
                    (format port "heks-vps: re-staging the plan's files~%")
                    (stage-plan! plan #:root root))
                  (loop (cdr remaining)))
                (begin
                  (format (current-error-port)
                          "heks-vps: command failed (status ~a): ~a~%"
                          status (string-join argv " "))
                  (if (entry-fatal? item)
                      (begin
                        (format (current-error-port)
                                "heks-vps: stopping after a fatal command failure~%")
                        (exit 1))
                      (loop (cdr remaining))))))))))

(define* (apply-plan! plan #:key (port (current-output-port)))
  "Stage PLAN under `/`, run its commands and return 0 when it applied.

The status is what the caller exits with, so it is not the number of
commands that ran: `heks-vps apply' exits with whatever `main` returns, and
a run that answered with its command count left the ISO provisioner - which
runs the target's `apply` and treats a non-zero exit as fatal - failing a
complete install with `command failed (exit 11)`.  A command that had to
succeed and did not exits 1 from inside `apply-commands!`; a command marked
non-fatal that fails is reported there and is not a failure of the run."
  (root-required!)
  (stage-plan! plan #:root "")
  (apply-commands! plan #:port port #:root ""))

;;; plan.scm ends here
