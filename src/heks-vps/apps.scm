;; heks-vps - a minimal Void Linux web server configuration in Guile Scheme
;;
;; SPDX-License-Identifier: MIT
;; Copyright © Josep Bigorra <jjbigorra@gmail.com>

;;; Commentary:
;;
;; The Jointhefreeworld application stack.  The list in
;; `(heks-vps settings)` mirrors wolk-jjba's application checkout list:
;; one trunk directory below the Byggsteg job-clone root for every
;; project.  `heks-vps apps clone' and the generated
;; `/etc/heks-vps/jobs/clone-applications.scm' bootstrap missing
;; checkouts in Scheme, without a shell loop.
;;
;; Beside every containerized application's checkout there is its state
;; directory, `/etc/<project>': the deployment's `env.scm' and its SQLite
;; database live there rather than in the checkout, and the image mounts that
;; directory where its entrypoint reads it.  `/etc/heks-vps/jobs/app-state.scm'
;; creates them and moves a database or an `env.scm' that is still in a checkout
;; into them, once.

;;; Code:

(define-module (heks-vps apps)
  #:use-module (ice-9 format)
  #:use-module (srfi srfi-1)
  #:use-module ((heks-vps settings) #:prefix set:)
  #:use-module ((heks-vps core) #:prefix core:)
  #:use-module (heks-vps prelude)
  #:use-module (heks-vps plan)
  #:export (application-repositories
            clone-applications-script
            app-state-specs
            app-state-script
            apps-entries))

(define (application-repositories)
  (set:application-repositories))

(define (clone-applications-script)
  (scheme-script
   (format #f "(use-modules (heks-vps runtime))
(exit (clone-applications
       #:clone-root ~s
       #:repositories '~s
       #:owner ~s))
"
           (set:clone-root)
           (application-repositories)
           (set:admin-user))))

(define (app-state-specs)
  "Return (NAME PROJECT CHECKOUT STATE) for every containerized daemon.

The daemons named in `containerized-apps' are the ones whose image mounts a
state directory; a daemon that runs from its checkout keeps everything in it."
  (filter-map
   (lambda (daemon)
     (let ((name (car daemon))
           (project (cadr daemon)))
       (and (member name (set:containerized-apps))
            (list name
                  project
                  (join-path (set:clone-root) project "trunk")
                  (core:app-state-directory project)))))
   core:app-daemons))

(define (app-state-script)
  "Return the job script that gives every containerized app its state directory."
  (call-script 'runtime "prepare-app-state"
               (format #f "#:log-file ~s~%  #:apps '~s~%  #:owner ~s"
                       (service-log-file 'app-state)
                       (app-state-specs)
                       (set:admin-user))))

(define (apps-entries)
  (append
   (list
    (directory-entry (set:clone-root) #:mode #o2775
                     #:owner "root" #:group "users")
    (file-entry "/etc/heks-vps/jobs/clone-applications.scm"
                (clone-applications-script)
                #:mode #o755)
    (file-entry (job-script-path 'app-state)
                (app-state-script)
                #:mode #o755))
   ;; One /etc subdirectory per containerized application, owned by the account
   ;; its containers run as: env.scm carries the keys an instance seals its
   ;; sessions with, so nobody else has any business in it.  The subdirectories
   ;; an image links its state from (torikomi's sunk/) are staged inside it.
   (append-map
    (lambda (spec)
      (let ((state (cadddr spec))
            (project (cadr spec)))
        (append
         (list (directory-entry state
                                #:mode #o750
                                #:owner (set:admin-user)
                                #:group "users"))
         (map (lambda (name)
                (directory-entry (join-path state name)
                                 #:mode #o750
                                 #:owner (set:admin-user)
                                 #:group "users"))
              (core:app-state-subdirectories project)))))
    (app-state-specs))))

;;; apps.scm ends here
