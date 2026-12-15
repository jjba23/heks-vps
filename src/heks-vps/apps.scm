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

;;; Code:

(define-module (heks-vps apps)
  #:use-module (ice-9 format)
  #:use-module (srfi srfi-1)
  #:use-module ((heks-vps settings) #:prefix set:)
  #:use-module (heks-vps prelude)
  #:use-module (heks-vps plan)
  #:export (application-repositories
            clone-applications-script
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

(define (apps-entries)
  (list
   (directory-entry (set:clone-root) #:mode #o2775
                    #:owner "root" #:group "users")
   (file-entry "/etc/heks-vps/jobs/clone-applications.scm"
               (clone-applications-script)
               #:mode #o755)))

;;; apps.scm ends here
