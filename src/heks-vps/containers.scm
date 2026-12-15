;; heks-vps - a minimal Void Linux web server configuration in Guile Scheme
;;
;; SPDX-License-Identifier: MIT
;; Copyright © Josep Bigorra <jjbigorra@gmail.com>

;;; Commentary:
;;
;; Rootless Podman for the two accounts that need it: the admin login
;; and the build runner (no login; Byggsteg builds run containers as
;; this user).  Rootless Podman needs a subuid/subgid range, a container
;; configuration that suits a build server, an XDG runtime directory, a
;; cgroup it owns, and a Docker-compatible API socket per user.
;;
;; The API sockets are runit services (see `(heks-vps services)'), and
;; the registry login is derived from /etc/secrets/dockerhub-token by
;; `heks-vps secrets-apply' on a 15-minute cron.

;;; Code:

(define-module (heks-vps containers)
  #:use-module (ice-9 format)
  #:use-module (ice-9 optargs)
  #:use-module (srfi srfi-1)
  #:use-module (srfi srfi-13)
  #:use-module ((heks-vps settings) #:prefix set:)
  #:use-module (heks-vps prelude)
  #:use-module (heks-vps plan)
  #:use-module (heks-vps jobs)
  #:export (podman-users
            podman-user-ranges
            podman-api-service-scripts
            podman-registries-conf-text
            podman-storage-conf-text
            podman-policy-json-text
            podman-containers-conf-text
            containers-entries))

(define (podman-users)
  (list (set:admin-user) (set:runner-user)))

;; Deterministic subordinate ID ranges, one 65536-ID block per account.
(define (podman-user-ranges)
  (map (lambda (user index)
         (list user (+ 100000 (* index 65536)) 65536))
       (podman-users)
       (iota (length (podman-users)))))

(define (podman-registries-conf-text)
  "unqualified-search-registries = [\"docker.io\", \"quay.io\", \"ghcr.io\", \"registry.gitlab.com\"]
short-name-mode = \"enforcing\"
")

(define (podman-storage-conf-text)
  "[storage]
driver = \"overlay\"
[storage.options.overlay]
mount_program = \"/usr/bin/fuse-overlayfs\"
mountopt = \"nodev\"
")

(define (podman-policy-json-text)
  "{\"default\": [{\"type\": \"insecureAcceptAnything\"}]}\n")

(define (podman-containers-conf-text)
  "[containers]
default_rootless_network_cmd = \"pasta\"

[engine]
# Void Linux has no systemd user manager to ask for a cgroup: the
# cgroupfs manager creates the container's cgroup directly, as the user,
# under the per-service cgroup that the API runit script hands over.
cgroup_manager = \"cgroupfs\"
events_logger = \"file\"
")

(define (podman-api-run-script user)
  (scheme-script
   (format #f "(use-modules (heks-vps runtime))
(run-podman-api-service #:log-file ~s
                        #:user ~s)
"
           (service-log-file (format #f "podman-api-~a" user))
           user)))

(define (podman-api-service-scripts)
  "Return the (name . script) pairs of the rootless Podman API services."
  (map (lambda (user)
         (cons (format #f "podman-api-~a" user)
               (podman-api-run-script user)))
       (podman-users)))

(define (subid-text)
  (string-join
   (map (lambda (range)
          (format #f "~a:~a:~a" (car range) (cadr range) (caddr range)))
        (podman-user-ranges))
   "\n"))

(define (secrets-apply-script)
  (scheme-script
   (format #f "(use-modules (heks-vps runtime))
(exit (run-command-logged ~s
                          (list \"/usr/local/bin/heks-vps\" \"secrets-apply\" \"--apply\" ~a)))
"
           (service-log-file 'secrets-apply)
           (string-join
            (map (lambda (user) (format #f "\"--user\" ~s" user))
                 (podman-users))
            " "))))

(define (containers-entries)
  (list
   (directory-entry "/etc/containers" #:mode #o755)
   (file-entry "/etc/containers/registries.conf"
               (podman-registries-conf-text)
               #:mode #o644)
   (file-entry "/etc/containers/storage.conf"
               (podman-storage-conf-text)
               #:mode #o644)
   (file-entry "/etc/containers/policy.json"
               (podman-policy-json-text)
               #:mode #o644)
   (file-entry "/etc/containers/containers.conf"
               (podman-containers-conf-text)
               #:mode #o644)
   (file-entry "/etc/subuid"
               (string-append (subid-text) "\n")
               #:mode #o644)
   (file-entry "/etc/subgid"
               (string-append (subid-text) "\n")
               #:mode #o644)
   (file-entry "/etc/heks-vps/jobs/secrets-apply.scm"
               (secrets-apply-script)
               #:mode #o755)
   (file-entry "/etc/cron.d/heks-vps-secrets"
               "SHELL=/bin/sh\nPATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin\nMAILTO=\"\"\n*/15 * * * * root /etc/heks-vps/jobs/secrets-apply.scm\n"
               #:mode #o640)))

;;; containers.scm ends here
