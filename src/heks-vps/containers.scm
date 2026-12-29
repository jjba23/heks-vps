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
  #:use-module (heks-vps config)
  #:use-module (heks-vps jobs)
  #:export (podman-users
            podman-user-ranges
            podman-subid-text
            subid-range-problem
            podman-api-service-scripts
            podman-registries-conf-text
            podman-storage-conf-text
            podman-policy-json-text
            podman-containers-conf-text
            containers-entries))

(define (podman-users)
  (list (set:admin-user) (set:runner-user)))

;; The lowest subordinate id a host may hand to a container: Void's
;; /etc/login.defs allocates automatic UIDs and GIDs from 1000 up to 60000
;; (`UID_MAX', `GID_MAX'), and `/etc/subuid' starting inside that space would
;; map a container's id onto a host account's id.
(define subid-host-ceiling 60000)

;; Podman maps the container's 16-bit id space in one range, so a smaller
;; range is a container that cannot be started.
(define subid-minimum-count 65536)

(define (subid-range-problem base count)
  "Return why BASE and COUNT cannot be a subordinate id range, or #f.

The check is made when the plan is rendered because the alternative is the
host finding out: `newuidmap' refuses a mapping that asks for more ids than
the range holds, and Podman reports it as `cannot find UID/GID for user'."
  (cond
   ((not (and (exact-integer? base) (exact-integer? count)))
    (format #f "the subordinate id range must be two whole numbers, not ~s and ~s"
            base count))
   ((< base (+ subid-host-ceiling 1))
    (format #f "the subordinate id range starts at ~a, inside the ids the host itself hands out (~a and above is outside /etc/login.defs' UID_MAX)"
            base (+ subid-host-ceiling 1)))
   ((< count subid-minimum-count)
    (format #f "each account gets ~a subordinate ids, and Podman maps ~a in one range"
            count subid-minimum-count))
   (else #f)))

(define (podman-user-ranges)
  "Return (USER START COUNT) for every account that runs rootless Podman.

One block per account from `podman-subuid-base', `podman-subuid-count' ids
each, so the ranges are deterministic, do not overlap and follow the
settings rather than being written into a rendered file by hand."
  (let* ((base (set:podman-subuid-base))
         (count (set:podman-subuid-count))
         (users (podman-users))
         (problem (subid-range-problem base count)))
    (when problem
      (error (format #f "heks-vps: cannot lay out /etc/subuid: ~a" problem)))
    (map (lambda (user index)
           (list user (+ base (* index count)) count))
         users
         (iota (length users)))))

(define (podman-registries-conf-text)
  "Return /etc/containers/registries.conf."
  (ini-text
   (setting "unqualified-search-registries"
            "[\"docker.io\", \"quay.io\", \"ghcr.io\", \"registry.gitlab.com\"]")
   (setting "short-name-mode" "\"enforcing\"")))

(define (podman-storage-conf-text)
  "Return /etc/containers/storage.conf: overlay in userspace, over fuse.

Void has no root-owned overlay for a rootless account, so the storage driver
is fuse-overlayfs and `nodev' keeps a device node a container writes out of
being one."
  (ini-text
   (section "storage"
            (setting "driver" "\"overlay\""))
   (section "storage.options.overlay"
            (setting "mount_program" "\"/usr/bin/fuse-overlayfs\"")
            (setting "mountopt" "\"nodev\""))))

(define (podman-policy-json-text)
  "{\"default\": [{\"type\": \"insecureAcceptAnything\"}]}\n")

(define (podman-containers-conf-text)
  "Return /etc/containers/containers.conf."
  (ini-text
   (section "containers"
            (setting "default_rootless_network_cmd" "\"pasta\""))
   (blank)
   (section "engine"
            (comment "Void Linux has no systemd user manager to ask for a cgroup: the")
            (comment "cgroupfs manager creates the container's cgroup directly, as the user,")
            (comment "under the per-service cgroup that the API runit script hands over.")
            (setting "cgroup_manager" "\"cgroupfs\"")
            (setting "events_logger" "\"file\""))))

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

(define (podman-subid-text)
  "Return the text of /etc/subuid and /etc/subgid: one range per account."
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
   ;; Rootless Podman's id ranges.  root-owned and 0644 like shadow's own
   ;; files: newuidmap and newgidmap refuse a /etc/subuid that another account
   ;; could have written, and the two files are the same ranges because a
   ;; container maps its uids and gids the same way.
   (file-entry "/etc/subuid"
               (string-append (podman-subid-text) "\n")
               #:mode #o644)
   (file-entry "/etc/subgid"
               (string-append (podman-subid-text) "\n")
               #:mode #o644)
   (file-entry "/etc/heks-vps/jobs/secrets-apply.scm"
               (secrets-apply-script)
               #:mode #o755)
   (file-entry "/etc/cron.d/heks-vps-secrets"
               (string-append (cron-header)
                              (cron-line "*/15 * * * *" "root"
                                         "/etc/heks-vps/jobs/secrets-apply.scm"))
               #:mode #o640)))

;;; containers.scm ends here
