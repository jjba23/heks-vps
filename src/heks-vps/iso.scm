;; heks-vps - a minimal Void Linux web server configuration in Guile Scheme
;;
;; SPDX-License-Identifier: MIT
;; Copyright © Josep Bigorra <jjbigorra@gmail.com>

;;; Commentary:
;;
;; Build an unattended provisioning ISO.  `iso render' writes an include
;; tree for the Void live ISO builder (void-mklive) containing the live
;; provisioning runit service, its Guile runtime library, this checkout
;; and the per-build provisioning configuration.  `iso build' renders
;; that tree, checks out the pinned void-mklive commit and invokes it.
;;
;; The resulting ISO boots a live Void system.  The included runit
;; service runs `(heks-vps provision)' which partitions the target disk,
;; installs Void, applies this configuration and installs GRUB, then
;; reboots or powers off.  Building the ISO needs root because mklive
;; mounts and chroots; rendering and testing the tree does not.

;;; Code:

(define-module (heks-vps iso)
  #:use-module (ice-9 format)
  #:use-module (ice-9 optargs)
  #:use-module (ice-9 ftw)
  #:use-module (srfi srfi-1)
  #:use-module (srfi srfi-13)
  #:use-module ((heks-vps settings) #:prefix set:)
  #:use-module (heks-vps prelude)
  #:use-module (heks-vps plan)
  #:use-module (heks-vps provision)
  #:use-module ((heks-vps runtime) #:prefix rt:)
  #:export (iso-source-directory
            iso-include-entries
            render-iso
            build-iso-command))

(define mklive-url "https://github.com/void-linux/void-mklive.git")
(define mklive-commit "92e580a90a5e806649f95b772650f03a598c9f35")

(define (iso-source-directory)
  (dirname (or (current-filename)
               (string-append (or (getenv "HEKS_VPS_SOURCE") ".")
                              "/src/heks-vps/iso.scm"))))

(define (project-root)
  (canonicalize-path
   (join-path (iso-source-directory) ".." "..")))

(define (skip-checkout-entry? name)
  (member name '(".git" ".freebuff" ".jj" "reports" "dist" "result"
                 "test" ".direnv" "target" "node_modules" ".cache")))

(define (checkout-file-entries root)
  "Return plan file entries that copy the checkout under ROOT."
  (let loop ((relative "") (result '()))
    (let* ((directory (if (string-null? relative)
                          root
                          (join-path root relative)))
           (names (sort (filter (lambda (name)
                                  (not (member name '("." ".."))))
                                (catch #t (lambda () (scandir directory))
                                  (lambda args '())))
                        string<?)))
      (fold
       (lambda (name result)
         (if (skip-checkout-entry? name)
             result
             (let* ((rel (if (string-null? relative)
                             name
                             (join-path relative name)))
                    (full (join-path root rel))
                    (st (catch #t (lambda () (lstat full)) (lambda args #f))))
               (if (not st)
                   result
                   (case (stat:type st)
                     ((directory)
                      (loop rel
                            (cons (directory-entry
                                   (join-path "/usr/local/share/heks-vps" rel)
                                   #:mode #o755)
                                  result)))
                     ((regular)
                      (cons (file-entry
                             (join-path "/usr/local/share/heks-vps" rel)
                             (read-file full)
                             #:mode (let ((mode (logand (stat:mode st) #o777)))
                                      (if (zero? mode) #o644 mode)))
                            result))
                     (else result))))))
       result
       names))))

(define* (iso-include-entries #:key
                             (ssh-keys '())
                             (target-disk (set:iso-target-disk))
                             (after-action (set:iso-after-action))
                             (repository (set:iso-repository)))
  "Return the install plan entries for the ISO include tree."
  (let* ((source (iso-source-directory))
         (provision-run
          (scheme-script
           "(use-modules (heks-vps provision))
(provision-service-main)
" #:lib "/usr/local/lib"))
         (all-keys (append (set:ssh-authorized-keys) ssh-keys))
         (key-text (authorized-keys-text all-keys)))
    (append
     (list
      (directory-entry "/etc/sv/heks-vps-provision" #:mode #o755)
      (file-entry "/etc/sv/heks-vps-provision/run"
                  provision-run
                  #:mode #o755)
      (directory-entry "/etc/runit/runsvdir/default" #:mode #o755)
      (symlink-entry "/etc/runit/runsvdir/default/heks-vps-provision"
                     "/etc/sv/heks-vps-provision")
      (directory-entry "/usr/local/lib/heks-vps" #:mode #o755)
      (file-entry "/usr/local/lib/heks-vps/core.scm"
                  (read-file (join-path source "core.scm"))
                  #:mode #o644)
      (file-entry "/usr/local/lib/heks-vps/runtime.scm"
                  (read-file (join-path source "runtime.scm"))
                  #:mode #o644)
      (file-entry "/usr/local/lib/heks-vps/cve.scm"
                  (read-file (join-path source "cve.scm"))
                  #:mode #o644)
      (file-entry "/usr/local/lib/heks-vps/provision.scm"
                  (read-file (join-path source "provision.scm"))
                  #:mode #o644)
      (directory-entry "/usr/local/share/heks-vps" #:mode #o755)
      (directory-entry "/heks-vps" #:mode #o755)
      (file-entry "/heks-vps/provision.conf"
                  (provision-config-text
                   #:target-disk target-disk
                   #:after-action after-action
                   #:admin-user (set:admin-user)
                   #:repository repository)
                  #:mode #o644)
      (file-entry "/heks-vps/authorized_keys"
                  key-text
                  #:mode #o600))
     (checkout-file-entries (project-root)))))

(define* (render-iso directory #:key
                     (ssh-keys '())
                     (target-disk (set:iso-target-disk))
                     (after-action (set:iso-after-action))
                     (repository (set:iso-repository)))
  "Write the ISO include tree under DIRECTORY and return its entry count."
  (let ((plan (iso-include-entries #:ssh-keys ssh-keys
                                   #:target-disk target-disk
                                   #:after-action after-action
                                   #:repository repository)))
    (stage-plan! plan #:root directory)))

(define (parse-iso-build-options arguments)
  "Return an alist of iso build options or an error string."
  (let loop ((rest arguments) (options '()))
    (if (null? rest)
        (reverse options)
        (let ((argument (car rest))
              (more (cdr rest)))
          (cond
           ((member argument '("--help" "-h"))
            (cons (cons 'help #t) options))
           ((member argument '("--output" "-o" "--disk" "--repository" "-r"
                               "--ssh-key" "--after" "--work-dir"))
            (if (null? more)
                (format #f "missing value for ~a" argument)
                (let* ((key (case (string->symbol argument)
                              ((--output -o) 'output)
                              ((--repository -r) 'repository)
                              ((--disk) 'disk)
                              ((--ssh-key) 'ssh-key)
                              ((--after) 'after)
                              ((--work-dir) 'work-dir)
                              (else (string->symbol argument))))
                       (value (car more)))
                  (if (and (eq? key 'after)
                           (not (member value '("reboot" "poweroff" "none"))))
                      "--after must be reboot, poweroff or none"
                      (loop (cdr more)
                            (cons (cons key value) options))))))
           ((string-prefix? "--output=" argument)
            (loop more (cons (cons 'output (string-drop argument 9)) options)))
           ((string-prefix? "--disk=" argument)
            (loop more (cons (cons 'disk (string-drop argument 7)) options)))
           ((string-prefix? "--repository=" argument)
            (loop more (cons (cons 'repository (string-drop argument 13)) options)))
           ((string-prefix? "--after=" argument)
            (let ((value (string-drop argument 8)))
              (if (member value '("reboot" "poweroff" "none"))
                  (loop more (cons (cons 'after value) options))
                  "--after must be reboot, poweroff or none")))
           ((string-prefix? "--ssh-key=" argument)
            (loop more (cons (cons 'ssh-key (string-drop argument 10)) options)))
           ((string-prefix? "--work-dir=" argument)
            (loop more (cons (cons 'work-dir (string-drop argument 11)) options)))
           (else
            (format #f "unknown option: ~a" argument)))))))

(define (option-ref options key default)
  (let ((entry (assoc key (reverse options))))
    (if entry (cdr entry) default)))

(define (read-key-file path)
  (if (not (file-exists? path))
      (error "iso build: SSH key file does not exist" path)
      (rt:read-lines-safe path)))

(define* (build-iso-command arguments #:key
                            (port (current-output-port))
                            (uid (getuid))
                            (command-runner rt:run-command)
                            (default-work-dir
                             (format #f "/tmp/heks-vps-iso-~a" (getpid))))
  "Run the ISO build command and return its exit status."
  (let ((parsed (parse-iso-build-options arguments)))
    (cond
     ((and (list? parsed) (assoc 'help parsed))
      (display "Usage: heks-vps iso build [OPTIONS]\n\n  -o, --output FILE       ISO output path (default dist/heks-vps.iso)\n      --disk DEVICE       target disk on the new machine (default auto)\n      --repository URL    Void XBPS repository\n      --ssh-key FILE      add a public key for root and the admin user\n      --after ACTION      reboot, poweroff or none (default reboot)\n      --work-dir DIR      keep build files under DIR\n"
               port)
      0)
     ((string? parsed)
      (format (current-error-port) "heks-vps iso build: ~a~%" parsed)
      2)
     (else
      (if (not (zero? uid))
          (begin
            (format (current-error-port)
                    "heks-vps iso build: run as root (mklive mounts and chroots)~%")
            1)
          (let* ((output (option-ref parsed 'output "dist/heks-vps.iso"))
                 (disk (option-ref parsed 'disk (set:iso-target-disk)))
                 (repository (option-ref parsed 'repository (set:iso-repository)))
                 (after-string (option-ref parsed 'after
                                           (symbol->string (set:iso-after-action))))
                 (after (string->symbol after-string))
                 (key-files (filter-map
                             (lambda (entry)
                               (and (eq? (car entry) 'ssh-key) (cdr entry)))
                             parsed))
                 (keys (append-map read-key-file key-files))
                 (work-option (option-ref parsed 'work-dir default-work-dir))
                 (work (if (string-prefix? "/" work-option)
                           work-option
                           (join-path (getcwd) work-option)))
                 (include (join-path work "include"))
                 (cache (join-path work "cache"))
                 (host-cache (join-path work "host-cache"))
                 (mklive-dir (join-path work "mklive"))
                 (output-path (if (string-prefix? "/" output)
                                  output
                                  (join-path (getcwd) output)))
                 (keep-work? (assoc 'work-dir parsed)))
            (if (not (member after '(reboot poweroff none)))
                (begin
                  (format (current-error-port)
                          "heks-vps iso build: --after must be reboot, poweroff or none~%")
                  2)
                (begin
                  (rt:mkdir-p (dirname output-path))
                  (rt:mkdir-p work)
                  (let ((count (render-iso include
                                           #:ssh-keys keys
                                           #:target-disk disk
                                           #:after-action after
                                           #:repository repository)))
                    (format port "heks-vps: rendered ~a ISO include entries under ~a~%"
                            count include))
                  (if (or (file-exists? mklive-dir)
                          (zero? (command-runner
                                  (list "git" "clone" "--depth" "1" mklive-url
                                        mklive-dir))))
                      #t
                      (error "heks-vps iso build: cannot clone void-mklive"))
                  (unless (zero? (command-runner
                                  (list "git" "-C" mklive-dir "fetch" "--depth" "1"
                                        "origin" mklive-commit)))
                    (command-runner (list "git" "-C" mklive-dir "fetch" "origin")))
                  (let ((status (command-runner
                                 (list "git" "-C" mklive-dir "checkout" mklive-commit))))
                    (unless (zero? status)
                      (error "heks-vps iso build: cannot check out pinned void-mklive")))
                  (format port "heks-vps: building ISO with void-mklive ~a~%" mklive-commit)
                  (let* ((original (getcwd))
                         (build-status
                          (dynamic-wind
                            (lambda () (chdir mklive-dir))
                            (lambda ()
                              (command-runner
                               (list "bash" (join-path mklive-dir "mklive.sh")
                                     "-a" "x86_64"
                                     "-o" output-path
                                     "-I" include
                                     "-c" cache
                                     "-H" host-cache
                                     "-p" "guile"
                                     "-S" "dhcpcd"
                                     "-C" "heks.auto=1"
                                     "-T" "heks-vps provision"
                                     "-r" repository)))
                            (lambda () (chdir original)))))
                    (if (zero? build-status)
                        (format port "heks-vps: wrote ~a~%" output-path)
                        (format (current-error-port)
                                "heks-vps iso build: void-mklive failed (exit ~a)~%"
                                build-status))
                    (if (and (zero? build-status) (not keep-work?))
                        (rt:rm-rf work)
                        (format port "heks-vps: kept work directory ~a~%" work))
                    build-status)))))))))

;;; iso.scm ends here
