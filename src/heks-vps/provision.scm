;; heks-vps - a minimal Void Linux web server configuration in Guile Scheme
;;
;; SPDX-License-Identifier: MIT
;; Copyright © Josep Bigorra <jjbigorra@gmail.com>

;;; Commentary:
;;
;; Unattended provisioning on the live ISO.  The ISO boots a Void live
;; system whose runit service /etc/sv/heks-vps-provision runs
;; `provision-service-main'.  It selects the target disk, partitions and
;; formats it, installs Void base-system, kernel, dracut, GRUB and Guile
;; with XBPS, copies the heks-vps checkout into the new system, runs
;; `secrets bootstrap' and `apply' inside the new root with argv only,
;; installs SSH keys and fstab, generates the initramfs and GRUB config,
;; and then reboots or powers off.
;;
;; Every external command is an argv list; no shell is used.  The module
;; depends only on Guile's standard library, `(heks-vps core)',
;; `(heks-vps runtime)' and `(heks-vps cve)' through the runtime, so it
;; works from /usr/local/lib on the live image as well as from a target
;; chroot.

;;; Code:

(define-module (heks-vps provision)
  #:use-module (ice-9 format)
  #:use-module (ice-9 ftw)
  #:use-module (ice-9 optargs)
  #:use-module (srfi srfi-1)
  #:use-module (srfi srfi-11)
  #:use-module (srfi srfi-13)
  #:use-module ((heks-vps runtime) #:prefix rt:)
  #:use-module ((heks-vps core) #:prefix core:)
  #:use-module ((heks-vps grub) #:prefix grub:)
  #:export (parse-provision-conf
            provision-config-text
            partition-path
            sfdisk-script
            fstab-text
            grub-install-argv
            authorized-keys-text
            select-target-disk
            kernel-versions
            copy-guix-archives!
            copy-carried-directories!
            generate-initramfs!
            install-grub-theme!
            provision-service-main))

(define (console-device value)
  "Return the device path of one `console=' VALUE, or #f when it names none.

The kernel's console arguments carry their options after a comma -
`ttyS0,115200' is `ttyS0' at 115200 baud - and the device is what stands
before it; a value that is already a path is kept as it is."
  (let* ((comma (string-index value #\,))
         (device (if comma (substring value 0 comma) value)))
    (cond
     ((string-null? device) #f)
     ((string-prefix? "/" device) device)
     (else (string-append "/dev/" device)))))

(define* (console-devices #:key (cmdline-file "/proc/cmdline"))
  "Return the consoles the provisioning log is written to, beside stderr.

The kernel gives `/dev/console' to the *last* `console=' on its command
line and to nothing else, and the runit service that provisions the machine
writes to `/dev/console' through its standard error.  The live medium boots
with `console=tty0 console=ttyS0,115200 heks.auto=1' - the VGA console for a
machine with a screen, the serial port for the VPS - so every line the
install said went to ttyS0: on a VM with a screen the install was invisible
and the boot looked like a plain Void login prompt.

So the log goes to every console the command line names, and this is the
list of them that standard error does not already write to: every one but
the last, which is `/dev/console'.  Each console gets each line once - the
screen of a machine with one, and the serial port of the VPS it is for -
and a system started with one `console=' or none has nothing to add.

The command line is read from CMDLINE-FILE, which is the kernel's own on a
booted system and a file a spec can hand over."
  (let* ((named (filter-map
                 (lambda (word)
                   (and (string-prefix? "console=" word)
                        (console-device (substring word (string-length "console=")))))
                 (string-split (or (rt:read-file-safe cmdline-file) "") #\space)))
         (preferred (and (pair? named) (last named))))
    (delete preferred (delete-duplicates named))))

(define (log-line template . args)
  "Write one line of the provisioning log to the file and every console.

The file is what a machine left running for inspection is read from; the
consoles are what a person watching the boot sees.  Standard error already
reaches /dev/console - the kernel's preferred console, and where a person
running the service by hand reads it - which is the one `console-devices'
leaves out, so no console gets a line twice."
  (let ((text (string-append (apply format #f template args) "\n")))
    (display text (current-error-port))
    (force-output (current-error-port))
    (for-each
     (lambda (path)
       (catch #t
         (lambda ()
           (let ((port (open-file path "a")))
             (display text port)
             (close-port port)))
         (lambda args #f)))
     (cons "/var/log/heks-vps-provision.log" (console-devices)))))

(define trim core:trim)

(define* (iso-version-label #:key (file "/heks-vps/iso-version"))
  "Return the tree the booted ISO was built from, or \"unknown\".
`iso render' writes the version `git describe --tags --dirty' answered
with there, so the live log names the build a person booted."
  (let ((text (trim (rt:read-file-safe file))))
    (if (string-null? text) "unknown" text)))

(define (parse-provision-conf path)
  "Parse KEY=VALUE lines from PATH into an alist of strings.
Blank lines and `#' or `;' comments are dropped, never returned as
unspecified values, so CONFIG-REF can walk the result safely."
  (filter-map
   (lambda (line)
     (let ((clean (trim line)))
       (if (or (string-null? clean)
               (string-prefix? "#" clean)
               (string-prefix? ";" clean))
           #f
           (let ((eq (string-index clean #\=)))
             (and eq
                  (cons (trim (substring clean 0 eq))
                        (trim (substring clean (+ eq 1)))))))))
   (rt:read-lines-safe path)))

(define (config-ref config key default)
  (let ((entry (assoc key config)))
    (if entry (cdr entry) default)))

(define* (provision-config-text #:key
                                (target-disk "auto")
                                (after-action 'reboot)
                                (admin-user "joe")
                                (repository "https://repo-default.voidlinux.org/current")
                                (kernel-package "linux")
                                (offline? #f))
  "Return the provision.conf the medium carries.

KERNEL-PACKAGE is the kernel installed on the target (`linux' for the stable
series, `linux-mainline' for the newest one) and OFFLINE? is #t when the
medium carries the install's own packages (the local XBPS repository, the tool
and monitoring archives and the checkout tarballs) - a provisioner told
`offline=1' does not wait for a network route and installs from what is on the
medium.  REPOSITORY is still written: it is the repository the new system's
own xbps.d names for its later upgrades."
  (format #f "# Generated by heks-vps iso render; read by the live provision service.
target_disk=~a
after_action=~a
admin_user=~a
repository=~a
kernel=~a
offline=~a
"
          target-disk
          (if (symbol? after-action)
              (symbol->string after-action)
              after-action)
          admin-user repository kernel-package (if offline? "1" "0")))

(define (partition-path disk index)
  "Return the partition device path for DISK and 1-based INDEX."
  (let ((last (string-ref disk (- (string-length disk) 1))))
    (if (char-numeric? last)
        (format #f "~ap~a" disk index)
        (format #f "~a~a" disk index))))

(define (sfdisk-script uefi?)
  (if uefi?
      "label: gpt\nstart=2048,size=1048576,type=C12A7328-F81F-11D2-BA4B-00A0C93EC93B,name=EFI\ntype=0FC63DAF-8483-4772-8E79-3D69D8477DE4,name=root\n"
      "label: dos\nstart=2048,type=83,bootable\n"))

(define (fstab-text root-uuid efi-uuid)
  (string-append
   (format #f "UUID=~a / ext4 defaults,noatime 0 1\n" root-uuid)
   (if efi-uuid
       (format #f "UUID=~a /boot/efi vfat umask=0077 0 2\n" efi-uuid)
       "")
   "tmpfs /tmp tmpfs defaults,nosuid,nodev 0 0\n"))

(define (authorized-keys-text keys)
  (string-concatenate
   (map (lambda (key)
          (let ((line (trim key)))
            (if (string-null? line)
                ""
                (string-append line "\n"))))
        keys)))

(define (grub-install-argv uefi? disk)
  (if uefi?
      (list "grub-install" "--target=x86_64-efi"
            "--efi-directory=/boot/efi"
            "--bootloader-id=void"
            "--boot-directory=/boot"
            disk)
      (list "grub-install" "--target=i386-pc"
            "--boot-directory=/boot"
            disk)))

;;; ====== Running commands ======

(define* (run-status argv #:key input script)
  (log-line "provision: running ~a~a"
            (string-join argv " ")
            (cond
             (script " < script")
             (input (format #f " < ~a" input))
             (else "")))
  (cond
   (script (rt:run-with-input-text script argv))
   (input (rt:run-with-stdin-file input argv))
   (else (rt:run-command argv))))

(define* (run! argv #:key input script)
  (let ((status (run-status argv #:input input #:script script)))
    (unless (zero? status)
      (error (format #f "provision: command failed (exit ~a): ~a"
                     status (string-join argv " "))))))

(define (run-soft argv)
  (run-status argv))

(define (capture argv)
  (let-values (((code output) (rt:run-capture argv)))
    (if (zero? code)
        (trim output)
        (begin
          (log-line "provision: optional command failed (exit ~a): ~a"
                    code (string-join argv " "))
          ""))))

(define (run-with-script argv script)
  "Run ARGV with SCRIPT text on its standard input.

The script goes through a pipe and never becomes a file: on the live ISO
the provision service runs while the boot is still settling, and there
`sfdisk' read the script file it had just been handed as empty - it
printed `>>> Done.' with a new situation holding no partitions and
exited 1, so the disk was never partitioned.  With the script on a pipe
there is no file in /tmp to be missing when the child reads it."
  (run! argv #:script script))

(define (file-trim path)
  (trim (or (rt:read-first-line path) "")))

(define (wait-for label seconds predicate)
  (let loop ((remaining seconds))
    (cond
     ((predicate) #t)
     ((<= remaining 0)
      (log-line "provision: timed out waiting for ~a" label)
      #f)
     (else
      (sleep 2)
      (loop (- remaining 2))))))

;;; ====== Disk selection and detection ======

(define (block-names)
  (catch #t
    (lambda ()
      (let* ((entries (sort (catch #t
                              (lambda () (scandir "/sys/block"))
                              (lambda args '()))
                            string<?))
             (wanted
              (filter
               (lambda (name)
                 (and (not (member name '("." "..")))
                      (not (string-prefix? "loop" name))
                      (not (string-prefix? "ram" name))
                      (not (string-prefix? "sr" name))
                      (not (string-prefix? "zram" name))
                      (not (string-prefix? "dm-" name))
                      (not (string-prefix? "md" name))
                      (not (string-prefix? "nbd" name))
                      (not (string-prefix? "fd" name))
                      (not (file-exists?
                            (string-append "/sys/block/" name "/partition")))))
               entries)))
        wanted))
    (lambda args '())))

(define (block-removable? name)
  (string=? (file-trim (string-append "/sys/block/" name "/removable")) "1"))

(define (block-size-bytes name)
  (let ((sectors (string->number
                  (file-trim (string-append "/sys/block/" name "/size")))))
    (if sectors (* sectors 512) 0)))

(define* (select-target-disk configured #:key (log-procedure log-line))
  (if (and configured
           (not (string=? configured "auto"))
           (> (string-length configured) 0))
      (let ((resolved (catch #t
                        (lambda () (canonicalize-path configured))
                        (lambda args configured))))
        (log-procedure "provision: using configured target disk ~a" resolved)
        resolved)
      (let ((candidates
             (filter (lambda (name)
                       (and (not (block-removable? name))
                            (>= (block-size-bytes name)
                                (* 4 1024 1024 1024))))
                     (block-names))))
        (if (null? candidates)
            (let ((all (block-names)))
              (if (null? all)
                  (error "provision: no target disk found")
                  (let ((picked (car all)))
                    (log-procedure "provision: using disk ~a" picked)
                    (string-append "/dev/" picked))))
            (let ((picked (car candidates)))
              (log-procedure "provision: auto-selected target disk ~a (~a bytes)"
                            picked (block-size-bytes picked))
              (string-append "/dev/" picked))))))

(define (partition-type part)
  (capture (list "blkid" "-o" "value" "-s" "TYPE" part)))

(define (partition-uuid part)
  (capture (list "blkid" "-o" "value" "-s" "UUID" part)))

(define* (partitions-of disk #:key (sys-block "/sys/block"))
  "Return the partition device paths of DISK, as found under SYS-BLOCK.
`.' and `..' are dropped with an explicit #f: `unless' returns
#<unspecified> for them, which filter-map keeps and the caller would
then hand to `blkid' and `string-join'."
  (let* ((name (basename disk))
         (sysdir (string-append sys-block "/" name)))
    (if (file-exists? sysdir)
        (filter-map
         (lambda (entry)
           (if (member entry '("." ".."))
               #f
               (and (file-exists?
                     (string-append sysdir "/" entry "/partition"))
                    (string-append "/dev/" entry))))
         (sort (catch #t (lambda () (scandir sysdir)) (lambda args '()))
               string<?))
        '())))

(define (existing-install disk)
  "Return #t when DISK has a partition with /etc/heks-vps/installed."
  (let loop ((parts (partitions-of disk)))
    (if (null? parts)
        #f
        (let ((probe "/mnt/heks-vps-probe"))
          (if (string=? (partition-type (car parts)) "ext4")
              (begin
                (rt:mkdir-p probe)
                (if (zero? (run-soft (list "mount" "-o" "ro" (car parts) probe)))
                    (let ((found (file-exists?
                                  (string-append probe "/etc/heks-vps/installed"))))
                      (catch #t
                        (lambda () (run-soft (list "umount" probe)))
                        (lambda args #f))
                      (if found #t (loop (cdr parts))))
                    (loop (cdr parts))))
              (loop (cdr parts)))))))

(define* (wait-for-partitions disk count #:key (partitions partitions-of))
  (wait-for "partitions"
            20
            (lambda ()
              (and (>= (length (partitions disk)) count)
                   (file-exists? (partition-path disk count))))))

;;; ====== Running inside the new root ======

(define (bind-mount! source target)
  (rt:mkdir-p target)
  (run! (list "mount" "--bind" source target)))

(define (cleanup-mounts! root)
  (for-each
   (lambda (path)
     (catch #t
       (lambda () (run-soft (list "umount" path)))
       (lambda args #f)))
   (list (string-append root "/run")
         (string-append root "/sys")
         (string-append root "/proc")
         (string-append root "/dev")
         (string-append root "/boot/efi")
         root)))

(define* (chroot-argv target argv #:key (extra-env '()))
  (append
   (list "chroot" target "/usr/bin/env" "-i"
         "PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"
         "HOME=/root" "TERM=linux" "LANG=C.UTF-8")
   extra-env
   argv))

(define* (chroot-run! target argv #:key (extra-env '()) (fatal? #f))
  (let ((full (chroot-argv target argv #:extra-env extra-env)))
    (if fatal?
        (run! full)
        (run-soft full))))

(define* (copy-checkout! target #:key
                         (source "/usr/local/share/heks-vps")
                         (commit-file "/heks-vps/commit"))
  (let ((destination
         (string-append target "/etc/byggsteg/job-clone/heks-vps/trunk")))
    (if (not (file-exists? source))
        (error "provision: checkout source is missing on the live image")
        (begin
          (rt:mkdir-p (dirname destination))
          (rt:rm-rf destination)
          (rt:copy-tree source destination)
          (chmod (string-append destination "/bin/heks-vps") #o755)
          ;; The commit this medium was cut from, kept beside the checkout so
          ;; `upgrade-checkout' can adopt it as the base of the new system's
          ;; git history: the copy above has no `.git' of its own.
          (let ((commit (string-trim-both (rt:read-file-safe commit-file))))
            (when (> (string-length commit) 0)
              (rt:mkdir-p (string-append target "/etc/heks-vps"))
              (rt:write-file-atomic
               (string-append target "/etc/heks-vps/iso-commit")
               (format #f "~a\n" commit)
               #:mode #o644)
              (log-line "provision: the medium was built from commit ~a"
                        commit)))
          (log-line "provision: copied heks-vps checkout to ~a" destination)))))

(define* (write-target-keys! target config
                             #:key (keys-file "/heks-vps/authorized_keys"))
  (let* ((keys (if (file-exists? keys-file)
                   (rt:read-lines-safe keys-file)
                   '()))
         (admin (or (config-ref config "admin_user" "joe") "joe"))
         (key-text (authorized-keys-text keys)))
    (if (string-null? key-text)
        (log-line "provision: no SSH authorized keys were included in the image")
        (begin
          (rt:mkdir-p (string-append target "/root/.ssh") #o700)
          (rt:write-file-atomic
           (string-append target "/root/.ssh/authorized_keys")
           key-text #:mode #o600)
          (rt:mkdir-p (string-append target "/home/" admin "/.ssh") #o700)
          (rt:write-file-atomic
           (string-append target "/home/" admin "/.ssh/authorized_keys")
           key-text #:mode #o600)
          (chroot-run! target
                       (list "chown" "-R" (format #f "~a:users" admin)
                             (format #f "/home/~a/.ssh" admin)))
          (chroot-run! target
                       (list "chmod" "700" (format #f "/home/~a/.ssh" admin)))
          (log-line "provision: installed ~a SSH key(s) for root and ~a"
                    (length keys) admin)))))

(define (kernel-versions target)
  (append-map
   (lambda (relative)
     (let ((path (string-append target relative)))
       (if (file-exists? path)
           (filter (lambda (name)
                     (and (not (member name '("." "..")))
                          (core:directory? (string-append path "/" name))))
                   (catch #t (lambda () (scandir path)) (lambda args '())))
           '())))
   '("/usr/lib/modules" "/lib/modules")))

;;; ====== Installing the target system ======

(define (offline-install? config)
  "Return #t when the medium carries the install's own packages."
  (string=? (config-ref config "offline" "0") "1"))

(define (target-kernel config)
  "Return the kernel package the medium installs on the target."
  (config-ref config "kernel" "linux"))

(define* (install-target-system! target config uefi? disk #:key
                                 (xbps-install "/usr/bin/xbps-install")
                                 (local-repository "/heks-vps/xbps"))
  (let* ((repository (config-ref config "repository"
                                 "https://repo-default.voidlinux.org/current"))
         (offline? (and (offline-install? config)
                        (core:directory? local-repository)))
         (install-repository (if offline? local-repository repository))
         (keys-source "/var/db/xbps/keys")
         (keys-target (string-append target "/var/db/xbps/keys")))
    (catch #t
      (lambda ()
        (rt:mkdir-p (dirname keys-target))
        (rt:copy-tree keys-source keys-target))
      (lambda args #f))
    (let ((resolv (string-append target "/etc/resolv.conf")))
      (rt:mkdir-p (dirname resolv))
      (if (file-exists? "/etc/resolv.conf")
          (rt:copy-file-mode "/etc/resolv.conf" resolv #o644)
          (rt:write-file-atomic resolv "nameserver 1.1.1.1\n" #:mode #o644)))
    ;; The repository this install was configured with is the one the new
    ;; system's own `xbps-install' should use: `apply' runs inside the chroot
    ;; and would otherwise reach for the distribution's default mirror - a
    ;; different host, a different rate, and on a machine behind a mirror not
    ;; a repository at all.  The override lives in /etc/xbps.d, which xbps
    ;; reads over the repository files a package ships.  An offline install
    ;; names the same remote repository here and reads the medium's local one
    ;; through `-R' below: what is installed from and what the system upgrades
    ;; from are two different questions.
    (let ((xbpsd (string-append target "/etc/xbps.d")))
      (rt:mkdir-p xbpsd)
      (rt:write-file-atomic (string-append xbpsd "/00-repository-main.conf")
                            (format #f "repository=~a\n" repository)
                            #:mode #o644))
    (let* ((packages
            (append (list "base-system" (target-kernel config)
                          "dracut" "grub" "guile")
                    (if uefi? (list "grub-x86_64-efi") '())))
           (argv (append
                  (list xbps-install "-S" "-y"
                        "-r" target "-R" install-repository)
                  ;; `-i' ignores the repositories in xbps.d: the local
                  ;; repository is the only one an offline install may ask.
                  (if offline? (list "-i") '())
                  packages)))
      (when offline?
        (log-line "provision: installing target packages from the carried repository ~a"
                  install-repository))
      (log-line "provision: installing target packages: ~a"
                (string-join packages " "))
      (run! argv))))

(define* (copy-guix-archives! target #:key
                              (source core:guix-archive-directory)
                              (cache core:guix-archive-cache-directory))
  "Copy the Guix archive the live medium carries into TARGET's cache.

The medium carries Guix's binary installation so the install does not have to
fetch 130 MiB over whatever link the machine has: the archive lands where
`install-guix' looks for it before it thinks of downloading, and the job
verifies the same pinned digest either way.  A medium that carries none - a
build with `enable-guix?' off - is not an error: the job downloads it.
Returns the names it copied."
  (let ((names (if (not (core:directory? source))
                   '()
                   (sort (filter (lambda (name)
                                   (and (string-prefix? "guix-binary-" name)
                                        (string-suffix? ".tar.xz" name)))
                                 (catch #t (lambda () (scandir source))
                                   (lambda args '())))
                         string<?))))
    (for-each
     (lambda (name)
       (let ((destination (string-append target cache "/" name)))
         (rt:mkdir-p (dirname destination))
         (rt:copy-file-mode (string-append source "/" name) destination #o644)
         (log-line "provision: copied the Guix archive ~a into the new system"
                   name)))
     names)
    names))

(define* (copy-carried-directories! target #:key
                                    (source-root "/heks-vps")
                                    (cache core:offline-cache-directory))
  "Copy the offline payload the medium carries into TARGET's cache.

The directories are `xbps' (the local XBPS repository the install reads),
`tools' and `monitoring' (the release archives their jobs install from) and
`apps' (the application checkouts as tarballs `apps clone' unpacks).  A medium
built with `iso-offline?' off has none of them and this copies nothing."
  (for-each
   (lambda (name)
     (let ((source (string-append (string-trim-right source-root #\/) "/" name))
           (destination (string-append target cache "/" name)))
       (when (core:directory? source)
         (rt:mkdir-p (dirname destination))
         (rt:copy-tree source destination)
         (log-line "provision: copied the carried ~a directory into the new system"
                   name))))
   '("xbps" "tools" "monitoring" "apps")))

(define (configure-checkout! root config)
  (let* ((checkout "/etc/byggsteg/job-clone/heks-vps/trunk")
         (admin (or (config-ref config "admin_user" "joe") "joe"))
         (local-repository "/var/cache/heks-vps/xbps")
         (offline? (core:directory? (string-append root local-repository)))
         ;; The chroot's `apply' installs the package list: handed the carried
         ;; repository through the environment, `install-packages-argv' reads
         ;; it with `-i -R' and no remote mirror is contacted.  Without the
         ;; directory the variable is absent and the target's xbps.d (the
         ;; remote repository) is what the install uses, as before.
         (env (append
               (list "HEKS_VPS_ROOT=/etc/byggsteg/job-clone/heks-vps/trunk")
               (if offline?
                   (list (string-append "HEKS_VPS_XBPS_REPOSITORY=" local-repository))
                   '()))))
    (when offline?
      (log-line "provision: the chroot installs from the carried repository ~a"
                local-repository))
    (chroot-run! root
                 (list (string-append checkout "/bin/heks-vps")
                       "secrets" "bootstrap")
                 #:extra-env env)
    (unless (file-exists? (string-append root "/etc/secrets/mpd-admin"))
      (error "provision: secrets bootstrap did not create the radio passwords"))
    (chroot-run! root
                 (list (string-append checkout "/bin/heks-vps")
                       "apply")
                 #:extra-env env
                 #:fatal? #t)
    (chroot-run! root
                 (list (string-append checkout "/bin/heks-vps")
                       "secrets-apply" "--apply" "--user" admin)
                 #:extra-env env)
    (chroot-run! root
                 (list (string-append checkout "/bin/heks-vps")
                       "apps" "clone")
                 #:extra-env env)))

(define* (generate-initramfs! root #:key
                              (kernel-finder kernel-versions)
                              (runner chroot-run!))
  (let ((versions (delete-duplicates (kernel-finder root))))
    (when (null? versions)
      (error "provision: no kernel modules found for dracut"))
    (for-each
     (lambda (version)
       (runner root
               (list "dracut" "--force" "--no-hostonly"
                     "--kver" version)
               #:fatal? #t))
     versions)))

(define* (install-grub-theme!
          root
          #:key
          (checkout-source "/usr/local/share/heks-vps")
          (background-source (grub:grub-background-source)))
  "Write the boot theme, its picture and /etc/default/grub under ROOT.

The theme is the one heks-linux boots with - green ink on the rain - so the
machine this medium installs boots to the same screen as the medium and as a
heks-linux machine: /boot/grub/themes/heks/theme.txt and the picture it draws
behind the menu, and /etc/default/grub, which is where `grub-mkconfig' reads
GRUB_THEME and the colours it falls back to on a machine GRUB cannot draw a
picture on.

The picture is the checkout's, the same file the medium's own boot menu was
drawn with (void-mklive's SPLASH_IMAGE), so nothing is downloaded and the two
boots cannot drift apart.  A checkout without it writes no GRUB_THEME at all:
an entry naming a theme that is not there is an error screen where a boot menu
should be, and an unthemed menu boots.  Returns #t when the theme was written
and #f when the picture was missing."
  (let ((picture (string-append (string-trim-right checkout-source #\/)
                                "/" background-source)))
    (if (not (file-exists? picture))
        (begin
          (log-line "provision: no boot theme picture at ~a; leaving GRUB unthemed"
                    picture)
          #f)
        (begin
          (rt:mkdir-p (string-append root (grub:grub-theme-directory)))
          (rt:write-file-atomic (string-append root (grub:grub-theme-path))
                                (grub:grub-theme)
                                #:mode #o644)
          (rt:copy-file-mode picture
                             (string-append root (grub:grub-background-path))
                             #o644)
          (rt:write-file-atomic (string-append root "/etc/default/grub")
                                (grub:grub-defaults)
                                #:mode #o644)
          (log-line "provision: the boot menu is themed (GRUB_THEME=~a)"
                    (grub:grub-theme-path))
          #t))))

(define* (install-bootloader! root uefi? disk #:key
                              (checkout-source "/usr/local/share/heks-vps"))
  ;; Before anything writes to /boot: grub-mkconfig is what turns
  ;; /etc/default/grub's GRUB_THEME into the menu every entry carries, and the
  ;; theme it names has to be there when it reads it.
  (install-grub-theme! root #:checkout-source checkout-source)
  (let* ((grub-argv (grub-install-argv uefi? disk))
         (status (run-soft (chroot-argv root grub-argv))))
    (when (and uefi? (not (zero? status)))
      (log-line "provision: standard EFI install failed; trying removable EFI path")
      (run! (chroot-argv
             root
             (list "grub-install" "--target=x86_64-efi"
                   "--efi-directory=/boot/efi"
                   "--bootloader-id=void"
                   "--boot-directory=/boot"
                   "--removable" disk))))
    (when (and (not uefi?) (not (zero? status)))
      (error "provision: grub-install failed"))
    (chroot-run! root
                 (list "grub-mkconfig" "-o" "/boot/grub/grub.cfg")
                 #:fatal? #t)))

(define* (provision-disk! disk config uefi? root #:key
                          (partitions partitions-of)
                          (checkout-source "/usr/local/share/heks-vps")
                          (keys-file "/heks-vps/authorized_keys")
                          (guix-source core:guix-archive-directory)
                          (xbps-install "/usr/bin/xbps-install"))
  (rt:mkdir-p root #o755)
  (run-with-script
   (list "sfdisk" "--wipe" "always" "--wipe-partitions" "always" disk)
   (sfdisk-script uefi?))
  (unless (wait-for-partitions disk (if uefi? 2 1) #:partitions partitions)
    (error "provision: target partitions did not appear"))
  (let* ((efi-part (and uefi? (partition-path disk 1)))
         (root-part (partition-path disk (if uefi? 2 1))))
    (when uefi?
      (run! (list "mkfs.vfat" "-F" "32" "-n" "HEKS-EFI" efi-part)))
    (run! (list "mkfs.ext4" "-F" "-L" "heks-root" root-part))
    (run! (list "mount" root-part root))
    (dynamic-wind
      (lambda () #t)
      (lambda ()
        (when uefi?
          (rt:mkdir-p (string-append root "/boot/efi"))
          (run! (list "mount" efi-part (string-append root "/boot/efi"))))
        (for-each
         (lambda (pair)
           (bind-mount! (car pair) (string-append root (cdr pair))))
         '(("/dev" . "/dev")
           ("/proc" . "/proc")
           ("/sys" . "/sys")
           ("/run" . "/run")))
        (install-target-system! root config uefi? disk
                                #:xbps-install xbps-install)
        (copy-checkout! root #:source checkout-source)
        ;; Before `apply' runs in the chroot: the archive has to be there for
        ;; the Guix install job to find instead of downloading it.
        (copy-guix-archives! root #:source guix-source)
        (copy-carried-directories! root)
        (configure-checkout! root config)
        (write-target-keys! root config #:keys-file keys-file)
        (let ((root-uuid (partition-uuid root-part))
              (efi-uuid (and efi-part (partition-uuid efi-part))))
          (unless (> (string-length root-uuid) 0)
            (error "provision: could not read root filesystem UUID"))
          (rt:write-file-atomic (string-append root "/etc/fstab")
                                (fstab-text root-uuid efi-uuid)
                                #:mode #o644))
        (generate-initramfs! root)
        (install-bootloader! root uefi? disk
                             #:checkout-source checkout-source)
        (rt:write-file-atomic
         (string-append root "/etc/heks-vps/installed")
         (format #f "~a\n" (car (gettimeofday)))
         #:mode #o644)
        (log-line "provision: install complete"))
      (lambda ()
        (cleanup-mounts! root)))))

(define* (provision-service-main)
  "Entry point of the live provisioning runit service."
  (let ((done-marker "/run/heks-vps-provision-done"))
    (cond
     ((not (string-contains (or (rt:read-file-safe "/proc/cmdline") "")
                            "heks.auto=1"))
      (log-line "provision: heks.auto=1 is not on the kernel command line; staying idle")
      (let loop () (sleep 3600) (loop)))
     ((file-exists? done-marker)
      (log-line "provision: already finished in this live session")
      (let loop () (sleep 3600) (loop)))
     (else
      (rt:mkdir-p "/var/log" #o755)
      (let* ((config (parse-provision-conf "/heks-vps/provision.conf"))
             (uefi? (file-exists? "/sys/firmware/efi"))
             (root "/mnt/heks-vps-target")
             (already? #f)
             (failed? #f))
        (catch #t
          (lambda ()
            (log-line "provision: starting unattended install (uefi=~a, iso=~a, kernel=~a, offline=~a)"
                      uefi? (iso-version-label) (target-kernel config)
                      (offline-install? config))
            ;; An offline medium carries the install's own packages and needs
            ;; no route; on a medium that does not, the network has to come up
            ;; before xbps can ask a repository for anything.
            (if (offline-install? config)
                (log-line "provision: installing from the medium; no network route is needed")
                (unless (wait-for "network" 120
                                  (lambda ()
                                    (string-contains (capture (list "ip" "route"))
                                                     "default")))
                  (error "provision: no network route became available")))
            (let ((disk (select-target-disk
                         (config-ref config "target_disk" "auto"))))
              (if (and (existing-install disk)
                       (not (string=? (or (getenv "HEKS_VPS_FORCE") "") "1")))
                  (begin
                    (set! already? #t)
                    (log-line "provision: ~a already has an installed heks-vps system"
                              disk)
                    (log-line "provision: remove the ISO and boot from ~a" disk))
                  (begin
                    (log-line "provision: target disk is ~a" disk)
                    (provision-disk! disk config uefi? root)
                    (rt:write-file-atomic done-marker "installed\n")))))
          (lambda (key . args)
            (set! failed? #t)
            (log-line "provision: FAILED: ~a ~s" key args)
            (rt:write-file-atomic done-marker "failed\n")))
        (cond
         (failed?
          (log-line "provision: staying on the live system for inspection")
          (let loop () (sleep 3600) (loop)))
         (already?
          (run-soft (list "poweroff"))
          (let loop () (sleep 3600) (loop)))
         (else
          (let ((after (config-ref config "after_action" "reboot")))
            (log-line "provision: after action is ~a" after)
            (cond
             ((string=? after "poweroff") (run-soft (list "poweroff")))
             ((string=? after "none") (log-line "provision: staying powered on"))
             (else (run-soft (list "reboot"))))
            (let loop () (sleep 3600) (loop))))))))))

;;; provision.scm ends here
