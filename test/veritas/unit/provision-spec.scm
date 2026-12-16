;; heks-vps - tests for the unattended live provisioning flow
;;
;; SPDX-License-Identifier: MIT
;; Copyright © Josep Bigorra <jjbigorra@gmail.com>

;;; Commentary:
;;
;; The provisioning service only runs on the live ISO, which needs root
;; and a boot to exercise normally.  These tests run the same code as a
;; normal user by putting stub commands first in PATH: sfdisk, mkfs.*,
;; mount, umount, blkid, xbps-install and chroot record their argv into a
;; log and emulate just enough of their behaviour (a package install
;; creates the kernel modules directory, blkid reports UUIDs).  Every
;; external command the installer issues is an argv list resolved through
;; PATH, so the whole install runs, including the chroot steps, and the
;; log pins down what the live system would have executed.

;;; Code:

(define-module (veritas unit provision-spec)
  #:use-module (veritas veritas)
  #:use-module (veritas temp)
  #:use-module (ice-9 format)
  #:use-module (ice-9 optargs)
  #:use-module (ice-9 textual-ports)
  #:use-module (srfi srfi-1)
  #:use-module (srfi srfi-13)
  #:use-module ((heks-vps core) #:prefix core:)
  #:use-module (heks-vps provision)
  #:export (spec))

(define (contains? text needle)
  (and (string-contains text needle) #t))

(define (file-mode path)
  (logand (stat:mode (stat path)) #o777))

(define (read-text path)
  (call-with-input-file path get-string-all))

(define (write-stub! bin name body)
  "Write an executable stub command NAME into BIN that logs its argv.
BODY is extra shell text run after the argv is recorded."
  (let ((path (string-append bin "/" name)))
    (core:write-file-atomic
     path
     (string-append
      "#!/bin/sh\n"
      "printf '%s %s\\n' \"" name "\" \"$*\" >> \"$HEKS_STUB_LOG\"\n"
      body
      "exit 0\n")
     #:mode #o755)
    path))

(define (make-live-fixture base)
  "Create stub commands, a fake disk, checkout, keys and provision.conf."
  (let ((bin (string-append base "/bin"))
        (checkout (string-append base "/checkout"))
        (root (string-append base "/root"))
        (disk (string-append base "/fakedisk"))
        (keys (string-append base "/authorized_keys"))
        (log (string-append base "/calls.log"))
        (guix (string-append base "/guix"))
        (conf (string-append base "/provision.conf")))
    (core:mkdir-p bin)
    (core:mkdir-p (string-append checkout "/bin"))
    ;; The archive the medium carries: the provisioner copies it into the new
    ;; system's cache so `install-guix' unpacks it instead of downloading it.
    (core:mkdir-p guix)
    (core:write-file-atomic
     (string-append guix "/" (core:guix-archive-filename "1.5.0"))
     "fake guix archive\n" #:mode #o644)
    (core:write-file-atomic (string-append guix "/notes.txt") "not an archive\n"
                            #:mode #o644)
    (core:write-file-atomic (string-append checkout "/bin/heks-vps")
                            "#!/bin/sh\n" #:mode #o755)
    ;; The live install checks that `secrets bootstrap' created this
    ;; marker; the stub chroot cannot run the real thing.
    (core:mkdir-p (string-append root "/etc/secrets"))
    (core:write-file-atomic (string-append root "/etc/secrets/mpd-admin")
                            "secret\n" #:mode #o600)
    (core:write-file-atomic disk "disk\n")
    (core:write-file-atomic (string-append disk "1") "part1\n")
    (core:write-file-atomic (string-append disk "2") "part2\n")
    (core:write-file-atomic keys
                            "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAITest live@example\n"
                            #:mode #o600)
    (core:write-file-atomic
     conf
     (provision-config-text #:target-disk disk
                            #:after-action 'poweroff
                            #:admin-user "joe"
                            #:repository "https://repo.example/current")
     #:mode #o644)
    (for-each (lambda (name) (write-stub! bin name ""))
              '("mount" "umount" "mkfs.vfat" "mkfs.ext4" "ip"))
    (write-stub! bin "sfdisk" "cat >> \"$HEKS_STUB_LOG\"\n")
    (write-stub! bin "blkid"
                 (string-append
                  "case \"$*\" in\n"
                  "  *1) echo 11111111-1111-1111-1111-111111111111 ;;\n"
                  "  *) echo 22222222-2222-2222-2222-222222222222 ;;\n"
                  "esac\n"))
    (write-stub! bin "xbps-install"
                 (string-append
                  "target=\"\"\n"
                  "prev=\"\"\n"
                  "for argument in \"$@\"; do\n"
                  "  if [ \"$prev\" = \"-r\" ]; then target=\"$argument\"; fi\n"
                  "  prev=\"$argument\"\n"
                  "done\n"
                  "if [ -n \"$target\" ]; then\n"
                  "  mkdir -p \"$target/usr/lib/modules/6.6.1-heks\"\n"
                  "fi\n"))
    (write-stub! bin "chroot"
                 (string-append
                  "if [ -n \"$HEKS_STUB_CHROOT_FAIL\" ]; then\n"
                  "  case \"$*\" in\n"
                  "    *\"$HEKS_STUB_CHROOT_FAIL\"*) exit 1 ;;\n"
                  "  esac\n"
                  "fi\n"))
    (list (cons 'bin bin) (cons 'root root) (cons 'disk disk)
          (cons 'keys keys) (cons 'log log) (cons 'conf conf)
          (cons 'checkout checkout) (cons 'guix guix))))

(define (fixture-ref fixture key)
  (cdr (assoc key fixture)))

(define (with-live-environment bin log thunk)
  "Run THUNK with the stub commands in BIN first on PATH and LOG for them."
  (let ((old-path (getenv "PATH"))
        (old-log (getenv "HEKS_STUB_LOG"))
        (old-fail (getenv "HEKS_STUB_CHROOT_FAIL")))
    (dynamic-wind
      (lambda ()
        (setenv "PATH" (string-append bin ":/usr/bin:/bin"))
        (setenv "HEKS_STUB_LOG" log)
        (unsetenv "HEKS_STUB_CHROOT_FAIL"))
      thunk
      (lambda ()
        (if old-path (setenv "PATH" old-path) (unsetenv "PATH"))
        (if old-log
            (setenv "HEKS_STUB_LOG" old-log)
            (unsetenv "HEKS_STUB_LOG"))
        (if old-fail
            (setenv "HEKS_STUB_CHROOT_FAIL" old-fail)
            (unsetenv "HEKS_STUB_CHROOT_FAIL"))))))

(define* (run-provision! fixture uefi? #:key (fail-chroot #f))
  "Run the live install against FIXTURE with stub commands."
  (let ((disk (fixture-ref fixture 'disk))
        (config (parse-provision-conf (fixture-ref fixture 'conf))))
    (with-live-environment (fixture-ref fixture 'bin) (fixture-ref fixture 'log)
      (lambda ()
        (if fail-chroot (setenv "HEKS_STUB_CHROOT_FAIL" fail-chroot))
        ((@@ (heks-vps provision) provision-disk!)
         disk config uefi? (fixture-ref fixture 'root)
         #:partitions
         (lambda (target)
           (if uefi?
               (list (string-append target "1") (string-append target "2"))
               (list (string-append target "1"))))
         #:checkout-source (fixture-ref fixture 'checkout)
         #:keys-file (fixture-ref fixture 'keys)
         #:guix-source (fixture-ref fixture 'guix)
         #:xbps-install
         (string-append (fixture-ref fixture 'bin) "/xbps-install"))))))

(define (calls fixture)
  (let ((log (fixture-ref fixture 'log)))
    (if (file-exists? log) (read-text log) "")))

(define (provision-suite)
  (suite "Unattended live provisioning"
    #:concurrent? #f
    (test "Waiting Retries and Gives Up"
      (let ((checks 0))
        (assert-true
         ((@@ (heks-vps provision) wait-for)
          "stub" 4 (lambda ()
                     (set! checks (+ checks 1))
                     (> checks 1)))
         #:name "A predicate that succeeds on the retry ends the wait")
        (assert-equal #:expect 2 #:got checks
          #:name "The wait slept and tried the predicate again")
        (assert-equal #:expect #f
          #:got ((@@ (heks-vps provision) wait-for) "stub" 0 (lambda () #f))
          #:name "A wait with no time left returns #f")))
    (test "Disk Detection Skips Virtual Block Devices"
      (let ((names ((@@ (heks-vps provision) block-names))))
        (assert-true (list? names)
          #:name "The block device list is a list")
        (assert-true
         (every (lambda (name) (string? name)) names)
         #:name "Every block device name is a string")
        (assert-equal #:expect '()
          #:got (filter (lambda (name)
                          (any (lambda (prefix) (string-prefix? prefix name))
                               '("loop" "ram" "sr" "zram" "dm-" "md" "nbd" "fd")))
                        names)
          #:name "Loop, ram, optical and mapped devices are skipped")
        (assert-equal #:expect #f
          #:got ((@@ (heks-vps provision) existing-install)
                 "/dev/heks-vps-no-such-disk")
          #:name "A disk with no partitions has no existing install")))
    (test "Partition Listing Returns Only Partition Devices"
      (let ((base (make-temporary-directory "heks-vps-partitions")))
        (dynamic-wind
          (lambda () #t)
          (lambda ()
            (let ((sysdir (string-append base "/sda")))
              (core:mkdir-p (string-append sysdir "/sda1"))
              (core:mkdir-p (string-append sysdir "/sda2"))
              (core:mkdir-p (string-append sysdir "/queue"))
              (core:write-file-atomic (string-append sysdir "/sda1/partition")
                                      "1\n")
              (core:write-file-atomic (string-append sysdir "/sda2/partition")
                                      "2\n")
              (core:write-file-atomic (string-append sysdir "/dev") "8:0\n")
              ;; scandir hands back "." and ".."; the partition list must
              ;; not carry them as #<unspecified> into blkid's argv.
              (let ((partitions ((@@ (heks-vps provision) partitions-of)
                                 "/dev/sda" #:sys-block base)))
                (assert-equal #:expect '("/dev/sda1" "/dev/sda2")
                  #:got partitions
                  #:name "A directory listing yields only partition paths")
                (assert-true (every string? partitions)
                  #:name "Every partition entry is a string"))))
          (lambda () (remove-directory-tree base)))))
    (test "A UEFI Install Runs to Completion with Stub Commands"
      (let ((base (make-temporary-directory "heks-vps-provision-uefi")))
        (dynamic-wind
          (lambda () #t)
          (lambda ()
            (let* ((fixture (make-live-fixture base))
                   (disk (fixture-ref fixture 'disk))
                   (root (fixture-ref fixture 'root))
                   (checkout "/etc/byggsteg/job-clone/heks-vps/trunk")
                   (heks-cli (string-append checkout "/bin/heks-vps"))
                   (prefix (string-append
                            "chroot " root " /usr/bin/env -i "
                            "PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:"
                            "/usr/bin:/sbin:/bin HOME=/root TERM=linux "
                            "LANG=C.UTF-8 HEKS_VPS_ROOT=" checkout " "))
                   (log #f))
              (run-provision! fixture #t)
              (set! log (calls fixture))
              (assert-true
               (contains? log (format #f "sfdisk --wipe always --wipe-partitions always ~a"
                                      disk))
               #:name "The target disk is wiped by sfdisk")
              (assert-true (contains? log "label: gpt")
               #:name "The GPT partition script reaches sfdisk on stdin")
              (assert-true
               (contains? log (format #f "mkfs.vfat -F 32 -n HEKS-EFI ~a1" disk))
               #:name "The EFI system partition is formatted")
              (assert-true
               (contains? log (format #f "mkfs.ext4 -F -L heks-root ~a2" disk))
               #:name "The root partition is formatted")
              (assert-true
               (contains? log (format #f "mount ~a2 ~a" disk root))
               #:name "The root partition is mounted")
              (assert-true
               (contains? log (format #f "mount ~a1 ~a/boot/efi" disk root))
               #:name "The EFI partition is mounted")
              (assert-true
               (contains? log (format #f "mount --bind /dev ~a/dev" root))
               #:name "The live /dev is bind-mounted into the target")
              (assert-true
               (contains? log "xbps-install -S -y")
               #:name "xbps-install is called through its argv list")
              (assert-true
               (contains? log (format #f "-r ~a -R https://repo.example/current base-system linux dracut grub guile grub-x86_64-efi"
                                      root))
               #:name "The target packages come from the configured repository")
              (assert-equal #:expect "repository=https://repo.example/current\n"
                #:got (read-text
                       (string-append root "/etc/xbps.d/00-repository-main.conf"))
                #:name "The new system installs its packages from the same repository")
              (assert-true
               (file-exists?
                (string-append root checkout "/bin/heks-vps"))
               #:name "The checkout is copied into the target")
              (assert-true
               (file-exists?
                (string-append root "/var/cache/heks-vps/"
                               (core:guix-archive-filename "1.5.0")))
               #:name "The Guix archive the medium carries is copied into the target")
              (assert-equal #:expect "fake guix archive\n"
                #:got (read-text
                       (string-append root "/var/cache/heks-vps/"
                                      (core:guix-archive-filename "1.5.0")))
                #:name "and is the archive, byte for byte")
              (assert-equal #:expect #o644
                #:got (file-mode
                       (string-append root "/var/cache/heks-vps/"
                                      (core:guix-archive-filename "1.5.0")))
                #:name "The copied archive is world-readable and not executable")
              (assert-equal #:expect #f
                #:got (file-exists?
                       (string-append root "/var/cache/heks-vps/notes.txt"))
                #:name "Only the archive is copied, not everything in the directory")
              (assert-true
               (contains? log (format #f "~a~a secrets bootstrap"
                                      prefix heks-cli))
               #:name "secrets bootstrap runs inside the new root")
              (assert-true
               (contains? log (format #f "~a~a apply" prefix heks-cli))
               #:name "apply runs inside the new root")
              (assert-true
               (contains? log (format #f "~a~a secrets-apply --apply --user joe"
                                      prefix heks-cli))
               #:name "secrets-apply runs for the admin user")
              (assert-true
               (contains? log (format #f "~a~a apps clone" prefix heks-cli))
               #:name "The applications are cloned")
              (assert-true
               (contains? log "HOME=/root TERM=linux LANG=C.UTF-8")
               #:name "chroot commands run with a clean environment")
              (assert-equal #:expect
                (string-append
                 "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAITest live@example\n")
                #:got (read-text
                       (string-append root "/root/.ssh/authorized_keys"))
                #:name "The root account gets the included SSH key")
              (assert-equal #:expect #o600
                #:got (file-mode
                       (string-append root "/root/.ssh/authorized_keys"))
                #:name "The root authorized_keys is private")
              (assert-equal #:expect
                (string-append
                 "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAITest live@example\n")
                #:got (read-text
                       (string-append root "/home/joe/.ssh/authorized_keys"))
                #:name "The admin user gets the included SSH key")
              (let ((fstab (read-text (string-append root "/etc/fstab"))))
                (assert-true
                 (contains? fstab
                            "UUID=22222222-2222-2222-2222-222222222222 / ext4")
                 #:name "fstab mounts the root filesystem by UUID")
                (assert-true
                 (contains? fstab
                            "UUID=11111111-1111-1111-1111-111111111111 /boot/efi vfat umask=0077")
                 #:name "fstab mounts the EFI partition by UUID"))
              (assert-true
               (contains? log "dracut --force --no-hostonly --kver 6.6.1-heks")
               #:name "dracut generates an initramfs for the kernel found in the target")
              (assert-true
               (contains? log (format #f "grub-install --target=x86_64-efi --efi-directory=/boot/efi --bootloader-id=void --boot-directory=/boot ~a" disk))
               #:name "GRUB is installed for UEFI")
              (assert-true
               (contains? log "grub-mkconfig -o /boot/grub/grub.cfg")
               #:name "grub-mkconfig writes the GRUB configuration")
              (assert-true
               (file-exists? (string-append root "/etc/heks-vps/installed"))
               #:name "The installed marker is written")
              (assert-true
               (contains? log (format #f "umount ~a/run" root))
               #:name "The bind mounts are undone")
              (assert-true
               (contains? log (format #f "umount ~a" root))
               #:name "The target root is unmounted at the end")))
          (lambda () (remove-directory-tree base)))))
    (test "A BIOS Install Uses a Single Partition and i386-pc GRUB"
      (let ((base (make-temporary-directory "heks-vps-provision-bios")))
        (dynamic-wind
          (lambda () #t)
          (lambda ()
            (let* ((fixture (make-live-fixture base))
                   (disk (fixture-ref fixture 'disk))
                   (root (fixture-ref fixture 'root))
                   (log #f))
              (run-provision! fixture #f)
              (set! log (calls fixture))
              (assert-true (contains? log "label: dos")
               #:name "BIOS gets a DOS partition table")
              (assert-equal #:expect #f #:got (contains? log "mkfs.vfat")
               #:name "No EFI system partition is created")
              (assert-true
               (contains? log (format #f "mkfs.ext4 -F -L heks-root ~a1" disk))
               #:name "The single partition is formatted")
              (assert-true
               (contains? log (format #f "grub-install --target=i386-pc --boot-directory=/boot ~a" disk))
               #:name "GRUB is installed for BIOS")
              (assert-equal #:expect #f
                #:got (contains? (read-text (string-append root "/etc/fstab"))
                                 "/boot/efi")
                #:name "fstab has no EFI entry")
              (assert-true
               (file-exists? (string-append root "/etc/heks-vps/installed"))
               #:name "The installed marker is written")))
          (lambda () (remove-directory-tree base)))))
    (test "A Failing Chroot Step Stops the Install and Unmounts"
      (let ((base (make-temporary-directory "heks-vps-provision-fail")))
        (dynamic-wind
          (lambda () #t)
          (lambda ()
            (let* ((fixture (make-live-fixture base))
                   (root (fixture-ref fixture 'root))
                   (log #f)
                   (caught
                    (catch #t
                      (lambda ()
                        (run-provision! fixture #t #:fail-chroot " apply")
                        #f)
                      (lambda args args))))
              (set! log (calls fixture))
              (assert-true (if caught #t #f)
               #:name "A failing step aborts the install")
              (assert-true
               (contains? log (format #f "umount ~a/run" root))
               #:name "The bind mounts are undone after the failure")
              (assert-true
               (contains? log (format #f "umount ~a" root))
               #:name "The target root is unmounted after the failure")
              (assert-equal #:expect #f
                #:got (file-exists?
                       (string-append root "/etc/heks-vps/installed"))
                #:name "A failed install does not write the installed marker")))
          (lambda () (remove-directory-tree base)))))))

(define (spec)
  (veritas-run #:concurrent? #f #:shuffle? #f
    (provision-suite)))

;;; provision-spec.scm ends here
