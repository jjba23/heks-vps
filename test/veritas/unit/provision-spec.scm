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
  #:use-module (heks-vps prelude)
  #:use-module (heks-vps provision)
  #:use-module ((heks-vps runtime) #:prefix rt:)
  #:use-module (ice-9 popen)
  #:use-module (ice-9 rdelim)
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
    ;; The boot theme's picture, as the checkout on the live medium carries it:
    ;; the installer reads it from there to put beside the theme it writes.
    (core:mkdir-p (string-append checkout "/resources/grub"))
    (core:write-file-atomic (string-append checkout "/resources/grub/matrix.png")
                            "fake matrix picture\n" #:mode #o644)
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
                  "fi\n"
                  ;; grub-mkconfig is what turns GRUB_THEME into the menu, so
                  ;; record whether the theme was already in the target then.
                  "case \"$*\" in\n"
                  "  *grub-mkconfig*)\n"
                  "    if [ -f \"$1/boot/grub/themes/heks/theme.txt\" ] && "
                  "[ -f \"$1/boot/grub/themes/heks/matrix.png\" ] && "
                  "[ -f \"$1/etc/default/grub\" ]; then\n"
                  "      echo \"theme-before-grub-mkconfig\" >> \"$HEKS_STUB_LOG\"\n"
                  "    fi ;;\n"
                  "esac\n"))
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
    (test "The Log Reaches Every Console the Kernel Was Given"
      (let ((base (make-temporary-directory "heks-vps-consoles")))
        (dynamic-wind
          (lambda () #t)
          (lambda ()
            (let* ((cmdline (string-append base "/cmdline"))
                   ;; A regular file is no console, so nothing is left out for
                   ;; being what standard error is.
                   (stderr-file (string-append base "/stderr"))
                   (devices
                    (lambda (text . error-device)
                      (core:write-file-atomic cmdline text #:mode #o644)
                      (apply (@@ (heks-vps provision) console-devices)
                             #:cmdline-file cmdline
                             (if (null? error-device)
                                 (list #:error-device stderr-file)
                                 error-device)))))
              (core:write-file-atomic stderr-file "" #:mode #o644)
              (assert-equal
                #:expect '("/dev/tty0" "/dev/ttyS0")
                #:got (devices (string-append
                                "BOOT_IMAGE=/boot/vmlinuz ro "
                                "console=tty0 console=ttyS0,115200 heks.auto=1\n"))
                #:name "Both the VGA console and the serial one are written to")
              (assert-equal #:expect '("/dev/ttyS0")
                #:got (devices "ro console=ttyS0,115200 heks.auto=1\n")
                #:name "A single console is written to explicitly")
              (assert-equal #:expect '()
                #:got (devices "heks.auto=1\n")
                #:name "A command line with no console has none to write to")
              (assert-equal #:expect '("/dev/ttyS0")
                #:got (devices "console=ttyS0,115200 console=ttyS0,9600\n")
                #:name "The same console named twice is written to once")
              (assert-equal #:expect '("/dev/ttyS0" "/dev/tty0")
                #:got (devices "console=ttyS0 console=tty0\n")
                #:name "Every console is kept, in the order the kernel was given them")
              (assert-equal #:expect '("/dev/ttyS1")
                #:got (devices "console=tty0 console=/dev/ttyS1\n"
                               #:error-device "/dev/tty0")
                #:name "The console standard error already is is left out")
              (assert-equal #:expect '()
                #:got (devices "console=null\n" #:error-device "/dev/null")
                #:name "A console whose device is standard error's gets no second line")
              (assert-equal #:expect '("/dev/ttyS1")
                #:got (devices "console=/dev/ttyS1\n")
                #:name "A console named by its path is used as it is")))
          (lambda () (remove-directory-tree base)))))
    (test "A Command's Output Reaches the Log and Its Exit Status Comes Back"
      (let* ((module (resolve-module '(heks-vps provision)))
             (original (module-ref module 'log-line))
             (lines '()))
        (dynamic-wind
          (lambda ()
            (module-set! module 'log-line
                         (lambda (template . args)
                           (set! lines (cons (apply format #f template args)
                                             lines)))))
          (lambda ()
            (let ((run (@@ (heks-vps provision) run-command-with-output))
                  (base (make-temporary-directory "heks-vps-command-output")))
              (dynamic-wind
                (lambda () #t)
                (lambda ()
                  (let ((status (run (list "echo" "out-line"))))
                    (assert-equal #:expect 0 #:got status
                      #:name "A command that succeeds returns 0")
                    (assert-true (if (member "out-line" lines) #t #f)
                      #:name "Its standard output goes through the log"))
                  (set! lines '())
                  (let ((status (run (list "ls" "/heks-vps-no-such-file"))))
                    (assert-true (> status 0)
                      #:name "A command that fails returns its exit status")
                    (assert-true
                     (if (any (lambda (line)
                                (string-contains line "heks-vps-no-such-file"))
                              lines)
                         #t
                         #f)
                     #:name "Its standard error, where the reason is written, is logged too"))
                  (set! lines '())
                  (let ((status (run (list "cat") #:script "script-line\n")))
                    (assert-equal #:expect 0 #:got status
                      #:name "A script reaches the command on a pipe")
                    (assert-true (if (member "script-line" lines) #t #f)
                      #:name "What the command read from its script is logged"))
                  (set! lines '())
                  (let ((input (string-append base "/input")))
                    (core:write-file-atomic input "file-line\n" #:mode #o644)
                    (let ((status (run (list "cat") #:input input)))
                      (assert-equal #:expect 0 #:got status
                        #:name "An input file reaches the command's standard input")
                      (assert-true (if (member "file-line" lines) #t #f)
                        #:name "What the command read from the file is logged")))
                  (set! lines '())
                  (let ((status (run (list "seq" "1" "20000"))))
                    (assert-equal #:expect 0 #:got status
                      #:name "More output than a pipe holds does not deadlock")
                    (assert-equal #:expect 20000 #:got (length lines)
                      #:name "Every line of the long output is logged")))
                (lambda () (remove-directory-tree base)))))
          (lambda ()
            (module-set! module 'log-line original)))))
    (test "A Failure Is Logged As a Sentence, Not As an Error Object"
      (let ((describe (@@ (heks-vps provision) describe-failure)))
        (assert-equal
          #:expect "provision: command failed (exit 1): /usr/bin/xbps-install"
          #:got (describe 'misc-error
                          (list #f "~A"
                                '("provision: command failed (exit 1): /usr/bin/xbps-install")
                                #f))
          #:name "A message raised with error is formatted as its own text")
        (assert-equal
          #:expect "provision: xbps exited 1"
          #:got (describe 'misc-error
                          (list #f "~A ~S" '("provision: xbps exited" 1) #f))
          #:name "A message raised with arguments keeps its arguments")
        (assert-true
         (string? (describe 'wrong-type-arg (list "x")))
         #:name "Another kind of failure still prints something readable")))
    (test "The Repository Host Is Read From Its URL"
      (let ((host (@@ (heks-vps provision) repository-host)))
        (assert-equal #:expect "repo-default.voidlinux.org"
          #:got (host "https://repo-default.voidlinux.org/current")
          #:name "The host of a repository URL stands before the path")
        (assert-equal #:expect "repo.example"
          #:got (host "http://repo.example:8080/current")
          #:name "A port is not part of the host")
        (assert-equal #:expect "repo.example"
          #:got (host "https://repo.example")
          #:name "A URL with no path still has a host")
        (assert-equal #:expect "::1"
          #:got (host "https://[::1]:8080/current")
          #:name "A bracketed IPv6 address is the host without its brackets")
        (assert-equal #:expect #f
          #:got (host "/heks-vps/xbps")
          #:name "A directory path has no host to resolve")))
    (test "A Repository Name Is Resolved Before xbps Asks For It"
      (let ((resolves (@@ (heks-vps provision) host-resolves?)))
        (assert-true (resolves "localhost")
          #:name "A name the system knows resolves")
        (assert-equal #:expect #f
          #:got (resolves "heks-vps-no-such-host.invalid")
          #:name "A name nothing knows does not resolve")))
    (test "An Unthemed GRUB Is What a Checkout Without the Picture Gets"
      (let ((base (make-temporary-directory "heks-vps-grub-theme")))
        (dynamic-wind
          (lambda () #t)
          (lambda ()
            (let* ((root (string-append base "/root"))
                   (checkout (string-append base "/checkout"))
                   (picture (string-append checkout "/resources/grub/matrix.png")))
              (core:mkdir-p checkout)
              (assert-equal #:expect #f
                #:got (install-grub-theme! root #:checkout-source checkout)
                #:name "A checkout with no picture writes no theme")
              (assert-equal #:expect #f
                #:got (file-exists? (string-append root "/etc/default/grub"))
                #:name "and no GRUB_THEME naming a theme that is not there")
              (core:write-file-atomic picture "picture\n")
              (assert-equal #:expect #t
                #:got (install-grub-theme! root #:checkout-source checkout)
                #:name "With the picture, the theme is written")))
          (lambda () (remove-directory-tree base)))))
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
               (contains?
                (read-text
                 (string-append root "/boot/grub/themes/heks/theme.txt"))
                "desktop-image: \"matrix.png\"")
               #:name "The boot theme is written into the new system")
              (assert-equal #:expect "fake matrix picture\n"
                #:got (read-text
                       (string-append root "/boot/grub/themes/heks/matrix.png"))
                #:name "The picture beside the theme is the checkout's, byte for byte")
              (assert-true
               (contains?
                (read-text (string-append root "/etc/default/grub"))
                "GRUB_THEME=\"/boot/grub/themes/heks/theme.txt\"")
               #:name "/etc/default/grub points GRUB at the theme")
              (assert-true (contains? log "theme-before-grub-mkconfig")
               #:name "The theme is there before grub-mkconfig reads it")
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
          (lambda () (remove-directory-tree base)))))
    (test "A Restart Names Every Service, However It Was Named"
      (let* ((base (make-temporary-directory "heks-vps-provision-restart"))
             (bin (string-append base "/bin"))
             (log (string-append base "/calls.log")))
        (dynamic-wind
          (lambda () #t)
          (lambda ()
            (core:mkdir-p bin)
            (core:write-file-atomic log "")
            (write-stub! bin "sv" "")
            (let* ((status (with-live-environment
                             bin log
                             (lambda ()
                               (rt:restart-services
                                #:log-file (string-append base "/restart.log")
                                #:services '("nginx" prometheus)))))
                   (calls (read-text log)))
              (assert-equal #:expect 0 #:got status
                #:name "The restart job succeeds with a symbol among its services")
              (assert-true (contains? calls "sv -w 30 restart nginx")
                #:name "A service named by a string is restarted")
              (assert-true (contains? calls "sv -w 30 restart prometheus")
                #:name "A service named by a symbol is restarted by its name")
              (assert-true (contains? calls "-w 30")
                #:name "sv is given thirty seconds: seven is short for a container")
              ;; dbus and elogind are the session bus and the login manager:
              ;; restarting them under a live session left elogind orphaned and
              ;; unsupervised, so the pass leaves them alone.
              (core:write-file-atomic log "")
              (let* ((quiet (with-live-environment
                              bin log
                              (lambda ()
                                (rt:restart-services
                                 #:log-file (string-append base "/restart2.log")
                                 #:services '("dbus" "elogind" "nginx")))))
                     (sv-calls (read-text log)))
                (assert-equal #:expect 0 #:got quiet
                  #:name "A pass over dbus and elogind still answers 0")
                (assert-equal #:expect #f
                  #:got (contains? sv-calls "restart dbus")
                  #:name "dbus is not restarted under a live session")
                (assert-equal #:expect #f
                  #:got (contains? sv-calls "restart elogind")
                  #:name "nor is the login manager that sits on it")
                (assert-true (if (rt:service-left-alone? "elogind") #t #f)
                  #:name "the job names them as left alone")
                (assert-equal #:expect #f
                  #:got (if (rt:service-left-alone? "nginx") #t #f)
                  #:name "and a service it does restart is not on that list")
                (assert-true (contains? sv-calls "sv -w 30 restart nginx")
                  #:name "the services after them are restarted as usual"))
              ;; PostgreSQL reads TERM as a *smart* shutdown: it stops
              ;; accepting connections and waits for every client to go away.
              ;; The containers hold pooled connections, so `sv restart
              ;; postgresql' during an apply left the database refusing
              ;; connections for minutes.  A running cluster is sent SIGINT
              ;; instead - PostgreSQL's fast shutdown - and everything else
              ;; keeps the restart it had.
              (core:write-file-atomic log "")
              (write-stub! bin "sv"
                           "if [ \"$1\" = status ]; then echo \"run: $2: (pid 1) 0s\"; fi\n")
              (let ((status (with-live-environment
                              bin log
                              (lambda ()
                                (rt:restart-services
                                 #:log-file (string-append base "/restart3.log")
                                 #:services '("postgresql" "nginx"))))))
                (assert-equal #:expect 0 #:got status
                  #:name "A pass over a running cluster still answers 0")
                (assert-true (contains? (read-text log) "sv -w 30 int postgresql")
                  #:name "postgresql is stopped with SIGINT: its TERM waits for every pooled client")
                (assert-true (contains? (read-text log) "sv -w 30 restart nginx")
                  #:name "and every other service is restarted with TERM as before")
                (assert-equal #:expect '("sv" "-w" "30" "restart" "postgresql")
                  #:got (rt:service-restart-argv "postgresql" #:running? #f)
                  #:name "A stopped cluster is started, not signalled"))))
          (lambda () (remove-directory-tree base)))))
    (test "A Daemon Is Migrated Before It Is Restarted"
      ;; The schema a release's image expects is applied with that image before
      ;; the daemon starts using it; a migration that fails leaves the old
      ;; container serving instead of starting code the database cannot serve.
      (let* ((base (make-temporary-directory "heks-vps-provision-migrate"))
             (bin (string-append base "/bin"))
             (log (string-append base "/calls.log")))
        (dynamic-wind
          (lambda () #t)
          (lambda ()
            (core:mkdir-p bin)
            (core:write-file-atomic log "")
            (write-stub! bin "chpst"
                         "case \"$*\" in\n  *\" podman image exists \"*) exit 0 ;;\n  *) exit 0 ;;\nesac\n")
            (write-stub! bin "sv" "")
            (let* ((status (with-live-environment
                             bin log
                             (lambda ()
                               (rt:restart-app-daemons
                                #:log-file (string-append base "/restart.log")
                                #:daemons '("wikimusic-daemon")
                                #:migrations '(("wikimusic-daemon" "wikimusic"))
                                #:user "joe"))))
                   (calls (read-text log)))
              (assert-equal #:expect 0 #:got status
                #:name "the migrate-then-restart job succeeds")
              (assert-true (contains? calls "podman run")
                #:name "the image's entrypoint runs")
              (assert-true (contains? calls "--userns=keep-id")
                #:name "as the admin account's own files")
              (assert-true (contains? calls "/etc/wikimusic:/etc/wikimusic")
                #:name "with the state directory mounted where the image reads it")
              (assert-true
               (contains? calls "localhost/heks-vps-wikimusic:latest migrate")
               #:name "applying the migrations of the image about to run")
              (assert-true (contains? calls "env -i")
                #:name "with a clean environment, not root's")
              (assert-true (contains? calls "USER=joe")
                #:name "whose USER is the account Podman runs as, not root")
              (let ((migrate-at (string-contains calls "podman run"))
                    (restart-at (string-contains calls
                                                 "sv -w 30 restart wikimusic-daemon")))
                (assert-true (if (and migrate-at restart-at
                                       (< migrate-at restart-at)) #t #f)
                  #:name "before the daemon is restarted")))
            ;; The migration fails: the old container keeps serving.
            (core:write-file-atomic log "")
            (write-stub! bin "chpst"
                         "case \"$*\" in\n  *\" podman run \"*) exit 1 ;;\n  *) exit 0 ;;\nesac\n")
            (let* ((failed (with-live-environment
                             bin log
                             (lambda ()
                               (rt:restart-app-daemons
                                #:log-file (string-append base "/restart-fail.log")
                                #:daemons '("wikimusic-daemon")
                                #:migrations '(("wikimusic-daemon" "wikimusic"))
                                #:user "joe"))))
                   (fail-calls (read-text log)))
              (assert-equal #:expect 1 #:got failed
                #:name "a failed migration is reported by the job")
              (assert-equal #:expect #f
                #:got (contains? fail-calls "sv -w 30 restart wikimusic-daemon")
                #:name "and the daemon is not restarted into a schema that is not there"))
            ;; The image has not been pulled yet: nothing to migrate, and the
            ;; daemon's run script waits for the image as it always did.
            (core:write-file-atomic log "")
            (write-stub! bin "chpst"
                         "case \"$*\" in\n  *\" podman image exists \"*) exit 1 ;;\n  *) exit 0 ;;\nesac\n")
            (let* ((waiting (with-live-environment
                              bin log
                              (lambda ()
                                (rt:restart-app-daemons
                                 #:log-file (string-append base "/restart-wait.log")
                                 #:daemons '("wikimusic-daemon")
                                 #:migrations '(("wikimusic-daemon" "wikimusic"))
                                 #:user "joe"))))
                   (wait-calls (read-text log)))
              (assert-equal #:expect 0 #:got waiting
                #:name "a host whose image is not pulled yet still restarts")
              (assert-equal #:expect #f
                #:got (contains? wait-calls "podman run")
                #:name "and runs no migration against an image that is not there")))
          (lambda () (remove-directory-tree base)))))
    (test "Guix's Builders Are Members of guixbuild and Not Only Its Primaries"
      ;; Guix's daemon reads the group's member list (`gr_mem') and answers
      ;; the first build it is asked for with `the build users group
      ;; `guixbuild' has no members' when it is empty - while `useradd -g
      ;; guixbuild' gives the account the group as its primary and leaves that
      ;; list alone.  `guix time-machine' on heks-vps needed to build, and
      ;; said exactly that.
      (let* ((base (make-temporary-directory "heks-vps-provision-guixbuild"))
             (bin (string-append base "/bin"))
             (log (string-append base "/calls.log")))
        (dynamic-wind
          (lambda () #t)
          (lambda ()
            (core:mkdir-p bin)
            (core:write-file-atomic log "")
            (write-stub! bin "usermod" "")
            (assert-equal #:expect 0
              #:got (with-live-environment
                      bin log
                      (lambda ()
                        (rt:ensure-group-member "guixbuild" "guix-builder1")))
              #:name "Adding a builder to the group answers 0")
            (assert-true (contains? (read-text log)
                                    "usermod -a -G guixbuild guix-builder1")
              #:name "the account joins the group's member list, keeping the groups it had")
            ;; A `usermod' that refused is an error and not a shrug: a group
            ;; with no members is a daemon that builds nothing.
            (write-stub! bin "usermod" "exit 1\n")
            (assert-equal #:expect #t
              #:got (catch #t
                      (lambda ()
                        (with-live-environment
                         bin log
                         (lambda ()
                           (rt:ensure-group-member "guixbuild" "guix-builder2")))
                        #f)
                      (lambda args #t))
              #:name "and a usermod that fails is raised, not swallowed"))
          (lambda () (remove-directory-tree base)))))
    (test "A Generated Script Writes Through a Pipe Line by Line"
      (let* ((base (make-temporary-directory "heks-vps-provision-buffer"))
             (script (string-append base "/loud.scm")))
        (dynamic-wind
          (lambda () #t)
          (lambda ()
            (core:write-file-atomic
             script
             (scheme-script "(display \"first\\n\")~%(sleep 4)~%(display \"last\\n\")~%"
                            #:lib base)
             #:mode #o755)
            (let* ((port (open-pipe* OPEN_READ script))
                   (started (gettimeofday))
                   (line (read-line port))
                   (elapsed (- (car (gettimeofday)) (car started))))
              (close-pipe port)
              (assert-equal #:expect "first" #:got line
                #:name "The first line of a script's output is read back")
              (assert-true (< elapsed 3)
                #:name "and it arrived before the script had finished, not when it exited")))
          (lambda () (remove-directory-tree base)))))
    (test "The Provision Config Carries Kernel and Offline Mode"
      (let ((config (parse-provision-conf
                     (let ((path (string-append
                                  (make-temporary-directory "heks-vps-provision-conf")
                                  "/provision.conf")))
                       (core:write-file-atomic
                        path
                        (provision-config-text #:target-disk "auto"
                                               #:after-action 'reboot
                                               #:admin-user "joe"
                                               #:repository "https://repo.example/current"
                                               #:kernel-package "linux-mainline"
                                               #:offline? #t))
                       path))))
        (assert-equal #:expect "linux-mainline"
          #:got (cdr (assoc "kernel" config))
          #:name "The kernel package is recorded")
        (assert-equal #:expect "1"
          #:got (cdr (assoc "offline" config))
          #:name "Offline mode is recorded")))
    (test "The Target Kernel and the Offline Repository Reach xbps-install"
      (let* ((base (make-temporary-directory "heks-vps-provision-offline"))
             (bin (string-append base "/bin"))
             (target (string-append base "/target"))
             (repo (string-append base "/repo"))
             (log (string-append base "/log")))
        (dynamic-wind
          (lambda () #t)
          (lambda ()
            (core:mkdir-p bin)
            (core:mkdir-p repo)
            (core:write-file-atomic log "")
            (write-stub! bin "xbps-install" "")
            (let ((config (list (cons "repository" "https://repo.example/current")
                                (cons "kernel" "linux-mainline")
                                (cons "offline" "1"))))
              (with-live-environment bin log
                (lambda ()
                  ((@@ (heks-vps provision) install-target-system!)
                   target config #f (string-append base "/disk")
                   #:xbps-install (string-append bin "/xbps-install")
                   #:local-repository repo))))
            (let ((calls (read-text log)))
              (assert-true
               (contains? calls
                          (format #f "-r ~a -R ~a -i base-system linux-mainline dracut grub guile"
                                  target repo))
               #:name "The offline install reads the carried repository, ignores xbps.d and installs the chosen kernel")
              (assert-equal #:expect #f
                #:got (contains? calls "grub-x86_64-efi")
                #:name "A BIOS target does not install the UEFI GRUB")
              (assert-equal #:expect "repository=https://repo.example/current\n"
                #:got (read-text (string-append target "/etc/xbps.d/00-repository-main.conf"))
                #:name "The target still names the remote repository for its upgrades")))
          (lambda () (remove-directory-tree base)))))
    (test "Carried Directories Are Copied Into the Target Cache"
      (let* ((base (make-temporary-directory "heks-vps-provision-carried"))
             (source (string-append base "/live"))
             (target (string-append base "/target")))
        (dynamic-wind
          (lambda () #t)
          (lambda ()
            (core:mkdir-p (string-append source "/xbps"))
            (core:write-file-atomic
             (string-append source "/xbps/x86_64-repodata") "index\n")
            (core:mkdir-p (string-append source "/tools"))
            (core:write-file-atomic
             (string-append source "/tools/maak.tar.gz") "tool\n")
            (copy-carried-directories! target #:source-root source)
            (assert-true
             (file-exists?
              (string-append target "/var/cache/heks-vps/xbps/x86_64-repodata"))
             #:name "The local repository lands in the target's cache")
            (assert-true
             (file-exists?
              (string-append target "/var/cache/heks-vps/tools/maak.tar.gz"))
             #:name "The tool archives land in the target's cache")
            (assert-equal #:expect #f
              #:got (file-exists?
                     (string-append target "/var/cache/heks-vps/apps"))
              #:name "A directory the medium did not carry is not invented"))
          (lambda () (remove-directory-tree base)))))))

(define (spec)
  (veritas-run #:concurrent? #f #:shuffle? #f
    (provision-suite)))

;;; provision-spec.scm ends here
