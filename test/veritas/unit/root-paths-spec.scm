;; heks-vps - tests for root-only ownership, upgrade and ISO paths
;;
;; SPDX-License-Identifier: MIT
;; Copyright © Josep Bigorra <jjbigorra@gmail.com>

;;; Commentary:
;;
;; These paths normally need root, but the logic around them can be tested
;; as a normal user: temporary trees exercise ownership walking and spec
;; application, a local bare repository exercises clone ownership handoff,
;; injected command runners exercise auto-upgrade and ISO build ordering,
;; and temporary roots exercise initramfs kernel discovery and configured
;; disk resolution.

;;; Code:

(define-module (veritas unit root-paths-spec)
  #:use-module (veritas veritas)
  #:use-module (veritas temp)
  #:use-module (ice-9 format)
  #:use-module (ice-9 optargs)
  #:use-module (ice-9 textual-ports)
  #:use-module (srfi srfi-1)
  #:use-module (srfi srfi-11)
  #:use-module (srfi srfi-13)
  #:use-module ((heks-vps core) #:prefix core:)
  #:use-module ((heks-vps settings) #:prefix set:)
  #:use-module ((heks-vps runtime) #:prefix rt:)
  #:use-module (heks-vps packages)
  #:use-module (heks-vps iso)
  #:use-module (heks-vps provision)
  #:export (spec))

(define (contains? text needle)
  (and (string-contains text needle) #t))

(define (current-identity)
  (let ((pw (getpwuid (getuid)))
        (gr (getgrgid (getgid))))
    (values (passwd:name pw) (group:name gr))))

(define (find-spec specs op path)
  (find (lambda (spec)
          (and (eq? (car spec) op)
               (string=? (cadr spec) path)))
        specs))

(define (sorted-specs specs)
  (sort specs (lambda (a b) (string<? (cadr a) (cadr b)))))

(define (error-mentions? args text)
  (if (any (lambda (arg)
             (cond
              ((string? arg) (contains? arg text))
              ((list? arg) (error-mentions? arg text))
              ((vector? arg) (error-mentions? (vector->list arg) text))
              (else #f)))
           args)
      #t #f))

(define (iso-fake-runner record mklive-status)
  (lambda (argv)
    (record argv)
    (cond
     ((and (string=? (car argv) "git") (member "clone" argv))
      (core:mkdir-p (last argv))
      0)
     ((string=? (car argv) "bash") mklive-status)
     (else 0))))

(define (write-cert-files! cert-dir cert-name)
  (let ((directory (string-append cert-dir "/" cert-name)))
    (core:mkdir-p directory)
    (core:write-file-atomic (string-append directory "/fullchain.pem")
                            "certificate\n")
    (core:write-file-atomic (string-append directory "/privkey.pem")
                            "private key\n")))

(define (ownership-suite)
  (suite "Root-only ownership"
    #:concurrent? #f
    (test "Ownership Traversal Skips Symbolic Links"
      (let* ((directory (make-temporary-directory "heks-vps-ownership-walk"))
             (tree (string-append directory "/tree"))
             (nested (string-append tree "/nested"))
             (nested-file (string-append nested "/value.txt"))
             (outside-file (string-append directory "/outside.txt"))
             (outside-dir (string-append directory "/outside-dir"))
             (outside-child (string-append outside-dir "/child.txt"))
             (file-link (string-append tree "/link-to-file"))
             (dir-link (string-append tree "/link-to-dir")))
        (dynamic-wind
          (lambda () #t)
          (lambda ()
            (core:mkdir-p nested)
            (core:mkdir-p outside-dir)
            (core:write-file-atomic nested-file "ok\n")
            (core:write-file-atomic outside-file "outside\n")
            (core:write-file-atomic outside-child "child\n")
            (symlink outside-file file-link)
            (symlink outside-dir dir-link)
            (let ((paths (core:ownership-paths tree)))
              (assert-true (if (member tree paths) #t #f)
                #:name "The root directory is included")
              (assert-true (if (member nested paths) #t #f)
                #:name "Nested directories are included")
              (assert-true (if (member nested-file paths) #t #f)
                #:name "Regular files are included")
              (assert-equal #:expect #f
                #:got (if (member file-link paths) #t #f)
                #:name "A symlink to a file is skipped")
              (assert-equal #:expect #f
                #:got (if (member dir-link paths) #t #f)
                #:name "A symlink to a directory is skipped")
              (assert-equal #:expect #f
                #:got (if (member outside-file paths) #t #f)
                #:name "A symlink target outside the tree is not included")
              (assert-equal #:expect #f
                #:got (if (member outside-child paths) #t #f)
                #:name "A symlinked directory's children are not included"))
            (let-values (((user group) (current-identity)))
              (core:chown-recursive tree user group)
              (assert-true (eq? (stat:type (lstat file-link)) 'symlink)
                #:name "chown-recursive leaves a file symlink in place")
              (assert-true (eq? (stat:type (lstat dir-link)) 'symlink)
                #:name "chown-recursive leaves a directory symlink in place")
              (assert-equal #:expect (getuid)
                #:got (stat:uid (stat outside-file))
                #:name "chown-recursive does not change a file symlink target")
              (assert-equal #:expect (getuid)
                #:got (stat:uid (stat outside-child))
                #:name "chown-recursive does not change a directory symlink target")))
          (lambda () (remove-directory-tree directory)))))
    (test "Account Ownership Plan Covers First Apply"
      (let ((specs (rt:account-ownership-specs
                    "backer-upper" "byggsteg-runner"
                    "/srv/clone" "/srv/checkout" "/srv/gfs")))
        (let ((clone (find-spec specs 'chown-dir "/srv/clone"))
              (checkout (find-spec specs 'chown-tree "/srv/checkout"))
              (gfs (find-spec specs 'chown-tree "/srv/gfs"))
              (log-dir (find-spec specs 'chown-tree "/var/log/heks-vps"))
              (ssh-backup (find-spec specs 'chown-tree "/home/backer-upper/.ssh"))
              (ssh-runner (find-spec specs 'chown-tree "/home/byggsteg-runner/.ssh"))
              (icecast (find-spec specs 'chown-tree "/var/lib/icecast"))
              (mpd-conf (find-spec specs 'chown-file "/etc/mpd.conf"))
              (backup-log (find-spec specs 'chown-file
                                     "/var/log/heks-vps/backup-upload.log"))
              (password-mode (find-spec specs 'chmod "/root/.backup-password")))
          (assert-equal #:expect '("root" "users" #o2775)
            #:got (and clone (cddr clone))
            #:name "The clone root belongs to root:users")
          (assert-equal #:expect '("root" "root" #f)
            #:got (and checkout (cddr checkout))
            #:name "The checkout stays owned by root")
          (assert-equal #:expect '("backer-upper" "users" #o755)
            #:got (and gfs (cddr gfs))
            #:name "The GFS marker directory belongs to backer-upper:users")
          (assert-equal #:expect '("joe" "users" #o2755)
            #:got (and log-dir (cddr log-dir))
            #:name "The log directory belongs to the admin account the Alloy container runs as")
          (assert-equal #:expect '("backer-upper" "users" #o700)
            #:got (and ssh-backup (cddr ssh-backup))
            #:name "Backer-upper SSH directory ownership is planned")
          (assert-equal #:expect '("byggsteg-runner" "users" #o700)
            #:got (and ssh-runner (cddr ssh-runner))
            #:name "Runner SSH directory ownership is planned")
          (assert-equal #:expect '("icecast" "icecast" #f)
            #:got (and icecast (cddr icecast))
            #:name "The Icecast data directory is planned")
          (assert-equal #:expect '("mpd" "mpd" #o640)
            #:got (and mpd-conf (cddr mpd-conf))
            #:name "MPD config ownership is planned")
          (assert-equal #:expect '("backer-upper" "users" #o664)
            #:got (and backup-log (cddr backup-log))
            #:name "The backup upload log ownership is planned")
          (assert-equal #:expect #o600
            #:got (and password-mode (list-ref password-mode 4))
            #:name "The backup password mode is planned")
          (assert-equal #:expect
            (sorted-specs
             (list
              (list 'chown-tree "/run/postgresql" "postgres" "postgres" #f)
              (list 'chown-tree "/run/mpd" "mpd" "mpd" #f)
              (list 'chown-tree "/var/lib/prometheus" "joe" "users" #f)
              (list 'chown-tree "/var/lib/loki" "joe" "users" #f)
              (list 'chown-tree "/var/lib/grafana" "joe" "users" #f)
              (list 'chown-tree "/var/log/grafana" "joe" "users" #f)
              (list 'chown-tree "/var/lib/alloy" "joe" "users" #f)
              (list 'chown-tree "/var/lib/tempo" "joe" "users" #f)
              ;; The static sites' directory: a project's deploy writes the
              ;; site it built into it (`cp -r public/* /srv/http/<domain>/`),
              ;; so it is the admin account's, mode untouched for nginx.
              (list 'chown-tree "/srv/http" "joe" "users" #f)
              (list 'chown-tree "/var/lib/postgresql" "postgres" "postgres" #f)
              (list 'chown-tree "/var/lib/mpd" "mpd" "mpd" #f)
              (list 'chown-tree "/var/lib/icecast" "icecast" "icecast" #f)
              (list 'chown-tree "/var/log/icecast" "icecast" "icecast" #f)
              (list 'chown-tree "/var/log/heks-vps" "joe" "users" #o2755)
              (list 'chown-tree "/var/lib/heks-vps/containers/monitoring"
                    "joe" "users" #o700)
              (list 'chown-dir "/srv/clone" "root" "users" #o2775)
              (list 'chown-tree "/srv/checkout" "root" "root" #f)
              (list 'chmod "/root/.backup-password" #f #f #o600)
              (list 'chown-tree "/home/backer-upper/.ssh"
                    "backer-upper" "users" #o700)
              (list 'chown-tree "/home/byggsteg-runner/.ssh"
                    "byggsteg-runner" "users" #o700)
              (list 'chown-file "/etc/mpd.conf" "mpd" "mpd" #o640)
              (list 'chown-file "/etc/icecast.xml" "icecast" "icecast" #o640)
              (list 'chown-file "/etc/grafana/grafana.ini"
                    "joe" "users" #o640)
              (list 'chown-file "/etc/postgresql/heks-vps.conf"
                    "postgres" "postgres" #o640)
              (list 'chown-file "/etc/postgresql/pg_hba.conf"
                    "postgres" "postgres" #o640)
              (list 'chown-file "/var/log/heks-vps/backup-upload.log"
                    "backer-upper" "users" #o664)
              (list 'chown-file "/var/log/heks-vps/gfs-backup.log"
                    "backer-upper" "users" #o664)
              (list 'chown-tree "/srv/gfs" "backer-upper" "users" #o755)
              ;; The two stores' group ownership is checked, not created: a
              ;; host without the store has no such directory and the spec is
              ;; skipped; a host with one gets its store back to root:<group>.
              (list 'chown-dir "/nix/store" "root" "nixbld" #o1775)
              (list 'chown-dir "/gnu/store" "root" "guixbuild" #o1775)))
            #:got (sorted-specs specs)
            #:name "The full ownership plan matches")))
      (let ((without-checkout
             (rt:account-ownership-specs
              "backer-upper" "byggsteg-runner" "/srv/clone" #f "/srv/gfs")))
        (assert-equal #:expect #f
          #:got (find-spec without-checkout 'chown-tree "/srv/checkout")
          #:name "No checkout ownership spec exists without a checkout")))
    (test "Ownership Specs Apply Modes and Owners"
      (let-values (((user group) (current-identity)))
        (let* ((directory (make-temporary-directory "heks-vps-ownership-apply"))
               (tree (string-append directory "/tree"))
               (child (string-append tree "/child.txt"))
               (single-dir (string-append directory "/single-dir"))
               (single-file (string-append directory "/single-file.txt")))
          (dynamic-wind
            (lambda () #t)
            (lambda ()
              (core:mkdir-p tree)
              (core:write-file-atomic child "tree\n")
              (core:mkdir-p single-dir)
              (core:write-file-atomic single-file "file\n")
              (rt:apply-account-ownership-spec
               (list 'chown-tree tree user group #o750))
              (rt:apply-account-ownership-spec
               (list 'chown-dir single-dir user group #o2755))
              (rt:apply-account-ownership-spec
               (list 'chown-file single-file user group #o640))
              (rt:apply-account-ownership-spec
               (list 'chmod single-file #f #f #o600))
              (let ((tree-stat (stat tree))
                    (child-stat (stat child))
                    (dir-stat (stat single-dir))
                    (file-stat (stat single-file)))
                (assert-equal #:expect #o750
                  #:got (logand (stat:mode tree-stat) #o7777)
                  #:name "chown-tree applies its mode")
                (assert-equal #:expect (getuid)
                  #:got (stat:uid tree-stat)
                  #:name "chown-tree applies the owner")
                (assert-equal #:expect (getgid)
                  #:got (stat:gid tree-stat)
                  #:name "chown-tree applies the group")
                (assert-equal #:expect (getuid)
                  #:got (stat:uid child-stat)
                  #:name "chown-tree walks child files")
                (assert-equal #:expect #o2755
                  #:got (logand (stat:mode dir-stat) #o7777)
                  #:name "chown-dir applies its mode")
                (assert-equal #:expect (getuid)
                  #:got (stat:uid dir-stat)
                  #:name "chown-dir applies the owner")
                (assert-equal #:expect (getgid)
                  #:got (stat:gid dir-stat)
                  #:name "chown-dir applies the group")
                (assert-equal #:expect #o600
                  #:got (logand (stat:mode file-stat) #o7777)
                  #:name "chmod applies the final file mode")
                (assert-equal #:expect (getuid)
                  #:got (stat:uid file-stat)
                  #:name "chown-file applies the owner")
                (assert-equal #:expect (getgid)
                  #:got (stat:gid file-stat)
                  #:name "chown-file applies the group")))
            (lambda () (remove-directory-tree directory))))))
    (test "Service Directories Are Created and Owned"
      (let-values (((user group) (current-identity)))
        (let* ((directory (make-temporary-directory "heks-vps-service-dirs"))
               (first (string-append directory "/client_body"))
               (second (string-append directory "/proxy")))
          (dynamic-wind
            (lambda () #t)
            (lambda ()
              (rt:prepare-owned-directories (list first second)
                                            #:owner user #:group group)
              (assert-true (core:directory? first)
                #:name "The first service directory is created")
              (assert-true (core:directory? second)
                #:name "The second service directory is created")
              (assert-equal #:expect (getuid)
                #:got (stat:uid (stat first))
                #:name "The service directory owner is applied")
              (assert-equal #:expect (getgid)
                #:got (stat:gid (stat second))
                #:name "The service directory group is applied"))
            (lambda () (remove-directory-tree directory))))))
    (test "An Application's State Moves Into Its /etc Directory Once"
      (let* ((directory (make-temporary-directory "heks-vps-app-state"))
             (checkout (string-append directory "/clone/demo/trunk"))
             (state (string-append directory "/etc/demo"))
             (log (string-append directory "/log")))
        (dynamic-wind
          (lambda () #t)
          (lambda ()
            (core:mkdir-p checkout)
            (core:write-file-atomic (string-append checkout "/env.scm")
                                    "(demo-key \"from-the-checkout\")\n")
            (core:write-file-atomic (string-append checkout "/demo.db") "db\n")
            (core:write-file-atomic (string-append checkout "/demo.db-wal") "wal\n")
            (core:write-file-atomic (string-append checkout "/unrelated.txt") "x\n")
            (let ((status (rt:prepare-app-state
                           #:log-file log
                           #:apps (list (list "demo-daemon" "demo" checkout state))
                           #:owner "root")))
              (assert-equal #:expect 0 #:got status
                #:name "The job succeeds")
              (assert-equal #:expect #o750
                #:got (logand (stat:mode (stat state)) #o777)
                #:name "The state directory is 0750, the deployment's own")
              (assert-equal #:expect "(demo-key \"from-the-checkout\")\n"
                #:got (rt:read-file-safe (string-append state "/env.scm"))
                #:name "env.scm moves into the state directory")
              (assert-equal #:expect #o600
                #:got (logand (stat:mode (stat (string-append state "/env.scm"))) #o777)
                #:name "and only its owner can read it")
              (assert-equal #:expect "db\n"
                #:got (rt:read-file-safe (string-append state "/demo.db"))
                #:name "The SQLite database moves into the state directory")
              (assert-true (file-exists? (string-append state "/demo.db-wal"))
                #:name "with its write-ahead file")
              (assert-equal #:expect #f
                #:got (file-exists? (string-append checkout "/demo.db"))
                #:name "and is no longer in the checkout")
              (assert-equal #:expect #f
                #:got (file-exists? (string-append checkout "/env.scm"))
                #:name "and is no longer in the checkout, so one copy of the keys exists")
              (assert-true (file-exists? (string-append checkout "/unrelated.txt"))
                #:name "Nothing but the database and env.scm is touched")
              (assert-equal #:expect #f
                #:got (contains? (rt:read-file-safe log) "cannot move")
                #:name "A checkout without write-ahead files is not reported as a failure")
              ;; A second apply must not overwrite keys an operator changed, and
              ;; a checkout that carries a database again must not fork the one
              ;; the daemon is using.
              (core:write-file-atomic (string-append state "/env.scm")
                                      "(demo-key \"edited-in-place\")\n")
              (core:write-file-atomic (string-append checkout "/demo.db") "old\n")
              (rt:prepare-app-state
               #:log-file log
               #:apps (list (list "demo-daemon" "demo" checkout state))
               #:owner "root")
              (assert-equal #:expect "(demo-key \"edited-in-place\")\n"
                #:got (rt:read-file-safe (string-append state "/env.scm"))
                #:name "A state directory that is already filled is left alone")
              (assert-equal #:expect "db\n"
                #:got (rt:read-file-safe (string-append state "/demo.db"))
                #:name "and the database in use is not replaced")))
          (lambda () (remove-directory-tree directory)))))
    (test "The Subordinate Id Files Hold What the Plan Declared"
      (let* ((directory (make-temporary-directory "heks-vps-subid-spec"))
             (subuid (string-append directory "/subuid"))
             (subgid (string-append directory "/subgid"))
             (declared "joe:100000:65536\nbyggsteg-runner:165536:65536\n"))
        (dynamic-wind
          (lambda () #t)
          (lambda ()
            ;; What shadow's `useradd' leaves behind once /etc/subuid exists:
            ;; a block of its own, after the plan's.
            (core:write-file-atomic
             subuid
             "joe:100000:65536\nbyggsteg-runner:165536:65536\njoe:231072:65536\nbacker-upper:362144:65536\n")
            (core:write-file-atomic subuid "old\n" #:mode #o666)
            (assert-true (rt:write-subid-files declared #:files (list subuid subgid))
              #:name "The declared ranges are written")
            (assert-equal #:expect declared #:got (rt:read-file-safe subuid)
              #:name "/etc/subuid is exactly the plan's text, with no block useradd added")
            (assert-equal #:expect declared #:got (rt:read-file-safe subgid)
              #:name "/etc/subgid carries the same ranges")
            (assert-equal #:expect #o644
              #:got (logand (stat:mode (stat subuid)) #o777)
              #:name "the file is 0644, which is what newuidmap insists on"))
          (lambda () (remove-directory-tree directory)))))
    (test "A Refresh Works on a Checkout Another Account Owns"
      (let* ((directory (make-temporary-directory "heks-vps-clone-refresh"))
             (clone-root (string-append directory "/clone"))
             (destination (string-append clone-root "/demo/trunk"))
             (bin (string-append directory "/bin"))
             (log (string-append directory "/calls.log"))
             (old-path (getenv "PATH")))
        (dynamic-wind
          (lambda () #t)
          (lambda ()
            (core:mkdir-p (string-append destination "/.git"))
            (core:mkdir-p bin)
            (core:write-file-atomic log "")
            ;; A git that only records what it was asked to do: as a normal
            ;; user this spec cannot make a repository owned by someone else,
            ;; which is what the install runs into as root.
            (core:write-file-atomic
             (string-append bin "/git")
             (string-append "#!/bin/sh\nprintf '%s\\n' \"$*\" >> \""
                            log "\"\nexit 0\n")
             #:mode #o755)
            (let* ((out (open-output-string))
                   (err (open-output-string))
                   (status
                    (parameterize ((current-output-port out)
                                   (current-error-port err))
                      (dynamic-wind
                        (lambda () (setenv "PATH" (string-append bin ":" old-path)))
                        (lambda ()
                          (rt:clone-applications
                           #:clone-root clone-root
                           #:repositories
                           (list (cons "demo" "https://example.org/demo.git"))
                           #:log-file #f))
                        (lambda () (setenv "PATH" old-path))))))
              (let ((calls (call-with-input-file log get-string-all)))
                (assert-equal #:expect 0 #:got status
                  #:name "The refresh succeeds")
                (assert-true (contains? calls "safe.directory=*")
                  #:name "The refresh tells git to trust the checkout's owner")
                (assert-true (contains? calls "-C ")
                  #:name "and still names the checkout")
                (assert-true (contains? calls "remote set-url origin")
                  #:name "and the remote it sets"))))
          (lambda ()
            (setenv "PATH" old-path)
            (remove-directory-tree directory)))))
    (test "Clone Applications Clones and Hands Ownership"
      (let* ((directory (make-temporary-directory "heks-vps-clone-spec"))
             (remote (string-append directory "/remote.git"))
             (remote2 (string-append directory "/remote2.git"))
             (clone-root (string-append directory "/clone"))
             (project-directory (string-append clone-root "/demo"))
             (destination (string-append project-directory "/trunk"))
             (calls '())
             (record (lambda (path owner group)
                       (set! calls (cons (list path owner group) calls)))))
        (dynamic-wind
          (lambda () #t)
          (lambda ()
            (assert-equal #:expect 0
              #:got (rt:run-command (list "git" "init" "--bare" "--quiet"
                                          remote))
              #:name "The first local remote is created")
            ;; A clone over a link that stops answering is a clone that never
            ;; returns; the unattended install has nobody to notice, so git is
            ;; told to give up on a transfer that stalls.
            (let ((argv (rt:git-clone-argv "https://example.org/app.git"
                                           "/tmp/app")))
              (assert-true (if (member "-c" argv) #t #f)
                #:name "The clone passes git -c settings")
              (assert-true (if (member "http.lowSpeedLimit=1000" argv) #t #f)
                #:name "A transfer below a kilobyte a second is watched")
              (assert-true (if (member "http.lowSpeedTime=60" argv) #t #f)
                #:name "and abandoned after a minute")
              (assert-equal #:expect '("clone" "https://example.org/app.git" "/tmp/app")
                #:got (list-tail argv 5)
                #:name "The clone itself is unchanged"))
            (assert-equal #:expect 0
              #:got (rt:run-command (list "git" "init" "--bare" "--quiet"
                                          remote2))
              #:name "The second local remote is created")
            (let* ((out (open-output-string))
                   (err (open-output-string))
                   (status
                    (parameterize ((current-output-port out)
                                   (current-error-port err))
                      (rt:clone-applications
                       #:clone-root clone-root
                       #:repositories (list (cons "demo" remote))
                       #:owner "joe"
                       #:owner-group "users"
                       #:chown-project record
                       #:log-file #f))))
              (assert-equal #:expect 0 #:got status
                #:name "The repository clones")
              (assert-true (core:directory? (string-append destination "/.git"))
                #:name "The trunk checkout exists")
              (assert-equal #:expect (list (list project-directory "joe" "users"))
                #:got (reverse calls)
                #:name "The owner handoff receives the project directory"))
            (let* ((out (open-output-string))
                   (err (open-output-string))
                   (status
                    (parameterize ((current-output-port out)
                                   (current-error-port err))
                      (rt:clone-applications
                       #:clone-root clone-root
                       #:repositories (list (cons "demo" remote2))
                       #:owner "joe"
                       #:owner-group "users"
                       #:chown-project record
                       #:log-file #f))))
              (assert-equal #:expect 0 #:got status
                #:name "An existing checkout is refreshed")
              (assert-equal #:expect
                (list (list project-directory "joe" "users")
                      (list project-directory "joe" "users"))
                #:got (reverse calls)
                #:name "The owner handoff runs again for an existing checkout")
              (let-values (((code output)
                            (rt:run-capture
                             (list "git" "-C" destination "remote"
                                   "get-url" "origin"))))
                (assert-equal #:expect 0 #:got code
                  #:name "The checkout remote URL can be read")
                (assert-equal #:expect remote2
                  #:got (string-trim-both output)
                  #:name "The existing checkout points at the new remote"))))
          (lambda () (remove-directory-tree directory)))))))

(define (upgrade-suite)
  (suite "Auto-upgrade"
    #:concurrent? #f
    (test "Auto-Upgrade Runs Commands in Order"
      (let* ((directory (make-temporary-directory "heks-vps-upgrade-spec"))
             (checkout (string-append directory "/checkout"))
             (marker (string-append directory "/last-upgrade"))
             (calls '())
             (applied-root #f)
             (old-root (getenv "HEKS_VPS_ROOT")))
        (dynamic-wind
          (lambda () #t)
          (lambda ()
            (core:mkdir-p checkout)
            (let* ((out (open-output-string))
                   (err (open-output-string))
                   (status
                    (parameterize ((current-output-port out)
                                   (current-error-port err))
                      (rt:auto-upgrade
                       #:log-file #f
                       #:checkout-directory checkout
                       #:marker-file marker
                       #:package-marker-file (string-append directory "/last-packages")
                       #:now 4242
                       #:command-runner
                       (lambda (argv)
                         (set! calls (cons argv calls))
                         (when (equal? argv
                                       (list (string-append checkout "/bin/heks-vps")
                                             "apply"))
                           (set! applied-root (getenv "HEKS_VPS_ROOT")))
                         0)))))
              (assert-equal #:expect 0 #:got status
                #:name "The upgrade succeeds")
              (assert-equal #:expect
                (list (list "xbps-install" "-Suy")
                      (list (string-append checkout "/bin/heks-vps") "apply")
                      (list "reboot"))
                #:got (reverse calls)
                #:name "Package update, apply and reboot run in order")
              (assert-equal #:expect checkout #:got applied-root
                #:name "The apply step sees HEKS_VPS_ROOT")
              (assert-equal #:expect "4242\n"
                #:got (call-with-input-file marker get-string-all)
                #:name "The marker records the passed time")
              (assert-true (contains? (get-output-string out) "upgraded and wrote")
                #:name "The job reports the completed upgrade")))
          (lambda ()
            (if old-root
                (setenv "HEKS_VPS_ROOT" old-root)
                (unsetenv "HEKS_VPS_ROOT"))
            (remove-directory-tree directory)))))
    (test "Auto-Upgrade Continues When the Tree Cannot Be Updated"
      (let* ((directory (make-temporary-directory "heks-vps-upgrade-pull"))
             (checkout (string-append directory "/checkout"))
             (marker (string-append directory "/last-upgrade"))
             (calls '())
             (old-root (getenv "HEKS_VPS_ROOT")))
        (dynamic-wind
          (lambda () #t)
          (lambda ()
            (core:mkdir-p checkout)
            (let* ((out (open-output-string))
                   (err (open-output-string))
                   (status
                    (parameterize ((current-output-port out)
                                   (current-error-port err))
                      (rt:auto-upgrade
                       #:log-file #f
                       #:checkout-directory checkout
                       ;; A repository that is not there: the fetch fails and
                       ;; the upgrade carries on with the installed tree.
                       #:repository (string-append directory "/no-such-repo.git")
                       #:marker-file marker
                       #:package-marker-file (string-append directory "/last-packages")
                       #:now 77
                       #:command-runner
                       (lambda (argv)
                         (set! calls (cons argv calls))
                         0)))))
              (assert-equal #:expect 0 #:got status
                #:name "A failed update does not abort the upgrade")
              (assert-true (contains? (get-output-string err) "heks-vps not updated")
                #:name "The update failure is logged")
              (assert-true (file-exists? marker)
                #:name "The upgrade marker is written")
              (assert-true
                (if (any (lambda (argv)
                           (string=? (car argv) "reboot"))
                         calls)
                    #t #f)
                #:name "The upgrade still reboots")))
          (lambda ()
            (if old-root
                (setenv "HEKS_VPS_ROOT" old-root)
                (unsetenv "HEKS_VPS_ROOT"))
            (remove-directory-tree directory)))))
    (test "Auto-Upgrade Stops When Package Update Fails"
      (let* ((directory (make-temporary-directory "heks-vps-upgrade-xbps"))
             (checkout (string-append directory "/checkout"))
             (marker (string-append directory "/last-upgrade"))
             (calls '())
             (old-root (getenv "HEKS_VPS_ROOT")))
        (dynamic-wind
          (lambda () #t)
          (lambda ()
            (core:mkdir-p checkout)
            (let* ((out (open-output-string))
                   (err (open-output-string))
                   (status
                    (parameterize ((current-output-port out)
                                   (current-error-port err))
                      (rt:auto-upgrade
                       #:log-file #f
                       #:checkout-directory checkout
                       #:marker-file marker
                       #:package-marker-file (string-append directory "/last-packages")
                       #:command-runner
                       (lambda (argv)
                         (set! calls (cons argv calls))
                         (if (string=? (car argv) "xbps-install") 1 0))))))
              (assert-equal #:expect 1 #:got status
                #:name "A failed package update returns failure")
              (assert-true (contains? (get-output-string err)
                                      "xbps-install -Suy failed")
                #:name "The package failure is reported")
              (assert-equal #:expect #f #:got (file-exists? marker)
                #:name "No success marker is written")
              (assert-equal #:expect
                (list (list "xbps-install" "-Suy"))
                #:got (reverse calls)
                #:name "Apply and reboot do not run after a package failure")))
          (lambda ()
            (if old-root
                (setenv "HEKS_VPS_ROOT" old-root)
                (unsetenv "HEKS_VPS_ROOT"))
            (remove-directory-tree directory)))))
    (test "Auto-Upgrade Stops When Apply Fails"
      (let* ((directory (make-temporary-directory "heks-vps-upgrade-apply"))
             (checkout (string-append directory "/checkout"))
             (launcher (string-append checkout "/bin/heks-vps"))
             (marker (string-append directory "/last-upgrade"))
             (calls '())
             (old-root (getenv "HEKS_VPS_ROOT")))
        (dynamic-wind
          (lambda () #t)
          (lambda ()
            (core:mkdir-p checkout)
            (let* ((out (open-output-string))
                   (err (open-output-string))
                   (status
                    (parameterize ((current-output-port out)
                                   (current-error-port err))
                      (rt:auto-upgrade
                       #:log-file #f
                       #:checkout-directory checkout
                       #:marker-file marker
                       #:package-marker-file (string-append directory "/last-packages")
                       #:command-runner
                       (lambda (argv)
                         (set! calls (cons argv calls))
                         (if (string=? (car argv) launcher) 1 0))))))
              (assert-equal #:expect 1 #:got status
                #:name "A failed apply returns failure")
              (assert-true (contains? (get-output-string err)
                                      "heks-vps apply failed")
                #:name "The apply failure is reported")
              (assert-equal #:expect #f #:got (file-exists? marker)
                #:name "No success marker is written")
              (assert-equal #:expect #f
                #:got (if (any (lambda (argv)
                                 (string=? (car argv) "reboot"))
                               calls)
                          #t #f)
                #:name "Reboot does not run after a failed apply")))
          (lambda ()
            (if old-root
                (setenv "HEKS_VPS_ROOT" old-root)
                (unsetenv "HEKS_VPS_ROOT"))
            (remove-directory-tree directory)))))
    (test "Auto-Upgrade Follows the Newest Release Tag"
      (let* ((base (make-temporary-directory "heks-vps-release-tag"))
             (checkout (string-append base "/checkout"))
             (commit-file (string-append base "/iso-commit"))
             (upstream (upstream-with-commit! base "v1\n"))
             (seed (cadr upstream))
             (head (caddr upstream)))
        (dynamic-wind
          (lambda () #t)
          (lambda ()
            ;; v0.1.0 is the first commit; v0.2.0 the second; the third is on
            ;; main and is nobody's release.
            (assert-equal #:expect 0 #:got (git! "-C" seed "tag" "v0.1.0")
              #:name "The first release is tagged")
            (core:write-file-atomic (string-append seed "/config.scm") "v2\n")
            (git! "-C" seed "add" "--all")
            (git-commit! seed "two")
            (assert-equal #:expect 0 #:got (git! "-C" seed "tag" "v0.2.0")
              #:name "The second release is tagged")
            (core:write-file-atomic (string-append seed "/config.scm") "v3\n")
            (git! "-C" seed "add" "--all")
            (git-commit! seed "three")
            (git! "-C" seed "push" "--quiet" "origin" "HEAD:main")
            (git! "-C" seed "push" "--quiet" "--tags" "origin")
            (snapshot! checkout "v1\n")
            (core:write-file-atomic commit-file (string-append head "\n"))
            (let-values (((status message)
                          (rt:upgrade-checkout
                           #:directory checkout
                           #:repository (string-append base "/remote.git")
                           #:commit-file commit-file
                           #:release-tags? #t)))
              (assert-equal #:expect 0 #:got status
                #:name "The adopted checkout moves to the newest release")
              (assert-true (contains? message "v0.2.0")
                #:name "and the message names the release it took")
              (assert-equal #:expect "v2\n"
                #:got (file-text (string-append checkout "/config.scm"))
                #:name "The tree is the release's and not the branch tip's")
              (assert-equal #:expect "v0.2.0"
                #:got (string-trim-both
                       (let-values (((code output)
                                     (rt:run-capture
                                      (list "git" "-C" checkout "describe"
                                            "--tags"))))
                         (if (zero? code) output "failed")))
                #:name "and the checkout says which release it runs")))
          (lambda () (remove-directory-tree base)))))
    (test "Auto-Upgrade Does Nothing When the Host Is Current"
      (let* ((base (make-temporary-directory "heks-vps-upgrade-noop"))
             (checkout (string-append base "/checkout"))
             (marker (string-append base "/last-upgrade"))
             (package-marker (string-append base "/last-packages"))
             (commit-file (string-append base "/iso-commit"))
             (calls '())
             (upstream (upstream-with-commit! base "v1\n"))
             (seed (cadr upstream))
             (head (caddr upstream)))
        (dynamic-wind
          (lambda () #t)
          (lambda ()
            (git! "-C" seed "tag" "v0.1.0")
            (git! "-C" seed "push" "--quiet" "--tags" "origin")
            (snapshot! checkout "v1\n")
            (core:write-file-atomic commit-file (string-append head "\n"))
            ;; Adopted and at the newest release already: the host the job
            ;; finds on the quarter hour after a release was applied.
            (rt:upgrade-checkout
             #:directory checkout
             #:repository (string-append base "/remote.git")
             #:commit-file commit-file
             #:release-tags? #t)
            (core:write-file-atomic package-marker "9999990000\n")
            (let* ((out (open-output-string))
                   (err (open-output-string))
                   (status
                    (parameterize ((current-output-port out)
                                   (current-error-port err))
                      (rt:auto-upgrade
                       #:log-file #f
                       #:checkout-directory checkout
                       #:repository (string-append base "/remote.git")
                       #:commit-file commit-file
                       #:marker-file marker
                       #:package-marker-file package-marker
                       #:now 10000000000
                       #:command-runner
                       (lambda (argv)
                         (set! calls (cons argv calls))
                         0)))))
              (assert-equal #:expect 0 #:got status
                #:name "A host that is current answers 0")
              (assert-equal #:expect '() #:got (reverse calls)
                #:name "No package update, apply or reboot runs")
              (assert-true (contains? (get-output-string out) "nothing to do")
                #:name "and the log says why it did nothing")
              (assert-equal #:expect #f #:got (file-exists? marker)
                #:name "No upgrade marker is written")))
          (lambda () (remove-directory-tree base)))))
    (test "Auto-Upgrade Still Updates the Packages When No Release Happened"
      (let* ((base (make-temporary-directory "heks-vps-upgrade-weekly"))
             (checkout (string-append base "/checkout"))
             (marker (string-append base "/last-upgrade"))
             (package-marker (string-append base "/last-packages"))
             (commit-file (string-append base "/iso-commit"))
             (calls '())
             (upstream (upstream-with-commit! base "v1\n"))
             (seed (cadr upstream))
             (head (caddr upstream)))
        (dynamic-wind
          (lambda () #t)
          (lambda ()
            (git! "-C" seed "tag" "v0.1.0")
            (git! "-C" seed "push" "--quiet" "--tags" "origin")
            (snapshot! checkout "v1\n")
            (core:write-file-atomic commit-file (string-append head "\n"))
            (rt:upgrade-checkout
             #:directory checkout
             #:repository (string-append base "/remote.git")
             #:commit-file commit-file
             #:release-tags? #t)
            ;; Eight days since the last package update with the tree already
            ;; at the newest release: the weekly half still runs.
            (core:write-file-atomic package-marker "1000000\n")
            (let* ((out (open-output-string))
                   (err (open-output-string))
                   (status
                    (parameterize ((current-output-port out)
                                   (current-error-port err))
                      (rt:auto-upgrade
                       #:log-file #f
                       #:checkout-directory checkout
                       #:repository (string-append base "/remote.git")
                       #:commit-file commit-file
                       #:marker-file marker
                       #:package-marker-file package-marker
                       #:now (+ 1000000 (* 8 86400))
                       #:command-runner
                       (lambda (argv)
                         (set! calls (cons argv calls))
                         0)))))
              (assert-equal #:expect 0 #:got status
                #:name "The weekly package update runs and succeeds")
              (assert-equal #:expect
                (list (list "xbps-install" "-Suy")
                      (list (string-append checkout "/bin/heks-vps") "apply")
                      (list "reboot"))
                #:got (reverse calls)
                #:name "Packages, apply and reboot run in order")
              (assert-equal #:expect (format #f "~a\n" (+ 1000000 (* 8 86400)))
                #:got (file-text package-marker)
                #:name "The package marker records the update")))
          (lambda () (remove-directory-tree base)))))))

(define (git! . arguments)
  "Run git with ARGUMENTS; return its exit status."
  (rt:run-command (cons "git" arguments)))

(define (git-commit! directory message)
  "Commit everything in DIRECTORY as a throwaway identity, unsigned.

The identity and `commit.gpgsign=false' are passed on every commit: a machine
whose global git config signs commits has no key for a test address, and a
test that failed on the operator's git config would be a test of that config."
  (rt:run-command
   (list "git" "-C" directory
         "-c" "user.email=heks-vps-test@example.org"
         "-c" "user.name=heks-vps test"
         "-c" "commit.gpgsign=false"
         "commit" "--quiet" "--all" "-m" message)))

(define (upstream-with-commit! base content)
  "Create a bare repository under BASE holding one commit of CONTENT.

Returns (list REPO SEED HEAD): the bare repository, a working copy that pushes
to it, and the commit's full hash."
  (let ((repo (string-append base "/remote.git"))
        (seed (string-append base "/seed")))
    (git! "init" "--bare" "--quiet" repo)
    (git! "clone" "--quiet" repo seed)
    (core:write-file-atomic (string-append seed "/config.scm") content)
    (core:write-file-atomic (string-append seed "/README.org") "readme\n")
    (git! "-C" seed "add" "--all")
    (git-commit! seed "one")
    (git! "-C" seed "push" "--quiet" "origin" "HEAD:main")
    (git! "-C" repo "symbolic-ref" "HEAD" "refs/heads/main")
    (list repo seed
          (string-trim-both
           (let-values (((_ output)
                         (rt:run-capture (list "git" "-C" seed "rev-parse" "HEAD"))))
             output)))))

(define (snapshot! directory content)
  "Write CONTENT as a checkout with no history of its own."
  (core:mkdir-p directory)
  (core:write-file-atomic (string-append directory "/config.scm") content)
  (core:write-file-atomic (string-append directory "/README.org") "readme\n"))

(define (adopt base marker)
  "Run upgrade-checkout on the checkout under BASE with a commit MARKER file."
  (rt:upgrade-checkout #:directory (string-append base "/checkout")
                       #:repository (string-append base "/remote.git")
                       #:commit-file marker))

(define (file-text path)
  (call-with-input-file path get-string-all))

(define (checkout-suite)
  (suite "Checkout upgrade"
    #:concurrent? #f
    (test "A Snapshot From the Medium Becomes a Checkout"
      (let ((base (make-temporary-directory "heks-vps-adopt"))
            (marker #f))
        (dynamic-wind
          (lambda () #t)
          (lambda ()
            (let* ((upstream (upstream-with-commit! base "v1\n"))
                   (seed (cadr upstream))
                   (head (caddr upstream))
                   (checkout (string-append base "/checkout")))
              (set! marker (string-append base "/iso-commit"))
              (snapshot! checkout "v1\n")
              (core:write-file-atomic marker (string-append head "\n"))
              (let-values (((status message) (adopt base marker)))
                (assert-equal #:expect 0 #:got status
                  #:name "The snapshot is adopted and is up to date")
                (assert-true (contains? message "already at")
                  #:name "and reports the commit it is at")
                (assert-true (core:directory? (string-append checkout "/.git"))
                  #:name "The checkout has a git repository now"))
              (core:write-file-atomic (string-append seed "/config.scm") "v2\n")
              (git! "-C" seed "add" "--all")
              (git-commit! seed "two")
              (git! "-C" seed "push" "--quiet" "origin" "HEAD:main")
              (let-values (((status message) (adopt base marker)))
                (assert-equal #:expect 0 #:got status
                  #:name "A later commit fast-forwards the adopted checkout")
                (assert-true (contains? message "->")
                  #:name "and the message says where it came from")
                (assert-equal #:expect "v2\n"
                  #:got (file-text (string-append checkout "/config.scm"))
                  #:name "The new file is on disk"))
              (core:write-file-atomic (string-append checkout "/config.scm")
                                      "local\n")
              (core:write-file-atomic (string-append seed "/config.scm") "v3\n")
              (git! "-C" seed "add" "--all")
              (git-commit! seed "three")
              (git! "-C" seed "push" "--quiet" "origin" "HEAD:main")
              (let-values (((status message) (adopt base marker)))
                (assert-equal #:expect 1 #:got status
                  #:name "A local change stops the fast-forward")
                (assert-true (contains? message "local changes")
                  #:name "and the message names the reason")
                (assert-equal #:expect "local\n"
                  #:got (file-text (string-append checkout "/config.scm"))
                  #:name "The local file is left alone"))))
          (lambda () (remove-directory-tree base)))))
    (test "A Snapshot With No Commit Record Is Still Adopted"
      (let ((base (make-temporary-directory "heks-vps-adopt-norecord")))
        (dynamic-wind
          (lambda () #t)
          (lambda ()
            (upstream-with-commit! base "v1\n")
            (snapshot! (string-append base "/checkout") "v1\n")
            (let-values (((status message)
                          (adopt base (string-append base "/no-marker"))))
              (assert-equal #:expect 0 #:got status
                #:name "The commit is found by its tree when nothing recorded it")
              (assert-true (contains? message "already at")
                #:name "The checkout sits on the branch's history")))
          (lambda () (remove-directory-tree base)))))
    (test "A Tree That Matches No Commit Is Refused"
      (let ((base (make-temporary-directory "heks-vps-adopt-dirty")))
        (dynamic-wind
          (lambda () #t)
          (lambda ()
            (let* ((upstream (upstream-with-commit! base "v1\n"))
                   (head (caddr upstream))
                   (checkout (string-append base "/checkout"))
                   (marker (string-append base "/iso-commit")))
              (snapshot! checkout "edited after the copy\n")
              (core:write-file-atomic marker (string-append head "\n"))
              (let-values (((status message) (adopt base marker)))
                (assert-equal #:expect 1 #:got status
                  #:name "A tree with changes of its own is not adopted")
                (assert-true (contains? message "not the tree of any commit")
                  #:name "and the message says why")
                (assert-equal #:expect "edited after the copy\n"
                  #:got (file-text (string-append checkout "/config.scm"))
                  #:name "The files are left as they were"))))
          (lambda () (remove-directory-tree base)))))
    (test "A Copy Missing a Tracked Directory Is Refused With the Paths"
      ;; The ISO's copy of the checkout used to leave out `test', which the
      ;; branch tracks, so the installed tree matched no commit and the host
      ;; could not be upgraded at all.  The refusal names the paths now.
      (let ((base (make-temporary-directory "heks-vps-adopt-missing-dir")))
        (dynamic-wind
          (lambda () #t)
          (lambda ()
            (let* ((repo (string-append base "/remote.git"))
                   (seed (string-append base "/seed"))
                   (checkout (string-append base "/checkout"))
                   (marker (string-append base "/iso-commit")))
              (git! "init" "--bare" "--quiet" repo)
              (git! "clone" "--quiet" repo seed)
              (core:write-file-atomic (string-append seed "/config.scm") "v1\n")
              (core:mkdir-p (string-append seed "/test"))
              (core:write-file-atomic (string-append seed "/test/notes.org")
                                      "notes\n")
              (git! "-C" seed "add" "--all")
              (git-commit! seed "one")
              (git! "-C" seed "push" "--quiet" "origin" "HEAD:main")
              (git! "-C" repo "symbolic-ref" "HEAD" "refs/heads/main")
              (let* ((head (string-trim-both
                            (let-values (((_ output)
                                          (rt:run-capture (list "git" "-C" seed
                                                                "rev-parse" "HEAD"))))
                              output)))
                     (copy-without-test
                      (lambda ()
                        (core:mkdir-p checkout)
                        (core:write-file-atomic
                         (string-append checkout "/config.scm") "v1\n")
                        (core:write-file-atomic marker
                                                (string-append head "\n")))))
                (copy-without-test)
                (let-values (((status message) (adopt base marker)))
                  (assert-equal #:expect 1 #:got status
                    #:name "A copy that is not the commit's tree is refused")
                  (assert-true (contains? message "not the tree of any commit")
                    #:name "with the reason it has always given")
                  (assert-true (contains? message "test/notes.org")
                    #:name "and the path the copy is missing"))
                ;; The same copy with the tracked directory in place is the
                ;; commit's tree, and is adopted.
                (core:mkdir-p (string-append checkout "/test"))
                (core:write-file-atomic (string-append checkout "/test/notes.org")
                                        "notes\n")
                (let-values (((status message) (adopt base marker)))
                  (assert-equal #:expect 0 #:got status
                    #:name "The complete copy is adopted")
                  (assert-true (contains? message "already at")
                    #:name "and sits on the branch's history")))))
          (lambda () (remove-directory-tree base)))))
    (test "A Checkout Another Account Owns Is Named As Such"
      ;; git refuses a repository its account does not own, and the upgrade
      ;; used to report that as a failed fetch - looking at the network when
      ;; the checkout's owner was what changed.
      (let ((own (make-temporary-directory "heks-vps-ownership")))
        (dynamic-wind
          (lambda () #t)
          (lambda ()
            (assert-equal #:expect #f
              #:got (rt:checkout-ownership-problem own)
              #:name "A directory this account owns is fine")
            ;; /usr/bin is root's on every machine this runs on; a directory
            ;; this account owns (`own') is the other half of the rule above.
            (when (not (zero? (getuid)))
              (let ((problem (rt:checkout-ownership-problem "/usr/bin")))
                (assert-true (if (string? problem) #t #f)
                  #:name "Root's directory is reported when this account is not root")
                (assert-true (contains? problem "belongs to uid")
                  #:name "and the sentence says whose it is")
                (assert-true (contains? problem "chown -R root:root")
                  #:name "with the command that puts it back"))))
          (lambda () (remove-directory-tree own)))))
    (test "Without a Repository the Upgrade Says So"
      (let ((directory (make-temporary-directory "heks-vps-adopt-norepo")))
        (dynamic-wind
          (lambda () #t)
          (lambda ()
            (let-values (((status message)
                          (rt:upgrade-checkout #:directory directory
                                               #:repository #f)))
              (assert-equal #:expect 1 #:got status
                #:name "No repository is a failure, not a silent nothing")
              (assert-true (contains? message "heks-vps-repository")
                #:name "and the message names the setting")))
          (lambda () (remove-directory-tree directory)))))))

(define (iso-suite)
  (suite "ISO and provisioning paths"
    #:concurrent? #f
    (test "ISO Build Honors Work Dir Options and Keeps Failures"
      (let* ((base (make-temporary-directory "heks-vps-iso-build"))
             (output (string-append base "/out.iso"))
             (out (open-output-string))
             (err (open-output-string))
             (calls '())
             (splash #f)
             (old-cwd (getcwd))
             (status #f))
        (dynamic-wind
          (lambda () #t)
          (lambda ()
            (chdir base)
            (parameterize ((current-output-port out)
                           (current-error-port err)
                           (set:iso-cache-directory
                            (string-append base "/relative-work")))
              (set! status
                (build-iso-command
                 (list "--work-dir" "ignored-work"
                       "--work-dir" "relative-work"
                       "--output" output
                       "--after" "poweroff"
                       "--after" "reboot"
                       "--repository" "https://repo.example/current")
                 #:uid 0
                 #:command-runner
                 (iso-fake-runner
                  (lambda (argv)
                    (set! calls (cons argv calls))
                    (when (string=? (car argv) "bash")
                      (set! splash (getenv "SPLASH_IMAGE"))))
                  1))))
            (let* ((work (string-append base "/relative-work"))
                   (mklive (string-append work "/mklive"))
                   (build-call
                    (find (lambda (argv) (string=? (car argv) "bash"))
                          (reverse calls))))
              (assert-equal #:expect 1 #:got status
                #:name "A failed mklive returns its exit status")
              (assert-equal #:expect #f
                #:got (file-exists? (string-append base "/ignored-work"))
                #:name "The last --work-dir option wins")
              (assert-true
                (file-exists?
                 (string-append work "/include/etc/sv/heks-vps-provision/run"))
                #:name "The relative work dir holds the ISO include tree")
              (assert-true
                (contains? (call-with-input-file
                               (string-append work "/include/heks-vps/provision.conf")
                               get-string-all)
                           "after_action=reboot")
                #:name "The last --after option wins")
              (assert-true
                (contains? (get-output-string out)
                           (string-append "kept work directory " work))
                #:name "The failed work directory is kept")
              (assert-true
                (contains? (get-output-string err) "void-mklive failed (exit 1)")
                #:name "The mklive failure is reported")
              (assert-equal #:expect
                (list "bash" (string-append mklive "/mklive.sh")
                      "-a" "x86_64" "-o" output
                      "-I" (string-append work "/include")
                      "-c" (string-append work "/cache")
                      "-H" (string-append work "/host-cache")
                      "-p" (string-join (live-packages) " ")
                      "-S" "dhcpcd"
                      "-C" (string-join (iso-kernel-arguments) " ")
                      "-T" (format #f "heks-vps provision ~a" (iso-version))
                      "-r" "https://repo.example/current")
                #:got build-call
                #:name "void-mklive receives the resolved paths and options")
              (assert-equal #:expect base #:got (getcwd)
                #:name "The working directory is restored after the build")
              (assert-equal
                #:expect (string-append
                          (canonicalize-path
                           (string-append (iso-source-directory) "/../.."))
                          "/resources/grub/matrix.png")
                #:got splash
                #:name "void-mklive draws the boot menu over the checkout's matrix picture")
              (assert-equal #:expect #f #:got (getenv "SPLASH_IMAGE")
                #:name "SPLASH_IMAGE is put back after the build")))
          (lambda ()
            (chdir old-cwd)
            (remove-directory-tree base)))))
    (test "ISO Build Keeps Its Cache Where --cache-dir Names It"
      (let* ((base (make-temporary-directory "heks-vps-iso-cache-dir"))
             (output (string-append base "/out.iso"))
             (work (string-append base "/work"))
             (cache-dir (string-append base "/iso-cache"))
             (unused (string-append base "/unused-cache"))
             (calls '())
             (out (open-output-string))
             (err (open-output-string))
             (old-cwd (getcwd)))
        (dynamic-wind
          (lambda () #t)
          (lambda ()
            (chdir base)
            (let ((status
                   (parameterize ((current-output-port out)
                                  (current-error-port err)
                                  (set:iso-cache-directory unused))
                     (build-iso-command
                      (list "--output" output "--work-dir" work
                            "--cache-dir" cache-dir "--after" "poweroff")
                      #:uid 0
                      #:command-runner
                      (iso-fake-runner
                       (lambda (argv) (set! calls (cons argv calls)))
                       0)))))
              (assert-equal #:expect 0 #:got status
                #:name "The build with an explicit cache directory succeeds")
              (let ((build (find (lambda (argv) (string=? (car argv) "bash"))
                                 (reverse calls))))
                (assert-equal
                  #:expect (string-append cache-dir "/cache")
                  #:got (cadr (member "-c" build))
                  #:name "void-mklive's package cache lives under --cache-dir")
                (assert-equal
                  #:expect (string-append cache-dir "/host-cache")
                  #:got (cadr (member "-H" build))
                  #:name "and so does its host cache"))
              (assert-true
                (contains? (get-output-string out)
                           (string-append "build cache is " cache-dir))
                #:name "The build says which cache directory it uses")
              (assert-equal #:expect #f #:got (file-exists? unused)
                #:name "The configured default cache is not touched")))
          (lambda ()
            (chdir old-cwd)
            (remove-directory-tree base)))))
    (test "A Cached Guix Archive Is Not Downloaded Again"
      (let* ((base (make-temporary-directory "heks-vps-iso-guix-cache"))
             (work (string-append base "/work"))
             (cache (string-append base "/cache"))
             (name "guix-binary-1.5.0.x86_64-linux.tar.xz")
             (content "cached guix archive\n")
             (calls '())
             (old-cwd (getcwd)))
        (dynamic-wind
          (lambda () #t)
          (lambda ()
            (chdir base)
            (core:write-file-atomic (string-append cache "/guix/" name) content)
            (let ((digest (rt:sha256-of-file (string-append cache "/guix/" name))))
              (parameterize ((current-output-port (open-output-string))
                             (current-error-port (open-output-string))
                             (set:enable-guix? #t)
                             (set:iso-cache-directory cache)
                             (set:guix-binary-checksum digest))
                (assert-equal #:expect 0
                  #:got (build-iso-command
                         (list "--output" (string-append base "/out.iso")
                               "--work-dir" work "--after" "poweroff")
                         #:uid 0
                         #:command-runner
                         (iso-fake-runner
                          (lambda (argv) (set! calls (cons argv calls)))
                          0))
                  #:name "The build with an archive already in the cache succeeds")
                (assert-equal #:expect 0
                  #:got (length (filter (lambda (argv)
                                          (string=? (car argv) "curl"))
                                        calls))
                  #:name "No download runs for an archive the cache already has")
                (assert-equal #:expect content
                  #:got (call-with-input-file
                            (string-append work "/include/heks-vps/guix/" name)
                          get-string-all)
                  #:name "The medium carries the cached archive"))))
          (lambda ()
            (chdir old-cwd)
            (remove-directory-tree base)))))
    (test "ISO Build Removes the Default Work Directory on Success"
      (let* ((base (make-temporary-directory "heks-vps-iso-success"))
             (output (string-append base "/out.iso"))
             (work (string-append base "/default-work"))
             (out (open-output-string))
             (err (open-output-string))
             (calls '())
             (old-cwd (getcwd)))
        (dynamic-wind
          (lambda () #t)
          (lambda ()
            (chdir base)
            (let ((status
                   (parameterize ((current-output-port out)
                                  (current-error-port err)
                                  (set:iso-cache-directory work))
                     (build-iso-command
                      (list "--output" output "--after" "poweroff")
                      #:uid 0
                      #:default-work-dir work
                      #:command-runner
                      (iso-fake-runner
                       (lambda (argv) (set! calls (cons argv calls)))
                       0)))))
              (assert-equal #:expect 0 #:got status
                #:name "A successful mklive returns success")
              (assert-equal #:expect #f #:got (file-exists? work)
                #:name "The default work directory is removed on success")
              (assert-true
                (contains? (get-output-string out)
                           (string-append "wrote " output))
                #:name "The output ISO path is reported")))
          (lambda ()
            (chdir old-cwd)
            (remove-directory-tree base)))))
    (test "ISO Build Keeps the Default Work Directory on Failure"
      (let* ((base (make-temporary-directory "heks-vps-iso-failure"))
             (output (string-append base "/out.iso"))
             (work (string-append base "/default-work"))
             (out (open-output-string))
             (err (open-output-string))
             (calls '())
             (old-cwd (getcwd)))
        (dynamic-wind
          (lambda () #t)
          (lambda ()
            (chdir base)
            (let ((status
                   (parameterize ((current-output-port out)
                                  (current-error-port err)
                                  (set:iso-cache-directory work))
                     (build-iso-command
                      (list "--output" output "--after" "poweroff")
                      #:uid 0
                      #:default-work-dir work
                      #:command-runner
                      (iso-fake-runner
                       (lambda (argv) (set! calls (cons argv calls)))
                       1)))))
              (assert-equal #:expect 1 #:got status
                #:name "A failed mklive returns failure")
              (assert-true (file-exists? work)
                #:name "The default work directory is kept on failure")
              (assert-true
                (contains? (get-output-string out)
                           (string-append "kept work directory " work))
                #:name "The kept directory is reported")
              (assert-true
                (contains? (get-output-string err) "void-mklive failed (exit 1)")
                #:name "The failure is reported")))
          (lambda ()
            (chdir old-cwd)
            (remove-directory-tree base)))))
    (test "ISO Build Requires Root"
      (let ((out (open-output-string))
            (err (open-output-string)))
        (parameterize ((current-output-port out)
                       (current-error-port err))
          (assert-equal #:expect 1
            #:got (build-iso-command (list "--after" "poweroff") #:uid 1000)
            #:name "A non-root uid is refused")
          (assert-true (contains? (get-output-string err) "run as root")
            #:name "The root requirement is explained"))))
    (test "ISO Build Carries the Guix Archive Into the Medium"
      (let* ((base (make-temporary-directory "heks-vps-iso-guix"))
             (archive (string-append base "/guix-binary.tar.xz"))
             (work (string-append base "/work"))
             (name "guix-binary-1.5.0.x86_64-linux.tar.xz")
             (calls '())
             (old-cwd (getcwd)))
        (dynamic-wind
          (lambda () #t)
          (lambda ()
            (core:write-file-atomic archive "fake guix archive\n" #:mode #o644)
            (chdir base)
            (let* ((digest (rt:sha256-of-file archive))
                   (out (open-output-string))
                   (err (open-output-string))
                   (runner (lambda (argv)
                             (set! calls (cons argv calls))
                             (cond
                              ((and (string=? (car argv) "git")
                                    (member "clone" argv))
                               (core:mkdir-p (last argv))
                               0)
                              (else 0)))))
              (parameterize ((current-output-port out)
                             (current-error-port err)
                             (set:enable-guix? #t)
                             (set:iso-cache-directory work)
                             (set:guix-binary-checksum digest))
                (assert-equal #:expect 0
                  #:got (build-iso-command
                         (list "--output" (string-append base "/out.iso")
                               "--work-dir" work
                               "--guix-archive" archive
                               "--after" "poweroff")
                         #:uid 0
                         #:command-runner runner)
                  #:name "The build succeeds with a local archive")
                (assert-equal #:expect "fake guix archive\n"
                  #:got (call-with-input-file
                            (string-append work "/include/heks-vps/guix/" name)
                          get-string-all)
                  #:name "The include tree carries the archive under the pinned name")
                (assert-true
                 (contains? (get-output-string out) "carrying Guix 1.5.0")
                 #:name "The build says which archive it carries"))
              (set! calls '())
              (parameterize ((current-output-port (open-output-string))
                             (current-error-port (open-output-string))
                             (set:enable-guix? #t)
                             (set:iso-cache-directory work)
                             (set:guix-binary-checksum (make-string 64 #\0)))
                (let ((caught
                       (catch #t
                         (lambda ()
                           (build-iso-command
                            (list "--output" (string-append base "/out.iso")
                                  "--work-dir" work
                                  "--guix-archive" archive
                                  "--after" "poweroff")
                            #:uid 0
                            #:command-runner runner)
                           #f)
                         (lambda args args))))
                  (assert-true
                   (if (and caught
                            (error-mentions? caught "does not match the pinned digest"))
                       #t #f)
                   #:name "An archive whose digest is not the pinned one is refused")
                  (assert-equal #:expect '() #:got calls
                    #:name "Nothing is built from an unverified archive")))))
          (lambda ()
            (chdir old-cwd)
            (remove-directory-tree base)))))
    (test "ISO Build Downloads the Guix Archive When None Is at Hand"
      (let* ((base (make-temporary-directory "heks-vps-iso-guix-download"))
             (work (string-append base "/work"))
             (name "guix-binary-1.5.0.x86_64-linux.tar.xz")
             (content "downloaded guix archive\n")
             (calls '())
             (old-cwd (getcwd)))
        (dynamic-wind
          (lambda () #t)
          (lambda ()
            (chdir base)
            (let* ((digest (begin
                             (core:mkdir-p base)
                             (core:write-file-atomic (string-append base "/probe")
                                                     content)
                             (rt:sha256-of-file (string-append base "/probe"))))
                   (out (open-output-string))
                   (err (open-output-string))
                   (runner (lambda (argv)
                             (set! calls (cons argv calls))
                             (cond
                              ((string=? (car argv) "curl")
                               (core:write-file-atomic
                                (cadr (member "--output" argv))
                                content)
                               0)
                              ((and (string=? (car argv) "git")
                                    (member "clone" argv))
                               (core:mkdir-p (last argv))
                               0)
                              (else 0)))))
              (parameterize ((current-output-port out)
                             (current-error-port err)
                             (set:enable-guix? #t)
                             (set:iso-cache-directory work)
                             (set:guix-binary-checksum digest))
                (assert-equal #:expect 0
                  #:got (build-iso-command
                         (list "--output" (string-append base "/out.iso")
                               "--work-dir" work
                               "--after" "poweroff")
                         #:uid 0
                         #:command-runner runner)
                  #:name "The build downloads the pinned release and succeeds")
                (assert-true
                 (if (find (lambda (argv)
                             (and (string=? (car argv) "curl")
                                  (member "https://ftpmirror.gnu.org/guix/guix-binary-1.5.0.x86_64-linux.tar.xz"
                                          argv)))
                           calls)
                     #t #f)
                 #:name "curl is asked for the pinned Guix release at the GNU redirector first")
                (let ((curl (find (lambda (argv) (string=? (car argv) "curl"))
                                  calls)))
                  (assert-true (if (and (member "--continue-at" curl)
                                        (member "--speed-time" curl)
                                        (member "--retry" curl))
                                   #t #f)
                    #:name "curl resumes a partial file and gives up on a stalled connection")
                  (assert-true (if (string-suffix? ".part"
                                                    (cadr (member "--output" curl)))
                                   #t #f)
                    #:name "curl writes to the .part file, not the archive's path"))
                (assert-true
                 (contains? (get-output-string out) "downloading Guix 1.5.0")
                 #:name "The download says what it is fetching")
                (assert-equal #:expect #f
                  #:got (file-exists? (string-append work "/guix/" name ".part"))
                  #:name "The .part file is gone once the archive is in place")
                (assert-equal #:expect content
                  #:got (call-with-input-file
                            (string-append work "/include/heks-vps/guix/" name)
                          get-string-all)
                  #:name "The downloaded archive is carried on the medium"))))
          (lambda ()
            (chdir old-cwd)
            (remove-directory-tree base)))))
    (test "An Interrupted Guix Download Is Kept and Resumed"
      (let* ((base (make-temporary-directory "heks-vps-iso-guix-resume"))
             (work (string-append base "/work"))
             (name "guix-binary-1.5.0.x86_64-linux.tar.xz")
             (partial (string-append work "/guix/" name ".part"))
             (content "downloaded guix archive\n")
             (digest (begin
                       (core:mkdir-p base)
                       (core:write-file-atomic (string-append base "/probe") content)
                       (rt:sha256-of-file (string-append base "/probe"))))
             (old-cwd (getcwd)))
        (dynamic-wind
          (lambda () #t)
          (lambda ()
            (chdir base)
            (parameterize ((set:enable-guix? #t)
                           (set:iso-cache-directory work)
                           (set:guix-binary-checksum digest))
              ;; First attempt: curl writes half the archive and dies.
              (let ((err (open-output-string)))
                (parameterize ((current-output-port (open-output-string))
                               (current-error-port err))
                  (let ((caught
                         (catch #t
                           (lambda ()
                             (build-iso-command
                              (list "--output" (string-append base "/out.iso")
                                    "--work-dir" work "--after" "poweroff")
                              #:uid 0
                              #:command-runner
                              (lambda (argv)
                                (cond
                                 ((string=? (car argv) "curl")
                                  (core:mkdir-p (dirname partial))
                                  (core:write-file-atomic partial "downloaded ")
                                  28)
                                 (else 0))))
                             #f)
                           (lambda args args))))
                    (assert-true
                     (if (and caught
                              (error-mentions? caught "partial download is kept"))
                         #t #f)
                     #:name "A failed download says the partial file is kept")
                    (assert-true (file-exists? partial)
                      #:name "The partial file is left for the next run"))))
              ;; Second attempt: curl resumes from the partial file.
              (let ((out (open-output-string)))
                (parameterize ((current-output-port out)
                               (current-error-port (open-output-string)))
                  (assert-equal #:expect 0
                    #:got (build-iso-command
                           (list "--output" (string-append base "/out.iso")
                                 "--work-dir" work "--after" "poweroff")
                           #:uid 0
                           #:command-runner
                           (lambda (argv)
                             (cond
                              ((string=? (car argv) "curl")
                               (let ((part (cadr (member "--output" argv))))
                                 (core:write-file-atomic
                                  part
                                  (string-append
                                   (if (file-exists? part)
                                       (call-with-input-file part get-string-all)
                                       "")
                                   "guix archive\n")))
                               0)
                              ((and (string=? (car argv) "git")
                                    (member "clone" argv))
                               (core:mkdir-p (last argv))
                               0)
                              (else 0))))
                    #:name "The resumed download finishes the build")
                  (assert-true
                   (contains? (get-output-string out)
                              "resuming the partial download")
                   #:name "The build says it is resuming")))
              (assert-equal #:expect #f
                #:got (file-exists? partial)
                #:name "The .part file is renamed away after the digest matched")))
          (lambda ()
            (chdir old-cwd)
            (remove-directory-tree base)))))
    (test "A Mirror That Fails or Serves the Wrong File Is Skipped"
      (let* ((base (make-temporary-directory "heks-vps-iso-guix-mirrors"))
             (work (string-append base "/work"))
             (name "guix-binary-1.5.0.x86_64-linux.tar.xz")
             (partial (string-append work "/guix/" name ".part"))
             (content "downloaded guix archive\n")
             (digest (begin
                       (core:mkdir-p base)
                       (core:write-file-atomic (string-append base "/probe") content)
                       (rt:sha256-of-file (string-append base "/probe"))))
             (calls '())
             (out (open-output-string))
             (old-cwd (getcwd)))
        (dynamic-wind
          (lambda () #t)
          (lambda ()
            (chdir base)
            (parameterize ((current-output-port out)
                           (current-error-port (open-output-string))
                           (set:enable-guix? #t)
                           (set:iso-cache-directory work)
                           (set:guix-binary-checksum digest))
              (assert-equal #:expect 0
                #:got (build-iso-command
                       (list "--output" (string-append base "/out.iso")
                             "--work-dir" work "--after" "poweroff")
                       #:uid 0
                       #:command-runner
                       (lambda (argv)
                         (set! calls (cons argv calls))
                         (cond
                          ((string=? (car argv) "curl")
                           (let ((url (last argv))
                                 (part (cadr (member "--output" argv))))
                             (cond
                              ((string-prefix? "https://ftpmirror.gnu.org/" url)
                               ;; First mirror: connection drops.
                               28)
                              ((string-prefix? "https://mirrors.kernel.org/" url)
                               ;; Second mirror: serves something else.
                               (core:mkdir-p (dirname part))
                               (core:write-file-atomic part "an html error page\n")
                               0)
                              (else
                               ;; Third mirror: the pinned archive.
                               (core:mkdir-p (dirname part))
                               (core:write-file-atomic part content)
                               0))))
                          ((and (string=? (car argv) "git")
                                (member "clone" argv))
                           (core:mkdir-p (last argv))
                           0)
                          (else 0))))
                #:name "The build falls through to the mirror that serves the archive")
              (let ((curl-urls (filter-map
                                (lambda (argv)
                                  (and (string=? (car argv) "curl")
                                       (last argv)))
                                calls)))
                (assert-true
                 (if (and (member "https://ftpmirror.gnu.org/guix/guix-binary-1.5.0.x86_64-linux.tar.xz"
                                  curl-urls)
                          (member "https://mirrors.kernel.org/gnu/guix/guix-binary-1.5.0.x86_64-linux.tar.xz"
                                  curl-urls)
                          (member "https://ftp.gnu.org/gnu/guix/guix-binary-1.5.0.x86_64-linux.tar.xz"
                                  curl-urls))
                     #t #f)
                 #:name "All three mirrors were tried in order")
              (assert-true
               (contains? (get-output-string out) "did not serve the pinned archive")
               #:name "The mirror that served the wrong file is named")
              (assert-equal #:expect content
                #:got (call-with-input-file
                          (string-append work "/include/heks-vps/guix/" name)
                        get-string-all)
                #:name "The medium carries the verified archive")
              (assert-equal #:expect #f
                #:got (file-exists? partial)
                #:name "No .part file is left behind"))))
          (lambda ()
            (chdir old-cwd)
            (remove-directory-tree base)))))
    (test "A Downloaded Archive With the Wrong Digest Is Deleted"
      (let* ((base (make-temporary-directory "heks-vps-iso-guix-bad-download"))
             (work (string-append base "/work"))
             (name "guix-binary-1.5.0.x86_64-linux.tar.xz")
             (partial (string-append work "/guix/" name ".part"))
             (old-cwd (getcwd)))
        (dynamic-wind
          (lambda () #t)
          (lambda ()
            (chdir base)
            (parameterize ((current-output-port (open-output-string))
                           (current-error-port (open-output-string))
                           (set:enable-guix? #t)
                           (set:iso-cache-directory work)
                           (set:guix-binary-checksum (make-string 64 #\0)))
              (let ((caught
                     (catch #t
                       (lambda ()
                         (build-iso-command
                          (list "--output" (string-append base "/out.iso")
                                "--work-dir" work "--after" "poweroff")
                          #:uid 0
                          #:command-runner
                          (lambda (argv)
                            (cond
                             ((string=? (car argv) "curl")
                              (core:mkdir-p (dirname partial))
                              (core:write-file-atomic
                               partial "not the pinned release\n")
                              0)
                             (else 0))))
                         #f)
                       (lambda args args))))
                (assert-true
                 (if (and caught
                          (error-mentions? caught "cannot download the Guix archive"))
                     #t #f)
                 #:name "Every mirror serving the wrong digest fails the build")
                (assert-equal #:expect #f
                  #:got (file-exists? partial)
                  #:name "And the bad download is deleted, not left to fail later runs"))))
          (lambda ()
            (chdir old-cwd)
            (remove-directory-tree base)))))
    (test "ISO Build Fails When Mklive Clone Fails"
      (let* ((base (make-temporary-directory "heks-vps-iso-clone-fail"))
             (work (string-append base "/work"))
             (calls '())
             (old-cwd (getcwd)))
        (dynamic-wind
          (lambda () #t)
          (lambda ()
            (chdir base)
            (let* ((out (open-output-string))
                   (err (open-output-string))
                   (caught
                    (parameterize ((current-output-port out)
                                   (current-error-port err)
                                   (set:iso-cache-directory work))
                      (catch #t
                        (lambda ()
                          (build-iso-command
                           (list "--output" (string-append base "/out.iso")
                                 "--after" "poweroff")
                           #:uid 0
                           #:default-work-dir work
                           #:command-runner
                           (lambda (argv)
                             (set! calls (cons argv calls))
                             1))
                          #f)
                        (lambda args args)))))
              (assert-true
                (if (and caught
                         (error-mentions? caught "cannot clone void-mklive"))
                    #t #f)
                #:name "A failed clone is reported")
              (assert-equal #:expect 1 #:got (length calls)
                #:name "No fetch or build runs after a failed clone")))
          (lambda ()
            (chdir old-cwd)
            (remove-directory-tree base)))))
    (test "ISO Build Falls Back When Shallow Fetch Fails"
      (let* ((base (make-temporary-directory "heks-vps-iso-fetch"))
             (work (string-append base "/default-work"))
             (mklive (string-append work "/mklive"))
             (calls '())
             (old-cwd (getcwd)))
        (dynamic-wind
          (lambda () #t)
          (lambda ()
            (chdir base)
            (let* ((out (open-output-string))
                   (err (open-output-string))
                   (status
                    (parameterize ((current-output-port out)
                                   (current-error-port err)
                                   (set:iso-cache-directory work))
                      (build-iso-command
                       (list "--output" (string-append base "/out.iso")
                             "--after" "poweroff")
                       #:uid 0
                       #:default-work-dir work
                       #:command-runner
                       (lambda (argv)
                         (set! calls (cons argv calls))
                         (cond
                          ((and (string=? (car argv) "git")
                                (member "clone" argv))
                           (core:mkdir-p (last argv))
                           0)
                          ((and (member "fetch" argv) (member "--depth" argv))
                           1)
                          ((string=? (car argv) "bash") 0)
                          (else 0))))))
                   (chronological (reverse calls))
                   (fetches (filter (lambda (argv)
                                      (if (member "fetch" argv) #t #f))
                                    chronological)))
              (assert-equal #:expect 0 #:got status
                #:name "The fallback fetch lets the build succeed")
              (assert-equal #:expect 5 #:got (length chronological)
                #:name "Clone, two fetches, checkout and build run")
              (assert-equal #:expect 2 #:got (length fetches)
                #:name "Both fetch attempts are recorded")
              (assert-true
                (if (and (pair? fetches) (member "--depth" (car fetches)))
                    #t #f)
                #:name "The shallow fetch runs first")
              (assert-equal
                #:expect (list "git" "-C" mklive "fetch" "origin")
                #:got (and (pair? (cdr fetches)) (cadr fetches))
                #:name "The full fetch runs as the fallback")))
          (lambda ()
            (chdir old-cwd)
            (remove-directory-tree base)))))
    (test "ISO Build Fails When Checkout Fails"
      (let* ((base (make-temporary-directory "heks-vps-iso-checkout"))
             (work (string-append base "/default-work"))
             (calls '())
             (old-cwd (getcwd)))
        (dynamic-wind
          (lambda () #t)
          (lambda ()
            (chdir base)
            (let* ((out (open-output-string))
                   (err (open-output-string))
                   (caught
                    (parameterize ((current-output-port out)
                                   (current-error-port err)
                                   (set:iso-cache-directory work))
                      (catch #t
                        (lambda ()
                          (build-iso-command
                           (list "--output" (string-append base "/out.iso")
                                 "--after" "poweroff")
                           #:uid 0
                           #:default-work-dir work
                           #:command-runner
                           (lambda (argv)
                             (set! calls (cons argv calls))
                             (cond
                              ((and (string=? (car argv) "git")
                                    (member "clone" argv))
                               (core:mkdir-p (last argv))
                               0)
                              ((and (string=? (car argv) "git")
                                    (member "checkout" argv))
                               1)
                              (else 0))))
                          #f)
                        (lambda args args)))))
              (assert-true
                (if (and caught
                         (error-mentions?
                          caught "cannot check out pinned void-mklive"))
                    #t #f)
                #:name "A failed checkout is reported")
              (assert-equal #:expect #f
                #:got (if (any (lambda (argv)
                                 (string=? (car argv) "bash"))
                               calls)
                          #t #f)
                #:name "No build runs after a failed checkout")))
          (lambda ()
            (chdir old-cwd)
            (remove-directory-tree base)))))
    (test "ISO Build Rejects a Missing SSH Key File"
      (let* ((base (make-temporary-directory "heks-vps-iso-key"))
             (key (string-append base "/missing.key"))
             (work (string-append base "/default-work"))
             (old-cwd (getcwd)))
        (dynamic-wind
          (lambda () #t)
          (lambda ()
            (chdir base)
            (let* ((out (open-output-string))
                   (err (open-output-string))
                   (caught
                    (parameterize ((current-output-port out)
                                   (current-error-port err)
                                   (set:iso-cache-directory work))
                      (catch #t
                        (lambda ()
                          (build-iso-command
                           (list "--ssh-key" key "--after" "poweroff")
                           #:uid 0
                           #:default-work-dir work
                           #:command-runner (lambda (argv) 0))
                          #f)
                        (lambda args args)))))
              (assert-true
                (if (and caught
                         (error-mentions? caught
                                          "SSH key file does not exist"))
                    #t #f)
                #:name "A missing SSH key file is reported")
              (assert-equal #:expect #f #:got (file-exists? work)
                #:name "No work directory is created for a missing key")))
          (lambda ()
            (chdir old-cwd)
            (remove-directory-tree base)))))
    (test "Configured Target Disk Is Canonicalized"
      (let ((directory (make-temporary-directory "heks-vps-provision-disk")))
        (dynamic-wind
          (lambda () #t)
          (lambda ()
            (let* ((real (string-append directory "/disk.img"))
                   (link (string-append directory "/disk-link"))
                   (messages '()))
              (core:write-file-atomic real "disk\n")
              (symlink real link)
              (assert-equal #:expect (canonicalize-path real)
                #:got (select-target-disk
                       link
                       #:log-procedure
                       (lambda (template . args)
                         (set! messages
                               (cons (apply format #f template args)
                                     messages))))
                #:name "A configured symlink resolves to its target")
              (assert-true
                (if (any (lambda (message)
                           (contains? message
                                      "using configured target disk"))
                         messages)
                    #t #f)
                #:name "The resolved target disk is logged")))
          (lambda () (remove-directory-tree directory)))))
    (test "Initramfs Generation Uses Kernel Modules and Fatal Dracut"
      (let ((directory (make-temporary-directory "heks-vps-initramfs-spec")))
        (dynamic-wind
          (lambda () #t)
          (lambda ()
            (let ((empty (string-append directory "/empty"))
                  (root (string-append directory "/root"))
                  (calls '()))
              (core:mkdir-p empty)
              (assert-true
               (catch #t
                 (lambda ()
                   (generate-initramfs!
                    empty
                    #:runner (lambda* (target argv #:key (fatal? #f)) 0))
                   #f)
                 (lambda args #t))
               #:name "No kernel modules fails before dracut runs")
              (core:mkdir-p (string-append root "/lib/modules/6.6.1"))
              (core:mkdir-p (string-append root "/usr/lib/modules/6.6.1"))
              (core:mkdir-p (string-append root "/lib/modules/6.6.2"))
              (generate-initramfs!
               root
               #:runner
               (lambda* (target argv #:key (fatal? #f) (extra-env '()))
                 (set! calls (cons (list target argv fatal?) calls))))
              (assert-equal #:expect 2 #:got (length calls)
                #:name "Duplicate kernel versions are collapsed")
              (assert-true
               (if (member (list root
                                 (list "dracut" "--force" "--no-hostonly"
                                       "--kver" "6.6.1")
                                 #t)
                           calls)
                   #t #f)
               #:name "The first kernel gets a fatal dracut run")
              (assert-true
               (if (member (list root
                                 (list "dracut" "--force" "--no-hostonly"
                                       "--kver" "6.6.2")
                                 #t)
                           calls)
                   #t #f)
               #:name "The second kernel gets a fatal dracut run")))
          (lambda () (remove-directory-tree directory)))))))

(define (certbot-suite)
  (suite "Certbot and HTTPS"
    #:concurrent? #f
    (test "Certificate Readiness and State"
      (let ((directory (make-temporary-directory "heks-vps-cert-state")))
        (dynamic-wind
          (lambda () #t)
          (lambda ()
            (let ((cert-dir (string-append directory "/live")))
              (core:mkdir-p cert-dir)
              (assert-equal #:expect #f
                #:got (rt:certificates-ready? '("example.org")
                                              #:cert-dir cert-dir)
                #:name "A missing certificate is not ready")
              (core:mkdir-p (string-append cert-dir "/example.org"))
              (core:write-file-atomic
               (string-append cert-dir "/example.org/fullchain.pem")
               "certificate\n")
              (assert-equal #:expect #f
                #:got (rt:certificate-ready? "example.org" #:cert-dir cert-dir)
                #:name "A chain without a private key is not ready")
              (core:write-file-atomic
               (string-append cert-dir "/example.org/privkey.pem")
               "private key\n")
              (assert-equal #:expect #t
                #:got (rt:certificate-ready? "example.org" #:cert-dir cert-dir)
                #:name "A chain and key are ready")
              (assert-equal #:expect #t
                #:got (rt:certificates-ready? '("example.org")
                                              #:cert-dir cert-dir)
                #:name "The configured certificate is ready")
              (let ((calls '()))
                (assert-equal #:expect 'valid
                  #:got (rt:certificate-state
                         "example.org" #:cert-dir cert-dir
                         #:runner (lambda (argv)
                                    (set! calls (cons argv calls))
                                    0))
                  #:name "A certificate outside the renewal window is valid")
                (assert-equal #:expect 2 #:got (length calls)
                  #:name "Both expiry checks run"))
              (assert-equal #:expect 'expiring
                #:got (rt:certificate-state
                       "example.org" #:cert-dir cert-dir
                       #:runner (lambda (argv)
                                  (if (member "2592000" argv) 1 0)))
                #:name "A certificate inside the window expires soon")
              (assert-equal #:expect 'expired
                #:got (rt:certificate-state
                       "example.org" #:cert-dir cert-dir
                       #:runner (lambda (argv) 1))
                #:name "An expired certificate is reported")
              (assert-equal #:expect 'missing
                #:got (rt:certificate-state
                       "missing.org" #:cert-dir cert-dir
                       #:runner (lambda (argv) 0))
                #:name "A missing certificate is reported")
              (assert-equal #:expect 'unknown
                #:got (rt:certificate-state
                       "example.org" #:cert-dir cert-dir
                       #:runner (lambda (argv) 127))
                #:name "A missing openssl is reported as unknown")))
          (lambda () (remove-directory-tree directory)))))
    (test "Nginx Activation Chooses Bootstrap and Full Configs"
      (let* ((directory (make-temporary-directory "heks-vps-nginx-activate"))
             (cert-dir (string-append directory "/live"))
             (full (string-append directory "/nginx-full.conf"))
             (bootstrap (string-append directory "/nginx-bootstrap.conf"))
             (target (string-append directory "/nginx.conf"))
             (pid (string-append directory "/nginx.pid"))
             (calls '()))
        (dynamic-wind
          (lambda () #t)
          (lambda ()
            (core:mkdir-p cert-dir)
            (core:write-file-atomic full "full config\n")
            (core:write-file-atomic bootstrap "bootstrap config\n")
            (let ((runner (lambda (argv)
                            (set! calls (cons argv calls))
                            0)))
              (assert-equal #:expect 0
                #:got (rt:activate-nginx-config
                       #:certs '("example.org")
                       #:full-config full
                       #:bootstrap-config bootstrap
                       #:target-config target
                       #:cert-dir cert-dir
                       #:runner runner
                       #:reload? #f
                       #:pid-file pid)
                #:name "Activation succeeds without certificates")
              (assert-equal #:expect "bootstrap config\n"
                #:got (call-with-input-file target get-string-all)
                #:name "The bootstrap config is active while certificates are missing")
              (assert-true
                (if (member (list "nginx" "-t" "-c" bootstrap) calls) #t #f)
                #:name "The bootstrap config is validated")
              (write-cert-files! cert-dir "example.org")
              (set! calls '())
              (assert-equal #:expect 0
                #:got (rt:activate-nginx-config
                       #:certs '("example.org")
                       #:full-config full
                       #:bootstrap-config bootstrap
                       #:target-config target
                       #:cert-dir cert-dir
                       #:runner runner
                       #:reload? #t
                       #:pid-file pid)
                #:name "Activation succeeds with certificates")
              (assert-equal #:expect "full config\n"
                #:got (call-with-input-file target get-string-all)
                #:name "The full config is active when certificates are ready")
              (assert-true
                (if (member (list "nginx" "-t" "-c" full) calls) #t #f)
                #:name "The full config is validated")
              (assert-true
                (if (member (list "sv" "start" "nginx") calls) #t #f)
                #:name "Nginx is started when it is not running")
              (let ((stale (string-append directory "/stale.pid"))
                    (reload-calls '()))
                (core:write-file-atomic stale "2147483647\n")
                (parameterize ((current-error-port (open-output-string)))
                  (assert-equal #:expect 0
                    #:got (rt:reload-nginx
                           #:pid-file stale
                           #:start? #t
                           #:runner (lambda (argv)
                                      (set! reload-calls
                                            (cons argv reload-calls))
                                      0))
                    #:name "A stale pid falls back to starting nginx"))
                (assert-true
                 (if (member (list "sv" "start" "nginx") reload-calls)
                     #t #f)
                 #:name "The start fallback runs after a stale pid"))
              (core:write-file-atomic target "old config\n")
              (assert-equal #:expect 1
                #:got (rt:activate-nginx-config
                       #:certs '()
                       #:full-config full
                       #:bootstrap-config bootstrap
                       #:target-config target
                       #:runner (lambda (argv) 1)
                       #:reload? #f)
                #:name "A failed validation returns failure")
              (assert-equal #:expect "old config\n"
                #:got (call-with-input-file target get-string-all)
                #:name "A failed validation leaves the active config unchanged")))
          (lambda () (remove-directory-tree directory)))))
    (test "Certbot Initial Requests and Activates"
      (let* ((directory (make-temporary-directory "heks-vps-certbot-initial"))
             (cert-dir (string-append directory "/live"))
             (full (string-append directory "/nginx-full.conf"))
             (bootstrap (string-append directory "/nginx-bootstrap.conf"))
             (target (string-append directory "/nginx.conf"))
             (pid (string-append directory "/nginx.pid"))
             (calls '()))
        (dynamic-wind
          (lambda () #t)
          (lambda ()
            (core:mkdir-p cert-dir)
            (core:write-file-atomic full "full config\n")
            (core:write-file-atomic bootstrap "bootstrap config\n")
            (let* ((runner (lambda (argv)
                             (set! calls (cons argv calls))
                             0))
                   (status (rt:certbot-initial
                            #:log-file #f
                            #:web-root "/srv/http"
                            #:email "admin@example.org"
                            #:certs '(("example.org"
                                       "example.org" "www.example.org"))
                            #:runner runner
                            #:cert-dir cert-dir
                            #:full-config full
                            #:bootstrap-config bootstrap
                            #:target-config target
                            #:pid-file pid)))
              (assert-equal #:expect 0 #:got status
                #:name "The initial request succeeds")
              (let ((certonly (find (lambda (argv)
                                      (and (member "certonly" argv) #t))
                                    calls)))
                (assert-true (if certonly #t #f)
                  #:name "Certbot certonly is called")
                (assert-true
                  (contains? (string-join certonly " ")
                             "--webroot -w /srv/http")
                  #:name "The webroot is passed")
                (assert-true
                  (contains? (string-join certonly " ")
                             "--cert-name example.org")
                  #:name "The certificate name is passed")
                (assert-true
                  (contains? (string-join certonly " ")
                             "-d example.org -d www.example.org")
                  #:name "Every domain is passed")
                (assert-equal #:expect #f
                  #:got (if (member "--deploy-hook" certonly) #t #f)
                  #:name "The directory hook is not duplicated")
                (assert-equal #:expect #f
                  #:got (if (member "--test-cert" certonly) #t #f)
                  #:name "Production is the default CA"))
              (assert-equal #:expect "bootstrap config\n"
                #:got (call-with-input-file target get-string-all)
                #:name "Missing certificates keep the bootstrap config active")
              (assert-true
                (if (member (list "sv" "start" "nginx") calls) #t #f)
                #:name "Nginx is started for the ACME challenge")))
          (lambda () (remove-directory-tree directory)))))
    (test "Certbot Initial Supports Staging and Dry Run"
      (let* ((directory (make-temporary-directory "heks-vps-certbot-flags"))
             (calls '()))
        (dynamic-wind
          (lambda () #t)
          (lambda ()
            (let ((status (rt:certbot-initial
                           #:log-file #f
                           #:web-root "/srv/http"
                           #:email "admin@example.org"
                           #:certs '(("example.org" "example.org"))
                           #:staging? #t
                           #:dry-run? #t
                           #:activate? #f
                           #:runner (lambda (argv)
                                      (set! calls (cons argv calls))
                                      0))))
              (assert-equal #:expect 0 #:got status
                #:name "The dry run succeeds")
              (let ((certonly (find (lambda (argv)
                                      (and (member "certonly" argv) #t))
                                    calls)))
                (assert-true (if (member "--test-cert" certonly) #t #f)
                  #:name "Staging is passed")
                (assert-true (if (member "--dry-run" certonly) #t #f)
                  #:name "Dry run is passed"))))
          (lambda () (remove-directory-tree directory)))))
    (test "Staging Refuses Existing Production Certificates"
      (let* ((directory (make-temporary-directory "heks-vps-certbot-staging"))
             (cert-dir (string-append directory "/live"))
             (err (open-output-string))
             (calls '()))
        (dynamic-wind
          (lambda () #t)
          (lambda ()
            (core:mkdir-p cert-dir)
            (write-cert-files! cert-dir "example.org")
            (let ((status
                   (parameterize ((current-error-port err))
                     (rt:certbot-initial
                      #:log-file #f
                      #:web-root "/srv/http"
                      #:email "admin@example.org"
                      #:certs '(("example.org" "example.org"))
                      #:staging? #t
                      #:activate? #f
                      #:cert-dir cert-dir
                      #:runner (lambda (argv)
                                 (set! calls (cons argv calls))
                                 0)))))
              (assert-equal #:expect 1 #:got status
                #:name "A staging request with an existing certificate fails")
              (assert-true (contains? (get-output-string err)
                                      "refusing staging request")
                #:name "The staging refusal is explained")
              (assert-equal #:expect #f
                #:got (if (any (lambda (argv)
                                 (member "certonly" argv))
                               calls)
                          #t #f)
                #:name "No certificate is requested after the refusal"))
            (set! calls '())
            (let ((status
                   (rt:certbot-initial
                    #:log-file #f
                    #:web-root "/srv/http"
                    #:email "admin@example.org"
                    #:certs '(("example.org" "example.org"))
                    #:staging? #t
                    #:dry-run? #t
                    #:activate? #f
                    #:cert-dir cert-dir
                    #:runner (lambda (argv)
                               (set! calls (cons argv calls))
                               0))))
              (assert-equal #:expect 0 #:got status
                #:name "A staging dry run is allowed with existing certificates")
              (assert-true
               (if (find (lambda (argv) (member "certonly" argv)) calls)
                   #t #f)
               #:name "The dry run still requests a test certificate")))
          (lambda () (remove-directory-tree directory)))))
    (test "Certbot Initial Reports Failed Requests"
      (let* ((directory (make-temporary-directory "heks-vps-certbot-fail"))
             (err (open-output-string))
             (calls '()))
        (dynamic-wind
          (lambda () #t)
          (lambda ()
            (let ((status
                   (parameterize ((current-error-port err))
                     (rt:certbot-initial
                      #:log-file #f
                      #:web-root "/srv/http"
                      #:email "admin@example.org"
                      #:certs '(("example.org" "example.org")
                                ("other.org" "other.org"))
                      #:activate? #f
                      #:runner
                      (lambda (argv)
                        (set! calls (cons argv calls))
                        (if (and (member "certonly" argv)
                                 (member "example.org" argv))
                            1
                            0))))))
              (assert-equal #:expect 1 #:got status
                #:name "A failed request returns failure")
              (assert-true (contains? (get-output-string err)
                                      "request failed for example.org")
                #:name "The failed certificate is reported")
              (assert-equal #:expect 2
                #:got (length (filter (lambda (argv)
                                        (and (member "certonly" argv) #t))
                                      calls))
                #:name "The remaining certificates are still requested")))
          (lambda () (remove-directory-tree directory)))))
    (test "Certbot Renew Uses the Directory Hook"
      (let ((calls '()))
        (assert-equal #:expect 0
          #:got (rt:certbot-renew
                 #:log-file #f
                 #:web-root "/srv/http"
                 #:runner (lambda (argv)
                            (set! calls (cons argv calls))
                            0))
          #:name "Renewal succeeds")
        (assert-equal #:expect
          (list "certbot" "renew" "--quiet" "--non-interactive"
                "--webroot" "-w" "/srv/http")
          #:got (car calls)
          #:name "Renewal uses the configured webroot")
        (assert-equal #:expect #f
          #:got (if (member "--deploy-hook" (car calls)) #t #f)
          #:name "Renewal relies on the directory deploy hook")
        (set! calls '())
        (assert-equal #:expect 0
          #:got (rt:certbot-renew
                 #:log-file #f
                 #:web-root "/srv/http"
                 #:dry-run? #t
                 #:runner (lambda (argv)
                            (set! calls (cons argv calls))
                            0))
          #:name "A renewal dry run succeeds")
        (assert-true (if (member "--dry-run" (car calls)) #t #f)
          #:name "Dry run is passed to renewal")))))

(define (tool-archive! base)
  "Build a release archive of a fake collection tool under BASE.

The archive holds the three pieces every tool this tree installs has: a
launcher that finds its library beside itself, the library, and a resource the
launcher reads at run time.  What the installer does with them - the verified
download, the rewritten launcher, the library and the resource under the
prefix - is then tested over a local file: URL, with no network."
  (let* ((tree (string-append base "/fake-tool-1.0"))
         (archive (string-append base "/fake-tool-1.0.tar.gz")))
    (core:mkdir-p (string-append tree "/bin"))
    (core:mkdir-p (string-append tree "/src/faketool"))
    (core:mkdir-p (string-append tree "/resources"))
    (core:write-file-atomic
     (string-append tree "/bin/fake-tool")
     "#!/bin/sh\nexec guile -L \"$here/../src\" -c '(exit 0)' \"$@\"\n"
     #:mode #o755)
    (core:write-file-atomic
     (string-append tree "/src/faketool/faketool.scm")
     "(define-module (faketool faketool))\n")
    (core:write-file-atomic (string-append tree "/resources/help.txt")
                            "fake tool help\n")
    (system* "tar" "-czf" archive "-C" base "fake-tool-1.0")
    archive))

(define (tool-spec archive checksum)
  "Return the install spec of the fake tool built from ARCHIVE."
  `((name . "fake-tool")
    (version . "1.0")
    (checksum . ,checksum)
    (url . ,(string-append "file://" archive))
    (launcher "bin/fake-tool" "bin/fake-tool")
    (library "src/faketool" "share/guile/site/3.0/faketool")
    (extras ("resources/help.txt" . "share/fake-tool/resources/help.txt"))
    (rewrites ("$here/../src" . "@PREFIX@/share/guile/site/3.0"))))

(define (tools-suite)
  (suite "Collection tool installation"
    #:concurrent? #f
    (test "A Pinned Release Archive Is Verified and Installed"
      (let* ((base (make-temporary-directory "heks-vps-tool-install"))
             (prefix (string-append base "/prefix"))
             (log (string-append base "/install.log"))
             (archive (tool-archive! base))
             (checksum (rt:sha256-of-file archive))
             (spec (tool-spec archive checksum)))
        (dynamic-wind
          (lambda () #t)
          (lambda ()
            (assert-equal #:expect 0
              #:got (rt:install-collection-tools
                     #:log-file log #:tools (list spec) #:prefix prefix)
              #:name "The installer succeeds on a verified archive")
            (assert-true (core:file-executable?
                          (string-append prefix "/bin/fake-tool"))
              #:name "The launcher is installed as an executable")
            (assert-equal #:expect #o755
              #:got (logand (stat:mode (stat (string-append prefix "/bin/fake-tool")))
                            #o7777)
              #:name "and keeps the mode it was installed with")
            (assert-true
             (contains? (call-with-input-file
                            (string-append prefix "/bin/fake-tool")
                          get-string-all)
                        (string-append prefix "/share/guile/site/3.0"))
             #:name "The launcher's load path names the prefix's site directory")
            (assert-true
             (file-exists?
              (string-append prefix "/share/guile/site/3.0/faketool/faketool.scm"))
             #:name "The library is installed under the prefix")
            (assert-true
             (file-exists?
              (string-append prefix "/share/fake-tool/resources/help.txt"))
             #:name "The resource is installed where the launcher reads it")
            ;; A marker appended to the installed launcher: a second run that
            ;; reinstalled the tool would replace the file and lose it, and a
            ;; run that honours the installed copy keeps it.
            (let ((launcher (string-append prefix "/bin/fake-tool")))
              (core:write-file-atomic
               launcher
               (string-append (call-with-input-file launcher get-string-all)
                              "# kept\n")
               #:mode #o755)
              (assert-equal #:expect 0
                #:got (rt:install-collection-tools
                       #:log-file log #:tools (list spec) #:prefix prefix)
                #:name "A second run succeeds")
              (assert-true
               (contains? (call-with-input-file launcher get-string-all)
                          "# kept")
               #:name "and leaves the installed tool alone"))
            (assert-equal #:expect 1
              #:got (rt:install-collection-tools
                     #:log-file log
                     #:tools (list (tool-spec archive (make-string 64 #\0)))
                     #:prefix (string-append base "/unused"))
              #:name "A digest that does not match installs nothing")
            (assert-equal #:expect #f
              #:got (file-exists?
                     (string-append base "/unused/bin/fake-tool"))
              #:name "The refused archive left no launcher behind"))
          (lambda () (remove-directory-tree base)))))))

(define (mount-suite)
  (suite "Network mount prerequisites"
    #:concurrent? #f
    (test "A Service Waits for the Mount Its Data Lives On"
      (let ((base (make-temporary-directory "heks-vps-mount-wait")))
        (dynamic-wind
          (lambda () #t)
          (lambda ()
            (let ((mounts (string-append base "/mounts")))
              (core:write-file-atomic
               mounts "/dev/vda1 / ext4 rw,relatime 0 0\ntmpfs /tmp tmpfs rw 0 0\n")
              (assert-equal #:expect #f
                #:got (core:wait-for-mount "/" #:file mounts #:seconds 2
                                           #:sleeper (lambda (seconds) #t))
                #:name "The root filesystem covers every path and proves nothing")
              (assert-equal #:expect #f
                #:got (core:wait-for-mount "/mnt/wolkenschlosslagerung"
                                           #:file mounts #:seconds 2
                                           #:sleeper (lambda (seconds) #t))
                #:name "A path that is not mounted times out")
              (assert-equal #:expect 1
                #:got (let ((slept 0))
                       (core:wait-for-mount "/mnt/wolkenschlosslagerung"
                                            #:file mounts #:seconds 2
                                            #:sleeper (lambda (seconds)
                                                        (set! slept (+ slept 1))))
                       slept)
                #:name "It asks again after sleeping")
              (core:write-file-atomic
               mounts
               (string-append "/dev/vda1 / ext4 rw 0 0\n"
                              "//box/share /mnt/wolkenschlosslagerung cifs rw 0 0\n"))
              (assert-equal #:expect #t
                #:got (core:wait-for-mount "/mnt/wolkenschlosslagerung"
                                           #:file mounts #:seconds 4)
                #:name "The mounted path is found once it appears")
              (assert-equal #:expect #t
                #:got (core:wait-for-mount
                       "/mnt/wolkenschlosslagerung/heks-vps/postgresql"
                       #:file mounts #:seconds 4)
                #:name "So is a path under a mount")
              (core:write-file-atomic
               mounts
               (string-append "/dev/vda1 / ext4 rw 0 0\n"
                              "//box/share/heks-vps/postgresql /mnt/wolkenschlosslagerung/heks-vps/postgresql cifs rw 0 0\n"))
              (assert-equal #:expect #t
                #:got (core:wait-for-mount
                       "/mnt/wolkenschlosslagerung/heks-vps/postgresql"
                       #:file mounts #:seconds 4)
                #:name "A mount of the database's own subdirectory counts too")
              (assert-equal #:expect #f
                #:got (core:wait-for-mount "/mnt/wolkenschlosslagerung"
                                           #:file mounts #:seconds 2
                                           #:sleeper (lambda (seconds) #t))
                #:name "and does not make the directory above it a mount")))
          (lambda () (remove-directory-tree base)))))))

(define (resolver-suite)
  (suite "Resolver prerequisites"
    #:concurrent? #f
    (test "A Container Waits for a Resolver the Host Names"
      (let ((base (make-temporary-directory "heks-vps-resolver-wait")))
        (dynamic-wind
          (lambda () #t)
          (lambda ()
            (let ((file (string-append base "/resolv.conf")))
              (core:write-file-atomic file "")
              (assert-equal #:expect #f
                #:got (core:wait-for-resolver #:file file #:seconds 2
                                              #:sleeper (lambda (seconds) #t))
                #:name "An empty resolv.conf names no resolver")
              (assert-equal #:expect #f
                #:got (core:wait-for-resolver #:file (string-append base "/absent")
                                              #:seconds 2
                                              #:sleeper (lambda (seconds) #t))
                #:name "A resolv.conf that is not there yet names no resolver")
              (assert-equal #:expect 1
                #:got (let ((slept 0))
                       (core:wait-for-resolver #:file file #:seconds 2
                                               #:sleeper (lambda (seconds)
                                                           (set! slept (+ slept 1))))
                       slept)
                #:name "It asks again after sleeping")
              (core:write-file-atomic file
                                      "# Generated by dhcpcd from eth0.dhcp\nnameserver\n")
              (assert-equal #:expect #f
                #:got (core:wait-for-resolver #:file file #:seconds 2
                                              #:sleeper (lambda (seconds) #t))
                #:name "A nameserver line without an address is not a resolver")
              (core:write-file-atomic file
                                      "# Generated by dhcpcd from eth0.dhcp\nnameserver 185.12.64.1\n")
              (assert-equal #:expect #t
                #:got (core:wait-for-resolver #:file file #:seconds 4)
                #:name "A nameserver line is a resolver")))
          (lambda () (remove-directory-tree base)))))))

(define (offline-suite)
  (suite "Offline medium"
    #:concurrent? #f #:shuffle? #f
    (test "A Carried Application Tarball Is Unpacked Instead of Cloned"
      (let* ((directory (make-temporary-directory "heks-vps-app-tarball"))
             (clone-root (string-append directory "/clone"))
             (cache (string-append directory "/cache"))
             (apps (string-append cache "/apps"))
             (source (string-append directory "/source"))
             (tarball (string-append apps "/demo.tar.gz")))
        (dynamic-wind
          (lambda () #t)
          (lambda ()
            (core:mkdir-p (string-append source "/.git"))
            (core:write-file-atomic (string-append source "/README") "demo\n")
            (core:mkdir-p apps)
            (assert-equal #:expect 0
              #:got (rt:run-command (list "tar" "-czf" tarball "-C" source "."))
              #:name "The carried tarball is built")
            (let* ((out (open-output-string))
                   (err (open-output-string))
                   (status
                    (parameterize ((current-output-port out)
                                   (current-error-port err))
                      (rt:clone-applications
                       #:clone-root clone-root
                       #:repositories
                       (list (cons "demo" "https://invalid.example/demo.git"))
                       #:log-file #f
                       #:cache-directory cache))))
              (assert-equal #:expect 0 #:got status
                #:name "The carried archive installs the checkout without a clone")
              (assert-true
               (file-exists? (string-append clone-root "/demo/trunk/README"))
               #:name "The checkout is unpacked at the usual path")
              (assert-true
               (core:directory? (string-append clone-root "/demo/trunk/.git"))
               #:name "With the .git the tarball carried")))
          (lambda () (remove-directory-tree directory)))))
    (test "Carried Downloads Are Verified Before They Are Renamed"
      (let* ((base (make-temporary-directory "heks-vps-iso-downloads"))
             (dest (string-append base "/tools"))
             (content "archive bytes\n")
             (digest (begin
                       (core:mkdir-p base)
                       (core:write-file-atomic (string-append base "/probe") content)
                       (rt:sha256-of-file (string-append base "/probe"))))
             (calls '())
             (runner (lambda (argv)
                       (set! calls (cons argv calls))
                       (cond
                        ((string=? (car argv) "curl")
                         (core:write-file-atomic
                          (cadr (member "--output" argv))
                          content)
                         0)
                        (else 0))))
             (entries (list (list "demo" "demo.tar.gz"
                                  "https://example.org/demo.tar.gz" digest))))
        (dynamic-wind
          (lambda () #t)
          (lambda ()
            (parameterize ((current-output-port (open-output-string)))
              (assert-equal #:expect 1
                #:got (carry-verified-downloads! entries dest
                                                #:command-runner runner)
                #:name "The entry is carried"))
            (assert-equal #:expect content
              #:got (call-with-input-file (string-append dest "/demo.tar.gz")
                      get-string-all)
              #:name "The archive lands under its file name")
            (set! calls '())
            (parameterize ((current-output-port (open-output-string)))
              (carry-verified-downloads! entries dest #:command-runner runner))
            (assert-equal #:expect '() #:got calls
              #:name "An archive already there with the right digest is not fetched again")
            (let ((caught
                   (catch #t
                     (lambda ()
                       (parameterize ((current-output-port (open-output-string)))
                         (carry-verified-downloads!
                          (list (list "bad" "bad.tar.gz"
                                      "https://example.org/bad"
                                      (make-string 64 #\0)))
                          dest #:command-runner runner))
                       #f)
                     (lambda args args))))
              (assert-true
               (if (and caught
                        (error-mentions? caught "does not match the pinned digest"))
                   #t #f)
               #:name "A download whose digest does not match is refused")
              (assert-equal #:expect #f
                #:got (file-exists? (string-append dest "/bad.tar.gz.part"))
                #:name "And the bad partial file is deleted")))
          (lambda () (remove-directory-tree base)))))
    (test "The Offline XBPS Repository Is Built From a Fresh Root Closure"
      (let* ((base (make-temporary-directory "heks-vps-iso-xbps-repo"))
             (work (string-append base "/work"))
             (dest (string-append base "/repo"))
             (keys (string-append base "/keys"))
             (calls '())
             (runner (lambda (argv)
                       (set! calls (cons argv calls))
                       (cond
                        ((string=? (basename (car argv)) "xbps-install")
                         (let ((cache (cadr (member "-c" argv))))
                           (core:mkdir-p cache)
                           (core:write-file-atomic
                            (string-append cache "/demo-1_1.x86_64.xbps")
                            "pkg\n"))
                         0)
                        ((string=? (basename (car argv)) "xbps-rindex")
                         (core:write-file-atomic
                          (string-append (dirname (list-ref argv 2))
                                         "/x86_64-repodata")
                          "index\n")
                         0)
                        (else 0)))))
        (dynamic-wind
          (lambda () #t)
          (lambda ()
            (core:mkdir-p keys)
            (core:write-file-atomic (string-append keys "/void.pub") "key\n")
            (parameterize ((current-output-port (open-output-string))
                           (current-error-port (open-output-string))
                           (set:proprietary-packages '("nvidia")))
              (assert-equal #:expect 1
                #:got (carry-xbps-repository!
                       #:destination dest #:work work
                       #:repository "https://repo.example/current"
                       #:kernel-package "linux-mainline"
                       #:keys-directory keys
                       #:xbps-install "xbps-install"
                       #:xbps-rindex "xbps-rindex"
                       #:command-runner runner)
                #:name "The package closure is carried and indexed"))
            (let ((install (find (lambda (argv)
                                   (string=? (basename (car argv)) "xbps-install"))
                                 calls)))
              (assert-true
               (if (and install (member "-D" install) (member "-i" install))
                   #t #f)
               #:name "The closure is resolved for an empty root, without installing")
              (assert-true
               (if (member "linux-mainline" install) #t #f)
               #:name "The chosen kernel is in the closure")
              (assert-true
               (if (and (member "void-repo-nonfree" install)
                        (member "nvidia" install))
                   #t #f)
               #:name "So are the nonfree packages and their repository package")
              (let ((nonfree?
                     (let loop ((rest install))
                       (cond
                        ((or (null? rest) (null? (cdr rest))) #f)
                        ((and (string=? (car rest) "-R")
                              (string=? (cadr rest)
                                        "https://repo.example/current/nonfree"))
                         #t)
                        (else (loop (cdr rest)))))))
                (assert-true (if nonfree? #t #f)
                  #:name "The nonfree repository is asked beside the configured one"))
              (assert-true
               (if (member "base-system" install) #t #f)
               #:name "The base system is part of it")
              (assert-true (file-exists? (string-append dest "/x86_64-repodata"))
                #:name "The directory is indexed as a local repository")))
          (lambda () (remove-directory-tree base)))))
    (test "A Closure a Mirror Serves Half of Is Resolved Again"
      (let* ((base (make-temporary-directory "heks-vps-iso-closure-retry"))
             (dest (string-append base "/dest"))
             (work (string-append base "/work"))
             (keys (string-append base "/keys"))
             (calls '())
             (first-fails? #t)
             (runner (lambda (argv)
                       (set! calls (cons argv calls))
                       (cond
                        ((string=? (basename (car argv)) "xbps-install")
                         ;; The first transaction fails the way a mirror that
                         ;; is mid-sync does: an index naming a package its
                         ;; pool does not have yet.
                         (if first-fails?
                             (begin
                               (set! first-fails? #f)
                               16)
                             (let ((cache (cadr (member "-c" argv))))
                               (core:mkdir-p cache)
                               (core:write-file-atomic
                                (string-append cache "/demo-1_1.x86_64.xbps")
                                "pkg\n")
                               0)))
                        ((string=? (basename (car argv)) "xbps-rindex")
                         (core:write-file-atomic
                          (string-append (dirname (list-ref argv 2))
                                         "/x86_64-repodata")
                          "index\n")
                         0)
                        (else 0)))))
        (dynamic-wind
          (lambda () #t)
          (lambda ()
            (core:mkdir-p keys)
            (core:write-file-atomic (string-append keys "/void.pub") "key\n")
            (let ((out (open-output-string)))
              (parameterize ((current-output-port out)
                             (current-error-port (open-output-string))
                             (set:proprietary-packages '()))
                (assert-equal #:expect 1
                  #:got (carry-xbps-repository!
                         #:destination dest #:work work
                         #:repository "https://repo.example/current"
                         #:kernel-package "linux"
                         #:keys-directory keys
                         #:xbps-install "xbps-install"
                         #:xbps-rindex "xbps-rindex"
                         #:command-runner runner)
                  #:name "A transaction that failed on a half-synced mirror is carried on the retry")
                (assert-equal #:expect 2
                  #:got (length (filter (lambda (argv)
                                          (string=? (basename (car argv))
                                                    "xbps-install"))
                                        calls))
                  #:name "The closure was resolved twice")
                (assert-true
                 (contains? (get-output-string out) "fresh index")
                 #:name "and the retry says why it is trying again")))
            ;; A mirror that keeps answering this way is reported as what it
            ;; is: the repository, the exit status and what to try instead.
            (let* ((err (open-output-string))
                   (failure
                    (catch #t
                      (lambda ()
                        (parameterize ((current-output-port (open-output-string))
                                       (current-error-port err)
                                       (set:proprietary-packages '()))
                          (carry-xbps-repository!
                           #:destination dest #:work work
                           #:repository "https://repo.example/current"
                           #:kernel-package "linux"
                           #:keys-directory keys
                           #:xbps-install "xbps-install"
                           #:xbps-rindex "xbps-rindex"
                           #:attempts 2
                           #:command-runner (lambda (argv)
                                              (set! calls (cons argv calls))
                                              16)))
                        #f)
                      (lambda (key . args) args))))
              (let ((message (if (and (pair? failure)
                                      (pair? (caddr failure)))
                                 (car (caddr failure))
                                 "")))
                (assert-true (if failure #t #f)
                  #:name "A mirror that never answers fails the build")
                (assert-true
                 (contains? message "https://repo.example/current")
                 #:name "The failure names the repository it tried")
                (assert-true
                 (contains? message "--repository")
                 #:name "and points at the mirror option"))))
          (lambda () (remove-directory-tree base)))))
    (test "Application Checkouts Are Carried as Shallow Tarballs"
      (let* ((base (make-temporary-directory "heks-vps-iso-apps"))
             (dest (string-append base "/apps"))
             (work (string-append base "/work"))
             (calls '())
             (runner (lambda (argv)
                       (set! calls (cons argv calls))
                       (cond
                        ((string=? (car argv) "git")
                         (let ((destination (last argv)))
                           (if (string-contains destination "two")
                               1
                               (begin
                                 (core:mkdir-p destination)
                                 (core:write-file-atomic
                                  (string-append destination "/README") "one\n")
                                 0))))
                        ((string=? (car argv) "tar") (rt:run-command argv))
                        (else 0)))))
        (dynamic-wind
          (lambda () #t)
          (lambda ()
            (parameterize ((current-output-port (open-output-string))
                           (current-error-port (open-output-string)))
              (assert-equal #:expect 1
                #:got (carry-app-checkouts!
                       (list (cons "one" "https://example.org/one.git")
                             (cons "two" "https://example.org/two.git"))
                       dest #:work work #:command-runner runner)
                #:name "The checkout that clones is carried, the one that fails is skipped"))
            (assert-true (file-exists? (string-append dest "/one.tar.gz"))
              #:name "A tarball is written for the checkout")
            (assert-equal #:expect #f
              #:got (file-exists? (string-append dest "/two.tar.gz"))
              #:name "A failed clone leaves no tarball")
            (let ((clone (find (lambda (argv) (string=? (car argv) "git")) calls)))
              (assert-true (if (member "--depth" clone) #t #f)
                #:name "The carried clone is shallow")))
          (lambda () (remove-directory-tree base)))))
    (test "Verified Downloads Reuse the Build Cache"
      (let* ((base (make-temporary-directory "heks-vps-iso-download-cache"))
             (cache (string-append base "/cache"))
             (dest1 (string-append base "/dest1"))
             (dest2 (string-append base "/dest2"))
             (content "archive bytes\n")
             (digest (begin
                       (core:mkdir-p base)
                       (core:write-file-atomic (string-append base "/probe") content)
                       (rt:sha256-of-file (string-append base "/probe"))))
             (calls '())
             (runner (lambda (argv)
                       (set! calls (cons argv calls))
                       (if (string=? (car argv) "curl")
                           (begin
                             (core:mkdir-p
                              (dirname (cadr (member "--output" argv))))
                             (core:write-file-atomic
                              (cadr (member "--output" argv))
                              content)
                             0)
                           0)))
             (entries (list (list "demo" "demo.tar.gz"
                                  "https://example.org/demo.tar.gz" digest))))
        (dynamic-wind
          (lambda () #t)
          (lambda ()
            (parameterize ((current-output-port (open-output-string)))
              (carry-verified-downloads! entries dest1
                                         #:cache-directory cache
                                         #:command-runner runner)
              (assert-true (file-exists? (string-append cache "/demo.tar.gz"))
                #:name "The verified archive stays in the build cache")
              (assert-true (file-exists? (string-append dest1 "/demo.tar.gz"))
                #:name "The first medium gets the downloaded archive")
              (set! calls '())
              (carry-verified-downloads! entries dest2
                                         #:cache-directory cache
                                         #:command-runner runner)
              (assert-equal #:expect '() #:got calls
                #:name "A later build copies from the cache instead of downloading")
              (assert-equal #:expect content
                #:got (call-with-input-file (string-append dest2 "/demo.tar.gz")
                        get-string-all)
                #:name "and the medium carries the cached archive")))
          (lambda () (remove-directory-tree base)))))
    (test "A Cached Application Checkout Is Updated Instead of Cloned"
      (let* ((base (make-temporary-directory "heks-vps-iso-app-cache"))
             (upstream (string-append base "/upstream"))
             (cache (string-append base "/apps"))
             (dest1 (string-append base "/dest1"))
             (dest2 (string-append base "/dest2"))
             (calls '())
             (runner (lambda (argv)
                       (set! calls (cons argv calls))
                       (rt:run-command argv))))
        (dynamic-wind
          (lambda () #t)
          (lambda ()
            (core:mkdir-p upstream)
            (rt:run-command (list "git" "init" "-q" "-b" "trunk" upstream))
            (core:write-file-atomic (string-append upstream "/one.txt") "one\n")
            (rt:run-command (list "git" "-C" upstream "add" "one.txt"))
            (rt:run-command (list "git" "-C" upstream
                                  "-c" "user.name=Test"
                                  "-c" "user.email=test@example.org"
                                  "-c" "commit.gpgsign=false"
                                  "commit" "-q" "-m" "one"))
            (parameterize ((current-output-port (open-output-string))
                           (current-error-port (open-output-string)))
              (assert-equal #:expect 1
                #:got (carry-app-checkouts!
                       (list (cons "demo" upstream))
                       dest1 #:cache-directory cache #:work base
                       #:command-runner runner)
                #:name "The first build clones the checkout into the cache")
              (assert-true (file-exists? (string-append cache "/demo/.git/HEAD"))
                #:name "The cached checkout is a git repository")
              (let-values (((code listing)
                            (rt:run-capture
                             (list "tar" "-tzf"
                                   (string-append dest1 "/demo.tar.gz")))))
                (assert-true (and (zero? code) (contains? listing "one.txt"))
                  #:name "The medium carries the checkout's files"))
              ;; A new commit upstream; the second build updates the cache.
              (core:write-file-atomic (string-append upstream "/two.txt") "two\n")
              (rt:run-command (list "git" "-C" upstream "add" "two.txt"))
              (rt:run-command (list "git" "-C" upstream
                                    "-c" "user.name=Test"
                                    "-c" "user.email=test@example.org"
                                    "-c" "commit.gpgsign=false"
                                    "commit" "-q" "-m" "two"))
              (set! calls '())
              (assert-equal #:expect 1
                #:got (carry-app-checkouts!
                       (list (cons "demo" upstream))
                       dest2 #:cache-directory cache #:work base
                       #:command-runner runner)
                #:name "The second build updates the cached checkout")
              (assert-equal #:expect 0
                #:got (length (filter (lambda (argv)
                                        (and (member "clone" argv) #t))
                                      calls))
                #:name "and does not clone the repository again")
              (assert-true
                (if (find (lambda (argv) (and (member "fetch" argv) #t)) calls)
                    #t #f)
                #:name "It fetches the commit the remote answers with")
              (let-values (((code listing)
                            (rt:run-capture
                             (list "tar" "-tzf"
                                   (string-append dest2 "/demo.tar.gz")))))
                (assert-true (and (zero? code) (contains? listing "two.txt"))
                  #:name "The second medium carries the new commit's files"))))
          (lambda () (remove-directory-tree base)))))
    (test "The Offline Repository Cache Reuses Packages Across Builds"
      (let* ((base (make-temporary-directory "heks-vps-iso-xbps-cache"))
             (cache (string-append base "/cache"))
             (dest1 (string-append base "/include1"))
             (dest2 (string-append base "/include2"))
             (work (string-append base "/work"))
             (keys (string-append base "/keys"))
             (calls '())
             (runner (lambda (argv)
                       (set! calls (cons argv calls))
                       (cond
                        ((string=? (basename (car argv)) "xbps-install")
                         (let ((repo (cadr (member "-c" argv))))
                           (core:mkdir-p repo)
                           (core:write-file-atomic
                            (string-append repo "/demo-1_1.x86_64.xbps")
                            "pkg\n"))
                         0)
                        ((string=? (basename (car argv)) "xbps-rindex")
                         (when (member "-a" argv)
                           (core:write-file-atomic
                            (string-append (dirname (list-ref argv 2))
                                           "/x86_64-repodata")
                            "index\n"))
                         0)
                        (else 0)))))
        (dynamic-wind
          (lambda () #t)
          (lambda ()
            (core:mkdir-p keys)
            (core:write-file-atomic (string-append keys "/void.pub") "key\n")
            (parameterize ((current-output-port (open-output-string))
                           (current-error-port (open-output-string))
                           (set:proprietary-packages '()))
              (assert-equal #:expect 1
                #:got (carry-xbps-repository!
                       #:destination dest1 #:work work
                       #:cache-directory cache
                       #:repository "https://repo.example/current"
                       #:kernel-package "linux"
                       #:keys-directory keys
                       #:xbps-install "xbps-install"
                       #:xbps-rindex "xbps-rindex"
                       #:command-runner runner)
                #:name "The closure is resolved into the cache")
              (assert-true
                (file-exists? (string-append cache "/demo-1_1.x86_64.xbps"))
                #:name "The package stays in the build cache")
              (assert-true (file-exists? (string-append dest1 "/demo-1_1.x86_64.xbps"))
                #:name "The medium's include tree is filled from the cache")
              (assert-true (file-exists? (string-append dest1 "/x86_64-repodata"))
                #:name "and carries the repository index")
              (let ((install (find (lambda (argv)
                                     (string=? (basename (car argv))
                                               "xbps-install"))
                                   calls)))
                (assert-equal #:expect cache
                  #:got (cadr (member "-c" install))
                  #:name "xbps-install is pointed at the persistent cache"))
              (assert-true
                (if (find (lambda (argv)
                            (and (string=? (basename (car argv)) "xbps-rindex")
                                 (member "-r" argv)))
                          calls)
                    #t #f)
                #:name "Versions the repository moved past are pruned")
              (set! calls '())
              (assert-equal #:expect 1
                #:got (carry-xbps-repository!
                       #:destination dest2 #:work work
                       #:cache-directory cache
                       #:repository "https://repo.example/current"
                       #:kernel-package "linux"
                       #:keys-directory keys
                       #:xbps-install "xbps-install"
                       #:xbps-rindex "xbps-rindex"
                       #:command-runner runner)
                #:name "A second build resolves the closure against the same cache")
              (assert-true
                (file-exists? (string-append dest2 "/demo-1_1.x86_64.xbps"))
                #:name "and its own include tree is filled from it")))
          (lambda () (remove-directory-tree base)))))))

(define (spec)
  (veritas-run #:concurrent? #f #:shuffle? #f
    (ownership-suite)
    (upgrade-suite)
    (checkout-suite)
    (iso-suite)
    (certbot-suite)
    (tools-suite)
    (mount-suite)
    (resolver-suite)
    (offline-suite)))

;;; root-paths-spec.scm ends here
