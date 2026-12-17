;; heks-vps - configuration
;;
;; SPDX-License-Identifier: MIT
;; Copyright © Josep Bigorra <jjbigorra@gmail.com>

;;; Commentary:
;;
;; This is the file to edit.  It is loaded before every command, so a
;; change here is picked up by `render', `stage' and `apply' alike.
;; Each setting is an SRFI-39 parameter from (heks-vps settings): the
;; form below sets it.

;;; Code:

(use-modules (heks-vps settings))

;; Host identity and accounts.
(hostname "heks-vps")
(admin-user "joe")
(runner-user "byggsteg-runner")
(backup-user "backer-upper")
(admin-email "jjbigorra@gmail.com")
(primary-domain "jointhefreeworld.org")
(secondary-domain "carvoeirowaterfun.com")
(timezone "Europe/Amsterdam")
(locale "en_US.utf8")
(locales
 '("en_US.UTF-8" "es_ES.UTF-8" "pt_BR.UTF-8" "pt_PT.UTF-8"
   "fr_FR.UTF-8" "ru_RU.UTF-8" "zh_CN.UTF-8" "ar_DZ.UTF-8"
   "en_GB.UTF-8" "es_AR.UTF-8" "ja_JP.UTF-8" "nl_NL.UTF-8"
   "de_DE.UTF-8" "it_IT.UTF-8" "el_GR.UTF-8" "zh_TW.UTF-8"
   "ar_SA.UTF-8" "cs_CZ.UTF-8" "da_DK.UTF-8" "fi_FI.UTF-8"
   "nb_NO.UTF-8" "pl_PL.UTF-8" "sv_SE.UTF-8" "tr_TR.UTF-8"
   "uk_UA.UTF-8" "hi_IN.UTF-8"))

;; Public SSH keys installed for root and the admin account.  The ISO
;; generator can also add keys per build with `iso build --ssh-key FILE'.
(ssh-authorized-keys '())

;; The same keys by file: `iso render' and `iso build' read these files and
;; install what they hold, so the medium is built with no arguments at all -
;; `sudo maak iso-build' or `heks-vps iso build' uses the disk, the after-action
;; and the keys this file names.  A path rather than a key: the private key
;; stays in ~/.ssh and config.scm only says where its public half is.  A file
;; that is not there is skipped with a line saying so, which keeps `iso render'
;; working on a machine (CI, a fresh checkout) that does not have the key.
(iso-ssh-key-files '("/home/joe/.ssh/wolk_id.pub"))

;; The target's kernel and the nonfree packages installed with it.  Void's
;; kernel packages carry their versions, so `linux' is the stable-series
;; metapackage (6.18) and `linux-mainline' the one that follows the newest
;; mainline kernel (7.3) - the latest kernel, without a version written here.
;; The nonfree list enables Void's nonfree repository on the target
;; (`void-repo-nonfree' is installed with it) and names the proprietary
;; drivers: `nvidia' is the NVIDIA driver (its DKMS module, firmware and
;; libraries come with it); add `broadcom-wl-dkms' or `linux-firmware-nvidia'
;; if a machine needs those.
(kernel-package "linux-mainline")
(proprietary-packages '("nvidia"))

;; The medium carries everything the install needs - a local XBPS repository
;; with the target's full package closure (including the kernel, `nix', and
;; the nonfree packages above), the collection tool release archives, and
;; tarballs of the application checkouts - so a machine with no network is
;; provisioned to the end.  The Guix binary archive is carried either way when
;; `enable-guix?' is on; container images are fetched by the hourly
;; pull-app-images job once the machine has a network.  Expect a medium of
;; several gigabytes and an ISO build that downloads all of it first.
(iso-offline? #t)

;; Paths.  The checkout root is also where auto-upgrade runs `git pull'
;; before applying the new configuration.
(secrets-directory "/etc/secrets")
(config-directory "/etc/heks-vps")
(state-directory "/var/lib/heks-vps")
(log-directory "/var/log/heks-vps")
(metrics-directory "/var/lib/prometheus/node-exporter")
(backup-root "/heks-vps-backups")
(gfs-marker-directory "/var/lib/heks-vps/gfs")
(radio-state-directory "/var/lib/heks-vps/radio")
(web-root "/srv/http")
(clone-root "/etc/byggsteg/job-clone")
(checkout-directory "/etc/byggsteg/job-clone/heks-vps/trunk")

;; The Storage Box where the music library lives and backups are uploaded.
(storage-mount "/mnt/wolkenschlosslagerung")
(storage-ssh-alias "wolkenschlosslagerung")
(storage-remote-root "heks-vps-backups")

;; SSH listens here; the firewall opens only this port plus 80, 443,
;; 6600 (MPD) and 6690 (Icecast).
(ssh-port 2323)

;; Let's Encrypt certificates.  Set certbot-staging? to #t to use the
;; staging CA while testing.  Set certbot-auto-initial? to #f to skip the
;; automatic initial request during apply and run `heks-vps certbot request`.
(certbot-certificate-directory "/etc/letsencrypt/live")
(certbot-staging? #f)
(certbot-auto-initial? #t)

;; Set to #t to render a minimal nginx configuration (only the core site,
;; radio and monitoring endpoints), or #f for the full set of application vhosts.
(minimal-nginx? #f)

;; Monitoring stack: Prometheus, Loki, Grafana, Alloy and Tempo run in their
;; upstream images as rootless Podman containers under the admin account (the
;; hourly pull-app-images job fetches them), with their configuration rendered
;; in Guile; node_exporter is the host's own Void package.  `#f` omits the
;; stack from the plan.
(enable-monitoring? #t)

;; Disk space.  The PostgreSQL cluster lives on the Storage Box, where the
;; room is, over CIFS.
;;
;; The box's Samba share is named `backup' and it is not browsable: `smbclient
;; -L //u600604.your-storagebox.de' answers IPC$ only and a tree connect on
;; `u600604' answers NT_STATUS_BAD_NETWORK_NAME, which read as "there is no
;; share" for as long as nobody tried the right name.  `//u600604.your-
;; storagebox.de/backup' is the account's home and holds the same tree the
;; SFTP chroot shows.  It is mounted on the cluster's own subdirectory
;; (/etc/fstab, operator-owned like every network mount), owned by the postgres
;; account, mode 0700:
;;
;;   //u600604.your-storagebox.de/backup/heks-vps/postgresql
;;     /mnt/wolkenschlosslagerung/heks-vps/postgresql cifs
;;     _netdev,credentials=/etc/cifs-credentials,uid=postgres,gid=postgres,
;;     file_mode=0600,dir_mode=0700,iocharset=utf8,vers=3.0 0 0
;;
;; A mount of the database's own subdirectory rather than of the whole box,
;; because the radio's music library is mounted beside it over sshfs and wants
;; looser permissions than PostgreSQL accepts (it refuses a data directory
;; that is group- or world-accessible).  `heks-vps-storage' runs `mount -a'
;; and the postgresql run script waits for the mount before it touches the
;; directory - it does not initialise a cluster on the local disk while the
;; box is away.
;;
;; The backups and GFS go over the SSH alias; that needs nothing from the
;; kernel.
(postgresql-data-directory "/mnt/wolkenschlosslagerung/heks-vps/postgresql")
;; PostgreSQL's size, in memory and in write-ahead log.  The cluster is on the
;; box, so the log is sized for the database (fewer forced checkpoints) rather
;; than for a small local disk; the memory figures are for a machine carrying
;; this stack - lower them on a VPS with less RAM.
(postgresql-shared-buffers "1GB")
(postgresql-effective-cache-size "3GB")
(postgresql-maintenance-work-mem "256MB")
(postgresql-work-mem "16MB")
(postgresql-max-wal-size "1GB")
(postgresql-min-wal-size "256MB")
(prometheus-retention "7d")
(prometheus-retention-size "2GB")
(enable-dev-toolchain? #t)

;; Application daemons that run in a Podman container.  Byggsteg is the first:
;; its dependencies are a whole development environment, and each project's
;; image is self-contained -- the release and its closure in one image, built
;; from its `Containerfile' and published to GitHub Packages by its container
;; workflow on a release tag (`ghcr.io/jjba23/<project>:latest').
;; `/etc/heks-vps/jobs/pull-app-images.scm' pulls those images into the admin
;; account's Podman storage, and the deployment's own files live in
;; `/etc/<project>' (env.scm, the SQLite database, torikomi's sunk/), mounted
;; where the image reads them.  Removing a daemon from this list puts it back on
;; `maak production-server' in its checkout.
;; ggg-daemon is in the list now: ggg publishes `ghcr.io/jjba23/ggg' from its
;; 2.5.0 release, so its server runs from an image like the other five and the
;; host needs no Guix for it - the Guix requirement was the build's, not the
;; server's.
;; symbanta is two daemons from two images: `symbanta-api-daemon' is the Spring
;; Boot API (`ghcr.io/jjba23/symbanta', a JRE and the jar) and
;; `symbanta-dashboard-daemon' the browser bundle (`ghcr.io/jjba23/symbanta-dashboard',
;; nginx serving `dist' on 127.0.0.1:50056).  Before the images the API ran
;; `maak production-server' in its checkout - which meant `nix develop' and a
;; Maven toolchain on the host to serve a jar - and the dashboard was a
;; directory of static files nginx read from /srv.
(containerized-apps '("byggsteg-daemon" "wikimusic-daemon" "lucidplan-daemon"
                       "torikomi-daemon" "pingwing-daemon" "ggg-daemon"
                       "symbanta-api-daemon" "symbanta-dashboard-daemon"))

;; Daemons this host does not run at all.  Empty: every daemon has an image it
;; can run from.  The setting stays here because a host that cannot run one of
;; them names it here and its service leaves (see `disabled-app-daemons' in
;; docs/configuration.org).
(disabled-app-daemons '())

;; Rootless Podman's /etc/subuid and /etc/subgid: one block of
;; `podman-subuid-count' ids per container account (the admin login and the
;; build runner), starting at `podman-subuid-base', so the ranges are laid out
;; by the plan and never overlap.  These are the defaults: a host that moves
;; them after containers exist runs `podman system migrate' in each account.
(podman-subuid-base 100000)
(podman-subuid-count 65536)

;; Package stores.  Nix comes from Void's repository - with its runit
;; service, its nixbld accounts and the store directories the package's
;; install script makes - and this tree renders /etc/nix/nix.conf.  Guix is
;; not in Void's repository, so the installer job fetches Guix's binary
;; installation (pinned by version and digest); the ISO build carries that
;; archive on the medium and the provisioner copies it into the new system,
;; so a machine installed from the medium gets both stores without the
;; network.
;;
;; Guix is on here because byggsteg's jobs build with it: guile-dokgen's
;; `maak deploy' runs `guix time-machine --channels=channels.scm -- shell -m
;; manifest.scm -- makeinfo ...', and without the store on the host that job
;; failed with `sh: guix: not found'.  The store reaches the byggsteg
;; container through `app-container-host-mounts'.
(enable-nix? #t)
(enable-guix? #t)

;; Every domain that gets a vhost and a Let's Encrypt certificate.  A
;; `:www' suffix adds the `www.' alias to the certificate and redirects
;; it to the bare domain.
;; ~ggg.jointhefreeworld.org~ is back: ggg runs from its published image now,
;; on the loopback port its nginx upstream already names (127.0.0.1:50055).
;; A host that disables a daemon with `disabled-app-daemons' takes its vhost
;; out of this list at the same time - a vhost for a daemon nobody runs answers
;; 502 to every visitor.
;; ~sift.jointhefreeworld.org~ stays: it is the one name this tree keeps a
;; certificate for before its vhost exists (`nginx-server-blocks' renders no
;; block for it yet), so the ACME challenge needs it in this list.
(nginx-sites
 '("jointhefreeworld.org"
   "carvoeirowaterfun.com"
   "jointhefreeworld.org:www"
   "byggsteg.jointhefreeworld.org"
   "lucidplan.jointhefreeworld.org"
   "hygguile.jointhefreeworld.org"
   "torikomi.jointhefreeworld.org"
   "prometheus.jointhefreeworld.org"
   "prometheus-exporter.jointhefreeworld.org"
   "grafana.jointhefreeworld.org"
   "wikimusic.jointhefreeworld.org"
   "pingwing.jointhefreeworld.org"
   "ggg.jointhefreeworld.org"
   "sift.jointhefreeworld.org"
   "wip-site.jointhefreeworld.org"
   "visus-aeternus.jointhefreeworld.org"
   "symbanta.jointhefreeworld.org"
   "api.symbanta.jointhefreeworld.org"))

;; Projects backed up locally and retained on the Storage Box with GFS.
(backup-projects
 '("wikimusic" "static-sites" "lucidplan" "torikomi"
   "byggsteg" "pingwing" "postgres"))

;; How much the Storage Box deletes.  The hourly upload is add-only (it used
;; to run `rsync --delete', which let an emptied /heks-vps-backups take every
;; archive on the box with it), so GFS is the only thing that removes an
;; archive there: `archive/<project>/' by its windows, and the mirror
;; (`<project>/') only once a copy is in the archive tree.
;;
;; The windows are roomy on purpose - this box has most of its terabyte
;; free, and they are not the tree's defaults (7 / 28 / 365):
;;
;;   son          every archive for a month                  (30 days)
;;   father       one archive per ISO week for half a year   (180 days)
;;   grandfather  one archive per ISO month for three years  (1095 days)
;;   mirror       everything, for a month after it is promoted (30 days)
;;
;; A twelve-hourly cycle of every project is roughly 430 MB, so the month of
;; sons is about 26 GB and the generational tree a few more.  What it costs
;; to be wrong here is disk; what it costs to be stingy is the one archive
;; you wanted.
(gfs-prune? #t)
(gfs-mirror-keep-days 30)
(gfs-son-days 30)
(gfs-father-days 180)
(gfs-grandfather-days 1095)

;;; config.scm ends here
