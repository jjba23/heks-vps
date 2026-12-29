;; heks-vps - a minimal Void Linux web server configuration in Guile Scheme
;;
;; SPDX-License-Identifier: MIT
;; Copyright © Josep Bigorra <jjbigorra@gmail.com>

;;; Commentary:
;;
;; The host firewall and kernel hardening.  SSH 2323, HTTP 80,
;; HTTPS 443 (tcp and QUIC/udp), MPD 6600 and Icecast 6690 are the only
;; opened ports.  Application upstreams stay loopback-only through nginx.

;;; Code:

(define-module (heks-vps firewall)
  #:use-module (ice-9 format)
  #:use-module (srfi srfi-1)
  #:use-module (heks-vps plan)
  #:use-module (heks-vps prelude)
  #:use-module (heks-vps config)
  #:use-module ((heks-vps settings) #:prefix set:)
  #:export (iptables-rules-v4
            iptables-rules-v6
            firewall-entries
            sysctl-settings
            sysctl-conf-text
            sysctl-entries))

(define (iptables-rules-v4)
  (let ((ssh-port (set:ssh-port)))
    (format #f "*filter
:INPUT ACCEPT
:FORWARD ACCEPT
:OUTPUT ACCEPT
-A INPUT -i lo -j ACCEPT
-A INPUT -m conntrack --ctstate INVALID -j DROP
-A INPUT -p tcp --dport ~a -m conntrack --ctstate NEW -m hashlimit --hashlimit-above 20/minute --hashlimit-burst 30 --hashlimit-mode srcip --hashlimit-name ssh-new -j DROP
-A INPUT -p tcp --dport ~a -m connlimit --connlimit-above 8 -j REJECT --reject-with tcp-reset
-A INPUT -p tcp --dport 80 -m connlimit --connlimit-above 40 -j REJECT --reject-with tcp-reset
-A INPUT -p tcp --dport 443 -m connlimit --connlimit-above 60 -j REJECT --reject-with tcp-reset
-A INPUT -p udp --dport 443 -m connlimit --connlimit-above 60 -j REJECT --reject-with icmp-port-unreachable
-A INPUT -p tcp --dport 6690 -m connlimit --connlimit-above 20 -j REJECT --reject-with tcp-reset
-A INPUT -p tcp --dport 6600 -m connlimit --connlimit-above 8 -j REJECT --reject-with tcp-reset
-A INPUT -p icmp --icmp-type echo-request -m limit --limit 10/second --limit-burst 20 -j ACCEPT
-A INPUT -p icmp --icmp-type echo-request -j DROP
-A INPUT -p tcp --dport ~a -j ACCEPT
-A INPUT -p tcp --dport 80 -j ACCEPT
-A INPUT -p tcp --dport 443 -j ACCEPT
-A INPUT -p udp --dport 443 -j ACCEPT
-A INPUT -p tcp --dport 6600 -j ACCEPT
-A INPUT -p udp --dport 6600 -j ACCEPT
-A INPUT -p tcp --dport 6690 -j ACCEPT
-A INPUT -p udp --dport 6690 -j ACCEPT
-A INPUT -p icmp -j ACCEPT
-A OUTPUT -p icmp -j ACCEPT
-A INPUT -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT
-A INPUT -j REJECT --reject-with icmp-port-unreachable
COMMIT
" ssh-port ssh-port ssh-port)))

(define (iptables-rules-v6)
  (let ((ssh-port (set:ssh-port)))
    (format #f "*filter
:INPUT ACCEPT
:FORWARD ACCEPT
:OUTPUT ACCEPT
-A INPUT -i lo -j ACCEPT
-A INPUT -m conntrack --ctstate INVALID -j DROP
-A INPUT -p tcp --dport ~a -m conntrack --ctstate NEW -m hashlimit --hashlimit-above 20/minute --hashlimit-burst 30 --hashlimit-mode srcip --hashlimit-name ssh-new6 -j DROP
-A INPUT -p tcp --dport ~a -m connlimit --connlimit-above 8 -j REJECT --reject-with tcp-reset
-A INPUT -p tcp --dport 80 -m connlimit --connlimit-above 40 -j REJECT --reject-with tcp-reset
-A INPUT -p tcp --dport 443 -m connlimit --connlimit-above 60 -j REJECT --reject-with tcp-reset
-A INPUT -p udp --dport 443 -m connlimit --connlimit-above 60 -j REJECT --reject-with icmp6-port-unreachable
-A INPUT -p tcp --dport 6690 -m connlimit --connlimit-above 20 -j REJECT --reject-with tcp-reset
-A INPUT -p tcp --dport 6600 -m connlimit --connlimit-above 8 -j REJECT --reject-with tcp-reset
-A INPUT -p icmpv6 --icmpv6-type echo-request -m limit --limit 10/second --limit-burst 20 -j ACCEPT
-A INPUT -p icmpv6 --icmpv6-type echo-request -j DROP
-A INPUT -p tcp --dport ~a -j ACCEPT
-A INPUT -p tcp --dport 80 -j ACCEPT
-A INPUT -p tcp --dport 443 -j ACCEPT
-A INPUT -p udp --dport 443 -j ACCEPT
-A INPUT -p tcp --dport 6600 -j ACCEPT
-A INPUT -p udp --dport 6600 -j ACCEPT
-A INPUT -p tcp --dport 6690 -j ACCEPT
-A INPUT -p udp --dport 6690 -j ACCEPT
-A INPUT -p icmpv6 -j ACCEPT
-A OUTPUT -p icmpv6 -j ACCEPT
-A INPUT -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT
-A INPUT -j REJECT --reject-with icmp6-port-unreachable
COMMIT
" ssh-port ssh-port ssh-port)))

(define firewall-entries
  (list
   (directory-entry "/etc/iptables" #:mode #o755)
   (file-entry "/etc/iptables/iptables.rules" (iptables-rules-v4) #:mode #o600)
   (file-entry "/etc/iptables/ip6tables.rules" (iptables-rules-v6) #:mode #o600)))

;; The sysctl list is the kernel hardening baseline.
(define sysctl-settings
  '(("net.ipv4.tcp_syncookies" . "1")
    ("net.ipv4.tcp_max_syn_backlog" . "2048")
    ("net.core.somaxconn" . "1024")
    ("net.core.netdev_max_backlog" . "2048")
    ("net.ipv4.tcp_syn_retries" . "3")
    ("net.ipv4.tcp_synack_retries" . "3")
    ("net.ipv4.tcp_fin_timeout" . "15")
    ("net.ipv4.tcp_keepalive_time" . "300")
    ("net.ipv4.tcp_keepalive_intvl" . "30")
    ("net.ipv4.tcp_keepalive_probes" . "5")
    ("net.ipv4.conf.all.rp_filter" . "1")
    ("net.ipv4.conf.default.rp_filter" . "1")
    ("net.ipv4.conf.all.accept_source_route" . "0")
    ("net.ipv4.conf.default.accept_source_route" . "0")
    ("net.ipv6.conf.all.accept_source_route" . "0")
    ("net.ipv6.conf.default.accept_source_route" . "0")
    ("net.ipv4.conf.all.accept_redirects" . "0")
    ("net.ipv4.conf.default.accept_redirects" . "0")
    ("net.ipv6.conf.all.accept_redirects" . "0")
    ("net.ipv6.conf.default.accept_redirects" . "0")
    ("net.ipv4.conf.all.secure_redirects" . "0")
    ("net.ipv4.conf.all.send_redirects" . "0")
    ("net.ipv4.conf.default.send_redirects" . "0")
    ("net.ipv4.icmp_echo_ignore_broadcasts" . "1")
    ("net.ipv4.icmp_ignore_bogus_error_responses" . "1")
    ("net.ipv4.icmp_ratelimit" . "100")
    ("net.ipv4.icmp_ratemask" . "88089")
    ("kernel.kptr_restrict" . "2")
    ("kernel.dmesg_restrict" . "1")
    ("kernel.unprivileged_bpf_disabled" . "1")
    ("kernel.yama.ptrace_scope" . "1")
    ("kernel.perf_event_paranoid" . "3")
    ("kernel.kexec_load_disabled" . "1")
    ("kernel.sysrq" . "0")
    ("dev.tty.ldisc_autoload" . "0")
    ("fs.suid_dumpable" . "0")
    ("fs.protected_fifos" . "2")
    ("fs.protected_regular" . "2")
    ("net.ipv4.tcp_rfc1337" . "1")
    ("net.ipv4.conf.all.log_martians" . "1")))

(define (sysctl-conf-text)
  "Return /etc/sysctl.d/99-heks-vps.conf: `sysctl-settings' as `key = value',
under the comment that says who syncs them."
  (ini-text
   (comment "Generated by heks-vps; synced by /etc/sv/heks-vps-network/run.")
   (map (lambda (entry) (setting (car entry) (cdr entry)))
        sysctl-settings)))

(define sysctl-entries
  (list
   (directory-entry "/etc/sysctl.d" #:mode #o755)
   (file-entry "/etc/sysctl.d/99-heks-vps.conf"
               (sysctl-conf-text)
               #:mode #o644)))

;;; firewall.scm ends here
