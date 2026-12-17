;;
;; SPDX-License-Identifier: MIT
;; Copyright © Josep Bigorra <jjbigorra@gmail.com>

;;; Commentary:
;;
;; The server's bash configuration: a minimal, server-shaped relative of the
;; author's heks-bash, rendered into /etc/bash/bashrc.d/heks-vps.sh - the
;; directory Void's /etc/bash/bashrc sources for every interactive shell, so it
;; reaches root and the admin account alike without touching either account's
;; dotfiles.
;;
;; What it keeps from heks-bash: the two-line prompt (a box-drawing frame, the
;; user and host, the sigil and the machine kind, the trimmed path, the git
;; branch with its dirty state), the 256-colour palette with a plain fallback,
;; a timestamped de-duplicated history, and a Lispy greeting drawn from a pool.
;; What it drops: everything that only makes sense at a workstation - the editor
;; integration, the per-project shortcuts, the notification and JSON helpers,
;; the pager keymap, the REPL verbs.
;;
;; What a server wants instead: its uptime, its load, its root filesystem and how
;; many runit services are not running, printed once at login, and a handful of
;; verbs that read what this server is made of (the listening sockets, the
;; services that are down, a job log, the checkout).
;;
;; The prompt never expands anything: `promptvars' is off, so a directory named
;; `$(cmd)' reaches the prompt as text and no escaping is needed - a server has
;; no terminal hook that wants a command substitution in PS1.

;;; Code:

(define-module (heks-vps shell)
  #:use-module (ice-9 format)
  #:use-module (srfi srfi-13)
  #:use-module ((heks-vps settings) #:prefix set:)
  #:use-module (heks-vps prelude)
  #:use-module (heks-vps plan)
  #:export (shell-rc-path
            shell-rc-text
            shell-entries))

(define shell-rc-path "/etc/bash/bashrc.d/heks-vps.sh")

(define shell-rc-text
  "# heks-vps: the server's bash configuration.
#
# Rendered by (heks-vps shell) into /etc/bash/bashrc.d/heks-vps.sh, which Void's
# /etc/bash/bashrc sources for every interactive shell.  root and the admin
# account get the same prompt; the accent and the machine kind say which one you
# are in.
#
# The prompt never expands anything (promptvars is off), so a directory with a
# dollar sign in its name is text, not a command.

[[ $- != *i* ]] && return

_hv_flavour='heks-vps'
_hv_sigil='λ'
_hv_rc='/etc/bash/bashrc.d/heks-vps.sh'
_hv_depth=3
if [[ $EUID == 0 ]]; then
    _hv_accent=196
    _hv_kind='void/root'
else
    _hv_accent=99
    _hv_kind='void/vps'
fi

# ---- history ----------------------------------------------------------------
HISTFILE=${HISTFILE:-$HOME/.bash_history}
HISTSIZE=50000
HISTFILESIZE=20000
HISTTIMEFORMAT='%F %T  | '
HISTCONTROL=ignoreboth:erasedups
HISTIGNORE='&:[ ]*:exit:ls:ll:bg:fg:history:clear:cd:cd ..:pwd'
shopt -s histappend cmdhist checkwinsize 2>/dev/null

# ---- readline ---------------------------------------------------------------
if shopt -q progcomp && command -v bind >/dev/null 2>&1; then
    bind 'set completion-ignore-case on' 2>/dev/null
    bind 'set show-all-if-ambiguous on' 2>/dev/null
    bind 'set mark-symlinked-directories on' 2>/dev/null
fi
shopt -u promptvars 2>/dev/null

# ---- pager and editor -------------------------------------------------------
export PAGER=less
export MANPAGER=less
export LESS='-F -I -M -R'
export EDITOR=mg

# ---- palette ----------------------------------------------------------------
# 256-colour sequences, with a plain fallback for NO_COLOR, TERM=dumb and
# CC_PLAIN=1.  The *_SEQ copies carry readline's zero-width markers (\\001 ...
# \\002) so the prompt is measured without counting the escapes.
_hv_palette () {
    local v name
    if [[ ${CC_PLAIN:-0} != 0 || -n ${NO_COLOR:-} || ${TERM:-dumb} == dumb ]]; then
        for v in ACCENT TEXT DIM PATH BRANCH DIRTY AB BAD GOOD BOLD RESET; do
            printf -v \"_hv_${v}_SEQ\" '%s' ''
            printf -v \"_hv_${v}_OUT\" '%s' ''
        done
        return 0
    fi
    printf -v _hv_RESET_OUT '\\033[0m'
    printf -v _hv_BOLD_OUT '\\033[1m'
    printf -v _hv_ACCENT_OUT '\\033[38;5;%sm' \"$_hv_accent\"
    printf -v _hv_TEXT_OUT '\\033[38;5;252m'
    printf -v _hv_DIM_OUT '\\033[38;5;244m'
    printf -v _hv_PATH_OUT '\\033[38;5;111m'
    printf -v _hv_BRANCH_OUT '\\033[38;5;81m'
    printf -v _hv_DIRTY_OUT '\\033[38;5;221m'
    printf -v _hv_AB_OUT '\\033[38;5;176m'
    printf -v _hv_BAD_OUT '\\033[38;5;203m'
    printf -v _hv_GOOD_OUT '\\033[38;5;114m'
    for v in ACCENT TEXT DIM PATH BRANCH DIRTY AB BAD GOOD BOLD RESET; do
        name=_hv_${v}_OUT
        printf -v \"_hv_${v}_SEQ\" '\\001%s\\002' \"${!name}\"
    done
}

# ---- prompt -----------------------------------------------------------------
# $HOME becomes a tilde, then only the last _hv_depth components are kept.
_hv_trim () {
    local p=$PWD
    if [[ $p == \"$HOME\" ]]; then
        p='~'
    elif [[ $p == \"$HOME\"/* ]]; then
        p=\"~/${p#\"$HOME\"/}\"
    fi
    local -a parts=()
    local IFS=/
    read -r -a parts <<< \"$p\"
    local n=${#parts[@]} out='' i
    if ((n <= _hv_depth)); then
        printf '%s' \"$p\"
        return 0
    fi
    for ((i = n - _hv_depth; i < n; i++)); do
        out+=/${parts[i]}
    done
    printf '...%s' \"$out\"
}

# One fork per prompt: porcelain v2 carries the branch, the divergence and the
# dirty state.  Untracked files are ignored - they are noise in a prompt.
_hv_git () {
    _HV_GIT=''
    command -v git >/dev/null 2>&1 || return 0
    local d=$PWD
    while :; do
        [[ -e $d/.git ]] && break
        [[ $d == / ]] && return 0
        d=${d%/*}
        [[ -z $d ]] && d=/
    done
    local out branch='' ab ahead=0 behind=0 changed=0 line
    out=$(GIT_OPTIONAL_LOCKS=0 git -C \"$d\" status --porcelain=v2 --branch \\
        --ignore-submodules=dirty --untracked-files=no 2>/dev/null) || return 0
    while IFS= read -r line; do
        case $line in
            '# branch.head '*)
                branch=${line#'# branch.head '}
                ;;
            '# branch.ab '*)
                ab=${line#'# branch.ab '}
                ahead=${ab%% *}
                ahead=${ahead#+}
                behind=${ab##* }
                behind=${behind#-}
                ;;
            [12]' '*)
                changed=$((changed + 1))
                ;;
        esac
    done <<< \"$out\"
    [[ -z $branch || $branch == '(detached)' ]] && return 0
    _HV_GIT=\" ${_hv_BRANCH_SEQ}${branch}${_hv_RESET_SEQ}\"
    if ((changed)); then
        _HV_GIT+=\" ${_hv_DIRTY_SEQ}✚${changed}${_hv_RESET_SEQ}\"
    else
        _HV_GIT+=\" ${_hv_GOOD_SEQ}✓${_hv_RESET_SEQ}\"
    fi
    ((ahead)) && _HV_GIT+=\" ${_hv_AB_SEQ}↑${ahead}${_hv_RESET_SEQ}\"
    ((behind)) && _HV_GIT+=\" ${_hv_AB_SEQ}↓${behind}${_hv_RESET_SEQ}\"
    return 0
}

#   ╭─ user@host λ void/vps ~/some/where [nix]
#   ╰─ trunk ✚2 ↑1  λ
_hv_prompt () {
    local cwd badge=''
    cwd=$(_hv_trim)
    [[ -n ${GUIX_ENVIRONMENT:-} ]] && badge=\" ${_hv_DIM_SEQ}[guix]${_hv_RESET_SEQ}\"
    [[ -n ${IN_NIX_SHELL:-} ]] && badge=\" ${_hv_DIM_SEQ}[nix]${_hv_RESET_SEQ}\"
    _hv_git
    PS1=\"${_hv_DIM_SEQ}╭─ ${_hv_RESET_SEQ}${_hv_BOLD_SEQ}\\u${_hv_RESET_SEQ}\"
    PS1+=\"${_hv_DIM_SEQ}@${_hv_RESET_SEQ}\\h \"
    PS1+=\"${_hv_ACCENT_SEQ}${_hv_sigil} ${_hv_kind}${_hv_RESET_SEQ} \"
    PS1+=\"${_hv_PATH_SEQ}${cwd}${_hv_RESET_SEQ}${badge}\"$'\\n'
    PS1+=\"${_hv_DIM_SEQ}╰─${_hv_RESET_SEQ}${_HV_GIT} \"
    PS1+=\"${_hv_ACCENT_SEQ}${_hv_sigil}${_hv_RESET_SEQ} \"
    history -a 2>/dev/null
    return 0
}

# ---- greeting and the server line -------------------------------------------
_hv_sayings=(
    '(display \"hello from the metal\") (newline)'
    '(define (server) (values)) (server)'
    ';; a server is a function from requests to answers'
    '(if (null? (svs)) (quote all-good) (quote look))'
    ';; tail calls are the only loop you get for free'
    '(map + (list 1 2 3))'
    ';; (exit) is a suggestion, not a plan'
    '(cons 200 (list \"ok\"))'
    '(let loop () (loop))'
    ';; the config is in git; the state is in /etc'
    '(string-append \"λ\" \" \")'
    ';; measure, then change one thing'
)

_hv_say () {
    local q=${_hv_sayings[RANDOM % ${#_hv_sayings[@]}]}
    printf '%s%s%s %s%s%s  %s%s%s\\n' \\
        \"$_hv_ACCENT_OUT\" \"$_hv_sigil\" \"$_hv_RESET_OUT\" \\
        \"$_hv_BOLD_OUT\" \"$_hv_flavour\" \"$_hv_RESET_OUT\" \\
        \"$_hv_DIM_OUT\" \"$q\" \"$_hv_RESET_OUT\"
}

# What this machine is, once per login: uptime, load, the root filesystem and -
# for root only - how many runit services are not running.  runsv's
# supervise/ok is root's, so a non-root shell cannot count them: it gets the
# first three, not a number that is really `access denied`.
_hv_motd () {
    local up load disk down svc
    up=$(uptime -p 2>/dev/null | sed 's/^up //')
    load=$(cut -d' ' -f1-3 /proc/loadavg 2>/dev/null)
    disk=$(df -P / 2>/dev/null | awk 'NR==2 {print $5}')
    printf '  %suptime%s %s  %sload%s %s  %sdisk%s %s' \\
        \"$_hv_DIM_OUT\" \"$_hv_RESET_OUT\" \"$up\" \\
        \"$_hv_DIM_OUT\" \"$_hv_RESET_OUT\" \"$load\" \\
        \"$_hv_DIM_OUT\" \"$_hv_RESET_OUT\" \"$disk\"
    if [[ $EUID == 0 ]]; then
        down=$(sv status /var/service/* 2>/dev/null | grep -vc '^run:')
        if [[ ${down:-0} == 0 ]]; then
            svc='all up'
        else
            svc=\"$down down\"
        fi
        printf '  %sservices%s %s' \"$_hv_DIM_OUT\" \"$_hv_RESET_OUT\" \"$svc\"
    fi
    printf '\\n\\n'
}

# ---- verbs ------------------------------------------------------------------
about () {
    printf '%s%s%s %s%s%s\\n' \\
        \"$_hv_ACCENT_OUT\" \"$_hv_sigil\" \"$_hv_RESET_OUT\" \\
        \"$_hv_BOLD_OUT\" \"$_hv_flavour\" \"$_hv_RESET_OUT\"
    printf '  %skind%s    %s (%s)\\n' \"$_hv_DIM_OUT\" \"$_hv_RESET_OUT\" \"$_hv_kind\" \"$USER\"
    printf '  %shost%s    %s\\n' \"$_hv_DIM_OUT\" \"$_hv_RESET_OUT\" \"$(uname -n)\"
    printf '  %ssystem%s  %s\\n' \"$_hv_DIM_OUT\" \"$_hv_RESET_OUT\" \"$(uname -srm)\"
    printf '  %sshell%s   bash %s\\n' \"$_hv_DIM_OUT\" \"$_hv_RESET_OUT\" \"$BASH_VERSION\"
    printf '  %sconfig%s  %s\\n' \"$_hv_DIM_OUT\" \"$_hv_RESET_OUT\" \"$_hv_rc\"
    printf '  %sprompt%s  accent %s · sigil %s · depth %s\\n' \\
        \"$_hv_DIM_OUT\" \"$_hv_RESET_OUT\" \"$_hv_accent\" \"$_hv_sigil\" \"$_hv_depth\"
    printf '  %sheks%s    %s\\n' \"$_hv_DIM_OUT\" \"$_hv_RESET_OUT\" \\
        \"$(heks-vps version 2>/dev/null)\"
}

mkcd () { mkdir -p \"$1\" && cd \"$1\" || return 1; }
up () { local n=${1:-1}; while ((n--)); do cd .. || return 1; done; }
ports () { ss -tlnp 2>/dev/null; }
# The services that are not running, if any.
svs () { sv status /var/service/* 2>/dev/null | grep -v '^run:'; }
# logs [job] [lines]: the tail of a heks-vps job log, upgrade by default.
logs () { tail -n \"${2:-40}\" \"/var/log/heks-vps/${1:-upgrade}.log\"; }
hgrep () { history | grep -- \"$1\"; }
gst () { git status --short --branch \"$@\"; }
cdvps () { cd /etc/byggsteg/job-clone/heks-vps/trunk || return 1; }
reload () { _HV_RELOAD=1; . \"$_hv_rc\"; }

# ---- boot -------------------------------------------------------------------
_hv_boot () {
    [[ -t 0 ]] && stty -ixon 2>/dev/null
    _hv_palette
    case ${PROMPT_COMMAND:-} in
        *_hv_prompt*) ;;
        '') PROMPT_COMMAND=_hv_prompt ;;
        *) PROMPT_COMMAND=\"_hv_prompt;$PROMPT_COMMAND\" ;;
    esac
    _hv_prompt
    if [[ ${_HV_RELOAD:-0} != 1 ]]; then
        _hv_say
        _hv_motd
    fi
    unset _HV_RELOAD
    return 0
}

_hv_boot
")

(define (shell-entries)
  "Return the plan entries of the server's bash configuration."
  (list
   (directory-entry "/etc/bash/bashrc.d" #:mode #o755)
   (file-entry shell-rc-path shell-rc-text #:mode #o644)))

;;; shell.scm ends here
