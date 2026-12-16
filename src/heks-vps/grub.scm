;; heks-vps - a minimal Void Linux web server configuration in Guile Scheme
;;
;; SPDX-License-Identifier: MIT
;; Copyright © Josep Bigorra <jjbigorra@gmail.com>

;;; Commentary:
;;
;; The screen a machine draws before any of this tree runs: GRUB, in the
;; palette the other Heks trees boot in - green ink on black, the rain behind
;; the menu, and the two keys a person actually needs named under it.
;;
;; It is the theme heks-linux boots with: the same directory
;; (@file{/boot/grub/themes/heks}), the same theme file (@file{theme.txt}) and
;; the same picture (@file{matrix.png}, a bitmap of the glyphs the rain is made
;; of, because GRUB draws no font it does not carry - see
;; @file{resources/grub/}).  Two things are said differently, both because this
;; is a server and not a desktop: the title names heks-vps rather than Heks
;; GNU/Linux, and the labels promise neither an encrypted disk nor hotkeys the
;; menu does not have.
;;
;; Two places are written from here:
;;
;; @itemize
;; @item the *theme* itself, @file{/boot/grub/themes/heks/theme.txt} with the
;; picture beside it: the provisioner puts both in the system it installs,
;; before @code{grub-mkconfig} runs there;
;; @item @file{/etc/default/grub}, which is the timeout, the theme, the colours
;; the text menu falls back to and the distributor the entries are named after.
;; @end itemize
;;
;; The medium draws the same picture through void-mklive's @env{SPLASH_IMAGE}
;; - its GRUB @code{background_image} and its ISOLINUX menu both - so the boot
;; of the ISO and the boot of the machine it installs are one screen.
;;
;;; Code:

(define-module (heks-vps grub)
  #:declarative? #t
  #:use-module (ice-9 format)
  #:export (grub-theme-name
            grub-theme-directory
            grub-theme-filename
            grub-theme-path
            grub-background-filename
            grub-background-path
            grub-background-source
            grub-timeout
            grub-distributor
            grub-theme
            grub-defaults))

;; One word: it is the directory name, the prefix of every file the theme owns
;; and the name /etc/default/grub points GRUB_THEME at.
(define grub-theme-name
  "heks")

(define (grub-theme-directory)
  "Return the directory the theme's files are installed in."
  (format #f "/boot/grub/themes/~a" grub-theme-name))

(define (grub-theme-filename)
  "Return the theme's own file, the one @code{GRUB_THEME} names."
  "theme.txt")

(define (grub-theme-path)
  "Return the path @code{GRUB_THEME} points at."
  (format #f "~a/~a" (grub-theme-directory) (grub-theme-filename)))

(define (grub-background-filename)
  "Return the name of the picture the theme draws behind the menu."
  "matrix.png")

(define (grub-background-path)
  "Return the path the picture is installed at, inside the theme's directory."
  (format #f "~a/~a" (grub-theme-directory) (grub-background-filename)))

(define (grub-background-source)
  "Return the picture as this checkout carries it, relative to its root.

It is a @file{.png} of green glyphs on black, 1280x720, with the middle band
kept dark so the menu reads over it, and it is the same file heks-linux boots
with.  GRUB loads @code{unicode.pf2} and nothing else, so a background it can
draw is a bitmap - this is the one picture in this tree.  It is not text
either, which is why the render copies it byte for byte rather than through the
plan: a plan entry's content is written through a UTF-8 port."
  "resources/grub/matrix.png")

;; Five seconds: long enough to read the menu, short enough that a machine left
;; alone still boots.  A parameter, so a spec can read what the file will say.
(define grub-timeout
  (make-parameter 5))

;; The menu names this server rather than the distribution under it.  It is
;; the word before ` GNU/Linux' in the entries grub's 10_linux writes, so the
;; whole name is not repeated here.
(define grub-distributor
  (make-parameter "Heks-VPS"))

(define (grub-theme)
  "Return the theme, in GRUB's own theme format.

Every key here is one @code{gfxmenu} reads: the desktop is black with the rain
over it, the title is the machine's name in phosphor green, the menu is the
palette's green with the selected entry in its light ink, and the labels under
it say what the two keys do and what this machine is.

The selection is the brighter ink rather than an inverted bar, for the reason
heks-linux's theme gives: a bar is a pixmap and this theme is one picture and
one file of text, and the near-black an inversion would use is, over a black
screen, an entry nobody can read.

Two rules of the parser are worth knowing, because breaking either is a boot
that stops on the error screen with @samp{enclose literal values in quotes} and
waits for a keypress: above a component the only properties are the view's own
- @code{left}, @code{top}, @code{width} and @code{height} are a *component's*
box and belong inside one - and every one of those values is quoted.  Inside a
component the values are bare, which is what @code{gfxmenu} reads there."
  "# /boot/grub/themes/heks/theme.txt -- written by heks-vps.
#
# Green ink on a black screen, the same palette heks-linux boots with.  The
# picture is the rain; the band across the middle of it is darker so the
# entries read over it.

desktop-color: \"#000000\"
desktop-image: \"matrix.png\"

title-text: \"HEKS-VPS\"
title-font: \"Unifont Regular 16\"
title-color: \"#39ff88\"

+ boot_menu {
    left = 22%
    top = 28%
    width = 56%
    height = 46%
    item_font = \"Unifont Regular 16\"
    item_color = \"#3fb83f\"
    selected_item_color = \"#dfefe6\"
    item_height = 26
    item_spacing = 4
    item_padding = 4
    icon_width = 0
    icon_height = 0
    scrollbar = false
}

+ label {
    left = 0
    top = 84%
    width = 100%
    align = \"center\"
    color = \"#1f7a3d\"
    font = \"Unifont Regular 16\"
    text = \"e edits an entry    c is a command line\"
}

+ label {
    left = 0
    top = 89%
    width = 100%
    align = \"center\"
    color = \"#14532d\"
    font = \"Unifont Regular 16\"
    text = \"a server: unattended installs, and the log of one on this console\"
}

+ label {
    left = 0
    top = 94%
    width = 100%
    align = \"center\"
    color = \"#0b2e1a\"
    font = \"Unifont Regular 16\"
    text = \"HEKS-VPS - a Void Linux server\"
}

terminal-font: \"Unifont Regular 16\"
terminal-left: \"10%\"
terminal-top: \"10%\"
terminal-width: \"80%\"
terminal-height: \"70%\"
")

(define* (grub-defaults #:key (cmdline "loglevel=4"))
  "Return @file{/etc/default/grub}, with @var{cmdline} as the kernel's arguments.

@var{cmdline} is what Void's own grub package ships - @code{loglevel=4} - so a
machine this tree installs boots with the kernel it shipped with and only the
menu changes.

The timeout is short and the menu is always shown, submenus are off, and GRUB's
own recovery entries are off: @code{single} means nothing on runit, and a
server whose boot menu hides behind a keypress is a server nobody can pick a
kernel on from the console.  @code{GRUB_COLOR_NORMAL} and
@code{GRUB_COLOR_HIGHLIGHT} are here as well as in the theme, because a
machine GRUB cannot draw the picture on falls back to the text menu."
  (format #f "# /etc/default/grub -- written by heks-vps; edit (heks-vps grub) instead.
#
# The kernel command line grub-mkconfig writes into every entry it generates.
GRUB_CMDLINE_LINUX_DEFAULT=\"~a\"
GRUB_CMDLINE_LINUX=\"\"

# Five seconds, always shown, and flat: a menu that hides behind a keypress is a
# menu nobody finds, and a submenu is a second question between a person and
# the kernel.
GRUB_TIMEOUT=~a
GRUB_TIMEOUT_STYLE=menu
GRUB_DISABLE_SUBMENU=y

# The theme, and the colours the text menu falls back to on a machine GRUB
# cannot draw a picture on.
GRUB_THEME=\"~a\"
GRUB_COLOR_NORMAL=\"light-green/black\"
GRUB_COLOR_HIGHLIGHT=\"black/light-green\"
GRUB_GFXMODE=auto

# The menu names this server rather than the distribution under it: grub's
# 10_linux appends \" GNU/Linux\" to this word.
GRUB_DISTRIBUTOR=\"~a\"
GRUB_DISABLE_OS_PROBER=true
# 'single' means nothing to runit: this machine boots a kernel or it is rescued.
GRUB_DISABLE_RECOVERY=true
"
          cmdline (grub-timeout) (grub-theme-path) (grub-distributor)))

;;; grub.scm ends here
