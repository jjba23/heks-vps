;;; heks-vps
;;;
;;; SPDX-License-Identifier: MIT
;;; Copyright © Josep Bigorra <jjbigorra@gmail.com>

;;; Commentary:
;;;
;;; The channel list this repository pins: `maak guix-pull' runs
;;; `guix pull --channels=channels.scm', and every task that needs a
;;; reproducible shell uses `guix time-machine --channels=channels.scm'.
;;;
;;; Guix itself is pinned to a commit, and so is the jointhefreeworld channel
;;; The introduction is the channel's first signed commit and the key in its
;;; .guix-authorizations; `guix git authenticate' in the channel checkout
;;; verifies the whole history against it.
;;;
;;; Code:

(list (channel
       (name 'guix)
       (url "https://codeberg.org/guix/guix.git")
       (branch "master")
       (commit "109be7e6ea9ee6ca3ce5830a9d21b63b54cd84b2")
       (introduction
        (make-channel-introduction "9edb3f66fd807b096b48283debdcddccfea34bad"
                                   (openpgp-fingerprint
                                    "BBB0 2DDF 2CEA F6A8 0D1D  E643 A2A0 6DF2 A33A 54FA"))))
      (channel
       (name 'jointhefreeworld)
       (url "https://github.com/jjba23/guix-jointhefreeworld")
       (branch "trunk")
       (commit "8ebfc672387fcbecf1e47bbcc4e5ac9378b1b833")
       (introduction
        (make-channel-introduction
         "b0ac3f05075d7959860fc9e1db5871acddea3986"
         (openpgp-fingerprint
          "83BC 6E1C 8726 B8C2 97F8  D16E 24F4 6738 CE11 4AF6")))))
