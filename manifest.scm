;;; heks-vps
;;;
;;; SPDX-License-Identifier: MIT
;;; Copyright © Josep Bigorra <jjbigorra@gmail.com>

;;; Commentary:
;;;
;;; The shell the tasks of this repository run in: `maak test', `maak check'
;;; and the renders go through
;;; `guix time-machine --channels=channels.scm -- shell -m manifest.scm', so
;;; the Guile that runs the suite and the Veritas that runs the specs are the
;;; releases `channels.scm' pins - the same ones the build uses - rather than
;;; whatever the machine happens to have installed.
;;;
;;; The collection's packages come from the jointhefreeworld channel pinned in
;;; channels.scm and are not defined here: a version bump is a channel pin,
;;; not an edit to this file.  The channel modules are imported with a prefix
;;; because Guix itself still carries older guile-veritas and maak bindings,
;;; and the prefix says which release the shell gets instead of leaving it to
;;; import order.
;;;
;;; The programs beside Guile are the ones the specs run: the archive, hash
;;; and TLS commands the backup and certificate cases exercise, and the git
;;; the checkout cases build local repositories with.  They are pinned here
;;; for the same reason the library is - a spec that shells out should run the
;;; tool the pin names.

(use-modules (gnu packages)
             (gnu packages bash)
             (gnu packages base)
             (gnu packages compression)
             (gnu packages guile)
             (gnu packages sqlite)
             (gnu packages tls)
             (gnu packages version-control)
             (guix packages)
             (guix profiles)
             ((jointhefreeworld packages guile)
              #:prefix jtf:))

(packages->manifest (list guile-3.0-latest
                          jtf:guile-veritas
                          bash
                          coreutils
                          tar
                          gzip
                          openssl
                          git
                          sqlite))
