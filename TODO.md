# kpgo

A KeePassXC-compatible client in Go. CLI first, then a TUI, then browser
integration. No cgo anywhere, so cross-compilation stays trivial.

## Done

- [x] kdbx core: open, fidelity check, guarded save (backups, atomic write,
      verify-before-install, external-modification detection)
- [x] tree navigation, fields, custom fields
- [x] attachments
- [x] key files (read any format, generate KeePassXC 2.0 XML)
- [x] own KDBX implementation: 3.1/4.0/4.1, AES/ChaCha20/Twofish, Argon2d/Argon2id/AES-KDF
- [x] CLI: ls, show, search, info, attachment, keyfile

## CLI parity with keepassxc-cli

- [x] generate, diceware, estimate
- [x] add, edit, rm, mv, mkdir, rmdir
- [x] clip (clipboard with timed clear)
- [x] TOTP: otp, otp set, otp rm, show -t, clip --totp
- [x] db create, db edit (passphrase, key file, cipher, KDF, format upgrade)
- [x] export (KeePass XML, CSV, JSON) and import (XML, CSV)
- [x] merge
- [x] analyze: weak, short, reused, expired, old, and breached passwords
- [x] history: list, show, restore, clear
- [x] recycle bin handling

## Beyond parity

- [x] auto-type into the focused window (xdotool, wtype, dotool, ydotool, osascript)

- [x] key agent: holds composite and derived keys, auto-locks when idle, single instance
- [x] browser integration: kpxc protocol, native messaging proxy, associations
      (needs verifying against the real extension on a machine with a browser)
- [x] SSH agent: keys from attachments, unlocked with the entry password

## TUI

- [x] three pane browser, search, entry detail
- [x] add, edit, delete, move, new group, rename, restore from the bin
- [x] previous versions, writing out attachments, generating passwords
- [x] mouse throughout, and a layout that survives any terminal size
- [x] attachments: adding one from the interface
- [x] the database description and the audit report

## Known gaps

- YubiKey challenge-response is not supported: it needs USB HID access, which
  in Go means cgo, which this project does without.
- The browser protocol is implemented from the extension's side of the wire and
  tested against a client written here. It still needs trying against the real
  keepassxc-browser on a machine with a browser.
- Browser integration works on Linux and macOS. On Windows the extension talks
  to a named pipe rather than a socket, which would need a Windows-only
  listener.
