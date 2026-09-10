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

Only once the CLI is complete and tested. bubbletea + lipgloss + bubblezone,
every action reachable by mouse as well as by key.
