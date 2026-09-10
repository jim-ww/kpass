# kpgo

A KeePassXC-compatible password manager for the command line.

kpgo reads and writes ordinary `.kdbx` files. The same database works in
KeePassXC and here, in either order, with nothing to convert.

Nothing in it links against a C library, so it builds and cross-compiles with
`go build` alone.

## Why it is careful about your database

A password manager that loses data is worse than no password manager. kpgo
guards every write:

- **It knows what it does not understand.** Opening a database re-encodes the
  parsed model and compares it against the XML that was actually in the file. If
  anything would be dropped, the database is readable but refused for writing,
  and `kpgo info` tells you exactly what.
- **It checks its work before replacing anything.** The new file is decrypted
  and compared against the database in memory before it goes anywhere near the
  original.
- **It notices other writers.** A file that changed on disk since it was opened
  is refused rather than overwritten, and a write lock beside the database
  closes the gap between that check and the write itself.
- **It keeps the previous versions.** Timestamped backups sit next to the
  database, pruned to a configurable count, and every edit pushes the previous
  state into the entry's history.
- **It writes atomically.** A temporary file, fsynced, renamed into place, with
  the directory synced too, so an interrupted save leaves the original intact.

## Getting started

```sh
kpgo db create ~/passwords.kdbx --name Personal -t 1s
export KPGO_DATABASE=~/passwords.kdbx

kpgo add Work/Example -u alice --url https://example.com -g
kpgo ls -R
kpgo show Work/Example
kpgo clip Work/Example
```

Set the database once in `~/.config/kpgo/config.yaml` instead of exporting it —
`kpgo config --example` prints a file to start from:

```yaml
database: ~/passwords.kdbx
backup-count: 10

generate:
  length: 32
  special: true

diceware:
  words: 6
  separator: "-"

clipboard:
  timeout: 15s

audit:
  min-entropy: 70
```

Every setting can also be given as a flag, or as an environment variable named
after it: `KPGO_DATABASE`, `KPGO_KEY_FILE`, `KPGO_BACKUP_COUNT`, and so on.

## What it does

| | |
|---|---|
| Reading | `ls`, `show`, `search`, `info`, `otp`, `clip`, `attachment`, `analyze`, `export` |
| Writing | `add`, `edit`, `rm`, `mv`, `mkdir`, `rmdir`, `history`, `trash`, `import`, `merge`, `db`, `keyfile` |
| Passwords | `generate`, `diceware`, `estimate` |
| Elsewhere | `ui`, `agent`, `browser`, `ssh`, `type`, `config` |

Some things worth knowing about:

- **One-time passwords.** `kpgo otp <entry>` prints a code; `otp set` takes an
  `otpauth://` URI from a QR code or a bare base32 secret. TOTP, HOTP and Steam
  Guard, read from every field KeePass clients store them in.
- **Attachments.** Import, export and remove files stored inside entries.
  Unlike KeePassXC's own XML export, kpgo's carries them.
- **Merge.** `kpgo merge other.kdbx` brings another copy of the database up to
  date into this one, matching by identity rather than by name, keeping the
  losing version of any conflict in the entry's history.
- **Analyze.** Weak, short, reused and expired passwords, and optionally ones
  known to have been exposed — against a downloaded list, or the Have I Been
  Pwned API, which is only ever sent a five character hash prefix.
- **Format control.** KDBX 3.1, 4.0 and 4.1; AES-256, ChaCha20 or Twofish;
  Argon2d, Argon2id or AES-KDF. `--unlock-time` measures your machine and picks
  a cost to match.

Run `kpgo <command> --help` for the details of any of them.

## The full screen interface

```sh
kpgo ui
```

Groups on the left, entries in the middle, the entry on the right, and a search
that covers the whole database. Press `?` for the keys.

| | |
|---|---|
| `↑ ↓` `← →` `tab` | move about; `enter` opens, or copies the value under the cursor |
| `c` `u` `U` `o` | copy the password, username, URL, one-time password |
| `T` | type it into another window |
| `s` `S` `/` | reveal, sort, search |
| `a` `e` `d` `m` | add, edit, delete, move |
| `H` `A` `x` | previous versions, attach a file, write one out |
| `n` `r` `R` | new group, rename, take out of the recycle bin |
| `i` `ctrl+l` `q` | about this database, lock, quit |

Everything is clickable as well: groups fold, entries open, and a value in the
entry pane copies itself. Copying clears the clipboard on the same timeout the
`clip` command uses.

## Keeping it unlocked

`kpgo agent` holds the keys to a database in one process, so a passphrase is
typed once instead of once per command — and the deliberately slow key
derivation is paid for once too. It also remembers the round-trip check for a
file that has not changed, which is most of what opening a large database costs:
a two thousand entry database goes from 440ms a command to 140ms.

Commands find the agent on their own; everything works the same with none
running, just with more typing.

```sh
kpgo agent &          # or run it under your service manager
kpgo agent status
kpgo agent lock       # forget everything now
```

It forgets everything after 15 minutes with nothing happening. Set
`agent.timeout` to change that, or `0` to keep the keys until it stops.

Under systemd, as a user service in `~/.config/systemd/user/kpgo-agent.service`:

```ini
[Unit]
Description=kpgo key agent

[Service]
ExecStart=%h/go/bin/kpgo agent --quiet
Restart=on-failure

[Install]
WantedBy=default.target
```

```sh
systemctl --user enable --now kpgo-agent
```

## Browser integration

The keepassxc-browser extension can fill passwords from a database kpgo holds
open. kpgo answers on the socket KeePassXC uses, because the extension has that
name built in, so the two cannot serve it at the same time. Linux and macOS
only for now: on Windows the extension talks to a named pipe instead.

```sh
kpgo browser install          # or: kpgo browser install firefox chrome
kpgo agent --browser
```

Then press Connect in the extension. Associations are stored where KeePassXC
stores them, so one made in either program is recognised by the other.

Every request from the socket is served by default. If you would rather confirm
them, set `browser.approve-command` to something that asks you — it gets
`KPGO_REQUEST`, `KPGO_BROWSER` and `KPGO_URL` in its environment and approves by
exiting zero:

```yaml
browser:
  enabled: true
  approve-command: >
    zenity --question --text="Allow $KPGO_BROWSER to read credentials for $KPGO_URL?"
```

## Auto-type

`kpgo type` types an entry into whatever window has focus, the way KeePassXC's
auto-type does. Bind it to a hotkey, or drive it from a launcher.

```sh
kpgo type Work/Example                       # {USERNAME}{TAB}{PASSWORD}{ENTER}
kpgo type Work/Example --sequence "{TOTP}{ENTER}"
kpgo type Work/Example --dry-run             # shows what would be typed, password hidden
```

An entry can carry its own sequence in an `AutoTypeSequence` field. The
placeholders are KeePassXC's: `{USERNAME}`, `{PASSWORD}`, `{URL}`, `{TITLE}`,
`{NOTES}`, `{TOTP}`, `{S:Field}`, key presses such as `{TAB}` and `{ENTER}`, and
`{DELAY 500}`.

It drives whichever typing tool the session has — `wtype` or `dotool` on
Wayland, `xdotool` on X11, `osascript` on macOS — rather than linking one.

## SSH keys

An SSH private key can live in an entry's attachment, unlocked by that entry's
password, instead of sitting unencrypted in `~/.ssh`. It is the same arrangement
KeePassXC's agent integration uses, so the two read each other's entries.

```sh
kpgo ssh ls                      # keys the database holds
kpgo ssh add                     # hand them all to your SSH agent
kpgo ssh add Keys/Server -t 1h   # just this one, forgotten after an hour
kpgo ssh rm
```

## Shell completion

```sh
kpgo completion bash > /etc/bash_completion.d/kpgo
kpgo completion zsh  > "${fpath[1]}/_kpgo"
kpgo completion fish > ~/.config/fish/completions/kpgo.fish
```

## Building

```sh
go build ./...
go test ./...
```

The tests cross-check everything they can against `keepassxc-cli`: databases
written here are read by KeePassXC, and the other way round. They skip those
checks if it is not installed.
