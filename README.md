# kpgo

A small command-line password manager for KeePass databases, in the manner of
[pass](https://www.passwordstore.org/).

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
  and the refusal says exactly what.
- **It checks its work before replacing anything.** The new file is decrypted
  and compared against the database in memory before it goes anywhere near the
  original.
- **It notices other writers.** A file that changed on disk since it was opened
  is refused rather than overwritten, and a write lock beside the database
  closes the gap between that check and the write itself.
- **It keeps the previous versions.** Timestamped backups sit next to the
  database, and every edit pushes the previous state into the entry's history.
- **It writes atomically.** A temporary file, fsynced, renamed into place, with
  the directory synced too, so an interrupted save leaves the original intact.

## Using it

```sh
kpgo init -time 1s ~/passwords.kdbx
export KPGO_DATABASE=~/passwords.kdbx

kpgo generate Work/Example         # new entry with a generated password
kpgo edit Work/Example             # fill in the rest in $EDITOR
kpgo                               # list everything
kpgo Work/Example                  # show it
kpgo show -c Work/Example          # copy the password, cleared after 45s
kpgo show -c Work/Example otp      # copy the one-time code
kpgo find example
```

`kpgo help` lists every command, and `kpgo <command> -h` its options. Options
go before arguments.

### An entry as text

`show` prints an entry, and `edit` opens the same text in your editor:

```
s3cret
username: alice
url: https://example.com
tags: work, mail
otp: 492039
Recovery codes: <<END
ABCD-1234
EFGH-5678
END

Notes start after the first blank line
and run to the end.
```

The first line is the password. After it come `key: value` fields: `username`,
`url`, `tags`, `expires` and `otp` mean what they say, and any other key is a
custom field. `show` prints the current one-time code where `edit` shows the
`otpauth://` setting it comes from, and lists attachments, which `attach`
changes.

A value that would not survive an editor intact is written so that it does: a
multiline one as a heredoc, as above, and one with surrounding spaces or control
characters quoted, Go style: `pin: "  1234 "`. If what you save does not read,
the editor opens again with the problem marked; save an empty file to give up.

`show <entry> <field>` prints a single field as it is, for scripts.

## Settings

All from the environment:

| | |
|---|---|
| `KPGO_DATABASE` | the database file; `-d` overrides it |
| `KPGO_KEYFILE` | a key file protecting it |
| `KPGO_NO_PASSWORD` | set when the key file is the only credential |
| `KPGO_CLIP_TIME` | seconds before a copied value is cleared (45) |
| `KPGO_GENERATED_LENGTH` | length of generated passwords (24) |
| `KPGO_BACKUPS` | previous versions kept beside the database (10) |
| `KPGO_BACKUP_DIR` | where to keep them instead |
| `KPGO_AGENT_TIMEOUT` | how long the agent keeps the keys when idle (15m) |
| `KPGO_AGENT_SOCKET`, `KPGO_BROWSER_SOCKET` | sockets, if not the defaults |
| `KPGO_BROWSER_APPROVE` | a command that approves each browser request |

## Keeping it unlocked

`kpgo agent` holds the keys to a database in one process, so a passphrase is
typed once instead of once per command, and the deliberately slow key
derivation is paid for once too. Commands find it on their own; everything
works the same with none running, just with more typing. It forgets everything
after `KPGO_AGENT_TIMEOUT` with nothing happening, or at `kpgo lock`.

Under systemd, as `~/.config/systemd/user/kpgo-agent.service`:

```ini
[Unit]
Description=kpgo key agent

[Service]
Environment=KPGO_DATABASE=%h/passwords.kdbx
ExecStart=%h/go/bin/kpgo agent -q
Restart=on-failure

[Install]
WantedBy=default.target
```

## Browser integration

The keepassxc-browser extension can fill passwords from a database the agent
holds open. kpgo answers on the socket KeePassXC uses, because the extension has
that name built in, so the two cannot serve it at the same time. Linux and macOS
only for now.

```sh
kpgo browser install          # or: kpgo browser install firefox chrome
kpgo agent -b
```

Then press Connect in the extension. To confirm each request, point
`KPGO_BROWSER_APPROVE` at something that asks you. It gets `KPGO_REQUEST`,
`KPGO_BROWSER` and `KPGO_URL` in its environment and approves by exiting zero:

```sh
export KPGO_BROWSER_APPROVE='zenity --question --text="Allow $KPGO_BROWSER on $KPGO_URL?"'
```

## Databases

`init` and `db` take the format options: `-cipher` (aes256, chacha20), `-kdf`
(argon2d, argon2id, aes), `-iterations`, `-memory`, `-parallelism`, or `-time 1s`
to measure this machine and pick the cost. `init -version 3.1` makes the older
format KeePass 2 still writes; `db -upgrade 4.1` moves to the newer one.
`kpgo db` alone describes the database.

`export` writes everything to standard output as JSON, or `-f xml` for KeePass
and `-f csv` for other password managers. `import` reads those back, and `merge`
brings another copy of the database up to date into this one.

## Shell completion

Scripts for bash, zsh and fish are in `contrib/`. They complete entry names only
while the agent holds the database unlocked, and never ask for a passphrase.

## Building

```sh
go build
go test ./...
```

The tests cross-check everything they can against `keepassxc-cli`: databases
written here are read by KeePassXC, and the other way round. They skip those
checks if it is not installed.
