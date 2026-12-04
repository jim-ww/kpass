# kpgo

A small [pass](https://www.passwordstore.org/)-like CLI for KeePass (`.kdbx`)
databases. Files stay compatible with KeePassXC.

## Usage

```sh
kpgo init -time 1s ~/passwords.kdbx
export KPGO_DATABASE=~/passwords.kdbx

kpgo generate Work/Example       # new entry, generated password
kpgo edit Work/Example           # edit in $EDITOR
kpgo                             # list
kpgo Work/Example                # show
kpgo show -c Work/Example        # copy password, cleared after 45s
kpgo show -c Work/Example otp    # copy one-time code
kpgo find example
```

`kpgo help` lists commands; `kpgo <command> -h` shows options, which go before
arguments.

## Entry format

`show` prints an entry; `edit` opens the same text:

```
s3cret
username: alice
url: https://example.com
tags: work, mail
otp: 492039
Recovery codes: <<END
ABCD-1234
END

Notes after the first blank line.
```

First line is the password. `username`, `url`, `tags`, `expires` and `otp` are
built in; other keys are custom fields. Multiline values use heredocs, values
with surrounding spaces or control characters are Go-quoted. `edit` shows the
`otpauth://` URI instead of the code and reopens the editor on errors; save an
empty file to cancel.

## Environment

| | |
|---|---|
| `KPGO_DATABASE` | database file (`-d` overrides) |
| `KPGO_KEYFILE` | key file |
| `KPGO_NO_PASSWORD` | key file only, no passphrase |
| `KPGO_CLIP_TIME` | clipboard clear delay (45s) |
| `KPGO_GENERATED_LENGTH` | generated password length (24) |
| `KPGO_BACKUPS`, `KPGO_BACKUP_DIR` | backups kept (10), and where |
| `KPGO_AGENT_TIMEOUT` | agent idle timeout (15m) |
| `KPGO_AGENT_SOCKET`, `KPGO_BROWSER_SOCKET` | socket paths |
| `KPGO_BROWSER_APPROVE` | command approving browser requests |

## Agent

`kpgo agent` keeps the database unlocked so the passphrase is typed once.
`kpgo lock` forgets the keys.

## Browser

```sh
kpgo browser install
kpgo agent -b
```

Then press Connect in keepassxc-browser. Uses KeePassXC's socket, so the two
can't run together. Linux and macOS.

## Safety

Saves keep unknown XML intact, verify the new file decrypts to what is in
memory, refuse files changed on disk, keep backups and entry history, and
replace the file atomically.

## Completion

bash, zsh and fish scripts are in `contrib/`.

## Support the project

**Monero (XMR)**

`83YGRqP8uHed6NeegZQeX9ccCxbzoRHHEEi7pTwk4aqdJZEVXXA6NWtetnsEM2v33zFBBt3Rp6DNhU9qhJEGPspU14yN8t7`

## License

GPL-3.0. Free to use, study, share, and modify — provided you keep the same freedoms for others.
