# kpass

A small [pass](https://www.passwordstore.org/)-like CLI for KeePass (`.kdbx`)
databases. Files stay compatible with KeePassXC.

## Usage

```sh
kpass init -time 1s ~/passwords.kdbx
export KPASS_DATABASE=~/passwords.kdbx

kpass generate Work/Example       # new entry, generated password
kpass edit Work/Example           # edit in $EDITOR
kpass                             # list
kpass Work/Example                # show
kpass show -c Work/Example        # copy password, cleared after 45s
kpass show -c Work/Example otp    # copy one-time code
kpass find example
```

`kpass help` lists commands; `kpass <command> -h` shows options, which go before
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
| `KPASS_DATABASE` | database file (`-d` overrides) |
| `KPASS_KEYFILE` | key file |
| `KPASS_NO_PASSWORD` | key file only, no passphrase |
| `KPASS_CLIP_TIME` | clipboard clear delay (45s) |
| `KPASS_GENERATED_LENGTH` | generated password length (24) |
| `KPASS_BACKUPS`, `KPASS_BACKUP_DIR` | backups kept (10), and where |
| `KPASS_AGENT_TIMEOUT` | agent idle timeout (15m) |
| `KPASS_AGENT_SOCKET`, `KPASS_BROWSER_SOCKET` | socket paths |
| `KPASS_BROWSER_APPROVE` | command approving browser requests |

## Agent

`kpass agent` keeps the database unlocked so the passphrase is typed once.
After `KPASS_AGENT_TIMEOUT` idle it locks, and your login password unlocks it
again (checked with PAM's `unix_chkpwd`; without it the keys are forgotten).
`kpass lock` forgets the keys.

## Browser

```sh
kpass browser install
kpass agent -b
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
