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
kpass find example                # search all but passwords
kpass find -f username alice      # search one field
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
| `KPASS_ASKPASS` | prompt program for the agent, like `SSH_ASKPASS` |
| `KPASS_NOTIFY` | notify each use of the agent's keys |

## Agent

`kpass agent` keeps the database unlocked so the passphrase is typed once.
While it runs, commands run inside it and only their output comes back: the
keys never leave the agent, so nothing can take them and decrypt the file
later. On Linux the agent keeps them in the kernel keyring of one of its
threads, which no other process can read.

It locks after `KPASS_AGENT_TIMEOUT` idle, when the screen locks and before
suspend (seen through `dbus-monitor`, if there is one). After the first unlock
it asks for your login password, checked with PAM's `unix_chkpwd`; given, a
locked agent opens again with that instead of the passphrase. A locked agent
holds its keys only sealed to a key derived from that password, so reading its
memory gets nothing without guessing the password. Skipped, or without
`unix_chkpwd`, locking forgets the keys. Nothing of this is written to disk.

`kpass lock` forgets the keys. With `KPASS_NOTIFY` set, each use of the keys
shows a desktop notification naming the command, so unexpected access stands
out.

## Browser

```sh
kpass browser install
kpass agent -b
```

Then press Connect in keepassxc-browser. Uses KeePassXC's socket, so the two
can't run together. Linux and macOS.

With `KPASS_ASKPASS` set to a prompt program that takes the prompt as its last
argument and prints the answer, such as `bemenu -x indicator -p` or
`fuzzel --dmenu --password --prompt`, the agent asks for your login password
before a new browser connects, and unlocks when the extension asks it to.

## Secret Service

`kpass agent -s` makes the agent the desktop's Secret Service, the password
store GNOME Keyring or KeePassXC otherwise provide, so programs such as
pinentry, browsers or `secret-tool` keep their secrets in the database. Only
the entries under one group are offered, as in KeePassXC, and the database
reads and changes the same way under either:

```sh
kpass db -secret-service /Secrets   # or / for everything; -no-secret-service to stop
kpass agent -s
```

It is off by default, and cannot run beside another Secret Service. While the
agent is locked, clients are told so; with `KPASS_ASKPASS` set they can ask it
to unlock.

## Home Manager

The flake's `homeManagerModules.default` runs the agent as a systemd user
service and writes the browser manifests:

```nix
services.kpass = {
  enable = true;
  database = "/home/you/Documents/vault.kdbx";
  browsers = [ "librewolf" ];  # firefox, chrome, chromium, brave, vivaldi, edge
  timeout = "30m";             # optional
  notify = true;               # optional
  secretService = true;        # optional, see Secret Service
};
```

Remove manifests left by `kpass browser install` first, or Home Manager will
refuse to overwrite them.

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
