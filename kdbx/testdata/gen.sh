#!/bin/sh
# Regenerates keepassxc.kdbx using the real KeePassXC CLI.
set -eu
cd "$(dirname "$0")"

DB=keepassxc.kdbx
PW=hunter2
ATT=$(mktemp)
trap 'rm -f "$ATT"' EXIT
printf 'attachment contents\n' >"$ATT"

kp() { pw=$1; shift; printf "$pw" | keepassxc-cli "$@" >/dev/null; }

rm -f "$DB"
kp "$PW\n$PW\n" db-create -q -p -t 100 "$DB"
kp "$PW\n" mkdir -q "$DB" Work
kp "$PW\n" mkdir -q "$DB" Work/Servers
kp "$PW\ns3cret\ns3cret\n" add -q -u alice --password-prompt --url https://example.com \
	--notes 'multi
line notes' "$DB" Work/Example
kp "$PW\n" edit -q --notes 'edited notes' "$DB" Work/Example
kp "$PW\n" edit -q -u alice2 "$DB" Work/Example
kp "$PW\nroot\nroot\n" add -q -u root --password-prompt --url ssh://host1 "$DB" Work/Servers/host1
kp "$PW\n" attachment-import -q "$DB" Work/Example note.txt "$ATT"
kp "$PW\ntmp\ntmp\n" add -q --password-prompt "$DB" Trash-me
kp "$PW\n" rm -q "$DB" Trash-me
