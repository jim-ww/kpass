# Test fixtures

`keepassxc.kdbx` (passphrase `hunter2`) was written by KeePassXC 2.7.12 in
KDBX 4.1 format. It deliberately contains the structures a Go model is most
likely to drop on a round trip: nested groups, an entry with history, a binary
attachment, a populated recycle bin, and the `CustomData` KeePassXC stores its
own settings in.

Regenerate with `./gen.sh` if KeePassXC ever starts writing something new worth
checking against. Do not edit the file by hand: its value is that it is the
output of the real implementation, not of this one.
