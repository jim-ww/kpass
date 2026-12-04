//go:build !(linux || darwin || freebsd || openbsd || netbsd || dragonfly)

package agent

import "os"

// lockExclusive is a no-op where there is no advisory locking to use. The
// listener failing to bind an address already in use is what prevents a second
// agent there.
func lockExclusive(*os.File) error { return nil }
