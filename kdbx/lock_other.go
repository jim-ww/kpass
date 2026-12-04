//go:build !(linux || darwin || freebsd || openbsd || netbsd || dragonfly)

package kdbx

// lockForWriting is a no-op where there is no advisory locking to use. The
// check that the file has not changed since it was opened still stands; only
// the gap between that check and the write is left open.
func lockForWriting(string) (func(), error) {
	return func() {}, nil
}
