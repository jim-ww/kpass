//go:build linux || darwin || freebsd || openbsd || netbsd || dragonfly

package kdbx

import (
	"fmt"
	"os"
	"syscall"
)

// lockForWriting takes an exclusive lock for the duration of a save.
//
// The check that a file has not changed since it was opened and the write that
// follows it are two steps, and two kpass processes could pass the first at the
// same moment. The lock closes that gap: whoever gets it writes, and the other
// re-checks and finds the file changed.
//
// The lock lives beside the database rather than on it, so that taking it never
// touches the database itself.
func lockForWriting(path string) (func(), error) {
	file, err := os.OpenFile(path+".lock", os.O_RDWR|os.O_CREATE, 0o600)
	if err != nil {
		return nil, fmt.Errorf("opening the write lock for %s: %w", path, err)
	}
	if err := syscall.Flock(int(file.Fd()), syscall.LOCK_EX); err != nil {
		file.Close()
		return nil, fmt.Errorf("locking %s for writing: %w", path, err)
	}
	return func() {
		syscall.Flock(int(file.Fd()), syscall.LOCK_UN)
		file.Close()
	}, nil
}
