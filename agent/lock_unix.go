//go:build linux || darwin || freebsd || openbsd || netbsd || dragonfly

package agent

import (
	"errors"
	"fmt"
	"os"
	"syscall"
)

// lockExclusive takes the agent lock, or reports that another agent holds it.
func lockExclusive(file *os.File) error {
	if err := syscall.Flock(int(file.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
		if errors.Is(err, syscall.EWOULDBLOCK) {
			return ErrAlreadyRunning
		}
		return fmt.Errorf("locking %s: %w", file.Name(), err)
	}
	return nil
}
