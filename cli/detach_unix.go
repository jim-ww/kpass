//go:build unix

package cli

import (
	"os/exec"
	"syscall"
)

// detach starts c in a session of its own, so that closing the terminal does
// not take it down before it has done its job.
func detach(c *exec.Cmd) {
	c.SysProcAttr = &syscall.SysProcAttr{Setsid: true}
}
