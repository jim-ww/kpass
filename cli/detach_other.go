//go:build !unix

package cli

import "os/exec"

func detach(c *exec.Cmd) {}
