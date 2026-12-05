//go:build linux

package agent

import (
	"errors"
	"fmt"
	"net"
	"os"
	"strings"
	"syscall"
)

// checkPeer refuses anyone but the user who started the agent.
//
// The socket is already owner-only, so this is a second line rather than the
// first, and it is the one that still holds if the permissions are wrong.
func checkPeer(conn net.Conn) error {
	return withSocketFD(conn, func(fd int) error {
		creds, err := syscall.GetsockoptUcred(fd, syscall.SOL_SOCKET, syscall.SO_PEERCRED)
		if err != nil {
			// Not every kernel supports asking; the socket permissions still
			// apply.
			if errors.Is(err, syscall.ENOTSUP) || errors.Is(err, syscall.ENOPROTOOPT) {
				return nil
			}
			return fmt.Errorf("reading the peer's identity: %w", err)
		}
		if creds.Uid != uint32(os.Getuid()) {
			return fmt.Errorf("connection from uid %d, which is not this user", creds.Uid)
		}
		return nil
	})
}

// peerName describes the process on the other end by its command line, for
// notifications. It is empty when that cannot be found out.
func peerName(conn net.Conn) string {
	var pid int32
	withSocketFD(conn, func(fd int) error {
		creds, err := syscall.GetsockoptUcred(fd, syscall.SOL_SOCKET, syscall.SO_PEERCRED)
		if err == nil {
			pid = creds.Pid
		}
		return err
	})
	if pid == 0 {
		return ""
	}
	cmdline, err := os.ReadFile(fmt.Sprintf("/proc/%d/cmdline", pid))
	if err != nil {
		return ""
	}
	name := strings.TrimSpace(strings.ReplaceAll(string(cmdline), "\x00", " "))
	if len(name) > 80 {
		name = name[:80] + "…"
	}
	return name
}
