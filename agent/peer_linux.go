//go:build linux

package agent

import (
	"errors"
	"fmt"
	"net"
	"os"
	"syscall"

	"golang.org/x/sys/unix"
)

// checkPeer refuses anyone but the user who started the agent.
//
// The socket is already owner-only, so this is a second line rather than the
// first, and it is the one that still holds if the permissions are wrong.
func checkPeer(conn net.Conn) error {
	return withSocketFD(conn, func(fd int) error {
		creds, err := unix.GetsockoptUcred(fd, unix.SOL_SOCKET, unix.SO_PEERCRED)
		if err != nil {
			// Not every kernel supports asking; the socket permissions still
			// apply.
			if errors.Is(err, syscall.ENOTSUP) || errors.Is(err, syscall.ENOPROTOOPT) {
				return nil
			}
			return fmt.Errorf("reading the peer's identity: %w", err)
		}
		if uint32(creds.Uid) != uint32(os.Getuid()) {
			return fmt.Errorf("connection from uid %d, which is not this user", creds.Uid)
		}
		return nil
	})
}
