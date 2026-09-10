//go:build darwin || freebsd

package agent

import (
	"errors"
	"fmt"
	"net"
	"os"
	"syscall"

	"golang.org/x/sys/unix"
)

// checkPeer refuses anyone but the user who started the agent. macOS and
// FreeBSD answer the same question as Linux through a different call.
func checkPeer(conn net.Conn) error {
	return withSocketFD(conn, func(fd int) error {
		creds, err := unix.GetsockoptXucred(fd, unix.SOL_LOCAL, unix.LOCAL_PEERCRED)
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
