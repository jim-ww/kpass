//go:build darwin || freebsd

package agent

import (
	"errors"
	"fmt"
	"net"
	"os"
	"syscall"
)

// LOCAL_PEERCRED, at socket level SOL_LOCAL, answers with a struct xucred:
// a version, then the peer's uid, then its groups. The values are the same on
// macOS and FreeBSD.
const (
	solLocal      = 0
	localPeerCred = 1
	xucredVersion = 0
)

// checkPeer refuses anyone but the user who started the agent. macOS and
// FreeBSD answer the same question as Linux through a different option.
func checkPeer(conn net.Conn) error {
	return withSocketFD(conn, func(fd int) error {
		// The standard library has no call for this option, but it has typed
		// getsockopt calls, and on macOS those go through libc as they should.
		// This one reads 32 bytes, which the kernel fills with the start of
		// the xucred: enough for its version and uid.
		raw, err := syscall.GetsockoptICMPv6Filter(fd, solLocal, localPeerCred)
		if err != nil {
			// Not every kernel supports asking; the socket permissions still
			// apply.
			if errors.Is(err, syscall.ENOTSUP) || errors.Is(err, syscall.ENOPROTOOPT) {
				return nil
			}
			return fmt.Errorf("reading the peer's identity: %w", err)
		}
		version, uid := raw.Filt[0], raw.Filt[1]
		if version != xucredVersion {
			return fmt.Errorf("reading the peer's identity: unknown credentials version %d", version)
		}
		if uid != uint32(os.Getuid()) {
			return fmt.Errorf("connection from uid %d, which is not this user", uid)
		}
		return nil
	})
}

func peerName(net.Conn) string { return "" }
