//go:build unix

package agent

import (
	"errors"
	"fmt"
	"net"
	"os"
	"syscall"

	"golang.org/x/sys/unix"
)

// lockExclusive takes the agent lock, or reports that another agent holds it.
func lockExclusive(file *os.File) error {
	if err := unix.Flock(int(file.Fd()), unix.LOCK_EX|unix.LOCK_NB); err != nil {
		if errors.Is(err, unix.EWOULDBLOCK) {
			return ErrAlreadyRunning
		}
		return fmt.Errorf("locking %s: %w", file.Name(), err)
	}
	return nil
}

// checkPeer refuses anyone but the user who started the agent.
//
// The socket is already owner-only, so this is a second line rather than the
// first, and it is the one that still holds if the permissions are wrong.
func checkPeer(conn net.Conn) error {
	unixConn, ok := conn.(*net.UnixConn)
	if !ok {
		return fmt.Errorf("connection is not a unix socket")
	}

	raw, err := unixConn.SyscallConn()
	if err != nil {
		return fmt.Errorf("inspecting the connection: %w", err)
	}

	var creds *unix.Ucred
	var credErr error
	if err := raw.Control(func(fd uintptr) {
		creds, credErr = unix.GetsockoptUcred(int(fd), unix.SOL_SOCKET, unix.SO_PEERCRED)
	}); err != nil {
		return fmt.Errorf("inspecting the connection: %w", err)
	}
	if credErr != nil {
		// Not every unix supports asking; the socket permissions still apply.
		if errors.Is(credErr, syscall.ENOTSUP) || errors.Is(credErr, syscall.ENOPROTOOPT) {
			return nil
		}
		return fmt.Errorf("reading the peer's identity: %w", credErr)
	}

	if uint32(creds.Uid) != uint32(os.Getuid()) {
		return fmt.Errorf("connection from uid %d, which is not this user", creds.Uid)
	}
	return nil
}
