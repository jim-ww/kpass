//go:build unix

package agent

import (
	"fmt"
	"net"
)

// withSocketFD runs something with the connection's file descriptor, which is
// how the peer's identity is asked for.
func withSocketFD(conn net.Conn, check func(fd int) error) error {
	unixConn, ok := conn.(*net.UnixConn)
	if !ok {
		return fmt.Errorf("connection is not a unix socket")
	}

	raw, err := unixConn.SyscallConn()
	if err != nil {
		return fmt.Errorf("inspecting the connection: %w", err)
	}

	var checkErr error
	if err := raw.Control(func(fd uintptr) { checkErr = check(int(fd)) }); err != nil {
		return fmt.Errorf("inspecting the connection: %w", err)
	}
	return checkErr
}
