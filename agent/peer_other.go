//go:build !linux && !darwin && !freebsd

package agent

import "net"

// checkPeer relies on the socket's own permissions where there is no portable
// way to ask who is on the other end.
func checkPeer(net.Conn) error { return nil }

func peerName(net.Conn) string { return "" }
