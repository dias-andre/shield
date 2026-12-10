//go:build !linux

package server

import (
	"log/slog"
	"net"
)

func isAuthorized(conn net.Conn) bool {
	slog.Warn("peer credential verification is not supported on this platform")
	return true
}

func peerPID(net.Conn) (int, bool) { return 0, false }
