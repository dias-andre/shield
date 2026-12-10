//go:build linux

package server

import (
	"errors"
	"log/slog"
	"net"
	"os"
	"syscall"
)

func isAuthorized(conn net.Conn) bool {
	ucred, err := peerCredentials(conn)
	if err != nil {
		slog.Warn("rejected connection: failed to read peer credentials", "error", err)
		return false
	}
	myUID := uint32(os.Getuid())
	if ucred.Uid != myUID {
		slog.Warn("rejected connection: UID mismatch", "client_uid", ucred.Uid, "daemon_uid", myUID)
		return false
	}
	return true
}

// peerPID returns the process that opened a Unix socket connection.
func peerPID(conn net.Conn) (int, bool) {
	ucred, err := peerCredentials(conn)
	if err != nil {
		return 0, false
	}
	return int(ucred.Pid), true
}

func peerCredentials(conn net.Conn) (*syscall.Ucred, error) {
	unixConn, ok := conn.(*net.UnixConn)
	if !ok {
		return nil, errors.New("not a Unix domain socket")
	}
	rawConn, err := unixConn.SyscallConn()
	if err != nil {
		return nil, err
	}
	var ucred *syscall.Ucred
	var syscallErr error
	err = rawConn.Control(func(fd uintptr) {
		ucred, syscallErr = syscall.GetsockoptUcred(int(fd), syscall.SOL_SOCKET, syscall.SO_PEERCRED)
	})
	if err != nil {
		return nil, err
	}
	return ucred, syscallErr
}
