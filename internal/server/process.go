package server

import (
	"bytes"
	"net"
	"os"
	"strconv"
)

// peerAddr is the remote address of an accepted connection, along with the
// process that opened it as reported by the kernel.
type peerAddr struct {
	net.Addr
	pid int
}

type peerConn struct {
	net.Conn
	pid int
}

func (c peerConn) RemoteAddr() net.Addr { return peerAddr{Addr: c.Conn.RemoteAddr(), pid: c.pid} }

// descendsFrom reports whether the process pid is ancestor or was started by it,
// directly or not.
func descendsFrom(pid, ancestor int) bool {
	// Everything descends from init, so it identifies nothing.
	if ancestor <= 1 {
		return false
	}
	for pid > 1 {
		if pid == ancestor {
			return true
		}
		pid = parentPID(pid)
	}
	return false
}

// parentPID returns 0 if the parent cannot be determined.
func parentPID(pid int) int {
	stat, err := os.ReadFile("/proc/" + strconv.Itoa(pid) + "/stat")
	if err != nil {
		return 0
	}
	// The format is "pid (name) state ppid ...", and the name may itself contain
	// spaces and parentheses.
	fields := bytes.Fields(stat[bytes.LastIndexByte(stat, ')')+1:])
	if len(fields) < 2 {
		return 0
	}
	parent, err := strconv.Atoi(string(fields[1]))
	if err != nil {
		return 0
	}
	return parent
}
