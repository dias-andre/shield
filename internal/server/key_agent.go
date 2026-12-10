package server

import (
	"errors"
	"io"
	"log/slog"
	"net"
	"os"
	"path/filepath"
	"sync"

	"github.com/dias-andre/shield/internal/utils"
	"golang.org/x/crypto/ssh/agent"
)

// keyAgent is an ssh agent holding a single key on its own socket.
type keyAgent struct {
	socketPath string
	listener   net.Listener
	keyring    agent.Agent
	// done is closed when the agent is.
	done chan struct{}

	mu     sync.Mutex
	conns  map[net.Conn]struct{}
	closed bool
}

// startKeyAgent serves key in a new private directory next to the daemon socket.
// Only the process owner and the processes it starts, such as ssh, can connect:
// the socket path is no secret, since it shows up in the arguments of ssh.
func startKeyAgent(key any, comment string, owner int) (*keyAgent, error) {
	keyring := agent.NewKeyring()
	if err := keyring.Add(agent.AddedKey{PrivateKey: key, Comment: comment}); err != nil {
		return nil, err
	}
	base := filepath.Dir(utils.GetSocket())
	if err := os.MkdirAll(base, 0o700); err != nil {
		return nil, err
	}
	dir, err := os.MkdirTemp(base, "agent-")
	if err != nil {
		return nil, err
	}
	socketPath := filepath.Join(dir, "agent.sock")
	listener, err := listen(socketPath, func(conn net.Conn) bool {
		if !isAuthorized(conn) {
			return false
		}
		pid, ok := peerPID(conn)
		if !ok || !descendsFrom(pid, owner) {
			slog.Warn("rejected connection to ssh agent: unrelated process", "pid", pid, "owner_pid", owner)
			return false
		}
		return true
	})
	if err != nil {
		_ = os.RemoveAll(dir)
		return nil, err
	}
	a := &keyAgent{
		socketPath: socketPath,
		listener:   listener,
		keyring:    keyring,
		done:       make(chan struct{}),
		conns:      make(map[net.Conn]struct{}),
	}
	go a.serve()
	return a, nil
}

func (a *keyAgent) serve() {
	for {
		conn, err := a.listener.Accept()
		if err != nil {
			if !errors.Is(err, net.ErrClosed) {
				slog.Warn("ssh agent stopped accepting connections", "error", err)
			}
			return
		}
		go a.handle(conn)
	}
}

func (a *keyAgent) handle(conn net.Conn) {
	a.mu.Lock()
	if a.closed {
		a.mu.Unlock()
		_ = conn.Close()
		return
	}
	a.conns[conn] = struct{}{}
	a.mu.Unlock()

	if err := agent.ServeAgent(a.keyring, conn); err != nil && !errors.Is(err, io.EOF) && !errors.Is(err, net.ErrClosed) {
		slog.Debug("ssh agent connection ended", "error", err)
	}

	a.mu.Lock()
	delete(a.conns, conn)
	a.mu.Unlock()
	_ = conn.Close()
}

// close drops the key, disconnects clients and removes the socket. It is safe to
// call more than once.
func (a *keyAgent) close() {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.closed {
		return
	}
	a.closed = true
	if err := a.keyring.RemoveAll(); err != nil {
		slog.Warn("failed to drop the key from the ssh agent", "error", err)
	}
	_ = a.listener.Close()
	for conn := range a.conns {
		_ = conn.Close()
	}
	if err := os.RemoveAll(filepath.Dir(a.socketPath)); err != nil {
		slog.Warn("failed to remove the ssh agent socket", "error", err)
	}
	close(a.done)
}
