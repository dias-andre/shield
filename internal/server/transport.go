package server

import (
	"errors"
	"fmt"
	"io/fs"
	"log/slog"
	"net"
	"os"
	"path/filepath"

	shieldv1 "github.com/dias-andre/shield/internal/gen/shield/v1"
	"google.golang.org/grpc"
)

// NewGRPCServer returns a gRPC server with every shield service backed by session.
func NewGRPCServer(session *Session) *grpc.Server {
	srv := grpc.NewServer()
	shieldv1.RegisterHealthServiceServer(srv, &healthService{})
	shieldv1.RegisterVaultServiceServer(srv, &vaultService{session: session})
	shieldv1.RegisterEntryServiceServer(srv, &entryService{session: session})
	shieldv1.RegisterCredentialServiceServer(srv, &credentialService{session: session})
	shieldv1.RegisterBackupServiceServer(srv, &backupService{session: session})
	return srv
}

// Listen creates the daemon's Unix socket, replacing a stale one. The returned
// listener only accepts connections from the user running the daemon.
func Listen(socketPath string) (net.Listener, error) {
	if err := os.MkdirAll(filepath.Dir(socketPath), 0o700); err != nil {
		return nil, fmt.Errorf("prepare socket directory: %w", err)
	}
	if err := os.Remove(socketPath); err != nil && !errors.Is(err, fs.ErrNotExist) {
		return nil, fmt.Errorf("remove stale socket: %w", err)
	}
	listener, err := net.Listen("unix", socketPath)
	if err != nil {
		return nil, err
	}
	if err := os.Chmod(socketPath, 0o600); err != nil {
		_ = listener.Close()
		return nil, fmt.Errorf("set socket permissions: %w", err)
	}
	return &authorizedListener{Listener: listener, authorize: isAuthorized}, nil
}

// authorizedListener drops connections rejected by authorize before gRPC sees them.
type authorizedListener struct {
	net.Listener
	authorize func(net.Conn) bool
}

func (l *authorizedListener) Accept() (net.Conn, error) {
	for {
		conn, err := l.Listener.Accept()
		if err != nil {
			return nil, err
		}
		if l.authorize(conn) {
			return conn, nil
		}
		if err := conn.Close(); err != nil {
			slog.Error("failed to close unauthorized connection", "error", err)
		}
	}
}
