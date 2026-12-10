package server

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"log/slog"
	"net"
	"os"
	"path/filepath"
	"strings"

	shieldv1 "github.com/dias-andre/shield/internal/gen/shield/v1"
	"google.golang.org/grpc"
	"google.golang.org/grpc/status"
)

// NewGRPCServer returns a gRPC server with every shield service backed by session.
func NewGRPCServer(session *Session) *grpc.Server {
	hide := hideLocations(session)
	srv := grpc.NewServer(
		grpc.UnaryInterceptor(func(ctx context.Context, req any, info *grpc.UnaryServerInfo, handler grpc.UnaryHandler) (any, error) {
			reply, err := handler(ctx, req)
			if err != nil {
				return nil, hide(info.FullMethod, err)
			}
			return reply, nil
		}),
		grpc.StreamInterceptor(func(srv any, stream grpc.ServerStream, info *grpc.StreamServerInfo, handler grpc.StreamHandler) error {
			if err := handler(srv, stream); err != nil {
				return hide(info.FullMethod, err)
			}
			return nil
		}),
	)
	shieldv1.RegisterAgentServiceServer(srv, &agentService{session: session})
	shieldv1.RegisterHealthServiceServer(srv, &healthService{})
	shieldv1.RegisterVaultServiceServer(srv, &vaultService{session: session})
	shieldv1.RegisterEntryServiceServer(srv, &entryService{session: session})
	shieldv1.RegisterCredentialServiceServer(srv, &credentialService{session: session})
	shieldv1.RegisterBackupServiceServer(srv, &backupService{session: session})
	return srv
}

// hideLocations keeps the paths of the daemon out of what clients are told:
// system errors name the file they failed on.
func hideLocations(session *Session) func(method string, err error) error {
	private := []string{filepath.Dir(session.path), session.manager.BackupDir()}
	return func(method string, err error) error {
		failure := status.Convert(err)
		for _, dir := range private {
			if strings.Contains(failure.Message(), dir) {
				slog.Warn("request failed", "method", method, "error", failure.Message())
				return status.Error(failure.Code(), "the daemon could not access the vault files; see its logs")
			}
		}
		return err
	}
}

// Listen creates the daemon's Unix socket, replacing a stale one. The returned
// listener only accepts connections from the user running the daemon.
func Listen(socketPath string) (net.Listener, error) {
	return listen(socketPath, isAuthorized)
}

// listen is Listen with a different rule for which connections are accepted.
func listen(socketPath string, authorize func(net.Conn) bool) (net.Listener, error) {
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
	return &authorizedListener{Listener: listener, authorize: authorize}, nil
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
			if pid, ok := peerPID(conn); ok {
				return peerConn{Conn: conn, pid: pid}, nil
			}
			return conn, nil
		}
		if err := conn.Close(); err != nil {
			slog.Error("failed to close unauthorized connection", "error", err)
		}
	}
}
