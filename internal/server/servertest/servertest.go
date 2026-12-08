// Package servertest runs the daemon's gRPC services for tests, using a
// temporary vault and an in-memory stand-in for the OS Secret Service.
package servertest

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/dias-andre/shield/internal/config"
	"github.com/dias-andre/shield/internal/keystore/keystoretest"
	"github.com/dias-andre/shield/internal/server"
)

// Start serves a locked daemon with no vault until the test ends. It returns a
// directory to use as XDG_RUNTIME_DIR and the path of the socket inside it.
func Start(t testing.TB) (runtimeDir, socketPath string) {
	t.Helper()
	return StartAt(t, filepath.Join(t.TempDir(), "keys.vault"))
}

// StartAt is Start for a daemon whose vault is at vaultPath.
func StartAt(t testing.TB, vaultPath string) (runtimeDir, socketPath string) {
	t.Helper()
	// t.TempDir can exceed the length limit of Unix socket paths.
	runtimeDir, err := os.MkdirTemp("", "shld")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(runtimeDir) })
	socketPath = filepath.Join(runtimeDir, "shield", "shield.sock")

	cfg, err := config.DefaultConfig()
	if err != nil {
		t.Fatal(err)
	}
	session, err := server.NewVault(cfg, vaultPath, &keystoretest.Memory{}, nil)
	if err != nil {
		t.Fatal(err)
	}

	listener, err := server.Listen(socketPath)
	if err != nil {
		t.Fatal(err)
	}
	grpcServer := server.NewGRPCServer(session)
	done := make(chan error, 1)
	go func() { done <- grpcServer.Serve(listener) }()
	t.Cleanup(func() {
		grpcServer.Stop()
		if err := <-done; err != nil {
			t.Errorf("serve: %v", err)
		}
		session.LockVault()
	})
	return runtimeDir, socketPath
}
