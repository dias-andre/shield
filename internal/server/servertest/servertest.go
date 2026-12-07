// Package servertest runs the daemon's gRPC services for tests, using a
// temporary vault and an in-memory stand-in for the OS Secret Service.
package servertest

import (
	"context"
	"os"
	"path/filepath"
	"sync"
	"testing"

	"github.com/dias-andre/shield/internal/adapters"
	"github.com/dias-andre/shield/internal/config"
	"github.com/dias-andre/shield/internal/migrations"
	"github.com/dias-andre/shield/internal/server"
	"github.com/dias-andre/shield/internal/services"
)

type memoryKeyStore struct {
	mu  sync.Mutex
	key []byte
}

func (m *memoryKeyStore) GetKey() ([]byte, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	return append([]byte(nil), m.key...), nil
}

func (m *memoryKeyStore) SaveKey(key []byte) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.key = append([]byte(nil), key...)
	return nil
}

// Start serves a locked daemon with no vault until the test ends. It returns a
// directory to use as XDG_RUNTIME_DIR and the path of the socket inside it.
func Start(t testing.TB) (runtimeDir, socketPath string) {
	t.Helper()
	// t.TempDir can exceed the length limit of Unix socket paths.
	runtimeDir, err := os.MkdirTemp("", "shld")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(runtimeDir) })
	socketPath = filepath.Join(runtimeDir, "shield", "shield.sock")

	dataDir := t.TempDir()
	vaultPath := filepath.Join(dataDir, "keys.vault")
	encryptor := adapters.NewAESEncryptor()
	vault := services.NewVaultService(encryptor, adapters.NewFileSystemStorage(vaultPath))
	session := server.NewSession(server.SessionConfig{
		BackupSystem:     adapters.NewLocalFileBackup(filepath.Join(dataDir, ".snapshots"), encryptor, 1),
		VaultService:     vault,
		MigrationManager: migrations.NewManager(&vault, &memoryKeyStore{}, nil),
		Config: &config.Config{
			Vault:  config.VaultConfig{StorageDir: vaultPath},
			Daemon: config.DaemonConfig{UnlockCacheMinutes: 15},
		},
	})
	if err := session.Init(context.Background()); err != nil {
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
