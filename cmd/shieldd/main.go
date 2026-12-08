package main

import (
	"context"
	"log/slog"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/dias-andre/shield/internal/adapters"
	"github.com/dias-andre/shield/internal/config"
	"github.com/dias-andre/shield/internal/core"
	"github.com/dias-andre/shield/internal/keystore"
	"github.com/dias-andre/shield/internal/server"
	"github.com/dias-andre/shield/internal/services"
	"github.com/dias-andre/shield/internal/unlock"
	"github.com/dias-andre/shield/internal/utils"
	"github.com/dias-andre/shield/internal/vaultcrypto"
)

func getHostSession() *server.Session {
	slog.SetDefault(slog.New(slog.NewTextHandler(os.Stderr, nil)))
	configDir, err := utils.GetConfigDir()
	if err != nil {
		slog.Error("failed to resolve configuration file", "error", err)
		os.Exit(1)
	}
	cfg, err := config.LoadConfig(configDir)
	if err != nil {
		slog.Error("failed to parse configuration file, check config.toml", "directory", configDir, "error", err)
		os.Exit(1)
	}
	slog.Info("configuration loaded")
	vaultPath, err := utils.GetDataPath()
	if err != nil {
		slog.Error("failed to resolve vault path", "error", err)
		os.Exit(1)
	}
	backupPath, err := utils.GetBackupDir()
	if err != nil {
		slog.Error("failed to resolve backup directory", "error", err)
		os.Exit(1)
	}

	storage := adapters.NewFileSystemStorage(vaultPath)
	encryptor := adapters.NewAESEncryptor()
	backup := adapters.NewLocalFileBackup(backupPath, encryptor, uint8(cfg.Backup.MaxKeep))
	service := services.NewVaultService(encryptor, storage)
	suite, err := vaultcrypto.ByName(cfg.Crypto.Suite)
	if err != nil {
		slog.Error("invalid encryption suite", "error", err)
		os.Exit(1)
	}
	manager := unlock.NewManager(&service,
		keystore.NewSecretService(cfg.Unlock.KeyringCollection),
		keystore.LegacyMasterKey{},
		unlock.Options{DefaultMode: core.UnlockMode(cfg.Unlock.Mode), Suite: suite},
	)

	host := server.NewSession(server.SessionConfig{
		BackupSystem:  backup,
		VaultService:  service,
		UnlockManager: manager,
		Config:        cfg,
	})
	return host
}

// shutdownTimeout bounds how long in-flight calls, such as an unlock waiting on a
// keyring prompt, may delay shutdown.
const shutdownTimeout = 5 * time.Second

func main() {
	host := getHostSession()
	if err := host.Init(context.Background()); err != nil {
		slog.Error("failed to initialize host", "error", err)
		os.Exit(1)
	}

	socketPath := utils.GetSocket()
	listener, err := server.Listen(socketPath)
	if err != nil {
		slog.Error("failed to listen on socket", "path", socketPath, "error", err)
		os.Exit(1)
	}
	grpcServer := server.NewGRPCServer(host)

	stop := make(chan os.Signal, 1)
	signal.Notify(stop, os.Interrupt, syscall.SIGTERM)
	serveErr := make(chan error, 1)
	go func() { serveErr <- grpcServer.Serve(listener) }()
	slog.Info("daemon started", "socket", socketPath)

	select {
	case err := <-serveErr:
		slog.Error("gRPC server stopped", "error", err)
		os.Exit(1)
	case <-stop:
	}

	slog.Info("shutting down")
	done := make(chan struct{})
	go func() {
		grpcServer.GracefulStop()
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(shutdownTimeout):
		grpcServer.Stop()
	}
}
