package main

import (
	"log/slog"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/dias-andre/shield/internal/config"
	"github.com/dias-andre/shield/internal/keystore"
	"github.com/dias-andre/shield/internal/server"
	"github.com/dias-andre/shield/internal/utils"
)

func loadVault() *server.Session {
	slog.SetDefault(slog.New(slog.NewTextHandler(os.Stderr, &slog.HandlerOptions{Level: logLevel})))
	fail := func(message string, err error) {
		slog.Error(message, "error", err)
		os.Exit(1)
	}
	configDir, err := utils.GetConfigDir()
	if err != nil {
		fail("failed to resolve configuration file", err)
	}
	cfg, err := config.LoadConfig(configDir)
	if err != nil {
		fail("failed to parse configuration file, check config.toml", err)
	}
	vaultPath, err := cfg.VaultPath()
	if err != nil {
		fail("failed to resolve vault path", err)
	}
	session, err := server.NewVault(cfg, vaultPath,
		keystore.NewSecretService(cfg.Unlock.KeyringCollection),
		keystore.LegacyMasterKey{},
	)
	if err != nil {
		fail("invalid configuration", err)
	}
	slog.Info("configuration loaded")
	slog.Debug("serving vault", "path", vaultPath)
	return session
}

// shutdownTimeout bounds how long in-flight calls, such as an unlock waiting on a
// keyring prompt, may delay shutdown.
const shutdownTimeout = 5 * time.Second

func main() {
	session := loadVault()

	socketPath := utils.GetSocket()
	listener, err := server.Listen(socketPath)
	if err != nil {
		slog.Error("failed to listen on socket", "path", socketPath, "error", err)
		os.Exit(1)
	}
	grpcServer := server.NewGRPCServer(session)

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
	// Closes the ssh agents, which also ends the calls keeping them open.
	session.LockVault()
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
