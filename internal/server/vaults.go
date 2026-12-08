package server

import (
	"github.com/dias-andre/shield/internal/adapters"
	"github.com/dias-andre/shield/internal/backup"
	"github.com/dias-andre/shield/internal/config"
	"github.com/dias-andre/shield/internal/core"
	"github.com/dias-andre/shield/internal/keystore"
	"github.com/dias-andre/shield/internal/migrations"
	"github.com/dias-andre/shield/internal/services"
	"github.com/dias-andre/shield/internal/unlock"
	"github.com/dias-andre/shield/internal/vaultcrypto"
)

// NewVaults wires the registry of a daemon serving defaultPath and any other
// vault its clients select.
func NewVaults(cfg *config.Config, defaultPath string, keys keystore.Store, legacy migrations.KeySource) (*Registry, error) {
	suite, err := vaultcrypto.ByName(cfg.Crypto.Suite)
	if err != nil {
		return nil, err
	}
	options := unlock.Options{DefaultMode: core.UnlockMode(cfg.Unlock.Mode), Suite: suite}
	var registry *Registry
	registry = NewRegistry(defaultPath, func(path string) (*Session, error) {
		backupDir, err := cfg.BackupDir(path, path == registry.defaultPath)
		if err != nil {
			return nil, err
		}
		service := services.NewVaultService(adapters.NewAESEncryptor(), adapters.NewFileSystemStorage(path))
		backups := backup.New(path, backupDir, cfg.MaxAutomaticBackups())
		return NewSession(SessionConfig{
			Path:          path,
			VaultService:  &service,
			UnlockManager: unlock.NewManager(&service, keys, legacy, backups, options),
			Config:        cfg,
		}), nil
	})
	return registry, nil
}
