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

// NewVault wires the session of a daemon serving the vault at path. Only the
// daemon chooses that path: clients have no way to name another vault.
func NewVault(cfg *config.Config, path string, keys keystore.Store, legacy migrations.KeySource) (*Session, error) {
	suite, err := vaultcrypto.ByName(cfg.Crypto.Suite)
	if err != nil {
		return nil, err
	}
	options := unlock.Options{DefaultMode: core.UnlockMode(cfg.Unlock.Mode), Suite: suite}
	backupDir, err := cfg.BackupDir(path)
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
}
