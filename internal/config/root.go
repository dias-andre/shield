// Package config which stores ao shield configuration parsing
package config

import (
	"fmt"
	"os"
	"path/filepath"

	"github.com/dias-andre/shield/internal/core"
	"github.com/dias-andre/shield/internal/keystore"
	"github.com/dias-andre/shield/internal/utils"
	"github.com/dias-andre/shield/internal/vaultcrypto"
	"github.com/pelletier/go-toml/v2"
)

type VaultConfig struct {
	StorageDir string `toml:"storage_dir"`
}

type VaultLoadMode string

const (
	VaultLoadModeEager VaultLoadMode = "eager"
	VaultLoadModeLazy  VaultLoadMode = "lazy"
	VaultLoadModeAuto  VaultLoadMode = "auto"
)

type DaemonConfig struct {
	VaultLoadMode      VaultLoadMode `toml:"vault_load_mode"`
	KeyringTimeout     int           `toml:"keyring_timeout_seconds"`
	UnlockCacheMinutes int           `toml:"unlock_cache_minutes"`
}

type BackupConfig struct {
	Enabled     bool   `toml:"enabled"`
	Dir         string `toml:"dir"`
	MaxKeep     int    `toml:"max_keep"`
	ThreadLimit int    `toml:"thread_limit"`
}

type UnlockConfig struct {
	// Mode is used for new vaults when SHIELD_UNLOCK_MODE is not set.
	Mode              string `toml:"mode"`
	KeyringCollection string `toml:"keyring_collection"`
}

type CryptoConfig struct {
	// Suite encrypts new and re-encrypted vaults.
	Suite string `toml:"suite"`
}

type Config struct {
	Vault  VaultConfig  `toml:"vault"`
	Backup BackupConfig `toml:"backup"`
	Daemon DaemonConfig `toml:"daemon"`
	Unlock UnlockConfig `toml:"unlock"`
	Crypto CryptoConfig `toml:"crypto"`
}

// DefaultConfig leaves the paths empty so that they follow XDG_DATA_HOME.
func DefaultConfig() (*Config, error) {
	return &Config{
		Backup: BackupConfig{Enabled: true, MaxKeep: 10, ThreadLimit: 1},
		Daemon: DaemonConfig{
			VaultLoadMode:      VaultLoadModeAuto,
			KeyringTimeout:     5,
			UnlockCacheMinutes: 15,
		},
		Unlock: UnlockConfig{
			Mode:              string(core.UnlockModeKeyring),
			KeyringCollection: keystore.DefaultCollection,
		},
		Crypto: CryptoConfig{Suite: vaultcrypto.DefaultSuiteName},
	}, nil
}

// VaultPath is the vault used when a client selects none: SHIELD_VAULT_PATH,
// then vault.storage_dir, then the XDG data directory.
func (c *Config) VaultPath() (string, error) {
	configured := os.Getenv(core.EnvVaultPath)
	if configured == "" {
		configured = c.Vault.StorageDir
	}
	if configured == "" {
		return utils.GetDataPath()
	}
	path, err := utils.ExpandPath(configured)
	if err != nil {
		return "", err
	}
	if info, err := os.Stat(path); err == nil && info.IsDir() {
		path = filepath.Join(path, "keys.vault")
	}
	return path, nil
}

// BackupDir keeps the backups of the default vault in backup.dir. Any other vault
// keeps them beside itself.
func (c *Config) BackupDir(vaultPath string, isDefault bool) (string, error) {
	switch {
	case !isDefault:
		return vaultPath + ".backups", nil
	case c.Backup.Dir != "":
		return utils.ExpandPath(c.Backup.Dir)
	}
	return filepath.Join(filepath.Dir(vaultPath), ".snapshots"), nil
}

// MaxAutomaticBackups is zero when automatic backups are disabled.
func (c *Config) MaxAutomaticBackups() int {
	if !c.Backup.Enabled {
		return 0
	}
	return c.Backup.MaxKeep
}

func LoadConfig(configDir string) (*Config, error) {
	cfg, err := DefaultConfig()
	if err != nil {
		return nil, err
	}

	configPath := filepath.Join(configDir, "config.toml")

	if _, err := os.Stat(configPath); os.IsNotExist(err) {
		if err := os.MkdirAll(configDir, 0o700); err != nil {
			return nil, err
		}
		data, err := toml.Marshal(cfg)
		if err != nil {
			return nil, err
		}
		if err := os.WriteFile(configPath, data, 0o600); err != nil {
			return nil, err
		}
		return cfg, nil
	}
	data, err := os.ReadFile(configPath)
	if err != nil {
		return nil, err
	}
	if err := toml.Unmarshal(data, cfg); err != nil {
		return nil, err
	}
	if _, err := core.ParseUnlockMode(cfg.Unlock.Mode); err != nil {
		return nil, fmt.Errorf("unlock.mode: %w", err)
	}
	if _, err := vaultcrypto.ByName(cfg.Crypto.Suite); err != nil {
		return nil, fmt.Errorf("crypto.suite: %w", err)
	}
	return cfg, nil
}
