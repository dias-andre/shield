// Package migrations upgrades vaults written in formats older than 0.4.
package migrations

import (
	"fmt"

	"github.com/dias-andre/shield/internal/core"
	"github.com/dias-andre/shield/internal/keystore"
	"github.com/dias-andre/shield/internal/services"
)

// KeySource reads the master key of formats older than 0.3.
type KeySource interface {
	GetKey() ([]byte, error)
}

type Upgrader struct {
	vault  *services.VaultService
	keys   keystore.Store
	legacy KeySource
}

func NewUpgrader(vault *services.VaultService, keys keystore.Store, legacy KeySource) *Upgrader {
	return &Upgrader{vault: vault, keys: keys, legacy: legacy}
}

// Open decrypts an old vault without modifying it. Legacy master-key formats do
// not use the PIN.
func (u *Upgrader) Open(info services.VaultInfo, pin []byte) (vault *core.Vault, err error) {
	switch info.Compatibility {
	case services.VaultPINMigration:
		vault, err = u.vault.GetVaultWithLegacyPIN(pin)
	case services.VaultLegacy:
		vault, err = u.openWithMasterKey()
	default:
		return nil, fmt.Errorf("no migration path registered for vault %s (%s)", info.Version, info.Compatibility)
	}
	if err != nil {
		return nil, fmt.Errorf("could not open legacy vault; migration left the source intact: %w", err)
	}
	return vault, nil
}

// Upgrade rewrites an old vault in format 0.4, preserving the original file.
func (u *Upgrader) Upgrade(info services.VaultInfo, pin []byte) (*services.MigrationResult, error) {
	vault, err := u.Open(info, pin)
	if err != nil {
		return nil, err
	}
	defer vault.Erase()
	share, err := keystore.EnsureShare(u.keys, keystore.LegacyShareName)
	if err != nil {
		return nil, err
	}
	defer clear(share)
	return u.vault.MigrateVault(vault, pin, share, info.Version)
}

func (u *Upgrader) openWithMasterKey() (*core.Vault, error) {
	if u.legacy == nil {
		return nil, fmt.Errorf("legacy master-key source is unavailable")
	}
	key, err := u.legacy.GetKey()
	if err != nil {
		return nil, fmt.Errorf("load legacy master key: %w", err)
	}
	defer clear(key)
	if len(key) == 0 {
		return nil, fmt.Errorf("legacy master key not found in Secret Service")
	}
	return u.vault.GetVault(key)
}
