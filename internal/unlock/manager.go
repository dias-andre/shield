// Package unlock creates, resets and opens vaults according to their unlock mode.
package unlock

import (
	"errors"
	"fmt"
	"sync"

	"github.com/dias-andre/shield/internal/core"
	"github.com/dias-andre/shield/internal/keystore"
	"github.com/dias-andre/shield/internal/migrations"
	"github.com/dias-andre/shield/internal/services"
	"github.com/dias-andre/shield/internal/vaultcrypto"
	"github.com/dias-andre/shield/internal/vaultfile"
)

// Options configure the vaults that are created or re-encrypted. Zero values
// select the defaults.
type Options struct {
	DefaultMode core.UnlockMode
	Suite       vaultcrypto.Suite
	Params      vaultcrypto.Params
}

type Manager struct {
	mu       sync.Mutex
	vault    *services.VaultService
	keys     keystore.Store
	legacy   migrations.KeySource
	upgrader *migrations.Upgrader
	options  Options
}

func NewManager(vault *services.VaultService, keys keystore.Store, legacy migrations.KeySource, options Options) *Manager {
	if options.DefaultMode == "" {
		options.DefaultMode = core.UnlockModeKeyring
	}
	if options.Suite == nil {
		options.Suite, _ = vaultcrypto.ByName("")
	}
	if options.Params == (vaultcrypto.Params{}) {
		options.Params = vaultcrypto.DefaultParams()
	}
	return &Manager{
		vault:    vault,
		keys:     keys,
		legacy:   legacy,
		upgrader: migrations.NewUpgrader(vault, keys, legacy),
		options:  options,
	}
}

// KeyStatus describes a secret in the keyring without exposing it.
type KeyStatus struct {
	Checked bool
	Exists  bool
	Valid   bool
	Error   string
}

type Inspection struct {
	Vault       services.VaultInfo
	DefaultMode core.UnlockMode
	// KeyShare refers to the item the current vault needs. Without a vault it
	// only reports whether the keyring is reachable, and it is not checked for
	// vaults that use no key share.
	KeyShare        KeyStatus
	LegacyMasterKey KeyStatus
}

func (m *Manager) Inspect() (Inspection, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	info, err := m.vault.InspectVault()
	if err != nil {
		return Inspection{}, err
	}
	out := Inspection{Vault: info, DefaultMode: m.options.DefaultMode}

	switch {
	case info.Compatibility == services.VaultUnsupported || info.Compatibility == services.VaultInvalid:
	case info.Compatibility == services.VaultCompatible && info.Mode == core.UnlockModePIN:
	default:
		share, err := m.keys.Get(shareName(info))
		out.KeyShare = KeyStatus{Checked: true, Exists: err == nil, Valid: len(share) == keystore.ShareSize}
		if err != nil && !errors.Is(err, keystore.ErrNotFound) {
			out.KeyShare.Error = err.Error()
		}
		clear(share)
	}

	if info.Compatibility == services.VaultLegacy && m.legacy != nil {
		key, err := m.legacy.GetKey()
		out.LegacyMasterKey = KeyStatus{Checked: true, Exists: len(key) > 0}
		if err != nil && !errors.Is(err, core.ErrMasterKeyNotFound) {
			out.LegacyMasterKey.Error = err.Error()
		}
		clear(key)
	}
	return out, nil
}

// Result is an unlocked vault. The caller owns Open and must close it.
type Result struct {
	Open        *services.OpenVault
	FromVersion string
	// BackupPath is set when an existing file was replaced.
	BackupPath string
}

// Create makes a new vault. An empty mode selects the configured default.
func (m *Manager) Create(pin []byte, mode core.UnlockMode) (*Result, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	info, err := m.vault.InspectVault()
	if err != nil {
		return nil, err
	}
	if info.Compatibility != services.VaultAbsent {
		return nil, fmt.Errorf("cannot initialize vault: %s (version %s): %s", info.Compatibility, info.Version, info.Reason)
	}
	vault := core.NewVault()
	opened, err := m.write(&vault, pin, mode)
	if err != nil {
		return nil, err
	}
	return &Result{Open: opened}, nil
}

// Reset replaces any vault with an empty one. The old file is preserved and no
// existing keyring item is changed, so the backup can still be opened.
func (m *Manager) Reset(pin []byte, mode core.UnlockMode) (*Result, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	info, err := m.vault.InspectVault()
	if err != nil {
		return nil, err
	}
	result := &Result{FromVersion: info.Version}
	if info.Exists {
		if result.BackupPath, err = m.vault.BackupVault(); err != nil {
			return nil, fmt.Errorf("preserve existing vault before reset: %w", err)
		}
	}
	vault := core.NewVault()
	if result.Open, err = m.write(&vault, pin, mode); err != nil {
		return nil, fmt.Errorf("create replacement vault: %w", err)
	}
	return result, nil
}

// Unlock opens the vault with its own mode, migrating old formats. A requested
// mode that differs re-encrypts the vault after it was opened, preserving the
// previous file.
func (m *Manager) Unlock(pin []byte, requested core.UnlockMode) (*Result, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	info, err := m.vault.InspectVault()
	if err != nil {
		return nil, err
	}
	result := &Result{FromVersion: info.Version}
	switch info.Compatibility {
	case services.VaultAbsent:
		return nil, fmt.Errorf("no vault exists; initialize it first")
	case services.VaultCompatible:
		result.Open, err = m.open(info, pin)
	case services.VaultPINMigration, services.VaultLegacy:
		// Going to PIN mode must not depend on the keyring, so it skips the
		// intermediate format.
		if requested == core.UnlockModePIN {
			return m.upgradeToPIN(info, pin)
		}
		result.Open, result.BackupPath, err = m.upgrade(info, pin)
	default:
		return nil, fmt.Errorf("cannot open vault %s (%s): %s", info.Version, info.Compatibility, info.Reason)
	}
	if err != nil {
		return nil, err
	}

	if requested == "" || requested == result.Open.Mode {
		return result, nil
	}
	if err := m.convert(result, pin, requested); err != nil {
		result.Open.Close()
		return nil, fmt.Errorf("convert vault to %s mode: %w", requested, err)
	}
	return result, nil
}

func (m *Manager) open(info services.VaultInfo, pin []byte) (*services.OpenVault, error) {
	var share []byte
	if info.Mode == core.UnlockModeKeyring {
		var err error
		if share, err = keystore.LoadShare(m.keys, shareName(info)); err != nil {
			return nil, fmt.Errorf("this vault cannot be opened without its keyring key: %w", err)
		}
		defer clear(share)
	}

	var opened *services.OpenVault
	var err error
	if info.VaultID != nil {
		opened, err = m.vault.OpenCurrent(pin, share)
	} else {
		opened, err = m.openHybrid(pin, share)
	}
	if errors.Is(err, services.ErrDecryptionFailed) {
		if share != nil {
			return nil, fmt.Errorf("wrong PIN, damaged vault, or the keyring key does not match it: %w", err)
		}
		return nil, fmt.Errorf("wrong PIN or damaged vault: %w", err)
	}
	return opened, err
}

func (m *Manager) openHybrid(pin, share []byte) (*services.OpenVault, error) {
	data, err := m.vault.Snapshot()
	if err != nil {
		return nil, err
	}
	vault, key, err := m.vault.GetVaultWithPIN(pin, share)
	if err != nil {
		return nil, err
	}
	return m.vault.AdoptHybrid(data, vault, key)
}

func (m *Manager) upgrade(info services.VaultInfo, pin []byte) (*services.OpenVault, string, error) {
	migrated, err := m.upgrader.Upgrade(info, pin)
	if err != nil {
		return nil, "", err
	}
	data, err := m.vault.Snapshot()
	if err != nil {
		return nil, "", err
	}
	opened, err := m.vault.AdoptHybrid(data, migrated.Vault, migrated.Key)
	return opened, migrated.BackupPath, err
}

func (m *Manager) upgradeToPIN(info services.VaultInfo, pin []byte) (*Result, error) {
	vault, err := m.upgrader.Open(info, pin)
	if err != nil {
		return nil, err
	}
	backup, err := m.vault.BackupVault()
	if err != nil {
		return nil, fmt.Errorf("preserve original vault: %w", err)
	}
	opened, err := m.write(vault, pin, core.UnlockModePIN)
	if err != nil {
		return nil, fmt.Errorf("write migrated vault: %w", err)
	}
	return &Result{Open: opened, FromVersion: info.Version, BackupPath: backup}, nil
}

func (m *Manager) convert(result *Result, pin []byte, mode core.UnlockMode) error {
	backup, err := m.vault.BackupVault()
	if err != nil {
		return fmt.Errorf("preserve original vault: %w", err)
	}
	next, err := m.write(result.Open.Vault, pin, mode)
	if err != nil {
		return err
	}
	result.Open.WipeKey()
	result.Open = next
	// An earlier migration backup holds the older file; keep reporting that one.
	if result.BackupPath == "" {
		result.BackupPath = backup
	}
	return nil
}

// write stores vault as a new format 0.5 file. A keyring vault gets its own key
// share, saved and verified before the file is replaced; the atomic replacement
// is the only point at which the vault changes.
func (m *Manager) write(vault *core.Vault, pin []byte, mode core.UnlockMode) (*services.OpenVault, error) {
	if mode == "" {
		mode = m.options.DefaultMode
	}
	header, err := vaultfile.NewHeader(m.options.Suite.ID(), mode, m.options.Params)
	if err != nil {
		return nil, err
	}
	var share []byte
	name := keystore.ShareName(header.VaultID[:])
	if mode == core.UnlockModeKeyring {
		if share, err = keystore.CreateShare(m.keys, name); err != nil {
			return nil, err
		}
		defer clear(share)
	}
	opened, err := m.vault.WriteCurrent(vault, header, pin, share)
	if err != nil && share != nil {
		_ = m.keys.Remove(name)
	}
	return opened, err
}

func shareName(info services.VaultInfo) string {
	if info.VaultID != nil {
		return keystore.ShareName(info.VaultID)
	}
	return keystore.LegacyShareName
}
