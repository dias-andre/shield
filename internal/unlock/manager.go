// Package unlock creates, opens, migrates and restores vaults according to their
// unlock mode.
package unlock

import (
	"errors"
	"fmt"
	"os"
	"sync"

	"github.com/dias-andre/shield/internal/adapters"
	"github.com/dias-andre/shield/internal/backup"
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
	mu      sync.Mutex
	vault   *services.VaultService
	keys    keystore.Store
	legacy  migrations.KeySource
	reader  *migrations.Reader
	backups *backup.Store
	options Options
}

func NewManager(vault *services.VaultService, keys keystore.Store, legacy migrations.KeySource, backups *backup.Store, options Options) *Manager {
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
		vault:   vault,
		keys:    keys,
		legacy:  legacy,
		reader:  migrations.NewReader(vault.Crypto(), keys, legacy),
		backups: backups,
		options: options,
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
		return nil, fmt.Errorf("cannot initialize vault: %s", info.Compatibility)
	}
	if err := core.ValidatePIN(pin, m.modeOrDefault(mode)); err != nil {
		return nil, err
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
	if err := core.ValidatePIN(pin, m.modeOrDefault(mode)); err != nil {
		return nil, err
	}
	result := &Result{FromVersion: info.Version}
	if info.Exists {
		if result.BackupPath, err = m.preserve(backup.Reset); err != nil {
			return nil, err
		}
	}
	vault := core.NewVault()
	if result.Open, err = m.write(&vault, pin, mode); err != nil {
		return nil, fmt.Errorf("create replacement vault: %w", err)
	}
	return result, nil
}

// Unlock opens the vault. Older formats are migrated, keeping their protection,
// and a requested mode that differs re-encrypts the vault. The previous file is
// preserved in both cases.
func (m *Manager) Unlock(pin []byte, requested core.UnlockMode) (*Result, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	info, err := m.vault.InspectVault()
	if err != nil {
		return nil, err
	}
	switch {
	case info.Compatibility == services.VaultAbsent:
		return nil, fmt.Errorf("no vault exists; initialize it first")
	case info.Compatibility == services.VaultCompatible:
		return m.unlockCurrent(info, pin, requested)
	case info.Compatibility.NeedsMigration():
		return m.migrate(info, pin, requested)
	}
	return nil, fmt.Errorf("cannot open the vault (%s): %s", info.Compatibility, info.Reason)
}

func (m *Manager) unlockCurrent(info services.VaultInfo, pin []byte, requested core.UnlockMode) (*Result, error) {
	opened, err := m.openCurrent(m.vault, info, pin)
	if err != nil {
		return nil, err
	}
	result := &Result{Open: opened, FromVersion: info.Version}
	if requested == "" || requested == opened.Mode {
		return result, nil
	}
	fail := func(err error) (*Result, error) {
		opened.Close()
		return nil, fmt.Errorf("convert vault to %s mode: %w", requested, err)
	}
	// Dropping the key share leaves the PIN as the only protection.
	if requested == core.UnlockModePIN {
		if err := core.ValidatePIN(pin, requested); err != nil {
			return fail(err)
		}
	}
	if result.BackupPath, err = m.preserve(backup.ModeChange); err != nil {
		return fail(err)
	}
	if result.Open, err = m.write(opened.Vault, pin, requested); err != nil {
		return fail(err)
	}
	opened.WipeKey()
	return result, nil
}

func (m *Manager) migrate(info services.VaultInfo, pin []byte, requested core.UnlockMode) (*Result, error) {
	vault, err := m.readOld(m.vault, info, pin, nil)
	if err != nil {
		return nil, fmt.Errorf("could not open the old vault; it was left intact: %w", err)
	}
	defer func() {
		if vault != nil {
			vault.Erase()
		}
	}()

	mode := info.Mode
	if requested != "" {
		mode = requested
	}
	// Master-key vaults had no PIN, so this one is being chosen now.
	chosen := info.Compatibility == services.VaultLegacy
	if chosen || mode == core.UnlockModePIN && info.Mode != core.UnlockModePIN {
		if err := core.ValidatePIN(pin, mode); err != nil {
			return nil, err
		}
	}
	preserved, err := m.preserve(backup.Migration)
	if err != nil {
		return nil, err
	}
	opened, err := m.write(vault, pin, mode)
	if err != nil {
		return nil, fmt.Errorf("write migrated vault: %w", err)
	}
	vault = nil // now owned by opened
	return &Result{Open: opened, FromVersion: info.Version, BackupPath: preserved}, nil
}

func (m *Manager) openCurrent(source *services.VaultService, info services.VaultInfo, pin []byte) (*services.OpenVault, error) {
	var share []byte
	if info.Mode == core.UnlockModeKeyring {
		var err error
		if share, err = keystore.LoadShare(m.keys, keystore.ShareName(info.VaultID)); err != nil {
			return nil, fmt.Errorf("this vault cannot be opened without its keyring key: %w", err)
		}
		defer clear(share)
	}
	opened, err := source.OpenCurrent(pin, share)
	return opened, explain(err, info.Mode)
}

func (m *Manager) readOld(source *services.VaultService, info services.VaultInfo, pin, share []byte) (*core.Vault, error) {
	data, err := source.Load()
	if err != nil {
		return nil, err
	}
	vault, err := m.reader.Read(data, info, pin, share)
	return vault, explain(err, info.Mode)
}

func explain(err error, mode core.UnlockMode) error {
	switch {
	case !errors.Is(err, services.ErrDecryptionFailed):
		return err
	case mode == core.UnlockModeKeyring:
		return fmt.Errorf("wrong PIN, damaged vault, or the keyring key does not match it: %w", err)
	}
	return fmt.Errorf("wrong PIN or damaged vault: %w", err)
}

// Export returns a copy of the vault that opens with exportPIN alone, so it can
// be moved to a machine that has none of this one's keyring items. The vault on
// disk, its key share and the unlocked session are not touched, and the copy is a
// vault of its own (new salt and identifier). pin opens the vault being exported;
// only vaults in the current format are exported, older ones must be unlocked
// first so that they are migrated.
func (m *Manager) Export(pin, exportPIN []byte) ([]byte, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	info, err := m.vault.InspectVault()
	if err != nil {
		return nil, err
	}
	switch {
	case info.Compatibility == services.VaultAbsent:
		return nil, fmt.Errorf("no vault exists; initialize it first")
	case info.Compatibility != services.VaultCompatible:
		return nil, fmt.Errorf("cannot export the vault (%s): unlock it first so that it is migrated to the current format", info.Compatibility)
	}
	// The copy has no second factor, so its PIN must be strong enough alone.
	if err := core.ValidatePIN(exportPIN, core.UnlockModePIN); err != nil {
		return nil, err
	}
	opened, err := m.openCurrent(m.vault, info, pin)
	if err != nil {
		return nil, err
	}
	defer opened.Close()
	header, err := vaultfile.NewHeader(m.options.Suite.ID(), core.UnlockModePIN, m.options.Params)
	if err != nil {
		return nil, err
	}
	return m.vault.SealCurrent(opened.Vault, header, exportPIN, nil)
}

// ExportRaw returns the encrypted file as it is.
func (m *Manager) ExportRaw() ([]byte, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.vault.Load()
}

// Backup is a preserved copy of the vault and how it is protected.
type Backup struct {
	backup.Info
	Version string
	Mode    core.UnlockMode
}

func (m *Manager) Backups() ([]Backup, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	all, err := m.backups.List()
	if err != nil {
		return nil, err
	}
	out := make([]Backup, 0, len(all))
	for _, info := range all {
		source := m.source(info.Path)
		details, err := source.InspectVault()
		if err != nil {
			details = services.VaultInfo{}
		}
		out = append(out, Backup{Info: info, Version: details.Version, Mode: details.Mode})
	}
	return out, nil
}

// BackupDir is where new backups are written.
func (m *Manager) BackupDir() string { return m.backups.Dir() }

func (m *Manager) CreateBackup() (Backup, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	info, err := m.backups.Create(backup.Manual)
	if err != nil {
		return Backup{}, err
	}
	details, err := m.vault.InspectVault()
	return Backup{Info: info, Version: details.Version, Mode: details.Mode}, err
}

// Restore replaces the vault with a backup, after checking that the backup can
// be opened. The replaced vault is preserved and its path returned.
func (m *Manager) Restore(name string, pin []byte) (string, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	chosen, err := m.backups.Find(name)
	if err != nil {
		return "", err
	}
	source := m.source(chosen.Path)
	info, err := source.InspectVault()
	if err != nil {
		return "", err
	}

	// rewrite is set when the backup depends on a key that is no longer in the
	// keyring and therefore cannot be copied as it is.
	var rewrite *core.Vault
	switch {
	case info.Compatibility == services.VaultCompatible:
		opened, err := m.openCurrent(source, info, pin)
		if err != nil {
			return "", err
		}
		opened.Close()
	case info.Compatibility.NeedsMigration():
		vault, err := m.readOld(source, info, pin, nil)
		// Earlier releases replaced key-a on reset and saved the old one in a
		// file next to the backup.
		if err != nil && info.Compatibility == services.VaultHybridMigration {
			if share, readErr := os.ReadFile(chosen.Path + ".key-a"); readErr == nil && len(share) == keystore.ShareSize {
				defer clear(share)
				if vault, err = m.readOld(source, info, pin, share); err == nil {
					rewrite = vault
				}
			}
		}
		if err != nil {
			return "", err
		}
		defer vault.Erase()
	default:
		return "", fmt.Errorf("backup %q cannot be restored: %s: %s", name, info.Compatibility, info.Reason)
	}

	data, err := source.Load()
	if err != nil {
		return "", err
	}
	var preserved string
	exists, err := m.vault.InspectVault()
	if err != nil {
		return "", err
	}
	if exists.Exists {
		if preserved, err = m.preserve(backup.Restore); err != nil {
			return "", err
		}
	}
	if rewrite != nil {
		opened, err := m.write(rewrite, pin, core.UnlockModeKeyring)
		if err != nil {
			return "", err
		}
		opened.WipeKey()
		return preserved, nil
	}
	return preserved, m.vault.Replace(data)
}

func (m *Manager) source(path string) *services.VaultService {
	service := services.NewVaultService(m.vault.Crypto(), adapters.NewFileSystemStorage(path))
	return &service
}

func (m *Manager) preserve(reason string) (string, error) {
	info, err := m.backups.Create(reason)
	if err != nil {
		return "", fmt.Errorf("preserve existing vault: %w", err)
	}
	return info.Path, nil
}

// BeforeChange makes the automatic backup that precedes an entry change.
func (m *Manager) BeforeChange() error { return m.backups.BeforeChange() }

func (m *Manager) modeOrDefault(mode core.UnlockMode) core.UnlockMode {
	if mode == "" {
		return m.options.DefaultMode
	}
	return mode
}

// write stores vault as a new format 0.5 file. A keyring vault gets its own key
// share, saved and verified before the file is replaced; the atomic replacement
// is the only point at which the vault changes.
func (m *Manager) write(vault *core.Vault, pin []byte, mode core.UnlockMode) (*services.OpenVault, error) {
	mode = m.modeOrDefault(mode)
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
