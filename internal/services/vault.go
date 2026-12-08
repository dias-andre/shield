// Package services orchestrates the ports and adapters that back the shield vault.
package services

import (
	"errors"
	"fmt"

	"github.com/dias-andre/shield/internal/core"
	"github.com/dias-andre/shield/internal/vaultfile"
)

type VaultService struct {
	storage core.StoragePort
	crypto  core.EncryptorPort
}

var (
	ErrDecryptionFailed = errors.New("vault decryption error")
	ErrBrokenVault      = errors.New("vault file is broken")
)

type VaultCompatibility string

const (
	VaultAbsent          VaultCompatibility = "absent"
	VaultCompatible      VaultCompatibility = "compatible"
	VaultLegacy          VaultCompatibility = "legacy_migration_required"
	VaultPINMigration    VaultCompatibility = "pin_format_migration_required"
	VaultHybridMigration VaultCompatibility = "hybrid_format_migration_required"
	VaultUnsupported     VaultCompatibility = "unsupported_version"
	VaultInvalid         VaultCompatibility = "invalid"
)

// NeedsMigration reports whether the vault is rewritten when unlocked.
func (c VaultCompatibility) NeedsMigration() bool {
	return c == VaultLegacy || c == VaultPINMigration || c == VaultHybridMigration
}

type VaultInfo struct {
	Exists        bool
	Version       string
	Compatibility VaultCompatibility
	Reason        string
	// Mode is how the existing file is protected.
	Mode core.UnlockMode
	// Suite and VaultID are set only for the current format.
	Suite   string
	VaultID []byte
}

// InspectVault checks existence, parses the on-disk header and determines whether
// this daemon can open the vault directly or has to migrate it.
func (s *VaultService) InspectVault() (VaultInfo, error) {
	exists, err := s.storage.VaultExists()
	if err != nil {
		return VaultInfo{}, fmt.Errorf("check vault existence: %w", err)
	}
	if !exists {
		return VaultInfo{Exists: false, Compatibility: VaultAbsent}, nil
	}
	rawStorage, ok := s.storage.(core.SupportRawVault)
	if !ok {
		return VaultInfo{Exists: true, Compatibility: VaultInvalid, Reason: "storage does not support versioned vaults"}, nil
	}
	raw, err := rawStorage.LoadRawVault()
	if err != nil {
		if errors.Is(err, core.ErrInvalidMagic) {
			legacyBytes, loadErr := s.storage.Load()
			if loadErr == nil && len(legacyBytes) > 12 {
				return VaultInfo{Exists: true, Version: "legacy-unversioned", Compatibility: VaultLegacy, Mode: core.UnlockModeKeyring, Reason: "unversioned vault requires legacy master-key migration"}, nil
			}
		}
		return VaultInfo{Exists: true, Compatibility: VaultInvalid, Reason: err.Error()}, nil
	}
	version := fmt.Sprintf("%d.%d.%d", raw.Version.Major, raw.Version.Minor, raw.Version.Patch)
	info := VaultInfo{Exists: true, Version: version}
	switch {
	case raw.Version == (core.SemVer{Major: vaultfile.Major, Minor: vaultfile.Minor, Patch: vaultfile.Patch}):
		return s.inspectCurrent(info)
	case raw.Version == (core.SemVer{Minor: 4}):
		info.Compatibility = VaultHybridMigration
		info.Mode = core.UnlockModeKeyring
		info.Reason = "format 0.4 vault requires migration"
	case raw.Version == (core.SemVer{Minor: 3}):
		info.Compatibility = VaultPINMigration
		info.Mode = core.UnlockModePIN
		info.Reason = "PIN vault predates the Secret Service key share and requires migration"
	case raw.Version.Major == 0 && raw.Version.Minor < 3:
		info.Compatibility, info.Mode = VaultLegacy, core.UnlockModeKeyring
		info.Reason = "vault uses a legacy master-key format and requires migration"
	default:
		info.Compatibility = VaultUnsupported
		info.Reason = "vault format version is not supported by this daemon"
	}
	return info, nil
}

func NewVaultService(encryptor core.EncryptorPort, storage core.StoragePort) VaultService {
	return VaultService{storage: storage, crypto: encryptor}
}

// Crypto is the cipher of the formats older than 0.5.
func (s *VaultService) Crypto() core.EncryptorPort { return s.crypto }

// Load returns the file contents.
func (s *VaultService) Load() ([]byte, error) { return s.storage.Load() }

// Replace atomically overwrites the file. The caller preserves the old one.
func (s *VaultService) Replace(data []byte) error { return s.storage.Save(data) }

// CheckVaultHealth checks the vault file without opening it.
func (s *VaultService) CheckVaultHealth() (core.VaultHealth, error) {
	health, err := s.storage.CheckHealth()
	health.SizeOK = health.SizeOK && s.storage.GetVaultSize() > s.crypto.GetMinimumVaultSize()
	return health, err
}
