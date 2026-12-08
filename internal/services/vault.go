// Package services orchestrates the ports and adapters that back the shield vault.
package services

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"golang.org/x/crypto/argon2"
	"log/slog"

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

const (
	ShieldMajor byte = 0
	ShieldMinor byte = 1
	ShieldPatch byte = 0
)

type VaultCompatibility string

const (
	VaultAbsent       VaultCompatibility = "absent"
	VaultCompatible   VaultCompatibility = "compatible"
	VaultLegacy       VaultCompatibility = "legacy_migration_required"
	VaultPINMigration VaultCompatibility = "pin_format_migration_required"
	VaultUnsupported  VaultCompatibility = "unsupported_version"
	VaultInvalid      VaultCompatibility = "invalid"
)

type VaultInfo struct {
	Exists        bool
	Version       string
	Compatibility VaultCompatibility
	Reason        string
	// Mode and Suite are empty for formats older than 0.3.
	Mode  core.UnlockMode
	Suite string
	// VaultID is set only for the current format.
	VaultID []byte
}

// InspectVault checks existence, parses the on-disk header and determines whether
// this daemon can open the vault with the current PIN based format.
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
				return VaultInfo{Exists: true, Version: "legacy-unversioned", Compatibility: VaultLegacy, Reason: "unversioned vault requires legacy master-key migration"}, nil
			}
		}
		return VaultInfo{Exists: true, Compatibility: VaultInvalid, Reason: err.Error()}, nil
	}
	version := fmt.Sprintf("%d.%d.%d", raw.Version.Major, raw.Version.Minor, raw.Version.Patch)
	info := VaultInfo{Exists: true, Version: version}
	switch {
	case raw.Version == (core.SemVer{Major: vaultfile.Major, Minor: vaultfile.Minor, Patch: vaultfile.Patch}):
		return s.inspectCurrent(info)
	case raw.Version == (core.SemVer{Major: HybridFormatMajor, Minor: HybridFormatMinor}):
		info.Compatibility = VaultCompatible
		info.Mode = core.UnlockModeKeyring
		info.Suite = "aes256gcm"
	case raw.Version == (core.SemVer{Major: HybridFormatMajor, Minor: LegacyPINFormatMinor}):
		info.Compatibility = VaultPINMigration
		info.Mode = core.UnlockModePIN
		info.Reason = "PIN vault predates the Secret Service key share and requires migration"
	case raw.Version.Major == HybridFormatMajor && raw.Version.Minor < HybridFormatMinor:
		info.Compatibility = VaultLegacy
		info.Reason = "vault uses a legacy master-key format and requires migration"
	default:
		info.Compatibility = VaultUnsupported
		info.Reason = "vault format version is not supported by this daemon"
	}
	return info, nil
}

// Format 0.4 vaults stay readable and writable. Format 0.3 and older are only
// read, to be migrated to 0.4.
const (
	HybridFormatMajor           = 0
	HybridFormatMinor           = 4
	LegacyPINFormatMinor        = 3
	argonTime            uint32 = 3
	argonMemory          uint32 = 64 * 1024
	argonThreads         uint8  = 2
	argonKeyLen          uint32 = 32
)

func derivePINKey(pin []byte, salt []byte) []byte {
	return argon2.IDKey(pin, salt, argonTime, argonMemory, argonThreads, argonKeyLen)
}

func deriveVaultKey(pin, salt, keyShare []byte) ([]byte, error) {
	if len(keyShare) != 32 {
		return nil, fmt.Errorf("invalid Secret Service key share length")
	}
	pinKey := derivePINKey(pin, salt)
	defer zero(pinKey)
	mac := hmac.New(sha256.New, keyShare)
	_, _ = mac.Write([]byte("shield-vault-master-key-v1\x00"))
	_, _ = mac.Write(pinKey)
	return mac.Sum(nil), nil
}

// GetVaultWithPIN decrypts a version 0.4 vault using a key derived from its stored salt.
func (s *VaultService) GetVaultWithPIN(pin, keyShare []byte) (*core.Vault, []byte, error) {
	rawStorage, ok := s.storage.(core.SupportRawVault)
	if !ok {
		return nil, nil, fmt.Errorf("invalid storage system")
	}
	raw, err := rawStorage.LoadRawVault()
	if err != nil {
		return nil, nil, err
	}
	if raw.Version != (core.SemVer{Major: HybridFormatMajor, Minor: HybridFormatMinor}) {
		info, _ := s.InspectVault()
		return nil, nil, fmt.Errorf("cannot unlock vault format %s (%s): %s", info.Version, info.Compatibility, info.Reason)
	}
	key, err := deriveVaultKey(pin, raw.Salt[:], keyShare)
	if err != nil {
		return nil, nil, err
	}
	v, err := s.GetVault(key)
	if err != nil {
		zero(key)
		return nil, nil, err
	}
	return v, key, nil
}

// GetVaultWithLegacyPIN opens the intermediate 0.3 PIN-only format for migration.
func (s *VaultService) GetVaultWithLegacyPIN(pin []byte) (*core.Vault, error) {
	rawStorage, ok := s.storage.(core.SupportRawVault)
	if !ok {
		return nil, fmt.Errorf("invalid storage system")
	}
	raw, err := rawStorage.LoadRawVault()
	if err != nil {
		return nil, err
	}
	if raw.Version.Major != HybridFormatMajor || raw.Version.Minor != LegacyPINFormatMinor || raw.Version.Patch != 0 {
		return nil, fmt.Errorf("vault is not the legacy PIN-only format")
	}
	key := derivePINKey(pin, raw.Salt[:])
	defer zero(key)
	return s.GetVault(key)
}

// SaveVaultWithPIN writes a format 0.4 vault with a fresh salt. It is the target
// of the migrations from older formats.
func (s *VaultService) SaveVaultWithPIN(vault *core.Vault, pin, keyShare []byte) ([]byte, error) {
	var salt [16]byte
	if _, err := rand.Read(salt[:]); err != nil {
		return nil, err
	}
	key, err := deriveVaultKey(pin, salt[:], keyShare)
	if err != nil {
		return nil, err
	}
	data, err := json.Marshal(&vault)
	if err != nil {
		zero(key)
		return nil, err
	}
	defer zero(data)
	encrypted, err := s.crypto.Encrypt(data, key)
	if err != nil {
		zero(key)
		return nil, err
	}
	raw := &core.RawVault{Version: core.SemVer{Major: HybridFormatMajor, Minor: HybridFormatMinor}, Salt: salt}
	copy(raw.Nonce[:], encrypted[:12])
	raw.Ciphertext = append([]byte(nil), encrypted[12:]...)
	rawStorage, ok := s.storage.(core.SupportRawVault)
	if !ok {
		zero(key)
		return nil, fmt.Errorf("invalid storage system")
	}
	if err := rawStorage.SaveRawVault(raw); err != nil {
		zero(key)
		return nil, err
	}
	return key, nil
}

type MigrationResult struct {
	FromVersion string
	ToVersion   string
	BackupPath  string
	Vault       *core.Vault
	Key         []byte
}

// MigrateLegacyVault converts a legacy-key encrypted vault to the PIN format.
// The original file is preserved before it is replaced.
func (s *VaultService) MigrateVault(vault *core.Vault, pin, keyShare []byte, fromVersion string) (*MigrationResult, error) {
	info, err := s.InspectVault()
	if err != nil {
		return nil, err
	}
	if info.Compatibility != VaultLegacy && info.Compatibility != VaultPINMigration {
		return nil, fmt.Errorf("vault is not a migratable format: %s (%s)", info.Version, info.Compatibility)
	}
	backupStorage, ok := s.storage.(core.SupportVaultBackup)
	if !ok {
		return nil, fmt.Errorf("storage does not support safe migration backups")
	}
	backupPath, err := backupStorage.BackupVault()
	if err != nil {
		return nil, fmt.Errorf("preserve original vault: %w", err)
	}
	newKey, err := s.SaveVaultWithPIN(vault, pin, keyShare)
	if err != nil {
		return nil, fmt.Errorf("write migrated vault: %w (original preserved at %s)", err, backupPath)
	}
	// Re-open the just-written file before reporting success.
	verified, verifyKey, err := s.GetVaultWithPIN(pin, keyShare)
	zero(verifyKey)
	if err != nil {
		if restore, ok := s.storage.(core.SupportVaultRestore); ok {
			_ = restore.RestoreVaultBackup(backupPath)
		}
		return nil, fmt.Errorf("verify migrated vault: %w (original preserved at %s)", err, backupPath)
	}
	if fromVersion == "" {
		fromVersion = info.Version
	}
	return &MigrationResult{FromVersion: fromVersion, ToVersion: fmt.Sprintf("%d.%d.0", HybridFormatMajor, HybridFormatMinor), BackupPath: backupPath, Vault: verified, Key: newKey}, nil
}

func zero(b []byte) {
	for i := range b {
		b[i] = 0
	}
}

func (s *VaultService) GetVault(key []byte) (*core.Vault, error) {
	rawVaultStorage, ok := s.storage.(core.SupportRawVault)
	if !ok {
		return nil, fmt.Errorf("invalid storage system")
	}
	rawVault, err := rawVaultStorage.LoadRawVault()
	if err != nil {
		if errors.Is(err, core.ErrInvalidMagic) {
			result, err := s.storage.Load()
			if err != nil {
				return nil, errors.Join(ErrBrokenVault, core.ErrInvalidMagic, err)
			}
			slog.Info("deprecated unversioned vault format detected")
			rawVault, err = s.ParseBytesToRawVault(result)
			if err != nil {
				return nil, fmt.Errorf("failed to parse legacy vault format: %w", err)
			}
		} else {
			return nil, err
		}
	}
	encryptedSize := 12 + len(rawVault.Ciphertext)
	encryptedVault := make([]byte, 0, encryptedSize)
	encryptedVault = append(encryptedVault, rawVault.Nonce[:]...)
	encryptedVault = append(encryptedVault, rawVault.Ciphertext...)
	plaintext, err := s.crypto.Decrypt(encryptedVault, key)
	if err != nil {
		return nil, errors.Join(ErrDecryptionFailed, err)
	}
	defer zero(plaintext)

	var vault core.Vault
	err = json.Unmarshal(plaintext, &vault)
	if err != nil {
		return nil, err
	}
	return &vault, nil
}

func (s *VaultService) ParseBytesToRawVault(vaultInBytes []byte) (*core.RawVault, error) {
	realContentSize := len(vaultInBytes) - 12
	if realContentSize <= 0 {
		return nil, ErrBrokenVault
	}
	var raw core.RawVault
	raw.Version = core.SemVer{
		Major: ShieldMajor,
		Minor: ShieldMinor,
		Patch: ShieldPatch,
	}
	copy(raw.Nonce[:], vaultInBytes[:12])
	raw.Ciphertext = make([]byte, realContentSize)
	copy(raw.Ciphertext, vaultInBytes[12:])
	return &raw, nil
}

func (s *VaultService) InitVault() core.Vault {
	return core.NewVault()
}

func (s *VaultService) VaultExists() (bool, error) {
	return s.storage.VaultExists()
}

func (s *VaultService) BackupVault() (string, error) {
	backup, ok := s.storage.(core.SupportVaultBackup)
	if !ok {
		return "", fmt.Errorf("storage does not support vault backups")
	}
	return backup.BackupVault()
}

func (s *VaultService) RestoreVaultBackup(path string) error {
	restore, ok := s.storage.(core.SupportVaultRestore)
	if !ok {
		return fmt.Errorf("storage does not support vault backup restoration")
	}
	return restore.RestoreVaultBackup(path)
}

func NewVaultService(encryptor core.EncryptorPort, storage core.StoragePort) VaultService {
	return VaultService{
		storage: storage,
		crypto:  encryptor,
	}
}

func (s *VaultService) CheckVaultHealth() (bool, error) {
	vaultValidation := s.storage.ValidateVault()
	if vaultValidation != nil {
		return false, vaultValidation
	}
	if vaultSize := s.storage.GetVaultSize(); vaultSize <= s.crypto.GetMinimumVaultSize() {
		return false, fmt.Errorf("invalid vault size")
	}
	return true, nil
}

func (s *VaultService) CopyVault(dst *core.Vault, src *core.Vault) {
	*dst = *src
	if src.Entries != nil {
		dst.Entries = make(map[string]core.SSHEntry, len(src.Entries))
		for key, srcEntry := range src.Entries {
			dstEntry := srcEntry
			if dstEntry.AuthType == core.AuthMethodKey && srcEntry.PrivateKey != nil {
				dstEntry.PrivateKey = make([]byte, len(srcEntry.PrivateKey))
				copy(dstEntry.PrivateKey, srcEntry.PrivateKey)
			}
			dst.Entries[key] = dstEntry

		}
	}
}
