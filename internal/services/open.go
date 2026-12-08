package services

import (
	"crypto/sha256"
	"errors"
	"fmt"

	"github.com/dias-andre/shield/internal/core"
	"github.com/dias-andre/shield/internal/schema"
	"github.com/dias-andre/shield/internal/vaultcrypto"
	"github.com/dias-andre/shield/internal/vaultfile"
)

// ErrVaultChanged protects against encrypting with a key that no longer belongs
// to the file on disk, which would leave a vault nobody can open.
var ErrVaultChanged = errors.New("vault file changed on disk since it was unlocked; run `shield lock` and `shield unlock`")

// OpenVault is a decrypted vault together with what is needed to save it again.
type OpenVault struct {
	Vault *core.Vault
	Mode  core.UnlockMode

	key    []byte
	header vaultfile.Header
	// digest identifies the file contents the vault was read from or written to.
	digest [sha256.Size]byte
}

// Version is the file format of the vault.
func (o *OpenVault) Version() string {
	return fmt.Sprintf("%d.%d.%d", vaultfile.Major, vaultfile.Minor, vaultfile.Patch)
}

// WipeKey erases the key and keeps the entries.
func (o *OpenVault) WipeKey() {
	clear(o.key)
	o.key = nil
}

// Close erases the key and the entries.
func (o *OpenVault) Close() {
	o.WipeKey()
	if o.Vault != nil {
		o.Vault.Erase()
	}
}

func (s *VaultService) inspectCurrent(info VaultInfo) (VaultInfo, error) {
	header, _, _, err := s.ReadCurrent()
	if err != nil {
		info.Compatibility, info.Reason = VaultInvalid, err.Error()
		return info, nil
	}
	suite, err := vaultcrypto.ByID(header.Suite)
	if err != nil {
		info.Compatibility, info.Reason = VaultUnsupported, err.Error()
		return info, nil
	}
	info.Compatibility = VaultCompatible
	info.Mode, info.Suite, info.VaultID = header.Mode, suite.Name(), header.VaultID[:]
	return info, nil
}

// ReadCurrent loads a format 0.5 file.
func (s *VaultService) ReadCurrent() (vaultfile.Header, []byte, []byte, error) {
	data, err := s.storage.Load()
	if err != nil {
		return vaultfile.Header{}, nil, nil, err
	}
	header, sealed, err := vaultfile.Parse(data)
	return header, sealed, data, err
}

// OpenCurrent decrypts a format 0.5 vault. keyShare is nil in PIN mode.
func (s *VaultService) OpenCurrent(pin, keyShare []byte) (*OpenVault, error) {
	header, sealed, data, err := s.ReadCurrent()
	if err != nil {
		return nil, err
	}
	suite, key, err := deriveCurrent(header, pin, keyShare)
	if err != nil {
		return nil, err
	}
	plaintext, err := suite.Open(key, header.Marshal(), sealed)
	if err != nil {
		clear(key)
		return nil, errors.Join(ErrDecryptionFailed, err)
	}
	defer clear(plaintext)
	vault, err := schema.Decode(plaintext)
	if err != nil {
		clear(key)
		return nil, err
	}
	return &OpenVault{Vault: vault, Mode: header.Mode, key: key, header: header, digest: sha256.Sum256(data)}, nil
}

// WriteCurrent atomically replaces the vault file with vault in format 0.5. The
// new contents are decrypted once before the old file is touched.
func (s *VaultService) WriteCurrent(vault *core.Vault, header vaultfile.Header, pin, keyShare []byte) (*OpenVault, error) {
	opened, data, err := s.sealCurrent(vault, header, pin, keyShare)
	if err != nil {
		return nil, err
	}
	if err := s.storage.Save(data); err != nil {
		opened.WipeKey()
		return nil, err
	}
	opened.digest = sha256.Sum256(data)
	return opened, nil
}

// SealCurrent returns vault as the bytes of a format 0.5 file, without writing
// anything. vault stays with the caller and is not erased.
func (s *VaultService) SealCurrent(vault *core.Vault, header vaultfile.Header, pin, keyShare []byte) ([]byte, error) {
	opened, data, err := s.sealCurrent(vault, header, pin, keyShare)
	if err != nil {
		return nil, err
	}
	opened.WipeKey()
	return data, nil
}

func (s *VaultService) sealCurrent(vault *core.Vault, header vaultfile.Header, pin, keyShare []byte) (*OpenVault, []byte, error) {
	if (keyShare != nil) != (header.Mode == core.UnlockModeKeyring) {
		return nil, nil, fmt.Errorf("key share does not match unlock mode %q", header.Mode)
	}
	_, key, err := deriveCurrent(header, pin, keyShare)
	if err != nil {
		return nil, nil, err
	}
	opened := &OpenVault{Vault: vault, Mode: header.Mode, key: key, header: header}
	data, err := s.encode(opened)
	if err != nil {
		clear(key)
		return nil, nil, err
	}
	return opened, data, nil
}

// Save writes the entries back with the key the vault was opened with.
func (s *VaultService) Save(opened *OpenVault) error {
	current, err := s.storage.Load()
	if errors.Is(err, core.ErrVaultFileNotExists) {
		return ErrVaultChanged
	}
	if err != nil {
		return err
	}
	if sha256.Sum256(current) != opened.digest {
		return ErrVaultChanged
	}
	data, err := s.encode(opened)
	if err != nil {
		return err
	}
	if err := s.storage.Save(data); err != nil {
		return err
	}
	opened.digest = sha256.Sum256(data)
	return nil
}

func (s *VaultService) encode(opened *OpenVault) ([]byte, error) {
	plaintext, err := schema.Encode(opened.Vault)
	if err != nil {
		return nil, err
	}
	defer clear(plaintext)

	suite, err := vaultcrypto.ByID(opened.header.Suite)
	if err != nil {
		return nil, err
	}
	header := opened.header.Marshal()
	sealed, err := suite.Seal(opened.key, header, plaintext)
	if err != nil {
		return nil, err
	}
	check, err := suite.Open(opened.key, header, sealed)
	if err != nil {
		return nil, fmt.Errorf("verify encrypted vault: %w", err)
	}
	clear(check)
	return append(header, sealed...), nil
}

func deriveCurrent(header vaultfile.Header, pin, keyShare []byte) (vaultcrypto.Suite, []byte, error) {
	suite, err := vaultcrypto.ByID(header.Suite)
	if err != nil {
		return nil, nil, err
	}
	key, err := vaultcrypto.DeriveMasterKey(pin, header.Salt[:], keyShare, header.Params)
	return suite, key, err
}
