package core

import "errors"

var (
	ErrVaultFileNotExists = errors.New("vault file does not exist")
	ErrVaultFileCorrupted = errors.New("vault file corrupted or empty")
	ErrInvalidMagic       = errors.New("invalid vault magic")
	ErrMasterKeyNotFound  = errors.New("master key not found")
)

// VaultHealth is what can be checked of a vault file without its key.
type VaultHealth struct {
	SizeOK        bool
	FormatOK      bool
	PermissionsOK bool
}

type EncryptorPort interface {
	Encrypt(vault []byte, key []byte) ([]byte, error)
	Decrypt(data []byte, key []byte) ([]byte, error)
	GetMinimumVaultSize() int64
}

type StoragePort interface {
	Save(v []byte) error
	Load() ([]byte, error)
	VaultExists() (bool, error)
	CheckHealth() (VaultHealth, error)
	GetVaultSize() int64
}

type SupportRawVault interface {
	LoadRawVault() (*RawVault, error)
	SaveRawVault(*RawVault) error
}
