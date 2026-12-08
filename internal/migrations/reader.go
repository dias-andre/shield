// Package migrations reads vaults written in formats older than the current one.
// It never writes: the caller stores the result in the current format.
//
//	unversioned, 0.1, 0.2  AES-256-GCM with a master key kept in the keyring
//	0.3                    key derived from the PIN alone
//	0.4                    PIN combined with the shared keyring item key-a
package migrations

import (
	"bytes"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"

	"github.com/dias-andre/shield/internal/core"
	"github.com/dias-andre/shield/internal/keystore"
	"github.com/dias-andre/shield/internal/services"
	"golang.org/x/crypto/argon2"
)

// KeySource reads the master key of formats older than 0.3.
type KeySource interface {
	GetKey() ([]byte, error)
}

type Reader struct {
	crypto core.EncryptorPort
	keys   keystore.Store
	legacy KeySource
}

func NewReader(crypto core.EncryptorPort, keys keystore.Store, legacy KeySource) *Reader {
	return &Reader{crypto: crypto, keys: keys, legacy: legacy}
}

// Read decrypts an old vault file. keyShare overrides the keyring's key-a for
// format 0.4 and is otherwise nil. Master-key formats do not use the PIN.
func (r *Reader) Read(data []byte, info services.VaultInfo, pin, keyShare []byte) (*core.Vault, error) {
	var key, sealed []byte
	var err error
	switch info.Compatibility {
	case services.VaultHybridMigration:
		key, sealed, err = r.hybridKey(data, pin, keyShare)
	case services.VaultPINMigration:
		if len(data) < 23 {
			return nil, services.ErrBrokenVault
		}
		key, sealed = pinKey(pin, data[7:23]), data[23:]
	case services.VaultLegacy:
		key, sealed, err = r.masterKey(data)
	default:
		return nil, fmt.Errorf("no migration path registered for vault %s (%s)", info.Version, info.Compatibility)
	}
	if err != nil {
		return nil, err
	}
	defer clear(key)

	plaintext, err := r.crypto.Decrypt(sealed, key)
	if err != nil {
		return nil, errors.Join(services.ErrDecryptionFailed, err)
	}
	defer clear(plaintext)
	vault := core.NewVault()
	if err := json.Unmarshal(plaintext, &vault); err != nil {
		return nil, err
	}
	return &vault, nil
}

func (r *Reader) hybridKey(data, pin, keyShare []byte) ([]byte, []byte, error) {
	if len(data) < 23 {
		return nil, nil, services.ErrBrokenVault
	}
	if keyShare == nil {
		share, err := keystore.LoadShare(r.keys, keystore.LegacyShareName)
		if err != nil {
			return nil, nil, fmt.Errorf("this vault cannot be opened without its keyring key: %w", err)
		}
		defer clear(share)
		keyShare = share
	}
	stretched := pinKey(pin, data[7:23])
	defer clear(stretched)
	mac := hmac.New(sha256.New, keyShare)
	mac.Write([]byte("shield-vault-master-key-v1\x00"))
	mac.Write(stretched)
	return mac.Sum(nil), data[23:], nil
}

// pinKey uses the fixed Argon2id costs of formats 0.3 and 0.4.
func pinKey(pin, salt []byte) []byte {
	return argon2.IDKey(pin, salt, 3, 64*1024, 2, 32)
}

func (r *Reader) masterKey(data []byte) ([]byte, []byte, error) {
	if r.legacy == nil {
		return nil, nil, fmt.Errorf("legacy master-key source is unavailable")
	}
	key, err := r.legacy.GetKey()
	if err != nil {
		return nil, nil, fmt.Errorf("load legacy master key: %w", err)
	}
	if len(key) == 0 {
		return nil, nil, fmt.Errorf("legacy master key not found in Secret Service")
	}
	// Unversioned files hold only the nonce and ciphertext.
	if bytes.HasPrefix(data, []byte("SHLD")) {
		if len(data) < 7 {
			return nil, nil, services.ErrBrokenVault
		}
		data = data[7:]
	}
	return key, data, nil
}
