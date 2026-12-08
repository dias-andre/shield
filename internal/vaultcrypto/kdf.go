// Package vaultcrypto provides the key derivation and the encryption suites of
// the vault file.
package vaultcrypto

import (
	"crypto/hkdf"
	"crypto/sha512"
	"errors"
	"fmt"

	"golang.org/x/crypto/argon2"
)

const (
	// MasterKeySize is the length of the key derived from the unlock factors.
	MasterKeySize = 64
	// SaltSize is the length of the per-vault salt.
	SaltSize = 32
)

// Params are the Argon2id costs. They are stored with each vault.
type Params struct {
	Time    uint32
	Memory  uint32 // KiB
	Threads uint8
}

// DefaultParams is the second recommended option of RFC 9106.
func DefaultParams() Params { return Params{Time: 3, Memory: 64 * 1024, Threads: 4} }

// Validate bounds the costs, which are read from a file that may be tampered.
func (p Params) Validate() error {
	if p.Time < 1 || p.Time > 16 || p.Threads < 1 || p.Threads > 16 ||
		p.Memory < 8*uint32(p.Threads) || p.Memory > 1024*1024 {
		return fmt.Errorf("invalid Argon2id parameters: time=%d memory=%d threads=%d", p.Time, p.Memory, p.Threads)
	}
	return nil
}

// DeriveMasterKey stretches the PIN with Argon2id and, when a key share is
// given, binds the result to it. Both steps use primitives with a 256-bit
// margin against quantum search.
func DeriveMasterKey(pin, salt, keyShare []byte, params Params) ([]byte, error) {
	if len(pin) == 0 {
		return nil, errors.New("PIN cannot be empty")
	}
	if err := params.Validate(); err != nil {
		return nil, err
	}
	stretched := argon2.IDKey(pin, salt, params.Time, params.Memory, params.Threads, MasterKeySize)
	defer clear(stretched)
	// Distinct labels keep the two unlock modes from ever sharing a key.
	info := "shield/v1/master-key/pin"
	if keyShare != nil {
		info = "shield/v1/master-key/pin+keyring"
	}
	return hkdf.Key(sha512.New, stretched, keyShare, info, MasterKeySize)
}
