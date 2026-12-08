// Package keystore is the only place where shield talks to the OS keyring.
package keystore

import (
	"bytes"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
)

const (
	// ShareSize is the length of the secret a keyring item holds.
	ShareSize = 32
	// LegacyShareName is the single item shared by every format 0.4 vault. Newer
	// vaults each own the item named by ShareName.
	LegacyShareName = "key-a"
)

var (
	ErrNotFound     = errors.New("keyring item not found")
	ErrUnavailable  = errors.New("Secret Service unavailable")
	ErrExists       = errors.New("keyring item already exists")
	ErrInvalidShare = errors.New("keyring item is not a valid key share")
)

// Store keeps named secrets. Get returns ErrNotFound for a missing item, and
// any other error means the keyring could not be queried.
type Store interface {
	Get(name string) ([]byte, error)
	Set(name string, secret []byte) error
	Remove(name string) error
}

// ShareName is the item holding the key share of one vault, so that creating or
// resetting a vault never touches the key of another.
func ShareName(vaultID []byte) string {
	return LegacyShareName + "/" + hex.EncodeToString(vaultID)
}

// LoadShare returns an existing key share and never modifies the keyring.
func LoadShare(store Store, name string) ([]byte, error) {
	share, err := store.Get(name)
	if err != nil {
		return nil, fmt.Errorf("read key share %q: %w", name, err)
	}
	if len(share) != ShareSize {
		length := len(share)
		clear(share)
		return nil, fmt.Errorf("key share %q has %d bytes, want %d: %w", name, length, ShareSize, ErrInvalidShare)
	}
	return share, nil
}

// CreateShare stores a new random key share. It refuses to overwrite an item and
// reads the share back, so a vault is never encrypted with a key that the
// keyring did not keep.
func CreateShare(store Store, name string) ([]byte, error) {
	existing, err := store.Get(name)
	if err == nil {
		clear(existing)
		return nil, fmt.Errorf("create key share %q: %w", name, ErrExists)
	}
	if !errors.Is(err, ErrNotFound) {
		return nil, fmt.Errorf("check key share %q: %w", name, err)
	}

	share := make([]byte, ShareSize)
	if _, err := rand.Read(share); err != nil {
		return nil, err
	}
	// The store gets its own copy: wiping ours must not wipe what it keeps.
	if err := store.Set(name, bytes.Clone(share)); err != nil {
		clear(share)
		return nil, fmt.Errorf("save key share %q: %w", name, err)
	}
	stored, err := LoadShare(store, name)
	defer clear(stored)
	if err == nil && !bytes.Equal(stored, share) {
		err = errors.New("the keyring returned a different value than the one saved")
	}
	if err != nil {
		clear(share)
		_ = store.Remove(name)
		return nil, fmt.Errorf("verify key share %q: %w", name, err)
	}
	return share, nil
}

// EnsureShare returns the key share, creating it only when it does not exist. An
// invalid item is reported rather than replaced.
func EnsureShare(store Store, name string) ([]byte, error) {
	share, err := LoadShare(store, name)
	if errors.Is(err, ErrNotFound) {
		return CreateShare(store, name)
	}
	return share, err
}
