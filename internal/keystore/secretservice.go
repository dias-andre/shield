package keystore

import (
	"errors"
	"fmt"

	"github.com/99designs/keyring"
)

// DefaultCollection is the Secret Service collection holding key shares.
const DefaultCollection = "login"

// SecretService is the Store backed by the freedesktop Secret Service. It opens
// the keyring on each operation, so a keyring that starts after the daemon works
// without a restart.
type SecretService struct{ collection string }

func NewSecretService(collection string) *SecretService {
	if collection == "" {
		collection = DefaultCollection
	}
	return &SecretService{collection: collection}
}

func (s *SecretService) open() (keyring.Keyring, error) {
	ring, err := keyring.Open(keyring.Config{
		ServiceName:             "shield-cli",
		AllowedBackends:         []keyring.BackendType{keyring.SecretServiceBackend},
		LibSecretCollectionName: s.collection,
	})
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrUnavailable, err)
	}
	return ring, nil
}

func (s *SecretService) Get(name string) ([]byte, error) {
	ring, err := s.open()
	if err != nil {
		return nil, err
	}
	item, err := ring.Get(name)
	switch {
	case errors.Is(err, keyring.ErrKeyNotFound):
		return nil, fmt.Errorf("%w in collection %q", ErrNotFound, s.collection)
	case err != nil:
		return nil, fmt.Errorf("%w: %v", ErrUnavailable, err)
	}
	return item.Data, nil
}

func (s *SecretService) Set(name string, secret []byte) error {
	ring, err := s.open()
	if err != nil {
		return err
	}
	if err := ring.Set(keyring.Item{Key: name, Data: secret}); err != nil {
		return fmt.Errorf("%w: %v", ErrUnavailable, err)
	}
	return nil
}

func (s *SecretService) Remove(name string) error {
	ring, err := s.open()
	if err != nil {
		return err
	}
	if err := ring.Remove(name); err != nil && !errors.Is(err, keyring.ErrKeyNotFound) {
		return fmt.Errorf("%w: %v", ErrUnavailable, err)
	}
	return nil
}
