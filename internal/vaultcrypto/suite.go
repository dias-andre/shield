package vaultcrypto

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/hkdf"
	"crypto/mlkem"
	"crypto/sha512"
	"errors"
	"fmt"
)

// SuiteID identifies a suite in the vault header. Never reuse a value.
type SuiteID uint8

const (
	SuiteAES256GCM      SuiteID = 1
	SuiteMLKEM1024      SuiteID = 2
	DefaultSuiteName            = "mlkem1024-aes256gcm"
	aeadKeySize                 = 32
	mlkemSeedSize               = mlkem.SeedSize
	mlkemCiphertextSize         = mlkem.CiphertextSize1024
)

// ErrAuthentication means the key is wrong or the data was modified.
var ErrAuthentication = errors.New("message authentication failed")

// Suite is an encryption provider. Seal and Open authenticate aad, which is not
// part of the output.
type Suite interface {
	ID() SuiteID
	Name() string
	Seal(masterKey, aad, plaintext []byte) ([]byte, error)
	Open(masterKey, aad, sealed []byte) ([]byte, error)
}

var suites = []Suite{aesSuite{}, mlkemSuite{}}

func ByID(id SuiteID) (Suite, error) {
	for _, suite := range suites {
		if suite.ID() == id {
			return suite, nil
		}
	}
	return nil, fmt.Errorf("unsupported encryption suite %d", id)
}

// ByName resolves a configured suite name. Empty selects the default.
func ByName(name string) (Suite, error) {
	if name == "" {
		name = DefaultSuiteName
	}
	for _, suite := range suites {
		if suite.Name() == name {
			return suite, nil
		}
	}
	return nil, fmt.Errorf("unknown encryption suite %q", name)
}

// aesSuite encrypts with AES-256-GCM under a key derived from the master key.
type aesSuite struct{}

func (aesSuite) ID() SuiteID  { return SuiteAES256GCM }
func (aesSuite) Name() string { return "aes256gcm" }

func (aesSuite) aead(masterKey []byte) (cipher.AEAD, error) {
	key, err := hkdf.Key(sha512.New, masterKey, nil, "shield/v1/aes256gcm", aeadKeySize)
	if err != nil {
		return nil, err
	}
	defer clear(key)
	return newGCM(key)
}

func (s aesSuite) Seal(masterKey, aad, plaintext []byte) ([]byte, error) {
	aead, err := s.aead(masterKey)
	if err != nil {
		return nil, err
	}
	return aead.Seal(nil, nil, plaintext, aad), nil
}

func (s aesSuite) Open(masterKey, aad, sealed []byte) ([]byte, error) {
	aead, err := s.aead(masterKey)
	if err != nil {
		return nil, err
	}
	return open(aead, aad, sealed)
}

// mlkemSuite is a hybrid of ML-KEM-1024 (FIPS 203) and the master key. Every
// write encapsulates a fresh secret to a key pair derived from the master key,
// and the AES-256-GCM key depends on both, so it is never weaker than aesSuite.
type mlkemSuite struct{}

func (mlkemSuite) ID() SuiteID  { return SuiteMLKEM1024 }
func (mlkemSuite) Name() string { return DefaultSuiteName }

func (mlkemSuite) decapsulationKey(masterKey []byte) (*mlkem.DecapsulationKey1024, error) {
	seed, err := hkdf.Key(sha512.New, masterKey, nil, "shield/v1/mlkem1024/seed", mlkemSeedSize)
	if err != nil {
		return nil, err
	}
	defer clear(seed)
	return mlkem.NewDecapsulationKey1024(seed)
}

func (mlkemSuite) aead(masterKey, shared, kemCiphertext []byte) (cipher.AEAD, error) {
	info := "shield/v1/mlkem1024/aead" + string(kemCiphertext)
	key, err := hkdf.Key(sha512.New, shared, masterKey, info, aeadKeySize)
	if err != nil {
		return nil, err
	}
	defer clear(key)
	return newGCM(key)
}

// Seal returns the ML-KEM ciphertext followed by the AES-GCM output.
func (s mlkemSuite) Seal(masterKey, aad, plaintext []byte) ([]byte, error) {
	dk, err := s.decapsulationKey(masterKey)
	if err != nil {
		return nil, err
	}
	shared, kemCiphertext := dk.EncapsulationKey().Encapsulate()
	defer clear(shared)
	aead, err := s.aead(masterKey, shared, kemCiphertext)
	if err != nil {
		return nil, err
	}
	return aead.Seal(kemCiphertext, nil, plaintext, aad), nil
}

func (s mlkemSuite) Open(masterKey, aad, sealed []byte) ([]byte, error) {
	if len(sealed) < mlkemCiphertextSize {
		return nil, ErrAuthentication
	}
	kemCiphertext := sealed[:mlkemCiphertextSize]
	dk, err := s.decapsulationKey(masterKey)
	if err != nil {
		return nil, err
	}
	shared, err := dk.Decapsulate(kemCiphertext)
	if err != nil {
		return nil, ErrAuthentication
	}
	defer clear(shared)
	aead, err := s.aead(masterKey, shared, kemCiphertext)
	if err != nil {
		return nil, err
	}
	return open(aead, aad, sealed[mlkemCiphertextSize:])
}

// newGCM returns an AEAD that generates a random nonce and prefixes it to the
// ciphertext.
func newGCM(key []byte) (cipher.AEAD, error) {
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	return cipher.NewGCMWithRandomNonce(block)
}

func open(aead cipher.AEAD, aad, sealed []byte) ([]byte, error) {
	plaintext, err := aead.Open(nil, nil, sealed, aad)
	if err != nil {
		return nil, ErrAuthentication
	}
	return plaintext, nil
}
