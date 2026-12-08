package vaultcrypto

import (
	"bytes"
	"errors"
	"testing"
)

var testParams = Params{Time: 1, Memory: 64, Threads: 1}

func TestSuitesRoundTripAndDetectTampering(t *testing.T) {
	master := bytes.Repeat([]byte{7}, MasterKeySize)
	aad, plaintext := []byte("header"), []byte("a private key")
	for _, name := range []string{"aes256gcm", DefaultSuiteName} {
		t.Run(name, func(t *testing.T) {
			suite, err := ByName(name)
			if err != nil {
				t.Fatal(err)
			}
			if byID, err := ByID(suite.ID()); err != nil || byID.Name() != name {
				t.Fatalf("ByID: %v", err)
			}
			sealed, err := suite.Seal(master, aad, plaintext)
			if err != nil {
				t.Fatal(err)
			}
			again, _ := suite.Seal(master, aad, plaintext)
			if bytes.Equal(sealed, again) {
				t.Error("two seals of the same data are identical")
			}
			got, err := suite.Open(master, aad, sealed)
			if err != nil || !bytes.Equal(got, plaintext) {
				t.Fatalf("open: %q, %v", got, err)
			}

			wrongKey := bytes.Repeat([]byte{8}, MasterKeySize)
			if _, err := suite.Open(wrongKey, aad, sealed); !errors.Is(err, ErrAuthentication) {
				t.Errorf("wrong key: %v", err)
			}
			if _, err := suite.Open(master, []byte("other"), sealed); !errors.Is(err, ErrAuthentication) {
				t.Errorf("modified header: %v", err)
			}
			// first byte (KEM ciphertext or nonce) and last byte (tag)
			for _, i := range []int{0, len(sealed) - 1} {
				bad := bytes.Clone(sealed)
				bad[i] ^= 1
				if _, err := suite.Open(master, aad, bad); !errors.Is(err, ErrAuthentication) {
					t.Errorf("flipped byte %d: %v", i, err)
				}
			}
			if _, err := suite.Open(master, aad, sealed[:5]); !errors.Is(err, ErrAuthentication) {
				t.Errorf("truncated: %v", err)
			}
		})
	}
}

func TestDeriveMasterKeySeparatesInputs(t *testing.T) {
	salt := bytes.Repeat([]byte{1}, SaltSize)
	share := bytes.Repeat([]byte{2}, 32)
	derive := func(pin string, salt, share []byte, p Params) string {
		t.Helper()
		key, err := DeriveMasterKey([]byte(pin), salt, share, p)
		if err != nil || len(key) != MasterKeySize {
			t.Fatalf("derive: %v", err)
		}
		return string(key)
	}
	base := derive("pin", salt, share, testParams)
	if derive("pin", salt, share, testParams) != base {
		t.Fatal("derivation is not deterministic")
	}
	for name, other := range map[string]string{
		"pin":    derive("PIN", salt, share, testParams),
		"salt":   derive("pin", bytes.Repeat([]byte{3}, SaltSize), share, testParams),
		"share":  derive("pin", salt, bytes.Repeat([]byte{4}, 32), testParams),
		"mode":   derive("pin", salt, nil, testParams),
		"params": derive("pin", salt, share, Params{Time: 2, Memory: 64, Threads: 1}),
	} {
		if other == base {
			t.Errorf("changing the %s did not change the key", name)
		}
	}
	if _, err := DeriveMasterKey([]byte("pin"), salt, nil, Params{Time: 1, Memory: 1 << 30, Threads: 1}); err == nil {
		t.Error("excessive memory cost accepted")
	}
}
