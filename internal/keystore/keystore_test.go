package keystore_test

import (
	"bytes"
	"errors"
	"testing"

	"github.com/dias-andre/shield/internal/keystore"
	"github.com/dias-andre/shield/internal/keystore/keystoretest"
)

func TestCreateShareNeverOverwrites(t *testing.T) {
	store := &keystoretest.Memory{}
	first, err := keystore.CreateShare(store, "key-a")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := keystore.CreateShare(store, "key-a"); !errors.Is(err, keystore.ErrExists) {
		t.Fatalf("second create: %v", err)
	}
	stored, err := keystore.EnsureShare(store, "key-a")
	if err != nil || !bytes.Equal(stored, first) {
		t.Fatalf("share changed: %v", err)
	}
}

func TestInvalidShareIsReportedNotReplaced(t *testing.T) {
	store := &keystoretest.Memory{}
	if err := store.Set("key-a", []byte("short")); err != nil {
		t.Fatal(err)
	}
	for name, load := range map[string]func(keystore.Store, string) ([]byte, error){
		"load": keystore.LoadShare, "ensure": keystore.EnsureShare,
	} {
		if _, err := load(store, "key-a"); !errors.Is(err, keystore.ErrInvalidShare) {
			t.Errorf("%s: %v", name, err)
		}
	}
	if kept, _ := store.Get("key-a"); string(kept) != "short" {
		t.Fatalf("invalid share was modified: %q", kept)
	}
}

func TestShareFailures(t *testing.T) {
	if _, err := keystore.LoadShare(&keystoretest.Memory{}, "key-a"); !errors.Is(err, keystore.ErrNotFound) {
		t.Errorf("missing share: %v", err)
	}

	unreachable := &keystoretest.Memory{GetErr: keystore.ErrUnavailable}
	if _, err := keystore.EnsureShare(unreachable, "key-a"); !errors.Is(err, keystore.ErrUnavailable) {
		t.Errorf("unavailable keyring: %v", err)
	}

	readOnly := &keystoretest.Memory{SetErr: keystore.ErrUnavailable}
	if _, err := keystore.CreateShare(readOnly, "key-a"); !errors.Is(err, keystore.ErrUnavailable) {
		t.Errorf("failed save: %v", err)
	}

	lossy := &keystoretest.Memory{Corrupt: true}
	if _, err := keystore.CreateShare(lossy, "key-a"); err == nil {
		t.Error("a keyring that altered the share was accepted")
	}
	if names := lossy.Names(); len(names) != 0 {
		t.Errorf("unverified share left behind: %v", names)
	}
}
