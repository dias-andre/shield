package unlock

import (
	"bytes"
	"errors"
	"testing"

	"github.com/dias-andre/shield/internal/core"
	"github.com/dias-andre/shield/internal/services"
	"github.com/dias-andre/shield/internal/vaultfile"
)

const exportSecret = "a long passphrase for the copy"

// keyedVault creates a keyring vault holding one entry with a private key.
func keyedVault(t *testing.T, f fixture) {
	t.Helper()
	result := ok(t)(f.Create([]byte(secret), keyring))
	defer result.Open.Close()
	result.Open.Vault.Entries["web"] = core.SSHEntry{Name: "web", Host: "web.test", User: "deploy", AuthType: core.AuthMethodKey, PrivateKey: []byte("PRIVATE KEY")}
	if err := f.service.Save(result.Open); err != nil {
		t.Fatal(err)
	}
}

func TestExportOpensOnAMachineWithoutTheKeyring(t *testing.T) {
	source := newFixture(t)
	keyedVault(t, source)
	original := source.read(t)
	sourceItems := source.keys.Names()
	if len(sourceItems) != 1 {
		t.Fatalf("source keyring items = %v", sourceItems)
	}

	exported, err := source.Export([]byte(secret), []byte(exportSecret))
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(source.read(t), original) {
		t.Fatal("exporting modified the vault file")
	}
	if names := source.keys.Names(); len(names) != 1 || names[0] != sourceItems[0] {
		t.Fatalf("exporting changed the keyring: %v", names)
	}

	// A different machine: empty keyring, only the exported file.
	elsewhere := newFixture(t)
	elsewhere.write(t, exported)
	result := ok(t)(elsewhere.Unlock([]byte(exportSecret), ""))
	defer result.Open.Close()
	if result.Open.Mode != pin {
		t.Fatalf("exported vault mode = %s, want pin", result.Open.Mode)
	}
	entry := result.Open.Vault.Entries["web"]
	if entry.Host != "web.test" || entry.User != "deploy" || !bytes.Equal(entry.PrivateKey, []byte("PRIVATE KEY")) {
		t.Fatalf("entry after export = %+v", entry)
	}
	if names := elsewhere.keys.Names(); len(names) != 0 {
		t.Fatalf("the exported vault touched the keyring: %v", names)
	}

	// The vault's own PIN does not open the copy, and the copy is not a keyring vault.
	if _, err := elsewhere.Unlock([]byte(secret), ""); !errors.Is(err, services.ErrDecryptionFailed) {
		t.Fatalf("original PIN on the copy: %v", err)
	}
}

func TestExportIsAVaultOfItsOwn(t *testing.T) {
	source := newFixture(t)
	keyedVault(t, source)
	exported, err := source.Export([]byte(secret), []byte(exportSecret))
	if err != nil {
		t.Fatal(err)
	}
	again, err := source.Export([]byte(secret), []byte(exportSecret))
	if err != nil {
		t.Fatal(err)
	}
	a, _, err := vaultfile.Parse(source.read(t))
	if err != nil {
		t.Fatal(err)
	}
	b, _, err := vaultfile.Parse(exported)
	if err != nil {
		t.Fatal(err)
	}
	c, _, err := vaultfile.Parse(again)
	if err != nil {
		t.Fatal(err)
	}
	if b.Mode != core.UnlockModePIN {
		t.Fatalf("mode = %s", b.Mode)
	}
	// A copy must not be linkable to its source, nor to other copies.
	if a.VaultID == b.VaultID || a.Salt == b.Salt || b.VaultID == c.VaultID || b.Salt == c.Salt {
		t.Fatal("exports share an identifier or salt")
	}
	if bytes.Equal(exported, again) {
		t.Fatal("two exports are identical")
	}
}

func TestExportRefusals(t *testing.T) {
	t.Run("a copy needs a strong PIN of its own", func(t *testing.T) {
		f := newFixture(t)
		keyedVault(t, f)
		_, err := f.Export([]byte(secret), []byte("too short pin"))
		if !errors.Is(err, core.ErrPINTooShort) {
			t.Fatalf("error = %v, want ErrPINTooShort", err)
		}
	})
	t.Run("wrong PIN", func(t *testing.T) {
		f := newFixture(t)
		keyedVault(t, f)
		before := f.read(t)
		_, err := f.Export([]byte("not the PIN of this vault"), []byte(exportSecret))
		if !errors.Is(err, services.ErrDecryptionFailed) {
			t.Fatalf("error = %v, want ErrDecryptionFailed", err)
		}
		if !bytes.Equal(f.read(t), before) {
			t.Fatal("the vault file changed")
		}
	})
	t.Run("no vault", func(t *testing.T) {
		f := newFixture(t)
		if _, err := f.Export([]byte(secret), []byte(exportSecret)); err == nil {
			t.Fatal("exported a vault that does not exist")
		}
	})
	t.Run("older formats are migrated first", func(t *testing.T) {
		f := newFixture(t)
		f.writeOld(t, "0.3.0", secret, nil)
		before := f.read(t)
		_, err := f.Export([]byte(secret), []byte(exportSecret))
		if err == nil || !bytes.Contains([]byte(err.Error()), []byte("unlock it first")) {
			t.Fatalf("error = %v", err)
		}
		if !bytes.Equal(f.read(t), before) {
			t.Fatal("the vault file changed")
		}
	})
}

func TestExportOfAPINVaultAndWhileUnlocked(t *testing.T) {
	f := newFixture(t)
	result := ok(t)(f.Create([]byte(exportSecret), pin))
	f.add(t, result.Open, "web")
	defer result.Open.Close()

	// The open vault is not disturbed by exporting it.
	exported, err := f.Export([]byte(exportSecret), []byte("another long passphrase"))
	if err != nil {
		t.Fatal(err)
	}
	hasEntry(t, result, "web")
	elsewhere := newFixture(t)
	elsewhere.write(t, exported)
	opened := ok(t)(elsewhere.Unlock([]byte("another long passphrase"), ""))
	defer opened.Open.Close()
	hasEntry(t, opened, "web")
}
