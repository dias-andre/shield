package unlock

import (
	"bytes"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"testing"

	"github.com/dias-andre/shield/internal/adapters"
	"github.com/dias-andre/shield/internal/core"
	"github.com/dias-andre/shield/internal/keystore"
	"github.com/dias-andre/shield/internal/keystore/keystoretest"
	"github.com/dias-andre/shield/internal/services"
	"github.com/dias-andre/shield/internal/vaultcrypto"
	"golang.org/x/crypto/argon2"
)

const (
	pin     = core.UnlockModePIN
	keyring = core.UnlockModeKeyring
	secret  = "correct horse battery"
)

type fixture struct {
	*Manager
	keys    *keystoretest.Memory
	service *services.VaultService
	path    string
}

type legacyKey []byte

func (k legacyKey) GetKey() ([]byte, error) { return bytes.Clone(k), nil }

func newFixture(t *testing.T, legacy ...legacyKey) fixture {
	t.Helper()
	path := filepath.Join(t.TempDir(), "keys.vault")
	service := services.NewVaultService(adapters.NewAESEncryptor(), adapters.NewFileSystemStorage(path))
	keys := &keystoretest.Memory{}
	options := Options{Params: vaultcrypto.Params{Time: 1, Memory: 64, Threads: 1}}
	var manager *Manager
	if len(legacy) > 0 {
		manager = NewManager(&service, keys, legacy[0], options)
	} else {
		manager = NewManager(&service, keys, nil, options)
	}
	return fixture{Manager: manager, keys: keys, service: &service, path: path}
}

func (f fixture) read(t *testing.T) []byte {
	t.Helper()
	data, err := os.ReadFile(f.path)
	if err != nil {
		t.Fatal(err)
	}
	return data
}

func (f fixture) write(t *testing.T, data []byte) {
	t.Helper()
	if err := os.WriteFile(f.path, data, 0o600); err != nil {
		t.Fatal(err)
	}
}

func ok(t *testing.T) func(*Result, error) *Result {
	return func(result *Result, err error) *Result {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
		return result
	}
}

// add stores an entry through the open vault, as the daemon does.
func (f fixture) add(t *testing.T, opened *services.OpenVault, name string) {
	t.Helper()
	opened.Vault.Entries[name] = core.SSHEntry{Name: name, Host: name + ".test"}
	if err := f.service.Save(opened); err != nil {
		t.Fatal(err)
	}
}

func hasEntry(t *testing.T, result *Result, name string) {
	t.Helper()
	if result.Open.Vault.Entries[name].Host != name+".test" {
		t.Fatalf("entry %q is missing", name)
	}
}

// writeHybrid creates a format 0.4 vault with the shared key-a.
func (f fixture) writeHybrid(t *testing.T) []byte {
	t.Helper()
	share, err := keystore.CreateShare(f.keys, keystore.LegacyShareName)
	if err != nil {
		t.Fatal(err)
	}
	vault := core.NewVault()
	vault.Entries["old"] = core.SSHEntry{Name: "old", Host: "old.test"}
	if _, err := f.service.SaveVaultWithPIN(&vault, []byte(secret), share); err != nil {
		t.Fatal(err)
	}
	return share
}

func TestCreateAndUnlockInEachMode(t *testing.T) {
	for _, mode := range []core.UnlockMode{pin, keyring} {
		t.Run(string(mode), func(t *testing.T) {
			f := newFixture(t)
			created := ok(t)(f.Create([]byte(secret), mode))
			f.add(t, created.Open, "a")
			f.add(t, created.Open, "b")
			if created.Open.Mode != mode || created.Open.Version() != "0.5.0" {
				t.Fatalf("created %s vault version %s", created.Open.Mode, created.Open.Version())
			}
			if want := map[core.UnlockMode]int{pin: 0, keyring: 1}[mode]; len(f.keys.Names()) != want {
				t.Fatalf("keyring items: %v", f.keys.Names())
			}

			inspection, err := f.Inspect()
			if err != nil || inspection.Vault.Mode != mode || inspection.Vault.Suite != vaultcrypto.DefaultSuiteName ||
				inspection.KeyShare.Checked != (mode == keyring) {
				t.Fatalf("inspection: %+v, %v", inspection, err)
			}
			opened := ok(t)(f.Unlock([]byte(secret), ""))
			hasEntry(t, opened, "a")
			hasEntry(t, opened, "b")
			if _, err := f.Unlock([]byte("wrong"), ""); !errors.Is(err, services.ErrDecryptionFailed) {
				t.Fatalf("wrong PIN: %v", err)
			}
		})
	}
}

func TestPINModeNeedsNoKeyring(t *testing.T) {
	f := newFixture(t)
	f.keys.GetErr, f.keys.SetErr = keystore.ErrUnavailable, keystore.ErrUnavailable
	ok(t)(f.Create([]byte(secret), pin))
	ok(t)(f.Unlock([]byte(secret), ""))
	ok(t)(f.Reset([]byte(secret), pin))
}

func TestHeaderIsAuthenticated(t *testing.T) {
	f := newFixture(t)
	ok(t)(f.Create([]byte(secret), keyring))
	original := f.read(t)
	// suite, mode, Argon2id time, salt and vault ID
	for _, offset := range []int{7, 8, 12, 20, 55} {
		tampered := bytes.Clone(original)
		tampered[offset] ^= 3
		f.write(t, tampered)
		if _, err := f.Unlock([]byte(secret), ""); err == nil {
			t.Errorf("vault with header byte %d modified was opened", offset)
		}
	}
}

func TestKeyShareFailuresLeaveTheVaultUntouched(t *testing.T) {
	f := newFixture(t)
	ok(t)(f.Create([]byte(secret), keyring))
	original := f.read(t)
	name := f.keys.Names()[0]
	share, _ := f.keys.Get(name)

	check := func(label string, want error) {
		t.Helper()
		if _, err := f.Unlock([]byte(secret), ""); !errors.Is(err, want) {
			t.Errorf("%s: got %v, want %v", label, err, want)
		}
		if !bytes.Equal(f.read(t), original) {
			t.Fatalf("%s: vault file changed", label)
		}
	}
	f.keys.GetErr = keystore.ErrUnavailable
	check("unavailable keyring", keystore.ErrUnavailable)
	f.keys.GetErr = nil

	_ = f.keys.Remove(name)
	check("missing share", keystore.ErrNotFound)
	_ = f.keys.Set(name, []byte("short"))
	check("truncated share", keystore.ErrInvalidShare)
	if kept, _ := f.keys.Get(name); string(kept) != "short" {
		t.Error("an invalid share was replaced")
	}
	_ = f.keys.Set(name, bytes.Repeat([]byte{9}, keystore.ShareSize))
	check("wrong share", services.ErrDecryptionFailed)

	_ = f.keys.Set(name, share)
	ok(t)(f.Unlock([]byte(secret), ""))
}

func TestFailedKeySaveDoesNotTouchTheVault(t *testing.T) {
	for label, breakStore := range map[string]func(*keystoretest.Memory){
		"save fails":    func(k *keystoretest.Memory) { k.SetErr = keystore.ErrUnavailable },
		"save corrupts": func(k *keystoretest.Memory) { k.Corrupt = true },
	} {
		t.Run(label, func(t *testing.T) {
			f := newFixture(t)
			breakStore(f.keys)
			if _, err := f.Create([]byte(secret), keyring); err == nil {
				t.Fatal("create succeeded")
			}
			if _, err := os.Stat(f.path); !os.IsNotExist(err) {
				t.Fatalf("a vault was written: %v", err)
			}

			ok(t)(f.Create([]byte(secret), pin))
			original := f.read(t)
			if _, err := f.Reset([]byte("new"), keyring); err == nil {
				t.Fatal("reset succeeded")
			}
			if _, err := f.Unlock([]byte(secret), keyring); err == nil {
				t.Fatal("conversion succeeded")
			}
			if !bytes.Equal(f.read(t), original) {
				t.Fatal("vault file changed")
			}
		})
	}
}

func TestFailedWriteRemovesTheUnusedKey(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root ignores directory permissions")
	}
	f := newFixture(t)
	dir := filepath.Dir(f.path)
	if err := os.Chmod(dir, 0o500); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(dir, 0o700) })
	if _, err := f.Create([]byte(secret), keyring); err == nil {
		t.Fatal("create in a read-only directory succeeded")
	}
	if names := f.keys.Names(); len(names) != 0 {
		t.Fatalf("orphan key left: %v", names)
	}
}

func TestResetKeepsOldKeysSoBackupsStillOpen(t *testing.T) {
	f := newFixture(t)
	first := ok(t)(f.Create([]byte(secret), keyring))
	f.add(t, first.Open, "a")
	original := f.read(t)

	reset := ok(t)(f.Reset([]byte("replacement"), keyring))
	backup, err := os.ReadFile(reset.BackupPath)
	if err != nil || !bytes.Equal(backup, original) {
		t.Fatalf("backup differs from the original: %v", err)
	}
	if len(f.keys.Names()) != 2 {
		t.Fatalf("expected one key per vault: %v", f.keys.Names())
	}
	files, _ := filepath.Glob(f.path + "*")
	if len(files) != 2 {
		t.Fatalf("reset wrote key material to disk: %v", files)
	}
	f.write(t, backup)
	hasEntry(t, ok(t)(f.Unlock([]byte(secret), "")), "a")
}

func TestResetWithoutAFileKeepsTheKey(t *testing.T) {
	f := newFixture(t)
	ok(t)(f.Create([]byte(secret), keyring))
	original := f.read(t)
	if err := os.Remove(f.path); err != nil {
		t.Fatal(err)
	}
	ok(t)(f.Reset([]byte("replacement"), keyring))
	f.write(t, original)
	ok(t)(f.Unlock([]byte(secret), ""))
}

func TestHybridVaultStaysInItsFormat(t *testing.T) {
	f := newFixture(t)
	share := f.writeHybrid(t)
	opened := ok(t)(f.Unlock([]byte(secret), keyring))
	if opened.Open.Version() != "0.4.0" || opened.BackupPath != "" {
		t.Fatalf("version %s, backup %q", opened.Open.Version(), opened.BackupPath)
	}
	f.add(t, opened.Open, "new")
	f.add(t, opened.Open, "newer")
	reopened := ok(t)(f.Unlock([]byte(secret), ""))
	hasEntry(t, reopened, "old")
	hasEntry(t, reopened, "newer")
	if kept, _ := f.keys.Get(keystore.LegacyShareName); !bytes.Equal(kept, share) {
		t.Fatal("key-a changed")
	}
}

func TestExplicitModeConvertsTheVault(t *testing.T) {
	f := newFixture(t)
	f.writeHybrid(t)
	original := f.read(t)

	if _, err := f.Unlock([]byte("wrong"), pin); !errors.Is(err, services.ErrDecryptionFailed) {
		t.Fatalf("wrong PIN: %v", err)
	}
	if !bytes.Equal(f.read(t), original) {
		t.Fatal("a wrong PIN converted the vault")
	}

	toPIN := ok(t)(f.Unlock([]byte(secret), pin))
	if toPIN.Open.Mode != pin || toPIN.BackupPath == "" {
		t.Fatalf("not converted: %+v", toPIN)
	}
	if backup, _ := os.ReadFile(toPIN.BackupPath); !bytes.Equal(backup, original) {
		t.Fatal("conversion did not preserve the original file")
	}
	f.add(t, toPIN.Open, "new")

	same := ok(t)(f.Unlock([]byte(secret), ""))
	if same.Open.Mode != pin || same.BackupPath != "" {
		t.Fatalf("unlock without a mode changed the vault: %+v", same)
	}
	toKeyring := ok(t)(f.Unlock([]byte(secret), keyring))
	if toKeyring.Open.Mode != keyring {
		t.Fatalf("mode %s", toKeyring.Open.Mode)
	}
	hasEntry(t, toKeyring, "old")
	hasEntry(t, toKeyring, "new")
}

func TestSaveRefusesAReplacedFile(t *testing.T) {
	f := newFixture(t)
	opened := ok(t)(f.Create([]byte(secret), keyring)).Open
	ok(t)(f.Reset([]byte("replacement"), keyring))
	replaced := f.read(t)

	if err := f.service.Save(opened); !errors.Is(err, services.ErrVaultChanged) {
		t.Fatalf("stale save: %v", err)
	}
	if !bytes.Equal(f.read(t), replaced) {
		t.Fatal("stale key overwrote the vault")
	}
	if err := os.Remove(f.path); err != nil {
		t.Fatal(err)
	}
	if err := f.service.Save(opened); !errors.Is(err, services.ErrVaultChanged) {
		t.Fatalf("save after removal: %v", err)
	}
}

func writeOld(t *testing.T, f fixture, minor byte, salt [16]byte, key []byte) []byte {
	t.Helper()
	vault := core.NewVault()
	vault.Entries["old"] = core.SSHEntry{Name: "old", Host: "old.test"}
	plain, err := json.Marshal(&vault)
	if err != nil {
		t.Fatal(err)
	}
	encrypted, err := adapters.NewAESEncryptor().Encrypt(plain, key)
	if err != nil {
		t.Fatal(err)
	}
	raw := &core.RawVault{Version: core.SemVer{Minor: minor}, Salt: salt, Ciphertext: encrypted[12:]}
	copy(raw.Nonce[:], encrypted[:12])
	if err := adapters.NewFileSystemStorage(f.path).(core.SupportRawVault).SaveRawVault(raw); err != nil {
		t.Fatal(err)
	}
	return f.read(t)
}

func TestOldFormatsMigrate(t *testing.T) {
	master := legacyKey(bytes.Repeat([]byte{0x5a}, 32))
	var salt [16]byte
	copy(salt[:], bytes.Repeat([]byte{0x31}, 16))
	formats := map[string]struct {
		minor byte
		salt  [16]byte
		key   []byte
	}{
		"0.2.0": {2, [16]byte{}, master},
		"0.3.0": {3, salt, argon2.IDKey([]byte(secret), salt[:], 3, 64*1024, 2, 32)},
	}
	for version, format := range formats {
		for _, requested := range []core.UnlockMode{"", pin} {
			t.Run(version+" "+string(requested), func(t *testing.T) {
				f := newFixture(t, master)
				original := writeOld(t, f, format.minor, format.salt, format.key)
				if requested == pin {
					f.keys.GetErr = keystore.ErrUnavailable
				}
				result := ok(t)(f.Unlock([]byte(secret), requested))
				want := map[core.UnlockMode]string{"": "0.4.0", pin: "0.5.0"}[requested]
				if result.FromVersion != version || result.Open.Version() != want {
					t.Fatalf("%s -> %s", result.FromVersion, result.Open.Version())
				}
				if backup, _ := os.ReadFile(result.BackupPath); !bytes.Equal(backup, original) {
					t.Fatal("original file not preserved")
				}
				hasEntry(t, result, "old")
				hasEntry(t, ok(t)(f.Unlock([]byte(secret), "")), "old")
			})
		}
	}
}

func TestMigrationDoesNotReplaceAnInvalidKeyA(t *testing.T) {
	master := legacyKey(bytes.Repeat([]byte{0x5a}, 32))
	f := newFixture(t, master)
	original := writeOld(t, f, 2, [16]byte{}, master)
	_ = f.keys.Set(keystore.LegacyShareName, []byte("short"))
	if _, err := f.Unlock([]byte(secret), ""); !errors.Is(err, keystore.ErrInvalidShare) {
		t.Fatalf("got %v", err)
	}
	if kept, _ := f.keys.Get(keystore.LegacyShareName); string(kept) != "short" {
		t.Fatal("key-a was replaced")
	}
	if !bytes.Equal(f.read(t), original) {
		t.Fatal("vault file changed")
	}
}
