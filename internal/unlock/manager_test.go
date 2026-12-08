package unlock

import (
	"bytes"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/dias-andre/shield/internal/adapters"
	"github.com/dias-andre/shield/internal/backup"
	"github.com/dias-andre/shield/internal/core"
	"github.com/dias-andre/shield/internal/keystore"
	"github.com/dias-andre/shield/internal/keystore/keystoretest"
	"github.com/dias-andre/shield/internal/migrations"
	"github.com/dias-andre/shield/internal/schema"
	"github.com/dias-andre/shield/internal/services"
	"github.com/dias-andre/shield/internal/vaultcrypto"
	"github.com/dias-andre/shield/internal/vaultfile"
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

var master = legacyKey(bytes.Repeat([]byte{0x5a}, 32))

func (k legacyKey) GetKey() ([]byte, error) { return bytes.Clone(k), nil }

func newFixture(t *testing.T, legacy ...legacyKey) fixture {
	t.Helper()
	path := filepath.Join(t.TempDir(), "keys.vault")
	service := services.NewVaultService(adapters.NewAESEncryptor(), adapters.NewFileSystemStorage(path))
	keys := &keystoretest.Memory{}
	options := Options{Params: vaultcrypto.Params{Time: 1, Memory: 64, Threads: 1}}
	var source migrations.KeySource
	if len(legacy) > 0 {
		source = legacy[0]
	}
	manager := NewManager(&service, keys, source, backup.New(path, path+".backups", 3), options)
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

// writeOld writes a vault with one entry in a format older than 0.5, using the
// layout and derivation of the releases that produced it.
func (f fixture) writeOld(t *testing.T, version string, secret string, share []byte) []byte {
	t.Helper()
	// Releases that wrote these formats had no schema_version.
	plain, err := json.Marshal(map[string]any{"entries": map[string]core.SSHEntry{"old": {Name: "old", Host: "old.test"}}})
	if err != nil {
		t.Fatal(err)
	}
	salt := bytes.Repeat([]byte{0x31}, 16)
	var key, header []byte
	switch version {
	case "unversioned":
		key = master
	case "0.2.0":
		key, header = master, []byte{'S', 'H', 'L', 'D', 0, 2, 0}
	case "0.3.0":
		key = argon2.IDKey([]byte(secret), salt, 3, 64*1024, 2, 32)
		header = append([]byte{'S', 'H', 'L', 'D', 0, 3, 0}, salt...)
	case "0.4.0":
		mac := hmac.New(sha256.New, share)
		mac.Write([]byte("shield-vault-master-key-v1\x00"))
		mac.Write(argon2.IDKey([]byte(secret), salt, 3, 64*1024, 2, 32))
		key = mac.Sum(nil)
		header = append([]byte{'S', 'H', 'L', 'D', 0, 4, 0}, salt...)
	}
	encrypted, err := adapters.NewAESEncryptor().Encrypt(plain, key)
	if err != nil {
		t.Fatal(err)
	}
	data := append(header, encrypted...)
	f.write(t, data)
	return data
}

// writeHybrid creates a format 0.4 vault with the shared key-a.
func (f fixture) writeHybrid(t *testing.T) []byte {
	t.Helper()
	share, err := keystore.CreateShare(f.keys, keystore.LegacyShareName)
	if err != nil {
		t.Fatal(err)
	}
	f.writeOld(t, "0.4.0", secret, share)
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
			if _, err := f.Reset([]byte("replacement"), keyring); err == nil {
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
	files, _ := filepath.Glob(f.path + "*/*")
	if len(files) != 1 {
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

func TestOldFormatsMigrateKeepingTheirProtection(t *testing.T) {
	kept := map[string]core.UnlockMode{"unversioned": keyring, "0.2.0": keyring, "0.3.0": pin, "0.4.0": keyring}
	for version, mode := range kept {
		for _, requested := range []core.UnlockMode{"", pin, keyring} {
			t.Run(version+" "+string(requested), func(t *testing.T) {
				f := newFixture(t, master)
				var original []byte
				if version == "0.4.0" {
					share := f.writeHybrid(t)
					original = f.read(t)
					defer func() {
						if kept, _ := f.keys.Get(keystore.LegacyShareName); !bytes.Equal(kept, share) {
							t.Error("key-a changed, so the backup can no longer be opened")
						}
					}()
				} else {
					original = f.writeOld(t, version, secret, nil)
				}
				want := requested
				if want == "" {
					want = mode
				}
				if want == pin && version != "0.4.0" {
					f.keys.GetErr = keystore.ErrUnavailable
				}

				result := ok(t)(f.Unlock([]byte(secret), requested))
				if result.Open.Version() != "0.5.0" || result.Open.Mode != want {
					t.Fatalf("migrated to %s in %s mode, want %s", result.Open.Version(), result.Open.Mode, want)
				}
				if preserved, _ := os.ReadFile(result.BackupPath); !bytes.Equal(preserved, original) {
					t.Fatal("original file not preserved")
				}
				hasEntry(t, result, "old")
				hasEntry(t, ok(t)(f.Unlock([]byte(secret), "")), "old")
			})
		}
	}
}

func TestFailedMigrationLeavesTheVault(t *testing.T) {
	f := newFixture(t, master)
	f.writeHybrid(t)
	original := f.read(t)
	check := func(label string, want error) {
		t.Helper()
		if _, err := f.Unlock([]byte(secret), ""); !errors.Is(err, want) {
			t.Errorf("%s: got %v, want %v", label, err, want)
		}
		if !bytes.Equal(f.read(t), original) {
			t.Fatalf("%s: vault file changed", label)
		}
	}
	f.keys.SetErr = keystore.ErrUnavailable
	check("new key cannot be saved", keystore.ErrUnavailable)
	f.keys.SetErr = nil
	_ = f.keys.Set(keystore.LegacyShareName, []byte("short"))
	check("invalid key-a", keystore.ErrInvalidShare)
	if kept, _ := f.keys.Get(keystore.LegacyShareName); string(kept) != "short" {
		t.Fatal("key-a was replaced")
	}
	_ = f.keys.Remove(keystore.LegacyShareName)
	check("missing key-a", keystore.ErrNotFound)
}

func TestPINLength(t *testing.T) {
	f := newFixture(t, master)
	for mode, short := range map[core.UnlockMode]string{keyring: "1234567", pin: "fourteen chars"} {
		if _, err := f.Create([]byte(short), mode); !errors.Is(err, core.ErrPINTooShort) {
			t.Errorf("create %s with %q: %v", mode, short, err)
		}
		if _, err := f.Reset([]byte(short), mode); !errors.Is(err, core.ErrPINTooShort) {
			t.Errorf("reset %s with %q: %v", mode, short, err)
		}
	}
	// characters are counted, not bytes
	ok(t)(f.Create([]byte("çãéíóúâê"), keyring))
	if _, err := f.Unlock([]byte("çãéíóúâê"), pin); !errors.Is(err, core.ErrPINTooShort) {
		t.Errorf("a short PIN became the only protection: %v", err)
	}

	// vaults that already use a short PIN still open and migrate
	f.writeOld(t, "0.3.0", "1234", nil)
	if result := ok(t)(f.Unlock([]byte("1234"), "")); result.Open.Mode != pin {
		t.Fatalf("mode %s", result.Open.Mode)
	}
	ok(t)(f.Unlock([]byte("1234"), ""))

	// master-key vaults have no PIN yet, so it must be long enough
	original := f.writeOld(t, "0.2.0", "", nil)
	if _, err := f.Unlock([]byte("1234"), ""); !errors.Is(err, core.ErrPINTooShort) {
		t.Errorf("new PIN of a migrated vault: %v", err)
	}
	if !bytes.Equal(f.read(t), original) {
		t.Fatal("vault file changed")
	}
}

func TestRestore(t *testing.T) {
	f := newFixture(t)
	first := ok(t)(f.Create([]byte(secret), keyring))
	f.add(t, first.Open, "a")
	manual, err := f.CreateBackup()
	if err != nil || manual.Mode != keyring || manual.Version != "0.5.0" {
		t.Fatalf("create backup: %+v, %v", manual, err)
	}
	ok(t)(f.Reset([]byte("replacement"), keyring))
	current := f.read(t)

	if _, err := f.Restore(manual.Name, []byte("replacement")); !errors.Is(err, services.ErrDecryptionFailed) {
		t.Errorf("wrong PIN: %v", err)
	}
	if _, err := f.Restore("../keys.vault", []byte(secret)); !errors.Is(err, backup.ErrNotFound) {
		t.Errorf("unknown backup: %v", err)
	}
	if !bytes.Equal(f.read(t), current) {
		t.Fatal("a failed restore changed the vault")
	}

	previous, err := f.Restore(manual.Name, []byte(secret))
	if err != nil {
		t.Fatal(err)
	}
	if kept, _ := os.ReadFile(previous); !bytes.Equal(kept, current) {
		t.Fatal("the replaced vault was not preserved")
	}
	hasEntry(t, ok(t)(f.Unlock([]byte(secret), "")), "a")

	all, err := f.Backups()
	if err != nil || len(all) != 3 || all[0].Reason != backup.Restore {
		t.Fatalf("backups: %+v, %v", all, err)
	}
}

// Earlier releases replaced key-a on reset and kept the old one beside the backup.
func TestRestoreUsesAKeyShareSavedByEarlierReleases(t *testing.T) {
	f := newFixture(t)
	oldShare := bytes.Repeat([]byte{0x42}, keystore.ShareSize)
	data := f.writeOld(t, "0.4.0", secret, oldShare)
	name := filepath.Base(f.path) + ".pre-migration.1700000000000000000"
	for path, content := range map[string][]byte{
		filepath.Join(filepath.Dir(f.path), name):          data,
		filepath.Join(filepath.Dir(f.path), name+".key-a"): oldShare,
	} {
		if err := os.WriteFile(path, content, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	_ = f.keys.Set(keystore.LegacyShareName, bytes.Repeat([]byte{0x43}, keystore.ShareSize))
	if err := os.Remove(f.path); err != nil {
		t.Fatal(err)
	}

	if _, err := f.Restore(name, []byte(secret)); err != nil {
		t.Fatal(err)
	}
	hasEntry(t, ok(t)(f.Unlock([]byte(secret), "")), "old")
}

// writeDocument seals plaintext as a format 0.5 PIN vault, the way a release
// with another schema would have.
func (f fixture) writeDocument(t *testing.T, plaintext string) {
	t.Helper()
	params := vaultcrypto.Params{Time: 1, Memory: 64, Threads: 1}
	suite, err := vaultcrypto.ByName("")
	if err != nil {
		t.Fatal(err)
	}
	header, err := vaultfile.NewHeader(suite.ID(), pin, params)
	if err != nil {
		t.Fatal(err)
	}
	key, err := vaultcrypto.DeriveMasterKey([]byte(secret), header.Salt[:], nil, params)
	if err != nil {
		t.Fatal(err)
	}
	sealed, err := suite.Seal(key, header.Marshal(), []byte(plaintext))
	if err != nil {
		t.Fatal(err)
	}
	f.write(t, append(header.Marshal(), sealed...))
}

func (f fixture) plaintext(t *testing.T) string {
	t.Helper()
	data := f.read(t)
	header, sealed, err := vaultfile.Parse(data)
	if err != nil {
		t.Fatal(err)
	}
	suite, err := vaultcrypto.ByID(header.Suite)
	if err != nil {
		t.Fatal(err)
	}
	key, err := vaultcrypto.DeriveMasterKey([]byte(secret), header.Salt[:], nil, header.Params)
	if err != nil {
		t.Fatal(err)
	}
	plain, err := suite.Open(key, header.Marshal(), sealed)
	if err != nil {
		t.Fatal(err)
	}
	return string(plain)
}

func TestUnversionedSchemaIsUpgradedOnTheNextSave(t *testing.T) {
	f := newFixture(t)
	f.writeDocument(t, `{"entries":{"old":{"name":"old","host":"old.test"}}}`)

	result := ok(t)(f.Unlock([]byte(secret), ""))
	defer result.Open.Close()
	hasEntry(t, result, "old")
	if result.Open.Vault.SchemaVersion != core.CurrentSchemaVersion {
		t.Fatalf("schema version = %d, want %d", result.Open.Vault.SchemaVersion, core.CurrentSchemaVersion)
	}
	if strings.Contains(f.plaintext(t), "schema_version") {
		t.Fatal("unlocking alone rewrote the vault")
	}

	f.add(t, result.Open, "new")
	if !strings.Contains(f.plaintext(t), `"schema_version":1`) {
		t.Fatalf("saved vault is not versioned: %s", f.plaintext(t))
	}
	reopened := ok(t)(f.Unlock([]byte(secret), ""))
	defer reopened.Open.Close()
	hasEntry(t, reopened, "old")
	hasEntry(t, reopened, "new")
}

func TestVaultFromANewerSchemaIsNotOpened(t *testing.T) {
	f := newFixture(t)
	f.writeDocument(t, `{"schema_version":99,"entries":{}}`)
	before := f.read(t)

	_, err := f.Unlock([]byte(secret), "")
	if !errors.Is(err, schema.ErrUnsupportedSchema) {
		t.Fatalf("error = %v, want ErrUnsupportedSchema", err)
	}
	if !bytes.Equal(f.read(t), before) {
		t.Fatal("the vault file was modified")
	}
}
