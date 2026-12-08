package server_test

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	shieldv1 "github.com/dias-andre/shield/internal/gen/shield/v1"
	"github.com/dias-andre/shield/internal/server/servertest"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials/insecure"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/status"
)

const testPIN = "correct horse battery"

type clients struct {
	health      shieldv1.HealthServiceClient
	vault       shieldv1.VaultServiceClient
	entries     shieldv1.EntryServiceClient
	credentials shieldv1.CredentialServiceClient
	backups     shieldv1.BackupServiceClient
}

func dial(t *testing.T) (clients, string) {
	t.Helper()
	return dialAt(t, filepath.Join(t.TempDir(), "keys.vault"))
}

// dialAt connects to a daemon serving the vault at vaultPath.
func dialAt(t *testing.T, vaultPath string) (clients, string) {
	t.Helper()
	_, socketPath := servertest.StartAt(t, vaultPath)
	conn, err := grpc.NewClient("unix:"+socketPath, grpc.WithTransportCredentials(insecure.NewCredentials()))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = conn.Close() })
	return clients{
		health:      shieldv1.NewHealthServiceClient(conn),
		vault:       shieldv1.NewVaultServiceClient(conn),
		entries:     shieldv1.NewEntryServiceClient(conn),
		credentials: shieldv1.NewCredentialServiceClient(conn),
		backups:     shieldv1.NewBackupServiceClient(conn),
	}, socketPath
}

// pin returns a fresh copy because the server wipes the PIN it receives.
func pin(value string) []byte { return []byte(value) }

func wantCode(t *testing.T, err error, code codes.Code) {
	t.Helper()
	if got := status.Code(err); got != code {
		t.Fatalf("expected status %s, got %s (%v)", code, got, err)
	}
}

func must[T any](value T, err error) func(*testing.T) T {
	return func(t *testing.T) T {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
		return value
	}
}

func keyEntry(name string, key []byte) *shieldv1.CreateEntryRequest {
	return &shieldv1.CreateEntryRequest{
		Entry:      &shieldv1.Entry{Name: name, User: "ubuntu", Host: "example.test:2222"},
		AuthMethod: shieldv1.AuthMethod_AUTH_METHOD_KEY,
		PrivateKey: key,
	}
}

func createUnlocked(t *testing.T, ctx context.Context, c clients) {
	t.Helper()
	must(c.vault.InitializeVault(ctx, &shieldv1.InitializeVaultRequest{Pin: pin(testPIN)}))(t)
	must(c.vault.UnlockVault(ctx, &shieldv1.UnlockVaultRequest{Pin: pin(testPIN)}))(t)
}

func TestPing(t *testing.T) {
	c, _ := dial(t)
	reply := must(c.health.Ping(context.Background(), &shieldv1.PingRequest{Number: 21}))(t)
	if reply.GetNumber() != 42 {
		t.Fatalf("expected 42, got %d", reply.GetNumber())
	}
}

func TestSocketIsPrivate(t *testing.T) {
	_, socketPath := dial(t)
	info, err := os.Stat(socketPath)
	if err != nil {
		t.Fatal(err)
	}
	if perm := info.Mode().Perm(); perm != 0o600 {
		t.Fatalf("expected socket mode 0600, got %o", perm)
	}
}

func TestLockedVaultRejectsDataCalls(t *testing.T) {
	c, _ := dial(t)
	ctx := context.Background()
	calls := map[string]func() error{
		"ListEntries": func() error { _, err := c.entries.ListEntries(ctx, &shieldv1.ListEntriesRequest{}); return err },
		"GetEntry":    func() error { _, err := c.entries.GetEntry(ctx, &shieldv1.GetEntryRequest{Name: "a"}); return err },
		"CreateEntry": func() error { _, err := c.entries.CreateEntry(ctx, keyEntry("a", []byte("k"))); return err },
		"RemoveEntry": func() error {
			_, err := c.entries.RemoveEntry(ctx, &shieldv1.RemoveEntryRequest{Name: "a"})
			return err
		},
		"GetCredentials": func() error {
			_, err := c.credentials.GetCredentials(ctx, &shieldv1.GetCredentialsRequest{Name: "a"})
			return err
		},
		"GetPrivateKey": func() error {
			_, err := c.credentials.GetPrivateKey(ctx, &shieldv1.GetPrivateKeyRequest{Name: "a"})
			return err
		},
	}
	for name, call := range calls {
		t.Run(name, func(t *testing.T) { wantCode(t, call(), codes.FailedPrecondition) })
	}
}

func TestVaultLifecycle(t *testing.T) {
	c, _ := dial(t)
	ctx := context.Background()

	info := must(c.vault.InspectVault(ctx, &shieldv1.InspectVaultRequest{}))(t)
	if info.GetExists() || info.GetCompatibility() != shieldv1.VaultCompatibility_VAULT_COMPATIBILITY_ABSENT {
		t.Fatalf("unexpected inspection before setup: %v", info)
	}
	_, err := c.vault.UnlockVault(ctx, &shieldv1.UnlockVaultRequest{Pin: pin(testPIN)})
	wantCode(t, err, codes.FailedPrecondition)
	_, err = c.vault.InitializeVault(ctx, &shieldv1.InitializeVaultRequest{})
	wantCode(t, err, codes.InvalidArgument)

	must(c.vault.InitializeVault(ctx, &shieldv1.InitializeVaultRequest{Pin: pin(testPIN)}))(t)
	_, err = c.entries.ListEntries(ctx, &shieldv1.ListEntriesRequest{})
	wantCode(t, err, codes.FailedPrecondition) // creating does not unlock
	must(c.vault.UnlockVault(ctx, &shieldv1.UnlockVaultRequest{Pin: pin(testPIN)}))(t)
	info = must(c.vault.InspectVault(ctx, &shieldv1.InspectVaultRequest{}))(t)
	if info.GetCompatibility() != shieldv1.VaultCompatibility_VAULT_COMPATIBILITY_COMPATIBLE || !info.GetKeyShare().GetValid() {
		t.Fatalf("unexpected inspection after setup: %v", info)
	}
	_, err = c.vault.InitializeVault(ctx, &shieldv1.InitializeVaultRequest{Pin: pin(testPIN)})
	wantCode(t, err, codes.FailedPrecondition)
	must(c.entries.CreateEntry(ctx, keyEntry("prod", []byte("key"))))(t)

	must(c.vault.LockVault(ctx, &shieldv1.LockVaultRequest{}))(t)
	_, err = c.entries.ListEntries(ctx, &shieldv1.ListEntriesRequest{})
	wantCode(t, err, codes.FailedPrecondition)
	_, err = c.vault.UnlockVault(ctx, &shieldv1.UnlockVaultRequest{Pin: pin("wrong PIN")})
	wantCode(t, err, codes.Unauthenticated)

	must(c.vault.UnlockVault(ctx, &shieldv1.UnlockVaultRequest{Pin: pin(testPIN)}))(t)
	list := must(c.entries.ListEntries(ctx, &shieldv1.ListEntriesRequest{}))(t)
	if len(list.GetEntries()) != 1 || list.GetEntries()[0].GetName() != "prod" {
		t.Fatalf("entry did not survive lock and unlock: %v", list)
	}

	reset := must(c.vault.ResetVault(ctx, &shieldv1.ResetVaultRequest{Pin: pin("replacement PIN")}))(t)
	if !reset.GetBackedUp() {
		t.Fatal("reset did not keep a backup")
	}
	_, err = c.entries.ListEntries(ctx, &shieldv1.ListEntriesRequest{})
	wantCode(t, err, codes.FailedPrecondition) // neither does resetting
	must(c.vault.UnlockVault(ctx, &shieldv1.UnlockVaultRequest{Pin: pin("replacement PIN")}))(t)
	list = must(c.entries.ListEntries(ctx, &shieldv1.ListEntriesRequest{}))(t)
	if len(list.GetEntries()) != 0 {
		t.Fatalf("reset vault is not empty: %v", list)
	}
}

func TestEntriesAndCredentials(t *testing.T) {
	c, _ := dial(t)
	ctx := context.Background()
	createUnlocked(t, ctx, c)
	key := []byte("-----BEGIN KEY-----\n\x00\xff\n-----END KEY-----\n")

	must(c.entries.CreateEntry(ctx, keyEntry("prod", key)))(t)
	_, err := c.entries.CreateEntry(ctx, keyEntry("prod", key))
	wantCode(t, err, codes.AlreadyExists)
	_, err = c.entries.CreateEntry(ctx, &shieldv1.CreateEntryRequest{Entry: &shieldv1.Entry{Name: "bad"}})
	wantCode(t, err, codes.InvalidArgument)

	got := must(c.entries.GetEntry(ctx, &shieldv1.GetEntryRequest{Name: "prod"}))(t).GetEntry()
	if got.GetUser() != "ubuntu" || got.GetHost() != "example.test:2222" {
		t.Fatalf("unexpected entry: %v", got)
	}
	creds := must(c.credentials.GetCredentials(ctx, &shieldv1.GetCredentialsRequest{Name: "prod"}))(t)
	if creds.GetAuthMethod() != shieldv1.AuthMethod_AUTH_METHOD_KEY || !bytes.Equal(creds.GetPrivateKey(), key) {
		t.Fatalf("unexpected credentials: %v", creds)
	}
	raw := must(c.credentials.GetPrivateKey(ctx, &shieldv1.GetPrivateKeyRequest{Name: "prod"}))(t)
	if !bytes.Equal(raw.GetPrivateKey(), key) {
		t.Fatalf("unexpected private key: %q", raw.GetPrivateKey())
	}

	must(c.entries.RemoveEntry(ctx, &shieldv1.RemoveEntryRequest{Name: "prod"}))(t)
	_, err = c.entries.GetEntry(ctx, &shieldv1.GetEntryRequest{Name: "prod"})
	wantCode(t, err, codes.NotFound)
	_, err = c.entries.RemoveEntry(ctx, &shieldv1.RemoveEntryRequest{Name: "prod"})
	wantCode(t, err, codes.NotFound)
	_, err = c.credentials.GetCredentials(ctx, &shieldv1.GetCredentialsRequest{Name: "prod"})
	wantCode(t, err, codes.NotFound)
	_, err = c.credentials.GetPrivateKey(ctx, &shieldv1.GetPrivateKeyRequest{Name: "prod"})
	wantCode(t, err, codes.NotFound)
}

func TestUnlockModes(t *testing.T) {
	vaultPath := filepath.Join(t.TempDir(), "keys.vault")
	c, _ := dialAt(t, vaultPath)
	ctx := context.Background()
	keyringMode, pinMode := shieldv1.UnlockMode_UNLOCK_MODE_KEYRING, shieldv1.UnlockMode_UNLOCK_MODE_PIN

	_, err := c.vault.InitializeVault(ctx, &shieldv1.InitializeVaultRequest{Pin: pin(testPIN), UnlockMode: 99})
	wantCode(t, err, codes.InvalidArgument)
	created := must(c.vault.InitializeVault(ctx, &shieldv1.InitializeVaultRequest{Pin: pin(testPIN)}))(t)
	must(c.vault.UnlockVault(ctx, &shieldv1.UnlockVaultRequest{Pin: pin(testPIN)}))(t)
	info := must(c.vault.InspectVault(ctx, &shieldv1.InspectVaultRequest{}))(t)
	if created.GetUnlockMode() != keyringMode || info.GetUnlockMode() != keyringMode ||
		info.GetDefaultUnlockMode() != keyringMode || info.GetSuite() != "mlkem1024-aes256gcm" {
		t.Fatalf("created %v, inspected %v", created, info)
	}
	must(c.entries.CreateEntry(ctx, keyEntry("prod", []byte("key"))))(t)

	// A wrong PIN is refused even while unlocked, and changes nothing.
	_, err = c.vault.UnlockVault(ctx, &shieldv1.UnlockVaultRequest{Pin: pin("wrong"), UnlockMode: pinMode})
	wantCode(t, err, codes.Unauthenticated)
	must(c.entries.GetEntry(ctx, &shieldv1.GetEntryRequest{Name: "prod"}))(t)

	converted := must(c.vault.UnlockVault(ctx, &shieldv1.UnlockVaultRequest{Pin: pin(testPIN), UnlockMode: pinMode}))(t)
	if converted.GetUnlockMode() != pinMode || !converted.GetBackedUp() {
		t.Fatalf("not converted: %v", converted)
	}
	must(c.entries.GetEntry(ctx, &shieldv1.GetEntryRequest{Name: "prod"}))(t)

	// Saving must not overwrite a file replaced since the unlock.
	if err := os.WriteFile(vaultPath, []byte("replaced by someone else"), 0o600); err != nil {
		t.Fatal(err)
	}
	_, err = c.entries.CreateEntry(ctx, keyEntry("other", []byte("key")))
	wantCode(t, err, codes.FailedPrecondition)
	if data, _ := os.ReadFile(vaultPath); string(data) != "replaced by someone else" {
		t.Fatal("the daemon overwrote a replaced vault")
	}
}

func names(t *testing.T, ctx context.Context, c clients) []string {
	t.Helper()
	var out []string
	for _, entry := range must(c.entries.ListEntries(ctx, &shieldv1.ListEntriesRequest{}))(t).GetEntries() {
		out = append(out, entry.GetName())
	}
	return out
}

func TestBackupsThroughTheService(t *testing.T) {
	c, _ := dial(t)
	ctx := context.Background()
	_, err := c.backups.CreateBackup(ctx, &shieldv1.CreateBackupRequest{})
	wantCode(t, err, codes.FailedPrecondition)

	createUnlocked(t, ctx, c)
	must(c.entries.CreateEntry(ctx, keyEntry("prod", []byte("key"))))(t)
	must(c.entries.RemoveEntry(ctx, &shieldv1.RemoveEntryRequest{Name: "prod"}))(t)

	list := must(c.backups.ListBackups(ctx, &shieldv1.ListBackupsRequest{}))(t)
	if len(list.GetBackups()) != 2 || list.GetBackups()[0].GetReason() != "auto" {
		t.Fatalf("expected an automatic backup per change: %v", list)
	}
	// the newest copy precedes the removal
	newest := list.GetBackups()[0].GetName()
	_, err = c.backups.RestoreBackup(ctx, &shieldv1.RestoreBackupRequest{Name: newest, Pin: pin("wrong")})
	wantCode(t, err, codes.Unauthenticated)
	_, err = c.backups.RestoreBackup(ctx, &shieldv1.RestoreBackupRequest{Name: "nope", Pin: pin(testPIN)})
	wantCode(t, err, codes.NotFound)
	must(c.backups.RestoreBackup(ctx, &shieldv1.RestoreBackupRequest{Name: newest, Pin: pin(testPIN)}))(t)

	_, err = c.entries.ListEntries(ctx, &shieldv1.ListEntriesRequest{})
	wantCode(t, err, codes.FailedPrecondition)
	must(c.vault.UnlockVault(ctx, &shieldv1.UnlockVaultRequest{Pin: pin(testPIN)}))(t)
	if got := names(t, ctx, c); len(got) != 1 || got[0] != "prod" {
		t.Fatalf("restored entries: %v", got)
	}
}

func TestClientCannotChooseTheVault(t *testing.T) {
	served := filepath.Join(t.TempDir(), "keys.vault")
	c, _ := dialAt(t, served)

	// the metadata an earlier build of the CLI used to select a vault
	otherPath := filepath.Join(t.TempDir(), "work.vault")
	other := metadata.AppendToOutgoingContext(context.Background(), "shield-vault-path-bin", otherPath)

	must(c.vault.InitializeVault(other, &shieldv1.InitializeVaultRequest{Pin: pin(testPIN)}))(t)
	if _, err := os.Stat(served); err != nil {
		t.Fatalf("the daemon's vault was not created: %v", err)
	}
	if _, err := os.Stat(otherPath); !os.IsNotExist(err) {
		t.Fatalf("a client created a vault of its choosing: %v", err)
	}
}

func TestErrorsDoNotRevealTheVaultLocation(t *testing.T) {
	dir := t.TempDir()
	c, _ := dialAt(t, filepath.Join(dir, "keys.vault"))
	ctx := context.Background()
	createUnlocked(t, ctx, c)
	// A file where the backup directory belongs makes saving fail on a path.
	if err := os.WriteFile(filepath.Join(dir, ".snapshots"), nil, 0o600); err != nil {
		t.Fatal(err)
	}
	_, err := c.entries.CreateEntry(ctx, keyEntry("prod", []byte("key")))
	wantCode(t, err, codes.Internal)
	if message := status.Convert(err).Message(); strings.Contains(message, dir) || !strings.Contains(message, "see its logs") {
		t.Fatalf("unexpected message: %q", message)
	}
}
