package cli

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/dias-andre/shield/internal/server/servertest"
	"github.com/dias-andre/shield/internal/vaultfile"
)

// stubPINs answers each PIN prompt with the next value, so that a command that
// asks for several can be driven.
func stubPINs(t *testing.T, values ...string) {
	t.Helper()
	original := readPIN
	next := 0
	readPIN = func(string) ([]byte, error) {
		if next >= len(values) {
			t.Fatalf("unexpected PIN prompt number %d", next+1)
		}
		next++
		return []byte(values[next-1]), nil
	}
	t.Cleanup(func() { readPIN = original })
}

func runExportVault(t *testing.T, args ...string) (string, error) {
	t.Helper()
	exportVaultRaw = false
	return run(t, "", append([]string{"export", "vault"}, args...)...)
}

func TestExportVaultAgainstDaemon(t *testing.T) {
	work := t.TempDir()
	home := filepath.Join(work, "home.vault")
	runtimeDir, _ := servertest.StartAt(t, home)
	t.Setenv("XDG_RUNTIME_DIR", runtimeDir)
	t.Setenv("HOME", t.TempDir())

	const pin = "correct horse battery"
	const exportPIN = "a different long passphrase"
	_, err := runExportVault(t, filepath.Join(work, "none.vault"))
	wantError(t, err, "no vault exists")

	sticky := pin
	stubPIN(t, &sticky)
	mustRun(t, "setup")
	mustRun(t, "unlock")
	keyPath := filepath.Join(work, "id")
	if err := os.WriteFile(keyPath, []byte("PRIVATE KEY\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	mustRun(t, "add", "server", "web", "deploy", "web.test:2222", keyPath)
	original, err := os.ReadFile(home)
	if err != nil {
		t.Fatal(err)
	}
	header, _, err := vaultfile.Parse(original)
	if err != nil || header.Mode != "keyring" {
		t.Fatalf("test vault should be in keyring mode: %v %v", err, header.Mode)
	}

	t.Run("portable copy", func(t *testing.T) {
		dest := filepath.Join(work, "portable.vault")
		stubPINs(t, pin, exportPIN, exportPIN)
		out, err := runExportVault(t, dest)
		if err != nil {
			t.Fatal(err)
		}
		if !strings.Contains(out, "Exported the vault to "+dest) || !strings.Contains(out, "no keyring key") {
			t.Fatalf("output: %s", out)
		}
		info, err := os.Stat(dest)
		if err != nil || info.Mode().Perm() != 0o600 {
			t.Fatalf("export file: %v %v", err, info)
		}
		copyData, _ := os.ReadFile(dest)
		copied, _, err := vaultfile.Parse(copyData)
		if err != nil || copied.Mode != "pin" || copied.VaultID == header.VaultID {
			t.Fatalf("copy header: %v mode=%s", err, copied.Mode)
		}
		if after, _ := os.ReadFile(home); string(after) != string(original) {
			t.Fatal("exporting changed the vault")
		}

		// "Another machine": a daemon whose vault is the exported file.
		otherRuntime, _ := servertest.StartAt(t, dest)
		t.Setenv("XDG_RUNTIME_DIR", otherRuntime)
		stubPINs(t, exportPIN)
		if out := mustRun(t, "unlock"); !strings.Contains(out, "unlocked (pin mode)") {
			t.Fatalf("unlock: %s", out)
		}
		if out := mustRun(t, "ls"); !strings.Contains(out, "web  deploy  web.test:2222") {
			t.Fatalf("ls: %s", out)
		}
		if out := mustRun(t, "show-key", "web"); out != "PRIVATE KEY\n" {
			t.Fatalf("key: %q", out)
		}
		mustRun(t, "lock")
		stubPINs(t, pin) // the PIN of the original vault does not open the copy
		_, err = run(t, "", "unlock")
		wantError(t, err, "unlock failed")
	})

	t.Run("works while the vault is locked", func(t *testing.T) {
		mustRun(t, "lock")
		stubPINs(t, pin, exportPIN, exportPIN)
		if _, err := runExportVault(t, filepath.Join(work, "locked.vault")); err != nil {
			t.Fatal(err)
		}
	})

	t.Run("refusals", func(t *testing.T) {
		dest := filepath.Join(work, "refused.vault")

		stubPINs(t, pin, "short pin", "short pin")
		_, err := runExportVault(t, dest)
		wantError(t, err, "requires at least 15 characters")

		stubPINs(t, pin, exportPIN, "something else entirely")
		_, err = runExportVault(t, dest)
		wantError(t, err, "differ")

		stubPINs(t, "wrong PIN", exportPIN, exportPIN)
		_, err = runExportVault(t, dest)
		wantError(t, err, "wrong PIN")

		if _, err := os.Stat(dest); err == nil {
			t.Fatal("a failed export left a file behind")
		}

		taken := filepath.Join(work, "taken.vault")
		if err := os.WriteFile(taken, []byte("keep me"), 0o600); err != nil {
			t.Fatal(err)
		}
		stubPINs(t, pin, exportPIN, exportPIN)
		_, err = runExportVault(t, taken)
		wantError(t, err, "already exists")
		if got, _ := os.ReadFile(taken); string(got) != "keep me" {
			t.Fatal("an existing file was overwritten")
		}

		_, err = runExportVault(t, home)
		wantError(t, err, "the vault itself")
		if after, _ := os.ReadFile(home); string(after) != string(original) {
			t.Fatal("the vault was modified")
		}
	})

	t.Run("raw copy", func(t *testing.T) {
		dest := filepath.Join(work, "raw.vault")
		exportVaultRaw = true
		out, err := run(t, "", "export", "vault", "--raw", dest)
		exportVaultRaw = false
		if err != nil {
			t.Fatal(err)
		}
		if got, _ := os.ReadFile(dest); string(got) != string(original) {
			t.Fatal("the raw copy differs from the vault")
		}
		if !strings.Contains(out, "keyring mode") {
			t.Fatalf("no warning about the keyring: %s", out)
		}
		info, _ := os.Stat(dest)
		if info.Mode().Perm() != 0o600 {
			t.Fatalf("mode %v", info.Mode().Perm())
		}
		_, err = run(t, "", "export", "vault", "--raw", dest)
		wantError(t, err, "already exists")
	})
}
