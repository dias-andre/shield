package cli

import (
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/dias-andre/shield/internal/core"
	"github.com/dias-andre/shield/internal/server/servertest"
)

// run executes a command and returns everything it wrote to stdout.
func run(t *testing.T, stdin string, args ...string) (string, error) {
	t.Helper()
	dir := t.TempDir()
	inPath := filepath.Join(dir, "stdin")
	if err := os.WriteFile(inPath, []byte(stdin), 0o600); err != nil {
		t.Fatal(err)
	}
	in, err := os.Open(inPath)
	if err != nil {
		t.Fatal(err)
	}
	defer in.Close()
	out, err := os.Create(filepath.Join(dir, "stdout"))
	if err != nil {
		t.Fatal(err)
	}
	defer out.Close()

	oldIn, oldOut := os.Stdin, os.Stdout
	os.Stdin, os.Stdout = in, out
	defer func() { os.Stdin, os.Stdout = oldIn, oldOut }()

	setupForce, forceRm, forceRestore = false, false, false
	rootCmd.SetOut(out)
	rootCmd.SetArgs(args)
	runErr := rootCmd.Execute()
	closeDaemon()

	if _, err := out.Seek(0, io.SeekStart); err != nil {
		t.Fatal(err)
	}
	written, err := io.ReadAll(out)
	if err != nil {
		t.Fatal(err)
	}
	return string(written), runErr
}

func mustRun(t *testing.T, args ...string) string {
	t.Helper()
	out, err := run(t, "", args...)
	if err != nil {
		t.Fatalf("shield %s: %v\n%s", strings.Join(args, " "), err, out)
	}
	return out
}

func wantError(t *testing.T, err error, fragment string) {
	t.Helper()
	if err == nil || !strings.Contains(err.Error(), fragment) {
		t.Fatalf("expected an error containing %q, got %v", fragment, err)
	}
	if strings.Contains(err.Error(), "rpc error") {
		t.Fatalf("raw gRPC error shown to the user: %v", err)
	}
}

func stubPIN(t *testing.T, value *string) {
	t.Helper()
	original := readPIN
	readPIN = func(string) ([]byte, error) { return []byte(*value), nil }
	t.Cleanup(func() { readPIN = original })
	stubMode(t)
}

// stubMode answers the unlock method question with the preselected mode.
func stubMode(t *testing.T) {
	t.Helper()
	original := chooseMode
	chooseMode = func(preferred core.UnlockMode) (core.UnlockMode, error) { return preferred, nil }
	t.Cleanup(func() { chooseMode = original })
}

// fakeSSH puts stand-ins for ssh and ssh-add on PATH that record their calls.
func fakeSSH(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	log := filepath.Join(dir, "calls.log")
	scripts := map[string]string{
		"ssh":     "#!/bin/sh\necho \"ssh $*\" >> \"$FAKE_SSH_LOG\"\n",
		"ssh-add": "#!/bin/sh\necho \"ssh-add $*\" >> \"$FAKE_SSH_LOG\"\nif [ \"$1\" = - ]; then cat >> \"$FAKE_SSH_LOG\"; fi\n",
	}
	for name, body := range scripts {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(body), 0o700); err != nil {
			t.Fatal(err)
		}
	}
	t.Setenv("PATH", dir+string(os.PathListSeparator)+os.Getenv("PATH"))
	t.Setenv("FAKE_SSH_LOG", log)
	t.Setenv("SSH_AUTH_SOCK", filepath.Join(dir, "agent.sock"))
	return log
}

func TestCommandsAgainstDaemon(t *testing.T) {
	runtimeDir, _ := servertest.Start(t)
	t.Setenv("XDG_RUNTIME_DIR", runtimeDir)
	pin := "correct horse battery"
	stubPIN(t, &pin)
	sshLog := fakeSSH(t)

	keyPath := filepath.Join(t.TempDir(), "id")
	const key = "fake private key\n"
	if err := os.WriteFile(keyPath, []byte(key), 0o600); err != nil {
		t.Fatal(err)
	}

	if out := mustRun(t, "ping"); !strings.Contains(out, "active and responding") {
		t.Fatalf("unexpected ping output: %s", out)
	}
	_, err := run(t, "", "unlock")
	wantError(t, err, "run `shield setup` first")

	if out := mustRun(t, "setup"); !strings.Contains(out, "vault is locked") {
		t.Fatalf("setup: %s", out)
	}
	_, err = run(t, "", "setup")
	wantError(t, err, "vault already exists")
	_, err = run(t, "", "ls")
	wantError(t, err, "vault is locked")
	mustRun(t, "unlock")

	mustRun(t, "add", "server", "prod", "ubuntu", "example.test:2222", keyPath)
	_, err = run(t, "", "add", "server", "prod", "ubuntu", "example.test", keyPath)
	wantError(t, err, "name already exists")

	if out := mustRun(t, "ls"); !strings.Contains(out, "prod  ubuntu  example.test:2222") {
		t.Fatalf("unexpected ls output: %s", out)
	}
	if out := mustRun(t, "show-key", "prod"); out != key {
		t.Fatalf("unexpected key: %q", out)
	}
	_, err = run(t, "", "show-key", "missing")
	wantError(t, err, "server 'missing' not found")

	mustRun(t, "ssh", "prod")
	calls, err := os.ReadFile(sshLog)
	if err != nil {
		t.Fatal(err)
	}
	want := "ssh-add -\n" + key + "ssh -p 2222 ubuntu@example.test\nssh-add -D\n"
	if string(calls) != want {
		t.Fatalf("unexpected ssh calls:\n%s", calls)
	}
	_, err = run(t, "", "ssh", "missing")
	wantError(t, err, "server 'missing' not found")

	// The legacy name still connects, but says what replaced it.
	if out := mustRun(t, "connect", "prod"); !strings.Contains(out, `use "shield ssh <name>" instead`) {
		t.Fatalf("no deprecation warning: %s", out)
	}
	if calls, err = os.ReadFile(sshLog); err != nil || string(calls) != want+want {
		t.Fatalf("unexpected ssh calls from connect: %v\n%s", err, calls)
	}
	if out := mustRun(t, "help"); strings.Contains(out, "connect ") {
		t.Fatalf("deprecated command listed in help: %s", out)
	}

	mustRun(t, "lock")
	_, err = run(t, "", "ls")
	wantError(t, err, "vault is locked")
	correct := pin
	pin = "wrong PIN"
	_, err = run(t, "", "unlock")
	wantError(t, err, "unlock failed")
	pin = correct
	mustRun(t, "unlock")

	_, err = run(t, "", "rm", "-f", "missing")
	wantError(t, err, "server 'missing' not found")
	mustRun(t, "rm", "--force", "prod")
	if out := mustRun(t, "ls"); strings.Contains(out, "prod") {
		t.Fatalf("entry was not removed: %s", out)
	}

	_, err = run(t, "no\n", "setup", "--force")
	wantError(t, err, "force setup cancelled")
	out, err := run(t, "RESET\n", "setup", "--force")
	if err != nil || !strings.Contains(out, "kept as a backup (see") {
		t.Fatalf("force setup: %v\n%s", err, out)
	}
}

func TestUnlockModeFromEnvironment(t *testing.T) {
	runtimeDir, _ := servertest.Start(t)
	t.Setenv("XDG_RUNTIME_DIR", runtimeDir)
	secret := "correct horse battery"
	stubPIN(t, &secret)

	t.Setenv("SHIELD_UNLOCK_MODE", "fingerprint")
	_, err := run(t, "", "setup")
	wantError(t, err, "SHIELD_UNLOCK_MODE: invalid unlock mode")

	t.Setenv("SHIELD_UNLOCK_MODE", "pin")
	if out := mustRun(t, "setup"); !strings.Contains(out, "created (pin mode)") {
		t.Fatalf("setup: %s", out)
	}
	// Without the variable the vault keeps its mode, despite the keyring default.
	t.Setenv("SHIELD_UNLOCK_MODE", "")
	if out := mustRun(t, "unlock"); !strings.Contains(out, "unlocked (pin mode)") || strings.Contains(out, "backup") {
		t.Fatalf("unlock: %s", out)
	}
	t.Setenv("SHIELD_UNLOCK_MODE", "keyring")
	out := mustRun(t, "unlock")
	for _, want := range []string{"re-encrypted from pin to keyring", "unlocked (keyring mode)", "kept as a backup (see"} {
		if !strings.Contains(out, want) {
			t.Fatalf("missing %q: %s", want, out)
		}
	}

	t.Setenv("SHIELD_UNLOCK_MODE", "")
	out, err = run(t, "RESET\n", "setup", "--force")
	if err != nil || !strings.Contains(out, "created (keyring mode)") {
		t.Fatalf("reset with the configured default: %v\n%s", err, out)
	}
}

func TestBackupAndVaultPathCommands(t *testing.T) {
	vaultPath := filepath.Join(t.TempDir(), "work.vault")
	runtimeDir, _ := servertest.StartAt(t, vaultPath)
	t.Setenv("XDG_RUNTIME_DIR", runtimeDir)
	t.Setenv("HOME", t.TempDir())
	// The CLI must not be able to redirect the daemon.
	ignored := filepath.Join(t.TempDir(), "ignored.vault")
	t.Setenv("SHIELD_VAULT_PATH", ignored)

	secret := "1234567"
	stubPIN(t, &secret)
	_, err := run(t, "", "setup")
	wantError(t, err, "requires at least 8 characters")
	secret = "correct horse battery"
	if out := mustRun(t, "setup"); strings.Contains(out, vaultPath) {
		t.Fatalf("setup: %s", out)
	}
	if _, err := os.Stat(vaultPath); err != nil {
		t.Fatalf("vault not written to the selected path: %v", err)
	}
	mustRun(t, "unlock")
	if out := mustRun(t, "verify"); strings.Contains(out, vaultPath) || strings.Contains(out, "✗") {
		t.Fatalf("verify: %s", out)
	}

	if err := os.Chmod(vaultPath, 0o644); err != nil {
		t.Fatal(err)
	}
	_, err = run(t, "", "verify")
	wantError(t, err, "verification failed")
	if err := os.Chmod(vaultPath, 0o600); err != nil {
		t.Fatal(err)
	}

	out := mustRun(t, "backup", "create")
	name := strings.TrimSpace(strings.TrimPrefix(out, "Backup created: "))
	if out := mustRun(t, "backup", "list"); !strings.Contains(out, name) || !strings.Contains(out, "manual") ||
		strings.Contains(out, filepath.Dir(vaultPath)) {
		t.Fatalf("list: %s", out)
	}
	if out := mustRun(t, "backup", "restore", "--force", name); !strings.Contains(out, "Vault restored") {
		t.Fatalf("restore: %s", out)
	}
	_, err = run(t, "", "ls")
	wantError(t, err, "vault is locked")
	_, err = run(t, "", "backup", "restore", "-f", "missing")
	wantError(t, err, "backup not found")
	if _, err := os.Stat(ignored); !os.IsNotExist(err) {
		t.Fatalf("the CLI selected a vault: %v", err)
	}
}

func TestCommandsReportMissingDaemon(t *testing.T) {
	t.Setenv("XDG_RUNTIME_DIR", t.TempDir())
	_, err := run(t, "", "ls")
	wantError(t, err, "is shieldd running?")
}
