package cli

import (
	"bytes"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/dias-andre/shield/internal/server/servertest"
)

// runExport resets the flags of `export entries`, which cobra keeps between
// executions in the same process, before running the command.
func runExport(t *testing.T, args ...string) (string, error) {
	t.Helper()
	exportEntriesFormat, exportEntriesIncludeKeys, exportEntriesDir, exportEntriesYes = "json", false, "", false
	return run(t, "", append([]string{"export", "entries"}, args...)...)
}

func TestSplitHostPort(t *testing.T) {
	cases := []struct {
		in   string
		host string
		port int
		ok   bool
	}{
		{"example.test", "", 0, false},
		{"example.test:2222", "example.test", 2222, true},
		{"[::1]:22", "::1", 22, true},
		{"example.test:abc", "", 0, false},
		{"example.test:0", "", 0, false},
		{"example.test:70000", "", 0, false},
	}
	for _, c := range cases {
		host, port, ok := splitHostPort(c.in)
		if host != c.host || port != c.port || ok != c.ok {
			t.Errorf("splitHostPort(%q) = %q, %d, %v; want %q, %d, %v", c.in, host, port, ok, c.host, c.port, c.ok)
		}
	}
}

func TestSSHConfigLeavesOutEntriesThatCouldChangeItsMeaning(t *testing.T) {
	exportEntriesFormat = "ssh-config"
	t.Cleanup(func() { exportEntriesFormat = "json" })
	entries := []exportedEntry{
		{Name: "good", User: "root", Host: "good.test", Port: 2222},
		{Name: "wild*", User: "root", Host: "x.test"},
		{Name: "inject", User: "root", Host: "x.test\n    ProxyCommand evil"},
		{Name: "user", User: "a b", Host: "x.test"},
		{Name: "spaced name", User: "root", Host: "x.test"},
	}
	var out, warnings bytes.Buffer
	if err := writeEntriesDocument(&out, &warnings, entries, ""); err != nil {
		t.Fatal(err)
	}
	config := out.String()
	for _, want := range []string{"Host good\n", "HostName good.test", "User root", "Port 2222"} {
		if !strings.Contains(config, want) {
			t.Errorf("missing %q in:\n%s", want, config)
		}
	}
	for _, bad := range []string{"wild", "ProxyCommand", "a b", "spaced"} {
		if strings.Contains(config, bad) {
			t.Errorf("unsafe %q reached the config:\n%s", bad, config)
		}
	}
	if !strings.Contains(warnings.String(), "4 entries were left out") {
		t.Errorf("warnings: %s", warnings.String())
	}
}

func TestKeyFilesNeverEscapeTheirDirectory(t *testing.T) {
	parent := t.TempDir()
	dir := filepath.Join(parent, "out")
	if err := os.Mkdir(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	names := []string{"../../escape", "a/b", ".hidden", "", "dup", "dup", "dup"}
	seen := map[string]bool{}
	for _, name := range names {
		file, err := writeKeyFile(dir, name, []byte("key-"+name))
		if err != nil {
			t.Fatalf("%q: %v", name, err)
		}
		if strings.ContainsAny(file, "/\\") || strings.HasPrefix(file, ".") || seen[file] {
			t.Fatalf("%q became %q", name, file)
		}
		seen[file] = true
		info, err := os.Stat(filepath.Join(dir, file))
		if err != nil || info.Mode().Perm() != 0o600 {
			t.Fatalf("%q: %v mode=%v", file, err, info)
		}
	}
	if len(seen) != len(names) {
		t.Fatalf("files were overwritten: %v", seen)
	}
	if entries, _ := os.ReadDir(parent); len(entries) != 1 {
		t.Fatalf("something was written next to the export directory: %v", entries)
	}
}

func TestExportEntriesAgainstDaemon(t *testing.T) {
	runtimeDir, _ := servertest.Start(t)
	t.Setenv("XDG_RUNTIME_DIR", runtimeDir)
	pin := "correct horse battery"
	stubPIN(t, &pin)

	dir := t.TempDir()
	write := func(name, content string) string {
		path := filepath.Join(dir, name)
		if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
		return path
	}
	mustRun(t, "setup")
	mustRun(t, "unlock")
	mustRun(t, "add", "server", "web", "deploy", "web.test:2222", write("k1", "SECRET-ONE\n"))
	mustRun(t, "add", "server", "db", "admin", "db.test", write("k2", "SECRET-TWO\n"))
	mustRun(t, "add", "server", "../evil", "root", "evil.test", write("k3", "SECRET-THREE\n"))

	t.Run("json has no secrets", func(t *testing.T) {
		out, err := runExport(t)
		if err != nil {
			t.Fatal(err)
		}
		if strings.Contains(out, "SECRET") || strings.Contains(out, "auth_method") || strings.Contains(out, "key_file") {
			t.Fatalf("secrets or key fields in a plain export:\n%s", out)
		}
		var doc entriesDocument
		if err := json.Unmarshal([]byte(out), &doc); err != nil {
			t.Fatal(err)
		}
		if doc.Format != "shield-entries" || doc.Version != 1 || len(doc.Entries) != 3 {
			t.Fatalf("document = %+v", doc)
		}
		// sorted by name, host and port split
		if doc.Entries[0].Name != "../evil" || doc.Entries[1].Name != "db" {
			t.Fatalf("order: %+v", doc.Entries)
		}
		web := doc.Entries[2]
		if web.Name != "web" || web.User != "deploy" || web.Host != "web.test" || web.Port != 2222 {
			t.Fatalf("web = %+v", web)
		}
	})

	t.Run("ssh config", func(t *testing.T) {
		out, err := runExport(t, "--format", "ssh-config")
		if err != nil {
			t.Fatal(err)
		}
		for _, want := range []string{"Host web\n    HostName web.test\n    User deploy\n    Port 2222", "Host db\n    HostName db.test\n    User admin\n"} {
			if !strings.Contains(out, want) {
				t.Fatalf("missing %q in:\n%s", want, out)
			}
		}
		if strings.Contains(out, "evil") || strings.Contains(out, "SECRET") {
			t.Fatalf("unsafe entry or secret in:\n%s", out)
		}
	})

	t.Run("flag misuse", func(t *testing.T) {
		_, err := runExport(t, "--format", "yaml")
		wantError(t, err, "unknown format")
		_, err = runExport(t, "--include-keys")
		wantError(t, err, "--include-keys needs --dir")
		_, err = runExport(t, "--dir", filepath.Join(dir, "x"))
		wantError(t, err, "--dir is only used with --include-keys")
	})

	t.Run("keys go to a new private directory", func(t *testing.T) {
		out := filepath.Join(dir, "export")
		msg, err := runExport(t, "--include-keys", "--dir", out, "--yes", "--format", "ssh-config")
		if err != nil {
			t.Fatal(err)
		}
		if !strings.Contains(msg, "3 private keys") || !strings.Contains(msg, "plaintext") {
			t.Fatalf("summary: %s", msg)
		}
		info, err := os.Stat(out)
		if err != nil || info.Mode().Perm() != 0o700 {
			t.Fatalf("directory: %v %v", err, info)
		}
		files, _ := os.ReadDir(out)
		if len(files) != 4 { // three keys and the config
			t.Fatalf("files: %v", files)
		}
		for _, f := range files {
			info, _ := f.Info()
			if info.Mode().Perm() != 0o600 {
				t.Errorf("%s has mode %v", f.Name(), info.Mode().Perm())
			}
		}
		if got, _ := os.ReadFile(filepath.Join(out, "web")); string(got) != "SECRET-ONE\n" {
			t.Fatalf("web key = %q", got)
		}
		// "../evil" loses its "/" and its leading dots
		if got, _ := os.ReadFile(filepath.Join(out, "_evil")); string(got) != "SECRET-THREE\n" {
			t.Fatalf("evil key = %q", got)
		}
		if _, err := os.Stat(filepath.Join(dir, "evil")); err == nil {
			t.Fatal("a key escaped the export directory")
		}
		config, _ := os.ReadFile(filepath.Join(out, "ssh_config"))
		if !strings.Contains(string(config), `IdentityFile "`+filepath.Join(out, "web")+`"`) {
			t.Fatalf("config:\n%s", config)
		}
		// the config must be something ssh itself accepts
		if ssh, err := exec.LookPath("ssh"); err == nil {
			got, err := exec.Command(ssh, "-G", "-F", filepath.Join(out, "ssh_config"), "web").CombinedOutput()
			if err != nil || !strings.Contains(string(got), "port 2222") || !strings.Contains(string(got), "identityfile "+filepath.Join(out, "web")) {
				t.Fatalf("ssh -G: %v\n%s", err, got)
			}
		}
	})

	t.Run("json keeps track of key files", func(t *testing.T) {
		out := filepath.Join(dir, "export-json")
		if _, err := runExport(t, "--include-keys", "--dir", out, "-y"); err != nil {
			t.Fatal(err)
		}
		raw, err := os.ReadFile(filepath.Join(out, "entries.json"))
		if err != nil {
			t.Fatal(err)
		}
		var doc entriesDocument
		if err := json.Unmarshal(raw, &doc); err != nil {
			t.Fatal(err)
		}
		for _, e := range doc.Entries {
			if e.AuthMethod != "key" || e.KeyFile == "" || strings.Contains(string(raw), "SECRET") {
				t.Fatalf("entry %+v", e)
			}
		}
	})

	t.Run("an existing directory is never reused", func(t *testing.T) {
		out := filepath.Join(dir, "taken")
		if err := os.Mkdir(out, 0o700); err != nil {
			t.Fatal(err)
		}
		sentinel := filepath.Join(out, "mine")
		if err := os.WriteFile(sentinel, []byte("keep"), 0o600); err != nil {
			t.Fatal(err)
		}
		_, err := runExport(t, "--include-keys", "--dir", out, "-y")
		wantError(t, err, "create export directory")
		if got, _ := os.ReadFile(sentinel); string(got) != "keep" {
			t.Fatal("the existing directory was modified")
		}
	})

	t.Run("a locked vault exports nothing and creates nothing", func(t *testing.T) {
		mustRun(t, "lock")
		out := filepath.Join(dir, "locked")
		_, err := runExport(t, "--include-keys", "--dir", out, "-y")
		wantError(t, err, "vault is locked")
		if _, err := os.Stat(out); err == nil {
			t.Fatal("a directory was created for a failed export")
		}
		mustRun(t, "unlock")
	})
}
