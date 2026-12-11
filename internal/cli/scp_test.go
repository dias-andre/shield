package cli

import (
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	shieldv1 "github.com/dias-andre/shield/internal/gen/shield/v1"
	"github.com/dias-andre/shield/internal/server/servertest"
)

func entriesFor(entries ...*shieldv1.Entry) map[string]*shieldv1.Entry {
	byName := map[string]*shieldv1.Entry{}
	for _, e := range entries {
		byName[e.Name] = e
	}
	return byName
}

func TestRewriteSCPArgs(t *testing.T) {
	prod := &shieldv1.Entry{Name: "prod", User: "ubuntu", Host: "example.test:2222"}
	v6 := &shieldv1.Entry{Name: "v6", User: "root", Host: "[::1]:22"}
	bare := &shieldv1.Entry{Name: "bare", User: "root", Host: "::1"}
	entries := entriesFor(prod, v6, bare)

	cases := []struct {
		name string
		args []string
		want []string
		used string
	}{
		{"upload", []string{"./a.txt", "prod:/tmp/"}, []string{"./a.txt", "ubuntu@example.test:/tmp/"}, "prod"},
		{"download", []string{"prod:/var/log/x", "."}, []string{"ubuntu@example.test:/var/log/x", "."}, "prod"},
		{"options are kept", []string{"-r", "-q", "./d", "prod:~/"}, []string{"-r", "-q", "./d", "ubuntu@example.test:~/"}, "prod"},
		{"value of an option is not a path", []string{"-o", "prod:x", "./a", "prod:/t"}, []string{"-o", "prod:x", "./a", "ubuntu@example.test:/t"}, "prod"},
		{"forced local path", []string{"./prod:file", "prod:/t"}, []string{"./prod:file", "ubuntu@example.test:/t"}, "prod"},
		{"same server twice", []string{"prod:/a", "prod:/b"}, []string{"ubuntu@example.test:/a", "ubuntu@example.test:/b"}, "prod"},
		{"after --", []string{"--", "-weird", "prod:/t"}, []string{"--", "-weird", "ubuntu@example.test:/t"}, "prod"},
		{"ipv6 with port", []string{"v6:/t"}, []string{"root@[::1]:/t"}, "v6"},
		{"ipv6 without port", []string{"bare:/t"}, []string{"root@[::1]:/t"}, "bare"},
		{"unknown name is local", []string{"other:/x", "prod:/t"}, []string{"other:/x", "ubuntu@example.test:/t"}, "prod"},
	}
	for _, c := range cases {
		got, used, err := rewriteSCPArgs(c.args, entries)
		if err != nil {
			t.Fatalf("%s: %v", c.name, err)
		}
		if !reflect.DeepEqual(got, c.want) || used.Name != c.used {
			t.Errorf("%s: got %v (%s), want %v (%s)", c.name, got, used.Name, c.want, c.used)
		}
	}

	if _, _, err := rewriteSCPArgs([]string{"prod:/a", "v6:/b"}, entries); err == nil || !strings.Contains(err.Error(), "two saved servers") {
		t.Errorf("two servers: %v", err)
	}
	if _, _, err := rewriteSCPArgs([]string{"./a", "/tmp"}, entries); err == nil || !strings.Contains(err.Error(), "no saved server") {
		t.Errorf("no server: %v", err)
	}
	for _, bad := range []*shieldv1.Entry{
		{Name: "h", User: "u", Host: "-oProxyCommand=x"},
		{Name: "h", User: "-oProxyCommand=x", Host: "example.test"},
		{Name: "h", User: "a b", Host: "example.test"},
		{Name: "h", User: "a@b", Host: "example.test"},
	} {
		if _, _, err := rewriteSCPArgs([]string{"h:/t"}, entriesFor(bad)); err == nil || !strings.Contains(err.Error(), "cannot be passed to scp") {
			t.Errorf("%+v was accepted: %v", bad, err)
		}
	}
}

// fakeTools puts stand-ins for scp and rsync on PATH that record how they ran.
func fakeTools(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	log := filepath.Join(dir, "calls.log")
	script := "#!/bin/sh\necho \"$(basename $0) $*\" >> \"$FAKE_LOG\"\n" +
		"if [ -S \"$SSH_AUTH_SOCK\" ]; then echo \"agent $SSH_AUTH_SOCK\" >> \"$FAKE_LOG\"; else echo \"no-agent\" >> \"$FAKE_LOG\"; fi\n"
	for _, name := range []string{"scp", "rsync"} {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(script), 0o700); err != nil {
			t.Fatal(err)
		}
	}
	t.Setenv("PATH", dir+string(os.PathListSeparator)+os.Getenv("PATH"))
	t.Setenv("FAKE_LOG", log)
	t.Setenv("SSH_AUTH_SOCK", filepath.Join(dir, "user-agent.sock"))
	return log
}

func TestScpAndSSHExecUseAnAgentOfTheDaemon(t *testing.T) {
	runtimeDir, _ := servertest.Start(t)
	t.Setenv("XDG_RUNTIME_DIR", runtimeDir)
	pin := "correct horse battery"
	stubPIN(t, &pin)
	log := fakeTools(t)

	keyPath := filepath.Join(t.TempDir(), "id")
	if err := os.WriteFile(keyPath, []byte(testKey(t)), 0o600); err != nil {
		t.Fatal(err)
	}
	mustRun(t, "setup")
	mustRun(t, "unlock")
	mustRun(t, "add", "server", "prod", "ubuntu", "example.test:2222", keyPath)

	mustRun(t, "scp", "-r", "./site", "prod:/srv/")
	mustRun(t, "ssh-exec", "prod", "rsync", "-av", "./site/", "ubuntu@example.test:/srv/")

	calls, err := os.ReadFile(log)
	if err != nil {
		t.Fatal(err)
	}
	lines := strings.Split(strings.TrimSpace(string(calls)), "\n")
	if len(lines) != 4 {
		t.Fatalf("unexpected calls:\n%s", calls)
	}
	socket, ok := strings.CutPrefix(lines[1], "agent ")
	if !ok || lines[0] != "scp -P 2222 -o IdentityAgent="+socket+" -r ./site ubuntu@example.test:/srv/" {
		t.Fatalf("unexpected scp call:\n%s", calls)
	}
	execSocket, ok := strings.CutPrefix(lines[3], "agent ")
	if !ok || lines[2] != "rsync -av ./site/ ubuntu@example.test:/srv/" || execSocket == socket {
		t.Fatalf("unexpected exec call:\n%s", calls)
	}
	for _, s := range []string{socket, execSocket} {
		if strings.Contains(s, "user-agent.sock") {
			t.Fatalf("the user's own agent was used: %s", s)
		}
		if _, err := os.Stat(s); !os.IsNotExist(err) {
			t.Fatalf("agent socket left behind: %v", err)
		}
	}

	_, err = run(t, "", "scp", "./a", "./b")
	wantError(t, err, "no saved server")
	_, err = run(t, "", "ssh-exec", "missing", "rsync")
	wantError(t, err, "server 'missing' not found")
}
