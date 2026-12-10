package server

import (
	"crypto/ed25519"
	"crypto/rand"
	"net"
	"os"
	"os/exec"
	"testing"

	"golang.org/x/crypto/ssh/agent"
)

// sleeper starts a child process that lives until the test ends.
func sleeper(t *testing.T) int {
	t.Helper()
	cmd := exec.Command("sleep", "60")
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_ = cmd.Process.Kill()
		_ = cmd.Wait()
	})
	return cmd.Process.Pid
}

func TestDescendsFrom(t *testing.T) {
	self, child, sibling := os.Getpid(), sleeper(t), sleeper(t)
	for _, tc := range []struct {
		name          string
		pid, ancestor int
		want          bool
	}{
		{"itself", self, self, true},
		{"child", child, self, true},
		{"grandchild of the parent", child, os.Getppid(), true},
		{"parent", self, child, false},
		{"sibling", sibling, child, false},
		{"init as ancestor", self, 1, false},
		{"unknown process", 0, self, false},
	} {
		if got := descendsFrom(tc.pid, tc.ancestor); got != tc.want {
			t.Errorf("%s: got %v, want %v", tc.name, got, tc.want)
		}
	}
}

func TestKeyAgentOnlyServesItsOwner(t *testing.T) {
	runtimeDir, err := os.MkdirTemp("", "shld")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(runtimeDir) })
	t.Setenv("XDG_RUNTIME_DIR", runtimeDir)
	_, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}

	list := func(owner int) error {
		keys, err := startKeyAgent(key, "test", owner)
		if err != nil {
			t.Fatal(err)
		}
		defer keys.close()
		conn, err := net.Dial("unix", keys.socketPath)
		if err != nil {
			t.Fatal(err)
		}
		defer conn.Close()
		_, err = agent.NewClient(conn).List()
		return err
	}

	if err := list(os.Getpid()); err != nil {
		t.Fatalf("the owner was refused: %v", err)
	}
	// This process runs as the same user but was not started by the owner.
	if err := list(sleeper(t)); err == nil {
		t.Fatal("a process outside the owner's tree used the agent")
	}
}
