package server_test

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/pem"
	"io"
	"net"
	"os"
	"testing"
	"time"

	shieldv1 "github.com/dias-andre/shield/internal/gen/shield/v1"
	"golang.org/x/crypto/ssh"
	"golang.org/x/crypto/ssh/agent"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials/insecure"
)

// newKey returns a private key in OpenSSH format, protected if a passphrase is given.
func newKey(t *testing.T, passphrase string) []byte {
	t.Helper()
	_, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	var block *pem.Block
	if passphrase == "" {
		block, err = ssh.MarshalPrivateKey(private, "")
	} else {
		block, err = ssh.MarshalPrivateKeyWithPassphrase(private, "", []byte(passphrase))
	}
	if err != nil {
		t.Fatal(err)
	}
	return pem.EncodeToMemory(block)
}

// agentDaemon serves an unlocked vault with the given entries.
func agentDaemon(t *testing.T, entries map[string][]byte) (clients, shieldv1.AgentServiceClient) {
	t.Helper()
	// Agent sockets are created in the runtime directory, whose path must be short.
	runtimeDir, err := os.MkdirTemp("", "shld")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(runtimeDir) })
	t.Setenv("XDG_RUNTIME_DIR", runtimeDir)

	c, socketPath := dial(t)
	ctx := context.Background()
	createUnlocked(t, ctx, c)
	for name, key := range entries {
		must(c.entries.CreateEntry(ctx, keyEntry(name, key)))(t)
	}
	conn, err := grpc.NewClient("unix:"+socketPath, grpc.WithTransportCredentials(insecure.NewCredentials()))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = conn.Close() })
	return c, shieldv1.NewAgentServiceClient(conn)
}

type agentStream = grpc.BidiStreamingClient[shieldv1.OpenAgentRequest, shieldv1.OpenAgentResponse]

func openAgent(t *testing.T, ctx context.Context, agents shieldv1.AgentServiceClient, name, passphrase string) (agentStream, *shieldv1.OpenAgentResponse, error) {
	t.Helper()
	stream, err := agents.OpenAgent(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if err := stream.Send(&shieldv1.OpenAgentRequest{Name: name, Passphrase: []byte(passphrase)}); err != nil {
		t.Fatal(err)
	}
	reply, err := stream.Recv()
	return stream, reply, err
}

func listKeys(t *testing.T, socketPath string) []*agent.Key {
	t.Helper()
	conn, err := net.Dial("unix", socketPath)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	keys, err := agent.NewClient(conn).List()
	if err != nil {
		t.Fatal(err)
	}
	return keys
}

func waitRemoved(t *testing.T, path string) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for {
		if _, err := os.Stat(path); os.IsNotExist(err) {
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("agent socket %s was not removed", path)
		}
		time.Sleep(10 * time.Millisecond)
	}
}

func TestAgentSignsUntilTheClientCloses(t *testing.T) {
	_, agents := agentDaemon(t, map[string][]byte{"prod": newKey(t, ""), "other": newKey(t, "")})
	stream, reply, err := openAgent(t, context.Background(), agents, "prod", "")
	if err != nil {
		t.Fatal(err)
	}
	socket := reply.GetSocketPath()
	info, err := os.Stat(socket)
	if err != nil {
		t.Fatal(err)
	}
	if perm := info.Mode().Perm(); perm != 0o600 {
		t.Fatalf("expected socket mode 0600, got %o", perm)
	}

	conn, err := net.Dial("unix", socket)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	client := agent.NewClient(conn)
	keys, err := client.List()
	if err != nil || len(keys) != 1 || keys[0].Comment != "prod" {
		t.Fatalf("expected only the key of prod, got %v (%v)", keys, err)
	}
	data := []byte("challenge")
	signature, err := client.Sign(keys[0], data)
	if err != nil {
		t.Fatal(err)
	}
	public, err := ssh.ParsePublicKey(keys[0].Blob)
	if err != nil {
		t.Fatal(err)
	}
	if err := public.Verify(data, signature); err != nil {
		t.Fatal(err)
	}

	if err := stream.CloseSend(); err != nil {
		t.Fatal(err)
	}
	if _, err := stream.Recv(); err != io.EOF {
		t.Fatalf("expected the call to end, got %v", err)
	}
	waitRemoved(t, socket)
	if _, err := client.List(); err == nil {
		t.Fatal("a connection opened earlier can still use the agent")
	}
}

func TestAgentClosesWhenTheClientDisappears(t *testing.T) {
	_, agents := agentDaemon(t, map[string][]byte{"prod": newKey(t, "")})
	ctx, cancel := context.WithCancel(context.Background())
	_, reply, err := openAgent(t, ctx, agents, "prod", "")
	if err != nil {
		t.Fatal(err)
	}
	cancel()
	waitRemoved(t, reply.GetSocketPath())
}

func TestLockClosesAgents(t *testing.T) {
	c, agents := agentDaemon(t, map[string][]byte{"prod": newKey(t, "")})
	ctx := context.Background()
	first, a, err := openAgent(t, ctx, agents, "prod", "")
	if err != nil {
		t.Fatal(err)
	}
	_, b, err := openAgent(t, ctx, agents, "prod", "")
	if err != nil {
		t.Fatal(err)
	}
	if a.GetSocketPath() == b.GetSocketPath() {
		t.Fatal("sessions share a socket")
	}

	// Unlocking again must not interrupt a session.
	must(c.vault.UnlockVault(ctx, &shieldv1.UnlockVaultRequest{Pin: pin(testPIN)}))(t)
	if len(listKeys(t, a.GetSocketPath())) != 1 {
		t.Fatal("the agent lost its key")
	}

	must(c.vault.LockVault(ctx, &shieldv1.LockVaultRequest{}))(t)
	waitRemoved(t, a.GetSocketPath())
	waitRemoved(t, b.GetSocketPath())
	if _, err := first.Recv(); err != io.EOF {
		t.Fatalf("expected the call to end, got %v", err)
	}
	_, _, err = openAgent(t, ctx, agents, "prod", "")
	wantCode(t, err, codes.FailedPrecondition)
}

func TestAgentErrors(t *testing.T) {
	_, agents := agentDaemon(t, map[string][]byte{"protected": newKey(t, "secret"), "broken": []byte("not a key")})
	ctx := context.Background()
	for _, tc := range []struct {
		name, passphrase string
		code             codes.Code
	}{
		{"missing", "", codes.NotFound},
		{"broken", "", codes.FailedPrecondition},
		{"protected", "", codes.Unauthenticated},
		{"protected", "wrong", codes.Unauthenticated},
	} {
		_, _, err := openAgent(t, ctx, agents, tc.name, tc.passphrase)
		wantCode(t, err, tc.code)
	}
	_, reply, err := openAgent(t, ctx, agents, "protected", "secret")
	if err != nil {
		t.Fatal(err)
	}
	if len(listKeys(t, reply.GetSocketPath())) != 1 {
		t.Fatal("the protected key was not loaded")
	}
}
