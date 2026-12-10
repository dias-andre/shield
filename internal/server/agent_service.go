package server

import (
	"crypto/x509"
	"errors"
	"log/slog"

	shieldv1 "github.com/dias-andre/shield/internal/gen/shield/v1"
	"golang.org/x/crypto/ssh"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/peer"
	"google.golang.org/grpc/status"
)

var errUnknownCaller = status.Error(codes.PermissionDenied, "cannot identify the calling process")

type agentService struct {
	shieldv1.UnimplementedAgentServiceServer
	session *Session
}

func (a *agentService) OpenAgent(stream grpc.BidiStreamingServer[shieldv1.OpenAgentRequest, shieldv1.OpenAgentResponse]) error {
	req, err := stream.Recv()
	if err != nil {
		return err
	}
	defer clear(req.Passphrase)

	// The kernel says who is calling; the agent will only serve that process.
	caller, ok := peer.FromContext(stream.Context())
	if !ok {
		return errUnknownCaller
	}
	address, ok := caller.Addr.(peerAddr)
	if !ok {
		return errUnknownCaller
	}

	reply, keys, err := a.session.openAgent(req.GetName(), req.GetPassphrase(), address.pid)
	if err != nil {
		return err
	}
	if keys == nil {
		return stream.Send(reply)
	}
	defer a.session.closeAgent(keys)
	if err := stream.Send(reply); err != nil {
		return err
	}

	// Recv returns when the client closes its side or the connection drops.
	released := make(chan struct{})
	go func() {
		_, _ = stream.Recv()
		close(released)
	}()
	select {
	case <-released:
	case <-keys.done:
	}
	return nil
}

// openAgent starts an agent for an entry and tracks it so that locking closes it.
// The agent is nil if the entry does not authenticate with a key.
func (s *Session) openAgent(name string, passphrase []byte, owner int) (*shieldv1.OpenAgentResponse, *keyAgent, error) {
	// Holding the lock until the agent is tracked means a concurrent lock cannot
	// miss it.
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := s.requireUnlocked(); err != nil {
		return nil, nil, err
	}
	entry, exists := s.open.Vault.Entries[name]
	if !exists {
		slog.Warn("connection requested for unknown entry", "name", name)
		return nil, nil, errEntryNotFound(name)
	}
	slog.Info("entry connection requested", "name", name, "auth", entry.AuthType)
	reply := &shieldv1.OpenAgentResponse{
		Entry:      entryToProto(name, entry),
		AuthMethod: authMethodToProto[entry.AuthType],
	}
	if reply.AuthMethod != shieldv1.AuthMethod_AUTH_METHOD_KEY {
		return reply, nil, nil
	}

	key, err := parsePrivateKey(entry.PrivateKey, passphrase)
	if err != nil {
		return nil, nil, err
	}
	keys, err := startKeyAgent(key, name, owner)
	if err != nil {
		return nil, nil, status.Errorf(codes.Internal, "failed to start the ssh agent: %v", err)
	}
	if s.agents == nil {
		s.agents = make(map[*keyAgent]struct{})
	}
	s.agents[keys] = struct{}{}
	reply.SocketPath = keys.socketPath
	return reply, keys, nil
}

func parsePrivateKey(pem, passphrase []byte) (any, error) {
	key, err := ssh.ParseRawPrivateKey(pem)
	var protected *ssh.PassphraseMissingError
	if errors.As(err, &protected) {
		if len(passphrase) == 0 {
			return nil, status.Error(codes.Unauthenticated, "the private key is protected by a passphrase")
		}
		key, err = ssh.ParseRawPrivateKeyWithPassphrase(pem, passphrase)
		if errors.Is(err, x509.IncorrectPasswordError) {
			return nil, status.Error(codes.Unauthenticated, "wrong passphrase for the private key")
		}
	}
	if err != nil {
		return nil, status.Errorf(codes.FailedPrecondition, "invalid private key: %v", err)
	}
	return key, nil
}
