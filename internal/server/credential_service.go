package server

import (
	"context"
	"log/slog"

	shieldv1 "github.com/dias-andre/shield/internal/gen/shield/v1"
)

type credentialService struct {
	shieldv1.UnimplementedCredentialServiceServer
	vaults *Registry
}

func (c *credentialService) GetCredentials(ctx context.Context, req *shieldv1.GetCredentialsRequest) (*shieldv1.GetCredentialsResponse, error) {
	s, err := c.vaults.session(ctx)
	if err != nil {
		return nil, err
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	if err := s.requireUnlocked(); err != nil {
		return nil, err
	}
	entry, exists := s.open.Vault.Entries[req.GetName()]
	if !exists {
		slog.Warn("connection requested for unknown entry", "name", req.GetName())
		return nil, errEntryNotFound(req.GetName())
	}
	slog.Info("entry connection requested", "name", req.GetName(), "auth", entry.AuthType)
	// The key is copied because gRPC serializes the reply after the lock is
	// released, when auto-lock may already be wiping the vault.
	return &shieldv1.GetCredentialsResponse{
		Entry:      entryToProto(req.GetName(), entry),
		AuthMethod: authMethodToProto[entry.AuthType],
		PrivateKey: append([]byte(nil), entry.PrivateKey...),
	}, nil
}

func (c *credentialService) GetPrivateKey(ctx context.Context, req *shieldv1.GetPrivateKeyRequest) (*shieldv1.GetPrivateKeyResponse, error) {
	s, err := c.vaults.session(ctx)
	if err != nil {
		return nil, err
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	if err := s.requireUnlocked(); err != nil {
		return nil, err
	}
	entry, exists := s.open.Vault.Entries[req.GetName()]
	if !exists {
		return nil, errEntryNotFound(req.GetName())
	}
	return &shieldv1.GetPrivateKeyResponse{PrivateKey: append([]byte(nil), entry.PrivateKey...)}, nil
}
