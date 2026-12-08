package server

import (
	"context"
	"log/slog"

	"github.com/dias-andre/shield/internal/core"
	shieldv1 "github.com/dias-andre/shield/internal/gen/shield/v1"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

type entryService struct {
	shieldv1.UnimplementedEntryServiceServer
	vaults *Registry
}

var authMethodToProto = map[core.AuthMethod]shieldv1.AuthMethod{
	core.NoneAuthMethod:     shieldv1.AuthMethod_AUTH_METHOD_NONE,
	core.AuthMethodKey:      shieldv1.AuthMethod_AUTH_METHOD_KEY,
	core.AuthMethodPassword: shieldv1.AuthMethod_AUTH_METHOD_PASSWORD,
}

var authMethodFromProto = map[shieldv1.AuthMethod]core.AuthMethod{
	shieldv1.AuthMethod_AUTH_METHOD_NONE:     core.NoneAuthMethod,
	shieldv1.AuthMethod_AUTH_METHOD_KEY:      core.AuthMethodKey,
	shieldv1.AuthMethod_AUTH_METHOD_PASSWORD: core.AuthMethodPassword,
}

func entryToProto(name string, entry core.SSHEntry) *shieldv1.Entry {
	return &shieldv1.Entry{Name: name, User: entry.User, Host: entry.Host}
}

func errEntryNotFound(name string) error {
	return status.Errorf(codes.NotFound, "server '%s' not found", name)
}

func (e *entryService) ListEntries(ctx context.Context, _ *shieldv1.ListEntriesRequest) (*shieldv1.ListEntriesResponse, error) {
	s, err := e.vaults.session(ctx)
	if err != nil {
		return nil, err
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	if err := s.requireUnlocked(); err != nil {
		return nil, err
	}
	reply := &shieldv1.ListEntriesResponse{Entries: make([]*shieldv1.Entry, 0, len(s.open.Vault.Entries))}
	for name, entry := range s.open.Vault.Entries {
		reply.Entries = append(reply.Entries, entryToProto(name, entry))
	}
	return reply, nil
}

func (e *entryService) GetEntry(ctx context.Context, req *shieldv1.GetEntryRequest) (*shieldv1.GetEntryResponse, error) {
	s, err := e.vaults.session(ctx)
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
		slog.Warn("entry lookup failed", "name", req.GetName())
		return nil, errEntryNotFound(req.GetName())
	}
	return &shieldv1.GetEntryResponse{Entry: entryToProto(req.GetName(), entry)}, nil
}

func (e *entryService) CreateEntry(ctx context.Context, req *shieldv1.CreateEntryRequest) (*shieldv1.CreateEntryResponse, error) {
	name := req.GetEntry().GetName()
	authType, known := authMethodFromProto[req.GetAuthMethod()]
	if !known {
		return nil, status.Error(codes.InvalidArgument, "unknown authentication method")
	}

	s, err := e.vaults.session(ctx)
	if err != nil {
		return nil, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := s.requireUnlocked(); err != nil {
		return nil, err
	}
	slog.Info("creating SSH entry", "name", name)

	if _, exists := s.open.Vault.Entries[name]; exists {
		return nil, status.Error(codes.AlreadyExists, "name already exists")
	}

	newEntry := core.SSHEntry{
		Name:     name,
		User:     req.GetEntry().GetUser(),
		Host:     req.GetEntry().GetHost(),
		AuthType: authType,
	}
	if authType == core.AuthMethodKey {
		newEntry.PrivateKey = append([]byte(nil), req.GetPrivateKey()...)
	}
	clear(req.PrivateKey)

	s.open.Vault.Entries[name] = newEntry
	if err := s.save(); err != nil {
		delete(s.open.Vault.Entries, name)
		return nil, err
	}
	slog.Info("SSH entry created", "name", name, "auth", authType)
	return &shieldv1.CreateEntryResponse{}, nil
}

func (e *entryService) RemoveEntry(ctx context.Context, req *shieldv1.RemoveEntryRequest) (*shieldv1.RemoveEntryResponse, error) {
	name := req.GetName()
	s, err := e.vaults.session(ctx)
	if err != nil {
		return nil, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := s.requireUnlocked(); err != nil {
		return nil, err
	}
	entry, exists := s.open.Vault.Entries[name]
	if !exists {
		slog.Warn("entry removal requested for unknown entry", "name", name)
		return nil, errEntryNotFound(name)
	}
	delete(s.open.Vault.Entries, name)
	if err := s.save(); err != nil {
		s.open.Vault.Entries[name] = entry
		slog.Error("failed to remove entry", "name", name, "error", err)
		return nil, err
	}
	slog.Info("entry removed", "name", name)
	return &shieldv1.RemoveEntryResponse{}, nil
}
