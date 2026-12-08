package server

import (
	"context"
	"path/filepath"
	"sync"

	"github.com/dias-andre/shield/internal/core"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/status"
)

// Registry holds one session per vault file, so that each vault is locked and
// unlocked on its own.
type Registry struct {
	mu          sync.Mutex
	defaultPath string
	build       func(path string) (*Session, error)
	sessions    map[string]*Session
}

// NewRegistry creates sessions on demand with build.
func NewRegistry(defaultPath string, build func(path string) (*Session, error)) *Registry {
	return &Registry{defaultPath: filepath.Clean(defaultPath), build: build, sessions: map[string]*Session{}}
}

// selected returns the vault path the client asked for, if any.
func selected(ctx context.Context) string {
	if values := metadata.ValueFromIncomingContext(ctx, core.VaultPathMetadata); len(values) > 0 {
		return values[0]
	}
	return ""
}

func (r *Registry) session(ctx context.Context) (*Session, error) {
	path := selected(ctx)
	if path == "" {
		path = r.defaultPath
	}
	if !filepath.IsAbs(path) {
		return nil, status.Error(codes.InvalidArgument, "vault path must be absolute")
	}
	path = filepath.Clean(path)

	r.mu.Lock()
	defer r.mu.Unlock()
	if session, ok := r.sessions[path]; ok {
		return session, nil
	}
	session, err := r.build(path)
	if err != nil {
		return nil, status.Errorf(codes.Internal, "open vault %s: %v", path, err)
	}
	r.sessions[path] = session
	return session, nil
}

// LockAll locks every vault.
func (r *Registry) LockAll() {
	r.mu.Lock()
	sessions := make([]*Session, 0, len(r.sessions))
	for _, session := range r.sessions {
		sessions = append(sessions, session)
	}
	r.mu.Unlock()
	for _, session := range sessions {
		session.LockVault()
	}
}
