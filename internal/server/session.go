// Package server implements the daemon-side gRPC services.
package server

import (
	"errors"
	"log/slog"
	"sync"
	"time"

	"github.com/dias-andre/shield/internal/config"
	"github.com/dias-andre/shield/internal/services"
	"github.com/dias-andre/shield/internal/unlock"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

type Session struct {
	mu sync.RWMutex

	lockTimer *time.Timer
	// generation tells a timer that already fired whether it is outdated.
	generation uint64

	// open is nil while the vault is locked.
	open *services.OpenVault
	// agents are the ssh agents currently holding a key of the vault.
	agents map[*keyAgent]struct{}

	path         string
	vaultService *services.VaultService
	manager      *unlock.Manager
	config       *config.Config
}

type SessionConfig struct {
	Path          string
	VaultService  *services.VaultService
	UnlockManager *unlock.Manager
	Config        *config.Config
}

func NewSession(cfg SessionConfig) *Session {
	return &Session{
		path:         cfg.Path,
		vaultService: cfg.VaultService,
		manager:      cfg.UnlockManager,
		config:       cfg.Config,
	}
}

// openWith runs a vault operation and keeps its result unlocked. Holding the
// session for the whole operation means no entry is written while the file is
// being replaced, and a lock requested meanwhile applies afterwards.
func (s *Session) openWith(operation func() (*unlock.Result, error)) (*unlock.Result, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	result, err := s.run(operation)
	if err != nil {
		return nil, err
	}
	s.open = result.Open
	minutes := s.config.Daemon.UnlockCacheMinutes
	if minutes <= 0 {
		minutes = 15
	}
	generation := s.generation
	s.lockTimer = time.AfterFunc(time.Duration(minutes)*time.Minute, func() { s.expire(generation) })
	return result, nil
}

// replaceWith runs an operation that writes a new vault and leaves it locked: the
// key is wiped at once, so the user has to prove they know the PIN by unlocking.
func (s *Session) replaceWith(operation func() (*unlock.Result, error)) (*unlock.Result, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	result, err := s.run(operation)
	if err != nil {
		return nil, err
	}
	s.closeAgents()
	result.Open.Close()
	return result, nil
}

// run performs a vault operation and drops whatever was unlocked before it. The
// caller holds mu.
func (s *Session) run(operation func() (*unlock.Result, error)) (*unlock.Result, error) {
	result, err := operation()
	if err != nil {
		return nil, err
	}
	if result.BackupPath != "" {
		slog.Debug("previous vault file preserved", "from_version", result.FromVersion, "to_version", result.Open.Version(), "backup", result.BackupPath)
	}
	s.close()
	return result, nil
}

// close wipes the unlocked vault. The caller holds mu.
func (s *Session) close() {
	s.generation++
	if s.lockTimer != nil {
		s.lockTimer.Stop()
		s.lockTimer = nil
	}
	if s.open != nil {
		s.open.Close()
		s.open = nil
	}
}

func (s *Session) expire(generation uint64) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if generation == s.generation {
		s.closeAgents()
		s.close()
	}
}

// LockVault wipes the unlocked vault and closes every ssh agent.
func (s *Session) LockVault() {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.closeAgents()
	s.close()
}

// closeAgents drops the keys held by ssh agents. The caller holds mu.
func (s *Session) closeAgents() {
	for keys := range s.agents {
		keys.close()
	}
	clear(s.agents)
}

func (s *Session) closeAgent(keys *keyAgent) {
	s.mu.Lock()
	defer s.mu.Unlock()
	keys.close()
	delete(s.agents, keys)
}

func (s *Session) requireUnlocked() error {
	if s.open == nil {
		return status.Error(codes.FailedPrecondition, "vault is locked; run `shield unlock`")
	}
	return nil
}

// save backs up the file and persists the unlocked vault. The caller holds mu.
func (s *Session) save() error {
	if err := s.manager.BeforeChange(); err != nil {
		return status.Errorf(codes.Internal, "failed to back up the vault before changing it: %v", err)
	}
	err := s.vaultService.Save(s.open)
	switch {
	case errors.Is(err, services.ErrVaultChanged):
		return status.Error(codes.FailedPrecondition, err.Error())
	case err != nil:
		return status.Errorf(codes.Internal, "failed to save vault: %v", err)
	}
	return nil
}
