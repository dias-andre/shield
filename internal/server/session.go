// Package server implements the daemon-side gRPC services.
package server

import (
	"context"
	"errors"
	"log/slog"
	"path/filepath"
	"sync"
	"time"

	"github.com/dias-andre/shield/internal/config"
	"github.com/dias-andre/shield/internal/core"
	"github.com/dias-andre/shield/internal/services"
	"github.com/dias-andre/shield/internal/unlock"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

type Session struct {
	mu sync.RWMutex

	backupTrigger chan struct{}
	lockTimer     *time.Timer
	// generation tells a timer that already fired whether it is outdated.
	generation uint64

	// open is nil while the vault is locked.
	open *services.OpenVault

	vaultService services.VaultService
	manager      *unlock.Manager
	backup       core.BackupPort
	initStore    *services.InitializationStore
	config       *config.Config
}

type SessionConfig struct {
	BackupSystem  core.BackupPort
	VaultService  services.VaultService
	UnlockManager *unlock.Manager
	Config        *config.Config
}

func NewSession(cfg SessionConfig) *Session {
	return &Session{
		backupTrigger: make(chan struct{}, 1),

		vaultService: cfg.VaultService,
		manager:      cfg.UnlockManager,
		backup:       cfg.BackupSystem,
		config:       cfg.Config,
		initStore:    services.NewInitializationStore(filepath.Dir(cfg.Config.Vault.StorageDir)),
	}
}

func (s *Session) backupWorker() {
	for range s.backupTrigger {
		s.mu.RLock()
		if s.open == nil {
			s.mu.RUnlock()
			continue
		}
		vaultCopy := core.NewVault()
		s.vaultService.CopyVault(&vaultCopy, s.open.Vault)
		key := s.open.Key()
		s.mu.RUnlock()

		if err := s.backup.CreateBackup(&vaultCopy, key); err != nil {
			slog.Error("failed to create backup", "error", err)
		}
		clear(key)
		vaultCopy.Erase()
	}
}

func (s *Session) requestAsyncBackup() {
	select {
	case s.backupTrigger <- struct{}{}:
	default:
	}
}

func (s *Session) Init(ctx context.Context) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	_ = ctx
	s.recordInit(core.InitDeferredLazy, "vault remains locked until PIN unlock")
	return nil
}

// openWith runs a vault operation and keeps its result unlocked. Holding the
// session for the whole operation means no entry is written while the file is
// being replaced, and a lock requested meanwhile applies afterwards.
func (s *Session) openWith(operation func() (*unlock.Result, error)) (*unlock.Result, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	result, err := operation()
	if err != nil {
		return nil, err
	}
	if result.BackupPath != "" {
		slog.Info("previous vault file preserved", "from_version", result.FromVersion, "to_version", result.Open.Version(), "backup", result.BackupPath)
	}
	s.close()
	s.open = result.Open
	minutes := s.config.Daemon.UnlockCacheMinutes
	if minutes <= 0 {
		minutes = 15
	}
	generation := s.generation
	s.lockTimer = time.AfterFunc(time.Duration(minutes)*time.Minute, func() { s.expire(generation) })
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
		s.close()
	}
}

func (s *Session) LockVault() {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.close()
}

func (s *Session) requireUnlocked() error {
	if s.open == nil {
		return status.Error(codes.FailedPrecondition, "vault is locked; run `shield unlock`")
	}
	return nil
}

// save persists the unlocked vault. The caller holds mu.
func (s *Session) save() error {
	err := s.vaultService.Save(s.open)
	switch {
	case errors.Is(err, services.ErrVaultChanged):
		return status.Error(codes.FailedPrecondition, err.Error())
	case err != nil:
		return status.Errorf(codes.Internal, "failed to save vault: %v", err)
	}
	return nil
}

func (s *Session) recordInit(state core.VaultInitState, reason string) {
	record := &core.InitializationRecord{
		State:     state,
		ErrorMsg:  reason,
		Timestamp: time.Now(),
	}
	if err := s.initStore.Save(record); err != nil {
		slog.Error("failed to save init record", "error", err)
	}
}
