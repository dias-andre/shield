package server

import (
	"context"
	"errors"
	"log/slog"

	"github.com/dias-andre/shield/internal/backup"
	shieldv1 "github.com/dias-andre/shield/internal/gen/shield/v1"
	"github.com/dias-andre/shield/internal/services"
	"github.com/dias-andre/shield/internal/unlock"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

type backupService struct {
	shieldv1.UnimplementedBackupServiceServer
	vaults *Registry
}

func backupToProto(b unlock.Backup) *shieldv1.Backup {
	return &shieldv1.Backup{
		Name:          b.Name,
		Reason:        b.Reason,
		CreatedAtUnix: b.CreatedAt.Unix(),
		Version:       b.Version,
		UnlockMode:    modeToProto[b.Mode],
	}
}

func backupError(err error) error {
	switch {
	case errors.Is(err, backup.ErrNotFound):
		return status.Error(codes.NotFound, err.Error())
	case errors.Is(err, backup.ErrNoVault):
		return status.Error(codes.FailedPrecondition, err.Error())
	case errors.Is(err, services.ErrDecryptionFailed):
		return status.Error(codes.Unauthenticated, err.Error())
	}
	return status.Error(codes.FailedPrecondition, err.Error())
}

func (b *backupService) CreateBackup(ctx context.Context, _ *shieldv1.CreateBackupRequest) (*shieldv1.CreateBackupResponse, error) {
	s, err := b.vaults.session(ctx)
	if err != nil {
		return nil, err
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	created, err := s.manager.CreateBackup()
	if err != nil {
		return nil, backupError(err)
	}
	return &shieldv1.CreateBackupResponse{Backup: backupToProto(created)}, nil
}

func (b *backupService) ListBackups(ctx context.Context, _ *shieldv1.ListBackupsRequest) (*shieldv1.ListBackupsResponse, error) {
	s, err := b.vaults.session(ctx)
	if err != nil {
		return nil, err
	}
	all, err := s.manager.Backups()
	if err != nil {
		return nil, status.Error(codes.Internal, err.Error())
	}
	reply := &shieldv1.ListBackupsResponse{Directory: s.manager.BackupDir()}
	for _, item := range all {
		reply.Backups = append(reply.Backups, backupToProto(item))
	}
	return reply, nil
}

func (b *backupService) RestoreBackup(ctx context.Context, req *shieldv1.RestoreBackupRequest) (*shieldv1.RestoreBackupResponse, error) {
	defer clear(req.GetPin())
	if len(req.GetPin()) == 0 {
		return nil, status.Error(codes.InvalidArgument, "PIN cannot be empty")
	}
	s, err := b.vaults.session(ctx)
	if err != nil {
		return nil, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	previous, err := s.manager.Restore(req.GetName(), req.GetPin())
	if err != nil {
		return nil, backupError(err)
	}
	// The unlocked entries belong to the replaced file.
	s.close()
	slog.Info("vault restored from backup", "backup", req.GetName(), "previous", previous)
	return &shieldv1.RestoreBackupResponse{PreviousBackupPath: previous}, nil
}
