package server

import (
	"context"
	"errors"

	shieldv1 "github.com/dias-andre/shield/internal/gen/shield/v1"
	"github.com/dias-andre/shield/internal/migrations"
	"github.com/dias-andre/shield/internal/services"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

type vaultService struct {
	shieldv1.UnimplementedVaultServiceServer
	session *Session
}

var compatibilityToProto = map[services.VaultCompatibility]shieldv1.VaultCompatibility{
	services.VaultAbsent:       shieldv1.VaultCompatibility_VAULT_COMPATIBILITY_ABSENT,
	services.VaultCompatible:   shieldv1.VaultCompatibility_VAULT_COMPATIBILITY_COMPATIBLE,
	services.VaultLegacy:       shieldv1.VaultCompatibility_VAULT_COMPATIBILITY_LEGACY_MIGRATION_REQUIRED,
	services.VaultPINMigration: shieldv1.VaultCompatibility_VAULT_COMPATIBILITY_PIN_FORMAT_MIGRATION_REQUIRED,
	services.VaultUnsupported:  shieldv1.VaultCompatibility_VAULT_COMPATIBILITY_UNSUPPORTED_VERSION,
	services.VaultInvalid:      shieldv1.VaultCompatibility_VAULT_COMPATIBILITY_INVALID,
}

func (v *vaultService) InspectVault(context.Context, *shieldv1.InspectVaultRequest) (*shieldv1.InspectVaultResponse, error) {
	var inspection migrations.Inspection
	var err error
	if v.session.migrationManager != nil {
		inspection, err = v.session.migrationManager.Inspect()
	} else {
		inspection.Vault, err = v.session.vaultService.InspectVault()
	}
	if err != nil {
		return nil, status.Error(codes.Internal, err.Error())
	}
	return &shieldv1.InspectVaultResponse{
		Exists:        inspection.Vault.Exists,
		Version:       inspection.Vault.Version,
		Compatibility: compatibilityToProto[inspection.Vault.Compatibility],
		Reason:        inspection.Vault.Reason,
		KeyShare: &shieldv1.KeyStatus{
			Checked: inspection.KeyShareChecked,
			Exists:  inspection.KeyShareExists,
			Valid:   inspection.KeyShareValid,
			Error:   inspection.KeyShareError,
		},
		LegacyMasterKey: &shieldv1.KeyStatus{
			Checked: inspection.LegacyMasterKeyChecked,
			Exists:  inspection.LegacyMasterKeyExists,
			Error:   inspection.LegacyMasterKeyError,
		},
	}, nil
}

func (v *vaultService) InitializeVault(_ context.Context, req *shieldv1.InitializeVaultRequest) (*shieldv1.InitializeVaultResponse, error) {
	if _, err := v.open(req.GetPin(), true, false); err != nil {
		return nil, err
	}
	return &shieldv1.InitializeVaultResponse{}, nil
}

func (v *vaultService) ResetVault(_ context.Context, req *shieldv1.ResetVaultRequest) (*shieldv1.ResetVaultResponse, error) {
	backupPath, err := v.open(req.GetPin(), true, true)
	if err != nil {
		return nil, err
	}
	return &shieldv1.ResetVaultResponse{BackupPath: backupPath}, nil
}

func (v *vaultService) UnlockVault(_ context.Context, req *shieldv1.UnlockVaultRequest) (*shieldv1.UnlockVaultResponse, error) {
	backupPath, err := v.open(req.GetPin(), false, false)
	if err != nil {
		return nil, err
	}
	return &shieldv1.UnlockVaultResponse{BackupPath: backupPath}, nil
}

func (v *vaultService) LockVault(context.Context, *shieldv1.LockVaultRequest) (*shieldv1.LockVaultResponse, error) {
	v.session.LockVault()
	return &shieldv1.LockVaultResponse{}, nil
}

// open rejects empty PINs and maps unlock failures to status codes. The PIN is
// wiped by UnlockWithPIN.
func (v *vaultService) open(pin []byte, create, reset bool) (string, error) {
	if len(pin) == 0 {
		return "", status.Error(codes.InvalidArgument, "PIN cannot be empty")
	}
	backupPath, err := v.session.UnlockWithPIN(pin, create, reset)
	switch {
	case errors.Is(err, services.ErrDecryptionFailed):
		return "", status.Error(codes.Unauthenticated, err.Error())
	case err != nil:
		return "", status.Error(codes.FailedPrecondition, err.Error())
	}
	return backupPath, nil
}
