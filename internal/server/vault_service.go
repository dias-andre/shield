package server

import (
	"context"
	"errors"

	"github.com/dias-andre/shield/internal/core"
	shieldv1 "github.com/dias-andre/shield/internal/gen/shield/v1"
	"github.com/dias-andre/shield/internal/services"
	"github.com/dias-andre/shield/internal/unlock"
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

var modeToProto = map[core.UnlockMode]shieldv1.UnlockMode{
	core.UnlockModePIN:     shieldv1.UnlockMode_UNLOCK_MODE_PIN,
	core.UnlockModeKeyring: shieldv1.UnlockMode_UNLOCK_MODE_KEYRING,
}

var modeFromProto = map[shieldv1.UnlockMode]core.UnlockMode{
	shieldv1.UnlockMode_UNLOCK_MODE_UNSPECIFIED: "",
	shieldv1.UnlockMode_UNLOCK_MODE_PIN:         core.UnlockModePIN,
	shieldv1.UnlockMode_UNLOCK_MODE_KEYRING:     core.UnlockModeKeyring,
}

func keyStatusToProto(k unlock.KeyStatus) *shieldv1.KeyStatus {
	return &shieldv1.KeyStatus{Checked: k.Checked, Exists: k.Exists, Valid: k.Valid, Error: k.Error}
}

func (v *vaultService) InspectVault(context.Context, *shieldv1.InspectVaultRequest) (*shieldv1.InspectVaultResponse, error) {
	inspection, err := v.session.manager.Inspect()
	if err != nil {
		return nil, status.Error(codes.Internal, err.Error())
	}
	return &shieldv1.InspectVaultResponse{
		Exists:            inspection.Vault.Exists,
		Version:           inspection.Vault.Version,
		Compatibility:     compatibilityToProto[inspection.Vault.Compatibility],
		Reason:            inspection.Vault.Reason,
		KeyShare:          keyStatusToProto(inspection.KeyShare),
		LegacyMasterKey:   keyStatusToProto(inspection.LegacyMasterKey),
		UnlockMode:        modeToProto[inspection.Vault.Mode],
		Suite:             inspection.Vault.Suite,
		DefaultUnlockMode: modeToProto[inspection.DefaultMode],
	}, nil
}

func (v *vaultService) InitializeVault(_ context.Context, req *shieldv1.InitializeVaultRequest) (*shieldv1.InitializeVaultResponse, error) {
	result, err := v.open(req.GetPin(), req.GetUnlockMode(), v.session.manager.Create)
	if err != nil {
		return nil, err
	}
	return &shieldv1.InitializeVaultResponse{UnlockMode: modeToProto[result.Open.Mode]}, nil
}

func (v *vaultService) ResetVault(_ context.Context, req *shieldv1.ResetVaultRequest) (*shieldv1.ResetVaultResponse, error) {
	result, err := v.open(req.GetPin(), req.GetUnlockMode(), v.session.manager.Reset)
	if err != nil {
		return nil, err
	}
	return &shieldv1.ResetVaultResponse{BackupPath: result.BackupPath, UnlockMode: modeToProto[result.Open.Mode]}, nil
}

func (v *vaultService) UnlockVault(_ context.Context, req *shieldv1.UnlockVaultRequest) (*shieldv1.UnlockVaultResponse, error) {
	result, err := v.open(req.GetPin(), req.GetUnlockMode(), v.session.manager.Unlock)
	if err != nil {
		return nil, err
	}
	return &shieldv1.UnlockVaultResponse{BackupPath: result.BackupPath, UnlockMode: modeToProto[result.Open.Mode]}, nil
}

func (v *vaultService) LockVault(context.Context, *shieldv1.LockVaultRequest) (*shieldv1.LockVaultResponse, error) {
	v.session.LockVault()
	return &shieldv1.LockVaultResponse{}, nil
}

// open validates the request, runs the operation, maps its failure to a status
// code and wipes the PIN. The mode of the returned result is safe to read.
func (v *vaultService) open(pin []byte, requested shieldv1.UnlockMode, operation func([]byte, core.UnlockMode) (*unlock.Result, error)) (*unlock.Result, error) {
	defer clear(pin)
	if len(pin) == 0 {
		return nil, status.Error(codes.InvalidArgument, "PIN cannot be empty")
	}
	mode, known := modeFromProto[requested]
	if !known {
		return nil, status.Error(codes.InvalidArgument, "unknown unlock mode")
	}
	result, err := v.session.openWith(func() (*unlock.Result, error) { return operation(pin, mode) })
	switch {
	case errors.Is(err, services.ErrDecryptionFailed):
		return nil, status.Error(codes.Unauthenticated, err.Error())
	case err != nil:
		return nil, status.Error(codes.FailedPrecondition, err.Error())
	}
	return result, nil
}
