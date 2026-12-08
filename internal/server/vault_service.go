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
	services.VaultAbsent:          shieldv1.VaultCompatibility_VAULT_COMPATIBILITY_ABSENT,
	services.VaultCompatible:      shieldv1.VaultCompatibility_VAULT_COMPATIBILITY_COMPATIBLE,
	services.VaultLegacy:          shieldv1.VaultCompatibility_VAULT_COMPATIBILITY_LEGACY_MIGRATION_REQUIRED,
	services.VaultPINMigration:    shieldv1.VaultCompatibility_VAULT_COMPATIBILITY_PIN_FORMAT_MIGRATION_REQUIRED,
	services.VaultUnsupported:     shieldv1.VaultCompatibility_VAULT_COMPATIBILITY_UNSUPPORTED_VERSION,
	services.VaultInvalid:         shieldv1.VaultCompatibility_VAULT_COMPATIBILITY_INVALID,
	services.VaultHybridMigration: shieldv1.VaultCompatibility_VAULT_COMPATIBILITY_HYBRID_FORMAT_MIGRATION_REQUIRED,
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

func (v *vaultService) InspectVault(ctx context.Context, _ *shieldv1.InspectVaultRequest) (*shieldv1.InspectVaultResponse, error) {
	s := v.session
	inspection, err := s.manager.Inspect()
	if err != nil {
		return nil, status.Error(codes.Internal, err.Error())
	}
	return &shieldv1.InspectVaultResponse{
		Exists:            inspection.Vault.Exists,
		Compatibility:     compatibilityToProto[inspection.Vault.Compatibility],
		KeyShare:          keyStatusToProto(inspection.KeyShare),
		LegacyMasterKey:   keyStatusToProto(inspection.LegacyMasterKey),
		UnlockMode:        modeToProto[inspection.Vault.Mode],
		Suite:             inspection.Vault.Suite,
		DefaultUnlockMode: modeToProto[inspection.DefaultMode],
	}, nil
}

func (v *vaultService) InitializeVault(ctx context.Context, req *shieldv1.InitializeVaultRequest) (*shieldv1.InitializeVaultResponse, error) {
	result, err := v.open(ctx, req.GetPin(), req.GetUnlockMode(), (*unlock.Manager).Create, (*Session).replaceWith)
	if err != nil {
		return nil, err
	}
	return &shieldv1.InitializeVaultResponse{UnlockMode: modeToProto[result.Open.Mode]}, nil
}

func (v *vaultService) ResetVault(ctx context.Context, req *shieldv1.ResetVaultRequest) (*shieldv1.ResetVaultResponse, error) {
	result, err := v.open(ctx, req.GetPin(), req.GetUnlockMode(), (*unlock.Manager).Reset, (*Session).replaceWith)
	if err != nil {
		return nil, err
	}
	return &shieldv1.ResetVaultResponse{BackedUp: result.BackupPath != "", UnlockMode: modeToProto[result.Open.Mode]}, nil
}

func (v *vaultService) UnlockVault(ctx context.Context, req *shieldv1.UnlockVaultRequest) (*shieldv1.UnlockVaultResponse, error) {
	result, err := v.open(ctx, req.GetPin(), req.GetUnlockMode(), (*unlock.Manager).Unlock, (*Session).openWith)
	if err != nil {
		return nil, err
	}
	return &shieldv1.UnlockVaultResponse{BackedUp: result.BackupPath != "", UnlockMode: modeToProto[result.Open.Mode]}, nil
}

func (v *vaultService) LockVault(_ context.Context, _ *shieldv1.LockVaultRequest) (*shieldv1.LockVaultResponse, error) {
	s := v.session
	s.LockVault()
	return &shieldv1.LockVaultResponse{}, nil
}

func (v *vaultService) ExportVault(ctx context.Context, req *shieldv1.ExportVaultRequest) (*shieldv1.ExportVaultResponse, error) {
	defer clear(req.GetPin())
	defer clear(req.GetExportPin())
	if !req.GetRaw() && (len(req.GetPin()) == 0 || len(req.GetExportPin()) == 0) {
		return nil, status.Error(codes.InvalidArgument, "PIN cannot be empty")
	}
	s := v.session
	// Exporting reads the vault file and changes nothing, so it can run while
	// the vault is locked or unlocked; a read lock keeps writes out meanwhile.
	s.mu.RLock()
	defer s.mu.RUnlock()
	var data []byte
	var err error
	if req.GetRaw() {
		data, err = s.manager.ExportRaw()
	} else {
		data, err = s.manager.Export(req.GetPin(), req.GetExportPin())
	}
	switch {
	case errors.Is(err, services.ErrDecryptionFailed):
		return nil, status.Error(codes.Unauthenticated, err.Error())
	case errors.Is(err, core.ErrPINTooShort):
		return nil, status.Error(codes.InvalidArgument, err.Error())
	case err != nil:
		return nil, status.Error(codes.FailedPrecondition, err.Error())
	}
	return &shieldv1.ExportVaultResponse{Data: data}, nil
}

func (v *vaultService) VerifyVault(context.Context, *shieldv1.VerifyVaultRequest) (*shieldv1.VerifyVaultResponse, error) {
	s := v.session
	s.mu.RLock()
	defer s.mu.RUnlock()
	health, err := s.vaultService.CheckVaultHealth()
	switch {
	case errors.Is(err, core.ErrVaultFileNotExists):
		return nil, status.Error(codes.FailedPrecondition, "no vault exists; run `shield setup` first")
	case err != nil:
		return nil, status.Error(codes.Internal, err.Error())
	}
	return &shieldv1.VerifyVaultResponse{SizeOk: health.SizeOK, FormatOk: health.FormatOK, PermissionsOk: health.PermissionsOK}, nil
}

// open validates the request, runs the operation, maps its failure to a status
// code and wipes the PIN. The mode of the returned result is safe to read.
func (v *vaultService) open(ctx context.Context, pin []byte, requested shieldv1.UnlockMode, operation func(*unlock.Manager, []byte, core.UnlockMode) (*unlock.Result, error), keep func(*Session, func() (*unlock.Result, error)) (*unlock.Result, error)) (*unlock.Result, error) {
	defer clear(pin)
	if len(pin) == 0 {
		return nil, status.Error(codes.InvalidArgument, "PIN cannot be empty")
	}
	mode, known := modeFromProto[requested]
	if !known {
		return nil, status.Error(codes.InvalidArgument, "unknown unlock mode")
	}
	s := v.session
	result, err := keep(s, func() (*unlock.Result, error) { return operation(s.manager, pin, mode) })
	switch {
	case errors.Is(err, services.ErrDecryptionFailed):
		return nil, status.Error(codes.Unauthenticated, err.Error())
	case errors.Is(err, core.ErrPINTooShort):
		return nil, status.Error(codes.InvalidArgument, err.Error())
	case err != nil:
		return nil, status.Error(codes.FailedPrecondition, err.Error())
	}
	return result, nil
}
