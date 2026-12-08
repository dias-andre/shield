package cli

import (
	"bufio"
	"bytes"
	"context"
	"fmt"
	"os"
	"strings"

	"github.com/AlecAivazis/survey/v2"
	"github.com/dias-andre/shield/internal/core"
	shieldv1 "github.com/dias-andre/shield/internal/gen/shield/v1"
	"github.com/dias-andre/shield/internal/services"
	"github.com/spf13/cobra"
	"golang.org/x/term"
)

var compatibilityNames = map[shieldv1.VaultCompatibility]services.VaultCompatibility{
	shieldv1.VaultCompatibility_VAULT_COMPATIBILITY_ABSENT:                           services.VaultAbsent,
	shieldv1.VaultCompatibility_VAULT_COMPATIBILITY_COMPATIBLE:                       services.VaultCompatible,
	shieldv1.VaultCompatibility_VAULT_COMPATIBILITY_LEGACY_MIGRATION_REQUIRED:        services.VaultLegacy,
	shieldv1.VaultCompatibility_VAULT_COMPATIBILITY_PIN_FORMAT_MIGRATION_REQUIRED:    services.VaultPINMigration,
	shieldv1.VaultCompatibility_VAULT_COMPATIBILITY_UNSUPPORTED_VERSION:              services.VaultUnsupported,
	shieldv1.VaultCompatibility_VAULT_COMPATIBILITY_INVALID:                          services.VaultInvalid,
	shieldv1.VaultCompatibility_VAULT_COMPATIBILITY_HYBRID_FORMAT_MIGRATION_REQUIRED: services.VaultHybridMigration,
}

// readPIN is a variable so tests can run without a terminal.
var readPIN = func(prompt string) ([]byte, error) {
	fmt.Fprint(os.Stderr, prompt)
	pin, err := term.ReadPassword(int(os.Stdin.Fd()))
	fmt.Fprintln(os.Stderr)
	if err != nil {
		return nil, err
	}
	if len(pin) == 0 {
		return nil, fmt.Errorf("PIN cannot be empty")
	}
	return pin, nil
}

var setupForce bool

var modeNames = map[shieldv1.UnlockMode]core.UnlockMode{
	shieldv1.UnlockMode_UNLOCK_MODE_PIN:     core.UnlockModePIN,
	shieldv1.UnlockMode_UNLOCK_MODE_KEYRING: core.UnlockModeKeyring,
}

var modeValues = map[core.UnlockMode]shieldv1.UnlockMode{
	core.UnlockModePIN:     shieldv1.UnlockMode_UNLOCK_MODE_PIN,
	core.UnlockModeKeyring: shieldv1.UnlockMode_UNLOCK_MODE_KEYRING,
}

// chooseMode asks how a new vault is unlocked. It is a variable so tests can run
// without a terminal.
var chooseMode = func(preferred core.UnlockMode) (core.UnlockMode, error) {
	fmt.Printf(`
How should the vault be unlocked?

  %-8s PIN plus a key kept in your system keyring. A copy of the vault file is
           useless without that key, and losing the keyring loses the vault.
  %-8s PIN only. No keyring needed and the file can move to another machine,
           so it requires a long passphrase (%d characters or more).

`, core.UnlockModeKeyring, core.UnlockModePIN, core.MinSolePINLength)
	var chosen string
	prompt := &survey.Select{
		Message: "Unlock method:",
		Options: []string{string(core.UnlockModeKeyring), string(core.UnlockModePIN)},
		Default: string(preferred),
	}
	if err := survey.AskOne(prompt, &chosen); err != nil {
		return "", fmt.Errorf("choose the unlock method (or set %s): %w", core.EnvUnlockMode, err)
	}
	return core.UnlockMode(chosen), nil
}

var modeDescriptions = map[core.UnlockMode]string{
	core.UnlockModePIN:     "pin (the PIN is the only protection of the vault file, so use a long passphrase)",
	core.UnlockModeKeyring: "keyring (PIN plus a key kept in the Secret Service)",
}

// checkSetup refuses a setup that cannot succeed before asking anything.
func checkSetup(info *shieldv1.InspectVaultResponse, reset bool) error {
	compatibility := compatibilityNames[info.GetCompatibility()]
	if !reset && compatibility != services.VaultAbsent {
		if info.Exists {
			return fmt.Errorf("setup refused: vault already exists (version %s, status %s): %s; use `shield unlock` or migrate the vault", info.Version, compatibility, info.Reason)
		}
		return fmt.Errorf("setup refused: vault state is %s: %s", compatibility, info.Reason)
	}
	if reset && info.Exists {
		fmt.Printf("Force setup will replace vault version %s. The daemon will preserve a recovery copy first.\n", info.Version)
		if legacyKey := info.GetLegacyMasterKey(); compatibility == services.VaultLegacy && legacyKey.GetChecked() && !legacyKey.GetExists() {
			fmt.Println("The old master key is unavailable; this backup is preserved, but it cannot be decrypted unless that key is recovered.")
		}
	}
	return nil
}

// checkSetupMode refuses a mode this machine cannot provide, before asking for a PIN.
func checkSetupMode(info *shieldv1.InspectVaultResponse, mode core.UnlockMode) error {
	// An existing PIN vault is inspected without touching the keyring, so the
	// daemon reports keyring problems when it creates the key.
	if keyShare := info.GetKeyShare(); mode == core.UnlockModeKeyring && keyShare.GetError() != "" {
		return fmt.Errorf("cannot access the Secret Service: %s (choose the %s method to create a vault without the keyring)", keyShare.GetError(), core.UnlockModePIN)
	}
	fmt.Printf("Unlock mode: %s.\n", modeDescriptions[mode])
	return nil
}

// checkUnlock explains what unlocking will do and refuses what cannot succeed.
func checkUnlock(info *shieldv1.InspectVaultResponse, requested core.UnlockMode) error {
	if !info.Exists {
		return fmt.Errorf("no vault exists; run `shield setup` first")
	}
	compatibility := compatibilityNames[info.GetCompatibility()]
	current := modeNames[info.GetUnlockMode()]
	fmt.Printf("Found vault version %s (%s).\n", info.Version, compatibility)

	keyShare, legacyKey := info.GetKeyShare(), info.GetLegacyMasterKey()
	target := current
	if requested != "" {
		target = requested
	}
	// Reading a keyring vault and writing one both need the keyring.
	readsShare := current == core.UnlockModeKeyring &&
		(compatibility == services.VaultCompatible || compatibility == services.VaultHybridMigration)
	writesShare := compatibility.NeedsMigration() && target == core.UnlockModeKeyring
	if (readsShare || writesShare) && keyShare.GetError() != "" {
		return fmt.Errorf("cannot access the Secret Service key share: %s", keyShare.GetError())
	}
	if readsShare && !keyShare.GetValid() {
		return fmt.Errorf("the keyring key of this vault is missing or invalid; it cannot be unlocked with this keyring")
	}

	if compatibility == services.VaultLegacy {
		if !legacyKey.GetChecked() {
			return fmt.Errorf("cannot inspect the legacy master key; the daemon has no legacy keyring adapter")
		}
		if legacyKey.GetError() != "" {
			return fmt.Errorf("cannot migrate this vault without reading the legacy master key: %s", legacyKey.GetError())
		}
		if !legacyKey.GetExists() {
			return fmt.Errorf("cannot migrate this vault: the legacy master key is unavailable")
		}
		fmt.Printf("This vault has no PIN yet; choose one for %s mode.\n", target)
	}
	switch {
	case compatibility.NeedsMigration():
		fmt.Printf("Unlock will migrate this vault to the current format in %s mode; the current file is kept as a backup.\n", target)
	case compatibility == services.VaultCompatible && target != current:
		fmt.Printf("%s=%s: the vault will be re-encrypted from %s to %s mode; the current file is kept as a backup.\n", core.EnvUnlockMode, requested, current, requested)
	}
	return nil
}

func unlock(ctx context.Context, create bool) error {
	reset := create && setupForce
	requested, err := core.ParseUnlockMode(os.Getenv(core.EnvUnlockMode))
	if err != nil {
		return fmt.Errorf("%s: %w", core.EnvUnlockMode, err)
	}
	if create {
		fmt.Println("Starting Shield vault setup…")
	} else {
		fmt.Println("Connecting to the Shield daemon…")
	}
	if err := connectDaemon(); err != nil {
		return err
	}
	fmt.Println("Checking vault format and key availability…")
	info, err := globalClient.vault.InspectVault(ctx, &shieldv1.InspectVaultRequest{})
	if err != nil {
		return fmt.Errorf("failed to inspect vault: %w", err)
	}
	fmt.Printf("Vault: %s\n", info.GetVaultPath())
	if create {
		err = checkSetup(info, reset)
	} else {
		err = checkUnlock(info, requested)
	}
	if err != nil {
		return err
	}

	if reset {
		fmt.Fprint(os.Stderr, "This replaces the active vault with an empty one; the old file will be preserved as a backup. Type RESET to continue: ")
		answer, readErr := bufio.NewReader(os.Stdin).ReadString('\n')
		if readErr != nil {
			return fmt.Errorf("failed to read reset confirmation: %w", readErr)
		}
		if strings.TrimSpace(answer) != "RESET" {
			return fmt.Errorf("force setup cancelled")
		}
	}
	if create {
		if requested == "" {
			if requested, err = chooseMode(modeNames[info.GetDefaultUnlockMode()]); err != nil {
				return err
			}
		}
		if err := checkSetupMode(info, requested); err != nil {
			return err
		}
	}
	pin, err := readPIN("PIN: ")
	if err != nil {
		return fmt.Errorf("failed to read PIN: %w", err)
	}
	defer clear(pin)
	// A PIN is chosen, and typed twice, for a new vault and for vaults that
	// never had one.
	compatibility := compatibilityNames[info.GetCompatibility()]
	if create || compatibility == services.VaultLegacy {
		mode := requested
		if mode == "" {
			mode = modeNames[info.GetUnlockMode()]
		}
		if err := core.ValidatePIN(pin, mode); err != nil {
			return err
		}
		confirmation, err := readPIN("Confirm PIN: ")
		if err != nil {
			return fmt.Errorf("failed to read PIN confirmation: %w", err)
		}
		matches := bytes.Equal(pin, confirmation)
		clear(confirmation)
		if !matches {
			return fmt.Errorf("PINs do not match")
		}
	}
	pinTooShort := map[core.UnlockMode]bool{
		core.UnlockModePIN:     core.ValidatePIN(pin, core.UnlockModePIN) != nil,
		core.UnlockModeKeyring: core.ValidatePIN(pin, core.UnlockModeKeyring) != nil,
	}

	fmt.Println("The daemon is deriving the vault key…")
	var backupPath string
	var mode shieldv1.UnlockMode
	switch {
	case reset:
		var reply *shieldv1.ResetVaultResponse
		reply, err = globalClient.vault.ResetVault(ctx, &shieldv1.ResetVaultRequest{Pin: pin, UnlockMode: modeValues[requested]})
		backupPath, mode = reply.GetBackupPath(), reply.GetUnlockMode()
	case create:
		var reply *shieldv1.InitializeVaultResponse
		reply, err = globalClient.vault.InitializeVault(ctx, &shieldv1.InitializeVaultRequest{Pin: pin, UnlockMode: modeValues[requested]})
		mode = reply.GetUnlockMode()
	default:
		var reply *shieldv1.UnlockVaultResponse
		reply, err = globalClient.vault.UnlockVault(ctx, &shieldv1.UnlockVaultRequest{Pin: pin, UnlockMode: modeValues[requested]})
		backupPath, mode = reply.GetBackupPath(), reply.GetUnlockMode()
	}
	if err != nil {
		return fmt.Errorf("unlock failed: %w", err)
	}

	switch {
	case reset:
		fmt.Printf("A fresh vault has been created (%s mode).\n", modeNames[mode])
	case create:
		fmt.Printf("Vault created (%s mode).\n", modeNames[mode])
	default:
		fmt.Printf("Vault unlocked (%s mode).\n", modeNames[mode])
	}
	if create {
		fmt.Println("The vault is locked. Run `shield unlock` and enter your PIN to confirm it.")
	}
	if backupPath != "" {
		fmt.Printf("Previous vault backup: %s\n", backupPath)
	}
	if pinTooShort[modeNames[mode]] {
		fmt.Printf("Warning: this PIN is shorter than what is now required for %s mode.\n", modeNames[mode])
	}
	return nil
}

var setupCmd = &cobra.Command{Use: "setup", Short: "Create a PIN protected vault", Args: cobra.NoArgs, RunE: func(cmd *cobra.Command, args []string) error {
	fmt.Println("Thank you for choosing shield!")
	return unlock(cmd.Context(), true)
}}
var unlockCmd = &cobra.Command{Use: "unlock", Short: "Unlock the vault", Args: cobra.NoArgs, RunE: func(cmd *cobra.Command, args []string) error { return unlock(cmd.Context(), false) }}

func init() {
	setupCmd.Flags().BoolVar(&setupForce, "force", false, "Replace an existing vault after confirmation, preserving a backup")
	rootCmd.AddCommand(setupCmd, unlockCmd)
}
