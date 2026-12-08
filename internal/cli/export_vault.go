package cli

import (
	"bytes"
	"errors"
	"fmt"
	"os"

	"github.com/dias-andre/shield/internal/core"
	shieldv1 "github.com/dias-andre/shield/internal/gen/shield/v1"
	"github.com/dias-andre/shield/internal/utils"
	"github.com/spf13/cobra"
)

var exportVaultRaw bool

var exportVaultCmd = &cobra.Command{
	Use:   "vault FILE",
	Short: "Export the vault to a file that opens on another machine",
	Long: `Export the vault to FILE, which must not exist yet.

By default the copy is re-encrypted so that it opens with a PIN alone, with no
key from this machine's keyring. You are asked for the PIN of this vault and for
a new PIN for the copy (at least 15 characters, because it is then the only
protection). This vault is left unchanged, and the copy is a separate vault.
To use it elsewhere, copy it to the vault path of that machine's daemon (see the
README) and run 'shield unlock'.

--raw copies the encrypted file as it is, without asking for a PIN. A vault in
keyring mode cannot be opened from that copy without this machine's keyring key.
'shield backup create' does the same into the backup directory.`,
	Args: cobra.ExactArgs(1),
	RunE: func(cmd *cobra.Command, args []string) error {
		if err := connectDaemon(); err != nil {
			return err
		}
		info, err := globalClient.vault.InspectVault(cmd.Context(), &shieldv1.InspectVaultRequest{})
		if err != nil {
			return err
		}
		if !info.GetExists() {
			return errors.New("no vault exists; run `shield setup` first")
		}
		dest, err := utils.ExpandPath(args[0])
		if err != nil {
			return fmt.Errorf("resolve destination: %w", err)
		}
		// Refuse before asking for a PIN; creating the file checks again.
		if _, err := os.Lstat(dest); err == nil {
			return fmt.Errorf("%s already exists: choose another file or remove it first", dest)
		}
		if exportVaultRaw {
			return exportVaultAsIs(cmd, info, dest)
		}
		return exportVaultPortable(cmd, info, dest)
	},
}

func exportVaultAsIs(cmd *cobra.Command, info *shieldv1.InspectVaultResponse, dest string) error {
	reply, err := globalClient.vault.ExportVault(cmd.Context(), &shieldv1.ExportVaultRequest{Raw: true})
	if err != nil {
		return fmt.Errorf("export failed: %w", err)
	}
	if err := writeExportFile(dest, reply.GetData()); err != nil {
		return err
	}
	fmt.Fprintf(cmd.OutOrStdout(), "Copied the encrypted vault to %s\n", dest)
	if modeNames[info.GetUnlockMode()] == core.UnlockModeKeyring {
		fmt.Fprintln(cmd.OutOrStdout(), "This vault is in keyring mode: the copy also needs this machine's keyring key to open.")
		fmt.Fprintln(cmd.OutOrStdout(), "Leave out --raw to export a copy that opens with a PIN alone.")
	}
	return nil
}

func exportVaultPortable(cmd *cobra.Command, info *shieldv1.InspectVaultResponse, dest string) error {
	if compatibilityNames[info.GetCompatibility()].NeedsMigration() || info.GetUnlockMode() == shieldv1.UnlockMode_UNLOCK_MODE_UNSPECIFIED {
		return errors.New("this vault is in an older format: run `shield unlock` to migrate it first, or use --raw")
	}
	pin, err := readPIN("PIN of this vault: ")
	if err != nil {
		return fmt.Errorf("failed to read PIN: %w", err)
	}
	defer clear(pin)
	exportPIN, err := readPIN(fmt.Sprintf("PIN for the exported copy (at least %d characters): ", core.MinSolePINLength))
	if err != nil {
		return fmt.Errorf("failed to read PIN: %w", err)
	}
	defer clear(exportPIN)
	again, err := readPIN("Repeat the PIN for the exported copy: ")
	if err != nil {
		return fmt.Errorf("failed to read PIN: %w", err)
	}
	defer clear(again)
	if !bytes.Equal(exportPIN, again) {
		return errors.New("the two PINs for the exported copy differ")
	}

	reply, err := globalClient.vault.ExportVault(cmd.Context(), &shieldv1.ExportVaultRequest{Pin: pin, ExportPin: exportPIN})
	if err != nil {
		return fmt.Errorf("export failed: %w", err)
	}
	if err := writeExportFile(dest, reply.GetData()); err != nil {
		return err
	}
	fmt.Fprintf(cmd.OutOrStdout(), "Exported the vault to %s\n", dest)
	fmt.Fprintln(cmd.OutOrStdout(), "It opens with the PIN you just chose, on any machine, with no keyring key.")
	fmt.Fprintln(cmd.OutOrStdout(), "On that machine, copy it to the vault path and run `shield unlock`.")
	return nil
}

// writeExportFile creates dest, which must not exist, readable only by its owner.
func writeExportFile(dest string, data []byte) error {
	f, err := os.OpenFile(dest, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		if errors.Is(err, os.ErrExist) {
			return fmt.Errorf("%s already exists: choose another file or remove it first", dest)
		}
		return fmt.Errorf("create %s: %w", dest, err)
	}
	_, err = f.Write(data)
	if err == nil {
		err = f.Sync()
	}
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		_ = os.Remove(dest)
		return fmt.Errorf("write %s: %w", dest, err)
	}
	return nil
}

func init() {
	exportVaultCmd.Flags().BoolVar(&exportVaultRaw, "raw", false, "Copy the encrypted file as it is, without re-encrypting it")
	exportCmd.AddCommand(exportVaultCmd)
}
