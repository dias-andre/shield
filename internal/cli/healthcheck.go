package cli

import (
	"errors"
	"fmt"
	"os"

	"github.com/dias-andre/shield/internal/adapters"
	"github.com/dias-andre/shield/internal/config"
	"github.com/dias-andre/shield/internal/core"
	"github.com/dias-andre/shield/internal/services"
	"github.com/dias-andre/shield/internal/utils"
	"github.com/fatih/color"
	"github.com/spf13/cobra"
)

var healthCheckCmd = &cobra.Command{
	Use:   "verify",
	Short: "Verify vault encryption",
	RunE: func(cmd *cobra.Command, args []string) error {
		color.Cyan("Verifying vault integrity (it doesn't use your master key)")
		sizeCheckPass := true
		magicBytesPass := true
		permissionsPass := false

		path, err := selectedVaultPath()
		if err != nil {
			return err
		}
		fmt.Printf("Vault: %s\n", path)
		if _, err := os.Stat(path); err != nil {
			return fmt.Errorf("cannot read vault: %w", err)
		}
		vaultSystem := services.NewVaultService(adapters.NewAESEncryptor(), adapters.NewFileSystemStorage(path))
		status, err := vaultSystem.CheckVaultHealth()
		if !status {
			if errors.Is(err, core.ErrVaultFileCorrupted) {
				sizeCheckPass = false
			}
			if errors.Is(err, core.ErrInvalidMagic) {
				magicBytesPass = false
			}
			if errors.Is(err, core.ErrInvalidVaultPermissions) {
				permissionsPass = false
			}
		}

		if sizeCheckPass {
			color.Green("✓ Minimum size check\n")
		} else {
			color.Red("✗ Minimum size check\n")
		}

		if magicBytesPass {
			color.Green("✓ Structural Shield format\n")
		} else {
			color.Red("✗ Structural Shield format\n")
		}

		if permissionsPass {
			color.Green("✓ File permissions\n")
		} else {
			color.Red("✗ File permissions\n")
			fmt.Println("Verification failed: The vault permissions are too open.")
			fmt.Println("Expected -rw------- (0600), but found something else.")

			fmt.Println("\nAction required:")
			fmt.Println("The vault needs 0600 permissions.")
		}

		return nil
	},
}

// selectedVaultPath resolves the vault the way the daemon does.
func selectedVaultPath() (string, error) {
	configDir, err := utils.GetConfigDir()
	if err != nil {
		return "", err
	}
	cfg, err := config.LoadConfig(configDir)
	if err != nil {
		return "", fmt.Errorf("read configuration: %w", err)
	}
	return cfg.VaultPath()
}

func init() {
	rootCmd.AddCommand(healthCheckCmd)
}
