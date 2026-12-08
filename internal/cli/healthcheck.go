package cli

import (
	"errors"
	"fmt"

	shieldv1 "github.com/dias-andre/shield/internal/gen/shield/v1"
	"github.com/fatih/color"
	"github.com/spf13/cobra"
)

var healthCheckCmd = &cobra.Command{
	Use:   "verify",
	Short: "Check the vault file",
	Args:  cobra.NoArgs,
	RunE: func(cmd *cobra.Command, args []string) error {
		if err := connectDaemon(); err != nil {
			return err
		}
		color.Cyan("Verifying vault integrity (it doesn't use your PIN)")
		reply, err := globalClient.vault.VerifyVault(cmd.Context(), &shieldv1.VerifyVaultRequest{})
		if err != nil {
			return err
		}
		passed := true
		for _, check := range []struct {
			ok   bool
			name string
		}{
			{reply.GetSizeOk(), "Minimum size check"},
			{reply.GetFormatOk(), "Structural Shield format"},
			{reply.GetPermissionsOk(), "File permissions (0600)"},
		} {
			if check.ok {
				fmt.Println(color.GreenString("✓ " + check.name))
			} else {
				fmt.Println(color.RedString("✗ " + check.name))
				passed = false
			}
		}
		if !passed {
			return errors.New("vault verification failed")
		}
		return nil
	},
}

func init() {
	rootCmd.AddCommand(healthCheckCmd)
}
