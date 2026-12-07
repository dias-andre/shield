//go:build linux

package cli

import (
	"fmt"

	shieldv1 "github.com/dias-andre/shield/internal/gen/shield/v1"
	"github.com/spf13/cobra"
)

var lockCmd = &cobra.Command{
	Use:   "lock",
	Short: "Lock shield",
	RunE: func(cmd *cobra.Command, args []string) error {
		if err := connectDaemon(); err != nil {
			return err
		}
		if _, err := globalClient.vault.LockVault(cmd.Context(), &shieldv1.LockVaultRequest{}); err != nil {
			return fmt.Errorf("failed to lock shield: %w", err)
		}
		fmt.Println("Shield locked.")
		return nil
	},
}

func init() {
	rootCmd.AddCommand(lockCmd)
}
