package cli

import (
	"fmt"
	"os"
	"text/tabwriter"
	"time"

	"github.com/AlecAivazis/survey/v2"
	"github.com/fatih/color"
	"github.com/spf13/cobra"

	shieldv1 "github.com/dias-andre/shield/internal/gen/shield/v1"
)

var forceRestore bool

var backupCmd = &cobra.Command{Use: "backup", Short: "Manage vault backups"}

var backupCreateCmd = &cobra.Command{
	Use:   "create",
	Short: "Copy the encrypted vault",
	Args:  cobra.NoArgs,
	RunE: func(cmd *cobra.Command, args []string) error {
		if err := connectDaemon(); err != nil {
			return err
		}
		reply, err := globalClient.backups.CreateBackup(cmd.Context(), &shieldv1.CreateBackupRequest{})
		if err != nil {
			return fmt.Errorf("failed to create backup: %w", err)
		}
		fmt.Printf("Backup created: %s\n", reply.GetBackup().GetName())
		return nil
	},
}

var backupListCmd = &cobra.Command{
	Use:   "list",
	Short: "List vault backups",
	Args:  cobra.NoArgs,
	RunE: func(cmd *cobra.Command, args []string) error {
		if err := connectDaemon(); err != nil {
			return err
		}
		reply, err := globalClient.backups.ListBackups(cmd.Context(), &shieldv1.ListBackupsRequest{})
		if err != nil {
			return fmt.Errorf("failed to list backups: %w", err)
		}
		fmt.Printf("Backup directory: %s\n", reply.GetDirectory())
		w := tabwriter.NewWriter(os.Stdout, 0, 0, 2, ' ', 0)
		fmt.Fprintln(w, "NAME\tCREATED\tREASON\tFORMAT\tMODE")
		for _, b := range reply.GetBackups() {
			created := time.Unix(b.GetCreatedAtUnix(), 0).Format("2006-01-02 15:04:05")
			fmt.Fprintf(w, "%s\t%s\t%s\t%s\t%s\n", b.GetName(), created, b.GetReason(), b.GetVersion(), modeNames[b.GetUnlockMode()])
		}
		return w.Flush()
	},
}

var backupRestoreCmd = &cobra.Command{
	Use:   "restore [backup name]",
	Short: "Replace the vault with a backup",
	Args:  cobra.ExactArgs(1),
	RunE: func(cmd *cobra.Command, args []string) error {
		if err := connectDaemon(); err != nil {
			return err
		}
		if !forceRestore {
			var confirm bool
			prompt := &survey.Confirm{Message: fmt.Sprintf("Replace the current vault with '%s'?", args[0])}
			if err := survey.AskOne(prompt, &confirm); err != nil {
				return err
			}
			if !confirm {
				color.Yellow("Operation cancelled.")
				return nil
			}
		}
		pin, err := readPIN("PIN of the backup: ")
		if err != nil {
			return fmt.Errorf("failed to read PIN: %w", err)
		}
		defer clear(pin)
		reply, err := globalClient.backups.RestoreBackup(cmd.Context(), &shieldv1.RestoreBackupRequest{Name: args[0], Pin: pin})
		if err != nil {
			return fmt.Errorf("restore failed: %w", err)
		}
		fmt.Println("Vault restored. Run `shield unlock` to open it.")
		if previous := reply.GetPreviousBackupPath(); previous != "" {
			fmt.Printf("Replaced vault preserved at: %s\n", previous)
		}
		return nil
	},
}

func init() {
	backupRestoreCmd.Flags().BoolVarP(&forceRestore, "force", "f", false, "Restore without confirmation")
	backupCmd.AddCommand(backupCreateCmd, backupListCmd, backupRestoreCmd)
	rootCmd.AddCommand(backupCmd)
}
