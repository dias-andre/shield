package cli

import (
	"fmt"

	"github.com/AlecAivazis/survey/v2"
	shieldv1 "github.com/dias-andre/shield/internal/gen/shield/v1"
	"github.com/fatih/color"
	"github.com/spf13/cobra"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

var forceRm bool

var rmCmd = &cobra.Command{
	Use:   "rm [server name]",
	Short: "Remove server",
	Args:  cobra.ExactArgs(1),
	RunE: func(cmd *cobra.Command, args []string) error {
		if err := connectDaemon(); err != nil {
			return err
		}
		if _, err := globalClient.entries.GetEntry(cmd.Context(), &shieldv1.GetEntryRequest{Name: args[0]}); err != nil {
			if status.Code(err) == codes.NotFound {
				return fmt.Errorf("server '%s' not found", args[0])
			}
			return err
		}

		if !forceRm {
			var confirm bool
			prompt := &survey.Confirm{
				Message: fmt.Sprintf("Are you sure you want to delete '%s'?", args[0]),
				Default: false,
			}
			if err := survey.AskOne(prompt, &confirm); err != nil {
				return err
			}
			if !confirm {
				color.Yellow("Operation cancelled.")
				return nil
			}
		}
		if _, err := globalClient.entries.RemoveEntry(cmd.Context(), &shieldv1.RemoveEntryRequest{Name: args[0]}); err != nil {
			return fmt.Errorf("failed to remove entry: %w", err)
		}
		color.Green("Server '%s' removed successfully!", args[0])

		return nil
	},
}

func init() {
	rootCmd.AddCommand(rmCmd)
	rmCmd.Flags().BoolVarP(&forceRm, "force", "f", false, "Remove server without confirmation")
}
