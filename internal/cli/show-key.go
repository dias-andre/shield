package cli

import (
	"fmt"
	"os"

	shieldv1 "github.com/dias-andre/shield/internal/gen/shield/v1"
	"github.com/spf13/cobra"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

var showKeyCmd = &cobra.Command{
	Use:   "show-key [server name]",
	Short: "Get the raw server key",
	Args:  cobra.ExactArgs(1),
	RunE: func(cmd *cobra.Command, args []string) error {
		if err := connectDaemon(); err != nil {
			return err
		}

		reply, err := globalClient.credentials.GetPrivateKey(cmd.Context(), &shieldv1.GetPrivateKeyRequest{Name: args[0]})
		if err != nil {
			if status.Code(err) == codes.NotFound {
				return fmt.Errorf("server '%s' not found", args[0])
			}
			return err
		}
		defer clear(reply.PrivateKey)

		if _, err := os.Stdout.Write(reply.GetPrivateKey()); err != nil {
			return fmt.Errorf("failed to write to stdout: %w", err)
		}

		return nil
	},
}

func init() {
	rootCmd.AddCommand(showKeyCmd)
}
