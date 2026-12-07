package cli

import (
	"context"
	"fmt"
	"time"

	shieldv1 "github.com/dias-andre/shield/internal/gen/shield/v1"
	"github.com/spf13/cobra"
)

var pingCmd = &cobra.Command{
	Use:   "ping",
	Short: "Check if shield service is running",
	RunE: func(cmd *cobra.Command, args []string) error {
		if err := connectDaemon(); err != nil {
			return err
		}
		const number uint32 = 12
		cmd.Println("Checking service status...")
		ctx, cancel := context.WithTimeout(cmd.Context(), 5*time.Second)
		defer cancel()
		reply, err := globalClient.health.Ping(ctx, &shieldv1.PingRequest{Number: number})
		if err != nil {
			return fmt.Errorf("ping failed: %w", err)
		}
		if reply.GetNumber() == number*2 {
			cmd.Println("Shield service is active and responding!")
		} else {
			cmd.Println("The service responded, but returned a wrong value.")
		}
		return nil
	},
}

func init() {
	rootCmd.AddCommand(pingCmd)
}
