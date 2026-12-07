package cli

import (
	"fmt"

	shieldv1 "github.com/dias-andre/shield/internal/gen/shield/v1"
	"github.com/spf13/cobra"
)

var lsCmd = &cobra.Command{
	Use:   "ls",
	Short: "List all servers in Vault",
	RunE: func(cmd *cobra.Command, args []string) error {
		if err := connectDaemon(); err != nil {
			return err
		}
		reply, err := globalClient.entries.ListEntries(cmd.Context(), &shieldv1.ListEntriesRequest{})
		if err != nil {
			return err
		}
		fmt.Println("NAME  USER  HOST")

		for _, entry := range reply.GetEntries() {
			fmt.Printf("%s  %s  %s\n", entry.Name, entry.User, entry.Host)
		}

		return nil
	},
}

func init() {
	rootCmd.AddCommand(lsCmd)
}
