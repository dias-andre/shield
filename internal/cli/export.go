package cli

import "github.com/spf13/cobra"

var exportCmd = &cobra.Command{
	Use:   "export",
	Short: "Export data from the vault",
}

func init() {
	rootCmd.AddCommand(exportCmd)
}
