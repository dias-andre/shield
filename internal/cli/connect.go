package cli

import "github.com/spf13/cobra"

// connectCmd is the former name of `shield ssh`, kept so existing scripts keep
// working. Cobra hides deprecated commands from the help and prints the
// Deprecated text whenever one runs.
var connectCmd = &cobra.Command{
	Use:        "connect <name>",
	Short:      "Legacy name of the ssh command",
	Deprecated: "use \"shield ssh <name>\" instead",
	Args:       cobra.ExactArgs(1),
	RunE:       runSSH,
}

func init() {
	rootCmd.AddCommand(connectCmd)
}
