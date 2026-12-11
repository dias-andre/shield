package cli

import (
	"fmt"
	"os"
	"os/exec"
	"strings"

	"github.com/spf13/cobra"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

var sshExecCmd = &cobra.Command{
	Use:   "ssh-exec <name> <command> [args...]",
	Short: "Run a command with the key of a saved server available to ssh",
	Long: `Run a command with the key of a saved server available to ssh.

The daemon serves the key through a temporary ssh agent, and SSH_AUTH_SOCK
points the command at it. Nothing else changes: the command must still name the
server itself, for example:

  shield ssh-exec prod rsync -av ./site/ deploy@example.com:/srv/site/
  shield ssh-exec prod git push

The private key never reaches this process. The agent accepts only the command
and the processes it starts, and is closed when the command ends.`,
	Args: cobra.MinimumNArgs(2),
	RunE: runSSHExec,
}

func runSSHExec(cmd *cobra.Command, args []string) error {
	if err := connectDaemon(); err != nil {
		return err
	}
	reply, closeAgent, err := openAgentAskingPassphrase(cmd.Context(), args[0])
	if err != nil {
		if status.Code(err) == codes.NotFound {
			return fmt.Errorf("server '%s' not found", args[0])
		}
		return err
	}
	defer closeAgent()
	if reply.GetSocketPath() == "" {
		return fmt.Errorf("server '%s' does not use a private key", args[0])
	}
	return runWithAgent(args[1], args[2:], reply.GetSocketPath())
}

// runWithAgent runs a program whose ssh uses only the agent at socket.
func runWithAgent(program string, args []string, socket string) error {
	command := exec.Command(program, args...)
	command.Env = append(withoutEnv(os.Environ(), "SSH_AUTH_SOCK"), "SSH_AUTH_SOCK="+socket)
	command.Stdin = os.Stdin
	command.Stdout = os.Stdout
	command.Stderr = os.Stderr
	return command.Run()
}

// withoutEnv drops a variable, so the user's own agent never reaches the command.
func withoutEnv(env []string, name string) []string {
	kept := make([]string, 0, len(env))
	for _, entry := range env {
		if !strings.HasPrefix(entry, name+"=") {
			kept = append(kept, entry)
		}
	}
	return kept
}

func init() {
	// Flags after the server name belong to the command, not to shield.
	sshExecCmd.Flags().SetInterspersed(false)
	rootCmd.AddCommand(sshExecCmd)
}
