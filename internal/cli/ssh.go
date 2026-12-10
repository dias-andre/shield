package cli

import (
	"bytes"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"os"
	"os/exec"

	shieldv1 "github.com/dias-andre/shield/internal/gen/shield/v1"

	"github.com/spf13/cobra"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

var ErrNotPrivateKey = errors.New("the authentication method is not a private key")

var sshCmd = &cobra.Command{
	Use:   "ssh <name>",
	Short: "Open an SSH session to a saved server",
	Args:  cobra.ExactArgs(1),
	RunE:  runSSH,
}

// runSSH opens an SSH session to the entry named by args[0].
func runSSH(cmd *cobra.Command, args []string) error {
	if err := connectDaemon(); err != nil {
		return err
	}
	reply, err := globalClient.credentials.GetCredentials(cmd.Context(), &shieldv1.GetCredentialsRequest{Name: args[0]})
	if err != nil {
		if status.Code(err) == codes.NotFound {
			return fmt.Errorf("server '%s' not found", args[0])
		}
		return err
	}
	defer clear(reply.PrivateKey)

	host, port, netErr := net.SplitHostPort(reply.GetEntry().GetHost())
	if netErr != nil {
		host = reply.GetEntry().GetHost()
		port = "22"
	}

	if reply.GetAuthMethod() == shieldv1.AuthMethod_AUTH_METHOD_KEY {
		if len(reply.PrivateKey) <= 0 {
			return errors.New("invalid private key")
		}
		if agentErr := addKeyToAgent(reply.PrivateKey); agentErr != nil {
			return fmt.Errorf("ssh-agent error: %w", agentErr)
		}
		defer wipeAgentKeys()
	}

	target := fmt.Sprintf("%s@%s", reply.GetEntry().GetUser(), host)
	command := exec.Command("ssh", "-p", port, target)
	command.Stdin = os.Stdin
	command.Stdout = os.Stdout
	command.Stderr = os.Stderr

	fmt.Printf("Connecting to '%s'\n", reply.GetEntry().GetName())
	return command.Run()
}

func addKeyToAgent(privateKey []byte) error {
	if os.Getenv("SSH_AUTH_SOCK") == "" {
		return errors.New("ssh-agent is not running: run `eval \"$(ssh-agent -s)\"` first")
	}

	cmd := exec.Command("ssh-add", "-")
	cmd.Stdin = bytes.NewReader(privateKey)
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	if err := cmd.Run(); err != nil {
		return fmt.Errorf("ssh-add failed: %v: %s", err, stderr.String())
	}
	return nil
}

func wipeAgentKeys() {
	cmd := exec.Command("ssh-add", "-D")
	if err := cmd.Run(); err != nil {
		slog.Warn("failed to wipe keys from ssh-agent", "error", err)
	}
}

func init() {
	rootCmd.AddCommand(sshCmd)
}
