package cli

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"os"
	"os/exec"
	"time"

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
	reply, closeAgent, err := openAgentAskingPassphrase(cmd.Context(), args[0])
	if err != nil {
		if status.Code(err) == codes.NotFound {
			return fmt.Errorf("server '%s' not found", args[0])
		}
		return err
	}
	defer closeAgent()

	host, port, netErr := net.SplitHostPort(reply.GetEntry().GetHost())
	if netErr != nil {
		host = reply.GetEntry().GetHost()
		port = "22"
	}

	sshArgs := []string{"-p", port}
	env := os.Environ()
	if socket := reply.GetSocketPath(); socket != "" {
		// The option beats an IdentityAgent in the user's ssh config; the
		// variable reaches the ssh processes started for jump hosts.
		sshArgs = append(sshArgs, "-o", "IdentityAgent="+socket)
		env = append(env, "SSH_AUTH_SOCK="+socket)
	}
	sshArgs = append(sshArgs, fmt.Sprintf("%s@%s", reply.GetEntry().GetUser(), host))

	command := exec.Command("ssh", sshArgs...)
	command.Env = env
	command.Stdin = os.Stdin
	command.Stdout = os.Stdout
	command.Stderr = os.Stderr

	fmt.Printf("Connecting to '%s'\n", reply.GetEntry().GetName())
	return command.Run()
}

// openAgentAskingPassphrase is openAgent, asking for the passphrase of the key
// if it has one.
func openAgentAskingPassphrase(ctx context.Context, name string) (*shieldv1.OpenAgentResponse, func(), error) {
	reply, closeAgent, err := openAgent(ctx, name, nil)
	if status.Code(err) != codes.Unauthenticated {
		return reply, closeAgent, err
	}
	passphrase, err := readPIN("Passphrase of the private key: ")
	if err != nil {
		return nil, nil, err
	}
	defer clear(passphrase)
	return openAgent(ctx, name, passphrase)
}

// openAgent asks the daemon for an ssh agent holding the key of an entry. The
// agent stays up until the returned function is called.
func openAgent(ctx context.Context, name string, passphrase []byte) (*shieldv1.OpenAgentResponse, func(), error) {
	ctx, cancel := context.WithCancel(ctx)
	fail := func(err error) (*shieldv1.OpenAgentResponse, func(), error) {
		cancel()
		return nil, nil, daemonError{status.Convert(err)}
	}
	stream, err := globalClient.agents.OpenAgent(ctx)
	if err != nil {
		return fail(err)
	}
	// A failed Send reports only EOF; Recv has the reason.
	if err := stream.Send(&shieldv1.OpenAgentRequest{Name: name, Passphrase: passphrase}); err != nil && !errors.Is(err, io.EOF) {
		return fail(err)
	}
	reply, err := stream.Recv()
	if err != nil {
		return fail(err)
	}
	return reply, func() {
		defer cancel()
		// Waits for the daemon to confirm, without hanging on a stuck one.
		timeout := time.AfterFunc(2*time.Second, cancel)
		defer timeout.Stop()
		if err := stream.CloseSend(); err != nil {
			slog.Warn("failed to close the ssh agent", "error", err)
			return
		}
		if _, err := stream.Recv(); err != nil && !errors.Is(err, io.EOF) {
			slog.Warn("failed to close the ssh agent", "error", err)
		}
	}, nil
}

func init() {
	rootCmd.AddCommand(sshCmd)
}
