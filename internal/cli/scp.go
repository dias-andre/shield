package cli

import (
	"errors"
	"fmt"
	"net"
	"strings"

	shieldv1 "github.com/dias-andre/shield/internal/gen/shield/v1"
	"github.com/spf13/cobra"
)

var scpCmd = &cobra.Command{
	Use:   "scp [scp options] <source>... <target>",
	Short: "Copy files with scp, using the key of a saved server",
	Long: `Copy files with scp, using the key of a saved server.

Write the server as name:path, where name is a saved server. It is replaced by
user@host:path, and the key is served by the daemon through a temporary ssh
agent that only scp and the ssh it starts can use.

  shield scp ./app.tar.gz prod:/tmp/
  shield scp prod:/var/log/app.log .
  shield scp -r ./site prod:~/

Every other argument goes to scp unchanged. A local file that happens to start
with a server name and a colon can be written as ./name:file. Copies between
two saved servers are not supported.`,
	DisableFlagParsing: true,
	RunE:               runSCP,
}

func runSCP(cmd *cobra.Command, args []string) error {
	// Flag parsing is off so scp's own options pass through; help is manual.
	for _, arg := range args {
		if arg == "--" {
			break
		}
		if arg == "-h" || arg == "--help" {
			return cmd.Help()
		}
	}
	if err := connectDaemon(); err != nil {
		return err
	}
	list, err := globalClient.entries.ListEntries(cmd.Context(), &shieldv1.ListEntriesRequest{})
	if err != nil {
		return err
	}
	entries := make(map[string]*shieldv1.Entry, len(list.GetEntries()))
	for _, entry := range list.GetEntries() {
		entries[entry.GetName()] = entry
	}

	scpArgs, entry, err := rewriteSCPArgs(args, entries)
	if err != nil {
		return err
	}
	reply, closeAgent, err := openAgentAskingPassphrase(cmd.Context(), entry.GetName())
	if err != nil {
		return err
	}
	defer closeAgent()
	if reply.GetSocketPath() == "" {
		return fmt.Errorf("server '%s' does not use a private key", entry.GetName())
	}

	_, port, err := net.SplitHostPort(entry.GetHost())
	if err != nil {
		port = "22"
	}
	// -P and -o come first so that options of the user still win where scp lets
	// the last one decide.
	full := []string{"-P", port, "-o", "IdentityAgent=" + reply.GetSocketPath()}
	return runWithAgent("scp", append(full, scpArgs...), reply.GetSocketPath())
}

// scpValueFlags are the scp options that take a value in the next argument.
var scpValueFlags = map[string]bool{
	"-c": true, "-D": true, "-F": true, "-i": true, "-J": true,
	"-l": true, "-o": true, "-P": true, "-S": true, "-X": true,
}

// rewriteSCPArgs replaces name:path with user@host:path for the saved servers
// it finds and returns the one server involved. It refuses arguments that name
// no server or two different ones.
func rewriteSCPArgs(args []string, entries map[string]*shieldv1.Entry) ([]string, *shieldv1.Entry, error) {
	rewritten := make([]string, 0, len(args))
	var used *shieldv1.Entry
	positional := false
	skip := false
	for _, arg := range args {
		switch {
		case skip:
			skip = false
		case positional || !strings.HasPrefix(arg, "-"):
			name, path, found := strings.Cut(arg, ":")
			entry, known := entries[name]
			if !found || !known {
				break
			}
			if used != nil && used.GetName() != entry.GetName() {
				return nil, nil, errors.New("copies between two saved servers are not supported")
			}
			remote, err := scpRemote(entry)
			if err != nil {
				return nil, nil, err
			}
			used = entry
			arg = remote + ":" + path
		case arg == "--":
			positional = true
		case scpValueFlags[arg]:
			skip = true
		}
		rewritten = append(rewritten, arg)
	}
	if used == nil {
		return nil, nil, errors.New("no saved server in the arguments: write it as name:path (see `shield ls`)")
	}
	return rewritten, used, nil
}

// scpRemote is the user@host part of a scp argument. The user and host come from
// the vault and end up on a command line, so nothing that scp or ssh could read
// as an option or a separator is accepted.
func scpRemote(entry *shieldv1.Entry) (string, error) {
	host, _, err := net.SplitHostPort(entry.GetHost())
	if err != nil {
		host = entry.GetHost()
	}
	user := entry.GetUser()
	for _, word := range []string{user, host} {
		if word == "" || strings.HasPrefix(word, "-") || strings.ContainsAny(word, " \t\r\n\x00") {
			return "", fmt.Errorf("server '%s' has a user or host that cannot be passed to scp", entry.GetName())
		}
	}
	if strings.ContainsAny(user, ":@/") {
		return "", fmt.Errorf("server '%s' has a user or host that cannot be passed to scp", entry.GetName())
	}
	if strings.Contains(host, ":") {
		host = "[" + host + "]"
	}
	return user + "@" + host, nil
}

func init() {
	rootCmd.AddCommand(scpCmd)
}
