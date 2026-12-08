package cli

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"

	"github.com/AlecAivazis/survey/v2"
	"github.com/dias-andre/shield/internal/core"
	shieldv1 "github.com/dias-andre/shield/internal/gen/shield/v1"
	"github.com/dias-andre/shield/internal/utils"
	"github.com/spf13/cobra"
)

// Identifies the JSON document so that tools reading it can tell versions apart.
const (
	entriesFormat        = "shield-entries"
	entriesFormatVersion = 1
)

var (
	exportEntriesFormat      string
	exportEntriesIncludeKeys bool
	exportEntriesDir         string
	exportEntriesYes         bool
)

// exportedEntry is one server in the exported document.
type exportedEntry struct {
	Name string `json:"name"`
	User string `json:"user"`
	// Host has no port; the vault stores "host" or "host:port".
	Host string `json:"host"`
	Port int    `json:"port,omitempty"`
	// AuthMethod and KeyFile are only set when keys are exported.
	AuthMethod string `json:"auth_method,omitempty"`
	// KeyFile is relative to the export directory.
	KeyFile string `json:"key_file,omitempty"`
}

type entriesDocument struct {
	Format  string          `json:"format"`
	Version int             `json:"version"`
	Entries []exportedEntry `json:"entries"`
}

var exportEntriesCmd = &cobra.Command{
	Use:   "entries",
	Short: "Export the servers in the vault as JSON or an ssh config",
	Long: `Export the servers in the vault.

By default the document goes to stdout and holds no secrets: name, user, host
and port. Redirect it, or pass --format ssh-config to get Host blocks for
~/.ssh/config.

--include-keys also writes the private keys, as plaintext files, into a new
directory given with --dir (created with mode 0700, keys with mode 0600). That
puts secrets on disk unprotected, so shield asks for confirmation; delete the
directory as soon as you no longer need it.`,
	Args: cobra.NoArgs,
	RunE: func(cmd *cobra.Command, args []string) error {
		if exportEntriesFormat != "json" && exportEntriesFormat != "ssh-config" {
			return fmt.Errorf("unknown format %q: use json or ssh-config", exportEntriesFormat)
		}
		if exportEntriesIncludeKeys && exportEntriesDir == "" {
			return errors.New("--include-keys needs --dir: the keys are written as files, never to stdout")
		}
		if !exportEntriesIncludeKeys && exportEntriesDir != "" {
			return errors.New("--dir is only used with --include-keys")
		}
		if err := connectDaemon(); err != nil {
			return err
		}
		reply, err := globalClient.entries.ListEntries(cmd.Context(), &shieldv1.ListEntriesRequest{})
		if err != nil {
			return err
		}
		entries := make([]exportedEntry, 0, len(reply.GetEntries()))
		for _, e := range reply.GetEntries() {
			entries = append(entries, newExportedEntry(e))
		}
		sort.Slice(entries, func(i, j int) bool { return entries[i].Name < entries[j].Name })

		if !exportEntriesIncludeKeys {
			return writeEntriesDocument(cmd.OutOrStdout(), cmd.ErrOrStderr(), entries, "")
		}
		return exportEntriesWithKeys(cmd, entries)
	},
}

// newExportedEntry splits the stored "host" or "host:port".
func newExportedEntry(e *shieldv1.Entry) exportedEntry {
	out := exportedEntry{Name: e.GetName(), User: e.GetUser(), Host: e.GetHost()}
	if host, port, ok := splitHostPort(e.GetHost()); ok {
		out.Host, out.Port = host, port
	}
	return out
}

// splitHostPort accepts only a numeric port; anything else stays as written.
func splitHostPort(value string) (string, int, bool) {
	host, portText, err := net.SplitHostPort(value)
	if err != nil {
		return "", 0, false
	}
	port, err := strconv.Atoi(portText)
	if err != nil || port < 1 || port > 65535 {
		return "", 0, false
	}
	return host, port, true
}

func exportEntriesWithKeys(cmd *cobra.Command, entries []exportedEntry) error {
	dir, err := utils.ExpandPath(exportEntriesDir)
	if err != nil {
		return fmt.Errorf("resolve --dir: %w", err)
	}
	if !exportEntriesYes {
		var confirm bool
		prompt := &survey.Confirm{
			Message: fmt.Sprintf("Write the private keys of %d entries to %s as plaintext files?", len(entries), dir),
			Help:    "Anyone who can read that directory can use the keys. Delete it when you are done.",
		}
		if err := survey.AskOne(prompt, &confirm); err != nil {
			return err
		}
		if !confirm {
			fmt.Fprintln(cmd.ErrOrStderr(), "Operation cancelled.")
			return nil
		}
	}
	// Mkdir, not MkdirAll: an existing directory is never reused, so nothing in
	// it is overwritten or mixed with the keys.
	if err := os.Mkdir(dir, 0o700); err != nil {
		return fmt.Errorf("create export directory: %w", err)
	}
	if err := writeKeys(cmd, dir, entries); err != nil {
		_ = os.RemoveAll(dir) // only ever removes the directory created above
		return err
	}
	return nil
}

func writeKeys(cmd *cobra.Command, dir string, entries []exportedEntry) error {
	keys := 0
	for i := range entries {
		reply, err := globalClient.credentials.GetCredentials(cmd.Context(), &shieldv1.GetCredentialsRequest{Name: entries[i].Name})
		if err != nil {
			return fmt.Errorf("read credentials of '%s': %w", entries[i].Name, err)
		}
		entries[i].AuthMethod = authMethodNames[reply.GetAuthMethod()]
		if reply.GetAuthMethod() == shieldv1.AuthMethod_AUTH_METHOD_KEY && len(reply.GetPrivateKey()) > 0 {
			file, err := writeKeyFile(dir, entries[i].Name, reply.GetPrivateKey())
			clear(reply.PrivateKey)
			if err != nil {
				return fmt.Errorf("write the key of '%s': %w", entries[i].Name, err)
			}
			entries[i].KeyFile = file
			keys++
		}
	}
	name := "entries.json"
	if exportEntriesFormat == "ssh-config" {
		name = "ssh_config"
	}
	doc, err := os.OpenFile(filepath.Join(dir, name), os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return err
	}
	werr := writeEntriesDocument(doc, cmd.ErrOrStderr(), entries, dir)
	if cerr := doc.Close(); werr == nil {
		werr = cerr
	}
	if werr != nil {
		return werr
	}
	fmt.Fprintf(cmd.OutOrStdout(), "Exported %d entries and %d private keys to %s\n", len(entries), keys, dir)
	fmt.Fprintln(cmd.OutOrStdout(), "The keys are plaintext. Delete the directory when you are done with it.")
	return nil
}

var authMethodNames = map[shieldv1.AuthMethod]string{
	shieldv1.AuthMethod_AUTH_METHOD_NONE:     string(core.NoneAuthMethod),
	shieldv1.AuthMethod_AUTH_METHOD_KEY:      string(core.AuthMethodKey),
	shieldv1.AuthMethod_AUTH_METHOD_PASSWORD: string(core.AuthMethodPassword),
}

var unsafeFileChars = regexp.MustCompile(`[^A-Za-z0-9._-]`)

// writeKeyFile stores a key under a name derived from the entry's. The entry
// name is untrusted for this purpose (it may hold "/" or ".."), so it is reduced
// to safe characters, and an existing file is never overwritten.
func writeKeyFile(dir, entryName string, key []byte) (string, error) {
	base := unsafeFileChars.ReplaceAllString(entryName, "_")
	base = strings.TrimLeft(base, ".")
	if base == "" {
		base = "key"
	}
	for attempt := 1; ; attempt++ {
		name := base
		if attempt > 1 {
			name = fmt.Sprintf("%s-%d", base, attempt)
		}
		f, err := os.OpenFile(filepath.Join(dir, name), os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
		if errors.Is(err, os.ErrExist) {
			continue
		}
		if err != nil {
			return "", err
		}
		_, err = f.Write(key)
		if err == nil {
			err = f.Sync()
		}
		if cerr := f.Close(); err == nil {
			err = cerr
		}
		if err != nil {
			_ = os.Remove(filepath.Join(dir, name))
			return "", err
		}
		return name, nil
	}
}

func writeEntriesDocument(out, warnings io.Writer, entries []exportedEntry, dir string) error {
	if exportEntriesFormat == "ssh-config" {
		return writeSSHConfig(out, warnings, entries, dir)
	}
	encoder := json.NewEncoder(out)
	encoder.SetIndent("", "  ")
	return encoder.Encode(entriesDocument{Format: entriesFormat, Version: entriesFormatVersion, Entries: entries})
}

// sshToken limits what is copied into an ssh config. Host patterns and option
// values are interpreted by ssh, so anything outside this set (spaces, quotes,
// "*", "?", "!", newlines) could change what the block means.
var sshToken = regexp.MustCompile(`^[A-Za-z0-9._@:-]+$`)

func writeSSHConfig(out, warnings io.Writer, entries []exportedEntry, dir string) error {
	var b strings.Builder
	b.WriteString("# Generated by `shield export entries`. Review it before using it.\n")
	skipped := 0
	for _, e := range entries {
		if !sshToken.MatchString(e.Name) || !sshToken.MatchString(e.Host) || (e.User != "" && !sshToken.MatchString(e.User)) {
			fmt.Fprintf(warnings, "skipped %q: its name, user or host has characters that are not safe in an ssh config\n", e.Name)
			skipped++
			continue
		}
		fmt.Fprintf(&b, "\nHost %s\n    HostName %s\n", e.Name, e.Host)
		if e.User != "" {
			fmt.Fprintf(&b, "    User %s\n", e.User)
		}
		if e.Port != 0 {
			fmt.Fprintf(&b, "    Port %d\n", e.Port)
		}
		if e.KeyFile != "" {
			path := filepath.Join(dir, e.KeyFile)
			if strings.ContainsAny(path, "\"\\\n\r%") {
				fmt.Fprintf(warnings, "skipped the key of %q: its path has characters that are not safe in an ssh config\n", e.Name)
				continue
			}
			fmt.Fprintf(&b, "    IdentityFile \"%s\"\n    IdentitiesOnly yes\n", path)
		}
	}
	if _, err := io.WriteString(out, b.String()); err != nil {
		return err
	}
	if skipped > 0 {
		fmt.Fprintf(warnings, "%d entries were left out of the ssh config\n", skipped)
	}
	return nil
}

func init() {
	exportEntriesCmd.Flags().StringVar(&exportEntriesFormat, "format", "json", "Output format: json or ssh-config")
	exportEntriesCmd.Flags().BoolVar(&exportEntriesIncludeKeys, "include-keys", false, "Also write the private keys as plaintext files (needs --dir)")
	exportEntriesCmd.Flags().StringVar(&exportEntriesDir, "dir", "", "New directory for the exported keys and document")
	exportEntriesCmd.Flags().BoolVarP(&exportEntriesYes, "yes", "y", false, "Do not ask for confirmation before writing keys")
	exportCmd.AddCommand(exportEntriesCmd)
}
