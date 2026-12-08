package core

import "fmt"

// UnlockMode is the set of factors that opens a vault.
type UnlockMode string

const (
	// UnlockModePIN derives the vault key from the PIN alone.
	UnlockModePIN UnlockMode = "pin"
	// UnlockModeKeyring also requires a key share kept in the OS keyring.
	UnlockModeKeyring UnlockMode = "keyring"
)

// EnvUnlockMode selects the unlock mode from the CLI's environment.
const EnvUnlockMode = "SHIELD_UNLOCK_MODE"

// ParseUnlockMode accepts the empty string as "not specified".
func ParseUnlockMode(value string) (UnlockMode, error) {
	switch mode := UnlockMode(value); mode {
	case "", UnlockModePIN, UnlockModeKeyring:
		return mode, nil
	}
	return "", fmt.Errorf("invalid unlock mode %q: use %q or %q", value, UnlockModePIN, UnlockModeKeyring)
}
