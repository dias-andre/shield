package core

import (
	"errors"
	"fmt"
	"unicode/utf8"
)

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

// Minimum PIN lengths, in characters, after NIST SP 800-63B: 8 when a second
// factor exists and 15 when the PIN is the only one.
const (
	MinPINLength     = 8
	MinSolePINLength = 15
)

// ErrPINTooShort rejects a newly chosen PIN. PINs of existing vaults are never
// rejected, so that they can still be opened.
var ErrPINTooShort = errors.New("PIN is too short")

// ValidatePIN checks a PIN that is about to protect a vault in mode.
func ValidatePIN(pin []byte, mode UnlockMode) error {
	minimum := MinPINLength
	if mode == UnlockModePIN {
		minimum = MinSolePINLength
	}
	if utf8.RuneCount(pin) < minimum {
		return fmt.Errorf("%w: %s mode requires at least %d characters", ErrPINTooShort, mode, minimum)
	}
	return nil
}
