// Package vaultfile defines the layout of vault format 0.5:
//
//	"SHLD" | version (3) | suite (1) | mode (1) | Argon2id time (4) |
//	memory (4) | threads (1) | salt (32) | vault ID (16) | sealed data
//
// The header describes how to derive the key and is authenticated together with
// the data.
package vaultfile

import (
	"bytes"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"fmt"

	"github.com/dias-andre/shield/internal/core"
	"github.com/dias-andre/shield/internal/vaultcrypto"
)

const (
	Major byte = 0
	Minor byte = 5
	Patch byte = 0

	VaultIDSize = 16
	HeaderSize  = 4 + 3 + 1 + 1 + 4 + 4 + 1 + vaultcrypto.SaltSize + VaultIDSize
)

var magic = []byte("SHLD")

var modeCodes = map[core.UnlockMode]byte{core.UnlockModePIN: 1, core.UnlockModeKeyring: 2}

// ErrInvalidHeader means the data is not a readable format 0.5 vault.
var ErrInvalidHeader = errors.New("invalid vault header")

type Header struct {
	Suite   vaultcrypto.SuiteID
	Mode    core.UnlockMode
	Params  vaultcrypto.Params
	Salt    [vaultcrypto.SaltSize]byte
	VaultID [VaultIDSize]byte
}

// NewHeader describes a new vault with a random salt and identifier.
func NewHeader(suite vaultcrypto.SuiteID, mode core.UnlockMode, params vaultcrypto.Params) (Header, error) {
	h := Header{Suite: suite, Mode: mode, Params: params}
	if _, ok := modeCodes[mode]; !ok {
		return h, fmt.Errorf("invalid unlock mode %q", mode)
	}
	if _, err := rand.Read(h.Salt[:]); err != nil {
		return h, err
	}
	_, err := rand.Read(h.VaultID[:])
	return h, err
}

func (h Header) Marshal() []byte {
	out := make([]byte, 0, HeaderSize)
	out = append(out, magic...)
	out = append(out, Major, Minor, Patch, byte(h.Suite), modeCodes[h.Mode])
	out = binary.BigEndian.AppendUint32(out, h.Params.Time)
	out = binary.BigEndian.AppendUint32(out, h.Params.Memory)
	out = append(out, h.Params.Threads)
	out = append(out, h.Salt[:]...)
	return append(out, h.VaultID[:]...)
}

// Parse splits a vault file into its header and sealed data.
func Parse(data []byte) (Header, []byte, error) {
	var h Header
	if len(data) < HeaderSize || !bytes.Equal(data[:4], magic) ||
		data[4] != Major || data[5] != Minor || data[6] != Patch {
		return h, nil, ErrInvalidHeader
	}
	h.Suite = vaultcrypto.SuiteID(data[7])
	for mode, code := range modeCodes {
		if code == data[8] {
			h.Mode = mode
		}
	}
	if h.Mode == "" {
		return h, nil, fmt.Errorf("%w: unknown unlock mode %d", ErrInvalidHeader, data[8])
	}
	h.Params = vaultcrypto.Params{
		Time:    binary.BigEndian.Uint32(data[9:13]),
		Memory:  binary.BigEndian.Uint32(data[13:17]),
		Threads: data[17],
	}
	if err := h.Params.Validate(); err != nil {
		return h, nil, fmt.Errorf("%w: %v", ErrInvalidHeader, err)
	}
	offset := 18
	offset += copy(h.Salt[:], data[offset:])
	copy(h.VaultID[:], data[offset:])
	return h, data[HeaderSize:], nil
}
