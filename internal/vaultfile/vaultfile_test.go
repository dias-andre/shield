package vaultfile

import (
	"errors"
	"testing"

	"github.com/dias-andre/shield/internal/core"
	"github.com/dias-andre/shield/internal/vaultcrypto"
)

func TestHeaderRoundTrip(t *testing.T) {
	header, err := NewHeader(vaultcrypto.SuiteMLKEM1024, core.UnlockModeKeyring, vaultcrypto.DefaultParams())
	if err != nil {
		t.Fatal(err)
	}
	data := append(header.Marshal(), "sealed"...)
	got, sealed, err := Parse(data)
	if err != nil || got != header || string(sealed) != "sealed" {
		t.Fatalf("got %+v %q, %v", got, sealed, err)
	}

	if _, _, err := Parse(data[:HeaderSize-1]); !errors.Is(err, ErrInvalidHeader) {
		t.Errorf("truncated: %v", err)
	}
	for name, offset := range map[string]int{"magic": 0, "version": 5, "mode": 8, "memory cost": 13} {
		bad := append([]byte(nil), data...)
		bad[offset] = 0xff
		if _, _, err := Parse(bad); !errors.Is(err, ErrInvalidHeader) {
			t.Errorf("%s: %v", name, err)
		}
	}
}
