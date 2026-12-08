package schema

import (
	"encoding/json"

	"github.com/dias-andre/shield/internal/core"
)

// legacyV0 is the document written before "schema_version" existed (releases up
// to 0.2.x). It is frozen: never edit it, and never export it. It only exists so
// that Decode can read old vaults, which are then saved in the current schema.
//
// Deprecated: legacy input only. Use core.Vault through Decode and Encode.
type legacyV0 struct {
	Entries map[string]legacyV0Entry `json:"entries"`
}

// legacyV0Entry is an entry of schema 0.
//
// Deprecated: legacy input only. Use core.SSHEntry.
type legacyV0Entry struct {
	Name       string `json:"name"`
	Host       string `json:"host"`
	Port       int    `json:"port"`
	User       string `json:"user"`
	AuthType   string `json:"auth_type"`
	PrivateKey []byte `json:"private_key,omitempty"`
}

func decodeLegacyV0(plaintext []byte) (any, error) {
	var doc legacyV0
	if err := json.Unmarshal(plaintext, &doc); err != nil {
		return nil, err
	}
	return &doc, nil
}

// upgradeLegacyV0 converts schema 0 to schema 1, which has the same entries plus
// the version marker.
func upgradeLegacyV0(from any) (any, error) {
	old := from.(*legacyV0)
	vault := core.NewVault()
	for key, entry := range old.Entries {
		vault.Entries[key] = core.SSHEntry{
			Name:       entry.Name,
			Host:       entry.Host,
			Port:       entry.Port,
			User:       entry.User,
			AuthType:   core.AuthMethod(entry.AuthType),
			PrivateKey: entry.PrivateKey,
		}
	}
	return &vault, nil
}
