// Package core defines the domain model and ports used by shield.
package core

type AuthMethod string

const (
	AuthMethodPassword AuthMethod = "password"
	AuthMethodKey      AuthMethod = "key"
	NoneAuthMethod     AuthMethod = "none"
)

type SSHEntry struct {
	Name       string     `json:"name"`
	Host       string     `json:"host"`
	Port       int        `json:"port"`
	User       string     `json:"user"`
	AuthType   AuthMethod `json:"auth_type"`
	PrivateKey []byte     `json:"private_key,omitempty"`
}

// CurrentSchemaVersion is the version of the JSON document sealed inside the
// vault file. It is independent of the file format version: the file format says
// how the document is protected, the schema says what it contains. Read and
// write documents only through package schema, which upgrades older versions.
const CurrentSchemaVersion = 1

type Vault struct {
	SchemaVersion int                 `json:"schema_version"`
	Entries       map[string]SSHEntry `json:"entries"`
}

func NewVault() Vault {
	return Vault{
		SchemaVersion: CurrentSchemaVersion,
		Entries:       make(map[string]SSHEntry),
	}
}

func (v *Vault) Erase() {
	for name, entry := range v.Entries {
		for i := range entry.PrivateKey {
			entry.PrivateKey[i] = 0
		}
		delete(v.Entries, name)
	}
}

type SemVer struct {
	Major byte
	Minor byte
	Patch byte
}

type RawVault struct {
	Version    SemVer
	Salt       [16]byte
	Nonce      [12]byte
	Ciphertext []byte
}
