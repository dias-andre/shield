// Package schema reads and writes the JSON document that is sealed inside a
// vault file, and upgrades the versions that earlier releases wrote.
//
// Every document carries "schema_version". Documents without it predate
// versioning and are schema 0, which this package keeps only as a legacy input
// (see legacy.go): nothing outside this package can name its types, and
// Decode always returns the current schema.
//
// To change the schema, add a new version:
//
//  1. Copy the current core types into a frozen, unexported type here, the way
//     legacy.go does for schema 0.
//  2. Add the next step to upgrades, converting from the frozen type.
//  3. Raise core.CurrentSchemaVersion.
//
// A change that an older release would silently drop on its next save (a new
// field, for example) must also raise the vault file format version, so that
// older releases refuse the file instead of losing data.
package schema

import (
	"encoding/json"
	"errors"
	"fmt"

	"github.com/dias-andre/shield/internal/core"
)

var (
	// ErrUnsupportedSchema means the vault was written by a newer release.
	ErrUnsupportedSchema = errors.New("vault schema is newer than this release supports; upgrade shield")
	// ErrInvalidSchema means the document claims a version that never existed.
	ErrInvalidSchema = errors.New("vault schema version is invalid")
)

// firstVersioned is the oldest schema that carries "schema_version".
const firstVersioned = 1

// Decode parses a document of any known schema and returns it in the current
// one. Documents written by this release are returned unchanged.
func Decode(plaintext []byte) (*core.Vault, error) {
	var probe struct {
		SchemaVersion *int `json:"schema_version"`
	}
	if err := json.Unmarshal(plaintext, &probe); err != nil {
		return nil, fmt.Errorf("parse vault document: %w", err)
	}

	version := 0 // a missing field means the document predates versioning
	if probe.SchemaVersion != nil {
		version = *probe.SchemaVersion
		if version < firstVersioned {
			return nil, fmt.Errorf("%w: %d", ErrInvalidSchema, version)
		}
	}
	if version > core.CurrentSchemaVersion {
		return nil, fmt.Errorf("%w (document is version %d, this release reads up to %d)", ErrUnsupportedSchema, version, core.CurrentSchemaVersion)
	}

	vault, err := decodeVersion(version, plaintext)
	if err != nil {
		return nil, fmt.Errorf("parse vault document (schema %d): %w", version, err)
	}
	if vault.Entries == nil {
		vault.Entries = make(map[string]core.SSHEntry)
	}
	return vault, nil
}

// Encode serializes a vault in the current schema. The version is stamped here,
// so a vault that was upgraded in memory is always saved as current.
func Encode(vault *core.Vault) ([]byte, error) {
	document := *vault
	document.SchemaVersion = core.CurrentSchemaVersion
	return json.Marshal(&document)
}

// decodeVersion reads a document of an exact version and upgrades it one step at
// a time until it reaches the current schema.
func decodeVersion(version int, plaintext []byte) (*core.Vault, error) {
	if version == core.CurrentSchemaVersion {
		var vault core.Vault
		if err := json.Unmarshal(plaintext, &vault); err != nil {
			return nil, err
		}
		return &vault, nil
	}

	var current any
	var err error
	switch version {
	case 0:
		current, err = decodeLegacyV0(plaintext)
	default:
		return nil, fmt.Errorf("%w: no reader for version %d", ErrInvalidSchema, version)
	}
	if err != nil {
		return nil, err
	}
	for ; version < core.CurrentSchemaVersion; version++ {
		if current, err = upgrades[version](current); err != nil {
			return nil, fmt.Errorf("upgrade from schema %d: %w", version, err)
		}
	}
	return current.(*core.Vault), nil
}

// upgrades[n] converts a schema n document into schema n+1.
var upgrades = map[int]func(any) (any, error){
	0: upgradeLegacyV0,
}
