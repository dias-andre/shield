package schema

import (
	"bytes"
	"encoding/json"
	"errors"
	"strings"
	"testing"

	"github.com/dias-andre/shield/internal/core"
)

// unversioned is a document as releases before schema_version wrote it.
const unversioned = `{"entries":{"web":{"name":"web","host":"web.test","port":22,"user":"root","auth_type":"key","private_key":"c2VjcmV0"}}}`

func TestUnversionedDocumentIsUpgraded(t *testing.T) {
	vault, err := Decode([]byte(unversioned))
	if err != nil {
		t.Fatal(err)
	}
	if vault.SchemaVersion != core.CurrentSchemaVersion {
		t.Fatalf("schema version = %d, want %d", vault.SchemaVersion, core.CurrentSchemaVersion)
	}
	want := core.SSHEntry{Name: "web", Host: "web.test", Port: 22, User: "root", AuthType: core.AuthMethodKey, PrivateKey: []byte("secret")}
	got := vault.Entries["web"]
	if got.Name != want.Name || got.Host != want.Host || got.Port != want.Port || got.User != want.User ||
		got.AuthType != want.AuthType || !bytes.Equal(got.PrivateKey, want.PrivateKey) {
		t.Fatalf("entry = %+v, want %+v", got, want)
	}
}

func TestEncodeStampsTheCurrentVersion(t *testing.T) {
	vault, err := Decode([]byte(unversioned))
	if err != nil {
		t.Fatal(err)
	}
	vault.SchemaVersion = 0 // a stale value must not reach the file
	data, err := Encode(vault)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(data), `"schema_version":1`) {
		t.Fatalf("document is not versioned: %s", data)
	}
	if vault.SchemaVersion != 0 {
		t.Fatal("Encode changed its argument")
	}
	again, err := Decode(data)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(again.Entries["web"].PrivateKey, []byte("secret")) {
		t.Fatal("round trip lost the private key")
	}
}

func TestEmptyDocumentsGetEntries(t *testing.T) {
	for _, doc := range []string{`{}`, `{"schema_version":1}`, `{"entries":null}`} {
		vault, err := Decode([]byte(doc))
		if err != nil {
			t.Fatalf("%s: %v", doc, err)
		}
		if vault.Entries == nil {
			t.Fatalf("%s: entries map is nil", doc)
		}
	}
}

func TestNewerSchemaIsRefused(t *testing.T) {
	_, err := Decode([]byte(`{"schema_version":99,"entries":{}}`))
	if !errors.Is(err, ErrUnsupportedSchema) {
		t.Fatalf("error = %v, want ErrUnsupportedSchema", err)
	}
}

func TestImpossibleVersionsAreRefused(t *testing.T) {
	for _, doc := range []string{`{"schema_version":0}`, `{"schema_version":-3}`} {
		if _, err := Decode([]byte(doc)); !errors.Is(err, ErrInvalidSchema) {
			t.Fatalf("%s: error = %v, want ErrInvalidSchema", doc, err)
		}
	}
}

func TestMalformedDocuments(t *testing.T) {
	for _, doc := range []string{``, `not json`, `{"schema_version":"1"}`, `{"entries":[]}`} {
		if _, err := Decode([]byte(doc)); err == nil {
			t.Fatalf("%q was accepted", doc)
		}
	}
}

// The current schema must not drift from what the frozen legacy one wrote, or
// old vaults would stop meaning the same thing.
func TestCurrentEntriesKeepTheLegacyFieldNames(t *testing.T) {
	data, err := json.Marshal(core.SSHEntry{Name: "n", Host: "h", Port: 1, User: "u", AuthType: core.AuthMethodKey, PrivateKey: []byte("k")})
	if err != nil {
		t.Fatal(err)
	}
	var fields map[string]any
	if err := json.Unmarshal(data, &fields); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"name", "host", "port", "user", "auth_type", "private_key"} {
		if _, ok := fields[name]; !ok {
			t.Errorf("field %q is no longer written", name)
		}
	}
}
