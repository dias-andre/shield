package backup

import (
	"errors"
	"os"
	"path/filepath"
	"testing"
)

func TestOnlyAutomaticCopiesAreRotated(t *testing.T) {
	dir := t.TempDir()
	vault := filepath.Join(dir, "keys.vault")
	store := New(vault, filepath.Join(dir, "backups"), 2)

	if _, err := store.Create(Manual); !errors.Is(err, ErrNoVault) {
		t.Fatalf("backup of a missing vault: %v", err)
	}
	if err := store.BeforeChange(); err != nil {
		t.Fatalf("nothing to back up yet: %v", err)
	}
	write := func(content string) {
		t.Helper()
		if err := os.WriteFile(vault, []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	write("zero")
	manual, err := store.Create(Manual)
	if err != nil {
		t.Fatal(err)
	}
	for _, content := range []string{"one", "two", "three"} {
		write(content)
		if err := store.BeforeChange(); err != nil {
			t.Fatal(err)
		}
	}
	all, err := store.List()
	if err != nil {
		t.Fatal(err)
	}
	var contents []string
	for _, info := range all {
		data, _ := os.ReadFile(info.Path)
		contents = append(contents, info.Reason+":"+string(data))
		if stat, _ := os.Stat(info.Path); stat.Mode().Perm() != 0o600 {
			t.Errorf("%s has mode %o", info.Name, stat.Mode().Perm())
		}
	}
	want := []string{"auto:three", "auto:two", "manual:zero"}
	if len(contents) != 3 || contents[0] != want[0] || contents[1] != want[1] || contents[2] != want[2] {
		t.Fatalf("got %v, want %v", contents, want)
	}
	if found, err := store.Find(manual.Name); err != nil || found.Path != manual.Path {
		t.Fatalf("find: %+v, %v", found, err)
	}
}

func TestListIncludesOldBackupsAndRejectsPaths(t *testing.T) {
	dir := t.TempDir()
	vault := filepath.Join(dir, "keys.vault")
	for _, name := range []string{"keys.vault.pre-migration.1700000000000000000", "keys.vault.pre-migration.1700000000000000000.key-a", "unrelated"} {
		if err := os.WriteFile(filepath.Join(dir, name), []byte("x"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	store := New(vault, filepath.Join(dir, "backups"), 1)
	all, err := store.List()
	if err != nil || len(all) != 1 || all[0].Reason != Migration {
		t.Fatalf("got %+v, %v", all, err)
	}
	for _, name := range []string{"unrelated", "../keys.vault", all[0].Path} {
		if _, err := store.Find(name); !errors.Is(err, ErrNotFound) {
			t.Errorf("Find(%q): %v", name, err)
		}
	}
}
