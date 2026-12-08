// Package backup keeps copies of the encrypted vault file. A copy is complete on
// its own: it opens with the PIN, and key share, that opened the original.
package backup

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"
)

// Reasons a copy was made. Only automatic copies are ever deleted.
const (
	Automatic  = "auto"
	Manual     = "manual"
	Migration  = "pre-migration"
	ModeChange = "pre-mode-change"
	Reset      = "pre-reset"
	Restore    = "pre-restore"
)

const timeLayout = "20060102T150405.000000000Z"

var (
	ErrNotFound = errors.New("backup not found")
	ErrNoVault  = errors.New("there is no vault to back up")

	namePattern = regexp.MustCompile(`^shield_(\d{8}T\d{6}\.\d{9}Z)_([a-z-]+)\.vault$`)
)

type Info struct {
	Name      string
	Path      string
	Reason    string
	CreatedAt time.Time
}

type Store struct {
	vaultPath string
	dir       string
	// maxAutomatic is how many copies made before changes are kept; zero
	// disables them.
	maxAutomatic int
}

func New(vaultPath, dir string, maxAutomatic int) *Store {
	return &Store{vaultPath: vaultPath, dir: dir, maxAutomatic: maxAutomatic}
}

// Dir is where new copies are written.
func (s *Store) Dir() string { return s.dir }

// Create copies the current vault file.
func (s *Store) Create(reason string) (Info, error) {
	data, err := os.ReadFile(s.vaultPath)
	if errors.Is(err, fs.ErrNotExist) {
		return Info{}, ErrNoVault
	}
	if err != nil {
		return Info{}, err
	}
	if err := os.MkdirAll(s.dir, 0o700); err != nil {
		return Info{}, err
	}
	now := time.Now().UTC()
	info := Info{Name: fmt.Sprintf("shield_%s_%s.vault", now.Format(timeLayout), reason), Reason: reason, CreatedAt: now}
	info.Path = filepath.Join(s.dir, info.Name)

	f, err := os.OpenFile(info.Path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return Info{}, err
	}
	_, err = f.Write(data)
	if err == nil {
		err = f.Sync()
	}
	if closeErr := f.Close(); err == nil {
		err = closeErr
	}
	if err != nil {
		_ = os.Remove(info.Path)
		return Info{}, err
	}
	return info, nil
}

// BeforeChange makes an automatic copy of an existing vault and discards the
// oldest automatic copies.
func (s *Store) BeforeChange() error {
	if s.maxAutomatic <= 0 {
		return nil
	}
	if _, err := s.Create(Automatic); err != nil {
		if errors.Is(err, ErrNoVault) {
			return nil
		}
		return err
	}
	all, err := s.List()
	if err != nil {
		return err
	}
	kept := 0
	for _, info := range all {
		if info.Reason != Automatic {
			continue
		}
		if kept++; kept > s.maxAutomatic {
			if err := os.Remove(info.Path); err != nil && !errors.Is(err, fs.ErrNotExist) {
				return fmt.Errorf("prune old backup: %w", err)
			}
		}
	}
	return nil
}

// List returns the copies of this vault, newest first, including those that
// earlier releases left next to the vault file.
func (s *Store) List() ([]Info, error) {
	var found []Info
	err := scan(s.dir, func(name string) {
		match := namePattern.FindStringSubmatch(name)
		if match == nil {
			return
		}
		if created, err := time.Parse(timeLayout, match[1]); err == nil {
			found = append(found, Info{Name: name, Path: filepath.Join(s.dir, name), Reason: match[2], CreatedAt: created})
		}
	})
	if err != nil {
		return nil, err
	}
	dir, prefix := filepath.Dir(s.vaultPath), filepath.Base(s.vaultPath)+".pre-migration."
	err = scan(dir, func(name string) {
		suffix, ok := strings.CutPrefix(name, prefix)
		if !ok {
			return
		}
		if nanos, err := strconv.ParseInt(suffix, 10, 64); err == nil {
			found = append(found, Info{Name: name, Path: filepath.Join(dir, name), Reason: Migration, CreatedAt: time.Unix(0, nanos).UTC()})
		}
	})
	if err != nil {
		return nil, err
	}
	slices.SortFunc(found, func(a, b Info) int { return b.CreatedAt.Compare(a.CreatedAt) })
	return found, nil
}

// Find resolves a name returned by List. Paths are not accepted.
func (s *Store) Find(name string) (Info, error) {
	all, err := s.List()
	if err != nil {
		return Info{}, err
	}
	for _, info := range all {
		if info.Name == name {
			return info, nil
		}
	}
	return Info{}, fmt.Errorf("%w: %q", ErrNotFound, name)
}

func scan(dir string, visit func(name string)) error {
	entries, err := os.ReadDir(dir)
	if errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	if err != nil {
		return fmt.Errorf("read backup directory: %w", err)
	}
	for _, entry := range entries {
		if entry.Type().IsRegular() {
			visit(entry.Name())
		}
	}
	return nil
}
