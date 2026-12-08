// Package keystoretest provides an in-memory keystore.Store with injectable
// failures, so tests never touch the user's Secret Service.
package keystoretest

import (
	"bytes"
	"slices"
	"sync"

	"github.com/dias-andre/shield/internal/keystore"
)

type Memory struct {
	mu    sync.Mutex
	items map[string][]byte

	// GetErr, SetErr make every such operation fail.
	GetErr, SetErr error
	// Corrupt makes Set store something other than what it was given.
	Corrupt bool
}

func (m *Memory) Get(name string) ([]byte, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.GetErr != nil {
		return nil, m.GetErr
	}
	secret, ok := m.items[name]
	if !ok {
		return nil, keystore.ErrNotFound
	}
	return bytes.Clone(secret), nil
}

func (m *Memory) Set(name string, secret []byte) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.SetErr != nil {
		return m.SetErr
	}
	if m.items == nil {
		m.items = map[string][]byte{}
	}
	m.items[name] = bytes.Clone(secret)
	if m.Corrupt && len(secret) > 0 {
		m.items[name][0] ^= 1
	}
	return nil
}

func (m *Memory) Remove(name string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	delete(m.items, name)
	return nil
}

// Names lists the stored items in order.
func (m *Memory) Names() []string {
	m.mu.Lock()
	defer m.mu.Unlock()
	names := make([]string, 0, len(m.items))
	for name := range m.items {
		names = append(names, name)
	}
	slices.Sort(names)
	return names
}
