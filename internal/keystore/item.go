package keystore

import "errors"

// Item exposes one named secret to code that handles a single key. A missing
// item reads as an empty key.
type Item struct {
	Store Store
	Name  string
}

func (i Item) GetKey() ([]byte, error) {
	secret, err := i.Store.Get(i.Name)
	if errors.Is(err, ErrNotFound) {
		return nil, nil
	}
	return secret, err
}

func (i Item) SaveKey(secret []byte) error { return i.Store.Set(i.Name, secret) }
