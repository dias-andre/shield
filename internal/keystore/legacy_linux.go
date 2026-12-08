package keystore

import (
	"errors"
	"fmt"
	"strings"

	"github.com/dias-andre/shield/internal/core"
	"github.com/godbus/dbus/v5"
)

const (
	dbusDest = "org.freedesktop.secrets"
	dbusPath = "/org/freedesktop/secrets"
)

// LegacyMasterKey reads the master key written by vault formats older than 0.3.
// It is read only and connects to the session bus on each use, so the daemon can
// start while D-Bus is unavailable.
type LegacyMasterKey struct{}

func (LegacyMasterKey) GetKey() ([]byte, error) {
	conn, err := dbus.ConnectSessionBus()
	if err != nil {
		return nil, fmt.Errorf("%w: failed to connect to session bus: %v", ErrUnavailable, err)
	}
	defer conn.Close()
	return (&legacyReader{conn: conn}).read()
}

type legacyReader struct{ conn *dbus.Conn }

func (l *legacyReader) read() ([]byte, error) {
	collectionPath, err := l.getDefaultCollection()
	if err != nil {
		return nil, fmt.Errorf("failed to find collection: %w", err)
	}

	serviceObj := l.conn.Object(dbusDest, dbusPath)
	var sessionPath dbus.ObjectPath
	var output dbus.Variant
	err = serviceObj.Call("org.freedesktop.Secret.Service.OpenSession", 0,
		"plain",
		dbus.MakeVariant(""),
	).Store(&output, &sessionPath)
	if err != nil {
		return nil, fmt.Errorf("session error: %w", err)
	}
	defer l.conn.Object(dbusDest, sessionPath).Call("org.freedesktop.Secret.Session.Close", 0)

	var items []dbus.ObjectPath
	err = l.conn.Object(dbusDest, collectionPath).Call("org.freedesktop.DBus.Properties.Get", 0,
		"org.freedesktop.Secret.Collection", "Items",
	).Store(&items)
	if err != nil {
		return nil, fmt.Errorf("failed to get items: %w", err)
	}

	for _, itemPath := range items {
		itemObj := l.conn.Object(dbusDest, itemPath)

		attrs := make(map[string]string)
		itemObj.Call("org.freedesktop.DBus.Properties.Get", 0,
			"org.freedesktop.Secret.Item", "Attributes",
		).Store(&attrs)

		if attrs["keyname"] != "master-key" {
			continue
		}

		secret := struct {
			Session     dbus.ObjectPath
			Parameters  []byte
			Value       []byte
			ContentType string
		}{Session: sessionPath}

		err = itemObj.Call("org.freedesktop.Secret.Item.GetSecret", 0, sessionPath).Store(&secret)
		if err != nil {
			continue
		}

		return secret.Value, nil
	}

	return nil, core.ErrMasterKeyNotFound
}

func (l *legacyReader) getDefaultCollection() (dbus.ObjectPath, error) {
	serviceObj := l.conn.Object(dbusDest, dbusPath)

	var collections []dbus.ObjectPath
	err := serviceObj.Call("org.freedesktop.DBus.Properties.Get", 0,
		"org.freedesktop.Secret.Service", "Collections",
	).Store(&collections)
	if err != nil {
		return "", fmt.Errorf("failed to get collections: %w", err)
	}

	preferredCollections := []string{"kdewallet", "login", "default"}
	var preferredPath dbus.ObjectPath

	for _, prefName := range preferredCollections {
		for _, collPath := range collections {
			if strings.HasSuffix(string(collPath), "/"+prefName) {
				preferredPath = collPath
				break
			}
		}
		if preferredPath != "" {
			break
		}
	}

	if preferredPath == "" {
		for _, collPath := range collections {
			if !strings.HasSuffix(string(collPath), "/Shield") &&
				!strings.HasPrefix(string(collPath), "/org/freedesktop/secrets/collection/Shield__") {
				preferredPath = collPath
				break
			}
		}
	}

	if preferredPath == "" && len(collections) > 0 {
		preferredPath = collections[0]
	}

	var unlockedPaths []dbus.ObjectPath
	var promptPath dbus.ObjectPath
	err = serviceObj.Call("org.freedesktop.Secret.Service.Unlock", 0,
		[]dbus.ObjectPath{preferredPath},
	).Store(&unlockedPaths, &promptPath)
	if err != nil {
		return "", fmt.Errorf("failed to unlock collection: %w", err)
	}

	if promptPath != "/" {
		if err := l.handlePrompt(promptPath); err != nil {
			return "", err
		}
	}

	if len(unlockedPaths) > 0 {
		return unlockedPaths[0], nil
	}

	return preferredPath, nil
}

func (l *legacyReader) handlePrompt(promptPath dbus.ObjectPath) error {
	ch := make(chan *dbus.Signal, 10)
	l.conn.Signal(ch)
	defer l.conn.RemoveSignal(ch)

	match := []dbus.MatchOption{
		dbus.WithMatchInterface("org.freedesktop.Secret.Prompt"),
		dbus.WithMatchMember("Completed"),
		dbus.WithMatchObjectPath(promptPath),
	}
	if err := l.conn.AddMatchSignal(match...); err != nil {
		return fmt.Errorf("failed to register prompt signal: %w", err)
	}
	defer l.conn.RemoveMatchSignal(match...)

	if err := l.conn.Object(dbusDest, promptPath).Call("org.freedesktop.Secret.Prompt.Prompt", 0, "").Err; err != nil {
		return fmt.Errorf("failed to emit prompt: %w", err)
	}

	for sig := range ch {
		if sig.Path == promptPath && sig.Name == "org.freedesktop.Secret.Prompt.Completed" {
			if dismissed, _ := sig.Body[0].(bool); dismissed {
				return errors.New("user cancelled")
			}
			return nil
		}
	}
	return errors.New("prompt closed")
}
