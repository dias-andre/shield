package server

import (
	"net"
	"os"
	"path/filepath"
	"testing"
)

func TestAuthorizedListenerDropsRejectedConnections(t *testing.T) {
	dir, err := os.MkdirTemp("", "shld")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	inner, err := net.Listen("unix", filepath.Join(dir, "s.sock"))
	if err != nil {
		t.Fatal(err)
	}
	defer inner.Close()

	attempts := 0
	listener := &authorizedListener{Listener: inner, authorize: func(net.Conn) bool {
		attempts++
		return attempts > 1
	}}
	for range 2 {
		conn, err := net.Dial("unix", inner.Addr().String())
		if err != nil {
			t.Fatal(err)
		}
		defer conn.Close()
	}

	accepted, err := listener.Accept()
	if err != nil {
		t.Fatal(err)
	}
	defer accepted.Close()
	if attempts != 2 {
		t.Fatalf("expected the first connection to be dropped, got %d checks", attempts)
	}
}
