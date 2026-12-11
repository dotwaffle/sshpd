package peercred

import (
	"net"
	"os"
	"path/filepath"
	"testing"
)

func TestOwnedAndAllowed(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	info, err := os.Stat(dir)
	if err != nil || !Owned(info) {
		t.Fatalf("Owned(tempdir) = false: %v", err)
	}
	if Allowed(nil) {
		t.Fatal("nil connection allowed")
	}
	a, b := net.Pipe()
	t.Cleanup(func() { _ = a.Close(); _ = b.Close() })
	if Allowed(a) {
		t.Fatal("non-Unix connection allowed")
	}
	socket := filepath.Join(dir, "p")
	l, err := (&net.ListenConfig{}).Listen(t.Context(), "unix", socket)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = l.Close() })
	accepted := make(chan net.Conn, 1)
	go func() {
		conn, acceptErr := l.Accept()
		if acceptErr == nil {
			accepted <- conn
		}
	}()
	client, err := (&net.Dialer{}).DialContext(t.Context(), "unix", socket)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = client.Close() })
	server := <-accepted
	t.Cleanup(func() { _ = server.Close() })
	if !Allowed(server) || !Allowed(client) {
		t.Fatal("same-UID Unix socket rejected")
	}
}
