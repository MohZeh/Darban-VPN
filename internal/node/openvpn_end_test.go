//go:build linux

package node

import (
	"errors"
	"net"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/MohZeh/Darban-VPN/v2/internal/mgmt"
)

// An OpenVPN that took client-kill and closed the connection may have ended the session: that is ErrNoAnswer, never
// an error that means nothing was done. Without a management interface, nothing was asked.
func TestAnEndWithoutAnAnswerIsNotKnown(t *testing.T) {
	// A short path: a unix socket's is at most 108 bytes.
	dir, err := os.MkdirTemp("", "n")
	if err != nil {
		t.Fatal(err)
	}
	defer os.RemoveAll(dir)
	t.Setenv("DARBAN_MGMT_LOCK", filepath.Join(dir, "lock"))
	conf := filepath.Join(dir, "server.conf")
	engine := &OpenVPN{Conf: conf, Timeout: 2 * time.Second}
	os.WriteFile(conf, []byte("port 1194\n"), 0o600)
	if err := engine.End("5"); !errors.Is(err, mgmt.ErrNoInterface) || errors.Is(err, ErrNoAnswer) {
		t.Errorf("without an interface: %v", err)
	}
	os.WriteFile(conf, []byte("port 1194\nmanagement m.sock unix\n"), 0o600)
	listener, err := net.Listen("unix", filepath.Join(dir, "m.sock"))
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	go func() {
		conn, err := listener.Accept()
		if err != nil {
			return
		}
		conn.Read(make([]byte, 64))
		conn.Close()
	}()
	if err := engine.End("5"); !errors.Is(err, ErrNoAnswer) {
		t.Errorf("without an answer: %v", err)
	}
}
