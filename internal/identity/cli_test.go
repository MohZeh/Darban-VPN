package identity

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/MohZeh/Darban-VPN/v2/internal/ledger"
)

func TestCommandLine(t *testing.T) {
	dir := t.TempDir()
	file := filepath.Join(dir, "identity.json")
	idFile := filepath.Join(dir, "server-id")
	serverID := func(path string) (string, error) {
		if path != idFile {
			t.Errorf("server ID read from %s", path)
		}
		return origin, nil
	}
	call := func(stdin string, args ...string) (int, string, string) {
		var out, errOut bytes.Buffer
		rc := Run(args, strings.NewReader(stdin), &out, &errOut, serverID, nil)
		return rc, out.String(), errOut.String()
	}
	rc, out, _ := call("violet staple 4 river\n", "add-owner", "--file", file, "--server-id", idFile, "--name", "Ali", "--password-stdin")
	if rc != 0 || !strings.HasPrefix(out, "person\t") {
		t.Fatalf("add-owner: %d %q", rc, out)
	}
	id := strings.TrimSpace(strings.TrimPrefix(out, "person\t"))
	rc, out, _ = call("", "add-owner", "--file", file, "--server-id", idFile, "--name", "Sara", "--setup-code")
	if lines := strings.Split(strings.TrimSpace(out), "\n"); rc != 0 || len(lines) != 2 || !strings.HasPrefix(lines[1], "setup\t") {
		t.Fatalf("add-owner --setup-code: %d %q", rc, out)
	}
	rc, out, _ = call("", "list", "--file", file)
	if rc != 0 || !strings.Contains(out, "person\t"+id+"\towner\tactive\tAli\n") || strings.Count(out, "\n") != 2 {
		t.Errorf("list: %d %q", rc, out)
	}
	if rc, _, _ := call("", "reset-2fa", "--file", file, "--id", id); rc != 0 {
		t.Errorf("reset-2fa: %d", rc)
	}
	if rc, _, errOut := call("12345678901\n", "reset-password", "--file", file, "--id", id, "--password-stdin"); rc != 4 || !strings.HasPrefix(errOut, "REFUSED: weak_password") {
		t.Errorf("a weak password: %d %q", rc, errOut)
	}
	if rc, _, errOut := call("", "reset-2fa", "--file", file, "--id", strings.Repeat("e", 32)); rc != 4 || !strings.Contains(errOut, "not_found") {
		t.Errorf("nobody: %d %q", rc, errOut)
	}
	for _, args := range [][]string{{}, {"list"}, {"list", "--file", file, "--id", id}, {"add-owner", "--file", file, "--name", "x", "--setup-code"},
		{"add-owner", "--file", file, "--server-id", idFile, "--name", "x", "--setup-code", "--password-stdin"}, {"remove", "--file", file}} {
		if rc, _, _ := call("", args...); rc != 2 {
			t.Errorf("%v: %d, want 2", args, rc)
		}
	}
	// A change the disk did not confirm is made: the code is given, and one line says so, never that nothing was changed.
	restore := ledger.SyncForTests(func(string) error { return errors.New("input/output error") })
	defer restore()
	rc, out, errOut := call("", "add-owner", "--file", file, "--server-id", idFile, "--name", "Neda", "--setup-code")
	if rc != 1 || !strings.Contains(out, "\nsetup\t") || !strings.HasPrefix(errOut, "ERROR: the change is saved, but") || strings.Count(errOut, "\n") != 1 {
		t.Errorf("a change the disk did not confirm: %d %q %q", rc, out, errOut)
	}
	restore()
	if err := os.WriteFile(file, []byte("{\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if rc, _, errOut := call("", "reset-2fa", "--file", file, "--id", id); rc != 3 || !strings.HasPrefix(errOut, "ERROR: damaged") {
		t.Errorf("a damaged directory: %d %q", rc, errOut)
	}
	if data, _ := os.ReadFile(file); string(data) != "{\n" {
		t.Errorf("the damaged directory was written: %q", data)
	}
}
