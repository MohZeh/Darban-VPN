package main

import (
	"bytes"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/MohZeh/Darban-VPN/v2/internal/buildinfo"
)

func call(args ...string) (int, string, string) {
	var stdout, stderr bytes.Buffer
	rc := run(args, &stdout, &stderr)
	return rc, stdout.String(), stderr.String()
}

func TestVersion(t *testing.T) {
	rc, out, _ := call("version")
	if rc != 0 || out != buildinfo.Version+"\n" {
		t.Fatalf("version: %d %q", rc, out)
	}
	if rc, _, _ := call("version", "extra"); rc != 2 {
		t.Fatalf("version with an argument: %d", rc)
	}
}

func TestUsageErrors(t *testing.T) {
	for _, args := range [][]string{{}, {"nonsense"}, {"index"}, {"index", "--pki", "/x"}, {"index", "--pki", "/x", "--view", "crl"},
		{"index", "--pki", "/x", "--view", "dropped", "--crl", "/y"}, {"index", "--pki", "/x", "--view", "dropped", "--published", "/y"}, {"index", "--pki", "/x", "--view", "history"},
		{"index", "--pki", "/x", "--view", "unknown"},
		{"index", "--pki", "/x", "--view", "list", "--now", "soon"}, {"index", "--pki", "/x", "--view", "list", "extra"}} {
		if rc, out, errText := call(args...); rc != 2 || out != "" || !strings.Contains(errText, "Usage:") {
			t.Errorf("%q: rc %d, out %q", args, rc, out)
		}
	}
}

func TestAnIndexThatCannotBeReadPrintsNoList(t *testing.T) {
	dir := t.TempDir()
	rc, out, errText := call("index", "--pki", dir, "--view", "list")
	if rc != 1 || out != "" || errText != "ERROR: CA database is missing or unreadable: "+dir+"/index.txt\n" {
		t.Fatalf("missing index: %d %q %q", rc, out, errText)
	}
	if err := os.WriteFile(filepath.Join(dir, "index.txt"), []byte("V\t291231235959Z\t\t0A\tunknown\t/CN=a\ngarbage\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	rc, out, errText = call("index", "--pki", dir, "--view", "stats")
	if rc != 1 || out != "" || !strings.Contains(errText, "malformed record") {
		t.Fatalf("malformed index: %d %q %q", rc, out, errText)
	}
}

func TestViews(t *testing.T) {
	dir := t.TempDir()
	index := "V\t291231235959Z\t\t0A\tunknown\t/CN=server\nR\t291231235959Z\t261101000000Z\t0B\tunknown\t/CN=gone\n"
	if err := os.WriteFile(filepath.Join(dir, "index.txt"), []byte(index), 0o600); err != nil {
		t.Fatal(err)
	}
	if rc, out, _ := call("index", "--pki", dir, "--view", "stats", "--now", "1795392000", "--server-serial", "0a"); rc != 0 || out != "stats\t0\t1\t0\t0\n" {
		t.Errorf("stats: %d %q", rc, out)
	}
	if rc, out, _ := call("index", "--pki", dir, "--view", "pending", "--now", "1795392000"); rc != 0 || out != "pending\tgone\n" {
		t.Errorf("pending: %d %q", rc, out)
	}
	if rc, out, errText := call("index", "--pki", dir, "--view", "pending", "--crl", filepath.Join(dir, "none.pem")); rc != 1 || out != "" || errText != "" {
		t.Errorf("pending with a CRL that cannot be read: %d %q %q", rc, out, errText)
	}
	if rc, _, errText := call("index", "--pki", dir, "--view", "crl", "--crl", filepath.Join(dir, "none.pem"), "--server-serial", "0A"); rc != 1 || errText != "ERROR: Could not read the serials of the CRL.\n" {
		t.Errorf("crl: %d %q", rc, errText)
	}
	if rc, out, errText := call("index", "--pki", dir, "--view", "unknown", "--crl", filepath.Join(dir, "none.pem")); rc != 1 || out != "" || errText != "ERROR: Could not read the serials of the CRL.\n" {
		t.Fatalf("unknown without a CRL: %d %q %q", rc, out, errText)
	}
	// The caller has its own words for a comparison that could not be made: only the exit status says it.
	if rc, out, errText := call("index", "--pki", dir, "--view", "dropped", "--crl", filepath.Join(dir, "none.pem"), "--published", dir); rc != 1 || out != "" || errText != "" {
		t.Fatalf("dropped without a CRL: %d %q %q", rc, out, errText)
	}
	if rc, out, _ := call("index", "--pki", dir, "--view", "dropped", "--crl", dir, "--published", filepath.Join(dir, "none.pem")); rc != 0 || out != "compared\tnone\n" {
		t.Fatalf("dropped without a published CRL: %d %q", rc, out)
	}
	if rc, out, _ := call("index", "--pki", dir, "--view", "history", "--live", dir, "--same-ca"); rc != 0 || out != "history\tknown\n" {
		t.Fatalf("history: %d %q", rc, out)
	}
	if rc, out, _ := call("index", "--pki", dir, "--view", "history", "--live", dir); rc != 0 || out != "history\tunknown\n" {
		t.Fatalf("history of another CA: %d %q", rc, out)
	}
	if rc, out, errText := call("index", "--pki", dir, "--view", "history", "--live", dir, "--crl", filepath.Join(dir, "none.pem")); rc != 1 || out != "" || errText != "" {
		t.Fatalf("history with a CRL that cannot be read: %d %q %q", rc, out, errText)
	}
	if rc, out, _ := call("index", "--pki", dir, "--view", "list", "--now", "1795392000", "--server-serial", "A"); rc != 0 || out != "hidden\t1\n" {
		t.Errorf("list: %d %q", rc, out)
	}
	if rc, out, _ := call("index", "--pki", dir, "--view", "list", "--now", "1795392000", "--server-serial", "A", "--pending"); rc != 0 || out != "hidden\t1\npending\tgone\n" {
		t.Errorf("list with pending: %d %q", rc, out)
	}
	if rc, out, _ := call("index", "--pki", dir, "--view", "serials", "--", "0b", "-1", "a"); rc != 0 || out != "serial\t1\tR\nserial\t3\tV\n" {
		t.Errorf("serials: %d %q", rc, out)
	}
	if rc, out, _ := call("index", "--pki", dir, "--view", "serials"); rc != 0 || out != "" {
		t.Errorf("serials, none given: %d %q", rc, out)
	}
	// An index that cannot be read is an error for serials too, never a list of unknown serials.
	if rc, out, _ := call("index", "--pki", filepath.Join(dir, "none"), "--view", "serials", "--", "0b"); rc != 1 || out != "" {
		t.Errorf("serials of a missing index: %d %q", rc, out)
	}
}

func TestJSONCommand(t *testing.T) {
	defer func(saved io.Reader) { stdin = saved }(stdin)
	stdin = strings.NewReader("cancelled\tali\n")
	if rc, out, _ := call("json"); rc != 0 || out != `[{"kind":"cancelled","name":"ali"}]`+"\n" {
		t.Errorf("json: %d %q", rc, out)
	}
	stdin = strings.NewReader("nonsense\n")
	if rc, out, errText := call("json"); rc != 1 || out != "" || !strings.HasPrefix(errText, "ERROR: ") {
		t.Errorf("json of a kind it does not know: %d %q %q", rc, out, errText)
	}
	if rc, _, _ := call("json", "extra"); rc != 2 {
		t.Errorf("json with an argument: %d", rc)
	}
}

func TestTableUsageErrors(t *testing.T) {
	for _, args := range [][]string{
		{"index", "--pki", "/x", "--view", "table", "--ca-key", "/x/k"},
		{"index", "--pki", "/x", "--view", "table", "--style", "C_BLINK=x"},
		{"index", "--pki", "/x", "--view", "table", "--style", "C_BOLD"},
	} {
		if rc, out, _ := call(args...); rc != 2 || out != "" {
			t.Errorf("%q: rc %d, out %q", args, rc, out)
		}
	}
}

func TestTheJSONViewsAndTheCliCommand(t *testing.T) {
	dir := t.TempDir()
	// A client valid until 2029, one revoked, and the server.
	index := "V\t291231235959Z\t\t0A\tunknown\t/CN=server\nV\t291231235959Z\t\t0C\tunknown\t/CN=ali\nR\t291231235959Z\t261101000000Z\t0B\tunknown\t/CN=gone\n"
	if err := os.WriteFile(filepath.Join(dir, "index.txt"), []byte(index), 0o600); err != nil {
		t.Fatal(err)
	}
	rc, out, errText := call("index", "--pki", dir, "--view", "json", "--now", "1795392000", "--server-serial", "0a")
	if rc != 0 || errText != "" || !strings.HasPrefix(out, `{"version":1,"kind":"list","generated":1795392000,`) ||
		!strings.Contains(out, `"summary":{"valid":1,"revoked":1,"expired":0,"expiring_soon":0}`) || !strings.Contains(out, `"hidden":1`) {
		t.Errorf("json view: %d %q %q", rc, out, errText)
	}
	rc, out, _ = call("index", "--pki", dir, "--view", "expiring", "--days", "3000", "--json", "--now", "1795392000", "--server-serial", "0a")
	if rc != 0 || !strings.HasPrefix(out, `{"version":1,"kind":"expiring","generated":1795392000,"days":3000,`) || !strings.Contains(out, `"id":"ali"`) {
		t.Errorf("expiring --json: %d %q", rc, out)
	}
	rc, out, _ = call("index", "--pki", dir, "--view", "expiring", "--now", "1795392000", "--server-serial", "0a")
	if rc != 0 || out != "Nothing expires within 30 days.\n" {
		t.Errorf("expiring as text: %d %q", rc, out)
	}
	for _, args := range [][]string{
		{"index", "--pki", dir, "--view", "expiring", "--days", "-1"},
		{"index", "--pki", dir, "--view", "expiring", "--users", dir},
		{"index", "--pki", dir, "--view", "expiring", "--identity", dir},
		{"cli"}, {"cli", "other"}, {"cli", "status", "--exit", "0"}, {"cli", "result"}, {"cli", "result", "--command", "x", "--status", "ok"},
		{"cli", "result", "--command", "x", "--status", "ok", "--exit", "0", "--now", "1"}, {"cli", "status", "extra"},
	} {
		if rc, out, _ := call(args...); rc != 2 || out != "" {
			t.Errorf("%q: rc %d, out %q", args, rc, out)
		}
	}
	defer func(saved io.Reader) { stdin = saved }(stdin)
	stdin = strings.NewReader("check\tOpenVPN\tok\tService active\nnetwork\t10.8.0.0/24\t-\n")
	if rc, out, _ := call("cli", "status", "--now", "5"); rc != 0 || !strings.HasPrefix(out, `{"version":1,"kind":"status","generated":5,"ok":true,`) {
		t.Errorf("cli status: %d %q", rc, out)
	}
	stdin = strings.NewReader("cancelled\tali\n")
	if rc, out, _ := call("cli", "result", "--command", "link cancel", "--status", "ok", "--exit", "0"); rc != 0 || !strings.Contains(out, `"records":[{"kind":"cancelled","fields":{"name":"ali"}}]`) {
		t.Errorf("cli result: %d %q", rc, out)
	}
	stdin = strings.NewReader("nonsense\n")
	if rc, out, errText := call("cli", "result", "--command", "x", "--status", "ok", "--exit", "0"); rc != 1 || out != "" || !strings.HasPrefix(errText, "ERROR: ") {
		t.Errorf("cli result of a kind it does not know: %d %q %q", rc, out, errText)
	}
}
