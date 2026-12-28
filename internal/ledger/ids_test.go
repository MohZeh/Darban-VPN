package ledger

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"
)

func TestANewIDIsRandomWithoutLookAlikesAndFree(t *testing.T) {
	form := regexp.MustCompile(`^[23456789abcdefghjkmnpqrstuvwxyz]{16}$`)
	seen := map[string]bool{}
	for range 200 {
		id, err := NewID(func(string) bool { return false })
		if err != nil || !form.MatchString(id) || !ValidID(id) || seen[id] {
			t.Fatalf("%q %v", id, err)
		}
		seen[id] = true
	}
	calls := 0
	id, err := NewID(func(string) bool { calls++; return calls < 3 })
	if err != nil || calls != 3 || id == "" {
		t.Fatalf("a taken ID is not given: %q %d %v", id, calls, err)
	}
	if _, err := NewID(func(string) bool { return true }); err == nil {
		t.Fatal("an ID was given although every one was taken")
	}
}

func TestNewIDAvoidsTheRecordsAndThePKI(t *testing.T) {
	dir, pki := t.TempDir(), t.TempDir()
	if err := os.MkdirAll(filepath.Join(pki, "issued"), 0o700); err != nil {
		t.Fatal(err)
	}
	writeText(t, filepath.Join(pki, "index.txt"), "V\t351231000000Z\t\t01\tunknown\t/CN=alice\nR\t351231000000Z\t250101000000Z\t02\tunknown\t/CN=bob\n")
	writeText(t, filepath.Join(pki, "issued", "carol.crt"), "x")
	got := map[string]bool{}
	for _, id := range pkiIDs(pki) {
		got[id] = true
	}
	if !got["alice"] || !got["bob"] || !got["carol"] {
		t.Fatalf("%v", got)
	}
	rc, out, _ := call(t, "", "client", "new-id", "--dir", dir, "--pki", pki)
	if rc != 0 || len(strings.TrimSpace(out)) != 16 {
		t.Fatalf("%d %q", rc, out)
	}
}

func TestSafeNameAndTheOfferedName(t *testing.T) {
	for name, want := range map[string]string{
		"ali-phone":                    "ali-phone",
		"Ali's phone":                  "Ali-s-phone",
		"  laptop  2 ":                 "laptop-2",
		"علی":                          "",
		"گوشی Ali":                     "Ali",
		"a--b__c":                      "a-b__c",
		strings.Repeat("x", 39) + " y": strings.Repeat("x", 39),
		strings.Repeat("ab", 30):       strings.Repeat("ab", 20),
	} {
		if got := SafeName(name); got != want {
			t.Errorf("SafeName(%q) = %q, want %q", name, got, want)
		}
	}
	const id = "k7m2qx9tpr4vw8nz"
	for _, c := range []struct{ name, want string }{
		{"", id},                            // a client made before v2.0: its ID is its name
		{"ali-phone", "ali-phone"},          // a name in Latin letters
		{"علی", "darban-k7m2qx"},            // nothing left
		{"Bob", "darban-k7m2qx"},            // the name of an older client, in another letter case
		{"carol's laptop", "darban-k7m2qx"}, // the name another new client is offered under
	} {
		if got := Offered(id, c.name, []string{"bob", "carol-s-laptop"}); got != c.want {
			t.Errorf("Offered(%q) = %q, want %q", c.name, got, c.want)
		}
	}
}

func TestFindNamesAndOffer(t *testing.T) {
	dir, pki := t.TempDir(), t.TempDir()
	writeText(t, filepath.Join(pki, "index.txt"), "V\t351231000000Z\t\t01\tunknown\t/CN=bob\n")
	for id, name := range map[string]string{newID: "علی", "m3n4p5q6r7s8t9u2": "bob", "a2b3c4d5e6f7g8h9": "laptop"} {
		if err := SetClient(dir, id, "", name); err != nil {
			t.Fatal(err)
		}
	}
	writeText(t, filepath.Join(dir, oldID), "first_seen=1700000000000001\nlast_seen=1700000000000001\n")
	if rc, out, _ := call(t, "", "client", "find", "--dir", dir, "--name", "علی"); rc != 0 || out != "id\t"+newID+"\n" {
		t.Fatalf("find: %d %q", rc, out)
	}
	if rc, out, _ := call(t, "", "client", "find", "--dir", dir, "--name", "nobody"); rc != 0 || out != "" {
		t.Fatalf("find none: %d %q", rc, out)
	}
	if rc, out, _ := call(t, "", "client", "names", "--dir", dir); rc != 0 || strings.Count(out, "\n") != 3 || !strings.Contains(out, "name\t"+newID+"\tعلی\n") {
		t.Fatalf("names: %d %q", rc, out)
	}
	for id, want := range map[string]string{newID: "darban-K7m2Qx", "m3n4p5q6r7s8t9u2": "darban-m3n4p5", "a2b3c4d5e6f7g8h9": "laptop", oldID: oldID} {
		if rc, out, errText := call(t, "", "client", "offer", "--dir", dir, "--pki", pki, "--id", id); rc != 0 || out != want+"\n" {
			t.Errorf("offer %s: %d %q %q, want %q", id, rc, out, errText, want)
		}
	}
	for name, ok := range map[string]bool{"علی": true, "Ali's phone": true, " x": false, "x\ty": false, "": false, strings.Repeat("ی", 64): true} {
		rc, _, _ := call(t, "", "client", "name-ok", "--name", name)
		if (rc == 0) != ok {
			t.Errorf("name-ok %q: %d", name, rc)
		}
	}
}

// caFile writes a CA certificate for the tests of client new, and returns its path.
func caFile(t *testing.T) string {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "Test CA"}, NotBefore: time.Now(),
		NotAfter: time.Now().Add(time.Hour), BasicConstraintsValid: true, IsCA: true, KeyUsage: x509.KeyUsageCertSign}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), "ca.crt")
	writeText(t, path, string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})))
	return path
}

func TestNameCheckAndNewReadEverythingOnce(t *testing.T) {
	dir, pki, out := t.TempDir(), t.TempDir(), t.TempDir()
	ca := caFile(t)
	writeText(t, filepath.Join(pki, "index.txt"), "V\t351231000000Z\t\t01\tunknown\t/CN=alice\nR\t351231000000Z\t250101000000Z\t02\tunknown\t/CN=bob\n")
	check := func(name, want string) {
		t.Helper()
		if rc, got, errText := call(t, "", "client", "name-check", "--dir", dir, "--pki", pki, "--out", out, "--name", name); rc != 0 || got != want {
			t.Errorf("name-check %q: %d %q %q, want %q", name, rc, got, errText, want)
		}
	}
	check("alice", "name\tvalid\tin-use\tused\n")
	check("bob", "name\tvalid\tfree\tused\n")
	check("Alice", "name\tvalid\tfree\tnew\nsimilar\talice\n")
	check("علی", "name\tvalid\tfree\tnew\n")
	check(" x", "name\tinvalid\tfree\tnew\n")

	rc, got, errText := call(t, "", "client", "new", "--dir", dir, "--pki", pki, "--name", "علی", "--ca", ca)
	fields := strings.Split(strings.TrimSuffix(got, "\n"), "\t")
	if rc != 0 || len(fields) != 3 || fields[0] != "new" || len(fields[1]) != 16 || fields[2] != "darban-"+fields[1][:6] {
		t.Fatalf("new: %d %q %q", rc, got, errText)
	}
	c, _, err := ReadClient(dir, fields[1])
	if err != nil || c.Name != "علی" || len(c.CAID) != 64 || c.Offered != fields[2] {
		t.Fatalf("record: %+v %v", c, err)
	}
	if rc, out, _ := call(t, "", "client", "offer", "--dir", dir, "--pki", pki, "--id", fields[1]); rc != 0 || out != fields[2]+"\n" {
		t.Fatalf("offer: %d %q", rc, out)
	}
	// Its record carries the name, so the name is used now, though no certificate has it yet.
	check("علی", "name\tvalid\tfree\tused\n")
	if rc, out, _ := call(t, "", "client", "new", "--dir", dir, "--pki", pki, "--name", "alice", "--ca", ca); rc != 4 || out != "" {
		t.Fatalf("a name in use: %d %q", rc, out)
	}
	if rc, _, _ := call(t, "", "client", "new", "--dir", dir, "--pki", pki, "--name", " x", "--ca", ca); rc != 5 {
		t.Fatalf("a name no client can have: %d", rc)
	}
	if rc, _, _ := call(t, "", "client", "new", "--dir", dir, "--pki", pki, "--name", "Bob phone", "--ca", ca); rc != 0 {
		t.Fatalf("a Latin name: %d", rc)
	}
	if ids := Names(dir); len(ids) != 2 {
		t.Fatalf("records: %v", ids)
	}
}
