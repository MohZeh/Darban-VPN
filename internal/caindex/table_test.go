package caindex

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/pem"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/MohZeh/Darban-VPN/v2/internal/records"
)

func TestTable(t *testing.T) {
	p := newPKI(t)
	p.issue("ali", 2, x509.ExtKeyUsageClientAuth)
	p.row("V", "281231000000Z", "02", "/CN=ali")
	p.row("V", "261201000000Z", "03", "/CN=soon")
	p.row("R", "281231000000Z", "04", "/CN=gone")
	p.row("V", "251231000000Z", "05", "/CN=old")
	p.row("V", "281231000000Z", "06", "/CN=a-name-much-longer-than-thirty-two-letters")
	idx := p.index()
	profiles := t.TempDir()
	if err := os.WriteFile(filepath.Join(profiles, "ali.ovpn"), []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	style := map[string]string{"S_SEP": "|", "S_ELL": "...", "S_OK": "+", "S_DOT": "*"}
	o := Options{PKI: p.dir, Now: now, WarnDays: 30}
	out := output(t, func(w *records.Writer) {
		Table(w, idx, o, TableOptions{Profiles: profiles, Online: map[string]bool{"ali": true}, Style: style})
	})
	head := "  " + pad("CLIENT", 32) + "  " + pad("STATUS", 8) + "  " + pad("EXPIRES", 10) + "   DAYS  " + pad("LAST SEEN", 10) + "  PROFILE"
	for _, want := range []string{
		"hidden\t1\n",
		"head\t" + head + `\n` + "\n",
		"tail\t" + `\n  3 valid | 1 revoked | 1 expired | 1 expiring within 30 days\n  Revoked clients are hidden. To see them: sudo darban list --all\n` + "\n",
		"row\t1\tali\tVALID\t1861833600\t2028-12-31\tV\t-\t  " + pad("ali", 32) + "  VALID     2028-12-31    769  " + pad("now", 10) + "  + on server  * connected\n",
		"row\t2\told\tEXPIRED\t1767139200\t2025-12-31\tV\t-\t  " + pad("old", 32) + "  EXPIRED   2025-12-31      -  " + pad("-", 10) + "  -\n",
		"\t  a-name-much-longer-than-thirty-...  VALID",
		"block\tsoon\tmissing\t03\n",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("no %q in:\n%s", want, out)
		}
	}
	// The rows come last, after the blocks of names without a certificate file.
	if strings.LastIndex(out, "block\t") > strings.Index(out, "row\t") {
		t.Errorf("a block after a row:\n%s", out)
	}
}

func TestTableWithNoClient(t *testing.T) {
	p := newPKI(t)
	p.row("V", "281231000000Z", "01", "/CN=server")
	o := Options{PKI: p.dir, Now: now, ServerSerial: "01"}
	if out := output(t, func(w *records.Writer) { Table(w, p.index(), o, TableOptions{}) }); out != "hidden\t0\nempty\n" {
		t.Errorf("got %q", out)
	}
}

func TestTableText(t *testing.T) {
	utf := TableOptions{}
	bytes := TableOptions{Bytes: true}
	name := "علی\u200c-x\x01"
	if got := utf.printable(name); got != "علی\u200c-x?" {
		t.Errorf("printable in UTF-8: %q", got)
	}
	if got := bytes.printable("علی"); got != "??????" {
		t.Errorf("printable in bytes: %q", got)
	}
	if utf.length("علی") != 3 || bytes.length("علی") != 6 {
		t.Errorf("length: %d %d", utf.length("علی"), bytes.length("علی"))
	}
	if utf.prefix("علیرضا", 2) != "عل" || bytes.prefix("abc", 2) != "ab" {
		t.Errorf("prefix")
	}
	if pad("علی", 8) != "علی  " {
		t.Errorf("pad counts bytes, as printf of Bash: %q", pad("علی", 8))
	}
	if escape("a\\b\nc") != `a\\b\nc` {
		t.Errorf("escape: %q", escape("a\\b\nc"))
	}
}

func TestLastSeen(t *testing.T) {
	cases := []struct {
		us     string
		events bool
		want   string
	}{
		{"-", false, "-"}, {"-", true, "never"}, {"1795391990000000", true, "1 min ago"}, {"1795388400000000", false, "1 h ago"},
		{"1795305600000000", false, "1 d ago"}, {"1795400000000000", false, "1 min ago"},
	}
	for _, c := range cases {
		if got := lastSeen("ali", nil, c.events, c.us, now); got != c.want {
			t.Errorf("lastSeen(%q, %v) = %q, want %q", c.us, c.events, got, c.want)
		}
	}
	if lastSeen("ali", map[string]bool{"ali": true}, false, "-", now) != "now" {
		t.Errorf("a client connected now")
	}
}

func TestCAKeyMatches(t *testing.T) {
	p := newPKI(t)
	cert := filepath.Join(p.dir, "ca.crt")
	p.write("ca.crt", string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: p.ca.Raw})))
	der, err := x509.MarshalPKCS8PrivateKey(p.key)
	if err != nil {
		t.Fatal(err)
	}
	p.write("pkcs8.key", string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der})))
	ec, err := x509.MarshalECPrivateKey(p.key)
	if err != nil {
		t.Fatal(err)
	}
	p.write("ec.key", "-----BEGIN EC PARAMETERS-----\nBggqhkjOPQMBBw==\n-----END EC PARAMETERS-----\n"+
		string(pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: ec})))
	other, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	otherDER, err := x509.MarshalPKCS8PrivateKey(other)
	if err != nil {
		t.Fatal(err)
	}
	p.write("other.key", string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: otherDER})))
	p.write("encrypted.key", string(pem.EncodeToMemory(&pem.Block{Type: "ENCRYPTED PRIVATE KEY", Bytes: der})))
	p.write("headers.key", string(pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Headers: map[string]string{"Proc-Type": "4,ENCRYPTED"}, Bytes: ec})))
	for name, want := range map[string]bool{"pkcs8.key": true, "ec.key": true, "other.key": false, "encrypted.key": false,
		"headers.key": false, "missing.key": false} {
		if got := CAKeyMatches(filepath.Join(p.dir, name), cert); got != want {
			t.Errorf("%s: %v, want %v", name, got, want)
		}
	}
	if CAKeyMatches(filepath.Join(p.dir, "pkcs8.key"), filepath.Join(p.dir, "missing.crt")) {
		t.Errorf("no certificate, yet a match")
	}
}
