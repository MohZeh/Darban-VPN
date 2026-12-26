package certcheck

import (
	"bytes"
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/pem"
	"errors"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"
)

var epochNow = time.Date(2026, 12, 1, 12, 0, 0, 0, time.UTC)

type authority struct {
	key  *ecdsa.PrivateKey
	cert *x509.Certificate
	pem  []byte
}

func newKey(t *testing.T) *ecdsa.PrivateKey {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return key
}

func certPEM(der []byte) []byte {
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
}

func keyPEM(t *testing.T, key *ecdsa.PrivateKey) []byte {
	t.Helper()
	der, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	return pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der})
}

func newCA(t *testing.T, name string) authority {
	t.Helper()
	key := newKey(t)
	template := &x509.Certificate{
		SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: name},
		NotBefore: epochNow.Add(-24 * time.Hour), NotAfter: epochNow.Add(3650 * 24 * time.Hour),
		IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	return authority{key, cert, certPEM(der)}
}

type leaf struct {
	cert *x509.Certificate
	key  *ecdsa.PrivateKey
	pem  []byte
}

// issue makes a certificate; change adjusts its template.
func (ca authority) issue(t *testing.T, serial int64, name string, change func(*x509.Certificate)) leaf {
	t.Helper()
	key := newKey(t)
	template := &x509.Certificate{
		SerialNumber: big.NewInt(serial), Subject: pkix.Name{CommonName: name},
		NotBefore: epochNow.Add(-24 * time.Hour), NotAfter: epochNow.Add(30 * 24 * time.Hour),
		KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		DNSNames: []string{name},
	}
	if change != nil {
		change(template)
	}
	der, err := x509.CreateCertificate(rand.Reader, template, ca.cert, &key.PublicKey, ca.key)
	if err != nil {
		t.Fatal(err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	return leaf{cert, key, certPEM(der)}
}

func write(t *testing.T, dir, name string, parts ...[]byte) string {
	t.Helper()
	path := filepath.Join(dir, name)
	if err := os.WriteFile(path, bytes.Join(parts, nil), 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

// call runs darban-core cert as of epochNow and returns its records by kind.
func call(t *testing.T, stdin string, args ...string) (int, map[string][]string, string) {
	t.Helper()
	var stdout, stderr bytes.Buffer
	rc := Run(append(args, "--now", itoa(epochNow.Unix())), strings.NewReader(stdin), &stdout, &stderr)
	got := map[string][]string{}
	for _, line := range strings.Split(strings.TrimSuffix(stdout.String(), "\n"), "\n") {
		if line != "" {
			kind, _, _ := strings.Cut(line, "\t")
			got[kind] = append(got[kind], line)
		}
	}
	return rc, got, stderr.String()
}

func itoa(n int64) string { return big.NewInt(n).String() }

func field(t *testing.T, got map[string][]string, kind string, n int) string {
	t.Helper()
	lines := got[kind]
	if len(lines) == 0 {
		t.Fatalf("no %q record in %v", kind, got)
	}
	fields := strings.Split(lines[0], "\t")
	if n >= len(fields) {
		t.Fatalf("%q has no field %d: %q", kind, n, lines[0])
	}
	return fields[n]
}

func TestInfoFields(t *testing.T) {
	dir := t.TempDir()
	ca := newCA(t, "TestCA")
	l := ca.issue(t, 0x0A1B, "vpn.example.com", func(c *x509.Certificate) { c.IPAddresses = []net.IP{net.ParseIP("192.0.2.7")} })
	file := write(t, dir, "cert.pem", []byte("text before\n"), l.pem)
	rc, got, errText := call(t, "", "info", "--file", file, "--names")
	if rc != 0 {
		t.Fatalf("rc %d: %s", rc, errText)
	}
	want := []string{"cert", itoa(l.cert.NotBefore.Unix()), itoa(l.cert.NotAfter.Unix()), "2026-11-30", "2026-12-31", "A1B", fingerprint(l.cert), "yes", "yes", "1", "vpn.example.com"}
	if line := got["cert"][0]; line != strings.Join(want, "\t") {
		t.Fatalf("cert record\n got %q\nwant %q", line, strings.Join(want, "\t"))
	}
	if len(fingerprint(l.cert)) != 95 || fingerprint(l.cert)[2] != ':' || fingerprint(l.cert) != strings.ToUpper(fingerprint(l.cert)) {
		t.Fatalf("fingerprint is not in the form openssl prints: %q", fingerprint(l.cert))
	}
	if got["issuer"][0] != "issuer\tCN = TestCA" {
		t.Fatalf("issuer: %q", got["issuer"])
	}
	if len(got["san"]) != 2 || got["san"][0] != "san\tdns\tvpn.example.com" || got["san"][1] != "san\tip\t192.0.2.7" {
		t.Fatalf("names: %q", got["san"])
	}
}

func TestSerialsAreNormalized(t *testing.T) {
	ca := newCA(t, "TestCA")
	dir := t.TempDir()
	for serial, want := range map[int64]string{1: "1", 0x10: "10", 0xABCDEF: "ABCDEF", 0x0F00: "F00"} {
		file := write(t, dir, "c.pem", ca.issue(t, serial, "a.example.com", nil).pem)
		_, got, _ := call(t, "", "info", "--file", file)
		if field(t, got, "cert", 5) != want {
			t.Errorf("serial %x: %q, want %q", serial, field(t, got, "cert", 5), want)
		}
	}
}

func TestEndWithin(t *testing.T) {
	ca := newCA(t, "TestCA")
	dir := t.TempDir()
	expired := write(t, dir, "expired.pem", ca.issue(t, 2, "a.example.com", func(c *x509.Certificate) { c.NotAfter = epochNow.Add(-time.Hour) }).pem)
	future := write(t, dir, "future.pem", ca.issue(t, 3, "a.example.com", func(c *x509.Certificate) {
		c.NotBefore, c.NotAfter = epochNow.Add(48*time.Hour), epochNow.Add(90*24*time.Hour)
	}).pem)
	soon := write(t, dir, "soon.pem", ca.issue(t, 4, "a.example.com", func(c *x509.Certificate) { c.NotAfter = epochNow.Add(2 * time.Hour) }).pem)
	good := write(t, dir, "good.pem", ca.issue(t, 5, "a.example.com", nil).pem)
	for _, c := range []struct {
		file, within, want string
	}{
		{expired, "0", "ends"}, {good, "0", "ok"}, {soon, "0", "ok"}, {soon, "7200", "ok"}, {soon, "7201", "ends"}, {good, "90000", "ok"},
		// As openssl -checkend, which looks at the end alone: a certificate that starts later is not "ended".
		{future, "0", "ok"},
	} {
		rc, got, errText := call(t, "", "info", "--file", c.file, "--end-within", c.within)
		if rc != 0 || field(t, got, "checkend", 1) != c.want {
			t.Errorf("%s within %s: rc %d %q, want %s (%s)", filepath.Base(c.file), c.within, rc, got["checkend"], c.want, errText)
		}
	}
}

func TestHost(t *testing.T) {
	ca := newCA(t, "TestCA")
	dir := t.TempDir()
	san := write(t, dir, "san.pem", ca.issue(t, 2, "vpn.example.com", func(c *x509.Certificate) {
		c.DNSNames = []string{"vpn.example.com", "*.wild.example.com"}
		c.IPAddresses = []net.IP{net.ParseIP("192.0.2.7"), net.ParseIP("2001:db8::1")}
	}).pem)
	onlyCN := write(t, dir, "cn.pem", ca.issue(t, 3, "cn.example.com", func(c *x509.Certificate) { c.DNSNames = nil }).pem)
	cnWithIP := write(t, dir, "cnip.pem", ca.issue(t, 4, "192.0.2.9", func(c *x509.Certificate) { c.DNSNames = nil }).pem)
	for _, c := range []struct {
		file, flag, value string
		want              string
	}{
		{san, "--host", "vpn.example.com", "yes"}, {san, "--host", "VPN.Example.COM", "yes"}, {san, "--host", "other.example.com", "no"},
		{san, "--host", "a.wild.example.com", "yes"}, {san, "--host", "a.b.wild.example.com", "no"}, {san, "--host", "wild.example.com", "no"},
		{san, "--ip", "192.0.2.7", "yes"}, {san, "--ip", "192.0.2.8", "no"}, {san, "--ip", "1.2.3", "no"}, {san, "--ip", "2001:db8::1", "yes"},
		// The common name serves a host name only when there is no DNS name, and never an address.
		{onlyCN, "--host", "cn.example.com", "yes"}, {onlyCN, "--host", "vpn.example.com", "no"}, {cnWithIP, "--ip", "192.0.2.9", "no"},
		{san, "--host", "vpn.example.com.evil.example", "no"}, {san, "--host", "xvpn.example.com", "no"},
	} {
		rc, got, errText := call(t, "", "info", "--file", c.file, c.flag, c.value)
		if rc != 0 || field(t, got, "host", 1) != c.want {
			t.Errorf("%s %s %s: rc %d %q, want %s (%s)", filepath.Base(c.file), c.flag, c.value, rc, got["host"], c.want, errText)
		}
	}
}

func TestKey(t *testing.T) {
	ca := newCA(t, "TestCA")
	dir := t.TempDir()
	l := ca.issue(t, 2, "a.example.com", nil)
	other := newKey(t)
	oldForm := write(t, dir, "ec-old.key", pemOf(t, "EC PRIVATE KEY", func() []byte {
		der, err := x509.MarshalECPrivateKey(l.key)
		if err != nil {
			t.Fatal(err)
		}
		return der
	}()))
	encrypted := write(t, dir, "enc.key", pem.EncodeToMemory(&pem.Block{Type: "ENCRYPTED PRIVATE KEY", Bytes: []byte("whatever")}))
	oldEncrypted := write(t, dir, "enc-old.key", pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Headers: map[string]string{"Proc-Type": "4,ENCRYPTED", "DEK-Info": "AES-128-CBC,00"}, Bytes: []byte("x")}))
	broken := write(t, dir, "broken.key", pemOf(t, "PRIVATE KEY", []byte("not a key")))
	cert := write(t, dir, "cert.pem", l.pem)
	for _, c := range []struct{ name, key, want string }{
		{"right key", write(t, dir, "good.key", keyPEM(t, l.key)), "match"},
		{"key after the certificate in one file", write(t, dir, "both.pem", l.pem, keyPEM(t, l.key)), "match"},
		{"old EC form", oldForm, "match"},
		{"wrong key", write(t, dir, "wrong.key", keyPEM(t, other)), "mismatch"},
		{"encrypted", encrypted, "encrypted"},
		{"old encrypted", oldEncrypted, "encrypted"},
		{"broken", broken, "unreadable"},
		{"no key in it", cert, "unreadable"},
		{"missing", filepath.Join(dir, "missing.key"), "unreadable"},
	} {
		rc, got, errText := call(t, "", "info", "--file", cert, "--key", c.key)
		if rc != 0 || field(t, got, "key", 1) != c.want {
			t.Errorf("%s: rc %d %q, want %s (%s)", c.name, rc, got["key"], c.want, errText)
		}
	}
}

func pemOf(t *testing.T, kind string, der []byte) []byte {
	t.Helper()
	return pem.EncodeToMemory(&pem.Block{Type: kind, Bytes: der})
}

func TestTLSServerPurpose(t *testing.T) {
	ca := newCA(t, "TestCA")
	dir := t.TempDir()
	for _, c := range []struct {
		name      string
		change    func(*x509.Certificate)
		auth, tls string
	}{
		{"server", nil, "yes", "yes"},
		{"client only", func(c *x509.Certificate) { c.ExtKeyUsage = []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth} }, "no", "no"},
		{"client and server", func(c *x509.Certificate) {
			c.ExtKeyUsage = []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth, x509.ExtKeyUsageServerAuth}
		}, "yes", "yes"},
		{"no extended usage", func(c *x509.Certificate) { c.ExtKeyUsage = nil }, "no", "yes"},
		{"any usage", func(c *x509.Certificate) { c.ExtKeyUsage = []x509.ExtKeyUsage{x509.ExtKeyUsageAny} }, "no", "yes"},
		{"only to sign certificates", func(c *x509.Certificate) { c.ExtKeyUsage = nil; c.KeyUsage = x509.KeyUsageCertSign }, "no", "no"},
	} {
		file := write(t, dir, "c.pem", ca.issue(t, 2, "a.example.com", c.change).pem)
		rc, got, errText := call(t, "", "info", "--file", file)
		if rc != 0 || field(t, got, "cert", 7) != c.auth || field(t, got, "cert", 8) != c.tls {
			t.Errorf("%s: rc %d %q, want serverauth %s, tls server %s (%s)", c.name, rc, got["cert"], c.auth, c.tls, errText)
		}
	}
}

func TestChainToCAFile(t *testing.T) {
	ca := newCA(t, "TestCA")
	foreign := newCA(t, "OtherCA")
	dir := t.TempDir()
	good := write(t, dir, "good.pem", ca.issue(t, 2, "a.example.com", nil).pem)
	expired := write(t, dir, "expired.pem", ca.issue(t, 3, "a.example.com", func(c *x509.Certificate) { c.NotAfter = epochNow.Add(-time.Hour) }).pem)
	future := write(t, dir, "future.pem", ca.issue(t, 4, "a.example.com", func(c *x509.Certificate) { c.NotBefore = epochNow.Add(time.Hour) }).pem)
	byForeign := write(t, dir, "foreign.pem", foreign.issue(t, 5, "a.example.com", nil).pem)
	one := write(t, dir, "ca.crt", ca.pem)
	two := write(t, dir, "two.crt", foreign.pem, ca.pem)
	for _, c := range []struct {
		name, file, caFile, flag, want string
	}{
		{"issued by it", good, one, "", "yes"}, {"issued by one of two", good, two, "", "yes"}, {"another CA's", byForeign, one, "", "no"},
		{"another CA's, one of two", byForeign, two, "", "yes"}, {"expired", expired, one, "", "no"}, {"not valid yet", future, one, "", "no"},
		{"expired, no dates", expired, one, "--no-check-time", "yes"}, {"another CA's, no dates", byForeign, one, "--no-check-time", "no"},
		{"missing CA file", good, filepath.Join(dir, "none.crt"), "", "no"},
		{"a CA file that is no CA", good, good, "", "no"},
	} {
		args := []string{"info", "--file", c.file, "--ca", c.caFile}
		if c.flag != "" {
			args = append(args, c.flag)
		}
		rc, got, errText := call(t, "", args...)
		if rc != 0 || field(t, got, "chain", 1) != c.want {
			t.Errorf("%s: rc %d %q, want %s (%s)", c.name, rc, got["chain"], c.want, errText)
		}
	}
}

func TestPublicTrust(t *testing.T) {
	root := newCA(t, "Root")
	dir := t.TempDir()
	roots := write(t, dir, "roots.pem", root.pem)
	// A chain made by hand: a CA key that the root signs.
	subKey := newKey(t)
	subTemplate := &x509.Certificate{
		SerialNumber: big.NewInt(9), Subject: pkix.Name{CommonName: "Sub"}, NotBefore: epochNow.Add(-time.Hour), NotAfter: epochNow.Add(24 * time.Hour * 365),
		IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign,
	}
	subDER, err := x509.CreateCertificate(rand.Reader, subTemplate, root.cert, &subKey.PublicKey, root.key)
	if err != nil {
		t.Fatal(err)
	}
	sub := authority{key: subKey, pem: certPEM(subDER)}
	sub.cert, _ = x509.ParseCertificate(subDER)
	direct := root.issue(t, 2, "a.example.com", nil)
	viaSub := sub.issue(t, 3, "a.example.com", nil)
	selfSigned := newCA(t, "a.example.com")
	expired := root.issue(t, 4, "a.example.com", func(c *x509.Certificate) { c.NotAfter = epochNow.Add(-time.Hour) })
	future := root.issue(t, 5, "a.example.com", func(c *x509.Certificate) { c.NotBefore = epochNow.Add(time.Hour) })
	clientOnly := root.issue(t, 6, "a.example.com", func(c *x509.Certificate) { c.ExtKeyUsage = []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth} })
	foreign := newCA(t, "Foreign").issue(t, 8, "a.example.com", nil)
	for _, c := range []struct {
		name  string
		files [][]byte
		want  string
	}{
		{"issued by a root", [][]byte{direct.pem}, "yes"},
		{"through an intermediate in the file", [][]byte{viaSub.pem, sub.pem}, "yes"},
		{"intermediate missing from the file", [][]byte{viaSub.pem}, "no"},
		{"self-signed", [][]byte{selfSigned.pem}, "no"},
		{"expired", [][]byte{expired.pem}, "no"},
		{"not valid yet", [][]byte{future.pem}, "no"},
		{"client only", [][]byte{clientOnly.pem}, "no"},
		{"another root's", [][]byte{foreign.pem}, "no"},
	} {
		file := write(t, dir, "chain.pem", c.files...)
		rc, got, errText := call(t, "", "info", "--file", file, "--roots", roots)
		if rc != 0 || field(t, got, "trust", 1) != c.want {
			t.Errorf("%s: rc %d %q, want %s (%s)", c.name, rc, got["trust"], c.want, errText)
		}
	}
	// No roots to trust, or a file that is no list of roots: nobody is trusted.
	file := write(t, dir, "direct.pem", direct.pem)
	for _, roots := range []string{filepath.Join(dir, "none.pem"), write(t, dir, "junk.pem", []byte("junk\n"))} {
		if _, got, _ := call(t, "", "info", "--file", file, "--roots", roots); field(t, got, "trust", 1) != "no" {
			t.Errorf("roots %s: %q", roots, got["trust"])
		}
	}
}

func TestAMalformedFileIsAnErrorNeverAnAnswer(t *testing.T) {
	ca := newCA(t, "TestCA")
	dir := t.TempDir()
	good := ca.issue(t, 2, "a.example.com", nil).pem
	truncated := good[:len(good)/2]
	for name, content := range map[string][]byte{
		"empty":                {},
		"text":                 []byte("not a certificate\n"),
		"truncated":            truncated,
		"garbage inside":       pemOf(t, "CERTIFICATE", []byte("not der")),
		"only a key":           keyPEM(t, newKey(t)),
		"good one then a bad":  append(append([]byte{}, good...), truncated...),
		"bad one then a good":  append(pemOf(t, "CERTIFICATE", []byte("not der")), good...),
		"a bad block after it": append(append([]byte{}, good...), []byte("-----BEGIN CERTIFICATE-----\nAAAA\n")...),
	} {
		file := write(t, dir, "bad.pem", content)
		rc, got, errText := call(t, "", "info", "--file", file)
		if rc != 1 || len(got) != 0 || !strings.HasPrefix(errText, "ERROR: ") {
			t.Errorf("%s: rc %d, records %v, error %q", name, rc, got, errText)
		}
	}
	if rc, got, _ := call(t, "", "info", "--file", filepath.Join(dir, "missing.pem")); rc != 1 || len(got) != 0 {
		t.Errorf("missing file: rc %d %v", rc, got)
	}
	if rc, got, _ := call(t, "", "info", "--file", dir); rc != 1 || len(got) != 0 {
		t.Errorf("a directory: rc %d %v", rc, got)
	}
}

func TestStandardInput(t *testing.T) {
	ca := newCA(t, "TestCA")
	l := ca.issue(t, 0x2B, "a.example.com", nil)
	rc, got, errText := call(t, string(l.pem), "info", "--file", "-", "--ca", write(t, t.TempDir(), "ca.crt", ca.pem), "--no-check-time")
	if rc != 0 || field(t, got, "cert", 5) != "2B" || field(t, got, "chain", 1) != "yes" {
		t.Fatalf("stdin: rc %d %v %s", rc, got, errText)
	}
	if rc, got, _ := call(t, "", "info", "--file", "-"); rc != 1 || len(got) != 0 {
		t.Fatalf("empty stdin: rc %d %v", rc, got)
	}
}

func TestSeveralCommonNames(t *testing.T) {
	ca := newCA(t, "TestCA")
	two := ca.issue(t, 2, "a.example.com", func(c *x509.Certificate) {
		c.Subject = pkix.Name{ExtraNames: []pkix.AttributeTypeAndValue{
			{Type: []int{2, 5, 4, 3}, Value: "alice"}, {Type: []int{2, 5, 4, 3}, Value: "bob"},
		}}
	})
	none := ca.issue(t, 3, "a.example.com", func(c *x509.Certificate) { c.Subject = pkix.Name{} })
	dir := t.TempDir()
	_, got, _ := call(t, "", "info", "--file", write(t, dir, "two.pem", two.pem))
	if field(t, got, "cert", 9) != "2" || field(t, got, "cert", 10) != "alice" {
		t.Errorf("two names: %q", got["cert"])
	}
	_, got, _ = call(t, "", "info", "--file", write(t, dir, "none.pem", none.pem))
	if field(t, got, "cert", 9) != "0" || field(t, got, "cert", 10) != "-" {
		t.Errorf("no name: %q", got["cert"])
	}
}

func makeCRL(t *testing.T, ca authority, last, next time.Time, serials ...int64) []byte {
	t.Helper()
	list := &x509.RevocationList{Number: big.NewInt(1), ThisUpdate: last, NextUpdate: next}
	for _, serial := range serials {
		list.RevokedCertificateEntries = append(list.RevokedCertificateEntries, x509.RevocationListEntry{SerialNumber: big.NewInt(serial), RevocationTime: last})
	}
	der, err := x509.CreateRevocationList(rand.Reader, list, ca.cert, ca.key)
	if err != nil {
		t.Fatal(err)
	}
	return pemOf(t, "X509 CRL", der)
}

func TestCRL(t *testing.T) {
	ca := newCA(t, "TestCA")
	foreign := newCA(t, "OtherCA")
	dir := t.TempDir()
	last, next := epochNow.Add(-time.Hour), epochNow.Add(30*24*time.Hour)
	file := write(t, dir, "crl.pem", makeCRL(t, ca, last, next, 0x0B, 0x1C0))
	caFile := write(t, dir, "ca.crt", ca.pem)
	rc, got, errText := call(t, "", "crl", "--file", file, "--ca", caFile, "--serials")
	if rc != 0 {
		t.Fatalf("rc %d: %s", rc, errText)
	}
	if got["crl"][0] != "crl\t"+itoa(last.Unix())+"\t"+itoa(next.Unix())+"\tok" {
		t.Fatalf("crl record: %q", got["crl"])
	}
	// In the order the CRL keeps them, which is not this test's to say.
	if joined := strings.Join(got["serial"], " "); joined != "serial\tB serial\t1C0" && joined != "serial\t1C0 serial\tB" {
		t.Fatalf("serials: %q", got["serial"])
	}
	// Without a CA nothing is said of the signature, and no serials unless asked.
	_, got, _ = call(t, "", "crl", "--file", file)
	if !strings.HasSuffix(got["crl"][0], "\tnone") || len(got["serial"]) != 0 {
		t.Fatalf("no CA: %q %q", got["crl"], got["serial"])
	}
	// Signed by another CA, or by a CA that is only one of a file's two: bad, then ok.
	other := write(t, dir, "other.crt", foreign.pem)
	if _, got, _ := call(t, "", "crl", "--file", file, "--ca", other); !strings.HasSuffix(got["crl"][0], "\tbad") {
		t.Fatalf("foreign CA: %q", got["crl"])
	}
	both := write(t, dir, "both.crt", foreign.pem, ca.pem)
	if _, got, _ := call(t, "", "crl", "--file", file, "--ca", both); !strings.HasSuffix(got["crl"][0], "\tok") {
		t.Fatalf("two CAs: %q", got["crl"])
	}
	// A CA file that cannot be read verifies nothing.
	if _, got, _ := call(t, "", "crl", "--file", file, "--ca", filepath.Join(dir, "none.crt")); !strings.HasSuffix(got["crl"][0], "\tbad") {
		t.Fatalf("missing CA file: %q", got["crl"])
	}
	// A changed signature is bad, and a CRL that has ended or not begun is still read: its dates are the caller's to judge.
	data := makeCRL(t, ca, last, next)
	block, _ := pem.Decode(data)
	block.Bytes[len(block.Bytes)-3] ^= 0xFF
	forged := write(t, dir, "forged.pem", pem.EncodeToMemory(block))
	if rc, got, _ := call(t, "", "crl", "--file", forged, "--ca", caFile); rc == 0 && !strings.HasSuffix(got["crl"][0], "\tbad") {
		t.Fatalf("a changed signature: %q", got["crl"])
	}
	old := write(t, dir, "old.pem", makeCRL(t, ca, epochNow.Add(-48*time.Hour), epochNow.Add(-24*time.Hour)))
	if _, got, _ := call(t, "", "crl", "--file", old, "--ca", caFile); !strings.HasSuffix(got["crl"][0], "\tok") {
		t.Fatalf("an ended CRL: %q", got["crl"])
	}
}

func TestACRLThatCannotBeReadIsAnError(t *testing.T) {
	ca := newCA(t, "TestCA")
	dir := t.TempDir()
	good := makeCRL(t, ca, epochNow.Add(-time.Hour), epochNow.Add(time.Hour))
	for name, content := range map[string][]byte{
		"empty": {}, "text": []byte("no crl\n"), "truncated": good[:len(good)/2], "a certificate": ca.pem,
		"garbage": pemOf(t, "X509 CRL", []byte("not der")),
	} {
		rc, got, errText := call(t, "", "crl", "--file", write(t, dir, "bad.pem", content), "--ca", write(t, dir, "ca.crt", ca.pem))
		if rc != 1 || len(got) != 0 || !strings.HasPrefix(errText, "ERROR: ") {
			t.Errorf("%s: rc %d, records %v, error %q", name, rc, got, errText)
		}
	}
	if rc, got, errText := call(t, "", "crl", "--file", filepath.Join(dir, "none.pem")); rc != 1 || len(got) != 0 || !strings.HasPrefix(errText, "ERROR: ") {
		t.Errorf("no file: rc %d, records %v, error %q", rc, got, errText)
	}
}

func TestUsageErrors(t *testing.T) {
	for _, args := range [][]string{
		{}, {"nonsense"}, {"info"}, {"info", "--file", "x", "extra"}, {"info", "--file", "x", "--host", "a", "--ip", "1.1.1.1"},
		{"info", "--file", "x", "--end-within", "soon"}, {"info", "--file", "x", "--end-within", "-1"}, {"info", "--file", "x", "--serials"},
		{"info", "--file", "x", "--key", "-"}, {"crl", "--file", "-"}, {"crl", "--file", "x", "--host", "a"},
	} {
		var stdout, stderr bytes.Buffer
		if rc := Run(args, strings.NewReader(""), &stdout, &stderr); rc != 2 || stdout.Len() != 0 || !strings.Contains(stderr.String(), "darban-core cert") {
			t.Errorf("%q: rc %d, out %q", args, rc, stdout.String())
		}
	}
}

func TestIssuerIsWrittenAsOpensslWritesIt(t *testing.T) {
	key := newKey(t)
	template := &x509.Certificate{
		SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "Origin"}, NotBefore: epochNow.Add(-time.Hour), NotAfter: epochNow.Add(time.Hour),
		IsCA: true, BasicConstraintsValid: true,
	}
	parent := &x509.Certificate{
		SerialNumber: big.NewInt(2), Subject: pkix.Name{Country: []string{"US"}, Organization: []string{"CloudFlare, Inc."}, OrganizationalUnit: []string{"Origin SSL"}, CommonName: "CloudFlare Origin SSL Certificate Authority"},
		NotBefore: epochNow.Add(-time.Hour), NotAfter: epochNow.Add(time.Hour), IsCA: true, BasicConstraintsValid: true,
	}
	parent.PublicKey = &key.PublicKey
	der, err := x509.CreateCertificate(rand.Reader, template, parent, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	_, got, _ := call(t, string(certPEM(der)), "info", "--file", "-")
	line := got["issuer"][0]
	if !strings.Contains(strings.ToLower(line), "cloudflare origin") || !strings.HasPrefix(line, "issuer	") || strings.Contains(line, "=,") {
		t.Fatalf("issuer: %q", line)
	}
}

func TestServed(t *testing.T) {
	server := httptest.NewTLSServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
	defer server.Close()
	rc, got, errText := call(t, "", "served", "--addr", server.Listener.Addr().String(), "--server-name", "vpn.example.com")
	if rc != 0 || got["served"][0] != "served	"+fingerprint(server.Certificate()) {
		t.Fatalf("served: rc %d %q %s", rc, got["served"], errText)
	}
	// Nothing answers: an error, and no fingerprint.
	address := server.Listener.Addr().String()
	server.Close()
	if rc, got, _ := call(t, "", "served", "--addr", address, "--server-name", "vpn.example.com"); rc != 1 || len(got) != 0 {
		t.Fatalf("a closed port: rc %d %v", rc, got)
	}
	for _, args := range [][]string{{"served"}, {"served", "--addr", "127.0.0.1:1"}, {"served", "--addr", "127.0.0.1:1", "--server-name", "a", "--file", "x"}} {
		var stdout, stderr bytes.Buffer
		if rc := Run(args, strings.NewReader(""), &stdout, &stderr); rc != 2 {
			t.Errorf("%q: rc %d", args, rc)
		}
	}
}

// makeV1CRL is a CRL as "openssl ca -gencrl" makes it from a configuration without crl_extensions: of version 1, which
// x509.ParseRevocationList refuses.
func makeV1CRL(t *testing.T, ca authority, last, next time.Time, serials ...int64) []byte {
	t.Helper()
	algorithm := pkix.AlgorithmIdentifier{Algorithm: asn1.ObjectIdentifier{1, 2, 840, 10045, 4, 3, 2}}
	tbs := tbsList{Algorithm: algorithm, Issuer: asn1.RawValue{FullBytes: ca.cert.RawSubject}, ThisUpdate: last, NextUpdate: next}
	for _, serial := range serials {
		tbs.Revoked = append(tbs.Revoked, revokedEntry{Serial: big.NewInt(serial), Time: last})
	}
	tbsDER, err := asn1.Marshal(tbs)
	if err != nil {
		t.Fatal(err)
	}
	digest := sha256.Sum256(tbsDER)
	signature, err := ecdsa.SignASN1(rand.Reader, ca.key, digest[:])
	if err != nil {
		t.Fatal(err)
	}
	der, err := asn1.Marshal(struct {
		TBS       asn1.RawValue
		Algorithm pkix.AlgorithmIdentifier
		Signature asn1.BitString
	}{asn1.RawValue{FullBytes: tbsDER}, algorithm, asn1.BitString{Bytes: signature, BitLength: len(signature) * 8}})
	if err != nil {
		t.Fatal(err)
	}
	return pemOf(t, "X509 CRL", der)
}

func TestACRLOfVersionOne(t *testing.T) {
	ca := newCA(t, "TestCA")
	foreign := newCA(t, "OtherCA")
	dir := t.TempDir()
	last, next := epochNow.Add(-time.Hour), epochNow.Add(time.Second)
	file := write(t, dir, "v1.pem", makeV1CRL(t, ca, last, next, 0x0B))
	rc, got, errText := call(t, "", "crl", "--file", file, "--ca", write(t, dir, "ca.crt", ca.pem), "--serials")
	if rc != 0 || got["crl"][0] != "crl	"+itoa(last.Unix())+"	"+itoa(next.Unix())+"	ok" || len(got["serial"]) != 1 || got["serial"][0] != "serial	B" {
		t.Fatalf("version 1: rc %d %q %q %s", rc, got["crl"], got["serial"], errText)
	}
	if _, got, _ := call(t, "", "crl", "--file", file, "--ca", write(t, dir, "other.crt", foreign.pem)); !strings.HasSuffix(got["crl"][0], "	bad") {
		t.Fatalf("version 1, another CA: %q", got["crl"])
	}
	// None of its bytes may change unseen.
	block, _ := pem.Decode(makeV1CRL(t, ca, last, next, 0x0B))
	block.Bytes[len(block.Bytes)-3] ^= 0xFF
	forged := write(t, dir, "forged.pem", pem.EncodeToMemory(block))
	if rc, got, _ := call(t, "", "crl", "--file", forged, "--ca", write(t, dir, "ca2.crt", ca.pem)); rc == 0 && !strings.HasSuffix(got["crl"][0], "	bad") {
		t.Fatalf("a changed signature: %q", got["crl"])
	}
}

// parsed reads a CRL a test made.
func parsed(t *testing.T, crl []byte) *crlData {
	t.Helper()
	block, _ := pem.Decode(crl)
	list, err := parseCRL(block.Bytes)
	if err != nil {
		t.Fatal(err)
	}
	return list
}

// #141: every algorithm of the table verifies a CRL. One that is missing makes a good CRL a bad one.
func TestEveryAlgorithmOfTheTableVerifies(t *testing.T) {
	rsaKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	_, edKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	ecKey := newKey(t)
	signers := map[x509.SignatureAlgorithm]crypto.Signer{
		x509.ECDSAWithSHA256: ecKey, x509.ECDSAWithSHA384: ecKey, x509.ECDSAWithSHA512: ecKey,
		x509.SHA256WithRSA: rsaKey, x509.SHA384WithRSA: rsaKey, x509.SHA512WithRSA: rsaKey, x509.PureEd25519: edKey,
	}
	for algorithm, key := range signers {
		template := &x509.Certificate{
			SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "TestCA"}, NotBefore: epochNow.Add(-time.Hour), NotAfter: epochNow.Add(time.Hour),
			IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCRLSign,
		}
		der, err := x509.CreateCertificate(rand.Reader, template, template, key.Public(), key)
		if err != nil {
			t.Fatal(err)
		}
		ca, err := x509.ParseCertificate(der)
		if err != nil {
			t.Fatal(err)
		}
		list := &x509.RevocationList{Number: big.NewInt(1), ThisUpdate: epochNow, NextUpdate: epochNow.Add(time.Hour), SignatureAlgorithm: algorithm}
		if der, err = x509.CreateRevocationList(rand.Reader, list, ca, key); err != nil {
			t.Fatal(err)
		}
		if !parsed(t, pemOf(t, "X509 CRL", der)).signedBy(ca) {
			t.Errorf("a CRL signed with %v is not verified", algorithm)
		}
	}
	if len(signers) != len(signatureAlgorithms) {
		t.Errorf("%d algorithms are tested and the table has %d", len(signers), len(signatureAlgorithms))
	}
}

// #141: the key is right in every case here. What differs is whether the certificate may sign a CRL.
func TestOnlyACAThatMaySignCRLs(t *testing.T) {
	ca := newCA(t, "TestCA")
	list := parsed(t, makeCRL(t, ca, epochNow, epochNow.Add(time.Hour)))
	for _, c := range []struct {
		name   string
		change func(*x509.Certificate)
		want   bool
	}{
		{"a CA", func(*x509.Certificate) {}, true},
		{"one that only signs CRLs", func(c *x509.Certificate) { c.KeyUsage = x509.KeyUsageCRLSign }, true},
		{"one that says nothing of its key", func(c *x509.Certificate) { c.KeyUsage = 0 }, true},
		{"one that signs only certificates", func(c *x509.Certificate) { c.KeyUsage = x509.KeyUsageCertSign }, false},
		{"one that signs only data", func(c *x509.Certificate) { c.KeyUsage = x509.KeyUsageDigitalSignature }, false},
		{"a certificate that is no CA", func(c *x509.Certificate) { c.IsCA = false }, false},
		{"one that does not say whether it is a CA", func(c *x509.Certificate) { c.BasicConstraintsValid, c.IsCA = false, false }, false},
		{"one of version 1, which cannot say it", func(c *x509.Certificate) { c.Version, c.BasicConstraintsValid, c.IsCA = 1, false, false }, true},
	} {
		changed := *ca.cert
		c.change(&changed)
		if got := list.signedBy(&changed); got != c.want {
			t.Errorf("%s: %v", c.name, got)
		}
	}
	// The same key, in a CA of another name: the signature is right, and the issuer is not.
	renamed := *ca.cert
	renamed.RawSubject = newCA(t, "OtherCA").cert.RawSubject
	if list.signedBy(&renamed) {
		t.Error("a CRL that names another issuer is taken as this CA's")
	}
	// The algorithm the signature names is not the one that was signed.
	list.file.TBS.Algorithm.Algorithm = asn1.ObjectIdentifier{1, 2, 840, 10045, 4, 3, 3}
	if list.signedBy(ca.cert) {
		t.Error("a CRL that names two algorithms is verified")
	}
}

// #141: a CRL with something wrong in its structure is an error, never a shorter list.
func TestParseCRLRefusesAWrongStructure(t *testing.T) {
	ca := newCA(t, "TestCA")
	der := func(change func(*listFile)) []byte {
		t.Helper()
		file := parsed(t, makeCRL(t, ca, epochNow, epochNow.Add(time.Hour), 0x0B)).file
		file.TBS.Raw = nil
		change(&file)
		data, err := asn1.Marshal(file)
		if err != nil {
			t.Fatal(err)
		}
		return data
	}
	first := func(serial int64) func(*listFile) {
		return func(f *listFile) { f.TBS.Revoked[0].Serial = big.NewInt(serial) }
	}
	for _, c := range []struct {
		name, want string
		data       []byte
	}{
		{"as it is", "", der(func(*listFile) {})},
		{"the serial 0", "", der(first(0))},
		{"a negative serial", "a serial in the CRL is malformed", der(first(-5))},
		{"a version that does not exist", "unsupported CRL version", der(func(f *listFile) { f.TBS.Version = 2 })},
		{"a byte after the end", "trailing data after the CRL", append(der(func(*listFile) {}), 0)},
	} {
		list, err := parseCRL(c.data)
		switch {
		case c.want == "" && (err != nil || len(list.serials) != 1):
			t.Errorf("%s: %v", c.name, err)
		case c.want != "" && (err == nil || err.Error() != c.want || list != nil):
			t.Errorf("%s: %v", c.name, err)
		}
	}
}

func TestSignedSerials(t *testing.T) {
	ca, other := newCA(t, "TestCA"), newCA(t, "OtherCA")
	dir := t.TempDir()
	last, next := epochNow.Add(-time.Hour), epochNow.Add(time.Hour)
	caFile := write(t, dir, "ca.crt", ca.pem)
	both := write(t, dir, "both.crt", ca.pem, other.pem)
	good := write(t, dir, "good.pem", makeCRL(t, ca, last, next, 0x0B, 0x1C0))
	for what, file := range map[string]string{"version 2": good, "version 1": write(t, dir, "v1.pem", makeV1CRL(t, ca, last, next, 0x0B, 0x1C0))} {
		for _, by := range []string{caFile, both} {
			got, err := SignedSerials(file, by)
			slices.Sort(got)
			if err != nil || strings.Join(got, " ") != "1C0 B" {
				t.Errorf("%s: %q, %v", what, got, err)
			}
		}
	}
	if got, err := Serials(good, caFile); err != nil || len(got) != 2 {
		t.Errorf("serials: %q, %v", got, err)
	}
	if got, err := SignedSerials(write(t, dir, "none-revoked.pem", makeCRL(t, ca, last, next)), caFile); err != nil || len(got) != 0 {
		t.Errorf("a CRL that revokes nothing: %q, %v", got, err)
	}
	for what, file := range map[string]string{
		"another CA": write(t, dir, "other.pem", makeCRL(t, other, last, next, 0x0B)), "text": write(t, dir, "text.pem", []byte("no crl\n")),
		"empty": write(t, dir, "empty.pem"), "not DER": write(t, dir, "der.pem", pemOf(t, "X509 CRL", []byte("not der"))),
		"missing": filepath.Join(dir, "none.pem"),
	} {
		if got, err := SignedSerials(file, caFile); !errors.Is(err, ErrNotSigned) || got != nil {
			t.Errorf("%s is no evidence: %q, %v", what, got, err)
		}
	}
	// What is there and cannot be read is not the same as no evidence.
	if got, err := SignedSerials(dir, caFile); err == nil || errors.Is(err, ErrNotSigned) || got != nil {
		t.Errorf("a CRL that cannot be read: %q, %v", got, err)
	}
	if got, err := SignedSerials(good, filepath.Join(dir, "none.crt")); err == nil || errors.Is(err, ErrNotSigned) || got != nil {
		t.Errorf("a CA file that cannot be read: %q, %v", got, err)
	}
	for _, file := range []string{dir, filepath.Join(dir, "text.pem"), filepath.Join(dir, "none.pem")} {
		if got, err := Serials(file, caFile); err == nil || got != nil {
			t.Errorf("serials of %s: %q, %v", file, got, err)
		}
	}
}
