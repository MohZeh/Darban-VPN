//go:build linux

package linkd

import (
	"bufio"
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"fmt"
	"io"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"
)

// syncBuffer is the journal of a service under test.
type syncBuffer struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (b *syncBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.b.Write(p)
}

func (b *syncBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.b.String()
}

// writePair writes a self-signed certificate and its key, each by one rename, and returns the certificate's serial.
func writePair(t *testing.T, cert, key string) *big.Int {
	t.Helper()
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	serial, _ := rand.Int(rand.Reader, big.NewInt(1<<62))
	tmpl := &x509.Certificate{
		SerialNumber: serial,
		Subject:      pkix.Name{CommonName: "127.0.0.1"},
		IPAddresses:  []net.IP{net.ParseIP("127.0.0.1")},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(24 * time.Hour),
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &priv.PublicKey, priv)
	if err != nil {
		t.Fatal(err)
	}
	keyDER, err := x509.MarshalECPrivateKey(priv)
	if err != nil {
		t.Fatal(err)
	}
	place := func(path string, block *pem.Block) {
		if err := os.WriteFile(path+".new", pem.EncodeToMemory(block), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.Rename(path+".new", path); err != nil {
			t.Fatal(err)
		}
	}
	place(cert, &pem.Block{Type: "CERTIFICATE", Bytes: der})
	place(key, &pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER})
	return serial
}

type testService struct {
	*server
	dir, addr string
	journal   *syncBuffer
}

func startService(t *testing.T, change func(*options)) *testService {
	t.Helper()
	dir := t.TempDir()
	links := filepath.Join(dir, "links")
	if err := os.Mkdir(links, 0o700); err != nil {
		t.Fatal(err)
	}
	cert, key := filepath.Join(dir, "cert.pem"), filepath.Join(dir, "key.pem")
	writePair(t, cert, key)
	o := options{
		dir: links, cert: cert, key: key, host: "127.0.0.1", port: 0, bind: "127.0.0.1",
		interval: 100 * time.Millisecond, certCheck: time.Minute, deadline: 10 * time.Second,
	}
	if change != nil {
		change(&o)
	}
	journal := &syncBuffer{}
	s, err := start(o, journal)
	if err != nil {
		t.Fatal(err)
	}
	go s.serve()
	go s.watch()
	t.Cleanup(s.close)
	return &testService{server: s, dir: dir, addr: s.listener.Addr().String(), journal: journal}
}

// addLink writes a link as darban does, and returns its token.
func addLink(t *testing.T, dir, name string, extra string) string {
	t.Helper()
	b := make([]byte, 32)
	rand.Read(b)
	token := fmt.Sprintf("%x", b)
	key := tokenHash(token)
	if err := os.WriteFile(filepath.Join(dir, key+".ovpn"), []byte("profile of "+name+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	meta := fmt.Sprintf("name=%s\nexpires=%d\ncreated=1\ndownloads=0\n%s", name, time.Now().Unix()+3600, extra)
	if err := os.WriteFile(filepath.Join(dir, key+".meta"), []byte(meta), 0o600); err != nil {
		t.Fatal(err)
	}
	return token
}

func dialFrom(t *testing.T, source, addr string) net.Conn {
	t.Helper()
	d := net.Dialer{LocalAddr: &net.TCPAddr{IP: net.ParseIP(source)}, Timeout: 5 * time.Second}
	conn, err := d.Dial("tcp4", addr)
	if err != nil {
		t.Fatal(err)
	}
	return conn
}

func clientTLS(conn net.Conn) *tls.Conn {
	return tls.Client(conn, &tls.Config{InsecureSkipVerify: true, ServerName: "127.0.0.1"})
}

// ask sends a whole request on a connection and returns the status code and the body; 0 when there was no answer.
func ask(conn net.Conn, method, target string, headers ...string) (int, string) {
	req := method + " " + target + " HTTP/1.0\r\nHost: 127.0.0.1\r\n"
	for _, h := range headers {
		req += h + "\r\n"
	}
	return askWhole(conn, req+"\r\n")
}

// askWhole sends a request as it is written.
func askWhole(conn net.Conn, req string) (int, string) {
	tc := clientTLS(conn)
	defer tc.Close()
	tc.SetDeadline(time.Now().Add(10 * time.Second))
	if _, err := tc.Write([]byte(req)); err != nil {
		return 0, ""
	}
	answer, _ := io.ReadAll(tc)
	return parseAnswer(answer)
}

func parseAnswer(answer []byte) (int, string) {
	head, body, ok := strings.Cut(string(answer), "\r\n\r\n")
	if !ok || !strings.HasPrefix(head, "HTTP/1.0 ") {
		return 0, ""
	}
	code, _ := strconv.Atoi(strings.Fields(head)[1])
	return code, body
}

func get(t *testing.T, source, addr, target string, headers ...string) (int, string) {
	t.Helper()
	return ask(dialFrom(t, source, addr), "GET", target, headers...)
}

func TestLinkPageAndProfile(t *testing.T) {
	s := startService(t, nil)
	token := addLink(t, s.opts.dir, "alice", "")
	code, body := get(t, "127.0.0.1", s.addr, "/l/"+token)
	if code != 200 || !strings.Contains(body, "Download profile") || !strings.Contains(body, "/l/"+token+"/file") {
		t.Fatalf("page: %d %q", code, body)
	}
	code, body = get(t, "127.0.0.1", s.addr, "/l/"+token+"/file")
	if code != 200 || body != "profile of alice\n" {
		t.Fatalf("profile: %d %q", code, body)
	}
	if !strings.Contains(s.journal.String(), "profile downloaded: alice from 127.0.0.1") {
		t.Fatalf("journal: %s", s.journal)
	}
	for _, c := range []struct{ method, target string }{
		{"POST", "/l/" + token}, {"GET", "/l/" + strings.Repeat("a", 64)}, {"GET", "/etc/passwd"}, {"GET", "/l/" + token + "?x"},
	} {
		if code, _ := ask(dialFrom(t, "127.0.0.1", s.addr), c.method, c.target); code != 410 {
			t.Errorf("%s %s: %d, not 410", c.method, c.target, code)
		}
	}
	if code, _ := ask(dialFrom(t, "127.0.0.1", s.addr), "HEAD", "/l/"+token); code != 501 {
		t.Errorf("HEAD: %d, not 501 as before", code)
	}
	if strings.Contains(s.journal.String(), token) {
		t.Error("a token reached the journal")
	}
}

// OpenVPN Connect asks for a profile with a query of its own.
func TestTheQueryOfTheAppIsIgnored(t *testing.T) {
	s := startService(t, nil)
	token := addLink(t, s.opts.dir, "alice", "")
	const query = "?tls-cryptv2=1&deviceID=0badc0de-device&action=import"
	for _, q := range []string{query, "?", "?a?b/../c", "?%0a%zz"} {
		if code, body := get(t, "127.0.0.1", s.addr, "/l/"+token+"/file"+q); code != 200 || body != "profile of alice\n" {
			t.Errorf("%s: %d %q", q, code, body)
		}
	}
	// Each one is a download, as without the query.
	record, _ := os.ReadFile(filepath.Join(s.opts.dir, tokenHash(token)+".meta"))
	if !strings.Contains(string(record), "\ndownloads=4\n") {
		t.Errorf("record: %s", record)
	}
	for _, c := range []struct {
		method, target string
		code           int
	}{
		{"GET", "/l/" + token + query, 410},
		{"GET", "/l/" + token + "/file/" + query, 410},
		{"GET", "/l/" + token + "/file&x", 410},
		{"GET", "/l/" + strings.Repeat("a", 64) + "/file" + query, 410},
		{"POST", "/l/" + token + "/file" + query, 410},
		{"HEAD", "/l/" + token + "/file" + query, 501},
		{"GET", "/l/" + token + "/file?" + strings.Repeat("a", maxRequest), 414},
	} {
		if code, _ := ask(dialFrom(t, "127.0.0.1", s.addr), c.method, c.target); code != c.code {
			t.Errorf("%s %.100s: %d, not %d", c.method, c.target, code, c.code)
		}
	}
	journal := s.journal.String()
	if got := strings.Count(journal, "profile downloaded: alice from 127.0.0.1\n"); got != 4 {
		t.Errorf("%d downloads in the journal, not 4: %s", got, journal)
	}
	for _, secret := range []string{"deviceID", "0badc0de", "tls-cryptv2", token} {
		if strings.Contains(journal, secret) {
			t.Errorf("%s reached the journal: %s", secret, journal)
		}
	}
}

// writeSigned writes a certificate for names, signed by a CA of its own through an intermediate, and returns that CA.
func writeSigned(t *testing.T, cert, key string, ends time.Time, names ...string) *x509.CertPool {
	t.Helper()
	var parent *x509.Certificate
	var parentKey *ecdsa.PrivateKey
	var chain []byte
	roots := x509.NewCertPool()
	for i, name := range []string{"Test Root", "Test Intermediate", "leaf"} {
		priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		tmpl := &x509.Certificate{
			SerialNumber: big.NewInt(int64(i + 1)),
			Subject:      pkix.Name{CommonName: name},
			NotBefore:    time.Now().Add(-48 * time.Hour),
			NotAfter:     time.Now().Add(48 * time.Hour),
		}
		if name == "leaf" {
			tmpl.NotAfter = ends
			tmpl.ExtKeyUsage = []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}
			for _, n := range names {
				if ip := net.ParseIP(n); ip != nil {
					tmpl.IPAddresses = append(tmpl.IPAddresses, ip)
				} else {
					tmpl.DNSNames = append(tmpl.DNSNames, n)
				}
			}
		} else {
			tmpl.IsCA, tmpl.BasicConstraintsValid, tmpl.KeyUsage = true, true, x509.KeyUsageCertSign
		}
		signer, signerKey := parent, parentKey
		if signer == nil {
			signer, signerKey = tmpl, priv
		}
		der, err := x509.CreateCertificate(rand.Reader, tmpl, signer, &priv.PublicKey, signerKey)
		if err != nil {
			t.Fatal(err)
		}
		if parent, err = x509.ParseCertificate(der); err != nil {
			t.Fatal(err)
		}
		parentKey = priv
		if i == 0 {
			roots.AddCert(parent)
			continue
		}
		chain = append(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), chain...)
	}
	keyDER, err := x509.MarshalECPrivateKey(parentKey)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(cert, chain, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(key, pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER}), 0o600); err != nil {
		t.Fatal(err)
	}
	return roots
}

const (
	androidBrowser = "Mozilla/5.0 (Linux; Android 14; Pixel 8) AppleWebKit/537.36"
	iosBrowser     = "Mozilla/5.0 (iPhone; CPU iPhone OS 18_0 like Mac OS X)"
	desktopBrowser = "Mozilla/5.0 (Windows NT 10.0; Win64; x64)"
)

// openPage opens the page of a link as a device does, with the Host lines given, and checks that the download is on it.
func openPage(t *testing.T, s *testService, token, browser, lang, hosts string) string {
	t.Helper()
	code, body := askWhole(dialFrom(t, "127.0.0.1", s.addr),
		"GET /l/"+token+" HTTP/1.1\r\n"+hosts+"User-Agent: "+browser+"\r\nAccept-Language: "+lang+"\r\n\r\n")
	if code != 200 || !strings.Contains(body, `href="/l/`+token+`/file">`) {
		t.Fatalf("the page, or its download: %d %q", code, body)
	}
	return body
}

func TestTheButtonThatOpensTheApp(t *testing.T) {
	var roots *x509.CertPool
	s := startService(t, func(o *options) {
		roots = writeSigned(t, o.cert, o.key, time.Now().Add(24*time.Hour), "vpn.example.com", "203.0.113.5")
		o.roots = roots
	})
	token := addLink(t, s.opts.dir, "alice", "")
	const good = "Host: vpn.example.com:9347\r\n"

	for host, want := range map[string]string{
		"vpn.example.com:9347": "vpn.example.com:9347",
		"vpn.example.com":      "vpn.example.com",
		"203.0.113.5:8443":     "203.0.113.5:8443",
	} {
		body := openPage(t, s, token, androidBrowser, "en", "Host: "+host+"\r\n")
		if !strings.Contains(body, `<a class="button" href="openvpn://import-profile/https://`+want+`/l/`+token+`/file">Open in OpenVPN Connect</a>`) {
			t.Errorf("%s: no button: %s", host, body)
		}
		if !strings.Contains(body, ">Download profile</a>") || strings.Contains(body, "<script") {
			t.Errorf("%s: %s", host, body)
		}
	}
	if body := openPage(t, s, token, androidBrowser, "fa", good); !strings.Contains(body, ">باز کردن در OpenVPN Connect</a>") ||
		!strings.Contains(body, ">دانلود پروفایل</a>") || !strings.Contains(body, `dir="rtl"`) {
		t.Errorf("in Persian: %s", body)
	}

	for _, c := range []struct{ what, browser, hosts string }{
		{"an iPhone", iosBrowser, good},
		{"a computer", desktopBrowser, good},
		{"no device named", "", good},
		{"another host", androidBrowser, "Host: other.example.com:9347\r\n"},
		{"another address", androidBrowser, "Host: 203.0.113.6:9347\r\n"},
		{"no Host", androidBrowser, ""},
		{"an empty Host", androidBrowser, "Host:\r\n"},
		{"port 0", androidBrowser, "Host: vpn.example.com:0\r\n"},
		{"a port too high", androidBrowser, "Host: vpn.example.com:65536\r\n"},
		{"a port that is no number", androidBrowser, "Host: vpn.example.com:9347x\r\n"},
		{"a port left out", androidBrowser, "Host: vpn.example.com:\r\n"},
		{"a path", androidBrowser, "Host: vpn.example.com/x\r\n"},
		{"a user", androidBrowser, "Host: vpn.example.com@evil.example\r\n"},
		{"a tag", androidBrowser, "Host: vpn.example.com\"><script>alert(1)</script>\r\n"},
		{"a dot at the end", androidBrowser, "Host: vpn.example.com.\r\n"},
		{"two names", androidBrowser, "Host: vpn.example.com, vpn.example.com\r\n"},
	} {
		body := openPage(t, s, token, c.browser, "en", c.hosts)
		if strings.Contains(body, "openvpn://") || strings.Contains(body, "Open in OpenVPN Connect") || strings.Contains(body, "<script") {
			t.Errorf("%s: %s", c.what, body)
		}
	}

	// The certificate in use now decides: a self-signed one takes the button away, though its own root is trusted here.
	writePair(t, s.opts.cert, s.opts.key)
	pemBytes, err := os.ReadFile(s.opts.cert)
	if err != nil || !roots.AppendCertsFromPEM(pemBytes) {
		t.Fatalf("the self-signed certificate: %v", err)
	}
	if err := s.certs.reload(); err != nil {
		t.Fatal(err)
	}
	if body := openPage(t, s, token, androidBrowser, "en", "Host: 127.0.0.1:9347\r\n"); strings.Contains(body, "openvpn://") {
		t.Errorf("a self-signed certificate: %s", body)
	}
}

func TestACertificateIsTrustedForItsHost(t *testing.T) {
	cert, key := filepath.Join(t.TempDir(), "cert.pem"), filepath.Join(t.TempDir(), "key.pem")
	source := func() *certSource {
		c, err := newCertSource(cert, key)
		if err != nil {
			t.Fatal(err)
		}
		return c
	}
	roots := writeSigned(t, cert, key, time.Now().Add(time.Hour), "vpn.example.com")
	if !source().trustedFor("vpn.example.com", roots) {
		t.Error("a good certificate is refused")
	}
	if source().trustedFor("other.example.com", roots) {
		t.Error("it is taken for another host")
	}
	// The roots of this system do not know that CA, as they do not know the one of a staging server.
	if source().trustedFor("vpn.example.com", nil) {
		t.Error("an unknown CA is trusted")
	}
	// The app gets the chain that is served, so a chain without its intermediate is refused.
	data, _ := os.ReadFile(cert)
	block, _ := pem.Decode(data)
	os.WriteFile(cert, pem.EncodeToMemory(block), 0o600)
	if source().trustedFor("vpn.example.com", roots) {
		t.Error("a chain that is not whole is trusted")
	}
	roots = writeSigned(t, cert, key, time.Now().Add(-time.Hour), "vpn.example.com")
	if source().trustedFor("vpn.example.com", roots) {
		t.Error("a certificate whose time is up is trusted")
	}
}

func TestLinkPageLanguageFollowsThePreferenceOrder(t *testing.T) {
	for _, h := range []string{"fa", "fa-IR", "fa-IR,fa;q=0.9,en;q=0.8"} {
		if got := language(h); got != "fa" {
			t.Errorf("Persian for %q: got %s", h, got)
		}
	}
	for _, h := range []string{"en-US,fa;q=0.9", "fa;q=0", "fa;q=0,de", "de-DE", "", "fa;q=abc", ";;;"} {
		if got := language(h); got != "en" {
			t.Errorf("English for %q: got %s", h, got)
		}
	}
}

// slowClient opens a connection from source that sends a request one byte at a time, and returns a channel that
// gets how long the connection lasted once the service closes it.
func slowClient(t *testing.T, source, addr string, handshake bool) <-chan time.Duration {
	t.Helper()
	began := time.Now()
	conn := dialFrom(t, source, addr)
	var rw io.ReadWriter = conn
	if handshake {
		tc := clientTLS(conn)
		tc.SetDeadline(time.Now().Add(5 * time.Second))
		if err := tc.Handshake(); err != nil {
			t.Fatalf("slow client from %s: %v", source, err)
		}
		tc.SetDeadline(time.Time{})
		rw = tc
	}
	done := make(chan time.Duration, 1)
	go func() {
		first := []byte("GET /l/")
		for i := 0; ; i++ {
			b := []byte{'0'}
			if i < len(first) {
				b = first[i : i+1]
			}
			if !handshake {
				b = []byte{0x16} // the first byte of a TLS handshake, and nothing after it
				if i > 0 {
					break
				}
			}
			if _, err := rw.Write(b); err != nil {
				return
			}
			time.Sleep(100 * time.Millisecond)
		}
	}()
	go func() {
		conn.SetReadDeadline(time.Now().Add(20 * time.Second))
		io.Copy(io.Discard, rw)
		done <- time.Since(began)
		conn.Close()
	}()
	return done
}

func TestSlowClientsAreCutAtTheDeadline(t *testing.T) {
	const deadline = 1500 * time.Millisecond
	s := startService(t, func(o *options) { o.deadline = deadline })
	token := addLink(t, s.opts.dir, "alice", "")
	var cut []<-chan time.Duration
	for _, source := range []string{"127.0.0.1", "127.0.0.3"} {
		for i := 0; i < perAddress; i++ {
			cut = append(cut, slowClient(t, source, s.addr, i != 0))
		}
	}
	// One address holds 8 connections, no more: the ninth is refused before its handshake.
	ninth := clientTLS(dialFrom(t, "127.0.0.1", s.addr))
	ninth.SetDeadline(time.Now().Add(5 * time.Second))
	if err := ninth.Handshake(); err == nil {
		t.Fatal("a ninth connection from one address was taken")
	}
	ninth.Close()
	// A person elsewhere opens the link meanwhile.
	if code, body := get(t, "127.0.0.2", s.addr, "/l/"+token); code != 200 || !strings.Contains(body, "Download profile") {
		t.Fatalf("the link did not open beside slow clients: %d", code)
	}
	for _, c := range cut {
		select {
		case lasted := <-c:
			if lasted < deadline-200*time.Millisecond || lasted > deadline+1500*time.Millisecond {
				t.Errorf("a slow client lasted %v, with a deadline of %v", lasted, deadline)
			}
		case <-time.After(10 * time.Second):
			t.Fatal("a slow client was never cut")
		}
	}
	// Once they are gone, that address opens it again.
	if code, _ := get(t, "127.0.0.1", s.addr, "/l/"+token); code != 200 {
		t.Fatalf("after the slow clients: %d", code)
	}
	journal := s.journal.String()
	if !strings.Contains(journal, "connection refused: 8 already open from an address in 127.0.0.0/24") {
		t.Fatalf("the refusal is not in the journal: %s", journal)
	}
	for _, line := range strings.Split(journal, "\n") {
		if strings.HasPrefix(line, "connection refused") && strings.Contains(line, "127.0.0.1") {
			t.Errorf("a refusal names the whole address: %s", line)
		}
	}
}

func TestFailingDiskAnswersGone(t *testing.T) {
	s := startService(t, nil)
	dir := s.opts.dir
	record := func(token string) string {
		data, _ := os.ReadFile(filepath.Join(dir, tokenHash(token)+".meta"))
		return string(data)
	}
	expect := func(what, target string, want int) {
		t.Helper()
		if code, _ := get(t, "127.0.0.1", s.addr, target); code != want {
			t.Errorf("%s: %d, not %d", what, code, want)
		}
	}

	// A record that cannot be written: the download is refused as gone, and the record stays as it was.
	token := addLink(t, dir, "alice", "")
	before := record(token)
	tmp := filepath.Join(dir, tokenHash(token)+".tmp")
	os.Mkdir(tmp, 0o700)
	expect("a record whose temp file cannot be made", "/l/"+token+"/file", 410)
	expect("the page, which writes nothing", "/l/"+token, 200)
	if record(token) != before {
		t.Error("the record changed")
	}
	if !strings.Contains(s.journal.String(), "link record not written, download refused: alice: ") {
		t.Errorf("journal: %s", s.journal)
	}
	os.Remove(tmp)

	// The disk fails as the record is made durable.
	syncHook.Store(func(*os.File) error { return syscall.EIO })
	expect("a record the disk does not keep", "/l/"+token+"/file", 410)
	syncHook.Store(func(f *os.File) error { return f.Sync() })
	if record(token) != before {
		t.Error("the record changed after a failed fsync")
	}
	if _, err := os.Stat(tmp); err == nil {
		t.Error("a half-written record was left")
	}
	if !strings.Contains(s.journal.String(), "input/output error") {
		t.Errorf("journal: %s", s.journal)
	}

	// A profile that cannot be read.
	other := addLink(t, dir, "bob", "")
	profile := filepath.Join(dir, tokenHash(other)+".ovpn")
	os.Remove(profile)
	os.Mkdir(profile, 0o700)
	expect("a profile that cannot be read", "/l/"+other+"/file", 410)

	// The lock of the link files cannot be taken: the page and the download both answer gone.
	os.Remove(filepath.Join(dir, ".lock"))
	os.Mkdir(filepath.Join(dir, ".lock"), 0o700)
	expect("the page without the lock", "/l/"+token, 410)
	expect("the download without the lock", "/l/"+token+"/file", 410)
	if !strings.Contains(s.journal.String(), "link files not reachable, download refused: is a directory") {
		t.Errorf("journal: %s", s.journal)
	}
	os.Remove(filepath.Join(dir, ".lock"))
	expect("and once the disk is back", "/l/"+token+"/file", 200)
}

func TestPortShareFloodStaysWithinTheCap(t *testing.T) {
	shared := t.TempDir()
	s := startService(t, func(o *options) { o.portShareDir = shared; o.deadline = 5 * time.Second })
	token := addLink(t, s.opts.dir, "alice", "")
	// OpenVPN's file for a connection: named by the address the service sees, holding the client's real one.
	name := func(conn net.Conn, real string) {
		port := conn.LocalAddr().(*net.TCPAddr).Port
		file := filepath.Join(shared, fmt.Sprintf("[AF_INET]127.0.0.1:%d", port))
		os.WriteFile(file, []byte(fmt.Sprintf("[AF_INET]%s:40000\n", real)), 0o600)
	}
	// One address floods, and OpenVPN names each connection a moment after it opens.
	var flood []net.Conn
	for i := 0; i < 80; i++ {
		d := net.Dialer{Timeout: 5 * time.Second}
		conn, err := d.Dial("tcp4", s.addr)
		if err != nil {
			continue
		}
		flood = append(flood, conn)
		go func(conn net.Conn) {
			time.Sleep(100 * time.Millisecond)
			name(conn, "203.0.113.9")
		}(conn)
	}
	defer func() {
		for _, conn := range flood {
			conn.Close()
		}
	}()
	waited := func() (pending, most, fromFlood int) {
		s.mu.Lock()
		defer s.mu.Unlock()
		return s.pending, s.mostWaited, s.openFrom["203.0.113.9"]
	}
	for i := 0; i < 100; i++ {
		if pending, _, _ := waited(); pending == 0 {
			break
		}
		time.Sleep(50 * time.Millisecond)
	}
	pending, most, fromFlood := waited()
	if most > maxPending || most == 0 {
		t.Fatalf("%d connections waited for their address at once; the cap is %d", most, maxPending)
	}
	if pending != 0 || fromFlood > perAddress {
		t.Fatalf("%d still wait, %d are counted for the flooding address", pending, fromFlood)
	}
	// A normal client, which OpenVPN names at once, still opens the link, counted for its real address.
	conn := dialFrom(t, "127.0.0.1", s.addr)
	name(conn, "198.51.100.7")
	if code, _ := ask(conn, "GET", "/l/"+token+"/file"); code != 200 {
		t.Fatalf("a normal link during the flood: %d", code)
	}
	if !strings.Contains(s.journal.String(), "profile downloaded: alice from 198.51.100.7") {
		t.Fatalf("journal: %s", s.journal)
	}
	if !strings.Contains(s.journal.String(), "already open from an address in 203.0.113.0/24") {
		t.Fatalf("the flood's refusals are not in the journal: %s", s.journal)
	}
}

func servedSerial(t *testing.T, conn *tls.Conn) *big.Int {
	t.Helper()
	conn.SetDeadline(time.Now().Add(5 * time.Second))
	if err := conn.Handshake(); err != nil {
		t.Fatal(err)
	}
	return conn.ConnectionState().PeerCertificates[0].SerialNumber
}

func TestRenewedCertificateReachesNewConnections(t *testing.T) {
	s := startService(t, func(o *options) { o.certCheck = 200 * time.Millisecond })
	token := addLink(t, s.opts.dir, "alice", "")
	cert, key := filepath.Join(s.dir, "cert.pem"), filepath.Join(s.dir, "key.pem")
	// A request in progress, half sent, on the certificate of before.
	open := clientTLS(dialFrom(t, "127.0.0.1", s.addr))
	old := servedSerial(t, open)
	open.Write([]byte("GET /l/" + token + " HTTP/1.0\r\n"))

	renewed := writePair(t, cert, key)
	var seen *big.Int
	for i := 0; i < 50; i++ {
		conn := clientTLS(dialFrom(t, "127.0.0.2", s.addr))
		seen = servedSerial(t, conn)
		conn.Close()
		if seen.Cmp(renewed) == 0 {
			break
		}
		time.Sleep(100 * time.Millisecond)
	}
	if seen.Cmp(renewed) != 0 {
		t.Fatalf("a new connection still gets serial %v, not the renewed %v", seen, renewed)
	}
	if seen.Cmp(old) == 0 {
		t.Fatal("the renewed certificate is the old one")
	}
	// The request in progress finishes on the connection it began with.
	open.SetDeadline(time.Now().Add(5 * time.Second))
	open.Write([]byte("Host: 127.0.0.1\r\n\r\n"))
	answer, _ := io.ReadAll(open)
	if code, _ := parseAnswer(answer); code != 200 {
		t.Fatalf("the request in progress got %d", code)
	}
	if !strings.Contains(s.journal.String(), "certificate reloaded: its files changed") {
		t.Fatalf("journal: %s", s.journal)
	}
}

func TestTheLinkServiceKeepsFieldsItDoesNotKnow(t *testing.T) {
	dir := t.TempDir()
	store := newStore(dir, t.Logf)
	expires := time.Now().Unix() + 3600
	token := strings.Repeat("b", 64)
	key := tokenHash(token)
	os.WriteFile(filepath.Join(dir, key+".meta"), []byte(fmt.Sprintf("name=alice\nexpires=%d\ncreated=1\ndownloads=0\ncreated_boot=abc\ncreated_cs=42\ncreated_us=1700000000000000\n", expires)), 0o600)
	os.WriteFile(filepath.Join(dir, key+".ovpn"), []byte("profile\n"), 0o600)
	if name, data, ok := store.Take(token); !ok || name != "alice" || string(data) != "profile\n" {
		t.Fatalf("take: %q %q %v", name, data, ok)
	}
	got, _ := os.ReadFile(filepath.Join(dir, key+".meta"))
	want := fmt.Sprintf("name=alice\nexpires=%d\ncreated=1\ndownloads=1\ncreated_boot=abc\ncreated_cs=42\ncreated_us=1700000000000000\n", expires)
	if string(got) != want {
		t.Fatalf("record:\n%s\nwant:\n%s", got, want)
	}
}

func TestLinkRemovalWaitsForTheLinkService(t *testing.T) {
	// A download and a removal take turns on the link files, so the record of a removed link never comes back.
	dir := t.TempDir()
	store := newStore(dir, t.Logf)
	token := addLink(t, dir, "alice", "")
	key := tokenHash(token)
	lock, err := os.OpenFile(filepath.Join(dir, ".lock"), os.O_RDWR|os.O_CREATE, 0o600)
	if err != nil {
		t.Fatal(err)
	}
	if err := syscall.Flock(int(lock.Fd()), syscall.LOCK_EX); err != nil {
		t.Fatal(err)
	}
	// darban holds the lock and removes the link while a download is waiting for it.
	go func() {
		time.Sleep(time.Second)
		os.Remove(filepath.Join(dir, key+".meta"))
		os.Remove(filepath.Join(dir, key+".ovpn"))
		lock.Close()
	}()
	began := time.Now()
	if _, _, ok := store.Take(token); ok {
		t.Fatal("the download found the link that was removed")
	}
	if took := time.Since(began); took < 900*time.Millisecond {
		t.Fatalf("the download did not wait for the removal: %v", took)
	}
	if _, err := os.Stat(filepath.Join(dir, key+".meta")); err == nil {
		t.Fatal("the record was written back")
	}
}

func TestLinkStoreRemovesFilesLeftByACrash(t *testing.T) {
	dir := t.TempDir()
	store := newStore(dir, t.Logf)
	os.WriteFile(filepath.Join(dir, "aaaa.ovpn"), []byte("key\n"), 0o600)
	old := time.Now().Add(-2 * time.Minute)
	os.Chtimes(filepath.Join(dir, "aaaa.ovpn"), old, old)
	os.WriteFile(filepath.Join(dir, "bbbb.ovpn"), []byte("key\n"), 0o600)
	if _, err := store.Purge(); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(dir, "aaaa.ovpn")); err == nil {
		t.Error("an old profile with no record stays")
	}
	if _, err := os.Stat(filepath.Join(dir, "bbbb.ovpn")); err != nil {
		t.Error("one being written right now is removed")
	}
}

func TestTheLinkServiceNeverReadsTwoPairs(t *testing.T) {
	// X04 and T21: a pair changed while the service reads it gives one whole pair or the other, never a mix.
	dir := t.TempDir()
	for _, side := range []string{"a", "b"} {
		os.MkdirAll(filepath.Join(dir, "pairs", side), 0o700)
		writePair(t, filepath.Join(dir, "pairs", side, "fullchain.pem"), filepath.Join(dir, "pairs", side, "privkey.pem"))
	}
	os.Symlink("pairs/a", filepath.Join(dir, "current"))
	os.Symlink("current/fullchain.pem", filepath.Join(dir, "cert.pem"))
	os.Symlink("current/privkey.pem", filepath.Join(dir, "key.pem"))
	stop := make(chan struct{})
	done := make(chan struct{})
	go func() {
		defer close(done)
		side := "b"
		for {
			select {
			case <-stop:
				return
			default:
			}
			os.Symlink("pairs/"+side, filepath.Join(dir, "current.new"))
			os.Rename(filepath.Join(dir, "current.new"), filepath.Join(dir, "current"))
			side = map[string]string{"a": "b", "b": "a"}[side]
		}
	}()
	failed := 0
	for i := 0; i < 400; i++ {
		if _, _, err := loadPair(filepath.Join(dir, "cert.pem"), filepath.Join(dir, "key.pem")); err != nil {
			failed++
		}
	}
	close(stop)
	<-done
	if failed != 0 {
		t.Fatalf("%d of 400 reads gave no whole pair", failed)
	}
}

func TestRequestReading(t *testing.T) {
	for _, c := range []struct {
		raw  string
		code int // 0: a request; -1: no answer
	}{
		{"GET /l/x HTTP/1.0\r\nHost: a\r\n\r\n", 0},
		{"GET /l/x HTTP/1.1\r\nAccept-Language: fa\r\n\r\n", 0},
		{"GET /l/x\r\n\r\n", 0},
		{"POST /l/x\r\n\r\n", 400},
		{"GET /l/x HTTP/2.0\r\n\r\n", 505},
		{"GET /l/x FTP/1.0\r\n\r\n", 400},
		{"GET\r\n\r\n", 400},
		{"\r\n", -1},
		{"", -1},
		{"GET /" + strings.Repeat("a", maxRequest) + " HTTP/1.0\r\n\r\n", 414},
		{"GET / HTTP/1.0\r\n" + strings.Repeat("X-A: b\r\n", maxHeaders+1) + "\r\n", 431},
	} {
		req, err := readRequest(newReader(c.raw))
		code := 0
		if se, ok := err.(*statusError); ok {
			code = se.code
		} else if err != nil {
			code = -1
		}
		if code != c.code {
			t.Errorf("%.40q: got %d (%v), want %d", c.raw, code, err, c.code)
		}
		if c.code == 0 && req.target != "/l/x" {
			t.Errorf("%.40q: target %q", c.raw, req.target)
		}
	}
	req, _ := readRequest(newReader("GET //l/x HTTP/1.0\r\naccept-language: fa\r\nAccept-Language: en\r\n\r\n"))
	if req.target != "/l/x" || req.header("Accept-Language") != "fa" {
		t.Errorf("got %q and %q", req.target, req.header("Accept-Language"))
	}
}

// sized is a request of exactly size bytes: head, then a header that fills it, then the empty line.
func sized(head string, size int) string {
	const name, end = "X-Fill: ", "\r\n\r\n"
	return head + name + strings.Repeat("a", size-len(head)-len(name)-len(end)) + end
}

func TestRequestSize(t *testing.T) {
	const line = "GET /l/x HTTP/1.1\r\n"
	small := line + strings.Repeat("X-A: "+strings.Repeat("b", 183)+"\r\n", 80) // 80 headers of 190 bytes
	bare := "GET /" + strings.Repeat("a", maxRequest-len("GET / HTTP/1.0\r\n\r\n")) + " HTTP/1.0\r\n\r\n"
	browser := line + "Host: vpn.example.com:9347\r\nCookie: " + strings.Repeat("c", 8000) +
		"\r\nUser-Agent: Mozilla/5.0 (Linux; Android 16)\r\nAccept-Language: fa\r\n\r\n"
	for _, c := range []struct {
		what, raw string
		code      int
	}{
		{"one long header, at the limit", sized(line, maxRequest), 0},
		{"one long header, a byte over it", sized(line, maxRequest+1), 431},
		{"many small headers, at the limit", sized(small, maxRequest), 0},
		{"many small headers, a byte over it", sized(small, maxRequest+1), 431},
		{"a long request line, at the limit", bare, 0},
		{"a long request line, a byte over it", strings.Replace(bare, "/", "/a", 1), 431},
		{"a request line that never ends", strings.Repeat("a", maxRequest+1), 414},
		{"a header that never ends", line + "X-A: " + strings.Repeat("a", maxRequest), 431},
		{"a browser with large cookies", browser, 0},
	} {
		req, err := readRequest(newReader(c.raw))
		code := 0
		if se, ok := err.(*statusError); ok {
			code = se.code
		} else if err != nil {
			code = -1
		}
		if code != c.code {
			t.Errorf("%s: %d (%v), not %d", c.what, code, err, c.code)
			continue
		}
		if req == nil {
			continue
		}
		for name := range req.headers {
			if !usedHeaders[name] {
				t.Errorf("%s: the header %s was kept", c.what, name)
			}
		}
	}
	req, err := readRequest(newReader(browser))
	if err != nil || req.header("Accept-Language") != "fa" || device(req.header("User-Agent")) != "android" {
		t.Errorf("the headers of a browser: %+v, %v", req, err)
	}

	// The limit counts across reads: what is over it is never asked for whole.
	endless := &countingReader{}
	if _, err := readRequest(bufio.NewReader(endless)); err == nil || endless.read > maxRequest+8192 {
		t.Errorf("an endless request: %v after %d bytes", err, endless.read)
	}
	// An error page repeats only the start of what it was sent, and a short text as it was.
	page := errorResponse(nil, &statusError{501, "Unsupported method (" + quoted(strings.Repeat("\u0080", maxRequest)) + ")"})
	if len(page) > 4096 {
		t.Errorf("an error page of %d bytes", len(page))
	}
	if got := quoted("HEAD"); got != `"HEAD"` {
		t.Errorf("a short text: %s", got)
	}
}

// countingReader gives bytes without an end, and counts them.
type countingReader struct{ read int }

func (r *countingReader) Read(p []byte) (int, error) {
	for i := range p {
		p[i] = 'a'
	}
	r.read += len(p)
	return len(p), nil
}

// A client that sent too much gets the answer that says so, whole.
func TestATooLargeRequestIsAnswered(t *testing.T) {
	s := startService(t, nil)
	token := addLink(t, s.opts.dir, "alice", "")
	fill := "X-Fill: " + strings.Repeat("a", 15000)
	if code, _ := get(t, "127.0.0.1", s.addr, "/l/"+token, fill); code != 200 {
		t.Errorf("under the limit: %d", code)
	}
	if code, body := get(t, "127.0.0.1", s.addr, "/l/"+token, fill, fill); code != 431 || !strings.HasSuffix(body, "</html>\n") {
		t.Errorf("headers over it: %d %q", code, body)
	}
	if code, _ := get(t, "127.0.0.1", s.addr, "/"+strings.Repeat("a", 2*maxRequest)); code != 414 {
		t.Errorf("a request line over it: %d", code)
	}
}

// As many connections as the service takes, each with a request near the limit that is not whole yet. The heap of the
// clients, in this process too, is counted with it.
func TestMemoryOfManyRequests(t *testing.T) {
	const most = 96 << 20
	s := startService(t, nil)
	heap := func() uint64 {
		runtime.GC()
		var m runtime.MemStats
		runtime.ReadMemStats(&m)
		return m.HeapAlloc
	}
	before := heap()
	head := "GET /l/x HTTP/1.1\r\nAccept-Language: " + strings.Repeat("a", 7000) + "\r\nUser-Agent: " + strings.Repeat("b", 9000)
	conns := make([]*tls.Conn, maxOpen)
	errs := make(chan error, maxOpen)
	for i := range conns {
		conns[i] = clientTLS(dialFrom(t, fmt.Sprintf("127.0.1.%d", 1+i/perAddress), s.addr))
		defer conns[i].Close()
		go func(conn *tls.Conn) {
			conn.SetDeadline(time.Now().Add(8 * time.Second))
			_, err := conn.Write([]byte(head))
			errs <- err
		}(conns[i])
	}
	for range conns {
		if err := <-errs; err != nil {
			t.Fatal(err)
		}
	}
	time.Sleep(300 * time.Millisecond)
	s.mu.Lock()
	open := s.open
	s.mu.Unlock()
	if open != maxOpen {
		t.Fatalf("%d connections are open, not %d", open, maxOpen)
	}
	used := int64(heap()) - int64(before)
	t.Logf("%d requests of %d bytes: %d KiB of heap", maxOpen, len(head), used>>10)
	if used > most {
		t.Errorf("%d requests take %d bytes, more than %d", maxOpen, used, most)
	}
	runtime.KeepAlive(conns)
}

// PQC-02: a client that offers the hybrid key exchange gets it, and one that does not still connects.
func TestKeyExchange(t *testing.T) {
	s := startService(t, nil)
	for _, c := range []struct {
		what   string
		curves []tls.CurveID
		want   tls.CurveID
	}{
		{"a client as it comes", nil, tls.X25519MLKEM768},
		{"a client without the hybrid", []tls.CurveID{tls.X25519}, tls.X25519},
	} {
		conn := tls.Client(dialFrom(t, "127.0.0.1", s.addr),
			&tls.Config{InsecureSkipVerify: true, ServerName: "127.0.0.1", CurvePreferences: c.curves})
		conn.SetDeadline(time.Now().Add(5 * time.Second))
		if err := conn.Handshake(); err != nil {
			t.Errorf("%s: %v", c.what, err)
		} else if got := conn.ConnectionState().CurveID; got != c.want {
			t.Errorf("%s: %v, not %v", c.what, got, c.want)
		}
		conn.Close()
	}
}

func newReader(s string) *bufio.Reader { return bufio.NewReader(strings.NewReader(s)) }

func TestAProfileIsOfferedUnderTheNameDarbanGaveIt(t *testing.T) {
	dir := t.TempDir()
	store := newStore(dir, t.Logf)
	expires := time.Now().Unix() + 3600
	for i, c := range []struct{ file, want string }{
		{"file=ali-phone\n", "ali-phone"},
		{"file=darban-k7m2qx\n", "darban-k7m2qx"},
		{"file=../../etc/passwd\n", "k7m2qx9tpr4vw8nz"},
		{"", "k7m2qx9tpr4vw8nz"},
	} {
		token := strings.Repeat("c", 63) + string(rune('a'+i))
		key := tokenHash(token)
		os.WriteFile(filepath.Join(dir, key+".meta"), []byte(fmt.Sprintf("name=k7m2qx9tpr4vw8nz\nexpires=%d\ncreated=1\ndownloads=0\n%s", expires, c.file)), 0o600)
		os.WriteFile(filepath.Join(dir, key+".ovpn"), []byte("profile\n"), 0o600)
		if name, _, ok := store.Take(token); !ok || name != c.want {
			t.Errorf("%q: %q %v", c.file, name, ok)
		}
		if r := store.Find(token); r == nil || r.offered() != c.want {
			t.Errorf("%q: the page names another", c.file)
		}
	}
}
