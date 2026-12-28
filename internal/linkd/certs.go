//go:build linux

package linkd

import (
	"bytes"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"os"
	"path/filepath"
	"sync"
	"sync/atomic"
)

// pairPaths gives the certificate and key of one pair. darban keeps each pair in a folder of its own and points the
// names through a link it changes in one rename, so the folder is found once and both files are read from it: a
// change between the two reads cannot give the certificate of one pair with the key of another. Other files are
// read as they are named.
func pairPaths(cert, key string) (string, string) {
	real, err := filepath.EvalSymlinks(cert)
	if err != nil {
		return cert, key
	}
	folder := filepath.Dir(real)
	if filepath.Base(real) == "fullchain.pem" {
		if info, err := os.Stat(filepath.Join(folder, "privkey.pem")); err == nil && info.Mode().IsRegular() {
			return real, filepath.Join(folder, "privkey.pem")
		}
	}
	return cert, key
}

// readPair reads the files of one pair, and the sum of what they hold.
func readPair(cert, key string) (certPEM, keyPEM []byte, sum [32]byte, err error) {
	cert, key = pairPaths(cert, key)
	if certPEM, err = os.ReadFile(cert); err != nil {
		return
	}
	if keyPEM, err = os.ReadFile(key); err != nil {
		return
	}
	h := sha256.New()
	h.Write(certPEM)
	h.Write([]byte{0})
	h.Write(keyPEM)
	copy(sum[:], h.Sum(nil))
	return
}

// loadPair is the pair as TLS serves it. A certificate and a key that do not match are refused.
func loadPair(cert, key string) (*tls.Certificate, [32]byte, error) {
	certPEM, keyPEM, sum, err := readPair(cert, key)
	if err != nil {
		return nil, sum, err
	}
	pair, err := tls.X509KeyPair(certPEM, keyPEM)
	if err != nil {
		return nil, sum, err
	}
	return &pair, sum, nil
}

// certSource is the certificate of the moment. Each new connection takes it in its handshake, so a reload reaches
// the next connection, and one in progress finishes on the certificate it began with.
type certSource struct {
	cert, key string
	current   atomic.Pointer[tls.Certificate]
	mu        sync.Mutex
	loaded    [32]byte // what the files held when the current pair was read
	refused   [32]byte // what they held the last time a pair was refused, so it is said once
}

func newCertSource(cert, key string) (*certSource, error) {
	c := &certSource{cert: cert, key: key}
	pair, sum, err := loadPair(cert, key)
	if err != nil {
		return nil, err
	}
	c.current.Store(pair)
	c.loaded = sum
	return c, nil
}

func (c *certSource) get(*tls.ClientHelloInfo) (*tls.Certificate, error) {
	return c.current.Load(), nil
}

// trustedFor tells whether an app on another device would accept the certificate in use now for host: not self-signed,
// and valid at this moment for that host, up to a root in roots. nil stands for the roots of this system.
func (c *certSource) trustedFor(host string, roots *x509.CertPool) bool {
	pair := c.current.Load()
	chain := make([]*x509.Certificate, 0, len(pair.Certificate))
	for _, der := range pair.Certificate {
		cert, err := x509.ParseCertificate(der)
		if err != nil {
			return false
		}
		chain = append(chain, cert)
	}
	if len(chain) == 0 || bytes.Equal(chain[0].RawIssuer, chain[0].RawSubject) {
		return false
	}
	between := x509.NewCertPool()
	for _, cert := range chain[1:] {
		between.AddCert(cert)
	}
	_, err := chain[0].Verify(x509.VerifyOptions{DNSName: host, Intermediates: between, Roots: roots})
	return err == nil
}

// reload reads the pair again, as SIGHUP asks; one that does not load leaves the one before.
func (c *certSource) reload() error {
	c.mu.Lock()
	defer c.mu.Unlock()
	pair, sum, err := loadPair(c.cert, c.key)
	if err != nil {
		return err
	}
	c.current.Store(pair)
	c.loaded = sum
	return nil
}

// check reloads the pair when its files changed since it was read: another tool may renew them, and only darban
// sends SIGHUP. changed is false when they did not change, or hold the pair refused last time.
func (c *certSource) check() (changed bool, err error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	_, _, sum, err := readPair(c.cert, c.key)
	if err != nil {
		// Half renewed, or for a moment gone: the next check sees it whole.
		return false, nil
	}
	if sum == c.loaded || sum == c.refused {
		return false, nil
	}
	pair, sum, err := loadPair(c.cert, c.key)
	if err != nil {
		c.refused = sum
		return false, err
	}
	c.current.Store(pair)
	c.loaded = sum
	return true, nil
}
