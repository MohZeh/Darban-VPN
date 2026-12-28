// Package certcheck is darban-core cert: what the manager asks of a certificate, a key or a CRL, answered with
// crypto/x509 where it asked the text of "openssl x509", "openssl pkey", "openssl verify" and "openssl crl" before.
// It only reads. It never changes the PKI and never runs easyrsa; openssl stays for what writes.
//
// An answer is a record, a line of fields separated by a tab (internal/records). A file that cannot be read, that holds
// no certificate, or whose PEM is broken is an error ("ERROR: ..." and exit status 1), never an answer that looks
// valid.
package certcheck

import (
	"bytes"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/MohZeh/Darban-VPN/v2/internal/cafile"
	"github.com/MohZeh/Darban-VPN/v2/internal/records"
)

// MaxFile is the largest file this reads, but for the file of trusted roots.
const MaxFile = 1 << 20

// maxRoots is the largest file of trusted roots: the system's has about 200 certificates, 200 KB.
const maxRoots = 16 << 20

// maxCRL is the largest CRL file this reads.
const maxCRL = 64 << 20

// Usage is the part of darban-core's usage about certificates.
const Usage = `
darban-core cert COMMAND [options]: certificates, keys and CRLs, read with crypto/x509. Read only.
  info --file FILE [options]
           the first certificate of FILE (- is standard input), and what was asked of it. Records:
             cert NOT_BEFORE NOT_AFTER START_DATE END_DATE SERIAL SHA256 SERVERAUTH TLSSERVER CNS CN
                  epochs; dates as YYYY-MM-DD, UTC; SERIAL in upper-case hex without leading zeros; SHA256 as
                  openssl prints it (AB:CD:...); SERVERAUTH yes when its extended key usage names TLS server
                  authentication; TLSSERVER yes when it may be used as a TLS server at all (openssl -purpose);
                  CNS the number of common names in its subject, CN the first one, or -
             issuer TEXT
             checkend ok|ends       --end-within SECONDS: whether it is valid that much longer
             host yes|no            --host NAME, or --ip ADDRESS: whether it names this name or address
             key STATE              --key FILE: match, mismatch, encrypted, or unreadable (not read here)
             trust yes|no           --roots FILE: the file's other certificates as its chain, to a root of FILE, for
                                    a TLS server, now
             chain yes|no           --ca FILE: issued by a CA certificate of FILE, now (--no-check-time: whatever
                                    the dates)
             san dns|ip VALUE       --names: each name it holds
           --now EPOCH judges the dates by that time. A broken file is an error.
  served --addr HOST:PORT --server-name NAME
           served FINGERPRINT: the SHA-256 of the certificate that the TLS server at ADDR answers with for NAME, asked
           the way a browser asks (the answer is not judged: this only says which certificate is served now); an
           error when nothing answers within 5 seconds
  crl --file FILE [--ca FILE] [--serials] [--now EPOCH]
           crl LASTUPDATE NEXTUPDATE SIGNATURE: epochs (NEXTUPDATE - when it has none), and SIGNATURE ok or bad
           against a CA certificate of --ca, none without it; with --serials, serial SERIAL for each revoked one.
           Of a file with several CRLs, the one a CA of --ca signed; without one, the first
  crl-others --file FILE --ca FILE [--server FILE]
           prints, as PEM, the CRLs of --file that are not of this tool's CA (--ca). None when --server, the CA file
           of server.conf, holds no other CA, or when --file is missing or is no CRL
  crl-cas --file FILE --ca FILE --server FILE
           ca ID yes|no NAME for each CA of --server that is not this tool's (--ca): whether --file has its CRL
`

var errUsage = errors.New("usage")

// Run is darban-core cert. in is where a file named - is read.
func Run(args []string, in io.Reader, stdout, stderr io.Writer) int {
	err := run(args, in, stdout)
	if errors.Is(err, errUsage) {
		fmt.Fprint(stderr, Usage)
		return 2
	}
	if err != nil {
		fmt.Fprintf(stderr, "ERROR: %s\n", err)
		return 1
	}
	return 0
}

type options struct {
	file, key, roots, ca, host, ip string
	server                         string
	addr, serverName               string
	now                            int64
	endWithin                      int64
	haveEnd, noCheckTime, names    bool
	serials                        bool
}

func run(args []string, in io.Reader, stdout io.Writer) error {
	if len(args) == 0 {
		return errUsage
	}
	flags := flag.NewFlagSet("cert", flag.ContinueOnError)
	flags.SetOutput(io.Discard)
	var o options
	var now, within string
	flags.StringVar(&o.file, "file", "", "")
	flags.StringVar(&o.addr, "addr", "", "")
	flags.StringVar(&o.serverName, "server-name", "", "")
	flags.StringVar(&o.key, "key", "", "")
	flags.StringVar(&o.roots, "roots", "", "")
	flags.StringVar(&o.ca, "ca", "", "")
	flags.StringVar(&o.server, "server", "", "")
	flags.StringVar(&o.host, "host", "", "")
	flags.StringVar(&o.ip, "ip", "", "")
	flags.StringVar(&now, "now", "", "")
	flags.StringVar(&within, "end-within", "", "")
	flags.BoolVar(&o.noCheckTime, "no-check-time", false, "")
	flags.BoolVar(&o.names, "names", false, "")
	flags.BoolVar(&o.serials, "serials", false, "")
	if err := flags.Parse(args[1:]); err != nil || flags.NArg() != 0 || (args[0] != "served") == (o.file == "") {
		return errUsage
	}
	o.now = time.Now().Unix()
	if now != "" {
		value, err := strconv.ParseInt(now, 10, 64)
		if err != nil {
			return errUsage
		}
		o.now = value
	}
	if within != "" {
		value, err := strconv.ParseInt(within, 10, 64)
		if err != nil || value < 0 {
			return errUsage
		}
		o.endWithin, o.haveEnd = value, true
	}
	if (o.host != "" && o.ip != "") || o.key == "-" || o.roots == "-" || o.ca == "-" {
		return errUsage
	}
	if o.server != "" && args[0] != "crl-others" && args[0] != "crl-cas" {
		return errUsage
	}
	w := records.NewWriter(stdout)
	switch args[0] {
	case "crl-others", "crl-cas":
		if o.ca == "" || o.key != "" || o.roots != "" || o.host != "" || o.ip != "" || o.haveEnd || o.names || o.noCheckTime ||
			o.serials || o.file == "-" {
			return errUsage
		}
		if args[0] == "crl-others" {
			kept, err := OtherCRLs(o.file, o.ca, o.server)
			if err != nil {
				return err
			}
			_, err = stdout.Write(kept)
			return err
		}
		if o.server == "" {
			return errUsage
		}
		if err := otherCAs(w, o.file, o.ca, o.server); err != nil {
			return err
		}
	case "info":
		if o.serials {
			return errUsage
		}
		if err := info(w, o, in); err != nil {
			return err
		}
	case "served":
		if o.addr == "" || o.serverName == "" || o.key != "" || o.roots != "" || o.ca != "" || o.host != "" || o.ip != "" || o.haveEnd ||
			o.names || o.noCheckTime || o.serials {
			return errUsage
		}
		if err := served(w, o); err != nil {
			return err
		}
	case "crl":
		if o.key != "" || o.roots != "" || o.host != "" || o.ip != "" || o.haveEnd || o.names || o.noCheckTime || o.file == "-" {
			return errUsage
		}
		if err := crl(w, o); err != nil {
			return err
		}
	default:
		return errUsage
	}
	return w.Flush()
}

// readFile reads the file a command is asked about, or standard input for -.
func readFile(path string, limit int64, in io.Reader) ([]byte, error) {
	if path == "-" {
		data, err := io.ReadAll(io.LimitReader(in, limit+1))
		if err != nil {
			return nil, err
		}
		if int64(len(data)) > limit {
			return nil, fmt.Errorf("standard input is larger than %d bytes", limit)
		}
		return data, nil
	}
	info, err := os.Stat(path)
	if err != nil {
		return nil, err
	}
	if !info.Mode().IsRegular() || info.Size() > limit {
		return nil, fmt.Errorf("%s is not a regular file of at most %d bytes", path, limit)
	}
	return os.ReadFile(path)
}

// parse reads the certificates of a PEM file, in its order. Text around the blocks is passed over, as openssl does,
// and so is a block of another kind, a key for one. A certificate that does not parse is an error, and so is a file
// without one, or with a PEM block that is broken.
func parse(data []byte) ([]*x509.Certificate, error) {
	var certs []*x509.Certificate
	rest := data
	for {
		var block *pem.Block
		block, rest = pem.Decode(rest)
		if block == nil {
			break
		}
		if block.Type != "CERTIFICATE" && block.Type != "X509 CERTIFICATE" {
			continue
		}
		c, err := x509.ParseCertificate(block.Bytes)
		if err != nil {
			return nil, fmt.Errorf("certificate %d does not parse: %v", len(certs)+1, err)
		}
		certs = append(certs, c)
	}
	if bytes.Contains(rest, []byte("-----BEGIN")) {
		return nil, errors.New("a PEM block in it is broken")
	}
	if len(certs) == 0 {
		return nil, errors.New("it holds no certificate")
	}
	return certs, nil
}

func yesNo(b bool) string {
	if b {
		return "yes"
	}
	return "no"
}

// text makes a string fit in a field: a tab or a line break, which a record cannot hold, becomes a space, and a field
// is never empty.
func text(s string) string {
	s = strings.TrimSpace(strings.Map(func(r rune) rune {
		if r == '\t' || r == '\n' || r == '\r' || r == 0 {
			return ' '
		}
		return r
	}, s))
	if s == "" {
		return "-"
	}
	return s
}

func epoch(t time.Time) string { return strconv.FormatInt(t.Unix(), 10) }

// day is a date as the manager writes one, YYYY-MM-DD in UTC.
func day(t time.Time) string { return t.UTC().Format("2006-01-02") }

// fingerprint is the SHA-256 of a certificate as openssl prints it: pairs of upper-case hex digits and colons.
func fingerprint(c *x509.Certificate) string {
	sum := sha256.Sum256(c.Raw)
	const digits = "0123456789ABCDEF"
	out := make([]byte, 0, len(sum)*3)
	for i, b := range sum {
		if i > 0 {
			out = append(out, ':')
		}
		out = append(out, digits[b>>4], digits[b&15])
	}
	return string(out)
}

// commonNames are the common names of the subject, in order.
func commonNames(c *x509.Certificate) []string {
	var names []string
	for _, n := range c.Subject.Names {
		if n.Type.Equal([]int{2, 5, 4, 3}) {
			if s, ok := n.Value.(string); ok {
				names = append(names, s)
			}
		}
	}
	return names
}

func info(w *records.Writer, o options, in io.Reader) error {
	data, err := readFile(o.file, MaxFile, in)
	if err != nil {
		return err
	}
	certs, err := parse(data)
	if err != nil {
		return fmt.Errorf("%s: %w", o.file, err)
	}
	c := certs[0]
	cns := commonNames(c)
	cn := "-"
	if len(cns) > 0 {
		cn = text(cns[0])
	}
	w.Write("cert", epoch(c.NotBefore), epoch(c.NotAfter), day(c.NotBefore), day(c.NotAfter), strings.ToUpper(c.SerialNumber.Text(16)),
		fingerprint(c), yesNo(hasServerAuth(c)), yesNo(tlsServer(c)), strconv.Itoa(len(cns)), cn)
	w.Write("issuer", text(issuerText(c)))
	if o.haveEnd {
		state := "ok"
		if c.NotAfter.Unix() < o.now+o.endWithin {
			state = "ends"
		}
		w.Write("checkend", state)
	}
	if o.host != "" {
		w.Write("host", yesNo(coversName(c, o.host)))
	}
	if o.ip != "" {
		w.Write("host", yesNo(coversIP(c, o.ip)))
	}
	if o.key != "" {
		w.Write("key", keyState(c, o.key))
	}
	if o.roots != "" {
		w.Write("trust", yesNo(trusted(certs, o.roots, o.now)))
	}
	if o.ca != "" {
		w.Write("chain", yesNo(issuedBy(c, o.ca, o.now, o.noCheckTime)))
	}
	if o.names {
		for _, name := range c.DNSNames {
			w.Write("san", "dns", text(name))
		}
		for _, ip := range c.IPAddresses {
			w.Write("san", "ip", ip.String())
		}
	}
	return nil
}

func hasServerAuth(c *x509.Certificate) bool {
	for _, usage := range c.ExtKeyUsage {
		if usage == x509.ExtKeyUsageServerAuth {
			return true
		}
	}
	return false
}

// tlsServer is "SSL server : Yes" of openssl x509 -purpose: the extended key usage, when there is one, allows a TLS
// server (or anything), and the key usage, when there is one, allows signing or key exchange.
func tlsServer(c *x509.Certificate) bool {
	if len(c.ExtKeyUsage) > 0 || len(c.UnknownExtKeyUsage) > 0 {
		allowed := false
		for _, usage := range c.ExtKeyUsage {
			if usage == x509.ExtKeyUsageServerAuth || usage == x509.ExtKeyUsageAny || usage == x509.ExtKeyUsageNetscapeServerGatedCrypto ||
				usage == x509.ExtKeyUsageMicrosoftServerGatedCrypto {
				allowed = true
			}
		}
		if !allowed {
			return false
		}
	}
	if c.KeyUsage != 0 && c.KeyUsage&(x509.KeyUsageDigitalSignature|x509.KeyUsageKeyEncipherment|x509.KeyUsageKeyAgreement) == 0 {
		return false
	}
	return true
}

// trusted is whether the first certificate would be accepted from this file by a browser: the others of the file
// are its chain, the roots are those of rootsFile, the use is a TLS server, the time is now.
func trusted(certs []*x509.Certificate, rootsFile string, now int64) bool {
	data, err := readFile(rootsFile, maxRoots, nil)
	if err != nil {
		return false
	}
	roots := x509.NewCertPool()
	if !roots.AppendCertsFromPEM(data) {
		return false
	}
	chain := x509.NewCertPool()
	for _, c := range certs[1:] {
		chain.AddCert(c)
	}
	_, err = certs[0].Verify(x509.VerifyOptions{
		Roots: roots, Intermediates: chain, CurrentTime: time.Unix(now, 0), KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	})
	return err == nil
}

// issuedBy is whether one of the CA certificates of caFile issued c, as "openssl verify -CAfile" says, with the dates
// judged by now. Without the dates, it is whether the issuer's name is the subject of a CA certificate that signed it.
func issuedBy(c *x509.Certificate, caFile string, now int64, noCheckTime bool) bool {
	cas, err := cafile.Read(caFile)
	if err != nil {
		return false
	}
	if noCheckTime {
		for _, ca := range cas {
			if bytes.Equal(c.RawIssuer, ca.RawSubject) && c.CheckSignatureFrom(ca) == nil {
				return true
			}
		}
		return false
	}
	roots := x509.NewCertPool()
	for _, ca := range cas {
		roots.AddCert(ca)
	}
	_, err = c.Verify(x509.VerifyOptions{Roots: roots, CurrentTime: time.Unix(now, 0), KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageAny}})
	return err == nil
}

func crl(w *records.Writer, o options) error {
	list, err := readCRL(o.file, o.ca)
	if err != nil {
		return err
	}
	next := "-"
	if !list.next.IsZero() {
		next = epoch(list.next)
	}
	signature := "none"
	if o.ca != "" {
		signature = "bad"
		if cas, err := cafile.Read(o.ca); err == nil {
			if list.signedByAny(cas) {
				signature = "ok"
			}
		}
	}
	w.Write("crl", epoch(list.this), next, signature)
	if o.serials {
		for _, serial := range list.serials {
			w.Write("serial", strings.ToUpper(serial.Text(16)))
		}
	}
	return nil
}

// shortNames are the names openssl gives the usual parts of a distinguished name.
var shortNames = map[string]string{
	"2.5.4.3": "CN", "2.5.4.5": "serialNumber", "2.5.4.6": "C", "2.5.4.7": "L", "2.5.4.8": "ST", "2.5.4.9": "street",
	"2.5.4.10": "O", "2.5.4.11": "OU", "1.2.840.113549.1.9.1": "emailAddress", "0.9.2342.19200300.100.1.25": "DC",
}

// issuerText is the issuer in the form of "openssl x509 -issuer": its parts in the order of the certificate, as
// "C = US, O = Example, CN = Example CA".
func issuerText(c *x509.Certificate) string {
	var parts []string
	for _, n := range c.Issuer.Names {
		name := n.Type.String()
		if short, known := shortNames[name]; known {
			name = short
		}
		parts = append(parts, fmt.Sprintf("%s = %v", name, n.Value))
	}
	return strings.Join(parts, ", ")
}

// served connects to a TLS server the way a browser does, for the name it is asked for, and says which certificate
// it presents. It does not judge it: whether it is trusted is not the question.
func served(w *records.Writer, o options) error {
	dialer := &net.Dialer{Timeout: 5 * time.Second}
	conn, err := dialer.Dial("tcp", o.addr)
	if err != nil {
		return err
	}
	defer conn.Close()
	if err := conn.SetDeadline(time.Now().Add(5 * time.Second)); err != nil {
		return err
	}
	// The certificate is only read, never trusted: InsecureSkipVerify is the point of this call.
	client := tls.Client(conn, &tls.Config{ServerName: o.serverName, InsecureSkipVerify: true}) //nolint:gosec
	if err := client.Handshake(); err != nil {
		return err
	}
	certs := client.ConnectionState().PeerCertificates
	if len(certs) == 0 {
		return errors.New("the server presented no certificate")
	}
	w.Write("served", fingerprint(certs[0]))
	return nil
}
