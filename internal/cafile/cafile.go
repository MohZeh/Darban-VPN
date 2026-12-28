// Package cafile is darban-core ca: the CA certificates of this tool and of OpenVPN, read with crypto/x509.
//
// A CA is known by its ID, ca_id: the SHA-256 of its certificate, in lower-case hex. Every certificate record of a
// client carries the ID of the CA that issued it (internal/ledger), so the CRL and revocation can be kept apart by
// CA. There is one CA today. The file "ca" of server.conf names may hold several CA certificates, as OpenVPN allows;
// what matters (MZX-R-11) is that this tool's CA is one of them, or the clients it makes cannot connect.
package cafile

import (
	"bytes"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"strconv"
	"strings"

	"github.com/MohZeh/Darban-VPN/v2/internal/records"
)

// MaxFile is the largest CA file this reads.
const MaxFile = 1 << 20

// Usage is the part of darban-core's usage about the CAs.
const Usage = `
darban-core ca COMMAND [options]: the CA certificates, read with crypto/x509. A CA's ID (ca_id) is the SHA-256 of its
certificate in lower-case hex.
  id --file FILE
           prints the ID of the one CA certificate FILE holds (this tool's CA)
  list --file FILE
           prints "ca ID NOT_AFTER NAME" for each CA certificate FILE holds, in its order
  check --server FILE --tool FILE
           MZX-R-11: the CA file of server.conf holds this tool's CA. Prints "ca ID NOT_AFTER NAME tool|other" for
           each CA it holds; exits 1 with the reason when this tool's CA is not one of them
A file that holds no certificate, a PEM block that is not a certificate, or a certificate that is not a CA, is an
error ("ERROR: ..." and exit status 1).
`

var errUsage = errors.New("usage")

// ID is the ca_id of a certificate.
func ID(c *x509.Certificate) string {
	sum := sha256.Sum256(c.Raw)
	return hex.EncodeToString(sum[:])
}

// Parse reads every certificate of a CA file, in its order. Text around the PEM blocks, as "openssl x509 -text"
// leaves, is allowed, as OpenVPN allows it; any other PEM block, a certificate that does not parse, or one that is
// not a CA, is an error. So is a file without a certificate.
func Parse(data []byte) ([]*x509.Certificate, error) {
	var certs []*x509.Certificate
	rest := data
	for {
		var block *pem.Block
		block, rest = pem.Decode(rest)
		if block == nil {
			break
		}
		if block.Type != "CERTIFICATE" {
			return nil, fmt.Errorf("it holds a %s, which is not a certificate", block.Type)
		}
		c, err := x509.ParseCertificate(block.Bytes)
		if err != nil {
			return nil, fmt.Errorf("certificate %d does not parse: %v", len(certs)+1, err)
		}
		if !c.BasicConstraintsValid || !c.IsCA {
			return nil, fmt.Errorf("certificate %d (%s) is not a CA", len(certs)+1, Name(c))
		}
		certs = append(certs, c)
	}
	if len(certs) == 0 {
		return nil, errors.New("it holds no certificate")
	}
	if bytes.Contains(rest, []byte("-----BEGIN")) {
		return nil, errors.New("a PEM block in it is broken")
	}
	return certs, nil
}

// Read is Parse of a file, which must be a regular file of at most MaxFile bytes.
func Read(path string) ([]*x509.Certificate, error) {
	info, err := os.Stat(path)
	if err != nil {
		return nil, err
	}
	if !info.Mode().IsRegular() || info.Size() > MaxFile {
		return nil, fmt.Errorf("%s is not a CA file", path)
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	certs, err := Parse(data)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	return certs, nil
}

// One reads a file that must hold exactly one CA: this tool's.
func One(path string) (*x509.Certificate, error) {
	certs, err := Read(path)
	if err != nil {
		return nil, err
	}
	if len(certs) != 1 {
		return nil, fmt.Errorf("%s holds %d certificates, not this tool's CA alone", path, len(certs))
	}
	return certs[0], nil
}

// Holds reports whether certs holds c, byte for byte.
func Holds(certs []*x509.Certificate, c *x509.Certificate) bool {
	for _, x := range certs {
		if x.Equal(c) {
			return true
		}
	}
	return false
}

// Name is the common name of a certificate, for a person to read; - when it has none. A tab or a line break, which a
// record cannot hold, becomes a space.
func Name(c *x509.Certificate) string {
	n := strings.Map(func(r rune) rune {
		if r == '\t' || r == '\n' || r == '\r' || r == 0 {
			return ' '
		}
		return r
	}, strings.TrimSpace(c.Subject.CommonName))
	if strings.TrimSpace(n) == "" {
		return "-"
	}
	return n
}

func row(c *x509.Certificate, more ...string) []string {
	return append([]string{"ca", ID(c), strconv.FormatInt(c.NotAfter.Unix(), 10), Name(c)}, more...)
}

// Run is darban-core ca.
func Run(args []string, stdout, stderr io.Writer) int {
	err := run(args, stdout)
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

func run(args []string, stdout io.Writer) error {
	if len(args) == 0 {
		return errUsage
	}
	flags := flag.NewFlagSet("ca", flag.ContinueOnError)
	flags.SetOutput(io.Discard)
	file := flags.String("file", "", "")
	server := flags.String("server", "", "")
	tool := flags.String("tool", "", "")
	if err := flags.Parse(args[1:]); err != nil || flags.NArg() != 0 {
		return errUsage
	}
	w := records.NewWriter(stdout)
	switch args[0] {
	case "id":
		if *file == "" || *server != "" || *tool != "" {
			return errUsage
		}
		c, err := One(*file)
		if err != nil {
			return err
		}
		fmt.Fprintln(stdout, ID(c))
		return nil
	case "list":
		if *file == "" || *server != "" || *tool != "" {
			return errUsage
		}
		certs, err := Read(*file)
		if err != nil {
			return err
		}
		for _, c := range certs {
			w.Write(row(c)...)
		}
	case "check":
		if *file != "" || *server == "" || *tool == "" {
			return errUsage
		}
		mine, err := One(*tool)
		if err != nil {
			return err
		}
		certs, err := Read(*server)
		if err != nil {
			return err
		}
		for _, c := range certs {
			kind := "other"
			if c.Equal(mine) {
				kind = "tool"
			}
			w.Write(row(c, kind)...)
		}
		if !Holds(certs, mine) {
			if err := w.Flush(); err != nil {
				return err
			}
			return fmt.Errorf("%s does not hold this tool's CA %s, so the clients it makes cannot connect", *server, ID(mine))
		}
	default:
		return errUsage
	}
	return w.Flush()
}
