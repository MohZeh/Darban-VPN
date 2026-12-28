package certcheck

import (
	"bytes"
	"errors"
	"fmt"
	"io/fs"
	"strings"
	"time"

	"github.com/MohZeh/Darban-VPN/v2/internal/cafile"
)

// Life is how long a certificate is valid.
type Life struct {
	From, Until time.Time
	// SelfIssued is one whose issuer is itself, as the certificate this tool makes for the links.
	SelfIssued bool
}

// LifeOf is the life of the first certificate of a PEM text, the one a server answers with.
func LifeOf(data []byte) (Life, error) {
	certs, err := parse(data)
	if err != nil {
		return Life{}, err
	}
	c := certs[0]
	return Life{From: c.NotBefore, Until: c.NotAfter, SelfIssued: bytes.Equal(c.RawIssuer, c.RawSubject)}, nil
}

// LifeOfFile is LifeOf of a file.
func LifeOfFile(path string) (Life, error) {
	data, err := readFile(path, MaxFile, nil)
	if err != nil {
		return Life{}, err
	}
	return LifeOf(data)
}

// CRLEnd is when the next update of the CRL in path is due, the one of the CA in the file ca as readCRL finds it: the
// zero time when it names none.
func CRLEnd(path, ca string) (time.Time, error) {
	list, err := readCRL(path, ca)
	if err != nil {
		return time.Time{}, err
	}
	return list.next, nil
}

// ErrNotSigned is a file that is no evidence of what a CA revoked: missing, not a CRL, or not signed by that CA.
var ErrNotSigned = errors.New("not a CRL signed by this CA")

// SignedSerials are the serials a CRL file revokes, as Serials gives them, when a CA of the file ca signed it, and
// ErrNotSigned when none did. A CRL or a CA file that is there and cannot be read is another error.
func SignedSerials(path, ca string) ([]string, error) {
	list, err := readCRL(path, ca)
	var not notCRL
	if errors.As(err, &not) || errors.Is(err, fs.ErrNotExist) {
		return nil, ErrNotSigned
	}
	if err != nil {
		return nil, err
	}
	cas, err := cafile.Read(ca)
	if err != nil {
		return nil, err
	}
	if !list.signedByAny(cas) {
		return nil, ErrNotSigned
	}
	return list.texts(), nil
}

// Serials are the serials a CRL file revokes, in its order, as darban_norm_serial of lib/common.sh gives them: those of
// the CRL of the CA in the file ca, as readCRL finds it. Whether the CA signed it is the caller's to know.
func Serials(path, ca string) ([]string, error) {
	list, err := readCRL(path, ca)
	if err != nil {
		return nil, err
	}
	return list.texts(), nil
}

func (l *crlData) texts() []string {
	texts := make([]string, len(l.serials))
	for i, serial := range l.serials {
		texts[i] = strings.ToUpper(serial.Text(16))
	}
	return texts
}

// notCRL is why a file that was read is no CRL.
type notCRL string

func (e notCRL) Error() string { return string(e) }

// readCRL reads the CRL of the CA in the file ca from a PEM file, as CRLOf finds it.
func readCRL(path, ca string) (*crlData, error) {
	der, err := CRLOf(path, ca)
	if err != nil {
		return nil, err
	}
	list, err := parseCRL(der)
	if err != nil {
		return nil, notCRL(fmt.Sprintf("%s: the CRL does not parse: %v", path, err))
	}
	return list, nil
}
