package certcheck

import (
	"bytes"
	"encoding/pem"
	"fmt"
	"time"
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

// CRLEnd is when the next update of the CRL in path is due: the zero time when it names none.
func CRLEnd(path string) (time.Time, error) {
	list, err := readCRL(path)
	if err != nil {
		return time.Time{}, err
	}
	return list.next, nil
}

// readCRL reads the first CRL of a PEM file.
func readCRL(path string) (*crlData, error) {
	data, err := readFile(path, maxCRL, nil)
	if err != nil {
		return nil, err
	}
	var der []byte
	rest := data
	for der == nil {
		var block *pem.Block
		block, rest = pem.Decode(rest)
		if block == nil {
			return nil, fmt.Errorf("%s: it holds no CRL", path)
		}
		if block.Type == "X509 CRL" {
			der = block.Bytes
		}
	}
	list, err := parseCRL(der)
	if err != nil {
		return nil, fmt.Errorf("%s: the CRL does not parse: %v", path, err)
	}
	return list, nil
}
