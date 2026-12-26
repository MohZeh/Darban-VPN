package certcheck

import (
	"bytes"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"errors"
	"math/big"
	"time"
)

// Go reads only a CRL of version 2 (x509.ParseRevocationList). One that openssl "ca -gencrl" makes from a
// configuration without crl_extensions is of version 1, and openssl reads both, so this reads the structure of RFC 5280
// itself, as encoding/asn1 does, and checks the signature with the CA certificate's own method.

type revokedEntry struct {
	Serial     *big.Int
	Time       time.Time
	Extensions []pkix.Extension `asn1:"optional"`
}

type tbsList struct {
	Raw        asn1.RawContent
	Version    int `asn1:"optional,default:0"`
	Algorithm  pkix.AlgorithmIdentifier
	Issuer     asn1.RawValue
	ThisUpdate time.Time
	NextUpdate time.Time        `asn1:"optional"`
	Revoked    []revokedEntry   `asn1:"optional"`
	Extensions []pkix.Extension `asn1:"tag:0,optional,explicit"`
}

type listFile struct {
	TBS       tbsList
	Algorithm pkix.AlgorithmIdentifier
	Signature asn1.BitString
}

// crlData is a CRL read.
type crlData struct {
	this, next time.Time // next is zero when the CRL names none
	serials    []*big.Int
	file       listFile
}

func parseCRL(der []byte) (*crlData, error) {
	var file listFile
	rest, err := asn1.Unmarshal(der, &file)
	if err != nil {
		return nil, err
	}
	if len(rest) != 0 {
		return nil, errors.New("trailing data after the CRL")
	}
	if file.TBS.Version != 0 && file.TBS.Version != 1 {
		return nil, errors.New("unsupported CRL version")
	}
	list := &crlData{this: file.TBS.ThisUpdate, next: file.TBS.NextUpdate, file: file}
	for _, entry := range file.TBS.Revoked {
		if entry.Serial == nil || entry.Serial.Sign() < 0 {
			return nil, errors.New("a serial in the CRL is malformed")
		}
		list.serials = append(list.serials, entry.Serial)
	}
	return list, nil
}

var signatureAlgorithms = map[string]x509.SignatureAlgorithm{
	"1.2.840.10045.4.3.2":   x509.ECDSAWithSHA256,
	"1.2.840.10045.4.3.3":   x509.ECDSAWithSHA384,
	"1.2.840.10045.4.3.4":   x509.ECDSAWithSHA512,
	"1.2.840.113549.1.1.11": x509.SHA256WithRSA,
	"1.2.840.113549.1.1.12": x509.SHA384WithRSA,
	"1.2.840.113549.1.1.13": x509.SHA512WithRSA,
	"1.3.101.112":           x509.PureEd25519,
}

// signedByAny is whether one of the CA certificates signed the CRL.
func (l *crlData) signedByAny(cas []*x509.Certificate) bool {
	for _, ca := range cas {
		if l.signedBy(ca) {
			return true
		}
	}
	return false
}

// signedBy is whether the CA certificate signed the CRL: the CRL names it as its issuer, it may sign CRLs, and its key
// verifies the signature. A CA made again with the same key and another name is another issuer, to OpenVPN too. A
// signature algorithm this does not know is not verified.
func (l *crlData) signedBy(ca *x509.Certificate) bool {
	algorithm, known := signatureAlgorithms[l.file.Algorithm.Algorithm.String()]
	if !known || l.file.Algorithm.Algorithm.String() != l.file.TBS.Algorithm.Algorithm.String() {
		return false
	}
	if !bytes.Equal(l.file.TBS.Issuer.FullBytes, ca.RawSubject) {
		return false
	}
	if ca.Version == 3 && !ca.BasicConstraintsValid || ca.BasicConstraintsValid && !ca.IsCA {
		return false
	}
	if ca.KeyUsage != 0 && ca.KeyUsage&x509.KeyUsageCRLSign == 0 {
		return false
	}
	return ca.CheckSignature(algorithm, l.file.TBS.Raw, l.file.Signature.RightAlign()) == nil
}
