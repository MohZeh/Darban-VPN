package certcheck

import (
	"bytes"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"io/fs"

	"github.com/MohZeh/Darban-VPN/v2/internal/cafile"
	"github.com/MohZeh/Darban-VPN/v2/internal/records"
)

// The file crl-verify names may hold several CRLs, as the file ca of server.conf may hold several CAs: OpenVPN reads
// them all, in any order. One of them is the CRL of this tool's CA; the others are the server's own, and stay.

// blocks are the CRLs of a PEM file, in its order, each as DER, whether it parses or not. A file without one is a notCRL.
func blocks(path string) ([][]byte, error) {
	rest, err := readFile(path, maxCRL, nil)
	if err != nil {
		return nil, err
	}
	var ders [][]byte
	for {
		var block *pem.Block
		block, rest = pem.Decode(rest)
		if block == nil {
			break
		}
		if block.Type == "X509 CRL" {
			ders = append(ders, block.Bytes)
		}
	}
	if len(ders) == 0 {
		return nil, notCRL(path + ": it holds no CRL")
	}
	return ders, nil
}

// CRLOf is the CRL that a CA of the file ca signed, wherever it is in the PEM file path, as DER. When none of them did,
// or no CA can be read, it is the first one, and what is wrong with it is the caller's to find.
func CRLOf(path, ca string) ([]byte, error) {
	ders, err := blocks(path)
	if err != nil {
		return nil, err
	}
	if len(ders) > 1 {
		return signedOf(ders, ca), nil
	}
	return ders[0], nil
}

// signedOf is the first of the CRLs that a CA of the file ca signed, and the first of all when there is none.
func signedOf(ders [][]byte, ca string) []byte {
	cas, err := cafile.Read(ca)
	if err != nil {
		return ders[0]
	}
	for _, der := range ders {
		if list, err := parseCRL(der); err == nil && list.signedByAny(cas) {
			return der
		}
	}
	return ders[0]
}

// belongsTo is whether the CRL is of one of the CAs own: it signed it, or it is the issuer the CRL names and no CA of
// cas signed it. The second is a CRL whose signature is broken, or cannot be verified here.
func (l *crlData) belongsTo(own, cas []*x509.Certificate) bool {
	if l.signedByAny(own) {
		return true
	}
	if l.signedByAny(cas) {
		return false
	}
	for _, ca := range own {
		if bytes.Equal(l.file.TBS.Issuer.FullBytes, ca.RawSubject) {
			return true
		}
	}
	return false
}

// OtherCRLs are the CRLs of the file path that do not belong to this tool's CA, as PEM: what stays in the file when this
// tool puts a new CRL of its own in it. server is the CA file of server.conf. When it holds this tool's CA alone,
// OpenVPN has no use for another CRL and there is none; when it cannot be read, nobody can say so, and each one stays. A
// block that does not parse is nobody's CRL. A file that is missing or is no CRL has none, so it never blocks a repair.
func OtherCRLs(path, ca, server string) ([]byte, error) {
	own, err := cafile.Read(ca)
	if err != nil {
		return nil, err
	}
	ders, err := blocks(path)
	var not notCRL
	if errors.As(err, &not) || errors.Is(err, fs.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	cas, err := cafile.Read(server)
	if err == nil && len(others(cas, own)) == 0 {
		return nil, nil
	}
	var kept []byte
	for _, der := range ders {
		if list, err := parseCRL(der); err == nil && !list.belongsTo(own, cas) {
			kept = append(kept, pem.EncodeToMemory(&pem.Block{Type: "X509 CRL", Bytes: der})...)
		}
	}
	return kept, nil
}

// others are the CAs of cas that own does not hold.
func others(cas, own []*x509.Certificate) []*x509.Certificate {
	var rest []*x509.Certificate
	for _, ca := range cas {
		if !cafile.Holds(own, ca) {
			rest = append(rest, ca)
		}
	}
	return rest
}

// otherCAs writes "ca ID yes|no NAME" for each CA of the file server that is not this tool's: whether the CRL file has
// a CRL of it.
func otherCAs(w *records.Writer, path, ca, server string) error {
	own, err := cafile.Read(ca)
	if err != nil {
		return err
	}
	cas, err := cafile.Read(server)
	if err != nil {
		return err
	}
	ders, err := blocks(path)
	if err != nil {
		return err
	}
	var lists []*crlData
	for _, der := range ders {
		if list, err := parseCRL(der); err == nil {
			lists = append(lists, list)
		}
	}
	for _, other := range others(cas, own) {
		has := "no"
		for _, list := range lists {
			if list.belongsTo([]*x509.Certificate{other}, cas) {
				has = "yes"
			}
		}
		w.Write("ca", cafile.ID(other), has, cafile.Name(other))
	}
	return nil
}
