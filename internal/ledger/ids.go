package ledger

import (
	"crypto/rand"
	"errors"
	"fmt"
	"math/big"
	"os"
	"path/filepath"
	"sort"
	"strings"
)

// IDLetters are the characters of a new client's ID: digits and lower-case letters, without those a person reads as
// another (0 and o, 1, l and i). Sixteen of them are about 79 bits.
const IDLetters = "23456789abcdefghjkmnpqrstuvwxyz"

// IDLength is the length of a new client's ID.
const IDLength = 16

// NewID is a random ID for a new client, none of taken.
func NewID(taken func(string) bool) (string, error) {
	limit := big.NewInt(int64(len(IDLetters)))
	for range 100 {
		var b strings.Builder
		for range IDLength {
			n, err := rand.Int(rand.Reader, limit)
			if err != nil {
				return "", err
			}
			b.WriteByte(IDLetters[n.Int64()])
		}
		if id := b.String(); !taken(id) {
			return id, nil
		}
	}
	return "", errors.New("no free ID was found")
}

// Named is a client record that carries a name.
type Named struct{ ID, Name string }

// Names are the clients with a name in their record, by ID. A record that cannot be read has none here; the
// diagnostics name it.
func Names(dir string) []Named {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return nil
	}
	var out []Named
	for _, e := range entries {
		if !ValidID(e.Name()) {
			continue
		}
		if c, _, err := ReadClient(dir, e.Name()); err == nil && c.Name != "" {
			out = append(out, Named{e.Name(), c.Name})
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].ID < out[j].ID })
	return out
}

// SafeName is the form of a client's name a file of it is offered under: Latin letters, digits, - and _, at most 40
// characters. Anything else becomes "-", and a run of them one; "" when nothing is left.
func SafeName(name string) string {
	var b strings.Builder
	dash := false
	for _, r := range name {
		ok := r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || r == '_' || r == '-'
		if !ok || r == '-' {
			if !dash && b.Len() > 0 {
				b.WriteByte('-')
			}
			dash = true
			continue
		}
		b.WriteRune(r)
		dash = false
	}
	safe := strings.Trim(b.String(), "-")
	if len(safe) > 40 {
		safe = strings.TrimRight(safe[:40], "-")
	}
	return safe
}

// Offered is the name, without ".ovpn", a client's profile is offered to its user under (the owner's choice of
// 2026-12-01). A client without a name in its record, as every client before v2.0, keeps its ID, which is its name.
// One with a name gets SafeName of it, unless nothing is left, or another client has that name or ID in any
// letter case: then darban- and the first six characters of its ID.
func Offered(id, name string, others []string) string {
	if name == "" {
		return id
	}
	safe := SafeName(name)
	for _, other := range others {
		if strings.EqualFold(other, safe) {
			safe = ""
		}
	}
	if safe == "" {
		return "darban-" + id[:min(6, len(id))]
	}
	return safe
}

// offeredIn is Offered for a client of dir, with every other client of dir and of the PKI as the others. A client made
// in this version has it in its record, so neither is read.
func offeredIn(dir, pki, id string) (string, error) {
	c, _, err := ReadClient(dir, id)
	if err != nil {
		return "", err
	}
	// Fixed when the client was made; a client made before v2.0 has its ID as its name.
	if c.Offered != "" {
		return c.Offered, nil
	}
	if c.Name == "" || c.Name == id {
		return id, nil
	}
	var others []string
	for _, other := range pkiIDs(pki) {
		if other != id {
			others = append(others, other)
		}
	}
	for _, n := range Names(dir) {
		if n.ID != id {
			others = append(others, n.ID, SafeName(n.Name))
		}
	}
	return Offered(id, c.Name, others), nil
}

// pkiIDs are the common names a PKI knows: those of its database (index.txt), valid, revoked or expired, and those of
// its issued folder. A new ID must be none of them.
func pkiIDs(pki string) []string {
	var ids []string
	if data, err := os.ReadFile(filepath.Join(pki, "index.txt")); err == nil {
		for _, line := range strings.Split(string(data), "\n") {
			if at := strings.LastIndex(line, "/CN="); at >= 0 {
				cn, _, _ := strings.Cut(line[at+len("/CN="):], "/")
				ids = append(ids, cn)
			}
		}
	}
	paths, _ := filepath.Glob(filepath.Join(pki, "issued", "*.crt"))
	for _, p := range paths {
		ids = append(ids, strings.TrimSuffix(filepath.Base(p), ".crt"))
	}
	return ids
}

// ErrInUse is a name a client with a valid certificate has already.
var ErrInUse = errors.New("a client with a valid certificate has this name")

// ErrName is a name no client can have.
var ErrName = errors.New("not a name for a client")

// pkiRow is one certificate of the PKI's database: its common name and state (V, R or E).
type pkiRow struct{ CN, State string }

// pkiRows reads the database of a PKI, index.txt, as far as names go.
func pkiRows(pki string) []pkiRow {
	var rows []pkiRow
	data, err := os.ReadFile(filepath.Join(pki, "index.txt"))
	if err != nil {
		return nil
	}
	for _, line := range strings.Split(string(data), "\n") {
		at := strings.LastIndex(line, "/CN=")
		if at < 0 || line == "" {
			continue
		}
		cn, _, _ := strings.Cut(line[at+len("/CN="):], "/")
		rows = append(rows, pkiRow{cn, line[:1]})
	}
	return rows
}

// NameFacts is what a new client's name meets: whether a client with a valid certificate has it (InUse), whether
// any client ever had it, or files of it are left (Used), and the names of valid clients that differ from it only in
// letter case (Similar). A client's name is the one in its record, or its ID.
type NameFacts struct {
	InUse, Used bool
	Similar     []string
}

// CheckName reads the records of dir, the PKI and the folder of profiles out once, for a new client's name.
func CheckName(dir, pki, out, name string) NameFacts {
	return checkName(Names(dir), pkiRows(pki), pki, out, name)
}

func checkName(records []Named, rows []pkiRow, pki, out, name string) NameFacts {
	named := map[string]string{}
	for _, n := range records {
		named[n.ID] = n.Name
	}
	var f NameFacts
	seen := map[string]bool{}
	for _, row := range rows {
		label := row.CN
		if n, ok := named[row.CN]; ok {
			label = n
		}
		if label == name {
			f.Used = true
			if row.State == "V" {
				f.InUse = true
			}
		} else if row.State == "V" && strings.EqualFold(label, name) && !seen[label] {
			seen[label] = true
			f.Similar = append(f.Similar, label)
		}
	}
	for _, n := range named {
		if n == name {
			f.Used = true
		}
	}
	// Files a certificate of this name, made before v2.0, left behind.
	if ValidID(name) {
		for _, p := range []string{filepath.Join(pki, "issued", name+".crt"), filepath.Join(pki, "private", name+".key"),
			filepath.Join(out, name+".ovpn")} {
			if _, err := os.Lstat(p); err == nil && out != "" {
				f.Used = true
			}
		}
	}
	sort.Strings(f.Similar)
	return f
}

// NewClient makes the record of a new client called name, under a new ID, with the CA of caID and the name its
// profile is offered under, and returns the ID and that name. A name a valid client has is ErrInUse, and nothing is
// written. The caller holds the CA lock, and removes the record when no certificate is issued after all.
func NewClient(dir, pki, name, caID string) (id, offered string, err error) {
	if !NameText.MatchString(name) {
		return "", "", fmt.Errorf("%w: %q", ErrName, name)
	}
	if !caIDText.MatchString(caID) {
		return "", "", fmt.Errorf("not the ID of a CA: %q", caID)
	}
	// One read of the records and of the PKI, for the check and for the ID.
	records, rows := Names(dir), pkiRows(pki)
	if checkName(records, rows, pki, "", name).InUse {
		return "", "", ErrInUse
	}
	taken := map[string]bool{}
	var others []string
	for _, row := range rows {
		taken[strings.ToLower(row.CN)] = true
		others = append(others, row.CN)
	}
	for _, p := range pkiIDs(pki) {
		taken[strings.ToLower(p)] = true
	}
	for _, n := range records {
		others = append(others, n.ID, SafeName(n.Name))
	}
	id, err = NewID(func(id string) bool {
		_, err := os.Lstat(filepath.Join(dir, id))
		return taken[id] || err == nil
	})
	if err != nil {
		return "", "", err
	}
	offered = Offered(id, name, others)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return "", "", err
	}
	return id, offered, WriteClient(dir, id, Client{CAID: caID, Name: name, Offered: offered})
}
