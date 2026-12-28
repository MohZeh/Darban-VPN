package users

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"path/filepath"

	"github.com/MohZeh/Darban-VPN/v2/internal/cafile"
	"github.com/MohZeh/Darban-VPN/v2/internal/caindex"
	"github.com/MohZeh/Darban-VPN/v2/internal/identity"
	"github.com/MohZeh/Darban-VPN/v2/internal/ledger"
)

// The users follow the CA: what its database says of a certificate is what counts, and the list of the users is put
// right by it, never the other way round. compare is the one comparison of the two: Migrate acts on it, and Check says it.

// Held is a profile and the user that holds it.
type Held struct{ Profile, User string }

// Unlisted is an active profile whose certificate the CA's database does not have, as after a restore of another CA, or
// of an older backup. It is never removed by itself.
type Unlisted struct {
	Held
	// Foreign is true when the profile's record names another CA than this one, so its certificate cannot connect. False,
	// the certificate may be one of this CA that the database lost: it is not in the CRL, and it may still connect.
	Foreign bool
}

// Differences is where the users are not what the CA says.
type Differences struct {
	// Missing are the clients with a certificate that is valid now and that no user holds, in the CA's order.
	Missing []string
	// Revoked are the active profiles whose certificates the CA has revoked.
	Revoked []Held
	// Unlisted are the active profiles the CA's database does not have.
	Unlisted []Unlisted
	// Valid are the profiles that were revoked or removed here and whose certificate is valid in the CA, as after a restore
	// of a backup from before the revocation: it may connect. Nothing is revoked by itself.
	Valid []Held
}

// standing is what the CA's database says of one common name.
type standing struct {
	active bool // a certificate that is not revoked, expired or not
	valid  bool // one that is not revoked and has not expired
}

// clients are the clients of a CA.
type clients struct {
	order  []string // in the order of their first certificate
	of     map[string]*standing
	listed map[string]bool // every common name of the database, the server's too
}

// clientsOf are the clients of the CA. The server's common name is none of them, nor is a name this tool cannot manage. A
// database without the server's own certificate, as an empty one, is not this server's or not whole: it says nothing of
// its clients.
func clientsOf(idx *caindex.Index, serverSerial string, now int64) (clients, error) {
	want, err := caindex.NormSerial(serverSerial)
	if err != nil {
		return clients{}, fmt.Errorf("%w: not the serial of the server's certificate: %q", identity.ErrInvalid, serverSerial)
	}
	server := ""
	for _, row := range idx.Rows {
		if row.Norm == want && row.HasCN {
			server = row.CN
		}
	}
	if server == "" {
		return clients{}, errors.New("the server's certificate is not in the CA's database, so its clients are not known")
	}
	out := clients{of: map[string]*standing{}, listed: map[string]bool{}}
	for _, row := range idx.Rows {
		if !row.HasCN {
			continue
		}
		out.listed[row.CN] = true
		if row.CN == server || !ledger.ValidID(row.CN) || row.State == "S" {
			continue
		}
		c := out.of[row.CN]
		if c == nil {
			c = &standing{}
			out.of[row.CN] = c
			out.order = append(out.order, row.CN)
		}
		if row.State == "V" || row.State == "E" {
			c.active = true
		}
		if ends, ok := caindex.ExpiryEpoch(row.Expiry); row.State == "V" && (!ok || ends > now) {
			c.valid = true
		}
	}
	return out, nil
}

// compare is where users are not what the CA says. caID is the ID of the CA, or "" when it is not known.
func compare(users []*User, ca clients, caID string) Differences {
	var out Differences
	held := map[string]bool{}
	for _, u := range users {
		for i := range u.Profiles {
			p := &u.Profiles[i]
			held[p.ID] = true
			if p.Status != ProfileActive {
				if c := ca.of[p.ID]; c != nil && c.valid {
					out.Valid = append(out.Valid, Held{p.ID, u.ID})
				}
				continue
			}
			if !ca.listed[p.ID] {
				out.Unlisted = append(out.Unlisted, Unlisted{Held{p.ID, u.ID}, p.foreign(caID)})
			} else if c := ca.of[p.ID]; c != nil && !c.active {
				out.Revoked = append(out.Revoked, Held{p.ID, u.ID})
			}
		}
	}
	for _, cn := range ca.order {
		if ca.of[cn].valid && !held[cn] {
			out.Missing = append(out.Missing, cn)
		}
	}
	return out
}

// foreign reports whether p's record names another CA than caID. A profile without one, made before v2.0, may be of any.
func (p *Profile) foreign(caID string) bool {
	return caID != "" && p.CAID() != "" && p.CAID() != caID
}

// caIDOf is the ID of the CA of pki, or "" when its certificate cannot be read: then no profile is known to be another's.
func caIDOf(pki string) string {
	c, err := cafile.One(filepath.Join(pki, "ca.crt"))
	if err != nil {
		return ""
	}
	return cafile.ID(c)
}

// Check says where the users are not what the CA says, and writes nothing: of every user, or of the one user given, whose
// Missing is then empty. A user's file that cannot be read is left out: Limits names it.
func (s *Store) Check(src Sources, user string) (Differences, error) {
	var out Differences
	unlock, err := lock(s.lockPath())
	if err != nil {
		return out, err
	}
	defer unlock()
	made, err := s.exists()
	if err != nil || !made {
		return out, err
	}
	idx, err := caindex.Read(src.PKI)
	if err != nil {
		return out, err
	}
	ca, err := clientsOf(idx, src.ServerSerial, s.now())
	if err != nil {
		return out, err
	}
	if user != "" {
		if err := s.checkFormat(); err != nil {
			return out, err
		}
		u, err := s.readUser(user)
		if err != nil {
			return out, err
		}
		out = compare([]*User{u}, ca, caIDOf(src.PKI))
		out.Missing = nil
		return out, nil
	}
	users, damaged, err := s.all()
	if err != nil {
		return out, err
	}
	out = compare(users, ca, caIDOf(src.PKI))
	if len(damaged) > 0 {
		// A client that looks free may be one of a user whose file cannot be read.
		out.Missing = nil
	}
	return out, nil
}

// The mark of the CA's database the users were last put right by: ca.seen in the store, one line. While the database is
// the same, no user's file has to be read to know that the users follow it. It is in no backup, and a store without its
// index of the profiles, as after a restore, does not go by it.
const (
	seenName  = "ca.seen"
	seenFirst = "darban-ca-seen 1 "
)

func (s *Store) seenPath() string { return filepath.Join(s.Dir, seenName) }

// seenMark is the mark of a database: its bytes, and which certificate of it is the server's.
func seenMark(data []byte, serverSerial string) []byte {
	sum := sha256.New()
	sum.Write([]byte(serverSerial + "\n"))
	sum.Write(data)
	return []byte(seenFirst + hex.EncodeToString(sum.Sum(nil)) + "\n")
}

// Follows reports whether the CA's database is the one the users were last put right by. It reads no user's file.
func (s *Store) Follows(src Sources) (bool, error) {
	if made, err := s.exists(); err != nil || !made {
		return false, err
	}
	if _, there, err := ledger.ReadFile(s.indexPath(), MaxIndex); err != nil || !there {
		return false, err
	}
	seen, there, err := ledger.ReadFile(s.seenPath(), 256)
	if err != nil || !there {
		return false, nil // a mark that cannot be read is no mark
	}
	data, err := caindex.Load(src.PKI)
	if err != nil {
		return false, err
	}
	return bytes.Equal(seen, seenMark(data, src.ServerSerial)), nil
}
