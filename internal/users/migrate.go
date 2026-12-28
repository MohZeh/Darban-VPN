package users

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"strconv"

	"github.com/MohZeh/Darban-VPN/v2/internal/caindex"
	"github.com/MohZeh/Darban-VPN/v2/internal/identity"
	"github.com/MohZeh/Darban-VPN/v2/internal/ledger"
)

// Sources are what Migrate reads: the CA's database, the records of the clients (internal/ledger), and the serial of
// the certificate OpenVPN serves, whose common name is the server's and never a user's.
type Sources struct {
	PKI, Ledger, ServerSerial string
}

// Adopted is a client that became a user.
type Adopted struct{ Profile, User string }

// Migration is what Migrate did.
type Migration struct {
	// Made is true when the store was made now.
	Made    bool
	Adopted []Adopted
	// Revoked are the profiles whose certificates the CA has revoked since the store said they were active.
	Revoked []string
	// Damaged are the clients whose records cannot be read: they are left as they are, and become users when Migrate
	// runs again after they are repaired.
	Damaged []string
	// Unlisted are the active profiles the CA's database does not have. They are left as they are.
	Unlisted []Unlisted
	// Valid are the revoked and removed profiles whose certificate is valid in the CA. They are left as they are.
	Valid []Held
}

// Migrate makes the users what the CA says (compare). A client of the CA that no user holds becomes a user with one
// profile, P1, named as the client was, with the CA of its record and no limits: nothing changes for its certificate or
// its file. The run that makes the store takes every client, so that one whose every certificate is revoked stays listed, as
// a user with a revoked profile; a later run takes only a client whose certificate is valid now. Profiles whose
// certificates the CA has revoked since are marked revoked, and the index of the profiles is made again from the users.
// A profile the CA does not have is named, and kept. The CA itself is only read.
//
// The first run makes the store: every user is written in a folder beside it, which is renamed into place only when
// all of it is written, so a store that is there is a whole one. It is safe to run again: a client a user holds
// already is not adopted twice. A user's file that cannot be read stops it, since the profiles of that user are not
// known, and so does a CA database that cannot be read, or that does not have the server's certificate, as an empty one;
// nothing is written then. A write that fails half way leaves the rest for the next run: the mark that says the users
// follow the CA (Follows) is written last. A client record is never written. The caller holds the CA lock, so the database
// does not change meanwhile. Root only: it is no verb of the machine interface.
func (s *Store) Migrate(req identity.Request, src Sources) (Migration, error) {
	var out Migration
	if req.Channel != identity.Root {
		return out, identity.ErrForbidden
	}
	if err := os.MkdirAll(filepath.Dir(filepath.Clean(s.Dir)), 0o700); err != nil {
		return out, err
	}
	unlock, err := lock(s.lockPath())
	if err != nil {
		return out, err
	}
	defer unlock()
	if _, err := s.Identity.Check(req, "users.create"); err != nil {
		return out, err
	}
	made, err := s.exists()
	if err != nil {
		return out, err
	}
	var users []*User
	if made {
		var damaged []string
		if users, damaged, err = s.all(); err != nil {
			return out, err
		}
		if len(damaged) > 0 {
			return out, ledger.Damaged(s.userPath(damaged[0]), "the users cannot be made from the clients without it")
		}
	}
	data, err := caindex.Load(src.PKI)
	if err != nil {
		return out, err
	}
	idx, err := caindex.Parse(caindex.IndexPath(src.PKI), data)
	if err != nil {
		return out, err
	}
	now := s.now()
	ca, err := clientsOf(idx, src.ServerSerial, now)
	if err != nil {
		return out, err
	}
	byID := map[string]*User{}
	taken := map[string]bool{}
	for _, u := range users {
		byID[u.ID], taken[u.ID] = u, true
	}
	diff := compare(users, ca, caIDOf(src.PKI))
	out.Unlisted, out.Valid = diff.Unlisted, diff.Valid
	missing := diff.Missing
	if !made {
		missing = ca.order
	}
	var fresh []*User
	touched := map[string]*User{}
	for _, h := range diff.Revoked {
		u := byID[h.User]
		p := u.profile(h.Profile)
		p.Status, p.Revoked = ProfileRevoked, now
		touched[u.ID] = u
		out.Revoked = append(out.Revoked, h.Profile)
	}
	for _, cn := range missing {
		record, _, err := ledger.ReadClient(src.Ledger, cn)
		if err != nil {
			if errors.Is(err, ledger.ErrDamaged) {
				out.Damaged = append(out.Damaged, cn)
				continue
			}
			return Migration{}, err
		}
		u, err := adopt(cn, record, ca.of[cn].active, now, taken)
		if err != nil {
			return Migration{}, err
		}
		fresh = append(fresh, u)
		out.Adopted = append(out.Adopted, Adopted{cn, u.ID})
	}
	for _, u := range touched {
		changed(u)
	}
	ix, err := indexOf(s.indexPath(), append(append([]*User{}, users...), fresh...))
	if err != nil {
		return Migration{}, err
	}
	// What the clients of an older version moved until now is nobody's.
	s.beginUsage()
	if !made {
		if err := s.makeStore(fresh, ix); err != nil {
			return Migration{}, err
		}
		out.Made = true
		s.mark(data, src, out)
		return out, nil
	}
	// The index first, then the users: the index never lacks a profile a user holds. One that is not there is
	// written, even empty: the menu runs Migrate whenever it is not there, as after a restore.
	if old, there, err := ledger.ReadFile(s.indexPath(), MaxIndex); err != nil || !there || !bytes.Equal(old, ix.bytes()) {
		if err := s.saveIndex(ix); err != nil {
			return Migration{}, err
		}
	}
	var write []*User
	write = append(write, fresh...)
	for _, u := range touched {
		write = append(write, u)
	}
	if len(write) > 0 {
		if err := writeAll(s.Dir, write); err != nil {
			return Migration{}, err
		}
		if err := ledger.SyncDir(s.Dir); err != nil {
			return Migration{}, err
		}
	}
	s.mark(data, src, out)
	return out, nil
}

// mark writes that the users follow the database data, unless a client is left for a later run. Without a mark the next
// run reads the users again and finds nothing to do, so one that cannot be written fails nothing.
func (s *Store) mark(data []byte, src Sources, m Migration) {
	if len(m.Damaged) > 0 {
		return
	}
	want := seenMark(data, src.ServerSerial)
	if old, there, err := ledger.ReadFile(s.seenPath(), 256); err == nil && there && bytes.Equal(old, want) {
		return
	}
	_ = ledger.Write(s.seenPath(), want)
}

// adopt is the user a client becomes: its name, or its ID for a client made before v2.0, and one profile.
func adopt(cn string, record ledger.Client, active bool, now int64, taken map[string]bool) (*User, error) {
	name := record.Name
	if name == "" || !ValidName(name) {
		name = cn[:min(64, len(cn))]
	}
	id, err := newID(func(id string) bool { return taken[id] })
	if err != nil {
		return nil, err
	}
	taken[id] = true
	p := Profile{ID: cn, Name: "P1", Engine: Engine, Status: ProfileActive, Created: now, OpenVPN: openVPN(record.CAID)}
	if !active {
		p.Status, p.Revoked = ProfileRevoked, now
	}
	u := &User{Format: FormatVersion, ID: id, Name: name, Status: Active, Version: 1, Created: now,
		Reset: ResetNever, Start: StartFirst, Profiles: []Profile{p}}
	// The duration of a client that has connected started then, once.
	if micro, err := strconv.ParseInt(record.FirstSeen, 10, 64); err == nil && micro >= 1_000_000 {
		u.Started = micro / 1_000_000
	}
	return u, nil
}

// makeStore writes the first store in a folder beside where it goes, then renames it into place.
func (s *Store) makeStore(users []*User, ix index) error {
	dir := filepath.Clean(s.Dir)
	temp, err := os.MkdirTemp(filepath.Dir(dir), "."+filepath.Base(dir)+".migrate-")
	if err != nil {
		return err
	}
	ok := false
	defer func() {
		if !ok {
			os.RemoveAll(temp)
		}
	}()
	if err := os.Chmod(temp, 0o700); err != nil {
		return err
	}
	if err := writeAll(temp, users); err != nil {
		return err
	}
	if err := ledger.WriteMany(filepath.Join(temp, indexName), ix.bytes()); err != nil {
		return err
	}
	if err := ledger.SyncDir(temp); err != nil {
		return err
	}
	if err := os.Rename(temp, dir); err != nil {
		return err
	}
	ok = true
	return ledger.SyncDir(filepath.Dir(dir))
}

// writeAll writes the users' files in dir side by side, each synced; the caller syncs the folder once.
func writeAll(dir string, users []*User) error {
	errs := make([]error, len(users))
	work := make(chan int)
	done := make(chan struct{})
	workers := min(16, len(users))
	for range workers {
		go func() {
			for i := range work {
				data, err := encodeUser(users[i])
				if err == nil {
					err = ledger.WriteMany(filepath.Join(dir, users[i].ID+".json"), data)
				}
				errs[i] = err
			}
			done <- struct{}{}
		}()
	}
	for i := range users {
		work <- i
	}
	close(work)
	for range workers {
		<-done
	}
	return errors.Join(errs...)
}
