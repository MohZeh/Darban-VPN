package users

import (
	"errors"
	"fmt"
	"io/fs"
	"os"

	"github.com/MohZeh/Darban-VPN/v2/internal/cafile"
	"github.com/MohZeh/Darban-VPN/v2/internal/caindex"
	"github.com/MohZeh/Darban-VPN/v2/internal/identity"
	"github.com/MohZeh/Darban-VPN/v2/internal/ledger"
	"github.com/MohZeh/Darban-VPN/v2/internal/usage"
)

// The deletion of a user (docs/design/users-and-profiles.md). darban does it, under the CA lock: it asks CheckDelete, revokes
// what that names, ends the sessions, the links and the files, and asks Delete last. A user's file is never removed while a
// certificate of theirs can still connect: compare would make another user for it, or nobody would know whose it is.

// Why a profile stands in the way of a deletion (Blocked.Why).
const (
	// BlockedLost is a certificate the CA's database does not have, so nothing can revoke it, and it may still connect.
	BlockedLost = "lost"
	// BlockedOther is a certificate of another CA that OpenVPN accepts here: only that CA can revoke it.
	BlockedOther = "other_ca"
	// BlockedServer is a name that is the server's own in the CA, or none this tool can manage.
	BlockedServer = "unmanaged"
)

// Blocked is a profile whose certificate cannot be revoked here and may still connect.
type Blocked struct{ Profile, Name, Why string }

// Deletion is what must happen before a user can be deleted.
type Deletion struct {
	ID, Name string
	// Profiles are all of them, the revoked and the removed ones too.
	Profiles []string
	// Revoke are those whose certificates are valid in the CA, whatever the user's file says of them.
	Revoke []string
	// Blocked are those that stand in the way. While there is one nothing may be revoked.
	Blocked []Blocked
}

// DeleteSources are what a deletion goes by: the CA's folder, the serial of the certificate OpenVPN serves, and the CA file
// of server.conf. When that file is not known, or cannot be read, OpenVPN is taken to accept every CA.
type DeleteSources struct {
	PKI, ServerSerial, ServerCA string
}

// CheckDelete is the check of users.delete, before anything is revoked, and writes nothing. The caller holds the CA lock.
func (s *Store) CheckDelete(req identity.Request, id string, src DeleteSources) (Deletion, error) {
	var out Deletion
	err := s.write(req, "users.delete", func(d identity.Decision) error {
		u, err := s.user(d, id)
		if err != nil {
			return err
		}
		out, err = s.deletion(u, src)
		return err
	})
	return out, err
}

func (s *Store) deletion(u *User, src DeleteSources) (Deletion, error) {
	out := Deletion{ID: u.ID, Name: u.Name}
	if len(u.Profiles) == 0 {
		return out, nil
	}
	idx, err := caindex.Read(src.PKI)
	if err != nil {
		return out, err
	}
	ca, err := clientsOf(idx, src.ServerSerial, s.now())
	if err != nil {
		return out, err
	}
	mine, accepted := caIDOf(src.PKI), acceptedBy(src.ServerCA)
	for i := range u.Profiles {
		p := &u.Profiles[i]
		out.Profiles = append(out.Profiles, p.ID)
		why, c := "", ca.of[p.ID]
		switch {
		case p.foreign(mine) && accepted(p.CAID()):
			why = BlockedOther
		case !ca.listed[p.ID] && p.foreign(mine):
			// Of a CA that OpenVPN does not accept: it cannot connect.
		case !ca.listed[p.ID]:
			why = BlockedLost
		case c == nil:
			why = BlockedServer
		case c.valid:
			out.Revoke = append(out.Revoke, p.ID)
		}
		if why != "" {
			out.Blocked = append(out.Blocked, Blocked{p.ID, p.Name, why})
		}
	}
	return out, nil
}

// acceptedBy is whether OpenVPN accepts the certificates of a CA, by its ID, with the CA file of server.conf.
func acceptedBy(file string) func(string) bool {
	certs, err := cafile.Read(file)
	if err != nil {
		return func(string) bool { return true }
	}
	ids := map[string]bool{}
	for _, c := range certs {
		ids[cafile.ID(c)] = true
	}
	return func(id string) bool { return ids[id] }
}

// Deleted is a user who was deleted: Used is what counted in their period, nil when their usage could not be read.
type Deleted struct {
	ID, Name string
	Profiles int
	Used     *uint64
}

// Delete is the end of users.delete: the user's file goes, once the CA says that no certificate of theirs can connect. The
// caller holds the CA lock and has published the CRL. The removal of the file is the deletion. What follows it is put right
// by a later run when it fails or the server stops in between: a line of the index that names a user who is gone is no
// claim, and goes with the next Migrate that writes the index, and the usage is ForgetUsage's.
func (s *Store) Delete(req identity.Request, id string, src DeleteSources) (Deleted, error) {
	var out Deleted
	err := s.write(req, "users.delete", func(d identity.Decision) error {
		u, err := s.user(d, id)
		if err != nil {
			return err
		}
		left, err := s.deletion(u, src)
		if err != nil {
			return err
		}
		if n := len(left.Revoke) + len(left.Blocked); n > 0 {
			return fmt.Errorf("%w: %d certificates of the user may still connect", identity.ErrConflict, n)
		}
		// A count that runs has this lock, so it is over, and the next one finds no user.
		free, err := s.lockUsage()
		if err != nil {
			return err
		}
		defer free()
		out = Deleted{ID: u.ID, Name: u.Name, Profiles: len(u.Profiles)}
		if r, err := s.usage(u); err == nil {
			used := r.Used()
			out.Used = &used
		}
		if err := os.Remove(s.userPath(u.ID)); err != nil {
			return err
		}
		if err := ledger.SyncDir(s.Dir); err != nil {
			return err
		}
		s.dropFromIndex(u.ID)
		_ = s.forgetUsage(u.ID)
		return nil
	})
	return out, err
}

// dropFromIndex takes the lines of a user who is gone out of the index. An index that is not there, or cannot be read, is
// left as it is.
func (s *Store) dropFromIndex(id string) {
	data, there, err := ledger.ReadFile(s.indexPath(), MaxIndex)
	if err != nil || !there {
		return
	}
	ix, err := parseIndex(s.indexPath(), data)
	if err != nil {
		return
	}
	n := len(ix)
	for profile, user := range ix {
		if user == id {
			delete(ix, profile)
		}
	}
	if len(ix) != n {
		_ = s.saveIndex(ix)
	}
}

// forgetUsage leaves of the usage of a user who is gone only the bytes of the last 24 hours, of nobody (usage.Anonymous), so
// that the history of the server does not drop, and removes the file when there are none. A file that cannot be read goes
// when it was last written before those hours. The caller holds the lock of the usage.
func (s *Store) forgetUsage(id string) error {
	path := usage.Path(s.UsageDir(), id)
	now := s.now()
	r, err := usage.Read(s.UsageDir(), id)
	if err != nil {
		if info, statErr := os.Lstat(path); statErr != nil || info.ModTime().Unix() > now-usage.Hours*hour {
			return err
		}
		return os.Remove(path)
	}
	if r == nil {
		return nil
	}
	left := r.Anonymous(now)
	if left == nil {
		return os.Remove(path)
	}
	_, err = left.Write(s.UsageDir())
	return err
}

// ForgetUsage does the same for every user who is gone, and gives how many files went. A user is gone only when the store is
// there, can be read, and has no file of theirs: never one whose file is damaged. A restore puts a user's file back before
// their usage, so none of its users is ever gone. Root only: it is no verb of the machine interface.
func (s *Store) ForgetUsage(req identity.Request) (int, error) {
	if req.Channel != identity.Root {
		return 0, identity.ErrForbidden
	}
	unlock, err := lock(s.lockPath())
	if err != nil {
		return 0, err
	}
	defer unlock()
	made, err := s.exists()
	if err != nil || !made {
		return 0, err
	}
	free, err := s.lockUsage()
	if err != nil {
		return 0, err
	}
	defer free()
	entries, err := os.ReadDir(s.UsageDir())
	if err != nil {
		return 0, err
	}
	n := 0
	var failed []error
	for _, e := range entries {
		id, ok := usage.UserFile(e.Name())
		if !ok {
			continue
		}
		if _, err := os.Lstat(s.userPath(id)); !errors.Is(err, fs.ErrNotExist) {
			continue
		}
		if err := s.forgetUsage(id); err != nil && !errors.Is(err, ledger.ErrDamaged) {
			failed = append(failed, err)
		}
		if _, err := os.Lstat(usage.Path(s.UsageDir(), id)); errors.Is(err, fs.ErrNotExist) {
			n++
		}
	}
	if n > 0 {
		failed = append(failed, ledger.SyncDir(s.UsageDir()))
	}
	return n, errors.Join(failed...)
}
