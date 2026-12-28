// Package watch is what makes a volume limit act between two five-minute checks (docs/design/users-and-profiles.md, "Between two
// checks"). The file says how much is left to each user with a limit who is connected, and at which addresses in the tunnel. The
// watcher reads the kernel's counters of these addresses and asks for the check at once when most of it is gone. It decides
// nothing else: the check counts, refuses and ends sessions, by what OpenVPN says.
package watch

import (
	"encoding/json"
	"errors"
	"net/netip"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"

	"github.com/MohZeh/Darban-VPN/v2/internal/ledger"
	"github.com/MohZeh/Darban-VPN/v2/internal/strictjson"
	"github.com/MohZeh/Darban-VPN/v2/internal/usage"
)

const (
	// FileName is the file of the users to watch, in the watcher's folder.
	FileName = "users.json"
	// MaxFile is the most bytes of it.
	MaxFile = 1 << 20
	// late is how long before a question to OpenVPN a connection may have begun and still be missing from the answer, in hundredths
	// of a second.
	late = 1000
)

// File is the file of the users to watch. Times are hundredths of a second since boot, which nothing moves: the file lives
// in /run, so it never outlives them.
type File struct {
	// Counted is when OpenVPN was asked for the numbers that Left comes from, 0 before the first answer.
	Counted int64  `json:"counted"`
	Users   []User `json:"users"`
}

// User is one user with a volume limit.
type User struct {
	ID        string    `json:"id"`
	Left      uint64    `json:"left"`
	Addresses []Address `json:"addresses"`
}

// Address is an address in the tunnel, and when it was put here.
type Address struct {
	Address string `json:"address"`
	At      int64  `json:"at"`
}

var userID = regexp.MustCompile(`^[0-9a-f]{32}$`)

// Validate is called by strictjson on the file it decoded.
func (f *File) Validate() error {
	users, addresses := map[string]bool{}, map[string]bool{}
	for _, u := range f.Users {
		if !userID.MatchString(u.ID) || users[u.ID] || u.Left == 0 || u.Left > usage.MaxBytes || len(u.Addresses) == 0 {
			return errors.New("a user is not valid")
		}
		users[u.ID] = true
		for _, a := range u.Addresses {
			if ip, err := netip.ParseAddr(a.Address); err != nil || !ip.Is4() || a.At < 0 || addresses[a.Address] {
				return errors.New("an address is not valid")
			}
			addresses[a.Address] = true
		}
	}
	if f.Counted < 0 || len(f.Users) == 0 {
		return errors.New("nobody to watch")
	}
	return nil
}

// Path is the file in the watcher's folder dir.
func Path(dir string) string { return filepath.Join(dir, FileName) }

// Read reads the file, nil when there is none.
func Read(dir string) (*File, error) {
	data, there, err := ledger.ReadFile(Path(dir), MaxFile)
	if err != nil || !there {
		return nil, err
	}
	f := &File{}
	if err := strictjson.Decode(data, f); err != nil {
		return nil, ledger.Damaged(Path(dir), "%v", err)
	}
	return f, nil
}

// write writes the file. Without anybody to watch it goes, and so does one that cannot be written, since it would be an old one.
func (f *File) write(dir string) error {
	f.Users = slices.DeleteFunc(f.Users, func(u User) bool { return len(u.Addresses) == 0 })
	err := errors.New("nobody to watch")
	if len(f.Users) > 0 {
		slices.SortFunc(f.Users, func(a, b User) int { return strings.Compare(a.ID, b.ID) })
		var data []byte
		if data, err = json.Marshal(f); err == nil && len(data) > MaxFile {
			err = errors.New("too large")
		}
		if err == nil {
			if err = os.MkdirAll(dir, 0o700); err == nil {
				err = ledger.WriteMany(Path(dir), data)
			}
		}
	}
	if err == nil {
		return nil
	}
	if gone := os.Remove(Path(dir)); gone != nil && !errors.Is(gone, os.ErrNotExist) {
		return errors.Join(err, gone)
	}
	if len(f.Users) == 0 {
		return nil
	}
	return err
}

// Put writes the file from an answer of OpenVPN, asked for at asked: open is the user at each address, and left what is left to
// each user who has a limit and may connect, counted with that answer. A connection that is too new to be in the answer stays, and an
// answer older than the one of the file changes nothing. It gives how many users are watched now. The caller holds the users' lock.
func Put(dir string, asked int64, open map[string]string, left map[string]uint64) (int, error) {
	old, err := Read(dir)
	if err != nil {
		old = nil // it is written anew
	}
	if old != nil && old.Counted > asked {
		return len(old.Users), nil
	}
	at := map[string][]Address{}
	for address, id := range open {
		at[id] = append(at[id], Address{address, asked})
	}
	if old != nil {
		for _, u := range old.Users {
			for _, a := range u.Addresses {
				if _, taken := open[a.Address]; !taken && a.At+late >= asked && a.At != old.Counted {
					at[u.ID] = append(at[u.ID], a)
				}
			}
		}
	}
	f := &File{Counted: asked}
	for id, addresses := range at {
		if left[id] == 0 {
			continue
		}
		slices.SortFunc(addresses, func(a, b Address) int { return strings.Compare(a.Address, b.Address) })
		f.Users = append(f.Users, User{ID: id, Left: min(left[id], usage.MaxBytes), Addresses: addresses})
	}
	n := len(f.Users)
	return n, f.write(dir)
}

// Add puts new connections in the file, each a user with one address. A user who is there already keeps what was left: what
// their other addresses moved since then is not counted yet. The address leaves whoever had it. The caller holds the users' lock.
func Add(dir string, users []User) error {
	if len(users) == 0 {
		return nil
	}
	f, err := Read(dir)
	if err != nil {
		return err // the watcher asks for the check, which writes it anew
	}
	if f == nil {
		f = &File{}
	}
	for _, n := range users {
		for i := range f.Users {
			f.Users[i].Addresses = slices.DeleteFunc(f.Users[i].Addresses, func(a Address) bool { return a.Address == n.Addresses[0].Address })
		}
		if i := slices.IndexFunc(f.Users, func(u User) bool { return u.ID == n.ID }); i >= 0 {
			f.Users[i].Addresses = append(f.Users[i].Addresses, n.Addresses...)
			continue
		}
		n.Addresses = slices.Clone(n.Addresses)
		f.Users = append(f.Users, n)
	}
	return f.write(dir)
}
