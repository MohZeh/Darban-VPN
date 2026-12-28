// Package identity is the identity directory of a server: the persons who may use it through the machine interface, each
// with one role, and the one layer every permission check goes through. A program never decides who may do what; the
// core does, here, before any handler runs (H3).
//
// The directory is one file, root's only (0600, /var/lib/darban/identity.json), read and written only by this
// package, on the ledger layer of internal/ledger (H6): a file that is there but cannot be read stops the action and
// is left as it was, and every write goes to a temporary file beside it, synced, renamed over it, and the folder
// synced. A directory that is not there is an empty one: no person and no default account (H7).
//
// docs/design/identity-directory.md has the rules, and how directories of several servers would merge.
package identity

import (
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/MohZeh/Darban-VPN/v2/internal/ledger"
	"github.com/MohZeh/Darban-VPN/v2/internal/strictjson"
)

// FormatVersion is the version of the directory's file. A backup records it (backup.Stores.Identity).
const FormatVersion = 1

// MaxSize is the largest directory this reads: about 8,000 persons.
const MaxSize = 4 << 20

// SetupLife is how long a first sign-in code lasts.
const SetupLife = 30 * time.Minute

// Role is what a person may do.
type Role string

const (
	Owner    Role = "owner"
	Operator Role = "operator"
	Viewer   Role = "viewer"
)

// Roles are the roles a person can have, from the most to the least.
var Roles = []Role{Owner, Operator, Viewer}

// IsPersonRole reports whether r is a role a person can have.
func IsPersonRole(r Role) bool {
	for _, role := range Roles {
		if r == role {
			return true
		}
	}
	return false
}

// Person is one person of the directory. ID is random and global; nothing is ever merged or found by name.
type Person struct {
	ID   string `json:"id"`
	Name string `json:"name"`
	Role Role   `json:"role"`
	// Disabled keeps the person, who can no longer act.
	Disabled bool `json:"disabled,omitempty"`
	// Origin is the ID of the server where the person was added, and Version grows by one at each change of them: what
	// a main server would need to merge the directories of several servers.
	Origin   string    `json:"origin"`
	Version  uint64    `json:"version"`
	Created  int64     `json:"created"`
	Password *Password `json:"password,omitempty"`
	TOTP     *TOTP     `json:"totp,omitempty"`
	Setup    *Setup    `json:"setup,omitempty"`
}

// TOTP is the slot of a person's second factor (internal/auth). Active is set after the first correct code; LastStep
// is the last step a code was taken for, so each code is taken once. Pending is a new secret, for a new phone, that
// replaces Secret once a code of it is confirmed: until then Secret still signs in.
type TOTP struct {
	Secret   string `json:"secret"`
	Active   bool   `json:"active"`
	LastStep int64  `json:"last_step,omitempty"`
	Pending  string `json:"pending,omitempty"`
}

// Setup is a one-time first sign-in code: only its SHA-256 is kept. internal/auth takes it once and removes it.
type Setup struct {
	Hash    string `json:"hash"`
	Expires int64  `json:"expires"`
}

// directory is the file.
type directory struct {
	Version int      `json:"version"`
	Persons []Person `json:"persons"`
}

var (
	personID  = regexp.MustCompile(`^[0-9a-f]{32}$`)
	hexSHA256 = regexp.MustCompile(`^[0-9a-f]{64}$`)
	base32Key = regexp.MustCompile(`^[A-Z2-7]{16,128}$`)
)

// ValidID reports whether id has the shape of a person's ID.
func ValidID(id string) bool { return personID.MatchString(id) }

// Validate is called by strictjson on the directory it decoded, so what was checked is what is used.
func (d *directory) Validate() error {
	if d.Version != FormatVersion {
		return fmt.Errorf("the directory has version %d, which this version does not know", d.Version)
	}
	if d.Persons == nil {
		return errors.New("the directory has no list of persons")
	}
	ids := map[string]bool{}
	for i := range d.Persons {
		p := &d.Persons[i]
		if err := p.valid(); err != nil {
			return fmt.Errorf("person %d: %w", i+1, err)
		}
		if ids[p.ID] {
			return fmt.Errorf("person %d: the ID %s appears twice", i+1, p.ID)
		}
		ids[p.ID] = true
	}
	return nil
}

func (p *Person) valid() error {
	switch {
	case !ValidID(p.ID):
		return errors.New("the ID is not 32 hexadecimal digits")
	case !IsPersonRole(p.Role):
		return fmt.Errorf("%q is not a role of a person", p.Role)
	case !ValidName(p.Name):
		return errors.New("the name is not valid")
	case !personID.MatchString(p.Origin):
		return errors.New("the origin is not a server ID")
	case p.Version < 1 || p.Created < 1:
		return errors.New("no version or no time of creation")
	case p.TOTP != nil && (!base32Key.MatchString(p.TOTP.Secret) || p.TOTP.LastStep < 0 ||
		p.TOTP.Pending != "" && (!p.TOTP.Active || !base32Key.MatchString(p.TOTP.Pending))):
		return errors.New("the TOTP secret is not base32")
	case p.Setup != nil && (!hexSHA256.MatchString(p.Setup.Hash) || p.Setup.Expires < 1):
		return errors.New("the first sign-in code is not valid")
	}
	if p.Password != nil {
		return p.Password.valid()
	}
	return nil
}

// ValidName reports whether name can name a person: as a client's name, 1 to 64 characters of any script.
func ValidName(name string) bool { return ledger.NameText.MatchString(name) }

// Parse reads a directory's file, strictly (H2), and checks every person in it. Backup checks a member with it.
func Parse(data []byte) error {
	var d directory
	return strictjson.Decode(data, &d)
}

// Count is how many persons a directory's file holds, read as Parse reads it.
func Count(data []byte) (int, error) {
	var d directory
	if err := strictjson.Decode(data, &d); err != nil {
		return 0, err
	}
	return len(d.Persons), nil
}

// load reads the directory at path. Not there, it is empty. There but not readable or not valid, it is an error that
// wraps ledger.ErrDamaged, and nothing may be written.
func load(path string) (*directory, error) {
	data, exists, err := ledger.ReadFile(path, MaxSize)
	if err != nil {
		return nil, err
	}
	if !exists {
		return &directory{Version: FormatVersion, Persons: []Person{}}, nil
	}
	var d directory
	if err := strictjson.Decode(data, &d); err != nil {
		return nil, ledger.Damaged(path, "%v", err)
	}
	return &d, nil
}

// save writes the directory the one safe way, after checking it as load would.
func save(path string, d *directory) error {
	if err := d.Validate(); err != nil {
		return fmt.Errorf("the directory would not be valid: %w", err)
	}
	data, err := json.MarshalIndent(d, "", " ")
	if err != nil {
		return err
	}
	if len(data) >= MaxSize {
		return errors.New("the directory would be too large")
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return err
	}
	return ledger.Write(path, append(data, '\n'))
}

func (d *directory) find(id string) *Person {
	for i := range d.Persons {
		if d.Persons[i].ID == id {
			return &d.Persons[i]
		}
	}
	return nil
}

// owners is the number of owners who are not disabled.
func (d *directory) owners() int {
	n := 0
	for _, p := range d.Persons {
		if p.Role == Owner && !p.Disabled {
			n++
		}
	}
	return n
}

// newID is a random 128-bit ID that no person of d has.
func (d *directory) newID() (string, error) {
	for range 8 {
		id, err := randomHex(16)
		if err != nil {
			return "", err
		}
		if d.find(id) == nil {
			return id, nil
		}
	}
	return "", errors.New("no free ID could be made")
}

func randomHex(n int) (string, error) {
	raw := make([]byte, n)
	if _, err := rand.Read(raw); err != nil {
		return "", err
	}
	return hex.EncodeToString(raw), nil
}

// Sessions ends the console sessions of a person: internal/auth fills it (auth.SessionsFor). It is called after a person
// is disabled or removed, changes role, or has a password or TOTP reset. Without it, it does nothing.
type Sessions interface {
	Revoke(person string) error
}

type noSessions struct{}

func (noSessions) Revoke(string) error { return nil }

// Store is the identity directory at Path, and the only way to it.
type Store struct {
	Path string
	// Origin gives this server's ID, recorded in each person added here.
	Origin   func() (string, error)
	Sessions Sessions
	// Programs finds the program of a request (internal/programs). Without it, every program is refused.
	Programs Programs
	Now      func() time.Time
	// at is the version the person a verb names must be at, 0 for any (At).
	at uint64
}

// At is the store for one verb on a person who must be at version, as if_version of the machine interface asks; 0 is any
// version. The verb compares it under the lock it writes under, so of two callers who saw the same version one wins, and the
// other gets ErrConflict with nothing changed.
func (s *Store) At(version uint64) *Store {
	c := *s
	c.at = version
	return &c
}

// person is the person id of dir, for a verb that names one: not there, ErrNotFound; not at the version asked for (At),
// ErrConflict.
func (s *Store) person(dir *directory, id string) (*Person, error) {
	p := dir.find(id)
	if p == nil {
		return nil, ErrNotFound
	}
	if s.at != 0 && s.at != p.Version {
		return nil, fmt.Errorf("%w: the person is at version %d", ErrConflict, p.Version)
	}
	return p, nil
}

// ErrSessions is a change that is saved, and after which sessions of the person could not be ended.
var ErrSessions = errors.New("the change is saved, but the sessions of the person could not be ended")

func (s *Store) now() time.Time {
	if s.Now != nil {
		return s.Now()
	}
	return time.Now()
}

// revoke ends every session of person id after a change of them that ended with saved, when that change is in place (Then).
// A store of sessions that the disk did not confirm has ended them for every reader, so that is no ErrSessions.
func (s *Store) revoke(id string, saved error) error {
	return Then(saved, func() error { return s.endSessions(id) })
}

func (s *Store) endSessions(id string) error {
	sessions := s.Sessions
	if sessions == nil {
		sessions = noSessions{}
	}
	err := sessions.Revoke(id)
	if err != nil && !errors.Is(err, ledger.ErrUnsynced) {
		return fmt.Errorf("%w: %w", ErrSessions, err)
	}
	return Unconfirmed(err)
}

// read runs fn on the directory after the check of verb for req. It writes nothing.
func (s *Store) read(req Request, verb string, fn func(*directory, Decision) error) error {
	d, err := load(s.Path)
	if err != nil {
		return err
	}
	decision, err := s.check(d, req, verb)
	if err != nil {
		return err
	}
	return fn(d, decision)
}

// write is read, under the directory's lock, then the directory saved when fn changed it and returned no error. The
// check runs on the directory as it is under the lock, so nothing decided before can be stale. While a restore is
// unfinished nothing is written (Settled). With an error that wraps ledger.ErrUnsynced the change is made (Then).
func (s *Store) write(req Request, verb string, fn func(*directory, Decision) error) error {
	if err := os.MkdirAll(filepath.Dir(s.Path), 0o700); err != nil {
		return err
	}
	unlock, err := lock(s.Path + ".lock")
	if err != nil {
		return err
	}
	defer unlock()
	d, err := load(s.Path)
	if err != nil {
		return err
	}
	decision, err := s.check(d, req, verb)
	if err != nil {
		return err
	}
	if err := s.Settled(); err != nil {
		return err
	}
	if err := fn(d, decision); err != nil {
		return err
	}
	return Unconfirmed(save(s.Path, d))
}

// changed marks p as changed: its version grows by one.
func changed(p *Person) { p.Version++ }

// CleanName is the name of a person or a program as it is kept: without spaces around it.
func CleanName(name string) (string, error) {
	name = strings.TrimSpace(name)
	if !utf8.ValidString(name) || !ValidName(name) {
		return "", fmt.Errorf("%w: a name is 1 to 64 characters, none a control character", ErrInvalid)
	}
	return name, nil
}

// Check is the one check, for a verb whose handler lives in another package of the core (internal/users): the
// directory as it is now, then check. That package calls it under its own lock, before its handler reads or writes
// anything, so a person disabled meanwhile can do nothing more there either. Nothing is written here.
func (s *Store) Check(req Request, verb string) (Decision, error) {
	d, err := load(s.Path)
	if err != nil {
		return Decision{}, err
	}
	return s.check(d, req, verb)
}

// Lookup is a person as the directory holds them now, for another package of the core that keeps a person's ID. A person who is not there is ErrNotFound.
func (s *Store) Lookup(id string) (View, error) {
	d, err := load(s.Path)
	if err != nil {
		return View{}, err
	}
	p := d.find(id)
	if p == nil {
		return View{}, ErrNotFound
	}
	return p.view(), nil
}
