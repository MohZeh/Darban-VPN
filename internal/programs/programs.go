// Package programs keeps the programs that use the machine interface (#134): what each is, what it may do, and the
// SHA-256 of its key. It answers who a key belongs to, and nothing here decides what a verb allows: internal/identity
// does, from the program this package finds for it.
//
// The store is one file, root's only (0600, programs.json beside the identity directory), read strictly (H2) and written
// on the ledger layer (H6): a file that is there and cannot be read refuses every program, and is never replaced by an
// empty one. A store that is not there is an empty one: no program exists until the owner makes it (H7).
//
// docs/design/program-access.md has the rules.
package programs

import (
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"sort"
	"strings"
	"time"

	"github.com/MohZeh/Darban-VPN/v2/internal/identity"
	"github.com/MohZeh/Darban-VPN/v2/internal/ledger"
	"github.com/MohZeh/Darban-VPN/v2/internal/strictjson"
)

const (
	// File is the name of the store, beside the identity directory.
	File = "programs.json"
	// FormatVersion is the version of the store's file.
	FormatVersion = 1
	// Max is how many programs a server holds.
	Max = 100
	// MaxUsers is the highest cap on the active users of a service.
	MaxUsers = 1_000_000
	// KeyPrefix begins every key, so one that went astray is known for what it is.
	KeyPrefix = "drbp_"

	// MaxSize is the most bytes the store's file may hold; a backup takes no larger one.
	MaxSize = 1 << 20

	keyBytes = 32
)

// program is one program as the file keeps it: the SHA-256 of its key, never the key.
type program struct {
	ID     string           `json:"id"`
	Name   string           `json:"name"`
	Kind   identity.Kind    `json:"kind"`
	Scopes []identity.Scope `json:"scopes"`
	Reach  identity.Reach   `json:"reach,omitempty"`
	// MaxUsers is the most active users a service may have: 0, or left out, is no cap.
	MaxUsers int    `json:"max_users,omitempty"`
	Disabled bool   `json:"disabled,omitempty"`
	Created  int64  `json:"created"`
	Key      string `json:"key_sha256"`
	// SSH are the program's SSH public keys, for the access remote (sshkeys.go). A file from before has none.
	SSH []sshKey `json:"ssh_keys,omitempty"`
}

type programsFile struct {
	Version  int       `json:"version"`
	Programs []program `json:"programs"`
}

var sha256Hex = regexp.MustCompile(`^[0-9a-f]{64}$`)

// Validate is called by strictjson on the file it decoded.
func (f *programsFile) Validate() error {
	if f.Version != FormatVersion {
		return fmt.Errorf("the programs have version %d, which this version does not know", f.Version)
	}
	if f.Programs == nil || len(f.Programs) > Max {
		return errors.New("no list of programs, or too long a one")
	}
	ids, keys, prints := map[string]bool{}, map[string]bool{}, map[string]bool{}
	for i, p := range f.Programs {
		switch {
		case !identity.ValidID(p.ID) || ids[p.ID]:
			return fmt.Errorf("program %d: no ID, or one twice", i+1)
		case !identity.ValidName(p.Name) || named(f.Programs[:i], p.Name):
			return fmt.Errorf("program %d: no name, or one twice", i+1)
		case !sha256Hex.MatchString(p.Key) || keys[p.Key]:
			return fmt.Errorf("program %d: no hash of a key, or one twice", i+1)
		case p.Created < 1:
			return fmt.Errorf("program %d: no time of creation", i+1)
		}
		if err := access(p.Kind, p.Scopes, p.Reach, p.MaxUsers); err != nil {
			return fmt.Errorf("program %d: %w", i+1, err)
		}
		if len(p.SSH) > MaxSSHKeys {
			return fmt.Errorf("program %d: more than %d SSH keys", i+1, MaxSSHKeys)
		}
		for j, k := range p.SSH {
			blob, _, err := k.blob()
			if err != nil {
				return fmt.Errorf("program %d, SSH key %d: %v", i+1, j+1, err)
			}
			// One key is one program's only, so the line it signs in with names one program.
			fp := Fingerprint(blob)
			if prints[fp] {
				return fmt.Errorf("program %d, SSH key %d: the key is there twice", i+1, j+1)
			}
			prints[fp] = true
			if k.Added < 1 {
				return fmt.Errorf("program %d, SSH key %d: no time it was added", i+1, j+1)
			}
		}
		ids[p.ID], keys[p.Key] = true, true
	}
	return nil
}

// named reports whether one of list has the name, in any letter case.
func named(list []program, name string) bool {
	return slices.ContainsFunc(list, func(p program) bool { return strings.EqualFold(p.Name, name) })
}

// access is the rule of a kind with its scopes, its reach and its cap on active users.
func access(kind identity.Kind, scopes []identity.Scope, reach identity.Reach, maxUsers int) error {
	if kind != identity.Service && kind != identity.Console {
		return fmt.Errorf("%w: a program is a service or a console", identity.ErrInvalid)
	}
	if len(scopes) == 0 {
		return fmt.Errorf("%w: a program has one scope or more", identity.ErrInvalid)
	}
	for i, sc := range scopes {
		if !slices.Contains(identity.Scopes, sc) || slices.Contains(scopes[:i], sc) {
			return fmt.Errorf("%w: %q is not a scope, or is there twice", identity.ErrInvalid, sc)
		}
	}
	switch {
	case kind == identity.Console && !slices.Contains(scopes, identity.ScopeRead):
		return fmt.Errorf("%w: a console has the scope read, which signing in needs", identity.ErrInvalid)
	case kind == identity.Console && reach != "":
		return fmt.Errorf("%w: a console has no reach: each person has their own role", identity.ErrInvalid)
	case kind == identity.Service && reach != identity.ReachOwn && reach != identity.ReachAll:
		return fmt.Errorf("%w: the reach of a service is own or all", identity.ErrInvalid)
	case kind == identity.Console && maxUsers != 0:
		return fmt.Errorf("%w: a console has no max_users: it has no users of its own", identity.ErrInvalid)
	case maxUsers < 0 || maxUsers > MaxUsers:
		return fmt.Errorf("%w: max_users is 0, for no cap, to %d", identity.ErrInvalid, MaxUsers)
	}
	return nil
}

// ordered is scopes in the order of identity.Scopes, so the same set is always written and shown the same.
func ordered(scopes []identity.Scope) []identity.Scope {
	out := []identity.Scope{}
	for _, sc := range identity.Scopes {
		if slices.Contains(scopes, sc) {
			out = append(out, sc)
		}
	}
	return out
}

func (p *program) known() identity.Program {
	return identity.Program{ID: p.ID, Name: p.Name, Kind: p.Kind, Scopes: slices.Clone(p.Scopes), Reach: p.Reach,
		Disabled: p.Disabled, MaxUsers: p.MaxUsers, Created: p.Created, Stamp: hash("stamp\x00" + p.Key)}
}

// Sessions ends the sessions opened through a console: internal/auth fills it.
type Sessions interface {
	RevokeProgram(program string) error
}

// Store is the programs of a server at Path. It is the identity directory's Programs.
type Store struct {
	Path     string
	Identity *identity.Store
	Sessions Sessions
	Now      func() time.Time
	// AuthorizedKeys is the key file of the account darban-api, written again after every change (sshkeys.go). Its
	// folder is there only while the access is remote; "" writes nothing.
	AuthorizedKeys string
}

// Open is the store beside the identity directory id, which then finds every program in it.
func Open(id *identity.Store) *Store {
	s := &Store{Path: filepath.Join(filepath.Dir(id.Path), File), Identity: id, AuthorizedKeys: DefaultAuthorizedKeys}
	id.Programs = s
	return s
}

func (s *Store) now() time.Time {
	if s.Now != nil {
		return s.Now()
	}
	return time.Now()
}

func hash(text string) string {
	sum := sha256.Sum256([]byte(text))
	return hex.EncodeToString(sum[:])
}

// newKey is a new key, and the hash that is kept of it.
func newKey() (string, string, error) {
	raw := make([]byte, keyBytes)
	if _, err := rand.Read(raw); err != nil {
		return "", "", err
	}
	key := KeyPrefix + base64.RawURLEncoding.EncodeToString(raw)
	return key, hash(key), nil
}

func (s *Store) load() (*programsFile, error) {
	data, exists, err := ledger.ReadFile(s.Path, MaxSize)
	if err != nil {
		return nil, err
	}
	if !exists {
		return &programsFile{Version: FormatVersion, Programs: []program{}}, nil
	}
	// Decoded from nothing: a key the file lacks must not read as the start of a new file (H6).
	f := &programsFile{}
	if err := strictjson.Decode(data, f); err != nil {
		return nil, ledger.Damaged(s.Path, "%v", err)
	}
	return f, nil
}

// Count is how many programs the store's file holds, read as the store reads it (H2): a backup checks its member with it.
// It holds the hashes of the keys and the SSH public keys, never a key.
func Count(data []byte) (int, error) {
	f := &programsFile{}
	if err := strictjson.Decode(data, f); err != nil {
		return 0, err
	}
	return len(f.Programs), nil
}

func (f *programsFile) find(id string) *program {
	for i := range f.Programs {
		if f.Programs[i].ID == id {
			return &f.Programs[i]
		}
	}
	return nil
}

// Find is the program of an ID as the store holds it now, disabled or not. It reads without the lock: a write replaces
// the whole file.
func (s *Store) Find(id string) (identity.Program, error) {
	f, err := s.load()
	if err != nil {
		return identity.Program{}, err
	}
	p := f.find(id)
	if p == nil {
		return identity.Program{}, identity.ErrProgramRefused
	}
	return p.known(), nil
}

// IDs are the IDs of every program, disabled or not: whether the ID in a user's file is a program's still. One read
// serves a whole page of users.
func (s *Store) IDs() (map[string]bool, error) {
	f, err := s.load()
	if err != nil {
		return nil, err
	}
	out := map[string]bool{}
	for _, p := range f.Programs {
		out[p.ID] = true
	}
	return out, nil
}

// ByKey is the program whose key is key. The hash of every program is compared, each in a time that does not depend on
// where they differ. A key of no program, and one of a program that is disabled, get the same answer.
func (s *Store) ByKey(key string) (identity.Program, error) {
	f, err := s.load()
	if err != nil {
		return identity.Program{}, err
	}
	sum, found := []byte(hash(key)), -1
	for i := range f.Programs {
		if subtle.ConstantTimeCompare([]byte(f.Programs[i].Key), sum) == 1 {
			found = i
		}
	}
	if found < 0 || f.Programs[found].Disabled {
		return identity.Program{}, identity.ErrProgramRefused
	}
	return f.Programs[found].known(), nil
}

// ErrSessions is a change that is saved, and after which the sessions opened through the program could not be ended.
var ErrSessions = errors.New("the change is saved, but the sessions opened through the program could not be ended")

// endSessions ends every session opened through the program id, outside the lock of the programs, after a change that is
// saved and ended with change. The error it returns holds change too. Sessions that ended, and that the disk did not
// confirm, are ended for every reader, so that is no ErrSessions.
func (s *Store) endSessions(id string, change error) error {
	if s.Sessions == nil {
		return change
	}
	err := s.Sessions.RevokeProgram(id)
	switch {
	case err == nil:
		return change
	case !errors.Is(err, ledger.ErrUnsynced):
		return errors.Join(change, fmt.Errorf("%w: %v", ErrSessions, err))
	case errors.Is(change, ledger.ErrUnsynced):
		return change // The same said twice.
	}
	return errors.Join(change, identity.Unconfirmed(err))
}

// saved reports whether a change was kept: no error, or one that came after it was saved.
func saved(err error) bool {
	return err == nil || errors.Is(err, ErrSSHKeys) || errors.Is(err, ledger.ErrUnsynced)
}

// write runs fn on the programs under their lock, after the check of verb for req, and saves them when it returns no
// error. A verb of "" is root's only: the SSH keys, which no verb of the interface reaches. After the save
// authorized_keys is written again, so a key of a program that was disabled or removed signs in no more; when that
// fails the change holds, and the error is ErrSSHKeys. It holds too with one that wraps ledger.ErrUnsynced (saved). While a restore is unfinished nothing is written
// (identity.Store.Settled).
func (s *Store) write(req identity.Request, verb string, fn func(*programsFile) error) error {
	if err := os.MkdirAll(filepath.Dir(s.Path), 0o700); err != nil {
		return err
	}
	unlock, err := lock(s.Path + ".lock")
	if err != nil {
		return err
	}
	defer unlock()
	if verb == "" {
		if req.Channel != identity.Root {
			return fmt.Errorf("%w: only root on the server manages SSH keys", identity.ErrForbidden)
		}
	} else if _, err := s.Identity.Check(req, verb); err != nil {
		return err
	}
	if err := s.Identity.Settled(); err != nil {
		return err
	}
	f, err := s.load()
	if err != nil {
		return err
	}
	if err := fn(f); err != nil {
		return err
	}
	if err := f.Validate(); err != nil {
		return fmt.Errorf("the programs would not be valid: %w", err)
	}
	data, err := json.MarshalIndent(f, "", " ")
	if err != nil {
		return err
	}
	// A write the disk did not confirm is in place too, so the keys follow it.
	return identity.Then(identity.Unconfirmed(ledger.Write(s.Path, append(data, '\n'))), func() error { return s.syncKeys(f) })
}

// change is a verb that changes one program. A program that is not there is not_found.
func (s *Store) change(req identity.Request, verb, id string, fn func(*program) error) (identity.Program, error) {
	var out identity.Program
	err := s.write(req, verb, func(f *programsFile) error {
		p := f.find(id)
		if p == nil {
			return identity.ErrNotFound
		}
		if err := fn(p); err != nil {
			return err
		}
		out = p.known()
		return nil
	})
	if !saved(err) {
		return identity.Program{}, err
	}
	return out, err
}

// List is the verb programs.list: every program, in the order of their names.
func (s *Store) List(req identity.Request) ([]identity.Program, error) {
	if _, err := s.Identity.Check(req, "programs.list"); err != nil {
		return nil, err
	}
	f, err := s.load()
	if err != nil {
		return nil, err
	}
	out := []identity.Program{}
	for i := range f.Programs {
		out = append(out, f.Programs[i].known())
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	return out, nil
}

// Get is the verb programs.get.
func (s *Store) Get(req identity.Request, id string) (identity.Program, error) {
	if _, err := s.Identity.Check(req, "programs.get"); err != nil {
		return identity.Program{}, err
	}
	p, err := s.Find(id)
	if errors.Is(err, identity.ErrProgramRefused) {
		err = identity.ErrNotFound
	}
	return p, err
}

// New is what programs.add is given. Kind never changes afterwards.
type New struct {
	Name   string
	Kind   identity.Kind
	Scopes []identity.Scope
	Reach  identity.Reach
	// MaxUsers is the cap on the active users of a service, 0 for none.
	MaxUsers int
}

// Add is the verb programs.add. It returns the program and its key, which is shown here once and not kept.
func (s *Store) Add(req identity.Request, in New) (identity.Program, string, error) {
	var out identity.Program
	var key string
	err := s.write(req, "programs.add", func(f *programsFile) error {
		name, err := identity.CleanName(in.Name)
		if err != nil {
			return err
		}
		if err := access(in.Kind, in.Scopes, in.Reach, in.MaxUsers); err != nil {
			return err
		}
		if len(f.Programs) >= Max {
			return fmt.Errorf("%w: a server holds at most %d programs", identity.ErrInvalid, Max)
		}
		if named(f.Programs, name) {
			return fmt.Errorf("%w: another program has the name", identity.ErrInvalid)
		}
		id, err := newID(f)
		if err != nil {
			return err
		}
		made, sum, err := newKey()
		if err != nil {
			return err
		}
		p := program{ID: id, Name: name, Kind: in.Kind, Scopes: ordered(in.Scopes), Reach: in.Reach, MaxUsers: in.MaxUsers,
			Created: s.now().Unix(), Key: sum}
		f.Programs = append(f.Programs, p)
		out, key = p.known(), made
		return nil
	})
	if !saved(err) {
		return identity.Program{}, "", err
	}
	return out, key, err
}

// newID is a random 128-bit ID. It is never used again: what a removed program made stays out of the reach of any later
// one.
func newID(f *programsFile) (string, error) {
	for range 8 {
		raw := make([]byte, 16)
		if _, err := rand.Read(raw); err != nil {
			return "", err
		}
		if id := hex.EncodeToString(raw); f.find(id) == nil {
			return id, nil
		}
	}
	return "", errors.New("no free ID could be made")
}

// SetAccess is the verb programs.set_access: the scopes, the reach and the cap on active users, each whole: 0 takes
// the cap away. A request under way keeps what it was admitted with; the next one has the new ones. A cap lower than the
// users the service has cuts nobody off: it refuses the next one.
func (s *Store) SetAccess(req identity.Request, id string, scopes []identity.Scope, reach identity.Reach, maxUsers int) (identity.Program, error) {
	return s.change(req, "programs.set_access", id, func(p *program) error {
		if err := access(p.Kind, scopes, reach, maxUsers); err != nil {
			return err
		}
		p.Scopes, p.Reach, p.MaxUsers = ordered(scopes), reach, maxUsers
		return nil
	})
}

// NewKey is the verb programs.new_key: the old key is of no use at once, and the sessions opened through the program
// end. With ErrSessions the new key holds, and is returned.
func (s *Store) NewKey(req identity.Request, id string) (identity.Program, string, error) {
	var key string
	p, err := s.change(req, "programs.new_key", id, func(p *program) error {
		made, sum, err := newKey()
		if err != nil {
			return err
		}
		key, p.Key = made, sum
		return nil
	})
	if !saved(err) {
		return identity.Program{}, "", err
	}
	return p, key, s.endSessions(id, err)
}

// Disable is the verb programs.disable: the program stays, its key is refused, and the sessions opened through it end.
// Disabling it again changes nothing, and ends what is still open.
func (s *Store) Disable(req identity.Request, id string) (identity.Program, error) {
	p, err := s.change(req, "programs.disable", id, func(p *program) error {
		p.Disabled = true
		return nil
	})
	if !saved(err) {
		return p, err
	}
	return p, s.endSessions(id, err)
}

// Enable is the verb programs.enable. The sessions from before it was disabled are ended first, so none comes back.
func (s *Store) Enable(req identity.Request, id string) (identity.Program, error) {
	now, err := s.Get(req, id)
	if err != nil {
		return identity.Program{}, err
	}
	if now.Disabled {
		if _, err := s.Identity.Check(req, "programs.enable"); err != nil {
			return identity.Program{}, err
		}
		// Before any session ends; the write below looks again, under the lock.
		if err := s.Identity.Settled(); err != nil {
			return identity.Program{}, err
		}
		// Sessions that ended and that the disk did not confirm are in the folder the write below syncs again.
		if s.Sessions != nil {
			if err := s.Sessions.RevokeProgram(id); err != nil && !errors.Is(err, ledger.ErrUnsynced) {
				return identity.Program{}, err
			}
		}
	}
	return s.change(req, "programs.enable", id, func(p *program) error {
		p.Disabled = false
		return nil
	})
}

// Remove is the verb programs.remove. No user is cut off: those it made become the server's own.
func (s *Store) Remove(req identity.Request, id string) error {
	err := s.write(req, "programs.remove", func(f *programsFile) error {
		for i := range f.Programs {
			if f.Programs[i].ID == id {
				f.Programs = slices.Delete(f.Programs, i, i+1)
				return nil
			}
		}
		return identity.ErrNotFound
	})
	if !saved(err) {
		return err
	}
	return s.endSessions(id, err)
}
