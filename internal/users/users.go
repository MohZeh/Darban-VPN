// Package users is the users of a server and their profiles (G20, #130): a user is whom the server serves, and
// a profile is the certificate of one of the user's devices. The number of profiles is the user's device limit.
//
// The store is one folder, root's only (/var/lib/darban/users): one file for each user, <ID>.json, holding the user
// and every profile of it, the plans in plans.json, and an index of which user holds each profile, profiles.index,
// that the core makes again from the users whenever it is not there. Each file is read strictly (H2), and written on
// the ledger layer of internal/ledger (H6): a temporary file beside it, synced, renamed over it, and the folder
// synced. A file that is there but cannot be read is left as it was, and is never replaced by an empty or new one.
// Writers take an exclusive lock on the folder's lock file, beside it, and the check of internal/identity runs under
// it, before anything is read for the verb (H3).
//
// The folder is made once, by Migrate, which makes every client the server has a user with one profile: until then
// there is no store, and nothing is written to one. docs/design/users-and-profiles.md has the rules.
package users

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
	"unicode"
	"unicode/utf8"

	"github.com/MohZeh/Darban-VPN/v2/internal/identity"
	"github.com/MohZeh/Darban-VPN/v2/internal/ledger"
	"github.com/MohZeh/Darban-VPN/v2/internal/strictjson"
)

// FormatVersion is the version of the files of the store. A backup records it (backup.Stores.Users).
//
// Format 3 names the program whose user it is in program, where it was owner, and keeps the references of the requests
// that changed the user (#134). Format 2 took the engine from the user and gave what only OpenVPN has a part of its own in
// the profile (#228). Formats 1 and 2 were only ever written by builds between two releases, so a store of one is refused
// and left as it is, never converted.
const FormatVersion = 3

// Engine is the VPN engine of every profile today, and the only one the store takes. A user has none, so that one user
// could hold profiles of two engines. docs/design/core-boundary.md says what a second engine must bring.
const Engine = "openvpn"

// The limits of the store.
const (
	// MaxRecord is the most bytes of one user's file: room for MaxProfiles profiles with the longest names and for
	// MaxReferences references together (TestAFullUserFits). It stays below strictjson.MaxSize.
	MaxRecord = 768 << 10
	// MaxProfiles is the most profiles a user has, removed ones included.
	MaxProfiles = 500
	// MaxPlansFile is the most bytes of plans.json: about 4,000 plans.
	MaxPlansFile = 1 << 20
	// MaxIndex is the most bytes of profiles.index: about 250,000 profiles.
	MaxIndex = 16 << 20
	// MaxVolume is the largest volume limit, in bytes: 1 EiB.
	MaxVolume = 1 << 60
	// MaxDays is the longest duration, in days.
	MaxDays = 36500
)

// The states of a user. A user whose days have ended stays in theirs: Ended says it, from the time.
const (
	Active    = "active"
	Suspended = "suspended"
)

// The states of a profile. A revoked profile's certificate is revoked, and the profile stays listed as revoked; a
// removed one is revoked too, and hidden from every list. Both keep counting usage until the end of the period (G21).
const (
	ProfileActive  = "active"
	ProfileRevoked = "revoked"
	ProfileRemoved = "removed"
)

// The volume resets: never, or every 30 days from the user's start.
const (
	ResetNever = "never"
	Reset30    = "30d"
)

// The starts of a user's duration: StartFirst waits for the first accepted connection, which Connected records once in
// Started; StartAt has its start in Started already, the time of creation or one the owner set.
const (
	StartFirst = "first"
	StartAt    = "at"
)

// Errors of the store; the refusals of the check are those of internal/identity.
var (
	// ErrNoStore is a verb that writes, before Migrate made the store.
	ErrNoStore = errors.New("no_store")
	// ErrInUse is a profile another user holds already.
	ErrInUse = errors.New("in_use")
)

// User is one user's file. ID is random and global; nothing is ever found or merged by name (H5).
type User struct {
	Format int    `json:"format"`
	ID     string `json:"id"`
	Name   string `json:"name"`
	// Program is the ID of the service whose user it is, or "" for the server's own. A service that reaches only its own
	// users reaches those with its ID here (reaches). It is the one that made the user (Create), until the owner gives
	// them to another (Assign). One whose program is gone is the server's own: IDs are never used again.
	Program string `json:"program,omitempty"`
	Status  string `json:"status"`
	Version uint64 `json:"version"`
	Created int64  `json:"created"`
	// Plan is the base plan the user was made from, or last renewed from, if any: it gave the defaults below, which may
	// differ from it now.
	Plan string `json:"plan,omitempty"`
	// Volume is the bytes the user may move, download and upload together; 0 is no limit.
	Volume uint64 `json:"volume"`
	Reset  string `json:"reset"`
	// Duration is in days from the start; 0 is no limit.
	Duration int    `json:"duration"`
	Start    string `json:"start"`
	// Started is when the duration started, in seconds since the epoch: 0 while Start is StartFirst and the user has
	// not connected yet since they were given days. With no duration no connection is recorded (Connected).
	Started  int64     `json:"started,omitempty"`
	Profiles []Profile `json:"profiles"`
	// References are the last requests that named a reference and changed the user, the oldest first (reference.go).
	References []Reference `json:"references,omitempty"`
	// Renewal is the last renewal, nil for a user who was never renewed (renew.go).
	Renewal *Renewal `json:"renewal,omitempty"`
}

// Profile is one certificate of a user. Its ID is the common name of the certificate (G5): there is no other.
type Profile struct {
	ID      string `json:"id"`
	Name    string `json:"name"`
	Engine  string `json:"engine"`
	Status  string `json:"status"`
	Created int64  `json:"created"`
	// Revoked is when the profile was revoked or removed; 0 while it is active.
	Revoked int64 `json:"revoked,omitempty"`
	// OpenVPN is what only a profile of OpenVPN has, and nil when there is nothing to say. It is never changed once the
	// profile is made, so copies of the profile may share it.
	OpenVPN *OpenVPN `json:"openvpn,omitempty"`
}

// OpenVPN is the part of a profile that only OpenVPN has. CAID is the CA that issued the certificate (internal/cafile);
// a client made before v2.0 has none, and so no such part.
type OpenVPN struct {
	CAID string `json:"ca_id"`
}

// openVPN is the part of a profile whose certificate the CA caID issued: nil for "".
func openVPN(caID string) *OpenVPN {
	if caID == "" {
		return nil
	}
	return &OpenVPN{CAID: caID}
}

// CAID is the CA that issued the profile's certificate, or "" when that is not known.
func (p *Profile) CAID() string {
	if p.OpenVPN == nil {
		return ""
	}
	return p.OpenVPN.CAID
}

var (
	hexID     = regexp.MustCompile(`^[0-9a-f]{32}$`)
	caIDText  = regexp.MustCompile(`^[0-9a-f]{64}$`)
	userFile  = regexp.MustCompile(`^([0-9a-f]{32})\.json$`)
	errFormat = errors.New("the format is not one this version knows")
)

// ValidID reports whether id has the shape of a user's or a plan's ID: 128 random bits as 32 hexadecimal digits.
func ValidID(id string) bool { return hexID.MatchString(id) }

// ValidName reports whether name can name a user, a profile or a plan: 1 to 64 characters of any script, none a
// control character, so none is ever a line break or a carriage return.
func ValidName(name string) bool { return utf8.ValidString(name) && ledger.NameText.MatchString(name) }

// Validate is called by strictjson on the user it decoded, so what was checked is what is used.
func (u *User) Validate() error {
	switch {
	case u.Format != FormatVersion:
		return errFormat
	case !ValidID(u.ID):
		return errors.New("the ID is not 32 hexadecimal digits")
	case !ValidName(u.Name):
		return errors.New("the name is not valid")
	case u.Program != "" && !identity.ValidID(u.Program):
		return errors.New("the program is not an ID")
	case u.Status != Active && u.Status != Suspended:
		return fmt.Errorf("%q is not a state of a user", u.Status)
	case u.Version < 1 || u.Created < 1:
		return errors.New("no version or no time of creation")
	case u.Plan != "" && !ValidID(u.Plan):
		return errors.New("the plan is not a plan's ID")
	case u.Volume > MaxVolume:
		return errors.New("the volume is too large")
	case u.Reset != ResetNever && u.Reset != Reset30:
		return fmt.Errorf("%q is not a reset", u.Reset)
	case u.Duration < 0 || u.Duration > MaxDays:
		return errors.New("the duration is out of range")
	case u.Start != StartFirst && u.Start != StartAt:
		return fmt.Errorf("%q is not a start", u.Start)
	case u.Started < 0 || u.Start == StartAt && u.Started < 1:
		return errors.New("the start has no time")
	case u.Profiles == nil:
		return errors.New("no list of profiles")
	case len(u.Profiles) > MaxProfiles:
		return fmt.Errorf("more than %d profiles", MaxProfiles)
	}
	ids, names := map[string]bool{}, map[string]bool{}
	for i := range u.Profiles {
		p := &u.Profiles[i]
		if err := p.valid(); err != nil {
			return fmt.Errorf("profile %d: %w", i+1, err)
		}
		if ids[p.ID] {
			return fmt.Errorf("profile %d: the ID %s appears twice", i+1, p.ID)
		}
		ids[p.ID] = true
		if names[strings.ToLower(p.Name)] {
			return fmt.Errorf("profile %d: another profile of the user has the name", i+1)
		}
		names[strings.ToLower(p.Name)] = true
	}
	if u.Renewal != nil {
		if err := u.Renewal.valid(); err != nil {
			return err
		}
	}
	return validReferences(u.References)
}

func (p *Profile) valid() error {
	switch {
	case !ledger.ValidID(p.ID):
		return errors.New("the ID is not a common name")
	case !ValidName(p.Name):
		return errors.New("the name is not valid")
	case p.OpenVPN != nil && p.Engine != Engine:
		return fmt.Errorf("the part openvpn is in a profile of the engine %q", p.Engine)
	case p.Engine != Engine:
		return fmt.Errorf("%q is not an engine", p.Engine)
	case p.OpenVPN != nil && !caIDText.MatchString(p.OpenVPN.CAID):
		return errors.New("the CA is not a CA's ID")
	case p.Status != ProfileActive && p.Status != ProfileRevoked && p.Status != ProfileRemoved:
		return fmt.Errorf("%q is not a state of a profile", p.Status)
	case p.Created < 1 || p.Revoked < 0:
		return errors.New("no time of creation")
	case (p.Status == ProfileActive) != (p.Revoked == 0):
		return errors.New("the time of revocation does not match the state")
	}
	return nil
}

// ParseUser reads a user's file, strictly (H2), and checks it. Backup checks a member with it.
func ParseUser(data []byte) error {
	var u User
	return decodeUser(data, &u)
}

// decodeUser reads a user's file, strictly. Of a file of another format it says so, rather than name the first key that
// this format does not have.
func decodeUser(data []byte, u *User) error {
	err := strictjson.Decode(data, u)
	if err == nil {
		return nil
	}
	if other := otherFormat(data); other != nil {
		return other
	}
	return err
}

// otherFormat is the error of a file of the store whose format is another than this version's, and nil for any other
// file. It only chooses the words: nothing it reads is ever used.
func otherFormat(data []byte) error {
	var f struct {
		Format int `json:"format"`
	}
	if json.Unmarshal(data, &f) != nil || f.Format < 1 || f.Format == FormatVersion {
		return nil
	}
	return fmt.Errorf("it is of format %d, and this version reads only format %d", f.Format, FormatVersion)
}

// UserFile reports whether name is the name of a user's file in the store, and the user's ID.
func UserFile(name string) (string, bool) {
	m := userFile.FindStringSubmatch(name)
	if m == nil {
		return "", false
	}
	return m[1], true
}

// Store is the users' folder Dir, and the only way to it.
type Store struct {
	Dir string
	// Identity is the identity directory: the check of every verb, run before its handler.
	Identity *identity.Store
	// Shares is the folder of the profiles kept on the server, whose records give the share IDs users.list searches
	// (internal/ledger, share); "" searches none.
	Shares string
	Now    func() time.Time
	// at is the version the user or the plan a verb names must be at, 0 for any (At).
	at uint64
}

// At is the store for one verb on a user or a plan that must be at version, as if_version of the machine interface asks; 0 is
// any version. The verb compares it under the lock it writes under, so of two callers who saw the same version one wins, and
// the other gets identity.ErrConflict with nothing changed. It is compared only once the caller is known to reach the object.
func (s *Store) At(version uint64) *Store {
	c := *s
	c.at = version
	return &c
}

// wanted is the precondition of At, for an object (a user, a plan) that is at version now.
func (s *Store) wanted(what string, now uint64) error {
	if s.at != 0 && s.at != now {
		return fmt.Errorf("%w: the %s is at version %d", identity.ErrConflict, what, now)
	}
	return nil
}

func (s *Store) now() int64 {
	if s.Now != nil {
		return s.Now().Unix()
	}
	return time.Now().Unix()
}

func (s *Store) userPath(id string) string { return filepath.Join(s.Dir, id+".json") }
func (s *Store) lockPath() string          { return filepath.Clean(s.Dir) + ".lock" }

// exists reports whether the store was made. One that cannot be looked at is an error.
func (s *Store) exists() (bool, error) {
	info, err := os.Lstat(s.Dir)
	if errors.Is(err, os.ErrNotExist) {
		return false, nil
	}
	if err != nil {
		return false, ledger.Damaged(s.Dir, "%v", err)
	}
	if !info.IsDir() {
		return false, ledger.Damaged(s.Dir, "not a folder")
	}
	return true, nil
}

// readUser reads the user id. Not there, it is ErrNotFound. There but not readable or not valid, it is an error that
// wraps ledger.ErrDamaged, and nothing may be written for it.
func (s *Store) readUser(id string) (*User, error) {
	if !ValidID(id) {
		return nil, identity.ErrNotFound
	}
	path := s.userPath(id)
	data, exists, err := ledger.ReadFile(path, MaxRecord)
	if err != nil {
		return nil, err
	}
	if !exists {
		return nil, identity.ErrNotFound
	}
	var u User
	if err := decodeUser(data, &u); err != nil {
		return nil, ledger.Damaged(path, "%v", err)
	}
	if u.ID != id {
		return nil, ledger.Damaged(path, "it holds another user")
	}
	return &u, nil
}

// encodeUser is a user's file, checked as readUser would check it.
func encodeUser(u *User) ([]byte, error) {
	if err := u.Validate(); err != nil {
		return nil, fmt.Errorf("the user would not be valid: %w", err)
	}
	data, err := json.Marshal(u)
	if err != nil {
		return nil, err
	}
	if len(data) >= MaxRecord {
		return nil, errors.New("the user would be too large")
	}
	return append(data, '\n'), nil
}

// writeUser writes a user's file the one safe way.
func (s *Store) writeUser(u *User) error {
	data, err := encodeUser(u)
	if err != nil {
		return err
	}
	return ledger.Write(s.userPath(u.ID), data)
}

// userIDs are the IDs of the users' files in the store, sorted.
func (s *Store) userIDs() ([]string, error) {
	entries, err := os.ReadDir(s.Dir)
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, ledger.Damaged(s.Dir, "%v", err)
	}
	var ids []string
	for _, e := range entries {
		if id, ok := UserFile(e.Name()); ok {
			ids = append(ids, id)
		}
	}
	return ids, nil
}

// checkFormat refuses, as a whole, a store that another format was written in: its first user says which, or its plans
// when it has no user. Without it every user of such a store would look damaged, and a new user would be written next to
// them. Nothing is changed. A first file that cannot be read for another reason is for its own reader to refuse.
func (s *Store) checkFormat() error {
	ids, err := s.userIDs()
	if err != nil {
		return err
	}
	path, most := s.plansPath(), int64(MaxPlansFile)
	if len(ids) > 0 {
		path, most = s.userPath(ids[0]), MaxRecord
	}
	data, _, err := ledger.ReadFile(path, most)
	if err != nil {
		return nil
	}
	if other := otherFormat(data); other != nil {
		return ledger.Damaged(path, "%v; the users are left as they are", other)
	}
	return nil
}

// all reads every user of the store, side by side. A user whose file cannot be read is not in users: its ID is in
// damaged, in order. A store of another format is an error (checkFormat).
func (s *Store) all() (users []*User, damaged []string, err error) {
	if err := s.checkFormat(); err != nil {
		return nil, nil, err
	}
	ids, err := s.userIDs()
	if err != nil {
		return nil, nil, err
	}
	got := make([]*User, len(ids))
	work := make(chan int)
	done := make(chan struct{})
	workers := min(16, len(ids))
	for range workers {
		go func() {
			for i := range work {
				got[i], _ = s.readUser(ids[i])
			}
			done <- struct{}{}
		}()
	}
	for i := range ids {
		work <- i
	}
	close(work)
	for range workers {
		<-done
	}
	for i, u := range got {
		if u == nil {
			damaged = append(damaged, ids[i])
		} else {
			users = append(users, u)
		}
	}
	return users, damaged, nil
}

// newID is a random 128-bit ID; taken says whether one is in use already.
func newID(taken func(string) bool) (string, error) {
	for range 8 {
		raw := make([]byte, 16)
		if _, err := rand.Read(raw); err != nil {
			return "", err
		}
		if id := hex.EncodeToString(raw); !taken(id) {
			return id, nil
		}
	}
	return "", errors.New("no free ID could be made")
}

// cleanName is a name as it is kept: without spaces around it. One with a line break, a carriage return or any other
// control character is refused, so a name never reaches a line of a profile or of any record.
func cleanName(name string) (string, error) {
	// Refused before the spaces are trimmed, so "x\n" is never kept as "x".
	if strings.ContainsFunc(name, unicode.IsControl) {
		return "", fmt.Errorf("%w: a name holds a line break or another control character", identity.ErrInvalid)
	}
	name = strings.TrimSpace(name)
	if !ValidName(name) {
		return "", fmt.Errorf("%w: a name is 1 to 64 characters, none a control character", identity.ErrInvalid)
	}
	return name, nil
}

// changed marks u as changed: its version grows by one.
func changed(u *User) { u.Version++ }
