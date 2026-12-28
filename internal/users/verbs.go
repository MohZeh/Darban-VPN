package users

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"unicode"

	"github.com/MohZeh/Darban-VPN/v2/internal/identity"
	"github.com/MohZeh/Darban-VPN/v2/internal/ledger"
)

// read runs fn after the check of verb for req (H3). It writes nothing.
func (s *Store) read(req identity.Request, verb string, fn func(identity.Decision) error) error {
	d, err := s.Identity.Check(req, verb)
	if err != nil {
		return err
	}
	return fn(d)
}

// write is read under the store's lock: the check runs on the directory as it is under the lock, so nothing decided
// before can be stale. A store Migrate has not made is ErrNoStore, one of another format is refused, and nothing is
// written.
func (s *Store) write(req identity.Request, verb string, fn func(identity.Decision) error) error {
	if err := os.MkdirAll(filepath.Dir(filepath.Clean(s.Dir)), 0o700); err != nil {
		return err
	}
	unlock, err := lock(s.lockPath())
	if err != nil {
		return err
	}
	defer unlock()
	d, err := s.Identity.Check(req, verb)
	if err != nil {
		return err
	}
	made, err := s.exists()
	if err != nil {
		return err
	}
	if !made {
		return ErrNoStore
	}
	if err := s.checkFormat(); err != nil {
		return err
	}
	return fn(d)
}

// reaches reports whether the decision reaches u: every user, or only those of the service that asks.
func reaches(d identity.Decision, u *User) bool { return d.Reaches(u.Program) }

// user reads the user id for the decision. One it does not reach is not_found, as one that is not there (H5): the
// answer is the same whatever the ID, so no rule relies on an ID being hard to guess.
func (s *Store) user(d identity.Decision, id string) (*User, error) {
	u, err := s.reached(d, id)
	if err != nil {
		return nil, err
	}
	return u, s.wanted("user", u.Version)
}

// reached is user, whatever version the caller asked for.
func (s *Store) reached(d identity.Decision, id string) (*User, error) {
	u, err := s.readUser(id)
	if err != nil {
		return nil, err
	}
	if !reaches(d, u) {
		return nil, identity.ErrNotFound
	}
	return u, nil
}

// Allowed is the check of verb for req, and, for a user, whether the caller reaches them, without writing anything.
// A caller that must act before the store records it, as one that issues a certificate before profiles.add, asks
// this first; the verb itself checks again under the lock.
func (s *Store) Allowed(req identity.Request, verb, user string) error {
	return s.read(req, verb, func(d identity.Decision) error {
		if user == "" {
			return nil
		}
		_, err := s.user(d, user)
		return err
	})
}

// UserView is a user as the verbs show them: without their removed profiles, and without their references, which only the
// store's own checks read. Program is the ID in the user's file, also when that program is gone: the machine interface
// leaves such a one out.
type UserView struct {
	ID       string `json:"id"`
	Name     string `json:"name"`
	Status   string `json:"status"`
	Version  uint64 `json:"version"`
	Created  int64  `json:"created"`
	Plan     string `json:"plan,omitempty"`
	Volume   uint64 `json:"volume"`
	Reset    string `json:"reset"`
	Duration int    `json:"duration"`
	Start    string `json:"start"`
	Started  int64  `json:"started,omitempty"`
	// Ends is when the days end, 0 with no limit and while they wait for the first connection.
	Ends int64 `json:"ends,omitempty"`
	// Used are the bytes that count now, nil when the file of the user's usage cannot be read. Left is what a volume limit
	// leaves, nil without one, and UsedUp says that it is nothing. Resets is when the count starts again, 0 for never.
	Used   *uint64 `json:"used"`
	Left   *uint64 `json:"left,omitempty"`
	UsedUp bool    `json:"used_up,omitempty"`
	Resets int64   `json:"resets,omitempty"`
	// Carried is what the last renewal carried over that counts beside Volume now, in the first period only; Left has it in
	// it. Renewal is that renewal.
	Carried  uint64       `json:"carried,omitempty"`
	Renewal  *RenewalView `json:"renewal,omitempty"`
	Program  string       `json:"program,omitempty"`
	Profiles []Profile    `json:"profiles"`
}

func (u *User) view() UserView {
	v := UserView{ID: u.ID, Name: u.Name, Status: u.Status, Version: u.Version,
		Created: u.Created, Plan: u.Plan, Volume: u.Volume, Reset: u.Reset, Duration: u.Duration, Start: u.Start,
		Started: u.Started, Ends: u.Ends(), Program: u.Program, Profiles: []Profile{}}
	if r := u.Renewal; r != nil {
		v.Renewal = &RenewalView{Time: r.Time, Remaining: r.Remaining, Days: r.Days, Volume: r.Volume}
	}
	for _, p := range u.Profiles {
		if p.Status != ProfileRemoved {
			v.Profiles = append(v.Profiles, p)
		}
	}
	return v
}

// Query is what users.list is asked: a search, a state, and a page.
type Query struct {
	// Search is a user's ID, part of a user's name in any letter case, a profile's ID, or a share's ID; "" is all.
	Search string
	// Status is Active or Suspended; "" is both.
	Status string
	// Program is the ID of the program whose users are asked for, "" for every one. A program that is gone has its ID in
	// its users' files still, so they are found by it.
	Program string
	// Page counts from 1; PerPage is at most MaxPerPage, and 0 is DefaultPerPage.
	Page, PerPage int
}

// The sizes of a page of users.list.
const (
	DefaultPerPage = 50
	MaxPerPage     = 500
)

// Page is the answer of users.list: the users of the page, in the order of their names, then of their IDs, and how
// many there are in all. Damaged are the users whose files cannot be read, by ID: listed only for a decision that
// reaches every user, since nobody can tell whose they are.
type Page struct {
	Users   []UserView `json:"users"`
	Total   int        `json:"total"`
	Page    int        `json:"page"`
	Pages   int        `json:"pages"`
	Damaged []string   `json:"damaged,omitempty"`
}

// List is the verb users.list. Ownership limits it: a caller who reaches only their own users finds no other, whatever
// they search for.
func (s *Store) List(req identity.Request, q Query) (Page, error) {
	if q.Status != "" && q.Status != Active && q.Status != Suspended {
		return Page{}, fmt.Errorf("%w: %q is not a state of a user", identity.ErrInvalid, q.Status)
	}
	if q.Program != "" && !identity.ValidID(q.Program) {
		return Page{}, fmt.Errorf("%w: not a program's ID", identity.ErrInvalid)
	}
	if q.PerPage == 0 {
		q.PerPage = DefaultPerPage
	}
	if q.Page < 1 || q.PerPage < 1 || q.PerPage > MaxPerPage {
		return Page{}, fmt.Errorf("%w: a page counts from 1, with 1 to %d users", identity.ErrInvalid, MaxPerPage)
	}
	q.Search = strings.TrimSpace(q.Search)
	if len(q.Search) > 256 || strings.ContainsFunc(q.Search, unicode.IsControl) {
		return Page{}, fmt.Errorf("%w: a search is at most 256 bytes, none a control character", identity.ErrInvalid)
	}
	var out Page
	err := s.read(req, "users.list", func(d identity.Decision) error {
		var err error
		out, err = s.list(d, q)
		return err
	})
	return out, err
}

// list is the page q asks for, of the users the decision reaches. List has checked q.
func (s *Store) list(d identity.Decision, q Query) (Page, error) {
	users, damaged, err := s.all()
	if err != nil {
		return Page{}, err
	}
	match := func(*User) bool { return true }
	if q.Search != "" {
		match = s.matcher(q.Search)
	}
	var found []UserView
	of := map[string]*User{}
	for _, u := range users {
		if reaches(d, u) && (q.Status == "" || u.Status == q.Status) && (q.Program == "" || u.Program == q.Program) && match(u) {
			found = append(found, u.view())
			of[u.ID] = u
		}
	}
	sort.Slice(found, func(i, j int) bool {
		if found[i].Name != found[j].Name {
			return found[i].Name < found[j].Name
		}
		return found[i].ID < found[j].ID
	})
	out := Page{Total: len(found), Page: q.Page, Pages: (len(found) + q.PerPage - 1) / q.PerPage}
	from := len(found)
	if q.Page <= out.Pages {
		from = (q.Page - 1) * q.PerPage
	}
	out.Users = append([]UserView{}, found[from:min(from+q.PerPage, len(found))]...)
	// The usage of the users of the page only.
	each(len(out.Users), func(i int) { s.meter(&out.Users[i], of[out.Users[i].ID]) })
	if d.Access == identity.All {
		out.Damaged = damaged
	}
	return out, nil
}

// matcher is the test of a search: the user's ID, part of the name in any letter case, a profile's ID, or the ID of
// a share, which names the profile it was made for (internal/ledger, share).
func (s *Store) matcher(search string) func(*User) bool {
	lower := strings.ToLower(search)
	profile := ""
	if s.Shares != "" && len(search) == 16 && strings.Trim(lower, "0123456789abcdef") == "" {
		profile = s.shareProfile(lower)
	}
	return func(u *User) bool {
		if u.ID == lower || strings.Contains(strings.ToLower(u.Name), lower) {
			return true
		}
		for _, p := range u.Profiles {
			if p.Status != ProfileRemoved && (p.ID == search || p.ID == profile) {
				return true
			}
		}
		return false
	}
}

// shareProfile is the profile a share was made for, from the records of the files kept on the server: "" for none.
// A record that cannot be read names none.
func (s *Store) shareProfile(share string) string {
	paths, _ := filepath.Glob(filepath.Join(s.Shares, "*.share"))
	for _, record := range paths {
		name := strings.TrimSuffix(filepath.Base(record), ".share")
		if !ledger.ValidID(name) {
			continue
		}
		sh, state, err := ledger.ReadShare(filepath.Join(s.Shares, name+".ovpn"))
		if err == nil && state == ledger.ShareOK && sh.ID == share {
			return name
		}
	}
	return ""
}

// Get is the verb users.get.
func (s *Store) Get(req identity.Request, id string) (UserView, error) {
	var out UserView
	err := s.read(req, "users.get", func(d identity.Decision) error {
		u, err := s.user(d, id)
		if err != nil {
			return err
		}
		out = s.view(u)
		return nil
	})
	return out, err
}

// NewProfile is a profile of NewUser or of AddProfile: the common name of a certificate the engine has issued already,
// the CA that issued it, and a name, "" for the next of P1, P2...
type NewProfile struct {
	ID, CAID, Name string
}

// NewUser is what users.create is given. Plan is "" or a base plan, whose values the user starts with.
type NewUser struct {
	Name, Plan string
	Profiles   []NewProfile
	// Limits given by value, which win over the plan's: nil, or "" for Reset and Start, is not given. Start is
	// StartFirst or StartCreated.
	Volume       *uint64
	Duration     *int
	Reset, Start string
	// Reference makes the request act once (reference.go), "" for none. Digest is the digest of the whole request when it
	// asks for more than is here (CreateDigest), "" to take it from what is here; ProfileName is then the name asked for
	// the first profile, while its certificate is not issued yet (CheckCreate).
	Reference, Digest, ProfileName string
}

// Create is the verb users.create: a user with its profiles, each the certificate of one device. One that a service
// makes belongs to it; any other is the server's own.
// With a reference that made a user before, nothing is written, and the user is that one, as they are now.
func (s *Store) Create(req identity.Request, in NewUser) (UserView, error) {
	var out UserView
	name, err := cleanName(in.Name)
	if err != nil {
		return out, err
	}
	err = s.write(req, "users.create", func(d identity.Decision) error {
		now := s.now()
		if made, err := s.created(d, in.named()); err != nil || made != nil {
			if made != nil {
				out = s.view(made)
			}
			return err
		}
		u, err := s.newUser(d, name, in, now)
		if err != nil {
			return err
		}
		ix, _, err := s.loadIndex()
		if err != nil {
			return err
		}
		if u.ID, err = newID(func(id string) bool {
			_, err := os.Lstat(s.userPath(id))
			return err == nil
		}); err != nil {
			return err
		}
		for _, p := range in.Profiles {
			if err := s.addProfile(ix, u, p, now); err != nil {
				return err
			}
		}
		if err := s.room(d, u, false, now); err != nil {
			return err
		}
		in.named().keep(d, u, now)
		// The index first, then the user's file: the index never lacks a profile a user holds.
		if err := s.saveIndex(ix); err != nil {
			return err
		}
		if err := s.writeUser(u); err != nil {
			return err
		}
		out = s.view(u)
		return nil
	})
	return out, err
}

// newUser is the user Create writes, without its ID and profiles, after every check: the plan, and the limits given by
// value. It writes nothing.
func (s *Store) newUser(d identity.Decision, name string, in NewUser, now int64) (*User, error) {
	u := &User{Format: FormatVersion, Name: name, Status: Active, Version: 1, Created: now, Reset: ResetNever, Start: StartFirst,
		Program: askedBy(d), Profiles: []Profile{}}
	if in.Plan != "" {
		plan, err := s.plan(in.Plan)
		if err != nil {
			return nil, err
		}
		if err := plan.onto(u, now); err != nil {
			return nil, err
		}
	}
	if err := in.applyLimits(u, now); err != nil {
		return nil, err
	}
	return u, nil
}

// onto gives u the values of the base plan p, with now for a start at the creation.
func (p *Plan) onto(u *User, now int64) error {
	if p.Kind != Base {
		return fmt.Errorf("%w: a user is made or renewed from a base plan, not an add-on", identity.ErrInvalid)
	}
	u.Plan, u.Volume, u.Duration, u.Reset = p.ID, p.Volume, p.Duration, p.Reset
	u.Start, u.Started = StartFirst, 0
	if p.Start == StartCreated {
		u.Start, u.Started = StartAt, now
	}
	return nil
}

// CheckCreate runs every check of Create, under the store's lock, and writes nothing: a caller that issues a
// certificate before it makes the user asks it first, so a plan or a limit the store refuses stops it before anything is
// issued. So does the cap of a service, and a reference that was used. Create checks them again. When the reference made a
// user before, again is their ID, and nothing is to be issued.
func (s *Store) CheckCreate(req identity.Request, in NewUser) (again string, err error) {
	name, err := cleanName(in.Name)
	if err != nil {
		return "", err
	}
	err = s.write(req, "users.create", func(d identity.Decision) error {
		made, err := s.created(d, in.named())
		if err != nil {
			return err
		}
		if made != nil {
			again = made.ID
			return nil
		}
		now := s.now()
		u, err := s.newUser(d, name, in, now)
		if err != nil {
			return err
		}
		return s.room(d, with(u, 1), false, now)
	})
	return again, err
}

// applyLimits puts the limits given by value on a new user, after those of its plan. Each is checked as the verb that
// sets it later checks it, so a user is never made with a value the owner could not set.
func (in NewUser) applyLimits(u *User, now int64) error {
	if in.Volume != nil {
		if *in.Volume > MaxVolume {
			return fmt.Errorf("%w: a volume is at most %d bytes", identity.ErrInvalid, uint64(MaxVolume))
		}
		u.Volume = *in.Volume
	}
	if in.Duration != nil {
		if *in.Duration < 0 || *in.Duration > MaxDays {
			return fmt.Errorf("%w: a duration is 0 to %d days", identity.ErrInvalid, MaxDays)
		}
		u.Duration = *in.Duration
	}
	switch in.Reset {
	case "":
	case ResetNever, Reset30:
		u.Reset = in.Reset
	default:
		return fmt.Errorf("%w: %q is not a reset", identity.ErrInvalid, in.Reset)
	}
	switch in.Start {
	case "":
	case StartFirst:
		u.Start, u.Started = StartFirst, 0
	case StartCreated:
		u.Start, u.Started = StartAt, now
	default:
		return fmt.Errorf("%w: %q is not a start", identity.ErrInvalid, in.Start)
	}
	return nil
}

// addProfile gives u one more profile, after checking that no user holds it, and puts it in ix.
func (s *Store) addProfile(ix index, u *User, in NewProfile, now int64) error {
	if !ledger.ValidID(in.ID) {
		return fmt.Errorf("%w: %q is not the common name of a certificate", identity.ErrInvalid, in.ID)
	}
	if in.CAID != "" && !caIDText.MatchString(in.CAID) {
		return fmt.Errorf("%w: not the ID of a CA", identity.ErrInvalid)
	}
	if u.profile(in.ID) != nil {
		return fmt.Errorf("%w: the profile %s is the user's already", ErrInUse, in.ID)
	}
	holder, err := s.holder(ix, in.ID)
	if err != nil {
		return err
	}
	if holder != nil && holder.ID != u.ID {
		return fmt.Errorf("%w: another user holds the profile %s", ErrInUse, in.ID)
	}
	name, err := u.newProfileName(in.Name)
	if err != nil {
		return err
	}
	u.Profiles = append(u.Profiles, Profile{ID: in.ID, Name: name, Engine: Engine, Status: ProfileActive, Created: now,
		OpenVPN: openVPN(in.CAID)})
	ix[in.ID] = u.ID
	return nil
}

// newProfileName is the name one more profile of u gets: name, or the next of P1, P2... for "". It fails when u has
// as many profiles as a user can, or when the name cannot be used.
func (u *User) newProfileName(name string) (string, error) {
	if len(u.Profiles) >= MaxProfiles {
		return "", fmt.Errorf("%w: a user has at most %d profiles", identity.ErrInvalid, MaxProfiles)
	}
	if name == "" {
		return nextName(u), nil
	}
	name, err := cleanName(name)
	if err != nil {
		return "", err
	}
	if u.profileNamed(name) != nil {
		return "", fmt.Errorf("%w: another profile of the user has the name", identity.ErrInvalid)
	}
	return name, nil
}

// ProfileName is the name AddProfile would give one more profile of the user now, name or the next of P1, P2..., or
// why it would refuse it, the cap of a service included, under the lock and without writing anything. A caller that
// issues the certificate first asks this before, so what is refused issues nothing; AddProfile checks again.
func (s *Store) ProfileName(req identity.Request, user, name string) (string, error) {
	var out string
	err := s.write(req, "profiles.add", func(d identity.Decision) error {
		u, err := s.user(d, user)
		if err != nil {
			return err
		}
		if out, err = u.newProfileName(name); err != nil {
			return err
		}
		now := s.now()
		if err := s.mayAdd(u); err != nil {
			return err
		}
		return s.room(d, with(u, 1), counts(u, now), now)
	})
	return out, err
}

// nextName is P1, P2...: the first a profile of u does not have.
func nextName(u *User) string {
	for n := 1; ; n++ {
		if name := "P" + strconv.Itoa(n); u.profileNamed(name) == nil {
			return name
		}
	}
}

// profileNamed is the profile of u with the name in any letter case, or nil.
func (u *User) profileNamed(name string) *Profile {
	for i := range u.Profiles {
		if strings.EqualFold(u.Profiles[i].Name, name) {
			return &u.Profiles[i]
		}
	}
	return nil
}

// change is a verb that changes one user, under the lock: fn changes it, and the user is written with a new version.
func (s *Store) change(req identity.Request, verb, id string, fn func(*User) error) (UserView, error) {
	return s.changeNamed(req, verb, id, Named{}, fn)
}

// changeNamed is change for a verb that takes a reference. It is looked for once the caller is known to reach the user,
// and before anything else is compared: when the request was done before, nothing is written, and the user is as they are
// now.
func (s *Store) changeNamed(req identity.Request, verb, id string, n Named, fn func(*User) error) (UserView, error) {
	var out UserView
	err := s.write(req, verb, func(d identity.Decision) error {
		u, err := s.reached(d, id)
		if err != nil {
			return err
		}
		done, err := n.done(d, u)
		if err != nil {
			return err
		}
		if !done {
			if err := s.wanted("user", u.Version); err != nil {
				return err
			}
			if err := s.alter(d, u, n, func() (index, error) { return nil, fn(u) }); err != nil {
				return err
			}
		}
		out = s.view(u)
		return nil
	})
	return out, err
}

// alter is the one way a user who is there is changed and written: fn changes u, the cap of the service that asks is
// compared with u before and after (room), the reference is kept, and u is written with a new version. When fn gives an
// index it is written first: the index never lacks a profile a user holds.
func (s *Store) alter(d identity.Decision, u *User, n Named, fn func() (index, error)) error {
	now := s.now()
	counted, terms := counts(u, now), u.terms()
	ix, err := fn()
	if err != nil {
		return err
	}
	if err := s.room(d, u, counted, now); err != nil {
		return err
	}
	n.keep(d, u, now)
	changed(u)
	if ix != nil {
		if err := s.saveIndex(ix); err != nil {
			return err
		}
	}
	if err := s.writeUser(u); err != nil {
		return err
	}
	s.followUsage(u, terms)
	return nil
}

// Rename is the verb users.rename.
func (s *Store) Rename(req identity.Request, id, name string) (UserView, error) {
	name, err := cleanName(name)
	if err != nil {
		return UserView{}, err
	}
	return s.change(req, "users.rename", id, func(u *User) error {
		u.Name = name
		return nil
	})
}

// SetVolume is the verb users.set_volume: the bytes the user may move, download and upload together; 0 is no limit.
// For the owner and operators only, always. A first limit counts from now on; another one keeps the count (volume.go). It is
// the whole volume, so what a renewal carried over counts no more.
func (s *Store) SetVolume(req identity.Request, id string, bytes uint64) (UserView, error) {
	if bytes > MaxVolume {
		return UserView{}, fmt.Errorf("%w: a volume is at most %d bytes", identity.ErrInvalid, uint64(MaxVolume))
	}
	return s.change(req, "users.set_volume", id, func(u *User) error {
		u.Volume = bytes
		if u.Renewal != nil && u.Renewal.Volume > 0 {
			r := *u.Renewal
			r.Volume = 0
			u.Renewal = &r
		}
		return nil
	})
}

// SetDuration is the verb users.set_duration: days from the start; 0 is no limit. Days given to a user who had none count
// from the next connection when their start is StartFirst (setDuration).
func (s *Store) SetDuration(req identity.Request, id string, days int) (UserView, error) {
	if days < 0 || days > MaxDays {
		return UserView{}, fmt.Errorf("%w: a duration is 0 to %d days", identity.ErrInvalid, MaxDays)
	}
	return s.change(req, "users.set_duration", id, func(u *User) error {
		u.setDuration(days)
		return nil
	})
}

// AddDays is the verb users.set_duration, as an addition: days more, on top of the user's days as they are under the
// lock, never as the caller last saw them. A user with no time limit has none to add to, and the sum stays within
// MaxDays; either is refused, and nothing is written. With a reference it acts once.
func (s *Store) AddDays(req identity.Request, id string, days int, reference string) (UserView, error) {
	if days < 1 || days > MaxDays {
		return UserView{}, fmt.Errorf("%w: days to add are 1 to %d", identity.ErrInvalid, MaxDays)
	}
	return s.changeNamed(req, "users.set_duration", id, NamedDays(reference, days), func(u *User) error {
		if u.Duration == 0 {
			return fmt.Errorf("%w: this user has no time limit, so there is nothing to add days to", identity.ErrInvalid)
		}
		if u.Duration+days > MaxDays {
			return fmt.Errorf("%w: a duration is at most %d days", identity.ErrInvalid, MaxDays)
		}
		u.Duration += days
		return nil
	})
}

// AddVolume is the verb users.set_volume, as an addition: bytes more, on top of the volume under the lock. As with
// AddDays, a user with no volume limit has none to add to, the sum stays within MaxVolume, and a reference makes it act
// once.
func (s *Store) AddVolume(req identity.Request, id string, bytes uint64, reference string) (UserView, error) {
	if bytes < 1 || bytes > MaxVolume {
		return UserView{}, fmt.Errorf("%w: bytes to add are 1 to %d", identity.ErrInvalid, uint64(MaxVolume))
	}
	return s.changeNamed(req, "users.set_volume", id, NamedVolume(reference, bytes), func(u *User) error {
		if u.Volume == 0 {
			return fmt.Errorf("%w: this user has no volume limit, so there is nothing to add bytes to", identity.ErrInvalid)
		}
		if u.Volume+bytes > MaxVolume {
			return fmt.Errorf("%w: a volume is at most %d bytes", identity.ErrInvalid, uint64(MaxVolume))
		}
		u.Volume += bytes
		return nil
	})
}

// Suspend is the verb users.suspend: the user may not connect, and no link or file of theirs is handed out, until
// Resume; nothing is revoked, so every certificate stays valid. A suspended user still counts as an active one (counts).
// Suspending a user that is suspended already changes nothing.
func (s *Store) Suspend(req identity.Request, id string) (UserView, error) {
	return s.setStatus(req, "users.suspend", id, Suspended)
}

// Resume is the verb users.resume: the user's active profiles may connect again, as far as their time and volume allow
// it. A profile revoked or removed stays so. Resuming a user that is active already changes nothing.
func (s *Store) Resume(req identity.Request, id string) (UserView, error) {
	return s.setStatus(req, "users.resume", id, Active)
}

// setStatus is Suspend and Resume: the version moves only when the status does.
func (s *Store) setStatus(req identity.Request, verb, id, status string) (UserView, error) {
	var out UserView
	err := s.write(req, verb, func(d identity.Decision) error {
		u, err := s.user(d, id)
		if err != nil {
			return err
		}
		if u.Status != status {
			if err := s.alter(d, u, Named{}, func() (index, error) { u.Status = status; return nil, nil }); err != nil {
				return err
			}
		}
		out = s.view(u)
		return nil
	})
	return out, err
}

// Assign is the verb users.assign: the user belongs to the service program from now on, or to the server for "". The
// service must be there; a console has no users. Its cap does not bind the owner. No session ends and no profile changes,
// and the references stay those of the programs that asked. Giving a user to the one they belong to changes nothing.
func (s *Store) Assign(req identity.Request, id, program string) (UserView, error) {
	var out UserView
	err := s.write(req, "users.assign", func(d identity.Decision) error {
		u, err := s.user(d, id)
		if err != nil {
			return err
		}
		if program != "" {
			if !identity.ValidID(program) || s.Identity.Programs == nil {
				return fmt.Errorf("%w: no such program", identity.ErrNotFound)
			}
			p, err := s.Identity.Programs.Find(program)
			if errors.Is(err, identity.ErrProgramRefused) {
				return fmt.Errorf("%w: no such program", identity.ErrNotFound)
			}
			if err != nil {
				return err
			}
			if p.Kind != identity.Service {
				return fmt.Errorf("%w: only a service has users, and the program is a %s", identity.ErrInvalid, p.Kind)
			}
		}
		if u.Program != program {
			if err := s.alter(d, u, Named{}, func() (index, error) { u.Program = program; return nil, nil }); err != nil {
				return err
			}
		}
		out = s.view(u)
		return nil
	})
	return out, err
}

// StartCreated is the start SetStart and a plan give as "from the creation".
const StartCreated = "created"

// SetStart is the verb users.set_start: StartFirst, the first accepted connection from now on; StartCreated, the
// user's creation; or StartAt with the time at, in seconds since the epoch.
func (s *Store) SetStart(req identity.Request, id, start string, at int64) (UserView, error) {
	switch {
	case start == StartFirst || start == StartCreated:
		if at != 0 {
			return UserView{}, fmt.Errorf("%w: a time goes only with a start at it", identity.ErrInvalid)
		}
	case start == StartAt:
		if err := CheckStart(at); err != nil {
			return UserView{}, err
		}
	default:
		return UserView{}, fmt.Errorf("%w: %q is not a start", identity.ErrInvalid, start)
	}
	return s.change(req, "users.set_start", id, func(u *User) error {
		switch start {
		case StartFirst:
			u.Start, u.Started = StartFirst, 0
		case StartCreated:
			u.Start, u.Started = StartAt, u.Created
		default:
			u.Start, u.Started = StartAt, at
		}
		return nil
	})
}

// SetReset is the verb users.set_reset: ResetNever, or Reset30, every 30 days from the user's start.
func (s *Store) SetReset(req identity.Request, id, reset string) (UserView, error) {
	if reset != ResetNever && reset != Reset30 {
		return UserView{}, fmt.Errorf("%w: %q is not a reset", identity.ErrInvalid, reset)
	}
	return s.change(req, "users.set_reset", id, func(u *User) error {
		u.Reset = reset
		return nil
	})
}

// AddProfile is the verb profiles.add: one more profile for the user, the certificate of one more device, which the
// engine has issued already.
func (s *Store) AddProfile(req identity.Request, user string, p NewProfile) (UserView, error) {
	var out UserView
	err := s.write(req, "profiles.add", func(d identity.Decision) error {
		u, err := s.user(d, user)
		if err != nil {
			return err
		}
		ix, _, err := s.loadIndex()
		if err != nil {
			return err
		}
		if err := s.alter(d, u, Named{}, func() (index, error) { return ix, s.addProfile(ix, u, p, s.now()) }); err != nil {
			return err
		}
		out = s.view(u)
		return nil
	})
	return out, err
}

// profileVerb changes one profile, under the lock. user is "" to find it by its ID alone. A removed profile is not
// found, as one that is not there.
func (s *Store) profileVerb(req identity.Request, verb, user, profile string, fn func(*User, *Profile) error) (UserView, error) {
	var out UserView
	err := s.write(req, verb, func(d identity.Decision) error {
		if user == "" {
			ix, _, err := s.loadIndex()
			if err != nil {
				return err
			}
			holder, err := s.holder(ix, profile)
			if err != nil {
				return err
			}
			if holder == nil {
				return identity.ErrNotFound
			}
			user = holder.ID
		}
		u, err := s.user(d, user)
		if err != nil {
			return err
		}
		p := u.profile(profile)
		if p == nil || p.Status == ProfileRemoved {
			return identity.ErrNotFound
		}
		if err := s.alter(d, u, Named{}, func() (index, error) { return nil, fn(u, p) }); err != nil {
			return err
		}
		out = s.view(u)
		return nil
	})
	return out, err
}

// RenameProfile is the verb profiles.rename.
func (s *Store) RenameProfile(req identity.Request, user, profile, name string) (UserView, error) {
	name, err := cleanName(name)
	if err != nil {
		return UserView{}, err
	}
	return s.profileVerb(req, "profiles.rename", user, profile, func(u *User, p *Profile) error {
		if other := u.profileNamed(name); other != nil && other != p {
			return fmt.Errorf("%w: another profile of the user has the name", identity.ErrInvalid)
		}
		p.Name = name
		return nil
	})
}

// RevokeProfile is the verb profiles.revoke: the profile of a certificate the engine has revoked stays listed, as
// revoked. Revoking it again changes nothing.
func (s *Store) RevokeProfile(req identity.Request, user, profile string) (UserView, error) {
	return s.profileVerb(req, "profiles.revoke", user, profile, func(_ *User, p *Profile) error {
		if p.Status == ProfileActive {
			p.Status, p.Revoked = ProfileRevoked, s.now()
		}
		return nil
	})
}

// RemoveProfile is the verb profiles.remove: revoked, then hidden from every list. The file keeps it, so its usage
// counts until the end of the period (G21), and no other user can ever take its ID.
func (s *Store) RemoveProfile(req identity.Request, user, profile string) (UserView, error) {
	return s.profileVerb(req, "profiles.remove", user, profile, func(_ *User, p *Profile) error {
		if p.Status == ProfileActive {
			p.Revoked = s.now()
		}
		p.Status = ProfileRemoved
		return nil
	})
}
