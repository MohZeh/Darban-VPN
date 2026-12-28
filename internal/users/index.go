package users

import (
	"errors"
	"path/filepath"
	"sort"
	"strings"

	"github.com/MohZeh/Darban-VPN/v2/internal/identity"
	"github.com/MohZeh/Darban-VPN/v2/internal/ledger"
)

// index is which user holds each profile, by the profile's ID: profiles.index in the store, a line "PROFILE\tUSER"
// for each, sorted. It saves reading every user to find a profile's, or to know a new one is free.
//
// The users' files are what counts. Each write that gives a user a profile puts the profile in the index first, and
// the user's file after it, so the index never lacks a profile a user holds; a line whose user does not list the
// profile, left by a write that stopped between the two, is no claim, and goes when the index is made again. The
// index is made again from the users when it is not there, as after a restore, and by every Migrate.
type index map[string]string

const indexName = "profiles.index"

func (s *Store) indexPath() string { return filepath.Join(s.Dir, indexName) }

// parseIndex reads the index, strictly: anything but its lines makes it damaged.
func parseIndex(path string, data []byte) (index, error) {
	ix := index{}
	text := string(data)
	if text == "" {
		return ix, nil
	}
	if !strings.HasSuffix(text, "\n") {
		return nil, ledger.Damaged(path, "the last line is not whole")
	}
	for n, line := range strings.Split(strings.TrimSuffix(text, "\n"), "\n") {
		profile, user, ok := strings.Cut(line, "\t")
		if !ok || !ledger.ValidID(profile) || !ValidID(user) || ix[profile] != "" {
			return nil, ledger.Damaged(path, "line %d is not a profile and its user", n+1)
		}
		ix[profile] = user
	}
	return ix, nil
}

func (ix index) bytes() []byte {
	profiles := make([]string, 0, len(ix))
	for p := range ix {
		profiles = append(profiles, p)
	}
	sort.Strings(profiles)
	var b strings.Builder
	for _, p := range profiles {
		b.WriteString(p + "\t" + ix[p] + "\n")
	}
	return []byte(b.String())
}

// indexOf is the index made from users: each profile of each user, removed ones too. A profile that two users hold
// is damage, not a choice: no winner is picked, and the error, which wraps ledger.ErrDamaged, names the profile and
// both users.
func indexOf(path string, users []*User) (index, error) {
	ix := index{}
	for _, u := range users {
		for _, p := range u.Profiles {
			if other, held := ix[p.ID]; held && other != u.ID {
				return nil, ledger.Damaged(path,
					"the profile %s is held by two users, %s and %s; the index of the profiles cannot be made until one of them lets it go", p.ID, other, u.ID)
			}
			ix[p.ID] = u.ID
		}
	}
	return ix, nil
}

// loadIndex reads the index, or makes it from the users when it is not there. One that cannot be read is an error
// wrapping ledger.ErrDamaged; so is a user that cannot be read when the index must be made, since the profiles of
// that user would be left out. A store not made yet has an empty index.
func (s *Store) loadIndex() (ix index, made bool, err error) {
	data, exists, err := ledger.ReadFile(s.indexPath(), MaxIndex)
	if err != nil {
		return nil, false, err
	}
	if exists {
		ix, err = parseIndex(s.indexPath(), data)
		return ix, false, err
	}
	users, damaged, err := s.all()
	if err != nil {
		return nil, false, err
	}
	if len(damaged) > 0 {
		return nil, false, ledger.Damaged(s.userPath(damaged[0]), "the index of the profiles cannot be made without it")
	}
	ix, err = indexOf(s.indexPath(), users)
	return ix, true, err
}

func (s *Store) saveIndex(ix index) error {
	data := ix.bytes()
	if len(data) > MaxIndex {
		return errors.New("the index of the profiles would be too large")
	}
	return ledger.Write(s.indexPath(), data)
}

// holder is the user that holds the profile now, or nil for none. A user that cannot be read is an error.
func (s *Store) holder(ix index, profile string) (*User, error) {
	id, ok := ix[profile]
	if !ok {
		return nil, nil
	}
	u, err := s.readUser(id)
	if errors.Is(err, identity.ErrNotFound) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	if u.profile(profile) == nil {
		return nil, nil
	}
	return u, nil
}

// profile is the profile id of u, or nil.
func (u *User) profile(id string) *Profile {
	for i := range u.Profiles {
		if u.Profiles[i].ID == id {
			return &u.Profiles[i]
		}
	}
	return nil
}
