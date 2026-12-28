package users

import (
	"errors"
	"fmt"

	"github.com/MohZeh/Darban-VPN/v2/internal/identity"
)

// The refusals of Servable (H4): ErrNotServable for a suspended user or a profile that is not active, ErrEnded for a
// user whose time is up, and ErrUsedUp (volume.go). Each says why in words after it.
var (
	ErrNotServable = errors.New("not_servable")
	ErrEnded       = errors.New("user_expired")
)

// Servable is the one check of every route that hands a profile out (H4): a share link when it is made and while it
// waits, the link service through the sweep that ends its links, the machine interface, and a download through a console.
// A profile a user holds is servable only when it is active, its user is active, their time is not up and their volume is not
// used up; it returns that user. A certificate no user holds (a store not made yet) is the CA's alone, whose checks decide, and
// gives nil without an error: the machine interface reaches a profile only through its user, so it never meets one.
// A refusal is ErrNotServable, ErrEnded or ErrUsedUp; a store that cannot be read is an error of its own, and refuses too. It reads the
// store as it is now, under its lock, and writes nothing.
func (s *Store) Servable(profile string) (*User, error) {
	unlock, err := lock(s.lockPath())
	if err != nil {
		return nil, err
	}
	defer unlock()
	ix, _, err := s.loadIndex()
	if err != nil {
		return nil, err
	}
	u, err := s.holder(ix, profile)
	if err != nil {
		return nil, err
	}
	if u == nil {
		return nil, nil
	}
	if p := u.profile(profile); p.Status != ProfileActive {
		return u, fmt.Errorf("%w: the profile %s is %s", ErrNotServable, profile, p.Status)
	}
	switch {
	case u.Status != Active:
		return u, fmt.Errorf("%w: its user is %s", ErrNotServable, u.Status)
	case u.Ended(s.now()):
		return u, fmt.Errorf("%w: its user's time is up", ErrEnded)
	case s.usedUp(u):
		return u, fmt.Errorf("%w: its user's volume is used up", ErrUsedUp)
	}
	return u, nil
}

// Holder is the user that holds the profile now, or ErrNotFound (internal/identity) when none does. It checks nothing
// of who asks: the caller has passed the one check already, and answers not_found for a user it may not reach.
func (s *Store) Holder(profile string) (*User, error) {
	ix, _, err := s.loadIndex()
	if err != nil {
		return nil, err
	}
	u, err := s.holder(ix, profile)
	if err != nil {
		return nil, err
	}
	if u == nil {
		return nil, identity.ErrNotFound
	}
	return u, nil
}

// Holders is Holder for several profiles, with one read of the index: the user of each that has one. A profile whose user
// cannot be read is left out, like one that no user holds.
func (s *Store) Holders(profiles []string) (map[string]string, error) {
	ix, _, err := s.loadIndex()
	if err != nil {
		return nil, err
	}
	out := map[string]string{}
	for _, p := range profiles {
		if u, err := s.holder(ix, p); err == nil && u != nil {
			out[p] = u.ID
		}
	}
	return out, nil
}

// Profile is the profile id of u, removed or not, or nil when u has none with that ID.
func (u *User) Profile(id string) *Profile { return u.profile(id) }

// Read is the user id as the store holds it now, or ErrNotFound (internal/identity). Like Holder, it checks nothing of
// who asks.
func (s *Store) Read(id string) (*User, error) { return s.readUser(id) }
