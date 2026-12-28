package users

import (
	"fmt"

	"github.com/MohZeh/Darban-VPN/v2/internal/identity"
)

// users.addon (G23, docs/design/users-and-profiles.md): an add-on plan on a user. It adds the plan's volume and days to
// the user's limits as they are under the users' lock, and its profiles, each the certificate of one more device, which
// the engine issued first. A user with no volume limit, or no time limit, has nothing to add it to.

// addon checks the add-on plan on u, as it is under the lock, and puts its volume and days on u. It returns the plan.
func (s *Store) addon(u *User, plan string) (*Plan, error) {
	p, err := s.plan(plan)
	if err != nil {
		return nil, err
	}
	if p.Kind != Addon {
		return nil, fmt.Errorf("%w: the plan is not an add-on", identity.ErrInvalid)
	}
	if p.Volume == 0 && p.Duration == 0 && p.Profiles == 0 {
		return nil, fmt.Errorf("%w: the add-on adds nothing", identity.ErrInvalid)
	}
	if p.Volume > 0 {
		if u.Volume == 0 {
			return nil, fmt.Errorf("%w: this user has no volume limit, so there is nothing to add the add-on's bytes to", identity.ErrInvalid)
		}
		if u.Volume+p.Volume > MaxVolume {
			return nil, fmt.Errorf("%w: a volume is at most %d bytes", identity.ErrInvalid, uint64(MaxVolume))
		}
		u.Volume += p.Volume
	}
	if p.Duration > 0 {
		if u.Duration == 0 {
			return nil, fmt.Errorf("%w: this user has no time limit, so there is nothing to add the add-on's days to", identity.ErrInvalid)
		}
		if u.Duration+p.Duration > MaxDays {
			return nil, fmt.Errorf("%w: a duration is at most %d days", identity.ErrInvalid, MaxDays)
		}
		u.Duration += p.Duration
	}
	if p.Profiles > 0 {
		if u.Status != Active {
			return nil, fmt.Errorf("%w: the user is %s, so no profile is added", ErrNotServable, u.Status)
		}
		// After the add-on's own days and bytes: with them the user may connect again.
		if err := s.mayAdd(u); err != nil {
			return nil, err
		}
		if len(u.Profiles)+p.Profiles > MaxProfiles {
			return nil, fmt.Errorf("%w: a user has at most %d profiles", identity.ErrInvalid, MaxProfiles)
		}
	}
	return p, nil
}

// addonNames are the names the n profiles of an add-on get on u: the next of P1, P2..., in turn.
func addonNames(u *User, n int) []string {
	probe := *u
	probe.Profiles = append([]Profile{}, u.Profiles...)
	names := []string{}
	for range n {
		name := nextName(&probe)
		names = append(names, name)
		probe.Profiles = append(probe.Profiles, Profile{Name: name})
	}
	return names
}

// AddonCheck runs every check of Addon under the users' lock, and writes nothing: the names the add-on's profiles
// get, none for an add-on of volume or days. A caller that issues the certificates first asks it before, so a plan
// or a user the store refuses, or the cap of a service, issues nothing. Addon checks it all again. When the reference was
// used for this add-on before, again is true: it is on the user already, and nothing is to be issued.
func (s *Store) AddonCheck(req identity.Request, user, plan, reference string) (names []string, again bool, err error) {
	err = s.write(req, verbAddon, func(d identity.Decision) error {
		u, err := s.reached(d, user)
		if err != nil {
			return err
		}
		if again, err = NamedAddon(reference, plan).done(d, u); err != nil || again {
			return err
		}
		if err := s.wanted("user", u.Version); err != nil {
			return err
		}
		now := s.now()
		counted := counts(u, now)
		p, err := s.addon(u, plan)
		if err != nil {
			return err
		}
		names = addonNames(u, p.Profiles)
		return s.room(d, with(u, p.Profiles), counted, now)
	})
	if err != nil {
		names = nil
	}
	return names, again, err
}

// Addon is the verb users.addon: the add-on plan on the user, with profiles, the certificates the engine issued for
// it, exactly as many as the plan gives. The index is written first, then the user. With a reference it acts once.
func (s *Store) Addon(req identity.Request, user, plan string, profiles []NewProfile, reference string) (UserView, error) {
	var out UserView
	err := s.write(req, verbAddon, func(d identity.Decision) error {
		u, err := s.reached(d, user)
		if err != nil {
			return err
		}
		n := NamedAddon(reference, plan)
		done, err := n.done(d, u)
		if err != nil {
			return err
		}
		if !done {
			if err := s.wanted("user", u.Version); err != nil {
				return err
			}
			if err := s.alter(d, u, n, func() (index, error) { return s.withAddon(u, plan, profiles) }); err != nil {
				return err
			}
		}
		out = s.view(u)
		return nil
	})
	return out, err
}

// withAddon puts the add-on plan and its profiles on u, and gives the index with them, nil when the add-on has none.
func (s *Store) withAddon(u *User, plan string, profiles []NewProfile) (index, error) {
	p, err := s.addon(u, plan)
	if err != nil {
		return nil, err
	}
	if len(profiles) != p.Profiles {
		return nil, fmt.Errorf("%w: the add-on gives %d profiles, not %d", identity.ErrInvalid, p.Profiles, len(profiles))
	}
	if len(profiles) == 0 {
		return nil, nil
	}
	ix, _, err := s.loadIndex()
	if err != nil {
		return nil, err
	}
	now := s.now()
	for _, in := range profiles {
		if err := s.addProfile(ix, u, in, now); err != nil {
			return nil, err
		}
	}
	return ix, nil
}
