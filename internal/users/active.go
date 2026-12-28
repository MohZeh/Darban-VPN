package users

import (
	"errors"
	"fmt"

	"github.com/MohZeh/Darban-VPN/v2/internal/identity"
)

// The refusals of a cap on the active users of a service (max_users, internal/programs).
var (
	// ErrUserLimit is a change after which the service would have more active users than its cap.
	ErrUserLimit = errors.New("user_limit_reached")
	// ErrUnread is a user's file that cannot be read, when the answer needs every user: nobody can tell whose that user
	// is, so nobody knows how many a service has, or whether one holds a reference. It names no user.
	ErrUnread = errors.New("users_unread")
)

// counts reports whether u counts as an active user at now: their time has not ended, and they hold a profile that is
// neither revoked nor removed. A suspended user counts: suspending is not ending, and a resume must not take an owner
// over a limit on their active users.
func counts(u *User, now int64) bool {
	if u.Ended(now) {
		return false
	}
	for _, p := range u.Profiles {
		if p.Status == ProfileActive {
			return true
		}
	}
	return false
}

// active is how many users that belong to program count as active now; "" is the users whose file names no program. A
// user whose file cannot be read stops it (ErrUnread): it cannot be told whose that user is.
func (s *Store) active(program string) (int, error) {
	all, damaged, err := s.all()
	if err != nil {
		return 0, err
	}
	if len(damaged) > 0 {
		return 0, fmt.Errorf("%w: a user's file cannot be read, so nobody can tell how many active users the program has", ErrUnread)
	}
	now, n := s.now(), 0
	for _, u := range all {
		if u.Program == program && counts(u, now) {
			n++
		}
	}
	return n, nil
}

// Active is active, for the verbs that show how many users a service has. It checks nothing of who asks.
func (s *Store) Active(program string) (int, error) { return s.active(program) }

// asker is the service that asks for itself, and nil for root and for a person, whatever console they came through.
func asker(d identity.Decision) *identity.Program {
	if d.Person != nil || d.Program == nil || d.Program.Kind != identity.Service {
		return nil
	}
	return d.Program
}

// room is the cap on the active users of the service that asks, for u as it would be written; counted is whether u
// counted before. Every way a user of the service begins to count passes here, under the store's lock: a new user, and a
// profile, days or a start for one who did not count. A change that leaves the count as it was, or lower, is never
// refused, also when the service is above a cap that was lowered. Root and persons are bound by no cap, and a user who is
// not the service's own adds nothing to its count.
func (s *Store) room(d identity.Decision, u *User, counted bool, now int64) error {
	p := asker(d)
	if p == nil || p.MaxUsers == 0 || u.Program != p.ID || counted || !counts(u, now) {
		return nil
	}
	// u does not count yet as the store holds them, so n is the others.
	n, err := s.active(p.ID)
	if err != nil {
		return err
	}
	if n >= p.MaxUsers {
		return fmt.Errorf("%w: the program has %d active users, and may have %d", ErrUserLimit, n, p.MaxUsers)
	}
	return nil
}

// with is u with n more active profiles: how room looks at a user whose certificates are not issued yet.
func with(u *User, n int) *User {
	probe := *u
	probe.Profiles = append([]Profile{}, u.Profiles...)
	for range n {
		probe.Profiles = append(probe.Profiles, Profile{Status: ProfileActive})
	}
	return &probe
}
