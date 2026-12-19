package api

import (
	"fmt"
	"strconv"

	v1 "github.com/MohZeh/Darban-VPN/api/v1"
	"github.com/MohZeh/Darban-VPN/internal/clijson"
	"github.com/MohZeh/Darban-VPN/internal/identity"
	"github.com/MohZeh/Darban-VPN/internal/users"
)

// users.set_duration and users.set_start (G21): darban user set-days|set-start, under the CA lock, for the caller. A
// change of the days is more than a write: whoever has time again may connect at once, and whoever has none left is
// refused at connect, their sessions end and their links go, as for a suspension. A step after the change that failed is
// partial. if_version is checked by darban-core under the lock of the users.
func init() {
	handlers["users.set_duration"] = usersSetDuration
	handlers["users.set_start"] = usersSetStart
}

func usersSetDuration(s *Service, c *Call) (Outcome, error) {
	p := c.Params.(*v1.UsersSetDurationParams)
	if p.Duration < 0 || p.Duration > users.MaxDays {
		return Outcome{Target: p.User}, fmt.Errorf("%w: a duration is 0 to %d days", identity.ErrInvalid, users.MaxDays)
	}
	return usersDays(s, c, p.UserRef, "set-days", strconv.Itoa(p.Duration))
}

func usersSetStart(s *Service, c *Call) (Outcome, error) {
	p := c.Params.(*v1.UsersSetStartParams)
	start := p.Start
	switch {
	case p.Start == v1.StartAt:
		if err := users.CheckStart(p.At); err != nil {
			return Outcome{Target: p.User}, err
		}
		start = strconv.FormatInt(p.At, 10)
	case p.Start != v1.StartFirst && p.Start != v1.StartCreated:
		return Outcome{Target: p.User}, fmt.Errorf("%w: %q is not a start", identity.ErrInvalid, p.Start)
	case p.At != 0:
		return Outcome{Target: p.User}, fmt.Errorf("%w: a time goes only with a start at it", identity.ErrInvalid)
	}
	return usersDays(s, c, p.UserRef, "set-start", start)
}

// usersDays runs darban user cmd with one value, on a user the caller reaches.
func usersDays(s *Service, c *Call, ref v1.UserRef, cmd, value string) (Outcome, error) {
	h, err := s.toChange()
	if err != nil {
		return Outcome{}, err
	}
	u, err := h.user(c, ref.User)
	if err != nil {
		return Outcome{Target: ref.User}, err
	}
	caller, err := callerOf(c.Request)
	if err != nil {
		return Outcome{Target: ref.User}, err
	}
	opts := []string{"--caller", caller}
	if ref.IfVersion != 0 {
		if ref.IfVersion != u.Version {
			return Outcome{Target: ref.User}, fmt.Errorf("%w: the user is at version %d", ErrConflict, u.Version)
		}
		opts = append(opts, "--if-version", strconv.FormatUint(ref.IfVersion, 10))
	}
	partial, records, err := h.darban("user", cmd, opts, u.ID, value)
	if err != nil {
		return Outcome{Target: u.ID}, err
	}
	now, partial := h.userAfter(c, u.ID, withOpenSession(partial, records, u.ID))
	return Outcome{Result: now, Partial: partial, Target: u.ID}, nil
}

// withOpenSession adds to partial that a connection of a user whose time is up could not be ended, when records say so.
func withOpenSession(partial []v1.Partial, records []clijson.Record, user string) []v1.Partial {
	if one(records, "open_session") == nil {
		return partial
	}
	return append(partial, v1.Partial{What: partSession, ID: user, Detail: "the user's time is up, and they cannot connect " +
		"again, but a connection they have open could not be ended, and may last until OpenVPN restarts"})
}
