package api

import (
	"fmt"
	"strconv"

	v1 "github.com/MohZeh/Darban-VPN/v2/api/v1"
	"github.com/MohZeh/Darban-VPN/v2/internal/users"
)

func init() { handlers["users.renew"] = usersRenew }

// usersRenew is the verb users.renew (G10, #114): darban user renew, for the caller, under the CA lock. Whoever may connect again
// may do so at once. The way for what is left is told to darban only when the request names one: the server's setting is
// darban's to read, and the reference is of what was asked. A reference is looked for before if_version, which darban-core
// checks again under the lock of the users, as it does the cap of a service. A step after the renewal that failed is partial.
func usersRenew(s *Service, c *Call) (Outcome, error) {
	p := c.Params.(*v1.UsersRenewParams)
	in := users.Renew{Plan: p.Plan, Volume: p.Volume, Duration: p.Duration, Reset: p.Reset, Start: p.Start, Remaining: p.Remaining}
	if err := in.Check(); err != nil {
		return Outcome{Target: p.User}, err
	}
	h, err := s.toChange()
	if err != nil {
		return Outcome{}, err
	}
	u, err := h.user(c, p.User)
	if err != nil {
		return Outcome{Target: p.User}, err
	}
	caller, err := callerOf(c.Request)
	if err != nil {
		return Outcome{Target: p.User}, err
	}
	opts := []string{"--caller", caller}
	add := func(name, value string) {
		if value != "" {
			opts = append(opts, "--"+name, value)
		}
	}
	if p.Reference != "" {
		if out, done, err := h.again(c, u.ID, users.NamedRenewal(p.Reference, in)); err != nil || done {
			return out, err
		}
		add("reference", p.Reference)
	}
	if p.IfVersion != 0 {
		if p.IfVersion != u.Version {
			return Outcome{Target: p.User}, fmt.Errorf("%w: the user is at version %d", ErrConflict, u.Version)
		}
		add("if-version", strconv.FormatUint(p.IfVersion, 10))
	}
	add("plan", p.Plan)
	if p.Volume != nil {
		add("volume", strconv.FormatUint(*p.Volume, 10))
	}
	if p.Duration != nil {
		add("days", strconv.Itoa(*p.Duration))
	}
	add("reset", p.Reset)
	add("start", p.Start)
	add("remaining", p.Remaining)
	partial, records, err := h.darban("user", "renew", opts, u.ID)
	if err != nil {
		return Outcome{Target: u.ID}, err
	}
	now, partial := h.userAfter(c, u.ID, withOpenSession(partial, records, u.ID))
	return Outcome{Result: now, Partial: partial, Target: u.ID}, nil
}
