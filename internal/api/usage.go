package api

import (
	"cmp"
	"errors"
	"fmt"

	v1 "github.com/MohZeh/Darban-VPN/v2/api/v1"
	"github.com/MohZeh/Darban-VPN/v2/internal/identity"
	"github.com/MohZeh/Darban-VPN/v2/internal/ledger"
	"github.com/MohZeh/Darban-VPN/v2/internal/usage"
	"github.com/MohZeh/Darban-VPN/v2/internal/users"
)

// The history of the usage (G21): usage.server, the hours of the server, and usage.user, the days of one user. Both read the
// files of usage and nothing else: no lock, no process, no question to an engine.
func init() {
	handlers["usage.server"] = usageServer
	handlers["usage.user"] = usageUser
}

// periods is how many periods a request asks for: all there are when it names none.
func periods(asked, most int, what string) (int, error) {
	if asked < 0 || asked > most {
		return 0, fmt.Errorf("%w: the %s are 1 to %d", identity.ErrInvalid, what, most)
	}
	return cmp.Or(asked, most), nil
}

// usageServer is the verb usage.server. A user whose usage cannot be read is counted in unread, so the sum of the others is
// not taken for the whole.
func usageServer(s *Service, c *Call) (Outcome, error) {
	n, err := periods(c.Params.(*v1.UsageServerParams).Hours, usage.Hours, "hours")
	if err != nil {
		return Outcome{}, err
	}
	h, err := s.host()
	if err != nil {
		return Outcome{}, err
	}
	hours, unread, err := h.Users.ServerHistory(n)
	if err != nil {
		return Outcome{}, err
	}
	out := v1.ServerUsage{Node: v1.NodeLocal, Hours: []v1.UsagePoint{}, Unread: unread}
	for _, p := range hours {
		out.Hours = append(out.Hours, v1.UsagePoint(p))
	}
	return Outcome{Result: &out}, nil
}

// usageUser is the verb usage.user, of a user the caller reaches.
func usageUser(s *Service, c *Call) (Outcome, error) {
	p := c.Params.(*v1.UsageUserParams)
	n, err := periods(p.Days, usage.Days, "days")
	if err != nil {
		return Outcome{Target: p.User}, err
	}
	h, err := s.host()
	if err != nil {
		return Outcome{}, err
	}
	u, err := h.user(c, p.User)
	var got users.History
	if err == nil {
		got, err = h.Users.UserHistory(u, n)
	}
	if errors.Is(err, ledger.ErrDamaged) {
		err = unreadable(c, err)
	}
	if err != nil {
		return Outcome{Target: p.User}, err
	}
	out := v1.UserUsage{User: u.ID, Used: got.Used, Volume: u.Volume, Carried: got.Carried, Reset: u.Reset,
		PeriodStart: got.Began, Days: []v1.UsageDay{}}
	for _, d := range got.Days {
		day := v1.UsageDay{Start: d.Start, Profiles: []v1.ProfileUsage{}}
		for _, b := range d.Profiles {
			day.Profiles = append(day.Profiles, v1.ProfileUsage(b))
		}
		out.Days = append(out.Days, day)
	}
	return Outcome{Result: &out, Target: u.ID}, nil
}
