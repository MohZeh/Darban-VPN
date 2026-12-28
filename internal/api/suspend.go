package api

import (
	"fmt"

	v1 "github.com/MohZeh/Darban-VPN/v2/api/v1"
)

// users.suspend and users.resume (G10): darban user suspend|resume, under the CA lock. A suspension refuses every
// profile of the user at connect, ends their open sessions and removes their open links at that moment, and revokes
// nothing; a resume lets the profiles that are not revoked connect again and brings no link back. Each of those is a
// fact of its own: a status changed whose session could not be ended, or whose links or connect list were not done,
// is partial with what is left, never ok and never failed.
func init() {
	handlers["users.suspend"] = func(s *Service, c *Call) (Outcome, error) { return usersStatus(s, c, "suspend") }
	handlers["users.resume"] = func(s *Service, c *Call) (Outcome, error) { return usersStatus(s, c, "resume") }
}

func usersStatus(s *Service, c *Call, verb string) (Outcome, error) {
	h, err := s.host()
	if err != nil {
		return Outcome{}, err
	}
	p := c.Params.(*v1.UserRef)
	u, err := h.user(c, p.User)
	if err != nil {
		return Outcome{Target: p.User}, err
	}
	if p.IfVersion != 0 && p.IfVersion != u.Version {
		return Outcome{Target: p.User}, fmt.Errorf("%w: the user is at version %d", ErrConflict, u.Version)
	}
	partial, records, err := h.darban("user", verb, nil, u.ID)
	if err != nil {
		return Outcome{Target: u.ID}, err
	}
	for _, r := range records {
		if r.Kind == "open_session" {
			partial = append(partial, v1.Partial{What: partSession, ID: u.ID, Detail: "the user is suspended, and cannot connect " +
				"again, but a connection they have open could not be ended, and may last until OpenVPN restarts"})
			break
		}
	}
	now, partial := h.userAfter(c, u.ID, partial)
	return Outcome{Result: now, Partial: partial, Target: u.ID}, nil
}
