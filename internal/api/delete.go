package api

import (
	"errors"
	"fmt"
	"slices"
	"strconv"

	v1 "github.com/MohZeh/Darban-VPN/v2/api/v1"
	"github.com/MohZeh/Darban-VPN/v2/internal/identity"
	"github.com/MohZeh/Darban-VPN/v2/internal/ledger"
)

func init() { handlers["users.delete"] = usersDelete }

// usersDelete is the verb users.delete: darban user delete, for the caller, under the CA lock. It revokes every certificate of
// the user that is valid, publishes the CRL, ends their sessions, links and files, and removes the user last. The result is
// their ID. Whatever stopped it after something was revoked, the user is still listed, and the part "user" says so: the same
// verb again finishes it. Without that part the user is deleted, also when a connection of theirs could not be ended, which
// is the part "session".
func usersDelete(s *Service, c *Call) (Outcome, error) {
	h, err := s.toChange()
	if err != nil {
		return Outcome{}, err
	}
	p := c.Params.(*v1.UserRef)
	u, err := h.user(c, p.User)
	if errors.Is(err, ledger.ErrDamaged) {
		err = unreadable(c, err)
	}
	if err != nil {
		return Outcome{Target: p.User}, err
	}
	caller, err := callerOf(c.Request)
	if err != nil {
		return Outcome{Target: p.User}, err
	}
	opts := []string{"--yes", "--caller", caller}
	if p.IfVersion != 0 {
		if p.IfVersion != u.Version {
			return Outcome{Target: p.User}, fmt.Errorf("%w: the user is at version %d", ErrConflict, u.Version)
		}
		opts = append(opts, "--if-version", strconv.FormatUint(p.IfVersion, 10))
	}
	partial, records, err := h.darban("user", "delete", opts, u.ID)
	if err != nil {
		return Outcome{Target: u.ID}, err
	}
	for _, r := range records {
		if r.Kind == "open_session" {
			partial = append(partial, v1.Partial{What: partSession, ID: field(r, "name"), Detail: "it is revoked, and cannot connect " +
				"again, but a connection it has open could not be ended, and may last until OpenVPN restarts"})
		}
	}
	if len(partial) > 0 && !effectUnknown(partial) && !slices.ContainsFunc(partial, func(p v1.Partial) bool { return p.What == partUser }) {
		if _, err := h.Users.Read(u.ID); !errors.Is(err, identity.ErrNotFound) {
			partial = append(partial, v1.Partial{What: partUser, ID: u.ID, Detail: "the user is still listed: ask for users.delete again"})
		}
	}
	return Outcome{Result: &v1.Removed{ID: u.ID}, Partial: partial, Target: u.ID}, nil
}
