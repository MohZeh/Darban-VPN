package api

import (
	"fmt"
	"slices"
	"strconv"

	v1 "github.com/MohZeh/Darban-VPN/v2/api/v1"
	"github.com/MohZeh/Darban-VPN/v2/internal/identity"
	"github.com/MohZeh/Darban-VPN/v2/internal/users"
)

// The group actions (G10): groups.suspend, groups.resume, groups.add_days and groups.add_volume, for the owner and
// operators only. At most MaxGroup users, each once, by ID; darban batch runs them all under one CA lock, and gives a
// result for each user in the order asked. A user that fails does not stop the others. The whole call is ok when every
// user is ok, and partial when some are not; each user's own entry says why. A suspension writes the list of refused
// connections once for the whole group, before any session is ended. A group counts against the person's rate limit as
// one request for each user. A request that is refused for its size, a repeated or malformed ID, a value, or the rate
// limit is refused before anything changes. There is no group revoke and no group renew.
func init() {
	for verb, cmd := range map[string]string{"suspend": "suspend", "resume": "resume", "add_days": "add-days",
		"add_volume": "add-volume"} {
		handlers["groups."+verb] = groupAction(cmd)
	}
}

// MaxGroup is the most users of one group action.
const MaxGroup = 50

func groupAction(cmd string) Handler {
	return func(s *Service, c *Call) (Outcome, error) {
		h, err := s.host()
		if err != nil {
			return Outcome{}, err
		}
		var ids, opts []string
		switch p := c.Params.(type) {
		case *v1.GroupParams:
			ids = p.Users
		case *v1.GroupAddDaysParams:
			ids = p.Users
			if p.Days < 1 || p.Days > users.MaxDays {
				return Outcome{}, fmt.Errorf("%w: days to add are 1 to %d", identity.ErrInvalid, users.MaxDays)
			}
			opts = []string{"--days", strconv.Itoa(p.Days)}
		case *v1.GroupAddVolumeParams:
			ids = p.Users
			if p.Volume < 1 || p.Volume > users.MaxVolume {
				return Outcome{}, fmt.Errorf("%w: bytes to add are 1 to %d", identity.ErrInvalid, uint64(users.MaxVolume))
			}
			opts = []string{"--volume", strconv.FormatUint(p.Volume, 10)}
		default:
			return Outcome{}, fmt.Errorf("%w: no params of a group action", ErrInternal)
		}
		if len(ids) < 1 || len(ids) > MaxGroup {
			return Outcome{}, fmt.Errorf("%w: a group is 1 to %d users", identity.ErrInvalid, MaxGroup)
		}
		seen := map[string]bool{}
		for _, id := range ids {
			if !users.ValidID(id) {
				return Outcome{}, fmt.Errorf("%w: %q is not a user's ID", identity.ErrInvalid, id)
			}
			if seen[id] {
				return Outcome{}, fmt.Errorf("%w: the user %s is in the group twice", identity.ErrInvalid, id)
			}
			seen[id] = true
		}
		// The admission took one token for the request; each user after the first is one more.
		if c.Request.Channel != identity.Root && len(ids) > 1 {
			key, r := c.bucket()
			if err := s.takeN(key, r, float64(len(ids)-1)); err != nil {
				return Outcome{}, err
			}
		}
		partial, records, err := h.darban("batch", cmd, opts, ids...)
		if err != nil {
			return Outcome{}, err
		}
		items := map[string]v1.GroupItem{}
		for _, r := range records {
			if r.Kind != "item" {
				continue
			}
			user, status, reason := r.Fields["user"], r.Fields["status"], r.Fields["reason"]
			if user == nil || status == nil || reason == nil || !seen[*user] ||
				!slices.Contains([]string{string(v1.StatusOK), string(v1.StatusPartial), string(v1.StatusFailed)}, *status) {
				continue
			}
			item := v1.GroupItem{User: *user, Status: v1.Status(*status)}
			if *reason != "-" {
				item.Error = *reason
				if def, ok := v1.ErrorByName(*reason); ok {
					item.Code = def.Code
				} else if *reason == v1.NotFound {
					item.Code = v1.NotFoundIn(v1.AreaUser)
				}
			}
			items[*user] = item
		}
		out := v1.GroupResult{Users: make([]v1.GroupItem, 0, len(ids))}
		notOK := false
		for _, id := range ids {
			item, ok := items[id]
			if !ok {
				// Darban did not say what it did for this user: it may have acted.
				item = v1.GroupItem{User: id, Status: v1.StatusPartial}
			}
			notOK = notOK || item.Status != v1.StatusOK
			out.Users = append(out.Users, item)
		}
		if notOK && len(partial) == 0 {
			partial = unknownEffect("darban batch did not say what it did for every user")
		}
		return Outcome{Result: &out, Partial: partial}, nil
	}
}
