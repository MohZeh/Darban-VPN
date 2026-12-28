package users

import (
	"errors"
	"io/fs"
	"os"

	"github.com/MohZeh/Darban-VPN/v2/internal/usage"
)

// The history of the usage (G21, docs/design/users-and-profiles.md): what usage.server and usage.user give. The files of
// usage hold it already, so here it is only read, without a lock, since a file is only ever replaced whole.

// hour is one in seconds, as day is.
const hour = 3600

// Hour is what all users together moved in one hour. Start is when it began, in seconds since the epoch.
type Hour struct {
	Start int64
	Bytes uint64
}

// ServerHistory are the last n hours of the server, at most usage.Hours, the oldest first and the running one last, and of how
// many users the usage could not be read, whose bytes are missing. Like Holder, it checks nothing of who asks.
func (s *Store) ServerHistory(n int) ([]Hour, int, error) {
	now := s.now()
	out := make([]Hour, n)
	for i := range out {
		out[i].Start = (now/hour - int64(n-1-i)) * hour
	}
	entries, err := os.ReadDir(s.UsageDir())
	if err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			return out, 0, nil
		}
		return nil, 0, err
	}
	var ids []string
	for _, e := range entries {
		if id, ok := usage.UserFile(e.Name()); ok {
			ids = append(ids, id)
		}
	}
	// Only the sums are kept of each file, not the file.
	hours, failed := make([][]uint64, len(ids)), make([]error, len(ids))
	each(len(ids), func(i int) {
		r, err := usage.Read(s.UsageDir(), ids[i])
		if failed[i] = err; r != nil {
			hours[i] = r.LastHours(now, n)
		}
	})
	unread := 0
	for i := range ids {
		if failed[i] != nil {
			unread++
		}
		for k, b := range hours[i] {
			out[k].Bytes += b
		}
	}
	return out, unread, nil
}

// Day is one day (UTC) of a user, with each profile that moved something in it.
type Day struct {
	Start    int64
	Profiles []ProfileBytes
}

// ProfileBytes is what one profile moved on one node.
type ProfileBytes struct {
	Profile, Node string
	Bytes         uint64
}

// History is what a user has used: Used counts in this period, which began at Began, 0 when nothing was ever counted.
type History struct {
	Used  uint64
	Began int64
	// Carried is what a renewal carried over that counts beside the volume now (User.carried).
	Carried uint64
	Days    []Day
}

// UserHistory is the usage of u, with the last n days, at most usage.Days, the oldest first and the running one last. A
// profile that is revoked or removed is there with the days it had. Like Holder, it checks nothing of who asks.
func (s *Store) UserHistory(u *User, n int) (History, error) {
	r, err := s.usage(u)
	if err != nil {
		return History{}, err
	}
	now := s.now()
	h := History{Used: r.Used(), Carried: u.carried(r), Days: make([]Day, n)}
	if len(r.Profiles) > 0 {
		h.Began = r.Began
	}
	for i := range h.Days {
		h.Days[i].Start = (now/day - int64(n-1-i)) * day
	}
	for i := range r.Profiles {
		p := &r.Profiles[i]
		for k, b := range r.LastDays(p, now, n) {
			if b > 0 {
				h.Days[k].Profiles = append(h.Days[k].Profiles, ProfileBytes{Profile: p.ID, Node: p.Node, Bytes: b})
			}
		}
	}
	return h, nil
}
