package users

import (
	"sort"

	"github.com/MohZeh/Darban-VPN/internal/identity"
)

// Ending is an active user whose time limit has started and ends within some days, or has ended.
type Ending struct {
	ID, Name string
	// Duration is the user's days; Ends is when they end, in seconds since the epoch.
	Duration int
	Ends     int64
}

// Ending lists the active users the request reaches whose duration, counted from its start, ends at or before
// now+within days, the ones already over too, soonest first. A user whose duration waits for its first connection, or
// has none, is not there. A store Migrate has not made has no user, and gives none. It writes nothing.
func (s *Store) Ending(req identity.Request, now int64, within int) ([]Ending, error) {
	var out []Ending
	err := s.read(req, "users.list", func(d identity.Decision) error {
		made, err := s.exists()
		if err != nil || !made {
			return err
		}
		all, _, err := s.all()
		if err != nil {
			return err
		}
		limit := now + int64(within)*86400
		for _, u := range all {
			if !reaches(d, u) || u.Status != Active || u.Ends() == 0 {
				continue
			}
			if ends := u.Ends(); ends <= limit {
				out = append(out, Ending{ID: u.ID, Name: u.Name, Duration: u.Duration, Ends: ends})
			}
		}
		sort.Slice(out, func(i, j int) bool {
			if out[i].Ends != out[j].Ends {
				return out[i].Ends < out[j].Ends
			}
			return out[i].ID < out[j].ID
		})
		return nil
	})
	return out, err
}
