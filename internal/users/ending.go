package users

import (
	"math/bits"
	"sort"

	"github.com/MohZeh/Darban-VPN/v2/internal/identity"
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
	n, err := s.needing(req, now, within, 0)
	return n.Ending, err
}

// Filling is an active user who has used most of their volume, or all of it.
type Filling struct {
	ID, Name string
	// Part is how much of the volume, with what a renewal carried over, is used, in thousandths, at most 1000: all of it.
	Part int
	// Resets is when the count starts again, 0 for never.
	Resets int64
}

// Needing is what Needing finds.
type Needing struct {
	Ending []Ending
	// Filling are the users near their volume limit, the fullest first.
	Filling []Filling
	// Unread is how many users could not be read, and UnreadUsage of how many users with a volume limit the usage could not.
	Unread, UnreadUsage int
}

// Needing is Ending, and the active users the request reaches who have used percent of their volume or more, from one look at
// the users. It writes nothing.
func (s *Store) Needing(req identity.Request, now int64, within, percent int) (Needing, error) {
	return s.needing(req, now, within, percent)
}

// needing is Needing; with a percent of 0 the usage is not read.
func (s *Store) needing(req identity.Request, now int64, within, percent int) (Needing, error) {
	var out Needing
	err := s.read(req, "users.list", func(d identity.Decision) error {
		made, err := s.exists()
		if err != nil || !made {
			return err
		}
		all, damaged, err := s.all()
		if err != nil {
			return err
		}
		out.Unread = len(damaged)
		var limited []*User
		limit := now + int64(within)*86400
		for _, u := range all {
			if !reaches(d, u) || u.Status != Active {
				continue
			}
			if u.Volume > 0 && percent > 0 {
				limited = append(limited, u)
			}
			if ends := u.Ends(); ends != 0 && ends <= limit {
				out.Ending = append(out.Ending, Ending{ID: u.ID, Name: u.Name, Duration: u.Duration, Ends: ends})
			}
		}
		sort.Slice(out.Ending, func(i, j int) bool {
			a, b := out.Ending[i], out.Ending[j]
			if a.Ends != b.Ends {
				return a.Ends < b.Ends
			}
			return a.ID < b.ID
		})
		found, failed := make([]Filling, len(limited)), make([]error, len(limited))
		each(len(limited), func(i int) { found[i], failed[i] = s.filling(limited[i]) })
		for i, f := range found {
			if failed[i] != nil {
				out.UnreadUsage++
			} else if f.Part >= percent*10 {
				out.Filling = append(out.Filling, f)
			}
		}
		sort.Slice(out.Filling, func(i, j int) bool {
			a, b := out.Filling[i], out.Filling[j]
			if a.Part != b.Part {
				return a.Part > b.Part
			}
			return a.ID < b.ID
		})
		return nil
	})
	return out, err
}

// filling is how full the volume of u is, who has a limit.
func (s *Store) filling(u *User) (Filling, error) {
	r, err := s.usage(u)
	if err != nil {
		return Filling{}, err
	}
	// Both are up to 2^61, so the product takes more than 64 bits.
	ceiling := u.ceiling(r)
	hi, lo := bits.Mul64(min(r.Used(), ceiling), 1000)
	part, _ := bits.Div64(hi, lo, ceiling)
	return Filling{ID: u.ID, Name: u.Name, Part: int(part), Resets: r.Resets}, nil
}
