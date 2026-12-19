package users

import (
	"errors"
	"fmt"
	"sort"

	"github.com/MohZeh/Darban-VPN/internal/identity"
)

// The duration of a user, enforced (G21, docs/design/users-and-profiles.md): when it starts, when it ends, and who may
// not connect now.

const day = 86400

// maxStart is the latest start of a duration, the last second of the year 9999: an end after it is still a time.
const maxStart = 253402300799

// Ends is when u's days end, in seconds since the epoch, the first second in which they may not connect: 0 with no
// limit, and while the days wait for the first connection.
func (u *User) Ends() int64 {
	if u.Duration <= 0 || u.Started <= 0 {
		return 0
	}
	return u.Started + int64(u.Duration)*day
}

// Ended reports whether u's time is up at now: a duration that has started, and has passed.
func (u *User) Ended(now int64) bool { return u.Ends() > 0 && now >= u.Ends() }

// waits reports whether u's days wait for the first connection. Without a duration nothing counts from that connection,
// so nothing waits for it.
func (u *User) waits() bool { return u.Duration > 0 && u.Start == StartFirst && u.Started == 0 }

// setDuration puts days on u. Days given to a user who had no limit begin anew: with the start "first" they wait for the
// next connection, whatever connection was recorded under an earlier limit. Otherwise 30 days given today could have
// passed already.
func (u *User) setDuration(days int) {
	if u.Duration == 0 && days > 0 && u.Start == StartFirst {
		u.Started = 0
	}
	u.Duration = days
}

// Over is a user whose time is up, and their active profiles, sorted.
type Over struct {
	ID       string
	Ends     int64
	Profiles []string
}

// Limits is what the users say now about who may connect.
type Limits struct {
	// Denied are the active profiles that may not connect, sorted: those of a suspended user, and of one whose time is up.
	Denied []string
	// Over are the users whose time is up, suspended or not.
	Over []Over
	// Waiting are the active profiles of the users whose days wait for the first connection, sorted.
	Waiting []string
	// Limited is how many users have a duration.
	Limited int
}

// Limits reads the users as they are, under the store's lock, and writes nothing; like Servable, it checks nothing of
// who asks. A user whose file cannot be read is in none of it.
func (s *Store) Limits() (Limits, error) {
	var out Limits
	unlock, err := lock(s.lockPath())
	if err != nil {
		return out, err
	}
	defer unlock()
	made, err := s.exists()
	if err != nil || !made {
		return out, err
	}
	all, _, err := s.all()
	if err != nil {
		return out, err
	}
	now := s.now()
	for _, u := range all {
		if u.Duration > 0 {
			out.Limited++
		}
		over := u.Ended(now)
		if u.Status != Suspended && !over && !u.waits() {
			continue
		}
		var active []string
		for _, p := range u.Profiles {
			if p.Status == ProfileActive {
				active = append(active, p.ID)
			}
		}
		sort.Strings(active)
		if u.Status == Suspended || over {
			out.Denied = append(out.Denied, active...)
		}
		if over {
			out.Over = append(out.Over, Over{ID: u.ID, Ends: u.Ends(), Profiles: active})
		}
		if u.waits() {
			out.Waiting = append(out.Waiting, active...)
		}
	}
	sort.Strings(out.Denied)
	sort.Strings(out.Waiting)
	return out, nil
}

// Denied lists the profiles that may not connect now, because their user is suspended or their time is up: the active
// ones, sorted. The connection script reads them from a file that darban writes from this list.
func (s *Store) Denied() ([]string, error) {
	l, err := s.Limits()
	return l.Denied, err
}

// Seen is a connection of a profile that OpenVPN accepted: Up is when, in hundredths of a second since the boot, and At
// the wall clock then, in microseconds. Both 0 is a profile that is connected now, whenever it connected.
type Seen struct {
	Profile string
	Up, At  int64
}

// moment is when c was made, as the clock of now says it. The age of a connection is taken from the clock since boot,
// which nothing moves; the wall clock of the event is used when it agrees with that within two seconds, and otherwise,
// when the clock jumped in between, it is now less that age. Never after now, and never before the user was made, as far
// as the clock allows both.
func (c Seen) moment(now, up, created int64) int64 {
	at := now
	if c.Up > 0 && c.Up <= up {
		at = now - (up-c.Up)/100
		if wall := c.At / 1000000; wall-at <= 2 && at-wall <= 2 {
			at = wall
		}
	}
	return min(max(at, created), now)
}

// Started is a user whose days began, and when.
type Started struct {
	ID string
	At int64
}

// Connected records the first accepted connection of each user whose days wait for it, once: up is the time since boot
// now, as Seen has it. Whoever does not wait is left as they are and nothing is written for them, so a connection read
// twice, or two at the same moment, change nothing more. Only the users of the profiles given are read. A user that cannot
// be read or written does not stop the others; the error says so at the end. It checks nothing of who asks.
func (s *Store) Connected(up int64, seen []Seen) ([]Started, error) {
	unlock, err := lock(s.lockPath())
	if err != nil {
		return nil, err
	}
	defer unlock()
	made, err := s.exists()
	if err != nil || !made {
		return nil, err
	}
	ix, _, err := s.loadIndex()
	if err != nil {
		return nil, err
	}
	now := s.now()
	var out []Started
	var failed []error
	for _, c := range seen {
		u, err := s.holder(ix, c.Profile)
		if err != nil {
			failed = append(failed, err)
			continue
		}
		if u == nil || !u.waits() {
			continue
		}
		u.Started = c.moment(now, up, u.Created)
		changed(u)
		if err := s.writeUser(u); err != nil {
			failed = append(failed, err)
			continue
		}
		out = append(out, Started{ID: u.ID, At: u.Started})
	}
	return out, errors.Join(failed...)
}

// The states of a user's days: they wait for the first connection, they run, or they have ended.
const (
	TimeWaiting = "waiting"
	TimeRunning = "running"
	TimeEnded   = "ended"
)

// TimeState is the state of v's days now, "" without a limit.
func (s *Store) TimeState(v UserView) string {
	switch {
	case v.Duration == 0:
		return ""
	case v.Ends == 0:
		return TimeWaiting
	case s.now() >= v.Ends:
		return TimeEnded
	}
	return TimeRunning
}

// notEnded refuses a new profile for a user whose time is up (H4).
func (u *User) notEnded(now int64) error {
	if u.Ended(now) {
		return fmt.Errorf("%w: the user's time is up, so no profile is added", ErrEnded)
	}
	return nil
}

// CheckStart refuses a time no duration can count from.
func CheckStart(at int64) error {
	if at < 1 || at > maxStart {
		return fmt.Errorf("%w: a start at a time needs the time, in seconds since 1970", identity.ErrInvalid)
	}
	return nil
}
