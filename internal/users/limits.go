package users

import (
	"errors"
	"fmt"
	"slices"
	"sort"
	"strings"

	"github.com/MohZeh/Darban-VPN/v2/internal/caindex"
	"github.com/MohZeh/Darban-VPN/v2/internal/identity"
	"github.com/MohZeh/Darban-VPN/v2/internal/ledger"
	"github.com/MohZeh/Darban-VPN/v2/internal/usage"
	"github.com/MohZeh/Darban-VPN/v2/internal/watch"
)

// The duration of a user, enforced (G21, docs/design/users-and-profiles.md): when it starts, when it ends, and who may
// not connect now, for whatever reason. The volume is in volume.go.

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

// aheadBy is how far in the future, in seconds, a start may be before it is said: a clock that is set right by seconds or a
// few minutes moves the end of the days by no more than that. It is what a CRL may begin later too (darban_verify_crl).
const aheadBy = 300

// ahead reports whether u's days began at a time that is still to come although nobody chose it, so the clock was ahead when
// it was recorded: the first connection, the user's creation, or the last renewal. A start that is none of these was set
// with a date, and may be in the future.
func (u *User) ahead(now int64) bool {
	if u.Duration == 0 || u.Started <= now+aheadBy {
		return false
	}
	return u.Start == StartFirst || u.Started == u.Created || u.Renewal != nil && u.Started == u.Renewal.Time
}

// setDuration puts days on u. Days given to a user who had no limit begin anew: with the start "first" they wait for the
// next connection, whatever connection was recorded under an earlier limit. Otherwise 30 days given today could have
// passed already.
func (u *User) setDuration(days int) {
	if u.Duration == 0 && days > 0 && u.Start == StartFirst {
		u.Started = 0
	}
	u.Duration = days
	if u.Renewal != nil && u.Renewal.Days > 0 {
		// None of these days is one a renewal carried over.
		r := *u.Renewal
		r.Days = 0
		u.Renewal = &r
	}
}

// Over is a user whose time is up, and their active profiles, sorted.
type Over struct {
	ID       string
	Ends     int64
	Profiles []string
}

// Full is a user whose volume is used up, that volume, with what a renewal carried over (User.ceiling), and their active
// profiles, sorted.
type Full struct {
	ID       string
	Volume   uint64
	Profiles []string
}

// Ahead is a user whose days began in the future by the clock's fault, and when (User.ahead).
type Ahead struct {
	ID, Name string
	Started  int64
}

// Limits is what the users say now about who may connect.
type Limits struct {
	// Denied are the active profiles that may not connect, sorted: those of a suspended user, of one whose time is up, and of
	// one whose volume is used up.
	Denied []string
	// Full are the users whose volume is used up, suspended or not.
	Full []Full
	// Metered is how many users have a volume limit.
	Metered int
	// Unread are the users with a volume limit whose usage cannot be read, by ID, sorted. Whoever of their profiles is refused
	// stays so, and nobody is added.
	Unread []string
	// Over are the users whose time is up, suspended or not.
	Over []Over
	// Waiting are the active profiles of the users whose days wait for the first connection, sorted.
	Waiting []string
	// Ahead are the users whose days began at a time that is still to come and that nobody chose. It refuses nobody.
	Ahead []Ahead
	// Limited is how many users have a duration.
	Limited int
	// Damaged are the users whose files cannot be read, by ID, sorted. What the list says of their profiles stays.
	Damaged []string
	// Watched is how many users with a volume limit are connected and watched between two checks (Watch).
	Watched int
}

// Watch is an answer of OpenVPN from which Limits writes the file of the watcher (internal/watch).
type Watch struct {
	// Dir is the watcher's folder.
	Dir string
	// Asked is when OpenVPN was asked, in hundredths of a second since boot.
	Asked int64
	// Open are the sessions it said. What they moved is counted already (Count).
	Open []Traffic
}

// Refusals is what Limits looks at besides the users, to know whom OpenVPN refuses; either may be "".
type Refusals struct {
	// List is the file of the connections OpenVPN refuses now, darban-denied. A name of it that no user who can be read
	// holds stays refused while a user's file cannot be read: it may be a profile of that user, and nobody can tell.
	List string
	// PKI is the CA's folder. A profile that was revoked or removed, and whose certificate the CA's database does not have, is
	// in no CRL, so it is refused by the list, unless it is another CA's.
	PKI string
	// Watch, unless it is nil, is an answer of OpenVPN, from which the file of the watcher is written.
	Watch *Watch
}

// listFirst is the first line of darban-denied, as engine_deny_write (lib/darban/engine.sh) writes it.
const listFirst = "# darban-denied 1"

// names are the profiles r.List refuses now. One that is not there refuses none.
func (r Refusals) names() ([]string, error) {
	if r.List == "" {
		return nil, nil
	}
	data, there, err := ledger.ReadFile(r.List, MaxIndex)
	if err != nil || !there {
		return nil, err
	}
	lines := strings.Split(strings.TrimSuffix(string(data), "\n"), "\n")
	if lines[0] != listFirst {
		return nil, nil // the script does not read such a list either
	}
	var out []string
	for _, name := range lines[1:] {
		if ledger.ValidID(name) {
			out = append(out, name)
		}
	}
	return out, nil
}

// Limits reads the users as they are, under the store's lock, and writes nothing but the file of r.Watch; like Servable, it checks nothing of
// who asks. A user whose file cannot be read is named in Damaged, and holds nobody else up.
func (s *Store) Limits(r Refusals) (Limits, error) {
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
	all, damaged, err := s.all()
	if err != nil {
		return out, err
	}
	out.Damaged = damaged
	still, err := s.refusedStill(all, len(damaged) > 0, r)
	if err != nil {
		return out, err
	}
	out.Denied = still
	now := s.now()
	full, unread, left, ceiling := make([]bool, len(all)), make([]bool, len(all)), make([]uint64, len(all)), make([]uint64, len(all))
	each(len(all), func(i int) {
		if u := all[i]; u.Volume > 0 {
			r, err := s.usage(u)
			if unread[i] = err != nil; err == nil {
				ceiling[i], left[i] = u.ceiling(r), u.left(r)
				full[i] = left[i] == 0
			}
		}
	})
	var refused []string
	for i, u := range all {
		if u.Duration > 0 {
			out.Limited++
		}
		if u.ahead(now) {
			out.Ahead = append(out.Ahead, Ahead{ID: u.ID, Name: u.Name, Started: u.Started})
		}
		if u.Volume > 0 {
			out.Metered++
		}
		if unread[i] {
			if out.Unread == nil {
				if refused, err = r.names(); err != nil {
					return Limits{}, err
				}
			}
			out.Unread = append(out.Unread, u.ID)
			for _, p := range u.Profiles {
				if p.Status == ProfileActive && slices.Contains(refused, p.ID) {
					out.Denied = append(out.Denied, p.ID)
				}
			}
		}
		over := u.Ended(now)
		if u.Status != Suspended && !over && !full[i] && !u.waits() {
			continue
		}
		var active []string
		for _, p := range u.Profiles {
			if p.Status == ProfileActive {
				active = append(active, p.ID)
			}
		}
		sort.Strings(active)
		if u.Status == Suspended || over || full[i] {
			out.Denied = append(out.Denied, active...)
		}
		if full[i] {
			out.Full = append(out.Full, Full{ID: u.ID, Volume: ceiling[i], Profiles: active})
		}
		if over {
			out.Over = append(out.Over, Over{ID: u.ID, Ends: u.Ends(), Profiles: active})
		}
		if u.waits() {
			out.Waiting = append(out.Waiting, active...)
		}
	}
	sort.Strings(out.Denied)
	out.Denied = slices.Compact(out.Denied)
	sort.Strings(out.Waiting)
	if r.Watch != nil {
		// Without the file nobody is watched, and the five-minute check does what it always does: that stops nothing here.
		out.Watched, _ = r.Watch.write(all, left, now)
	}
	return out, nil
}

// write writes the file of the watcher: the users with something left who may connect, and where they are connected.
func (w *Watch) write(all []*User, left []uint64, now int64) (int, error) {
	holder, lefts := map[string]string{}, map[string]uint64{}
	for i, u := range all {
		if left[i] == 0 || !u.watched(now) {
			continue
		}
		lefts[u.ID] = left[i]
		for _, p := range u.Profiles {
			holder[p.ID] = u.ID
		}
	}
	open := map[string]string{}
	for _, t := range w.Open {
		if id := holder[t.Profile]; t.Open && t.Address != "" {
			open[t.Address] = id
		}
	}
	return watch.Put(w.Dir, w.Asked, open, lefts)
}

// watched reports whether u is one the watcher looks after while they are connected and have something left: whoever may not
// connect is the next check's.
func (u *User) watched(now int64) bool {
	return u.Volume > 0 && u.Status != Suspended && !u.Ended(now)
}

// refusedStill are the profiles refused for another reason than the state of a user who can be read (Refusals).
func (s *Store) refusedStill(all []*User, damaged bool, r Refusals) ([]string, error) {
	var out, ended []string
	held := map[string]bool{}
	caID := ""
	if r.PKI != "" {
		caID = caIDOf(r.PKI)
	}
	for _, u := range all {
		for i := range u.Profiles {
			p := &u.Profiles[i]
			held[p.ID] = true
			if p.Status != ProfileActive && r.PKI != "" && !p.foreign(caID) {
				ended = append(ended, p.ID)
			}
		}
	}
	known := true
	if len(ended) > 0 {
		listed := map[string]bool{}
		idx, err := caindex.Read(r.PKI)
		// An empty database is one that was lost. Without it nobody can tell what the CRL refuses: what the list refuses now
		// stays, and nothing is added.
		known = err == nil && len(idx.Rows) > 0
		if known {
			for _, row := range idx.Rows {
				listed[row.CN] = true
			}
			for _, cn := range ended {
				if !listed[cn] {
					out = append(out, cn)
				}
			}
		}
	}
	if known && !damaged {
		return out, nil
	}
	now, err := r.names()
	if err != nil {
		return nil, err
	}
	for _, name := range now {
		if damaged && !held[name] || !known && slices.Contains(ended, name) {
			out = append(out, name)
		}
	}
	return out, nil
}

// Denied lists the profiles that may not connect now, because their user is suspended, their time is up or their volume is used
// up: the active ones, sorted. The connection script reads them from a file that darban writes from this list.
func (s *Store) Denied() ([]string, error) {
	l, err := s.Limits(Refusals{})
	return l.Denied, err
}

// Seen is a connection of a profile that OpenVPN accepted: Up is when, in hundredths of a second since the boot, and At
// the wall clock then, in microseconds. Both 0 is a profile that is connected now, whenever it connected.
// Address is the one it has in the tunnel, or "".
type Seen struct {
	Profile string
	Up, At  int64
	Address string
}

// moment is when c was made, as the clock of now says it. The age of a connection is taken from the clock since boot,
// which nothing moves; the wall clock of the event is used when it agrees with that within two seconds, and otherwise,
// when the clock jumped in between, it is now less that age. Never after now, and never before since, when the user was
// made or last renewed, as far as the clock allows both.
func (c Seen) moment(now, up, since int64) int64 {
	at := now
	if c.Up > 0 && c.Up <= up {
		at = now - (up-c.Up)/100
		if wall := c.At / 1000000; wall-at <= 2 && at-wall <= 2 {
			at = wall
		}
	}
	return min(max(at, since), now)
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
//
// With the folder of the watcher in dir, the connections of a user with a volume limit join its file; watched says that there
// were such. One that cannot be written there waits for the next check.
func (s *Store) Connected(up int64, seen []Seen, dir string) (out []Started, watched bool, err error) {
	unlock, err := lock(s.lockPath())
	if err != nil {
		return nil, false, err
	}
	defer unlock()
	made, err := s.exists()
	if err != nil || !made {
		return nil, false, err
	}
	ix, _, err := s.loadIndex()
	if err != nil {
		return nil, false, err
	}
	if len(seen) > 0 {
		s.beginUsage()
	}
	now := s.now()
	var failed []error
	var join []watch.User
	for _, c := range seen {
		u, err := s.holder(ix, c.Profile)
		if err != nil {
			failed = append(failed, err)
			continue
		}
		if u == nil {
			continue
		}
		if dir != "" && c.Address != "" && u.watched(now) {
			if r, err := s.usage(u); err == nil && u.left(r) > 0 {
				join = append(join, watch.User{ID: u.ID, Left: min(u.left(r), usage.MaxBytes), Addresses: []watch.Address{{Address: c.Address, At: up}}})
			}
		}
		if !u.waits() {
			continue
		}
		since := u.Created
		if u.Renewal != nil {
			since = max(since, u.Renewal.Time)
		}
		u.Started = c.moment(now, up, since)
		changed(u)
		if err := s.writeUser(u); err != nil {
			failed = append(failed, err)
			continue
		}
		out = append(out, Started{ID: u.ID, At: u.Started})
	}
	if err := watch.Add(dir, join); err != nil {
		failed = append(failed, err)
	}
	return out, len(join) > 0, errors.Join(failed...)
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
