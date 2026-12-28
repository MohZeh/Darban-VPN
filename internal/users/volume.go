package users

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"

	"github.com/MohZeh/Darban-VPN/v2/internal/identity"
	"github.com/MohZeh/Darban-VPN/v2/internal/ledger"
	"github.com/MohZeh/Darban-VPN/v2/internal/usage"
)

// The volume of a user, counted and enforced (G21, docs/design/users-and-profiles.md). What each profile moved is kept in
// the folder beside the users' own (internal/usage), one file for each user. Here is who is counted, what a user's limits
// say of the count, and who has used theirs up. The users' lock is taken before the lock of the usage, never after it.

// ErrUsedUp is a user whose volume is used up: they may not connect, and get no new profile, until the count starts again or
// the volume grows (H4).
var ErrUsedUp = errors.New("volume_used_up")

// Node is the node of every connection today, as api/v1 calls it.
const Node = "local"

// UsageDir is the folder of the usage: usage, beside the users'.
func (s *Store) UsageDir() string {
	return filepath.Join(filepath.Dir(filepath.Clean(s.Dir)), "usage")
}

// lockUsage takes the lock of the usage, and makes its folder.
func (s *Store) lockUsage() (func(), error) {
	if err := os.MkdirAll(s.UsageDir(), 0o700); err != nil {
		return nil, err
	}
	return lock(s.UsageDir() + ".lock")
}

// beganFile holds when this server began to count, in seconds since the epoch.
const beganFile = "began"

// began is when this server began to count: the first time it is asked. A session that is older was open before, as at the
// update to this version, and what it moved until then is nobody's. A file that cannot be read, or that a clock which was
// ahead wrote, is written again. The caller holds the lock of the usage.
func (s *Store) began(now int64) (int64, error) {
	path := filepath.Join(s.UsageDir(), beganFile)
	if data, there, err := ledger.ReadFile(path, 32); err == nil && there {
		if at, err := strconv.ParseInt(strings.TrimSpace(string(data)), 10, 64); err == nil && at > 0 && at <= now {
			return at, nil
		}
	}
	return now, ledger.Write(path, fmt.Appendf(nil, "%d\n", now))
}

// beginUsage makes sure that the count has begun. It fails nothing: the next connection, or the next check, does it.
func (s *Store) beginUsage() {
	if _, err := os.Lstat(filepath.Join(s.UsageDir(), beganFile)); err == nil {
		return
	}
	if unlock, err := s.lockUsage(); err == nil {
		defer unlock()
		_, _ = s.began(s.now())
	}
}

// terms are what u's limits say of the count: the reset is counted from the start of the days, or from the creation while
// there is none.
func (u *User) terms() usage.Terms {
	t := usage.Terms{Limited: u.Volume > 0, Waiting: u.waits()}
	if u.Renewal != nil {
		t.Renewal = u.Renewal.ID
	}
	if u.Reset == Reset30 {
		t.Every, t.From = 30*day, u.Created
		if u.Started > 0 {
			t.From = u.Started
		}
	}
	return t
}

// carried is how many bytes the last renewal carried over that count beside the volume now: r is u's record after Follow. They
// count in the first period after the renewal only. That is the record's to say, so they come back with that period when the
// clock turns out to have been ahead.
func (u *User) carried(r *usage.Record) uint64 {
	if u.Volume == 0 || u.Renewal == nil || r.Turns > 0 {
		return 0
	}
	return u.Renewal.Volume
}

// ceiling is how much u may use in the period of r, 0 for no limit: the volume and what is carried over. Whoever compares the
// usage with a limit asks this, or left, and never Volume.
func (u *User) ceiling(r *usage.Record) uint64 { return u.Volume + u.carried(r) }

// left is what is left of the ceiling of a user with a limit.
func (u *User) left(r *usage.Record) uint64 {
	c := u.ceiling(r)
	return c - min(r.Used(), c)
}

// usage is what u has used, as it counts now. It reads u's file without a lock, since a file is only ever replaced whole, and
// writes nothing.
func (s *Store) usage(u *User) (*usage.Record, error) {
	r, err := usage.Read(s.UsageDir(), u.ID)
	if err != nil {
		return nil, err
	}
	if r == nil {
		r = usage.New(u.ID, s.now())
	}
	r.Follow(u.terms(), s.now())
	return r, nil
}

// usedUp reports whether u has a volume limit and has used it up. Of one whose usage cannot be read nobody knows it, so it is
// false: whoever is refused already stays so (Limits).
func (s *Store) usedUp(u *User) bool {
	if u.Volume == 0 {
		return false
	}
	r, err := s.usage(u)
	return err == nil && u.left(r) == 0
}

// mayAdd refuses a new profile for a user whose time is up, or whose volume is used up (H4).
func (s *Store) mayAdd(u *User) error {
	if err := u.notEnded(s.now()); err != nil {
		return err
	}
	if s.usedUp(u) {
		return fmt.Errorf("%w: the user's volume is used up, so no profile is added", ErrUsedUp)
	}
	return nil
}

// view is u as the verbs show it, with what it has used.
func (s *Store) view(u *User) UserView {
	v := u.view()
	s.meter(&v, u)
	return v
}

// View is view, for the machine interface.
func (s *Store) View(u *User) UserView { return s.view(u) }

func (s *Store) meter(v *UserView, u *User) {
	r, err := s.usage(u)
	if err != nil {
		return
	}
	used := r.Used()
	v.Used, v.Resets, v.Carried = &used, r.Resets, u.carried(r)
	if u.Volume > 0 {
		left := u.left(r)
		v.Left, v.UsedUp = &left, left == 0
	}
}

// followUsage makes u's file of usage what a change of the limits says, once u is written: before are the terms u had. A
// period that ended before the change ends by the old ones. A renewal begins the count anew here. Should it fail, or the server
// stop in between, the next look at the file does it (usage.Record.Follow), so its error is nobody's.
func (s *Store) followUsage(u *User, before usage.Terms) {
	if u.terms() == before {
		return
	}
	unlock, err := s.lockUsage()
	if err != nil {
		return
	}
	defer unlock()
	r, err := usage.Read(s.UsageDir(), u.ID)
	if err != nil || r == nil {
		return
	}
	now := s.now()
	r.Follow(before, now)
	r.Follow(u.terms(), now)
	_, _ = s.writeUsage([]*usage.Record{r})
}

// writeUsage writes the records, side by side, and syncs the folder once. It gives the error of each, nil when none was
// written. The caller holds the lock of the usage.
func (s *Store) writeUsage(records []*usage.Record) (int, []error) {
	errs, wrote := make([]error, len(records)), make([]bool, len(records))
	each(len(records), func(i int) { wrote[i], errs[i] = records[i].Write(s.UsageDir()) })
	n := 0
	for _, w := range wrote {
		if w {
			n++
		}
	}
	if n > 0 {
		if err := ledger.SyncDir(s.UsageDir()); err != nil {
			for i := range errs {
				if wrote[i] {
					errs[i] = errors.Join(errs[i], err)
				}
			}
		}
	}
	return n, errs
}

// each runs fn for 0 to n-1, 16 at a time.
func each(n int, fn func(int)) {
	work, done := make(chan int), make(chan struct{})
	workers := min(16, n)
	for range workers {
		go func() {
			for i := range work {
				fn(i)
			}
			done <- struct{}{}
		}()
	}
	for i := range n {
		work <- i
	}
	close(work)
	for range workers {
		<-done
	}
}

// Traffic is what is said of one session of a profile (usage.Traffic).
type Traffic = usage.Traffic

// Counted is what became of a Traffic. Later is why it could not be counted now, so an event must wait. Odd is why it was
// not counted, and never will be.
type Counted struct{ Later, Odd string }

// maxRate is the most bytes one connection can move in a second, both ways together: 10 Gbit/s each way.
const maxRate = 2_500_000_000

// odd is why the end of a session cannot be true, or "". The event is written by OpenVPN's own user, so it is held against what
// this tool knows itself: the clock, when the profile was made, and how much one connection can move. A session that OpenVPN
// was seen to have needs no look at its start.
func odd(p *Profile, t Traffic, known bool, now int64) string {
	switch {
	case t.Start > now+5:
		return "it says that the session began after now"
	case !known && t.Start < p.Created-5:
		return "it says that the session began before the profile was made"
	case t.Bytes > uint64(max(now-t.Start, 0)+5)*maxRate:
		return "it says more bytes than a connection can move in that time"
	}
	return ""
}

// Count adds what is said of the sessions to the usage of the users who hold the profiles, and gives what became of each, in
// order. boot is the ID of this boot. Everything of one user is one write; a user whose file cannot be read or written holds
// nobody else up. A profile that no user holds is not counted. An error is that nothing was counted. It checks nothing of who
// asks. With a reading of the kernel's counters, the ends get the bytes OpenVPN did not hear of (usage.Meter).
func (s *Store) Count(boot string, seen []Traffic, now *usage.Reading) ([]Counted, error) {
	asked := len(seen)
	out := make([]Counted, asked)
	unlock, err := lock(s.lockPath())
	if err != nil {
		return nil, err
	}
	held := true
	release := func() {
		if held {
			held = false
			unlock()
		}
	}
	defer release()
	made, err := s.exists()
	if err != nil || !made {
		return out, err
	}
	ix, _, err := s.loadIndex()
	if err != nil {
		return nil, err
	}
	// The usage is locked before the users are let go, so a change of a limit after this is counted after this. The meter is
	// read and written under this lock too.
	free, err := s.lockUsage()
	if err != nil {
		return nil, err
	}
	defer free()
	var meter *usage.Meter
	if now != nil {
		if m, ok := usage.ReadMeter(now.Path); ok {
			meter, seen = m, m.Settle(*now, seen)
			out = make([]Counted, len(seen))
		}
	}
	of := map[string][]int{}
	var ids []string
	for i, t := range seen {
		id, ok := ix[t.Profile]
		if !ok {
			continue
		}
		if of[id] == nil {
			ids = append(ids, id)
		}
		of[id] = append(of[id], i)
	}
	users := make([]*User, len(ids))
	failed := make([]error, len(ids))
	each(len(ids), func(i int) {
		if users[i], failed[i] = s.readUser(ids[i]); errors.Is(failed[i], identity.ErrNotFound) {
			// A line of the index whose user is gone: the profile is nobody's, so there is nothing to wait for.
			users[i], failed[i] = nil, nil
		}
	})
	release()
	at := s.now()
	began, err := s.began(at)
	if err != nil {
		return nil, err
	}
	records := make([]*usage.Record, len(ids))
	each(len(ids), func(i int) {
		if users[i] != nil && failed[i] == nil {
			records[i], failed[i] = usage.Read(s.UsageDir(), ids[i])
		}
	})
	var write []*usage.Record
	var whose []int
	for i, u := range users {
		if u == nil || failed[i] != nil {
			continue
		}
		r := records[i]
		if r == nil {
			r = usage.New(u.ID, at)
		}
		r.Follow(u.terms(), at)
		for _, n := range of[ids[i]] {
			t, p := seen[n], u.profile(seen[n].Profile)
			if p == nil {
				continue
			}
			sample := usage.Sample{Profile: t.Profile, Node: Node, Start: t.Start, Bytes: t.Bytes, Open: t.Open, Baseline: t.Start < began}
			if !t.Open {
				if out[n].Odd = odd(p, t, sample.Baseline || r.Known(boot, sample), at); out[n].Odd != "" {
					continue
				}
			}
			if _, err := r.Count(boot, sample, at); err != nil {
				failed[i] = err
			}
		}
		if failed[i] == nil && len(r.Profiles) > 0 {
			write, whose = append(write, r), append(whose, i)
		}
	}
	_, errs := s.writeUsage(write)
	for i, err := range errs {
		failed[whose[i]] = errors.Join(failed[whose[i]], err)
	}
	for i, err := range failed {
		if err != nil {
			for _, n := range of[ids[i]] {
				out[n] = Counted{Later: strings.ReplaceAll(err.Error(), "\n", "; ")}
				if meter != nil {
					meter.Owe(seen[n])
				}
			}
		}
	}
	if meter != nil {
		meter.Write(now.Path)
	}
	return out[:asked], nil
}
