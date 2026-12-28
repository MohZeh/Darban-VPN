package users

import (
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/MohZeh/Darban-VPN/v2/internal/identity"
)

// limited is a migrated fixture with a user of 30 days that wait for the first connection, and two profiles. The clock
// since boot says 10000 seconds at the time of the fixture.
type limited struct {
	*fixture
	user     string
	one, two string
}

const bootUp = 1000000

func newLimited(t *testing.T) *limited {
	t.Helper()
	l := &limited{fixture: migrated(t), one: cn(t), two: cn(t)}
	u := create(t, l.store, root, NewUser{Name: "limited", Profiles: []NewProfile{{ID: l.one}, {ID: l.two}}})
	l.user = u.ID
	if _, err := l.store.SetDuration(root, u.ID, 30); err != nil {
		t.Fatal(err)
	}
	// Made a day ago, so a connection of the last hours is after it.
	l.change(t, func(u *User) { u.Created -= day })
	return l
}

func (l *limited) change(t *testing.T, to func(u *User)) {
	t.Helper()
	u, err := l.store.readUser(l.user)
	if err != nil {
		t.Fatal(err)
	}
	to(u)
	if err := l.store.writeUser(u); err != nil {
		t.Fatal(err)
	}
}

func (l *limited) read(t *testing.T) UserView {
	t.Helper()
	u, err := l.store.Get(root, l.user)
	if err != nil {
		t.Fatal(err)
	}
	return u
}

// at moves the clock of the store.
func (l *limited) at(seconds int64) { l.store.Now = func() time.Time { return time.Unix(seconds, 0) } }

// seen is a connection of profile that many seconds ago, whose wall clock was wrong by off seconds.
func (l *limited) seen(profile string, ago, off int64) Seen {
	return Seen{Profile: profile, Up: bootUp - ago*100, At: (l.store.now() - ago + off) * 1000000}
}

func (l *limited) connected(t *testing.T, seen ...Seen) []Started {
	t.Helper()
	got, _, err := l.store.Connected(bootUp, seen, "")
	if err != nil {
		t.Fatal(err)
	}
	return got
}

func TestTheFirstConnectionIsRecordedOnce(t *testing.T) {
	l := newLimited(t)
	before := l.read(t)
	first := l.store.now() - 100
	// Two profiles in one read: the first in the queue begins the days.
	got := l.connected(t, l.seen(l.one, 100, 0), l.seen(l.two, 90, 0), l.seen(l.one, 100, 0))
	if len(got) != 1 || got[0] != (Started{ID: l.user, At: first}) {
		t.Fatalf("the first connection: %+v", got)
	}
	u := l.read(t)
	if u.Started != first || u.Ends != first+30*day || u.Start != StartFirst || u.Version != before.Version+1 {
		t.Errorf("the user after it: %+v", u)
	}
	// An event read twice, another profile and a client that is seen connected change nothing, not even the file.
	path := l.store.userPath(l.user)
	old := time.Unix(1000000000, 0)
	if err := os.Chtimes(path, old, old); err != nil {
		t.Fatal(err)
	}
	if got := l.connected(t, l.seen(l.one, 100, 0), l.seen(l.two, 5, 0), Seen{Profile: l.two}); len(got) != 0 {
		t.Errorf("a later connection: %+v", got)
	}
	if info, err := os.Stat(path); err != nil || !info.ModTime().Equal(old) {
		t.Errorf("the user was written again: %v, %v", info, err)
	}
}

func TestTwoProfilesAtTheSameMoment(t *testing.T) {
	l := newLimited(t)
	var wait sync.WaitGroup
	var mu sync.Mutex
	var started []Started
	for i, profile := range []string{l.one, l.two, l.one, l.two} {
		wait.Add(1)
		go func() {
			defer wait.Done()
			got, _, err := l.store.Connected(bootUp, []Seen{l.seen(profile, int64(10*i), 0)}, "")
			mu.Lock()
			defer mu.Unlock()
			if err != nil {
				t.Error(err)
			}
			started = append(started, got...)
		}()
	}
	wait.Wait()
	if len(started) != 1 || l.read(t).Started != started[0].At {
		t.Errorf("recorded %+v, the user has %d", started, l.read(t).Started)
	}
}

func TestTheMomentOfAConnection(t *testing.T) {
	for _, c := range []struct {
		name          string
		seen          func(l *limited) Seen
		want          func(now int64) int64
		createdBefore int64
	}{
		{"its own clock", func(l *limited) Seen { return l.seen(l.one, 100, -1) }, func(now int64) int64 { return now - 101 }, day},
		{"the clock jumped ahead since", func(l *limited) Seen { return l.seen(l.one, 100, -86400*365) }, func(now int64) int64 { return now - 100 }, day},
		{"the clock jumped back since", func(l *limited) Seen { return l.seen(l.one, 100, 86400*365) }, func(now int64) int64 { return now - 100 }, day},
		{"a moment after now", func(l *limited) Seen { return l.seen(l.one, 0, 2) }, func(now int64) int64 { return now }, day},
		{"after the clock since boot", func(l *limited) Seen { return l.seen(l.one, -500, 0) }, func(now int64) int64 { return now }, day},
		{"before the user was made", func(l *limited) Seen { return l.seen(l.one, 100, 0) }, func(now int64) int64 { return now - 40 }, 40},
		{"seen connected, with no event", func(l *limited) Seen { return Seen{Profile: l.one} }, func(now int64) int64 { return now }, day},
	} {
		l := newLimited(t)
		l.change(t, func(u *User) { u.Created = l.store.now() - c.createdBefore })
		l.connected(t, c.seen(l))
		if got, want := l.read(t).Started, c.want(l.store.now()); got != want {
			t.Errorf("%s: %d, want %d", c.name, got, want)
		}
	}
}

// Nobody whose days do not wait is written: no duration, a start of another kind, and a name no user holds.
func TestAConnectionThatBeginsNothing(t *testing.T) {
	for name, change := range map[string]func(u *User){
		"no duration":     func(u *User) { u.Duration = 0 },
		"a start at":      func(u *User) { u.Start, u.Started = StartAt, 1700000000 },
		"started already": func(u *User) { u.Started = 1700000000 },
	} {
		l := newLimited(t)
		l.change(t, change)
		before := l.read(t)
		if got := l.connected(t, l.seen(l.one, 1, 0)); len(got) != 0 || l.read(t).Version != before.Version || l.read(t).Started != before.Started {
			t.Errorf("%s: %+v, %+v", name, got, l.read(t))
		}
	}
	l := newLimited(t)
	// One that cannot be read does not stop the other.
	broken := create(t, l.store, root, NewUser{Name: "broken", Profiles: []NewProfile{{ID: cn(t)}}})
	writeFile(t, l.store.userPath(broken.ID), "{")
	got, _, err := l.store.Connected(bootUp, []Seen{{Profile: cn(t)}, {Profile: broken.Profiles[0].ID}, {Profile: l.one}}, "")
	if err == nil || len(got) != 1 || got[0].ID != l.user {
		t.Errorf("with a user that cannot be read: %+v, %v", got, err)
	}
	if got, _, err := newFixture(t).store.Connected(bootUp, []Seen{{Profile: l.one}}, ""); err != nil || len(got) != 0 {
		t.Errorf("with no store: %+v, %v", got, err)
	}
}

func (l *limited) denied(t *testing.T, what string, want bool) Limits {
	t.Helper()
	got, err := l.store.Limits(Refusals{})
	if err != nil {
		t.Fatal(err)
	}
	var all []string
	if want {
		all = []string{l.one, l.two}
		slices.Sort(all)
	}
	if !slices.Equal(got.Denied, all) {
		t.Errorf("%s: denied %v, want %v", what, got.Denied, all)
	}
	return got
}

func TestTheEndOfTheDays(t *testing.T) {
	l := newLimited(t)
	now := l.store.now()
	if got := l.denied(t, "waiting", false); len(got.Waiting) != 2 || got.Limited != 1 || len(got.Over) != 0 {
		t.Errorf("waiting: %+v", got)
	}
	l.connected(t, Seen{Profile: l.one})
	l.at(now + 30*day - 1)
	if got := l.denied(t, "one second left", false); len(got.Waiting) != 0 || len(got.Over) != 0 || got.Limited != 1 {
		t.Errorf("one second left: %+v", got)
	}
	if s := l.store.TimeState(l.read(t)); s != TimeRunning {
		t.Errorf("one second left: %s", s)
	}
	l.at(now + 30*day)
	got := l.denied(t, "the second it ends", true)
	if len(got.Over) != 1 || got.Over[0].ID != l.user || got.Over[0].Ends != now+30*day || len(got.Over[0].Profiles) != 2 {
		t.Errorf("the second it ends: %+v", got)
	}
	if s := l.store.TimeState(l.read(t)); s != TimeEnded {
		t.Errorf("the second it ends: %s", s)
	}
	// An ended user gets no new profile, and a revoked one is not listed.
	_, err := l.store.ProfileName(root, l.user, "Watch")
	is(t, "a profile for an ended user", err, ErrEnded)
	if _, err := l.store.RevokeProfile(root, l.user, l.two); err != nil {
		t.Fatal(err)
	}
	if list, err := l.store.Denied(); err != nil || !slices.Equal(list, []string{l.one}) {
		t.Errorf("after a revocation: %v, %v", list, err)
	}
}

// Suspended and ended are two things: neither a resume nor more days undoes the other.
func TestSuspendedAndEnded(t *testing.T) {
	l := newLimited(t)
	now := l.store.now()
	l.connected(t, Seen{Profile: l.one})
	if _, err := l.store.Suspend(root, l.user); err != nil {
		t.Fatal(err)
	}
	// The clock does not stop while they are suspended.
	l.at(now + 30*day)
	if got := l.denied(t, "suspended and ended", true); len(got.Over) != 1 {
		t.Errorf("suspended and ended: %+v", got)
	}
	if _, err := l.store.Resume(root, l.user); err != nil {
		t.Fatal(err)
	}
	l.denied(t, "resumed, and still ended", true)
	if _, err := l.store.Suspend(root, l.user); err != nil {
		t.Fatal(err)
	}
	if _, err := l.store.AddDays(root, l.user, 5, ""); err != nil {
		t.Fatal(err)
	}
	if got := l.denied(t, "more days, and still suspended", true); len(got.Over) != 0 {
		t.Errorf("more days: %+v", got)
	}
	if _, err := l.store.Resume(root, l.user); err != nil {
		t.Fatal(err)
	}
	l.denied(t, "resumed with days", false)
}

func TestEveryChangeOfTheDaysMovesTheEnd(t *testing.T) {
	for name, change := range map[string]func(l *limited) error{
		"more days":  func(l *limited) error { _, err := l.store.SetDuration(root, l.user, 31); return err },
		"days added": func(l *limited) error { _, err := l.store.AddDays(root, l.user, 1, ""); return err },
		"no limit":   func(l *limited) error { _, err := l.store.SetDuration(root, l.user, 0); return err },
		"a later start": func(l *limited) error {
			_, err := l.store.SetStart(root, l.user, StartAt, l.store.now()-day)
			return err
		},
		"a start at the next connection": func(l *limited) error { _, err := l.store.SetStart(root, l.user, StartFirst, 0); return err },
		"an add-on with days": func(l *limited) error {
			plan, err := l.store.CreatePlan(root, PlanValues{Name: "Week", Kind: Addon, Duration: 7})
			if err == nil {
				_, err = l.store.Addon(root, l.user, plan.ID, nil, "")
			}
			return err
		},
	} {
		l := newLimited(t)
		now := l.store.now()
		l.connected(t, Seen{Profile: l.one})
		l.at(now + 30*day)
		l.denied(t, name+", before", true)
		if err := change(l); err != nil {
			t.Errorf("%s: %v", name, err)
		}
		l.denied(t, name, false)
	}
	l := newLimited(t)
	l.connected(t, Seen{Profile: l.one})
	l.at(l.store.now() + 10*day)
	if _, err := l.store.SetDuration(root, l.user, 10); err != nil {
		t.Fatal(err)
	}
	l.denied(t, "fewer days, that end now", true)
}

// Days given to a user who had none begin anew; a change of the days of one who has some does not.
func TestDaysAfterNoLimitWaitAgain(t *testing.T) {
	l := newLimited(t)
	l.connected(t, Seen{Profile: l.one})
	began := l.read(t).Started
	for _, c := range []struct {
		days int
		want int64
	}{{60, began}, {0, began}, {30, 0}} {
		u, err := l.store.SetDuration(root, l.user, c.days)
		if err != nil || u.Started != c.want {
			t.Errorf("%d days: %+v, %v", c.days, u, err)
		}
	}
	if s := l.store.TimeState(l.read(t)); s != TimeWaiting {
		t.Errorf("after no limit: %s", s)
	}
	if _, err := l.store.SetStart(root, l.user, StartAt, maxStart+1); err == nil {
		t.Error("a start after the year 9999 is taken")
	} else {
		is(t, "a start after the year 9999", err, identity.ErrInvalid)
	}
}

// darban-core users denied and connected, as darban calls them.
func TestTheCommandsOfTheDays(t *testing.T) {
	l := newLimited(t)
	both := []string{l.one, l.two}
	slices.Sort(both)
	rc, out, _ := call(l.fixture, "denied")
	if rc != 0 || out != "waiting\t"+both[0]+"\nwaiting\t"+both[1]+"\nlimited\t1\n" {
		t.Errorf("denied, waiting: %d %q", rc, out)
	}
	for _, bad := range []string{"not a connection\n", l.one + " 5\n", l.one + " -5 6\n"} {
		l.stdin = bad
		if rc, out, _ := call(l.fixture, "connected", "--uptime", "1000000"); rc == 0 || out != "" {
			t.Errorf("connected with %q: %d %q", bad, rc, out)
		}
	}
	l.stdin = l.one + "\n"
	rc, out, errText := call(l.fixture, "connected", "--uptime", "1000000")
	started := l.read(t).Started
	if rc != 0 || started == 0 || out != fmt.Sprintf("started\t%s\t%d\n", l.user, started) {
		t.Errorf("connected: %d %q %q, started %d", rc, out, errText, started)
	}
	if rc, out, _ := call(l.fixture, "connected", "--uptime", "1000000"); rc != 0 || out != "" {
		t.Errorf("connected again: %d %q", rc, out)
	}
	if rc, _, errText := call(l.fixture, "set-start", "--id", l.user, "--start", "1600000000", "--if-version", "99"); rc != 4 ||
		!strings.HasPrefix(errText, "REFUSED: conflict") {
		t.Errorf("set-start at another version: %d %q", rc, errText)
	}
	if rc, _, errText := call(l.fixture, "set-start", "--id", l.user, "--start", "1600000000"); rc != 0 {
		t.Fatalf("set-start: %d %q", rc, errText)
	}
	rc, out, _ = call(l.fixture, "denied")
	want := fmt.Sprintf("denied\t%[1]s\ndenied\t%[2]s\nended\t%[3]s\t%[4]d\nover\t%[1]s\t%[3]s\nover\t%[2]s\t%[3]s\nlimited\t1\n",
		both[0], both[1], l.user, 1600000000+30*day)
	if rc != 0 || out != want {
		t.Errorf("denied, ended: %d %q, want %q", rc, out, want)
	}
	if left, _ := filepath.Glob(filepath.Join(l.store.Dir, "*.new")); len(left) != 0 {
		t.Errorf("left behind: %v", left)
	}
}

// A start in the future is said when the clock made it, and never when someone chose it.
func TestStartsAheadOfTheClock(t *testing.T) {
	const jump = 40 * day
	l := newLimited(t)
	now := l.store.now()
	ahead := func(what string, want int64) {
		t.Helper()
		got := l.denied(t, what, false)
		if want == 0 && len(got.Ahead) != 0 || want != 0 && !slices.Equal(got.Ahead, []Ahead{{ID: l.user, Name: "limited", Started: want}}) {
			t.Errorf("%s: %+v, want the start %d", what, got.Ahead, want)
		}
	}
	ahead("days that wait", 0)

	// The first connection, while the clock is ahead, and then put right.
	l.at(now + jump)
	l.connected(t, Seen{Profile: l.one})
	ahead("while the clock is ahead", 0)
	l.at(now)
	ahead("a first connection", now+jump)
	l.at(now + jump - aheadBy)
	ahead("five minutes before", 0)
	l.at(now + jump - aheadBy - 1)
	ahead("a second earlier", now+jump)
	l.at(now)
	if _, err := l.store.SetStart(root, l.user, StartFirst, 0); err != nil {
		t.Fatal(err)
	}
	ahead("put right with first", 0)

	// A date someone set, also on a user made, and renewed, while the clock was ahead.
	set := func(u *User) { u.Start, u.Started = StartAt, now+jump }
	l.change(t, set)
	ahead("a chosen date", 0)
	l.change(t, func(u *User) { u.Created = now + 2*jump })
	ahead("a chosen date of a user made ahead", 0)
	l.change(t, func(u *User) { u.Started = u.Created })
	ahead("days from the creation", now+2*jump)
	l.change(t, func(u *User) { u.Duration = 0 })
	ahead("no days", 0)
	l.change(t, func(u *User) { u.Duration, u.Created, u.Started = 30, now-day, now-day })
	ahead("days from a creation that is over", 0)

	// A renewal with the start at its moment.
	l.at(now + jump)
	in := value(1000, 30)
	in.Start = StartCreated
	l.renew(t, in)
	l.at(now)
	ahead("days from a renewal", now+jump)
	l.change(t, func(u *User) { u.Started += day })
	ahead("a chosen date after a renewal", 0)

	// The record of the command, and a user whose file cannot be read, who holds the others up in nothing.
	// The command has the clock of the machine, so this start is in 2286.
	const far = 9999999999
	l.change(t, func(u *User) {
		r := *u.Renewal
		r.Time = far
		u.Renewal, u.Started = &r, far
	})
	other := create(t, l.store, root, NewUser{Name: "damaged"})
	writeFile(t, filepath.Join(l.store.Dir, other.ID+".json"), "{")
	rc, out, errText := call(l.fixture, "denied")
	if rc != 0 || !strings.Contains(out, fmt.Sprintf("\nahead\t%s\t%d\tlimited\n", l.user, far)) || !strings.Contains(out, "\ndamaged\t"+other.ID+"\n") {
		t.Errorf("denied: %d %q %q", rc, out, errText)
	}
}
