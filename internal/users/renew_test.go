package users

import (
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"

	"github.com/MohZeh/Darban-VPN/v2/internal/identity"
	"github.com/MohZeh/Darban-VPN/v2/internal/usage"
	"github.com/MohZeh/Darban-VPN/v2/internal/watch"
)

// value is a renewal without a plan.
func value(volume uint64, days int) Renew {
	return Renew{Volume: &volume, Duration: &days, Default: RemainingFresh}
}

// adding is that renewal with what is left added.
func adding(volume uint64, days int) Renew {
	in := value(volume, days)
	in.Remaining = RemainingAdd
	return in
}

func (l *limited) renew(t *testing.T, in Renew) UserView {
	t.Helper()
	u, err := l.store.Renew(root, l.user, in, "")
	if err != nil {
		t.Fatal(err)
	}
	return u
}

// carried is a metered user of 90 days who was renewed at start+60 with 500 bytes, and 100 more that were left. The session of
// profile one goes on from 900.
func newCarried(t *testing.T, reset string) *metered {
	t.Helper()
	m := newMetered(t)
	m.at(m.start + 60)
	m.count(t, m.now(m.one, 900))
	in := adding(500, 90)
	in.Reset, in.Start = reset, StartCreated
	if u := m.renew(t, in); u.Carried != 100 || u.Volume != 500 || *u.Left != 600 || *u.Used != 0 {
		t.Fatalf("renewed: %+v", u)
	}
	return m
}

func (m *metered) carries(t *testing.T, what string, used, carried, left uint64) {
	t.Helper()
	u := m.read(t)
	if *u.Used != used || u.Carried != carried || *u.Left != left || u.UsedUp != (left == 0) || u.Volume != 500 {
		t.Errorf("%s: used %d, carried %d, left %d; want %d, %d, %d: %+v", what, *u.Used, u.Carried, *u.Left, used, carried, left, u)
	}
}

func TestARenewalFromAPlanAndByValue(t *testing.T) {
	p := newPlanned(t)
	s := p.store
	now := s.now()
	monthly := p.plan(t, PlanValues{Name: "Each month", Kind: Base, Volume: 70, Duration: 60, Reset: Reset30, Start: StartCreated, Profiles: 3})
	u := p.user(t, p.base.ID)
	got, err := s.Renew(root, u.ID, Renew{Plan: monthly.ID, Default: RemainingFresh}, "")
	if err != nil {
		t.Fatal(err)
	}
	if got.Plan != monthly.ID || got.Volume != 70 || got.Duration != 60 || got.Reset != Reset30 || got.Start != StartAt || got.Started != now ||
		got.Resets != now+30*day || got.Version != u.Version+1 || *got.Renewal != (RenewalView{Time: now, Remaining: RemainingFresh}) {
		t.Errorf("from a plan: %+v, %+v", got, got.Renewal)
	}
	// No profile is made, and none goes.
	if !slices.Equal(got.Profiles, u.Profiles) {
		t.Errorf("the profiles: %+v, before %+v", got.Profiles, u.Profiles)
	}
	// By value the reset and the kind of start stay, and the days count from now.
	(&limited{fixture: p.fixture}).at(now + 5*day)
	if got, err = s.Renew(root, u.ID, value(9, 10), ""); err != nil || got.Plan != "" || got.Volume != 9 || got.Duration != 10 ||
		got.Reset != Reset30 || got.Start != StartAt || got.Started != now+5*day {
		t.Errorf("by value: %+v, %v", got, err)
	}
	// A value wins over the plan, which is named all the same.
	volume := uint64(0)
	if got, err = s.Renew(root, u.ID, Renew{Plan: monthly.ID, Volume: &volume, Start: StartFirst, Default: RemainingFresh}, ""); err != nil ||
		got.Plan != monthly.ID || got.Volume != 0 || got.Duration != 60 || got.Start != StartFirst || got.Started != 0 || got.Left != nil {
		t.Errorf("a plan and a value: %+v, %v", got, err)
	}

	days := 5
	before := snapshot(t, s.Dir)
	for what, c := range map[string]struct {
		in   Renew
		want error
	}{
		"nothing":            {Renew{}, identity.ErrInvalid},
		"only a volume":      {Renew{Volume: &volume}, identity.ErrInvalid},
		"only days":          {Renew{Duration: &days}, identity.ErrInvalid},
		"too many days":      {value(1, MaxDays+1), identity.ErrInvalid},
		"too many bytes":     {value(MaxVolume+1, 1), identity.ErrInvalid},
		"an add-on":          {Renew{Plan: p.addon.ID}, identity.ErrInvalid},
		"no plan's ID":       {Renew{Plan: "Monthly"}, identity.ErrInvalid},
		"a plan that is not": {Renew{Plan: strings.Repeat("9", 32)}, identity.ErrNotFound},
		"another way":        {Renew{Plan: monthly.ID, Remaining: "keep"}, identity.ErrInvalid},
		"another reset":      {Renew{Plan: monthly.ID, Reset: "weekly"}, identity.ErrInvalid},
		"another start":      {Renew{Plan: monthly.ID, Start: "soon"}, identity.ErrInvalid},
	} {
		c.in.Default = RemainingFresh
		_, err := s.Renew(root, u.ID, c.in, "")
		is(t, what, err, c.want)
	}
	_, err = s.Renew(root, u.ID, Renew{Plan: monthly.ID}, "")
	is(t, "without a way", err, identity.ErrInvalid)
	_, err = s.Renew(root, strings.Repeat("f", 32), value(1, 1), "")
	is(t, "nobody", err, identity.ErrNotFound)
	if snapshot(t, s.Dir) != before {
		t.Error("a refused renewal wrote something")
	}
}

// What is left, both ways. Each user had 1000 bytes and 30 days, and is renewed with 500 bytes and 30 days.
func TestWhatIsLeftAtARenewal(t *testing.T) {
	for what, c := range map[string]struct {
		used    uint64
		before  func(u *User, now int64)
		volume  uint64
		days    int
		carried uint64
		over    int
		started bool
	}{
		"days and volume":               {900, func(u *User, now int64) { u.Started = now - 25*day - 5 }, 500, 30, 100, 5, true},
		"the last day":                  {900, func(u *User, now int64) { u.Started = now - 30*day + 5 }, 500, 30, 100, 1, true},
		"the volume is used up":         {1100, func(u *User, now int64) { u.Started = now - 25*day }, 500, 30, 0, 5, true},
		"the days are over":             {900, func(u *User, now int64) { u.Started = now - 30*day }, 500, 30, 0, 0, false},
		"the days wait":                 {0, func(u *User, now int64) { u.Started = 0 }, 500, 30, 1000, 30, false},
		"no days before":                {900, func(u *User, now int64) { u.Duration = 0 }, 500, 30, 100, 0, false},
		"no volume before":              {900, func(u *User, now int64) { u.Volume, u.Started = 0, now-25*day }, 500, 30, 0, 5, true},
		"no days after":                 {900, func(u *User, now int64) { u.Started = now - 25*day }, 500, 0, 100, 0, true},
		"no volume after":               {900, func(u *User, now int64) { u.Started = now - 25*day }, 0, 30, 0, 5, true},
		"a start that is still to come": {900, func(u *User, now int64) { u.Start, u.Started = StartAt, now+10*day }, 500, 30, 100, 30, true},
	} {
		for _, way := range []string{RemainingAdd, RemainingFresh} {
			t.Run(what+", "+way, func(t *testing.T) {
				m := newMetered(t)
				m.at(m.start + 60)
				if c.used > 0 {
					m.count(t, m.now(m.one, c.used))
				}
				now := m.store.now()
				m.change(t, func(u *User) {
					u.Duration = 30
					c.before(u, now)
				})
				kind := m.read(t).Start
				// The server's way holds when the request names none.
				in := value(c.volume, c.days)
				in.Default = way
				got := m.renew(t, in)
				want := RenewalView{Time: now, Remaining: way}
				started := c.days == 0 || kind == StartAt
				if way == RemainingAdd {
					want.Days, want.Volume, started = c.over, c.carried, c.started
				}
				if *got.Renewal != want || got.Carried != want.Volume || got.Volume != c.volume || got.Duration != c.days+want.Days ||
					*got.Used != 0 || got.Start != kind || got.Started != map[bool]int64{true: now}[started] {
					t.Errorf("%+v, %+v; want %+v, started %v", got, got.Renewal, want, started)
				}
				if c.volume > 0 && *got.Left != c.volume+want.Volume {
					t.Errorf("%d bytes are left", *got.Left)
				}
				// Whoever was refused is not any more, with the same profiles, and the open session goes on.
				m.denied(t, "renewed", false)
				m.count(t, m.now(m.one, c.used+7))
				if u := m.read(t); *u.Used != 7 {
					t.Errorf("used after the renewal: %d", *u.Used)
				}
			})
		}
	}
}

func TestARenewalOverTheMost(t *testing.T) {
	m := newMetered(t)
	m.change(t, func(u *User) { u.Duration = 30 })
	before := snapshot(t, m.store.Dir)
	for what, in := range map[string]Renew{"days": adding(500, MaxDays-29), "bytes": adding(MaxVolume-999, 30)} {
		_, err := m.store.Renew(root, m.user, in, "")
		is(t, what, err, identity.ErrInvalid)
	}
	if snapshot(t, m.store.Dir) != before {
		t.Error("a refused renewal wrote something")
	}
	if u := m.renew(t, adding(MaxVolume-1000, MaxDays-30)); u.Duration != MaxDays || *u.Left != MaxVolume {
		t.Errorf("exactly the most: %+v", u)
	}
}

// Everything that compares the usage with the limit counts what was carried over: 550 of 500 and 100 bytes is not used up.
func TestTheCarriedVolumeCountsEverywhere(t *testing.T) {
	m := newCarried(t, ResetNever)
	m.count(t, m.now(m.one, 900+550))
	m.carries(t, "550 used", 550, 100, 50)
	if l := m.denied(t, "with 50 left", false); len(l.Full) != 0 || l.Metered != 1 {
		t.Errorf("with 50 left: %+v", l)
	}
	if _, err := m.store.ProfileName(root, m.user, "Watch"); err != nil {
		t.Errorf("a profile with 50 left: %v", err)
	}
	if got, err := m.store.Needing(root, m.store.now(), 3, 50); err != nil || len(got.Filling) != 1 || got.Filling[0].Part != 916 {
		t.Errorf("near the limit: %+v, %v", got, err)
	}
	u, err := m.store.Read(m.user)
	if err != nil {
		t.Fatal(err)
	}
	if h, err := m.store.UserHistory(u, 1); err != nil || h.Used != 550 || h.Carried != 100 {
		t.Errorf("the history: %+v, %v", h, err)
	}

	// The file of the watcher, as both ways to it write it.
	dir := filepath.Join(t.TempDir(), "watch")
	left := func(what string) {
		t.Helper()
		if f, err := watch.Read(dir); err != nil || f == nil || len(f.Users) != 1 || f.Users[0].Left != 50 {
			t.Errorf("%s: %+v, %v", what, f, err)
		}
	}
	seen := m.seen(m.one, 1, 0)
	seen.Address = "10.8.0.2"
	if _, _, err := m.store.Connected(bootUp, []Seen{seen}, dir); err != nil {
		t.Fatal(err)
	}
	left("a new connection")
	open := m.now(m.one, 900+550)
	open.Address = "10.8.0.2"
	if _, err := m.store.Limits(Refusals{Watch: &Watch{Dir: dir, Asked: bootUp + 5000, Open: []Traffic{open}}}); err != nil {
		t.Fatal(err)
	}
	left("the check")

	at := m.store.now()
	if rc, out, errText := call(m.fixture, "get", "--id", m.user); rc != 0 || !strings.Contains(out, fmt.Sprintf("\nrenewal\t%s\t%d\tadd\t0\t100\t100\n", m.user, at)) {
		t.Errorf("get: %d %q %q", rc, out, errText)
	}

	m.count(t, m.now(m.one, 900+600))
	m.carries(t, "all of it", 600, 100, 0)
	if l := m.denied(t, "used up", true); len(l.Full) != 1 || l.Full[0].Volume != 600 {
		t.Errorf("used up: %+v", l)
	}
	_, err = m.store.ProfileName(root, m.user, "Phone")
	is(t, "a profile with nothing left", err, ErrUsedUp)

	// More volume keeps it, and another volume is the whole volume.
	if got, err := m.store.AddVolume(root, m.user, 10, ""); err != nil || got.Carried != 100 || *got.Left != 10 {
		t.Errorf("10 more bytes: %+v, %v", got, err)
	}
	if got, err := m.store.SetVolume(root, m.user, 700); err != nil || got.Carried != 0 || *got.Left != 100 || got.Renewal.Volume != 0 {
		t.Errorf("another volume: %+v, %v", got, err)
	}
}

// What was carried over counts in the first period only, and comes back with it when the clock turns out to have been ahead.
func TestTheCarriedVolumeIsOfTheFirstPeriod(t *testing.T) {
	m := newCarried(t, Reset30)
	from := m.start + 60
	m.count(t, m.now(m.one, 1000))
	m.at(from + 30*day - 1)
	m.carries(t, "a second before the reset", 100, 100, 500)
	m.at(from + 30*day)
	m.carries(t, "at the reset", 0, 0, 500)
	m.count(t, m.now(m.one, 1010))
	m.carries(t, "in the second period", 10, 0, 490)
	// The file says so by now. The clock is right again.
	m.at(from + 120)
	m.carries(t, "after the clock is right again", 110, 100, 490)
	m.count(t, m.now(m.one, 1011))
	m.carries(t, "and counted on", 111, 100, 489)
	m.at(from + 30*day)
	m.count(t, m.now(m.one, 1011))
	m.carries(t, "the true reset", 0, 0, 500)
	m.at(from + 61*day)
	m.count(t, m.now(m.one, 1012))
	m.carries(t, "the third period", 1, 0, 499)
	// The usage is lost: the period is told by the days.
	if err := os.Remove(usage.Path(m.store.UsageDir(), m.user)); err != nil {
		t.Fatal(err)
	}
	m.carries(t, "with a lost file, later", 0, 0, 500)
	m.at(from + 5*day)
	m.carries(t, "with a lost file, in the first period", 0, 100, 600)

	// Without a reset it counts until the next renewal.
	m = newCarried(t, ResetNever)
	m.at(from + 80*day)
	m.count(t, m.now(m.one, 1000))
	m.carries(t, "without a reset", 100, 100, 500)
	if u := m.renew(t, value(500, 30)); u.Carried != 0 || *u.Left != 500 {
		t.Errorf("renewed again: %+v", u)
	}
}

// The first period begins with the first connection, however long the days wait.
func TestAPeriodThatPassesWhileTheDaysWait(t *testing.T) {
	m := newMetered(t)
	m.at(m.start + 60)
	m.count(t, m.now(m.one, 900))
	in := adding(500, 90)
	in.Reset, in.Start = Reset30, StartFirst
	if u := m.renew(t, in); u.Started != 0 || u.Carried != 100 {
		t.Fatalf("renewed: %+v", u)
	}
	m.at(m.start + 40*day)
	m.count(t, m.now(m.one, 900))
	m.carries(t, "while the days wait", 0, 100, 600)
	m.connected(t, m.seen(m.two, 1, 0))
	from := m.read(t).Started
	if from != m.start+40*day-1 {
		t.Fatalf("the days began at %d", from)
	}
	m.carries(t, "connected", 0, 100, 600)
	m.at(from + 30*day - 1)
	m.count(t, m.now(m.one, 950))
	m.carries(t, "the end of the first period", 50, 100, 550)
	m.at(from + 30*day)
	m.carries(t, "the second period", 0, 0, 500)
}

// A connection from before the renewal begins no days before it.
func TestTheDaysBeginNoEarlierThanTheRenewal(t *testing.T) {
	l := newLimited(t)
	at := l.store.now()
	l.renew(t, value(500, 30))
	l.at(at + 10)
	l.connected(t, l.seen(l.one, 3600, 0))
	if u := l.read(t); u.Started != at {
		t.Errorf("the days began at %d, renewed at %d", u.Started, at)
	}
}

// The user's file and the usage are two files, and may come from two moments: as after a stop between the two writes, or in a
// backup that was made while a user was renewed. Every renewal begins the count anew all the same, once.
func TestARenewalAndTheUsageOfAnotherMoment(t *testing.T) {
	m := newMetered(t)
	user, count := m.store.userPath(m.user), usage.Path(m.store.UsageDir(), m.user)
	load := func(path string) string {
		t.Helper()
		data, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		return string(data)
	}
	m.at(m.start + 60)
	m.count(t, m.now(m.one, 900))

	// A stop after the first write: whatever counts next begins the count before it adds a sample.
	for what, sample := range map[string]Traffic{"the check": m.now(m.one, 907), "the end of a session": m.end(m.one, 907)} {
		before := load(count)
		old := load(user)
		m.renew(t, value(1000, 0))
		writeFile(t, count, before)
		m.used(t, what+", before it", 0)
		m.count(t, sample)
		m.used(t, what, 7)
		m.count(t, sample)
		m.used(t, what+", again", 7)
		writeFile(t, user, old)
		writeFile(t, count, before)
	}

	// The first renewal, and the usage after the second one. The next renewal is not the second one again.
	m.renew(t, value(1000, 0))
	first := load(user)
	m.renew(t, value(1000, 0))
	m.count(t, m.now(m.one, 940))
	m.used(t, "after the second renewal", 40)
	writeFile(t, user, first)
	m.renew(t, value(1000, 0))
	m.used(t, "renewed after a restore", 0)
	m.count(t, m.now(m.one, 950))
	m.used(t, "and counted on", 10)

	// A user who was never renewed loses no count to a file that knows a renewal.
	m.change(t, func(u *User) { u.Renewal = nil })
	m.used(t, "never renewed", 10)
	m.count(t, m.now(m.one, 951))
	m.used(t, "never renewed, counted on", 11)
}

func TestARenewalWithAReferenceActsOnce(t *testing.T) {
	f := newShops(t)
	s := f.store
	shop := f.service(t, "Shop", 0)
	u := create(t, s, shop, asked(t, "Sara", "made"))
	in := value(500, 30)
	in.Default = RemainingAdd
	at := s.At(u.Version)
	got, err := at.Renew(shop, u.ID, in, "r-1")
	if err != nil || got.Duration != 60 || got.Carried != 1000 || got.Version != u.Version+1 {
		t.Fatalf("renewed: %+v, %v", got, err)
	}
	// Again, also with another setting on the server, and at the version from before.
	for _, way := range []string{RemainingAdd, RemainingFresh} {
		in.Default = way
		if again, err := at.Renew(shop, u.ID, in, "r-1"); err != nil || again.Version != got.Version || again.Duration != 60 || again.Carried != 1000 {
			t.Errorf("again, with %s: %+v, %v", way, again, err)
		}
	}
	for what, other := range map[string]Renew{"another volume": value(501, 30), "other days": value(500, 31),
		"a way": adding(500, 30), "a plan": {Plan: f.base.ID, Default: RemainingFresh}} {
		_, err := s.Renew(shop, u.ID, other, "r-1")
		is(t, what, err, ErrReferenceUsed)
	}
	_, err = s.AddDays(shop, u.ID, 30, "r-1")
	is(t, "another verb", err, ErrReferenceUsed)
	if done, _, err := s.Done(shop, u.ID, NamedRenewal("r-1", in)); err != nil || !done {
		t.Errorf("Done: %v, %v", done, err)
	}
	_, err = at.Renew(shop, u.ID, in, "r-2")
	is(t, "a new request at an old version", err, identity.ErrConflict)
}

func TestARenewalOfASuspendedUserAndOfAnUnreadableCount(t *testing.T) {
	m := newMetered(t)
	if _, err := m.store.Suspend(root, m.user); err != nil {
		t.Fatal(err)
	}
	if u := m.renew(t, value(500, 30)); u.Status != Suspended {
		t.Errorf("a suspended user is %s after a renewal", u.Status)
	}
	m.denied(t, "suspended", true)
	if _, err := m.store.Resume(root, m.user); err != nil {
		t.Fatal(err)
	}

	writeFile(t, usage.Path(m.store.UsageDir(), m.user), "{")
	before := m.read(t).Version
	_, err := m.store.Renew(root, m.user, adding(500, 30), "")
	is(t, "adding what nobody can read", err, ErrUnread)
	if got := m.read(t).Version; got != before {
		t.Error("a refused renewal changed the user")
	}
	if u := m.renew(t, value(400, 30)); u.Volume != 400 || u.Used != nil {
		t.Errorf("starting fresh: %+v", u)
	}
	// Without a volume before there is nothing to read.
	m.change(t, func(u *User) { u.Volume = 0 })
	m.renew(t, adding(500, 30))
}

// Days that are set are the whole days, and more days keep what was carried over.
func TestOtherDaysAfterARenewal(t *testing.T) {
	l := newLimited(t)
	if u := l.renew(t, adding(0, 10)); u.Duration != 40 || u.Renewal.Days != 30 {
		t.Fatalf("renewed: %+v", u)
	}
	if u, err := l.store.AddDays(root, l.user, 2, ""); err != nil || u.Duration != 42 || u.Renewal.Days != 30 {
		t.Errorf("more days: %+v, %v", u, err)
	}
	if u, err := l.store.SetDuration(root, l.user, 20); err != nil || u.Duration != 20 || u.Renewal.Days != 0 {
		t.Errorf("other days: %+v, %v", u, err)
	}
}

func TestADamagedRenewalIsRefused(t *testing.T) {
	good := Renewal{ID: strings.Repeat("a", 32), Time: 1, Remaining: RemainingAdd, Days: 1, Volume: 1}
	if err := good.valid(); err != nil {
		t.Fatal(err)
	}
	for what, damage := range map[string]func(r *Renewal){
		"no ID": func(r *Renewal) { r.ID = "" }, "a number for an ID": func(r *Renewal) { r.ID = "1" },
		"no time": func(r *Renewal) { r.Time = 0 }, "no way": func(r *Renewal) { r.Remaining = "" },
		"days below zero": func(r *Renewal) { r.Days = -1 }, "too many days": func(r *Renewal) { r.Days = MaxDays + 1 },
		"too many bytes": func(r *Renewal) { r.Volume = MaxVolume + 1 },
	} {
		r := good
		damage(&r)
		if r.valid() == nil {
			t.Errorf("%s is taken", what)
		}
	}
}

func TestTheCommandOfTheRenewal(t *testing.T) {
	m := newMetered(t)
	m.at(m.start + 60)
	m.count(t, m.now(m.one, 900))
	args := []string{"renew", "--id", m.user, "--default-remaining", "add", "--bytes", "500", "--days", "30", "--reference", "r-1"}
	version := m.read(t).Version + 1
	// The command has the clock of the machine, and not the one of the test.
	form := regexp.MustCompile(fmt.Sprintf(`^user\t%s\t%d\nlimit\tvolume\t500\nlimit\tduration\t30\nrenewal\t%s\t[1-9][0-9]*\tadd\t0\t100\t100\n$`, m.user, version, m.user))
	rc, want, errText := call(m.fixture, args...)
	if rc != 0 || !form.MatchString(want) {
		t.Fatalf("renew: %d %q %q, want %s", rc, want, errText, form)
	}
	if rc, out, errText := call(m.fixture, args...); rc != 0 || out != want {
		t.Errorf("the same again: %d %q %q, want %q", rc, out, errText, want)
	}
	args[4] = "fresh"
	if rc, out, _ := call(m.fixture, args...); rc != 0 || out != want {
		t.Errorf("with another setting: %d %q", rc, out)
	}
	if rc, out, _ := call(m.fixture, "renew", "--id", m.user, "--default-remaining", "add", "--remaining", "fresh", "--bytes", "5", "--days", "0"); rc != 0 ||
		!strings.HasSuffix(out, "\tfresh\t0\t0\t0\n") {
		t.Errorf("fresh: %d %q", rc, out)
	}
	for _, bad := range [][]string{{"renew", "--id", m.user, "--bytes", "5", "--days", "0"}, {"renew", "--default-remaining", "add"}} {
		if rc, _, _ := call(m.fixture, bad...); rc != 2 {
			t.Errorf("%q: %d, want 2", bad, rc)
		}
	}
	if rc, _, errText := call(m.fixture, "renew", "--id", m.user, "--default-remaining", "add", "--bytes", "5"); rc != 4 || !strings.HasPrefix(errText, "REFUSED: invalid: ") {
		t.Errorf("only a volume: %d %q", rc, errText)
	}
}
