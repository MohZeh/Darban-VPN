package usage

import (
	"errors"
	"fmt"
	"os"
	"slices"
	"strings"
	"testing"

	"github.com/MohZeh/Darban-VPN/v2/internal/ledger"
)

const (
	user  = "0123456789abcdef0123456789abcdef"
	boot  = "11111111-2222-3333-4444-555555555555"
	boot2 = "99999999-2222-3333-4444-555555555555"
	t0    = int64(1800000000)
	month = 30 * day
)

func count(t *testing.T, r *Record, boot string, s Sample, now int64) uint64 {
	t.Helper()
	if s.Profile == "" {
		s.Profile = "phone"
	}
	s.Node = "local"
	added, err := r.Count(boot, s, now)
	if err != nil {
		t.Fatal(err)
	}
	if err := r.Validate(); err != nil {
		t.Fatalf("after %+v: %v", s, err)
	}
	return added
}

func open(start int64, bytes uint64) Sample  { return Sample{Start: start, Bytes: bytes, Open: true} }
func ended(start int64, bytes uint64) Sample { return Sample{Start: start, Bytes: bytes} }

func TestASessionIsCountedOnce(t *testing.T) {
	r := New(user, t0)
	for i, c := range []struct {
		s    Sample
		want uint64
	}{
		{open(t0, 100), 100},
		{open(t0, 100), 0},
		{open(t0, 350), 250},
		{open(t0, 200), 0}, // an answer that came late
		{ended(t0, 500), 150},
		{ended(t0, 500), 0}, // an event applied twice
		{open(t0, 450), 0},  // a sample asked before the end, read after it
		{open(t0+60, 10), 10},
		{ended(t0-300, 70), 70}, // the late event of an earlier session: its own entry
		{ended(t0-300, 70), 0},
		{ended(t0+60, 25), 15},
	} {
		if got := count(t, r, boot, c.s, t0+100); got != c.want {
			t.Errorf("step %d, %+v: added %d, not %d", i, c.s, got, c.want)
		}
	}
	if r.Used() != 595 {
		t.Errorf("used %d", r.Used())
	}
	// Two sessions of one profile that start in the same second share the higher number.
	count(t, r, boot, ended(t0+900, 40), t0+1000)
	if got := count(t, r, boot, open(t0+900, 100), t0+1000); got != 60 {
		t.Errorf("the second session of the second adds %d", got)
	}
}

func TestAnEventOfASessionLongGoneAddsNothing(t *testing.T) {
	r := New(user, t0)
	for i := range int64(Sessions + 3) {
		count(t, r, boot, ended(t0+i, 10), t0+100)
	}
	p := r.Profiles[0]
	if len(p.Sessions) != Sessions || p.Gone != t0+2 || p.Used != 10*(Sessions+3) {
		t.Fatalf("the profile: %+v", p)
	}
	if got := count(t, r, boot, ended(t0+1, 10), t0+100); got != 0 {
		t.Errorf("an event of a session that went adds %d", got)
	}
	if got := count(t, r, boot, open(t0+1, 30), t0+100); got != 30 {
		t.Errorf("an open session adds %d", got)
	}
	// Another boot: the same start is another session, and the usage stays.
	if got := count(t, r, boot2, ended(t0+1, 5), t0+200); got != 5 || len(r.Profiles[0].Sessions) != 1 || r.Profiles[0].Gone != 0 {
		t.Errorf("after a reboot: added %d, %+v", got, r.Profiles[0])
	}
}

func TestASessionFromBeforeTheCountIsABaseline(t *testing.T) {
	r := New(user, t0)
	s := open(t0-5000, 7000)
	s.Baseline = true
	if got := count(t, r, boot, s, t0); got != 0 {
		t.Errorf("what it moved before adds %d", got)
	}
	s.Bytes = 7100
	if got := count(t, r, boot, s, t0+300); got != 100 || r.Used() != 100 {
		t.Errorf("what it moved since adds %d, used %d", got, r.Used())
	}
}

func TestThePeriods(t *testing.T) {
	monthly := Terms{Limited: true, Every: month, From: t0}
	r := New(user, t0)
	r.Follow(monthly, t0)
	if r.Resets != t0+month {
		t.Fatalf("the first reset is %d", r.Resets)
	}
	count(t, r, boot, open(t0, 1000), t0+10)
	r.Follow(monthly, t0+month-1)
	if r.Used() != 1000 {
		t.Errorf("a second before the reset, used %d", r.Used())
	}
	// The open session goes on from its last number, and a look after some periods lands in the right one.
	r.Follow(monthly, t0+3*month+50)
	if r.Used() != 0 || r.Began != t0+3*month || r.Resets != t0+4*month || r.Before != t0 {
		t.Errorf("after the reset: %+v", r)
	}
	if got := count(t, r, boot, open(t0, 1200), t0+3*month+50); got != 200 {
		t.Errorf("the open session adds %d", got)
	}
	// The clock was ahead: the period before goes on, with what was counted since.
	r.Follow(monthly, t0+500)
	if r.Used() != 1200 || r.Began != t0 || r.Before != 0 || r.Resets != t0+month {
		t.Errorf("after the clock is right again: %+v", r)
	}
	// No other change of the terms puts the count at 0.
	for _, terms := range []Terms{{Limited: true}, {Limited: true, Every: month, From: t0 + 400}, {Limited: true, Every: month, From: t0 - 100*day}} {
		r.Follow(terms, t0+600)
		if r.Used() != 1200 {
			t.Errorf("%+v puts the count at %d", terms, r.Used())
		}
	}
	if r.Resets != t0-100*day+4*month {
		t.Errorf("the reset of another start is %d, %d days on", r.Resets, (r.Resets-t0)/day)
	}
	// A start that is still to come.
	r.Follow(Terms{Limited: true, Every: month, From: t0 + 5*day}, t0+700)
	if r.Resets != t0+35*day || r.Used() != 1200 {
		t.Errorf("a start to come: %+v", r)
	}
}

func TestAFirstLimitBeginsTheCount(t *testing.T) {
	r := New(user, t0)
	r.Follow(Terms{}, t0)
	count(t, r, boot, open(t0, 5000), t0+10)
	r.Follow(Terms{Limited: true}, t0+20)
	if r.Used() != 0 || r.Began != t0+20 {
		t.Errorf("a first limit: %+v", r)
	}
	if got := count(t, r, boot, open(t0, 5100), t0+30); got != 100 || r.Profiles[0].Days[0] != 5100 {
		t.Errorf("then: added %d, %+v", got, r.Profiles[0])
	}
	r.Follow(Terms{Limited: true}, t0+40)
	if r.Used() != 100 {
		t.Errorf("another limit puts the count at %d", r.Used())
	}
	// A clock before the start does not bring back what the limit dropped.
	r.Follow(Terms{Limited: true}, t0+15)
	if r.Used() != 100 {
		t.Errorf("used %d", r.Used())
	}
}

func TestTheHistory(t *testing.T) {
	r := New(user, t0)
	at := t0 - t0%day + 23*hour
	moved := uint64(0)
	for i := range int64(60) {
		moved += uint64(i + 1)
		count(t, r, boot, open(t0, moved), at+i*day)
	}
	p := r.Profiles[0]
	if len(p.Days) != Days || p.Days[Days-1] != 60 || p.Days[0] != 31 || r.Day != at/day+30 {
		t.Errorf("the days from %d: %v", r.Day, p.Days)
	}
	if len(p.Hours) != Hours || p.Hours[Hours-1] != 60 || p.Hours[0] != 0 {
		t.Errorf("the hours: %v", p.Hours)
	}
	// Another profile shares the first day of the lists, and a clock far back begins them anew.
	s := open(t0, 9)
	s.Profile = "laptop"
	count(t, r, boot, s, at+60*day)
	if d := r.Profiles[1].Days; len(d) != Days || d[Days-1] != 9 || r.Profiles[0].Days[Days-2] != 60 {
		t.Errorf("two profiles: %v, %v", r.Profiles[0].Days, d)
	}
	count(t, r, boot, open(t0, moved+4), t0-400*day)
	if d := r.Profiles[0].Days; !slices.Equal(d, []uint64{4}) || r.Day != (t0-400*day)/day || r.Profiles[1].Days != nil {
		t.Errorf("a clock far back: %v from %d", d, r.Day)
	}
}

func TestTheLastHoursAndDays(t *testing.T) {
	r := New(user, t0)
	first := t0 - t0%day
	count(t, r, boot, open(t0, 5), first)
	s := open(t0, 7)
	s.Profile = "laptop"
	count(t, r, boot, s, first+2*hour)
	count(t, r, boot, open(t0, 8), first+day)
	for _, c := range []struct {
		what        string
		at          int64
		n           int
		hours, days []uint64
	}{
		{"now", first + day, 2, []uint64{0, 3}, []uint64{5, 3}},
		{"the running ones only", first + day + 59, 1, []uint64{3}, []uint64{3}},
		{"later, with nothing since", first + 2*day, 3, []uint64{0, 0, 0}, []uint64{5, 3, 0}},
		{"long after", first + 90*day, 2, []uint64{0, 0}, []uint64{0, 0}},
		{"with a clock before the lists", first - 9*day, 2, []uint64{0, 0}, []uint64{0, 0}},
	} {
		if got := r.LastHours(c.at, c.n); !slices.Equal(got, c.hours) {
			t.Errorf("%s: the hours %v, want %v", c.what, got, c.hours)
		}
		if got := r.LastDays(&r.Profiles[0], c.at, c.n); !slices.Equal(got, c.days) {
			t.Errorf("%s: the days %v, want %v", c.what, got, c.days)
		}
	}
	// The hours are of every profile together, and the first one of the lists is left behind after a day.
	if got := r.LastHours(first+day, Hours); got[1] != 7 || got[0] != 0 || got[Hours-1] != 3 {
		t.Errorf("all hours: %v", got)
	}
}

// largest is a file with the most of everything, and the largest numbers.
func largest() *Record {
	r := New(user, 253402300799)
	r.Resets, r.Before, r.Limited, r.Boot = r.Began, r.Began, true, boot
	r.Renewal, r.Turns = user, 1<<31-1
	full := func(n int) []uint64 { return slices.Repeat([]uint64{MaxBytes}, n) }
	for i := range MaxProfiles {
		id := fmt.Sprintf("%0128d", i)
		p := Profile{ID: id, Node: "local", Used: MaxBytes, Before: MaxBytes, Gone: 253402300799, Hours: full(Hours), Days: full(Days)}
		for j := range Sessions {
			p.Sessions = append(p.Sessions, Session{uint64(253402300000 + j), MaxBytes})
		}
		r.Profiles = append(r.Profiles, p)
	}
	return r
}

func TestTheLargestFileFits(t *testing.T) {
	data, err := largest().encode(MaxFile)
	if err != nil {
		t.Fatal(err)
	}
	t.Logf("%d of %d bytes", len(data), MaxFile)
	r, err := Parse(data)
	if err != nil {
		t.Fatal(err)
	}
	if len(data) > MaxFile || len(r.Profiles[MaxProfiles-1].Days) != Days || len(r.Profiles[0].Hours) != Hours {
		t.Errorf("%d bytes, and a list was left out", len(data))
	}
}

// Should a file be too large all the same, the history goes, the days first, and what is counted stays.
func TestAFullFileLosesOnlyHistory(t *testing.T) {
	for _, c := range []struct{ most, hours, days int }{{600 << 10, Hours, 0}, {400 << 10, 0, 0}} {
		data, err := largest().encode(c.most)
		if err != nil {
			t.Fatal(err)
		}
		r, err := Parse(data)
		if err != nil {
			t.Fatal(err)
		}
		p := r.Profiles[MaxProfiles-1]
		if len(p.Hours) != c.hours || len(p.Days) != c.days || p.Used != MaxBytes || len(p.Sessions) != Sessions {
			t.Errorf("at most %d bytes: %d hours, %d days, %d sessions, used %d", c.most, len(p.Hours), len(p.Days), len(p.Sessions), p.Used)
		}
	}
	r := largest()
	r.Profiles[0].ID += "x"
	if _, err := r.encode(MaxFile); err == nil {
		t.Error("an ID that is not valid is written")
	}
}

func TestReadAndWrite(t *testing.T) {
	dir := t.TempDir()
	if r, err := Read(dir, user); r != nil || err != nil {
		t.Errorf("no file: %v, %v", r, err)
	}
	r := New(user, t0)
	count(t, r, boot, open(t0, 10), t0)
	if wrote, err := r.Write(dir); err != nil || !wrote {
		t.Fatalf("written: %v, %v", wrote, err)
	}
	if wrote, err := r.Write(dir); err != nil || wrote {
		t.Errorf("the same again is written: %v, %v", wrote, err)
	}
	path := Path(dir, user)
	good, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	for name, text := range map[string]string{
		"cut short":      string(good[:len(good)/2]),
		"another format": strings.Replace(string(good), `"format":1`, `"format":2`, 1),
		"another user":   strings.Replace(string(good), user, strings.Repeat("f", 32), 1),
		"an unknown key": strings.Replace(string(good), `"used"`, `"uses"`, 1),
		"below zero":     strings.Replace(string(good), `"used":10`, `"used":-10`, 1),
		"too many bytes": strings.Replace(string(good), `"used":10`, `"used":9007199254740993`, 1),
		"empty":          "",
	} {
		if err := os.WriteFile(path, []byte(text), 0o600); err != nil {
			t.Fatal(err)
		}
		if _, err := Read(dir, user); !errors.Is(err, ledger.ErrDamaged) {
			t.Errorf("%s: %v", name, err)
		}
	}
}

func TestWhatStaysOfADeletedUser(t *testing.T) {
	now := int64(1800000000)
	r := New(user, now-30*hour)
	r.Hour, r.Day = now/hour-23, now/day-1
	r.Boot, r.Limited, r.Renewal = boot, true, strings.Repeat("e", 32)
	r.Profiles = []Profile{
		{ID: "one", Node: "local", Used: 500, Hours: []uint64{1, 2}, Days: []uint64{5, 6}, Sessions: []Session{{9, 9}}},
		{ID: "two", Node: "local", Used: 100, Hours: []uint64{10}, Gone: 7},
	}
	want := r.LastHours(now, Hours)
	left := r.Anonymous(now)
	if left == nil || left.Validate() != nil || len(left.Profiles) != 1 || left.Used() != 0 || left.Boot != "" || left.Limited || left.Renewal != "" ||
		len(left.Profiles[0].Days) != 0 || len(left.Profiles[0].Sessions) != 0 || !slices.Equal(left.LastHours(now, Hours), want) {
		t.Fatalf("what stays: %+v, want the hours %v", left, want)
	}
	if again := left.Anonymous(now + hour); again != left {
		t.Errorf("an hour later it is another record: %+v", again)
	}
	if after := left.Anonymous(now + 2*hour); after != nil {
		t.Errorf("a day after the last byte something stays: %+v", after)
	}
	if none := New(user, now).Anonymous(now); none != nil {
		t.Errorf("of a user who used nothing: %+v", none)
	}
}
