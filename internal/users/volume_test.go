package users

import (
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/MohZeh/Darban-VPN/internal/identity"
	"github.com/MohZeh/Darban-VPN/internal/usage"
	"github.com/MohZeh/Darban-VPN/internal/watch"
)

const (
	boot  = "11111111-2222-3333-4444-555555555555"
	boot2 = "99999999-2222-3333-4444-555555555555"
)

// metered is a user with two profiles and a volume of 1000 bytes.
type metered struct {
	*limited
	start int64 // when the count of the server began, and the first session of each profile
}

func newMetered(t *testing.T) *metered {
	t.Helper()
	m := &metered{limited: newLimited(t)}
	m.start = m.store.now()
	if _, err := m.store.SetDuration(root, m.user, 0); err != nil {
		t.Fatal(err)
	}
	if _, err := m.store.SetVolume(root, m.user, 1000); err != nil {
		t.Fatal(err)
	}
	return m
}

func (m *metered) count(t *testing.T, seen ...Traffic) []Counted {
	t.Helper()
	out, err := m.store.Count(boot, seen, nil)
	if err != nil {
		t.Fatal(err)
	}
	return out
}

func (m *metered) now(profile string, bytes uint64) Traffic {
	return Traffic{Profile: profile, Start: m.start, Bytes: bytes, Open: true}
}

func (m *metered) end(profile string, bytes uint64) Traffic {
	return Traffic{Profile: profile, Start: m.start, Bytes: bytes}
}

// used checks what the user has used, and what is left of their limit.
func (m *metered) used(t *testing.T, what string, want uint64) {
	t.Helper()
	u := m.read(t)
	if u.Used == nil || *u.Used != want {
		t.Errorf("%s: used %v, want %d", what, u.Used, want)
		return
	}
	if u.Volume > 0 && (u.Left == nil || *u.Left != u.Volume-min(want, u.Volume) || u.UsedUp != (want >= u.Volume)) {
		t.Errorf("%s: %+v", what, u)
	}
}

func TestTheVolumeOfAUser(t *testing.T) {
	m := newMetered(t)
	m.used(t, "before the first byte", 0)
	m.at(m.start + 60)
	m.count(t, m.now(m.one, 300), m.now(m.two, 200))
	m.used(t, "two profiles at the same time", 500)
	// The last numbers come with the end of the session, also when its event is applied twice, and a sample asked before is late.
	m.count(t, m.end(m.one, 450))
	m.count(t, m.end(m.one, 450), m.now(m.one, 400))
	m.used(t, "an event twice", 650)
	m.denied(t, "with volume left", false)
	if got := m.denied(t, "with volume left", false); got.Metered != 1 || len(got.Full) != 0 {
		t.Errorf("with volume left: %+v", got)
	}

	// A profile that is revoked and hidden keeps its bytes, and a new one starts none.
	if _, err := m.store.RevokeProfile(root, m.user, m.two); err != nil {
		t.Fatal(err)
	}
	if _, err := m.store.RemoveProfile(root, m.user, m.two); err != nil {
		t.Fatal(err)
	}
	third := cn(t)
	if _, err := m.store.AddProfile(root, m.user, NewProfile{ID: third, Name: "Third"}); err != nil {
		t.Fatal(err)
	}
	m.used(t, "with one profile less and another one more", 650)

	// The limit is of all the profiles together.
	m.count(t, m.now(third, 350))
	m.used(t, "when nothing is left", 1000)
	l, err := m.store.Limits(Refusals{})
	both := []string{m.one, third}
	slices.Sort(both)
	if err != nil || !slices.Equal(l.Denied, both) || len(l.Full) != 1 || l.Full[0].ID != m.user || l.Full[0].Volume != 1000 || !slices.Equal(l.Full[0].Profiles, both) {
		t.Errorf("when nothing is left: %+v, %v", l, err)
	}
	_, err = m.store.ProfileName(root, m.user, "Watch")
	is(t, "a profile for a user whose volume is used up", err, ErrUsedUp)
	// A certificate that was issued before the volume ran out is still given to its user, as for one whose time ended meanwhile, and refused
	// with the others.
	if _, err := m.store.AddProfile(root, m.user, NewProfile{ID: cn(t), Name: "Watch"}); err != nil {
		t.Errorf("a profile whose certificate is there: %v", err)
	}
	if l, err := m.store.Limits(Refusals{}); err != nil || len(l.Denied) != 3 {
		t.Errorf("with that profile: %+v, %v", l, err)
	}
	_, err = m.store.Servable(m.one)
	is(t, "a link for a user whose volume is used up", err, ErrUsedUp)
	if u, err := m.store.readUser(m.user); err != nil || !counts(u, m.store.now()) {
		t.Errorf("a user whose volume is used up is no active user any more: %v", err)
	}

	// More volume lets them in, and so does no limit; what was used is still known.
	if _, err := m.store.AddVolume(root, m.user, 1, ""); err != nil {
		t.Fatal(err)
	}
	m.used(t, "with one byte more", 1000)
	if l, err := m.store.Limits(Refusals{}); err != nil || len(l.Denied) != 0 {
		t.Errorf("with one byte more: %+v, %v", l, err)
	}
	if _, err := m.store.SetVolume(root, m.user, 900); err != nil {
		t.Fatal(err)
	}
	if l, err := m.store.Limits(Refusals{}); err != nil || len(l.Denied) != 3 {
		t.Errorf("with a smaller volume: %+v, %v", l, err)
	}
	if _, err := m.store.SetVolume(root, m.user, 0); err != nil {
		t.Fatal(err)
	}
	if l, err := m.store.Limits(Refusals{}); err != nil || len(l.Denied) != 0 || l.Metered != 0 {
		t.Errorf("without a limit: %+v, %v", l, err)
	}
	if u := m.read(t); u.Used == nil || *u.Used != 1000 || u.Left != nil || u.UsedUp {
		t.Errorf("without a limit: %+v", u)
	}
}

func TestAFirstLimitCountsFromNow(t *testing.T) {
	m := newMetered(t)
	if _, err := m.store.SetVolume(root, m.user, 0); err != nil {
		t.Fatal(err)
	}
	m.at(m.start + 60)
	m.count(t, m.now(m.one, 5000))
	m.used(t, "without a limit", 5000)
	if _, err := m.store.SetVolume(root, m.user, 1000); err != nil {
		t.Fatal(err)
	}
	m.used(t, "with a first limit", 0)
	m.count(t, m.now(m.one, 5400))
	m.used(t, "the open session goes on", 400)
	// The limit on the disk and not in the usage, as after a stop between the two writes: the next look begins the count.
	m.change(t, func(u *User) { u.Volume = 0 })
	m.count(t, m.now(m.one, 6000))
	m.change(t, func(u *User) { u.Volume = 1000 })
	m.used(t, "after a stop between the two writes", 0)
}

func TestTheVolumeStartsAgain(t *testing.T) {
	m := newMetered(t)
	if _, err := m.store.SetReset(root, m.user, Reset30); err != nil {
		t.Fatal(err)
	}
	from := m.read(t).Created
	if got := m.read(t).Resets; got != from+30*day {
		t.Fatalf("without a start the reset is %d, not 30 days after %d", got, from)
	}
	m.at(m.start + 60)
	m.count(t, m.now(m.one, 1500))
	m.denied(t, "used up", true)
	m.at(from + 30*day - 1)
	m.denied(t, "a second before the reset", true)
	m.at(from + 30*day)
	m.denied(t, "at the reset", false)
	m.used(t, "at the reset", 0)
	m.count(t, m.now(m.one, 1700))
	m.used(t, "the open session goes on", 200)
	// The clock was ahead: nobody keeps a fresh volume.
	m.at(m.start + 120)
	m.used(t, "after the clock is right again", 1700)
	m.count(t, m.now(m.one, 1701))
	m.used(t, "and it is counted on", 1701)

	// A renewal, with the session open.
	if err := m.store.RestartUsage(m.user); err != nil {
		t.Fatal(err)
	}
	m.used(t, "renewed", 0)
	m.count(t, m.now(m.one, 1711))
	m.used(t, "after the renewal", 10)
	if err := m.store.RestartUsage(strings.Repeat("f", 32)); err == nil {
		t.Error("nobody is renewed")
	}
}

// What a crash, a lost event or a restart of OpenVPN leaves: the last sample.
func TestASessionThatNeverEnded(t *testing.T) {
	m := newMetered(t)
	m.at(m.start + 60)
	m.count(t, m.now(m.one, 300))
	m.at(m.start + 600)
	if _, err := m.store.Count(boot2, []Traffic{{Profile: m.one, Start: m.start + 500, Bytes: 50, Open: true}}, nil); err != nil {
		t.Fatal(err)
	}
	m.used(t, "after a sudden stop of the server", 350)
	// An event that comes after the next session began.
	if _, err := m.store.Count(boot2, []Traffic{{Profile: m.one, Start: m.start + 590, Bytes: 7, Open: true}, {Profile: m.one, Start: m.start + 500, Bytes: 60}}, nil); err != nil {
		t.Fatal(err)
	}
	m.used(t, "with a late event", 367)
}

// The event is written by OpenVPN's own user: what cannot be true is not counted.
func TestAnEventThatCannotBeTrue(t *testing.T) {
	m := newMetered(t)
	m.at(m.start + 10)
	for _, c := range []struct {
		name string
		t    Traffic
		odd  bool
	}{
		{"a start after now", Traffic{Profile: m.one, Start: m.start + 100, Bytes: 5}, true},
		{"more than a connection can move", Traffic{Profile: m.one, Start: m.start + 1, Bytes: 100 * maxRate}, true},
		{"a clock that is a little behind", Traffic{Profile: m.one, Start: m.start + 13, Bytes: 5}, false},
		{"as much as a connection can move", Traffic{Profile: m.two, Start: m.start, Bytes: 10 * maxRate}, false},
	} {
		if out := m.count(t, c.t); (out[0].Odd != "") != c.odd || out[0].Later != "" {
			t.Errorf("%s: %+v", c.name, out[0])
		}
	}
	// Before the profile was made; and one that OpenVPN was seen to have is believed all the same.
	m.at(m.start + 5000)
	young := cn(t)
	if _, err := m.store.SetVolume(root, m.user, 0); err != nil {
		t.Fatal(err)
	}
	if _, err := m.store.AddProfile(root, m.user, NewProfile{ID: young, Name: "Young"}); err != nil {
		t.Fatal(err)
	}
	if out := m.count(t, Traffic{Profile: young, Start: m.start + 50, Bytes: 5}); out[0].Odd == "" {
		t.Error("a session from before the profile is counted")
	}
	m.count(t, Traffic{Profile: young, Start: m.start + 50, Bytes: 5, Open: true})
	if out := m.count(t, Traffic{Profile: young, Start: m.start + 50, Bytes: 9}); out[0] != (Counted{}) {
		t.Errorf("a session that was seen: %+v", out[0])
	}
	// A profile nobody holds is not counted, and holds nothing up.
	if out := m.count(t, m.end(cn(t), 5)); out[0] != (Counted{}) {
		t.Errorf("a profile of nobody: %+v", out[0])
	}
}

// Every client that is connected when this version comes is counted from that moment, and from 0.
func TestTheUsageOfExistingUsers(t *testing.T) {
	m := newMetered(t)
	m.at(m.start + 60)
	old := Traffic{Profile: m.one, Start: m.start - 5000, Bytes: 9000, Open: true}
	m.count(t, old)
	m.used(t, "what moved before the update", 0)
	old.Bytes = 9300
	m.count(t, old)
	old.Bytes, old.Open = 9400, false
	m.count(t, old)
	m.used(t, "what moved since", 400)
	// The clock was ahead when the count began: a session of now is not one from before.
	writeFile(t, m.store.UsageDir()+"/began", fmt.Sprint(m.start+400*day))
	m.count(t, Traffic{Profile: m.two, Start: m.start + 60, Bytes: 10, Open: true})
	m.used(t, "with a beginning after now", 410)
}

func TestUsageThatCannotBeRead(t *testing.T) {
	m := newMetered(t)
	m.at(m.start + 60)
	other := cn(t)
	u := create(t, m.store, root, NewUser{Name: "other", Profiles: []NewProfile{{ID: other}}})
	path := usage.Path(m.store.UsageDir(), m.user)
	m.count(t, m.now(m.one, 1))
	writeFile(t, path, "{")
	out := m.count(t, m.end(m.one, 5), Traffic{Profile: other, Start: m.start + 60, Bytes: 7, Open: true})
	if out[0].Later == "" || out[1] != (Counted{}) {
		t.Errorf("one waits, the other is counted: %+v", out)
	}
	if got, err := m.store.Get(root, u.ID); err != nil || *got.Used != 7 {
		t.Errorf("the other user: %+v, %v", got, err)
	}
	if got := m.read(t); got.Used != nil || got.Left != nil || got.UsedUp {
		t.Errorf("what is said of the user: %+v", got)
	}
	if data, err := os.ReadFile(path); err != nil || string(data) != "{" {
		t.Errorf("the file was written: %q, %v", data, err)
	}
	// Whoever is refused stays so, and nobody is added.
	if l := m.denied(t, "with a file that cannot be read", false); !slices.Equal(l.Unread, []string{m.user}) {
		t.Errorf("unread: %+v", l)
	}
	list := m.files + "/denied"
	writeFile(t, list, listFirst+"\n"+m.one+"\n")
	if l, err := m.store.Limits(Refusals{List: list}); err != nil || !slices.Equal(l.Denied, []string{m.one}) {
		t.Errorf("one who was refused: %+v, %v", l, err)
	}
	// Deleted, the count starts at 0.
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	m.used(t, "after the file is deleted", 0)
}

// darban-core users count, as darban calls it, and what denied says of the volume.
func TestTheCommandsOfTheVolume(t *testing.T) {
	if _, err := os.Stat("/proc/sys/kernel/random/boot_id"); err != nil {
		t.Skip("no boot ID")
	}
	m := newMetered(t)
	// The commands go by the clock of the machine, not by the test's.
	m.store.Now = time.Now
	now := m.store.now()
	m.start = now - 60
	m.change(t, func(u *User) {
		u.Created = now - day
		for i := range u.Profiles {
			u.Profiles[i].Created = now - day
		}
	})
	writeFile(t, m.store.UsageDir()+"/began", fmt.Sprint(now-day))
	m.stdin = fmt.Sprintf("open %s %d 100 200\nended %s %d 300 400\nended %s - 5 6\nended %s %d - -\nended %s %d 1 1\n",
		m.one, m.start, m.two, m.start, m.one, m.two, m.start, m.one, m.start+9000)
	rc, out, errText := call(m.fixture, "count")
	if rc != 0 || !strings.HasPrefix(out, "odd\t5\t") || strings.Count(out, "\n") != 1 {
		t.Errorf("count: %d %q %q", rc, out, errText)
	}
	both := []string{m.one, m.two}
	slices.Sort(both)
	want := fmt.Sprintf("denied\t%[1]s\ndenied\t%[2]s\nused_up\t%[3]s\t1000\nfull\t%[1]s\t%[3]s\nfull\t%[2]s\t%[3]s\nmetered\t1\n", both[0], both[1], m.user)
	if rc, out, _ := call(m.fixture, "denied"); rc != 0 || out != want {
		t.Errorf("denied: %d %q, want %q", rc, out, want)
	}
	if rc, out, _ := call(m.fixture, "get", "--id", m.user); rc != 0 || !strings.Contains(out, "\nusage\t"+m.user+"\t1000\t0\tused_up\t-\n") {
		t.Errorf("get: %d %q", rc, out)
	}
	if rc, _, errText := call(m.fixture, "profile-name", "--id", m.user); rc != 4 || !strings.Contains(errText, "REFUSED: volume_used_up: ") {
		t.Errorf("profile-name: %d %q", rc, errText)
	}
	writeFile(t, usage.Path(m.store.UsageDir(), m.user), "{")
	m.stdin = fmt.Sprintf("ended %s %d 300 400\n", m.two, m.start)
	if rc, out, _ := call(m.fixture, "count"); rc != 0 || !strings.HasPrefix(out, "later\t1\t") {
		t.Errorf("count, with a file that cannot be read: %d %q", rc, out)
	}
	if rc, out, _ := call(m.fixture, "get", "--id", m.user); rc != 0 || !strings.Contains(out, "\nusage\t"+m.user+"\t-\t-\tunread\t-\n") {
		t.Errorf("get, with a file that cannot be read: %d %q", rc, out)
	}
	if rc, out, _ := call(m.fixture, "denied"); rc != 0 || out != "metered\t1\nunread\t"+m.user+"\n" {
		t.Errorf("denied, with a file that cannot be read: %d %q", rc, out)
	}
	for _, bad := range []string{"open x\n", "closed " + m.one + " 1 2 3\n", "open ../x 1 2 3\n"} {
		m.stdin = bad
		if rc, _, _ := call(m.fixture, "count"); rc == 0 {
			t.Errorf("%q is taken", bad)
		}
	}
	// if_version and the caller, for the machine interface.
	old := fmt.Sprint(m.read(t).Version)
	if rc, _, errText := call(m.fixture, "set-volume", "--id", m.user, "--bytes", "5", "--if-version", "1"); rc != 4 || !strings.Contains(errText, "REFUSED: conflict") {
		t.Errorf("set-volume at another version: %d %q", rc, errText)
	}
	if rc, _, errText := call(m.fixture, "set-reset", "--id", m.user, "--reset", "30d", "--if-version", old, "--caller", "person:"+viewerID); rc != 4 {
		t.Errorf("set-reset of a viewer: %d %q", rc, errText)
	}
	if rc, _, errText := call(m.fixture, "set-reset", "--id", m.user, "--reset", "30d", "--if-version", old, "--caller", "person:"+operatorID); rc != 0 {
		t.Errorf("set-reset of an operator: %d %q", rc, errText)
	}
}

// The five-minute check at the scale of the baseline: 1,000 users with a limit and a file of usage, 253 of them connected.
func TestTheUsageOfAThousandUsers(t *testing.T) {
	f := migrated(t)
	now := f.store.now()
	var seen []Traffic
	volume := uint64(1 << 40)
	for i := range 1000 {
		u := &User{Format: FormatVersion, ID: fmt.Sprintf("%032x", i+1), Name: fmt.Sprintf("u%d", i), Status: Active, Version: 1, Created: now - 40*day,
			Volume: volume, Reset: Reset30, Start: StartFirst, Profiles: []Profile{{ID: cn(t), Name: "P1", Engine: "openvpn", Status: ProfileActive, Created: now - 40*day}}}
		if err := f.store.writeUser(u); err != nil {
			t.Fatal(err)
		}
		r := usage.New(u.ID, now-31*day)
		for d := range int64(30) {
			if _, err := r.Count(boot, usage.Sample{Profile: u.Profiles[0].ID, Node: Node, Start: now - 31*day, Bytes: uint64(d+1) << 30, Open: true}, now-(30-d)*day); err != nil {
				t.Fatal(err)
			}
		}
		if err := os.MkdirAll(f.store.UsageDir(), 0o700); err != nil {
			t.Fatal(err)
		}
		if _, err := r.Write(f.store.UsageDir()); err != nil {
			t.Fatal(err)
		}
		if i < 253 {
			seen = append(seen, Traffic{Profile: u.Profiles[0].ID, Start: now - 31*day, Bytes: 40 << 30, Open: true})
		}
	}
	// The index is made anew by the first count, as after a restore.
	if err := os.Remove(f.store.Dir + "/profiles.index"); err != nil && !os.IsNotExist(err) {
		t.Fatal(err)
	}
	began := time.Now()
	out, err := f.store.Count(boot, seen, nil)
	count := time.Since(began)
	if err != nil || slices.ContainsFunc(out, func(c Counted) bool { return c != Counted{} }) {
		t.Fatalf("count: %v", err)
	}
	began = time.Now()
	l, err := f.store.Limits(Refusals{})
	limits := time.Since(began)
	if err != nil || l.Metered != 1000 {
		t.Fatalf("limits: %+v, %v", l, err)
	}
	began = time.Now()
	hours, unread, err := f.store.ServerHistory(usage.Hours)
	history := time.Since(began)
	if err != nil || unread != 0 || hours[usage.Hours-1].Bytes != 253*(10<<30) {
		t.Fatalf("the hours of the server: %v, unread %d, %v", hours, unread, err)
	}
	began = time.Now()
	need, err := f.store.Needing(root, now, 3, 90)
	needing := time.Since(began)
	if err != nil || need.Unread+need.UnreadUsage != 0 {
		t.Fatalf("who is near a limit: %+v, %v", need, err)
	}
	said := fmt.Sprintf("253 sessions counted in %v; of 1,000 users, the limits read in %v, the hours of the server in %v, who is near a limit in %v",
		count, limits, history, needing)
	t.Log(said)
	if max(count, limits, history, needing) > 3*time.Second {
		t.Error("too slow: " + said)
	}
}

// Everybody's change of a limit asks who may make it, as before.
func TestAViewerChangesNoVolume(t *testing.T) {
	m := newMetered(t)
	for _, act := range []func() error{
		func() error { _, err := m.store.SetVolume(byPerson(viewerID), m.user, 5); return err },
		func() error { _, err := m.store.SetReset(byPerson(viewerID), m.user, Reset30); return err },
	} {
		is(t, "a viewer", act(), identity.ErrForbidden)
	}
	if u := m.read(t); u.Volume != 1000 || u.Reset != ResetNever {
		t.Errorf("changed all the same: %+v", u)
	}
}

// tableOf is the line of the counters: what 10.8.0.2 moved, as nft prints it.
func tableOf(how string, bytes uint64) string {
	return fmt.Sprintf(`meter %s {"nftables": [{"table": {"family": "ip", "name": "darban_volume", "handle": 3}}, `+
		`{"set": {"name": "up", "elem": [{"elem": {"val": "10.8.0.2", "counter": {"packets": 1, "bytes": %d}}}]}}, {"set": {"name": "down"}}]}`+"\n", how, bytes)
}

func TestTheEndOfASessionHasWhatTheKernelCounted(t *testing.T) {
	if _, err := os.Stat("/proc/sys/kernel/random/boot_id"); err != nil {
		t.Skip("no boot ID")
	}
	m := newMetered(t)
	// The commands go by the clock of the machine, not by the test's.
	m.store.Now = time.Now
	if _, err := m.store.SetVolume(root, m.user, 1000000); err != nil {
		t.Fatal(err)
	}
	now := m.store.now()
	m.start = now - 60
	m.change(t, func(u *User) {
		u.Created = now - day
		for i := range u.Profiles {
			u.Profiles[i].Created = now - day
		}
	})
	writeFile(t, m.store.UsageDir()+"/began", fmt.Sprint(now-day))
	file := filepath.Join(t.TempDir(), "meter.json")
	run := func(what, later, stdin string) {
		t.Helper()
		m.stdin = stdin
		if rc, out, errText := call(m.fixture, "count", "--meter", file); rc != 0 || !strings.HasPrefix(out, later) || (later == "") != (out == "") {
			t.Errorf("%s: %d %q %q", what, rc, out, errText)
		}
	}
	// Without the file, nobody knows since when the table counts.
	run("no file", "", tableOf("all", 500)+fmt.Sprintf("ended %s %d 100 0 10.8.0.2\n", m.two, m.start))
	m.used(t, "a table that is not known", 100)

	writeFile(t, file, "")
	run("a check", "", fmt.Sprintf("open %s %d 1000 0 10.8.0.2\n", m.one, m.start)+tableOf("all", 1000))
	m.used(t, "an open session", 1100)
	run("a table that cannot be read", "", fmt.Sprintf("open %s %d 1000 0 10.8.0.2\nmeter all {\n", m.one, m.start))
	m.used(t, "the sessions are counted all the same", 1100)

	// The user's file cannot be written when the session ends: the event waits, and the rest of the session is not lost, nor is it
	// charged to whoever has the address next.
	path := usage.Path(m.store.UsageDir(), m.user)
	good, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	writeFile(t, path, "{")
	gone := fmt.Sprintf("ended %s %d 1000 0 10.8.0.2\n", m.one, m.start)
	run("a file that cannot be read", "later\t1\t", gone+tableOf("all", 5000))
	run("still", "later\t1\t", gone+tableOf("all", 6000))
	writeFile(t, path, string(good))
	run("the event again", "", gone+tableOf("all", 9000))
	m.used(t, "the rest of the session, once", 100+5000)
}

// The file of the watcher: who has a limit, may connect and is connected, with what is left after the count.
func TestWhomTheWatcherWatches(t *testing.T) {
	m := newMetered(t)
	dir := filepath.Join(t.TempDir(), "watch")
	file := func(what, want string) {
		t.Helper()
		f, err := watch.Read(dir)
		if err != nil {
			t.Fatal(err)
		}
		got := ""
		if f != nil {
			for _, u := range f.Users {
				got += fmt.Sprintf("%s %d", u.ID, u.Left)
				for _, a := range u.Addresses {
					got += " " + a.Address
				}
			}
		}
		if got != want {
			t.Errorf("%s: %q, want %q", what, got, want)
		}
	}
	at := func(profile, address string, bytes uint64) Traffic {
		s := m.now(profile, bytes)
		s.Address = address
		return s
	}
	limits := func(asked int64, open ...Traffic) int {
		t.Helper()
		l, err := m.store.Limits(Refusals{Watch: &Watch{Dir: dir, Asked: asked, Open: open}})
		if err != nil {
			t.Fatal(err)
		}
		return l.Watched
	}
	connect := func(profile, address string) bool {
		t.Helper()
		s := m.seen(profile, 1, 0)
		s.Address = address
		_, watched, err := m.store.Connected(bootUp, []Seen{s}, dir)
		if err != nil {
			t.Fatal(err)
		}
		return watched
	}

	if connect(m.one, "") {
		t.Error("a connection without an address is watched")
	}
	file("no address", "")
	if !connect(m.one, "10.8.0.2") {
		t.Error("a new connection is not watched")
	}
	file("a new connection", m.user+" 1000 10.8.0.2")

	m.at(m.start + 60)
	open := []Traffic{at(m.one, "10.8.0.2", 300), at(m.two, "10.8.0.3", 200)}
	m.count(t, open...)
	if n := limits(bootUp+5000, append(open, at(cn(t), "10.8.0.4", 5))...); n != 1 {
		t.Errorf("%d users are watched, not 1", n)
	}
	file("both profiles", m.user+" 500 10.8.0.2 10.8.0.3")

	// Nobody who has nothing left, is suspended, or has no limit.
	m.count(t, at(m.one, "10.8.0.2", 900))
	if n := limits(bootUp+10000, open...); n != 0 || connect(m.one, "10.8.0.2") {
		t.Errorf("a user whose volume is used up is watched: %d", n)
	}
	file("used up", "")
	if _, err := m.store.SetVolume(root, m.user, 5000); err != nil {
		t.Fatal(err)
	}
	limits(bootUp+15000, open...)
	file("more volume", m.user+" 3900 10.8.0.2 10.8.0.3")
	if _, err := m.store.Suspend(root, m.user); err != nil {
		t.Fatal(err)
	}
	if n := limits(bootUp+20000, open...); n != 0 || connect(m.one, "10.8.0.2") {
		t.Errorf("a suspended user is watched: %d", n)
	}
	if _, err := m.store.Resume(root, m.user); err != nil {
		t.Fatal(err)
	}
	if _, err := m.store.SetVolume(root, m.user, 0); err != nil {
		t.Fatal(err)
	}
	if n := limits(bootUp+25000, open...); n != 0 || connect(m.one, "10.8.0.2") {
		t.Errorf("a user without a limit is watched: %d", n)
	}
	file("no limit", "")

	// The commands.
	if _, err := m.store.SetVolume(root, m.user, 1<<40); err != nil {
		t.Fatal(err)
	}
	m.stdin = m.one + " 5 1700000000000000 10.8.0.9\n"
	if rc, out, errText := call(m.fixture, "connected", "--uptime", "100", "--watch", dir); rc != 0 || out != "watched\n" {
		t.Errorf("connected: %d %q %q", rc, out, errText)
	}
	m.stdin = m.one + " 5 1700000000000000\n"
	if rc, out, errText := call(m.fixture, "connected", "--uptime", "100", "--watch", dir); rc != 0 || out != "" {
		t.Errorf("connected, without an address: %d %q %q", rc, out, errText)
	}
	m.stdin = "open " + m.two + " 5 1 1 10.8.0.7\n"
	if rc, out, errText := call(m.fixture, "denied", "--watch", dir, "--asked", "5000"); rc != 0 || out != "metered\t1\nwatched\t1\n" {
		t.Errorf("denied: %d %q %q", rc, out, errText)
	}
	for _, bad := range [][]string{{"--watch", dir}, {"--asked", "5"}, {"--watch", dir, "--asked", "-1"}} {
		if rc, _, _ := call(m.fixture, append([]string{"denied"}, bad...)...); rc != 2 {
			t.Errorf("denied %v is taken", bad)
		}
	}
}
