package users

import (
	"fmt"
	"os"
	"slices"
	"strings"
	"testing"

	"github.com/MohZeh/Darban-VPN/internal/identity"
	"github.com/MohZeh/Darban-VPN/internal/usage"
)

// The hours of the server are those of all users together, the days of a user are split by profile, and neither depends on what
// counts against the volume.
func TestTheHistoryOfTheUsage(t *testing.T) {
	m := newMetered(t)
	hours := func(what string, n int, unread int, want ...uint64) {
		t.Helper()
		got, bad, err := m.store.ServerHistory(n)
		if err != nil || bad != unread || len(got) != n {
			t.Fatalf("%s: %v, unread %d, %v", what, got, bad, err)
		}
		first := (m.store.now()/hour - int64(n-1)) * hour
		for i, h := range got {
			if h.Start != first+int64(i)*hour || h.Bytes != want[i] {
				t.Errorf("%s: hour %d is %+v, want %d bytes from %d", what, i, h, want[i], first+int64(i)*hour)
			}
		}
	}
	days := func(what string, n int, used uint64, want ...[]ProfileBytes) History {
		t.Helper()
		u, err := m.store.Read(m.user)
		if err != nil {
			t.Fatal(err)
		}
		got, err := m.store.UserHistory(u, n)
		if err != nil || got.Used != used || len(got.Days) != n {
			t.Fatalf("%s: %+v, %v", what, got, err)
		}
		first := (m.store.now()/day - int64(n-1)) * day
		for i, d := range got.Days {
			if d.Start != first+int64(i)*day || !slices.Equal(d.Profiles, want[i]) {
				t.Errorf("%s: day %d is %+v, want %+v from %d", what, i, d, want[i], first+int64(i)*day)
			}
		}
		return got
	}
	// Noon of a day, and the count has begun.
	noon := (m.start/day+1)*day + 12*hour
	m.at(noon)
	hours("before anybody used anything", 2, 0, 0, 0)
	if h := days("before the first byte", 1, 0, nil); h.Began != 0 {
		t.Errorf("a period began before the first byte: %+v", h)
	}
	other := cn(t)
	create(t, m.store, root, NewUser{Name: "other", Profiles: []NewProfile{{ID: other}}})
	session := func(profile string, bytes uint64) Traffic {
		return Traffic{Profile: profile, Start: noon, Bytes: bytes, Open: true}
	}
	m.count(t, session(m.one, 300), session(m.two, 200), session(other, 50))
	began := m.store.now()
	m.at(noon + 2*hour)
	m.count(t, session(m.one, 310), session(other, 1050))
	hours("two users", 3, 0, 550, 0, 1010)
	hours("only the running hour", 1, 0, 1010)
	one, two := ProfileBytes{Profile: m.one, Node: Node, Bytes: 310}, ProfileBytes{Profile: m.two, Node: Node, Bytes: 200}
	if h := days("one day", 2, 510, nil, []ProfileBytes{one, two}); h.Began != began {
		t.Errorf("the period began at %d, not at %d", h.Began, began)
	}

	// A removed profile keeps the days it had, and a renewal leaves the history.
	if _, err := m.store.RemoveProfile(root, m.user, m.two); err != nil {
		t.Fatal(err)
	}
	m.at(noon + day)
	if err := m.store.RestartUsage(m.user); err != nil {
		t.Fatal(err)
	}
	m.count(t, session(m.one, 317))
	seven := ProfileBytes{Profile: m.one, Node: Node, Bytes: 7}
	days("after a renewal, with a profile removed", 3, 7, nil, []ProfileBytes{one, two}, []ProfileBytes{seven})
	hours("the same hour a day later", usage.Hours, 0, slices.Concat([]uint64{0, 1010}, make([]uint64, 21), []uint64{7})...)

	// Nobody moved anything since, and what is older than the lists is gone from the answer although the file has it.
	m.at(noon + 40*day)
	hours("40 days later", 2, 0, 0, 0)
	days("40 days later", usage.Days, 7, make([][]ProfileBytes, usage.Days)...)
	// A clock that is far back sees nothing that is still to come.
	m.at(noon - 5*day)
	hours("a clock far back", 1, 0, 0)

	// A file that cannot be read is told, and hides nobody else.
	m.at(noon + day)
	writeFile(t, usage.Path(m.store.UsageDir(), m.user), "{")
	hours("with a damaged file", 1, 1, 0)
	if u, err := m.store.Read(m.user); err != nil {
		t.Fatal(err)
	} else if _, err := m.store.UserHistory(u, 1); err == nil {
		t.Error("the history of a damaged file was given")
	}
}

func TestTheHistoryOfAServerWithoutUsage(t *testing.T) {
	f := migrated(t)
	if err := os.RemoveAll(f.store.UsageDir()); err != nil {
		t.Fatal(err)
	}
	if got, unread, err := f.store.ServerHistory(usage.Hours); err != nil || unread != 0 || len(got) != usage.Hours {
		t.Errorf("%v, %d, %v", got, unread, err)
	}
	if _, err := os.Lstat(f.store.UsageDir()); !os.IsNotExist(err) {
		t.Errorf("reading made the folder: %v", err)
	}
}

// Who is near their volume limit: from the percent on, and up to all of it, the fullest first.
func TestWhoIsNearTheirVolumeLimit(t *testing.T) {
	m := newMetered(t)
	m.at(m.start + 60)
	near := func(what string, percent int, want ...string) {
		t.Helper()
		got, err := m.store.Needing(root, m.store.now(), 3, percent)
		if err != nil || got.Unread != 0 || got.UnreadUsage != 0 {
			t.Fatalf("%s: %+v, %v", what, got, err)
		}
		var names []string
		for _, f := range got.Filling {
			names = append(names, fmt.Sprintf("%s %d", f.Name, f.Part))
		}
		if !slices.Equal(names, want) {
			t.Errorf("%s: %q, want %q", what, names, want)
		}
	}
	m.count(t, m.now(m.one, 700), m.now(m.two, 199))
	near("899 of 1000", 90)
	near("899 of 1000, from 80", 80, "limited 899")
	m.count(t, m.now(m.two, 200))
	near("900 of 1000", 90, "limited 900")
	// The largest limit there is, 128 times the largest number of a profile, with 127 of them used.
	most := create(t, m.store, root, NewUser{Name: "most", Profiles: []NewProfile{{ID: cn(t)}}})
	if _, err := m.store.SetVolume(root, most.ID, MaxVolume); err != nil {
		t.Fatal(err)
	}
	near("a user who has used nothing", 50, "limited 900")
	r := usage.New(most.ID, m.store.now())
	r.Limited = true
	for range MaxVolume/usage.MaxBytes - 1 {
		r.Profiles = append(r.Profiles, usage.Profile{ID: cn(t), Node: Node, Used: usage.MaxBytes})
	}
	if _, err := r.Write(m.store.UsageDir()); err != nil {
		t.Fatal(err)
	}
	near("the fullest first", 90, "most 992", "limited 900")
	near("from 99", 99, "most 992")
	r.Profiles = append(r.Profiles, usage.Profile{ID: cn(t), Node: Node, Used: usage.MaxBytes})
	if _, err := r.Write(m.store.UsageDir()); err != nil {
		t.Fatal(err)
	}
	near("all of it", 99, "most 1000")
}

func TestWhoIsNeverNearTheirVolumeLimit(t *testing.T) {
	m := newMetered(t)
	m.at(m.start + 60)
	m.count(t, m.now(m.one, 5000))
	look := func() Needing {
		t.Helper()
		got, err := m.store.Needing(root, m.store.now(), 3, 90)
		if err != nil {
			t.Fatal(err)
		}
		return got
	}
	if got := look(); len(got.Filling) != 1 || got.Filling[0].Part != 1000 || got.Filling[0].Resets != 0 {
		t.Fatalf("a user who passed the limit: %+v", got)
	}
	for what, to := range map[string]func(u *User){
		"suspended":       func(u *User) { u.Status = Suspended },
		"without a limit": func(u *User) { u.Volume = 0 },
	} {
		var before User
		m.change(t, func(u *User) { before = *u; to(u) })
		if got := look(); len(got.Filling) != 0 {
			t.Errorf("a user %s: %+v", what, got)
		}
		m.change(t, func(u *User) { *u = before })
	}
	// A usage nobody can read is said, only of a user with a limit; a service sees none of a user who is not its own.
	writeFile(t, usage.Path(m.store.UsageDir(), m.user), "{")
	if got := look(); got.UnreadUsage != 1 || len(got.Filling) != 0 {
		t.Errorf("a file that cannot be read: %+v", got)
	}
	m.change(t, func(u *User) { u.Volume = 0 })
	if got := look(); got.UnreadUsage != 0 {
		t.Errorf("without a limit: %+v", got)
	}
	if _, err := m.store.Needing(identity.Request{Channel: identity.ByProgram, Actor: identity.Actor{Program: strings.Repeat("f", 32)}}, m.store.now(), 3, 90); err == nil {
		t.Error("a program nobody knows was answered")
	}
}
