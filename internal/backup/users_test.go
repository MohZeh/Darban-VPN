package backup

import (
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/MohZeh/Darban-VPN/v2/internal/identity"
	"github.com/MohZeh/Darban-VPN/v2/internal/usage"
	"github.com/MohZeh/Darban-VPN/v2/internal/users"
)

// usersOf is the users' folder of the fake server, made as darban-core users migrate makes it: alice a user with an
// active profile, bob one with a revoked profile, and a plan.
func usersOf(t *testing.T, o *PackOptions) *users.Store {
	t.Helper()
	o.Users = filepath.Join(filepath.Dir(o.Identity), "users")
	s := &users.Store{Dir: o.Users, Identity: &identity.Store{Path: o.Identity}}
	root := identity.Request{Channel: identity.Root}
	// A record of when alice was seen, as the ledger writes one; the fixture's own is not one it reads.
	write(t, filepath.Join(o.Ledger, "alice"), "first_seen=1700000000000000\nname=Alice\n")
	m, err := s.Migrate(root, users.Sources{PKI: o.PKI, Ledger: o.Ledger, ServerSerial: "1000"})
	if err != nil || !m.Made || len(m.Adopted) != 2 {
		t.Fatalf("migrate: %+v, %v", m, err)
	}
	if _, err := s.CreatePlan(root, users.PlanValues{Name: "ماهانه", Kind: users.Base, Volume: 50 << 30, Duration: 30,
		Reset: users.Reset30, Start: users.StartFirst, Profiles: 2}); err != nil {
		t.Fatal(err)
	}
	// What a write that stopped leaves beside the store's files is never in a backup.
	write(t, filepath.Join(o.Users, ".0123.json.123"), "half")
	return s
}

// G20: the users and the plans are members of the closed list, recorded in the manifest's stores, and come out of a
// check as they went in; a store made from the stage holds the same users, with the index made again. One that is
// not valid, or that the manifest does not name, refuses the archive.
func TestTheUsersRoundTrip(t *testing.T) {
	o := fakeServer(t)
	live := usersOf(t, &o)
	root := identity.Request{Channel: identity.Root}
	// #134: whose a user is, and the references, are in the user's file: a retry after a restore acts once too.
	days, program := 30, strings.Repeat("ab", 16)
	sara, err := live.Create(root, users.NewUser{Name: "Sara", Duration: &days, Reference: "r-1"})
	if err != nil {
		t.Fatal(err)
	}
	saraFile := filepath.Join(o.Users, sara.ID+".json")
	data, _ := os.ReadFile(saraFile)
	write(t, saraFile, strings.Replace(string(data), `"status"`, `"program":"`+program+`","status"`, 1))
	before, err := live.List(root, users.Query{Page: 1})
	if err != nil || before.Total != 3 {
		t.Fatalf("list: %+v, %v", before, err)
	}
	good, inner, _ := packed(t, o)
	var m Inner
	if err := readManifest(inner, &m); err != nil || m.Stores == nil || m.Stores.Users != users.FormatVersion {
		t.Fatalf("the manifest's stores: %+v, %v", m.Stores, err)
	}
	var names []string
	for name := range m.Members {
		if strings.HasPrefix(name, "users/") {
			names = append(names, name)
		}
	}
	slices.Sort(names)
	if len(names) != 4 || names[3] != "users/plans.json" {
		t.Fatalf("the members of the users: %v", names)
	}
	facts, stage, err := check(t, good)
	if err != nil {
		t.Fatalf("check: %v", err)
	}
	if !strings.Contains(facts, "\nusers=3\n") {
		t.Errorf("the plans are counted as a user, or a user is not: %s", facts)
	}
	for _, name := range names {
		want, _ := os.ReadFile(filepath.Join(o.Users, strings.TrimPrefix(name, "users/")))
		got, err := os.ReadFile(filepath.Join(stage, name))
		if err != nil || string(got) != string(want) {
			t.Errorf("%s in the stage: %q, %v", name, got, err)
		}
	}
	// Restored: the stage's users folder in place of the store, without the index, which is made again.
	restored := &users.Store{Dir: filepath.Join(stage, "users"), Identity: live.Identity}
	after, err := restored.List(root, users.Query{Page: 1})
	if err != nil || len(after.Users) != 3 {
		t.Fatalf("the users restored: %+v, %v", after, err)
	}
	for i := range before.Users {
		if before.Users[i].ID != after.Users[i].ID || before.Users[i].Name != after.Users[i].Name ||
			after.Users[i].Program != before.Users[i].Program || !reflect.DeepEqual(after.Users[i].Profiles, before.Users[i].Profiles) {
			t.Errorf("user %d: %+v, then %+v", i, before.Users[i], after.Users[i])
		}
	}
	if page, err := restored.List(root, users.Query{Page: 1, Program: program}); err != nil || page.Total != 1 || page.Users[0].ID != sara.ID {
		t.Errorf("the users of the program: %+v, %v", page, err)
	}
	if again, err := restored.Create(root, users.NewUser{Name: "Sara", Duration: &days, Reference: "r-1"}); err != nil || again.ID != sara.ID {
		t.Errorf("a retry after the restore: %+v, %v", again, err)
	}
	if plans, err := restored.Plans(root); err != nil || len(plans) != 1 || plans[0].Name != "ماهانه" {
		t.Errorf("the plans restored: %+v, %v", plans, err)
	}
	if _, err := restored.RenameProfile(root, "", "alice", "Phone"); err != nil {
		t.Errorf("a profile found by its ID in the restored store: %v", err)
	}

	without := changed(t, good, false, func(ms []tarMember) []tarMember {
		var out []tarMember
		for _, m := range ms {
			if !strings.HasPrefix(m.hdr.Name, "users/") || m.hdr.Name == "users/" {
				out = append(out, m)
			}
		}
		return out
	})
	if _, _, err := check(t, without); err == nil || !strings.Contains(err.Error(), "do not agree on the users") {
		t.Errorf("a manifest naming users the archive lacks: %v", err)
	}
	withProfile := before.Users[slices.IndexFunc(before.Users, func(u users.UserView) bool { return len(u.Profiles) == 1 })]
	member := "users/" + withProfile.ID + ".json"
	damaged := changed(t, good, false, func(ms []tarMember) []tarMember {
		for i := range ms {
			if ms[i].hdr.Name == member {
				ms[i].data = []byte(strings.Replace(string(ms[i].data), `"engine":"openvpn"`, `"engine":"wireguard"`, 1))
			}
		}
		return ms
	})
	if _, _, err := check(t, damaged); err == nil || !strings.Contains(err.Error(), member+" is not valid data") {
		t.Errorf("a user that is not valid: %v", err)
	}
	// A server without users makes a backup without them, which says so.
	if err := os.RemoveAll(o.Users); err != nil {
		t.Fatal(err)
	}
	archive, inner, _ := packed(t, o)
	if _, _, err := check(t, archive); err != nil {
		t.Fatalf("a backup without users: %v", err)
	}
	if err := readManifest(inner, &m); err != nil || m.Stores == nil || m.Stores.Users != 0 {
		t.Errorf("its manifest: %+v, %v", m.Stores, err)
	}
}

// #131: what each user has used is in the backup, beside the users, and no change of it alone is worth another automatic backup. A file
// that cannot be read is left out, and stops no backup.
func TestTheUsageRoundTrip(t *testing.T) {
	o := fakeServer(t)
	live := usersOf(t, &o)
	o.Usage = live.UsageDir()
	root := identity.Request{Channel: identity.Root}
	page, err := live.List(root, users.Query{Page: 1})
	if err != nil {
		t.Fatal(err)
	}
	var alice, bob users.UserView
	for _, u := range page.Users {
		if u.Profiles[0].ID == "alice" {
			alice = u
		} else {
			bob = u
		}
	}
	count := func(bytes uint64) {
		t.Helper()
		out, err := live.Count("11111111-2222-3333-4444-555555555555", []users.Traffic{{Profile: "alice", Start: time.Now().Unix() + 1, Bytes: bytes, Open: true}}, nil)
		if err != nil || out[0] != (users.Counted{}) {
			t.Fatalf("count: %+v, %v", out, err)
		}
	}
	member := "usage/" + alice.ID + ".json"
	contents := func(o PackOptions) (string, Inner) {
		t.Helper()
		archive, inner, _ := packed(t, o)
		var m Inner
		if err := readManifest(inner, &m); err != nil {
			t.Fatal(err)
		}
		return archive, m
	}
	_, none := contents(o)
	if none.Stores.Usage != 0 {
		t.Errorf("before anything is counted: %+v", none.Stores)
	}
	count(700)
	write(t, filepath.Join(o.Usage, bob.ID+".json"), "{")
	// What stays for a day of a user who was deleted is in no backup.
	gone := usage.New(strings.Repeat("d", 32), time.Now().Unix())
	if _, err := gone.Write(o.Usage); err != nil {
		t.Fatal(err)
	}
	archive, first := contents(o)
	if first.Stores.Usage != usage.FormatVersion || first.Content != none.Content {
		t.Errorf("with usage: %+v, content %s and %s", first.Stores, first.Content, none.Content)
	}
	for name := range first.Members {
		if strings.HasPrefix(name, "usage/") && name != member {
			t.Errorf("%s is in the backup", name)
		}
	}
	_, stage, err := check(t, archive)
	if err != nil {
		t.Fatalf("check: %v", err)
	}
	if r, err := usage.Read(filepath.Join(stage, "usage"), alice.ID); err != nil || r == nil || r.Used() != 700 {
		t.Errorf("the usage in the stage: %+v, %v", r, err)
	}
	damaged := changed(t, archive, false, func(ms []tarMember) []tarMember {
		for i := range ms {
			if ms[i].hdr.Name == member {
				ms[i].data = []byte("{}")
			}
		}
		return ms
	})
	if _, _, err := check(t, damaged); err == nil || !strings.Contains(err.Error(), member+" is not valid data") {
		t.Errorf("usage that is not valid: %v", err)
	}
	without := changed(t, archive, false, func(ms []tarMember) []tarMember {
		return slices.DeleteFunc(ms, func(m tarMember) bool { return m.hdr.Name == member })
	})
	if _, _, err := check(t, without); err == nil || !strings.Contains(err.Error(), "do not agree on the usage of the users") {
		t.Errorf("a manifest naming usage the archive lacks: %v", err)
	}
}
