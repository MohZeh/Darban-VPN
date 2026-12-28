package users

import (
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/MohZeh/Darban-VPN/v2/internal/identity"
	"github.com/MohZeh/Darban-VPN/v2/internal/ledger"
	"github.com/MohZeh/Darban-VPN/v2/internal/programs"
)

// The persons of the test's directory, one of each role, and two programs whose users are theirs alone (User.Program).
const (
	ownerID     = "0000000000000000000000000000000a"
	operatorID  = "0000000000000000000000000000000b"
	viewerID    = "0000000000000000000000000000000c"
	mineID      = "0000000000000000000000000000000d"
	theirsID    = "0000000000000000000000000000000e"
	disabledID  = "00000000000000000000000000000011"
	serverID    = "fedcba9876543210fedcba9876543210"
	caID        = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
	persianName = "علی رضایی"
)

var root = identity.Request{Channel: identity.Root}

func byPerson(id string) identity.Request {
	return identity.Request{Channel: identity.ByPerson, Actor: identity.Actor{Person: id}}
}

// own is the decision of a service that reaches only its own users.
func own(id string) identity.Decision {
	return identity.Decision{Access: identity.Own, Program: &identity.Program{ID: id, Kind: identity.Service}}
}

// everything is the decision of a caller who reaches every user.
var everything = identity.Decision{Access: identity.All}

func writeFile(t *testing.T, path, text string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(text), 0o600); err != nil {
		t.Fatal(err)
	}
}

// fixture is a server: its identity directory, its CA's database, the records of its clients, and the users' store
// not made yet.
type fixture struct {
	store              *Store
	pki, ledger, files string
	// stdin is what call gives a command to read.
	stdin string
}

func newFixture(t *testing.T) *fixture {
	t.Helper()
	dir := t.TempDir()
	var persons []string
	for _, p := range []struct{ id, role, extra string }{{ownerID, "owner", ""}, {operatorID, "operator", ""},
		{viewerID, "viewer", ""}, {disabledID, "viewer", `, "disabled": true`}} {
		persons = append(persons, fmt.Sprintf(`{"id": %q, "name": "%s %s", "role": %q, "origin": %q, "version": 1, `+
			`"created": 1700000000%s}`, p.id, p.role, p.id[28:], p.role, serverID, p.extra))
	}
	idFile := filepath.Join(dir, "identity.json")
	writeFile(t, idFile, `{"version": 1, "persons": [`+strings.Join(persons, ", ")+"]}\n")
	f := &fixture{pki: filepath.Join(dir, "pki"), ledger: filepath.Join(dir, "clients"), files: filepath.Join(dir, "out")}
	f.store = &Store{Dir: filepath.Join(dir, "users"), Identity: &identity.Store{Path: idFile}, Shares: f.files,
		Now: func() time.Time { return time.Unix(1800000000, 0) }}
	writeFile(t, filepath.Join(f.pki, "index.txt"), "V\t300101000000Z\t\t1000\tunknown\t/CN=darban-server\n")
	return f
}

// migrated is the fixture with its store made.
func migrated(t *testing.T) *fixture {
	t.Helper()
	f := newFixture(t)
	if _, err := f.store.Migrate(root, Sources{PKI: f.pki, Ledger: f.ledger, ServerSerial: "1000"}); err != nil {
		t.Fatal(err)
	}
	return f
}

// cn is the ID of a new client's certificate, as darban-core ledger client new makes it.
func cn(t *testing.T) string {
	t.Helper()
	id, err := ledger.NewID(func(string) bool { return false })
	if err != nil {
		t.Fatal(err)
	}
	return id
}

func create(t *testing.T, s *Store, req identity.Request, in NewUser) UserView {
	t.Helper()
	u, err := s.Create(req, in)
	if err != nil {
		t.Fatalf("create %+v: %v", in, err)
	}
	return u
}

// belongs gives the user to owner, as one a service of that ID made is.
func belongs(t *testing.T, s *Store, u UserView, owner string) UserView {
	t.Helper()
	file, err := s.readUser(u.ID)
	if err != nil {
		t.Fatal(err)
	}
	file.Program = owner
	if err := s.writeUser(file); err != nil {
		t.Fatal(err)
	}
	return u
}

func names(u UserView) string {
	var out []string
	for _, p := range u.Profiles {
		out = append(out, p.Name+"="+p.Status)
	}
	return strings.Join(out, " ")
}

func is(t *testing.T, what string, err, want error) {
	t.Helper()
	if !errors.Is(err, want) {
		t.Errorf("%s: %v, want %v", what, err, want)
	}
}

func TestAUserWithSeveralProfiles(t *testing.T) {
	s := migrated(t).store
	a, b, c := cn(t), cn(t), cn(t)
	u := create(t, s, root, NewUser{Name: "  " + persianName + " ", Profiles: []NewProfile{{ID: a, CAID: caID}, {ID: b}}})
	if u.Name != persianName || u.Status != Active || u.Version != 1 || u.Volume != 0 ||
		u.Reset != ResetNever || u.Start != StartFirst || u.Started != 0 || names(u) != "P1=active P2=active" {
		t.Fatalf("the new user: %+v", u)
	}
	if u.Profiles[0].ID != a || u.Profiles[0].CAID() != caID || u.Profiles[0].Engine != Engine ||
		u.Profiles[1].Engine != Engine || u.Profiles[1].OpenVPN != nil {
		t.Errorf("its profiles: %+v", u.Profiles)
	}
	if !ValidID(u.ID) {
		t.Errorf("the ID %q is not 128 random bits", u.ID)
	}
	// One more device: a new certificate, the next name free.
	u, err := s.AddProfile(root, u.ID, NewProfile{ID: c})
	if err != nil || names(u) != "P1=active P2=active P3=active" || u.Version != 2 {
		t.Fatalf("a third profile: %+v, %v", u, err)
	}
	if u, err = s.RenameProfile(root, u.ID, b, "گوشی"); err != nil || u.Profiles[1].Name != "گوشی" {
		t.Fatalf("a profile renamed: %+v, %v", u, err)
	}
	if u, err = s.AddProfile(root, u.ID, NewProfile{ID: cn(t)}); err != nil || u.Profiles[3].Name != "P2" {
		t.Errorf("the name a rename freed is given again: %+v, %v", u, err)
	}
	if _, err = s.RenameProfile(root, u.ID, a, "p3"); !errors.Is(err, identity.ErrInvalid) {
		t.Errorf("two profiles of a user with one name: %v", err)
	}
	// Revoked stays listed as revoked; removed is hidden, and found nowhere.
	if u, err = s.RevokeProfile(root, u.ID, a); err != nil || u.Profiles[0].Status != ProfileRevoked ||
		u.Profiles[0].Revoked != 1800000000 {
		t.Fatalf("a profile revoked: %+v, %v", u, err)
	}
	if u, err = s.RemoveProfile(root, "", b); err != nil || names(u) != "P1=revoked P3=active P2=active" {
		t.Fatalf("a profile removed, found by its ID alone: %+v, %v", u, err)
	}
	for _, verb := range []func() error{
		func() error { _, err := s.RenameProfile(root, u.ID, b, "x"); return err },
		func() error { _, err := s.RevokeProfile(root, "", b); return err },
		func() error { _, err := s.RemoveProfile(root, u.ID, b); return err },
	} {
		is(t, "a removed profile", verb(), identity.ErrNotFound)
	}
	got, err := s.Get(root, u.ID)
	if err != nil || names(got) != "P1=revoked P3=active P2=active" {
		t.Errorf("get: %+v, %v", got, err)
	}
	// The file keeps the removed profile, so no other user can ever take its certificate.
	_, err = s.Create(root, NewUser{Name: "thief", Profiles: []NewProfile{{ID: b}}})
	is(t, "a removed profile given to another user", err, ErrInUse)
	_, err = s.AddProfile(root, u.ID, NewProfile{ID: c})
	is(t, "a profile the user has already", err, ErrInUse)
	if u, err = s.Rename(root, u.ID, "Ali"); err != nil || u.Name != "Ali" {
		t.Errorf("a user renamed: %+v, %v", u, err)
	}
}

func TestNoStoreBeforeTheMigration(t *testing.T) {
	f := newFixture(t)
	_, err := f.store.Create(root, NewUser{Name: "early", Profiles: []NewProfile{{ID: cn(t)}}})
	is(t, "a user before the store was made", err, ErrNoStore)
	_, err = f.store.CreatePlan(root, PlanValues{Name: "p", Kind: Addon})
	is(t, "a plan before the store was made", err, ErrNoStore)
	if _, err := os.Lstat(f.store.Dir); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("the store was made: %v", err)
	}
	if page, err := f.store.List(root, Query{Page: 1}); err != nil || page.Total != 0 {
		t.Errorf("no store lists no user: %+v, %v", page, err)
	}
}

// G4 and G20: a name with a line break, a carriage return or any other control character is refused, and nothing is
// written: no user, so no profile and no file of one.
func TestNamesWithControlCharactersAreRefused(t *testing.T) {
	s := migrated(t).store
	u := create(t, s, root, NewUser{Name: "ok", Profiles: []NewProfile{{ID: cn(t)}}})
	plan, err := s.CreatePlan(root, PlanValues{Name: "plan", Kind: Addon})
	if err != nil {
		t.Fatal(err)
	}
	before, _ := os.ReadDir(s.Dir)
	for _, bad := range []string{"x\nup /bin/sh", "x\r\nscript-security 2", "x\n", "\tx", "x\x00", "x\u0085y", "",
		strings.Repeat("ن", 65)} {
		_, err := s.Create(root, NewUser{Name: bad, Profiles: []NewProfile{{ID: cn(t)}}})
		is(t, fmt.Sprintf("users.create %q", bad), err, identity.ErrInvalid)
		// A new profile without a name is given the next of P1, P2...
		if bad != "" {
			_, err = s.Create(root, NewUser{Name: "y", Profiles: []NewProfile{{ID: cn(t), Name: bad}}})
			is(t, fmt.Sprintf("a new profile %q", bad), err, identity.ErrInvalid)
		}
		_, err = s.Rename(root, u.ID, bad)
		is(t, fmt.Sprintf("users.rename %q", bad), err, identity.ErrInvalid)
		_, err = s.RenameProfile(root, u.ID, u.Profiles[0].ID, bad)
		is(t, fmt.Sprintf("profiles.rename %q", bad), err, identity.ErrInvalid)
		_, err = s.CreatePlan(root, PlanValues{Name: bad, Kind: Addon})
		is(t, fmt.Sprintf("plans.create %q", bad), err, identity.ErrInvalid)
		_, err = s.UpdatePlan(root, plan.ID, PlanValues{Name: bad, Kind: Addon})
		is(t, fmt.Sprintf("plans.update %q", bad), err, identity.ErrInvalid)
	}
	after, _ := os.ReadDir(s.Dir)
	if len(after) != len(before) {
		t.Errorf("a refused name wrote a file: %d files, then %d", len(before), len(after))
	}
	got, _ := s.Get(root, u.ID)
	if got.Name != "ok" || got.Profiles[0].Name != "P1" || got.Version != 1 {
		t.Errorf("the user changed: %+v", got)
	}
	// A profile's ID is the common name of a certificate: never free text.
	for _, bad := range []string{"x\nup", "علی", "../x", "server", ""} {
		_, err := s.AddProfile(root, u.ID, NewProfile{ID: bad})
		is(t, fmt.Sprintf("a profile ID %q", bad), err, identity.ErrInvalid)
	}
	// The name a file of the profile is offered under is ASCII-safe, whatever the user's name (G5, option B).
	if got := ledger.Offered("k3m9x2p7q4w8r5t6", persianName, nil); got != "darban-k3m9x2" {
		t.Errorf("the file of a Persian name is offered as %q", got)
	}
}

// H5: ownership limits every list and lookup. A user the caller does not own is not_found, as one that is not there,
// whatever their ID. The decision is made by hand here: what reaches, list and user do with it is what every verb does
// (TestAServiceOwnsWhatItMakes asks the verbs).
func TestOwnership(t *testing.T) {
	s := migrated(t).store
	made := func(name string) UserView {
		return create(t, s, root, NewUser{Name: name, Profiles: []NewProfile{{ID: cn(t)}}})
	}
	mine, theirs := belongs(t, s, made("mine"), mineID), belongs(t, s, made("theirs"), theirsID)
	servers := made("the server's")

	list := func(d identity.Decision, search string) Page {
		t.Helper()
		page, err := s.list(d, Query{Page: 1, PerPage: 10, Search: search})
		if err != nil {
			t.Fatal(err)
		}
		return page
	}
	if page := list(own(mineID), ""); page.Total != 1 || page.Users[0].ID != mine.ID {
		t.Errorf("their list: %+v", page)
	}
	for _, search := range []string{"theirs", theirs.ID, theirs.Profiles[0].ID, "the server's"} {
		if page := list(own(mineID), search); page.Total != 0 {
			t.Errorf("another's user found by %q: %+v", search, page)
		}
	}
	if page := list(everything, ""); page.Total != 3 {
		t.Errorf("a caller who reaches every user lists %d", page.Total)
	}
	for _, id := range []string{theirs.ID, servers.ID, "ffffffffffffffffffffffffffffffff", "not an ID"} {
		_, err := s.user(own(mineID), id)
		is(t, "another's user", err, identity.ErrNotFound)
	}
	if u, err := s.user(own(mineID), mine.ID); err != nil || u.ID != mine.ID {
		t.Errorf("their own user: %+v, %v", u, err)
	}
	for _, id := range []string{mine.ID, theirs.ID, servers.ID} {
		if _, err := s.user(everything, id); err != nil {
			t.Errorf("every user: %v", err)
		}
	}
	// A decision without a program, or that allows nothing, reaches nobody's user: not the server's own either, whose
	// owner is empty.
	for _, d := range []identity.Decision{{Access: identity.Own}, {Access: identity.Own, Person: &identity.Person{ID: mineID}}, {Access: identity.None}, {}} {
		for _, id := range []string{servers.ID, mine.ID} {
			if _, err := s.user(d, id); !errors.Is(err, identity.ErrNotFound) {
				t.Errorf("%+v reaches a user: %v", d, err)
			}
		}
	}
	// A file that cannot be read is named only to a caller who reaches every user.
	writeFile(t, s.userPath(theirs.ID), "{\n")
	if page := list(own(mineID), ""); len(page.Damaged) != 0 || page.Total != 1 {
		t.Errorf("a damaged user is told to a caller who cannot reach them: %+v", page)
	}
	if page := list(everything, ""); len(page.Damaged) != 1 {
		t.Errorf("a damaged user: %+v", page)
	}
}

// A service is the owner of the users it makes, also from darban-core's --caller, where the programs beside the directory
// are asked again; a person and root make users of the server's own. With the reach own it finds only its own; one whose
// program is gone is the server's, and no other program's, a later one of the same name included.
func TestAServiceOwnsWhatItMakes(t *testing.T) {
	f := migrated(t)
	s := f.store
	ps := programs.Open(s.Identity)
	ps.Now = s.Now
	service := func(name string, reach identity.Reach) identity.Request {
		p, _, err := ps.Add(root, programs.New{Name: name, Kind: identity.Service, Scopes: identity.Scopes, Reach: reach})
		if err != nil {
			t.Fatal(err)
		}
		return identity.Request{Channel: identity.ByProgram, Actor: identity.Actor{Program: p.ID}}
	}
	owner := func(id string) string {
		t.Helper()
		u, err := s.readUser(id)
		if err != nil {
			t.Fatal(err)
		}
		return u.Program
	}
	shop, bot, all := service("Shop", identity.ReachOwn), service("Bot", identity.ReachOwn), service("All", identity.ReachAll)
	mine := create(t, s, shop, NewUser{Name: "mine", Profiles: []NewProfile{{ID: cn(t)}}})
	theirs := create(t, s, all, NewUser{Name: "theirs", Profiles: []NewProfile{{ID: cn(t)}}})
	servers := create(t, s, byPerson(ownerID), NewUser{Name: "the server's", Profiles: []NewProfile{{ID: cn(t)}}})
	if owner(mine.ID) != shop.Actor.Program || owner(theirs.ID) != all.Actor.Program || owner(servers.ID) != "" {
		t.Errorf("owners: %q, %q, %q", owner(mine.ID), owner(theirs.ID), owner(servers.ID))
	}
	total := func(what string, req identity.Request, want int) {
		t.Helper()
		if page, err := s.List(req, Query{Page: 1, PerPage: 10}); err != nil || page.Total != want {
			t.Errorf("%s: %+v, %v; want %d", what, page, err, want)
		}
	}
	total("its own", shop, 1)
	total("a service that made none", bot, 0)
	total("the reach all", all, 3)
	if _, err := s.Rename(shop, mine.ID, "renamed"); err != nil {
		t.Errorf("its own: %v", err)
	}
	for _, id := range []string{theirs.ID, servers.ID} {
		_, err := s.Rename(shop, id, "taken")
		is(t, "another's", err, identity.ErrNotFound)
	}
	code, out, errText := call(f, "create", "--name", "by a command", "--caller", "program:"+bot.Actor.Program)
	if code != 0 {
		t.Fatalf("create --caller: %d, %s", code, errText)
	}
	if id := strings.Fields(out)[1]; owner(id) != bot.Actor.Program {
		t.Errorf("the owner of one a command made: %q", owner(id))
	}
	if err := ps.Remove(root, shop.Actor.Program); err != nil {
		t.Fatal(err)
	}
	if u, err := s.readUser(mine.ID); err != nil || u.Status != Active {
		t.Errorf("a user whose program is gone: %+v, %v", u, err)
	}
	total("a later program of the same name", service("Shop", identity.ReachOwn), 0)
	total("root", root, 4)
	_, err := s.List(shop, Query{Page: 1, PerPage: 10})
	is(t, "the program that is gone", err, identity.ErrProgramRefused)
	if code, _, errText := call(f, "create-check", "--name", "x", "--caller", "program:"+shop.Actor.Program); code != 4 || errText != "REFUSED: program_refused\n" {
		t.Errorf("--caller of a program that is gone: %d, %q", code, errText)
	}
}

// A verb shows whose a user is, and no reference; a change keeps both.
func TestAVerbShowsTheProgramAndNoReference(t *testing.T) {
	s := migrated(t).store
	u := belongs(t, s, create(t, s, root, NewUser{Name: "mine", Reference: "r-77", Profiles: []NewProfile{{ID: cn(t)}}}), mineID)
	got, err := s.Rename(root, u.ID, "renamed")
	if err != nil {
		t.Fatal(err)
	}
	if text, err := json.Marshal(got); err != nil || got.Program != mineID || strings.Contains(string(text), "r-77") || strings.Contains(string(text), "reference") {
		t.Errorf("the view: %s, %v", text, err)
	}
	if file, err := s.readUser(u.ID); err != nil || file.Program != mineID || len(file.References) != 1 {
		t.Errorf("a change lost the program, or the reference: %+v, %v", file, err)
	}
}

// What a role may do with users, and that the store asks the directory again.
func TestRolesOfTheUsersVerbs(t *testing.T) {
	s := migrated(t).store
	u := create(t, s, byPerson(operatorID), NewUser{Name: "kept", Profiles: []NewProfile{{ID: cn(t)}}})
	for _, who := range []string{ownerID, operatorID, viewerID} {
		if page, err := s.List(byPerson(who), Query{Page: 1}); err != nil || page.Total != 1 {
			t.Errorf("%s lists %d users: %v", who, page.Total, err)
		}
	}
	viewer := byPerson(viewerID)
	_, err := s.Create(viewer, NewUser{Name: "x", Profiles: []NewProfile{{ID: cn(t)}}})
	is(t, "a viewer makes a user", err, identity.ErrForbidden)
	_, err = s.AddProfile(viewer, u.ID, NewProfile{ID: cn(t)})
	is(t, "a viewer adds a profile", err, identity.ErrForbidden)
	_, err = s.RenameProfile(viewer, u.ID, u.Profiles[0].ID, "x")
	is(t, "a viewer renames a profile", err, identity.ErrForbidden)
	_, err = s.RevokeProfile(viewer, u.ID, u.Profiles[0].ID)
	is(t, "a viewer revokes a profile", err, identity.ErrForbidden)
	_, err = s.RemoveProfile(viewer, u.ID, u.Profiles[0].ID)
	is(t, "a viewer removes a profile", err, identity.ErrForbidden)
	_, err = s.Rename(viewer, u.ID, "x")
	is(t, "a viewer renames a user", err, identity.ErrForbidden)
	is(t, "Allowed for a viewer", s.Allowed(viewer, "profiles.revoke", u.ID), identity.ErrForbidden)
	is(t, "Allowed for a user that is not there", s.Allowed(root, "profiles.revoke", "ffffffffffffffffffffffffffffffff"),
		identity.ErrNotFound)
	if err := s.Allowed(byPerson(operatorID), "profiles.revoke", u.ID); err != nil {
		t.Errorf("Allowed for an operator: %v", err)
	}
	// A disabled person, or one not in the directory, may do nothing.
	for _, who := range []string{disabledID, "99999999999999999999999999999999"} {
		_, err := s.List(byPerson(who), Query{Page: 1})
		is(t, "a person who cannot act", err, identity.ErrForbidden)
	}
}

// Who counts as an active user (counts), and how many of an owner's do (active).
func TestActiveUsers(t *testing.T) {
	s := migrated(t).store
	made := func(owner string) UserView {
		return belongs(t, s, create(t, s, root, NewUser{Name: "u", Profiles: []NewProfile{{ID: cn(t)}}}), owner)
	}
	want := func(what, owner string, n int) {
		t.Helper()
		if got, err := s.active(owner); err != nil || got != n {
			t.Errorf("%s: %d active, %v; want %d", what, got, err, n)
		}
	}
	first, second, third := made(mineID), made(mineID), made(mineID)
	made(theirsID)
	want("three of their own", mineID, 3)
	want("another's", theirsID, 1)
	want("nobody's", "", 0)

	// Suspending is not ending.
	if _, err := s.Suspend(root, first.ID); err != nil {
		t.Fatal(err)
	}
	want("one suspended", mineID, 3)
	// Revoked or removed, the last profile ends a user.
	if _, err := s.RevokeProfile(root, second.ID, second.Profiles[0].ID); err != nil {
		t.Fatal(err)
	}
	want("one with no active profile", mineID, 2)
	// So does the time, at its last second, and not before it.
	if _, err := s.SetDuration(root, third.ID, 30); err != nil {
		t.Fatal(err)
	}
	want("a duration that has not started", mineID, 2)
	if _, err := s.SetStart(root, third.ID, StartAt, s.now()-30*86400+1); err != nil {
		t.Fatal(err)
	}
	want("one second left", mineID, 2)
	if _, err := s.SetStart(root, third.ID, StartAt, s.now()-30*86400); err != nil {
		t.Fatal(err)
	}
	want("one whose time has ended", mineID, 1)
	// A file that cannot be read may be anyone's: there is no number.
	writeFile(t, s.userPath(second.ID), "{\n")
	if _, err := s.active(mineID); !errors.Is(err, ErrUnread) || strings.Contains(err.Error(), second.ID) {
		t.Errorf("with a damaged user: %v", err)
	}
}

// The volume, duration, start and reset of a user: for the owner and operators only, always.
func TestSetters(t *testing.T) {
	s := migrated(t).store
	u := create(t, s, root, NewUser{Name: "limits", Profiles: []NewProfile{{ID: cn(t)}}})
	for _, who := range []identity.Request{byPerson(viewerID), byPerson(disabledID)} {
		_, err := s.SetVolume(who, u.ID, 1)
		is(t, "set_volume", err, identity.ErrForbidden)
		_, err = s.SetDuration(who, u.ID, 1)
		is(t, "set_duration", err, identity.ErrForbidden)
		_, err = s.SetStart(who, u.ID, StartCreated, 0)
		is(t, "set_start", err, identity.ErrForbidden)
		_, err = s.SetReset(who, u.ID, Reset30)
		is(t, "set_reset", err, identity.ErrForbidden)
	}
	got, err := s.SetVolume(byPerson(operatorID), u.ID, 100<<30)
	if err != nil || got.Volume != 100<<30 {
		t.Fatalf("set_volume: %+v, %v", got, err)
	}
	if got, err = s.SetDuration(byPerson(ownerID), u.ID, 30); err != nil || got.Duration != 30 {
		t.Errorf("set_duration: %+v, %v", got, err)
	}
	if got, err = s.SetReset(root, u.ID, Reset30); err != nil || got.Reset != Reset30 {
		t.Errorf("set_reset: %+v, %v", got, err)
	}
	if got, err = s.SetStart(root, u.ID, StartCreated, 0); err != nil || got.Start != StartAt || got.Started != got.Created {
		t.Errorf("start from the creation: %+v, %v", got, err)
	}
	if got, err = s.SetStart(root, u.ID, StartAt, 1700000000); err != nil || got.Started != 1700000000 {
		t.Errorf("start at a time: %+v, %v", got, err)
	}
	if got, err = s.SetStart(root, u.ID, StartFirst, 0); err != nil || got.Start != StartFirst || got.Started != 0 {
		t.Errorf("start at the first connection again: %+v, %v", got, err)
	}
	if got.Version != 7 {
		t.Errorf("six changes give version %d", got.Version)
	}
	for what, err := range map[string]error{
		"a volume too large": func() error { _, err := s.SetVolume(root, u.ID, MaxVolume+1); return err }(),
		"negative days":      func() error { _, err := s.SetDuration(root, u.ID, -1); return err }(),
		"too many days":      func() error { _, err := s.SetDuration(root, u.ID, MaxDays+1); return err }(),
		"a reset by month":   func() error { _, err := s.SetReset(root, u.ID, "monthly"); return err }(),
		"a start of no kind": func() error { _, err := s.SetStart(root, u.ID, "later", 0); return err }(),
		"a start at no time": func() error { _, err := s.SetStart(root, u.ID, StartAt, 0); return err }(),
		"first with a time":  func() error { _, err := s.SetStart(root, u.ID, StartFirst, 5); return err }(),
	} {
		is(t, what, err, identity.ErrInvalid)
	}
	_, err = s.SetVolume(root, "ffffffffffffffffffffffffffffffff", 1)
	is(t, "a user that is not there", err, identity.ErrNotFound)
}

func TestPlans(t *testing.T) {
	s := migrated(t).store
	base, err := s.CreatePlan(root, PlanValues{Name: "سه ماهه", Kind: Base, Volume: 100 << 30, Duration: 90,
		Reset: Reset30, Start: StartCreated, Profiles: 2})
	if err != nil || !ValidID(base.ID) || base.Version != 1 {
		t.Fatalf("a base plan: %+v, %v", base, err)
	}
	addon, err := s.CreatePlan(byPerson(operatorID), PlanValues{Name: "+10GB", Kind: Addon, Volume: 10 << 30})
	if err != nil {
		t.Fatal(err)
	}
	for what, in := range map[string]PlanValues{
		"a kind of no plan":       {Name: "x", Kind: "monthly", Reset: ResetNever, Start: StartFirst, Profiles: 1},
		"a base without profiles": {Name: "x", Kind: Base, Reset: ResetNever, Start: StartFirst},
		"a base without a reset":  {Name: "x", Kind: Base, Start: StartFirst, Profiles: 1},
		"an add-on with a start":  {Name: "x", Kind: Addon, Start: StartFirst},
		"a start at a time":       {Name: "x", Kind: Base, Reset: ResetNever, Start: StartAt, Profiles: 1},
	} {
		_, err := s.CreatePlan(root, in)
		is(t, what, err, identity.ErrInvalid)
	}
	// A user made from a base plan starts with its values; the owner and operators change them afterwards.
	u := create(t, s, root, NewUser{Name: "planned", Plan: base.ID, Profiles: []NewProfile{{ID: cn(t)}}})
	if u.Plan != base.ID || u.Volume != 100<<30 || u.Duration != 90 || u.Reset != Reset30 || u.Start != StartAt ||
		u.Started != u.Created {
		t.Errorf("a user of the plan: %+v", u)
	}
	if got, err := s.SetVolume(root, u.ID, 1); err != nil || got.Volume != 1 {
		t.Errorf("its volume changed: %+v, %v", got, err)
	}
	_, err = s.Create(root, NewUser{Name: "x", Plan: addon.ID})
	is(t, "a user of an add-on", err, identity.ErrInvalid)
	_, err = s.Create(root, NewUser{Name: "x", Plan: "ffffffffffffffffffffffffffffffff"})
	is(t, "a user of no plan", err, identity.ErrNotFound)

	if plans, err := s.Plans(byPerson(viewerID)); err != nil || len(plans) != 2 || plans[0].ID != addon.ID {
		t.Errorf("plans.list: %+v, %v", plans, err)
	}
	if p, err := s.GetPlan(byPerson(viewerID), base.ID); err != nil || p.Name != base.Name {
		t.Errorf("plans.get: %+v, %v", p, err)
	}
	// The plans are nobody's own.
	if plans, err := s.plans(own(mineID)); err != nil || len(plans) != 0 {
		t.Errorf("the plans of a caller who reaches only their own: %+v, %v", plans, err)
	}
	_, err = s.CreatePlan(byPerson(viewerID), PlanValues{Name: "x", Kind: Addon})
	is(t, "a viewer makes a plan", err, identity.ErrForbidden)
	updated, err := s.UpdatePlan(root, base.ID, PlanValues{Name: "سه ماهه", Kind: Base, Volume: 1 << 30, Duration: 90,
		Reset: ResetNever, Start: StartFirst, Profiles: 3})
	if err != nil || updated.Version != 2 || updated.Created != base.Created || updated.Profiles != 3 {
		t.Errorf("plans.update: %+v, %v", updated, err)
	}
	_, err = s.UpdatePlan(root, base.ID, PlanValues{Name: "x", Kind: Addon})
	is(t, "a plan that changes kind", err, identity.ErrInvalid)
	if got, _ := s.Get(root, u.ID); got.Volume != 1 || got.Duration != 90 {
		t.Errorf("a user keeps their values when the plan changes: %+v", got)
	}
	if err := s.RemovePlan(root, base.ID); err != nil {
		t.Fatal(err)
	}
	is(t, "a removed plan", s.RemovePlan(root, base.ID), identity.ErrNotFound)
	if got, _ := s.Get(root, u.ID); got.Plan != base.ID {
		t.Errorf("a user keeps the ID of a removed plan: %+v", got)
	}
}

// plans.update with only the values to change, and a version: of many who saw the same version, one wins.
func TestAChangeAtAVersion(t *testing.T) {
	s := migrated(t).store
	plan, err := s.CreatePlan(root, PlanValues{Name: "Monthly", Kind: Base, Volume: 5, Duration: 30, Reset: ResetNever,
		Start: StartFirst, Profiles: 2})
	if err != nil {
		t.Fatal(err)
	}
	days, none := 60, 0
	got, err := s.At(1).ChangePlan(root, plan.ID, PlanChange{Duration: &days})
	want := plan
	want.Duration, want.Version = 60, 2
	if err != nil || got != want {
		t.Errorf("one value: %+v, %v, want %+v", got, err, want)
	}
	_, err = s.ChangePlan(root, plan.ID, PlanChange{})
	is(t, "no value", err, identity.ErrInvalid)
	_, err = s.ChangePlan(root, plan.ID, PlanChange{Profiles: &none})
	is(t, "a base plan without profiles", err, identity.ErrInvalid)
	_, err = s.At(1).ChangePlan(root, plan.ID, PlanChange{Duration: &days})
	is(t, "a plan at an old version", err, identity.ErrConflict)
	is(t, "removing it at an old version", s.At(1).RemovePlan(root, plan.ID), identity.ErrConflict)

	u := create(t, s, root, NewUser{Name: "raced", Profiles: []NewProfile{{ID: cn(t)}}})
	results := make(chan error)
	const callers = 8
	for i := range callers {
		go func() {
			_, err := s.At(u.Version).Rename(root, u.ID, fmt.Sprintf("caller %d", i))
			results <- err
		}()
	}
	won := 0
	for range callers {
		if err := <-results; err == nil {
			won++
		} else {
			is(t, "one who lost", err, identity.ErrConflict)
		}
	}
	if now, err := s.Get(root, u.ID); won != 1 || err != nil || now.Version != u.Version+1 {
		t.Errorf("%d callers won, the user is %+v, %v", won, now, err)
	}
}

func TestListSearchAndPages(t *testing.T) {
	f := migrated(t)
	s := f.store
	var made []UserView
	for i := range 7 {
		made = append(made, create(t, s, root, NewUser{Name: fmt.Sprintf("user %d", i), Profiles: []NewProfile{{ID: cn(t)}}}))
	}
	persian := create(t, s, root, NewUser{Name: persianName, Profiles: []NewProfile{{ID: cn(t)}, {ID: cn(t)}}})
	if _, err := s.SetVolume(root, made[0].ID, 5); err != nil {
		t.Fatal(err)
	}
	page, err := s.List(root, Query{Page: 2, PerPage: 3})
	if err != nil || page.Total != 8 || page.Pages != 3 || len(page.Users) != 3 || page.Users[0].Name != "user 3" {
		t.Fatalf("page 2: %+v, %v", page, err)
	}
	if page, _ := s.List(root, Query{Page: 4, PerPage: 3}); len(page.Users) != 0 || page.Total != 8 {
		t.Errorf("a page after the last: %+v", page)
	}
	if page, err := s.List(root, Query{Page: math.MaxInt, PerPage: MaxPerPage}); err != nil || len(page.Users) != 0 || page.Total != 8 {
		t.Errorf("a page far after the last: %+v, %v", page, err)
	}
	for search, want := range map[string]string{
		"USER 5":                          made[5].ID,
		"رضایی":                           persian.ID,
		made[2].ID:                        made[2].ID,
		persian.Profiles[1].ID:            persian.ID,
		strings.ToUpper(made[4].ID[:12]):  "",
		made[6].Profiles[0].ID[:8] + "zz": "",
	} {
		page, err := s.List(root, Query{Page: 1, Search: search})
		if err != nil || (want == "") != (page.Total == 0) || want != "" && (page.Total != 1 || page.Users[0].ID != want) {
			t.Errorf("search %q: %+v, %v", search, page, err)
		}
	}
	// By the ID of a share of a file kept on the server: its record names the profile it was made for.
	profile := made[3].Profiles[0].ID
	ovpn := filepath.Join(f.files, profile+".ovpn")
	writeFile(t, ovpn, "client\n")
	if err := ledger.WriteShare(ovpn, ledger.Share{ID: "0123456789abcdef", Name: profile, Created: "1", Expires: "2"}); err != nil {
		t.Fatal(err)
	}
	if page, _ := s.List(root, Query{Page: 1, Search: "0123456789ABCDEF"}); page.Total != 1 || page.Users[0].ID != made[3].ID {
		t.Errorf("search by a share: %+v", page)
	}
	if page, _ := s.List(root, Query{Page: 1, Status: Suspended}); page.Total != 0 {
		t.Errorf("no user is suspended: %+v", page)
	}
	for _, q := range []Query{{Page: 0}, {Page: 1, PerPage: MaxPerPage + 1}, {Page: 1, Status: "gone"},
		{Page: 1, Search: "x\ny"}} {
		_, err := s.List(root, q)
		is(t, fmt.Sprintf("%+v", q), err, identity.ErrInvalid)
	}
}

// H6: a user whose file cannot be read is left as it was. It is never written, and the others still work.
func TestADamagedUserIsLeftAsItIs(t *testing.T) {
	s := migrated(t).store
	good := create(t, s, root, NewUser{Name: "good", Profiles: []NewProfile{{ID: cn(t)}}})
	bad := create(t, s, root, NewUser{Name: "bad", Profiles: []NewProfile{{ID: cn(t)}}})
	path := s.userPath(bad.ID)
	damaged := fmt.Sprintf(`{"format": %d, "id": "`, FormatVersion) + bad.ID + `", "Name": "bad"}` + "\n"
	writeFile(t, path, damaged)
	for what, err := range map[string]error{
		"get":    func() error { _, err := s.Get(root, bad.ID); return err }(),
		"rename": func() error { _, err := s.Rename(root, bad.ID, "x"); return err }(),
		"volume": func() error { _, err := s.SetVolume(root, bad.ID, 1); return err }(),
		"add":    func() error { _, err := s.AddProfile(root, bad.ID, NewProfile{ID: cn(t)}); return err }(),
	} {
		is(t, what, err, ledger.ErrDamaged)
	}
	if data, _ := os.ReadFile(path); string(data) != damaged {
		t.Errorf("the damaged file was written: %q", data)
	}
	page, err := s.List(root, Query{Page: 1})
	if err != nil || page.Total != 1 || len(page.Damaged) != 1 || page.Damaged[0] != bad.ID {
		t.Errorf("the list: %+v, %v", page, err)
	}
	if _, err := s.Rename(root, good.ID, "still good"); err != nil {
		t.Errorf("another user: %v", err)
	}
	// The plans too.
	writeFile(t, s.plansPath(), "{\n")
	_, err = s.CreatePlan(root, PlanValues{Name: "x", Kind: Addon})
	is(t, "plans that cannot be read", err, ledger.ErrDamaged)
	if data, _ := os.ReadFile(s.plansPath()); string(data) != "{\n" {
		t.Errorf("the plans were written: %q", data)
	}
}

// The index of the profiles is made again when it is not there, and a line no user's file confirms is no claim.
func TestTheIndexOfTheProfiles(t *testing.T) {
	s := migrated(t).store
	a := cn(t)
	u := create(t, s, root, NewUser{Name: "a", Profiles: []NewProfile{{ID: a}}})
	data, err := os.ReadFile(s.indexPath())
	if err != nil || string(data) != a+"\t"+u.ID+"\n" {
		t.Fatalf("the index: %q, %v", data, err)
	}
	if err := os.Remove(s.indexPath()); err != nil {
		t.Fatal(err)
	}
	_, err = s.Create(root, NewUser{Name: "b", Profiles: []NewProfile{{ID: a}}})
	is(t, "a profile held, without an index", err, ErrInUse)
	if _, err := s.RevokeProfile(root, "", a); err != nil {
		t.Errorf("a profile found by its ID, without an index: %v", err)
	}
	// A claim a stopped write left: the user it names does not hold the profile.
	stale := cn(t)
	writeFile(t, s.indexPath(), stale+"\t"+u.ID+"\n")
	if _, err := s.Create(root, NewUser{Name: "c", Profiles: []NewProfile{{ID: stale}}}); err != nil {
		t.Errorf("a profile only a stale line names: %v", err)
	}
	writeFile(t, s.indexPath(), "not an index\n")
	_, err = s.Create(root, NewUser{Name: "d", Profiles: []NewProfile{{ID: cn(t)}}})
	is(t, "an index that cannot be read", err, ledger.ErrDamaged)
	if data, _ := os.ReadFile(s.indexPath()); string(data) != "not an index\n" {
		t.Errorf("the damaged index was written: %q", data)
	}
}
