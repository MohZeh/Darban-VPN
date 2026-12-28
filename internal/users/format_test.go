package users

import (
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"github.com/MohZeh/Darban-VPN/v2/internal/ledger"
)

// #228: a user's file has no engine of its own, and the CA is in the part openvpn. The store has one engine: a profile of
// another is refused, and so is a part that is not that of the profile's engine.
func TestTheStoreTakesOneEngine(t *testing.T) {
	s := migrated(t).store
	u := create(t, s, root, NewUser{Name: "a", Profiles: []NewProfile{{ID: cn(t), CAID: caID}}})
	data, err := os.ReadFile(s.userPath(u.ID))
	if err != nil {
		t.Fatal(err)
	}
	good := string(data)
	part := `,"openvpn":{"ca_id":"` + caID + `"}`
	if err := ParseUser(data); err != nil || strings.Count(good, `"engine"`) != 1 || strings.Count(good, `"ca_id"`) != 1 ||
		!strings.Contains(good, part) {
		t.Fatalf("the user's file: %s, %v", good, err)
	}
	other := strings.Replace(good, `"engine":"openvpn"`, `"engine":"wireguard"`, 1)
	for what, c := range map[string]struct{ text, want string }{
		"a second engine":              {strings.Replace(other, part, "", 1), `"wireguard" is not an engine`},
		"a part of the wrong engine":   {other, "the part openvpn is in a profile of the engine"},
		"a part of an engine not here": {strings.Replace(good, part, `,"wireguard":{}`, 1), "unknown key"},
		"a part with nothing in it":    {strings.Replace(good, part, `,"openvpn":{}`, 1), "not a CA's ID"},
		"an engine on the user":        {strings.Replace(good, `"status"`, `"engine":"openvpn","status"`, 1), "unknown key"},
		"a CA outside its part":        {strings.Replace(good, part, `,"ca_id":"`+caID+`"`, 1), "unknown key"},
	} {
		if err := ParseUser([]byte(c.text)); c.text == good || err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%s: %v, want %q", what, err, c.want)
		}
	}
	writeFile(t, s.userPath(u.ID), strings.Replace(other, part, "", 1))
	_, err = s.Get(root, u.ID)
	is(t, "a user with a second engine", err, ledger.ErrDamaged)
}

// asFormat1 writes the files of the store again as a build of format 1 wrote them: the engine on the user too, and the CA
// on the profile.
func asFormat1(t *testing.T, s *Store) {
	t.Helper()
	entries, err := os.ReadDir(s.Dir)
	if err != nil {
		t.Fatal(err)
	}
	format := regexp.MustCompile(`("format": ?)[0-9]+`)
	part := regexp.MustCompile(`"openvpn":\{("ca_id":"[0-9a-f]+")\}`)
	for _, e := range entries {
		if !strings.HasSuffix(e.Name(), ".json") {
			continue
		}
		path := filepath.Join(s.Dir, e.Name())
		data, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		text := format.ReplaceAllString(string(data), "${1}1")
		if text == string(data) {
			t.Fatalf("%s names no format", e.Name())
		}
		if _, user := UserFile(e.Name()); user {
			text = part.ReplaceAllString(strings.Replace(text, `"status"`, `"engine":"openvpn","status"`, 1), "$1")
		}
		writeFile(t, path, text)
	}
}

// #134: format 2, whose users named their program as owner, was only written by such builds too.
func TestAUserOfFormat2IsRefused(t *testing.T) {
	s := migrated(t).store
	u := create(t, s, root, NewUser{Name: "a"})
	data, err := os.ReadFile(s.userPath(u.ID))
	if err != nil {
		t.Fatal(err)
	}
	old := strings.Replace(string(data), `"format":3`, `"format":2`, 1)
	old = strings.Replace(old, `"status"`, `"owner":"`+mineID+`","status"`, 1)
	if strings.Count(old, `"format":2`) != 1 || strings.Count(old, `"owner"`) != 1 {
		t.Fatalf("the user's file: %s", data)
	}
	writeFile(t, s.userPath(u.ID), old)
	_, err = s.Get(root, u.ID)
	is(t, "users.get", err, ledger.ErrDamaged)
	if err == nil || !strings.Contains(err.Error(), "it is of format 2") {
		t.Errorf("the refusal does not name the format: %v", err)
	}
	if after, err := os.ReadFile(s.userPath(u.ID)); err != nil || string(after) != old {
		t.Errorf("the file was written: %s, %v", after, err)
	}
}

// #228: only builds between two releases wrote a store of format 1, so nothing converts one. Everything that needs the
// users refuses it and says which format it is, and no byte of it changes (H6): no user is written next to the old ones.
func TestAStoreOfFormat1IsRefused(t *testing.T) {
	f := migrated(t)
	s := f.store
	profile := cn(t)
	u := create(t, s, root, NewUser{Name: "a", Profiles: []NewProfile{{ID: profile, CAID: caID}}})
	create(t, s, root, NewUser{Name: "b", Profiles: []NewProfile{{ID: cn(t)}}})
	month := PlanValues{Name: "Month", Kind: Base, Duration: 30, Reset: ResetNever, Start: StartFirst, Profiles: 1}
	if _, err := s.CreatePlan(root, month); err != nil {
		t.Fatal(err)
	}
	asFormat1(t, s)
	refused := func(what string, dir string, asked map[string]func() error) {
		before := snapshot(t, dir)
		for verb, ask := range asked {
			err := ask()
			is(t, what+": "+verb, err, ledger.ErrDamaged)
			if err != nil && !strings.Contains(err.Error(), "it is of format 1") {
				t.Errorf("%s: %s does not name the format: %v", what, verb, err)
			}
		}
		if after := snapshot(t, dir); after != before {
			t.Errorf("%s: the store was written:\n%s\nthen\n%s", what, before, after)
		}
	}
	verbs := map[string]func() error{
		"users.list": func() error { _, err := s.List(root, Query{Page: 1}); return err },
		"users.get":  func() error { _, err := s.Get(root, u.ID); return err },
		"users.create": func() error {
			_, err := s.Create(root, NewUser{Name: "c", Profiles: []NewProfile{{ID: cn(t)}}})
			return err
		},
		"users.rename":    func() error { _, err := s.Rename(root, u.ID, "x"); return err },
		"profiles.add":    func() error { _, err := s.AddProfile(root, u.ID, NewProfile{ID: cn(t)}); return err },
		"plans.list":      func() error { _, err := s.Plans(root); return err },
		"plans.create":    func() error { _, err := s.CreatePlan(root, month); return err },
		"the suspended":   func() error { _, err := s.Denied(); return err },
		"a profile":       func() error { _, err := s.Servable(profile); return err },
		"the first start": func() error { _, err := migrate(t, f); return err },
	}
	refused("as it was made", s.Dir, verbs)
	// After a restore the index is not there, and the menu runs the migration.
	if err := os.Remove(s.indexPath()); err != nil {
		t.Fatal(err)
	}
	refused("without its index", s.Dir, verbs)

	// A store with plans and no user.
	empty := migrated(t).store
	if _, err := empty.CreatePlan(root, month); err != nil {
		t.Fatal(err)
	}
	asFormat1(t, empty)
	refused("without a user", empty.Dir, map[string]func() error{
		"users.create": func() error { _, err := empty.Create(root, NewUser{Name: "c"}); return err },
		"plans.list":   func() error { _, err := empty.Plans(root); return err },
	})
}
