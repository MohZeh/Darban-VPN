package identity

import (
	"bytes"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/MohZeh/Darban-VPN/v2/internal/ledger"
)

const origin = "0123456789abcdef0123456789abcdef"

func TestMain(m *testing.M) {
	hashIterations = 1000
	os.Exit(m.Run())
}

// revoked records each call of the session hook.
type revoked struct{ ids []string }

func (r *revoked) Revoke(id string) error {
	r.ids = append(r.ids, id)
	return nil
}

func newStore(t *testing.T) (*Store, *revoked) {
	t.Helper()
	r := &revoked{}
	return &Store{Path: filepath.Join(t.TempDir(), "varlib", "identity.json"), Sessions: r,
		Origin: func() (string, error) { return origin, nil },
		Now:    func() time.Time { return time.Unix(1_800_000_000, 0) }}, r
}

var root = Request{Channel: Root}

// byPerson is a request through a console that gave the password again, as internal/auth's Recheck makes one: what
// persons.add and persons.remove need there (TestRecheck).
func byPerson(id string) Request {
	return Request{Channel: ByPerson, Actor: Actor{Person: id}, Rechecked: true}
}

// staffed is a directory with an owner added by root, and one person of each other role added by that owner.
func staffed(t *testing.T) (*Store, *revoked, map[Role]string) {
	t.Helper()
	s, r := newStore(t)
	owner, _, err := s.AddOwner(root, "Owner", "", true)
	if err != nil {
		t.Fatal(err)
	}
	ids := map[Role]string{Owner: owner.ID}
	for _, role := range []Role{Operator, Viewer} {
		ids[role] = another(t, s, ids, role)
	}
	return s, r, ids
}

// another is one more person of role, added by the owner of ids.
func another(t *testing.T, s *Store, ids map[Role]string, role Role) string {
	t.Helper()
	p, _, err := s.Add(byPerson(ids[Owner]), NewPerson{Name: string(role), Role: role})
	if err != nil {
		t.Fatalf("add %s: %v", role, err)
	}
	return p.ID
}

// TestOnlyAnOwnerGivesARoleAndNeverTheirOwn is the explicit test of the review: only an owner assigns roles, and
// nobody changes their own role.
func TestOnlyAnOwnerGivesARoleAndNeverTheirOwn(t *testing.T) {
	for _, by := range Roles {
		for _, target := range Roles {
			s, _, ids := staffed(t)
			_, err := s.SetRole(byPerson(ids[by]), ids[target], Viewer)
			switch {
			case by == target && by == Owner && !errors.Is(err, ErrSelfRole):
				t.Errorf("an owner changed their own role: %v", err)
			case by != Owner && !errors.Is(err, ErrForbidden):
				t.Errorf("%s changed the role of %s: %v", by, target, err)
			case by == Owner && target != Owner && err != nil:
				t.Errorf("an owner could not change the role of %s: %v", target, err)
			}
		}
	}
}

func TestRulesOfPersons(t *testing.T) {
	cases := []struct {
		name string
		run  func(s *Store, ids map[Role]string) error
		want error
	}{
		{"owner promotes an operator", func(s *Store, ids map[Role]string) error {
			_, err := s.SetRole(byPerson(ids[Owner]), ids[Operator], Owner)
			return err
		}, nil},
		{"owner gives a role that is not a person's", func(s *Store, ids map[Role]string) error {
			_, err := s.SetRole(byPerson(ids[Owner]), ids[Viewer], "admin")
			return err
		}, ErrInvalid},
		{"a role by a person on a channel that is not there", func(s *Store, ids map[Role]string) error {
			_, err := s.SetRole(Request{Channel: "web", Actor: Actor{Person: ids[Owner]}}, ids[Viewer], Operator)
			return err
		}, ErrForbidden},
		{"a role of nobody", func(s *Store, ids map[Role]string) error {
			_, err := s.SetRole(byPerson(ids[Owner]), strings.Repeat("f", 32), Viewer)
			return err
		}, ErrNotFound},
		{"the last owner disables themself", func(s *Store, ids map[Role]string) error {
			_, err := s.Disable(byPerson(ids[Owner]), ids[Owner])
			return err
		}, ErrLastOwner},
		{"the last owner removes themself", func(s *Store, ids map[Role]string) error {
			return s.Remove(byPerson(ids[Owner]), ids[Owner])
		}, ErrLastOwner},
		{"an owner of two removes themself", func(s *Store, ids map[Role]string) error {
			if _, err := s.SetRole(byPerson(ids[Owner]), ids[Operator], Owner); err != nil {
				return err
			}
			return s.Remove(byPerson(ids[Owner]), ids[Owner])
		}, nil},
		{"the second owner demotes the first, then is the last", func(s *Store, ids map[Role]string) error {
			if _, err := s.SetRole(byPerson(ids[Owner]), ids[Operator], Owner); err != nil {
				return err
			}
			if _, err := s.SetRole(byPerson(ids[Operator]), ids[Owner], Viewer); err != nil {
				return err
			}
			_, err := s.Disable(byPerson(ids[Operator]), ids[Operator])
			return err
		}, ErrLastOwner},
		{"a disabled owner does not count", func(s *Store, ids map[Role]string) error {
			if _, err := s.SetRole(byPerson(ids[Owner]), ids[Operator], Owner); err != nil {
				return err
			}
			if _, err := s.Disable(byPerson(ids[Owner]), ids[Operator]); err != nil {
				return err
			}
			return s.Remove(byPerson(ids[Owner]), ids[Owner])
		}, ErrLastOwner},
		{"an operator adds a person", func(s *Store, ids map[Role]string) error {
			_, _, err := s.Add(byPerson(ids[Operator]), NewPerson{Name: "x", Role: Viewer})
			return err
		}, ErrForbidden},
		{"an owner adds a person of a role that is not there", func(s *Store, ids map[Role]string) error {
			_, _, err := s.Add(byPerson(ids[Owner]), NewPerson{Name: "x", Role: "admin"})
			return err
		}, ErrInvalid},
		{"root adds a person but an owner", func(s *Store, ids map[Role]string) error {
			_, _, err := s.Add(root, NewPerson{Name: "x", Role: Viewer})
			return err
		}, ErrForbidden},
		{"a name of nothing", func(s *Store, ids map[Role]string) error {
			_, _, err := s.Add(byPerson(ids[Owner]), NewPerson{Name: "  ", Role: Viewer})
			return err
		}, ErrInvalid},
		{"a viewer removes an operator", func(s *Store, ids map[Role]string) error {
			return s.Remove(byPerson(ids[Viewer]), ids[Operator])
		}, ErrForbidden},
		{"a viewer lists the persons", func(s *Store, ids map[Role]string) error {
			_, err := s.List(byPerson(ids[Viewer]))
			return err
		}, ErrForbidden},
		{"an operator gets a person", func(s *Store, ids map[Role]string) error {
			_, err := s.Get(byPerson(ids[Operator]), ids[Viewer])
			return err
		}, nil},
		{"someone not in the directory", func(s *Store, ids map[Role]string) error {
			_, err := s.Whoami(byPerson(strings.Repeat("a", 32)))
			return err
		}, ErrForbidden},
		{"a disabled person", func(s *Store, ids map[Role]string) error {
			if _, err := s.Disable(byPerson(ids[Owner]), ids[Operator]); err != nil {
				return err
			}
			_, err := s.Whoami(byPerson(ids[Operator]))
			return err
		}, ErrForbidden},
		{"a verb not built yet, even by an owner", func(s *Store, ids map[Role]string) error {
			// Every verb of the table is built, so one is taken out for a moment.
			delete(built, "users.renew")
			defer func() { built["users.renew"] = true }()
			_, err := s.check(mustLoad(s), byPerson(ids[Owner]), "users.renew")
			return err
		}, ErrNotBuilt},
		{"nobody through a console", func(s *Store, ids map[Role]string) error {
			_, err := s.Whoami(Request{Channel: ByPerson})
			return err
		}, ErrForbidden},
		{"a person on the Root channel", func(s *Store, ids map[Role]string) error {
			_, err := s.List(Request{Channel: Root, Actor: Actor{Person: ids[Owner]}})
			return err
		}, ErrForbidden},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			s, _, ids := staffed(t)
			if err := c.run(s, ids); c.want == nil && err != nil || c.want != nil && !errors.Is(err, c.want) {
				t.Fatalf("got %v, want %v", err, c.want)
			}
		})
	}
}

func mustLoad(s *Store) *directory {
	d, err := load(s.Path)
	if err != nil {
		panic(err)
	}
	return d
}

func TestSessionsEndWithEachChange(t *testing.T) {
	s, r, ids := staffed(t)
	owner := byPerson(ids[Owner])
	disabled, removed := another(t, s, ids, Viewer), another(t, s, ids, Viewer)
	steps := []func() error{
		func() error { _, err := s.SetRole(owner, ids[Viewer], Operator); return err },
		func() error { _, err := s.Disable(owner, disabled); return err },
		func() error { return s.Remove(owner, removed) },
		func() error { return s.ResetPassword(root, ids[Operator], "violet staple 4 river") },
		func() error { _, err := s.Reset2FA(root, ids[Operator]); return err },
	}
	for _, step := range steps {
		if err := step(); err != nil {
			t.Fatal(err)
		}
	}
	want := []string{ids[Viewer], disabled, removed, ids[Operator], ids[Operator]}
	if !slices.Equal(r.ids, want) {
		t.Errorf("sessions ended for %v, want %v", r.ids, want)
	}
	if _, err := s.Get(owner, removed); !errors.Is(err, ErrNotFound) {
		t.Errorf("a removed person: %v", err)
	}
	if p, _ := s.Get(owner, ids[Viewer]); p.Role != Operator || p.Version != 2 {
		t.Errorf("a person whose role changed: %+v", p)
	}
}

// failing is a session hook that cannot end a session.
type failing struct{}

func (failing) Revoke(string) error { return errors.New("no space left") }

// persons.enable gives a disabled person back what they had, and no session of before. Twice is as once.
func TestEnable(t *testing.T) {
	s, r, ids := staffed(t)
	owner := byPerson(ids[Owner])
	if err := s.ResetPassword(root, ids[Viewer], "violet staple 4 river"); err != nil {
		t.Fatal(err)
	}
	before := *mustLoad(s).find(ids[Viewer])
	off, err := s.Disable(owner, ids[Viewer])
	if err != nil {
		t.Fatal(err)
	}
	s.Sessions = failing{}
	if _, err := s.Enable(owner, ids[Viewer]); err == nil || errors.Is(err, ErrSessions) {
		t.Errorf("enabled while old sessions could not be ended: %v", err)
	}
	if !mustLoad(s).find(ids[Viewer]).Disabled {
		t.Error("the person was enabled all the same")
	}
	s.Sessions, r.ids = r, nil
	if _, err := s.At(off.Version-1).Enable(owner, ids[Viewer]); !errors.Is(err, ErrConflict) {
		t.Errorf("enable at an old version: %v", err)
	}
	if len(r.ids) != 0 {
		t.Errorf("a refused enable ended the sessions of %v", r.ids)
	}
	on, err := s.Enable(owner, ids[Viewer])
	if err != nil || on.Disabled || on.Version != off.Version+1 {
		t.Fatalf("enable: %+v, %v", on, err)
	}
	if !slices.Equal(r.ids, []string{ids[Viewer]}) {
		t.Errorf("sessions ended for %v", r.ids)
	}
	after := *mustLoad(s).find(ids[Viewer])
	if after.Password == nil || *after.Password != *before.Password || after.Role != before.Role {
		t.Errorf("the person came back as %+v, was %+v", after, before)
	}
	if again, err := s.Enable(owner, ids[Viewer]); err != nil || again.Version != on.Version || len(r.ids) != 1 {
		t.Errorf("enable again: %+v, %v, sessions ended %d times", again, err, len(r.ids))
	}
	if _, err := s.Enable(owner, origin); !errors.Is(err, ErrNotFound) {
		t.Errorf("enable of nobody: %v", err)
	}
}

func TestWhoami(t *testing.T) {
	s, _, ids := staffed(t)
	me, err := s.Whoami(byPerson(ids[Owner]))
	if err != nil || me.Person == nil || me.Person.ID != ids[Owner] || me.Role != Owner {
		t.Fatalf("whoami: %+v, %v", me, err)
	}
	for _, verb := range []string{"persons.set_role", "persons.add", "users.renew", "whoami"} {
		if !slices.Contains(me.Verbs, verb) {
			t.Errorf("an owner through a console may %s", verb)
		}
	}
	if slices.Contains(me.Verbs, "persons.add_owner") {
		t.Error("an owner through a console is told of persons.add_owner")
	}
	// A viewer reads, and keeps their own account (G19b); no verb that changes a user, a setting or a person.
	me, _ = s.Whoami(byPerson(ids[Viewer]))
	if !slices.Equal(me.Verbs, []string{"account.password", "account.sessions", "account.sessions_end",
		"account.totp_confirm", "account.totp_disable", "account.totp_enroll", "auth.login", "auth.logout", "auth.setup",
		"dns.lists", "events.since", "hello", "jobs.get", "jobs.list", "overview.addresses",
		"overview.attention", "overview.health", "plans.get", "plans.list", "sessions.list",
		"settings.get", "settings.pending", "shares.list", "status", "usage.server", "usage.user", "users.expiring", "users.get",
		"users.list", "whoami"}) {
		t.Errorf("a viewer: %v", me.Verbs)
	}
}

// H7: a server without a directory has no person, so nobody may do anything.
func TestNoDirectoryIsNoPerson(t *testing.T) {
	s, _ := newStore(t)
	if list, err := s.List(root); err != nil || len(list) != 0 {
		t.Fatalf("list: %v, %v", list, err)
	}
	if _, err := s.Whoami(byPerson(origin)); !errors.Is(err, ErrForbidden) {
		t.Errorf("whoami without a directory: %v", err)
	}
	if _, err := os.Stat(s.Path); !os.IsNotExist(err) {
		t.Errorf("reading made the directory: %v", err)
	}
}

// H6 and H2: a directory that cannot be read stops every verb, and is left as it was.
func TestADamagedDirectoryStopsEverything(t *testing.T) {
	s, _, ids := staffed(t)
	good, err := os.ReadFile(s.Path)
	if err != nil {
		t.Fatal(err)
	}
	damages := map[string][]byte{
		"cut short":       good[:len(good)/2],
		"empty":           {},
		"unknown key":     bytes.Replace(good, []byte(`"version"`), []byte(`"extra": 1, "version"`), 1),
		"key in case":     bytes.Replace(good, []byte(`"persons"`), []byte(`"Persons"`), 1),
		"key twice":       bytes.Replace(good, []byte(`"version": 1`), []byte(`"version": 1, "version": 1`), 1),
		"another version": bytes.Replace(good, []byte(`"version": 1,`), []byte(`"version": 2,`), 1),
		"an ID twice":     bytes.ReplaceAll(good, []byte(ids[Viewer]), []byte(ids[Operator])),
		"a bad role":      bytes.Replace(good, []byte(`"role": "viewer"`), []byte(`"role": "admin"`), 1),
	}
	verbs := map[string]func() error{
		"list":           func() error { _, err := s.List(root); return err },
		"whoami":         func() error { _, err := s.Whoami(byPerson(ids[Owner])); return err },
		"add":            func() error { _, _, err := s.Add(byPerson(ids[Owner]), NewPerson{Name: "x", Role: Viewer}); return err },
		"set_role":       func() error { _, err := s.SetRole(byPerson(ids[Owner]), ids[Viewer], Operator); return err },
		"disable":        func() error { _, err := s.Disable(byPerson(ids[Owner]), ids[Viewer]); return err },
		"enable":         func() error { _, err := s.Enable(byPerson(ids[Owner]), ids[Viewer]); return err },
		"remove":         func() error { return s.Remove(byPerson(ids[Owner]), ids[Viewer]) },
		"add_owner":      func() error { _, _, err := s.AddOwner(root, "Second", "", true); return err },
		"reset_password": func() error { return s.ResetPassword(root, ids[Viewer], "violet staple 4 river") },
		"reset_2fa":      func() error { _, err := s.Reset2FA(root, ids[Viewer]); return err },
	}
	for damage, data := range damages {
		if bytes.Equal(data, good) {
			t.Fatalf("%s changed nothing", damage)
		}
		for name, verb := range verbs {
			if err := os.WriteFile(s.Path, data, 0o600); err != nil {
				t.Fatal(err)
			}
			if err := verb(); !errors.Is(err, ledger.ErrDamaged) {
				t.Errorf("%s with a directory %s: %v", name, damage, err)
			}
			if now, _ := os.ReadFile(s.Path); !bytes.Equal(now, data) {
				t.Errorf("%s wrote over a directory %s", name, damage)
			}
		}
	}
}

func TestAWriteKeepsTheFileRootsOnly(t *testing.T) {
	s, _, _ := staffed(t)
	info, err := os.Stat(s.Path)
	if err != nil || info.Mode().Perm() != 0o600 {
		t.Errorf("the directory's mode: %v, %v", info, err)
	}
	if leftovers, _ := filepath.Glob(filepath.Join(filepath.Dir(s.Path), ".identity.json.*")); len(leftovers) != 0 {
		t.Errorf("a write left %v", leftovers)
	}
}

func TestPasswordsAndSetupCodesAreKeptHashed(t *testing.T) {
	s, _ := newStore(t)
	const secret = "violet staple 4 river"
	owner, code, err := s.AddOwner(root, "Owner", secret, false)
	if err != nil || code != nil || !owner.HasPassword || owner.Origin != origin || len(owner.ID) != 32 {
		t.Fatalf("add-owner: %+v, %v, %v", owner, code, err)
	}
	second, code, err := s.AddOwner(root, "Second", "", true)
	if err != nil || code == nil || second.HasPassword || len(code.Code) != 40 {
		t.Fatalf("add-owner with a code: %+v, %v, %v", second, code, err)
	}
	if code.Expires != s.now().Add(SetupLife).Unix() {
		t.Errorf("the code expires at %d", code.Expires)
	}
	data, _ := os.ReadFile(s.Path)
	if bytes.Contains(data, []byte(secret)) || bytes.Contains(data, []byte(code.Code)) {
		t.Error("the directory holds a password or a code")
	}
	if !bytes.Contains(data, []byte(SetupHash(code.Code))) {
		t.Error("the directory lacks the hash of the code")
	}
	d := mustLoad(s)
	if p := d.find(owner.ID); !p.Password.Matches(secret) || p.Password.Matches(secret+"x") {
		t.Error("the password does not match as it should")
	}
	if _, _, err := s.AddOwner(root, "Third", "", false); !errors.Is(err, ErrInvalid) {
		t.Errorf("an owner without a password or a code: %v", err)
	}
	if _, _, err := s.AddOwner(root, "Third", "1234567890", false); !errors.Is(err, ErrPassword) {
		t.Errorf("a common password: %v", err)
	}
	if err := s.ResetPassword(root, second.ID, secret); err != nil {
		t.Fatal(err)
	}
	if p := mustLoad(s).find(second.ID); p.Setup != nil || !p.Password.Matches(secret) {
		t.Error("a new password leaves the code, or is not set")
	}
}

func TestCheckPassword(t *testing.T) {
	for _, weak := range []string{"", "short", "123456789", "1234567890", "09121234567", "aaaaaaaaaaaa",
		"abababababab", "Password2024!", "P@ssw0rd123", "qwerty12345", "1q2w3e4r5t", "abcdefghijk", "kjihgfedcba",
		"darban12345", "admin@12345", "pass\tword123", strings.Repeat("ab1c", 40)} {
		if err := CheckPassword(weak); !errors.Is(err, ErrPassword) {
			t.Errorf("%q is taken", weak)
		}
	}
	for _, good := range []string{"violet staple 4 river", "Tq8#mZr2vLx9", "رمز من سبز است ۱۴۰۳"} {
		if err := CheckPassword(good); err != nil {
			t.Errorf("%q: %v", good, err)
		}
	}
}

// TestRecheck: through a console, adding or removing a person needs the password again; the other verbs need only the
// session, and the rule is checked after the role, so a refusal by role stays one.
func TestRecheck(t *testing.T) {
	s, _, ids := staffed(t)
	session := func(id string) Request { return Request{Channel: ByPerson, Actor: Actor{Person: id}} }
	if _, _, err := s.Add(session(ids[Owner]), NewPerson{Name: "x", Role: Viewer}); !errors.Is(err, ErrRecheck) {
		t.Errorf("add without the password again: %v", err)
	}
	if err := s.Remove(session(ids[Owner]), ids[Viewer]); !errors.Is(err, ErrRecheck) {
		t.Errorf("remove without the password again: %v", err)
	}
	if _, _, err := s.Add(session(ids[Operator]), NewPerson{Name: "x", Role: Viewer}); !errors.Is(err, ErrForbidden) {
		t.Errorf("an operator adds: %v", err)
	}
	if _, err := s.Disable(session(ids[Owner]), ids[Viewer]); err != nil {
		t.Errorf("disable needs only the session: %v", err)
	}
	if _, err := s.Enable(session(ids[Owner]), ids[Viewer]); !errors.Is(err, ErrRecheck) {
		t.Errorf("enable without the password again: %v", err)
	}
	if _, err := s.Enable(session(ids[Operator]), ids[Viewer]); !errors.Is(err, ErrForbidden) {
		t.Errorf("an operator enables: %v", err)
	}
	if !NeedsRecheck("persons.add") || !NeedsRecheck("persons.enable") || NeedsRecheck("persons.disable") || NeedsRecheck("nothing") {
		t.Error("NeedsRecheck does not follow the table")
	}
	if err := s.Remove(byPerson(ids[Owner]), ids[Viewer]); err != nil {
		t.Errorf("remove after the password again: %v", err)
	}
}

// unsynced is a session hook that ends the sessions, and whose disk did not confirm it.
type unsynced struct{ revoked }

func (u *unsynced) Revoke(id string) error {
	u.revoked.Revoke(id)
	return fmt.Errorf("%w: input/output error", ledger.ErrUnsynced)
}

// A change that was written, and that the disk did not confirm, is made: the person's sessions end all the same, and the
// caller is told of it, and of sessions that could not be ended too.
func TestAChangeTheDiskDidNotConfirmEndsTheSessions(t *testing.T) {
	s, r, ids := staffed(t)
	owner := byPerson(ids[Owner])
	before := *mustLoad(s).find(ids[Operator])
	removed := another(t, s, ids, Viewer)
	restore := ledger.SyncForTests(func(string) error { return errors.New("input/output error") })
	defer restore()
	steps := []func() error{
		func() error { return s.ResetPassword(root, ids[Operator], "violet staple 4 river") },
		func() error {
			p, err := s.Disable(owner, ids[Viewer])
			if !p.Disabled {
				t.Errorf("disable returned %+v", p)
			}
			return err
		},
		func() error { _, err := s.SetRole(owner, ids[Operator], Viewer); return err },
		func() error { _, err := s.Reset2FA(root, ids[Operator]); return err },
		func() error { return s.Remove(owner, removed) },
	}
	for i, step := range steps {
		if err := step(); !errors.Is(err, ledger.ErrUnsynced) || errors.Is(err, ErrSessions) {
			t.Errorf("step %d: %v", i, err)
		}
	}
	want := []string{ids[Operator], ids[Viewer], ids[Operator], ids[Operator], removed}
	if !slices.Equal(r.ids, want) {
		t.Errorf("sessions ended for %v, want %v", r.ids, want)
	}
	after := mustLoad(s).find(ids[Operator])
	if after.Password == nil || before.Password != nil || after.Role != Viewer || !mustLoad(s).find(ids[Viewer]).Disabled {
		t.Error("a change that was written is not there")
	}
	// Neither error is lost.
	s.Sessions = failing{}
	if err := s.ResetPassword(root, ids[Operator], "amber lantern 7 field"); !errors.Is(err, ledger.ErrUnsynced) || !errors.Is(err, ErrSessions) {
		t.Errorf("neither confirmed, nor the sessions ended: %v", err)
	}
	// What was refused ends nothing, and is no change.
	s.Sessions, r.ids = r, nil
	if _, err := s.Disable(owner, ids[Owner]); !errors.Is(err, ErrLastOwner) || errors.Is(err, ledger.ErrUnsynced) || len(r.ids) != 0 {
		t.Errorf("a refused change: %v, sessions ended for %v", err, r.ids)
	}
	// Sessions that ended, and that the disk did not confirm, have ended: a person is enabled, and the write that follows says
	// whether it lasts.
	restore()
	u := &unsynced{}
	s.Sessions = u
	if p, err := s.Enable(owner, ids[Viewer]); err != nil || p.Disabled || !slices.Equal(u.ids, []string{ids[Viewer]}) {
		t.Errorf("enable: %+v, %v, sessions ended for %v", p, err, u.ids)
	}
	if err := s.ResetPassword(root, ids[Operator], "violet staple 4 river"); !errors.Is(err, ledger.ErrUnsynced) || errors.Is(err, ErrSessions) {
		t.Errorf("sessions the disk did not confirm: %v", err)
	}
}
