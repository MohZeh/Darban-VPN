package programs

import (
	"bytes"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/MohZeh/Darban-VPN/v2/internal/identity"
	"github.com/MohZeh/Darban-VPN/v2/internal/ledger"
)

var root = identity.Request{Channel: identity.Root}

// ended keeps which programs had their sessions ended, and fails when it is told to.
type ended struct {
	ids []string
	err error
}

func (e *ended) RevokeProgram(id string) error {
	if e.err != nil {
		return e.err
	}
	e.ids = append(e.ids, id)
	return nil
}

func newStore(t *testing.T) (*Store, *ended) {
	t.Helper()
	id := &identity.Store{Path: filepath.Join(t.TempDir(), "varlib", "identity.json"),
		Origin: func() (string, error) { return "0123456789abcdef0123456789abcdef", nil }}
	s, e := Open(id), &ended{}
	s.Sessions, s.Now = e, func() time.Time { return time.Unix(1_800_000_000, 0) }
	return s, e
}

func service(name string) New {
	return New{Name: name, Kind: identity.Service, Scopes: []identity.Scope{identity.ScopeManage, identity.ScopeRead}, Reach: identity.ReachOwn}
}

func console(name string) New {
	return New{Name: name, Kind: identity.Console, Scopes: identity.Scopes}
}

func add(t *testing.T, s *Store, in New) (identity.Program, string) {
	t.Helper()
	p, key, err := s.Add(root, in)
	if err != nil {
		t.Fatalf("add %+v: %v", in, err)
	}
	return p, key
}

func is(t *testing.T, what string, err, want error) {
	t.Helper()
	if !errors.Is(err, want) {
		t.Errorf("%s: %v, want %v", what, err, want)
	}
}

// H7: no program is there until one is made, and no key is one's.
func TestNoProgramExistsAtFirst(t *testing.T) {
	s, _ := newStore(t)
	if list, err := s.List(root); err != nil || len(list) != 0 {
		t.Errorf("list: %v, %v", list, err)
	}
	for _, key := range []string{"", "admin", "darban", KeyPrefix, KeyPrefix + strings.Repeat("A", 43)} {
		_, err := s.ByKey(key)
		is(t, key, err, identity.ErrProgramRefused)
	}
	if _, err := os.Stat(s.Path); err == nil {
		t.Error("reading made the file")
	}
}

// A key is 32 random bytes after its prefix, and only its hash is kept, in a file of root's alone.
func TestAKeyIsShownOnceAndNotKept(t *testing.T) {
	s, _ := newStore(t)
	shop, key := add(t, s, service("Shop"))
	web, other := add(t, s, console("Web"))
	if !strings.HasPrefix(key, "drbp_") || len(key) != 5+43 || strings.ContainsAny(key[5:], "+/=") || key == other || shop.ID == web.ID {
		t.Errorf("keys %q and %q", key, other)
	}
	for k, want := range map[string]identity.Program{key: shop, other: web} {
		if p, err := s.ByKey(k); err != nil || p.ID != want.ID || p.Kind != want.Kind {
			t.Errorf("by its key: %+v, %v", p, err)
		}
	}
	for _, wrong := range []string{key[5:], key + "A", strings.ToLower(key), " " + key, key[:47]} {
		if wrong == key {
			continue
		}
		_, err := s.ByKey(wrong)
		is(t, "a wrong key", err, identity.ErrProgramRefused)
	}
	data, err := os.ReadFile(s.Path)
	if err != nil || bytes.Contains(data, []byte(key[5:])) || !bytes.Contains(data, []byte(hash(key))) {
		t.Errorf("the file: %v, %s", err, data)
	}
	if info, err := os.Stat(s.Path); err != nil || runtime.GOOS != "windows" && info.Mode().Perm() != 0o600 {
		t.Errorf("the file's mode: %v, %v", info, err)
	}
	if text := fmt.Sprintf("%+v", shop); strings.Contains(text, hash(key)) || strings.Contains(text, key) {
		t.Errorf("a program shows its key or its hash: %s", text)
	}
}

func TestWhatAProgramMayBe(t *testing.T) {
	s, _ := newStore(t)
	add(t, s, service("Shop"))
	read, all := []identity.Scope{identity.ScopeRead}, identity.Scopes
	for name, in := range map[string]New{
		"no name":                  {Name: " ", Kind: identity.Service, Scopes: read, Reach: identity.ReachOwn},
		"a name with a line break": {Name: "a\nb", Kind: identity.Service, Scopes: read, Reach: identity.ReachOwn},
		"a name that is taken":     {Name: "Shop", Kind: identity.Console, Scopes: all},
		"in another letter case":   {Name: "sHOP", Kind: identity.Console, Scopes: all},
		"no kind":                  {Name: "A", Scopes: read, Reach: identity.ReachOwn},
		"another kind":             {Name: "A", Kind: "bot", Scopes: read, Reach: identity.ReachOwn},
		"no scope":                 {Name: "A", Kind: identity.Service, Reach: identity.ReachOwn},
		"no such scope":            {Name: "A", Kind: identity.Service, Scopes: []identity.Scope{"all"}, Reach: identity.ReachOwn},
		"a scope twice":            {Name: "A", Kind: identity.Service, Scopes: append(read, read...), Reach: identity.ReachOwn},
		"a service with no reach":  {Name: "A", Kind: identity.Service, Scopes: read},
		"another reach":            {Name: "A", Kind: identity.Service, Scopes: read, Reach: "some"},
		"a console with a reach":   {Name: "A", Kind: identity.Console, Scopes: all, Reach: identity.ReachAll},
		"a console with a cap":     {Name: "A", Kind: identity.Console, Scopes: all, MaxUsers: 5},
		"a cap below none":         {Name: "A", Kind: identity.Service, Scopes: read, Reach: identity.ReachOwn, MaxUsers: -1},
		"a cap above the highest":  {Name: "A", Kind: identity.Service, Scopes: read, Reach: identity.ReachOwn, MaxUsers: MaxUsers + 1},
		"a console without read":   {Name: "A", Kind: identity.Console, Scopes: []identity.Scope{identity.ScopeAdmin}},
	} {
		_, key, err := s.Add(root, in)
		is(t, name, err, identity.ErrInvalid)
		if key != "" {
			t.Errorf("%s: a key came with the refusal", name)
		}
	}
	p, _ := add(t, s, console("فروشگاه"))
	_, err := s.SetAccess(root, p.ID, read, identity.ReachOwn, 0)
	is(t, "a reach given to a console", err, identity.ErrInvalid)
	_, err = s.SetAccess(root, p.ID, []identity.Scope{identity.ScopeManage}, "", 0)
	is(t, "read taken from a console", err, identity.ErrInvalid)
	_, err = s.SetAccess(root, p.ID, read, "", 5)
	is(t, "a cap given to a console", err, identity.ErrInvalid)
	if list, err := s.List(root); err != nil || len(list) != 2 {
		t.Errorf("list: %+v, %v", list, err)
	}
	for i := 2; i < Max; i++ {
		add(t, s, service(fmt.Sprintf("n%d", i)))
	}
	_, _, err = s.Add(root, service("one too many"))
	is(t, "past the most", err, identity.ErrInvalid)
}

// The changes of a program, and when the sessions opened through it end.
func TestTheLifeOfAProgram(t *testing.T) {
	s, e := newStore(t)
	p, key := add(t, s, service("Shop"))
	if !slices.Equal(p.Scopes, []identity.Scope{identity.ScopeRead, identity.ScopeManage}) {
		t.Errorf("the scopes are not in their order: %v", p.Scopes)
	}
	got, err := s.SetAccess(root, p.ID, []identity.Scope{identity.ScopeRead}, identity.ReachAll, 7)
	if err != nil || got.MaxUsers != 7 || got.Reach != identity.ReachAll || len(got.Scopes) != 1 || got.Stamp != p.Stamp || len(e.ids) != 0 {
		t.Errorf("set-access: %+v, %v, sessions ended of %v", got, err, e.ids)
	}
	// A new key keeps the cap.
	got, next, err := s.NewKey(root, p.ID)
	if err != nil || got.MaxUsers != 7 || next == key || got.Stamp == p.Stamp || len(e.ids) != 1 {
		t.Errorf("new-key: %+v, %v, sessions ended of %v", got, err, e.ids)
	}
	_, err = s.ByKey(key)
	is(t, "the old key", err, identity.ErrProgramRefused)
	if got, err = s.Disable(root, p.ID); err != nil || !got.Disabled || len(e.ids) != 2 {
		t.Errorf("disable: %+v, %v, sessions ended of %v", got, err, e.ids)
	}
	_, err = s.ByKey(next)
	is(t, "the key of a disabled program", err, identity.ErrProgramRefused)
	if got, err = s.Enable(root, p.ID); err != nil || got.Disabled || len(e.ids) != 3 {
		t.Errorf("enable: %+v, %v, sessions ended of %v", got, err, e.ids)
	}
	if got, err = s.ByKey(next); err != nil || got.ID != p.ID {
		t.Errorf("the key after enable: %+v, %v", got, err)
	}
	if err := s.Remove(root, p.ID); err != nil || len(e.ids) != 4 {
		t.Errorf("remove: %v, sessions ended of %v", err, e.ids)
	}
	_, err = s.ByKey(next)
	is(t, "the key of a removed program", err, identity.ErrProgramRefused)
	for what, f := range map[string]func() error{
		"get":        func() error { _, err := s.Get(root, p.ID); return err },
		"set-access": func() error { _, err := s.SetAccess(root, p.ID, identity.Scopes, identity.ReachOwn, 0); return err },
		"new-key":    func() error { _, _, err := s.NewKey(root, p.ID); return err },
		"disable":    func() error { _, err := s.Disable(root, p.ID); return err },
		"enable":     func() error { _, err := s.Enable(root, p.ID); return err },
		"remove":     func() error { return s.Remove(root, p.ID) },
	} {
		is(t, what+" of one that is gone", f(), identity.ErrNotFound)
	}
	if again, _ := add(t, s, service("Shop")); again.ID == p.ID {
		t.Error("an ID was used again")
	}
}

// Sessions that cannot be ended do not undo the change: a new key is given, and a program is not enabled before its old
// sessions have ended.
func TestSessionsThatCannotBeEnded(t *testing.T) {
	s, e := newStore(t)
	p, key := add(t, s, console("Web"))
	e.err = errors.New("no room")
	_, next, err := s.NewKey(root, p.ID)
	is(t, "new-key", err, ErrSessions)
	if _, err := s.ByKey(next); err != nil || next == key {
		t.Errorf("the new key: %v", err)
	}
	_, err = s.Disable(root, p.ID)
	is(t, "disable", err, ErrSessions)
	if _, err = s.Enable(root, p.ID); err == nil || errors.Is(err, ErrSessions) {
		t.Errorf("enable: %v", err)
	}
	if got, err := s.Get(root, p.ID); err != nil || !got.Disabled {
		t.Errorf("after enable failed: %+v, %v", got, err)
	}
}

// Only root and an owner, through a console with the password again, manage programs; a service never does.
func TestWhoManagesPrograms(t *testing.T) {
	s, _ := newStore(t)
	owner, _, err := s.Identity.AddOwner(root, "Owner", "", true)
	if err != nil {
		t.Fatal(err)
	}
	web, _ := add(t, s, console("Web"))
	small := console("Small")
	small.Scopes = []identity.Scope{identity.ScopeRead}
	reader, _ := add(t, s, small)
	every := service("Every")
	every.Scopes, every.Reach = identity.Scopes, identity.ReachAll
	bot, _ := add(t, s, every)
	by := func(program string, rechecked bool) identity.Request {
		return identity.Request{Channel: identity.ByPerson, Actor: identity.Actor{Person: owner.ID, Program: program}, Rechecked: rechecked}
	}
	if _, _, err := s.Add(by(web.ID, true), service("By the owner")); err != nil {
		t.Errorf("an owner: %v", err)
	}
	for _, c := range []struct {
		name string
		req  identity.Request
		want error
	}{
		{"without the password again", by(web.ID, false), identity.ErrRecheck},
		{"through a console without admin", by(reader.ID, true), identity.ErrProgramNotAllowed},
		{"through a service", by(bot.ID, true), identity.ErrProgramNotAllowed},
		{"a service", identity.Request{Channel: identity.ByProgram, Actor: identity.Actor{Program: bot.ID}}, identity.ErrProgramNotAllowed},
		{"nobody", identity.Request{Channel: identity.ByPerson}, identity.ErrForbidden},
	} {
		_, _, err := s.Add(c.req, service("No"))
		is(t, "add, "+c.name, err, c.want)
		is(t, "remove, "+c.name, s.Remove(c.req, web.ID), c.want)
	}
}

// While a restore is unfinished no program changes, root's SSH keys among them, and enabling one ends no session.
func TestNoChangeWhileARestoreIsUnfinished(t *testing.T) {
	s, e := newStore(t)
	p, _ := add(t, s, service("Shop"))
	if _, err := s.Disable(root, p.ID); err != nil {
		t.Fatal(err)
	}
	before, err := os.ReadFile(s.Path)
	if err != nil {
		t.Fatal(err)
	}
	e.ids = nil
	if err := os.WriteFile(filepath.Join(filepath.Dir(s.Path), "restore.journal"), []byte("state=starting\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	_, err = s.Enable(root, p.ID)
	is(t, "enable", err, identity.ErrRestore)
	_, err = s.RemoveSSHKey(root, p.ID, "SHA256:x")
	is(t, "an SSH key", err, identity.ErrRestore)
	is(t, "remove", s.Remove(root, p.ID), identity.ErrRestore)
	if after, err := os.ReadFile(s.Path); err != nil || string(after) != string(before) || len(e.ids) != 0 {
		t.Errorf("a refused change was made: %v, %s, sessions ended through %v", err, after, e.ids)
	}
	if list, err := s.List(root); err != nil || len(list) != 1 {
		t.Errorf("reading: %+v, %v", list, err)
	}
}

// H6 and H2: a file that cannot be read stops every read and every change, and is left as it was.
func TestADamagedFileIsLeftAsItWas(t *testing.T) {
	s, _ := newStore(t)
	p, key := add(t, s, service("Shop"))
	good, err := os.ReadFile(s.Path)
	if err != nil {
		t.Fatal(err)
	}
	change := func(from, to string) string {
		out := bytes.Replace(good, []byte(from), []byte(to), 1)
		if bytes.Equal(out, good) {
			t.Fatalf("%q is not in the file: %s", from, good)
		}
		return string(out)
	}
	for _, text := range []string{"", "{}", "null", `{"version": 1}`, `{"version": 1, "programs": null}`, `{"programs": []}`,
		string(good[:len(good)/2]), change(`"version": 1`, `"version": 2`), change(`"name"`, `"Name"`),
		change(`"id"`, `"admin": true, "id"`), change(`"own"`, `"any"`), change(`"service"`, `"console"`),
		change(hash(key), "x"), change(p.ID, "x"), change("Shop", `a\nb`)} {
		if err := os.WriteFile(s.Path, []byte(text), 0o600); err != nil {
			t.Fatal(err)
		}
		_, err := s.ByKey(key)
		is(t, "by key", err, ledger.ErrDamaged)
		_, err = s.List(root)
		is(t, "list", err, ledger.ErrDamaged)
		_, _, err = s.Add(root, service("New"))
		is(t, "add", err, ledger.ErrDamaged)
		is(t, "remove", s.Remove(root, p.ID), ledger.ErrDamaged)
		if now, _ := os.ReadFile(s.Path); string(now) != text {
			t.Errorf("%q was written over: %q", text, now)
		}
	}
}

// Root's command: the key is printed once, on standard output, and no option takes one.
func TestTheCommand(t *testing.T) {
	s, _ := newStore(t)
	call := func(args ...string) (int, string, string) {
		var out, errText bytes.Buffer
		rc := Run(append(args, "--identity", s.Identity.Path), strings.NewReader(""), &out, &errText, func(file string) *Store {
			if file != s.Identity.Path {
				t.Errorf("opened beside %s", file)
			}
			return s
		})
		return rc, out.String(), errText.String()
	}
	rc, out, errText := call("add", "--name", "My shop", "--kind", "service", "--scopes", "manage,read", "--reach", "own")
	lines := strings.Split(strings.TrimSpace(out), "\n")
	if rc != 0 || errText != "" || len(lines) != 2 {
		t.Fatalf("add: %d %q %q", rc, out, errText)
	}
	fields := strings.Split(lines[0], "\t")
	want := []string{"program", fields[1], "service", "active", "read,manage", "own", "-", "1800000000", "My shop"}
	if !slices.Equal(fields, want) || !identity.ValidID(fields[1]) {
		t.Errorf("add: %q", fields)
	}
	key, found := strings.CutPrefix(lines[1], "key\t")
	if p, err := s.ByKey(key); !found || err != nil || p.ID != fields[1] {
		t.Errorf("the key: %q, %v", lines[1], err)
	}
	id := fields[1]
	if rc, out, _ := call("list"); rc != 0 || out != lines[0]+"\n" {
		t.Errorf("list: %d %q", rc, out)
	}
	if rc, out, _ := call("set-access", "--id", id, "--scopes", "read", "--reach", "all"); rc != 0 || !strings.Contains(out, "\tread\tall\t") {
		t.Errorf("set-access: %d %q", rc, out)
	}
	if rc, out, _ := call("set-access", "--id", id, "--scopes", "read", "--reach", "own", "--max-users", "20"); rc != 0 || !strings.Contains(out, "\tread\town\t20\t") {
		t.Errorf("set-access with a cap: %d %q", rc, out)
	}
	if rc, out, _ := call("set-access", "--id", id, "--scopes", "read", "--reach", "own"); rc != 0 || !strings.Contains(out, "\tread\town\t-\t") {
		t.Errorf("set-access without one: %d %q", rc, out)
	}
	if rc, _, errText := call("set-access", "--id", id, "--scopes", "read", "--reach", "own", "--max-users", "many"); rc != 4 || !strings.Contains(errText, "REFUSED: invalid") {
		t.Errorf("a cap that is no number: %d %q", rc, errText)
	}
	if rc, out, _ := call("new-key", "--id", id); rc != 0 || !strings.Contains(out, "\nkey\tdrbp_") || strings.Contains(out, key) {
		t.Errorf("new-key: %d %q", rc, out)
	}
	if rc, out, _ := call("disable", "--id", id); rc != 0 || !strings.Contains(out, "\tdisabled\t") {
		t.Errorf("disable: %d %q", rc, out)
	}
	if rc, out, _ := call("enable", "--id", id); rc != 0 || !strings.Contains(out, "\tactive\t") || strings.Contains(out, "drbp_") {
		t.Errorf("enable: %d %q", rc, out)
	}
	if rc, out, _ := call("remove", "--id", id); rc != 0 || out != "" {
		t.Errorf("remove: %d %q", rc, out)
	}
	for _, c := range []struct {
		args []string
		rc   int
	}{
		{[]string{"get", "--id", id}, 4}, {[]string{"add", "--name", "A", "--kind", "console", "--scopes", "manage"}, 4},
		{[]string{"add", "--name", "A"}, 2}, {[]string{"add", "--name", "A", "--kind", "console", "--scopes", "read", "--key", key}, 2},
		{[]string{"list", "--id", id}, 2}, {[]string{"new-key"}, 2}, {[]string{"nothing"}, 2}, {[]string{"get", id}, 2},
	} {
		if rc, out, errText := call(c.args...); rc != c.rc || out != "" || errText == "" {
			t.Errorf("%q: %d %q %q", c.args, rc, out, errText)
		}
	}
	os.WriteFile(s.Path, []byte("{}"), 0o600)
	if rc, _, errText := call("list"); rc != 3 || !strings.HasPrefix(errText, "ERROR: damaged") {
		t.Errorf("a damaged file: %d %q", rc, errText)
	}
}
