//go:build linux

package api

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io/fs"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	v1 "github.com/MohZeh/Darban-VPN/v2/api/v1"
	"github.com/MohZeh/Darban-VPN/v2/internal/identity"
	"github.com/MohZeh/Darban-VPN/v2/internal/programs"
	"github.com/MohZeh/Darban-VPN/v2/internal/users"
)

// files are the files under a folder, by their path, with what each holds.
func files(t *testing.T, dir string) map[string]string {
	t.Helper()
	out := map[string]string{}
	err := filepath.WalkDir(dir, func(path string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return err
		}
		data, err := os.ReadFile(path)
		out[path] = string(data)
		return err
	})
	if err != nil {
		t.Fatal(err)
	}
	return out
}

// stubs gives every verb the core has built a handler that only counts.
func (f *fixture) stubs() map[string]int {
	calls := map[string]int{}
	f.Handlers = map[string]Handler{}
	for _, name := range identity.Verbs() {
		if identity.Built(name) {
			f.Handlers[name] = stub(calls)
		}
	}
	return calls
}

var root = identity.Request{Channel: identity.Root}

// No key, a wrong one, an old one, and that of a program that is disabled or was removed get the same answer, which says
// nothing of which it is. None reaches a handler, and the audit names no program.
func TestEveryKeyThatIsRefusedGetsOneAnswer(t *testing.T) {
	f := newFixture(t)
	generous(t)
	calls := f.stubs()
	old, off, gone := f.service("Old", identity.ReachAll), f.service("Off", identity.ReachAll), f.service("Gone", identity.ReachAll)
	if resp := f.as(old, "users.list", `{}`); resp.Status != v1.StatusOK {
		t.Fatalf("before: %+v", resp)
	}
	if _, _, err := f.Auth.Programs.NewKey(root, old.id); err != nil {
		t.Fatal(err)
	}
	if _, err := f.Auth.Programs.Disable(root, off.id); err != nil {
		t.Fatal(err)
	}
	if err := f.Auth.Programs.Remove(root, gone.id); err != nil {
		t.Fatal(err)
	}
	clear(calls)
	bodies := map[string]string{"no program": `{"verb":"users.list","params":{}}`}
	for what, key := range map[string]string{"an empty key": "", "a wrong key": programs.KeyPrefix + strings.Repeat("A", 43),
		"a key cut short": old.key[:20], "an ID": old.id, "an old key": old.key, "a disabled program": off.key, "a removed one": gone.key} {
		bodies[what] = fmt.Sprintf(`{"verb":"users.list","program":{"key":%q},"params":{}}`, key)
	}
	var one *v1.Response
	for what, body := range bodies {
		resp := f.Serve(Socket, []byte(body))
		if resp.Code != code(t, "program_refused") {
			t.Errorf("%s: %+v", what, resp)
		}
		if one == nil {
			one = &resp
		} else if resp.Detail != one.Detail || resp.Until != one.Until {
			t.Errorf("%s answers %+v, another %+v", what, resp, *one)
		}
	}
	if len(calls) != 0 {
		t.Errorf("a refused request reached a handler: %v", calls)
	}
	entries, err := f.auditEntries()
	if err != nil || len(entries) == 0 {
		t.Fatalf("the audit: %v", err)
	}
	for _, e := range entries[len(entries)-len(bodies):] {
		if e.Program != "" || e.Person != "" || e.Channel != "-" || e.Caller != "socket" {
			t.Errorf("the audit of a refused program: %+v", e)
		}
	}
	if resp := f.send(Sudo, v1.Request{Verb: "persons.list", Program: &v1.ProgramKey{Key: f.console.key}}); resp.Code != code(t, "bad_request") {
		t.Errorf("a program over sudo: %+v", resp)
	}
}

// A service signs nobody in, and sends no session and no password: it is refused before anything about a person is looked
// up, so nothing beside the directory changes (no attempt is counted, no address is banned), however often it tries.
func TestAServiceTriesNoPassword(t *testing.T) {
	f := newFixture(t)
	generous(t)
	shop := f.service("Shop", identity.ReachAll)
	dir := filepath.Dir(f.Identity.Path)
	before := files(t, dir)
	login := func(pw string) json.RawMessage {
		return json.RawMessage(fmt.Sprintf(`{"person":%q,"password":%q,"channel":"internet","address":"203.0.113.9"}`, f.owner.id, pw))
	}
	setup := json.RawMessage(fmt.Sprintf(`{"code":"x","password":%q,"channel":"internet","address":"203.0.113.9"}`, password))
	key := &v1.ProgramKey{Key: shop.key}
	for what, req := range map[string]v1.Request{
		"auth.login":                  {Verb: "auth.login", Params: login("amber lantern 7 field")},
		"auth.login with the right":   {Verb: "auth.login", Params: login(password)},
		"auth.setup":                  {Verb: "auth.setup", Params: setup},
		"a session":                   {Verb: "users.list", Session: session(f.owner)},
		"a session of nobody":         {Verb: "users.list", Session: session(member{token: "x"})},
		"a recheck":                   {Verb: "users.list", Recheck: &v1.Recheck{Password: "amber lantern 7 field"}},
		"a session and a recheck":     {Verb: "persons.add", Session: session(f.owner), Recheck: &v1.Recheck{Password: password}},
		"a recheck with programs.add": {Verb: "programs.add", Recheck: &v1.Recheck{Password: password}},
		"persons.set_role":            {Verb: "persons.set_role"},
		"a recheck with set_role":     {Verb: "persons.set_role", Recheck: &v1.Recheck{Password: password}},
		"restore.run":                 {Verb: "restore.run"},
		"a recheck with restore.run":  {Verb: "restore.run", Recheck: &v1.Recheck{Password: password}},
	} {
		req.Program = key
		for range 30 {
			if resp := f.send(Socket, req); resp.Code != code(t, "program_not_allowed") {
				t.Fatalf("%s: %+v", what, resp)
			}
		}
	}
	if after := files(t, dir); !maps.Equal(before, after) {
		t.Errorf("a refused sign-in changed a file: %v, then %v", slices.Sorted(maps.Keys(before)), slices.Sorted(maps.Keys(after)))
	}
	if bans, err := f.signInBans(); err != nil || len(bans) != 0 {
		t.Errorf("bans: %v, %v", bans, err)
	}
}

// A console does nothing for itself: without a session, every verb but the two of signing in is refused.
func TestAConsoleDoesNothingForItself(t *testing.T) {
	f := newFixture(t)
	generous(t)
	calls := f.stubs()
	for _, verb := range identity.Verbs() {
		resp := f.by(f.console, v1.Request{Verb: verb, Params: readExample(t, verb).Request.Params})
		if preSession[verb] {
			if resp.Status != v1.StatusOK || calls[verb] != 1 {
				t.Errorf("%s: %+v", verb, resp)
			}
			continue
		}
		if resp.Code != code(t, "program_not_allowed") || calls[verb] != 0 {
			t.Errorf("%s: %+v, the handler ran %d times", verb, resp, calls[verb])
		}
	}
}

// A session is of the console it was opened through: another console has no use for its token, and it ends with that
// console: disabled, with a new key, or removed. None comes back when the console does.
func TestASessionBelongsToItsConsole(t *testing.T) {
	f := newFixture(t)
	generous(t)
	ended := func(what string, m member) {
		t.Helper()
		if resp := f.as(m, "whoami", `{}`); resp.Code != code(t, "session_expired") {
			t.Errorf("%s: %+v", what, resp)
		}
	}
	works := func(what string, m member) {
		t.Helper()
		if resp := f.as(m, "whoami", `{}`); resp.Status != v1.StatusOK {
			t.Errorf("%s: %+v", what, resp)
		}
	}
	second := f.program(programs.New{Name: "Second", Kind: identity.Console, Scopes: identity.Scopes})
	there := f.signIn(f.owner, second)
	works("through the second", there)
	ended("a token of the first through the second", member{token: f.owner.token, key: second.key})
	ended("a token of the second through the first", member{token: there.token, key: f.console.key})

	if _, err := f.Auth.Programs.Disable(root, second.id); err != nil {
		t.Fatal(err)
	}
	if resp := f.as(there, "whoami", `{}`); resp.Code != code(t, "program_refused") {
		t.Errorf("through a disabled console: %+v", resp)
	}
	if _, err := f.Auth.Programs.Enable(root, second.id); err != nil {
		t.Fatal(err)
	}
	ended("the session from before the console was disabled", there)

	there = f.signIn(f.owner, second)
	_, key, err := f.Auth.Programs.NewKey(root, second.id)
	if err != nil {
		t.Fatal(err)
	}
	second.key = key
	ended("the session from before the new key", member{token: there.token, key: key})

	there = f.signIn(f.owner, second)
	works("with the new key", there)
	if err := f.Auth.Programs.Remove(root, second.id); err != nil {
		t.Fatal(err)
	}
	for path, text := range files(t, filepath.Dir(f.Identity.Path)) {
		if strings.Contains(text, second.id) {
			t.Errorf("%s still names a console that was removed", filepath.Base(path))
		}
	}
	works("the first console, all along", f.owner)
}

// The owner's verbs of programs, through a console. The key is in the answer that makes it and nowhere else: not in a
// later answer, nor in a file, the audit among them; and a retry of that request does not give it again.
func TestTheVerbsOfPrograms(t *testing.T) {
	f := newFixture(t)
	generous(t)
	ask := func(verb, id, params string) v1.Response {
		req := v1.Request{Verb: verb, RequestID: id, Params: json.RawMessage(params)}
		if identity.NeedsRecheck(verb) {
			if resp := f.by(f.owner, req); resp.Code != code(t, "reauth_required") {
				t.Errorf("%s without the password again: %+v", verb, resp)
			}
			req.Recheck = &v1.Recheck{Password: password}
		}
		return f.by(f.owner, req)
	}
	add := `{"name":"Shop","kind":"service","scopes":["manage","read"],"reach":"own"}`
	var made, renewed v1.ProgramKeyed
	result(t, ask("programs.add", "add-1", add), &made)
	p := made.Program
	if p.Name != "Shop" || p.Kind != v1.ProgramService || p.Reach != v1.ReachOwn || p.Disabled || p.Created != f.now.Unix() ||
		!slices.Equal(p.Scopes, []string{v1.ScopeRead, v1.ScopeManage}) || !strings.HasPrefix(made.Key, "drbp_") || len(made.Key) != 48 {
		t.Errorf("made: %+v", made)
	}
	if resp := ask("programs.add", "add-1", add); resp.Code != code(t, "request_id_used") {
		t.Errorf("a retry of programs.add: %+v", resp)
	}
	var list v1.Programs
	result(t, ask("programs.list", "", `{}`), &list)
	if len(list.Programs) != 2 || list.Programs[0].ID != p.ID || list.Programs[1].ID != f.console.id || list.Programs[1].Reach != "" {
		t.Errorf("list: %+v", list)
	}
	ref := fmt.Sprintf(`{"program":%q}`, p.ID)
	var got v1.Program
	result(t, ask("programs.set_access", "", fmt.Sprintf(`{"program":%q,"scopes":["read"],"reach":"all"}`, p.ID)), &got)
	if got.Reach != v1.ReachAll || !slices.Equal(got.Scopes, []string{v1.ScopeRead}) {
		t.Errorf("set_access: %+v", got)
	}
	result(t, ask("programs.new_key", "key-1", ref), &renewed)
	if renewed.Key == made.Key || renewed.Program.ID != p.ID {
		t.Errorf("new_key: %+v", renewed)
	}
	if resp := ask("programs.new_key", "key-1", ref); resp.Code != code(t, "request_id_used") {
		t.Errorf("a retry of programs.new_key: %+v", resp)
	}
	result(t, ask("programs.disable", "", ref), &got)
	result(t, ask("programs.get", "", ref), &got)
	if !got.Disabled {
		t.Errorf("after disable: %+v", got)
	}
	got = v1.Program{}
	result(t, ask("programs.enable", "", ref), &got)
	if got.Disabled || got.Name != "Shop" {
		t.Errorf("after enable: %+v", got)
	}
	var gone v1.Removed
	result(t, ask("programs.remove", "", ref), &gone)
	for _, verb := range []string{"programs.get", "programs.new_key", "programs.disable", "programs.enable", "programs.remove"} {
		if resp := ask(verb, "", ref); resp.Code != "DRB-AUTH-204" {
			t.Errorf("%s of a program that is gone: %+v", verb, resp)
		}
	}
	for _, bad := range []string{`{"name":"A","kind":"shop","scopes":["read"]}`, `{"name":"A","kind":"console","scopes":["manage"]}`,
		`{"name":"A","kind":"console","scopes":["read"],"reach":"all"}`, `{"name":"A","kind":"service","scopes":["read"]}`,
		`{"name":"A","kind":"service","scopes":[],"reach":"own"}`, `{"name":"A","kind":"service","scopes":["all"],"reach":"own"}`,
		`{"name":"WEB","kind":"service","scopes":["read"],"reach":"own"}`, `{"name":"","kind":"service","scopes":["read"],"reach":"own"}`} {
		if resp := ask("programs.add", "", bad); resp.Code != code(t, "invalid") {
			t.Errorf("%s: %+v", bad, resp)
		}
	}
	for _, dir := range []string{f.Dir, filepath.Dir(f.Identity.Path)} {
		for path, text := range files(t, dir) {
			for _, key := range []string{made.Key, renewed.Key, f.console.key} {
				if strings.Contains(text, key) || strings.Contains(text, strings.TrimPrefix(key, programs.KeyPrefix)) {
					t.Errorf("%s holds a key", filepath.Base(path))
				}
			}
		}
	}
	var audit v1.Audit
	result(t, f.as(f.owner, "audit.list", fmt.Sprintf(`{"program":%q,"verb":"programs.add"}`, f.console.id)), &audit)
	if audit.Total == 0 || audit.Entries[0].Program != f.console.id {
		t.Errorf("the audit by program: %+v", audit)
	}
	result(t, f.as(f.owner, "audit.list", fmt.Sprintf(`{"program":%q}`, p.ID)), &audit)
	if audit.Total != 0 {
		t.Errorf("the audit of a program that asked nothing: %+v", audit)
	}
}

// Wherever a caller puts the key, in a request well formed or not, no answer and no file repeats it.
func TestNoAnswerRepeatsAKey(t *testing.T) {
	f := newFixture(t)
	generous(t)
	shop := f.service("Shop", identity.ReachOwn)
	k := shop.key
	for _, body := range []string{
		`{"verb":"hello","program":{"key":"` + k + `"},"params":{"` + k + `":1}}`,
		`{"verb":"hello","program":{"key":"` + k + `"},"` + k + `":1,"params":{}}`,
		`{"verb":"hello","program":{"key":"` + k + `","` + k + `":1},"params":{}}`,
		`{"verb":"hello","program":{"key":"` + k + `","key":"` + k + `"},"params":{}}`,
		`{"verb":"hello","program":{"key":["` + k + `"]},"params":{}}`,
		`{"verb":"hello","program":"` + k + `","params":{}}`,
		`{"verb":"hello","program":{"key":"` + k + `"},"params":{}`,
		`{"verb":"hello","program":{"key":"` + k + `"},"params":{}} ` + k,
		`{"verb":"hello","program":{"key":"` + k + `"},"params":"` + k + `"}`,
		`{"verb":"` + strings.ToLower(k) + `","program":{"key":"` + k + `"},"params":{}}`,
		`{"verb":"` + k + `","program":{"key":"` + k + `"},"params":{}}`,
		`{"verb":"hello","request_id":"` + k + `","program":{"key":"` + k + `"},"params":{}}`,
		`{"verb":"hello","request_id":"x-` + k + `","program":{"key":"` + k + `"},"params":{}}`,
		`{"verb":"users.get","program":{"key":"` + k + `"},"params":{"user":"` + k + `"}}`,
		`{"verb":"shares.end","program":{"key":"` + k + `"},"params":{"share":"` + k + `"}}`,
		`{"verb":"plans.get","program":{"key":"` + k + `"},"params":{"plan":"` + k + `"}}`,
		k,
	} {
		resp := f.Serve(Socket, []byte(body))
		if resp.Status != v1.StatusFailed {
			t.Errorf("%s: %+v", body, resp)
		}
		out, _ := json.Marshal(resp)
		if text := strings.ToLower(string(out)); strings.Contains(text, strings.ToLower(k[5:])) {
			t.Errorf("%s: the answer repeats the key: %s", body, out)
		}
	}
	for path, text := range files(t, f.Dir) {
		if strings.Contains(strings.ToLower(text), strings.ToLower(k[5:])) {
			t.Errorf("%s holds the key", filepath.Base(path))
		}
	}
}

// H6: programs that cannot be read let no program in, a console's person included. Root goes on working, and nothing
// writes over the file.
func TestDamagedProgramsRefuseEveryProgram(t *testing.T) {
	f := newFixture(t)
	generous(t)
	shop := f.service("Shop", identity.ReachAll)
	path := f.Auth.Programs.Path
	good, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	for _, text := range []string{"", "{}", "null", `{"version":1}`, `{"version":1,"programs":null}`, `{"version":2,"programs":[]}`,
		`{"version":1,"programs":[],"Programs":[]}`, string(good[:len(good)/2])} {
		if err := os.WriteFile(path, []byte(text), 0o600); err != nil {
			t.Fatal(err)
		}
		for what, m := range map[string]member{"a person": f.owner, "a service": shop} {
			resp := f.as(m, "hello", `{}`)
			if resp.Code != code(t, "internal") || strings.Contains(resp.Detail, "/") {
				t.Errorf("%q, %s: %+v", text, what, resp)
			}
		}
		// A verb of root's that reads no program.
		if resp := f.send(Sudo, v1.Request{Verb: "persons.list"}); resp.Status != v1.StatusOK {
			t.Errorf("%q, root: %+v", text, resp)
		}
		if resp := f.send(Sudo, v1.Request{Verb: "programs.add", Params: json.RawMessage(
			`{"name":"New","kind":"service","scopes":["read"],"reach":"own"}`)}); resp.Status != v1.StatusFailed {
			t.Errorf("%q: a program was made: %+v", text, resp)
		}
		if now, _ := os.ReadFile(path); string(now) != text {
			t.Errorf("%q was written over: %s", text, now)
		}
	}
	if err := os.WriteFile(path, good, 0o600); err != nil {
		t.Fatal(err)
	}
	if resp := f.as(f.owner, "hello", `{}`); resp.Status != v1.StatusOK {
		t.Errorf("with the whole file back: %+v", resp)
	}
}

// The limits of programs: a service has one bucket, whatever it asks; an address has one for each console; and requests
// with no right key share one, which never holds up a program that has its key.
func TestTheRateLimitsOfPrograms(t *testing.T) {
	f := newFixture(t)
	calls := f.stubs()
	shop, bot := f.service("Shop", identity.ReachOwn), f.service("Bot", identity.ReachOwn)
	second := f.program(programs.New{Name: "Second", Kind: identity.Console, Scopes: identity.Scopes})
	exhausted := func(what string, m member, r rate, right string) v1.Response {
		t.Helper()
		for i := range int(r.Burst) {
			if resp := f.as(m, "hello", `{}`); resp.Code != right {
				t.Fatalf("%s, request %d: %+v", what, i+1, resp)
			}
		}
		resp := f.as(m, "hello", `{}`)
		if resp.Code != code(t, "quota_exhausted") || resp.Until <= f.now.Unix() {
			t.Errorf("%s, one more: %+v", what, resp)
		}
		return resp
	}
	resp := exhausted("a service", shop, serviceRate, "")
	exhausted("a wrong key", member{key: "drbp_x"}, wrongKeyRate, code(t, "program_refused"))
	if calls["hello"] != int(serviceRate.Burst) {
		t.Errorf("the handler ran %d times", calls["hello"])
	}
	if resp := f.as(bot, "hello", `{}`); resp.Status != v1.StatusOK {
		t.Errorf("another service: %+v", resp)
	}
	exhausted("an address of one console", member{token: strings.Repeat("ab", 32), key: f.console.key}, callerRate, code(t, "session_expired"))
	if resp := f.as(member{token: strings.Repeat("ab", 32), key: second.key}, "hello", `{}`); resp.Code != code(t, "session_expired") {
		t.Errorf("the same address of another console: %+v", resp)
	}
	f.now = time.Unix(resp.Until, 0)
	if resp := f.as(shop, "hello", `{}`); resp.Status != v1.StatusOK {
		t.Errorf("after the wait: %+v", resp)
	}
}

// hello and whoami tell a service what it is and which verbs it may use now, and never its key; a person sees the console,
// and no verb above its scopes.
func TestAProgramSeesItself(t *testing.T) {
	f := newFixture(t)
	generous(t)
	shop, reader := f.service("Shop", identity.ReachOwn), f.service("Reader", identity.ReachAll, identity.ScopeRead)
	for _, verb := range []string{"hello", "whoami"} {
		var got struct {
			Person  *v1.Person
			Program *v1.Program
			Role    string
			Verbs   []string
		}
		read := func(m member) {
			t.Helper()
			resp := f.as(m, verb, `{}`)
			got.Person, got.Program, got.Role, got.Verbs = nil, nil, "", nil
			if resp.Status != v1.StatusOK || json.Unmarshal(resp.Result, &got) != nil || got.Program == nil {
				t.Fatalf("%s: %+v", verb, resp)
			}
			if strings.Contains(string(resp.Result), m.key) || strings.Contains(string(resp.Result), "sha256") {
				t.Errorf("%s shows the key, or its hash: %s", verb, resp.Result)
			}
		}
		read(shop)
		if got.Program.ID != shop.id || got.Program.Reach != v1.ReachOwn || got.Person != nil || got.Role != "" ||
			!slices.Contains(got.Verbs, "users.list") || !slices.Contains(got.Verbs, "users.create") || slices.Contains(got.Verbs, "settings.get") || slices.Contains(got.Verbs, "programs.list") {
			t.Errorf("%s of a service with the reach own: %+v", verb, got)
		}
		read(reader)
		if !slices.Contains(got.Verbs, "settings.get") || slices.Contains(got.Verbs, "users.create") {
			t.Errorf("%s of a service that only reads: %+v", verb, got)
		}
		read(f.owner)
		if got.Program.ID != f.console.id || got.Program.Kind != v1.ProgramConsole || !slices.Contains(got.Verbs, "programs.add") {
			t.Errorf("%s of a person: %+v", verb, got)
		}
		read(f.signIn(f.owner, f.program(programs.New{Name: "Small " + verb, Kind: identity.Console, Scopes: []identity.Scope{identity.ScopeRead}})))
		if slices.Contains(got.Verbs, "programs.list") || !slices.Contains(got.Verbs, "users.expiring") {
			t.Errorf("%s through a console that only reads: %+v", verb, got)
		}
	}
}

// hello and whoami list the same verbs for the same caller, those that need the password again included. Root's way in has
// neither: both refuse it alike.
func TestHelloAndWhoamiListTheSameVerbs(t *testing.T) {
	f := newFixture(t)
	generous(t)
	small := f.program(programs.New{Name: "Small", Kind: identity.Console, Scopes: []identity.Scope{identity.ScopeRead, identity.ScopeAdmin}})
	for who, m := range map[string]member{"the owner": f.owner, "an operator": f.add(identity.Operator), "a viewer": f.add(identity.Viewer),
		"the owner through a small console": f.signIn(f.owner, small), "a service with the reach own": f.service("Shop", identity.ReachOwn),
		"a service with the reach all": f.service("Bot", identity.ReachAll)} {
		var hello v1.Hello
		var me v1.Me
		result(t, f.as(m, "hello", `{}`), &hello)
		result(t, f.as(m, "whoami", `{}`), &me)
		if len(hello.Verbs) == 0 || !slices.Equal(hello.Verbs, me.Verbs) {
			t.Errorf("%s: hello lists %v, whoami %v", who, hello.Verbs, me.Verbs)
		}
		if has := slices.Contains(hello.Verbs, "backup.set_key"); has != strings.HasPrefix(who, "the owner") {
			t.Errorf("%s: a verb that needs the password again is listed: %v", who, has)
		}
	}
	for _, verb := range []string{"hello", "whoami"} {
		if resp := f.send(Sudo, v1.Request{Verb: verb}); resp.Code != code(t, "role_forbidden") {
			t.Errorf("%s of root: %+v", verb, resp)
		}
	}
}

// H5, for every verb a service with the reach own may use: an object of another program, and one of the server's own, is
// not_found, and darban is not asked for anything. A verb that is new here needs a row.
func TestAServiceReachesOnlyItsOwn(t *testing.T) {
	srv := newServer(t)
	link := strings.Repeat("b", 64)
	srv.link(link, omidProfile, "udp")
	byOwner := identity.Request{Channel: identity.ByPerson, Actor: identity.Actor{Person: srv.owner.id}}
	plan, err := srv.Host.Users.CreatePlan(byOwner, users.PlanValues{Name: "More", Kind: users.Addon, Volume: 1 << 30})
	if err != nil {
		t.Fatal(err)
	}
	on := func(rest string) string { return fmt.Sprintf(`{"user":%q%s}`, srv.omid, rest) }
	profile := fmt.Sprintf(`,"profile":%q`, omidProfile)
	another := map[string]string{
		"users.get": on(""), "users.rename": on(`,"name":"X"`), "users.set_volume": on(`,"volume":5`),
		"users.set_duration": on(`,"duration":5`), "users.set_start": on(`,"start":"first"`), "users.set_reset": on(`,"reset":"never"`),
		"users.add_days": on(`,"days":5`), "users.add_volume": on(`,"volume":5`), "users.suspend": on(""), "users.resume": on(""),
		"users.addon": on(fmt.Sprintf(`,"plan":%q`, plan.ID)), "users.renew": on(`,"volume":5,"duration":5`), "profiles.add": on(`,"name":"P"`),
		"profiles.rename": on(profile + `,"name":"P"`), "profiles.revoke": on(profile), "profiles.remove": on(profile),
		"profiles.download": on(profile), "shares.create": on(profile + `,"transport":"udp"`), "shares.list": on(""),
		"shares.end": fmt.Sprintf(`{"share":%q}`, link), "sessions.list": on(""), "sessions.end": `{"session":"18"}`,
		"usage.user": on(""), "users.delete": on(""),
	}
	// These name no object, or one of the server that every program reads.
	none := []string{"hello", "whoami", "users.list", "users.create", "users.expiring", "plans.list", "plans.get", "events.since"}
	var hello v1.Hello
	result(t, srv.as(srv.mine, "hello", `{}`), &hello)
	for verb := range another {
		if !slices.Contains(hello.Verbs, verb) {
			t.Errorf("%s has a row, and the service is not told of it", verb)
		}
	}
	check := func(whose string) {
		for _, verb := range hello.Verbs {
			params, has := another[verb]
			if has == slices.Contains(none, verb) {
				t.Errorf("%s is in no row of this test, or in two", verb)
				continue
			}
			if has {
				notFound(t, verb+" of "+whose, srv.as(srv.mine, verb, params))
			}
		}
	}
	check("another program")
	if err := srv.Auth.Programs.Remove(root, srv.theirs.id); err != nil {
		t.Fatal(err)
	}
	check("a program that is gone")
	srv.set(srv.omid, func(u map[string]any) { delete(u, "program") })
	check("the server")
	if len(srv.asked) != 0 || len(srv.engine.ended) != 0 {
		t.Errorf("darban was asked %v, sessions ended %v", srv.asked, srv.engine.ended)
	}
	if resp := srv.as(srv.mine, "users.assign", on("")); resp.Code != code(t, "program_not_allowed") {
		t.Errorf("a service says whose a user is: %+v", resp)
	}
	var page v1.UsersPage
	result(t, srv.as(srv.mine, "users.list", fmt.Sprintf(`{"program":%q}`, srv.theirs.id)), &page)
	if page.Total != 0 || len(page.Users) != 0 {
		t.Errorf("the users of another, by its ID: %+v", page)
	}
	result(t, srv.as(srv.mine, "users.list", `{}`), &page)
	if page.Total != 1 || page.Pages != 1 || len(page.Users) != 1 || page.Users[0].ID != srv.sara {
		t.Errorf("the users of the service: %+v", page)
	}
	result(t, srv.as(srv.owner, "users.list", `{}`), &page)
	if page.Total != 2 || len(page.Users) != 2 {
		t.Errorf("the users of the owner: %+v", page)
	}
}

// Two programs, and a person, have their request IDs apart.
func TestARequestIDIsOfItsProgram(t *testing.T) {
	f := newFixture(t)
	generous(t)
	calls := f.stubs()
	shop, bot := f.service("Shop", identity.ReachOwn), f.service("Bot", identity.ReachOwn)
	for _, m := range []member{shop, shop, bot, f.owner, bot} {
		if resp := f.withID(m, "users.suspend", "one", `{"user":"u"}`); resp.Status != v1.StatusOK {
			t.Errorf("%+v", resp)
		}
	}
	if calls["users.suspend"] != 3 {
		t.Errorf("the handler ran %d times, want once for each", calls["users.suspend"])
	}
}

// A change of a program through the interface writes authorized_keys of darban-api again. When that fails the change
// holds, and the response is partial with the part ssh, which says the SSH keys still sign in (N30-13).
func TestAKeyFileNotWrittenIsPartial(t *testing.T) {
	f := newFixture(t)
	generous(t)
	store := f.Auth.Programs
	store.AuthorizedKeys = filepath.Join(t.TempDir(), ".ssh", "authorized_keys")
	os.MkdirAll(filepath.Dir(store.AuthorizedKeys), 0o750)
	shop, _, err := store.Add(root, programs.New{Name: "Shop", Kind: identity.Service, Scopes: []identity.Scope{identity.ScopeRead},
		Reach: identity.ReachOwn})
	if err != nil {
		t.Fatal(err)
	}
	// The wire format of an ed25519 key: its type and its 32 bytes, each after its length.
	blob := append(append([]byte{0, 0, 0, 11}, "ssh-ed25519"...), append([]byte{0, 0, 0, 32}, bytes.Repeat([]byte{7}, 32)...)...)
	key := "ssh-ed25519 " + base64.StdEncoding.EncodeToString(blob) + " shop\n"
	if _, _, err := store.AddSSHKey(root, shop.ID, key); err != nil {
		t.Fatal(err)
	}
	data, _ := os.ReadFile(store.AuthorizedKeys)
	if !strings.Contains(string(data), "program:"+shop.ID) {
		t.Fatalf("authorized_keys: %s", data)
	}
	ref := fmt.Sprintf(`{"program":%q}`, shop.ID)
	var got v1.Program
	result(t, f.as(f.owner, "programs.disable", ref), &got)
	data, _ = os.ReadFile(store.AuthorizedKeys)
	if strings.Contains(string(data), "program:"+shop.ID) {
		t.Errorf("the key of a disabled program is still in authorized_keys: %s", data)
	}
	os.Remove(store.AuthorizedKeys)
	os.Mkdir(store.AuthorizedKeys, 0o700)
	resp := f.as(f.owner, "programs.enable", ref)
	if resp.Status != v1.StatusPartial || len(resp.Partial) != 1 || resp.Partial[0].What != partSSH ||
		!strings.Contains(resp.Partial[0].Detail, "still sign in") {
		t.Errorf("enable with a key file that cannot be written: %+v", resp)
	}
	if now, _ := store.Find(shop.ID); now.Disabled {
		t.Error("the change was not kept")
	}
}
