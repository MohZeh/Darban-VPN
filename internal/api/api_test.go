package api

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	v1 "github.com/MohZeh/Darban-VPN/v2/api/v1"
	"github.com/MohZeh/Darban-VPN/v2/internal/auth"
	"github.com/MohZeh/Darban-VPN/v2/internal/identity"
	"github.com/MohZeh/Darban-VPN/v2/internal/programs"
	"github.com/MohZeh/Darban-VPN/v2/internal/strictjson"
)

const (
	origin   = "0123456789abcdef0123456789abcdef"
	password = "violet staple 4 river"
	home     = "127.0.0.1"
)

func TestMain(m *testing.M) {
	identity.HashWorkForTests(1000)
	os.Exit(m.Run())
}

// fixture is the frame in a folder of its own, with a clock the test moves, a console with every scope, and an owner signed
// in through it.
type fixture struct {
	*Service
	t       *testing.T
	now     time.Time
	console member
	owner   member
}

// member is who asks through the socket. A person of the fixture: their ID, their session and the key of the console it was
// opened through. Or a program itself: its ID and its key, and no session.
type member struct {
	id    string
	token string
	key   string
}

func newFixture(t *testing.T) *fixture {
	t.Helper()
	dir := t.TempDir()
	f := &fixture{t: t, now: time.Unix(1_800_000_000, 0)}
	f.Service = New(filepath.Join(dir, "api"), filepath.Join(dir, "varlib", "identity.json"), filepath.Join(dir, "jobs"))
	clock := func() time.Time { return f.now }
	f.Now, f.Auth.Now = clock, clock
	f.Jobs.Now = func() int64 { return f.now.Unix() }
	f.Identity.Origin = func() (string, error) { return origin, nil }
	f.AuditFailed = func(err error) { t.Errorf("audit: %v", err) }
	_, code, err := f.Identity.AddOwner(identity.Request{Channel: identity.Root}, "Owner", "", true)
	if err != nil {
		t.Fatal(err)
	}
	f.console = f.program(programs.New{Name: "Web", Kind: identity.Console, Scopes: identity.Scopes})
	f.owner = f.signUp(code.Code, f.console)
	return f
}

// program is a program root makes: its ID and its key.
func (f *fixture) program(in programs.New) member {
	f.t.Helper()
	p, key, err := f.Auth.Programs.Add(identity.Request{Channel: identity.Root}, in)
	if err != nil {
		f.t.Fatal(err)
	}
	return member{id: p.ID, key: key}
}

// service is a service with a reach and scopes, every one when none is named.
func (f *fixture) service(name string, reach identity.Reach, scopes ...identity.Scope) member {
	f.t.Helper()
	if len(scopes) == 0 {
		scopes = identity.Scopes
	}
	return f.program(programs.New{Name: name, Kind: identity.Service, Scopes: scopes, Reach: reach})
}

// signUp is the person of a one-time code, signed in through a console.
func (f *fixture) signUp(code string, console member) member {
	f.t.Helper()
	g, err := f.Auth.Setup(auth.Setup{Code: code, Password: password, Channel: auth.Local, Address: home, Program: console.id})
	if err != nil {
		f.t.Fatal(err)
	}
	return member{id: g.Person, token: g.Token, key: console.key}
}

// signIn is a person signed in once more, through another console.
func (f *fixture) signIn(m, console member) member {
	f.t.Helper()
	g, err := f.Auth.Login(auth.Login{Person: m.id, Password: password, Channel: auth.Local, Address: home, Program: console.id})
	if err != nil {
		f.t.Fatal(err)
	}
	return member{id: g.Person, token: g.Token, key: console.key}
}

// add is one more person of role, added by the owner, signed in through a console.
func (f *fixture) add(role identity.Role) member {
	f.t.Helper()
	by := identity.Request{Channel: identity.ByPerson, Actor: identity.Actor{Person: f.owner.id}, Rechecked: true}
	_, code, err := f.Identity.Add(by, identity.NewPerson{Name: "A new " + string(role), Role: role, SetupCode: true})
	if err != nil {
		f.t.Fatal(err)
	}
	return f.signUp(code.Code, f.console)
}

// generous lifts the rate limits for a test that sends many requests at one time.
func generous(t testing.TB) {
	t.Helper()
	savedCaller, savedService, savedWrong, savedPersons := callerRate, serviceRate, wrongKeyRate, personRates
	callerRate = rate{Burst: 1e9, PerSecond: 1e9}
	serviceRate, wrongKeyRate = callerRate, callerRate
	personRates = map[identity.Role]rate{}
	for r := range savedPersons {
		personRates[r] = callerRate
	}
	t.Cleanup(func() {
		callerRate, serviceRate, wrongKeyRate, personRates = savedCaller, savedService, savedWrong, savedPersons
	})
}

// send gives the frame one request. One of the socket that names no program is the fixture's console's.
func (f *fixture) send(way Way, req v1.Request) v1.Response {
	f.t.Helper()
	if req.Params == nil {
		req.Params = json.RawMessage(`{}`)
	}
	if way == Socket && req.Program == nil {
		req.Program = &v1.ProgramKey{Key: f.console.key}
	}
	body, err := json.Marshal(req)
	if err != nil {
		f.t.Fatal(err)
	}
	return f.Serve(way, body)
}

// session is the session of a person; a program itself has none.
func session(m member) *v1.Session {
	if m.token == "" {
		return nil
	}
	return &v1.Session{Token: m.token, Channel: v1.ChannelLocal, Address: home}
}

func (f *fixture) as(m member, verb, params string) v1.Response {
	f.t.Helper()
	return f.by(m, v1.Request{Verb: verb, Params: json.RawMessage(params)})
}

// by gives the frame a request of m, over the socket.
func (f *fixture) by(m member, req v1.Request) v1.Response {
	f.t.Helper()
	req.Session = session(m)
	if m.key != "" {
		req.Program = &v1.ProgramKey{Key: m.key}
	}
	return f.send(Socket, req)
}

// head is how a raw body of the owner over the socket goes on after its verb: the console's key and the session.
func (f *fixture) head() string {
	return fmt.Sprintf(`"program":{"key":%q},"session":{"token":%q,"channel":"local","address":%q}`, f.console.key, f.owner.token, home)
}

// code is the code of a name of the table.
func code(t *testing.T, name string) string {
	t.Helper()
	e, ok := v1.ErrorByName(name)
	if !ok {
		t.Fatalf("no code %s", name)
	}
	return e.Code
}

// stub answers a verb with an empty result of its type, and counts its calls.
func stub(calls map[string]int) Handler {
	return func(s *Service, c *Call) (Outcome, error) {
		calls[c.Verb.Name]++
		return Outcome{Result: c.Verb.Result()}, nil
	}
}

// example is a verb's example of api/v1/examples.
type example struct {
	Request  v1.Request  `json:"request"`
	Response v1.Response `json:"response"`
}

func readExample(t *testing.T, verb string) example {
	t.Helper()
	data, err := os.ReadFile(filepath.Join("..", "..", "api", "v1", "examples", verb+".json"))
	if err != nil {
		t.Fatal(err)
	}
	var e example
	if err := json.Unmarshal(data, &e); err != nil {
		t.Fatalf("%s: %v", verb, err)
	}
	return e
}

// A verb is marked built in internal/identity exactly when the frame has a handler for it: one that is built and has none
// would be not_available to every caller, and one with a handler that is not built is refused to all.
func TestEveryBuiltVerbHasAHandler(t *testing.T) {
	var missing, extra []string
	for _, name := range identity.Verbs() {
		if identity.Built(name) && handlers[name] == nil {
			missing = append(missing, name)
		}
	}
	for name := range handlers {
		if !identity.Built(name) {
			extra = append(extra, name)
		}
	}
	slices.Sort(extra)
	if len(missing) > 0 {
		t.Errorf("built in internal/identity, and without a handler: %s", strings.Join(missing, ", "))
	}
	if len(extra) > 0 {
		t.Errorf("with a handler, and not built in internal/identity: %s", strings.Join(extra, ", "))
	}
}

// The table of who asks × verb (G8b, G24): every verb of the table, asked by root, by each role through a console of every
// scope and through one without the scope admin, by a service of each reach, and by a service without each scope, with the
// params of its example, is answered as the one check of internal/identity says (its tests say what that is for every verb),
// and no refused request reaches a handler. The two verbs of signing in are never a service's.
func TestEveryRoleChannelAndVerb(t *testing.T) {
	f := newFixture(t)
	generous(t)
	// Every verb the core has built gets a handler that only counts: TestEveryBuiltVerbHasAHandler checks that it has a
	// real one. A verb that is not built is refused by the check itself.
	calls := map[string]int{}
	f.Handlers = map[string]Handler{}
	for _, name := range identity.Verbs() {
		if identity.Built(name) {
			f.Handlers[name] = stub(calls)
		}
	}

	type caller struct {
		name string
		req  identity.Request
		m    member
	}
	without := func(left identity.Scope) []identity.Scope {
		return slices.DeleteFunc(slices.Clone(identity.Scopes), func(s identity.Scope) bool { return s == left })
	}
	callers := []caller{{name: "root", req: identity.Request{Channel: identity.Root}}}
	small := f.program(programs.New{Name: "Small", Kind: identity.Console, Scopes: without(identity.ScopeAdmin)})
	for _, role := range []identity.Role{identity.Owner, identity.Operator, identity.Viewer} {
		m := f.add(role)
		for console, signed := range map[string]member{f.console.id: m, small.id: f.signIn(m, small)} {
			callers = append(callers, caller{fmt.Sprintf("person %s through %s", role, console),
				identity.Request{Channel: identity.ByPerson, Actor: identity.Actor{Person: m.id, Program: console}}, signed})
		}
	}
	service := func(name string, m member) {
		callers = append(callers, caller{"service " + name,
			identity.Request{Channel: identity.ByProgram, Actor: identity.Actor{Program: m.id}}, m})
	}
	service("own", f.service("own", identity.ReachOwn))
	service("all", f.service("all", identity.ReachAll))
	for _, left := range identity.Scopes {
		service("without "+string(left), f.service("no "+string(left), identity.ReachAll, without(left)...))
	}

	allowed := map[string]int{}
	cases := 0
	for _, verb := range identity.Verbs() {
		v, ok := v1.Lookup(verb)
		if !ok {
			t.Fatalf("%s is not in api/v1", verb)
		}
		params := readExample(t, verb).Request.Params
		for _, c := range callers {
			if c.req.Channel == identity.ByPerson && preSession[verb] {
				continue // TestSignInThroughAConsole
			}
			cases++
			want := ""
			if _, err := f.Identity.Check(c.req, verb); err != nil {
				want = failure(err, v.Area, "").Code
			}
			before := calls[verb]
			var resp v1.Response
			if c.req.Channel == identity.Root {
				resp = f.send(Sudo, v1.Request{Verb: verb, Params: params})
			} else {
				resp = f.as(c.m, verb, string(params))
			}
			ran := calls[verb] > before
			switch {
			case want == "" && (resp.Status != v1.StatusOK || !ran):
				t.Errorf("%s, %s: %+v, the handler ran: %v; want ok", c.name, verb, resp, ran)
			case want != "" && (resp.Code != want || ran):
				t.Errorf("%s, %s: %s %s (%s), the handler ran: %v; want %s", c.name, verb, resp.Error, resp.Code,
					resp.Detail, ran, want)
			case want == "":
				allowed[c.name]++
			}
		}
	}
	if cases < (len(identity.Verbs())-len(preSession))*len(callers) {
		t.Errorf("only %d cases", cases)
	}
	for _, c := range callers {
		if allowed[c.name] == 0 {
			t.Errorf("%s may use no verb at all", c.name)
		}
	}
}

// The console signs in through the frame without a session, and every other verb needs one.
func TestSignInThroughAConsole(t *testing.T) {
	f := newFixture(t)
	login := fmt.Sprintf(`{"person":%q,"password":%q,"channel":"local","address":%q}`, f.owner.id, password, home)
	resp := f.send(Socket, v1.Request{Verb: "auth.login", Params: json.RawMessage(login)})
	var g v1.Granted
	if resp.Status != v1.StatusOK || json.Unmarshal(resp.Result, &g) != nil || g.Person != f.owner.id || len(g.Token) != 64 {
		t.Fatalf("login: %+v", resp)
	}
	m := member{id: g.Person, token: g.Token, key: f.console.key}
	if resp := f.as(m, "whoami", `{}`); resp.Status != v1.StatusOK {
		t.Errorf("whoami with the new session: %+v", resp)
	}
	if resp := f.send(Socket, v1.Request{Verb: "auth.login", Session: session(m), Params: json.RawMessage(login)}); resp.Code != code(t, "bad_request") {
		t.Errorf("a login with a session: %+v", resp)
	}
	if resp := f.send(Socket, v1.Request{Verb: "whoami"}); resp.Code != code(t, "program_not_allowed") {
		t.Errorf("a verb without a session: %+v", resp)
	}
	wrong := strings.Replace(login, password, "amber lantern 7 field", 1)
	if resp := f.send(Socket, v1.Request{Verb: "auth.login", Params: json.RawMessage(wrong)}); resp.Code != code(t, "bad_credentials") {
		t.Errorf("a wrong password: %+v", resp)
	}
	if resp := f.as(m, "auth.logout", `{}`); resp.Status != v1.StatusOK {
		t.Errorf("logout: %+v", resp)
	}
	if resp := f.as(m, "whoami", `{}`); resp.Code != code(t, "session_expired") {
		t.Errorf("whoami after logout: %+v", resp)
	}
	if resp := f.as(member{token: strings.Repeat("ab", 32)}, "whoami", `{}`); resp.Code != code(t, "session_expired") {
		t.Errorf("a token of no session: %+v", resp)
	}
}

// The verbs that need the password again pass the check through a console only with it, checked by internal/auth:
// Request.Rechecked is set there, and never by the body (B4-09, item 7 of G8b).
func TestThePasswordAgain(t *testing.T) {
	f := newFixture(t)
	var seen []bool
	f.Handlers = map[string]Handler{"persons.add": func(s *Service, c *Call) (Outcome, error) {
		seen = append(seen, c.Request.Rechecked)
		return Outcome{Result: &v1.PersonAdded{}}, nil
	}, "whoami": whoami}
	params := `{"name":"Reza","role":"viewer","setup_code":true}`
	add := func(recheck *v1.Recheck) v1.Response {
		return f.send(Socket, v1.Request{Verb: "persons.add", Session: session(f.owner), Recheck: recheck, Params: json.RawMessage(params)})
	}
	if resp := add(nil); resp.Code != code(t, "reauth_required") {
		t.Errorf("without the password: %+v", resp)
	}
	if resp := add(&v1.Recheck{Password: "amber lantern 7 field"}); resp.Code != code(t, "bad_credentials") {
		t.Errorf("a wrong password: %+v", resp)
	}
	f.now = f.now.Add(auth.LongestWait)
	if resp := add(&v1.Recheck{Password: password}); resp.Status != v1.StatusOK {
		t.Errorf("with the password: %+v", resp)
	}
	if !slices.Equal(seen, []bool{true}) {
		t.Errorf("the handler ran %v", seen)
	}
	// A recheck with a verb that does not need it is refused before any hash.
	resp := f.send(Socket, v1.Request{Verb: "whoami", Session: session(f.owner), Recheck: &v1.Recheck{Password: password}})
	if resp.Code != code(t, "bad_request") {
		t.Errorf("a recheck with whoami: %+v", resp)
	}
	// "rechecked" in the body, at the top or in the params, in any case, is an unknown key.
	for _, body := range []string{
		fmt.Sprintf(`{"verb":"persons.add","rechecked":true,%s,"params":%s}`, f.head(), params),
		fmt.Sprintf(`{"verb":"persons.add",%s,"params":{"name":"Reza","role":"viewer","Rechecked":true}}`, f.head()),
	} {
		if resp := f.Serve(Socket, []byte(body)); resp.Code != code(t, "bad_request") {
			t.Errorf("%s: %+v", body, resp)
		}
	}
	if len(seen) != 1 {
		t.Errorf("the handler ran %v", seen)
	}
}

// What a call reaches, for a decision made by hand: with All everything, with Own only what the program made, and never
// what nobody made; without an access, or a program, nothing. A person reaches nothing as their own.
func TestWhatACallReaches(t *testing.T) {
	me, other := strings.Repeat("a", 32), strings.Repeat("b", 32)
	program, person := &identity.Program{ID: me}, &identity.Person{ID: me}
	for _, c := range []struct {
		name              string
		d                 identity.Decision
		me, other, nobody bool
	}{
		{"all", identity.Decision{Access: identity.All, Program: program}, true, true, true},
		{"own", identity.Decision{Access: identity.Own, Program: program}, true, false, false},
		{"own without a program", identity.Decision{Access: identity.Own}, false, false, false},
		{"own of a person", identity.Decision{Access: identity.Own, Person: person}, false, false, false},
		{"no access", identity.Decision{Program: program}, false, false, false},
	} {
		call := &Call{Decision: c.d}
		if call.Reaches(me) != c.me || call.Reaches(other) != c.other || call.Reaches("") != c.nobody {
			t.Errorf("%s: reaches its own %v, another's %v, nobody's %v", c.name, call.Reaches(me), call.Reaches(other), call.Reaches(""))
		}
	}
}

// H5: an object the caller does not own is not_found, never forbidden, and is not touched.
func TestAnObjectOfAnotherIsNotFound(t *testing.T) {
	f := newFixture(t)
	generous(t)
	mine, theirs := f.service("Mine", identity.ReachOwn), f.service("Theirs", identity.ReachOwn)
	owners := map[string]string{strings.Repeat("a", 32): mine.id, strings.Repeat("b", 32): theirs.id}
	touched := 0
	f.Handlers = map[string]Handler{"users.get": func(s *Service, c *Call) (Outcome, error) {
		user := c.Params.(*v1.UserRef).User
		if !c.Reaches(owners[user]) {
			return Outcome{}, identity.ErrNotFound
		}
		touched++
		return Outcome{Result: &v1.User{ID: user}, Target: user}, nil
	}}
	ask := func(m member, user string) v1.Response {
		return f.as(m, "users.get", fmt.Sprintf(`{"user":%q}`, user))
	}
	if resp := ask(mine, strings.Repeat("a", 32)); resp.Status != v1.StatusOK {
		t.Errorf("their own: %+v", resp)
	}
	if resp := ask(mine, strings.Repeat("b", 32)); resp.Error != v1.NotFound || resp.Code != "DRB-USER-204" {
		t.Errorf("another's: %+v", resp)
	}
	if resp := ask(f.owner, strings.Repeat("b", 32)); resp.Status != v1.StatusOK {
		t.Errorf("the owner reaches every one: %+v", resp)
	}
	if touched != 2 {
		t.Errorf("touched %d", touched)
	}
}

// H2: the frame refuses, before anything is decoded or done, a key it does not have, a key twice, and two keys that
// differ only in letter case, in the frame and in the params; and a body that is not one JSON document.
func TestTheParserRefusesBeforeDecoding(t *testing.T) {
	f := newFixture(t)
	calls := map[string]int{}
	f.Handlers = map[string]Handler{"whoami": stub(calls)}
	s := f.head()
	for _, body := range []string{
		``, `[]`, `null`, `{"verb":"whoami"}`, `{} {}`,
		`{"verb":"whoami",` + s + `,"params":{},"extra":1}`,
		`{"verb":"whoami","verb":"whoami",` + s + `,"params":{}}`,
		`{"verb":"whoami","Verb":"whoami",` + s + `,"params":{}}`,
		`{"VERB":"whoami",` + s + `,"params":{}}`,
		`{"verb":"whoami",` + s + `,"params":{"x":1}}`,
		`{"verb":"whoami",` + s + `,"params":[]}`,
		`{"verb":"whoami",` + s + `,"params":{},"request_id":"has space"}`,
		`{"verb":"whoami",` + s + `,"actor":{"id":5},"params":{}}`,
		"{\"verb\":\"who\xffami\"," + s + `,"params":{}}`,
	} {
		if resp := f.Serve(Socket, []byte(body)); resp.Code != code(t, "bad_request") && resp.Code != code(t, "unknown_verb") {
			t.Errorf("%q: %+v", body, resp)
		}
	}
	if calls["whoami"] != 0 {
		t.Errorf("a refused request reached the handler %d times", calls["whoami"])
	}
	if resp := f.Serve(Socket, []byte(`{"verb":"no.such",`+s+`,"params":{}}`)); resp.Code != code(t, "unknown_verb") {
		t.Errorf("an unknown verb: %+v", resp)
	}
	if resp := f.Serve(Socket, []byte(`{"verb":"whoami",`+s+`,"params":{}}`)); resp.Status != v1.StatusOK {
		t.Errorf("the request well formed: %+v", resp)
	}
}

// A request nested deeper than the parser allows is bad_request, whatever it is nested in.
func TestARequestNestedTooDeeplyIsRefused(t *testing.T) {
	f := newFixture(t)
	calls := f.stubs()
	const size = 1_000_000
	key := strings.Repeat("k", size/2)
	for name, params := range map[string]string{
		"arrays":     strings.Repeat("[", size/2) + strings.Repeat("]", size/2),
		"objects":    strings.Repeat(`{"a":`, size/6) + "1" + strings.Repeat("}", size/6),
		"a long key": `{"` + key + `":` + strings.Repeat(`{"a":`, size/12) + "1" + strings.Repeat("}", size/12) + "}",
	} {
		resp := f.Serve(Socket, []byte(`{"verb":"hello","params":`+params+`}`))
		if resp.Error != "bad_request" || !strings.Contains(resp.Detail, "nested deeper than 64 levels") || len(resp.Detail) > 200 {
			t.Errorf("%s: %s, %.200s", name, resp.Error, resp.Detail)
		}
	}
	if len(calls) != 0 {
		t.Errorf("a refused request reached a handler: %v", calls)
	}
}

// No request says who asks (#227): "actor" is a key the frame does not have, on every way in, whatever it holds.
func TestARequestThatNamesAnActorIsRefused(t *testing.T) {
	f := newFixture(t)
	calls := map[string]int{}
	f.Handlers = map[string]Handler{"whoami": stub(calls), "persons.list": stub(calls)}
	s := f.head() + ","
	for _, actor := range []string{`{"service":"x"}`, `{"person":"` + f.owner.id + `"}`, `{}`, `null`, `"root"`} {
		for way, body := range map[Way]string{
			Socket: `{"verb":"whoami",` + s + `"actor":` + actor + `,"params":{}}`,
			Sudo:   `{"verb":"persons.list","actor":` + actor + `,"params":{}}`,
		} {
			if resp := f.Serve(way, []byte(body)); resp.Code != code(t, "bad_request") {
				t.Errorf("%s, actor %s: %+v", way, actor, resp)
			}
		}
	}
	if len(calls) != 0 {
		t.Errorf("a refused request reached a handler: %v", calls)
	}
}

// hello and whoami list the verbs that are built and nothing of what left the core (#227): each is in the contract, and
// none is of a group a program of its own does now.
func TestNoRemovedVerbIsListed(t *testing.T) {
	f := newFixture(t)
	var hello v1.Hello
	var me v1.Me
	if resp := f.as(f.owner, "hello", `{}`); json.Unmarshal(resp.Result, &hello) != nil || len(hello.Verbs) == 0 {
		t.Fatalf("hello: %+v", resp)
	}
	if resp := f.as(f.owner, "whoami", `{}`); json.Unmarshal(resp.Result, &me) != nil || len(me.Verbs) == 0 {
		t.Fatalf("whoami: %+v", resp)
	}
	for _, verb := range slices.Concat(hello.Verbs, me.Verbs, identity.Verbs()) {
		if _, ok := v1.Lookup(verb); !ok {
			t.Errorf("%s is listed, and is not in the contract", verb)
		}
		group, _, _ := strings.Cut(verb, ".")
		if slices.Contains([]string{"agents", "buyers", "telegram"}, group) {
			t.Errorf("%s is listed: it left the core", verb)
		}
	}
}

// The real responses of the verbs the frame answers match their examples in api/v1/examples: the same status, a
// result of the verb's type read strictly, and the same keys.
func TestTheResponsesMatchTheExamples(t *testing.T) {
	f := newFixture(t)
	f.as(f.owner, "whoami", `{}`) // an entry for audit.list
	shop := f.service("Shop", identity.ReachOwn)
	for _, verb := range []string{"hello", "whoami", "audit.list", "jobs.list", "programs.list"} {
		e := readExample(t, verb)
		e.Request.Recheck, e.Request.RequestID = nil, ""
		m := f.owner
		if e.Request.Session == nil {
			m = shop // the example of a service
		}
		resp := f.by(m, e.Request)
		if resp.Status != e.Response.Status {
			t.Errorf("%s: %+v", verb, resp)
			continue
		}
		v, _ := v1.Lookup(verb)
		if err := strictjson.Decode(resp.Result, v.Result()); err != nil {
			t.Errorf("%s: the result is not of its type: %v", verb, err)
		}
		var got, want map[string]json.RawMessage
		json.Unmarshal(resp.Result, &got)
		json.Unmarshal(e.Response.Result, &want)
		for k := range want {
			if _, ok := got[k]; !ok {
				t.Errorf("%s: the example has %q, the response does not: %s", verb, k, resp.Result)
			}
		}
		for k := range got {
			if _, ok := want[k]; !ok {
				t.Errorf("%s: the response has %q, the example does not", verb, k)
			}
		}
	}
}
