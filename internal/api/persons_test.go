//go:build linux

package api

import (
	"crypto/hmac"
	"crypto/sha1"
	"encoding/base32"
	"encoding/binary"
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
)

// Passwords that may be set, neither the fixture's, and one the core refuses as common.
const (
	otherPassword  = "amber lantern 7 field"
	thirdPassword  = "copper window 9 tide"
	commonPassword = "qwertyuiop1"
)

// again is a request of m with the password sent again when the verb needs it, after it was refused without.
func (f *fixture) again(m member, verb, id, params string) v1.Response {
	f.t.Helper()
	req := v1.Request{Verb: verb, RequestID: id, Params: json.RawMessage(params)}
	if identity.NeedsRecheck(verb) {
		refused(f.t, verb+" without the password again", f.by(m, req), "reauth_required")
		req.Recheck = &v1.Recheck{Password: password}
	}
	return f.by(m, req)
}

// noFile fails when a file of the frame, or one beside the identity directory, holds one of the secrets.
func (f *fixture) noFile(secrets ...string) {
	f.t.Helper()
	for _, dir := range []string{f.Dir, filepath.Dir(f.Identity.Path)} {
		for path, text := range files(f.t, dir) {
			for _, secret := range secrets {
				if strings.Contains(text, secret) {
					f.t.Errorf("%s holds a secret", filepath.Base(path))
				}
			}
		}
	}
}

// The owner's verbs of persons, through a console. A code is in the answer that makes it and nowhere else; a change of a
// person ends their sessions; the last owner and the caller's own role stay.
func TestTheVerbsOfPersons(t *testing.T) {
	f := newFixture(t)
	generous(t)
	add := `{"name":"Reza","role":"operator","setup_code":true}`
	var made v1.PersonAdded
	shaped(t, "persons.add", f.again(f.owner, "persons.add", "add-1", add), &made)
	reza := made.Person
	if reza.Name != "Reza" || reza.Role != v1.RoleOperator || reza.Origin != origin || reza.HasPassword || made.Setup == nil ||
		len(made.Setup.Code) < 16 || made.Setup.Expires <= f.now.Unix() {
		t.Fatalf("persons.add: %+v", made)
	}
	refused(t, "a retry of persons.add", f.by(f.owner, v1.Request{Verb: "persons.add", RequestID: "add-1",
		Params: json.RawMessage(add), Recheck: &v1.Recheck{Password: password}}), "request_id_used")
	f.noFile(made.Setup.Code)

	var g v1.Granted
	result(t, f.send(Socket, v1.Request{Verb: "auth.setup", Params: json.RawMessage(fmt.Sprintf(
		`{"code":%q,"password":%q,"channel":"local","address":%q}`, made.Setup.Code, password, home))}), &g)
	signed := member{id: g.Person, token: g.Token, key: f.console.key}
	if g.Person != reza.ID {
		t.Errorf("the code signed in %s, not %s", g.Person, reza.ID)
	}

	for who, m := range map[string]member{"the owner": f.owner, "an operator": signed} {
		var list v1.Persons
		shaped(t, "persons.list", f.as(m, "persons.list", `{}`), &list)
		if len(list.Persons) != 2 {
			t.Errorf("persons.list of %s: %+v", who, list)
		}
	}
	ref := func(id string, version uint64, rest string) string {
		return fmt.Sprintf(`{"person":%q,"if_version":%d%s}`, id, version, rest)
	}
	// An operator reads the persons and changes none; a viewer does not read them.
	refused(t, "persons.disable of an operator", f.as(signed, "persons.disable", ref(f.owner.id, 0, "")), "role_forbidden")
	viewer := f.add(identity.Viewer)
	refused(t, "persons.list of a viewer", f.as(viewer, "persons.list", `{}`), "role_forbidden")
	refused(t, "persons.get of a viewer", f.as(viewer, "persons.get", ref(reza.ID, 0, "")), "role_forbidden")
	var now, next v1.Person
	shaped(t, "persons.get", f.as(f.owner, "persons.get", ref(reza.ID, 0, "")), &now)
	if !now.HasPassword || now.ID != reza.ID {
		t.Errorf("persons.get: %+v", now)
	}
	old := now.Version
	refused(t, "persons.get at a version that is not now", f.as(f.owner, "persons.get", ref(reza.ID, old+1, "")), "conflict")
	refused(t, "persons.set_role to no role", f.again(f.owner, "persons.set_role", "", ref(reza.ID, 0, `,"role":"king"`)), "invalid")
	shaped(t, "persons.set_role", f.again(f.owner, "persons.set_role", "", ref(reza.ID, old, `,"role":"viewer"`)), &next)
	if next.Role != v1.RoleViewer || next.Version != old+1 {
		t.Errorf("persons.set_role: %+v", next)
	}
	refused(t, "a session from before the role", f.as(signed, "whoami", `{}`), "session_expired")
	refused(t, "persons.set_role by the second who saw the version",
		f.again(f.owner, "persons.set_role", "", ref(reza.ID, old, `,"role":"operator"`)), "conflict")
	refused(t, "persons.disable at an old version", f.as(f.owner, "persons.disable", ref(reza.ID, old, "")), "conflict")
	refused(t, "persons.remove at an old version", f.again(f.owner, "persons.remove", "", ref(reza.ID, old, "")), "conflict")
	shaped(t, "persons.disable", f.as(f.owner, "persons.disable", ref(reza.ID, old+1, "")), &next)
	if !next.Disabled {
		t.Errorf("persons.disable: %+v", next)
	}
	refused(t, "persons.enable without the password again", f.as(f.owner, "persons.enable", ref(reza.ID, 0, "")), "reauth_required")
	shaped(t, "persons.enable", f.again(f.owner, "persons.enable", "", ref(reza.ID, next.Version, "")), &next)
	if next.Disabled || !next.HasPassword || next.Version != old+3 {
		t.Errorf("persons.enable: %+v", next)
	}

	refused(t, "the owner's own role", f.again(f.owner, "persons.set_role", "", ref(f.owner.id, 0, `,"role":"viewer"`)), "own_role")
	refused(t, "disabling the last owner", f.as(f.owner, "persons.disable", ref(f.owner.id, 0, "")), "last_owner")
	refused(t, "removing the last owner", f.again(f.owner, "persons.remove", "", ref(f.owner.id, 0, "")), "last_owner")

	var gone v1.Removed
	shaped(t, "persons.remove", f.again(f.owner, "persons.remove", "", ref(reza.ID, 0, "")), &gone)
	if gone.ID != reza.ID {
		t.Errorf("persons.remove: %+v", gone)
	}
	for verb, rest := range map[string]string{"persons.get": "", "persons.disable": "", "persons.enable": "", "persons.remove": "", "persons.set_role": `,"role":"viewer"`} {
		notFound(t, verb+" of a person who is gone", f.again(f.owner, verb, "", ref(reza.ID, 0, rest)))
	}
}

// Root's verbs of persons: an owner with a password or a code, and the way back in. A password is in no file, the audit
// among them, and in no refusal.
func TestRootsVerbsOfPersons(t *testing.T) {
	f := newFixture(t)
	generous(t)
	ask := func(verb, id, params string) v1.Response {
		return f.send(Sudo, v1.Request{Verb: verb, RequestID: id, Params: json.RawMessage(params)})
	}
	var made, typed v1.PersonAdded
	byCode := `{"name":"Second","setup_code":true}`
	shaped(t, "persons.add_owner", ask("persons.add_owner", "own-1", byCode), &made)
	if made.Person.Role != v1.RoleOwner || made.Setup == nil || made.Person.HasPassword {
		t.Fatalf("an owner with a code: %+v", made)
	}
	refused(t, "a retry of persons.add_owner", ask("persons.add_owner", "own-1", byCode), "request_id_used")
	result(t, ask("persons.add_owner", "own-2", fmt.Sprintf(`{"name":"Third","password":%q}`, otherPassword)), &typed)
	if typed.Setup != nil || !typed.Person.HasPassword {
		t.Errorf("an owner with a password: %+v", typed)
	}
	for params, want := range map[string]string{
		`{"name":"Fourth"}`: "invalid",
		fmt.Sprintf(`{"name":"Fourth","setup_code":true,"password":%q}`, otherPassword): "invalid",
		fmt.Sprintf(`{"name":"Fourth","password":%q}`, commonPassword):                  "weak_password",
	} {
		resp := ask("persons.add_owner", "", params)
		refused(t, "an owner that is "+want, resp, want)
		if strings.Contains(resp.Detail, commonPassword) || strings.Contains(resp.Detail, otherPassword) {
			t.Errorf("the refusal repeats the password: %s", resp.Detail)
		}
	}

	nobody := strings.Repeat("f", 32)
	reset := func(id, password string) v1.Response {
		return ask("persons.reset_password", "", fmt.Sprintf(`{"person":%q,"password":%q}`, id, password))
	}
	var done v1.Done
	shaped(t, "persons.reset_password", reset(f.owner.id, thirdPassword), &done)
	refused(t, "the session from before the reset", f.as(f.owner, "whoami", `{}`), "session_expired")
	if _, err := f.Auth.Login(auth.Login{Person: f.owner.id, Password: thirdPassword, Channel: auth.Local, Address: home,
		Program: f.console.id}); err != nil {
		t.Errorf("the new password: %v", err)
	}
	refused(t, "a common password", reset(f.owner.id, commonPassword), "weak_password")
	notFound(t, "a password of nobody", reset(nobody, thirdPassword))

	var p v1.Person
	shaped(t, "persons.reset_2fa", ask("persons.reset_2fa", "", fmt.Sprintf(`{"person":%q}`, f.owner.id)), &p)
	if p.ID != f.owner.id || p.TOTP {
		t.Errorf("persons.reset_2fa: %+v", p)
	}
	refused(t, "persons.reset_2fa at an old version",
		ask("persons.reset_2fa", "", fmt.Sprintf(`{"person":%q,"if_version":1}`, f.owner.id)), "conflict")
	notFound(t, "the TOTP of nobody", ask("persons.reset_2fa", "", fmt.Sprintf(`{"person":%q}`, nobody)))
	refused(t, "persons.add of root", ask("persons.add", "", `{"name":"X","role":"viewer"}`), "role_forbidden")
	f.noFile(made.Setup.Code, otherPassword, thirdPassword, commonPassword)
}

// The origin of a person is the server, whose ID is kept beside the identity directory.
func TestAPersonsOriginIsTheServer(t *testing.T) {
	dir := t.TempDir()
	const id = "fedcba9876543210fedcba9876543210"
	if err := os.WriteFile(filepath.Join(dir, "server-id"), []byte(id+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	s := New(filepath.Join(dir, "api"), filepath.Join(dir, "identity.json"), filepath.Join(dir, "jobs"))
	var made v1.PersonAdded
	result(t, s.Serve(Sudo, []byte(`{"verb":"persons.add_owner","params":{"name":"Owner","setup_code":true}}`)), &made)
	if made.Person.Origin != id {
		t.Errorf("the origin: %+v", made.Person)
	}
}

// A change that is saved, and after which the sessions could not be ended, is partial, never failed.
func TestAPersonChangedWithTheirSessionsLeft(t *testing.T) {
	f := newFixture(t)
	generous(t)
	path := filepath.Join(f.Auth.Dir, auth.SessionsFile)
	if err := os.WriteFile(path, []byte("{"), 0o600); err != nil {
		t.Fatal(err)
	}
	for verb, rest := range map[string]string{"persons.reset_password": fmt.Sprintf(`,"password":%q`, otherPassword), "persons.reset_2fa": ""} {
		resp := f.send(Sudo, v1.Request{Verb: verb, Params: json.RawMessage(fmt.Sprintf(`{"person":%q%s}`, f.owner.id, rest))})
		if resp.Status != v1.StatusPartial || len(resp.Partial) != 1 || resp.Partial[0].What != partSession || resp.Partial[0].ID != f.owner.id {
			t.Errorf("%s: %+v", verb, resp)
		}
	}
	if now, err := os.ReadFile(path); err != nil || string(now) != "{" {
		t.Errorf("the sessions were written over: %s, %v", now, err)
	}
}

// codeAt is the code of a TOTP secret at a time (RFC 6238), as the person's device computes it.
func codeAt(t *testing.T, secret string, at time.Time) string {
	t.Helper()
	key, err := base32.StdEncoding.WithPadding(base32.NoPadding).DecodeString(secret)
	if err != nil {
		t.Fatal(err)
	}
	mac := hmac.New(sha1.New, key)
	binary.Write(mac, binary.BigEndian, uint64(at.Unix()/30))
	sum := mac.Sum(nil)
	offset := sum[len(sum)-1] & 0xf
	return fmt.Sprintf("%06d", binary.BigEndian.Uint32(sum[offset:])&0x7fffffff%1_000_000)
}

// failures are the wrong attempts counted at each account and each address of the local channel.
func (f *fixture) failures() (accounts, addresses []int) {
	f.t.Helper()
	data, err := os.ReadFile(filepath.Join(f.Auth.Dir, "attempts-local.json"))
	if err != nil {
		f.t.Fatal(err)
	}
	var kept struct {
		Accounts, Addresses []struct{ Failures int }
	}
	if err := json.Unmarshal(data, &kept); err != nil {
		f.t.Fatal(err)
	}
	for _, a := range kept.Accounts {
		accounts = append(accounts, a.Failures)
	}
	for _, a := range kept.Addresses {
		addresses = append(addresses, a.Failures)
	}
	return accounts, addresses
}

// With TOTP on, the three verbs that take the password again work with one code, which a second check would refuse, and a
// wrong password is one wrong attempt: the password and the code are checked once for a request.
func TestThePasswordAndTheCodeAreCheckedOnce(t *testing.T) {
	for _, c := range []struct {
		verb, params string
		// ends is whether the verb ends the other sessions of the person.
		ends bool
	}{
		{"account.password", fmt.Sprintf(`{"new_password":%q}`, otherPassword), true},
		{"account.totp_enroll", `{}`, false},
		{"account.totp_disable", `{}`, true},
	} {
		t.Run(c.verb, func(t *testing.T) {
			f := newFixture(t)
			generous(t)
			ask := func(verb, params string, recheck *v1.Recheck) v1.Response {
				return f.by(f.owner, v1.Request{Verb: verb, Params: json.RawMessage(params), Recheck: recheck})
			}
			// Each step is at a time of its own, so each has a code that was not used.
			later := func() { f.now = f.now.Add(auth.LongestWait) }
			var first v1.Enrolment
			shaped(t, "account.totp_enroll", ask("account.totp_enroll", `{}`, &v1.Recheck{Password: password}), &first)
			if first.Secret == "" || !strings.Contains(first.URI, first.Secret) {
				t.Errorf("the enrolment: %+v", first)
			}
			var done v1.Done
			shaped(t, "account.totp_confirm", ask("account.totp_confirm", fmt.Sprintf(`{"code":%q}`, codeAt(t, first.Secret, f.now)), nil), &done)
			later()
			g, err := f.Auth.Login(auth.Login{Person: f.owner.id, Password: password, Code: codeAt(t, first.Secret, f.now),
				Channel: auth.Local, Address: home, Program: f.console.id})
			if err != nil {
				t.Fatal(err)
			}
			other := member{id: g.Person, token: g.Token, key: f.console.key}

			later()
			refused(t, "without the password", ask(c.verb, c.params, nil), "reauth_required")
			refused(t, "a wrong password", ask(c.verb, c.params,
				&v1.Recheck{Password: thirdPassword, Code: codeAt(t, first.Secret, f.now)}), "bad_credentials")
			if accounts, addresses := f.failures(); !slices.Equal(accounts, []int{1}) || !slices.Equal(addresses, []int{1}) {
				t.Errorf("one wrong password counted %v at the account, %v at the address", accounts, addresses)
			}
			later()
			refused(t, "without the code", ask(c.verb, c.params, &v1.Recheck{Password: password}), "code_required")
			later()
			right := &v1.Recheck{Password: password, Code: codeAt(t, first.Secret, f.now)}
			if resp := ask(c.verb, c.params, right); resp.Status != v1.StatusOK {
				t.Fatalf("with the password and a code: %+v", resp)
			}
			if resp := f.as(f.owner, "whoami", `{}`); resp.Status != v1.StatusOK {
				t.Errorf("the session that asked: %+v", resp)
			}
			if resp := f.as(other, "whoami", `{}`); (resp.Status != v1.StatusOK) != c.ends {
				t.Errorf("another session: %+v", resp)
			}
			f.noFile(otherPassword, thirdPassword)
			if !c.ends {
				refused(t, "the same code again", ask(c.verb, c.params, right), "bad_credentials")
				return
			}
			later()
			login := auth.Login{Person: f.owner.id, Password: password, Channel: auth.Local, Address: home, Program: f.console.id}
			if c.verb == "account.password" {
				login.Password, login.Code = otherPassword, codeAt(t, first.Secret, f.now)
			}
			if _, err := f.Auth.Login(login); err != nil {
				t.Errorf("signing in after it: %v", err)
			}
		})
	}
}

// The person's own account: its sessions, the end of one or of the others, never of another person's, and the refusals of
// a new password and a first code.
func TestTheSessionsOfTheAccount(t *testing.T) {
	f := newFixture(t)
	generous(t)
	second, third := f.signIn(f.owner, f.console), f.signIn(f.owner, f.console)
	viewer := f.add(identity.Viewer)
	f.now = f.now.Add(time.Second)
	sessions := func(m member) []v1.AccountSession {
		t.Helper()
		var list v1.AccountSessions
		shaped(t, "account.sessions", f.as(m, "account.sessions", `{}`), &list)
		return list.Sessions
	}
	mine, theirs := sessions(f.owner), sessions(viewer)
	if len(mine) != 3 || !mine[0].Current || mine[0].Channel != v1.ChannelLocal || mine[0].Address != home || len(theirs) != 1 {
		t.Fatalf("the sessions: %+v, the viewer's: %+v", mine, theirs)
	}
	for _, bad := range []string{`{}`, fmt.Sprintf(`{"session":%q,"others":true}`, mine[1].ID)} {
		refused(t, bad, f.as(f.owner, "account.sessions_end", bad), "invalid")
	}
	notFound(t, "another person's session", f.as(f.owner, "account.sessions_end", fmt.Sprintf(`{"session":%q}`, theirs[0].ID)))
	var ended v1.Ended
	shaped(t, "account.sessions_end", f.as(f.owner, "account.sessions_end", fmt.Sprintf(`{"session":%q}`, mine[1].ID)), &ended)
	if ended.Ended != 1 || len(sessions(f.owner)) != 2 {
		t.Errorf("one ended: %+v", ended)
	}
	ended = v1.Ended{}
	result(t, f.as(f.owner, "account.sessions_end", `{"others":true}`), &ended)
	if left := sessions(f.owner); ended.Ended != 1 || len(left) != 1 || !left[0].Current {
		t.Errorf("the others ended: %+v, left %+v", ended, left)
	}
	for _, m := range []member{second, third} {
		refused(t, "an ended session", f.as(m, "whoami", `{}`), "session_expired")
	}
	if len(sessions(viewer)) != 1 {
		t.Error("another person's session ended")
	}

	refused(t, "a code with no secret that waits", f.as(f.owner, "account.totp_confirm", `{"code":"123456"}`), "invalid")
	refused(t, "a common new password", f.again(f.owner, "account.password", "",
		fmt.Sprintf(`{"new_password":%q}`, commonPassword)), "weak_password")
	var done v1.Done
	shaped(t, "account.password", f.again(f.owner, "account.password", "", fmt.Sprintf(`{"new_password":%q}`, otherPassword)), &done)
	shaped(t, "account.totp_disable", f.by(f.owner, v1.Request{Verb: "account.totp_disable",
		Recheck: &v1.Recheck{Password: otherPassword}}), &done)
}

// A change of a person or a program that the disk did not confirm is partial, with the part outcome, and holds its result: a
// code, a key and a session are given only once. A sign-in goes on.
func TestPersonsAndProgramsOnADiskThatDoesNotConfirm(t *testing.T) {
	f := newFixture(t)
	generous(t)
	defer broken(filepath.Dir(f.Identity.Path))()
	doubted := func(what string, resp v1.Response, to any) {
		t.Helper()
		if resp.Status != v1.StatusPartial || len(resp.Partial) != 1 || resp.Partial[0].What != partOutcome {
			t.Fatalf("%s: %+v", what, resp)
		}
		result(t, resp, to)
	}
	var made v1.PersonAdded
	doubted("persons.add", f.again(f.owner, "persons.add", "", `{"name":"Reza","role":"operator","setup_code":true}`), &made)
	if made.Setup == nil || made.Person.ID == "" {
		t.Fatalf("no code: %+v", made)
	}
	var g v1.Granted
	doubted("auth.setup", f.send(Socket, v1.Request{Verb: "auth.setup", Params: json.RawMessage(fmt.Sprintf(
		`{"code":%q,"password":%q,"channel":"local","address":%q}`, made.Setup.Code, password, home))}), &g)
	if g.Token == "" {
		t.Errorf("no session: %+v", g)
	}
	if resp := f.send(Socket, v1.Request{Verb: "auth.login", Params: json.RawMessage(fmt.Sprintf(
		`{"person":%q,"password":%q,"channel":"local","address":%q}`, made.Person.ID, password, home))}); resp.Status != v1.StatusOK {
		t.Errorf("auth.login: %+v", resp)
	}
	var p v1.Person
	doubted("persons.disable", f.again(f.owner, "persons.disable", "", fmt.Sprintf(`{"person":%q}`, made.Person.ID)), &p)
	if !p.Disabled {
		t.Errorf("persons.disable: %+v", p)
	}
	var keyed v1.ProgramKeyed
	doubted("programs.add", f.again(f.owner, "programs.add", "", `{"name":"Shop","kind":"service","scopes":["read"],"reach":"own"}`), &keyed)
	if keyed.Key == "" {
		t.Errorf("no key: %+v", keyed)
	}
}
