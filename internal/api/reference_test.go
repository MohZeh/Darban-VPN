//go:build linux

package api

import (
	"fmt"
	"maps"
	"os"
	"slices"
	"strings"
	"testing"

	v1 "github.com/MohZeh/Darban-VPN/v2/api/v1"
	"github.com/MohZeh/Darban-VPN/v2/internal/identity"
	"github.com/MohZeh/Darban-VPN/v2/internal/users"
)

// #134: a reference goes to darban with the digest of the whole request, every profile in it. A request that made its user
// before is answered with them, and no further profile is added. It is partial while the user has had fewer profiles than
// it asks for, and one that was taken away since was made.
func TestACreateWithAReferenceThroughTheInterface(t *testing.T) {
	srv := newServer(t)
	srv.answer = doc("user create", "ok", 0, "null", made(srv.sara))
	params := `{"name":"Sara","duration":30,"profiles":[{"name":"Phone"},{"name":"Laptop"}],"reference":"r-1"}`
	var got v1.User
	result(t, srv.as(srv.mine, "users.create", params), &got)
	days := 30
	digest := users.CreateDigest(users.NewUser{Name: "Sara", Duration: &days}, []string{"Phone", "Laptop"})
	if len(srv.asked) != 2 || !slices.Equal(srv.asked[0], []string{"user", "create", "--json", "--caller", "program:" + srv.mine.id,
		"--days", "30", "--profile-name", "Phone", "--reference", "r-1", "--digest", digest, "--", "Sara"}) {
		t.Fatalf("what darban was asked: %q", srv.asked)
	}
	srv.asked = nil
	srv.answer = doc("user create", "ok", 0, "null", fmt.Sprintf(`{"kind":"user","fields":{"id":%q,"event":"again"}}`, srv.sara))
	// Another request_id, or none: the reference is enough. The first request stopped after its first profile.
	again := func(when, id string, status v1.Status, profiles int) {
		t.Helper()
		got = v1.User{}
		resp := srv.withID(srv.mine, "users.create", id, params)
		result(t, resp, &got)
		if resp.Status != status || got.ID != srv.sara || got.Program != srv.mine.id || len(got.Profiles) != profiles {
			t.Errorf("%s: %+v", when, resp)
		}
		if status == v1.StatusPartial && (len(resp.Partial) != 1 || resp.Partial[0].What != partProfile || resp.Partial[0].ID != srv.sara ||
			!strings.Contains(resp.Partial[0].Detail, "1 of the 2 profiles") || !strings.Contains(resp.Partial[0].Detail, "profiles.add")) {
			t.Errorf("%s: what is said to be left: %+v", when, resp.Partial)
		}
	}
	again("after a stop between the profiles", "", v1.StatusPartial, 1)
	again("the same with another request_id", "other", v1.StatusPartial, 1)
	// The second profile is made, and then revoked, and then removed: it was made, so nothing is left.
	second := func(status string, revoked int) {
		srv.set(srv.sara, func(u map[string]any) {
			first := u["profiles"].([]any)[0].(map[string]any)
			more := maps.Clone(first)
			more["id"], more["name"], more["status"] = "m4n7q2rk8x5zt9wb", "Laptop", status
			if revoked > 0 {
				more["revoked"] = revoked
			}
			u["profiles"] = []any{first, more}
		})
	}
	second(users.ProfileActive, 0)
	again("with every profile", "all", v1.StatusOK, 2)
	second(users.ProfileRevoked, 1796077800)
	again("with one revoked", "revoked", v1.StatusOK, 2)
	second(users.ProfileRemoved, 1796077800)
	again("with one removed", "removed", v1.StatusOK, 1)
	if len(srv.asked) != 5 || slices.ContainsFunc(srv.asked, func(a []string) bool { return a[0] != "user" || a[1] != "create" }) {
		t.Errorf("a profile was added on a retry: %q", srv.asked)
	}
	before := len(srv.asked)
	for verb, rest := range map[string]string{"users.create": `"name":"A"`, "users.add_days": fmt.Sprintf(`"user":%q,"days":5`, srv.sara),
		"users.add_volume": fmt.Sprintf(`"user":%q,"volume":5`, srv.sara)} {
		for _, bad := range []string{"a b", strings.Repeat("a", 65), "drbp_x"} {
			refused(t, verb+" with "+bad, srv.as(srv.mine, verb, fmt.Sprintf(`{%s,"reference":%q}`, rest, bad)), "invalid")
		}
	}
	if len(srv.asked) != before {
		t.Errorf("darban was asked for a refused reference: %q", srv.asked[before:])
	}
}

// A request on a user that was done before is answered before if_version and the limits of the verb, and darban is not
// asked. A new one goes to darban with its reference.
func TestAnAdditionWithAReferenceThroughTheInterface(t *testing.T) {
	srv := newServer(t)
	store := srv.Host.Users
	plan, err := store.CreatePlan(root, users.PlanValues{Name: "More", Kind: users.Addon, Volume: 5})
	if err != nil {
		t.Fatal(err)
	}
	srv.set(srv.sara, func(u map[string]any) { u["duration"], u["volume"] = 30, 1000 })
	by := identity.Request{Channel: identity.ByProgram, Actor: identity.Actor{Program: srv.mine.id}}
	if _, err := store.AddDays(by, srv.sara, 5, "r-days"); err != nil {
		t.Fatal(err)
	}
	if _, err := store.AddVolume(by, srv.sara, 500, "r-bytes"); err != nil {
		t.Fatal(err)
	}
	if _, err := store.Addon(by, srv.sara, plan.ID, nil, "r-addon"); err != nil {
		t.Fatal(err)
	}
	srv.set(srv.sara, func(u map[string]any) { u["duration"], u["volume"] = 0, 0 })
	for _, c := range []struct{ verb, field, other, reference string }{
		{"users.add_days", `"days":5`, `"days":6`, "r-days"},
		{"users.add_volume", `"volume":500`, `"volume":501`, "r-bytes"},
		{"users.addon", fmt.Sprintf(`"plan":%q`, plan.ID), fmt.Sprintf(`"plan":%q`, strings.Repeat("9", 32)), "r-addon"},
	} {
		on := func(user, field, reference string) string {
			return fmt.Sprintf(`{"user":%q,"if_version":1,%s,"reference":%q}`, user, field, reference)
		}
		resp := srv.as(srv.mine, c.verb, on(srv.sara, c.field, c.reference))
		var got v1.User
		result(t, resp, &got)
		if resp.Status != v1.StatusOK || got.ID != srv.sara || got.Duration != 0 {
			t.Errorf("%s done before: %+v", c.verb, resp)
		}
		refused(t, c.verb+" with other params", srv.as(srv.mine, c.verb, on(srv.sara, c.other, c.reference)), "reference_used")
		// A new reference is compared with the version, as before.
		refused(t, c.verb+" anew", srv.as(srv.mine, c.verb, on(srv.sara, c.field, "r-new")), "conflict")
		// Another's user is not there, whatever the reference.
		notFound(t, c.verb+" on another's", srv.as(srv.mine, c.verb, on(srv.omid, c.field, c.reference)))
		// The owner's references are not the service's.
		refused(t, c.verb+" of the owner", srv.as(srv.owner, c.verb, on(srv.sara, c.field, c.reference)), "conflict")
	}
	if len(srv.asked) != 0 {
		t.Fatalf("darban was asked %q", srv.asked)
	}
	srv.set(srv.sara, func(u map[string]any) { u["duration"], u["volume"] = 30, 1000 })
	srv.answer = doc("user add-days", "ok", 0, "null", "")
	caller := "program:" + srv.mine.id
	for verb, c := range map[string]struct{ field, cmd, word string }{"users.add_days": {`"days":5`, "add-days", "5"},
		"users.add_volume": {`"volume":7`, "add-volume", "7"}, "users.addon": {fmt.Sprintf(`"plan":%q`, plan.ID), "addon", plan.ID}} {
		if resp := srv.as(srv.mine, verb, fmt.Sprintf(`{"user":%q,%s,"reference":"r-2"}`, srv.sara, c.field)); resp.Status != v1.StatusOK {
			t.Errorf("%s: %+v", verb, resp)
		}
		if got := srv.asked[len(srv.asked)-1]; !slices.Equal(got, []string{"user", c.cmd, "--json", "--caller", caller, "--reference", "r-2", "--", srv.sara, c.word}) {
			t.Errorf("%s: darban was asked %q", verb, got)
		}
	}
}

// Whose each user is: the ID of the program, and nothing for the server's own or for a program that was removed, whose
// users the owner still finds by its ID. users.assign gives them to another.
func TestWhoseAUserIs(t *testing.T) {
	srv := newServer(t)
	list := func(m member, params string) map[string]string {
		t.Helper()
		var page v1.UsersPage
		result(t, srv.as(m, "users.list", params), &page)
		out := map[string]string{}
		for _, u := range page.Users {
			out[u.ID] = u.Program
		}
		if page.Total != len(out) {
			t.Errorf("%s: %d users of %d", params, len(out), page.Total)
		}
		return out
	}
	of := fmt.Sprintf(`{"program":%q}`, srv.theirs.id)
	if got := list(srv.owner, `{}`); got[srv.sara] != srv.mine.id || got[srv.omid] != srv.theirs.id {
		t.Errorf("the owner's list: %v", got)
	}
	if got := list(srv.owner, of); len(got) != 1 || got[srv.omid] != srv.theirs.id {
		t.Errorf("the users of one program: %v", got)
	}
	refused(t, "a program that is no ID", srv.as(srv.owner, "users.list", `{"program":"x"}`), "invalid")
	if err := srv.Auth.Programs.Remove(root, srv.theirs.id); err != nil {
		t.Fatal(err)
	}
	if got := list(srv.owner, `{}`); len(got) != 2 || got[srv.omid] != "" || got[srv.sara] != srv.mine.id {
		t.Errorf("after the program was removed: %v", got)
	}
	if got := list(srv.owner, of); len(got) != 1 || got[srv.omid] != "" {
		t.Errorf("the users of a program that was removed: %v", got)
	}
	assign := func(m member, user, program string) v1.Response {
		return srv.as(m, "users.assign", fmt.Sprintf(`{"user":%q,"program":%q}`, user, program))
	}
	refused(t, "assign by an operator", assign(srv.add(identity.Operator), srv.omid, srv.mine.id), "role_forbidden")
	notFound(t, "assign to the program that is gone", assign(srv.owner, srv.omid, srv.theirs.id))
	refused(t, "assign to a console", assign(srv.owner, srv.omid, srv.console.id), "invalid")
	refused(t, "assign at another version", srv.as(srv.owner, "users.assign", fmt.Sprintf(`{"user":%q,"if_version":9}`, srv.omid)), "conflict")
	var u v1.User
	shaped(t, "users.assign", assign(srv.owner, srv.omid, srv.mine.id), &u, "plan", "started", "time", "ends", "left")
	if u.Program != srv.mine.id || len(u.Profiles) != 1 {
		t.Errorf("assign: %+v", u)
	}
	if got := list(srv.mine, `{}`); len(got) != 2 {
		t.Errorf("the service it was given to: %v", got)
	}
	u = v1.User{}
	result(t, srv.as(srv.owner, "users.assign", fmt.Sprintf(`{"user":%q}`, srv.omid)), &u)
	if u.Program != "" || len(list(srv.mine, `{}`)) != 1 {
		t.Errorf("given to the server: %+v", u)
	}
	if len(srv.asked) != 0 || len(srv.engine.ended) != 0 {
		t.Errorf("darban was asked %v, sessions ended %v", srv.asked, srv.engine.ended)
	}
	// Programs that cannot be read: no person is let in. Root sees the ID as the user's file has it, never a user that
	// looks like the server's own.
	if err := os.WriteFile(srv.Auth.Programs.Path, []byte("{"), 0o600); err != nil {
		t.Fatal(err)
	}
	if resp := srv.as(srv.owner, "users.list", `{}`); resp.Status != v1.StatusFailed {
		t.Errorf("a person with programs that cannot be read: %+v", resp)
	}
	resp := srv.send(Sudo, v1.Request{Verb: "users.get", Params: []byte(fmt.Sprintf(`{"user":%q}`, srv.sara))})
	u = v1.User{}
	result(t, resp, &u)
	if u.Program != srv.mine.id {
		t.Errorf("root: %+v", u)
	}
}

// A service sees its own cap and how many active users it has, and the owner sees both in programs.get. The store's cap
// is answered by its own code.
func TestTheCapThroughTheInterface(t *testing.T) {
	srv := newServer(t)
	if _, err := srv.Auth.Programs.SetAccess(root, srv.mine.id, identity.Scopes, identity.ReachOwn, 1); err != nil {
		t.Fatal(err)
	}
	check := func(what string, p *v1.Program, most int, active *int) {
		t.Helper()
		if p == nil || p.MaxUsers != most || (p.ActiveUsers == nil) != (active == nil) || active != nil && *p.ActiveUsers != *active {
			t.Errorf("%s: %+v", what, p)
		}
	}
	whoami := func(m member) *v1.Program {
		t.Helper()
		var me v1.Me
		result(t, srv.as(m, "whoami", `{}`), &me)
		return me.Program
	}
	get := func(id string) *v1.Program {
		t.Helper()
		var p v1.Program
		result(t, srv.as(srv.owner, "programs.get", fmt.Sprintf(`{"program":%q}`, id)), &p)
		return &p
	}
	one := 1
	check("whoami of the service", whoami(srv.mine), 1, &one)
	check("programs.get", get(srv.mine.id), 1, &one)
	check("a service with no cap", whoami(srv.theirs), 0, &one)
	check("a console", get(srv.console.id), 0, nil)
	check("a person's whoami", whoami(srv.owner), 0, nil)
	var list v1.Programs
	result(t, srv.as(srv.owner, "programs.list", `{}`), &list)
	for _, p := range list.Programs {
		if p.ActiveUsers != nil {
			t.Errorf("programs.list counts the users: %+v", p)
		}
	}
	// A user who did not count begins to: the verb of the store answers the code, and the owner is not bound.
	other, err := srv.Host.Users.Create(root, users.NewUser{Name: "ended", Profiles: []users.NewProfile{{ID: "m4n7q2rk8x5zt9wb"}}})
	if err != nil {
		t.Fatal(err)
	}
	ended := func(u map[string]any) {
		u["program"], u["duration"], u["start"], u["started"] = srv.mine.id, 1, "at", 1000
	}
	srv.set(other.ID, ended)
	longer := fmt.Sprintf(`{"user":%q,"duration":0}`, other.ID)
	srv.answer = doc("user set-days", "failed", 1, "user_limit_reached", "")
	refused(t, "at the cap", srv.as(srv.mine, "users.set_duration", longer), "user_limit_reached")
	// What darban does for the owner, whom no cap binds.
	if _, err := srv.Host.Users.SetDuration(root, other.ID, 0); err != nil {
		t.Errorf("the owner: %v", err)
	}
	two := 2
	check("above the cap", whoami(srv.mine), 1, &two)
	// A file that cannot be read: no number is given, and no user is named to the service.
	srv.set(other.ID, ended)
	if err := os.WriteFile(srv.Host.Users.Dir+"/"+srv.omid+".json", []byte("{"), 0o600); err != nil {
		t.Fatal(err)
	}
	check("with a file that cannot be read", whoami(srv.mine), 1, nil)
	srv.answer = doc("user set-days", "failed", 1, "unavailable", "")
	resp := srv.as(srv.mine, "users.set_duration", longer)
	refused(t, "with a file that cannot be read", resp, "unavailable")
	if strings.Contains(resp.Detail, srv.omid) {
		t.Errorf("the service is told of the user: %+v", resp)
	}
}
