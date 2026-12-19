//go:build linux

package api

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	v1 "github.com/MohZeh/Darban-VPN/api/v1"
	"github.com/MohZeh/Darban-VPN/internal/identity"
	"github.com/MohZeh/Darban-VPN/internal/strictjson"
	"github.com/MohZeh/Darban-VPN/internal/users"
)

// shaped checks a response that is ok: its result is of the verb's type, read strictly, and has the keys of the example in
// api/v1/examples, but for those of optional.
func shaped(t *testing.T, verb string, resp v1.Response, to any, optional ...string) {
	t.Helper()
	if resp.Status != v1.StatusOK {
		t.Fatalf("%s: %+v", verb, resp)
	}
	if err := strictjson.Decode(resp.Result, to); err != nil {
		t.Fatalf("%s: %v: %s", verb, err, resp.Result)
	}
	v, _ := v1.Lookup(verb)
	if got, want := fmt.Sprintf("%T", to), fmt.Sprintf("%T", v.Result()); got != want {
		t.Fatalf("%s: the test reads a %s, the verb's result is a %s", verb, got, want)
	}
	var got, want map[string]json.RawMessage
	json.Unmarshal(resp.Result, &got)
	json.Unmarshal(readExample(t, verb).Response.Result, &want)
	for k := range want {
		if _, ok := got[k]; !ok && !slices.Contains(optional, k) {
			t.Errorf("%s: the example has %q, the response does not: %s", verb, k, resp.Result)
		}
	}
	for k := range got {
		if _, ok := want[k]; !ok {
			t.Errorf("%s: the response has %q, the example does not", verb, k)
		}
	}
}

func refused(t *testing.T, what string, resp v1.Response, name string) {
	t.Helper()
	if resp.Status != v1.StatusFailed || resp.Code != code(t, name) {
		t.Errorf("%s: %+v, want %s", what, resp, name)
	}
}

// Each verb on a user through the store: its answer, a value it refuses, a viewer, and if_version. Of two callers who saw
// the same version the second is a conflict, and changes nothing. darban is asked for nothing.
func TestTheVerbsOfAUser(t *testing.T) {
	srv := newServer(t)
	viewer := srv.add(identity.Viewer)
	for _, c := range []struct {
		verb, good, bad string
		is              func(u v1.User) bool
	}{
		{"users.rename", `,"name":"Sara B"`, `,"name":""`, func(u v1.User) bool { return u.Name == "Sara B" }},
		{"users.set_volume", `,"volume":5368709120`, fmt.Sprintf(`,"volume":%d`, uint64(users.MaxVolume)+1),
			func(u v1.User) bool { return u.Volume == 5<<30 }},
		{"users.set_reset", `,"reset":"30d"`, `,"reset":"weekly"`, func(u v1.User) bool { return u.Reset == v1.Reset30 }},
	} {
		before, err := srv.Host.Users.Read(srv.sara)
		if err != nil {
			t.Fatal(err)
		}
		on := func(version uint64, rest string) string {
			return fmt.Sprintf(`{"user":%q,"if_version":%d%s}`, srv.sara, version, rest)
		}
		refused(t, c.verb+" of a viewer", srv.as(viewer, c.verb, on(0, c.good)), "role_forbidden")
		refused(t, c.verb+c.bad, srv.as(srv.mine, c.verb, on(0, c.bad)), "invalid")
		refused(t, c.verb+" at a version that is not now", srv.as(srv.mine, c.verb, on(before.Version+1, c.good)), "conflict")
		if now, err := srv.Host.Users.Read(srv.sara); err != nil || now.Version != before.Version {
			t.Errorf("%s: a refused change was made: %+v, %v", c.verb, now, err)
		}
		var u v1.User
		shaped(t, c.verb, srv.as(srv.mine, c.verb, on(before.Version, c.good)), &u, "plan", "started", "time", "ends")
		if !c.is(u) || u.Version != before.Version+1 || u.ID != srv.sara || len(u.Profiles) != 1 {
			t.Errorf("%s%s: %+v", c.verb, c.good, u)
		}
		refused(t, c.verb+" by the second who saw the version", srv.as(srv.owner, c.verb, on(before.Version, c.good)), "conflict")
		// What a service does not reach is not told by its version either.
		other := strings.Replace(on(before.Version+9, c.good), srv.sara, srv.omid, 1)
		notFound(t, c.verb+" of another's at a version", srv.as(srv.mine, c.verb, other))
	}
	var u v1.User
	shaped(t, "users.get", srv.as(viewer, "users.get", fmt.Sprintf(`{"user":%q}`, srv.sara)), &u, "plan", "started", "time", "ends")
	if u.Name != "Sara B" || u.Reset != v1.Reset30 {
		t.Errorf("users.get: %+v", u)
	}
	refused(t, "users.get at a version that is not now",
		srv.as(srv.mine, "users.get", fmt.Sprintf(`{"user":%q,"if_version":%d}`, srv.sara, u.Version+1)), "conflict")
	notFound(t, "users.get of nobody", srv.as(srv.owner, "users.get", fmt.Sprintf(`{"user":%q}`, strings.Repeat("f", 32))))

	rename := func(m member, user, name string) v1.Response {
		return srv.as(m, "profiles.rename", fmt.Sprintf(`{"user":%q,"profile":%q,"name":%q}`, user, saraProfile, name))
	}
	shaped(t, "profiles.rename", rename(srv.mine, srv.sara, "Laptop"), &u, "plan", "started", "time", "ends")
	if u.Profiles[0].Name != "Laptop" {
		t.Errorf("profiles.rename: %+v", u)
	}
	refused(t, "a profile without a name", rename(srv.mine, srv.sara, ""), "invalid")
	notFound(t, "a profile of no named user", rename(srv.owner, "", "Phone"))
	notFound(t, "a profile under another user", rename(srv.owner, srv.omid, "Phone"))
	if len(srv.asked) != 0 {
		t.Errorf("darban was asked %v", srv.asked)
	}
}

// users.list: the count and the pages are of what the caller reaches, and so are the users that cannot be read.
func TestUsersAreListedByPage(t *testing.T) {
	srv := newServer(t)
	list := func(m member, params string) v1.UsersPage {
		t.Helper()
		var page v1.UsersPage
		shaped(t, "users.list", srv.as(m, "users.list", params), &page)
		return page
	}
	if p := list(srv.owner, `{}`); p.Total != 2 || p.Page != 1 || p.Pages != 1 || len(p.Users) != 2 || p.Users[0].ID != srv.omid {
		t.Errorf("the owner's: %+v", p)
	}
	if p := list(srv.owner, `{"page":2,"per_page":1}`); p.Total != 2 || p.Pages != 2 || len(p.Users) != 1 || p.Users[0].ID != srv.sara {
		t.Errorf("the second page: %+v", p)
	}
	if p := list(srv.owner, `{"page":9223372036854775807,"per_page":500}`); p.Total != 2 || len(p.Users) != 0 {
		t.Errorf("a page far after the last: %+v", p)
	}
	if p := list(srv.mine, `{"per_page":1}`); p.Total != 1 || p.Pages != 1 || len(p.Users) != 1 || p.Users[0].ID != srv.sara {
		t.Errorf("a service's: %+v", p)
	}
	for _, search := range []string{"Omid", srv.omid, omidProfile} {
		if p := list(srv.mine, fmt.Sprintf(`{"search":%q}`, search)); p.Total != 0 || len(p.Users) != 0 {
			t.Errorf("a service finds another's by %s: %+v", search, p)
		}
		if p := list(srv.owner, fmt.Sprintf(`{"search":%q}`, search)); p.Total != 1 {
			t.Errorf("the owner does not find %s: %+v", search, p)
		}
	}
	for _, bad := range []string{`{"page":-1}`, `{"per_page":501}`, `{"status":"gone"}`} {
		refused(t, bad, srv.as(srv.owner, "users.list", bad), "invalid")
	}

	path := filepath.Join(srv.Host.Users.Dir, srv.omid+".json")
	if err := os.WriteFile(path, []byte("{"), 0o600); err != nil {
		t.Fatal(err)
	}
	var page v1.UsersPage
	result(t, srv.as(srv.owner, "users.list", `{}`), &page)
	if page.Total != 1 || !slices.Equal(page.Damaged, []string{srv.omid}) {
		t.Errorf("the owner's, with a file that cannot be read: %+v", page)
	}
	if p := list(srv.mine, `{}`); p.Total != 1 || len(p.Damaged) != 0 {
		t.Errorf("a service is told of a file that cannot be read: %+v", p)
	}
	for verb, rest := range map[string]string{"users.get": "", "users.rename": `,"name":"New"`} {
		resp := srv.as(srv.mine, verb, fmt.Sprintf(`{"user":%q%s}`, srv.omid, rest))
		if resp.Error != "internal" || strings.Contains(resp.Detail, srv.omid) {
			t.Errorf("%s of a user whose file cannot be read: %+v", verb, resp)
		}
	}
	if data, _ := os.ReadFile(path); string(data) != "{" {
		t.Errorf("the file was written over: %s", data)
	}
}

// profiles.remove is darban profile remove, which revokes first. Revoked and still listed is partial, and says so once.
func TestARemovedProfileIsRevokedFirst(t *testing.T) {
	srv := newServer(t)
	params := fmt.Sprintf(`{"user":%q,"profile":%q}`, srv.sara, saraProfile)
	part := func(what string) string {
		return fmt.Sprintf(`{"kind":"partial","fields":{"what":%q,"id":%q,"detail":"x"}}`, what, saraProfile)
	}
	for _, c := range []struct {
		records string
		want    []string
	}{
		{part("crl"), []string{"crl", partProfile}},
		{part("links") + "," + part("crl"), []string{"links", "crl", partProfile}},
		{part(partProfile), []string{partProfile}},
		{part(partOutcome), []string{partOutcome}},
	} {
		srv.answer = doc("profile remove", "partial", 3, "error", c.records)
		resp := srv.as(srv.mine, "profiles.remove", params)
		var got []string
		for _, p := range resp.Partial {
			got = append(got, p.What)
		}
		if resp.Status != v1.StatusPartial || !slices.Equal(got, c.want) {
			t.Errorf("%s: %+v, want %v", c.records, resp, c.want)
		}
	}
	want := []string{"profile", "remove", "--json", "--yes", "--user", srv.sara, "--", saraProfile}
	if len(srv.asked) != 4 || !slices.Equal(srv.asked[0], want) {
		t.Errorf("darban was asked %v, want %v", srv.asked, want)
	}
	srv.answer = doc("profile remove", "failed", 1, "unavailable", "")
	refused(t, "a removal darban refused", srv.as(srv.mine, "profiles.remove", params), "unavailable")
}

// What profiles.remove answers once the profile is gone: ok, or partial when its connection stayed open.
func TestARemovalThatIsDone(t *testing.T) {
	for what, records := range map[string]string{"whole": "", "with an open connection": `{"kind":"open_session","fields":{"name":"` + saraProfile + `"}}`} {
		t.Run(what, func(t *testing.T) {
			srv := newServer(t)
			params := fmt.Sprintf(`{"user":%q,"profile":%q}`, srv.sara, saraProfile)
			srv.Host.Darban = func(...string) ([]byte, error) {
				if _, err := srv.Host.Users.RemoveProfile(root, srv.sara, saraProfile); err != nil {
					t.Error(err)
				}
				return []byte(doc("profile remove", "ok", 0, "null", records)), nil
			}
			resp := srv.as(srv.mine, "profiles.remove", params)
			var u v1.User
			if records == "" {
				shaped(t, "profiles.remove", resp, &u, "plan", "started", "time", "ends")
			} else if result(t, resp, &u); len(resp.Partial) != 1 || resp.Partial[0].What != partSession {
				t.Errorf("%+v", resp)
			}
			if u.ID != srv.sara || len(u.Profiles) != 0 {
				t.Errorf("the user: %+v", u)
			}
			notFound(t, "the profile that is gone", srv.as(srv.mine, "profiles.remove", params))
		})
	}
}

// The plans: made, changed by the values given only, and removed, each at the version the caller saw. A service that
// reaches only its own changes none.
func TestThePlansAreChanged(t *testing.T) {
	srv := newServer(t)
	all := srv.service("All", identity.ReachAll)
	create := `{"name":"Monthly","kind":"base","volume":1073741824,"duration":30,"profiles":2}`
	var p, next v1.Plan
	shaped(t, "plans.create", srv.as(srv.owner, "plans.create", create), &p)
	if p.Reset != v1.ResetNever || p.Start != v1.StartFirst || p.Version != 1 || p.Volume != 1<<30 || p.Profiles != 2 {
		t.Errorf("plans.create: %+v", p)
	}
	var addon v1.Plan
	result(t, srv.as(all, "plans.create", `{"name":"More","kind":"addon","volume":5,"duration":0,"profiles":0}`), &addon)
	if addon.Kind != v1.PlanAddon || addon.Reset != "" || addon.Start != "" {
		t.Errorf("an add-on: %+v", addon)
	}
	for _, bad := range []string{`{"name":"","kind":"base","volume":0,"duration":0,"profiles":1}`,
		`{"name":"A","kind":"monthly","volume":0,"duration":0,"profiles":1}`,
		`{"name":"A","kind":"base","volume":0,"duration":0,"profiles":1,"start":"at"}`} {
		refused(t, bad, srv.as(srv.owner, "plans.create", bad), "invalid")
	}
	on := func(version uint64, rest string) string {
		return fmt.Sprintf(`{"plan":%q,"if_version":%d%s}`, p.ID, version, rest)
	}
	shaped(t, "plans.update", srv.as(srv.owner, "plans.update", on(1, `,"duration":60`)), &next)
	want := p
	want.Version, want.Duration = 2, 60
	if next != want {
		t.Errorf("plans.update: %+v, want %+v", next, want)
	}
	refused(t, "plans.update by the second who saw the version", srv.as(all, "plans.update", on(1, `,"volume":0`)), "conflict")
	refused(t, "plans.update of nothing", srv.as(srv.owner, "plans.update", on(0, "")), "invalid")
	refused(t, "plans.update to no name", srv.as(srv.owner, "plans.update", on(0, `,"name":""`)), "invalid")
	refused(t, "plans.get at an old version", srv.as(srv.owner, "plans.get", on(1, "")), "conflict")
	refused(t, "plans.remove at an old version", srv.as(srv.owner, "plans.remove", on(1, "")), "conflict")
	for verb, params := range map[string]string{"plans.create": create, "plans.update": on(0, `,"duration":5`), "plans.remove": on(0, "")} {
		refused(t, verb+" of a service that reaches its own", srv.as(srv.mine, verb, params), "program_not_allowed")
	}
	var now v1.Plan
	result(t, srv.as(srv.owner, "plans.get", on(0, "")), &now)
	if now != want {
		t.Errorf("a refused change was made: %+v", now)
	}
	var gone v1.Removed
	shaped(t, "plans.remove", srv.as(srv.owner, "plans.remove", on(2, "")), &gone)
	if gone.ID != p.ID {
		t.Errorf("plans.remove: %+v", gone)
	}
	for verb, params := range map[string]string{"plans.get": on(0, ""), "plans.update": on(0, `,"duration":5`), "plans.remove": on(0, "")} {
		notFound(t, verb+" of a plan that is gone", srv.as(srv.owner, verb, params))
	}
}

// While a restore is unfinished the users' store is not changed: the verb says the word darban says.
func TestNoChangeWhileARestoreIsUnfinished(t *testing.T) {
	srv := newServer(t)
	srv.Host.Journal = filepath.Join(t.TempDir(), "restore.journal")
	on := func(rest string) string { return fmt.Sprintf(`{"user":%q%s}`, srv.sara, rest) }
	if resp := srv.as(srv.owner, "users.rename", on(`,"name":"Before"`)); resp.Status != v1.StatusOK {
		t.Fatalf("with no restore: %+v", resp)
	}
	if err := os.WriteFile(srv.Host.Journal, []byte("state=committed\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	before := files(t, srv.Host.Users.Dir)
	plan := fmt.Sprintf(`{"plan":%q}`, strings.Repeat("a", 32))
	for verb, params := range map[string]string{
		"users.assign":       on(""),
		"users.rename":       on(`,"name":"X"`),
		"users.set_volume":   on(`,"volume":5`),
		"users.set_duration": on(`,"duration":5`),
		"users.set_start":    on(`,"start":"first"`),
		"users.set_reset":    on(`,"reset":"never"`),
		"profiles.rename":    on(fmt.Sprintf(`,"profile":%q,"name":"X"`, saraProfile)),
		"plans.create":       `{"name":"A","kind":"addon","volume":5,"duration":0,"profiles":0}`,
		"plans.update":       plan,
		"plans.remove":       plan,
	} {
		resp := srv.as(srv.owner, verb, params)
		refused(t, verb, resp, "unavailable")
		if !strings.HasSuffix(resp.Detail, "restore_unfinished") {
			t.Errorf("%s does not say why: %s", verb, resp.Detail)
		}
	}
	for path, text := range files(t, srv.Host.Users.Dir) {
		if before[path] != text {
			t.Errorf("%s was changed", filepath.Base(path))
		}
	}
	if resp := srv.as(srv.owner, "users.get", on("")); resp.Status != v1.StatusOK {
		t.Errorf("reading: %+v", resp)
	}
}
