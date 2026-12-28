//go:build linux

package api

import (
	"fmt"
	"slices"
	"strings"
	"testing"

	v1 "github.com/MohZeh/Darban-VPN/v2/api/v1"
	"github.com/MohZeh/Darban-VPN/v2/internal/identity"
	"github.com/MohZeh/Darban-VPN/v2/internal/users"
)

// made is the record of darban user create for the user id.
func made(id string) string {
	return fmt.Sprintf(`{"kind":"user","fields":{"id":%q,"event":"created"}}`, id)
}

// users.create runs darban user create for the caller, so the store checks the person again, with the plan, the values
// and the name of the first profile; each further profile is darban profile add.
func TestUsersCreateThroughTheInterface(t *testing.T) {
	srv := newServer(t)
	operator := srv.add(identity.Operator)
	plan, err := srv.Host.Users.CreatePlan(identity.Request{Channel: identity.Root}, users.PlanValues{Name: "Two devices",
		Kind: users.Base, Duration: 30, Reset: users.ResetNever, Start: users.StartFirst, Profiles: 2})
	if err != nil {
		t.Fatal(err)
	}
	last := func() []string { return srv.asked[len(srv.asked)-1] }

	srv.answer = doc("user create", "ok", 0, "null", made(srv.sara))
	var got v1.User
	result(t, srv.as(operator, "users.create", fmt.Sprintf(`{"name":"Sara","plan":%q,"profiles":[{"name":"Phone"},{"name":"Laptop"}]}`,
		plan.ID)), &got)
	if got.ID != srv.sara {
		t.Errorf("the user made: %+v", got)
	}
	n := len(srv.asked)
	if n < 2 || !slices.Equal(srv.asked[n-2], []string{"user", "create", "--json", "--caller", "person:" + operator.id,
		"--plan", plan.ID, "--profile-name", "Phone", "--", "Sara"}) ||
		!slices.Equal(srv.asked[n-1], []string{"profile", "add", "--json", "--caller", "person:" + operator.id, "--", srv.sara, "Laptop"}) {
		t.Errorf("what darban was asked: %q", srv.asked[max(n-2, 0):])
	}
	// The values of the request, and no profile named: one is made.
	srv.answer = doc("user create", "ok", 0, "null", made(srv.omid))
	got = v1.User{}
	result(t, srv.as(srv.owner, "users.create", `{"name":"Omid","volume":5,"duration":7,"reset":"30d","start":"created"}`), &got)
	if !slices.Equal(last(), []string{"user", "create", "--json", "--caller", "person:" + srv.owner.id,
		"--volume", "5", "--days", "7", "--reset", "30d", "--start", "created", "--", "Omid"}) {
		t.Errorf("the owner's: %q", last())
	}

	// Refused before darban runs.
	for _, c := range []struct{ params, refusal string }{
		{`{"name":"D","reset":"weekly"}`, "invalid"}, {`{"name":"D","start":"at"}`, "invalid"},
		{`{"name":"D","duration":-1}`, "invalid"}, {`{"name":"D","plan":"x"}`, "invalid"},
		{`{"name":"D","profiles":[` + strings.Repeat("{},", users.MaxProfiles) + `{}]}`, "invalid"},
		// Whose the user is, and what they cost, are no part of the request.
		{fmt.Sprintf(`{"name":"D","owner":%q}`, srv.theirs.id), "bad_request"}, {`{"name":"D","cost":3}`, "bad_request"},
	} {
		before := len(srv.asked)
		if resp := srv.as(srv.owner, "users.create", c.params); resp.Error != c.refusal || len(srv.asked) != before {
			t.Errorf("%.80s: %+v, darban asked %d times", c.params, resp, len(srv.asked)-before)
		}
	}
	viewer, before := srv.add(identity.Viewer), len(srv.asked)
	if resp := srv.as(viewer, "users.create", `{"name":"E"}`); resp.Error != "role_forbidden" || len(srv.asked) != before {
		t.Errorf("a viewer: %+v", resp)
	}

	// What the store refuses under the lock keeps its code, and failed means nothing was issued.
	for _, reason := range []string{"not_found", "invalid", "conflict", "user_limit_reached", "reference_used", "unavailable"} {
		srv.answer = doc("user create", "failed", 1, reason, "")
		if resp := srv.as(operator, "users.create", fmt.Sprintf(`{"name":"B","plan":%q}`, plan.ID)); resp.Status != v1.StatusFailed || resp.Error != reason {
			t.Errorf("%s: %+v", reason, resp)
		}
	}
	// A certificate signed whose issue failed: partial, with no user, never failed.
	srv.answer = doc("user create", "partial", 3, "error",
		`{"kind":"partial","fields":{"what":"profile","id":"k7m2p9xq4tw8n3rb","detail":"the certificate is signed, and its user was not made"}}`)
	resp := srv.as(operator, "users.create", fmt.Sprintf(`{"name":"C","plan":%q}`, plan.ID))
	if resp.Status != v1.StatusPartial || len(resp.Partial) != 1 || resp.Partial[0].What != "profile" ||
		!strings.Contains(string(resp.Result), `"name":"C"`) {
		t.Errorf("a signed certificate whose user was not made: %+v", resp)
	}
}

// users.addon runs darban user addon for the caller, on a user they reach, and its result is the user.
func TestUsersAddonThroughTheInterface(t *testing.T) {
	srv := newServer(t)
	addon, err := srv.Host.Users.CreatePlan(identity.Request{Channel: identity.Root}, users.PlanValues{Name: "More", Kind: users.Addon, Volume: 5})
	if err != nil {
		t.Fatal(err)
	}
	last := func() []string { return srv.asked[len(srv.asked)-1] }

	srv.answer = doc("user addon", "ok", 0, "null", fmt.Sprintf(`{"kind":"limit","fields":{"user":%q,"what":"volume","value":"5"}}`, srv.sara))
	var got v1.User
	resp := srv.as(srv.mine, "users.addon", fmt.Sprintf(`{"user":%q,"plan":%q}`, srv.sara, addon.ID))
	result(t, resp, &got)
	if resp.Status != v1.StatusOK || got.ID != srv.sara || got.Name != "Sara" {
		t.Errorf("the add-on: %+v", resp)
	}
	if !slices.Equal(last(), []string{"user", "addon", "--json", "--caller", "program:" + srv.mine.id, "--", srv.sara, addon.ID}) {
		t.Errorf("what darban was asked: %q", last())
	}
	// The owner reaches every user.
	got = v1.User{}
	result(t, srv.as(srv.owner, "users.addon", fmt.Sprintf(`{"user":%q,"plan":%q}`, srv.omid, addon.ID)), &got)
	if got.ID != srv.omid || last()[4] != "person:"+srv.owner.id {
		t.Errorf("the owner's add-on: %+v, %q", got, last())
	}

	// Refused before darban runs.
	for _, c := range []struct{ name, params, refusal string }{
		{"another's user", fmt.Sprintf(`{"user":%q,"plan":%q}`, srv.omid, addon.ID), "not_found"},
		{"not a plan", fmt.Sprintf(`{"user":%q,"plan":"x"}`, srv.sara), "invalid"},
		{"another version", fmt.Sprintf(`{"user":%q,"plan":%q,"if_version":99}`, srv.sara, addon.ID), "conflict"},
	} {
		before := len(srv.asked)
		if resp := srv.as(srv.mine, "users.addon", c.params); resp.Error != c.refusal || len(srv.asked) != before {
			t.Errorf("%s: %+v, darban asked %d times", c.name, resp, len(srv.asked)-before)
		}
	}
	// What the store refuses under the lock keeps its code.
	srv.answer = doc("user addon", "failed", 1, "not_found", "")
	if resp := srv.as(srv.mine, "users.addon", fmt.Sprintf(`{"user":%q,"plan":%q}`, srv.sara, strings.Repeat("9", 32))); resp.Code != "DRB-USER-204" {
		t.Errorf("an add-on that is not there: %+v", resp)
	}
	// Certificates issued for an add-on that was not put on the user: partial, with the user as they are.
	srv.answer = doc("user addon", "partial", 3, "error", fmt.Sprintf(
		`{"kind":"partial","fields":{"what":"addon","id":%q,"detail":"1 certificate(s) issued for the add-on, and it was not put on the user"}}`, srv.sara))
	resp = srv.as(srv.mine, "users.addon", fmt.Sprintf(`{"user":%q,"plan":%q}`, srv.sara, addon.ID))
	if resp.Status != v1.StatusPartial || len(resp.Partial) != 1 || resp.Partial[0].What != "addon" {
		t.Errorf("certificates without the add-on: %+v", resp)
	}
}

// plans.list and plans.get show every role the plans, of one kind when asked, and no cost.
func TestPlansThroughTheInterface(t *testing.T) {
	srv := newServer(t)
	root := identity.Request{Channel: identity.Root}
	base, err := srv.Host.Users.CreatePlan(root, users.PlanValues{Name: "Monthly", Kind: users.Base, Volume: 50, Duration: 30,
		Reset: users.ResetNever, Start: users.StartFirst, Profiles: 2})
	if err != nil {
		t.Fatal(err)
	}
	addon, err := srv.Host.Users.CreatePlan(root, users.PlanValues{Name: "More", Kind: users.Addon, Volume: 5})
	if err != nil {
		t.Fatal(err)
	}
	for _, who := range []member{srv.owner, srv.add(identity.Operator), srv.add(identity.Viewer)} {
		for params, want := range map[string][]string{`{}`: {base.ID, addon.ID}, `{"kind":"base"}`: {base.ID}, `{"kind":"addon"}`: {addon.ID}} {
			var list v1.Plans
			result(t, srv.as(who, "plans.list", params), &list)
			var ids []string
			for _, p := range list.Plans {
				ids = append(ids, p.ID)
			}
			slices.Sort(ids)
			slices.Sort(want)
			if !slices.Equal(ids, want) {
				t.Errorf("plans.list %s: %v, want %v", params, ids, want)
			}
		}
	}
	var got v1.Plan
	resp := srv.as(srv.owner, "plans.get", fmt.Sprintf(`{"plan":%q}`, base.ID))
	result(t, resp, &got)
	if got.Name != "Monthly" || got.Volume != 50 || got.Duration != 30 || got.Profiles != 2 || strings.Contains(string(resp.Result), "cost") {
		t.Errorf("plans.get: %s", resp.Result)
	}
	notFound(t, "a plan that is not there", srv.as(srv.owner, "plans.get", `{"plan":"99999999999999999999999999999999"}`))
	if resp := srv.as(srv.owner, "plans.list", `{"kind":"gift"}`); resp.Error != "invalid" {
		t.Errorf("no such kind: %+v", resp)
	}
}
