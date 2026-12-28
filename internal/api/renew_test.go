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

// users.renew runs darban user renew for the caller, who may be a service, on a user they reach. What is refused by its params
// is refused before darban is asked.
func TestARenewalThroughTheInterface(t *testing.T) {
	srv := newServer(t)
	viewer := srv.add(identity.Viewer)
	plan, err := srv.Host.Users.CreatePlan(root, users.PlanValues{Name: "Monthly", Kind: users.Base, Volume: 50, Duration: 30, Reset: users.ResetNever,
		Start: users.StartFirst, Profiles: 1})
	if err != nil {
		t.Fatal(err)
	}
	sara, err := srv.Host.Users.Read(srv.sara)
	if err != nil {
		t.Fatal(err)
	}
	on := func(user, rest string) string { return fmt.Sprintf(`{"user":%q%s}`, user, rest) }
	good := fmt.Sprintf(`,"plan":%q`, plan.ID)
	refused(t, "a viewer", srv.as(viewer, "users.renew", on(srv.sara, good)), "role_forbidden")
	notFound(t, "another's", srv.as(srv.mine, "users.renew", on(srv.omid, good)))
	refused(t, "another version", srv.as(srv.mine, "users.renew", on(srv.sara, good+`,"if_version":99`)), "conflict")
	for _, bad := range []string{``, `,"volume":5`, `,"duration":5`, `,"plan":"Monthly"`, good + `,"remaining":"keep"`, good + `,"duration":-1`,
		good + `,"reset":"weekly"`, good + `,"start":"at"`, good + `,"reference":"a b"`} {
		refused(t, "users.renew"+bad, srv.as(srv.mine, "users.renew", on(srv.sara, bad)), "invalid")
	}
	if len(srv.asked) != 0 {
		t.Fatalf("darban was asked %q for a refused request", srv.asked)
	}

	srv.answer = doc("user renew", "ok", 0, "null", `{"kind":"renewal","fields":{"user":"`+srv.sara+`","remaining":"add","days":"3","volume":"7"}}`)
	head := []string{"user", "renew", "--json", "--caller", "program:" + srv.mine.id}
	for rest, want := range map[string][]string{
		good: {"--plan", plan.ID},
		`,"volume":0,"duration":0,"remaining":"add","reference":"r-1"`: {"--reference", "r-1", "--volume", "0", "--days", "0", "--remaining", "add"},
		good + fmt.Sprintf(`,"volume":9,"duration":4,"reset":"30d","start":"created","remaining":"fresh","if_version":%d`, sara.Version): {"--if-version",
			fmt.Sprint(sara.Version), "--plan", plan.ID, "--volume", "9", "--days", "4", "--reset", "30d", "--start", "created", "--remaining", "fresh"},
	} {
		srv.asked = nil
		var got v1.User
		resp := srv.as(srv.mine, "users.renew", on(srv.sara, rest))
		result(t, resp, &got)
		if want = slices.Concat(head, want, []string{"--", srv.sara}); resp.Status != v1.StatusOK || got.ID != srv.sara || len(srv.asked) != 1 || !slices.Equal(srv.asked[0], want) {
			t.Errorf("%s: %+v, darban was asked %q, want %q", rest, resp, srv.asked, want)
		}
	}
	srv.answer = doc("user renew", "ok", 0, "null", `{"kind":"open_session","fields":{"name":"`+saraProfile+`"}}`)
	if resp := srv.as(srv.mine, "users.renew", on(srv.sara, good)); resp.Status != v1.StatusPartial || len(resp.Partial) != 1 || resp.Partial[0].What != partSession {
		t.Errorf("a session left open: %+v", resp)
	}
	for _, reason := range []string{"conflict", "user_limit_reached", "reference_used", "invalid"} {
		srv.answer = doc("user renew", "failed", 1, reason, "")
		refused(t, "refused by darban", srv.as(srv.mine, "users.renew", on(srv.sara, good)), reason)
	}
}

// A renewed user says what was carried over and how much of it counts, and a renewal whose reference was used is answered
// without darban, before the version is looked at.
func TestARenewedUserThroughTheInterface(t *testing.T) {
	srv := newServer(t)
	now := srv.now.Unix()
	srv.set(srv.sara, func(u map[string]any) { u["duration"], u["volume"], u["reset"] = 0, 1000, users.Reset30 })
	srv.moves(now, saraProfile, 400)
	by := identity.Request{Channel: identity.ByProgram, Actor: identity.Actor{Program: srv.mine.id}}
	volume, days := uint64(500), 90
	in := users.Renew{Volume: &volume, Duration: &days, Start: users.StartCreated, Remaining: users.RemainingAdd, Default: users.RemainingFresh}
	if _, err := srv.Host.Users.Renew(by, srv.sara, in, "r-1"); err != nil {
		t.Fatal(err)
	}
	look := func(what string, carried, left uint64) {
		t.Helper()
		var got v1.User
		result(t, srv.as(srv.mine, "users.get", fmt.Sprintf(`{"user":%q}`, srv.sara)), &got)
		want := v1.Renewal{Time: now, Remaining: v1.RemainingAdd, Volume: 600}
		if got.Carried != carried || *got.Left != left || got.Volume != 500 || got.Renewal == nil || *got.Renewal != want {
			t.Errorf("%s: %+v, %+v", what, got, got.Renewal)
		}
		var history v1.UserUsage
		result(t, srv.as(srv.mine, "usage.user", fmt.Sprintf(`{"user":%q}`, srv.sara)), &history)
		if history.Carried != carried || history.Volume != 500 {
			t.Errorf("%s: usage.user: %+v", what, history)
		}
	}
	look("in the first period", 600, 1100)
	again := `{"user":%q,"volume":500,"duration":%d,"start":"created","remaining":"add","reference":"r-1","if_version":1}`
	var got v1.User
	result(t, srv.as(srv.mine, "users.renew", fmt.Sprintf(again, srv.sara, 90)), &got)
	if got.ID != srv.sara || got.Carried != 600 {
		t.Errorf("the same again: %+v", got)
	}
	refused(t, "another request with the reference", srv.as(srv.mine, "users.renew", fmt.Sprintf(again, srv.sara, 91)), "reference_used")
	if len(srv.asked) != 0 {
		t.Errorf("darban was asked %q", srv.asked)
	}
	resp := srv.as(srv.mine, "users.get", fmt.Sprintf(`{"user":%q}`, srv.sara))
	if u, err := srv.Host.Users.Read(srv.sara); err != nil || strings.Contains(string(resp.Result), u.Renewal.ID) {
		t.Errorf("the ID of the renewal is shown: %v", err)
	}
	srv.now = srv.now.AddDate(0, 0, 30)
	look("after the reset", 0, 500)
}
