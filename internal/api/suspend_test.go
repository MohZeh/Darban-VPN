//go:build linux

package api

import (
	"fmt"
	"slices"
	"testing"

	v1 "github.com/MohZeh/Darban-VPN/v2/api/v1"
	"github.com/MohZeh/Darban-VPN/v2/internal/identity"
)

// users.suspend and users.resume run darban user suspend|resume, as every verb that touches OpenVPN does, and reach
// only what the table says: the owner and operators, any user; a viewer is forbidden; an unknown user, not_found. A
// session that could not be ended, or a step darban says it left, is partial, never ok and never failed.
func TestUsersSuspendAndResumeThroughTheInterface(t *testing.T) {
	srv := newServer(t)
	last := func() []string { return srv.asked[len(srv.asked)-1] }
	params := fmt.Sprintf(`{"user":%q}`, srv.sara)

	srv.answer = doc("user suspend", "ok", 0, "null", fmt.Sprintf(`{"kind":"user","fields":{"id":%q,"event":"suspended"}}`, srv.sara))
	var got v1.User
	resp := srv.as(srv.owner, "users.suspend", params)
	result(t, resp, &got)
	if resp.Status != v1.StatusOK || got.ID != srv.sara || !slices.Equal(last(), []string{"user", "suspend", "--json", "--", srv.sara}) {
		t.Errorf("suspend: %+v, darban asked %q", resp, last())
	}
	srv.answer = doc("user resume", "ok", 0, "null", "")
	if resp := srv.as(srv.owner, "users.resume", params); resp.Status != v1.StatusOK ||
		!slices.Equal(last(), []string{"user", "resume", "--json", "--", srv.sara}) {
		t.Errorf("resume: %+v, darban asked %q", resp, last())
	}

	// A connection that stays open is a fact of its own, and so is a step darban says it left.
	srv.answer = doc("user suspend", "ok", 0, "null", `{"kind":"open_session","fields":{"name":"`+saraProfile+`"}}`)
	if resp := srv.as(srv.owner, "users.suspend", params); resp.Status != v1.StatusPartial || len(resp.Partial) != 1 ||
		resp.Partial[0].What != "session" {
		t.Errorf("an open session: %+v", resp)
	}
	srv.answer = doc("user suspend", "partial", 3, "error",
		`{"kind":"partial","fields":{"what":"links","id":"`+saraProfile+`","detail":"some of its links are still open"}}`)
	if resp := srv.as(srv.owner, "users.suspend", params); resp.Status != v1.StatusPartial || resp.Partial[0].What != "links" {
		t.Errorf("a link left: %+v", resp)
	}
	srv.answer = doc("user suspend", "failed", 1, "not_found", "")
	if resp := srv.as(srv.owner, "users.suspend", params); resp.Status != v1.StatusFailed || resp.Error != "not_found" {
		t.Errorf("a user darban did not find: %+v", resp)
	}

	// Refused before darban runs.
	viewer := srv.add(identity.Viewer)
	before := len(srv.asked)
	for _, verb := range []string{"users.suspend", "users.resume"} {
		if resp := srv.as(viewer, verb, params); resp.Code != code(t, "role_forbidden") {
			t.Errorf("a viewer's %s: %+v", verb, resp)
		}
		notFound(t, "an unknown user", srv.as(srv.owner, verb, `{"user":"99999999999999999999999999999999"}`))
	}
	if resp := srv.as(srv.owner, "users.suspend", fmt.Sprintf(`{"user":%q,"if_version":99}`, srv.sara)); resp.Error != "conflict" {
		t.Errorf("a stale version: %+v", resp)
	}
	if len(srv.asked) != before {
		t.Errorf("darban was asked %d times for refused requests", len(srv.asked)-before)
	}
}
