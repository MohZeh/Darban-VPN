//go:build linux

package api

import (
	"encoding/json"
	"fmt"
	"slices"
	"strings"
	"testing"

	v1 "github.com/MohZeh/Darban-VPN/v2/api/v1"
	"github.com/MohZeh/Darban-VPN/v2/internal/identity"
)

func groupIDs(n int) []string {
	ids := make([]string, n)
	for i := range ids {
		ids[i] = fmt.Sprintf("%032x", i+1)
	}
	return ids
}

func groupParams(ids []string, extra string) string {
	list, _ := json.Marshal(ids)
	return `{"users":` + string(list) + extra + `}`
}

func itemRecord(user, status, reason string) string {
	return fmt.Sprintf(`{"kind":"item","fields":{"user":%q,"status":%q,"reason":%q}}`, user, status, reason)
}

// items are the records of a group that did every user.
func okItems(ids []string) string {
	var out []string
	for _, id := range ids {
		out = append(out, itemRecord(id, "ok", "-"))
	}
	return strings.Join(out, ",")
}

// A group action runs darban batch once for all of its users, as the owner or an operator; 50 users are allowed, and
// every user has an entry in the order asked.
func TestGroupActionsRunOnceForTheGroup(t *testing.T) {
	srv := newServer(t)
	operator := srv.add(identity.Operator)
	ids := groupIDs(50)
	srv.answer = doc("batch suspend", "ok", 0, "null", okItems(ids))
	for _, who := range []member{srv.owner, operator} {
		before := len(srv.asked)
		resp := srv.as(who, "groups.suspend", groupParams(ids, ""))
		var got v1.GroupResult
		result(t, resp, &got)
		if resp.Status != v1.StatusOK || len(got.Users) != 50 || got.Users[0].User != ids[0] || got.Users[49].Status != v1.StatusOK {
			t.Errorf("50 users: %+v", resp)
		}
		want := append([]string{"batch", "suspend", "--json", "--"}, ids...)
		if len(srv.asked) != before+1 || !slices.Equal(srv.asked[before], want) {
			t.Errorf("darban was asked %d times, last %q", len(srv.asked)-before, srv.asked[len(srv.asked)-1])
		}
	}
	srv.answer = doc("batch resume", "ok", 0, "null", okItems(ids[:2]))
	srv.as(srv.owner, "groups.resume", groupParams(ids[:2], ""))
	srv.answer = doc("batch add-days", "ok", 0, "null", okItems(ids[:2]))
	srv.as(srv.owner, "groups.add_days", groupParams(ids[:2], `,"days":7`))
	if got := srv.asked[len(srv.asked)-1]; !slices.Equal(got, []string{"batch", "add-days", "--json", "--days", "7", "--", ids[0], ids[1]}) {
		t.Errorf("add_days: %q", got)
	}
	srv.answer = doc("batch add-volume", "ok", 0, "null", okItems(ids[:2]))
	srv.as(srv.owner, "groups.add_volume", groupParams(ids[:2], `,"volume":500`))
	if got := srv.asked[len(srv.asked)-1]; !slices.Equal(got, []string{"batch", "add-volume", "--json", "--volume", "500", "--", ids[0], ids[1]}) {
		t.Errorf("add_volume: %q", got)
	}
}

// 51 users, nobody, a user twice, a malformed ID and a value out of range are refused before darban runs.
func TestGroupActionsAreRefusedBeforeAnythingChanges(t *testing.T) {
	srv := newServer(t)
	srv.answer = doc("batch suspend", "ok", 0, "null", "")
	ids := groupIDs(51)
	twice := []string{ids[0], ids[1], ids[0]}
	for name, c := range map[string]struct{ verb, params string }{
		"51 users":       {"groups.suspend", groupParams(ids, "")},
		"no users":       {"groups.suspend", `{"users":[]}`},
		"a user twice":   {"groups.resume", groupParams(twice, "")},
		"a malformed ID": {"groups.suspend", `{"users":["not-an-id"]}`},
		"zero days":      {"groups.add_days", groupParams(ids[:2], `,"days":0`)},
		"too many days":  {"groups.add_days", groupParams(ids[:2], `,"days":36501`)},
		"zero volume":    {"groups.add_volume", groupParams(ids[:2], `,"volume":0`)},
	} {
		before := len(srv.asked)
		if resp := srv.as(srv.owner, c.verb, c.params); resp.Error != "invalid" || len(srv.asked) != before {
			t.Errorf("%s: %+v, darban asked %d times", name, resp, len(srv.asked)-before)
		}
	}
}

// Some users done and some not is partial for the whole call, and every user says its own: ok, partial, or failed with
// its code. A user that failed does not make the others fail.
func TestAGroupWithMixedResultsIsPartial(t *testing.T) {
	srv := newServer(t)
	ids := groupIDs(4)
	srv.answer = doc("batch suspend", "partial", 3, "error", strings.Join([]string{
		itemRecord(ids[0], "ok", "-"), itemRecord(ids[1], "failed", "not_found"), itemRecord(ids[2], "partial", "-"),
		itemRecord(ids[3], "failed", "invalid"),
		`{"kind":"partial","fields":{"what":"user","id":"` + ids[1] + `","detail":"not done: not_found"}}`,
		`{"kind":"partial","fields":{"what":"session","id":"` + ids[2] + `","detail":"a connection could not be ended"}}`,
	}, ","))
	resp := srv.as(srv.owner, "groups.suspend", groupParams(ids, ""))
	var got v1.GroupResult
	result(t, resp, &got)
	if resp.Status != v1.StatusPartial || len(resp.Partial) != 2 || len(got.Users) != 4 {
		t.Fatalf("a mixed group: %+v", resp)
	}
	want := []v1.GroupItem{{User: ids[0], Status: v1.StatusOK}, {User: ids[1], Status: v1.StatusFailed, Error: "not_found", Code: v1.NotFoundIn(v1.AreaUser)},
		{User: ids[2], Status: v1.StatusPartial}, {User: ids[3], Status: v1.StatusFailed, Error: "invalid", Code: code(t, "invalid")}}
	if !slices.Equal(got.Users, want) {
		t.Errorf("the entries: %+v, want %+v", got.Users, want)
	}
	// A user darban said nothing of may have been done: partial, with the unknown effect said.
	srv.answer = doc("batch suspend", "ok", 0, "null", itemRecord(ids[0], "ok", "-"))
	resp = srv.as(srv.owner, "groups.suspend", groupParams(ids[:2], ""))
	result(t, resp, &got)
	if resp.Status != v1.StatusPartial || got.Users[1].Status != v1.StatusPartial || got.Users[0].Status != v1.StatusOK {
		t.Errorf("a user darban did not answer for: %+v", resp)
	}
}

// A viewer gets no group action; an operator does (TestGroupActionsRunOnceForTheGroup).
func TestGroupActionsAreForOwnerAndOperatorOnly(t *testing.T) {
	srv := newServer(t)
	ids := groupIDs(2)
	srv.answer = doc("batch suspend", "ok", 0, "null", okItems(ids))
	viewer := srv.add(identity.Viewer)
	before := len(srv.asked)
	for verb, extra := range map[string]string{"groups.suspend": "", "groups.resume": "", "groups.add_days": `,"days":1`,
		"groups.add_volume": `,"volume":1`} {
		if resp := srv.as(viewer, verb, groupParams(ids, extra)); resp.Code != code(t, "role_forbidden") {
			t.Errorf("%s: %+v", verb, resp)
		}
	}
	if len(srv.asked) != before {
		t.Errorf("darban was asked %d times for refused callers", len(srv.asked)-before)
	}
}

// A group counts against the person's rate limit as one request for each user, and is refused whole when the bucket is
// short, before anything changes.
func TestAGroupCountsOneRequestForEachUser(t *testing.T) {
	srv := newServer(t)
	personRates = map[identity.Role]rate{identity.Owner: {Burst: 120, PerSecond: 0.001}}
	ids := groupIDs(50)
	srv.answer = doc("batch suspend", "ok", 0, "null", okItems(ids))
	for i := range 2 {
		if resp := srv.as(srv.owner, "groups.suspend", groupParams(ids, "")); resp.Status != v1.StatusOK {
			t.Fatalf("group %d: %+v", i+1, resp)
		}
	}
	// 100 of 120 tokens are gone: a third group of 50 needs 50.
	before := len(srv.asked)
	resp := srv.as(srv.owner, "groups.suspend", groupParams(ids, ""))
	if resp.Code != code(t, "quota_exhausted") || len(srv.asked) != before {
		t.Errorf("a third group: %+v, darban asked %d times", resp, len(srv.asked)-before)
	}
	// What is left still serves a small group, and a refused group took only the request's own token.
	srv.answer = doc("batch suspend", "ok", 0, "null", okItems(ids[:3]))
	if resp := srv.as(srv.owner, "groups.suspend", groupParams(ids[:3], "")); resp.Status != v1.StatusOK {
		t.Errorf("a group of three after it: %+v", resp)
	}
}
