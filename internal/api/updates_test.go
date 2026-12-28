package api

import (
	"fmt"
	"slices"
	"strings"
	"testing"

	v1 "github.com/MohZeh/Darban-VPN/v2/api/v1"
	"github.com/MohZeh/Darban-VPN/v2/internal/identity"
)

func versions(state, checked string) string {
	return fmt.Sprintf(`{"kind":"versions","fields":{"state":%q,"checked":%q,"installed":"1.1.0"}}`, state, checked)
}

func TestWhatCanBeUpdatedTo(t *testing.T) {
	srv := newServer(t)
	release := `,{"kind":"release","fields":{"version":"1.1.1","published":"1796076000","raises_data_format":"no"}}`
	previous := `,{"kind":"previous","fields":{"version":"1.0.1","possible":"no"}}`
	srv.answer = doc("update list", "ok", 0, "null", versions("new", "1796082600")+release+previous)
	var got v1.Updates
	result(t, srv.as(srv.add(identity.Operator), "update.list", `{}`), &got)
	if got.Current != "1.1.0" || got.State != v1.UpdatesNew || got.Checked != 1796082600 ||
		!slices.Equal(got.Offered, []v1.Release{{Version: "1.1.1", Published: 1796076000}}) ||
		got.Previous == nil || *got.Previous != (v1.Previous{Version: "1.0.1", Code: "DRB-UPD-201"}) {
		t.Errorf("%+v, %+v", got, got.Previous)
	}
	if want := []string{"update", "list", "--json", "--"}; len(srv.asked) != 1 || !slices.Equal(srv.asked[0], want) {
		t.Errorf("darban was asked %v, want %v", srv.asked, want)
	}
	// Nothing offered is never "up to date" by itself: the state says why, and one that is not known here is unknown.
	for said, want := range map[string]string{"current": v1.UpdatesCurrent, "offline": v1.UpdatesOffline, "limited": v1.UpdatesLimited,
		"bad": v1.UpdatesBad, "off": v1.UpdatesOff, "unknown": v1.UpdatesUnknown, "sleeping": v1.UpdatesUnknown} {
		srv.answer = doc("update list", "ok", 0, "null", versions(said, "0")+`,{"kind":"previous","fields":{"version":"1.0.9","possible":"yes"}}`)
		var got v1.Updates
		result(t, srv.as(srv.owner, "update.list", `{}`), &got)
		if got.State != want || got.Offered == nil || len(got.Offered) != 0 || got.Checked != 0 ||
			got.Previous == nil || *got.Previous != (v1.Previous{Version: "1.0.9", Possible: true}) {
			t.Errorf("%s: %+v, %+v", said, got, got.Previous)
		}
	}
	// A word that is not a plain no promises no way back.
	srv.answer = doc("update list", "ok", 0, "null", versions("new", "1")+strings.Replace(release, `"no"`, `"maybe"`, 1))
	var other v1.Updates
	result(t, srv.as(srv.owner, "update.list", `{}`), &other)
	if len(other.Offered) != 1 || !other.Offered[0].RaisesDataFormat || other.Previous != nil {
		t.Errorf("%+v", other)
	}
	srv.answer = doc("update list", "ok", 0, "null", "")
	want(t, "no record", "internal", srv.as(srv.owner, "update.list", `{}`))
}

func TestAnUpdateAndTheWayBackAreJobs(t *testing.T) {
	srv := newServer(t)
	job := strings.Repeat("ab", 16)
	for _, c := range []struct {
		verb, params string
		args         []string
	}{
		{"update.run", `{"version":"1.1.1"}`, []string{"update.run", "--offered", "1.1.1"}},
		{"update.run", `{"version":"1.2.0-rc.1"}`, []string{"update.run", "--offered", "1.2.0-rc.1"}},
		{"update.rollback", `{}`, []string{"update.rollback"}},
	} {
		srv.answer = doc("job start", "ok", 0, "null", `{"kind":"job","fields":{"id":"`+job+`","what":"`+c.verb+`"}}`)
		var ref v1.JobRef
		result(t, srv.as(srv.owner, c.verb, c.params), &ref)
		want := append([]string{"job", "start", "--json", "--actor", "person:" + srv.owner.id, "--"}, c.args...)
		if ref.Job != job || !slices.Equal(srv.asked[len(srv.asked)-1], want) {
			t.Errorf("%+v; darban was asked %v, want %v", ref, srv.asked[len(srv.asked)-1], want)
		}
	}
	refused := func(verb, params, reason, word, name, code string) {
		t.Helper()
		srv.answer = doc("job start", "failed", 1, reason, `{"kind":"why","fields":{"word":"`+word+`"}}`)
		if resp := srv.as(srv.owner, verb, params); resp.Error != name || resp.Code != code || !strings.HasSuffix(resp.Detail, ": "+word) {
			t.Errorf("%s, %s: %+v", verb, word, resp)
		}
	}
	refused("update.run", `{"version":"1.1.2"}`, "not_found", "not_offered", "not_found", "DRB-UPD-204")
	refused("update.rollback", `{}`, "not_found", "no_previous", "not_found", "DRB-UPD-204")
	refused("update.rollback", `{}`, "data_format_newer", "previous_version", "data_format_newer", "DRB-UPD-201")
	refused("update.rollback", `{}`, "conflict", "change_waiting", "conflict", code(t, "conflict"))
	refused("update.rollback", `{}`, "unavailable", "restore_unfinished", "unavailable", code(t, "unavailable"))
	operator := srv.add(identity.Operator)
	for verb, params := range map[string]string{"update.run": `{"version":"1.1.1"}`, "update.rollback": `{}`} {
		want(t, verb+" by an operator", "role_forbidden", srv.as(operator, verb, params))
	}
}

// H1: a version is a number. No address, file or command reaches darban, and none is repeated in the answer.
func TestAnUpdateTakesOnlyAVersion(t *testing.T) {
	srv := newServer(t)
	for _, text := range []string{"", "latest", "v1.1.1", "1.1", "1.1.1 ", "1.1.1;id", "--offered", "https://example.com/x.tar.gz",
		"/root/darban.tar.gz", "../1.1.1", "1.1.1-dev.1", "1.1.1\n2"} {
		resp := srv.as(srv.owner, "update.run", fmt.Sprintf(`{"version":%q}`, text))
		if want(t, text, "invalid", resp); len(text) > 6 && strings.Contains(resp.Detail, text) {
			t.Errorf("%q is repeated: %q", text, resp.Detail)
		}
	}
	for verb, params := range map[string]string{"update.run": `{"version":"1.1.1","url":"https://example.com/x"}`,
		"update.rollback": `{"version":"1.0.1"}`, "update.list": `{"url":"https://example.com/x"}`} {
		want(t, verb, "bad_request", srv.as(srv.owner, verb, params))
	}
	if len(srv.asked) != 0 {
		t.Errorf("darban was asked %v", srv.asked)
	}
}
