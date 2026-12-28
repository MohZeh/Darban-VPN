//go:build linux

package api

import (
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"testing"

	v1 "github.com/MohZeh/Darban-VPN/v2/api/v1"
	"github.com/MohZeh/Darban-VPN/v2/internal/identity"
	"github.com/MohZeh/Darban-VPN/v2/internal/users"
)

// users.set_duration, users.set_start, users.set_volume and users.set_reset run darban user set-days|set-start|set-volume|
// set-reset for the caller, so the list of refused connections and the open sessions follow the change at once. What was not done after it is partial.
func TestTheLimitsAreChangedThroughDarban(t *testing.T) {
	srv := newServer(t)
	viewer := srv.add(identity.Viewer)
	sara, err := srv.Host.Users.Read(srv.sara)
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct{ verb, good, cmd, word, bad string }{
		{"users.set_duration", `,"duration":45`, "set-days", "45", `,"duration":-1`},
		{"users.set_duration", `,"duration":0`, "set-days", "0", fmt.Sprintf(`,"duration":%d`, users.MaxDays+1)},
		{"users.set_start", `,"start":"at","at":1796083200`, "set-start", "1796083200", `,"start":"at"`},
		{"users.set_start", `,"start":"created"`, "set-start", "created", `,"start":"created","at":5`},
		{"users.set_start", `,"start":"first"`, "set-start", "first", `,"start":"soon"`},
		{"users.set_volume", `,"volume":5368709120`, "set-volume", "5368709120", fmt.Sprintf(`,"volume":%d`, uint64(users.MaxVolume)+1)},
		{"users.set_volume", `,"volume":0`, "set-volume", "0", `,"volume":18446744073709551615`},
		{"users.set_reset", `,"reset":"30d"`, "set-reset", "30d", `,"reset":"weekly"`},
		{"users.set_reset", `,"reset":"never"`, "set-reset", "never", `,"reset":""`},
	} {
		on := func(user string, rest string) string { return fmt.Sprintf(`{"user":%q%s}`, user, rest) }
		srv.asked = nil
		refused(t, c.verb+" of a viewer", srv.as(viewer, c.verb, on(srv.sara, c.good)), "role_forbidden")
		refused(t, c.verb+c.bad, srv.as(srv.mine, c.verb, on(srv.sara, c.bad)), "invalid")
		refused(t, c.verb+" at another version", srv.as(srv.mine, c.verb, on(srv.sara, c.good+`,"if_version":99`)), "conflict")
		notFound(t, c.verb+" of another's", srv.as(srv.mine, c.verb, on(srv.omid, c.good)))
		if len(srv.asked) != 0 {
			t.Errorf("%s: darban was asked %v for a refused request", c.verb, srv.asked)
		}

		command := func(status string, exit int, reason, records string) {
			srv.answer = doc("user "+c.cmd, status, exit, reason, records)
		}
		command("ok", 0, "null", "")
		var got v1.User
		resp := srv.as(srv.mine, c.verb, on(srv.sara, c.good))
		result(t, resp, &got)
		want := []string{"user", c.cmd, "--json", "--caller", "program:" + srv.mine.id, "--", srv.sara, c.word}
		if resp.Status != v1.StatusOK || got.ID != srv.sara || !slices.Equal(srv.asked[0], want) {
			t.Errorf("%s%s: %+v, darban asked %q", c.verb, c.good, resp, srv.asked)
		}
		srv.as(srv.mine, c.verb, on(srv.sara, c.good+fmt.Sprintf(`,"if_version":%d`, sara.Version)))
		if last := srv.asked[len(srv.asked)-1]; !slices.Contains(last, "--if-version") || !slices.Contains(last, fmt.Sprint(sara.Version)) {
			t.Errorf("%s: the version is not given on: %q", c.verb, last)
		}
		command("ok", 0, "null", `{"kind":"open_session","fields":{"name":"`+saraProfile+`"}}`)
		if resp := srv.as(srv.mine, c.verb, on(srv.sara, c.good)); resp.Status != v1.StatusPartial || len(resp.Partial) != 1 || resp.Partial[0].What != partSession {
			t.Errorf("%s with a session left open: %+v", c.verb, resp)
		}
		command("partial", 3, "error", `{"kind":"partial","fields":{"what":"connect","id":"`+srv.sara+`","detail":"no list"}}`)
		if resp := srv.as(srv.mine, c.verb, on(srv.sara, c.good)); resp.Status != v1.StatusPartial || len(resp.Partial) != 1 {
			t.Errorf("%s partial: %+v", c.verb, resp)
		}
		for _, reason := range []string{"conflict", "user_limit_reached"} {
			command("failed", 1, reason, "")
			refused(t, c.verb+" refused by darban", srv.as(srv.mine, c.verb, on(srv.sara, c.good)), reason)
		}
	}
}

// A user says where their days stand: nothing without a limit, then waiting, until when, and ended.
func TestAUserSaysWhenTheirDaysEnd(t *testing.T) {
	srv := newServer(t)
	now := srv.now.Unix()
	for _, c := range []struct {
		days    int
		start   string
		started int64
		time    string
		ends    int64
	}{
		{0, "first", now, "", 0},
		{30, "first", 0, v1.TimeWaiting, 0},
		{30, "first", now, v1.TimeRunning, now + 30*86400},
		{30, "at", now - 30*86400, v1.TimeEnded, now},
	} {
		srv.set(srv.sara, func(u map[string]any) {
			u["duration"], u["start"] = c.days, c.start
			delete(u, "started")
			if c.started != 0 {
				u["started"] = c.started
			}
		})
		var got v1.User
		result(t, srv.as(srv.mine, "users.get", fmt.Sprintf(`{"user":%q}`, srv.sara)), &got)
		var page v1.UsersPage
		result(t, srv.as(srv.mine, "users.list", `{}`), &page)
		if got.Time != c.time || got.Ends != c.ends || len(page.Users) != 1 || page.Users[0].Time != c.time || page.Users[0].Ends != c.ends {
			t.Errorf("%d days, %s at %d: %+v, %+v", c.days, c.start, c.started, got, page.Users)
		}
	}
	before := len(srv.asked)
	refused(t, "a profile for an ended user", srv.as(srv.mine, "profiles.add", fmt.Sprintf(`{"user":%q}`, srv.sara)), "user_expired")
	if len(srv.asked) != before {
		t.Errorf("darban was asked for it: %q", srv.asked)
	}
}

// A user says what they have used and what is left. Once nothing is left they get no new profile, and darban is not asked for one.
func TestAUserSaysWhatTheyUsed(t *testing.T) {
	srv := newServer(t)
	now := srv.now.Unix()
	srv.set(srv.sara, func(u map[string]any) { u["volume"], u["reset"] = 1000, users.Reset30 })
	look := func() v1.User {
		t.Helper()
		var got v1.User
		result(t, srv.as(srv.mine, "users.get", fmt.Sprintf(`{"user":%q}`, srv.sara)), &got)
		var page v1.UsersPage
		result(t, srv.as(srv.mine, "users.list", `{}`), &page)
		if len(page.Users) != 1 || !reflect.DeepEqual(page.Users[0], got) {
			t.Errorf("users.list: %+v, users.get: %+v", page.Users, got)
		}
		return got
	}
	moved := func(bytes uint64) {
		t.Helper()
		// The first count of a server says when it began.
		out, err := srv.Host.Users.Count("11111111-2222-3333-4444-555555555555", []users.Traffic{{Profile: saraProfile, Start: now, Bytes: bytes, Open: true}}, nil)
		if err != nil || out[0] != (users.Counted{}) {
			t.Fatalf("%+v, %v", out, err)
		}
	}
	if u := look(); u.Used == nil || *u.Used != 0 || u.Left == nil || *u.Left != 1000 || u.UsedUp || u.Resets != u.Created+30*86400 {
		t.Errorf("before the first byte: %+v", u)
	}
	moved(400)
	if u := look(); *u.Used != 400 || *u.Left != 600 || u.UsedUp {
		t.Errorf("after 400 bytes: %+v", u)
	}
	moved(1100)
	if u := look(); *u.Used != 1100 || *u.Left != 0 || !u.UsedUp || u.Status != v1.UserActive {
		t.Errorf("when nothing is left: %+v", u)
	}
	before := len(srv.asked)
	add := fmt.Sprintf(`{"user":%q}`, srv.sara)
	refused(t, "a profile for a user without volume", srv.as(srv.mine, "profiles.add", add), "volume_used_up")
	if len(srv.asked) != before {
		t.Errorf("darban was asked for it: %q", srv.asked)
	}
	// Without a limit the usage is shown all the same.
	srv.set(srv.sara, func(u map[string]any) { u["volume"], u["reset"] = 0, users.ResetNever })
	if u := look(); *u.Used != 1100 || u.Left != nil || u.UsedUp || u.Resets != 0 {
		t.Errorf("without a limit: %+v", u)
	}
	if err := os.WriteFile(filepath.Join(srv.Host.Users.UsageDir(), srv.sara+".json"), []byte("{"), 0o600); err != nil {
		t.Fatal(err)
	}
	if u := look(); u.Used != nil {
		t.Errorf("a file that cannot be read: %+v", u)
	}
}
