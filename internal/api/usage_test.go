//go:build linux

package api

import (
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	v1 "github.com/MohZeh/Darban-VPN/v2/api/v1"
	"github.com/MohZeh/Darban-VPN/v2/internal/identity"
	"github.com/MohZeh/Darban-VPN/v2/internal/users"
)

// moves counts what an open session of a profile has moved so far. Every session begins at the first call.
func (srv *server) moves(since int64, profile string, bytes uint64) {
	srv.t.Helper()
	out, err := srv.Host.Users.Count("11111111-2222-3333-4444-555555555555", []users.Traffic{{Profile: profile, Start: since, Bytes: bytes, Open: true}}, nil)
	if err != nil || out[0] != (users.Counted{}) {
		srv.t.Fatalf("%+v, %v", out, err)
	}
}

// usage.server is the hours of all users, and usage.user the days of one, whom the caller reaches.
func TestTheHistoryOfTheUsage(t *testing.T) {
	srv := newServer(t)
	viewer := srv.add(identity.Viewer)
	now, hour, day := srv.now.Unix(), int64(3600), int64(86400)
	since := now - day
	of := func(user, rest string) string { return fmt.Sprintf(`{"user":%q%s}`, user, rest) }
	srv.set(srv.sara, func(u map[string]any) { u["volume"], u["reset"] = 1000, users.Reset30 })

	look := func(m member, user, rest string) v1.UserUsage {
		t.Helper()
		var got v1.UserUsage
		result(t, srv.as(m, "usage.user", of(user, rest)), &got)
		return got
	}
	server := func(m member, params string) v1.ServerUsage {
		t.Helper()
		var got v1.ServerUsage
		result(t, srv.as(m, "usage.server", params), &got)
		return got
	}

	// Before the first byte every period is there, and none began.
	if got := look(srv.mine, srv.sara, ""); got.User != srv.sara || got.Used != 0 || got.Volume != 1000 || got.Reset != v1.Reset30 ||
		got.PeriodStart != 0 || len(got.Days) != 30 || got.Days[29].Start != now/day*day || got.Days[0].Start != (now/day-29)*day ||
		got.Days[29].Profiles == nil {
		t.Errorf("before the first byte: %+v", got)
	}

	// The first bytes were moved a day ago.
	srv.now = time.Unix(since, 0)
	srv.moves(since, saraProfile, 400)
	srv.moves(since, omidProfile, 50)
	srv.now = time.Unix(now, 0)
	srv.moves(since, saraProfile, 1100)
	want := v1.ServerUsage{Node: v1.NodeLocal, Hours: []v1.UsagePoint{{Start: (now/hour - 1) * hour}, {Start: now / hour * hour, Bytes: 700}}}
	if got := server(viewer, `{"hours":2}`); !reflect.DeepEqual(got, want) {
		t.Errorf("the server: %+v, want %+v", got, want)
	}
	if got := server(srv.owner, `{}`); len(got.Hours) != 24 {
		t.Errorf("all hours: %+v", got)
	}
	moved := func(start int64, bytes uint64) v1.UsageDay {
		return v1.UsageDay{Start: start, Profiles: []v1.ProfileUsage{{Profile: saraProfile, Node: v1.NodeLocal, Bytes: bytes}}}
	}
	if got, want := look(srv.mine, srv.sara, `,"days":2`), (v1.UserUsage{User: srv.sara, Used: 1100, Volume: 1000, Reset: v1.Reset30, PeriodStart: since,
		Days: []v1.UsageDay{moved((now/day-1)*day, 400), moved(now/day*day, 700)}}); !reflect.DeepEqual(got, want) {
		t.Errorf("the user: %+v, want %+v", got, want)
	}

	refused(t, "the server, by a service that reaches its own", srv.as(srv.mine, "usage.server", `{}`), "program_not_allowed")
	notFound(t, "a user of another service", srv.as(srv.mine, "usage.user", of(srv.omid, "")))
	notFound(t, "nobody", srv.as(srv.owner, "usage.user", of(strings.Repeat("f", 32), "")))
	for verb, params := range map[string][]string{"usage.server": {`{"hours":25}`, `{"hours":-1}`},
		"usage.user": {of(srv.sara, `,"days":31`), of(srv.sara, `,"days":-1`)}} {
		for _, p := range params {
			refused(t, verb+p, srv.as(srv.owner, verb, p), "invalid")
		}
	}

	// A file that cannot be read: the sum says that something is missing, and that user has no answer. Neither names a path.
	if err := os.WriteFile(filepath.Join(srv.Host.Users.UsageDir(), srv.sara+".json"), []byte("{"), 0o600); err != nil {
		t.Fatal(err)
	}
	if got := server(srv.owner, `{}`); got.Unread != 1 {
		t.Errorf("with a damaged file: %+v", got)
	}
	resp := srv.as(srv.mine, "usage.user", of(srv.sara, ""))
	refused(t, "the user of a damaged file", resp, "internal")
	if strings.Contains(resp.Detail, "/") {
		t.Errorf("a path is in the answer: %+v", resp)
	}
	if got := look(srv.owner, srv.omid, ""); got.Used != 50 || got.Volume != 0 {
		t.Errorf("the other user: %+v", got)
	}
	if len(srv.asked) != 0 {
		t.Errorf("darban was asked: %q", srv.asked)
	}
}
