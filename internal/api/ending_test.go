//go:build linux

package api

import (
	"encoding/base64"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	v1 "github.com/MohZeh/Darban-VPN/v2/api/v1"
	"github.com/MohZeh/Darban-VPN/v2/internal/identity"
	"github.com/MohZeh/Darban-VPN/v2/internal/programs"
	"github.com/MohZeh/Darban-VPN/v2/internal/users"
)

// users.add_days and users.add_volume run darban user add-days|add-volume on a user the caller reaches, with the
// bounds and refusals of the group actions.
func TestDaysAndVolumeAreAddedToOneUser(t *testing.T) {
	srv := newServer(t)
	srv.set(srv.sara, func(u map[string]any) { u["duration"], u["volume"] = 30, 1000 })
	last := func() []string { return srv.asked[len(srv.asked)-1] }
	viewer := srv.add(identity.Viewer)
	for _, c := range []struct {
		verb, field string
		command     []string
	}{
		{"users.add_days", `"days":10`, []string{"user", "add-days", "--json", "--caller", "program:" + srv.mine.id, "--", srv.sara, "10"}},
		{"users.add_volume", `"volume":500`, []string{"user", "add-volume", "--json", "--caller", "program:" + srv.mine.id, "--", srv.sara, "500"}},
	} {
		params := fmt.Sprintf(`{"user":%q,%s}`, srv.sara, c.field)
		srv.answer = doc(c.command[0]+" "+c.command[1], "ok", 0, "null", "")
		resp := srv.as(srv.mine, c.verb, params)
		var got v1.User
		result(t, resp, &got)
		if resp.Status != v1.StatusOK || got.ID != srv.sara || !slices.Equal(last(), c.command) {
			t.Errorf("%s: %+v, darban asked %q", c.verb, resp, last())
		}
		srv.answer = doc("user "+c.command[1], "partial", 3, "error",
			`{"kind":"partial","fields":{"what":"user","id":"`+srv.sara+`","detail":"not all of it"}}`)
		if resp := srv.as(srv.mine, c.verb, params); resp.Status != v1.StatusPartial || len(resp.Partial) != 1 {
			t.Errorf("%s partial: %+v", c.verb, resp)
		}
		srv.answer = doc("user "+c.command[1], "failed", 1, "invalid", "")
		if resp := srv.as(srv.mine, c.verb, params); resp.Status != v1.StatusFailed || resp.Error != "invalid" {
			t.Errorf("%s refused by darban: %+v", c.verb, resp)
		}

		before := len(srv.asked)
		notFound(t, "another's user", srv.as(srv.mine, c.verb, fmt.Sprintf(`{"user":%q,%s}`, srv.omid, c.field)))
		if resp := srv.as(viewer, c.verb, params); resp.Code != code(t, "role_forbidden") {
			t.Errorf("a viewer's %s: %+v", c.verb, resp)
		}
		stale := fmt.Sprintf(`{"user":%q,%s,"if_version":99}`, srv.sara, c.field)
		if resp := srv.as(srv.mine, c.verb, stale); resp.Error != "conflict" {
			t.Errorf("%s with a stale version: %+v", c.verb, resp)
		}
		// Omid has no limit, so there is nothing to add to.
		if resp := srv.as(srv.owner, c.verb, fmt.Sprintf(`{"user":%q,%s}`, srv.omid, c.field)); resp.Error != "invalid" {
			t.Errorf("%s with no limit: %+v", c.verb, resp)
		}
		if len(srv.asked) != before {
			t.Errorf("%s: darban was asked for a refused request", c.verb)
		}
	}
	before := len(srv.asked)
	for verb, fields := range map[string][]string{
		"users.add_days":   {`"days":0`, `"days":-1`, fmt.Sprintf(`"days":%d`, users.MaxDays+1)},
		"users.add_volume": {`"volume":0`, fmt.Sprintf(`"volume":%d`, uint64(users.MaxVolume)+1)},
	} {
		for _, field := range fields {
			if resp := srv.as(srv.owner, verb, fmt.Sprintf(`{"user":%q,%s}`, srv.sara, field)); resp.Error != "invalid" {
				t.Errorf("%s %s: %+v", verb, field, resp)
			}
		}
	}
	if len(srv.asked) != before {
		t.Errorf("darban was asked for values out of bounds")
	}
}

// users.expiring is darban expiring --json, limited to what the caller reaches; a certificate no user holds is only for
// a caller that reaches every user.
func TestExpiringIsLimitedToWhatTheCallerReaches(t *testing.T) {
	srv := newServer(t)
	const nobody = "z2z2z2z2z2z2z2z2"
	cert := func(id string) string {
		return fmt.Sprintf(`{"id":%q,"name":"n","expires":1800000000,"expires_day":"2027-01-15","days_left":3}`, id)
	}
	end := func(id string) string {
		return fmt.Sprintf(`{"id":%q,"name":"n","duration_days":30,"ends":1800000000,"ends_day":"2027-01-15","days_left":3,"ended":false}`, id)
	}
	srv.answer = fmt.Sprintf(`{"version":1,"kind":"expiring","generated":5,"days":30,"certificates":[%s,%s,%s],"users":[%s,%s]}`,
		cert(saraProfile), cert(omidProfile), cert(nobody), end(srv.sara), end(srv.omid))

	read := func(resp v1.Response) v1.Expiring {
		var got v1.Expiring
		result(t, resp, &got)
		if resp.Status != v1.StatusOK || got.Days != 30 {
			t.Errorf("expiring: %+v", resp)
		}
		return got
	}
	got := read(srv.as(srv.mine, "users.expiring", `{}`))
	if len(got.Certificates) != 1 || got.Certificates[0].ID != saraProfile || got.Certificates[0].User != srv.sara ||
		len(got.Users) != 1 || got.Users[0].ID != srv.sara || got.Users[0].Duration != 30 {
		t.Errorf("own: %+v", got)
	}
	got = read(srv.as(srv.owner, "users.expiring", `{"days":7}`))
	if len(got.Certificates) != 3 || got.Certificates[1].User != srv.omid || got.Certificates[2].User != "" ||
		len(got.Users) != 2 {
		t.Errorf("all: %+v", got)
	}
	want := [][]string{{"expiring", "--json"}, {"expiring", "--json", "--days", "7"}}
	if len(srv.asked) != 2 || !slices.Equal(srv.asked[0], want[0]) || !slices.Equal(srv.asked[1], want[1]) {
		t.Errorf("darban was asked %v", srv.asked)
	}
	for _, params := range []string{`{"days":-1}`, `{"days":36501}`} {
		if resp := srv.as(srv.owner, "users.expiring", params); resp.Error != "invalid" {
			t.Errorf("%s: %+v", params, resp)
		}
	}
	srv.answer = doc("expiring", "failed", 1, "unavailable", `{"kind":"why","fields":{"word":"restore_unfinished"}}`)
	if resp := srv.as(srv.owner, "users.expiring", `{}`); resp.Error != "unavailable" {
		t.Errorf("an unfinished restore: %+v", resp)
	}
	srv.answer = "not a document"
	if resp := srv.as(srv.owner, "users.expiring", `{}`); resp.Status != v1.StatusFailed {
		t.Errorf("no document: %+v", resp)
	}
}

const profileText = "client\n<key>\nDOWNLOAD-TEST-PRIVATE-KEY\n</key>\n"

func downloadAnswer() string {
	return doc("profile download", "ok", 0, "null", fmt.Sprintf(`{"kind":"profile_file","fields":{"name":%q,"content":%q}}`,
		saraProfile, base64.StdEncoding.EncodeToString([]byte(profileText))))
}

// holds fails when a file under dir holds the profile, as text or in base64.
func holds(t *testing.T, dir string) {
	t.Helper()
	filepath.WalkDir(dir, func(path string, d os.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return err
		}
		data, err := os.ReadFile(path)
		if err != nil {
			return nil
		}
		for _, secret := range []string{"DOWNLOAD-TEST-PRIVATE-KEY", base64.StdEncoding.EncodeToString([]byte(profileText))} {
			if strings.Contains(string(data), secret) {
				t.Errorf("%s holds the profile", path)
			}
		}
		return nil
	})
}

// The file of a profile holds its private key, so it is for who may change users: a program with the scope read alone does
// not get it, whatever its reach or the role of the person.
func TestADownloadNeedsTheScopeManage(t *testing.T) {
	srv := newServer(t)
	srv.answer = downloadAnswer()
	params := fmt.Sprintf(`{"user":%q,"profile":%q}`, srv.sara, saraProfile)
	small := srv.program(programs.New{Name: "Small", Kind: identity.Console, Scopes: []identity.Scope{identity.ScopeRead}})
	for who, m := range map[string]member{"a service that only reads": srv.service("Reader", identity.ReachAll, identity.ScopeRead),
		"the owner through a console that only reads": srv.signIn(srv.owner, small)} {
		if resp := srv.as(m, "users.get", fmt.Sprintf(`{"user":%q}`, srv.sara)); resp.Status != v1.StatusOK {
			t.Errorf("%s reads the user: %+v", who, resp)
		}
		if resp := srv.as(m, "profiles.download", params); resp.Code != code(t, "program_not_allowed") {
			t.Errorf("%s: %+v", who, resp)
		}
	}
	if len(srv.asked) != 0 {
		t.Errorf("darban was asked %q", srv.asked)
	}
	var got v1.ProfileFile
	result(t, srv.as(srv.service("Shop", identity.ReachAll, identity.ScopeManage), "profiles.download", params), &got)
	if got.File != profileText {
		t.Errorf("a service with manage: %+v", got)
	}
}

// profiles.download returns the whole file through darban profile download, and keeps it nowhere: no share, not in
// the audit or requests.json.
func TestAProfileIsDownloadedAndKeptNowhere(t *testing.T) {
	srv := newServer(t)
	srv.answer = downloadAnswer()
	params := fmt.Sprintf(`{"user":%q,"profile":%q}`, srv.sara, saraProfile)
	for _, c := range []struct{ params, protocol, transport string }{
		{params, "auto", v1.TransportUDP},
		{fmt.Sprintf(`{"user":%q,"profile":%q,"transport":"tcp"}`, srv.sara, saraProfile), "tcp", v1.TransportTCP},
	} {
		resp := srv.by(srv.mine, v1.Request{Verb: "profiles.download", RequestID: "d-" + c.protocol,
			Params: json.RawMessage(c.params)})
		var got v1.ProfileFile
		result(t, resp, &got)
		want := v1.ProfileFile{Profile: saraProfile, Name: got.Name, Engine: v1.EngineOpenVPN, FileType: v1.FileTypeOVPN,
			Transport: c.transport, File: profileText}
		if resp.Status != v1.StatusOK || got != want || got.Name == "" {
			t.Errorf("%s: %+v", c.protocol, resp)
		}
		asked := []string{"profile", "download", "--json", "--user", srv.sara, "--protocol", c.protocol, "--", saraProfile}
		if !slices.Equal(srv.asked[len(srv.asked)-1], asked) {
			t.Errorf("darban was asked %q", srv.asked[len(srv.asked)-1])
		}
	}
	holds(t, srv.Dir)
	holds(t, srv.Host.Users.Dir)
	if _, err := os.Stat(srv.Host.Links); err == nil {
		t.Error("a download made a link")
	}

	// A download that fails, or gives no whole answer, has no file and no content in its error.
	for name, answer := range map[string]string{
		"failed":  doc("profile download", "failed", 1, "unavailable", ""),
		"partial": doc("profile download", "partial", 3, "error", `{"kind":"partial","fields":{"what":"command","id":"-","detail":"stopped"}}`),
		"nothing": doc("profile download", "ok", 0, "null", ""),
		"garbage": profileText,
	} {
		srv.answer = answer
		resp := srv.as(srv.mine, "profiles.download", params)
		data, _ := json.Marshal(resp)
		if resp.Status != v1.StatusFailed || strings.Contains(string(data), "DOWNLOAD-TEST-PRIVATE-KEY") {
			t.Errorf("%s: %s", name, data)
		}
	}

	before := len(srv.asked)
	notFound(t, "another's profile", srv.as(srv.mine, "profiles.download",
		fmt.Sprintf(`{"user":%q,"profile":%q}`, srv.omid, omidProfile)))
	notFound(t, "a profile of another user", srv.as(srv.mine, "profiles.download",
		fmt.Sprintf(`{"user":%q,"profile":%q}`, srv.sara, omidProfile)))
	if resp := srv.as(srv.mine, "profiles.download",
		fmt.Sprintf(`{"user":%q,"profile":%q,"transport":"sctp"}`, srv.sara, saraProfile)); resp.Error != "invalid" {
		t.Errorf("an unknown transport: %+v", resp)
	}
	viewer := srv.add(identity.Viewer)
	if resp := srv.as(viewer, "profiles.download", params); resp.Code != code(t, "role_forbidden") {
		t.Errorf("a viewer's download: %+v", resp)
	}
	if len(srv.asked) != before {
		t.Errorf("darban was asked for a refused request")
	}
}

// H4: the four cases in which no file is handed out; darban is never asked.
func TestNoFileForWhoMayNotConnect(t *testing.T) {
	for _, c := range []struct {
		name, refusal string
		change        func(srv *server, u map[string]any)
	}{
		{"a suspended user", "not_servable", func(_ *server, u map[string]any) { u["status"] = "suspended" }},
		{"an expired user", "user_expired", func(srv *server, u map[string]any) {
			u["duration"], u["start"], u["started"] = 30, "at", srv.now.Unix()-31*86400
		}},
		{"a revoked profile", "not_servable", func(srv *server, u map[string]any) {
			p := u["profiles"].([]any)[0].(map[string]any)
			p["status"], p["revoked"] = "revoked", srv.now.Unix()
		}},
		{"a removed profile", "not_found", func(srv *server, u map[string]any) {
			p := u["profiles"].([]any)[0].(map[string]any)
			p["status"], p["revoked"] = "removed", srv.now.Unix()
		}},
	} {
		srv := newServer(t)
		srv.answer = downloadAnswer()
		srv.set(srv.sara, func(u map[string]any) { c.change(srv, u) })
		resp := srv.as(srv.mine, "profiles.download", fmt.Sprintf(`{"user":%q,"profile":%q}`, srv.sara, saraProfile))
		if resp.Status != v1.StatusFailed || resp.Error != c.refusal || len(srv.asked) != 0 {
			t.Errorf("%s: %+v, darban asked %v", c.name, resp, srv.asked)
		}
	}
}
