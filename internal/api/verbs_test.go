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
	"time"

	v1 "github.com/MohZeh/Darban-VPN/v2/api/v1"
	"github.com/MohZeh/Darban-VPN/v2/internal/eventlog"
	"github.com/MohZeh/Darban-VPN/v2/internal/identity"
	"github.com/MohZeh/Darban-VPN/v2/internal/node"
	"github.com/MohZeh/Darban-VPN/v2/internal/strictjson"
	"github.com/MohZeh/Darban-VPN/v2/internal/users"
)

// engine is OpenVPN in memory. What only server.conf says, its network, its certificate and its CRL, is read from conf as
// OpenVPN's own engine reads it.
type engine struct {
	conns  []node.Conn
	ended  []string
	silent error // the engine cannot say who is connected
	conf   string
}

func (e *engine) Nets() ([]node.Net, error)   { return (&node.OpenVPN{Conf: e.conf}).Nets() }
func (e *engine) ServerCert() ([]byte, error) { return (&node.OpenVPN{Conf: e.conf}).ServerCert() }
func (e *engine) CRL() (string, error)        { return (&node.OpenVPN{Conf: e.conf}).CRL() }

func (e *engine) Name() string                { return v1.EngineOpenVPN }
func (e *engine) Conns() ([]node.Conn, error) { return slices.Clone(e.conns), e.silent }
func (e *engine) End(id string) error {
	for i, c := range e.conns {
		if c.ID == id {
			e.conns = slices.Delete(e.conns, i, i+1)
			e.ended = append(e.ended, id)
			return nil
		}
	}
	return node.ErrNoConn
}

// server is a fixture with a host of its own: two services whose reach is own, a user of each, and
// darban's commands answered by a fake that keeps what it was asked.
type server struct {
	*fixture
	engine       *engine
	mine, theirs member
	sara, omid   string // the users of mine and of theirs
	asked        [][]string
	answer       string
}

const saraProfile, omidProfile = "k7m2p9xq4tw8n3ra", "h3ve8zb5c2mq7xks"

func newServer(t *testing.T) *server {
	t.Helper()
	f := newFixture(t)
	generous(t)
	dir := t.TempDir()
	srv := &server{fixture: f, engine: &engine{}}
	srv.mine, srv.theirs = f.service("Mine", identity.ReachOwn), f.service("Theirs", identity.ReachOwn)
	usersDir := filepath.Join(dir, "users")
	if err := os.MkdirAll(usersDir, 0o700); err != nil {
		t.Fatal(err)
	}
	f.Host = &Host{
		Users:  &users.Store{Dir: usersDir, Identity: f.Identity, Now: f.Now},
		Node:   &node.Node{ID: v1.NodeLocal, Engine: srv.engine},
		Links:  filepath.Join(dir, "links"),
		Events: &eventlog.Log{Dir: filepath.Join(dir, "events"), Now: f.Now},
		Darban: func(args ...string) ([]byte, error) {
			srv.asked = append(srv.asked, args)
			return []byte(srv.answer), nil
		},
		QR: func(string) (string, error) { return `<svg xmlns="http://www.w3.org/2000/svg"></svg>`, nil },
	}
	for _, u := range []struct {
		to      *string
		name    string
		owner   string
		profile string
	}{{&srv.sara, "Sara", srv.mine.id, saraProfile}, {&srv.omid, "Omid", srv.theirs.id, omidProfile}} {
		by := identity.Request{Channel: identity.ByProgram, Actor: identity.Actor{Program: u.owner}}
		made, err := f.Host.Users.Create(by, users.NewUser{Name: u.name, Profiles: []users.NewProfile{{ID: u.profile}}})
		if err != nil {
			t.Fatal(err)
		}
		*u.to = made.ID
	}
	srv.engine.conns = []node.Conn{
		{ID: "17", Name: saraProfile, Transport: "udp", Address: "198.51.100.23", VPNAddress: "10.8.0.14", Since: 1796077800,
			BytesIn: 734003200, BytesOut: 52428800},
		{ID: "18", Name: omidProfile, Transport: "tcp", Since: 1796077900},
	}
	return srv
}

// set changes a user's file as G10 or G21 would: a state, or a duration that has ended.
func (srv *server) set(id string, change func(u map[string]any)) {
	srv.t.Helper()
	path := filepath.Join(srv.Host.Users.Dir, id+".json")
	data, err := os.ReadFile(path)
	if err != nil {
		srv.t.Fatal(err)
	}
	var u map[string]any
	json.Unmarshal(data, &u)
	change(u)
	data, _ = json.Marshal(u)
	if err := os.WriteFile(path, data, 0o600); err != nil {
		srv.t.Fatal(err)
	}
}

// link writes the record of an open link, as darban does.
func (srv *server) link(key, profile, transport string) {
	srv.t.Helper()
	if err := os.MkdirAll(srv.Host.Links, 0o700); err != nil {
		srv.t.Fatal(err)
	}
	text := fmt.Sprintf("name=%s\nexpires=%d\ncreated=%d\ndownloads=0\n", profile, time.Now().Unix()+86400, srv.now.Unix()-60)
	if transport != "" {
		text += "transport=" + transport + "\n"
	}
	if err := os.WriteFile(filepath.Join(srv.Host.Links, key+".meta"), []byte(text), 0o600); err != nil {
		srv.t.Fatal(err)
	}
}

func result(t *testing.T, resp v1.Response, to any) {
	t.Helper()
	if resp.Status == v1.StatusFailed {
		t.Fatalf("failed: %+v", resp)
	}
	if err := strictjson.Decode(resp.Result, to); err != nil {
		t.Fatalf("%v: %s", err, resp.Result)
	}
}

func notFound(t *testing.T, what string, resp v1.Response) {
	t.Helper()
	if resp.Error != v1.NotFound {
		t.Errorf("%s: %+v, want not_found", what, resp)
	}
}

func TestSessionsAreTheCallersOwn(t *testing.T) {
	srv := newServer(t)
	var list v1.VPNSessions
	result(t, srv.as(srv.mine, "sessions.list", `{}`), &list)
	if len(list.Sessions) != 1 || list.Sessions[0].User != srv.sara || list.Sessions[0].Node != "local" ||
		list.Sessions[0].Engine != "openvpn" || list.Sessions[0].Address != "198.51.100.23" {
		t.Errorf("the caller's own sessions: %+v", list)
	}
	result(t, srv.as(srv.owner, "sessions.list", `{}`), &list)
	if len(list.Sessions) != 2 {
		t.Errorf("the owner's: %+v", list)
	}
	notFound(t, "another's user", srv.as(srv.mine, "sessions.list", fmt.Sprintf(`{"user":%q}`, srv.omid)))
	if resp := srv.as(srv.mine, "sessions.end", `{"session":"18"}`); resp.Code != "DRB-VPN-204" {
		t.Errorf("another's session: %+v", resp)
	}
	if len(srv.engine.ended) != 0 {
		t.Fatalf("ended %v", srv.engine.ended)
	}
	if resp := srv.as(srv.mine, "sessions.end", `{"session":"17"}`); resp.Status != v1.StatusOK {
		t.Errorf("their own: %+v", resp)
	}
	if !slices.Equal(srv.engine.ended, []string{"17"}) {
		t.Errorf("ended %v", srv.engine.ended)
	}
}

// N30-13: a caller's view is never the state. The session the caller listed has ended since, and its ID is now
// nobody's: the node reads the sessions again before it ends one, and refuses.
func TestAStaleSessionIsRefusedWhenItIsEnded(t *testing.T) {
	srv := newServer(t)
	var list v1.VPNSessions
	result(t, srv.as(srv.mine, "sessions.list", `{}`), &list)
	srv.engine.conns = srv.engine.conns[1:]
	if resp := srv.as(srv.mine, "sessions.end", fmt.Sprintf(`{"session":%q}`, list.Sessions[0].ID)); resp.Error != v1.NotFound {
		t.Errorf("a session that ended since it was listed: %+v", resp)
	}
	if len(srv.engine.ended) != 0 {
		t.Errorf("ended %v", srv.engine.ended)
	}
}

func TestSharesAreTheCallersOwn(t *testing.T) {
	srv := newServer(t)
	saraLink, omidLink := strings.Repeat("a", 64), strings.Repeat("b", 64)
	srv.link(saraLink, saraProfile, "tcp")
	srv.link(omidLink, omidProfile, "")
	var list v1.Shares
	result(t, srv.as(srv.mine, "shares.list", `{}`), &list)
	if len(list.Shares) != 1 || list.Shares[0].ID != saraLink || list.Shares[0].Transport != "tcp" || list.Shares[0].URL != "" ||
		list.Shares[0].Engine != v1.EngineOpenVPN || list.Shares[0].FileType != v1.FileTypeOVPN {
		t.Errorf("the caller's own shares: %+v", list)
	}
	result(t, srv.as(srv.owner, "shares.list", fmt.Sprintf(`{"profile":%q}`, omidProfile)), &list)
	if len(list.Shares) != 1 || list.Shares[0].User != srv.omid || list.Shares[0].Transport != "udp" {
		t.Errorf("one profile's: %+v", list)
	}
	notFound(t, "another's share", srv.as(srv.mine, "shares.end", fmt.Sprintf(`{"share":%q}`, omidLink)))
	notFound(t, "no share", srv.as(srv.mine, "shares.end", `{"share":"x"}`))
	if len(srv.asked) != 0 {
		t.Fatalf("darban was asked %v", srv.asked)
	}
	srv.answer = `{"version":1,"kind":"result","command":"profile end-link","status":"ok","exit":0,"reason":null,"records":[{"kind":"cancelled","fields":{"name":"` + saraProfile + `"}}]}`
	if resp := srv.as(srv.mine, "shares.end", fmt.Sprintf(`{"share":%q}`, saraLink)); resp.Status != v1.StatusOK {
		t.Errorf("their own: %+v", resp)
	}
	if want := []string{"profile", "end-link", "--json", "--", saraLink}; len(srv.asked) != 1 || !slices.Equal(srv.asked[0], want) {
		t.Errorf("darban was asked %v, want %v", srv.asked, want)
	}
}

func TestAShareIsMadeByDarban(t *testing.T) {
	srv := newServer(t)
	srv.answer = `{"version":1,"kind":"result","command":"profile link","status":"ok","exit":0,"reason":null,"records":[` +
		`{"kind":"profile","fields":{"name":"` + saraProfile + `","path":"/x"}},` +
		`{"kind":"share","fields":{"id":"` + strings.Repeat("c", 64) + `","expires":"1800086400","url":"https://vpn.example.com:8443/l/t"}}]}`
	var share v1.Share
	result(t, srv.as(srv.mine, "shares.create", fmt.Sprintf(`{"user":%q,"profile":%q,"transport":"tcp","lifetime":3600}`,
		srv.sara, saraProfile)), &share)
	if share.URL != "https://vpn.example.com:8443/l/t" || !strings.HasPrefix(share.QRSVG, "<svg") || share.Transport != "tcp" ||
		share.User != srv.sara || share.Expires != 1800086400 || share.Engine != v1.EngineOpenVPN || share.FileType != v1.FileTypeOVPN {
		t.Errorf("the share: %+v", share)
	}
	want := []string{"profile", "link", "--json", "--user", srv.sara, "--protocol", "tcp", "--lifetime", "3600", "--", saraProfile}
	if len(srv.asked) != 1 || !slices.Equal(srv.asked[0], want) {
		t.Errorf("darban was asked %v, want %v", srv.asked, want)
	}
	notFound(t, "another's profile", srv.as(srv.mine, "shares.create",
		fmt.Sprintf(`{"user":%q,"profile":%q,"transport":"tcp"}`, srv.omid, omidProfile)))
	notFound(t, "a profile of another user", srv.as(srv.mine, "shares.create",
		fmt.Sprintf(`{"user":%q,"profile":%q,"transport":"tcp"}`, srv.sara, omidProfile)))
	if resp := srv.as(srv.mine, "shares.create", fmt.Sprintf(`{"user":%q,"profile":%q,"transport":"ftp"}`, srv.sara, saraProfile)); resp.Error != "invalid" {
		t.Errorf("a transport of no kind: %+v", resp)
	}
	if len(srv.asked) != 1 {
		t.Errorf("darban was asked %v", srv.asked)
	}
}

// H4: a suspended user, or one whose time is up, gets no profile through the interface; darban is never asked.
func TestASuspendedUserGetsNoProfile(t *testing.T) {
	srv := newServer(t)
	ask := func() v1.Response {
		return srv.as(srv.mine, "shares.create", fmt.Sprintf(`{"user":%q,"profile":%q,"transport":"udp"}`, srv.sara, saraProfile))
	}
	srv.set(srv.sara, func(u map[string]any) { u["status"] = "suspended" })
	if resp := ask(); resp.Error != "not_servable" || resp.Code != "DRB-USER-206" {
		t.Errorf("suspended: %+v", resp)
	}
	if resp := srv.as(srv.owner, "profiles.add", fmt.Sprintf(`{"user":%q}`, srv.sara)); resp.Error != "not_servable" {
		t.Errorf("a new profile for a suspended user: %+v", resp)
	}
	srv.set(srv.sara, func(u map[string]any) {
		u["status"], u["duration"], u["start"], u["started"] = "active", 30, "at", srv.now.Unix()-31*86400
	})
	if resp := ask(); resp.Error != "user_expired" {
		t.Errorf("past their time: %+v", resp)
	}
	if len(srv.asked) != 0 {
		t.Errorf("darban was asked %v", srv.asked)
	}
}

// B4-05: profiles.revoke is darban profile revoke, the CA and then the CRL; a CRL that was not published is partial,
// never failed, and never "not revoked".
func TestARevokeIsTheWholeRevocation(t *testing.T) {
	srv := newServer(t)
	srv.answer = `{"version":1,"kind":"result","command":"profile revoke","status":"partial","exit":3,"reason":"error","records":[` +
		`{"kind":"partial","fields":{"what":"crl","id":"` + saraProfile + `","detail":"it is revoked in the CA, but the CRL was not published"}}]}`
	resp := srv.as(srv.mine, "profiles.revoke", fmt.Sprintf(`{"user":%q,"profile":%q}`, srv.sara, saraProfile))
	if resp.Status != v1.StatusPartial || len(resp.Partial) != 1 || resp.Partial[0].What != "crl" {
		t.Errorf("a revoke without its CRL: %+v", resp)
	}
	var u v1.User
	result(t, resp, &u)
	want := []string{"profile", "revoke", "--json", "--yes", "--user", srv.sara, "--", saraProfile}
	if len(srv.asked) != 1 || !slices.Equal(srv.asked[0], want) {
		t.Errorf("darban was asked %v, want %v", srv.asked, want)
	}
	srv.answer = `{"version":1,"kind":"result","command":"profile revoke","status":"failed","exit":1,"reason":"conflict","records":[]}`
	if resp := srv.as(srv.mine, "profiles.revoke", fmt.Sprintf(`{"user":%q,"profile":%q}`, srv.sara, saraProfile)); resp.Error != "conflict" {
		t.Errorf("a revoke darban refused under its lock: %+v", resp)
	}
	notFound(t, "another's profile", srv.as(srv.mine, "profiles.revoke", fmt.Sprintf(`{"user":%q,"profile":%q}`, srv.omid, omidProfile)))
	if len(srv.asked) != 2 {
		t.Errorf("darban was asked %v", srv.asked)
	}
}

func TestEventsAreTheCallersOwn(t *testing.T) {
	srv := newServer(t)
	for _, e := range []struct{ kind, user, profile, detail string }{
		{eventlog.Connected, srv.sara, saraProfile, ""}, {eventlog.Connected, srv.omid, omidProfile, ""},
		{eventlog.SettingsRolledBack, "", "", "port"}, {eventlog.Disconnected, srv.sara, saraProfile, ""},
	} {
		if _, err := srv.Host.Events.Append(e.kind, e.user, e.profile, e.detail); err != nil {
			t.Fatal(err)
		}
	}
	var got v1.Events
	result(t, srv.as(srv.mine, "events.since", `{"since":0}`), &got)
	if len(got.Events) != 2 || got.Events[0].Seq != 1 || got.Events[1].Seq != 4 || got.Next != 4 {
		t.Errorf("the caller's own events: %+v", got)
	}
	result(t, srv.as(srv.owner, "events.since", `{"since":1,"limit":2}`), &got)
	if len(got.Events) != 2 || got.Events[0].Seq != 2 || got.Events[1].Detail != "port" || got.Next != 3 {
		t.Errorf("the owner's page: %+v", got)
	}
	for _, e := range got.Events {
		if e.Node != "local" || e.Engine != "openvpn" {
			t.Errorf("%+v", e)
		}
	}
}

// The events of a user who was deleted stay in the log. Nobody can say any more whose user that was, so only who reaches every
// user sees them, and next still passes them.
func TestTheEventsOfADeletedUser(t *testing.T) {
	srv := newServer(t)
	srv.Host.Events.Append(eventlog.Connected, srv.sara, saraProfile, "")
	srv.Host.Events.Append(eventlog.Connected, srv.omid, omidProfile, "")
	for _, id := range []string{srv.sara, srv.omid} {
		if err := os.Remove(filepath.Join(srv.Host.Users.Dir, id+".json")); err != nil {
			t.Fatal(err)
		}
	}
	var got v1.Events
	result(t, srv.as(srv.mine, "events.since", `{"since":0}`), &got)
	if len(got.Events) != 0 || got.Next != 2 {
		t.Errorf("for the service whose user it was: %+v", got)
	}
	result(t, srv.as(srv.owner, "events.since", `{"since":0}`), &got)
	if len(got.Events) != 2 {
		t.Errorf("for the owner: %+v", got)
	}
}

func TestStatusSaysTheFreeAddresses(t *testing.T) {
	srv := newServer(t)
	srv.answer = `{"version":1,"kind":"status","generated":5,"ok":true,"counts":{"ok":1,"warn":0,"bad":0,"info":0},` +
		`"checks":[{"group":"openvpn","level":"ok","text":"OpenVPN is running"}],"vpn_network":{"cidr":"10.8.0.0/24","pool_size":253,"connected":22,"free":231}}`
	var st v1.ServerStatus
	result(t, srv.as(srv.owner, "status", `{}`), &st)
	if st.Network == nil || st.Network.Free == nil || *st.Network.Free != 231 || len(st.Checks) != 1 {
		t.Errorf("%+v", st)
	}
}

// Real responses of the verbs of G8c have the fields of their examples (api/v1/examples).
func TestTheResponsesOfG8cMatchTheExamples(t *testing.T) {
	srv := newServer(t)
	srv.link(strings.Repeat("a", 64), saraProfile, "tcp")
	srv.Host.Events.Append(eventlog.Connected, srv.sara, saraProfile, "")
	ids := strings.NewReplacer("6f1c2a9e4b7d40e8a3c5f0b2d9e81a47", srv.sara, "h3ve8zb5c2mq7xks", saraProfile,
		"p4w9t2kx8m3qz6rb", strings.Repeat("a", 64), `"since":1041`, `"since":0`)
	// The fields a user has only when they are set: Sara has no plan, no time limit and no volume limit.
	optional := map[string]bool{"plan": true, "started": true, "time": true, "ends": true, "left": true}
	answers := map[string]string{
		"status": `{"version":1,"kind":"status","generated":5,"ok":true,"counts":{"ok":1,"warn":0,"bad":0,"info":0},"checks":[],"vpn_network":{"cidr":"10.8.0.0/24","pool_size":253,"connected":1,"free":252}}`,
		"shares.create": `{"version":1,"kind":"result","command":"profile link","status":"ok","exit":0,"reason":null,"records":[` +
			`{"kind":"share","fields":{"id":"` + strings.Repeat("c", 64) + `","expires":"1800086400","url":"https://h/l/t"}}]}`,
		"shares.end":      `{"version":1,"kind":"result","command":"profile end-link","status":"ok","exit":0,"reason":null,"records":[]}`,
		"profiles.revoke": `{"version":1,"kind":"result","command":"profile revoke","status":"ok","exit":0,"reason":null,"records":[]}`,
	}
	for _, verb := range []string{"status", "sessions.list", "sessions.end", "shares.list", "shares.create", "shares.end",
		"events.since", "profiles.revoke"} {
		e := readExample(t, verb)
		raw, _ := json.Marshal(e.Request)
		var req v1.Request
		if err := json.Unmarshal([]byte(ids.Replace(string(raw))), &req); err != nil {
			t.Fatal(err)
		}
		req.Program, req.Session, req.RequestID = nil, session(srv.owner), ""
		srv.answer = answers[verb]
		resp := srv.send(Socket, req)
		if resp.Status != e.Response.Status {
			t.Errorf("%s: %+v", verb, resp)
			continue
		}
		var got, want map[string]json.RawMessage
		json.Unmarshal(resp.Result, &got)
		json.Unmarshal(e.Response.Result, &want)
		for k := range want {
			if _, ok := got[k]; !ok && !optional[k] {
				t.Errorf("%s: the example has %q, the response does not: %s", verb, k, resp.Result)
			}
		}
		for k := range got {
			if _, ok := want[k]; !ok {
				t.Errorf("%s: the response has %q, the example does not", verb, k)
			}
		}
	}
}
