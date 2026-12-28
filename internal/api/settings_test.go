//go:build linux

package api

import (
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	v1 "github.com/MohZeh/Darban-VPN/v2/api/v1"
	"github.com/MohZeh/Darban-VPN/v2/internal/identity"
	"github.com/MohZeh/Darban-VPN/v2/internal/settings"
)

// settingsServer is a server whose settings are files of its own.
func settingsServer(t *testing.T) *server {
	t.Helper()
	srv := newServer(t)
	dir := t.TempDir()
	put := func(name, text string) string {
		path := filepath.Join(dir, name)
		if err := os.WriteFile(path, []byte(text), 0o600); err != nil {
			t.Fatal(err)
		}
		return path
	}
	srv.Host.Settings = settings.Files{
		Config:     put("config", "LINK_HOURS=12\nBLOCK_COUNTRIES=ir\n"),
		Address:    put("domain", "vpn.example.com\n"),
		ServerConf: put("server.conf", "port 1543\nproto udp4\nserver 10.8.0.0 255.255.255.0\nverb 3\n"),
		Endpoints:  filepath.Join(dir, "endpoints"),
	}
	srv.Host.Geo = dir
	return srv
}

func TestSettingsGetReadsTheSchema(t *testing.T) {
	srv := settingsServer(t)
	srv.answer = `{"version":1,"kind":"result","command":"settings certs","status":"ok","exit":0,"reason":null,"records":[` +
		`{"kind":"link_cert","fields":{"source":"self"}},` +
		`{"kind":"cert_source","fields":{"source":"letsencrypt","available":"no","reason":"none_here"}},` +
		`{"kind":"cert_source","fields":{"source":"own","available":"no","reason":"key_mismatch"}},` +
		`{"kind":"cert_source","fields":{"source":"self","available":"yes","reason":null}}]}`
	var got v1.Settings
	result(t, srv.as(srv.owner, "settings.get", `{}`), &got)
	by := map[string]v1.Setting{}
	for _, s := range got.Settings {
		by[s.Key] = s
	}
	if s := by["link_hours"]; s.Value != "12" || s.Group != v1.GroupAtOnce || s.Scope != "global" {
		t.Errorf("link_hours: %+v", s)
	}
	if s := by["udp_port"]; s.Value != "1543" || s.Group != v1.GroupConfirm || !s.Restart || s.Scope != "node" {
		t.Errorf("udp_port: %+v", s)
	}
	if s := by["server_address"]; s.Value != "vpn.example.com" || s.Hint != "" {
		t.Errorf("a DNS name needs no hint: %+v", s)
	}
	// Only the certificate of the link page is the core's to say, in one question.
	if want := []string{"settings", "certs", "--json", "--"}; len(srv.asked) != 1 || !slices.Equal(srv.asked[0], want) {
		t.Errorf("settings.get asked darban %v, want %v once", srv.asked, want)
	}
	sources := []v1.SettingSource{{Value: "letsencrypt", Reason: "none_here"}, {Value: "own", Reason: "key_mismatch"}, {Value: "self", Available: true}}
	if s := by["link_cert"]; s.Value != "self" || s.Group != v1.GroupConfirm || s.Restart || len(s.Choices) != 4 || !slices.Equal(s.Sources, sources) {
		t.Errorf("link_cert: %+v", s)
	}
	// Without that answer every other setting is still given.
	srv.answer = `{"version":1,"kind":"result","command":"settings certs","status":"failed","exit":1,"reason":"error","records":[]}`
	var less v1.Settings
	result(t, srv.as(srv.owner, "settings.get", `{}`), &less)
	if len(less.Settings) != len(got.Settings) {
		t.Errorf("%d settings without the certificates, want %d", len(less.Settings), len(got.Settings))
	}
	for _, s := range less.Settings {
		if s.Key == "link_cert" && (s.Value != "" || s.Sources != nil) {
			t.Errorf("link_cert without an answer: %+v", s)
		}
	}
}

// link_cert takes one of its four names and never a path: neither reaches darban, and the refusal does not repeat it.
func TestSettingsPlanOfTheLinkCertificateTakesNoPath(t *testing.T) {
	srv := settingsServer(t)
	for _, value := range []string{"/root/site.key", "own /root/site.key", "files", "acme.sh", ""} {
		resp := srv.as(srv.owner, "settings.plan", `{"changes":[{"key":"link_cert","value":"`+value+`"}]}`)
		if resp.Error != "invalid" || strings.Contains(fmt.Sprintf("%+v", resp), "/root") {
			t.Errorf("link_cert=%q: %+v", value, resp)
		}
	}
	if len(srv.asked) != 0 {
		t.Fatalf("darban was asked %v", srv.asked)
	}
	id := "b7d9f1a3c5e24b6d8f0a2c4e6b8d0f13"
	srv.answer = `{"version":1,"kind":"result","command":"settings plan","status":"ok","exit":0,"reason":null,"records":[` +
		`{"kind":"plan","fields":{"id":"` + id + `","expires":"1796083800","sessions_cut":"0","resend_profiles":"false","links_open":"1","links_move":"false","cert_mismatch":"false"}},` +
		`{"kind":"change","fields":{"where":"links","field":"link_cert","old":"self","new":"own"}}]}`
	var plan v1.SettingsPlan
	result(t, srv.as(srv.owner, "settings.plan", `{"changes":[{"key":"link_cert","value":"own"}]}`), &plan)
	if plan.SessionsCut == nil || *plan.SessionsCut != 0 || plan.ResendProfiles || plan.LinksMove || plan.CertMismatch || len(plan.Changes) != 1 ||
		plan.Changes[0] != (v1.SettingsChange{Where: "links", Field: "link_cert", Old: "self", New: "own"}) {
		t.Errorf("the plan of link_cert: %+v", plan)
	}
	srv.answer = `{"version":1,"kind":"result","command":"settings plan","status":"ok","exit":0,"reason":null,"records":[` +
		`{"kind":"plan","fields":{"id":"` + id + `","expires":"1796083800","sessions_cut":"0","resend_profiles":"true","links_open":"1","links_move":"true","cert_mismatch":"true"}},` +
		`{"kind":"change","fields":{"where":"domain","field":"address","old":"a.example.com","new":"b.example.com"}}]}`
	plan = v1.SettingsPlan{}
	result(t, srv.as(srv.owner, "settings.plan", `{"changes":[{"key":"server_address","value":"b.example.com"}]}`), &plan)
	if !plan.CertMismatch {
		t.Errorf("a new address the certificate is not for: %+v", plan)
	}
}

// A setting of group 3 never goes around plan, apply and confirm: settings.set refuses it before darban runs, and so
// it refuses a value the schema refuses, a key twice and a key of no setting.
func TestSettingsSetTakesGroupTwoOnly(t *testing.T) {
	srv := settingsServer(t)
	for what, params := range map[string]string{
		"a key of group 3":      `{"changes":[{"key":"udp_port","value":"1544"}]}`,
		"a value out of range":  `{"changes":[{"key":"link_hours","value":"73"}]}`,
		"a key twice":           `{"changes":[{"key":"link_hours","value":"6"},{"key":"link_hours","value":"7"}]}`,
		"no such key":           `{"changes":[{"key":"nothing","value":"1"}]}`,
		"a hidden key":          `{"changes":[{"key":"share_id_in_profile","value":"yes"}]}`,
		"a list as one value":   `{"changes":[{"key":"countries","value":"ir"}]}`,
		"a value as a list":     `{"changes":[{"key":"link_hours","values":["6"]}]}`,
		"nothing to change":     `{"changes":[]}`,
		"restart without plan":  `{"changes":[{"key":"restart","value":"yes"}]}`,
		"a country of 3 letter": `{"changes":[{"key":"countries","values":["irn"]}]}`,
	} {
		if resp := srv.as(srv.owner, "settings.set", params); resp.Error != "invalid" {
			t.Errorf("%s: %+v", what, resp)
		}
	}
	if len(srv.asked) != 0 {
		t.Fatalf("darban was asked %v", srv.asked)
	}
	srv.answer = `{"version":1,"kind":"result","command":"settings set","status":"ok","exit":0,"reason":null,"records":[` +
		`{"kind":"setting","fields":{"name":"link_hours","value":"12"}}]}`
	var got v1.Settings
	result(t, srv.as(srv.owner, "settings.set", `{"changes":[{"key":"link_hours","value":"12"},{"key":"countries","values":["ir","af"]}]}`), &got)
	want := []string{"settings", "set", "--json", "--", "link_hours=12", "countries=ir af"}
	if len(srv.asked) != 1 || !slices.Equal(srv.asked[0], want) {
		t.Errorf("darban was asked %v, want %v", srv.asked, want)
	}
	if len(got.Settings) != 2 || got.Settings[0].Key != "link_hours" || got.Settings[1].Key != "countries" {
		t.Errorf("the settings changed: %+v", got)
	}
	// A setting refused after another was changed is partial, never ok.
	srv.answer = `{"version":1,"kind":"result","command":"settings set","status":"partial","exit":3,"reason":"error","records":[` +
		`{"kind":"setting","fields":{"name":"link_hours","value":"6"}},` +
		`{"kind":"partial","fields":{"what":"setting","id":"countries","detail":"it was not changed"}}]}`
	resp := srv.as(srv.owner, "settings.set", `{"changes":[{"key":"link_hours","value":"6"},{"key":"countries","values":["zz"]}]}`)
	if resp.Status != v1.StatusPartial || len(resp.Partial) != 1 || resp.Partial[0].ID != "countries" {
		t.Errorf("a half-done change: %+v", resp)
	}
}

func TestSettingsPlanIsDarbansPlan(t *testing.T) {
	srv := settingsServer(t)
	if resp := srv.as(srv.owner, "settings.plan", `{"changes":[{"key":"link_hours","value":"6"}]}`); resp.Error != "invalid" {
		t.Errorf("a key of group 2 in a plan: %+v", resp)
	}
	if len(srv.asked) != 0 {
		t.Fatalf("darban was asked %v", srv.asked)
	}
	id := "b7d9f1a3c5e24b6d8f0a2c4e6b8d0f13"
	srv.answer = `{"version":1,"kind":"result","command":"settings plan","status":"ok","exit":0,"reason":null,"records":[` +
		`{"kind":"plan","fields":{"id":"` + id + `","expires":"1796083800","sessions_cut":null,"resend_profiles":"true","links_open":"2","links_move":"false"}},` +
		`{"kind":"change","fields":{"where":"server.conf","field":"udp_port","old":"1543","new":"1544"}},` +
		`{"kind":"change","fields":{"where":"openvpn","field":"restart","old":"no","new":"yes"}}]}`
	var plan v1.SettingsPlan
	result(t, srv.as(srv.owner, "settings.plan", `{"changes":[{"key":"udp_port","value":"1544"},{"key":"restart","value":"yes"}]}`), &plan)
	want := []string{"settings", "plan", "--json", "--", "udp_port=1544", "restart=yes"}
	if len(srv.asked) != 1 || !slices.Equal(srv.asked[0], want) {
		t.Errorf("darban was asked %v, want %v", srv.asked, want)
	}
	if plan.Plan != id || plan.Expires != 1796083800 || plan.SessionsCut != nil || !plan.ResendProfiles || len(plan.Changes) != 2 ||
		plan.Changes[0] != (v1.SettingsChange{Where: "server.conf", Field: "udp_port", Old: "1543", New: "1544"}) {
		t.Errorf("the plan: %+v", plan)
	}
	if plan.LinksOpen == nil || *plan.LinksOpen != 2 || plan.LinksMove {
		t.Errorf("the links of the plan: %+v", plan)
	}
	// Sharing the TCP port moves the links, and the change that waits says so too.
	srv.answer = `{"version":1,"kind":"result","command":"settings plan","status":"ok","exit":0,"reason":null,"records":[` +
		`{"kind":"plan","fields":{"id":"` + id + `","expires":"1796083800","sessions_cut":"3","resend_profiles":"false","links_open":"1","links_move":"true"}},` +
		`{"kind":"change","fields":{"where":"server.conf","field":"port_share","old":"yes","new":"no"}}]}`
	plan = v1.SettingsPlan{}
	result(t, srv.as(srv.owner, "settings.plan", `{"changes":[{"key":"port_share","value":"no"}]}`), &plan)
	if want := []string{"settings", "plan", "--json", "--", "port_share=no"}; !slices.Equal(srv.asked[len(srv.asked)-1], want) {
		t.Errorf("darban was asked %v, want %v", srv.asked[len(srv.asked)-1], want)
	}
	if !plan.LinksMove || plan.ResendProfiles || plan.SessionsCut == nil || *plan.SessionsCut != 3 {
		t.Errorf("the plan of port_share: %+v", plan)
	}
	if resp := srv.as(srv.owner, "settings.plan", `{"changes":[{"key":"port_share","value":"maybe"}]}`); resp.Error != "invalid" {
		t.Errorf("port_share=maybe: %+v", resp)
	}
	srv.answer = `{"version":1,"kind":"result","command":"settings pending","status":"ok","exit":0,"reason":null,"records":[` +
		`{"kind":"waiting","fields":{"plan":"` + id + `","deadline":"1796083320","left":"87","links_move":"true"}}]}`
	var pending v1.SettingsPending
	result(t, srv.as(srv.owner, "settings.pending", `{}`), &pending)
	if pending.Pending == nil || !pending.Pending.LinksMove || pending.Pending.Left != 87 {
		t.Errorf("the change that waits: %+v", pending.Pending)
	}
	// A file the plan read has changed: plan_stale, as darban says it.
	srv.answer = `{"version":1,"kind":"result","command":"settings apply","status":"failed","exit":1,"reason":"plan_stale","records":[]}`
	if resp := srv.as(srv.owner, "settings.apply", `{"plan":"`+id+`"}`); resp.Error != "plan_stale" || resp.Code != "DRB-NET-202" {
		t.Errorf("a stale plan: %+v", resp)
	}
	if resp := srv.as(srv.owner, "settings.apply", `{"plan":"../x"}`); resp.Error != "invalid" {
		t.Errorf("a plan that is no ID: %+v", resp)
	}
}

func TestARefreshIsAJob(t *testing.T) {
	srv := settingsServer(t)
	if resp := srv.as(srv.owner, "dns.refresh", `{"lists":["ads"]}`); resp.Error != "invalid" {
		t.Errorf("a refresh of one list: %+v", resp)
	}
	job := "0123456789abcdef0123456789abcdef"
	srv.answer = `{"version":1,"kind":"result","command":"job start","status":"ok","exit":0,"reason":null,"records":[` +
		`{"kind":"job","fields":{"id":"` + job + `","what":"dns.refresh"}}]}`
	var ref v1.JobRef
	result(t, srv.as(srv.owner, "dns.refresh", `{}`), &ref)
	want := []string{"job", "start", "--json", "--actor", "person:" + srv.owner.id, "--", "dns.refresh"}
	if ref.Job != job || len(srv.asked) != 1 || !slices.Equal(srv.asked[0], want) {
		t.Errorf("the job %+v; darban was asked %v, want %v", ref, srv.asked, want)
	}
	srv.answer = `{"version":1,"kind":"result","command":"job start","status":"failed","exit":1,"reason":"busy","records":[]}`
	if resp := srv.as(srv.owner, "geo.refresh", `{}`); resp.Error != "busy" {
		t.Errorf("a second job: %+v", resp)
	}
	if resp := srv.as(srv.owner, "cert.get", `{}`); resp.Error != "busy" {
		t.Errorf("cert.get while another job runs: %+v", resp)
	}
	// cert.get takes no parameter: the frame refuses an unknown key, as for every verb (bad_request); it starts the job
	// of that kind.
	if resp := srv.as(srv.owner, "cert.get", `{"address":"vpn.example.com"}`); resp.Error != "bad_request" {
		t.Errorf("cert.get with a parameter: %+v", resp)
	}
	srv.answer = `{"version":1,"kind":"result","command":"job start","status":"ok","exit":0,"reason":null,"records":[` +
		`{"kind":"job","fields":{"id":"` + job + `","what":"cert.get"}}]}`
	ref = v1.JobRef{}
	result(t, srv.as(srv.owner, "cert.get", `{}`), &ref)
	if want := []string{"job", "start", "--json", "--actor", "person:" + srv.owner.id, "--", "cert.get"}; ref.Job != job || !slices.Equal(srv.asked[len(srv.asked)-1], want) {
		t.Errorf("cert.get: %+v; darban was asked %v, want %v", ref, srv.asked[len(srv.asked)-1], want)
	}
	var lists v1.NameLists
	result(t, srv.as(srv.owner, "dns.lists", `{}`), &lists)
	if len(lists.Lists) != 5 {
		t.Errorf("the lists: %+v", lists)
	}
}

// B5-08: a job is for who the check accepted, whoever that is, and nothing of a request says who.
func TestAJobIsStartedForWhoeverWasAccepted(t *testing.T) {
	srv := settingsServer(t)
	srv.answer = `{"version":1,"kind":"result","command":"job start","status":"ok","exit":0,"reason":null,"records":[` +
		`{"kind":"job","fields":{"id":"0123456789abcdef0123456789abcdef","what":"geo.refresh"}}]}`
	script := filepath.Join(t.TempDir(), "darban")
	if err := os.WriteFile(script, []byte("#!/usr/bin/env bash\nDARBAN_GEN='g1:4'\n"), 0o700); err != nil {
		t.Fatal(err)
	}
	srv.Host.Script = script
	asked := func(resp v1.Response, actor string) {
		t.Helper()
		var ref v1.JobRef
		result(t, resp, &ref)
		want := []string{"job", "start", "--json", "--actor", actor, "--gen", "g1:4", "--", "geo.refresh"}
		if got := srv.asked[len(srv.asked)-1]; !slices.Equal(got, want) {
			t.Errorf("darban was asked %v, want %v", got, want)
		}
	}
	asked(srv.as(srv.owner, "geo.refresh", `{}`), "person:"+srv.owner.id)
	admin := srv.add(identity.Operator)
	asked(srv.as(admin, "geo.refresh", `{}`), "person:"+admin.id)
	before := len(srv.asked)
	// Root's channel of the interface starts no job: root starts one with darban job start, under their own name.
	if resp := srv.send(Sudo, v1.Request{Verb: "geo.refresh", RequestID: "job-root", Params: []byte(`{}`)}); resp.Error != "role_forbidden" || len(srv.asked) != before {
		t.Errorf("root through the interface: %+v", resp)
	}
	if resp := srv.as(srv.owner, "geo.refresh", `{"actor":"root"}`); resp.Error != "bad_request" || len(srv.asked) != before {
		t.Errorf("a body that names an actor: %+v", resp)
	}
}
