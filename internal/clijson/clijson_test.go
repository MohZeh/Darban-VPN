package clijson

import (
	"bytes"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/MohZeh/Darban-VPN/v2/internal/caindex"
	"github.com/MohZeh/Darban-VPN/v2/internal/users"
)

// now is 2026-11-23 00:00:00 UTC.
const now = int64(1795392000)

const (
	ali  = "k3m9x2k3m9x2k3m9"
	bob  = "n4p7r5n4p7r5n4p7"
	cyd  = "q6s8t2q6s8t2q6s8"
	dan  = "u3v5w7u3v5w7u3v5"
	days = 86400
)

// fixture is a CA database with four clients and the records of two of them.
func fixture(t *testing.T) (*caindex.Index, caindex.Options) {
	t.Helper()
	dir := t.TempDir()
	row := func(state string, expires int64, serial, cn string) string {
		return fmt.Sprintf("%s\t%s\t\t%s\tunknown\t/CN=%s", state, time.Unix(expires, 0).UTC().Format("060102150405Z"), serial, cn)
	}
	index := strings.Join([]string{
		row("V", now+10*days, "01", ali), row("V", now+400*days, "02", bob),
		row("R", now+400*days, "03", cyd), row("V", now-5*days, "04", dan),
	}, "\n") + "\n"
	idx, err := caindex.Parse(filepath.Join(dir, "index.txt"), []byte(index))
	if err != nil {
		t.Fatal(err)
	}
	ledger := filepath.Join(dir, "clients")
	if err := os.MkdirAll(ledger, 0o700); err != nil {
		t.Fatal(err)
	}
	record := fmt.Sprintf("name=Ali\nlast_seen=%d\n", (now-3600)*1000000)
	if err := os.WriteFile(filepath.Join(ledger, ali), []byte(record), 0o600); err != nil {
		t.Fatal(err)
	}
	return idx, caindex.Options{PKI: dir, Now: now, Ledger: ledger, WarnDays: 30}
}

func TestListShape(t *testing.T) {
	idx, o := fixture(t)
	var out bytes.Buffer
	if err := List(&out, idx, o, caindex.TableOptions{Online: map[string]bool{ali: true}}); err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(out.String(), `{"version":1,"kind":"list","generated":1795392000,"warn_days":30,"summary":{`) {
		t.Errorf("the document starts otherwise: %s", out.String())
	}
	var doc ListDoc
	dec := json.NewDecoder(&out)
	dec.DisallowUnknownFields()
	if err := dec.Decode(&doc); err != nil {
		t.Fatal(err)
	}
	if doc.Summary != (Summary{Valid: 2, Revoked: 1, Expired: 1, ExpiringSoon: 1}) || doc.Hidden != 1 || len(doc.Clients) != 3 {
		t.Errorf("the summary or the clients: %+v", doc)
	}
	first := doc.Clients[0]
	if first.ID != ali || first.Name != "Ali" || first.State != "valid" || *first.DaysLeft != 10 || !first.Connected ||
		first.LastSeen == nil || *first.LastSeen != now-3600 || *first.ExpiresDay != caindex.Day(now+10*days) {
		t.Errorf("the first client: %+v", first)
	}
	// A client made before v2.0 has no name of its own: its ID is its name. A client that was never seen is null.
	if second := doc.Clients[1]; second.ID != bob || second.Name != bob || second.LastSeen != nil || second.Connected {
		t.Errorf("the second client: %+v", second)
	}
	if last := doc.Clients[2]; last.ID != dan || last.State != "expired" || last.DaysLeft != nil {
		t.Errorf("the expired client: %+v", last)
	}
	if doc.Pending == nil {
		t.Error("a list with none pending says null, not []")
	}
	// With the revoked ones listed.
	o.All = true
	out.Reset()
	if err := List(&out, idx, o, caindex.TableOptions{}); err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(out.Bytes(), &doc); err != nil || doc.Hidden != 0 || len(doc.Clients) != 4 || doc.Clients[3].State != "revoked" || doc.Summary.Revoked != 1 {
		t.Errorf("with --all: %v %+v", err, doc)
	}
}

func TestExpiring(t *testing.T) {
	idx, o := fixture(t)
	ends := []users.Ending{{ID: "u1", Name: "Kian", Duration: 30, Ends: now + 3*days}, {ID: "u2", Name: "Old", Duration: 7, Ends: now - days}}
	doc := Expiring(idx, o, ends, 30)
	var out bytes.Buffer
	if err := ExpiringJSON(&out, doc); err != nil {
		t.Fatal(err)
	}
	var got ExpiringDoc
	dec := json.NewDecoder(&out)
	dec.DisallowUnknownFields()
	if err := dec.Decode(&got); err != nil {
		t.Fatal(err)
	}
	if got.Version != 1 || got.Kind != "expiring" || got.Days != 30 || len(got.Certificates) != 1 || got.Certificates[0].ID != ali ||
		got.Certificates[0].DaysLeft != 10 || len(got.Users) != 2 || got.Users[0].DaysLeft != 3 || !got.Users[1].Ended {
		t.Errorf("the document: %+v", got)
	}
	// Looking only three days ahead: the certificate is out; nothing means empty lists, never null.
	empty := Expiring(idx, o, nil, 3)
	out.Reset()
	_ = ExpiringJSON(&out, empty)
	if !strings.Contains(out.String(), `"certificates":[],"users":[]`) {
		t.Errorf("the empty lists: %s", out.String())
	}
	out.Reset()
	_ = ExpiringText(&out, empty)
	if out.String() != "Nothing expires within 3 days.\n" {
		t.Errorf("the text of nothing: %q", out.String())
	}
	out.Reset()
	_ = ExpiringText(&out, doc)
	for _, want := range []string{"Expiring within 30 days, as of 2026-11-23:", "Certificates", "Ali", "Users with a time limit", "Kian", "ended"} {
		if !strings.Contains(out.String(), want) {
			t.Errorf("the text lacks %q: %s", want, out.String())
		}
	}
}

func TestStatus(t *testing.T) {
	records := "check\tOpenVPN\tok\tService active\ncheck\tCertificates\twarn\tServer certificate valid until soon\ncheck\tOpenVPN\tinfo\tDCO kernel module: not loaded\nnetwork\t10.8.0.0/24\t3\nengine\topenvpn\tyes\nlinks\tidle\n"
	var out bytes.Buffer
	if err := Status(strings.NewReader(records), &out, now); err != nil {
		t.Fatal(err)
	}
	var doc StatusDoc
	dec := json.NewDecoder(&out)
	dec.DisallowUnknownFields()
	if err := dec.Decode(&doc); err != nil {
		t.Fatal(err)
	}
	if doc.Version != 1 || doc.Kind != "status" || !doc.Ok || doc.Counts != (StatusCounts{Ok: 1, Warn: 1, Info: 1}) || len(doc.Checks) != 3 ||
		doc.Network == nil || doc.Network.CIDR != "10.8.0.0/24" || doc.Network.PoolSize != 253 || *doc.Network.Connected != 3 || *doc.Network.Free != 250 {
		t.Errorf("the document: %+v", doc)
	}
	if len(doc.Engines) != 1 || doc.Engines[0] != (Engine{Engine: "openvpn", Running: true}) || doc.LinkService != "idle" {
		t.Errorf("the engines and the link service: %+v, %q", doc.Engines, doc.LinkService)
	}
	// A server that cannot say who is connected has no number of free addresses; a bad check is not ok.
	out.Reset()
	if err := Status(strings.NewReader("check\tOpenVPN\tbad\tNothing listening\nnetwork\t10.9.0.0/24\t-\n"), &out, now); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(out.String(), `"ok":false`) || !strings.Contains(out.String(), `"vpn_network":{"cidr":"10.9.0.0/24","pool_size":253,"connected":null,"free":null}`) {
		t.Errorf("the second document: %s", out.String())
	}
	// No network at all is null. A full pool has none free, and more clients than the pool still make no negative.
	out.Reset()
	_ = Status(strings.NewReader("network\t10.8.0.0/24\t300\n"), &out, now)
	if !strings.Contains(out.String(), `"free":0`) {
		t.Errorf("a full pool: %s", out.String())
	}
	out.Reset()
	_ = Status(strings.NewReader("check\tA\tok\tfine\n"), &out, now)
	if !strings.Contains(out.String(), `"vpn_network":null`) {
		t.Errorf("no network: %s", out.String())
	}
	if !strings.Contains(out.String(), `"restore":null`) {
		t.Errorf("no unfinished restore: %s", out.String())
	}
	out.Reset()
	_ = Status(strings.NewReader("restore\t2026121608000012345\topen\t1796000000\n"), &out, now)
	if !strings.Contains(out.String(), `"restore":{"id":"2026121608000012345","state":"open","created":1796000000}`) {
		t.Errorf("an unfinished restore: %s", out.String())
	}
	for _, bad := range []string{"restore\tx\tstaged\t0\n", "restore\tx\topen\tnow\n", "restore\tx\topen\n", "check\tA\tfine\tx\n", "check\tA\tok\n", "volume\t1\n", "network\t10.8.0.0/24\tmany\n",
		"engine\topenvpn\tmaybe\n", "engine\topenvpn\n", "links\tgone\n"} {
		out.Reset()
		if err := Status(strings.NewReader(bad), &out, now); err == nil || out.Len() != 0 {
			t.Errorf("%q: %v %q", bad, err, out.String())
		}
	}
}

func TestResult(t *testing.T) {
	var out bytes.Buffer
	records := "client\t" + ali + "\tcreated\nprofile\t" + ali + "\t/var/x/" + ali + ".ovpn\n"
	if err := Result(strings.NewReader(records), &out, "user create", "ok", 0, ""); err != nil {
		t.Fatal(err)
	}
	var doc ResultDoc
	dec := json.NewDecoder(&out)
	dec.DisallowUnknownFields()
	if err := dec.Decode(&doc); err != nil {
		t.Fatal(err)
	}
	if doc.Version != 1 || doc.Kind != "result" || doc.Command != "user create" || doc.Status != "ok" || doc.Exit != 0 || doc.Reason != nil ||
		len(doc.Records) != 2 || *doc.Records[0].Fields["event"] != "created" {
		t.Errorf("the document: %+v", doc)
	}
	// A half-done result says so with a record of its own kind, and with exit status 3, never 0.
	out.Reset()
	partial := records + "partial\tuser\t" + ali + "\tthe certificate is issued, but the user was not made\n"
	if err := Result(strings.NewReader(partial), &out, "user create", "partial", ExitPartial, "error"); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(out.String(), `"status":"partial","exit":3,"reason":"error"`) || !strings.Contains(out.String(), `"kind":"partial"`) {
		t.Errorf("the partial document: %s", out.String())
	}
	for _, c := range []struct {
		records, status string
		exit            int
	}{
		{records, "partial", 3},                         // no partial record
		{partial, "ok", 0},                              // a partial record is not success
		{records, "ok", 3},                              // a status that does not go with the exit status
		{records, "failed", 0},                          // a failure with exit status 0
		{records, "done", 0},                            // no such status
		{"nothing\tx\n", "ok", 0},                       // no such kind
		{"client\t" + ali + "\n", "ok", 0},              // the wrong number of fields
		{"client\t\tcreated\n", "ok", 0},                // an empty field
		{"client\t" + ali + "\tcreated\xff\n", "ok", 0}, // not UTF-8
	} {
		out.Reset()
		if err := Result(strings.NewReader(c.records), &out, "x", c.status, c.exit, ""); err == nil || out.Len() != 0 {
			t.Errorf("%q %s %d: %v %q", c.records, c.status, c.exit, err, out.String())
		}
	}
}

// TestSettingsResult: darban settings (G16) gives its own reasons, plan_stale and confirm_expired, and a rollback that
// did not finish is partial, never ok.
func TestSettingsResult(t *testing.T) {
	const id = "b7d9f1a3c5e24b6d8f0a2c4e6b8d0f13"
	var out bytes.Buffer
	if err := Result(strings.NewReader(""), &out, "settings apply", "failed", ExitFailed, "plan_stale"); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(out.String(), `"status":"failed","exit":1,"reason":"plan_stale","records":[]`) {
		t.Errorf("a stale plan: %s", out.String())
	}
	out.Reset()
	if err := Result(strings.NewReader("rolled_back\t"+id+"\n"), &out, "settings confirm", "failed", ExitFailed, "confirm_expired"); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(out.String(), `"reason":"confirm_expired"`) || !strings.Contains(out.String(), `"kind":"rolled_back"`) {
		t.Errorf("a late confirm: %s", out.String())
	}
	out.Reset()
	partial := "partial\tsettings\t" + id + "\trollback did not finish: OpenVPN coming back on UDP 1194\n"
	if err := Result(strings.NewReader(partial), &out, "settings rollback", "ok", ExitOK, ""); err == nil || out.Len() != 0 {
		t.Errorf("a rollback that did not finish was written as done: %s", out.String())
	}
	if err := Result(strings.NewReader(partial), &out, "settings rollback", "partial", ExitPartial, "error"); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(out.String(), `"status":"partial","exit":3`) {
		t.Errorf("a rollback that did not finish: %s", out.String())
	}
}
