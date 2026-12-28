package api

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"os"
	"path/filepath"
	"reflect"
	"runtime"
	"strings"
	"syscall"
	"testing"
	"time"

	v1 "github.com/MohZeh/Darban-VPN/v2/api/v1"
	"github.com/MohZeh/Darban-VPN/v2/internal/clijson"
	"github.com/MohZeh/Darban-VPN/v2/internal/identity"
	"github.com/MohZeh/Darban-VPN/v2/internal/jobs"
	"github.com/MohZeh/Darban-VPN/v2/internal/records"
)

// A retried request with the same request_id acts once and gets the first answer; the same ID with another request
// is refused; the ID is the caller's own; a request that failed changed nothing, so its ID is given back.
func TestARetryActsOnce(t *testing.T) {
	f := newFixture(t)
	generous(t)
	calls := map[string]int{}
	fail := true
	f.Handlers = map[string]Handler{
		"crl.fix": stub(calls),
		"plans.remove": func(s *Service, c *Call) (Outcome, error) {
			calls["plans.remove"]++
			if fail {
				fail = false
				return Outcome{}, jobs.ErrBusy
			}
			return Outcome{Result: &v1.Removed{ID: c.Params.(*v1.PlanRef).Plan}}, nil
		},
	}
	ask := func(m member, verb, id, params string) v1.Response {
		return f.by(m, v1.Request{Verb: verb, RequestID: id, Params: json.RawMessage(params)})
	}
	first := ask(f.owner, "crl.fix", "order-1", `{}`)
	again := ask(f.owner, "crl.fix", "order-1", `{}`)
	if first.Status != v1.StatusOK || again.Status != v1.StatusOK || !bytes.Equal(first.Result, again.Result) ||
		again.RequestID != "order-1" || calls["crl.fix"] != 1 {
		t.Errorf("a retry: %+v, %+v, ran %d times", first, again, calls["crl.fix"])
	}
	other := f.add(identity.Operator)
	if resp := ask(other, "crl.fix", "order-1", `{}`); resp.Status != v1.StatusOK || calls["crl.fix"] != 2 {
		t.Errorf("the same ID of another caller is theirs: %+v, ran %d times", resp, calls["crl.fix"])
	}
	// The same ID with another request.
	if resp := ask(f.owner, "plans.remove", "order-1", `{"plan":"a"}`); resp.Code != code(t, "request_id_used") || calls["plans.remove"] != 0 {
		t.Errorf("the ID with another verb: %+v", resp)
	}
	// A failure changed nothing: the ID is given back, and the retry runs.
	if resp := ask(f.owner, "plans.remove", "order-2", `{"plan":"a"}`); resp.Code != code(t, "busy") {
		t.Errorf("the first try: %+v", resp)
	}
	if resp := ask(f.owner, "plans.remove", "order-2", `{"plan":"a"}`); resp.Status != v1.StatusOK || calls["plans.remove"] != 2 {
		t.Errorf("the retry after a failure: %+v, ran %d times", resp, calls["plans.remove"])
	}
	if resp := ask(f.owner, "plans.remove", "order-2", `{"plan":"b"}`); resp.Code != code(t, "request_id_used") || calls["plans.remove"] != 2 {
		t.Errorf("the ID with other params: %+v", resp)
	}
	// Root's IDs are root's.
	for range 2 {
		f.send(Sudo, v1.Request{Verb: "plans.remove", RequestID: "order-1", Params: json.RawMessage(`{"plan":"a"}`)})
	}
	if calls["plans.remove"] != 3 {
		t.Errorf("root's retry ran %d times", calls["plans.remove"]-2)
	}
}

// A verb that only reads keeps no request_id: asked again with the same one it runs again, whatever it is asked, and
// answers with what is there now. So a user taken from a service is not_found to it at once, also under the ID of a request
// that showed them.
func TestAReadIsAnsweredAnewEachTime(t *testing.T) {
	srv := newServer(t)
	params := fmt.Sprintf(`{"user":%q}`, srv.sara)
	var u v1.User
	if result(t, srv.withID(srv.mine, "users.get", "look", params), &u); u.Name != "Sara" {
		t.Fatalf("the user: %+v", u)
	}
	result(t, srv.as(srv.owner, "users.rename", fmt.Sprintf(`{"user":%q,"name":"Sara B"}`, srv.sara)), &u)
	if result(t, srv.withID(srv.mine, "users.get", "look", params), &u); u.Name != "Sara B" {
		t.Errorf("the same request after a change: %+v", u)
	}
	result(t, srv.as(srv.owner, "users.assign", params), &u)
	notFound(t, "the same request after the user was taken", srv.withID(srv.mine, "users.get", "look", params))
	if resp := srv.withID(srv.mine, "users.list", "look", `{}`); resp.Status != v1.StatusOK || resp.RequestID != "look" {
		t.Errorf("the same ID for another read: %+v", resp)
	}
	if _, err := os.Stat(filepath.Join(srv.Dir, RequestsFile)); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("a read is in the store of request IDs: %v", err)
	}
	for name := range readOnly {
		if shownOnce[name] {
			t.Errorf("%s only reads, and its response is said to be withheld", name)
		}
	}
}

// A request still running is request_pending, with when to ask again; one that ran longer than PendingLife stopped
// without an answer, and is never run again under its ID.
func TestARetryOfARequestStillRunning(t *testing.T) {
	f := newFixture(t)
	calls := map[string]int{}
	f.Handlers = map[string]Handler{"crl.fix": stub(calls)}
	req := v1.Request{Verb: "crl.fix", RequestID: "slow", Session: session(f.owner), Params: json.RawMessage(`{}`)}
	c := &Call{Way: Socket, Request: identity.Request{Channel: identity.ByPerson, Actor: identity.Actor{Person: f.owner.id}}}
	c.Verb, _ = v1.Lookup("crl.fix")
	if b, stored, err := f.begin(c, &req); err != nil || b == nil || stored != nil {
		t.Fatalf("begin: %v, %v, %v", b, stored, err)
	}
	resp := f.send(Socket, req)
	if resp.Code != code(t, "request_pending") || resp.Until != f.now.Add(PendingLife).Unix() {
		t.Errorf("while it runs: %+v", resp)
	}
	f.now = f.now.Add(PendingLife + time.Second)
	for range 2 {
		if resp := f.send(Socket, req); resp.Code != code(t, "request_pending") || resp.Until != 0 ||
			!strings.Contains(resp.Detail, "stopped without an answer") {
			t.Errorf("after PendingLife: %+v", resp)
		}
	}
	if calls["crl.fix"] != 0 {
		t.Errorf("an interrupted request ran again %d times", calls["crl.fix"])
	}
}

// The store of request IDs keeps no secret: not the token, not the password, not a result shown once, and its
// digest does not depend on a secret of the params. A retry of a verb whose result is shown once is refused.
func TestTheRequestIDsKeepNoSecret(t *testing.T) {
	f := newFixture(t)
	login := fmt.Sprintf(`{"person":%q,"password":%q,"channel":"local","address":%q}`, f.owner.id, password, home)
	req := v1.Request{Verb: "auth.login", RequestID: "login-1", Params: json.RawMessage(login)}
	resp := f.send(Socket, req)
	var g v1.Granted
	if resp.Status != v1.StatusOK || json.Unmarshal(resp.Result, &g) != nil || g.Token == "" {
		t.Fatalf("login: %+v", resp)
	}
	if resp := f.send(Socket, req); resp.Code != code(t, "request_id_used") {
		t.Errorf("a login again with its ID: %+v", resp)
	}
	data, err := os.ReadFile(filepath.Join(f.Dir, RequestsFile))
	if err != nil {
		t.Fatal(err)
	}
	for _, secret := range []string{g.Token, password, f.owner.token, f.owner.id, f.console.key, "login-1"} {
		if bytes.Contains(data, []byte(secret)) {
			t.Errorf("requests.json holds %q", secret)
		}
	}
	a, _ := digestText("auth.login", json.RawMessage(`{"person":"p","password":"one","Code":"1"}`))
	b, _ := digestText("auth.login", json.RawMessage(`{"password":"two","person":"p","Code":"2"}`))
	if a != b || strings.Contains(a, "one") {
		t.Errorf("the digest depends on a secret: %q, %q", a, b)
	}
	if info, err := os.Stat(filepath.Join(f.Dir, RequestsKey)); err != nil || info.Mode().Perm() != 0o600 {
		t.Errorf("the key: %v, %v", info, err)
	}
	for name := range shownOnce {
		if _, ok := identity.ScopeOf(name); !ok {
			t.Errorf("%s is not a verb", name)
		}
	}
}

// H6: a store of the frame that lacks a key is damaged, not empty: the request is refused, and the file is left as it was.
func TestAStoreThatLacksAKeyIsNotEmpty(t *testing.T) {
	f := newFixture(t)
	f.Handlers = map[string]Handler{"crl.fix": stub(map[string]int{})}
	if resp := f.withID(f.owner, "crl.fix", "before", `{}`); resp.Status != v1.StatusOK {
		t.Fatalf("with whole stores: %+v", resp)
	}
	for file, list := range map[string]string{RateFile: "buckets", RequestsFile: "requests"} {
		path := filepath.Join(f.Dir, file)
		good, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		for _, text := range []string{"{}", `{"version":1}`, `{"` + list + `":[]}`} {
			if err := os.WriteFile(path, []byte(text), 0o600); err != nil {
				t.Fatal(err)
			}
			if resp := f.withID(f.owner, "crl.fix", "after", `{}`); resp.Error != "internal" {
				t.Errorf("%s of %s: %+v", file, text, resp)
			}
			if now, _ := os.ReadFile(path); string(now) != text {
				t.Errorf("%s of %s was written over: %s", file, text, now)
			}
		}
		if err := os.WriteFile(path, good, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	if resp := f.withID(f.owner, "crl.fix", "after", `{}`); resp.Status != v1.StatusOK {
		t.Errorf("with the whole stores back: %+v", resp)
	}
}

// Rate limits: per caller and per person, the tightest for viewers, and none for root. A refusal says until when.
func TestRateLimits(t *testing.T) {
	f := newFixture(t)
	viewer := f.add(identity.Viewer)
	r := personRates[identity.Viewer]
	for role, other := range personRates {
		if role != identity.Viewer && (other.Burst <= r.Burst || other.PerSecond <= r.PerSecond) {
			t.Errorf("%s is not looser than a viewer: %+v", role, other)
		}
	}
	calls := map[string]int{}
	f.Handlers = map[string]Handler{"whoami": stub(calls), "persons.list": stub(calls)}
	// Everyone here is at one address, whose own limit is looked at last.
	address := callerRate
	callerRate = rate{Burst: 1e9, PerSecond: 1e9}
	t.Cleanup(func() { callerRate = address })
	for i := range int(r.Burst) {
		if resp := f.as(viewer, "whoami", `{}`); resp.Status != v1.StatusOK {
			t.Fatalf("request %d: %+v", i+1, resp)
		}
	}
	resp := f.as(viewer, "whoami", `{}`)
	if resp.Code != code(t, "quota_exhausted") || resp.Until <= f.now.Unix() {
		t.Errorf("one more: %+v", resp)
	}
	if resp := f.as(f.owner, "whoami", `{}`); resp.Status != v1.StatusOK {
		t.Errorf("another person is not limited by the viewer's: %+v", resp)
	}
	f.now = time.Unix(resp.Until, 0)
	if resp := f.as(viewer, "whoami", `{}`); resp.Status != v1.StatusOK {
		t.Errorf("after the wait: %+v", resp)
	}
	for i := range 300 {
		if resp := f.send(Sudo, v1.Request{Verb: "persons.list"}); resp.Status != v1.StatusOK {
			t.Fatalf("root's request %d: %+v", i+1, resp)
		}
	}
	// The caller's limit comes before the session is read: an address that sends too much is stopped before any
	// session or password is looked at.
	callerRate = address
	stranger := member{token: strings.Repeat("cd", 32)}
	var last v1.Response
	for range int(callerRate.Burst) + 1 {
		last = f.as(stranger, "whoami", `{}`)
	}
	if last.Code != code(t, "quota_exhausted") {
		t.Errorf("the caller's limit: %+v", last)
	}
}

// Every request leaves one audit entry, with who, how, the verb, the role and the result, and never a token, a
// password or the params. audit.list shows them, the latest first, with filters and pages, and the addresses banned
// now, read-only; audit.get shows one.
func TestTheAudit(t *testing.T) {
	f := newFixture(t)
	generous(t)
	f.Bans = func() ([]v1.Ban, error) {
		return []v1.Ban{{Channel: "internet", Address: "203.0.113.9", Until: f.now.Unix() + 60, Bans: 1}}, nil
	}
	f.as(f.owner, "whoami", `{}`)
	f.as(f.owner, "persons.add", `{"name":"x","role":"viewer"}`)
	f.Serve(Socket, []byte(`{"verb":"whoami","params":{},"session":{"token":"`+f.owner.token+`"}}`))
	resp := f.as(f.owner, "audit.list", `{}`)
	var list v1.Audit
	if resp.Status != v1.StatusOK || json.Unmarshal(resp.Result, &list) != nil {
		t.Fatalf("audit.list: %+v", resp)
	}
	if list.Total != 3 || len(list.Entries) != 3 || len(list.Bans) != 1 || list.Bans[0].Address != "203.0.113.9" {
		t.Fatalf("audit.list: %+v", list)
	}
	// The setup of the fixture's owner was not through the frame: the first entry is the whoami. The latest was not
	// read, so its verb is not known.
	latest, first := list.Entries[0], list.Entries[2]
	if latest.Verb != "-" || latest.Code != code(t, "bad_request") || latest.Status != v1.StatusFailed {
		t.Errorf("the latest: %+v", latest)
	}
	if first.Verb != "whoami" || first.Person != f.owner.id || first.Program != f.console.id || first.Role != "owner" || first.Channel != "person" ||
		first.Caller != "socket" || first.Status != v1.StatusOK || len(first.ID) != 32 {
		t.Errorf("the first: %+v", first)
	}
	if e := list.Entries[1]; e.Verb != "persons.add" || e.Code != code(t, "reauth_required") {
		t.Errorf("a refusal: %+v", e)
	}
	resp = f.as(f.owner, "audit.list", `{"verb":"persons.add"}`)
	json.Unmarshal(resp.Result, &list)
	if list.Total != 1 {
		t.Errorf("by verb: %+v", list)
	}
	resp = f.as(f.owner, "audit.list", `{"per_page":2,"page":2}`)
	json.Unmarshal(resp.Result, &list)
	if list.Page != 2 || list.Pages != 3 || len(list.Entries) != 2 {
		t.Errorf("a page: %+v", list)
	}
	// Past the end: no entries and the right totals, also where the page times its length is more than an int holds.
	for _, page := range []int{4, math.MaxInt/2 + 1, math.MaxInt - 1, math.MaxInt} {
		list = v1.Audit{}
		resp = f.as(f.owner, "audit.list", fmt.Sprintf(`{"verb":"persons.add","per_page":2,"page":%d}`, page))
		if resp.Status != v1.StatusOK || json.Unmarshal(resp.Result, &list) != nil || list.Entries == nil || len(list.Entries) != 0 ||
			list.Total != 1 || list.Pages != 1 || list.Page != page {
			t.Errorf("page %d: %+v", page, resp)
		}
	}
	if resp := f.as(f.owner, "audit.list", `{"per_page":1000}`); resp.Code != code(t, "invalid") {
		t.Errorf("too long a page: %+v", resp)
	}
	resp = f.as(f.owner, "audit.get", fmt.Sprintf(`{"id":%q}`, first.ID))
	var one v1.AuditEntry
	if resp.Status != v1.StatusOK || json.Unmarshal(resp.Result, &one) != nil || one != first {
		t.Errorf("audit.get: %+v", resp)
	}
	if resp := f.as(f.owner, "audit.get", `{"id":"nothing"}`); resp.Code != "DRB-CORE-204" {
		t.Errorf("audit.get of no entry: %+v", resp)
	}
	data, err := os.ReadFile(filepath.Join(f.Dir, AuditFile))
	if err != nil {
		t.Fatal(err)
	}
	for _, secret := range []string{f.owner.token, password, f.console.key, `"name":"x"`} {
		if bytes.Contains(data, []byte(secret)) {
			t.Errorf("the audit holds %q", secret)
		}
	}
	if info, err := os.Stat(filepath.Join(f.Dir, AuditFile)); err != nil || info.Mode().Perm() != 0o600 {
		t.Errorf("the audit file: %v, %v", info, err)
	}
	// A last line cut short is left out; any other damage stops the read.
	file, _ := os.OpenFile(filepath.Join(f.Dir, AuditFile), os.O_APPEND|os.O_WRONLY, 0o600)
	file.WriteString(`{"id":"cut`)
	file.Close()
	all, err := f.auditEntries()
	if err != nil || len(all) == 0 {
		t.Errorf("a line cut short: %v", err)
	}
	// The next entry cuts it off, and begins a line of its own.
	if err := f.audit(v1.AuditEntry{Time: 3, Caller: "sudo", Channel: "root", Verb: "hello", Status: v1.StatusOK}); err != nil {
		t.Fatal(err)
	}
	if again, err := f.auditEntries(); err != nil || len(again) != len(all)+1 || again[len(again)-1].Verb != "hello" {
		t.Errorf("after a line cut short: %d entries, %v", len(again), err)
	}
	os.WriteFile(filepath.Join(f.Dir, AuditOld), []byte("{\"id\":1}\n"), 0o600)
	if _, err := f.auditEntries(); err == nil {
		t.Error("a damaged line was read")
	}
}

// The audit turns over at AuditRotate, keeping the file before.
func TestTheAuditTurnsOver(t *testing.T) {
	f := newFixture(t)
	os.MkdirAll(f.Dir, 0o700)
	big := bytes.Repeat([]byte(`{"id":"0","time":1,"caller":"sudo","channel":"root","verb":"-","status":"ok"}`+"\n"), AuditRotate/70)
	os.WriteFile(filepath.Join(f.Dir, AuditFile), big, 0o600)
	if err := f.audit(v1.AuditEntry{Time: 2, Caller: "sudo", Channel: "root", Verb: "hello", Status: v1.StatusOK}); err != nil {
		t.Fatal(err)
	}
	if info, err := os.Stat(filepath.Join(f.Dir, AuditOld)); err != nil || info.Size() != int64(len(big)) {
		t.Errorf("the old file: %v, %v", info, err)
	}
	all, err := f.auditEntries()
	if err != nil || all[len(all)-1].Verb != "hello" {
		t.Errorf("after turning over: %v", err)
	}
	// Both files are read under the lock an entry is written under, so none turns over between them.
	unlock, err := lock(filepath.Join(f.Dir, AuditFile+".lock"))
	if err != nil {
		t.Fatal(err)
	}
	read := make(chan int)
	go func() {
		again, _ := f.auditEntries()
		read <- len(again)
	}()
	select {
	case <-read:
		t.Error("the audit was read while an entry was being written")
	case <-time.After(100 * time.Millisecond):
		unlock()
		if n := <-read; n != len(all) {
			t.Errorf("%d entries, want %d", n, len(all))
		}
	}
}

// N30-13: ok is all done, and exit 0; partial says what was not done, and is never success; failed changed nothing.
// A handler that answers a result of another type is a fault, never an ok.
func TestTheResultRule(t *testing.T) {
	f := newFixture(t)
	generous(t)
	f.Handlers = map[string]Handler{
		"hello": func(s *Service, c *Call) (Outcome, error) {
			return Outcome{Result: &v1.Hello{}, Partial: []v1.Partial{{What: "profile", ID: "p1", Detail: "not written"}}}, nil
		},
		"whoami": func(s *Service, c *Call) (Outcome, error) { return Outcome{Result: &v1.Hello{}}, nil },
		"jobs.list": func(s *Service, c *Call) (Outcome, error) {
			return Outcome{}, nil
		},
	}
	resp := f.as(f.owner, "hello", `{}`)
	if resp.Status != v1.StatusPartial || len(resp.Partial) != 1 || resp.Status.Exit() != v1.ExitPartial {
		t.Errorf("partial: %+v", resp)
	}
	for _, verb := range []string{"whoami", "jobs.list"} {
		if resp := f.as(f.owner, verb, `{}`); resp.Code != code(t, "internal") {
			t.Errorf("%s answered the wrong type: %+v", verb, resp)
		}
	}
	if v1.StatusOK.Exit() != 0 || v1.StatusFailed.Exit() == 0 || v1.StatusPartial.Exit() == 0 {
		t.Error("only ok is exit 0")
	}

	reason := func(s string) *string { return &s }
	field := func(s string) *string { return &s }
	partialRecord := clijson.Record{Kind: "partial", Fields: map[string]*string{"what": field("profile"), "id": field("p1"),
		"detail": field("the CRL was not published")}}
	for _, c := range []struct {
		doc     clijson.ResultDoc
		partial int
		err     error
	}{
		{clijson.ResultDoc{Command: "x", Status: "ok", Exit: 0}, 0, nil},
		{clijson.ResultDoc{Command: "x", Status: "partial", Exit: 3, Records: []clijson.Record{partialRecord}}, 1, nil},
		// Documents that contradict themselves: the effect is not known, so it is partial, never "nothing was changed".
		{clijson.ResultDoc{Command: "x", Status: "partial", Exit: 3}, 1, nil},
		{clijson.ResultDoc{Command: "x", Status: "partial", Exit: 3, Records: []clijson.Record{{Kind: "partial"}}}, 1, nil},
		{clijson.ResultDoc{Command: "x", Status: "ok", Exit: 3}, 1, nil},
		{clijson.ResultDoc{Command: "x", Status: "ok", Exit: 1}, 1, nil},
		{clijson.ResultDoc{Command: "x", Status: "failed", Exit: 0}, 1, nil},
		{clijson.ResultDoc{Command: "x", Status: "failed", Exit: 1, Reason: reason("not_found")}, 0, ErrNotFound},
		{clijson.ResultDoc{Command: "x", Status: "failed", Exit: 1, Reason: reason("busy")}, 0, jobs.ErrBusy},
		{clijson.ResultDoc{Command: "x", Status: "failed", Exit: 1, Reason: reason("error")}, 0, ErrInternal},
		{clijson.ResultDoc{Command: "x", Status: "failed", Exit: 1}, 0, ErrInternal},
	} {
		partial, err := FromResult(c.doc)
		if len(partial) != c.partial || !errors.Is(err, c.err) || (c.err == nil) != (err == nil) {
			t.Errorf("%+v: %v, %v", c.doc, partial, err)
		}
		contradicts := (c.doc.Status == "ok") != (c.doc.Exit == 0) || c.doc.Status == "partial" && c.doc.Records == nil
		if contradicts && !effectUnknown(partial) {
			t.Errorf("%+v: %v, want an effect that is not known", c.doc, partial)
		}
	}
}

// The record partial of internal/records is the frame's v1.Partial, field by field: a change of one is a change of
// the result rule.
func TestThePartialRecordIsTheFrames(t *testing.T) {
	var names []string
	typ := reflect.TypeOf(v1.Partial{})
	for i := range typ.NumField() {
		tag, _, _ := strings.Cut(typ.Field(i).Tag.Get("json"), ",")
		names = append(names, tag)
	}
	if fmt.Sprint(records.Kinds[partialKind]) != fmt.Sprint(names) {
		t.Errorf("records partial is %v, v1.Partial is %v", records.Kinds[partialKind], names)
	}
}

// Every refusal of the frame stands for one code of api/v1's table, which names it.
func TestTheFramesRefusalsAreInTheTable(t *testing.T) {
	for name, err := range map[string]error{"internal/api.ErrBadRequest": ErrBadRequest,
		"internal/api.ErrQuota": ErrQuota, "internal/identity.ErrProgramRefused": identity.ErrProgramRefused,
		"internal/identity.ErrProgramNotAllowed": identity.ErrProgramNotAllowed,
		"internal/api.ErrRequestIDUsed":          ErrRequestIDUsed, "internal/api.ErrRequestPending": ErrRequestPending} {
		var codes []string
		for _, e := range v1.Errors {
			for _, from := range e.From {
				if strings.HasPrefix(from, name) {
					codes = append(codes, e.Code)
				}
			}
		}
		resp := failure(err, v1.AreaCore, "")
		if len(codes) != 1 || resp.Code != codes[0] {
			t.Errorf("%s stands for %v and answers %s", name, codes, resp.Code)
		}
	}
	for _, n := range names {
		if _, ok := v1.ErrorByName(n.name); !ok {
			t.Errorf("%s is not a name of the table", n.name)
		}
	}
}

// G15, moved here: the frame keeps nothing of a job in memory. A job running while the interface restarts (each
// connection of darban-api.socket is a process of its own, so a restart is a new process) is read the same by the
// processes after it, and, once its own process is gone, as interrupted, never done.
func TestAJobIsReadTheSameAfterTheInterfaceRestarts(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("the run lock of a job is a flock")
	}
	f := newFixture(t)
	j, err := f.Jobs.New("geo.refresh", "root", "g1:3", 2)
	if err != nil {
		t.Fatal(err)
	}
	// The job's process: it holds the run lock for its whole life.
	run, err := os.OpenFile(filepath.Join(f.Jobs.Dir, j.ID+".run"), os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		t.Fatal(err)
	}
	if err := syscall.Flock(int(run.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
		t.Fatal(err)
	}
	if _, err := f.Jobs.Begin(j.ID); err != nil {
		t.Fatal(err)
	}
	state := func(s *Service) string {
		t.Helper()
		resp := s.Serve(Socket, []byte(fmt.Sprintf(`{"verb":"jobs.get",%s,"params":{"id":%q}}`, f.head(), j.ID)))
		var got v1.Job
		if resp.Status != v1.StatusOK || json.Unmarshal(resp.Result, &got) != nil {
			t.Fatalf("jobs.get: %+v", resp)
		}
		return got.State
	}
	if got := state(f.Service); got != v1.JobRunning {
		t.Fatalf("before the restart: %s", got)
	}
	// The restart: the process of the interface is gone, a new one starts, with nothing but the files.
	f.now = f.now.Add(time.Minute)
	after := New(f.Dir, f.Identity.Path, f.Jobs.Dir)
	clock := func() time.Time { return f.now }
	after.Now, after.Auth.Now = clock, clock
	after.Jobs.Now = func() int64 { return f.now.Unix() }
	if got := state(after); got != v1.JobRunning {
		t.Errorf("after the restart, while the job runs: %s", got)
	}
	run.Close() // the job's process ends without saying how
	if got := state(after); got != v1.JobInterrupted {
		t.Errorf("after its process ended: %s", got)
	}
}
