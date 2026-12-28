//go:build linux

package api

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	v1 "github.com/MohZeh/Darban-VPN/v2/api/v1"
	"github.com/MohZeh/Darban-VPN/v2/internal/identity"
	"github.com/MohZeh/Darban-VPN/v2/internal/ledger"
	"github.com/MohZeh/Darban-VPN/v2/internal/node"
	"github.com/MohZeh/Darban-VPN/v2/internal/strictjson"
)

// The outcome of a request after it acted, and what its request_id keeps (the external review, B5-01, B5-02, B5-03 and
// B5-12): nothing that acted, or may have, is failed, and no retry of it acts again.

// caps sets the two caps of the request IDs for one test.
func caps(t *testing.T, requests, bytes int) {
	t.Helper()
	savedRequests, savedFile := maxRequests, maxRequestsFile
	maxRequests, maxRequestsFile = requests, bytes
	t.Cleanup(func() { maxRequests, maxRequestsFile = savedRequests, savedFile })
}

// kept are the request IDs as the next request reads them, within the cap on the bytes.
func (f *fixture) kept() []kept {
	f.t.Helper()
	data, exists, err := ledger.ReadFile(filepath.Join(f.Dir, RequestsFile), int64(maxRequestsFile))
	if err != nil || !exists {
		f.t.Fatalf("requests.json: %v, %v", exists, err)
	}
	var file requestsFile
	if err := strictjson.Decode(data, &file); err != nil {
		f.t.Fatalf("requests.json: %v", err)
	}
	return file.Requests
}

func (f *fixture) withID(m member, verb, id, params string) v1.Response {
	f.t.Helper()
	resp := f.by(m, v1.Request{Verb: verb, RequestID: id, Params: json.RawMessage(params)})
	if err := resp.Validate(); err != nil {
		f.t.Errorf("%s: %v: %+v", verb, err, resp)
	}
	return resp
}

// interrupted takes the ID of a request of the owner that never ends, as one whose process was killed.
func (f *fixture) interrupted(verb, id string) {
	f.t.Helper()
	req := v1.Request{Verb: verb, RequestID: id, Params: json.RawMessage(`{}`)}
	c := &Call{Way: Socket, Request: identity.Request{Channel: identity.ByPerson, Actor: identity.Actor{Person: f.owner.id}}}
	c.Verb, _ = v1.Lookup(verb)
	if b, stored, err := f.begin(c, &req); err != nil || b == nil || stored != nil {
		f.t.Fatalf("begin: %v, %v, %v", b, stored, err)
	}
}

func states(list []kept) map[string]int {
	out := map[string]int{}
	for _, k := range list {
		out[k.State]++
	}
	return out
}

// B5-01: with the IDs full, the oldest that ended go. A pending one, however old, never does: whether it acted is not
// known, and a retry would run it again.
func TestAFullLedgerDropsNoPendingRequest(t *testing.T) {
	f := newFixture(t)
	generous(t)
	caps(t, 3, 1<<20)
	calls := map[string]int{}
	f.Handlers = map[string]Handler{"crl.fix": stub(calls)}
	f.interrupted("crl.fix", "oldest")
	for _, id := range []string{"a", "b", "c"} {
		f.now = f.now.Add(time.Second)
		if resp := f.withID(f.owner, "crl.fix", id, `{}`); resp.Status != v1.StatusOK {
			t.Fatalf("%s: %+v", id, resp)
		}
	}
	if got := states(f.kept()); got[statePending] != 1 || got[stateDone] != 2 {
		t.Errorf("the full ledger holds %v", got)
	}
	if resp := f.withID(f.owner, "crl.fix", "oldest", `{}`); resp.Error != "request_pending" || calls["crl.fix"] != 3 {
		t.Errorf("the pending one again: %+v, ran %d times", resp, calls["crl.fix"])
	}
	if resp := f.withID(f.owner, "crl.fix", "c", `{}`); resp.Status != v1.StatusOK || calls["crl.fix"] != 3 {
		t.Errorf("the latest again: %+v, ran %d times", resp, calls["crl.fix"])
	}
}

// B5-01: with only pending IDs left, a new request is refused before it runs, and every pending one stays.
func TestALedgerOfPendingRequestsRefusesANewOne(t *testing.T) {
	f := newFixture(t)
	generous(t)
	caps(t, 2, 1<<20)
	calls := map[string]int{}
	f.Handlers = map[string]Handler{"crl.fix": stub(calls)}
	f.interrupted("crl.fix", "one")
	f.interrupted("crl.fix", "two")
	for range 2 {
		if resp := f.withID(f.owner, "crl.fix", "three", `{}`); resp.Error != "unavailable" || calls["crl.fix"] != 0 {
			t.Errorf("a new request: %+v, ran %d times", resp, calls["crl.fix"])
		}
	}
	for _, id := range []string{"one", "two"} {
		if resp := f.withID(f.owner, "crl.fix", id, `{}`); resp.Error != "request_pending" {
			t.Errorf("%s: %+v", id, resp)
		}
	}
	if resp := f.as(f.owner, "crl.fix", `{}`); resp.Status != v1.StatusOK {
		t.Errorf("a request without an ID: %+v", resp)
	}
	// They are as old as every other ID in the end.
	f.now = f.now.Add(RequestLife)
	if err := f.changeRequests(func(file *requestsFile, _ []byte, _ int64) error {
		if len(file.Requests) != 0 {
			t.Errorf("after %v: %v", RequestLife, states(file.Requests))
		}
		return nil
	}); err != nil {
		t.Error(err)
	}
}

// B5-01: the cap on the bytes is kept when the file is written, so the next request reads it. The responses of the
// oldest go, and their IDs stay: none of them runs again. So it is with one response larger than the whole file.
func TestLargeResponsesLeaveAFileThatIsRead(t *testing.T) {
	f := newFixture(t)
	generous(t)
	caps(t, 100, 8<<10)
	calls, size := 0, 3000
	f.Handlers = map[string]Handler{"plans.remove": func(s *Service, c *Call) (Outcome, error) {
		calls++
		return Outcome{Result: &v1.Removed{ID: strings.Repeat("<", size/6)}}, nil
	}}
	f.interrupted("plans.remove", "pending")
	ask := func(id string) v1.Response {
		t.Helper()
		f.now = f.now.Add(time.Second)
		resp := f.withID(f.owner, "plans.remove", id, `{"plan":"a"}`)
		f.kept()
		return resp
	}
	for i := range 6 {
		if resp := ask(fmt.Sprintf("r%d", i)); resp.Status != v1.StatusOK {
			t.Fatalf("request %d: %+v", i, resp)
		}
	}
	if got := states(f.kept()); got[statePending] != 1 || got[stateDone] == 0 || got[stateWithheld] == 0 ||
		got[stateDone]+got[stateWithheld] != 6 {
		t.Errorf("the IDs: %v", got)
	}
	if resp := ask("r5"); resp.Status != v1.StatusOK || calls != 6 {
		t.Errorf("the latest again: %+v, ran %d times", resp.Error, calls)
	}
	if resp := ask("r0"); resp.Error != "request_id_used" || calls != 6 {
		t.Errorf("one whose response went: %+v, ran %d times", resp.Error, calls)
	}
	size = 60000
	if resp := ask("huge"); resp.Status != v1.StatusOK || resp.Detail != "" {
		t.Errorf("a response larger than the file: %s %s", resp.Status, resp.Detail)
	}
	if resp := ask("huge"); resp.Error != "request_id_used" || calls != 7 {
		t.Errorf("it again: %+v, ran %d times", resp.Error, calls)
	}
	size = 60
	if resp := ask("after"); resp.Status != v1.StatusOK {
		t.Errorf("the next request: %+v", resp)
	}
}

// When the response cannot be kept after the verb acted, the ID stays as it was taken: pending, and never run again.
func TestAResponseThatCannotBeKeptLeavesTheRequestPending(t *testing.T) {
	f := newFixture(t)
	generous(t)
	lockFile := filepath.Join(f.Dir, RequestsFile+".lock")
	calls := 0
	f.Handlers = map[string]Handler{"profiles.revoke": func(s *Service, c *Call) (Outcome, error) {
		calls++
		// The lock cannot be opened any more.
		os.Remove(lockFile)
		if err := os.Mkdir(lockFile, 0o700); err != nil {
			t.Fatal(err)
		}
		return Outcome{Result: &v1.User{}}, nil
	}}
	resp := f.withID(f.owner, "profiles.revoke", "once", `{"user":"u","profile":"p"}`)
	if resp.Status != v1.StatusOK || !strings.Contains(resp.Detail, "could not be kept") {
		t.Errorf("the answer: %+v", resp)
	}
	if err := os.Remove(lockFile); err != nil {
		t.Fatal(err)
	}
	if resp := f.withID(f.owner, "profiles.revoke", "once", `{"user":"u","profile":"p"}`); resp.Error != "request_pending" || calls != 1 {
		t.Errorf("the retry: %+v, ran %d times", resp, calls)
	}
}

// broken has the sync of the folder dir fail, as on a disk with a fault, until the function it returns is called.
func broken(dir string) func() {
	return ledger.SyncForTests(func(d string) error {
		if filepath.Clean(d) == filepath.Clean(dir) {
			return errors.New("input/output error")
		}
		return nil
	})
}

// A change that was written, and that the disk did not confirm, is there for every reader and may still be lost: its effect
// is not known, never failed, and no retry of it runs. A verb that only reads is failed.
func TestAChangeTheDiskDidNotConfirmIsNotFailed(t *testing.T) {
	srv := newServer(t)
	create := `{"name":"Gold","kind":"base","volume":5,"duration":30,"profiles":1}`
	restore := broken(srv.Host.Users.Dir)
	defer restore()
	resp := srv.withID(srv.owner, "plans.create", "plan-1", create)
	if resp.Status != v1.StatusPartial || len(resp.Partial) != 1 || resp.Partial[0].What != partOutcome ||
		strings.Contains(resp.Partial[0].Detail, srv.Host.Users.Dir) {
		t.Errorf("the change: %+v", resp)
	}
	restore()
	if resp := srv.withID(srv.owner, "plans.create", "plan-1", create); resp.Error != "request_pending" || resp.Until != 0 {
		t.Errorf("the retry: %+v", resp)
	}
	var plans v1.Plans
	if result(t, srv.as(srv.owner, "plans.list", `{}`), &plans); len(plans.Plans) != 1 || plans.Plans[0].Name != "Gold" {
		t.Errorf("the plans: %+v", plans)
	}
	srv.Handlers = map[string]Handler{"plans.list": func(*Service, *Call) (Outcome, error) {
		return Outcome{}, fmt.Errorf("a store: %w", ledger.ErrUnsynced)
	}}
	if resp := srv.as(srv.owner, "plans.list", `{}`); resp.Error != "internal" {
		t.Errorf("a read: %+v", resp)
	}
}

// The stores of the frame on such a disk: a request whose ID may be lost does not run, and gets its ID back; a rate limit
// goes on.
func TestARequestIDTheDiskDidNotConfirmIsGivenBack(t *testing.T) {
	f := newFixture(t)
	generous(t)
	calls := f.stubs()
	shop := f.service("Shop", identity.ReachOwn)
	restore := broken(f.Dir)
	defer restore()
	for range 2 {
		if resp := f.withID(shop, "users.suspend", "one", `{"user":"u"}`); resp.Error != "internal" || calls["users.suspend"] != 0 {
			t.Errorf("without its ID kept: %+v, ran %d times", resp, calls["users.suspend"])
		}
	}
	if resp := f.by(shop, v1.Request{Verb: "users.suspend", Params: json.RawMessage(`{"user":"u"}`)}); resp.Status != v1.StatusOK {
		t.Errorf("without an ID: %+v", resp)
	}
	restore()
	if resp := f.withID(shop, "users.suspend", "one", `{"user":"u"}`); resp.Status != v1.StatusOK || calls["users.suspend"] != 2 {
		t.Errorf("with the disk well again: %+v, ran %d times", resp, calls["users.suspend"])
	}
}

// doc is the result document of a command.
func doc(command, status string, exit int, reason, records string) string {
	if reason != "null" {
		reason = `"` + reason + `"`
	}
	return fmt.Sprintf(`{"version":1,"kind":"result","command":%q,"status":%q,"exit":%d,"reason":%s,"records":[%s]}`,
		command, status, exit, reason, records)
}

// B5-02: a command that succeeded, and a user who could not be read after it, is not failed: it is done, with the ID of
// the user and a partial that says the rest is not known. A retry gets that answer, and the command does not run again.
func TestADoneCommandWhoseUserCannotBeReadIsNotFailed(t *testing.T) {
	for _, c := range []struct{ verb, params, command string }{
		{"profiles.revoke", `{"user":%q,"profile":"` + saraProfile + `"}`, "profile revoke"},
		{"profiles.add", `{"user":%q}`, "profile add"},
	} {
		t.Run(c.verb, func(t *testing.T) {
			srv := newServer(t)
			path := filepath.Join(srv.Host.Users.Dir, srv.sara+".json")
			whole, err := os.ReadFile(path)
			if err != nil {
				t.Fatal(err)
			}
			answer := srv.Host.Darban
			srv.answer = doc(c.command, "ok", 0, "null", "")
			srv.Host.Darban = func(args ...string) ([]byte, error) {
				os.WriteFile(path, []byte(`{"cut`), 0o600)
				return answer(args...)
			}
			params := fmt.Sprintf(c.params, srv.sara)
			first := srv.withID(srv.owner, c.verb, "order-7", params)
			var u v1.User
			result(t, first, &u)
			if first.Status != v1.StatusPartial || len(first.Partial) != 1 || first.Partial[0].What != partResult ||
				first.Partial[0].ID != srv.sara || u.ID != srv.sara || u.Name != "" {
				t.Errorf("the answer: %+v", first)
			}
			os.WriteFile(path, whole, 0o600)
			again := srv.withID(srv.owner, c.verb, "order-7", params)
			if again.Status != v1.StatusPartial || string(again.Result) != string(first.Result) || len(srv.asked) != 1 {
				t.Errorf("the retry: %+v; darban was asked %v", again, srv.asked)
			}
		})
	}
}

// H5: a user who is another's once the command ended is not shown to the caller, by name or otherwise.
func TestAUserHandedOnMeanwhileIsNotShown(t *testing.T) {
	srv := newServer(t)
	srv.Host.Darban = func(args ...string) ([]byte, error) {
		srv.set(srv.sara, func(u map[string]any) { u["program"], u["name"] = srv.theirs.id, "Hidden" })
		return []byte(doc("profile revoke", "ok", 0, "null", "")), nil
	}
	resp := srv.as(srv.mine, "profiles.revoke", fmt.Sprintf(`{"user":%q,"profile":%q}`, srv.sara, saraProfile))
	raw, _ := json.Marshal(resp)
	if resp.Status != v1.StatusPartial || strings.Contains(string(raw), "Hidden") || strings.Contains(string(raw), srv.theirs.id) {
		t.Errorf("%s", raw)
	}
}

// B5-02: a command that started, and died or wrote no document that can be read, may have acted. It is partial, its ID
// stays taken, and is never dropped to make room; a retry is refused at once, and does not run it again.
func TestACommandThatDiedIsNotRunAgain(t *testing.T) {
	for what, c := range map[string]struct {
		out string
		err error
	}{
		"killed":                 {"", errors.New("signal: killed")},
		"no document":            {"", nil},
		"half a document":        {`{"version":1,"kind":"res`, nil},
		"another document":       {`{"version":1,"kind":"status"}`, nil},
		"a partial without what": {doc("profile add", "partial", 3, "error", ""), nil},
		"ok with exit 1":         {doc("profile add", "ok", 1, "null", ""), nil},
	} {
		t.Run(what, func(t *testing.T) {
			srv := newServer(t)
			asked := 0
			srv.Host.Darban = func(args ...string) ([]byte, error) {
				asked++
				return []byte(c.out), c.err
			}
			params := fmt.Sprintf(`{"user":%q}`, srv.sara)
			resp := srv.withID(srv.owner, "profiles.add", "order-8", params)
			var u v1.User
			result(t, resp, &u)
			if resp.Status != v1.StatusPartial || len(resp.Partial) != 1 || resp.Partial[0].What != partOutcome || u.Name != "Sara" {
				t.Errorf("the answer: %+v", resp)
			}
			again := srv.withID(srv.owner, "profiles.add", "order-8", params)
			if again.Error != "request_pending" || again.Until != 0 || asked != 1 {
				t.Errorf("the retry: %+v, ran %d times", again, asked)
			}
			caps(t, 1, 1<<20)
			if resp := srv.withID(srv.owner, "profiles.add", "order-9", params); resp.Error != "unavailable" || asked != 1 {
				t.Errorf("another request in a full ledger: %+v, ran %d times", resp, asked)
			}
		})
	}
}

// Every other verb that acts says the same of a command that died, with a result of its type.
func TestEveryVerbThatActsKnowsADeadCommand(t *testing.T) {
	srv := settingsServer(t)
	key := strings.Repeat("a", 64)
	srv.link(key, saraProfile, "tcp")
	asked := 0
	srv.Host.Darban = func(args ...string) ([]byte, error) { asked++; return nil, errors.New("signal: killed") }
	plan := fmt.Sprintf(`{"plan":%q}`, strings.Repeat("b", 32))
	verbs := []struct{ verb, params string }{
		{"profiles.revoke", fmt.Sprintf(`{"user":%q,"profile":%q}`, srv.sara, saraProfile)},
		{"profiles.remove", fmt.Sprintf(`{"user":%q,"profile":%q}`, srv.sara, saraProfile)},
		{"profiles.add", fmt.Sprintf(`{"user":%q}`, srv.sara)}, {"users.delete", fmt.Sprintf(`{"user":%q}`, srv.sara)},
		{"shares.create", fmt.Sprintf(`{"user":%q,"profile":%q,"transport":"tcp"}`, srv.sara, saraProfile)},
		{"shares.end", fmt.Sprintf(`{"share":%q}`, key)},
		{"settings.set", `{"changes":[{"key":"link_hours","value":"6"}]}`},
		{"settings.apply", plan}, {"settings.confirm", plan}, {"dns.refresh", `{}`}, {"geo.refresh", `{}`},
		{"cert.get", `{}`}, {"backup.now", `{}`}, {"crl.fix", `{}`},
		{"update.run", `{"version":"1.1.1"}`}, {"update.rollback", `{}`},
	}
	for i, c := range verbs {
		resp := srv.withID(srv.owner, c.verb, c.verb, c.params)
		if resp.Status != v1.StatusPartial || len(resp.Partial) != 1 || resp.Partial[0].What != partOutcome {
			t.Errorf("%s: %+v", c.verb, resp)
		}
		if again := srv.withID(srv.owner, c.verb, c.verb, c.params); again.Error != "request_pending" || asked != i+1 {
			t.Errorf("%s again: %+v, darban ran %d times", c.verb, again, asked)
		}
	}
	// A plan and a question change nothing: they failed, and a change that waits is never said to be none.
	for verb, params := range map[string]string{"settings.plan": `{"changes":[{"key":"udp_port","value":"1544"}]}`,
		"settings.pending": `{}`} {
		if resp := srv.as(srv.owner, verb, params); resp.Error != "internal" {
			t.Errorf("%s: %+v", verb, resp)
		}
	}
}

// A command that never ran, or that refused before it did anything, is failed; its ID is given back, and a retry runs.
func TestARefusedCommandGivesItsIDBack(t *testing.T) {
	srv := newServer(t)
	params := fmt.Sprintf(`{"user":%q}`, srv.sara)
	ok := doc("profile add", "ok", 0, "null", "")
	for i, c := range []struct {
		out  string
		err  error
		want string
	}{
		{"", fmt.Errorf("%w: no such file", errNotRun), "internal"},
		{doc("profile add", "failed", 1, "conflict", ""), nil, "conflict"},
		{doc("profile add", "failed", 1, "unavailable", ""), nil, "unavailable"},
	} {
		asked := 0
		srv.Host.Darban = func(args ...string) ([]byte, error) {
			if asked++; asked == 1 {
				return []byte(c.out), c.err
			}
			return []byte(ok), nil
		}
		id := fmt.Sprintf("order-%d", i)
		if resp := srv.withID(srv.owner, "profiles.add", id, params); resp.Error != c.want {
			t.Errorf("%s: %+v", c.want, resp)
		}
		if resp := srv.withID(srv.owner, "profiles.add", id, params); resp.Status != v1.StatusOK || asked != 2 {
			t.Errorf("the retry after %s: %+v, ran %d times", c.want, resp, asked)
		}
	}
}

// The command itself: one that could not start, or refused its command line, did nothing; any other without output
// stopped without saying what it did; output is read whatever the exit status.
func TestHowACommandEnds(t *testing.T) {
	if _, err := runCommand(filepath.Join(t.TempDir(), "nothing")); !errors.Is(err, errNotRun) {
		t.Errorf("no such file: %v", err)
	}
	for script, want := range map[string]struct {
		out    string
		notRun bool
		ok     bool
	}{
		"exit 2":         {"", true, false},
		"exit 1":         {"", false, false},
		"kill -9 $$":     {"", false, false},
		"echo d; exit 3": {"d\n", false, true},
		"echo d":         {"d\n", false, true},
		"true":           {"", false, true},
		// darban knows a request of the interface from root's own command.
		"echo $DARBAN_CALLER": {"api\n", false, true},
	} {
		out, err := runCommand("/bin/sh", "-c", script)
		if string(out) != want.out || errors.Is(err, errNotRun) != want.notRun || (err == nil) != want.ok {
			t.Errorf("%s: %q, %v", script, out, err)
		}
	}
}

// B5-02: the settings are changed, and cannot be read afterwards: partial, never failed, and not set twice.
func TestSettingsThatCannotBeReadAfterTheChange(t *testing.T) {
	srv := settingsServer(t)
	srv.Host.Darban = func(args ...string) ([]byte, error) {
		srv.asked = append(srv.asked, args)
		os.Remove(srv.Host.Settings.ServerConf)
		return []byte(doc("settings set", "ok", 0, "null", "")), nil
	}
	params := `{"changes":[{"key":"link_hours","value":"6"}]}`
	for range 2 {
		resp := srv.withID(srv.owner, "settings.set", "set-1", params)
		var got v1.Settings
		result(t, resp, &got)
		if resp.Status != v1.StatusPartial || len(resp.Partial) != 1 || resp.Partial[0].What != partResult || len(got.Settings) != 0 {
			t.Errorf("the answer: %+v", resp)
		}
	}
	if len(srv.asked) != 1 {
		t.Errorf("darban was asked %v", srv.asked)
	}
	// A plan that was applied, with no deadline in its answer, is applied all the same.
	srv.answer = doc("settings apply", "ok", 0, "null", "")
	srv.Host.Darban = func(args ...string) ([]byte, error) { return []byte(srv.answer), nil }
	if resp := srv.as(srv.owner, "settings.apply", fmt.Sprintf(`{"plan":%q}`, strings.Repeat("b", 32))); resp.Status != v1.StatusPartial ||
		resp.Partial[0].What != partResult {
		t.Errorf("an apply without its deadline: %+v", resp)
	}
}

// The frame itself: a verb that acted, and whose answer is of another type, is none, or comes with an error beside its
// partial, is partial. Its ID is kept, so it acts once.
func TestAFaultInTheAnswerOfAVerbThatActed(t *testing.T) {
	f := newFixture(t)
	generous(t)
	calls := 0
	left := []v1.Partial{{What: "crl", ID: "p", Detail: "not published"}}
	for what, out := range map[string]Outcome{
		"another type":          {Result: &v1.Hello{}},
		"no result":             {},
		"a null result":         {Result: (*v1.User)(nil)},
		"a partial and a fault": {Result: &v1.User{}, Partial: left},
	} {
		f.Handlers = map[string]Handler{"profiles.revoke": func(s *Service, c *Call) (Outcome, error) {
			calls++
			if out.Partial != nil {
				return out, errors.New("the user could not be read")
			}
			return out, nil
		}}
		calls = 0
		id := strings.ReplaceAll(what, " ", "-")
		for range 2 {
			resp := f.withID(f.owner, "profiles.revoke", id, `{"user":"u","profile":"p"}`)
			if resp.Status != v1.StatusPartial || resp.Partial[len(resp.Partial)-1].What != partResult ||
				len(resp.Partial) != len(out.Partial)+1 {
				t.Errorf("%s: %+v", what, resp)
			}
		}
		if calls != 1 {
			t.Errorf("%s: it ran %d times", what, calls)
		}
	}
	for name := range readOnly {
		if _, ok := v1.Lookup(name); !ok {
			t.Errorf("%s is not a verb", name)
		}
	}
}

// B5-12: revoking a profile and ending its session are two facts. A connection that stayed open is partial, with the
// whole user, and beside any other part left undone.
func TestARevokeWhoseSessionStayedOpenIsPartial(t *testing.T) {
	srv := newServer(t)
	open := `{"kind":"revoked","fields":{"name":"` + saraProfile + `","serial":"01"}},{"kind":"open_session","fields":{"name":"` + saraProfile + `"}}`
	links := `,{"kind":"partial","fields":{"what":"links","id":"` + saraProfile + `","detail":"still open"}}`
	for _, c := range []struct {
		answer string
		want   []string
	}{
		{doc("profile revoke", "ok", 0, "null", open), []string{partSession}},
		{doc("profile revoke", "partial", 3, "error", open+links), []string{"links", partSession}},
	} {
		srv.answer = c.answer
		resp := srv.as(srv.mine, "profiles.revoke", fmt.Sprintf(`{"user":%q,"profile":%q}`, srv.sara, saraProfile))
		var u v1.User
		result(t, resp, &u)
		var what []string
		for _, p := range resp.Partial {
			what = append(what, p.What)
			if p.ID != saraProfile {
				t.Errorf("the partial of %s", p.ID)
			}
		}
		if resp.Status != v1.StatusPartial || !slices.Equal(what, c.want) || u.Name != "Sara" {
			t.Errorf("%+v", resp)
		}
	}
}

// racing is an engine that another request gets ahead of: change runs after the sessions are read.
type racing struct {
	*engine
	change func()
	end    error
}

func (r *racing) Conns() ([]node.Conn, error) {
	list, err := r.engine.Conns()
	if r.change != nil {
		r.change()
	}
	return list, err
}

func (r *racing) End(id string) error {
	if r.end != nil {
		return r.end
	}
	return r.engine.End(id)
}

// B5-03: what cannot be undone is checked again just before it happens. The profile became another's after the
// admission, and while the sessions were read: its session is not ended, and the caller learns nothing.
func TestASessionOfAnotherSinceTheAdmissionIsNotEnded(t *testing.T) {
	srv := newServer(t)
	race := &racing{engine: srv.engine, change: func() {
		srv.set(srv.sara, func(u map[string]any) { u["program"] = srv.theirs.id })
	}}
	srv.Host.Node.Engine = race
	notFound(t, "a session handed on", srv.as(srv.mine, "sessions.end", `{"session":"17"}`))
	if len(srv.engine.ended) != 0 {
		t.Errorf("ended %v", srv.engine.ended)
	}
	// An engine that was asked and did not answer may have ended it: not known, and not asked again.
	srv.set(srv.sara, func(u map[string]any) { u["program"] = srv.mine.id })
	race.change, race.end = nil, fmt.Errorf("%w: timeout", node.ErrNoAnswer)
	resp := srv.withID(srv.mine, "sessions.end", "end-1", `{"session":"17"}`)
	if resp.Status != v1.StatusPartial || resp.Partial[0].What != partOutcome {
		t.Errorf("no answer: %+v", resp)
	}
	race.end = nil
	if resp := srv.withID(srv.mine, "sessions.end", "end-1", `{"session":"17"}`); resp.Error != "request_pending" || len(srv.engine.ended) != 0 {
		t.Errorf("the retry: %+v, ended %v", resp, srv.engine.ended)
	}
}

// auth.setup sets the password, then opens a session. When only the second fails, the password is set and the code is
// used: partial, never "nothing was changed".
func TestAPasswordSetWithoutASession(t *testing.T) {
	f := newFixture(t)
	by := identity.Request{Channel: identity.ByPerson, Actor: identity.Actor{Person: f.owner.id}, Rechecked: true}
	person, code, err := f.Identity.Add(by, identity.NewPerson{Name: "New", Role: identity.Viewer, SetupCode: true})
	if err != nil {
		t.Fatal(err)
	}
	sessions := filepath.Join(filepath.Dir(f.Identity.Path), "sessions.json")
	good, err := os.ReadFile(sessions)
	if err != nil {
		t.Fatal(err)
	}
	os.WriteFile(sessions, []byte(`{"cut`), 0o600)
	resp := f.send(Socket, v1.Request{Verb: "auth.setup", Params: json.RawMessage(
		fmt.Sprintf(`{"code":%q,"password":%q,"channel":"local","address":%q}`, code.Code, password, home))})
	var g v1.Granted
	result(t, resp, &g)
	if resp.Status != v1.StatusPartial || resp.Partial[0].What != partSession || g.Token != "" || g.Person != person.ID {
		t.Errorf("the setup: %+v", resp)
	}
	os.WriteFile(sessions, good, 0o600)
	if resp := f.send(Socket, v1.Request{Verb: "auth.login", Params: json.RawMessage(
		fmt.Sprintf(`{"person":%q,"password":%q,"channel":"local","address":%q}`, person.ID, password, home))}); resp.Status != v1.StatusOK {
		t.Errorf("the login: %+v", resp)
	}
}
