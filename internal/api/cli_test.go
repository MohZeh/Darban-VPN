package api

import (
	"bytes"
	"encoding/json"
	"io"
	"strings"
	"testing"
	"time"

	v1 "github.com/MohZeh/Darban-VPN/v2/api/v1"
)

// fakeProcess is a process of root, whose peer, on a socket, is not of the group.
func fakeProcess() process {
	return process{euid: 0, peer: func() (int, bool, error) { return 1000, false, nil }}
}

func (f *fixture) paths() paths {
	return paths{dir: f.Dir, identity: f.Identity.Path, jobs: f.Jobs.Dir, now: func() time.Time { return f.now }}
}

func runAPI(proc process, at paths, args []string, stdin io.Reader) (int, v1.Response, string) {
	var out, errText bytes.Buffer
	rc := run(proc, at, args, stdin, &out, &errText)
	var resp v1.Response
	json.Unmarshal(out.Bytes(), &resp)
	return rc, resp, errText.String()
}

// The ways in: root by sudo or as itself; the core's socket only for a peer of the group darban-api or root.
func TestTheWaysIn(t *testing.T) {
	f := newFixture(t)
	f.Handlers = handlers
	list := `{"verb":"persons.list","params":{}}`
	rc, resp, errText := runAPI(fakeProcess(), f.paths(), []string{"--dir", f.Dir, "--identity", f.Identity.Path}, strings.NewReader(list))
	if resp.Status != v1.StatusOK || rc != v1.ExitOK {
		t.Errorf("root: %d, %+v, %s", rc, resp, errText)
	}
	peer := fakeProcess()
	whoami := `{"verb":"whoami",` + f.head() + `,"params":{}}`
	if rc, _, errText := runAPI(peer, f.paths(), []string{"--socket"}, strings.NewReader(whoami)); rc != v1.ExitFailed || !strings.Contains(errText, SocketGroup) {
		t.Errorf("a peer not of the group: %d, %s", rc, errText)
	}
	peer.peer = func() (int, bool, error) { return 998, true, nil }
	if rc, resp, _ := runAPI(peer, f.paths(), []string{"--socket"}, strings.NewReader(whoami)); rc != v1.ExitOK {
		t.Errorf("a peer of the group: %d, %+v", rc, resp)
	}
	notRoot := fakeProcess()
	notRoot.euid = 1000
	if rc, _, _ := runAPI(notRoot, f.paths(), nil, strings.NewReader(list)); rc != v1.ExitFailed {
		t.Errorf("not root: %d", rc)
	}
	// There is no other way in: --bot was one between two releases (#227).
	for _, args := range [][]string{{"--nothing"}, {"--bot"}, {"--socket", "--bot"}} {
		if rc, resp, _ := runAPI(fakeProcess(), f.paths(), args, strings.NewReader(list)); rc != v1.ExitUsage || resp.Status != "" {
			t.Errorf("a mistake in the command, %v: %d, %+v", args, rc, resp)
		}
	}
	big := strings.NewReader(`{"verb":"whoami","params":{},"x":"` + strings.Repeat("a", 2<<20) + `"}`)
	if rc, resp, _ := runAPI(fakeProcess(), f.paths(), nil, big); rc != v1.ExitFailed || resp.Code != code(t, "bad_request") {
		t.Errorf("too large a request: %d, %+v", rc, resp)
	}
	// A program's access is its own, in the programs of the core: the frame has no command for it.
	if rc, _, _ := runAPI(fakeProcess(), f.paths(), []string{"access", "--dir", f.Dir}, nil); rc != v1.ExitUsage {
		t.Errorf("darban-core api access: %d", rc)
	}
}
