package api

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
	"time"

	v1 "github.com/MohZeh/Darban-VPN/v2/api/v1"
	"github.com/MohZeh/Darban-VPN/v2/internal/identity"
	"github.com/MohZeh/Darban-VPN/v2/internal/programs"
)

// placeholder stands in the examples where a program's key goes.
const placeholder = "drbp_(the key of the program)"

// FuzzServe gives the frame any body by any way in: it never panics, every answer passes the result rule, and a
// body it refuses as not of the frame (bad_request) reaches no handler, and no answer holds a program's key. Where an
// example has a place for a key, a body has that of a console or of a service, so the fuzzing goes past the key. CI runs it with Go's own fuzzing
// (.github/workflows/ci.yml); the seeds are the examples of api/v1 and the frame's own refusals.
func FuzzServe(f *testing.F) {
	files, _ := filepath.Glob(filepath.Join("..", "..", "api", "v1", "examples", "*.json"))
	frames, _ := filepath.Glob(filepath.Join("..", "..", "api", "v1", "examples", "frame", "*.json"))
	for _, path := range append(files, frames...) {
		data, err := os.ReadFile(path)
		if err != nil {
			f.Fatal(err)
		}
		var e struct {
			Request json.RawMessage `json:"request"`
		}
		if json.Unmarshal(data, &e) == nil {
			for way := range 3 {
				f.Add(byte(way), []byte(e.Request))
			}
		}
	}
	for _, seed := range []string{``, `{}`, `[]`, `{"verb":"whoami","params":{},"Params":{}}`,
		`{"verb":"whoami","params":{"a":{"b":[1,{"c":"\u0000"}]}}}`, "{\"verb\":\"\xff\",\"params\":{}}",
		`{"verb":"whoami","actor":{"service":"x"},"params":{}}`,
		`{"verb":"whoami","program":{"key":"drbp_x"},"params":{}}`, `{"verb":"whoami","program":null,"params":{}}`,
		`{"verb":"whoami","program":{},"params":{}}`, `{"verb":"whoami","program":{"key":"a","Key":"b"},"params":{}}`,
		`{"verb":"users.list","program":{"key":"` + placeholder + `"},"params":{"` + placeholder + `":1}}`,
		`{"verb":"users.list","program":{"key":"` + placeholder + `"},"request_id":"` + placeholder + `","params":{}}`,
		`{"verb":"auth.login","params":{"person":"x","password":"y","channel":"local","address":"::1"}}`} {
		for way := range 3 {
			f.Add(byte(way), []byte(seed))
		}
	}
	dir := f.TempDir()
	s := New(filepath.Join(dir, "api"), filepath.Join(dir, "identity.json"), filepath.Join(dir, "jobs"))
	s.Now = func() time.Time { return time.Unix(1_800_000_000, 0) }
	s.Auth.Now = s.Now
	calls := map[string]int{}
	s.Handlers = map[string]Handler{}
	for name := range handlers {
		s.Handlers[name] = stub(calls)
	}
	generous(f)
	ways := []Way{Sudo, Socket, Socket}
	keys := make([]string, len(ways))
	for i, in := range []programs.New{{Name: "Root's", Kind: identity.Console, Scopes: identity.Scopes},
		{Name: "Web", Kind: identity.Console, Scopes: identity.Scopes},
		{Name: "Shop", Kind: identity.Service, Scopes: identity.Scopes, Reach: identity.ReachAll}} {
		var err error
		if _, keys[i], err = s.Auth.Programs.Add(identity.Request{Channel: identity.Root}, in); err != nil {
			f.Fatal(err)
		}
	}
	f.Fuzz(func(t *testing.T, way byte, body []byte) {
		before := len(calls)
		total := 0
		for _, n := range calls {
			total += n
		}
		i := int(way) % len(ways)
		body = bytes.ReplaceAll(body, []byte(placeholder), []byte(keys[i]))
		resp := s.Serve(ways[i], body)
		if out, _ := json.Marshal(resp); bytes.Contains(out, []byte(keys[i])) {
			t.Fatalf("%q: the answer holds the key: %s", body, out)
		}
		if err := resp.Validate(); err != nil {
			t.Fatalf("%q: %v: %+v", body, err, resp)
		}
		if resp.Status != v1.StatusFailed && resp.Status != v1.StatusOK {
			t.Fatalf("%q: %+v", body, resp)
		}
		after := 0
		for _, n := range calls {
			after += n
		}
		if resp.Code == "DRB-CORE-101" && (after != total || len(calls) != before) {
			t.Fatalf("%q: a bad request reached a handler", body)
		}
	})
}
