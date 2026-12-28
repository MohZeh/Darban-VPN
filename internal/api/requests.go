package api

import (
	"bytes"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"time"

	v1 "github.com/MohZeh/Darban-VPN/v2/api/v1"
	"github.com/MohZeh/Darban-VPN/v2/internal/identity"
	"github.com/MohZeh/Darban-VPN/v2/internal/ledger"
	"github.com/MohZeh/Darban-VPN/v2/internal/strictjson"
)

// The store of request IDs, in Dir: requests.json, and the key of its hashes, requests.key (32 random bytes, made on
// first use). A request with a request_id is kept by an HMAC of its caller (the channel and the actor) and of the ID,
// with an HMAC of its verb and its params, the secrets taken out, and then its response. A retry with the same ID and
// the same request gets that response and acts no more; the same ID with another request is refused. Nothing of a
// secret is kept: not the session token, not the password sent again, not a password, a code or a token among the
// params, and not the result of a verb whose result is shown only once. A verb that only reads (readOnly) keeps nothing
// here: it runs each time it is asked.
const (
	RequestsFile = "requests.json"
	RequestsKey  = "requests.key"
	// RequestLife is how long an ID is kept after its request began.
	RequestLife = 24 * time.Hour
	// PendingLife is how long a request may run. A retry before then is asked to wait; after, the first request is
	// taken as one that stopped without an answer: whether it acted is not known, so it is never run again under
	// that ID, and the caller looks at the state and sends a new one.
	PendingLife = 10 * time.Minute
)

const requestsVersion = 1

// The two caps of requests.json: how many IDs it holds, and how many bytes. Both are kept when it is written (cap), so
// a file this code wrote is always one it reads again. They are variables for the tests only.
var (
	maxRequests     = 20_000
	maxRequestsFile = 32 << 20
)

// The states of a kept request: pending, not ended, or ended without it being known whether it acted (then ended has
// its time); done, with its response; and withheld, ended, with a response that is not kept: one shown only once, or
// one the cap on the bytes took out.
const (
	statePending  = "pending"
	stateDone     = "done"
	stateWithheld = "withheld"
)

// shownOnce are the verbs whose result holds a secret shown only once: a session token, a first sign-in code, a TOTP
// secret, a link, a program's key or a file. Their response is not kept, so a retry of one with the same ID is refused
// instead of answered again.
var shownOnce = map[string]bool{"auth.login": true, "auth.setup": true, "account.totp_enroll": true,
	"shares.create": true, "profiles.download": true, "backup.download": true,
	"programs.add": true, "programs.new_key": true,
	"persons.add": true, "persons.add_owner": true}

// secretKeys are the keys of params whose values are secrets, in any letter case: never part of a digest.
var secretKeys = map[string]bool{"password": true, "new_password": true, "code": true, "token": true, "secret": true}

type kept struct {
	Key      string          `json:"key"`
	Digest   string          `json:"digest"`
	State    string          `json:"state"`
	Started  int64           `json:"started"`
	Ended    int64           `json:"ended,omitempty"`
	Response json.RawMessage `json:"response,omitempty"`
}

type requestsFile struct {
	Version  int    `json:"version"`
	Requests []kept `json:"requests"`
}

var hmacHex = regexp.MustCompile(`^[0-9a-f]{64}$`)

// Validate is called by strictjson on the file it decoded.
func (f *requestsFile) Validate() error {
	if f.Version != requestsVersion {
		return fmt.Errorf("the request IDs have version %d, which this version does not know", f.Version)
	}
	if f.Requests == nil || len(f.Requests) > maxRequests {
		return errors.New("no list of request IDs, or too long a one")
	}
	seen := map[string]bool{}
	for i, k := range f.Requests {
		switch {
		case !hmacHex.MatchString(k.Key) || seen[k.Key] || !hmacHex.MatchString(k.Digest):
			return fmt.Errorf("request %d: no key or digest, or a key twice", i+1)
		case k.Started < 1:
			return fmt.Errorf("request %d: no time", i+1)
		case k.State == stateDone && len(k.Response) == 0, k.State != stateDone && len(k.Response) != 0,
			k.State != statePending && k.State != stateDone && k.State != stateWithheld:
			return fmt.Errorf("request %d: its state and its response do not agree", i+1)
		}
		seen[k.Key] = true
	}
	return nil
}

// begun is a request whose ID was taken: what finish writes its response under.
type begun struct {
	key      string
	withhold bool
}

func (s *Service) requestsPath() string { return filepath.Join(s.Dir, RequestsFile) }

// actorKey is who asks, for the scope of a request ID: root, a service, a person, or, before a session, an address of the
// console.
func actorKey(c *Call, req *v1.Request) string {
	switch {
	case c.Request.Channel == identity.Root:
		return "root"
	case c.Request.Actor.Person != "":
		return "person:" + c.Request.Actor.Person
	case c.Request.Channel == identity.ByProgram:
		return "program:" + c.Request.Actor.Program
	}
	return "address:" + c.Request.Actor.Program + ":" + preSessionAddress(req)
}

// preSessionAddress is the address auth.login and auth.setup name in their params.
func preSessionAddress(req *v1.Request) string {
	var p struct {
		Address string `json:"address"`
	}
	json.Unmarshal(req.Params, &p)
	return p.Address
}

// digestText is the verb and the params as one canonical text, every value of a secret key taken out.
func digestText(verb string, params json.RawMessage) (string, error) {
	dec := json.NewDecoder(bytes.NewReader(params))
	dec.UseNumber()
	var v any
	if err := dec.Decode(&v); err != nil {
		return "", err
	}
	out, err := json.Marshal(withoutSecrets(v))
	if err != nil {
		return "", err
	}
	return verb + "\n" + string(out), nil
}

func withoutSecrets(v any) any {
	switch t := v.(type) {
	case map[string]any:
		out := map[string]any{}
		for k, x := range t {
			if secretKeys[strings.ToLower(k)] {
				out[k] = "-"
				continue
			}
			out[k] = withoutSecrets(x)
		}
		return out
	case []any:
		out := make([]any, len(t))
		for i, x := range t {
			out[i] = withoutSecrets(x)
		}
		return out
	}
	return v
}

// requestKey is the key of the HMACs, made on first use. It is read under the lock of the store.
func (s *Service) requestKey() ([]byte, error) {
	path := filepath.Join(s.Dir, RequestsKey)
	data, exists, err := ledger.ReadFile(path, 256)
	if err != nil {
		return nil, err
	}
	if exists {
		key, err := hex.DecodeString(strings.TrimSpace(string(data)))
		if err != nil || len(key) != 32 {
			return nil, ledger.Damaged(path, "not a key of 32 bytes")
		}
		return key, nil
	}
	key := make([]byte, 32)
	if _, err := rand.Read(key); err != nil {
		return nil, err
	}
	if err := ledger.Write(path, []byte(hex.EncodeToString(key)+"\n")); err != nil {
		return nil, err
	}
	return key, nil
}

func mac(key []byte, text string) string {
	m := hmac.New(sha256.New, key)
	m.Write([]byte(text))
	return hex.EncodeToString(m.Sum(nil))
}

// changeRequests runs fn on the store under its lock, with the IDs older than RequestLife gone, and saves it. The
// lock is held for one read and one write, never while a verb runs: a request running is the state pending.
func (s *Service) changeRequests(fn func(f *requestsFile, key []byte, now int64) error) error {
	if err := os.MkdirAll(s.Dir, 0o700); err != nil {
		return err
	}
	unlock, err := lock(s.requestsPath() + ".lock")
	if err != nil {
		return err
	}
	defer unlock()
	key, err := s.requestKey()
	if err != nil {
		return err
	}
	f := &requestsFile{Version: requestsVersion, Requests: []kept{}}
	data, exists, err := ledger.ReadFile(s.requestsPath(), int64(maxRequestsFile))
	if err != nil {
		return err
	}
	if exists {
		// Decoded from nothing: a key the file lacks must not read as the start of a new file (H6).
		f = &requestsFile{}
		if err := strictjson.Decode(data, f); err != nil {
			return ledger.Damaged(s.requestsPath(), "%v", err)
		}
	}
	now := s.now().Unix()
	live := f.Requests[:0]
	for _, k := range f.Requests {
		if now-k.Started < int64(RequestLife/time.Second) {
			live = append(live, k)
		}
	}
	f.Requests = live
	if err := fn(f, key, now); err != nil {
		return err
	}
	out, err := f.capped()
	if err != nil {
		return err
	}
	return ledger.Write(s.requestsPath(), out)
}

// capped is the file as it is written, within both caps. Past maxRequests the oldest IDs that ended go. One that is
// pending never does, since whether it acted is not known, and a retry would run it again: when only pending ones are
// left to drop, it is unavailable, and nothing is written. Past maxRequestsFile the responses of the oldest go, and
// their IDs stay, as withheld: a retry of one is refused, and does not run again.
func (f *requestsFile) capped() ([]byte, error) {
	sort.SliceStable(f.Requests, func(i, j int) bool { return f.Requests[i].Started < f.Requests[j].Started })
	if over := len(f.Requests) - maxRequests; over > 0 {
		kept := f.Requests[:0]
		for _, k := range f.Requests {
			if over > 0 && k.State != statePending {
				over--
				continue
			}
			kept = append(kept, k)
		}
		f.Requests = kept
		if over > 0 {
			return nil, fmt.Errorf("%w: %d requests have not ended, or stopped without an answer, and no more are taken "+
				"until the oldest is %d hours old; nothing was done", ErrUnavailable, maxRequests, RequestLife/time.Hour)
		}
	}
	if err := f.Validate(); err != nil {
		return nil, fmt.Errorf("the request IDs would not be valid: %w", err)
	}
	for {
		out, err := json.Marshal(f)
		if err != nil {
			return nil, err
		}
		over := len(out) + 1 - maxRequestsFile
		if over <= 0 {
			return append(out, '\n'), nil
		}
		freed := 0
		for i := range f.Requests {
			if k := &f.Requests[i]; k.State == stateDone && freed < over {
				// "done" becomes "withheld", four bytes longer.
				freed += len(k.Response) - 4
				k.State, k.Response = stateWithheld, nil
			}
		}
		if freed == 0 {
			return nil, fmt.Errorf("the request IDs would take %d bytes, more than %d", len(out)+1, maxRequestsFile)
		}
	}
}

// begin takes the request's ID, when it has one and its verb changes something. A first request is kept as pending, and
// runs. A retry of a request that ended gets its response, and does not run; of one still pending, request_pending, with
// when to ask again while it may still be running, and without once it ran longer than PendingLife, or ended without it
// being known whether it acted. The same ID with another request, or with one whose response is not kept, is
// request_id_used. An error means the request is not run.
func (s *Service) begin(c *Call, req *v1.Request) (*begun, *v1.Response, error) {
	if req.RequestID == "" || readOnly[c.Verb.Name] {
		return nil, nil, nil
	}
	text, err := digestText(c.Verb.Name, req.Params)
	if err != nil {
		return nil, nil, fmt.Errorf("%w: %v", ErrBadRequest, err)
	}
	var b *begun
	var stored *v1.Response
	err = s.changeRequests(func(f *requestsFile, key []byte, now int64) error {
		id := mac(key, string(c.Request.Channel)+"\x00"+actorKey(c, req)+"\x00"+req.RequestID)
		digest := mac(key, text)
		for i := range f.Requests {
			k := &f.Requests[i]
			if k.Key != id {
				continue
			}
			switch {
			case k.Digest != digest:
				return fmt.Errorf("%w: by another request", ErrRequestIDUsed)
			case k.State == stateWithheld:
				return fmt.Errorf("%w: the first request ended, and its result is shown once, or is not kept any more; "+
					"look at the state, then send a new request_id", ErrRequestIDUsed)
			case k.State == statePending && k.Ended == 0 && now-k.Started < int64(PendingLife/time.Second):
				return &limited{err: fmt.Errorf("%w: ask again in a moment", ErrRequestPending),
					until: k.Started + int64(PendingLife/time.Second)}
			case k.State == statePending:
				return fmt.Errorf("%w: the first request with this request_id stopped without an answer, and whether "+
					"it acted is not known; look at the state, then send a new request_id", ErrRequestPending)
			}
			var r v1.Response
			if err := json.Unmarshal(k.Response, &r); err != nil {
				return ledger.Damaged(s.requestsPath(), "a kept response: %v", err)
			}
			stored = &r
			return nil
		}
		f.Requests = append(f.Requests, kept{Key: id, Digest: digest, State: statePending, Started: now})
		b = &begun{key: id, withhold: shownOnce[c.Verb.Name]}
		return nil
	})
	if b != nil && errors.Is(err, ledger.ErrUnsynced) {
		// The ID is in the file, and the request does not run: it is given back, as that of any that failed.
		_ = s.finish(b, v1.Response{Status: v1.StatusFailed})
	}
	if err != nil {
		return nil, nil, err
	}
	return b, stored, nil
}

// finish keeps the response of a request that ran. A request that failed changed nothing (N30-13), so its ID is
// given back, and a retry runs it again. One whose effect is not known stays pending, with the time it ended: it is
// never run again, and never dropped to make room. One whose result is shown once keeps only that it was answered.
// When finish itself fails, the file is as begin wrote it, and the request stays pending.
func (s *Service) finish(b *begun, resp v1.Response) error {
	raw, err := json.Marshal(resp)
	if err != nil {
		return err
	}
	return s.changeRequests(func(f *requestsFile, _ []byte, now int64) error {
		for i := range f.Requests {
			k := &f.Requests[i]
			if k.Key != b.key {
				continue
			}
			switch {
			case resp.Status == v1.StatusFailed:
				f.Requests = append(f.Requests[:i], f.Requests[i+1:]...)
			case effectUnknown(resp.Partial):
				k.Ended = now
			case b.withhold:
				k.State, k.Ended, k.Response = stateWithheld, now, nil
			default:
				k.State, k.Ended, k.Response = stateDone, now, raw
			}
			return nil
		}
		return nil
	})
}
