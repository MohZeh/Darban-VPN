// Package api is the frame of the machine interface, darban-core api (G8b): one JSON request in, one JSON response
// out, by one of two ways in, each a channel of internal/identity. Every request goes through one admission, in
// one order, before any handler runs, and no handler is reached any other way (docs/design/machine-api.md):
//
//  1. the way in: root, or the socket;
//  2. the request is parsed strictly (H2: no unknown key, no key twice, no two keys that differ only in case), and root
//     sends no program, session or password;
//  3. the verb is one of the table;
//  4. over the socket, the program, from its key, and what its kind allows (programs.go);
//  5. the verb's scope is one of the program's scopes;
//  6. the rate limit: of a service, or of an address of a console;
//  7. the verb's params, parsed strictly;
//  8. who asks: root, the service itself, or the person of the console's session (with the password again, when sent);
//  9. the one check of internal/identity (H3): the person as the directory holds them now and their role, or the
//     service's mark in the table and its reach; the password again; and how far they reach (all, or only their own);
//  10. the person's rate limit;
//  11. request_id, of a verb that changes something: a retry gets the first answer, and acts once;
//  12. the handler; what it did becomes ok, partial or failed (N30-13);
//  13. the audit entry.
//
// Nothing costly runs before step 6: no password is hashed, and no store but the frame's small ones is rewritten
// (B4-10). Nothing about a person is looked up before step 8.
package api

import (
	"encoding/json"
	"errors"
	"fmt"
	"path/filepath"
	"reflect"
	"regexp"
	"sort"
	"time"

	v1 "github.com/MohZeh/Darban-VPN/v2/api/v1"
	"github.com/MohZeh/Darban-VPN/v2/internal/auth"
	"github.com/MohZeh/Darban-VPN/v2/internal/backup"
	"github.com/MohZeh/Darban-VPN/v2/internal/identity"
	"github.com/MohZeh/Darban-VPN/v2/internal/jobs"
	"github.com/MohZeh/Darban-VPN/v2/internal/ledger"
	"github.com/MohZeh/Darban-VPN/v2/internal/strictjson"
)

// Where the frame keeps its stores, and the stores it reads, on a server.
const (
	DefaultDir      = "/var/lib/darban/api"
	DefaultIdentity = "/var/lib/darban/identity.json"
	DefaultJobs     = "/var/lib/darban/jobs"
)

// Way is how a request came in. It is known from the process, never from the request.
type Way string

const (
	// Sudo is root on the server: darban-core api, run as root.
	Sudo Way = "sudo"
	// Socket is a program: one connection of darban-api.socket, from a process of the group darban-api. Its key says
	// which, and the kind of that program gives the channel.
	Socket Way = "socket"
)

// channel is what the audit says of a way in before the program is known: root, or nothing yet.
func (w Way) channel() string {
	if w == Sudo {
		return string(identity.Root)
	}
	return "-"
}

// Service is the frame on one server.
type Service struct {
	// Dir holds the frame's own stores: rate.json, requests.json and requests.key, audit.jsonl,
	// downloads.json.
	Dir      string
	Identity *identity.Store
	Auth     *auth.Service
	Jobs     *jobs.Store
	// Bans is audit.list's read hook for the addresses banned now. New reads those of the sign-in of persons.
	// Nothing of the interface lifts or sets one.
	Bans func() ([]v1.Ban, error)
	Now  func() time.Time
	// Host is the server the verbs of G8c act on (verbs.go).
	Host *Host
	// Handlers are the verbs the frame answers, by name: handlers, unless a test gives its own.
	Handlers map[string]Handler
	// AuditFailed is told when an audit entry could not be written: the response stays what the verb did.
	AuditFailed func(error)
}

// New is the frame with its stores in dir, the identity directory at identityFile, and the jobs in jobsDir.
func New(dir, identityFile, jobsDir string) *Service {
	a := auth.New(identityFile)
	// The origin of a person added here is this server, whose ID is kept beside the directory, as darban persons has it.
	a.Identity.Origin = func() (string, error) {
		return backup.ServerID(filepath.Join(filepath.Dir(identityFile), "server-id"))
	}
	s := &Service{Dir: dir, Identity: a.Identity, Auth: a, Jobs: jobs.Open(jobsDir), Handlers: handlers,
		Host: LocalHost(DefaultUsers, DefaultEvents, DefaultLinks, DefaultServerConf, DefaultDarban, a.Identity)}
	s.Bans = s.signInBans
	return s
}

func (s *Service) now() time.Time {
	if s.Now != nil {
		return s.Now()
	}
	return time.Now()
}

func (s *Service) signInBans() ([]v1.Ban, error) {
	out := []v1.Ban{}
	for _, ch := range auth.Channels {
		bans, err := s.Auth.Bans(ch)
		if err != nil {
			return nil, err
		}
		for _, b := range bans {
			out = append(out, v1.Ban{Channel: string(b.Channel), Address: b.Address, Until: b.Until, Bans: b.Bans})
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Until > out[j].Until })
	return out, nil
}

// Call is one admitted request, as its handler gets it.
type Call struct {
	Way  Way
	Verb v1.Verb
	// Program is the program the request came from, nil for root.
	Program *identity.Program
	// Request is who asks, as the check saw them: set from the way in, the program and the session, never from the body.
	Request identity.Request
	// Decision is the check's answer. Access identity.Own means the handler reaches only the caller's own objects,
	// and one of another is not_found (Reaches).
	Decision identity.Decision
	// Params is a pointer to the verb's params type, decoded and validated.
	Params any
	// Session is the console session's ID; Use is how it was used, for the verbs of internal/auth. Current is what
	// internal/auth returned for it, with the proof of the password checked again, when it was: the verbs of the person's own
	// account take it, and never check the password a second time.
	Session string
	Use     auth.Use
	Current auth.Current
	// Gen is the generation of the install the request was admitted under, "" when there is none.
	Gen string
	// RequestID is the request's request_id, "" when it sent none.
	RequestID string
}

// Reaches reports whether the call may touch an object that belongs to owner (identity.Decision.Reaches). A handler
// answers not_found for an object it may not reach (H5), never forbidden.
func (c *Call) Reaches(owner string) bool { return c.Decision.Reaches(owner) }

// person is the ID of the person who asks, for the verbs that keep something of theirs. The table opens none of those to
// a service; if one ever came here, it is refused.
func (c *Call) person() (string, error) {
	if c.Decision.Person == nil {
		return "", fmt.Errorf("%w: only a person uses %s", identity.ErrForbidden, c.Verb.Name)
	}
	return c.Decision.Person.ID, nil
}

// Outcome is what a handler did. Result is of the verb's result type. Partial says what was left undone, when
// something was: then the response is partial, never ok. Target is the object acted on, for the audit.
type Outcome struct {
	Result  any
	Partial []v1.Partial
	Target  string
}

// Handler answers one verb, after the admission. An error is a refusal or a fault; it means nothing was changed
// (N30-13), and the request_id is given back: a handler that changed something and then failed, or that cannot know
// whether something was changed, returns an Outcome with Partial instead (unread, unknownEffect). One error is apart: a
// store's ledger.ErrUnsynced says that the change was written, and may not last, so run makes it an unknown effect.
type Handler func(s *Service, c *Call) (Outcome, error)

// readOnly are the verbs that change nothing: a fault of one after its handler ran is failed, and its request_id is not
// kept, so asked again it is answered with what is there then, and to who may see it then (begin). Any other verb is
// taken as one that acted, so a verb missing here is only told with more care.
var readOnly = map[string]bool{"hello": true, "whoami": true, "audit.list": true, "audit.get": true, "jobs.list": true,
	"jobs.get": true, "status": true, "events.since": true, "sessions.list": true, "shares.list": true,
	"settings.get": true, "settings.pending": true, "dns.lists": true, "plans.list": true, "plans.get": true,
	"backup.list": true, "backup.download_part": true,
	"restore.preview": true, "update.list": true, "programs.list": true, "programs.get": true, "users.list": true,
	"users.get": true, "persons.list": true, "persons.get": true, "account.sessions": true,
	"overview.addresses": true, "overview.attention": true, "overview.health": true}

var (
	requestIDForm = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._:-]{0,63}$`)
	verbForm      = regexp.MustCompile(`^[a-z][a-z0-9_.]{0,63}$`)
)

// preSession are the console's verbs that come before any session: internal/auth runs the one check itself, for the
// person they name, under the attempts of the address.
var preSession = map[string]bool{"auth.login": true, "auth.setup": true}

// Serve answers one request that came in by way. Whatever the body, it never panics (FuzzServe), the response it
// returns passes v1.Response.Validate, and every request leaves one audit entry.
func (s *Service) Serve(way Way, body []byte) (resp v1.Response) {
	entry := v1.AuditEntry{Time: s.now().Unix(), Caller: string(way), Channel: way.channel(), Verb: "-"}
	area := v1.AreaCore
	defer func() {
		if err := resp.Validate(); err != nil {
			resp = failure(fmt.Errorf("%w: the response breaks the result rule: %v", ErrInternal, err), area, resp.RequestID)
		}
		resp.Detail = withoutKeys(resp.Detail)
		entry.Status, entry.Code, entry.RequestID = resp.Status, resp.Code, resp.RequestID
		entry.Verb, entry.Target = withoutKeys(entry.Verb), withoutKeys(entry.Target)
		if err := s.audit(entry); err != nil && s.AuditFailed != nil {
			s.AuditFailed(err)
		}
	}()
	c, req, err := s.admit(way, body, &entry)
	if c != nil {
		area = c.Verb.Area
	}
	id := ""
	if req != nil {
		id = req.RequestID
	}
	if err != nil {
		return failure(err, area, id)
	}
	begun, stored, err := s.begin(c, req)
	if err != nil {
		return failure(err, area, id)
	}
	if stored != nil {
		stored.RequestID = id
		return *stored
	}
	resp = s.run(c, &entry)
	resp.RequestID = id
	if begun != nil {
		if err := s.finish(begun, resp); err != nil {
			// The verb acted; only its record for a retry is missing. The request stays pending, as begin wrote it, so
			// the next retry finds it as interrupted, and never runs it again.
			resp.Detail = "the result could not be kept for a retry of this request_id: " + err.Error()
		}
	}
	return resp
}

// admit is steps 1 to 10 of the admission. It returns the request as parsed as soon as it is, for its request_id.
func (s *Service) admit(way Way, body []byte, entry *v1.AuditEntry) (*Call, *v1.Request, error) {
	if way != Sudo && way != Socket {
		return nil, nil, fmt.Errorf("%w: no way in %q", ErrBadRequest, way)
	}
	var req v1.Request
	if err := v1.Decode(body, &req); err != nil {
		return nil, nil, fmt.Errorf("%w: %v", ErrBadRequest, err)
	}
	if req.RequestID != "" && (!requestIDForm.MatchString(req.RequestID) || keyForm.MatchString(req.RequestID)) {
		req.RequestID = ""
		return nil, &req, fmt.Errorf("%w: a request_id is 1 to 64 letters, digits and . _ : -, and never holds a key", ErrBadRequest)
	}
	if verbForm.MatchString(req.Verb) {
		entry.Verb = req.Verb
	} else {
		entry.Verb = "-"
	}
	if way == Sudo && (req.Program != nil || req.Session != nil || req.Recheck != nil) {
		return nil, &req, fmt.Errorf("%w: root sends no program, session or recheck", ErrBadRequest)
	}
	verb, known := v1.Lookup(req.Verb)
	if _, inTable := identity.ScopeOf(req.Verb); !known || !inTable {
		return nil, &req, fmt.Errorf("%w: %q", identity.ErrUnknownVerb, req.Verb)
	}
	c := &Call{Way: way, Verb: verb, RequestID: req.RequestID}
	if s.Host != nil {
		c.Gen = jobs.InstalledGen(s.Host.Script)
	}
	if way == Socket {
		if err := s.program(c, &req, entry); err != nil {
			return c, &req, err
		}
		if err := s.take(callerBucket(c.Program, &req)); err != nil {
			return c, &req, err
		}
	}
	c.Params = verb.Params()
	if err := v1.Decode(req.Params, c.Params); err != nil {
		if strictjson.IsRefused(err) {
			return c, &req, fmt.Errorf("%w: params: %v", ErrBadRequest, err)
		}
		return c, &req, fmt.Errorf("%w: %v", identity.ErrInvalid, err)
	}
	if way == Socket && preSession[req.Verb] {
		// internal/auth checks the person it names itself, under the attempts of the address (Login, Setup).
		c.Request = identity.Request{Channel: identity.ByPerson, Actor: identity.Actor{Program: c.Program.ID}}
		return c, &req, nil
	}
	if err := s.who(c, &req); err != nil {
		return c, &req, err
	}
	entry.Person = c.Request.Actor.Person
	d, err := s.Identity.Check(c.Request, req.Verb)
	if err != nil {
		return c, &req, err
	}
	c.Decision = d
	entry.Role = string(d.Role)
	if c.Request.Channel == identity.ByPerson {
		if err := s.take(c.bucket()); err != nil {
			return c, &req, err
		}
	}
	return c, &req, nil
}

// who sets the identity request of c: root, the service itself, or the console's person, from their session, with the
// password checked again by internal/auth when the request sends it. Request.Rechecked is set here only by internal/auth,
// never from the body.
func (s *Service) who(c *Call, req *v1.Request) error {
	switch {
	case c.Way == Sudo:
		c.Request = identity.Request{Channel: identity.Root}
	case c.Program.Kind == identity.Service:
		c.Request = identity.Request{Channel: identity.ByProgram, Actor: identity.Actor{Program: c.Program.ID}}
	default:
		c.Use = auth.Use{Token: req.Session.Token, Channel: auth.Channel(req.Session.Channel), Address: req.Session.Address,
			Program: c.Program.ID}
		var cur auth.Current
		var err error
		if req.Recheck != nil {
			cur, err = s.Auth.Recheck(auth.Recheck{Use: c.Use, Password: req.Recheck.Password, Code: req.Recheck.Code})
		} else {
			cur, err = s.Auth.Session(c.Use)
		}
		if err != nil {
			return err
		}
		c.Request, c.Session, c.Current = cur.Request, cur.Session, cur
	}
	return nil
}

// run is the handler, and the rule of its result: ok only when everything was done, partial when something was
// not, failed when nothing was changed. A fault in the answer of a verb that acted is no "nothing was changed": it is
// partial, with an empty result of the verb's type. A handler that panics ends the process, and its request stays
// pending.
func (s *Service) run(c *Call, entry *v1.AuditEntry) v1.Response {
	h := s.Handlers[c.Verb.Name]
	if h == nil {
		return failure(fmt.Errorf("%w: %s is not answered by the machine interface yet", identity.ErrNotBuilt,
			c.Verb.Name), c.Verb.Area, "")
	}
	out, err := h(s, c)
	entry.Target = out.Target
	if err != nil && len(out.Partial) == 0 {
		if readOnly[c.Verb.Name] || !errors.Is(err, ledger.ErrUnsynced) {
			return failure(err, c.Verb.Area, "")
		}
		out.Partial = unknownEffect("the change was written, but the disk did not confirm it")
	}
	var raw json.RawMessage
	if err == nil {
		raw, err = encoded(c.Verb, out.Result)
	}
	if err != nil {
		if readOnly[c.Verb.Name] {
			return failure(err, c.Verb.Area, "")
		}
		target := out.Target
		if target == "" {
			target = "-"
		}
		out.Partial = unread(out.Partial, target, "it was done, but its result could not be given: look at the state")
		if raw, err = encoded(c.Verb, c.Verb.Result()); err != nil {
			raw = json.RawMessage(`{}`)
		}
	}
	if len(out.Partial) > 0 {
		return v1.Response{Status: v1.StatusPartial, Result: raw, Partial: out.Partial}
	}
	return v1.Response{Status: v1.StatusOK, Result: raw}
}

// encoded is a result as JSON, when it is one of the verb's type.
func encoded(verb v1.Verb, result any) (json.RawMessage, error) {
	if result == nil || reflect.TypeOf(result) != reflect.TypeOf(verb.Result()) {
		return nil, fmt.Errorf("%w: %s answered %T, not %T", ErrInternal, verb.Name, result, verb.Result())
	}
	raw, err := json.Marshal(result)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrInternal, err)
	}
	if string(raw) == "null" {
		return nil, fmt.Errorf("%w: %s answered nothing", ErrInternal, verb.Name)
	}
	return raw, nil
}
