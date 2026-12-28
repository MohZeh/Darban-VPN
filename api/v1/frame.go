package v1

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"

	"github.com/MohZeh/Darban-VPN/v2/internal/strictjson"
)

// Decode fills v, a pointer to a struct of this package, from data, as the core reads every document (H2): one
// JSON value, no key the type does not have, no key twice, no two keys that differ only in letter case, and then
// the type's own Validate when it has one.
func Decode(data []byte, v any) error { return strictjson.Decode(data, v) }

// Request is one request of the machine interface: one JSON document on stdin (sudo) or on the
// core's socket. Who asks comes from the way in and the program's key: over the socket every request holds Program, and a
// console adds the session of the person it serves; root over sudo sends neither.
//
// No field of a request carries the state of the server as the caller sees it: the core reads that itself, under
// its lock, every time (N30-13). A request has no field that says the password was checked again: Recheck carries
// the password itself, and only the core decides.
type Request struct {
	Verb string `json:"verb"`
	// RequestID makes a retried request act once, for as long as it is kept (G8b): 24 hours, and at most 20,000 IDs of
	// all callers together. When they are full the oldest that ended go first, and one that is pending never does.
	RequestID string `json:"request_id,omitempty"`
	// Program is the key of the program that asks: always over the socket, never over sudo.
	Program *ProgramKey `json:"program,omitempty"`
	// Session is a console's, never a service's: the core session token of the person signed in, and where they came from.
	Session *Session `json:"session,omitempty"`
	// Recheck is the password again, with the current code when the person's TOTP is on, for the verbs that need it
	// (account.password, account.totp_enroll, account.totp_disable, persons.add, persons.enable, persons.remove,
	// backup.set_key, programs.add, programs.set_access, programs.new_key, programs.remove).
	Recheck *Recheck `json:"recheck,omitempty"`
	// Params are the verb's own, an object of the type Lookup(Verb).Params gives; {} for a verb without any.
	Params json.RawMessage `json:"params"`
}

// Channels of a console session, as internal/auth knows them: the console took the address from its own connection.
const (
	ChannelLocal    = "local"
	ChannelVPN      = "vpn"
	ChannelInternet = "internet"
)

// Session is the session of a person signed in through a console: the token auth.login or auth.setup gave, the channel and the address.
type Session struct {
	Token   string `json:"token"`
	Channel string `json:"channel"`
	Address string `json:"address"`
}

// Recheck is the password again, and the current code when the person's TOTP is on.
type Recheck struct {
	Password string `json:"password"`
	Code     string `json:"code,omitempty"`
}

// Validate is the frame's own check, after Decode: a verb, params that are an object, and a channel that is one.
func (r *Request) Validate() error {
	if r.Verb == "" {
		return errors.New("no verb")
	}
	if p := bytes.TrimSpace(r.Params); len(p) == 0 || p[0] != '{' {
		return errors.New("params is not an object")
	}
	if r.Session != nil {
		switch r.Session.Channel {
		case ChannelLocal, ChannelVPN, ChannelInternet:
		default:
			return fmt.Errorf("no channel %q", r.Session.Channel)
		}
	}
	return nil
}

// Status is how a request ended. Only ok is success (N30-13).
type Status string

const (
	// StatusOK: everything was done; Result holds the verb's result.
	StatusOK Status = "ok"
	// StatusPartial: something was done, or may have been, and Partial says what was not or is not known; never success.
	StatusPartial Status = "partial"
	// StatusFailed: nothing was changed, and Error and Code say why.
	StatusFailed Status = "failed"
)

// The exit statuses of darban-core api, as those of the commands of darban (internal/clijson): a caller reads the
// number, and the document says more.
const (
	ExitOK      = 0
	ExitFailed  = 1
	ExitUsage   = 2
	ExitPartial = 3
)

// Exit is the exit status that goes with s.
func (s Status) Exit() int {
	switch s {
	case StatusOK:
		return ExitOK
	case StatusPartial:
		return ExitPartial
	}
	return ExitFailed
}

// Response is the one answer to a request.
type Response struct {
	RequestID string `json:"request_id,omitempty"`
	Status    Status `json:"status"`
	// Result is the verb's result, of the type Lookup(verb).Result gives: with ok, and with partial for what was done.
	Result json.RawMessage `json:"result,omitempty"`
	// Partial is what was left undone, with partial only: a record of kind "partial" of the commands of darban.
	Partial []Partial `json:"partial,omitempty"`
	// Error and Code are a refusal of the table (Errors), with failed only.
	Error string `json:"error,omitempty"`
	Code  string `json:"code,omitempty"`
	// Detail says more, in English, for a person to read; a program reads Code.
	Detail string `json:"detail,omitempty"`
	// Until is when asking again stops being refused the same way, in seconds since the epoch: address_banned,
	// slow_down, quota_exhausted, and request_pending while the first request may still run.
	Until int64 `json:"until,omitempty"`
}

// Partial is one part of a request that was not done: what it is, its ID, and why, as the record "partial" of
// internal/records. Three values of What are the frame's own (docs/design/machine-api.md): "outcome", whether the request
// acted is not known, so look at the state before asking again; "result", it was done and Result holds only what is
// known; "session", a session is not as the verb leaves it.
type Partial struct {
	What   string `json:"what"`
	ID     string `json:"id"`
	Detail string `json:"detail"`
}

// Validate holds a response to N30-13: ok has a result and nothing else; partial has a result and says what was
// not done; failed has a refusal of the table and no result.
func (r *Response) Validate() error {
	hasResult := len(bytes.TrimSpace(r.Result)) > 0 && string(bytes.TrimSpace(r.Result)) != "null"
	switch r.Status {
	case StatusOK:
		if !hasResult || len(r.Partial) > 0 || r.Error != "" || r.Code != "" {
			return errors.New("ok has a result, and no partial or error")
		}
	case StatusPartial:
		if !hasResult || len(r.Partial) == 0 || r.Error != "" || r.Code != "" {
			return errors.New("partial has a result and says what was not done, and no error")
		}
	case StatusFailed:
		if hasResult || len(r.Partial) > 0 {
			return errors.New("failed has no result")
		}
		e, ok := ErrorByCode(r.Code)
		if !ok {
			return fmt.Errorf("no error code %q in the table", r.Code)
		}
		if e.Name != r.Error {
			return fmt.Errorf("the code %s is %s, not %s", r.Code, e.Name, r.Error)
		}
	default:
		return fmt.Errorf("no status %q", r.Status)
	}
	return nil
}

// NoParams are the params of a verb without any: {}.
type NoParams struct{}

// Done is the result of a verb that returns nothing more than its success: {}.
type Done struct{}

// JobRef is the result of a verb that starts a long-running job (G15): its ID, for jobs.get.
type JobRef struct {
	Job string `json:"job"`
}
