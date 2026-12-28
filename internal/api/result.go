package api

import (
	"fmt"
	"slices"

	v1 "github.com/MohZeh/Darban-VPN/v2/api/v1"
	"github.com/MohZeh/Darban-VPN/v2/internal/clijson"
	"github.com/MohZeh/Darban-VPN/v2/internal/identity"
	"github.com/MohZeh/Darban-VPN/v2/internal/jobs"
	"github.com/MohZeh/Darban-VPN/v2/internal/users"
)

// The result rule (N30-13), which every verb of G8c follows when it runs a command of darban:
//
//   - success is exit 0, and only that: the response is ok;
//   - a command that did something and not everything exits 3 and writes, for each thing left undone, a record of
//     the kind "partial" (internal/records, which reads records all or nothing): the response is partial, never ok,
//     with each of them in Partial;
//   - any other exit is failed, and means nothing was changed: its reason gives the code;
//   - after an effect nothing is failed. A command that started and did not say how it ended may have acted, so it is
//     partial, with what "outcome"; one that acted, and whose result could not be read or built afterwards, is partial
//     with what "result". Only a command that never ran is failed.
//
// The other parts of the rule are the handlers': every act_ without a screen checks all its preconditions again under
// the lock, an irreversible effect's last of all, just before it, and no "current state" is taken from the caller (no
// field of a request carries one).

// partialKind is the record of a part left undone, of internal/records. Its fields are those of v1.Partial
// (TestThePartialRecordIsTheFrames).
const partialKind = "partial"

// whyKind is the record that says in one word why a command that failed changed nothing. The word ends the detail.
const whyKind = "why"

// What a partial of the frame itself says in "what"; the others are darban's own (crl, links, user, setting and so on).
const (
	// partOutcome: whether the request acted, or how far, is not known. Its ID stays taken (finish).
	partOutcome = "outcome"
	// partResult: the request was done, and its result could not be read or built: it holds only what is known.
	partResult = "result"
	// partSession: a session is not as the verb leaves it: the connection of a revoked profile may still be open
	// (profiles.revoke, profiles.remove, users.delete), none was opened after the password was set (auth.setup), or those of a
	// program or of a person could not be ended after a change (programs.*, persons.*, account.*).
	partSession = "session"
	// partProfile: the profile is revoked, and is still listed (profiles.remove), or the user was made with fewer profiles
	// than were asked for (users.create). darban says it in the same word.
	partProfile = "profile"
	// partUser: certificates of the user are revoked, and the user is still listed (users.delete). darban says it in the
	// same word.
	partUser = "user"
	// partSSH: a change of a program is saved, and authorized_keys of darban-api could not be written again, so the SSH
	// keys it held still sign in (programs.*). darban-core programs says it with exit status 1.
	partSSH = "ssh"
)

// unknownEffect is the one partial of a request that may have acted. why is the frame's own words, never an output.
func unknownEffect(why string) []v1.Partial {
	return []v1.Partial{{What: partOutcome, ID: "-",
		Detail: why + ", so whether it was done is not known: look at the state before asking again"}}
}

// effectUnknown reports whether list says so.
func effectUnknown(list []v1.Partial) bool {
	return slices.ContainsFunc(list, func(p v1.Partial) bool { return p.What == partOutcome })
}

// one is the first record of a kind, or nil.
func one(records []clijson.Record, kind string) *clijson.Record {
	for i := range records {
		if records[i].Kind == kind {
			return &records[i]
		}
	}
	return nil
}

// unread is the partial of a request that was done and whose result, of the object id, is not the whole one. A
// request whose effect is not known has said more already.
func unread(partial []v1.Partial, id, why string) []v1.Partial {
	if effectUnknown(partial) {
		return partial
	}
	return append(partial, v1.Partial{What: partResult, ID: id, Detail: why})
}

// reasons are the reasons of a failed command, as the errors the frame answers.
var reasons = map[string]error{
	"invalid":     identity.ErrInvalid,
	"conflict":    ErrConflict,
	"not_found":   ErrNotFound,
	"unavailable": ErrUnavailable,
	"busy":        jobs.ErrBusy,
	// darban user create, add-days, add-volume and addon, and profile add (#134).
	"user_limit_reached": users.ErrUserLimit,
	"reference_used":     users.ErrReferenceUsed,
	// darban settings (G16).
	"plan_stale":      ErrPlanStale,
	"confirm_expired": ErrConfirmExpired,
	"port_in_use":     ErrPortInUse,
	// darban job start update.rollback (G18).
	"data_format_newer": ErrDataFormatNewer,
}

// FromResult is what a command of darban did, as a handler returns it: its partial records for a command that exited
// 3, nothing for one that exited 0, and the error of its reason for one that failed. A document whose status and exit do
// not agree, or a partial without a record that says what was left, is never a success, and never "nothing was
// changed": its effect is not known.
func FromResult(doc clijson.ResultDoc) ([]v1.Partial, error) {
	switch {
	case doc.Status == "ok" && doc.Exit == clijson.ExitOK:
		return nil, nil
	case doc.Status == "partial" && doc.Exit == clijson.ExitPartial:
		var out []v1.Partial
		for _, r := range doc.Records {
			if r.Kind != partialKind {
				continue
			}
			what, id, detail := r.Fields["what"], r.Fields["id"], r.Fields["detail"]
			if what == nil || id == nil || detail == nil {
				return unknownEffect(doc.Command + " left something undone and did not say what"), nil
			}
			out = append(out, v1.Partial{What: *what, ID: *id, Detail: *detail})
		}
		if len(out) == 0 {
			return unknownEffect(doc.Command + " stopped half way without saying what it left undone"), nil
		}
		return out, nil
	case doc.Status == "failed" && doc.Exit != clijson.ExitOK && doc.Exit != clijson.ExitPartial:
		reason := "error"
		if doc.Reason != nil {
			reason = *doc.Reason
		}
		if err, ok := reasons[reason]; ok {
			if r := one(doc.Records, whyKind); r != nil && field(*r, "word") != "" {
				return nil, fmt.Errorf("%w: %s: %s", err, doc.Command, field(*r, "word"))
			}
			return nil, fmt.Errorf("%w: %s", err, doc.Command)
		}
		return nil, fmt.Errorf("%w: %s failed (%s)", ErrInternal, doc.Command, reason)
	}
	return unknownEffect(fmt.Sprintf("%s said %s with exit status %d", doc.Command, doc.Status, doc.Exit)), nil
}
