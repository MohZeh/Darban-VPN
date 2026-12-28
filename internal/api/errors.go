package api

import (
	"errors"

	v1 "github.com/MohZeh/Darban-VPN/v2/api/v1"
	"github.com/MohZeh/Darban-VPN/v2/internal/auth"
	"github.com/MohZeh/Darban-VPN/v2/internal/identity"
	"github.com/MohZeh/Darban-VPN/v2/internal/jobs"
	"github.com/MohZeh/Darban-VPN/v2/internal/mgmt"
	"github.com/MohZeh/Darban-VPN/v2/internal/users"
)

// The refusals of the frame itself. Each stands for one row of api/v1's table of codes.
var (
	// ErrBadRequest: the request is not one JSON document of the frame, or its parts do not fit the way it came in.
	ErrBadRequest = errors.New("bad_request")
	// ErrQuota: the caller's or the person's rate limit is used up for now.
	ErrQuota = errors.New("quota_exhausted")
	// ErrRequestIDUsed: this request_id was used by this caller for another request, or for one whose result is
	// shown only once.
	ErrRequestIDUsed = errors.New("request_id_used")
	// ErrRequestPending: the first request with this request_id is still running.
	ErrRequestPending = errors.New("request_pending")
	// ErrConflict, ErrUnavailable and ErrNotFound are the reasons conflict, unavailable and not_found of a command of
	// darban (FromResult).
	ErrConflict    = errors.New("conflict")
	ErrUnavailable = errors.New("unavailable")
	ErrNotFound    = errors.New("not_found")
	// ErrPlanStale, ErrConfirmExpired and ErrPortInUse are the reasons of darban settings (G16), through the
	// interface since G17.
	ErrPlanStale      = errors.New("plan_stale")
	ErrConfirmExpired = errors.New("confirm_expired")
	ErrPortInUse      = errors.New("port_in_use")
	// ErrProfileClash: a profile would be held by a user of this server and by another of the backup.
	ErrProfileClash = errors.New("profile_clash")
	// ErrDataFormatNewer: the version kept for going back cannot read the data this server keeps now.
	ErrDataFormatNewer = errors.New("data_format_newer")
	// ErrInternal: a fault of the core.
	ErrInternal = errors.New("internal")
)

// names are the refusals the frame answers, each by the name of its row in api/v1. not_found is apart: its code is
// that of the verb's area.
var names = []struct {
	err  error
	name string
}{
	{ErrBadRequest, "bad_request"},
	{identity.ErrUnknownVerb, "unknown_verb"},
	{identity.ErrProgramRefused, "program_refused"},
	{identity.ErrProgramNotAllowed, "program_not_allowed"},
	{ErrQuota, "quota_exhausted"},
	{ErrRequestIDUsed, "request_id_used"},
	{ErrRequestPending, "request_pending"},
	{identity.ErrNotBuilt, "not_available"},
	{identity.ErrRecheck, "reauth_required"},
	{identity.ErrForbidden, "role_forbidden"},
	{identity.ErrInvalid, "invalid"},
	{identity.ErrSelfRole, "own_role"},
	{identity.ErrLastOwner, "last_owner"},
	{identity.ErrPassword, "weak_password"},
	{auth.ErrSignIn, "bad_credentials"},
	{auth.ErrTOTPRequired, "code_required"},
	{auth.ErrSetup, "setup_failed"},
	{auth.ErrSession, "session_expired"},
	{auth.ErrBanned, "address_banned"},
	{auth.ErrSlowDown, "slow_down"},
	{jobs.ErrBusy, "busy"},
	{ErrConflict, "conflict"},
	{identity.ErrConflict, "conflict"},
	{ErrUnavailable, "unavailable"},
	{identity.ErrRestore, "unavailable"},
	{ErrPlanStale, "plan_stale"},
	{ErrConfirmExpired, "confirm_expired"},
	{ErrPortInUse, "port_in_use"},
	{ErrProfileClash, "profile_clash"},
	{ErrDataFormatNewer, "data_format_newer"},
	{users.ErrInUse, "profile_in_use"},
	{users.ErrNoStore, "no_store"},
	{users.ErrNotServable, "not_servable"},
	{users.ErrEnded, "user_expired"},
	{users.ErrUsedUp, "volume_used_up"},
	{users.ErrUserLimit, "user_limit_reached"},
	{users.ErrReferenceUsed, "reference_used"},
	{users.ErrUnread, "unavailable"},
	{mgmt.ErrBusy, "engine_busy"},
	{mgmt.ErrNoInterface, "engine_unreachable"},
	{mgmt.ErrTimeout, "engine_timeout"},
}

// limited is a refusal until a time: a ban, a slow down, a rate limit.
type limited struct {
	err   error
	until int64
}

func (l *limited) Error() string { return l.err.Error() }
func (l *limited) Unwrap() error { return l.err }

// failure is the response failed for err: its name and code from the table, what it says, and until when it holds.
func failure(err error, area v1.Area, requestID string) v1.Response {
	resp := v1.Response{RequestID: requestID, Status: v1.StatusFailed, Detail: err.Error()}
	var refusal *auth.Refusal
	var lim *limited
	switch {
	case errors.As(err, &refusal):
		resp.Until = refusal.Until
	case errors.As(err, &lim):
		resp.Until = lim.until
	}
	if errors.Is(err, identity.ErrNotFound) || errors.Is(err, jobs.ErrNotFound) || errors.Is(err, ErrNotFound) {
		resp.Error, resp.Code = v1.NotFound, v1.NotFoundIn(area)
		return resp
	}
	for _, n := range names {
		if errors.Is(err, n.err) {
			if e, ok := v1.ErrorByName(n.name); ok {
				resp.Error, resp.Code = e.Name, e.Code
				return resp
			}
		}
	}
	e, _ := v1.ErrorByName("internal")
	resp.Error, resp.Code = e.Name, e.Code
	return resp
}
