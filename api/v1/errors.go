package v1

import "strings"

// Area is the part of Darban an error code belongs to: the AREA of DRB-<AREA>-<NNN>.
type Area string

// The areas of the codes.
const (
	AreaAuth Area = "AUTH" // sign-in, sessions, the password again, programs and roles
	AreaUser Area = "USER" // users, profiles and plans
	AreaNet  Area = "NET"  // settings, plan, apply and confirm, DNS and country lists
	AreaVPN  Area = "VPN"  // OpenVPN: sessions, shares, events, the CRL
	AreaCore Area = "CORE" // the frame, jobs, status and the overview
	AreaBak  Area = "BAK"  // backup and restore
	AreaUpd  Area = "UPD"  // updates of Darban
	AreaLim  Area = "LIM"  // volume, duration and rate limits, and usage
	AreaPers Area = "PERS" // persons and roles
	AreaCred Area = "CRED" // retired: no verb has it (docs/design/core-boundary.md)
)

// Areas are every area, in the order of the table.
var Areas = []Area{AreaAuth, AreaUser, AreaNet, AreaVPN, AreaCore, AreaBak, AreaUpd, AreaLim, AreaPers, AreaCred}

// ErrorDef is one row of the table: the name a response carries in "error", its code, what it means, and the
// refusals of the core it stands for today. The ranges of NNN: 1xx a bad input, 2xx the state of the server or a
// conflict, 3xx a permission or a limit, 5xx an internal fault. NNN 204 is not_found in every area, and is also the
// answer for an object the caller does not own (H5).
//
// The table is append-only: a row is never removed, a code never changes once assigned, and a number is never
// used again, before or after v1.1.0.
type ErrorDef struct {
	Name    string
	Code    string
	Meaning string
	// From are the refusals of the core this code stands for now: a Go error by its package, a status of the
	// commands of darban (ACT_*, internal/clijson), "reserved" with the group that will raise it, or "retired" when
	// nothing raises it any more. A retired row stays, and its number is never given to anything else.
	From []string
}

// Area is the code's area.
func (e ErrorDef) Area() Area { return Area(strings.Split(e.Code, "-")[1]) }

// NotFound is the name of the not_found code of every area.
const NotFound = "not_found"

// Errors is the table. Append only.
var Errors = []ErrorDef{
	// AUTH.
	{"bad_credentials", "DRB-AUTH-101", "the person, the password or the code is wrong, or the person may not sign in; never says which",
		[]string{"internal/auth.ErrSignIn"}},
	{"code_required", "DRB-AUTH-102", "the person's TOTP is on, and the request has no code",
		[]string{"internal/auth.ErrTOTPRequired"}},
	{"code_invalid", "DRB-AUTH-103", "the code is not one of the TOTP secret just enrolled",
		[]string{"reserved (G19b): account.totp_confirm answers bad_credentials today"}},
	{"setup_failed", "DRB-AUTH-104", "the first sign-in code is wrong, used or expired",
		[]string{"internal/auth.ErrSetup"}},
	{"weak_password", "DRB-AUTH-105", "the new password is too short or too common",
		[]string{"internal/identity.ErrPassword"}},
	{"session_expired", "DRB-AUTH-201", "the session token is unknown, ended, or past its idle or total life",
		[]string{"internal/auth.ErrSession"}},
	{NotFound, "DRB-AUTH-204", "no such session of the caller, or no such program", []string{"internal/identity.ErrNotFound"}},
	{"code_locked", "DRB-AUTH-301", "the code may not be tried now",
		[]string{"reserved (G19b): wrong attempts never lock an account; the address is banned instead"}},
	{"channel_not_allowed", "DRB-AUTH-302", "the verb's scope is not open for this way in",
		[]string{"retired (#134): a program has scopes of its own, and answers program_not_allowed"}},
	{"reauth_required", "DRB-AUTH-303", "the verb needs the password again, with the current code when TOTP is on",
		[]string{"internal/identity.ErrRecheck"}},
	{"role_forbidden", "DRB-AUTH-304", "the caller's role may not use the verb on this channel",
		[]string{"internal/identity.ErrForbidden"}},
	{"never_from_telegram", "DRB-AUTH-305", "the verb is never used through Telegram, whatever the role or the ceiling",
		[]string{"retired (#227): the core has no such channel"}},
	{"address_banned", "DRB-AUTH-306", "the address is banned after wrong attempts, until Until",
		[]string{"internal/auth.ErrBanned"}},
	{"slow_down", "DRB-AUTH-307", "too many wrong attempts on this account and channel; ask again after Until",
		[]string{"internal/auth.ErrSlowDown"}},
	{"program_refused", "DRB-AUTH-308", "no key of a program, a wrong one, or that of a program that is disabled or removed; never says which",
		[]string{"internal/identity.ErrProgramRefused"}},
	{"program_not_allowed", "DRB-AUTH-309", "the program is known, and its kind, its scopes or its reach do not allow the verb",
		[]string{"internal/identity.ErrProgramNotAllowed"}},

	// USER.
	{"confirm_mismatch", "DRB-USER-101", "the confirmation typed is not the user's name or ID",
		[]string{"reserved (G20)"}},
	{"user_expired", "DRB-USER-201", "the user's duration has ended", []string{"internal/users.ErrEnded"}},
	{"version_conflict", "DRB-USER-202", "the object changed since the version the caller named in if_version",
		[]string{"reserved (G20)"}},
	{"profile_in_use", "DRB-USER-203", "another user holds the profile already",
		[]string{"internal/users.ErrInUse"}},
	{NotFound, "DRB-USER-204", "no such user, profile or plan the caller reaches",
		[]string{"internal/identity.ErrNotFound", "ACT_NOT_FOUND (42), reason not_found"}},
	{"no_store", "DRB-USER-205", "the users are not set up on this server yet, so nothing is written",
		[]string{"internal/users.ErrNoStore"}},
	{"seats_full", "DRB-USER-301", "the VPN network has no free address for another profile",
		[]string{"reserved (G20)"}},
	{"not_servable", "DRB-USER-206", "the user is suspended, or the profile is not active: no route hands the profile out (H4)",
		[]string{"internal/users.ErrNotServable"}},
	{"reference_used", "DRB-USER-207", "this caller used the reference for another request, or for a user it does not reach any more; nothing was changed",
		[]string{"internal/users.ErrReferenceUsed", "ACT_REFERENCE (48), reason reference_used"}},
	{"volume_used_up", "DRB-USER-208", "the user's volume is used up, until the count starts again or the volume grows",
		[]string{"internal/users.ErrUsedUp"}},
	{"user_limit_reached", "DRB-USER-302", "the service has as many active users as its max_users allows, and the request would make one more; nothing was changed",
		[]string{"internal/users.ErrUserLimit", "ACT_LIMIT (47), reason user_limit_reached"}},

	// NET.
	{"invalid_name", "DRB-NET-101", "a name for a setting or a list is not valid", []string{"reserved (G17)"}},
	{"port_in_use", "DRB-NET-201", "the port is in use by another service",
		[]string{"darban settings plan port=N: reason port_in_use (G16)", "reserved (G17): the other ports"}},
	{"plan_stale", "DRB-NET-202", "the settings changed since the plan was made",
		[]string{"darban settings apply: reason plan_stale (G16)"}},
	{"confirm_expired", "DRB-NET-203", "the change was not confirmed in time and was rolled back",
		[]string{"darban settings confirm: reason confirm_expired (G16)"}},
	{NotFound, "DRB-NET-204", "no such plan, setting or list", []string{"internal/identity.ErrNotFound"}},

	// VPN.
	{"engine_busy", "DRB-VPN-201", "OpenVPN's management interface is busy with another caller; try again in a moment",
		[]string{"internal/mgmt.ErrBusy"}},
	{NotFound, "DRB-VPN-204", "no such session, share or event the caller reaches", []string{"internal/identity.ErrNotFound"}},
	{"engine_unreachable", "DRB-VPN-501", "server.conf has no management interface the core can use",
		[]string{"internal/mgmt.ErrNoInterface"}},
	{"engine_timeout", "DRB-VPN-502", "OpenVPN's management interface did not answer in time",
		[]string{"internal/mgmt.ErrTimeout"}},

	// CORE.
	{"bad_request", "DRB-CORE-101", "the request is not one JSON document of the frame: an unknown key, a key twice, keys that differ only in case, or not UTF-8; or its parts do not fit the way it came in",
		[]string{"internal/strictjson.Error", "internal/api.ErrBadRequest"}},
	{"unknown_verb", "DRB-CORE-102", "no verb has this name", []string{"internal/identity.ErrUnknownVerb"}},
	{"invalid", "DRB-CORE-103", "a value of the params is refused",
		[]string{"internal/identity.ErrInvalid", "ACT_INVALID (40), reason invalid"}},
	{"busy", "DRB-CORE-201", "another heavy job runs; one at a time", []string{"internal/jobs.ErrBusy"}},
	{"conflict", "DRB-CORE-202", "the object is not at the version the caller named in if_version, or a name matches more than one object; nothing was changed",
		[]string{"ACT_CONFLICT (41), reason conflict", "internal/api.ErrConflict", "internal/identity.ErrConflict"}},
	{"unavailable", "DRB-CORE-203", "this server cannot do it now, or cannot say; nothing was changed",
		[]string{"ACT_UNAVAILABLE (44), reason unavailable", "internal/api.ErrUnavailable", "internal/identity.ErrRestore", "internal/users.ErrUnread"}},
	{NotFound, "DRB-CORE-204", "no such job or audit entry", []string{"internal/identity.ErrNotFound"}},
	{"not_available", "DRB-CORE-205", "the verb is in the table, but the group that builds it has not landed",
		[]string{"internal/identity.ErrNotBuilt"}},
	{"request_id_used", "DRB-CORE-206", "this caller used the request_id for another request, or for one whose result is shown only once, or is not kept any more; nothing was done",
		[]string{"internal/api.ErrRequestIDUsed"}},
	{"request_pending", "DRB-CORE-207", "the first request with this request_id has not answered, or stopped without an answer; this one did nothing; ask again after Until when there is one",
		[]string{"internal/api.ErrRequestPending"}},
	{"core_unavailable", "DRB-CORE-501", "darban-core could not be reached or started",
		[]string{"the program, not the core: the socket of darban-api.socket did not answer (docs/design/machine-api.md)"}},
	{"internal", "DRB-CORE-502", "a fault of the core that is none of the above; nothing is known to have changed",
		[]string{"exit status 1, reason error", "internal/api.ErrInternal"}},

	// BAK.
	{"profile_clash", "DRB-BAK-201", "a profile would be held by a user of this server and by another of the backup; nothing was changed",
		[]string{"darban-core users merge-check: a clash record (#199)", "internal/api.ErrProfileClash"}},
	{NotFound, "DRB-BAK-204", "no such backup, upload or restore", []string{"internal/identity.ErrNotFound"}},

	// UPD.
	{"data_format_newer", "DRB-UPD-201", "the previous version cannot read the data format this server keeps now; nothing was changed",
		[]string{"Restore previous version: ACT_UNAVAILABLE (44) from restore_format_refused (#198)", "internal/api.ErrDataFormatNewer"}},
	{NotFound, "DRB-UPD-204", "no such version offered, or no previous version kept", []string{"internal/identity.ErrNotFound"}},

	// LIM.
	{NotFound, "DRB-LIM-204", "no usage of such a user or profile", []string{"internal/identity.ErrNotFound"}},
	{"quota_exhausted", "DRB-LIM-301", "the caller's rate limit is used up until Until", []string{"internal/api.ErrQuota"}},

	// PERS.
	{"last_owner", "DRB-PERS-201", "the last owner cannot be removed, disabled or demoted",
		[]string{"internal/identity.ErrLastOwner"}},
	{"link_expired", "DRB-PERS-202", "the one-time link or code is used or expired", []string{"retired (#227): no verb gives such a link; a wrong first sign-in code is setup_failed"}},
	{"telegram_in_use", "DRB-PERS-203", "another person holds this Telegram account",
		[]string{"retired (#227): a person has no such account in the core"}},
	{NotFound, "DRB-PERS-204", "no such person", []string{"internal/identity.ErrNotFound"}},
	{"own_role", "DRB-PERS-301", "nobody changes their own role", []string{"internal/identity.ErrSelfRole"}},

	// CRED.
	{NotFound, "DRB-CRED-204", "no such agent or credit entry the caller reaches", []string{"retired (#227)"}},
	{"insufficient_credit", "DRB-CRED-301", "the agent's balance is short of the cost; nothing was taken",
		[]string{"retired (#227): the core sells nothing"}},
	{"agent_cap_reached", "DRB-CRED-302", "the agent has as many active users as the cap allows",
		[]string{"retired (#227): the core sells nothing"}},
}

// ErrorByCode is the row of a code.
func ErrorByCode(code string) (ErrorDef, bool) {
	for _, e := range Errors {
		if e.Code == code {
			return e, true
		}
	}
	return ErrorDef{}, false
}

// ErrorByName is the row of a name. not_found has one row in each area: NotFoundIn gives it.
func ErrorByName(name string) (ErrorDef, bool) {
	if name == NotFound {
		return ErrorDef{}, false
	}
	for _, e := range Errors {
		if e.Name == name {
			return e, true
		}
	}
	return ErrorDef{}, false
}

// NotFoundIn is the not_found code of an area: DRB-<AREA>-204.
func NotFoundIn(a Area) string { return "DRB-" + string(a) + "-204" }
