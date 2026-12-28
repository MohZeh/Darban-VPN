package v1

// Users, profiles and plans: G7, G10, G20, G23 (#111, #114, #130, #133). The shape of a user is that of
// internal/users. A profile's ID is the common name of its certificate (G5); there is no other.

// User statuses.
const (
	UserActive    = "active"
	UserSuspended = "suspended"
)

// The states of a user's duration.
const (
	TimeWaiting = "waiting"
	TimeRunning = "running"
	TimeEnded   = "ended"
)

// Volume resets and the starts of a duration, as internal/users has them.
const (
	ResetNever = "never"
	Reset30    = "30d"
	StartFirst = "first"
	StartAt    = "at"
	// StartCreated is only asked for, by users.set_start, users.create and a base plan. A user shows StartAt instead.
	StartCreated = "created"
)

// What users.renew does with the days and the volume that are left (UsersRenewParams.Remaining).
const (
	// RemainingFresh: they are lost, and the user has exactly what the renewal gives.
	RemainingFresh = "fresh"
	// RemainingAdd: they are added to what the renewal gives.
	RemainingAdd = "add"
)

// User is one user. Volume is in bytes and Duration in days, 0 for no limit. A user has no engine: each profile has its
// own, and those of one user may differ.
//
// Program is the ID of the service whose user it is. It is left out for the server's own users, and those of a program
// that was removed are the server's own.
//
// Plan is the base plan the user was made or last renewed from, also when values were given beside it. It is left out when
// that was without a plan.
type User struct {
	ID       string `json:"id"`
	Name     string `json:"name"`
	Status   string `json:"status"`
	Version  uint64 `json:"version"`
	Created  int64  `json:"created"`
	Plan     string `json:"plan,omitempty"`
	Volume   uint64 `json:"volume"`
	Reset    string `json:"reset"`
	Duration int    `json:"duration"`
	Start    string `json:"start"`
	// Started is the start of the duration, once known, in seconds since the epoch. With StartFirst it is the first
	// connection the server accepted since the user was given days, recorded once.
	Started int64 `json:"started,omitempty"`
	// Time is the state of the duration, left out when there is none: TimeWaiting, TimeRunning or TimeEnded. Ends is when
	// it ends, or ended, in seconds since the epoch, once it has started. From then on every profile of the user is
	// refused, and no link and no file is handed out; nothing is revoked. Status does not say it.
	Time string `json:"time,omitempty"`
	Ends int64  `json:"ends,omitempty"`
	// Used are the bytes the user has moved in this period, download and upload of all their profiles together, as the engine
	// counts them. They are at most five minutes behind for an open session, and null when the record of the usage cannot be read.
	// Left is what the volume limit leaves, with Carried in it, left out without a limit. UsedUp: nothing is left, and from then on every profile
	// of the user is refused, as when Time is TimeEnded; Status does not say it. Resets is when the period ends and Used is 0
	// again, in seconds since the epoch, left out when Reset is never.
	Used   *uint64 `json:"used"`
	Left   *uint64 `json:"left,omitempty"`
	UsedUp bool    `json:"used_up,omitempty"`
	Resets int64   `json:"resets,omitempty"`
	// Carried is how many bytes from before the last renewal count now, beside Volume: the user may use Volume and Carried
	// together. They count in the first period after the renewal only, so it is left out, for 0, from the first reset on.
	Carried uint64 `json:"carried,omitempty"`
	// Renewal is the last renewal, left out for a user who was never renewed.
	Renewal  *Renewal  `json:"renewal,omitempty"`
	Program  string    `json:"program,omitempty"`
	Profiles []Profile `json:"profiles"`
}

// Renewal is the last users.renew of a user: when, in seconds since the epoch, which way was used for what was left,
// RemainingFresh or RemainingAdd, and what was carried over by it. Days are in the user's Duration, until other days are set.
// Volume is in bytes and never in the user's Volume; User.Carried says how much of it counts now.
type Renewal struct {
	Time      int64  `json:"time"`
	Remaining string `json:"remaining"`
	Days      int    `json:"days,omitempty"`
	Volume    uint64 `json:"volume,omitempty"`
}

// Profile statuses.
const (
	ProfileActive  = "active"
	ProfileRevoked = "revoked"
	ProfileRemoved = "removed"
)

// Profile is one device's way in, under one user. What only one engine has is in a part named for that engine, which is
// absent when there is nothing to say. A program skips a profile whose Engine it does not know.
type Profile struct {
	ID     string `json:"id"`
	Name   string `json:"name"`
	Engine string `json:"engine"`
	Status string `json:"status"`
	// Created and Revoked are in seconds since the epoch; Revoked is 0 while the profile is active.
	Created int64 `json:"created"`
	Revoked int64 `json:"revoked,omitempty"`
	// OpenVPN is only in a profile of EngineOpenVPN.
	OpenVPN *OpenVPNProfile `json:"openvpn,omitempty"`
}

// OpenVPNProfile is what only a profile of OpenVPN has. CAID is the CA that issued its certificate. A client made before
// v2.0 has none, and so no such part.
type OpenVPNProfile struct {
	CAID string `json:"ca_id"`
}

// UserRef names one user. IfVersion, when not 0, is a precondition the core checks under its lock: the change is
// refused with conflict when the user's version is no longer this one. It is never taken as the user's
// state.
type UserRef struct {
	User      string `json:"user"`
	IfVersion uint64 `json:"if_version,omitempty"`
}

// UsersListParams are users.list's: a search (a user's ID, part of a name in any case, a profile's ID or a share's
// ID), a status, the program whose users they are, by its ID, and a page from 1; PerPage 0 is 50, at most 500. The users of a
// program that was removed are still found by its ID. A caller finds only the users it reaches, whatever it asks.
type UsersListParams struct {
	Search  string `json:"search,omitempty"`
	Status  string `json:"status,omitempty"`
	Program string `json:"program,omitempty"`
	Page    int    `json:"page,omitempty"`
	PerPage int    `json:"per_page,omitempty"`
}

// UsersPage is users.list's result. Damaged are the IDs of users whose files cannot be read, listed only for a
// caller who reaches every user.
type UsersPage struct {
	Users   []User   `json:"users"`
	Total   int      `json:"total"`
	Page    int      `json:"page"`
	Pages   int      `json:"pages"`
	Damaged []string `json:"damaged,omitempty"`
}

// NewProfile is one profile of users.create or profiles.add: the core issues its certificate. Name "" is the next
// of P1, P2...
type NewProfile struct {
	Name string `json:"name,omitempty"`
}

// UsersCreateParams are users.create's. Plan is "" or a base plan whose values the user starts with; a value given
// here wins over the plan's.
//
// Reference, here and in users.add_days, users.add_volume, users.addon and users.renew, is a text of the caller's own that makes the
// request act once for as long as it is kept: 1 to 64 letters, digits and . _ : -. It belongs to the program that
// sent it; the persons and root share one set. The same request again changes nothing, and is answered with the user as
// they are now. Any other request with it is reference_used. Both it and a request_id may be sent. It is not shown by any verb.
//
// A users.create asked again is partial, with the part "profile", when the user has had fewer profiles than it asks
// for: the first request stopped between them. The ones revoked or removed since count. Nothing is added by itself:
// add the rest with profiles.add.
//
// A reference is kept in the record of the user, so it ends with it. A user keeps the last 1,000, and the oldest then
// goes. users.delete takes them all. After a restore they are as old as the backup. The same request after that acts
// again, so a program that must never do an order twice keeps a record of its orders too.
type UsersCreateParams struct {
	Name     string       `json:"name"`
	Plan     string       `json:"plan,omitempty"`
	Profiles []NewProfile `json:"profiles,omitempty"`
	Volume   *uint64      `json:"volume,omitempty"`
	Duration *int         `json:"duration,omitempty"`
	Reset    string       `json:"reset,omitempty"`
	Start    string       `json:"start,omitempty"`

	Reference string `json:"reference,omitempty"`
}

// UsersAssignParams are users.assign's: the user belongs to the service Program from now on, or to the server when it is
// left out. No session ends and no profile changes.
type UsersAssignParams struct {
	UserRef
	Program string `json:"program,omitempty"`
}

// UsersRenameParams are users.rename's.
type UsersRenameParams struct {
	UserRef
	Name string `json:"name"`
}

// UsersSetVolumeParams are users.set_volume's: the volume in bytes, 0 for no limit.
type UsersSetVolumeParams struct {
	UserRef
	Volume uint64 `json:"volume"`
}

// UsersSetDurationParams are users.set_duration's: the duration in days, 0 for no limit. Days given to a user who had no
// limit, with StartFirst, count from the next connection. A change of the days or of their start acts at once: a user
// who has time again may connect, and one whose time is now up is refused and disconnected.
type UsersSetDurationParams struct {
	UserRef
	Duration int `json:"duration"`
}

// UsersSetStartParams are users.set_start's: StartFirst; StartAt, with At in seconds since the epoch; or StartCreated,
// which makes it StartAt with the time the user was made.
type UsersSetStartParams struct {
	UserRef
	Start string `json:"start"`
	At    int64  `json:"at,omitempty"`
}

// UsersSetResetParams are users.set_reset's: ResetNever or Reset30.
type UsersSetResetParams struct {
	UserRef
	Reset string `json:"reset"`
}

// UsersAddDaysParams are users.add_days's.
type UsersAddDaysParams struct {
	UserRef
	Days      int    `json:"days"`
	Reference string `json:"reference,omitempty"`
}

// UsersAddVolumeParams are users.add_volume's: bytes added to the volume.
type UsersAddVolumeParams struct {
	UserRef
	Volume    uint64 `json:"volume"`
	Reference string `json:"reference,omitempty"`
}

// UsersRenewParams are users.renew's (G10): new days and a new volume, and the count of the volume starts again. Plan is a base
// plan, whose values as they are now the user gets; a value given here wins over the plan's. Without a plan both Volume and
// Duration are needed, 0 for no limit, and Reset and Start stay as they are. StartCreated counts the days from the renewal,
// StartFirst from the next connection.
//
// Remaining says what becomes of the days and the volume that are left: RemainingFresh or RemainingAdd, or left out for the
// setting renew_remaining. A user whose days are over has nothing left. With RemainingAdd, days that ran already run on from
// the renewal. No profile is made or revoked, and a suspended user stays suspended. For Reference see UsersCreateParams.
type UsersRenewParams struct {
	UserRef
	Plan     string  `json:"plan,omitempty"`
	Volume   *uint64 `json:"volume,omitempty"`
	Duration *int    `json:"duration,omitempty"`
	Reset    string  `json:"reset,omitempty"`
	Start    string  `json:"start,omitempty"`

	Remaining string `json:"remaining,omitempty"`
	Reference string `json:"reference,omitempty"`
}

// UsersExpiringParams are users.expiring's: what ends within Days days, 0 for the server's own warning.
type UsersExpiringParams struct {
	Days int `json:"days,omitempty"`
}

// Expiring is users.expiring's result, soonest first, as darban expiring --json.
type Expiring struct {
	Days         int              `json:"days"`
	Certificates []CertificateEnd `json:"certificates"`
	Users        []UserEnd        `json:"users"`
}

// CertificateEnd is a certificate that ends soon or has ended. User is the ID of the user who holds it, empty when
// none does; a profile is named together with its user.
type CertificateEnd struct {
	ID       string `json:"id"`
	Name     string `json:"name"`
	User     string `json:"user"`
	Expires  int64  `json:"expires"`
	DaysLeft int64  `json:"days_left"`
}

// UserEnd is a user whose duration ends soon or has ended.
type UserEnd struct {
	ID       string `json:"id"`
	Name     string `json:"name"`
	Duration int    `json:"duration"`
	Ends     int64  `json:"ends"`
	DaysLeft int64  `json:"days_left"`
	Ended    bool   `json:"ended"`
}

// ProfileRef names one profile of one user.
type ProfileRef struct {
	User    string `json:"user"`
	Profile string `json:"profile"`
}

// ProfilesRenameParams are profiles.rename's.
type ProfilesRenameParams struct {
	ProfileRef
	Name string `json:"name"`
}

// ProfilesAddParams are profiles.add's: a new certificate under the user.
type ProfilesAddParams struct {
	User string `json:"user"`
	NewProfile
}

// Transports of a profile or a share (T1, T2).
const (
	TransportUDP = "udp"
	TransportTCP = "tcp"
)

// ProfilesDownloadParams are profiles.download's: the profile's file for one transport, "" for the server's own.
type ProfilesDownloadParams struct {
	ProfileRef
	Transport string `json:"transport,omitempty"`
}

// ProfileFile is profiles.download's result: the profile's file, whole, and its type. A suspended, expired or revoked
// user gets none (H4).
type ProfileFile struct {
	Profile   string `json:"profile"`
	Name      string `json:"name"`
	Engine    string `json:"engine"`
	FileType  string `json:"file_type"`
	Transport string `json:"transport"`
	File      string `json:"file"`
}

// Plan kinds.
const (
	PlanBase  = "base"
	PlanAddon = "addon"
)

// Plan is one plan kept in the core. Volume in bytes and Duration in days: what a base plan gives, 0 for no limit;
// what an add-on adds. Reset and Start are a base plan's only.
type Plan struct {
	ID       string `json:"id"`
	Name     string `json:"name"`
	Kind     string `json:"kind"`
	Version  uint64 `json:"version"`
	Created  int64  `json:"created"`
	Volume   uint64 `json:"volume"`
	Duration int    `json:"duration"`
	Reset    string `json:"reset,omitempty"`
	Start    string `json:"start,omitempty"`
	Profiles int    `json:"profiles"`
}

// PlansListParams are plans.list's: a kind, or "" for both.
type PlansListParams struct {
	Kind string `json:"kind,omitempty"`
}

// Plans is plans.list's result.
type Plans struct {
	Plans []Plan `json:"plans"`
}

// PlanRef names one plan.
type PlanRef struct {
	Plan      string `json:"plan"`
	IfVersion uint64 `json:"if_version,omitempty"`
}

// PlansCreateParams are plans.create's. A base plan with no Reset or Start takes ResetNever and StartFirst; an add-on has
// neither.
type PlansCreateParams struct {
	Name     string `json:"name"`
	Kind     string `json:"kind"`
	Volume   uint64 `json:"volume"`
	Duration int    `json:"duration"`
	Reset    string `json:"reset,omitempty"`
	Start    string `json:"start,omitempty"`
	Profiles int    `json:"profiles"`
}

// PlansUpdateParams are plans.update's: each value given replaces the plan's; one left out stays.
type PlansUpdateParams struct {
	PlanRef
	Name     *string `json:"name,omitempty"`
	Volume   *uint64 `json:"volume,omitempty"`
	Duration *int    `json:"duration,omitempty"`
	Reset    *string `json:"reset,omitempty"`
	Start    *string `json:"start,omitempty"`
	Profiles *int    `json:"profiles,omitempty"`
}

// Removed is the result of a verb that removes one object: its ID.
type Removed struct {
	ID string `json:"id"`
}

// GroupParams are those of a group action (G10): at most 50 users, under one lock.
type GroupParams struct {
	Users []string `json:"users"`
}

// GroupAddDaysParams are groups.add_days's.
type GroupAddDaysParams struct {
	GroupParams
	Days int `json:"days"`
}

// GroupAddVolumeParams are groups.add_volume's.
type GroupAddVolumeParams struct {
	GroupParams
	Volume uint64 `json:"volume"`
}

// GroupResult is a group action's result: one entry for each user, in the order asked. When some users failed, the
// response is partial and its Partial names them too.
type GroupResult struct {
	Users []GroupItem `json:"users"`
}

// GroupItem is one user of a group action: ok, or failed with a code of the table.
type GroupItem struct {
	User   string `json:"user"`
	Status Status `json:"status"`
	Error  string `json:"error,omitempty"`
	Code   string `json:"code,omitempty"`
}

// UsersAddonParams are users.addon's (G23): an add-on plan on a user, whose volume, days and profiles are
// added to the user's.
type UsersAddonParams struct {
	UserRef
	Plan      string `json:"plan"`
	Reference string `json:"reference,omitempty"`
}
