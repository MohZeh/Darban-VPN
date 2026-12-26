package v1

// The server, OpenVPN, settings, jobs, backup, update, usage and the overview: G7, G8b, G8c, G15 to G18, G21, G22
// (#111, #112, #148, #122 to #125, #131, #132).

// ServerStatus is status's result, as darban status --json: the checks of the diagnostics and the VPN network, with the
// number of free addresses.
type ServerStatus struct {
	Ok      bool          `json:"ok"`
	Counts  StatusCounts  `json:"counts"`
	Checks  []StatusCheck `json:"checks"`
	Network *VPNNetwork   `json:"vpn_network"`
	// Restore is a restore that stopped half way, whoever began it, and null when there is none.
	Restore *UnfinishedRestore `json:"restore"`
}

// UnfinishedRestore is a restore that stopped half way. ID is what restore.resume and restore.rollback take, and Created
// is when its backup was made, 0 when that is not known. State is one of the Restore... words.
type UnfinishedRestore struct {
	ID      string `json:"id"`
	State   string `json:"state"`
	Created int64  `json:"created"`
}

// The states of a restore that stopped half way: what may end it.
const (
	RestoreOpen      = "open"      // restore.resume finishes it, or restore.rollback undoes it
	RestoreCommitted = "committed" // the server runs with what was restored: only restore.resume, which cleans up
	RestoreUndoing   = "undoing"   // its undoing stopped half way: only restore.rollback
)

// StatusCounts counts the checks by level.
type StatusCounts struct {
	Ok   int `json:"ok"`
	Warn int `json:"warn"`
	Bad  int `json:"bad"`
	Info int `json:"info"`
}

// StatusCheck is one check: its group, its level (ok, warn, bad or info) and its text.
type StatusCheck struct {
	Group string `json:"group"`
	Level string `json:"level"`
	Text  string `json:"text"`
}

// VPNNetwork is the VPN network: Connected and Free are null when OpenVPN cannot say.
type VPNNetwork struct {
	CIDR      string `json:"cidr"`
	PoolSize  int    `json:"pool_size"`
	Connected *int   `json:"connected"`
	Free      *int   `json:"free"`
}

// NodeLocal is the node of every session, event and usage record: one today.
const NodeLocal = "local"

// EngineOpenVPN is the engine of every profile, share, session and event: one today. A program skips what is of an
// engine it does not know, and goes on with the rest.
const EngineOpenVPN = "openvpn"

// FileTypeOVPN is the type of the file a device gets for a profile of EngineOpenVPN: its name ends in ".ovpn".
const FileTypeOVPN = "ovpn"

// AuditListParams are audit.list's filters, each "" or 0 for any, and a page.
type AuditListParams struct {
	Person  string `json:"person,omitempty"`
	Program string `json:"program,omitempty"`
	Verb    string `json:"verb,omitempty"`
	Code    string `json:"code,omitempty"`
	Channel string `json:"channel,omitempty"`
	Since   int64  `json:"since,omitempty"`
	Until   int64  `json:"until,omitempty"`
	Page    int    `json:"page,omitempty"`
	PerPage int    `json:"per_page,omitempty"`
}

// AuditEntry is one request: caller (sudo or socket), channel (root, person, program, or "-" when the program was not
// known), person, the role at that time, the program's ID, verb, target, result and time. Never a link, a token or a key.
// Code is "" for ok.
type AuditEntry struct {
	ID        string `json:"id"`
	Time      int64  `json:"time"`
	Caller    string `json:"caller"`
	Channel   string `json:"channel"`
	Person    string `json:"person,omitempty"`
	Role      string `json:"role,omitempty"`
	Program   string `json:"program,omitempty"`
	Verb      string `json:"verb"`
	Target    string `json:"target,omitempty"`
	Status    Status `json:"status"`
	Code      string `json:"code,omitempty"`
	RequestID string `json:"request_id,omitempty"`
}

// Ban is an address the sign-in of persons banned, read-only here.
type Ban struct {
	Channel string `json:"channel"`
	Address string `json:"address"`
	Until   int64  `json:"until"`
	Bans    int    `json:"bans"`
}

// Audit is audit.list's result, the latest first, with the addresses banned now.
type Audit struct {
	Entries []AuditEntry `json:"entries"`
	Total   int          `json:"total"`
	Page    int          `json:"page"`
	Pages   int          `json:"pages"`
	Bans    []Ban        `json:"bans"`
}

// IDParams name one object by ID: audit.get, jobs.get and others.
type IDParams struct {
	ID string `json:"id"`
}

// EventsSinceParams are events.since's: the events after the cursor Since (0 for the oldest kept), at most Limit.
type EventsSinceParams struct {
	Since uint64 `json:"since"`
	Limit int    `json:"limit,omitempty"`
}

// Event is one event: a connection, a disconnection, a rollback, a role change... Seq is its cursor.
type Event struct {
	Seq     uint64 `json:"seq"`
	Time    int64  `json:"time"`
	Kind    string `json:"kind"`
	Node    string `json:"node"`
	Engine  string `json:"engine"`
	User    string `json:"user,omitempty"`
	Profile string `json:"profile,omitempty"`
	Detail  string `json:"detail,omitempty"`
}

// Events is events.since's result. Next is the cursor to ask from next time.
type Events struct {
	Events []Event `json:"events"`
	Next   uint64  `json:"next"`
}

// SessionsListParams are sessions.list's: one user's, or one profile's, or every session the caller reaches.
type SessionsListParams struct {
	User    string `json:"user,omitempty"`
	Profile string `json:"profile,omitempty"`
}

// VPNSession is one connection to OpenVPN. Address is the client's real address, shown only: behind a relay every
// client has the relay's, so no decision depends on it (H9).
type VPNSession struct {
	ID         string `json:"id"`
	User       string `json:"user"`
	Profile    string `json:"profile"`
	Node       string `json:"node"`
	Engine     string `json:"engine"`
	Transport  string `json:"transport"`
	Address    string `json:"address"`
	VPNAddress string `json:"vpn_address"`
	Since      int64  `json:"since"`
	BytesIn    uint64 `json:"bytes_in"`
	BytesOut   uint64 `json:"bytes_out"`
}

// VPNSessions is sessions.list's result.
type VPNSessions struct {
	Sessions []VPNSession `json:"sessions"`
}

// SessionsEndParams are sessions.end's.
type SessionsEndParams struct {
	Session string `json:"session"`
}

// SharesCreateParams are shares.create's: a link for one profile, with its transport, living Lifetime seconds, 0
// for the server's own share lifetime.
type SharesCreateParams struct {
	ProfileRef
	Transport string `json:"transport"`
	Lifetime  int64  `json:"lifetime,omitempty"`
}

// Share is one share link of a profile. URL and QR are shown once, by shares.create, and never written to a log;
// shares.list has neither. Engine is the profile's, and FileType the type of the file the link gives.
type Share struct {
	ID        string `json:"id"`
	User      string `json:"user"`
	Profile   string `json:"profile"`
	Engine    string `json:"engine"`
	FileType  string `json:"file_type"`
	Transport string `json:"transport"`
	Created   int64  `json:"created"`
	Expires   int64  `json:"expires"`
	URL       string `json:"url,omitempty"`
	QRSVG     string `json:"qr_svg,omitempty"`
}

// SharesListParams are shares.list's: one user's, or one profile's, or every share the caller reaches.
type SharesListParams struct {
	User    string `json:"user,omitempty"`
	Profile string `json:"profile,omitempty"`
}

// Shares is shares.list's result: the links that still work.
type Shares struct {
	Shares []Share `json:"shares"`
}

// SharesEndParams are shares.end's.
type SharesEndParams struct {
	Share string `json:"share"`
}

// Job states.
const (
	JobQueued  = "queued"
	JobRunning = "running"
	JobDone    = "done"
	JobFailed  = "failed"
	// JobInterrupted is a job that was queued or running when the server restarted, or its process ended before it
	// could say how it ended. It is never done: what it did is not known (G15).
	JobInterrupted = "interrupted"
	// JobPartial is a job that did part of what it was for: something changed and something did not. JobFailed is a job
	// that changed nothing.
	JobPartial = "partial"
)

// Job is one long-running job (G15): a refresh, a backup, a restore, an update. State is queued, running, done, failed,
// partial or interrupted. Output is its last lines, never a token or a link's address. Percent is null when not known; Error is what a failed job
// could not do, or what a partial one left undone; Code is a failed job's. Actor is who started it: "root",
// "person:ID", or for a job of the command line the user that ran sudo.
// Facts are what the job found, by name, for the outcomes its result and code do not tell apart; absent when none
// (cert.get: address, outcome, valid_until, counted, reason, retry_after; docs/design/jobs.md).
type Job struct {
	ID      string            `json:"id"`
	Kind    string            `json:"kind"`
	State   string            `json:"state"`
	Step    int               `json:"step"`
	Steps   int               `json:"steps"`
	Percent *int              `json:"percent"`
	Output  []string          `json:"output"`
	Started int64             `json:"started"`
	Ended   int64             `json:"ended,omitempty"`
	Result  string            `json:"result,omitempty"`
	Error   string            `json:"error,omitempty"`
	Code    string            `json:"code,omitempty"`
	Facts   map[string]string `json:"facts,omitempty"`
	Actor   string            `json:"actor,omitempty"`
}

// JobsListParams are jobs.list's: a state, or "" for all.
type JobsListParams struct {
	State string `json:"state,omitempty"`
}

// Jobs is jobs.list's result, the latest first.
type Jobs struct {
	Jobs []Job `json:"jobs"`
}

// SettingValue is a setting's value, as text, or as a list for a list setting.
type SettingValue struct {
	Key    string   `json:"key"`
	Value  string   `json:"value,omitempty"`
	Values []string `json:"values,omitempty"`
}

// SettingsPlanParams are settings.plan's: the new values only. The old ones are the core's to read.
type SettingsPlanParams struct {
	Changes []SettingValue `json:"changes"`
}

// SettingsChange is one line of a plan: where it changes (server.conf, nat or firewall), the field, and its old
// and new values.
type SettingsChange struct {
	Where string `json:"where"`
	Field string `json:"field"`
	Old   string `json:"old"`
	New   string `json:"new"`
}

// SettingsPlan is settings.plan's result: what changes and its effects, and the plan's ID, good until Expires.
type SettingsPlan struct {
	Plan    string           `json:"plan"`
	Expires int64            `json:"expires"`
	Changes []SettingsChange `json:"changes"`
	// SessionsCut is null when OpenVPN's management interface cannot say how many clients are connected, and 0 when
	// OpenVPN does not restart for this change.
	SessionsCut    *int `json:"sessions_cut"`
	ResendProfiles bool `json:"resend_profiles"`
	// LinksOpen is how many links are open now. LinksMove: the change gives links another address, so those open now
	// may stop opening, and so may one made while the change waits, if it is rolled back.
	LinksOpen *int `json:"links_open,omitempty"`
	LinksMove bool `json:"links_move,omitempty"`
	// CertMismatch: the certificate of the link page is not for the new server address, so browsers warn until it
	// follows (link_cert, in the same plan or after it).
	CertMismatch bool `json:"cert_mismatch,omitempty"`
}

// SettingsPlanRef names one plan of settings.
type SettingsPlanRef struct {
	Plan string `json:"plan"`
}

// Applied is settings.apply's result: without settings.confirm by Deadline, a timer rolls the change back.
type Applied struct {
	Plan     string `json:"plan"`
	Deadline int64  `json:"deadline"`
}

// Pending is the change waiting for confirmation, with the seconds left.
type Pending struct {
	Plan     string           `json:"plan"`
	Deadline int64            `json:"deadline"`
	Left     int              `json:"left"`
	Changes  []SettingsChange `json:"changes"`
	// LinksMove, as in SettingsPlan.
	LinksMove bool `json:"links_move,omitempty"`
}

// SettingsPending is settings.pending's result: null when nothing waits.
type SettingsPending struct {
	Pending *Pending `json:"pending"`
}

// Setting groups (G16, G17): 2 is applied at once, 3 goes through plan, apply and confirm.
const (
	GroupAtOnce  = 2
	GroupConfirm = 3
)

// Setting is one option of Settings: its value, group, whether OpenVPN restarts, its rule, and its scope, global
// or per node.
type Setting struct {
	SettingValue
	Group   int    `json:"group"`
	Restart bool   `json:"restart"`
	Kind    string `json:"kind"`
	// Choices are the allowed values of a choice; Min and Max bound a number; Pattern is the rule of a text.
	Choices []string `json:"choices,omitempty"`
	Min     *int64   `json:"min,omitempty"`
	Max     *int64   `json:"max,omitempty"`
	Pattern string   `json:"pattern,omitempty"`
	Scope   string   `json:"scope"`
	// Hint is advice about the value now, such as a DNS name over an IP for the server address (G17).
	Hint string `json:"hint,omitempty"`
	// Sources, of link_cert only: each of its choices, and whether it can be chosen now. Absent when the core could not
	// say; Value is empty then too, as it is when the link page has no certificate.
	Sources []SettingSource `json:"sources,omitempty"`
}

// SettingSource is one choice of link_cert: where the certificate of the link page can come from. Reason, when it cannot
// be chosen now, is not_set (the owner's files were never given, over SSH), missing, unreadable, ended, key_mismatch,
// wrong_address, not_trusted, none_here or no_address; a reader shows any other word as "cannot be used". It never names
// a file.
type SettingSource struct {
	Value     string `json:"value"`
	Available bool   `json:"available"`
	Reason    string `json:"reason,omitempty"`
}

// Settings is settings.get's result, and settings.set's for the settings it changed. Endpoints are the server's
// addresses of G4, read-only.
type Settings struct {
	Settings  []Setting `json:"settings"`
	Endpoints []string  `json:"endpoints,omitempty"`
}

// SettingsSetParams are settings.set's: group 2 only; a group 3 key is refused.
type SettingsSetParams struct {
	Changes []SettingValue `json:"changes"`
}

// NameList is one name list of DNS on this server: its last refresh and its size.
type NameList struct {
	ID        string `json:"id"`
	Kind      string `json:"kind"`
	Refreshed int64  `json:"refreshed"`
	Size      int    `json:"size"`
}

// NameLists is dns.lists's result.
type NameLists struct {
	Lists []NameList `json:"lists"`
}

// DNSRefreshParams are dns.refresh's: the lists to refresh, none for all.
type DNSRefreshParams struct {
	Lists []string `json:"lists,omitempty"`
}

// Backup is one backup on the server, always encrypted.
type Backup struct {
	ID      string `json:"id"`
	Created int64  `json:"created"`
	Size    int64  `json:"size"`
	SHA256  string `json:"sha256"`
}

// Backups is backup.list's result, the latest first.
type Backups struct {
	Backups []Backup `json:"backups"`
}

// BackupRef names one backup.
type BackupRef struct {
	Backup string `json:"backup"`
}

// Download is backup.download's result: the encrypted backup, never a decrypted one, by a download ID that
// backup.download_part serves to the same person, as often as they ask, until Expires. No path is ever given or taken.
type Download struct {
	Backup   string `json:"backup"`
	Download string `json:"download"`
	Size     int64  `json:"size"`
	SHA256   string `json:"sha256"`
	Expires  int64  `json:"expires"`
}

// DownloadPartSize is the most bytes of a file one answer holds, before base64: with it, an answer stays within the
// 1 MiB of a request.
const DownloadPartSize = 512 << 10

// DownloadPartParams are backup.download_part's: the download ID, and from which byte of the file.
type DownloadPartParams struct {
	Download string `json:"download"`
	Offset   int64  `json:"offset"`
}

// DownloadPart is the bytes of the file from Offset, at most DownloadPartSize of them, in base64. The next part starts
// at Offset plus the length of Data, and the last one ends at Size.
type DownloadPart struct {
	Download string `json:"download"`
	Offset   int64  `json:"offset"`
	Size     int64  `json:"size"`
	Data     []byte `json:"data"`
}

// BackupSetKeyParams are backup.set_key's: the public key backups are encrypted to. The private key never reaches
// the server. The request's Recheck carries the password again.
type BackupSetKeyParams struct {
	PublicKey string `json:"public_key"`
}

// BackupKey is backup.set_key's result: a short fingerprint of the key, and when it became the key. Changed is 0 for a key
// that was set before that was written down, and is asked for again.
type BackupKey struct {
	Fingerprint string `json:"fingerprint"`
	Changed     int64  `json:"changed"`
}

// UploadPartSize is the most bytes one restore.upload_part carries, before base64, and MaxUpload the most of the whole
// file.
const (
	UploadPartSize = 512 << 10
	MaxUpload      = 32 << 20
)

// UploadPartParams are restore.upload_part's: the bytes of darban-pki.tar from Offset, at most UploadPartSize of them, in
// base64. The first part has Offset 0 and no Upload: it begins an upload, in place of one the same person had. Every
// other part names the Upload and starts at Received. Size is that of the whole file, the same in each part.
type UploadPartParams struct {
	Upload string `json:"upload,omitempty"`
	Offset int64  `json:"offset"`
	Size   int64  `json:"size"`
	Data   []byte `json:"data"`
}

// UploadPart is restore.upload_part's result: the upload, how many bytes of it are here, where the next part starts, and
// when it is dropped unless another part comes.
type UploadPart struct {
	Upload   string `json:"upload"`
	Received int64  `json:"received"`
	Expires  int64  `json:"expires"`
}

// RestoreUploadParams are restore.upload's: the upload, every byte of which restore.upload_part received, with the size
// and the SHA-256 (64 hexadecimal digits) of the file it was made of.
type RestoreUploadParams struct {
	Upload string `json:"upload"`
	Size   int64  `json:"size"`
	SHA256 string `json:"sha256"`
}

// RestoreRef names one restore.
type RestoreRef struct {
	Restore string `json:"restore"`
}

// RestoreConfirmParams are restore.preview's, and the first of restore.run's: the SHA-256 fingerprint of the CA the
// backup must hold, typed by the owner: 64 hexadecimal digits in either case, with or without colons, and with or without
// "SHA256:" before them.
type RestoreConfirmParams struct {
	RestoreRef
	CAFingerprint string `json:"ca_fingerprint"`
}

// RestoreRunParams are restore.run's. AcceptUnverified is the owner's yes to a restore whose preview says Unverified; one
// without it is refused.
type RestoreRunParams struct {
	RestoreConfirmParams
	AcceptUnverified bool `json:"accept_unverified,omitempty"`
}

// RestorePreview is what a restore would put back, before anything changes. Clashes are the profiles a user of the
// backup and another of this server would both hold: a restore with any is refused (profile_clash). Unverified: this
// server cannot know what was issued or revoked after the backup, so a certificate revoked since could connect again;
// restore.run needs AcceptUnverified.
type RestorePreview struct {
	Restore       string `json:"restore"`
	Created       int64  `json:"created"`
	Version       string `json:"version"`
	CAFingerprint string `json:"ca_fingerprint"`
	Clients       int    `json:"clients"`
	Users         int    `json:"users"`
	Persons       int    `json:"persons"`
	// Programs is how many programs the backup holds; a restore puts back their store, never a key (#134).
	Programs   int      `json:"programs"`
	Clashes    []string `json:"clashes"`
	Unverified bool     `json:"unverified"`
}

// Release is a version of Darban that the official release offers. Published is 0 when it is not known.
// RaisesDataFormat: going back from it to the version before is refused (data_format_newer).
type Release struct {
	Version          string `json:"version"`
	Published        int64  `json:"published"`
	RaisesDataFormat bool   `json:"raises_data_format"`
}

// Previous is the version kept on the server for going back: Possible is false when that version cannot read
// this server's data format, and Code says why.
type Previous struct {
	Version  string `json:"version"`
	Possible bool   `json:"possible"`
	Code     string `json:"code,omitempty"`
}

// The states of Updates: what the last check of the official releases found. Only UpdatesNew offers a version, and only
// UpdatesCurrent says that the one installed is the latest.
const (
	UpdatesNew     = "new"
	UpdatesCurrent = "current"
	// The last check failed: GitHub asked this server to wait, did not answer, or gave no version.
	UpdatesLimited = "limited"
	UpdatesOffline = "offline"
	UpdatesBad     = "bad"
	// This server does not look for releases (the setting update_check), or has not yet.
	UpdatesOff     = "off"
	UpdatesUnknown = "unknown"
)

// Updates is update.list's result. Checked is when a check last worked, 0 for never: the server asks at most once an
// hour, whoever asks here.
type Updates struct {
	Current  string    `json:"current"`
	State    string    `json:"state"`
	Checked  int64     `json:"checked"`
	Offered  []Release `json:"offered"`
	Previous *Previous `json:"previous"`
}

// VersionParams are update.run's: a version the official release offers; never a URL.
type VersionParams struct {
	Version string `json:"version"`
}

// CRLFixed is crl.fix's result: the blocklist published again.
type CRLFixed struct {
	Revoked    int   `json:"revoked"`
	NextUpdate int64 `json:"next_update"`
}

// UsageServerParams are usage.server's: the last Hours hours, 1 to 24, all 24 when it is left out.
type UsageServerParams struct {
	Hours int `json:"hours,omitempty"`
}

// UsagePoint is the bytes of one period, download and upload together.
type UsagePoint struct {
	Start int64  `json:"start"`
	Bytes uint64 `json:"bytes"`
}

// ServerUsage is usage.server's result: the bytes of all users together in each hour that was asked for, the oldest first and
// the running one last, 0 where nothing was counted. An hour is one of UTC. Unread is of how many users the usage could not be
// read: their bytes are missing from Hours.
type ServerUsage struct {
	Node   string       `json:"node"`
	Hours  []UsagePoint `json:"hours"`
	Unread int          `json:"unread"`
}

// UsageUserParams are usage.user's: one user, the last Days days, 1 to 30, all 30 when it is left out.
type UsageUserParams struct {
	User string `json:"user"`
	Days int    `json:"days,omitempty"`
}

// ProfileUsage is one profile's bytes on one node in a period.
type ProfileUsage struct {
	Profile string `json:"profile"`
	Node    string `json:"node"`
	Bytes   uint64 `json:"bytes"`
}

// UsageDay is one day (UTC) of a user's usage, split by profile: those that moved something. One that is revoked or removed
// since is among them.
type UsageDay struct {
	Start    int64          `json:"start"`
	Profiles []ProfileUsage `json:"profiles"`
}

// UserUsage is usage.user's result: what counts against the volume in this period, the limit (0 for none), what a renewal
// carried over that counts beside it now (User.Carried), when the period began, left out while nothing was counted, and each day that was asked for, the oldest first and the running one last. The
// days go on through a reset, so their sum may be more than Used.
type UserUsage struct {
	User        string     `json:"user"`
	Used        uint64     `json:"used"`
	Volume      uint64     `json:"volume"`
	Carried     uint64     `json:"carried,omitempty"`
	Reset       string     `json:"reset"`
	PeriodStart int64      `json:"period_start,omitempty"`
	Days        []UsageDay `json:"days"`
}

// The states of an address in overview.addresses. A state that a program does not know is of an address that is not free.
const (
	// AddressFree: no connection holds it now.
	AddressFree = "free"
	// AddressConnected: a connection holds it now.
	AddressConnected = "connected"
	// AddressServer: it is the server's own in this network.
	AddressServer = "server"
)

// Address is one address of a VPN network. User and Profile are those of the connection that holds it; User is left out
// when no user holds the profile, or that user's file cannot be read.
type Address struct {
	Address string `json:"address"`
	State   string `json:"state"`
	User    string `json:"user,omitempty"`
	Profile string `json:"profile,omitempty"`
}

// NetworkAddresses is the map of one VPN network, of one engine. Size is how many addresses its clients can have, and Free
// how many of those no connection holds. Addresses, in their order, are the server's own and those of the clients; an
// address that a client can have and that is not in the list is free, so a network too large to list gives only the others.
// When the engine cannot say who is connected, Free is null and Addresses is empty: nothing is known of any address then.
type NetworkAddresses struct {
	Engine    string    `json:"engine"`
	CIDR      string    `json:"cidr"`
	Size      int       `json:"size"`
	Free      *int      `json:"free"`
	Addresses []Address `json:"addresses"`
}

// Addresses is overview.addresses's result: each VPN network. An engine without a network that can be counted, as OpenVPN
// when server.conf names no single /24, has none here.
type Addresses struct {
	Networks []NetworkAddresses `json:"networks"`
}

// The kinds of an attention item, with what Object, Name and Time are. A program skips a kind it does not know.
const (
	// AttentionUserExpiring: an active user whose days end within the setting user_ending_days (1 to 30, 3 when not set), or
	// have ended. The user's ID, their name, the end.
	AttentionUserExpiring = "user_expiring"
	// AttentionUserVolume: an active user who has used the part of their volume that the setting user_volume_percent says (50 to
	// 99, 90 when not set), or all of it, which Ended says. The user's ID, their name, when the count starts again, which is left
	// out with the reset never.
	AttentionUserVolume = "user_volume"
	// AttentionSettingsPending: a change of settings waits for its confirmation. The plan's ID, no name, the deadline.
	AttentionSettingsPending = "settings_pending"
	// AttentionCRLEnding: the published CRL has less than 7 days left; after it every connection is refused. No object, no
	// name, the end.
	AttentionCRLEnding = "crl_ending"
	// AttentionCertEnding: a certificate of the server is near its end. One of the Certificate values, no name, the end.
	AttentionCertEnding = "certificate_ending"
	// AttentionJobFailed: the last job of its kind that ended failed, was interrupted, or did only a part, and none
	// succeeded after it. The job's ID, its kind, when it ended.
	AttentionJobFailed = "job_failed"
	// AttentionListStale: a list in use is not refreshed: one of names for more than 14 days, one of a country for more than
	// 7. The ID of the list in dns.lists, or the two letters of the country; no name; the day of the last refresh, which is
	// left out for a list that was never there.
	AttentionListStale = "list_stale"
)

// The certificates of AttentionCertEnding: the CA and the server's certificate, within 30 days, and the certificate of the
// links, when a third of its life or less is left and it was not made on this server itself.
const (
	CertificateCA     = "ca"
	CertificateServer = "server"
	CertificateLinks  = "links"
)

// AttentionMax is the most items overview.attention gives.
const AttentionMax = 100

// AttentionItem is one entry of "needs attention": its kind, the object it is about and what a person calls it, and when,
// in seconds since the epoch. Ended says that what Time is the end of has ended, or that a volume is used up. It never holds a path, the address of a
// client or a secret.
type AttentionItem struct {
	Kind   string `json:"kind"`
	Object string `json:"object,omitempty"`
	Name   string `json:"name,omitempty"`
	Time   int64  `json:"time,omitempty"`
	Ended  bool   `json:"ended,omitempty"`
}

// Attention is overview.attention's result: the most urgent first, at most AttentionMax. More is how many are left out.
// Unread are the kinds of which something could not be read, sorted: an item of such a kind may be missing.
type Attention struct {
	Items  []AttentionItem `json:"items"`
	More   int             `json:"more"`
	Unread []string        `json:"unread"`
}

// The states of overview.health, those of its worst problem.
const (
	HealthOK   = "ok"
	HealthWarn = "warn"
	HealthBad  = "bad"
)

// The codes of a problem of overview.health: the part of the server whose checks are not good. The checks themselves are in
// status. A program shows a code it does not know as another problem.
const (
	ProblemServer       = "server"       // the server is not set up as this tool needs it
	ProblemEngine       = "engine"       // a VPN engine: its service, its ports, its keys
	ProblemCertificates = "certificates" // the CA or the server's certificate
	ProblemCRL          = "crl"          // the CRL, or a revocation that is not finished
	ProblemNetwork      = "network"      // forwarding, NAT, the firewall, the blocked destinations, DNS
	ProblemLinks        = "links"        // the link service
	ProblemEvents       = "events"       // the connection events, and what they enforce
	ProblemBackup       = "backup"       // the backup of the CA
	ProblemPrograms     = "programs"     // the way in of programs
	ProblemProfiles     = "profiles"     // the server's address, and the profiles kept on it
	ProblemRestore      = "restore"      // a restore stopped half way
	ProblemOther        = "other"
)

// HealthProblem is one part of the server that is not well: Level is the worst of its checks, warn or bad.
type HealthProblem struct {
	Code  string `json:"code"`
	Level string `json:"level"`
}

// EngineHealth is one VPN engine of the server, and whether its service runs.
type EngineHealth struct {
	Engine  string `json:"engine"`
	Running bool   `json:"running"`
}

// NetworkFree is how many addresses of one VPN network are free: null when the engine cannot say who is connected.
type NetworkFree struct {
	Engine string `json:"engine"`
	CIDR   string `json:"cidr"`
	Free   *int   `json:"free"`
}

// The states of the link service. It runs only while a link is open, so idle is no fault.
const (
	LinksIdle    = "idle"
	LinksRunning = "running"
	LinksFailing = "failing"
	LinksUnknown = "unknown"
)

// Health is overview.health's result: the data for one sentence about the server, from the checks of status. Sessions is how
// many clients are connected, null when an engine cannot say. Problems are the bad ones first.
type Health struct {
	State       string          `json:"state"`
	Problems    []HealthProblem `json:"problems"`
	Engines     []EngineHealth  `json:"engines"`
	Networks    []NetworkFree   `json:"networks"`
	Sessions    *int            `json:"sessions"`
	LinkService string          `json:"link_service"`
}
