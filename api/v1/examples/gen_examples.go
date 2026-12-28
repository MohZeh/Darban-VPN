//go:build ignore

// gen_examples writes examples/<verb>.json and examples/frame/*.json from the values below, each a value of the
// verb's own types, so an example cannot name a field the type does not have. Run from api/v1:
//
//	go generate
//
// The tests of api/v1 decode every file into its types, and fail when a file and the types disagree.
package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"sort"

	v1 "github.com/MohZeh/Darban-VPN/v2/api/v1"
)

const (
	userID   = "6f1c2a9e4b7d40e8a3c5f0b2d9e81a47"
	user2ID  = "a2d4f6b8c0e143a5b7c9d1e3f5a7b9c1"
	user3ID  = "5e9c1a3f7b2d4e6a8c0f2b4d6e8a1c35"
	ownerID  = "0b8e4f2a6c1d49e7b3a5f8c2d6e04b19"
	personID = "9d3a7e1f5b2c48d6a0e4f7b1c3d5e826"
	planID   = "3e7b1d9f2a4c46e8b0d5f3a7c9e1b240"
	addonID  = "c4a8e2f6b0d14a7e9c3f5b1d7a2e8064"
	serverID = "7a5c3e1f9b8d46a2c0e4f6b8d1a3c5e7"
	profile1 = "k7m2p9xq4tw8n3ra"
	profile2 = "h3ve8zb5c2mq7xks"
	shareID  = "p4w9t2kx8m3qz6rb"
	jobID    = "2c4e6a8b0d1f43e5a7c9b1d3f5e7a9c2"
	now      = int64(1796083200) // 2026-12-01 00:00 UTC
	gib      = uint64(1 << 30)

	consoleID = "1b3d5f7a9c2e4068a1c3e5f7092b4d6f"
	serviceID = "8f6d4b2a0c1e4395b7d9f1a3c5e70921"
	// No example holds a key, not even one of no program: this stands where it goes.
	programKey = "drbp_(the key of the program)"

	uploadID  = "9c1e3a5b7d94f0a2c4e6b8d0f2a4c6e8"
	restoreID = "5e7a9c1b3d54f6a8c0e2b4d6f8a0c2e1"
	// An unfinished restore has an ID of its own, which status gives.
	unfinished = "2026120100004221734"
)

func ptr[T any](v T) *T { return &v }

// issuedBy is the CA's ID as the core gives one: 64 hexadecimal digits.
var issuedBy = &v1.OpenVPNProfile{CAID: "4b1f6e0c9a7d35284b1f6e0c9a7d35284b1f6e0c9a7d35284b1f6e0c9a7d3528"}

var profiles = []v1.Profile{
	{ID: profile1, Name: "P1", Engine: v1.EngineOpenVPN, Status: v1.ProfileActive, Created: now - 86400*20, OpenVPN: issuedBy},
	{ID: profile2, Name: "Phone", Engine: v1.EngineOpenVPN, Status: v1.ProfileActive, Created: now - 86400*20, OpenVPN: issuedBy},
}

var user = timed(v1.User{ID: userID, Name: "Sara", Status: v1.UserActive,
	Version: 7, Created: now - 86400*20, Plan: planID, Volume: 50 * gib, Reset: v1.ResetNever, Duration: 30,
	Start: v1.StartFirst, Started: now - 86400*19, Used: ptr(20 * gib), Program: serviceID, Profiles: profiles})

// timed is u with the state of its days and their end, what is left of its volume and when the count starts again, as the core
// works them out.
func timed(u v1.User) v1.User {
	u.Time, u.Ends = "", 0
	switch {
	case u.Duration == 0:
	case u.Started == 0:
		u.Time = v1.TimeWaiting
	default:
		u.Time, u.Ends = v1.TimeRunning, u.Started+int64(u.Duration)*86400
		if u.Ends <= now {
			u.Time = v1.TimeEnded
		}
	}
	u.Left = ptr(u.Volume + u.Carried - *u.Used)
	if u.Reset == v1.Reset30 {
		u.Resets = u.Started + 30*86400
	}
	return u
}

func userWith(change func(*v1.User)) v1.User {
	u := user
	u.Profiles = append([]v1.Profile(nil), user.Profiles...)
	change(&u)
	return timed(u)
}

var person = v1.Person{ID: personID, Name: "Reza", Role: v1.RoleOperator, Origin: serverID, Version: 3,
	Created: now - 86400*40, HasPassword: true, TOTP: true}

var owner = v1.Person{ID: ownerID, Name: "Owner", Role: v1.RoleOwner, Origin: serverID, Version: 2,
	Created: now - 86400*90, HasPassword: true, TOTP: true}

var console = v1.Program{ID: consoleID, Name: "Web", Kind: v1.ProgramConsole,
	Scopes:  []string{v1.ScopeRead, v1.ScopeManage, v1.ScopeSettings, v1.ScopeNetwork, v1.ScopeAdmin},
	Created: now - 86400*80}

var service = v1.Program{ID: serviceID, Name: "Shop", Kind: v1.ProgramService,
	Scopes: []string{v1.ScopeRead, v1.ScopeManage}, Reach: v1.ReachOwn, MaxUsers: 200, Created: now - 86400*30}

func serviceWith(change func(*v1.Program)) v1.Program {
	p := service
	change(&p)
	return p
}

var plan = v1.Plan{ID: planID, Name: "Monthly 50 GB", Kind: v1.PlanBase, Version: 1, Created: now - 86400*60,
	Volume: 50 * gib, Duration: 30, Reset: v1.ResetNever, Start: v1.StartFirst, Profiles: 2}

var job = v1.JobRef{Job: jobID}

var setting = v1.Setting{SettingValue: v1.SettingValue{Key: "udp_port", Value: "1194"}, Group: v1.GroupConfirm,
	Restart: true, Kind: "number", Min: ptr(int64(1024)), Max: ptr(int64(65535)), Scope: "node"}

var change = v1.SettingsChange{Where: "server.conf", Field: "port", Old: "1194", New: "1443"}

// ex is one verb's example: its params and its result.
type ex struct{ params, result any }

var examples = map[string]ex{
	"status": {v1.NoParams{}, v1.ServerStatus{Ok: true, Counts: v1.StatusCounts{Ok: 14, Info: 2},
		Checks:  []v1.StatusCheck{{Group: "openvpn", Level: "ok", Text: "OpenVPN is running"}},
		Network: &v1.VPNNetwork{CIDR: "10.8.0.0/24", PoolSize: 253, Connected: ptr(9), Free: ptr(231)}}},
	"users.expiring": {v1.UsersExpiringParams{Days: 7}, v1.Expiring{Days: 7,
		Certificates: []v1.CertificateEnd{{ID: profile1, Name: "P1", User: userID, Expires: now + 86400*3, DaysLeft: 3}},
		Users:        []v1.UserEnd{{ID: userID, Name: "Sara", Duration: 30, Ends: now + 86400*11, DaysLeft: 11}}}},
	"users.add_days":   {v1.UsersAddDaysParams{UserRef: v1.UserRef{User: userID, IfVersion: 7}, Days: 10, Reference: "request-1028"}, userWith(func(u *v1.User) { u.Version, u.Duration = 8, 40 })},
	"users.add_volume": {v1.UsersAddVolumeParams{UserRef: v1.UserRef{User: userID}, Volume: 10 * gib}, userWith(func(u *v1.User) { u.Version, u.Volume = 8, 60*gib })},

	"hello": {v1.NoParams{}, v1.Hello{API: "v1", Version: "2.0.0", Verbs: []string{"hello", "users.create", "users.list", "whoami"},
		Program: &service}},
	"audit.list": {v1.AuditListParams{Verb: "users.create", Page: 1}, v1.Audit{Total: 1, Page: 1, Pages: 1,
		Entries: []v1.AuditEntry{{ID: "4d6f8a0c2e1b43d5a7c9e1f3b5d7a9c0", Time: now, Caller: "socket", Channel: "person",
			Person: ownerID, Role: v1.RoleOwner, Program: consoleID, Verb: "users.create", Target: userID, Status: v1.StatusOK, RequestID: "r-7c1e"}},
		Bans: []v1.Ban{{Channel: v1.ChannelInternet, Address: "203.0.113.9", Until: now + 3600, Bans: 2}}}},
	"audit.get": {v1.IDParams{ID: "4d6f8a0c2e1b43d5a7c9e1f3b5d7a9c0"}, v1.AuditEntry{ID: "4d6f8a0c2e1b43d5a7c9e1f3b5d7a9c0",
		Time: now, Caller: "socket", Channel: "person", Person: ownerID, Role: v1.RoleOwner, Program: consoleID,
		Verb: "persons.set_role", Target: personID, Status: v1.StatusFailed, Code: "DRB-PERS-201", RequestID: "r-9a2b"}},
	"events.since": {v1.EventsSinceParams{Since: 1041, Limit: 100}, v1.Events{Next: 1043, Events: []v1.Event{
		{Seq: 1042, Time: now, Kind: "connected", Node: v1.NodeLocal, Engine: v1.EngineOpenVPN, User: userID, Profile: profile1},
		{Seq: 1043, Time: now + 60, Kind: "settings_rolled_back", Node: v1.NodeLocal, Engine: v1.EngineOpenVPN, Detail: "port"}}}},
	"sessions.list": {v1.SessionsListParams{User: userID}, v1.VPNSessions{Sessions: []v1.VPNSession{{ID: "17",
		User: userID, Profile: profile1, Node: v1.NodeLocal, Engine: v1.EngineOpenVPN, Transport: v1.TransportUDP,
		Address: "198.51.100.23", VPNAddress: "10.8.0.14", Since: now - 5400, BytesIn: 734003200, BytesOut: 52428800}}}},
	"sessions.end": {v1.SessionsEndParams{Session: "17"}, v1.Removed{ID: "17"}},
	"shares.create": {v1.SharesCreateParams{ProfileRef: v1.ProfileRef{User: userID, Profile: profile1},
		Transport: v1.TransportTCP, Lifetime: 86400}, v1.Share{ID: shareID, User: userID, Profile: profile1,
		Engine: v1.EngineOpenVPN, FileType: v1.FileTypeOVPN, Transport: v1.TransportTCP, Created: now, Expires: now + 86400,
		URL: "https://vpn.example.com:8443/s/p4w9t2kx8m3qz6rb#Xq3kT9vLm2", QRSVG: "<svg xmlns=\"http://www.w3.org/2000/svg\" viewBox=\"0 0 29 29\"></svg>"}},
	"shares.list": {v1.SharesListParams{Profile: profile1}, v1.Shares{Shares: []v1.Share{{ID: shareID, User: userID,
		Profile: profile1, Engine: v1.EngineOpenVPN, FileType: v1.FileTypeOVPN, Transport: v1.TransportTCP, Created: now,
		Expires: now + 86400}}}},
	"shares.end": {v1.SharesEndParams{Share: shareID}, v1.Removed{ID: shareID}},

	"users.renew": {v1.UsersRenewParams{UserRef: v1.UserRef{User: userID, IfVersion: 7}, Plan: planID, Remaining: v1.RemainingAdd,
		Reference: "request-1031"}, userWith(func(u *v1.User) {
		u.Version, u.Started, u.Used, u.Duration, u.Carried = 8, now, ptr(uint64(0)), 41, 30*gib
		u.Renewal = &v1.Renewal{Time: now, Remaining: v1.RemainingAdd, Days: 11, Volume: 30 * gib}
	})},
	"users.suspend":     {v1.UserRef{User: userID}, userWith(func(u *v1.User) { u.Version, u.Status = 8, v1.UserSuspended })},
	"users.resume":      {v1.UserRef{User: userID}, userWith(func(u *v1.User) { u.Version = 9 })},
	"groups.suspend":    {v1.GroupParams{Users: []string{userID, user2ID}}, groupOK(userID, user2ID)},
	"groups.resume":     {v1.GroupParams{Users: []string{userID, user2ID}}, groupOK(userID, user2ID)},
	"groups.add_days":   {v1.GroupAddDaysParams{GroupParams: v1.GroupParams{Users: []string{userID, user2ID}}, Days: 3}, groupOK(userID, user2ID)},
	"groups.add_volume": {v1.GroupAddVolumeParams{GroupParams: v1.GroupParams{Users: []string{userID, user2ID}}, Volume: 5 * gib}, groupOK(userID, user2ID)},

	"jobs.list": {v1.JobsListParams{State: v1.JobRunning}, v1.Jobs{Jobs: []v1.Job{{ID: jobID, Kind: "geo.refresh",
		State: v1.JobRunning, Step: 1, Steps: 2, Percent: ptr(40), Output: []string{"Downloading the list of Iran"}, Started: now,
		Actor: "person:" + ownerID}}}},
	"jobs.get": {v1.IDParams{ID: jobID}, v1.Job{ID: jobID, Kind: "backup.now", State: v1.JobDone, Step: 3, Steps: 3,
		Percent: ptr(100), Output: []string{"Backup written"}, Started: now, Ended: now + 12, Result: "a1b2c3d4",
		Actor: "root"}},

	"settings.plan": {v1.SettingsPlanParams{Changes: []v1.SettingValue{{Key: "port", Value: "443"}}},
		v1.SettingsPlan{Plan: "b7d9f1a3c5e24b6d8f0a2c4e6b8d0f13", Expires: now + 600, Changes: []v1.SettingsChange{change,
			{Where: "config", Field: "LINK_PORT", Old: "8443", New: "8444"}}, SessionsCut: ptr(9), ResendProfiles: true,
			LinksOpen: ptr(2), LinksMove: true}},
	"settings.apply":   {v1.SettingsPlanRef{Plan: "b7d9f1a3c5e24b6d8f0a2c4e6b8d0f13"}, v1.Applied{Plan: "b7d9f1a3c5e24b6d8f0a2c4e6b8d0f13", Deadline: now + 120}},
	"settings.confirm": {v1.SettingsPlanRef{Plan: "b7d9f1a3c5e24b6d8f0a2c4e6b8d0f13"}, v1.Done{}},
	"settings.pending": {v1.NoParams{}, v1.SettingsPending{Pending: &v1.Pending{Plan: "b7d9f1a3c5e24b6d8f0a2c4e6b8d0f13",
		Deadline: now + 120, Left: 87, Changes: []v1.SettingsChange{change}, LinksMove: true}}},
	"settings.get": {v1.NoParams{}, v1.Settings{Settings: []v1.Setting{
		{SettingValue: v1.SettingValue{Key: "server_address", Value: "203.0.113.10"}, Group: v1.GroupConfirm,
			Kind: "text", Pattern: "^[A-Za-z0-9.-]{1,253}$", Scope: "node",
			Hint: "a DNS name is better than an IP address: the server can move without breaking profiles already shared"},
		setting,
		{SettingValue: v1.SettingValue{Key: "link_cert", Value: "self"}, Group: v1.GroupConfirm, Kind: "choice",
			Choices: []string{"letsencrypt", "tool", "own", "self"}, Scope: "node", Sources: []v1.SettingSource{
				{Value: "letsencrypt", Reason: "none_here"}, {Value: "tool", Reason: "none_here"},
				{Value: "own", Available: true}, {Value: "self", Available: true}}},
		{SettingValue: v1.SettingValue{Key: "countries", Values: []string{"ir"}}, Group: v1.GroupAtOnce, Kind: "list",
			Pattern: "^[a-z]{2}$", Scope: "global"}}, Endpoints: []string{"vpn.example.com 1194 udp"}}},
	"settings.set": {v1.SettingsSetParams{Changes: []v1.SettingValue{{Key: "link_hours", Value: "48"}, {Key: "user_ending_days", Value: "7"}}},
		v1.Settings{Settings: []v1.Setting{{SettingValue: v1.SettingValue{Key: "link_hours", Value: "48"},
			Group: v1.GroupAtOnce, Kind: "number", Min: ptr(int64(1)), Max: ptr(int64(72)), Scope: "global"},
			{SettingValue: v1.SettingValue{Key: "user_ending_days", Value: "7"},
				Group: v1.GroupAtOnce, Kind: "number", Min: ptr(int64(1)), Max: ptr(int64(30)), Scope: "global"}}}},
	"dns.lists": {v1.NoParams{}, v1.NameLists{Lists: []v1.NameList{{ID: "abroad", Kind: "downloaded", Refreshed: now - 3600, Size: 18342},
		{ID: "names_block", Kind: "own", Refreshed: 0, Size: 4}}}},
	"dns.refresh": {v1.DNSRefreshParams{Lists: []string{"abroad"}}, job},
	"geo.refresh": {v1.NoParams{}, job},
	"cert.get":    {v1.NoParams{}, job},

	"backup.now":  {v1.NoParams{}, job},
	"backup.list": {v1.NoParams{}, v1.Backups{Backups: []v1.Backup{{ID: "a1b2c3d4", Created: now, Size: 48213, SHA256: sha}}}},
	"backup.download": {v1.BackupRef{Backup: "a1b2c3d4"}, v1.Download{Backup: "a1b2c3d4", Download: "d8f0b2d4f6a84c0e2a4c6e8f0b2d4f61",
		Size: 48213, SHA256: sha, Expires: now + 600}},
	"backup.download_part": {v1.DownloadPartParams{Download: "d8f0b2d4f6a84c0e2a4c6e8f0b2d4f61", Offset: 0},
		v1.DownloadPart{Download: "d8f0b2d4f6a84c0e2a4c6e8f0b2d4f61", Size: 22, Data: []byte("age-encryption.org/v1\n")}},
	"backup.set_key": {v1.BackupSetKeyParams{PublicKey: "age1qyqszqgpqyqszqgpqyqszqgpqyqszqgpqyqszqgpqyqszqgpqyqs3290gq"},
		v1.BackupKey{Fingerprint: "SHA256:3f9a0c1e5b7d", Changed: now}},
	"restore.upload_part": {v1.UploadPartParams{Upload: uploadID, Offset: 2097152, Size: 2097158, Data: []byte("\x00\x00\x00\x00\x00\x00")},
		v1.UploadPart{Upload: uploadID, Received: 2097158, Expires: now + 900}},
	"restore.upload": {v1.RestoreUploadParams{Upload: uploadID, Size: 2097158, SHA256: sha}, v1.RestoreRef{Restore: restoreID}},
	"restore.preview": {restoreConfirm, v1.RestorePreview{Restore: restoreID, Created: now - 86400,
		Version: "2.0.0", CAFingerprint: caFingerprint, Clients: 41, Users: 38, Persons: 3, Programs: 2, Clashes: []string{}, Unverified: true}},
	"restore.run":      {v1.RestoreRunParams{RestoreConfirmParams: restoreConfirm, AcceptUnverified: true}, job},
	"restore.resume":   {v1.RestoreRef{Restore: unfinished}, job},
	"restore.rollback": {v1.RestoreRef{Restore: unfinished}, job},
	"update.list": {v1.NoParams{}, v1.Updates{Current: "2.0.0", State: v1.UpdatesNew, Checked: now - 600, Offered: []v1.Release{{Version: "2.0.1", Published: now - 7200}},
		Previous: &v1.Previous{Version: "1.0.1", Possible: false, Code: "DRB-UPD-201"}}},
	"update.run":      {v1.VersionParams{Version: "2.0.1"}, job},
	"update.rollback": {v1.NoParams{}, job},
	"crl.fix":         {v1.NoParams{}, v1.CRLFixed{Revoked: 6, NextUpdate: now + 86400*30}},

	"whoami":        {v1.NoParams{}, v1.Me{Person: &person, Program: &console, Role: v1.RoleOperator, Verbs: []string{"users.get", "users.list", "whoami"}}},
	"programs.list": {v1.NoParams{}, v1.Programs{Programs: []v1.Program{service, console}}},
	"programs.get":  {v1.ProgramRef{Program: serviceID}, serviceWith(func(p *v1.Program) { p.ActiveUsers = ptr(37) })},
	"programs.add": {v1.ProgramsAddParams{Name: "Shop", Kind: v1.ProgramService, Scopes: service.Scopes, Reach: v1.ReachOwn, MaxUsers: 200},
		v1.ProgramKeyed{Program: service, Key: programKey}},
	"programs.set_access": {v1.ProgramsSetAccessParams{ProgramRef: v1.ProgramRef{Program: serviceID},
		Scopes: []string{v1.ScopeRead}, Reach: v1.ReachAll},
		serviceWith(func(p *v1.Program) { p.Scopes, p.Reach, p.MaxUsers = []string{v1.ScopeRead}, v1.ReachAll, 0 })},
	"programs.new_key": {v1.ProgramRef{Program: serviceID}, v1.ProgramKeyed{Program: service, Key: programKey}},
	"programs.disable": {v1.ProgramRef{Program: serviceID}, serviceWith(func(p *v1.Program) { p.Disabled = true })},
	"programs.enable":  {v1.ProgramRef{Program: serviceID}, service},
	"programs.remove":  {v1.ProgramRef{Program: serviceID}, v1.Removed{ID: serviceID}},

	"persons.list": {v1.NoParams{}, v1.Persons{Persons: []v1.Person{owner, person}}},
	"persons.get":  {v1.PersonRef{Person: personID}, person},
	"persons.add": {v1.PersonsAddParams{Name: "Reza", Role: v1.RoleOperator, SetupCode: true},
		v1.PersonAdded{Person: v1.Person{ID: personID, Name: "Reza", Role: v1.RoleOperator, Origin: serverID, Version: 1, Created: now},
			Setup: &v1.SetupCode{Code: "Zt7kQ2mW9xRb4nVc", Expires: now + 3600}}},
	"persons.set_role": {v1.PersonsSetRoleParams{PersonRef: v1.PersonRef{Person: personID, IfVersion: 3}, Role: v1.RoleViewer},
		func() v1.Person { p := person; p.Role, p.Version = v1.RoleViewer, 4; return p }()},
	"persons.disable": {v1.PersonRef{Person: personID}, func() v1.Person { p := person; p.Disabled, p.Version = true, 4; return p }()},
	"persons.enable":  {v1.PersonRef{Person: personID}, func() v1.Person { p := person; p.Version = 5; return p }()},
	"persons.remove":  {v1.PersonRef{Person: personID}, v1.Removed{ID: personID}},
	"persons.add_owner": {v1.PersonsAddOwnerParams{Name: "Owner", SetupCode: true},
		v1.PersonAdded{Person: v1.Person{ID: ownerID, Name: "Owner", Role: v1.RoleOwner, Origin: serverID, Version: 1, Created: now},
			Setup: &v1.SetupCode{Code: "Hq4vN8pX2kLm7tRz", Expires: now + 3600}}},
	"persons.reset_password": {v1.PersonsResetPasswordParams{Person: ownerID, Password: "a long new passphrase"}, v1.Done{}},
	"persons.reset_2fa":      {v1.PersonRef{Person: ownerID}, func() v1.Person { p := owner; p.TOTP, p.Version = false, 3; return p }()},

	"auth.setup":  {v1.AuthSetupParams{Code: "Hq4vN8pX2kLm7tRz", Password: "a long new passphrase", Channel: v1.ChannelLocal, Address: "127.0.0.1"}, granted},
	"auth.login":  {v1.AuthLoginParams{Person: ownerID, Password: "a long new passphrase", Code: "492817", Channel: v1.ChannelVPN, Address: "10.8.0.2"}, granted},
	"auth.logout": {v1.NoParams{}, v1.Done{}},
	"account.sessions": {v1.NoParams{}, v1.AccountSessions{Sessions: []v1.AccountSession{
		{ID: "s1d3f5a7c9e14b2d", Channel: v1.ChannelVPN, Address: "10.8.0.2", Created: now - 600, Seen: now, Current: true},
		{ID: "s8b0d2f4a6c84e1f", Channel: v1.ChannelLocal, Address: "127.0.0.1", Created: now - 86400, Seen: now - 80000}}}},
	"account.sessions_end": {v1.AccountSessionsEndParams{Others: true}, v1.Ended{Ended: 1}},
	"account.password":     {v1.AccountPasswordParams{NewPassword: "another long passphrase"}, v1.Done{}},
	"account.totp_enroll": {v1.NoParams{}, v1.Enrolment{Secret: "JBSWY3DPEHPK3PXPJBSWY3DPEHPK3PXP",
		URI: "otpauth://totp/Darban:Owner?secret=JBSWY3DPEHPK3PXPJBSWY3DPEHPK3PXP&issuer=Darban"}},
	"account.totp_confirm": {v1.AccountTOTPConfirmParams{Code: "492817"}, v1.Done{}},
	"account.totp_disable": {v1.NoParams{}, v1.Done{}},

	"users.list": {v1.UsersListParams{Search: "sara", Status: v1.UserActive, Page: 1, PerPage: 50},
		v1.UsersPage{Users: []v1.User{user}, Total: 1, Page: 1, Pages: 1}},
	"users.get": {v1.UserRef{User: userID}, user},
	"users.create": {v1.UsersCreateParams{Name: "Sara", Plan: planID, Profiles: []v1.NewProfile{{}, {Name: "Phone"}}, Reference: "request-1027"},
		userWith(func(u *v1.User) { u.Version, u.Started, u.Created, u.Program, u.Used = 1, 0, now, "", ptr(uint64(0)) })},
	"users.assign":       {v1.UsersAssignParams{UserRef: v1.UserRef{User: userID, IfVersion: 7}, Program: serviceID}, userWith(func(u *v1.User) { u.Version, u.Program = 8, serviceID })},
	"users.rename":       {v1.UsersRenameParams{UserRef: v1.UserRef{User: userID, IfVersion: 7}, Name: "Sara M."}, userWith(func(u *v1.User) { u.Version, u.Name = 8, "Sara M." })},
	"users.set_volume":   {v1.UsersSetVolumeParams{UserRef: v1.UserRef{User: userID}, Volume: 100 * gib}, userWith(func(u *v1.User) { u.Version, u.Volume = 8, 100*gib })},
	"users.set_duration": {v1.UsersSetDurationParams{UserRef: v1.UserRef{User: userID}, Duration: 60}, userWith(func(u *v1.User) { u.Version, u.Duration = 8, 60 })},
	"users.set_start": {v1.UsersSetStartParams{UserRef: v1.UserRef{User: userID}, Start: v1.StartAt, At: now},
		userWith(func(u *v1.User) { u.Version, u.Start, u.Started = 8, v1.StartAt, now })},
	"users.set_reset": {v1.UsersSetResetParams{UserRef: v1.UserRef{User: userID}, Reset: v1.Reset30}, userWith(func(u *v1.User) { u.Version, u.Reset = 8, v1.Reset30 })},
	"profiles.rename": {v1.ProfilesRenameParams{ProfileRef: v1.ProfileRef{User: userID, Profile: profile1}, Name: "Laptop"},
		userWith(func(u *v1.User) { u.Version, u.Profiles[0].Name = 8, "Laptop" })},
	"profiles.add": {v1.ProfilesAddParams{User: userID, NewProfile: v1.NewProfile{Name: "Tablet"}},
		userWith(func(u *v1.User) {
			u.Version = 8
			u.Profiles = append(u.Profiles, v1.Profile{ID: "q2r4t6v8x3z5b7d9", Name: "Tablet", Engine: v1.EngineOpenVPN,
				Status: v1.ProfileActive, Created: now, OpenVPN: issuedBy})
		})},
	"profiles.revoke": {v1.ProfileRef{User: userID, Profile: profile2},
		userWith(func(u *v1.User) { u.Version, u.Profiles[1].Status, u.Profiles[1].Revoked = 8, v1.ProfileRevoked, now })},
	"users.delete": {v1.UserRef{User: userID, IfVersion: 7}, v1.Removed{ID: userID}},
	"profiles.remove": {v1.ProfileRef{User: userID, Profile: profile2},
		userWith(func(u *v1.User) { u.Version, u.Profiles = 8, u.Profiles[:1] })},
	"profiles.download": {v1.ProfilesDownloadParams{ProfileRef: v1.ProfileRef{User: userID, Profile: profile1}, Transport: v1.TransportUDP},
		v1.ProfileFile{Profile: profile1, Name: "P1", Engine: v1.EngineOpenVPN, FileType: v1.FileTypeOVPN,
			Transport: v1.TransportUDP, File: "client\ndev tun\nproto udp\nremote vpn.example.com 1194\n"}},
	"plans.list":   {v1.PlansListParams{Kind: v1.PlanBase}, v1.Plans{Plans: []v1.Plan{plan}}},
	"plans.get":    {v1.PlanRef{Plan: planID}, plan},
	"plans.create": {v1.PlansCreateParams{Name: "Monthly 50 GB", Kind: v1.PlanBase, Volume: 50 * gib, Duration: 30, Reset: v1.ResetNever, Start: v1.StartFirst, Profiles: 2}, plan},
	"plans.update": {v1.PlansUpdateParams{PlanRef: v1.PlanRef{Plan: planID, IfVersion: 1}, Duration: ptr(60)},
		func() v1.Plan { p := plan; p.Version, p.Duration = 2, 60; return p }()},
	"plans.remove": {v1.PlanRef{Plan: planID}, v1.Removed{ID: planID}},

	"usage.server": {v1.UsageServerParams{Hours: 2}, v1.ServerUsage{Node: v1.NodeLocal,
		Hours: []v1.UsagePoint{{Start: now - 3600, Bytes: 3 * gib}, {Start: now, Bytes: 2 * gib}}}},
	"usage.user": {v1.UsageUserParams{User: userID, Days: 1}, v1.UserUsage{User: userID, Used: 20 * gib, Volume: 50 * gib,
		Reset: v1.ResetNever, PeriodStart: now - 86400*19, Days: []v1.UsageDay{{Start: now, Profiles: []v1.ProfileUsage{
			{Profile: profile1, Node: v1.NodeLocal, Bytes: gib}, {Profile: profile2, Node: v1.NodeLocal, Bytes: gib / 2}}}}}},

	"overview.addresses": {v1.NoParams{}, v1.Addresses{Networks: []v1.NetworkAddresses{{Engine: v1.EngineOpenVPN,
		CIDR: "10.8.0.0/24", Size: 253, Free: ptr(251), Addresses: []v1.Address{
			{Address: "10.8.0.1", State: v1.AddressServer},
			{Address: "10.8.0.2", State: v1.AddressConnected, User: userID, Profile: profile1},
			{Address: "10.8.0.3", State: v1.AddressConnected, User: userID, Profile: profile2},
			{Address: "10.8.0.4", State: v1.AddressFree}}}}}},
	"overview.attention": {v1.NoParams{}, v1.Attention{Unread: []string{}, Items: []v1.AttentionItem{
		{Kind: v1.AttentionCertEnding, Object: v1.CertificateServer, Time: now + 86400*12},
		{Kind: v1.AttentionJobFailed, Object: jobID, Name: "backup.now", Time: now - 3600},
		{Kind: v1.AttentionListStale, Object: "abroad", Time: now - 86400*15},
		{Kind: v1.AttentionUserExpiring, Object: userID, Name: "Sara", Time: now + 86400*2},
		{Kind: v1.AttentionUserVolume, Object: user2ID, Name: "Omid", Time: now + 86400*11}}}},
	"overview.health": {v1.NoParams{}, v1.Health{State: v1.HealthWarn,
		Problems: []v1.HealthProblem{{Code: v1.ProblemCertificates, Level: v1.HealthWarn}},
		Engines:  []v1.EngineHealth{{Engine: v1.EngineOpenVPN, Running: true}},
		Networks: []v1.NetworkFree{{Engine: v1.EngineOpenVPN, CIDR: "10.8.0.0/24", Free: ptr(244)}},
		Sessions: ptr(9), LinkService: v1.LinksIdle}},

	"users.addon": {v1.UsersAddonParams{UserRef: v1.UserRef{User: userID}, Plan: addonID},
		userWith(func(u *v1.User) { u.Version, u.Volume = 8, 60*gib })},
}

const (
	sha           = "9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08"
	caFingerprint = "4A:9C:1E:77:0B:D2:5F:83:C6:21:9A:E0:3B:58:F4:12:6D:A7:B9:0E:45:C3:8F:72:1D:E6:94:2B:5A:C8:07:F1"
)

var restoreConfirm = v1.RestoreConfirmParams{RestoreRef: v1.RestoreRef{Restore: restoreID},
	CAFingerprint: caFingerprint}

var granted = v1.Granted{Session: "s1d3f5a7c9e14b2d", Token: "dk_Qm9vZ1hYbFp3c0pXb0x4N3RrUjJu", Person: ownerID, Expires: now + 1800}

func groupOK(users ...string) v1.GroupResult {
	var r v1.GroupResult
	for _, u := range users {
		r.Users = append(r.Users, v1.GroupItem{User: u, Status: v1.StatusOK})
	}
	return r
}

// rootOnly are the verbs of root alone, over SSH, and byService those whose example is a service's. Every other verb's
// example comes through a console, with a session.
var (
	byService = map[string]bool{"hello": true}
	rootOnly  = map[string]bool{"persons.add_owner": true, "persons.reset_password": true, "persons.reset_2fa": true}
	// recheck are identity.NeedsRecheck's verbs; a test of api/v1 holds the examples to it.
	recheck = map[string]bool{"account.password": true, "account.totp_enroll": true, "account.totp_disable": true,
		"persons.add": true, "persons.set_role": true, "persons.enable": true, "persons.remove": true, "backup.set_key": true,
		"restore.run": true, "programs.add": true, "programs.set_access": true, "programs.new_key": true, "programs.remove": true}
)

func raw(v any) json.RawMessage {
	data, err := json.Marshal(v)
	if err != nil {
		panic(err)
	}
	return data
}

func request(name string, params any) v1.Request {
	req := v1.Request{Verb: name, RequestID: "r-" + name, Params: raw(params)}
	if !rootOnly[name] {
		req.Program = &v1.ProgramKey{Key: programKey}
	}
	switch {
	case rootOnly[name] || byService[name]:
	case name == "auth.login" || name == "auth.setup":
	default:
		req.Session = &v1.Session{Token: granted.Token, Channel: v1.ChannelVPN, Address: "10.8.0.2"}
	}
	if recheck[name] {
		req.Recheck = &v1.Recheck{Password: "a long new passphrase", Code: "492817"}
	}
	return req
}

func write(path string, e v1.Example) {
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	enc.SetIndent("", "  ")
	if err := enc.Encode(e); err != nil {
		panic(err)
	}
	if err := os.WriteFile(path, buf.Bytes(), 0o644); err != nil {
		panic(err)
	}
}

func main() {
	names := v1.Verbs()
	for name := range examples {
		if _, ok := v1.Lookup(name); !ok {
			panic("an example of no verb: " + name)
		}
	}
	sort.Strings(names)
	for _, name := range names {
		e, ok := examples[name]
		if !ok {
			panic("no example of " + name)
		}
		write(filepath.Join("examples", name+".json"), v1.Example{Request: request(name, e.params),
			Response: v1.Response{RequestID: request(name, e.params).RequestID, Status: v1.StatusOK, Result: raw(e.result)}})
	}

	// The frame: an answer partial, and one failed.
	if err := os.MkdirAll(filepath.Join("examples", "frame"), 0o755); err != nil {
		panic(err)
	}
	group := v1.GroupResult{Users: []v1.GroupItem{{User: userID, Status: v1.StatusOK},
		{User: user3ID, Status: v1.StatusFailed, Error: v1.NotFound, Code: v1.NotFoundIn(v1.AreaUser)}}}
	partialReq := request("groups.suspend", v1.GroupParams{Users: []string{userID, user3ID}})
	write(filepath.Join("examples", "frame", "partial.json"), v1.Example{Request: partialReq,
		Response: v1.Response{RequestID: partialReq.RequestID, Status: v1.StatusPartial, Result: raw(group),
			Partial: []v1.Partial{{What: "user", ID: user3ID, Detail: "not_found"}}}})
	failedReq := request("persons.set_role", v1.PersonsSetRoleParams{PersonRef: v1.PersonRef{Person: ownerID}, Role: v1.RoleOperator})
	write(filepath.Join("examples", "frame", "failed.json"), v1.Example{Request: failedReq,
		Response: v1.Response{RequestID: failedReq.RequestID, Status: v1.StatusFailed, Error: "last_owner",
			Code: "DRB-PERS-201", Detail: "the last owner cannot be demoted"}})
	bannedReq := request("auth.login", v1.AuthLoginParams{Person: ownerID, Password: "wrong", Channel: v1.ChannelInternet, Address: "203.0.113.9"})
	write(filepath.Join("examples", "frame", "banned.json"), v1.Example{Request: bannedReq,
		Response: v1.Response{RequestID: bannedReq.RequestID, Status: v1.StatusFailed, Error: "address_banned",
			Code: "DRB-AUTH-306", Until: now + 3600}})
	refused := v1.Request{Verb: "settings.set", RequestID: "r-settings.set", Program: &v1.ProgramKey{Key: programKey},
		Params: raw(v1.SettingsSetParams{Changes: []v1.SettingValue{{Key: "link_hours", Value: "48"}}})}
	write(filepath.Join("examples", "frame", "not-allowed.json"), v1.Example{Request: refused,
		Response: v1.Response{RequestID: refused.RequestID, Status: v1.StatusFailed, Error: "program_not_allowed",
			Code: "DRB-AUTH-309", Detail: "settings.set needs the scope settings, which the program does not have"}})
	fmt.Println(len(names), "verbs")
}
