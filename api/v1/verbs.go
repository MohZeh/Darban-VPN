package v1

import "sort"

// Verb is one verb of the machine interface: its name, the area of its not_found, and the types of its params and
// of its result. Who may use it is not here: that is the one table of internal/identity, and a test holds the two
// lists equal.
type Verb struct {
	Name string
	Area Area
	// Params and Result make a new, empty value of the verb's types, to decode into.
	Params func() any
	Result func() any
}

func t[T any]() func() any { return func() any { return new(T) } }

func verb[P, R any](name string, area Area) Verb {
	return Verb{Name: name, Area: area, Params: t[P](), Result: t[R]()}
}

// verbs is every verb of issues #110 to #134 and #148.
var verbs = []Verb{
	// G7: commands without the menu.
	verb[NoParams, ServerStatus]("status", AreaCore),
	verb[UsersExpiringParams, Expiring]("users.expiring", AreaUser),
	verb[UsersAddDaysParams, User]("users.add_days", AreaUser),
	verb[UsersAddVolumeParams, User]("users.add_volume", AreaUser),
	// G8b and G8c: the machine interface.
	verb[NoParams, Hello]("hello", AreaCore),
	verb[AuditListParams, Audit]("audit.list", AreaCore),
	verb[IDParams, AuditEntry]("audit.get", AreaCore),
	verb[EventsSinceParams, Events]("events.since", AreaVPN),
	verb[SessionsListParams, VPNSessions]("sessions.list", AreaVPN),
	verb[SessionsEndParams, Removed]("sessions.end", AreaVPN),
	verb[SharesCreateParams, Share]("shares.create", AreaVPN),
	verb[SharesListParams, Shares]("shares.list", AreaVPN),
	verb[SharesEndParams, Removed]("shares.end", AreaVPN),
	// G10: renew, suspend, group actions.
	verb[UsersRenewParams, User]("users.renew", AreaUser),
	verb[UserRef, User]("users.suspend", AreaUser),
	verb[UserRef, User]("users.resume", AreaUser),
	verb[GroupParams, GroupResult]("groups.suspend", AreaUser),
	verb[GroupParams, GroupResult]("groups.resume", AreaUser),
	verb[GroupAddDaysParams, GroupResult]("groups.add_days", AreaUser),
	verb[GroupAddVolumeParams, GroupResult]("groups.add_volume", AreaUser),
	// G15: long-running jobs.
	verb[JobsListParams, Jobs]("jobs.list", AreaCore),
	verb[IDParams, Job]("jobs.get", AreaCore),
	// G16: plan, apply, confirm.
	verb[SettingsPlanParams, SettingsPlan]("settings.plan", AreaNet),
	verb[SettingsPlanRef, Applied]("settings.apply", AreaNet),
	verb[SettingsPlanRef, Done]("settings.confirm", AreaNet),
	verb[NoParams, SettingsPending]("settings.pending", AreaNet),
	verb[NoParams, JobRef]("cert.get", AreaNet),
	// G17: every setting.
	verb[NoParams, Settings]("settings.get", AreaNet),
	verb[SettingsSetParams, Settings]("settings.set", AreaNet),
	verb[NoParams, NameLists]("dns.lists", AreaNet),
	verb[DNSRefreshParams, JobRef]("dns.refresh", AreaNet),
	verb[NoParams, JobRef]("geo.refresh", AreaNet),
	// G18: backup, restore, update.
	verb[NoParams, JobRef]("backup.now", AreaBak),
	verb[NoParams, Backups]("backup.list", AreaBak),
	verb[BackupRef, Download]("backup.download", AreaBak),
	verb[DownloadPartParams, DownloadPart]("backup.download_part", AreaBak),
	verb[BackupSetKeyParams, BackupKey]("backup.set_key", AreaBak),
	verb[UploadPartParams, UploadPart]("restore.upload_part", AreaBak),
	verb[RestoreUploadParams, RestoreRef]("restore.upload", AreaBak),
	verb[RestoreConfirmParams, RestorePreview]("restore.preview", AreaBak),
	verb[RestoreRunParams, JobRef]("restore.run", AreaBak),
	verb[RestoreRef, JobRef]("restore.resume", AreaBak),
	verb[RestoreRef, JobRef]("restore.rollback", AreaBak),
	verb[NoParams, Updates]("update.list", AreaUpd),
	verb[VersionParams, JobRef]("update.run", AreaUpd),
	verb[NoParams, JobRef]("update.rollback", AreaUpd),
	verb[NoParams, CRLFixed]("crl.fix", AreaVPN),
	// G19a: persons and roles.
	verb[NoParams, Me]("whoami", AreaPers),
	verb[NoParams, Persons]("persons.list", AreaPers),
	verb[PersonRef, Person]("persons.get", AreaPers),
	verb[PersonsAddParams, PersonAdded]("persons.add", AreaPers),
	verb[PersonsSetRoleParams, Person]("persons.set_role", AreaPers),
	verb[PersonRef, Person]("persons.disable", AreaPers),
	verb[PersonRef, Person]("persons.enable", AreaPers),
	verb[PersonRef, Removed]("persons.remove", AreaPers),
	verb[PersonsAddOwnerParams, PersonAdded]("persons.add_owner", AreaPers),
	verb[PersonsResetPasswordParams, Done]("persons.reset_password", AreaPers),
	verb[PersonRef, Person]("persons.reset_2fa", AreaPers),
	// G19b: sign-in and the person's own account.
	verb[AuthSetupParams, Granted]("auth.setup", AreaAuth),
	verb[AuthLoginParams, Granted]("auth.login", AreaAuth),
	verb[NoParams, Done]("auth.logout", AreaAuth),
	verb[NoParams, AccountSessions]("account.sessions", AreaAuth),
	verb[AccountSessionsEndParams, Ended]("account.sessions_end", AreaAuth),
	verb[AccountPasswordParams, Done]("account.password", AreaAuth),
	verb[NoParams, Enrolment]("account.totp_enroll", AreaAuth),
	verb[AccountTOTPConfirmParams, Done]("account.totp_confirm", AreaAuth),
	verb[NoParams, Done]("account.totp_disable", AreaAuth),
	// G24: the programs that use the interface.
	verb[NoParams, Programs]("programs.list", AreaAuth),
	verb[ProgramRef, Program]("programs.get", AreaAuth),
	verb[ProgramsAddParams, ProgramKeyed]("programs.add", AreaAuth),
	verb[ProgramsSetAccessParams, Program]("programs.set_access", AreaAuth),
	verb[ProgramRef, ProgramKeyed]("programs.new_key", AreaAuth),
	verb[ProgramRef, Program]("programs.disable", AreaAuth),
	verb[ProgramRef, Program]("programs.enable", AreaAuth),
	verb[ProgramRef, Removed]("programs.remove", AreaAuth),
	// G20: users, profiles and plans.
	verb[UsersListParams, UsersPage]("users.list", AreaUser),
	verb[UserRef, User]("users.get", AreaUser),
	verb[UsersCreateParams, User]("users.create", AreaUser),
	verb[UsersAssignParams, User]("users.assign", AreaUser),
	verb[UsersRenameParams, User]("users.rename", AreaUser),
	verb[UsersSetVolumeParams, User]("users.set_volume", AreaUser),
	verb[UsersSetDurationParams, User]("users.set_duration", AreaUser),
	verb[UsersSetStartParams, User]("users.set_start", AreaUser),
	verb[UsersSetResetParams, User]("users.set_reset", AreaUser),
	verb[ProfilesRenameParams, User]("profiles.rename", AreaUser),
	verb[ProfilesAddParams, User]("profiles.add", AreaUser),
	verb[ProfileRef, User]("profiles.revoke", AreaUser),
	verb[ProfileRef, User]("profiles.remove", AreaUser),
	verb[UserRef, Removed]("users.delete", AreaUser),
	verb[ProfilesDownloadParams, ProfileFile]("profiles.download", AreaUser),
	verb[PlansListParams, Plans]("plans.list", AreaUser),
	verb[PlanRef, Plan]("plans.get", AreaUser),
	verb[PlansCreateParams, Plan]("plans.create", AreaUser),
	verb[PlansUpdateParams, Plan]("plans.update", AreaUser),
	verb[PlanRef, Removed]("plans.remove", AreaUser),
	// G21: usage.
	verb[UsageServerParams, ServerUsage]("usage.server", AreaLim),
	verb[UsageUserParams, UserUsage]("usage.user", AreaLim),
	// G22: the overview.
	verb[NoParams, Addresses]("overview.addresses", AreaCore),
	verb[NoParams, Attention]("overview.attention", AreaCore),
	verb[NoParams, Health]("overview.health", AreaCore),
	// G23: the add-ons.
	verb[UsersAddonParams, User]("users.addon", AreaUser),
}

// Verbs are the names of every verb, sorted.
func Verbs() []string {
	names := make([]string, 0, len(verbs))
	for _, v := range verbs {
		names = append(names, v.Name)
	}
	sort.Strings(names)
	return names
}

// Lookup is the verb of a name.
func Lookup(name string) (Verb, bool) {
	for _, v := range verbs {
		if v.Name == name {
			return v, true
		}
	}
	return Verb{}, false
}

// NotFoundCode is the not_found code of a verb's area.
func (v Verb) NotFoundCode() string { return NotFoundIn(v.Area) }
