package identity

import (
	"errors"
	"fmt"
	"sort"
	"strings"
)

// Channel is the way a request came in. Each check names it, so the machine interface (G8) only passes it on.
type Channel string

const (
	// Root is root on this server: darban and darban-core over SSH. Its actor is no person.
	Root Channel = "root"
	// ByPerson is a person who signed in through a console, by the core's socket (G8).
	ByPerson Channel = "person"
	// ByProgram is a service that acts for itself, by the core's socket (#134).
	ByProgram Channel = "program"
)

// Scope is the scope of the machine interface a verb needs (G8b): what a program may do is a set of them.
type Scope string

const (
	ScopeRead     Scope = "read"
	ScopeManage   Scope = "manage"
	ScopeSettings Scope = "settings"
	ScopeNetwork  Scope = "network"
	ScopeAdmin    Scope = "admin"
)

// Scopes are the five scopes, in the order they are shown.
var Scopes = []Scope{ScopeRead, ScopeManage, ScopeSettings, ScopeNetwork, ScopeAdmin}

// Access is how far a caller reaches with a verb: not at all, only what they own, or everything. No role of the table
// has Own: it is for a service whose reach is its own users alone, and everything that reads or lists a user's objects
// keeps to it.
type Access int

const (
	None Access = iota
	Own
	All
)

// Actor is who asks: a person, and the console they signed in through; a service, for itself; or nobody on the Root
// channel. Each is an ID, and the machine interface sets them from its own admission only.
type Actor struct {
	Person  string
	Program string
}

// Request is what each check is given. Rechecked is set only by internal/auth, once the actor gave their password
// again in this request, with the current code when their TOTP is on: the verbs marked "recheck" need it on the
// console. No JSON ever sets it: it has no JSON name, and a request of the machine interface (api/v1) has no such
// field, so a caller's "rechecked" is refused as an unknown key.
type Request struct {
	Channel   Channel
	Actor     Actor
	Rechecked bool `json:"-"`
}

// Decision is what the check allowed. Access Own means every object the handler reads or lists is limited to the
// caller's own, and one they do not own is not_found (H5: Reaches). Person is nil for root and for a service; Program is
// the service, or the console the person signed in through.
type Decision struct {
	Person  *Person
	Program *Program
	Role    Role
	Access  Access
	Scope   Scope
}

// Reaches reports whether the caller may touch an object that belongs to owner: always with Access All; with Access Own
// only what the service itself made. What belongs to nobody, or to a program that is gone, is the server's own.
func (d Decision) Reaches(owner string) bool {
	switch d.Access {
	case All:
		return true
	case Own:
		return owner != "" && d.Program != nil && owner == d.Program.ID
	}
	return false
}

// The refusals of the check, and of the rules of the directory. G8a gives each its DRB- code.
var (
	ErrUnknownVerb = errors.New("unknown_verb")
	ErrNotBuilt    = errors.New("not_available")
	ErrForbidden   = errors.New("forbidden")
	ErrNotFound    = errors.New("not_found")
	ErrInvalid     = errors.New("invalid")
	ErrSelfRole    = errors.New("own_role")
	ErrLastOwner   = errors.New("last_owner")
	ErrPassword    = errors.New("weak_password")
	ErrRecheck     = errors.New("recheck_required")
	// ErrConflict is a change of an object that is no longer at the version the caller named (Store.At).
	ErrConflict = errors.New("conflict")
)

// verb is one row of the table.
type verb struct {
	name  string
	group string
	scope Scope
	roles map[Role]Access
	// root: root may use it on the Root channel. recheck: through a console, only with the password again
	// (Request.Rechecked).
	root, recheck bool
	// service: what a service may do with it. A row without a mark is never open to one, so a verb added later is
	// closed until someone decides.
	service mark
}

// mark is what a row of the table says of services.
type mark string

const (
	// markNone: never, whatever the service is given.
	markNone mark = ""
	// markOwn: for both reaches; with the reach own, only the objects of the service's own users.
	markOwn mark = "own"
	// markWhole: it reads or changes the whole server, so only with the reach all.
	markWhole mark = "whole"
)

// v is a row: roles names each role that may use the verb, on every object.
func v(name, group string, scope Scope, roles string, flags ...string) verb {
	row := verb{name: name, group: group, scope: scope, roles: map[Role]Access{}}
	for _, r := range strings.Fields(roles) {
		row.roles[Role(r)] = All
	}
	for _, f := range flags {
		switch f {
		case "root":
			row.root = true
		case "own", "whole":
			row.service = mark(f)
		case "recheck":
			row.recheck = true
		default:
			panic("identity: unknown flag " + f)
		}
	}
	return row
}

// The roles of the table, in short.
const (
	staff    = "owner operator"
	readers  = "owner operator viewer"
	everyone = readers
)

// table is every verb of issues #110 to #134 and #148, the group that builds it, and who may use it. It lives only
// here, and api/v1 has a request and a result type for each (a test there says so).
// A service may use only the rows marked own or whole (mark). A viewer only reads. Volume, duration, start and reset are
// for owners and operators only, always, as are group actions (G10).
var table = []verb{
	// G7: commands without the menu.
	v("status", "G7", ScopeRead, readers, "whole"),
	v("users.expiring", "G7", ScopeRead, readers, "own"),
	v("users.add_days", "G7", ScopeManage, staff, "own"),
	v("users.add_volume", "G7", ScopeManage, staff, "own"),
	// G8: the machine interface.
	v("hello", "G8b", ScopeRead, everyone, "own"),
	v("audit.list", "G8b", ScopeAdmin, staff, "whole"),
	v("audit.get", "G8b", ScopeAdmin, staff, "whole"),
	v("events.since", "G8c", ScopeRead, readers, "own"),
	v("sessions.list", "G8c", ScopeRead, readers, "own"),
	v("sessions.end", "G8c", ScopeManage, staff, "own"),
	v("shares.create", "G8c", ScopeManage, staff, "own"),
	v("shares.list", "G8c", ScopeRead, readers, "own"),
	v("shares.end", "G8c", ScopeManage, staff, "own"),
	// G10: renew, suspend, group actions.
	v("users.renew", "G10", ScopeManage, staff, "root", "own"),
	v("users.suspend", "G10", ScopeManage, staff, "root", "own"),
	v("users.resume", "G10", ScopeManage, staff, "root", "own"),
	v("groups.suspend", "G10", ScopeManage, staff),
	v("groups.resume", "G10", ScopeManage, staff),
	v("groups.add_days", "G10", ScopeManage, staff),
	v("groups.add_volume", "G10", ScopeManage, staff),
	// G15: long-running jobs.
	v("jobs.list", "G15", ScopeRead, readers, "whole"),
	v("jobs.get", "G15", ScopeRead, readers, "whole"),
	// G16: plan, apply, confirm.
	v("settings.plan", "G16", ScopeNetwork, staff, "whole"),
	v("settings.apply", "G16", ScopeNetwork, staff, "whole"),
	v("settings.confirm", "G16", ScopeNetwork, staff, "whole"),
	v("settings.pending", "G16", ScopeRead, readers, "whole"),
	// The certificate that link_cert=letsencrypt then takes: what may change the certificate of the link page may get it.
	v("cert.get", "G16", ScopeNetwork, staff, "whole"),
	// G17: every setting.
	v("settings.get", "G17", ScopeRead, readers, "whole"),
	v("settings.set", "G17", ScopeSettings, staff, "whole"),
	v("dns.lists", "G17", ScopeRead, readers, "whole"),
	v("dns.refresh", "G17", ScopeSettings, staff, "whole"),
	v("geo.refresh", "G17", ScopeSettings, staff, "whole"),
	// G18: backup, restore, update.
	v("backup.now", "G18", ScopeAdmin, staff, "whole"),
	v("backup.list", "G18", ScopeAdmin, staff, "whole"),
	v("backup.download", "G18", ScopeAdmin, "owner"),
	v("backup.download_part", "G18", ScopeAdmin, "owner"),
	v("backup.set_key", "G18", ScopeAdmin, "owner", "recheck"),
	v("restore.upload_part", "G18", ScopeAdmin, "owner"),
	v("restore.upload", "G18", ScopeAdmin, "owner"),
	v("restore.preview", "G18", ScopeAdmin, "owner"),
	v("restore.run", "G18", ScopeAdmin, "owner", "recheck"),
	v("restore.resume", "G18", ScopeAdmin, "owner"),
	v("restore.rollback", "G18", ScopeAdmin, "owner"),
	v("update.list", "G18", ScopeAdmin, staff, "whole"),
	v("update.run", "G18", ScopeAdmin, "owner", "whole"),
	v("update.rollback", "G18", ScopeAdmin, "owner", "whole"),
	v("crl.fix", "G18", ScopeAdmin, staff, "whole"),
	// G19a: persons and roles.
	v("whoami", "G19a", ScopeRead, everyone, "own"),
	v("persons.list", "G19a", ScopeRead, staff, "root"),
	v("persons.get", "G19a", ScopeRead, staff, "root"),
	v("persons.add", "G19a", ScopeAdmin, "owner", "recheck"),
	v("persons.set_role", "G19a", ScopeAdmin, "owner", "recheck"),
	v("persons.disable", "G19a", ScopeAdmin, "owner"),
	v("persons.enable", "G19a", ScopeAdmin, "owner", "recheck"),
	v("persons.remove", "G19a", ScopeAdmin, "owner", "recheck"),
	v("persons.add_owner", "G19a", ScopeAdmin, "", "root"),
	v("persons.reset_password", "G19a", ScopeAdmin, "", "root"),
	v("persons.reset_2fa", "G19a", ScopeAdmin, "", "root"),
	// G19b: sign-in and the person's own account (internal/auth).
	v("auth.setup", "G19b", ScopeRead, everyone),
	v("auth.login", "G19b", ScopeRead, everyone),
	v("auth.logout", "G19b", ScopeRead, everyone),
	v("account.sessions", "G19b", ScopeRead, everyone),
	v("account.sessions_end", "G19b", ScopeRead, everyone),
	v("account.password", "G19b", ScopeRead, everyone, "recheck"),
	v("account.totp_enroll", "G19b", ScopeRead, everyone, "recheck"),
	v("account.totp_confirm", "G19b", ScopeRead, everyone),
	v("account.totp_disable", "G19b", ScopeRead, everyone, "recheck"),
	// G24: the programs that use the interface (internal/programs). A service never manages one, itself included.
	v("programs.list", "G24", ScopeAdmin, "owner", "root"),
	v("programs.get", "G24", ScopeAdmin, "owner", "root"),
	v("programs.add", "G24", ScopeAdmin, "owner", "root", "recheck"),
	v("programs.set_access", "G24", ScopeAdmin, "owner", "root", "recheck"),
	v("programs.new_key", "G24", ScopeAdmin, "owner", "root", "recheck"),
	v("programs.disable", "G24", ScopeAdmin, "owner", "root"),
	v("programs.enable", "G24", ScopeAdmin, "owner", "root"),
	v("programs.remove", "G24", ScopeAdmin, "owner", "root", "recheck"),
	// G20: users and profiles. Root reaches them over SSH (darban-core users), as the menu does.
	v("users.list", "G20", ScopeRead, readers, "root", "own"),
	v("users.get", "G20", ScopeRead, readers, "root", "own"),
	// #134: whose user it is. No service may say it, not even of its own users.
	v("users.assign", "G24", ScopeAdmin, "owner", "root"),
	v("users.create", "G20", ScopeManage, staff, "root", "own"),
	v("users.rename", "G20", ScopeManage, staff, "root", "own"),
	v("users.set_volume", "G20", ScopeManage, staff, "root", "own"),
	v("users.set_duration", "G20", ScopeManage, staff, "root", "own"),
	v("users.set_start", "G20", ScopeManage, staff, "root", "own"),
	v("users.set_reset", "G20", ScopeManage, staff, "root", "own"),
	v("profiles.rename", "G20", ScopeManage, staff, "root", "own"),
	v("profiles.add", "G20", ScopeManage, staff, "root", "own"),
	v("profiles.revoke", "G20", ScopeManage, staff, "root", "own"),
	v("profiles.remove", "G20", ScopeManage, staff, "root", "own"),
	v("users.delete", "G20", ScopeManage, staff, "root", "own"),
	// The file holds the private key of the profile: it is for who may change a user, not for who may only look.
	v("profiles.download", "G20", ScopeManage, staff, "own"),
	v("plans.list", "G20", ScopeRead, readers, "root", "own"),
	v("plans.get", "G20", ScopeRead, readers, "root", "own"),
	v("plans.create", "G20", ScopeManage, staff, "root", "whole"),
	v("plans.update", "G20", ScopeManage, staff, "root", "whole"),
	v("plans.remove", "G20", ScopeManage, staff, "root", "whole"),
	// G21: usage.
	v("usage.server", "G21", ScopeRead, readers, "whole"),
	v("usage.user", "G21", ScopeRead, readers, "own"),
	// G22: the overview.
	v("overview.addresses", "G22", ScopeRead, readers, "whole"),
	v("overview.attention", "G22", ScopeRead, readers, "whole"),
	v("overview.health", "G22", ScopeRead, readers, "whole"),
	// G23: the add-ons, which add volume, days or profiles to a user.
	v("users.addon", "G23", ScopeManage, staff, "root", "own"),
}

// built are the verbs with a handler. Each group adds its own; any other verb of the table is refused.
var built = map[string]bool{
	// G8b: the frame's own verbs, and the jobs it reads (G15).
	"hello": true, "audit.list": true, "audit.get": true, "jobs.list": true, "jobs.get": true,
	// G8c: OpenVPN's sessions, the share links and the events, through the node layer; and the status.
	"status": true, "events.since": true, "sessions.list": true, "sessions.end": true, "shares.create": true,
	"shares.list": true, "shares.end": true,
	"whoami": true, "persons.list": true, "persons.get": true, "persons.add": true, "persons.set_role": true,
	"persons.disable": true, "persons.enable": true, "persons.remove": true, "persons.add_owner": true, "persons.reset_password": true,
	"persons.reset_2fa": true,
	// G19b.
	"auth.setup": true, "auth.login": true, "auth.logout": true, "account.sessions": true, "account.sessions_end": true,
	"account.password": true, "account.totp_enroll": true, "account.totp_confirm": true, "account.totp_disable": true,
	// G20.
	"users.list": true, "users.get": true, "users.create": true, "users.rename": true, "users.set_volume": true,
	"users.set_duration": true, "users.set_start": true, "users.set_reset": true, "profiles.rename": true,
	"profiles.add": true, "profiles.revoke": true, "profiles.remove": true, "users.delete": true, "plans.list": true, "plans.get": true,
	"plans.create": true, "plans.update": true, "plans.remove": true,
	// G23: the add-ons.
	"users.addon": true,
	// G7 and G20: more days or volume for one user, what ends soon, and the file of a profile.
	"users.add_days": true, "users.add_volume": true, "users.expiring": true, "profiles.download": true,
	// G10: suspend and resume, the group actions, and the renewal.
	"users.suspend": true, "users.resume": true, "groups.suspend": true, "groups.resume": true,
	"groups.add_days": true, "groups.add_volume": true, "users.renew": true,
	// G16 and G17: every setting, the changes of group 3 through plan, apply and confirm; the name lists and the jobs
	// that refresh the lists.
	"settings.plan": true, "settings.apply": true, "settings.confirm": true, "settings.pending": true, "cert.get": true,
	"settings.get": true, "settings.set": true, "dns.lists": true, "dns.refresh": true, "geo.refresh": true,
	// G18: the backups, their key, the blocklist, the restore, and the updates.
	"backup.now": true, "backup.list": true, "backup.download": true, "backup.download_part": true, "backup.set_key": true,
	"crl.fix": true, "restore.upload_part": true, "restore.upload": true, "restore.preview": true, "restore.run": true,
	"restore.resume": true, "restore.rollback": true, "update.list": true, "update.run": true, "update.rollback": true,
	// G24: the programs.
	"programs.list": true, "programs.get": true, "programs.add": true, "programs.set_access": true,
	"programs.new_key": true, "programs.disable": true, "programs.enable": true, "programs.remove": true,
	"users.assign": true,
	// G22: the overview.
	"overview.addresses": true, "overview.attention": true, "overview.health": true,
	// G21: the history of the usage.
	"usage.server": true, "usage.user": true,
}

var byName = func() map[string]*verb {
	m := map[string]*verb{}
	for i := range table {
		if m[table[i].name] != nil {
			panic("identity: the verb " + table[i].name + " is in the table twice")
		}
		m[table[i].name] = &table[i]
	}
	return m
}()

// Verbs are the names of every verb of the table, sorted.
func Verbs() []string {
	names := make([]string, 0, len(table))
	for _, row := range table {
		names = append(names, row.name)
	}
	sort.Strings(names)
	return names
}

// policy is the table's answer for a role on a channel, whether the verb is built or not. Root is the Root channel's
// own actor: role is empty there.
func policy(role Role, name string, channel Channel) (Access, Scope, error) {
	row := byName[name]
	if row == nil {
		return None, "", fmt.Errorf("%w: %q", ErrUnknownVerb, name)
	}
	switch channel {
	case Root:
		if role != "" || !row.root {
			return None, "", ErrForbidden
		}
		return All, row.scope, nil
	case ByPerson:
	default:
		return None, "", fmt.Errorf("%w: no channel %q", ErrForbidden, channel)
	}
	access := row.roles[role]
	if role == "" || access == None {
		return None, "", ErrForbidden
	}
	return access, row.scope, nil
}

// actor is who asks, as the stores know them now: root, a person of d and the console they came through, or a service. A
// person who is not in d, or is disabled, may do nothing; so may a program that is not there, or is disabled.
func (s *Store) actor(d *directory, req Request) (Decision, error) {
	var decision Decision
	switch req.Channel {
	case Root:
		if req.Actor != (Actor{}) {
			return decision, ErrForbidden
		}
	case ByProgram:
		if req.Actor.Person != "" {
			return decision, ErrForbidden
		}
		p, err := s.program(req.Actor.Program)
		if err != nil {
			return decision, err
		}
		decision.Program = p
	default:
		// The console is checked when the request names it: darban itself checks a person again without it (--caller).
		if req.Actor.Program != "" {
			c, err := s.program(req.Actor.Program)
			if err != nil {
				return decision, err
			}
			if c.Kind != Console {
				return decision, fmt.Errorf("%w: no person signs in through a service", ErrProgramNotAllowed)
			}
			decision.Program = c
		}
		p := d.find(req.Actor.Person)
		if p == nil || p.Disabled {
			return Decision{}, ErrForbidden
		}
		decision.Person, decision.Role = p, p.Role
	}
	return decision, nil
}

// decide is the table's answer for who asks, whether the verb is built or not.
func decide(who Decision, name string, channel Channel) (Access, Scope, error) {
	if channel == ByProgram {
		return who.Program.policy(name)
	}
	if who.Program != nil {
		if err := who.Program.Allows(name); err != nil {
			return None, "", err
		}
	}
	return policy(who.Role, name, channel)
}

// check is the one check every verb goes through, before its handler: who asks, as the stores know them now, their role
// or the service's scopes and reach, the channel, and whether the verb is built.
func (s *Store) check(d *directory, req Request, name string) (Decision, error) {
	decision, err := s.actor(d, req)
	if err != nil {
		return Decision{}, err
	}
	access, scope, err := decide(decision, name, req.Channel)
	if err != nil {
		return Decision{}, err
	}
	if !built[name] {
		return Decision{}, fmt.Errorf("%w: %s comes with %s", ErrNotBuilt, name, byName[name].group)
	}
	if req.Channel == ByPerson && byName[name].recheck && !req.Rechecked {
		return Decision{}, fmt.Errorf("%w: %s needs the password again", ErrRecheck, name)
	}
	decision.Access, decision.Scope = access, scope
	return decision, nil
}

// ScopeOf is the scope a verb needs; false for a verb not in the table.
func ScopeOf(name string) (Scope, bool) {
	if row := byName[name]; row != nil {
		return row.scope, true
	}
	return "", false
}

// Built reports whether a verb of the table has a handler in the core.
func Built(name string) bool { return built[name] }

// NeedsRecheck reports whether a verb needs the password again through a console.
func NeedsRecheck(name string) bool { return byName[name] != nil && byName[name].recheck }

// Allowed are the built verbs the one who asks may use on channel, sorted: what hello and whoami list. One that needs the
// password again is among them, since it is theirs to use once they send it.
func Allowed(who Decision, channel Channel) []string {
	var names []string
	for _, row := range table {
		if _, _, err := decide(who, row.name, channel); err == nil && built[row.name] {
			names = append(names, row.name)
		}
	}
	sort.Strings(names)
	return names
}
