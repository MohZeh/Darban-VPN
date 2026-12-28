package identity

import (
	"errors"
	"sort"
	"strings"
	"testing"
)

// classes say again, apart from the table, who may use each verb of issues #110 to #134 and #148, from the issues
// and the owner's decisions. Each verb is in exactly one class.
var classes = map[string][]string{
	// Root's own, on the Root channel only.
	"root": {"persons.add_owner", "persons.reset_password", "persons.reset_2fa"},
	// Owners and operators read the persons; root too.
	"staff-read-root": {"persons.list", "persons.get"},
	// Owners only.
	"owner": {"persons.add", "persons.set_role", "persons.disable", "persons.enable", "persons.remove", "backup.download",
		"backup.download_part", "backup.set_key",
		"restore.upload_part", "restore.upload", "restore.preview", "restore.run", "restore.resume", "restore.rollback", "update.run",
		"update.rollback"},
	// Owners only, and root: the programs, and whose a user is.
	"owner-root": {"programs.list", "programs.get", "programs.add", "programs.set_access", "programs.new_key", "programs.disable",
		"programs.enable", "programs.remove", "users.assign"},
	// Owners and operators only, always: the volume, duration, start and reset setters and the group actions among them.
	"staff": {"users.add_days", "users.add_volume", "audit.list", "audit.get", "users.renew", "users.suspend",
		"users.resume", "groups.suspend", "groups.resume", "groups.add_days", "groups.add_volume", "settings.plan",
		"settings.apply", "settings.confirm", "cert.get", "settings.set", "dns.refresh", "geo.refresh", "backup.now", "backup.list",
		"update.list", "crl.fix", "users.rename", "users.set_volume", "users.set_duration", "users.set_start",
		"users.set_reset", "profiles.add", "profiles.remove", "users.delete", "plans.create", "plans.update", "plans.remove",
		"users.create", "users.addon", "sessions.end", "shares.create", "shares.end", "profiles.rename", "profiles.revoke",
		"profiles.download"},
	// Owners, operators and viewers read.
	"readers": {"status", "jobs.list", "jobs.get", "settings.pending", "settings.get", "dns.lists", "usage.server",
		"overview.addresses", "overview.attention", "overview.health", "plans.list", "plans.get", "users.expiring",
		"events.since", "sessions.list", "shares.list", "users.list", "users.get", "usage.user"},
	"everyone": {"hello", "whoami"},
	// A person's own sign-in and account.
	"self": {"auth.setup", "auth.login", "auth.logout", "account.sessions", "account.sessions_end", "account.password",
		"account.totp_enroll", "account.totp_confirm", "account.totp_disable"},
}

// rootUsers are the verbs of users, profiles and plans that root uses over SSH (G20, G23):
// darban-core users, as the menu does. profiles.download is not one: it hands out a file, and comes with G7 and G8.
var rootUsers = map[string]bool{"users.assign": true, "users.addon": true, "users.renew": true, "users.suspend": true, "users.resume": true, "users.list": true, "users.get": true, "users.create": true, "users.rename": true,
	"users.set_volume": true, "users.set_duration": true, "users.set_start": true, "users.set_reset": true,
	"profiles.rename": true, "profiles.add": true, "profiles.revoke": true, "profiles.remove": true, "users.delete": true,
	"plans.list": true, "plans.get": true, "plans.create": true, "plans.update": true, "plans.remove": true}

// rootPrograms: root manages every program over SSH (G24), as the owner does through a console.
func rootPrograms(verb string) bool { return strings.HasPrefix(verb, "programs.") }

// marks say again, apart from the table, what a service may do with each verb (#134): those it does with what it made,
// those that are about the whole server, and those it never does. Each verb is in exactly one, so a new one is decided here
// too.
var marks = map[mark][]string{
	markOwn: {"hello", "whoami", "plans.list", "plans.get", "users.list", "users.get", "users.create", "users.rename",
		"users.set_volume", "users.set_duration", "users.set_start", "users.set_reset", "users.add_days", "users.add_volume",
		"users.renew", "users.suspend", "users.resume", "users.addon", "users.expiring", "profiles.rename", "profiles.add",
		"profiles.revoke", "profiles.remove", "users.delete", "profiles.download", "shares.create", "shares.list", "shares.end", "sessions.list",
		"sessions.end", "events.since", "usage.user"},
	markWhole: {"status", "jobs.list", "jobs.get", "settings.plan", "settings.apply", "settings.confirm", "settings.pending",
		"settings.get", "settings.set", "cert.get", "dns.lists", "dns.refresh", "geo.refresh", "plans.create", "plans.update",
		"plans.remove", "audit.list", "audit.get", "backup.now", "backup.list", "update.list", "update.run", "update.rollback",
		"crl.fix", "usage.server", "overview.addresses", "overview.attention", "overview.health"},
	markNone: {"auth.setup", "auth.login", "auth.logout", "account.sessions", "account.sessions_end", "account.password",
		"account.totp_enroll", "account.totp_confirm", "account.totp_disable", "persons.list", "persons.get", "persons.add",
		"persons.set_role", "persons.disable", "persons.enable", "persons.remove", "persons.add_owner", "persons.reset_password",
		"persons.reset_2fa", "programs.list", "programs.get", "programs.add", "programs.set_access", "programs.new_key",
		"programs.disable", "programs.enable", "programs.remove", "users.assign", "groups.suspend", "groups.resume", "groups.add_days",
		"groups.add_volume", "backup.set_key", "backup.download", "backup.download_part", "restore.upload_part",
		"restore.upload", "restore.preview", "restore.run", "restore.resume", "restore.rollback"},
}

// Every verb × a service of each reach, with and without the verb's scope, and a console that asks for itself.
func TestWhatAServiceMayDo(t *testing.T) {
	named := map[string]mark{}
	for m, verbs := range marks {
		for _, verb := range verbs {
			if earlier, twice := named[verb]; twice {
				t.Errorf("%s is marked %q and %q", verb, earlier, m)
			}
			named[verb] = m
		}
	}
	if len(named) != len(table) {
		t.Errorf("%d verbs are marked here, %d are in the table", len(named), len(table))
	}
	for _, row := range table {
		m, ok := named[row.name]
		if !ok || row.service != m {
			t.Errorf("%s is marked %q in the table, and %q here (%v)", row.name, row.service, m, ok)
			continue
		}
		var others []Scope
		for _, sc := range Scopes {
			if sc != row.scope {
				others = append(others, sc)
			}
		}
		for _, c := range []struct {
			name string
			p    Program
			want Access
		}{
			{"own", Program{Kind: Service, Scopes: Scopes, Reach: ReachOwn}, map[mark]Access{markOwn: Own}[m]},
			{"all", Program{Kind: Service, Scopes: Scopes, Reach: ReachAll}, map[mark]Access{markOwn: All, markWhole: All}[m]},
			{"own with its scope alone", Program{Kind: Service, Scopes: []Scope{row.scope}, Reach: ReachOwn}, map[mark]Access{markOwn: Own}[m]},
			{"all without the scope", Program{Kind: Service, Scopes: others, Reach: ReachAll}, None},
			{"own without the scope", Program{Kind: Service, Scopes: others, Reach: ReachOwn}, None},
			{"no reach", Program{Kind: Service, Scopes: Scopes}, None},
			{"a console", Program{Kind: Console, Scopes: Scopes}, None},
			{"no kind", Program{Scopes: Scopes, Reach: ReachAll}, None},
		} {
			got, scope, err := c.p.policy(row.name)
			if got != c.want || (err == nil) != (c.want != None) || err != nil && !errors.Is(err, ErrProgramNotAllowed) ||
				err == nil && scope != row.scope {
				t.Errorf("%s, %s: got %v, %q, %v; want %v", c.name, row.name, got, scope, err, c.want)
			}
		}
	}
	if _, _, err := (&Program{Kind: Service, Scopes: Scopes, Reach: ReachAll}).policy("users.delete_all"); !errors.Is(err, ErrUnknownVerb) {
		t.Errorf("an unknown verb: %v", err)
	}
}

// want is the answer the classes give: root is the empty role.
func want(class string, role Role, verb string, ch Channel) Access {
	if ch == Root {
		if role == "" && (class == "root" || class == "staff-read-root" || class == "owner-root" || rootUsers[verb]) {
			return All
		}
		return None
	}
	if ch != ByPerson || role == "" {
		return None
	}
	in := func(roles ...Role) bool {
		for _, r := range roles {
			if r == role {
				return true
			}
		}
		return false
	}
	switch class {
	case "staff-read-root", "staff":
		if in(Owner, Operator) {
			return All
		}
	case "owner", "owner-root":
		if in(Owner) {
			return All
		}
	case "readers", "everyone", "self":
		if in(Owner, Operator, Viewer) {
			return All
		}
	}
	return None
}

func TestTheTableNamesEveryVerbOnce(t *testing.T) {
	var named []string
	seen := map[string]string{}
	for class, verbs := range classes {
		for _, verb := range verbs {
			if earlier, twice := seen[verb]; twice {
				t.Errorf("%s is in the classes %s and %s", verb, earlier, class)
			}
			seen[verb] = class
			named = append(named, verb)
		}
	}
	sort.Strings(named)
	if got := Verbs(); strings.Join(got, " ") != strings.Join(named, " ") {
		t.Errorf("the table has\n%v\nthe issues name\n%v", got, named)
	}
}

// TestEveryRoleVerbAndChannel is the table of tests of every role × verb × channel.
func TestEveryRoleVerbAndChannel(t *testing.T) {
	roles := []Role{"", Owner, Operator, Viewer, "admin"}
	channels := []Channel{Root, ByPerson, ByProgram, "web"}
	for class, verbs := range classes {
		for _, verb := range verbs {
			for _, role := range roles {
				for _, ch := range channels {
					wanted := want(class, role, verb, ch)
					got, scope, err := policy(role, verb, ch)
					if got != wanted || (err == nil) != (wanted != None) {
						t.Errorf("%s by %q on %s: got %v (%v), want %v", verb, role, ch, got, err, wanted)
					}
					if err == nil && scope == "" {
						t.Errorf("%s has no scope", verb)
					}
				}
			}
		}
	}
}

// The owner's rules, each said once more on its own.
func TestRulesOfTheTable(t *testing.T) {
	// Sign-in and the account are for every person, and each acts on the caller alone, whatever the role.
	self := func(name string) bool {
		return strings.HasPrefix(name, "auth.") || strings.HasPrefix(name, "account.")
	}
	for _, row := range table {
		for role, access := range row.roles {
			if access != All {
				t.Errorf("%s gives %s %v: a role reaches every object or none", row.name, role, access)
			}
			if role == Viewer && row.scope != ScopeRead && !self(row.name) {
				t.Errorf("a viewer only reads, and %s is of the scope %s", row.name, row.scope)
			}
			if role != Owner && (strings.HasPrefix(row.name, "programs.") || row.name == "users.assign") {
				t.Errorf("only an owner manages programs, not %s through %s", role, row.name)
			}
			if role != Owner && strings.HasPrefix(row.name, "persons.") && row.scope != ScopeRead {
				t.Errorf("only an owner changes persons and roles, not %s through %s", role, row.name)
			}
			if role != Owner && role != Operator &&
				(strings.HasPrefix(row.name, "groups.") || strings.HasPrefix(row.name, "users.set_") ||
					row.name == "users.add_days" || row.name == "users.add_volume") {
				t.Errorf("%s is for owners and operators only, not %s", row.name, role)
			}
		}
		if row.root && !strings.HasPrefix(row.name, "persons.") && !rootUsers[row.name] && !rootPrograms(row.name) {
			t.Errorf("root's commands over SSH are the persons', the programs' and the users', not %s", row.name)
		}
	}
	// The password again, with the current code when TOTP is on, for exactly these (#126); every other verb needs
	// only the session.
	rechecked := []string{}
	for _, row := range table {
		if row.recheck {
			rechecked = append(rechecked, row.name)
		}
	}
	sort.Strings(rechecked)
	if got, want := strings.Join(rechecked, " "), "account.password account.totp_disable account.totp_enroll "+
		"backup.set_key persons.add persons.enable persons.remove persons.set_role programs.add programs.new_key programs.remove "+
		"programs.set_access restore.run"; got != want {
		t.Errorf("the verbs that need the password again are %q, want %q", got, want)
	}
	if _, _, err := policy(Owner, "persons.set_role", ByPerson); err != nil {
		t.Errorf("an owner sets a role through a console: %v", err)
	}
	for _, role := range []Role{Operator, Viewer, ""} {
		for _, ch := range []Channel{ByPerson, Root} {
			if _, _, err := policy(role, "persons.set_role", ch); err == nil {
				t.Errorf("%q sets a role on %s", role, ch)
			}
		}
	}
}

func TestUnknownVerbAndChannel(t *testing.T) {
	if _, _, err := policy(Owner, "users.delete_all", ByPerson); !errors.Is(err, ErrUnknownVerb) {
		t.Errorf("an unknown verb: %v", err)
	}
	if _, _, err := policy(Owner, "whoami", "ssh"); !errors.Is(err, ErrForbidden) {
		t.Errorf("an unknown channel: %v", err)
	}
}
