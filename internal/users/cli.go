package users

import (
	"errors"
	"flag"
	"fmt"
	"io"
	"net/netip"
	"os"
	"strconv"
	"strings"

	"github.com/MohZeh/Darban-VPN/v2/internal/identity"
	"github.com/MohZeh/Darban-VPN/v2/internal/ledger"
	"github.com/MohZeh/Darban-VPN/v2/internal/programs"
	"github.com/MohZeh/Darban-VPN/v2/internal/records"
	"github.com/MohZeh/Darban-VPN/v2/internal/usage"
)

// Usage is the part of darban-core's usage about users.
const Usage = `
darban-core users COMMAND --dir DIR --identity FILE [options]: the users, their profiles and the plans, for root on
this server. DIR is the users' folder, FILE the identity directory. "-" stands for an empty field.
  migrate --pki DIR --ledger DIR --server-serial HEX
           makes each client of the CA that no user holds a user with one profile; prints "made" when it made the
           store, then "adopted PROFILE USER", "revoked PROFILE", "damaged CLIENT", "unlisted PROFILE USER
           foreign|unsure" and "valid PROFILE USER" for each, as ca-check has it. Run again, it makes the users follow the CA: a valid certificate
           without a user gets one, and a profile the CA has revoked is recorded as revoked. The caller holds the CA lock
  ca-seen --pki DIR --server-serial HEX
           prints "same" when the CA's database is the one the last migrate went by, else "changed"; reads no user
  ca-check --pki DIR --server-serial HEX [--id USER]
           where the users, or one user, are not what the CA says; writes nothing. Prints "missing CLIENT" for a valid
           certificate no user holds, "revoked PROFILE USER" for an active profile the CA has revoked, and "unlisted PROFILE
           USER foreign|unsure" for one the CA's database does not have: foreign when its record names another CA, so it
           cannot connect, unsure when it may; and "valid PROFILE USER" for a revoked or removed profile whose certificate
           is valid in the CA, so it may connect
  merge-check --backup DIR
           prints "clash PROFILE USER OTHER" for each profile that a restore of the users in DIR would leave held by
           two users: USER holds it here (or came first in DIR), OTHER is the user of DIR that holds it too. Writes nothing
  list [--search TEXT] [--status active|suspended] [--program ID] [--page N] [--per-page N] [--shares DIR]
           prints "user ID STATUS PROFILES NAME" for each user of the page, and after it "program USER PROGRAM" when the
           user belongs to a service, also one that was removed, and "time USER waiting|running|ended ENDS" when the user
           has a duration, ENDS being "-" while it waits for the first connection, and "usage USER USED LEFT STATE RESETS" when it
           has a volume limit: the bytes used and left, STATE open, used_up or unread (its usage cannot be read, and both
           are "-"), and when the count starts again, "-" for never; then "page N PAGES TOTAL", then
           "damaged ID" for each user whose file cannot be read; TEXT is a user's ID, part of a name, a profile's
           ID, or the ID of a share of the files kept in DIR
  active --program ID
           prints "active N": how many active users the program has, as its max_users counts them; it fails when a
           user's file cannot be read, since nobody can tell then
  get --id USER
           prints "user ID STATUS PLAN VOLUME RESET DURATION START STARTED VERSION NAME", then
           "program USER PROGRAM", "time USER STATE ENDS" and "usage USER USED LEFT STATE RESETS" as list does, the last also
           without a volume limit (LEFT is "-" then), then "renewal USER TIME fresh|add DAYS BYTES NOW" when the user was
           renewed: the days and the bytes that were carried over, and how many of those bytes count now, then
           "profile ID STATUS CA_ID NAME" for each profile that is not removed
  create --name NAME [--plan PLAN] [--bytes N] [--days N] [--reset R] [--start S] [--profile CN --ledger DIR]
         [--profile-name NAME] [--caller CALLER] [--reference TEXT [--digest HEX]]
           a user, with the profile of a certificate issued already, whose CA its record names; prints "user ID".
           --bytes, --days, --reset (never|30d) and --start (first|created) win over the plan's values. CALLER is
           who asked, checked again here as the machine interface checked them: root (the default), person:ID
           or program:ID. TEXT makes the request act once: asked again with the same values it prints "again USER"
           and makes nothing, and with other values, or by another request, it is refused. HEX is the digest of the
           whole request, for the machine interface, which adds the further profiles with commands of their own
  rename --id USER --name NAME
  set-volume --id USER --bytes N [--caller CALLER] [--if-version N]
                                             0 is no limit
  set-duration --id USER --days N [--caller CALLER] [--if-version N]
                                             0 is no limit
  create-check --name NAME [the options of create but --profile and --ledger]
           runs every check of create, and writes nothing: a refusal as create would give it, no output, or
           "again USER" when the reference made that user before
  add-volume --id USER --bytes N [--reference TEXT] [--caller CALLER]
                                             N more bytes, on the volume as it is when the store is locked
  add-days --id USER --days N [--reference TEXT] [--caller CALLER]
                                             N more days; both refuse a user with no limit to add to
           each prints "user ID VERSION", then "limit volume|duration NEW", also when the reference was used for it
           before, and nothing is added then
  renew --id USER --default-remaining fresh|add [--plan PLAN] [--bytes N] [--days N] [--reset R] [--start S]
        [--remaining fresh|add] [--reference TEXT] [--caller CALLER] [--if-version N]
           new days and a new volume, and the count of the volume begins anew. A base plan, or both --bytes and --days; those,
           --reset (never|30d) and --start (first|created: now) win over the plan's values. What is left of the days and the
           volume is lost with fresh and added with add; --default-remaining is the server's setting, for a request that does not
           say. Prints "user ID VERSION", then "limit volume|duration NEW" and the line "renewal" of get, also when the reference
           was used for it before, and nothing is changed then
  addon-check --id USER --plan PLAN [--reference TEXT] [--caller CALLER]
           runs every check of addon, and writes nothing: prints "name NAME" for each profile the add-on gives, or
           "again USER" when the reference was used for it before
  addon --id USER --plan PLAN [--reference TEXT] [--caller CALLER] [--certs CN,CN... --names NAME,NAME... --ledger DIR]
           the add-on plan on the user: its volume and days added to the user's, and its profiles, the certificates
           issued for it, as many as it gives, with the names addon-check gave; prints "user ID VERSION", "limit volume
           BYTES" and "limit duration DAYS"
  set-start --id USER --start first|created|EPOCH [--caller CALLER] [--if-version N]
  set-reset --id USER --reset never|30d [--caller CALLER] [--if-version N]
           with --if-version each of the four refuses a user who is not at that version
  assign --id USER [--program ID]
           gives the user to the service ID, or without one to the server; prints "user ID VERSION"
  profile-name --id USER [--name NAME] [--caller CALLER]
           prints "name NAME": the name profile-add would give one more profile now, NAME or the next of P1, P2...,
           or refuses as it would; asked before the certificate is issued
  profile-add --id USER --profile CN --ledger DIR [--name NAME] [--caller CALLER]
  profile-rename [--id USER] --profile CN --name NAME
  profile-revoke [--id USER] --profile CN    after the engine revoked its certificate
  profile-remove [--id USER] --profile CN
  suspend --id USER, resume --id USER
           each prints "user ID VERSION"; a user's change of status is the same again, and changes nothing
  delete-check --id USER --pki DIR --server-serial HEX [--server-ca FILE] [--caller CALLER] [--if-version N]
           what must happen before the user can be deleted; writes nothing. Prints "user ID NAME", then "profile CN" for every
           profile, revoked and removed ones too, "revoke CN" for each whose certificate is valid in the CA, and "blocked CN
           lost|other_ca|unmanaged NAME" for each that may still connect and cannot be revoked here: the CA's database does
           not have it, it is of another CA that FILE, the CA file of server.conf, holds, or this tool cannot manage it. With
           no FILE, or one that cannot be read, every CA counts as accepted. The caller holds the CA lock
  delete --id USER --pki DIR --server-serial HEX [--server-ca FILE] [--caller CALLER]
           removes the user, once their certificates are revoked and the CRL is published; refused while one may still connect.
           Prints "deleted ID USED PROFILES NAME": the bytes that counted in the period, "-" when they cannot be read, and how
           many profiles there were. Of the usage only the bytes of the last 24 hours stay, of nobody
  forget-usage
           removes what stayed of the usage of the users who are gone, once it is older than 24 hours; prints "forgotten N"
           when there was any
  denied [--list FILE] [--pki DIR] [--watch DIR --asked CS]
           one "denied CN" for each active profile of a user who is suspended, whose time is up or whose volume is used up:
           what the connection script refuses, and with --pki also for each profile that was revoked or removed and that the CA's database
           does not have, unless it is another CA's; then "ended USER ENDS" and "over CN USER" for each user whose time is up and each of their
           active profiles, "waiting CN" for each active profile of a user whose days wait for the first connection, and
           "limited N", how many users have a duration, "ahead USER STARTED NAME" for each user whose days began more than 5
           minutes from now by a clock that was ahead, never by a date someone set, and "damaged USER" for each user whose
           file cannot be read. With
           --list, the names FILE refuses now and no user who can be read holds stay denied while there is such a user.
           "used_up USER VOLUME" and "full CN USER" are the same as ended and over, for each user whose volume is used up,
           "metered N" is how many have a volume limit, and "unread USER" is one of them whose usage cannot be read: what FILE
           refuses of theirs stays denied.
           With --watch, reads what OpenVPN said of the open connections on standard input, lines as of count, asked for CS
           hundredths of a second after boot, and writes the file of darban-core watch in DIR from them; "watched N" is how
           many users it names
  count [--meter FILE]
           reads what the sessions moved on standard input, a line "open|ended CN START RECEIVED SENT [ADDRESS]" each: a
           connection that OpenVPN lists now, or one that its event says ended, with its start in seconds since 1970, its bytes,
           and its address in the tunnel or "-". Adds to the
           usage of the users what is above the numbers it knows of each session. A line of an end with "-" has nothing to
           count. Prints "later N WHY" for a line, counted from 1, that could not be counted now, and "odd N WHY" for the end of
           a session that cannot be true, which is never counted.
           One more line, "meter all|some JSON", is what "nft -j list table ip darban_volume" printed: with FILE, which only
           this command writes, an end then gets what OpenVPN did not say of it. "all" is that every open connection is among
           the lines
  connected --uptime CS [--watch DIR]
           reads the connections OpenVPN accepted on standard input, a line "CN CS US [ADDRESS]" each: the hundredths of a second
           since boot, the wall clock in microseconds, and the address in the tunnel or "-"; or "CN" alone for a profile that is connected now. CS is the
           time since boot now. Records the first connection of each user whose days wait for it, and prints
           "started USER EPOCH" for each. Nobody else is written. With --watch, the connections of users with a volume limit
           join the file of darban-core watch in DIR, and "watched" says that there were such
  servable --profile CN
           whether the profile may be handed out now (H4): refused when its user holds it suspended, past their
           time, or the profile is not active; a certificate no user holds is the CA's to decide. Prints
           "until EPOCH" when the user's time has an end, so nothing handed out lasts longer
  plan-list
           prints "plan ID KIND VOLUME DURATION RESET START PROFILES NAME" for each plan
  plan-get --plan ID
  plan-create --name NAME --kind base|addon [--bytes N] [--days N] [--reset R] [--start first|created] [--profiles N]
  plan-update --plan ID --name NAME --kind base|addon [the same values]
           each prints the plan's line
  plan-remove --plan ID
A store or a record that cannot be read is "ERROR: damaged: PATH: REASON" with exit status 3, and is left as it was.
A refusal by the rules (no such user, a name with a control character, a profile another user holds, no store before
migrate, ...) is "REFUSED: REASON" with exit status 4. Other errors exit 1.
`

var errUsage = errors.New("usage")

// Run is darban-core users.
func Run(args []string, stdin io.Reader, stdout, stderr io.Writer) int {
	err := run(args, stdin, stdout)
	switch {
	case err == nil:
		return 0
	case errors.Is(err, errUsage):
		fmt.Fprint(stderr, Usage)
		return 2
	case errors.Is(err, ledger.ErrDamaged):
		fmt.Fprintf(stderr, "ERROR: %s\n", err)
		return 3
	case refusal(err):
		fmt.Fprintf(stderr, "REFUSED: %s\n", err)
		return 4
	}
	fmt.Fprintf(stderr, "ERROR: %s\n", err)
	return 1
}

func refusal(err error) bool {
	for _, e := range []error{identity.ErrForbidden, identity.ErrNotFound, identity.ErrInvalid, identity.ErrNotBuilt,
		identity.ErrConflict, identity.ErrUnknownVerb, identity.ErrProgramRefused, identity.ErrProgramNotAllowed, ErrInUse, ErrNoStore, ErrNotServable, ErrEnded, ErrUsedUp,
		ErrUserLimit, ErrReferenceUsed, ErrUnread} {
		if errors.Is(err, e) {
			return true
		}
	}
	return false
}

// commands are the options each command takes besides --dir and --identity: those it needs, then those it may have.
var commands = map[string][2][]string{
	"migrate":      {{"pki", "ledger", "server-serial"}, nil},
	"ca-seen":      {{"pki", "server-serial"}, nil},
	"ca-check":     {{"pki", "server-serial"}, {"id"}},
	"merge-check":  {{"backup"}, nil},
	"list":         {nil, {"search", "status", "program", "page", "per-page", "shares"}},
	"active":       {{"program"}, nil},
	"get":          {{"id"}, nil},
	"create":       {{"name"}, {"plan", "profile", "ledger", "bytes", "days", "reset", "start", "profile-name", "caller", "reference", "digest"}},
	"create-check": {{"name"}, {"plan", "bytes", "days", "reset", "start", "profile-name", "caller", "reference", "digest"}},
	"add-volume":   {{"id", "bytes"}, {"caller", "reference"}},
	"addon-check":  {{"id", "plan"}, {"caller", "reference"}},
	"addon":        {{"id", "plan"}, {"caller", "reference", "certs", "names", "ledger"}},
	"add-days":     {{"id", "days"}, {"caller", "reference"}},
	"renew": {{"id", "default-remaining"}, {"plan", "bytes", "days", "reset", "start", "remaining", "reference", "caller",
		"if-version"}},
	"assign":         {{"id"}, {"program"}},
	"rename":         {{"id", "name"}, nil},
	"set-volume":     {{"id", "bytes"}, {"caller", "if-version"}},
	"set-duration":   {{"id", "days"}, {"caller", "if-version"}},
	"set-start":      {{"id", "start"}, {"caller", "if-version"}},
	"set-reset":      {{"id", "reset"}, {"caller", "if-version"}},
	"profile-name":   {{"id"}, {"name", "caller"}},
	"profile-add":    {{"id", "profile", "ledger"}, {"name", "caller"}},
	"profile-rename": {{"profile", "name"}, {"id"}},
	"profile-revoke": {{"profile"}, {"id"}},
	"profile-remove": {{"profile"}, {"id"}},
	"servable":       {{"profile"}, nil},
	"suspend":        {{"id"}, nil},
	"resume":         {{"id"}, nil},
	"delete-check":   {{"id", "pki", "server-serial"}, {"server-ca", "caller", "if-version"}},
	"delete":         {{"id", "pki", "server-serial"}, {"server-ca", "caller"}},
	"forget-usage":   {nil, nil},
	"denied":         {nil, {"list", "pki", "watch", "asked"}},
	"connected":      {{"uptime"}, {"watch"}},
	"count":          {nil, {"meter"}},
	"plan-list":      {nil, nil},
	"plan-get":       {{"plan"}, nil},
	"plan-create":    {{"name", "kind"}, {"bytes", "days", "reset", "start", "profiles"}},
	"plan-update":    {{"plan", "name", "kind"}, {"bytes", "days", "reset", "start", "profiles"}},
	"plan-remove":    {{"plan"}, nil},
}

var optionNames = []string{"dir", "identity", "backup", "pki", "ledger", "server-serial", "search", "status", "page", "per-page",
	"shares", "id", "name", "plan", "profile", "bytes", "days", "start", "reset", "kind", "profiles",
	"profile-name", "caller", "certs", "names", "program", "reference", "digest", "if-version", "uptime", "list", "meter", "watch", "asked",
	"remaining", "default-remaining", "server-ca"}

func run(args []string, stdin io.Reader, stdout io.Writer) error {
	if len(args) == 0 {
		return errUsage
	}
	spec, ok := commands[args[0]]
	if !ok {
		return errUsage
	}
	flags := flag.NewFlagSet("users", flag.ContinueOnError)
	flags.SetOutput(io.Discard)
	opt := map[string]*string{}
	for _, name := range optionNames {
		opt[name] = flags.String(name, "", "")
	}
	if err := flags.Parse(args[1:]); err != nil || flags.NArg() != 0 {
		return errUsage
	}
	given := map[string]bool{}
	flags.Visit(func(f *flag.Flag) { given[f.Name] = true })
	allowed := map[string]bool{"dir": true, "identity": true}
	for _, n := range append([]string{"dir", "identity"}, spec[0]...) {
		if !given[n] || *opt[n] == "" {
			return errUsage
		}
	}
	for _, n := range append(append([]string{}, spec[0]...), spec[1]...) {
		allowed[n] = true
	}
	for n := range given {
		if !allowed[n] {
			return errUsage
		}
	}
	o := func(n string) string { return *opt[n] }
	store := &Store{Dir: o("dir"), Identity: &identity.Store{Path: o("identity")}, Shares: o("shares")}
	// The programs are kept beside the identity directory: --caller program:ID is one of them.
	programs.Open(store.Identity)
	root := identity.Request{Channel: identity.Root}
	// A reference that came out empty is no request without one.
	if given["reference"] && o("reference") == "" {
		return errUsage
	}
	by := root
	if given["caller"] {
		var err error
		if by, err = caller(o("caller")); err != nil {
			return err
		}
	}
	if given["if-version"] {
		version, err := strconv.ParseUint(o("if-version"), 10, 64)
		if err != nil || version == 0 {
			return errUsage
		}
		store = store.At(version)
	}
	w := records.NewWriter(stdout)
	changedUser := func(u UserView, err error) error {
		if err == nil {
			w.Write("user", u.ID, strconv.FormatUint(u.Version, 10))
		}
		return err
	}
	belongs := func(u UserView) {
		if u.Program != "" {
			w.Write("program", u.ID, u.Program)
		}
	}
	// The state of the user's days, for a person to read.
	days := func(u UserView) {
		if state := store.TimeState(u); state != "" {
			ends := "-"
			if u.Ends > 0 {
				ends = strconv.FormatInt(u.Ends, 10)
			}
			w.Write("time", u.ID, state, ends)
		}
	}
	// What the user has used, for a person to read.
	used := func(u UserView) {
		show := func(n *uint64) string {
			if n == nil {
				return "-"
			}
			return strconv.FormatUint(*n, 10)
		}
		state, resets := "open", "-"
		switch {
		case u.Used == nil:
			state = "unread"
		case u.UsedUp:
			state = "used_up"
		}
		if u.Resets > 0 {
			resets = strconv.FormatInt(u.Resets, 10)
		}
		w.Write("usage", u.ID, show(u.Used), show(u.Left), state, resets)
	}
	renewed := func(u UserView) {
		if r := u.Renewal; r != nil {
			w.Write("renewal", u.ID, strconv.FormatInt(r.Time, 10), r.Remaining, strconv.Itoa(r.Days), strconv.FormatUint(r.Volume, 10),
				strconv.FormatUint(u.Carried, 10))
		}
	}
	unlisted := func(all []Unlisted) {
		for _, p := range all {
			kind := "unsure"
			if p.Foreign {
				kind = "foreign"
			}
			w.Write("unlisted", p.Profile, p.User, kind)
		}
	}
	valid := func(all []Held) {
		for _, p := range all {
			w.Write("valid", p.Profile, p.User)
		}
	}
	var err error
	switch args[0] {
	case "ca-seen":
		var same bool
		if same, err = store.Follows(Sources{PKI: o("pki"), ServerSerial: o("server-serial")}); err != nil {
			return err
		}
		if same {
			w.Write("same")
		} else {
			w.Write("changed")
		}
	case "ca-check":
		var d Differences
		if d, err = store.Check(Sources{PKI: o("pki"), ServerSerial: o("server-serial")}, o("id")); err != nil {
			return err
		}
		for _, cn := range d.Missing {
			w.Write("missing", cn)
		}
		for _, p := range d.Revoked {
			w.Write("revoked", p.Profile, p.User)
		}
		unlisted(d.Unlisted)
		valid(d.Valid)
	case "migrate":
		var m Migration
		if m, err = store.Migrate(root, Sources{PKI: o("pki"), Ledger: o("ledger"), ServerSerial: o("server-serial")}); err != nil {
			return err
		}
		if m.Made {
			w.Write("made")
		}
		for _, a := range m.Adopted {
			w.Write("adopted", a.Profile, a.User)
		}
		for _, p := range m.Revoked {
			w.Write("revoked", p)
		}
		for _, c := range m.Damaged {
			w.Write("damaged", c)
		}
		unlisted(m.Unlisted)
		valid(m.Valid)
	case "delete-check":
		var d Deletion
		if d, err = store.CheckDelete(by, o("id"), DeleteSources{PKI: o("pki"), ServerSerial: o("server-serial"), ServerCA: o("server-ca")}); err != nil {
			return err
		}
		w.Write("user", d.ID, d.Name)
		for _, p := range d.Profiles {
			w.Write("profile", p)
		}
		for _, p := range d.Revoke {
			w.Write("revoke", p)
		}
		for _, b := range d.Blocked {
			w.Write("blocked", b.Profile, b.Why, b.Name)
		}
	case "delete":
		var d Deleted
		if d, err = store.Delete(by, o("id"), DeleteSources{PKI: o("pki"), ServerSerial: o("server-serial"), ServerCA: o("server-ca")}); err != nil {
			return err
		}
		used := "-"
		if d.Used != nil {
			used = strconv.FormatUint(*d.Used, 10)
		}
		w.Write("deleted", d.ID, used, strconv.Itoa(d.Profiles), d.Name)
	case "forget-usage":
		var n int
		if n, err = store.ForgetUsage(root); n > 0 {
			w.Write("forgotten", strconv.Itoa(n))
		}
		if err != nil {
			return err
		}
	case "merge-check":
		var clashes []Clash
		if clashes, err = store.MergeClashes(o("backup")); err != nil {
			return err
		}
		for _, c := range clashes {
			w.Write("clash", c.Profile, c.Live, c.Backup)
		}
	case "list":
		q := Query{Search: o("search"), Status: o("status"), Program: o("program"), Page: 1}
		if given["page"] {
			if q.Page, err = number(o("page")); err != nil {
				return err
			}
		}
		if given["per-page"] {
			if q.PerPage, err = number(o("per-page")); err != nil {
				return err
			}
		}
		var page Page
		if page, err = store.List(root, q); err != nil {
			return err
		}
		for _, u := range page.Users {
			w.Write("user", u.ID, u.Status, strconv.Itoa(len(u.Profiles)), u.Name)
			belongs(u)
			days(u)
			if u.Volume > 0 {
				used(u)
			}
		}
		w.Write("page", strconv.Itoa(page.Page), strconv.Itoa(page.Pages), strconv.Itoa(page.Total))
		for _, id := range page.Damaged {
			w.Write("damaged", id)
		}
	case "active":
		// How many active users a service has, as its cap counts them (#134): for the Programs screen of root.
		if !identity.ValidID(o("program")) {
			return fmt.Errorf("%w: a program is 32 hexadecimal digits", identity.ErrInvalid)
		}
		var n int
		if n, err = store.Active(o("program")); err != nil {
			return err
		}
		w.Write("active", strconv.Itoa(n))
	case "get":
		var u UserView
		if u, err = store.Get(root, o("id")); err != nil {
			return err
		}
		w.Write("user", u.ID, u.Status, dash(u.Plan), strconv.FormatUint(u.Volume, 10), u.Reset,
			strconv.Itoa(u.Duration), u.Start, strconv.FormatInt(u.Started, 10), strconv.FormatUint(u.Version, 10), u.Name)
		belongs(u)
		days(u)
		used(u)
		renewed(u)
		for _, p := range u.Profiles {
			w.Write("profile", p.ID, p.Status, dash(p.CAID()), p.Name)
		}
	case "renew":
		in := Renew{Plan: o("plan"), Reset: o("reset"), Start: o("start"), Remaining: o("remaining"), Default: o("default-remaining")}
		if in.Volume, in.Duration, err = limitsGiven(o, given); err != nil {
			return err
		}
		var u UserView
		if u, err = store.Renew(by, o("id"), in, o("reference")); err != nil {
			return err
		}
		w.Write("user", u.ID, strconv.FormatUint(u.Version, 10))
		w.Write("limit", "volume", strconv.FormatUint(u.Volume, 10))
		w.Write("limit", "duration", strconv.Itoa(u.Duration))
		renewed(u)
	case "create", "create-check":
		in := NewUser{Name: o("name"), Plan: o("plan"), Reset: o("reset"), Start: o("start"), Reference: o("reference"),
			Digest: o("digest"), ProfileName: o("profile-name")}
		if given["digest"] && (!given["reference"] || !digestText.MatchString(o("digest"))) {
			return errUsage
		}
		if in.Volume, in.Duration, err = limitsGiven(o, given); err != nil {
			return err
		}
		if given["profile"] != given["ledger"] {
			return errUsage
		}
		if given["profile-name"] && !ValidName(o("profile-name")) {
			return fmt.Errorf("%w: not a name for a profile", identity.ErrInvalid)
		}
		if given["profile"] {
			p, err := newProfile(o("ledger"), o("profile"), o("profile-name"))
			if err != nil {
				return err
			}
			in.Profiles = []NewProfile{p}
		}
		if args[0] == "create-check" {
			var again string
			if again, err = store.CheckCreate(by, in); err == nil && again != "" {
				w.Write("again", again)
			}
			break
		}
		var u UserView
		if u, err = store.Create(by, in); err != nil {
			return err
		}
		w.Write("user", u.ID)
	case "rename":
		err = changedUser(store.Rename(root, o("id"), o("name")))
	case "set-volume":
		var bytes uint64
		if bytes, err = strconv.ParseUint(o("bytes"), 10, 64); err != nil {
			return fmt.Errorf("%w: not a number of bytes: %q", identity.ErrInvalid, o("bytes"))
		}
		err = changedUser(store.SetVolume(by, o("id"), bytes))
	case "add-volume":
		var bytes uint64
		if bytes, err = strconv.ParseUint(o("bytes"), 10, 64); err != nil {
			return fmt.Errorf("%w: not a number of bytes: %q", identity.ErrInvalid, o("bytes"))
		}
		var u UserView
		if u, err = store.AddVolume(by, o("id"), bytes, o("reference")); err != nil {
			return err
		}
		w.Write("user", u.ID, strconv.FormatUint(u.Version, 10))
		w.Write("limit", "volume", strconv.FormatUint(u.Volume, 10))
	case "addon-check", "addon":
		if args[0] == "addon-check" {
			var names []string
			var again bool
			if names, again, err = store.AddonCheck(by, o("id"), o("plan"), o("reference")); err != nil {
				return err
			}
			if again {
				w.Write("again", o("id"))
			}
			for _, n := range names {
				w.Write("name", n)
			}
			break
		}
		var profiles []NewProfile
		if given["certs"] || given["names"] {
			certs, names := strings.Split(o("certs"), ","), strings.Split(o("names"), ",")
			if !given["certs"] || !given["names"] || !given["ledger"] || len(certs) != len(names) {
				return errUsage
			}
			for i, cn := range certs {
				p, err := newProfile(o("ledger"), cn, names[i])
				if err != nil {
					return err
				}
				profiles = append(profiles, p)
			}
		}
		var u UserView
		if u, err = store.Addon(by, o("id"), o("plan"), profiles, o("reference")); err != nil {
			return err
		}
		w.Write("user", u.ID, strconv.FormatUint(u.Version, 10))
		w.Write("limit", "volume", strconv.FormatUint(u.Volume, 10))
		w.Write("limit", "duration", strconv.Itoa(u.Duration))
	case "add-days":
		var days int
		if days, err = number(o("days")); err != nil {
			return err
		}
		var u UserView
		if u, err = store.AddDays(by, o("id"), days, o("reference")); err != nil {
			return err
		}
		w.Write("user", u.ID, strconv.FormatUint(u.Version, 10))
		w.Write("limit", "duration", strconv.Itoa(u.Duration))
	case "set-duration":
		var days int
		if days, err = number(o("days")); err != nil {
			return err
		}
		err = changedUser(store.SetDuration(by, o("id"), days))
	case "set-start":
		start, at := o("start"), int64(0)
		if start != StartFirst && start != StartCreated {
			if at, err = strconv.ParseInt(start, 10, 64); err != nil {
				return fmt.Errorf("%w: %q is not a start", identity.ErrInvalid, start)
			}
			start = StartAt
		}
		err = changedUser(store.SetStart(by, o("id"), start, at))
	case "set-reset":
		err = changedUser(store.SetReset(by, o("id"), o("reset")))
	case "assign":
		err = changedUser(store.Assign(root, o("id"), o("program")))
	case "profile-name":
		var name string
		if name, err = store.ProfileName(by, o("id"), o("name")); err != nil {
			return err
		}
		w.Write("name", name)
	case "profile-add":
		p, err := newProfile(o("ledger"), o("profile"), o("name"))
		if err != nil {
			return err
		}
		err = changedUser(store.AddProfile(by, o("id"), p))
		if err != nil {
			return err
		}
	case "profile-rename":
		err = changedUser(store.RenameProfile(root, o("id"), o("profile"), o("name")))
	case "profile-revoke":
		err = changedUser(store.RevokeProfile(root, o("id"), o("profile")))
	case "profile-remove":
		err = changedUser(store.RemoveProfile(root, o("id"), o("profile")))
	case "servable":
		var u *User
		if u, err = store.Servable(o("profile")); err != nil {
			return err
		}
		if u != nil && u.Ends() > 0 {
			w.Write("until", strconv.FormatInt(u.Ends(), 10))
		}
	case "suspend":
		err = changedUser(store.Suspend(root, o("id")))
	case "resume":
		err = changedUser(store.Resume(root, o("id")))
	case "denied":
		refusals := Refusals{List: o("list"), PKI: o("pki")}
		if given["watch"] != given["asked"] {
			return errUsage
		}
		if given["watch"] {
			asked, convErr := strconv.ParseInt(o("asked"), 10, 64)
			if convErr != nil || asked < 0 {
				return errUsage
			}
			open, _, _, readErr := readTraffic(stdin)
			if readErr != nil {
				return readErr
			}
			refusals.Watch = &Watch{Dir: o("watch"), Asked: asked, Open: open}
		}
		var l Limits
		if l, err = store.Limits(refusals); err != nil {
			return err
		}
		for _, cn := range l.Denied {
			w.Write("denied", cn)
		}
		for _, u := range l.Over {
			w.Write("ended", u.ID, strconv.FormatInt(u.Ends, 10))
			for _, cn := range u.Profiles {
				w.Write("over", cn, u.ID)
			}
		}
		for _, cn := range l.Waiting {
			w.Write("waiting", cn)
		}
		if l.Limited > 0 {
			w.Write("limited", strconv.Itoa(l.Limited))
		}
		for _, u := range l.Ahead {
			w.Write("ahead", u.ID, strconv.FormatInt(u.Started, 10), u.Name)
		}
		for _, id := range l.Damaged {
			w.Write("damaged", id)
		}
		for _, u := range l.Full {
			w.Write("used_up", u.ID, strconv.FormatUint(u.Volume, 10))
			for _, cn := range u.Profiles {
				w.Write("full", cn, u.ID)
			}
		}
		if l.Metered > 0 {
			w.Write("metered", strconv.Itoa(l.Metered))
		}
		for _, id := range l.Unread {
			w.Write("unread", id)
		}
		if l.Watched > 0 {
			w.Write("watched", strconv.Itoa(l.Watched))
		}
	case "count":
		boot, readErr := os.ReadFile("/proc/sys/kernel/random/boot_id")
		if readErr != nil {
			return readErr
		}
		seen, lines, reading, readErr := readTraffic(stdin)
		if readErr != nil {
			return readErr
		}
		if o("meter") == "" {
			reading = nil
		} else if reading != nil {
			reading.Path = o("meter")
		}
		counted, countErr := store.Count(strings.TrimSpace(string(boot)), seen, reading)
		if countErr != nil {
			return countErr
		}
		for i, c := range counted {
			switch {
			case c.Later != "":
				w.Write("later", strconv.Itoa(lines[i]), c.Later)
			case c.Odd != "":
				w.Write("odd", strconv.Itoa(lines[i]), c.Odd)
			}
		}
	case "connected":
		up, convErr := strconv.ParseInt(o("uptime"), 10, 64)
		if convErr != nil || up < 0 {
			return errUsage
		}
		seen, readErr := readSeen(stdin)
		if readErr != nil {
			return readErr
		}
		started, watched, recordErr := store.Connected(up, seen, o("watch"))
		for _, u := range started {
			w.Write("started", u.ID, strconv.FormatInt(u.At, 10))
		}
		if watched {
			w.Write("watched")
		}
		// What was recorded is said also when another user could not be.
		if err := w.Flush(); err != nil {
			return err
		}
		return recordErr
	case "plan-list":
		var plans []Plan
		if plans, err = store.Plans(root); err != nil {
			return err
		}
		for _, p := range plans {
			writePlan(w, p)
		}
	case "plan-get":
		var p Plan
		if p, err = store.GetPlan(root, o("plan")); err != nil {
			return err
		}
		writePlan(w, p)
	case "plan-create", "plan-update":
		v, err := planValues(o, given)
		if err != nil {
			return err
		}
		var p Plan
		if args[0] == "plan-create" {
			p, err = store.CreatePlan(root, v)
		} else {
			p, err = store.UpdatePlan(root, o("plan"), v)
		}
		if err != nil {
			return err
		}
		writePlan(w, p)
	case "plan-remove":
		err = store.RemovePlan(root, o("plan"))
	}
	if err != nil {
		return err
	}
	return w.Flush()
}

// maxSeen is the most bytes of connections one call reads: far more than the queue of the events holds.
const maxSeen = 4 << 20

// readSeen reads the lines of connected, strictly.
func readSeen(r io.Reader) ([]Seen, error) {
	data, err := io.ReadAll(io.LimitReader(r, maxSeen+1))
	if err != nil {
		return nil, err
	}
	if len(data) > maxSeen {
		return nil, errors.New("too many connections at once")
	}
	var out []Seen
	for _, line := range strings.Split(strings.TrimSuffix(string(data), "\n"), "\n") {
		if line == "" {
			continue
		}
		f := strings.Split(line, " ")
		if len(f) == 3 {
			f = append(f, "-")
		}
		if !ledger.ValidID(f[0]) || len(f) != 1 && len(f) != 4 {
			return nil, fmt.Errorf("%w: not a connection", identity.ErrInvalid)
		}
		c := Seen{Profile: f[0]}
		if len(f) == 4 {
			var upErr, atErr error
			c.Up, upErr = strconv.ParseInt(f[1], 10, 64)
			c.At, atErr = strconv.ParseInt(f[2], 10, 64)
			if upErr != nil || atErr != nil || c.Up < 0 || c.At < 0 {
				return nil, fmt.Errorf("%w: not the time of a connection", identity.ErrInvalid)
			}
			if a, err := netip.ParseAddr(f[3]); err == nil && a.Is4() {
				c.Address = a.String()
			}
		}
		out = append(out, c)
	}
	return out, nil
}

// readTraffic reads the lines of count, strictly, and gives with each its number. The end of a session without a start or
// without bytes says nothing that could be counted, and neither does a number that is too large to be one. The reading is nil
// without a line of the meter, or with one that cannot be read: the sessions are counted all the same.
func readTraffic(r io.Reader) (seen []Traffic, lines []int, reading *usage.Reading, err error) {
	data, err := io.ReadAll(io.LimitReader(r, maxSeen+1))
	if err != nil {
		return nil, nil, nil, err
	}
	if len(data) > maxSeen {
		return nil, nil, nil, errors.New("too many sessions at once")
	}
	for i, line := range strings.Split(strings.TrimSuffix(string(data), "\n"), "\n") {
		if line == "" {
			continue
		}
		if rest, ok := strings.CutPrefix(line, "meter "); ok {
			how, table, _ := strings.Cut(rest, " ")
			if how != "all" && how != "some" || reading != nil {
				return nil, nil, nil, fmt.Errorf("%w: not what the counters say", identity.ErrInvalid)
			}
			if got, err := usage.ParseReading([]byte(table)); err == nil {
				got.All = how == "all"
				reading = &got
			}
			continue
		}
		f := strings.Split(line, " ")
		if len(f) == 5 {
			f = append(f, "-")
		}
		if len(f) != 6 || f[0] != "open" && f[0] != "ended" || !ledger.ValidID(f[1]) {
			return nil, nil, nil, fmt.Errorf("%w: not what a session moved", identity.ErrInvalid)
		}
		start, startErr := strconv.ParseInt(f[2], 10, 64)
		received, receivedErr := strconv.ParseUint(f[3], 10, 62)
		sent, sentErr := strconv.ParseUint(f[4], 10, 62)
		if startErr != nil || receivedErr != nil || sentErr != nil || start < 1 {
			continue
		}
		t := Traffic{Profile: f[1], Start: start, Bytes: received + sent, Open: f[0] == "open"}
		if a, err := netip.ParseAddr(f[5]); err == nil && a.Is4() {
			t.Address = a.String()
		}
		seen = append(seen, t)
		lines = append(lines, i+1)
	}
	return seen, lines, reading, nil
}

// newProfile is the profile of a certificate the engine has issued already: the CA comes from the client's record,
// where it was written when the client was made (G5). A record that cannot be read is left as it is.
func newProfile(ledgerDir, cn, name string) (NewProfile, error) {
	if !ledger.ValidID(cn) {
		return NewProfile{}, fmt.Errorf("%w: %q is not the common name of a certificate", identity.ErrInvalid, cn)
	}
	record, _, err := ledger.ReadClient(ledgerDir, cn)
	if err != nil {
		return NewProfile{}, err
	}
	return NewProfile{ID: cn, CAID: record.CAID, Name: name}, nil
}

// limitsGiven are --bytes and --days, nil for one that is not given.
func limitsGiven(o func(string) string, given map[string]bool) (*uint64, *int, error) {
	var volume *uint64
	var duration *int
	if given["bytes"] {
		bytes, err := strconv.ParseUint(o("bytes"), 10, 64)
		if err != nil {
			return nil, nil, fmt.Errorf("%w: not a number of bytes: %q", identity.ErrInvalid, o("bytes"))
		}
		volume = &bytes
	}
	if given["days"] {
		days, err := number(o("days"))
		if err != nil {
			return nil, nil, err
		}
		duration = &days
	}
	return volume, duration, nil
}

func planValues(o func(string) string, given map[string]bool) (PlanValues, error) {
	v := PlanValues{Name: o("name"), Kind: o("kind"), Reset: o("reset"), Start: o("start")}
	if v.Kind == Base {
		if !given["reset"] {
			v.Reset = ResetNever
		}
		if !given["start"] {
			v.Start = StartFirst
		}
		v.Profiles = 1
	}
	var err error
	if given["bytes"] {
		if v.Volume, err = strconv.ParseUint(o("bytes"), 10, 64); err != nil {
			return v, fmt.Errorf("%w: not a number of bytes: %q", identity.ErrInvalid, o("bytes"))
		}
	}
	if given["days"] {
		if v.Duration, err = number(o("days")); err != nil {
			return v, err
		}
	}
	if given["profiles"] {
		if v.Profiles, err = number(o("profiles")); err != nil {
			return v, err
		}
	}
	return v, nil
}

// writePlan is a plan's line.
func writePlan(w *records.Writer, p Plan) {
	w.Write("plan", p.ID, p.Kind, strconv.FormatUint(p.Volume, 10), strconv.Itoa(p.Duration), dash(p.Reset),
		dash(p.Start), strconv.Itoa(p.Profiles), p.Name)
}

// number is a whole number of at most nine digits.
func number(s string) (int, error) {
	n, err := strconv.Atoi(s)
	if err != nil || n < 0 || len(s) > 9 {
		return 0, fmt.Errorf("%w: not a number: %q", identity.ErrInvalid, s)
	}
	return n, nil
}

func dash(s string) string {
	if s == "" {
		return "-"
	}
	return s
}

// caller is the request of --caller: root, a person through a console, or a service for itself. The machine interface gives it, so a verb it
// admitted for a caller is checked here again, under the users' lock, for the same caller.
func caller(text string) (identity.Request, error) {
	if text == "root" {
		return identity.Request{Channel: identity.Root}, nil
	}
	channel, id, _ := strings.Cut(text, ":")
	if identity.ValidID(id) {
		switch identity.Channel(channel) {
		case identity.ByPerson:
			return identity.Request{Channel: identity.ByPerson, Actor: identity.Actor{Person: id}}, nil
		case identity.ByProgram:
			return identity.Request{Channel: identity.ByProgram, Actor: identity.Actor{Program: id}}, nil
		}
	}
	return identity.Request{}, errUsage
}
