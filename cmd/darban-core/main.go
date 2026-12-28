// Command darban-core is the part of Darban OVPN written in Go. The manager in Bash runs it; it reads its options
// from the command line only, never from the environment, and writes records for Bash on standard output
// (internal/records). Errors go to standard error as "ERROR: ...", with exit status 1; a usage error exits with 2.
//
//	darban-core version
//	darban-core index --pki DIR --view list|table|stats|pending|crl|unknown|dropped|history [options]
//	darban-core index --pki DIR --view serials -- SERIAL...
//	darban-core json < RECORDS
//	darban-core cli status|result [options] < RECORDS
//	darban-core geo fetch|merge|entry|routes|names|abroad|name|rpz [options]
//	darban-core linkd --dir DIR --cert FILE --key FILE --host HOST --port N [options]
//	darban-core backup pack|outer|check|conf|value|prune [options]
//	darban-core ledger client|events|share ... [options]
//	darban-core queue take|finish --dir DIR [options]
//	darban-core ca id|list|check [options]
//	darban-core cert info|crl [options]
//	darban-core job new|begin|get|list|step|output|finish|fail|pump --dir DIR [options]
//	darban-core persons list|add-owner|reset-password|reset-2fa [options]
//	darban-core users migrate|list|get|create|rename|set-*|profile-*|plan-* [options]
//	darban-core watch --dir DIR
//	darban-core auth login|setup|session|logout|sessions|...|bans|unban --dir DIR [options] < JSON
//	darban-core programs list|get|add|set-access|new-key|disable|enable|remove [options]
//	darban-core home-copy --from FILE --home DIR --name NAME --uid N --gid N
//	darban-core api [--socket] [options] < JSON
package main

import (
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/MohZeh/Darban-VPN/v2/internal/api"
	"github.com/MohZeh/Darban-VPN/v2/internal/auth"
	"github.com/MohZeh/Darban-VPN/v2/internal/backup"
	"github.com/MohZeh/Darban-VPN/v2/internal/buildinfo"
	"github.com/MohZeh/Darban-VPN/v2/internal/cafile"
	"github.com/MohZeh/Darban-VPN/v2/internal/caindex"
	"github.com/MohZeh/Darban-VPN/v2/internal/certcheck"
	"github.com/MohZeh/Darban-VPN/v2/internal/clijson"
	"github.com/MohZeh/Darban-VPN/v2/internal/eventlog"
	"github.com/MohZeh/Darban-VPN/v2/internal/geo"
	"github.com/MohZeh/Darban-VPN/v2/internal/homecopy"
	"github.com/MohZeh/Darban-VPN/v2/internal/identity"
	"github.com/MohZeh/Darban-VPN/v2/internal/jobs"
	"github.com/MohZeh/Darban-VPN/v2/internal/ledger"
	"github.com/MohZeh/Darban-VPN/v2/internal/linkd"
	"github.com/MohZeh/Darban-VPN/v2/internal/mgmt"
	"github.com/MohZeh/Darban-VPN/v2/internal/programs"
	"github.com/MohZeh/Darban-VPN/v2/internal/queue"
	"github.com/MohZeh/Darban-VPN/v2/internal/records"
	"github.com/MohZeh/Darban-VPN/v2/internal/settings"
	"github.com/MohZeh/Darban-VPN/v2/internal/users"
	"github.com/MohZeh/Darban-VPN/v2/internal/watch"
)

const usage = `Usage:
  darban-core version
  darban-core index --pki DIR --view VIEW [options]
  darban-core index --pki DIR --view serials -- SERIAL...
  darban-core json < RECORDS
  darban-core cli status|result [options] < RECORDS
  darban-core geo COMMAND [options]
  darban-core linkd [options]
  darban-core mgmt COMMAND [options]
  darban-core backup COMMAND [options]
  darban-core ledger COMMAND [options]
  darban-core queue COMMAND [options]
  darban-core ca COMMAND [options]
  darban-core cert COMMAND [options]
  darban-core persons COMMAND [options]
  darban-core users COMMAND [options]
  darban-core watch --dir DIR
  darban-core auth VERB --dir DIR [options] < JSON
  darban-core programs COMMAND [options]
  darban-core home-copy [options]
  darban-core api [--socket] [options] < JSON

Views of the CA database (index.txt), its certificates and the CRL, as records for the manager:
  list     the rows of "darban list", and why a valid certificate cannot be revoked here
  table    the table of "darban list", laid out, and the check of the CA key it needs
  stats    the number of valid, revoked, expired and soon expiring clients
  pending  revoked clients the CRL does not list yet
  crl      whether the CRL and the database agree (exit 1 and the reason when not)
  unknown  what a CRL revokes and the database does not
  dropped  what the published CRL revokes and a new one no longer does
  history  what this server's CA issued and revoked that the CA database of a backup, --pki, does not know
  serials  the state of each certificate named by its serial, by its place among them
  json     darban list --json: the clients as one JSON document (internal/clijson)
  expiring darban expiring: the certificates, and with --users the users' time limits, ending within --days days,
           as text, or as one JSON document with --json

Options:
  --now EPOCH            the time to judge expiry by; default: now
  --server-serial HEX    the certificate OpenVPN serves, which is never listed
  --all                  list: the revoked clients too
  --ledger DIR           list: the records of when each client was seen
  --pending              list: the records of pending too, none when its CRL cannot be read
  --warn-days N          stats: a client expiring within N days counts as soon (default 30)
  --crl FILE             pending, crl, list with --pending: a CRL whose signature was verified
                         dropped: the new CRL; history: this server's, whose signature was verified
  --published FILE       dropped: the CRL OpenVPN reads now
  --live DIR             history: the PKI of this server
  --same-ca              history: that PKI is of the CA of the backup
  --profiles DIR         table: the folder of the profiles kept on the server
  --online FILE          table: the clients connected now, one a line; - is standard input
  --management FILE      table: the clients connected now, asked of the management interface of this server.conf
  --events               table: the server records connection events
  --bytes                table: the terminal's locale is not UTF-8, so a name is counted in bytes
  --style NAME=VALUE     table: a colour or symbol of lib/ui.sh, by its name there; may be repeated
  --ca-key FILE          table: first a record of whether this key is the one of --ca-cert, "cakey ok" or
  --ca-cert FILE                "cakey unknown" when openssl must tell
  --days N               expiring: how many days ahead to look (default 30)
  --users DIR            expiring: the users' folder, with --identity FILE, to list the time limits that end soon
  --json                 expiring: one JSON document, not text

cli status reads the records of the diagnostics ("check GROUP LEVEL TEXT", "network CIDR CONNECTED|-",
"engine NAME yes|no", "links idle|running|failing") and writes
darban status --json. cli result --command NAME --status ok|partial|failed --exit N [--reason WHY] reads the records
of an action and writes its result as JSON. Both fail, and write nothing, on a record they do not know.

json turns the records of an action (lib/darban/core.sh, record) on standard input into a JSON array, one object a
record. A record of a kind it does not know, or with the wrong number of fields, fails it, and nothing is written.
` + geo.Usage + linkd.Usage + mgmt.Usage + backup.Usage + ledger.Usage + queue.Usage + cafile.Usage + certcheck.Usage + identity.Usage + users.Usage + watch.Usage + eventlog.Usage + auth.Usage + programs.Usage + jobs.Usage + settings.Usage + homecopy.Usage

// stdin is where --online -, json, ledger events, queue finish, a certificate for cert info and a password for persons read.
var stdin io.Reader = os.Stdin

// errUsage is a mistake in the command line.
var errUsage = errors.New("usage")

func main() {
	os.Exit(run(os.Args[1:], os.Stdout, os.Stderr))
}

func run(args []string, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		fmt.Fprint(stderr, usage)
		return 2
	}
	var err error
	switch args[0] {
	case "version", "--version":
		if len(args) != 1 {
			err = errUsage
			break
		}
		fmt.Fprintln(stdout, buildinfo.Version)
		return 0
	case "index":
		err = index(args[1:], stdout)
	case "json":
		if len(args) != 1 {
			err = errUsage
			break
		}
		err = records.JSON(stdin, stdout)
	case "cli":
		err = cli(args[1:], stdout)
	case "geo":
		return geo.Run(args[1:], stdout, stderr)
	case "linkd":
		return linkd.Run(args[1:], stdout, stderr)
	case "mgmt":
		return mgmt.Run(args[1:], stdout, stderr)
	case "backup":
		return backup.Run(args[1:], stdout, stderr)
	case "ledger":
		return ledger.Run(args[1:], stdin, stdout, stderr)
	case "ca":
		return cafile.Run(args[1:], stdout, stderr)
	case "cert":
		return certcheck.Run(args[1:], stdin, stdout, stderr)
	case "persons":
		return identity.Run(args[1:], stdin, stdout, stderr, backup.ServerID, auth.SessionsFor)
	case "auth":
		return auth.Run(args[1:], stdin, stdout, stderr)
	case "programs":
		return programs.Run(args[1:], stdin, stdout, stderr, auth.Programs)
	case "users":
		return users.Run(args[1:], stdin, stdout, stderr)
	case "watch":
		return watch.Run(args[1:], stderr)
	case "queue":
		return queue.Run(args[1:], stdin, stdout, stderr)
	case "eventlog":
		return eventlog.Run(args[1:], stdout, stderr)
	case "home-copy":
		return homecopy.Run(args[1:], stdout, stderr)
	case "job":
		return jobs.Run(args[1:], stdin, stdout, stderr)
	case "config":
		return settings.Run(args[1:], stdin, stdout, stderr)
	case "api":
		return api.Main(args[1:], os.Stdin, stdout, stderr)
	case "help", "-h", "--help":
		fmt.Fprint(stdout, usage)
		return 0
	default:
		err = errUsage
	}
	if errors.Is(err, errUsage) {
		fmt.Fprint(stderr, usage)
		return 2
	}
	if errors.Is(err, errSilent) {
		return 1
	}
	if err != nil {
		fmt.Fprintf(stderr, "ERROR: %s\n", err)
		return 1
	}
	return 0
}

func index(args []string, stdout io.Writer) error {
	flags := flag.NewFlagSet("index", flag.ContinueOnError)
	flags.SetOutput(io.Discard)
	var o caindex.Options
	var view, now, online, management, caKey, caCert, usersDir, identityFile string
	var days int
	var asJSON bool
	var t caindex.TableOptions
	style := styleFlag{}
	flags.StringVar(&o.PKI, "pki", "", "")
	flags.StringVar(&view, "view", "", "")
	flags.StringVar(&now, "now", "", "")
	flags.StringVar(&o.ServerSerial, "server-serial", "", "")
	flags.BoolVar(&o.All, "all", false, "")
	flags.StringVar(&o.Ledger, "ledger", "", "")
	flags.Int64Var(&o.WarnDays, "warn-days", 30, "")
	flags.StringVar(&o.CRL, "crl", "", "")
	flags.StringVar(&o.Published, "published", "", "")
	flags.StringVar(&o.Live, "live", "", "")
	flags.BoolVar(&o.SameCA, "same-ca", false, "")
	flags.BoolVar(&o.Pending, "pending", false, "")
	flags.StringVar(&t.Profiles, "profiles", "", "")
	flags.StringVar(&online, "online", "", "")
	flags.StringVar(&management, "management", "", "")
	flags.BoolVar(&t.Events, "events", false, "")
	flags.BoolVar(&t.Bytes, "bytes", false, "")
	flags.Var(style, "style", "")
	flags.StringVar(&caKey, "ca-key", "", "")
	flags.StringVar(&caCert, "ca-cert", "", "")
	flags.IntVar(&days, "days", 30, "")
	flags.StringVar(&usersDir, "users", "", "")
	flags.StringVar(&identityFile, "identity", "", "")
	flags.BoolVar(&asJSON, "json", false, "")
	if err := flags.Parse(args); err != nil || o.PKI == "" || o.WarnDays < 0 {
		return errUsage
	}
	// Only serials takes arguments: the serials, after "--". It may be given none.
	if view != "serials" && flags.NArg() != 0 {
		return errUsage
	}
	o.Now = time.Now().Unix()
	if now != "" {
		value, err := strconv.ParseInt(now, 10, 64)
		if err != nil {
			return errUsage
		}
		o.Now = value
	}
	// Every argument is checked before the PKI is read: a mistake in the command line is a usage error, whatever is
	// on the disk.
	switch view {
	case "list", "stats", "pending", "serials", "json":
	case "expiring":
		if days < 0 || days > 36500 || (usersDir == "") != (identityFile == "") {
			return errUsage
		}
	case "table":
		if (caKey == "") != (caCert == "") {
			return errUsage
		}
	case "crl", "unknown":
		if o.CRL == "" {
			return errUsage
		}
	case "dropped":
		if o.CRL == "" || o.Published == "" {
			return errUsage
		}
	case "history":
		if o.Live == "" {
			return errUsage
		}
	default:
		return errUsage
	}
	t.Style = style
	if (view == "table" || view == "json") && management != "" && online == "" {
		// The same answer as --online, asked of the management interface here (lock and deadline of internal/mgmt):
		// when it cannot answer, nobody is online, as with an empty list.
		t.Online = map[string]bool{}
		if reply, err := mgmt.Exchange(mgmt.FromConf(management), "status 3", 10*time.Second); err == nil {
			t.Online = mgmt.Names(reply)
		}
	} else if (view == "table" || view == "json") && online != "" {
		names, err := onlineNames(online)
		if err != nil {
			return err
		}
		t.Online = names
	}
	idx, err := caindex.Read(o.PKI)
	if err != nil {
		return err
	}
	w := records.NewWriter(stdout)
	switch view {
	case "list":
		caindex.List(w, idx, o)
	case "table":
		if caKey != "" {
			state := "unknown"
			if caindex.CAKeyMatches(caKey, caCert) {
				state = "ok"
			}
			w.Write("cakey", state)
		}
		caindex.Table(w, idx, o, t)
	case "stats":
		caindex.Stats(w, idx, o)
	case "serials":
		caindex.Serials(w, idx, flags.Args())
	case "json":
		// One document, written whole or not at all; the records writer has nothing to say here.
		return clijson.List(stdout, idx, o, t)
	case "expiring":
		var ends []users.Ending
		if usersDir != "" {
			store := &users.Store{Dir: usersDir, Identity: &identity.Store{Path: identityFile}}
			var err error
			if ends, err = store.Ending(identity.Request{Channel: identity.Root}, o.Now, days); err != nil {
				return err
			}
		}
		doc := clijson.Expiring(idx, o, ends, days)
		if asJSON {
			return clijson.ExpiringJSON(stdout, doc)
		}
		return clijson.ExpiringText(stdout, doc)
	case "pending":
		// As before, a CRL that cannot be read is said by the exit status alone: every caller has its own words.
		if err := caindex.Pending(w, idx, o); err != nil {
			return errSilent
		}
	case "crl":
		return caindex.CheckCRL(idx, o)
	case "unknown":
		if err := caindex.Unknown(w, idx, o); err != nil {
			return err
		}
	case "dropped":
		// As pending: the caller has its own words for a CRL that cannot be read.
		if err := caindex.Dropped(w, idx, o); err != nil {
			return errSilent
		}
	case "history":
		if err := caindex.History(w, idx, o); err != nil {
			return errSilent
		}
	default:
		return errUsage
	}
	return w.Flush()
}

// styleFlag is --style NAME=VALUE: a colour or symbol of lib/ui.sh. A name the table does not use is a usage
// error; one not given is empty, as lib/ui.sh leaves a colour on a terminal without them.
type styleFlag map[string]string

func (s styleFlag) String() string { return "" }

func (s styleFlag) Set(value string) error {
	name, text, found := strings.Cut(value, "=")
	if !found || !slices.Contains(caindex.StyleKeys, name) || strings.ContainsAny(text, "\t\n\x00") {
		return errUsage
	}
	s[name] = text
	return nil
}

// onlineNames reads the names of --online, one a line; an empty line names no one.
func onlineNames(path string) (map[string]bool, error) {
	var data []byte
	var err error
	if path == "-" {
		data, err = io.ReadAll(io.LimitReader(stdin, caindex.MaxPEMSize))
	} else {
		data, err = os.ReadFile(path)
	}
	if err != nil {
		return nil, err
	}
	names := map[string]bool{}
	for _, line := range strings.Split(string(data), "\n") {
		if line != "" {
			names[line] = true
		}
	}
	return names, nil
}

// errSilent fails without a message.
var errSilent = silentError{}

type silentError struct{}

func (silentError) Error() string { return "" }

// cli is darban-core cli: the JSON of a command that is not a list, from the records Bash wrote.
func cli(args []string, stdout io.Writer) error {
	if len(args) == 0 {
		return errUsage
	}
	flags := flag.NewFlagSet("cli", flag.ContinueOnError)
	flags.SetOutput(io.Discard)
	var command, status, reason string
	var exit int
	var now int64
	flags.StringVar(&command, "command", "", "")
	flags.StringVar(&status, "status", "", "")
	flags.StringVar(&reason, "reason", "", "")
	flags.IntVar(&exit, "exit", -1, "")
	flags.Int64Var(&now, "now", time.Now().Unix(), "")
	if err := flags.Parse(args[1:]); err != nil || flags.NArg() != 0 {
		return errUsage
	}
	given := map[string]bool{}
	flags.Visit(func(f *flag.Flag) { given[f.Name] = true })
	switch args[0] {
	case "status":
		if given["command"] || given["status"] || given["reason"] || given["exit"] {
			return errUsage
		}
		return clijson.Status(stdin, stdout, now)
	case "result":
		if command == "" || status == "" || exit < 0 || given["now"] {
			return errUsage
		}
		return clijson.Result(stdin, stdout, command, status, exit, reason)
	}
	return errUsage
}
