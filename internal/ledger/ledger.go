// Package ledger is darban-core ledger: the one reader and writer of the manager's key=value records, the record of
// when each client was seen (/var/lib/darban/clients/<ID>) and the record of each file kept on the server
// (<name>.share beside <name>.ovpn). Each kind of record is read into a struct of its own, checked there, and only
// that struct is used and written back.
//
// Two rules hold for every record (H6). A record that is there but cannot be read stops what wanted it, with an
// error, and is left as it was: it never leads to writing an empty or a new one in its place. And every record is
// written to a temporary file beside it, synced, and renamed over it, so a crash leaves the old record or the new
// one, whole. The format stays the one the manager has always written, byte for byte, so records made before, and
// backups of them, still read. The caller holds the CA lock (lib/darban/core.sh, ca_lock) around a write.
package ledger

import (
	"bufio"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"

	"github.com/MohZeh/Darban-VPN/v2/internal/cafile"
	"github.com/MohZeh/Darban-VPN/v2/internal/records"
)

// Usage is the part of darban-core's usage about the ledger.
const Usage = `
darban-core ledger COMMAND [options]: the records of the clients and of the files kept on the server
(lib/darban/events.sh, lib/darban/shares.sh). The caller holds the CA lock around a write.
  client get --dir DIR --id ID
           prints "client FIRST LAST CONNECT ADDRESS END RECEIVED SENT SECONDS START CA_ID NAME", - for a value it
           has not, or "none" for a client without a record
  client set --dir DIR --id ID [--ca-id ID] [--name NAME]
           sets the CA and the name of a client, in its record, made when it has none
  client name-ok --name NAME
           exits 0 when NAME can name a client: 1 to 64 characters of any script, none a control character, not
           starting or ending with a space
  client name-check --dir DIR --pki DIR --out DIR --name NAME
           prints "name valid|invalid in-use|free used|new" for a new client's name, in one read of the records
           and the PKI, then "similar NAME" for each valid client whose name differs only in letter case
  client new --dir DIR --pki DIR --name NAME --ca FILE
           makes the record of a new client: a random ID, its name, the CA of FILE and the name its profile is
           offered under; prints "new ID OFFERED". Exit status 4 when a valid client has the name already, 5 for a
           name no client can have. The caller holds the CA lock
  client find --dir DIR --name NAME
           prints "id ID" for each client whose record carries NAME
  client names --dir DIR
           prints "name ID NAME" for each client whose record carries a name
  client new-id --dir DIR --pki DIR
           prints a random ID for a new client: 16 of 23456789abcdefghjkmnpqrstuvwxyz, none a record or a common
           name of the PKI already has
  client offer --dir DIR --pki DIR --id ID
           prints the name, without .ovpn, the client's profile is offered to its user under
  client check --dir DIR
           prints "damaged ID" for each record in DIR that cannot be read
  events --dir DIR
           applies the connection events on standard input, one a line as the queue holds them after
           "darban-event 1", writing each client's record once; prints "event N ok" or "event N failed REASON"
           for the Nth line
  share get --profile FILE
           prints "share ID SERIAL CREATED EXPIRES BOOT CS US PROTOCOL FILE HOME HOME_FILE REMOTE", - for a value
           it has not, or "none" when no record describes the file there now
  share list --dir DIR
           the same for each NAME.ovpn in DIR with a record: "share NAME ..." or "damaged NAME"
  share write --profile FILE --id ID --name NAME --created N --expires N [--serial S] [--remote R]
           [--protocol udp|tcp] [--boot B --cs N --us N]
           writes the record of a profile that is in place
  share set --profile FILE KEY=VALUE...
           changes fields of a record that describes its profile now
A record that cannot be read is "ERROR: damaged: PATH: REASON" on standard error, with exit status 3, and is left
as it was. Any other error exits with 1.
`

var errUsage = errors.New("usage")

// Run is darban-core ledger.
func Run(args []string, stdin io.Reader, stdout, stderr io.Writer) int {
	err := run(args, stdin, stdout)
	if errors.Is(err, errUsage) {
		fmt.Fprint(stderr, Usage)
		return 2
	}
	if err != nil {
		fmt.Fprintf(stderr, "ERROR: %s\n", err)
		if errors.Is(err, ErrDamaged) {
			return 3
		}
		if errors.Is(err, ErrInUse) {
			return 4
		}
		if errors.Is(err, ErrName) {
			return 5
		}
		return 1
	}
	return 0
}

func run(args []string, stdin io.Reader, stdout io.Writer) error {
	if len(args) == 0 {
		return errUsage
	}
	command := args[0]
	if (command == "client" || command == "share") && len(args) > 1 {
		command += " " + args[1]
		args = args[1:]
	}
	flags := flag.NewFlagSet("ledger", flag.ContinueOnError)
	flags.SetOutput(io.Discard)
	opt := map[string]*string{}
	for _, name := range []string{"dir", "id", "profile", "name", "created", "expires", "serial", "remote", "protocol", "boot", "cs", "us", "ca-id", "pki", "out", "ca"} {
		opt[name] = flags.String(name, "", "")
	}
	if err := flags.Parse(args[1:]); err != nil {
		return errUsage
	}
	given := map[string]bool{}
	flags.Visit(func(f *flag.Flag) { given[f.Name] = true })
	// Exactly the options a command takes, each given once.
	only := func(names ...string) bool {
		if len(given) != len(names) {
			return false
		}
		for _, name := range names {
			if !given[name] || *opt[name] == "" && name != "serial" && name != "remote" {
				return false
			}
		}
		return true
	}
	w := records.NewWriter(stdout)
	switch command {
	case "client get":
		if !only("dir", "id") || flags.NArg() != 0 {
			return errUsage
		}
		c, exists, err := ReadClient(*opt["dir"], *opt["id"])
		if err != nil {
			return err
		}
		if !exists {
			w.Write("none")
		} else {
			w.Write(dash("client", c.FirstSeen, c.LastSeen, c.LastConnect, c.LastAddress, c.SessionEnd, c.SessionReceived,
				c.SessionSent, c.SessionSeconds, c.SessionStart, c.CAID, c.Name)...)
		}
	case "client set":
		names := []string{"dir", "id"}
		for _, name := range []string{"ca-id", "name"} {
			if given[name] {
				names = append(names, name)
			}
		}
		if len(names) == 2 || !only(names...) || flags.NArg() != 0 {
			return errUsage
		}
		return SetClient(*opt["dir"], *opt["id"], *opt["ca-id"], *opt["name"])
	case "client name-ok":
		if !only("name") || flags.NArg() != 0 {
			return errUsage
		}
		if !NameText.MatchString(*opt["name"]) {
			return fmt.Errorf("not a name for a client: %q", *opt["name"])
		}
	case "client name-check":
		if !only("dir", "pki", "out", "name") || flags.NArg() != 0 {
			return errUsage
		}
		valid, inUse, used := "valid", "free", "new"
		if !NameText.MatchString(*opt["name"]) {
			valid = "invalid"
		}
		f := CheckName(*opt["dir"], *opt["pki"], *opt["out"], *opt["name"])
		if f.InUse {
			inUse = "in-use"
		}
		if f.Used {
			used = "used"
		}
		w.Write("name", valid, inUse, used)
		for _, similar := range f.Similar {
			w.Write("similar", similar)
		}
	case "client new":
		if !only("dir", "pki", "name", "ca") || flags.NArg() != 0 {
			return errUsage
		}
		ca, err := cafile.One(*opt["ca"])
		if err != nil {
			return err
		}
		id, offered, err := NewClient(*opt["dir"], *opt["pki"], *opt["name"], cafile.ID(ca))
		if err != nil {
			return err
		}
		w.Write("new", id, offered)
	case "client find":
		if !only("dir", "name") || flags.NArg() != 0 {
			return errUsage
		}
		for _, n := range Names(*opt["dir"]) {
			if n.Name == *opt["name"] {
				w.Write("id", n.ID)
			}
		}
	case "client names":
		if !only("dir") || flags.NArg() != 0 {
			return errUsage
		}
		for _, n := range Names(*opt["dir"]) {
			w.Write("name", n.ID, n.Name)
		}
	case "client new-id":
		if !only("dir", "pki") || flags.NArg() != 0 {
			return errUsage
		}
		taken := map[string]bool{}
		for _, id := range pkiIDs(*opt["pki"]) {
			taken[strings.ToLower(id)] = true
		}
		id, err := NewID(func(id string) bool {
			_, err := os.Lstat(filepath.Join(*opt["dir"], id))
			return taken[id] || err == nil
		})
		if err != nil {
			return err
		}
		w.Write(id)
	case "client offer":
		if !only("dir", "pki", "id") || flags.NArg() != 0 {
			return errUsage
		}
		offered, err := offeredIn(*opt["dir"], *opt["pki"], *opt["id"])
		if err != nil {
			return err
		}
		w.Write(offered)
	case "client check":
		if !only("dir") || flags.NArg() != 0 {
			return errUsage
		}
		if err := checkClients(w, *opt["dir"]); err != nil {
			return err
		}
	case "events":
		if !only("dir") || flags.NArg() != 0 {
			return errUsage
		}
		if err := applyEvents(w, *opt["dir"], stdin); err != nil {
			return err
		}
	case "share get":
		if !only("profile") || flags.NArg() != 0 {
			return errUsage
		}
		s, state, err := ReadShare(*opt["profile"])
		if err != nil {
			return err
		}
		if state != ShareOK {
			w.Write("none")
		} else {
			w.Write(shareRecord("share", s)...)
		}
	case "share list":
		if !only("dir") || flags.NArg() != 0 {
			return errUsage
		}
		listShares(w, *opt["dir"])
	case "share write":
		names := []string{"profile", "id", "name", "created", "expires"}
		for _, name := range []string{"serial", "remote", "protocol", "boot", "cs", "us"} {
			if given[name] {
				names = append(names, name)
			}
		}
		if !only(names...) || flags.NArg() != 0 || (given["boot"] || given["cs"] || given["us"]) && !(given["boot"] && given["cs"] && given["us"]) {
			return errUsage
		}
		s := Share{ID: *opt["id"], Name: *opt["name"], Serial: *opt["serial"], Created: *opt["created"], Expires: *opt["expires"],
			Remote: *opt["remote"], Protocol: *opt["protocol"], Boot: *opt["boot"], CS: *opt["cs"], US: *opt["us"]}
		return WriteShare(*opt["profile"], s)
	case "share set":
		if !only("profile") || flags.NArg() == 0 {
			return errUsage
		}
		values := map[string]string{}
		for _, arg := range flags.Args() {
			key, value, ok := strings.Cut(arg, "=")
			if _, twice := values[key]; !ok || twice {
				return errUsage
			}
			values[key] = value
		}
		return SetShare(*opt["profile"], values)
	default:
		return errUsage
	}
	return w.Flush()
}

// dash is the fields of a record, - for each empty one, as a record field is never empty.
func dash(fields ...string) []string {
	out := make([]string, len(fields))
	for i, f := range fields {
		out[i] = f
		if f == "" {
			out[i] = "-"
		}
	}
	return out
}

func shareRecord(kind string, s Share, name ...string) []string {
	head := append([]string{kind}, name...)
	return append(head, dash(s.ID, s.Serial, s.Created, s.Expires, s.Boot, s.CS, s.US, s.Protocol, s.File, s.Home, s.HomeFile, s.Remote)...)
}

// listShares is share get for each profile in dir with a record, in the order of their names. A profile whose record
// describes another file has none.
func listShares(w *records.Writer, dir string) {
	paths, _ := filepath.Glob(filepath.Join(dir, "*.share"))
	sort.Strings(paths)
	for _, record := range paths {
		name := strings.TrimSuffix(filepath.Base(record), ".share")
		if !ValidID(name) {
			continue
		}
		s, state, err := ReadShare(filepath.Join(dir, name+".ovpn"))
		switch {
		case errors.Is(err, ErrDamaged):
			w.Write("damaged", name)
		case err == nil && state == ShareOK:
			w.Write(shareRecord("share", s, name)...)
		}
	}
}

// checkClients names each record in dir that cannot be read. A temporary file of a write is not a record.
func checkClients(w *records.Writer, dir string) error {
	entries, err := os.ReadDir(dir)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	for _, e := range entries {
		if !ValidID(e.Name()) {
			continue
		}
		if _, _, err := ReadClient(dir, e.Name()); err != nil {
			w.Write("damaged", e.Name())
		}
	}
	return nil
}

// eventOf reads one line of the queue after "darban-event 1": kind, cn, boot, cs, us, address, serial, received,
// sent, seconds, start and, when there are any, the share and the address in the tunnel. Only what the ledger keeps is taken.
func eventOf(line string) (Event, bool) {
	f := strings.Fields(line)
	if len(f) < 11 || len(f) > 13 {
		return Event{}, false
	}
	none := func(v string) string {
		if v == "-" {
			return ""
		}
		return v
	}
	if f[0] != "connect" && f[0] != "disconnect" {
		return Event{}, false
	}
	e := Event{Connect: f[0] == "connect", ID: f[1], Micro: f[4], Address: none(f[5]), Received: none(f[7]), Sent: none(f[8]),
		Seconds: none(f[9]), Start: none(f[10])}
	return e, e.valid()
}

// applyEvents applies every event of in, and writes the record of each client once, whatever the number of its
// events. A client whose record cannot be read is not written, and its events fail; the others go on. The records
// are written side by side, each synced, and the folder synced once at the end.
func applyEvents(w *records.Writer, dir string, in io.Reader) error {
	type client struct {
		events []int
		why    string
	}
	var lines []string
	scan := bufio.NewScanner(in)
	for scan.Scan() {
		lines = append(lines, scan.Text())
	}
	if err := scan.Err(); err != nil {
		return err
	}
	why := make([]string, len(lines))
	byID := map[string]*client{}
	var order []string
	events := make([]Event, len(lines))
	for n, line := range lines {
		e, ok := eventOf(line)
		if !ok {
			why[n] = "not an event"
			continue
		}
		events[n] = e
		if byID[e.ID] == nil {
			byID[e.ID] = &client{}
			order = append(order, e.ID)
		}
		byID[e.ID].events = append(byID[e.ID].events, n)
	}
	if len(order) > 0 {
		if err := os.MkdirAll(dir, 0o700); err != nil {
			return err
		}
	}
	var wg sync.WaitGroup
	work := make(chan string)
	for range min(16, len(order)) {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for id := range work {
				c := byID[id]
				record, _, err := ReadClient(dir, id)
				if err != nil {
					c.why = "the record of the client cannot be read"
					continue
				}
				for _, n := range c.events {
					record.Apply(events[n])
				}
				path, _ := ClientPath(dir, id)
				data, err := record.bytes()
				if err == nil {
					err = writeFile(path, data)
				}
				if err != nil {
					c.why = "the record of the client could not be written"
				}
			}
		}()
	}
	for _, id := range order {
		work <- id
	}
	close(work)
	wg.Wait()
	synced := len(order) == 0 || syncDir(dir) == nil
	for _, id := range order {
		c := byID[id]
		if c.why == "" && !synced {
			c.why = "the record of the client could not be written"
		}
		for _, n := range c.events {
			why[n] = c.why
		}
	}
	for n := range lines {
		if why[n] == "" {
			w.Write("event", fmt.Sprint(n+1), "ok")
		} else {
			w.Write("event", fmt.Sprint(n+1), "failed", why[n])
		}
	}
	return nil
}
