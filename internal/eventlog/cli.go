package eventlog

import (
	"flag"
	"fmt"
	"io"

	"github.com/MohZeh/Darban-VPN/v2/internal/users"
)

// Usage is the part of darban-core's usage about eventlog.
const Usage = `
eventlog append --dir DIR --kind connected|disconnected|settings_rolled_back [--profile CN] [--users DIR] [--detail TEXT]
    writes one event to the log of events.since (internal/eventlog), with the next number, its node and its engine.
    With --users, the event names the user who holds the profile, when one does. Prints nothing; exit 1 on an error.
eventlog check --dir DIR
    reads the whole log and changes nothing. Prints nothing; exit 1, with the file and the line, when it is damaged.
eventlog repair --dir DIR
    writes a damaged file of the log again with the events of it that can be read, and keeps the damaged one beside it.
`

// Run is darban-core eventlog.
func Run(args []string, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		fmt.Fprint(stderr, Usage)
		return 2
	}
	switch args[0] {
	case "append":
	case "check", "repair":
		return whole(args[0], args[1:], stdout, stderr)
	default:
		fmt.Fprint(stderr, Usage)
		return 2
	}
	flags := flag.NewFlagSet("eventlog", flag.ContinueOnError)
	flags.SetOutput(io.Discard)
	dir := flags.String("dir", "", "")
	kind := flags.String("kind", "", "")
	profile := flags.String("profile", "", "")
	usersDir := flags.String("users", "", "")
	detail := flags.String("detail", "", "")
	if err := flags.Parse(args[1:]); err != nil || flags.NArg() > 0 || *dir == "" || *kind == "" {
		fmt.Fprint(stderr, Usage)
		return 2
	}
	user := ""
	if *profile != "" && *usersDir != "" {
		// Who holds the profile, read as it is now; a profile no user holds, or a store not made, names none.
		if u, err := (&users.Store{Dir: *usersDir}).Holder(*profile); err == nil {
			user = u.ID
		}
	}
	if _, err := (&Log{Dir: *dir}).Append(*kind, user, *profile, *detail); err != nil {
		fmt.Fprintf(stderr, "ERROR: %v\n", err)
		return 1
	}
	return 0
}

// whole is check or repair, of the whole log.
func whole(command string, args []string, stdout, stderr io.Writer) int {
	flags := flag.NewFlagSet("eventlog", flag.ContinueOnError)
	flags.SetOutput(io.Discard)
	dir := flags.String("dir", "", "")
	if err := flags.Parse(args); err != nil || flags.NArg() > 0 || *dir == "" {
		fmt.Fprint(stderr, Usage)
		return 2
	}
	l := &Log{Dir: *dir}
	if command == "check" {
		if err := l.Check(); err != nil {
			fmt.Fprintf(stderr, "ERROR: %v\n", err)
			return 1
		}
		return 0
	}
	done, err := l.Repair()
	for _, r := range done {
		fmt.Fprintf(stdout, "Repaired: %d events are kept, and %d lines that are no events are left out. The damaged file is kept as %s.\n",
			r.Kept, r.Dropped, r.Aside)
	}
	if err != nil {
		fmt.Fprintf(stderr, "ERROR: %v\n", err)
		return 1
	}
	if len(done) == 0 {
		fmt.Fprintln(stdout, "The log of events is not damaged. Nothing was changed.")
	}
	return 0
}
