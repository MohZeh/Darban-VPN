package queue

import (
	"bufio"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"strings"

	"github.com/MohZeh/Darban-VPN/v2/internal/eventlog"
	"github.com/MohZeh/Darban-VPN/v2/internal/records"
	"github.com/MohZeh/Darban-VPN/v2/internal/users"
)

// Usage is the part of darban-core's usage about the queue.
const Usage = `
darban-core queue COMMAND [options]: the queue of the connection events (lib/darban/events.sh). The caller holds its lock.
  take --dir DIR --run NAME --claim N --limit N
           moves at most --claim entries of new/ to work/, and reads and checks what is due there; one that is not an
           event goes to bad/. Prints "taken N", "rejected N LAST" when some were set aside, "left" when more than
           --limit are due, then for each event, the oldest first, "event NAME first|again" and its twelve fields
  finish --dir DIR --log DIR --users DIR < RESULTS
           reads "done NAME connect|disconnect PROFILE" for each event that was applied, and "later NAME WHY" for each that
           was not, by tabs. The first go to the log of events.since, with one write, and leave the queue; the others wait
`

var errUsage = errors.New("usage")

// Run is darban-core queue.
func Run(args []string, stdin io.Reader, stdout, stderr io.Writer) int {
	err := run(args, stdin, stdout)
	if errors.Is(err, errUsage) {
		fmt.Fprint(stderr, Usage)
		return 2
	}
	if err != nil {
		fmt.Fprintf(stderr, "ERROR: %v\n", err)
		return 1
	}
	return 0
}

func run(args []string, stdin io.Reader, stdout io.Writer) error {
	if len(args) == 0 {
		return errUsage
	}
	flags := flag.NewFlagSet("queue", flag.ContinueOnError)
	flags.SetOutput(io.Discard)
	dir := flags.String("dir", "", "")
	switch args[0] {
	case "take":
		name := flags.String("run", "", "")
		claim := flags.Int("claim", -1, "")
		limit := flags.Int("limit", -1, "")
		if flags.Parse(args[1:]) != nil || flags.NArg() > 0 || *dir == "" || !nameForm.MatchString(*name) || *claim < 0 || *limit < 0 {
			return errUsage
		}
		boot, err := os.ReadFile("/proc/sys/kernel/random/boot_id")
		if err != nil {
			return err
		}
		t, err := (&Queue{Dir: *dir, Boot: strings.TrimSpace(string(boot))}).Take(*name, *claim, *limit)
		if err != nil {
			return err
		}
		w := records.NewWriter(stdout)
		w.Write("taken", fmt.Sprint(t.Claimed))
		if t.Rejected > 0 {
			w.Write("rejected", fmt.Sprint(t.Rejected), t.Last)
		}
		if t.Left {
			w.Write("left")
		}
		for _, e := range t.Entries {
			look := "first"
			if e.Again {
				look = "again"
			}
			w.Write(append([]string{"event", e.Name, look}, e.Fields...)...)
		}
		return w.Flush()
	case "finish":
		log := flags.String("log", "", "")
		usersDir := flags.String("users", "", "")
		if flags.Parse(args[1:]) != nil || flags.NArg() > 0 || *dir == "" || *log == "" || *usersDir == "" {
			return errUsage
		}
		var results []Result
		scan := bufio.NewScanner(stdin)
		for scan.Scan() {
			r, ok := resultOf(scan.Text())
			if !ok {
				return fmt.Errorf("not a result of an event: %q", scan.Text())
			}
			results = append(results, r)
		}
		if err := scan.Err(); err != nil {
			return err
		}
		return (&Queue{Dir: *dir}).Finish(&eventlog.Log{Dir: *log}, &users.Store{Dir: *usersDir}, results)
	}
	return errUsage
}
