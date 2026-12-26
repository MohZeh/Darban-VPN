package watch

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"time"

	"github.com/MohZeh/Darban-VPN/internal/usage"
)

// Usage is the help of darban-core watch.
const Usage = `
watch --dir DIR
  while DIR/users.json names somebody, reads the counters of "table ip darban_volume" every 5 seconds, and makes DIR/check-now when
  a user has moved most of what was left to them: the five-minute check then runs at once. Ends when the file is gone. The check
  and the job of the connection events write the file (darban-core users denied and connected, with --watch DIR)
`

const (
	// Every is the time between two readings.
	Every = 5 * time.Second
	// RequestName is the file that asks for the check, in the watcher's folder. darban-sweep.path waits for it.
	RequestName = "check-now"
	// floor is the least a user moves before the check is asked for: whoever has less left passes the limit by no more than this.
	floor = 1 << 20
	// firstWait and lastWait are how many readings lie between two requests that change nothing: 10 seconds, then twice as many
	// each time, up to 5 minutes.
	firstWait, lastWait = 2, 60
)

// border is what a user with left bytes moves, as the counters say it, before the check is asked for. The packet filter counts up to
// 16% less than OpenVPN, so at 80% the limit is not passed yet, whatever the packets are.
func border(left uint64) uint64 { return max(left/5*4, floor) }

// Watcher keeps what it saw between two looks.
type Watcher struct {
	// Read reads the counters.
	Read func() (usage.Reading, error)

	looks   int64
	last    *usage.Reading
	counted int64
	moved   map[string]uint64 // by user, since the answer of OpenVPN that the file comes from
	asked   map[string]uint64 // what was left to a user when the check was asked for because of them
	failed  int
	next    int64
	wait    int64
}

// Look is one look at the counters, with the file as it is now, or why that cannot be read. It reports whether to ask for the
// check, and why the look saw nothing, if it did not.
func (w *Watcher) Look(f *File, fileErr error) (bool, error) {
	w.looks++
	now, err := w.Read()
	grown := func(string) uint64 { return 0 }
	switch {
	case err != nil:
		if w.last == nil {
			// Counters that are loaded after this begin at 0.
			w.last = &usage.Reading{}
		}
	default:
		if before := w.last; before != nil {
			grown = func(a string) uint64 {
				if now.Table != before.Table {
					return now.Bytes[a]
				}
				return now.Bytes[a] - min(before.Bytes[a], now.Bytes[a])
			}
		}
		w.last = &now
	}
	if err = errors.Join(err, fileErr); err != nil {
		w.failed++
	} else {
		w.failed = 0
	}
	// The counters may be loaded a moment after the first connection, so one look that fails is nothing.
	due, fresh := w.failed > 1, false
	if f != nil {
		if w.moved == nil || f.Counted != w.counted {
			// The answer came after the last reading, so what is moved since then is at least what is moved since the answer.
			w.counted, w.moved = f.Counted, map[string]uint64{}
		}
		moved, asked := map[string]uint64{}, map[string]uint64{}
		for _, u := range f.Users {
			moved[u.ID] = w.moved[u.ID]
			for _, a := range u.Addresses {
				moved[u.ID] += grown(a.Address)
			}
			before, was := w.asked[u.ID]
			if was {
				asked[u.ID] = before
			}
			if moved[u.ID] >= border(u.Left) {
				due = true
				// The check that was asked for before counted nothing more of this user.
				fresh = fresh || !was || before != u.Left
				asked[u.ID] = u.Left
			}
		}
		w.moved = moved
		if due && (fresh || w.looks >= w.next) {
			w.asked = asked
		}
	}
	if !due || !fresh && w.looks < w.next {
		return false, err
	}
	if fresh || w.wait == 0 || w.looks > w.next+w.wait {
		w.wait = firstWait
	} else {
		w.wait = min(2*w.wait, lastWait)
	}
	w.next = w.looks + w.wait
	return true, err
}

// counters reads the counters with nft.
func counters() (usage.Reading, error) {
	ctx, cancel := context.WithTimeout(context.Background(), Every-time.Second)
	defer cancel()
	out, err := exec.CommandContext(ctx, "nft", "-j", "list", "table", "ip", usage.MeterTable).Output()
	if err != nil {
		return usage.Reading{}, fmt.Errorf("the counters: %w", err)
	}
	return usage.ParseReading(out)
}

// request asks for the check. A request that is still there is the same one.
func request(dir string) error {
	f, err := os.OpenFile(filepath.Join(dir, RequestName), os.O_CREATE|os.O_WRONLY, 0o600)
	if err != nil {
		return err
	}
	return f.Close()
}

// Run is darban-core watch.
func Run(args []string, stderr io.Writer) int {
	flags := flag.NewFlagSet("watch", flag.ContinueOnError)
	flags.SetOutput(io.Discard)
	dir := flags.String("dir", "", "")
	if err := flags.Parse(args); err != nil || flags.NArg() != 0 || *dir == "" {
		fmt.Fprint(stderr, Usage)
		return 2
	}
	ticks := time.NewTicker(Every)
	defer ticks.Stop()
	run(*dir, &Watcher{Read: counters}, ticks.C, stderr)
	return 0
}

// run looks once now and once for each tick, until the file is gone.
func run(dir string, w *Watcher, ticks <-chan time.Time, stderr io.Writer) {
	said := ""
	for {
		f, err := Read(dir)
		if f == nil && err == nil {
			return
		}
		ask, err := w.Look(f, err)
		if ask {
			err = errors.Join(err, request(dir))
		}
		// Each trouble is said once, and again only after a look without any.
		why := ""
		if err != nil {
			why = err.Error()
		}
		if why != said && why != "" {
			fmt.Fprintf(stderr, "WARNING: %s\n", why)
		}
		said = why
		<-ticks
	}
}
