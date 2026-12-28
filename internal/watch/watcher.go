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
	"strconv"
	"strings"
	"time"

	"github.com/MohZeh/Darban-VPN/v2/internal/usage"
)

// Usage is the help of darban-core watch.
const Usage = `
watch --dir DIR
  while DIR/users.json names somebody, reads the counters of "table ip darban_volume" every 10 seconds, and makes DIR/check-now when
  a user has moved most of what was left to them, or once at a start long after the last answer: the five-minute check then runs at once.
  Ends when the file is gone. The check
  and the job of the connection events write the file (darban-core users denied and connected, with --watch DIR)
`

const (
	// Every is the time between two readings.
	Every = 10 * time.Second
	// readTime is how long nft may take for one. A longer time between two readings is no reason to wait longer for it.
	readTime = 4 * time.Second
	// RequestName is the file that asks for the check, in the watcher's folder. darban-sweep.path waits for it.
	RequestName = "check-now"
	// floor is the least a user moves before the check is asked for, so one with little left does not have it asked for at each
	// reading. It is no bound on what passes the limit: that is what the user moves in one reading and one check, about 13 seconds,
	// whatever was left (docs/design/users-and-profiles.md).
	floor = 1 << 20
	// firstWait and lastWait are how many readings lie between two requests that change nothing: 10 seconds, then twice as many
	// each time, up to 5 minutes.
	firstWait, lastWait = 1, 30
	// startName is the file that says when a watcher last asked for the check because it had just started, in hundredths of a second
	// since boot, and startWait how long none does so again: a watcher that fails again and again asks once in a minute.
	startName = "asked-at-start"
	startWait = 6000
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
	ctx, cancel := context.WithTimeout(context.Background(), readTime)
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

// uptime is the time since boot, as the file has its times.
func uptime() (int64, error) {
	data, err := os.ReadFile("/proc/uptime")
	if err != nil {
		return 0, err
	}
	first, _, _ := strings.Cut(string(data), " ")
	seconds, err := strconv.ParseFloat(first, 64)
	if err != nil {
		return 0, fmt.Errorf("/proc/uptime: %w", err)
	}
	return int64(seconds * 100), nil
}

// missed reports whether a watcher that starts at up asks for the check: what was moved since the numbers of f is known to nobody when
// they are older than one reading, as after an update or a failure. A file without an answer yet is as old as its first connection.
func missed(dir string, f *File, up int64) (bool, error) {
	since := f.Counted
	if since == 0 {
		since = up
		for _, u := range f.Users {
			for _, a := range u.Addresses {
				since = min(since, a.At)
			}
		}
	}
	if up-since <= int64(Every/(10*time.Millisecond)) {
		return false, nil
	}
	path := filepath.Join(dir, startName)
	if data, err := os.ReadFile(path); err == nil {
		if last, err := strconv.ParseInt(string(data), 10, 64); err == nil && last <= up && up-last < startWait {
			return false, nil
		}
	}
	// Without the mark nothing would hold the next one back.
	if err := os.WriteFile(path, strconv.AppendInt(nil, up, 10), 0o600); err != nil {
		return false, err
	}
	return true, nil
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
	run(*dir, &Watcher{Read: counters}, ticks.C, uptime, stderr)
	return 0
}

// run looks once now and once for each tick, until the file is gone.
func run(dir string, w *Watcher, ticks <-chan time.Time, uptime func() (int64, error), stderr io.Writer) {
	said := ""
	for first := true; ; first = false {
		f, err := Read(dir)
		if f == nil && err == nil {
			return
		}
		ask, err := w.Look(f, err)
		if first && f != nil {
			up, late := uptime()
			start := false
			if late == nil {
				start, late = missed(dir, f, up)
			}
			ask, err = ask || start, errors.Join(err, late)
		}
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
