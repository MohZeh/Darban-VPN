// Package queue reads the queue of the connection events, for the job that applies them (lib/darban/events.sh). OpenVPN's
// user writes one line for each event into new/. Take moves each entry to work/, where that user cannot reach it, reads it
// once, checks it, and sets aside in bad/ whatever is not an event. Finish ends a turn: what was applied goes to the log of
// events.since, all of it with one write, and leaves the queue; what could not be applied waits. The caller holds the lock
// of the queue, so one job at a time reads it.
package queue

import (
	"cmp"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/MohZeh/Darban-VPN/internal/eventlog"
	"github.com/MohZeh/Darban-VPN/internal/ledger"
	"github.com/MohZeh/Darban-VPN/internal/users"
)

// Rerun is the mark the job leaves in new/ when it stopped with work left.
const Rerun = ".darban-rerun"

// maxLine is the most bytes an entry may have.
const maxLine = 512

// lineForm is an entry as bin/darban-ovpn-event writes it. Its fields: the kind, the client, the boot, the hundredths of a
// second since boot, the microseconds of the clock, the address, the serial, the bytes received and sent, the seconds, the
// start, the share when the profile names one, and at an end the address in the tunnel, after an @.
var lineForm = regexp.MustCompile(`^darban-event 1 (connect|disconnect) ([A-Za-z0-9][A-Za-z0-9._@+-]{0,127}) ([0-9a-f-]{36}) ([0-9]{1,12}) ([0-9]{16}) ([0-9A-Fa-f.:]{2,45}|-) ([0-9A-Fa-f:]{1,64}|-) ([0-9]{1,20}|-) ([0-9]{1,20}|-) ([0-9]{1,10}|-) ([0-9]{1,12}|-)( [0-9a-f]{16})?( @[0-9]{1,3}(?:\.[0-9]{1,3}){3})?$`)

// nameForm is the name of an entry in work/, which only root gives.
var nameForm = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$`)

// Queue is the folder of the queue, with new/, work/ and bad/ in it.
type Queue struct {
	Dir  string
	Boot string // the ID of this boot: the queue is a tmpfs, so an event of another boot cannot be real
	Now  func() time.Time
}

// Entry is one event of work/.
type Entry struct {
	Name   string
	Again  bool     // it could not be applied before, and waited
	Fields []string // the thirteen of lineForm; the last two are - without a share, and without an address in the tunnel

	at uint64
}

// Taken is what Take found.
type Taken struct {
	Entries  []Entry // the oldest first, by the clock inside each
	Claimed  int     // moved from new/ to work/
	Rejected int     // set aside in bad/
	Last     string  // the last one set aside, and why
	Left     bool    // more is due than was asked for
}

func (q *Queue) now() time.Time {
	if q.Now != nil {
		return q.Now()
	}
	return time.Now()
}

func (q *Queue) path(parts ...string) string {
	return filepath.Join(append([]string{q.Dir}, parts...)...)
}

// Take moves at most claim entries of new/ to work/, under names that begin with run, and gives at most limit of those in work/
// that are due. Each is read once: its checks, its order and what is applied all come from that copy.
func (q *Queue) Take(run string, claim, limit int) (Taken, error) {
	var t Taken
	dir, err := os.Stat(q.path("new"))
	if err != nil {
		return t, err
	}
	uid, _ := owner(dir)
	if t.Claimed, err = q.claim(run, claim); err != nil {
		return t, err
	}
	names, err := list(q.path("work"))
	if err != nil {
		return t, err
	}
	now := q.now().Unix()
	for _, name := range names {
		if strings.HasSuffix(name, ".next") || !nameForm.MatchString(name) {
			continue
		}
		_, due, again := q.waiting(name)
		if again && due > now {
			continue
		}
		fields, why, err := read(q.path("work", name), uid)
		if errors.Is(err, os.ErrNotExist) {
			continue
		}
		if why == "" && fields[2] != q.Boot {
			why = "from another boot"
		}
		if why != "" {
			q.reject(name, why)
			t.Rejected++
			t.Last = name + ": " + why
			continue
		}
		at, _ := strconv.ParseUint(fields[3], 10, 64)
		t.Entries = append(t.Entries, Entry{Name: name, Again: again, Fields: fields, at: at})
	}
	slices.SortFunc(t.Entries, func(a, b Entry) int {
		return cmp.Or(cmp.Compare(a.at, b.at), strings.Compare(a.Name, b.Name))
	})
	if len(t.Entries) > limit {
		t.Entries, t.Left = t.Entries[:limit], true
	}
	return t, nil
}

// claim moves entries of new/ to work/, each under a name nothing there has, so none is ever overwritten.
func (q *Queue) claim(run string, most int) (int, error) {
	names, err := list(q.path("new"))
	if err != nil {
		return 0, err
	}
	claimed, seq := 0, 0
	for _, name := range names {
		from := q.path("new", name)
		if name == Rerun {
			// The mark of an earlier run of this job, owned by its own user, which OpenVPN's user cannot be.
			if info, err := os.Lstat(from); err == nil && info.Mode()&fs.ModeSymlink == 0 {
				if uid, _ := owner(info); int(uid) == os.Geteuid() {
					os.Remove(from)
					continue
				}
			}
		}
		if claimed >= most {
			break
		}
		to := ""
		for to == "" {
			seq++
			to = q.path("work", fmt.Sprintf("%s-%d", run, seq))
			if exists(to) || exists(to+".next") {
				to = ""
			}
		}
		// One that cannot be moved stays in new/ for the next run.
		if os.Rename(from, to) == nil {
			claimed++
		}
	}
	return claimed, nil
}

// read is the one line of an event, its fields, or why it is not one. An error is that there is no such file any more.
func read(path string, uid uint32) (fields []string, why string, err error) {
	info, err := os.Lstat(path)
	if errors.Is(err, os.ErrNotExist) {
		return nil, "", err
	}
	if err != nil {
		return nil, "cannot be read", nil
	}
	if info.Mode()&fs.ModeSymlink != 0 {
		return nil, "a symbolic link", nil
	}
	if kind := kindOf(info); kind != "" {
		return nil, "not a regular file but a " + kind, nil
	}
	by, links := owner(info)
	switch {
	case by != uid:
		return nil, fmt.Sprintf("written by uid %d, not by OpenVPN's user", by), nil
	case links != 1:
		return nil, "a file with more than one hard link", nil
	case info.Size() > maxLine:
		return nil, "longer than 512 bytes", nil
	}
	f, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if err != nil {
		return nil, "cannot be read", nil
	}
	defer f.Close()
	data, err := io.ReadAll(io.LimitReader(f, maxLine+1))
	if err != nil {
		return nil, "cannot be read", nil
	}
	if len(data) > maxLine {
		return nil, "longer than 512 bytes", nil
	}
	m := lineForm.FindStringSubmatch(strings.TrimRight(string(data), "\n"))
	if m == nil {
		return nil, "not an event line", nil
	}
	fields = m[1:]
	for i, mark := range map[int]string{11: " ", 12: " @"} {
		if fields[i] = strings.TrimPrefix(fields[i], mark); fields[i] == "" {
			fields[i] = "-"
		}
	}
	return fields, "", nil
}

// kindOf is what an entry is when it is not a file with something in it, else "".
func kindOf(info fs.FileInfo) string {
	switch mode := info.Mode(); {
	case mode.IsRegular() && info.Size() == 0:
		return "regular empty file"
	case mode.IsRegular():
		return ""
	case mode.IsDir():
		return "directory"
	case mode&fs.ModeNamedPipe != 0:
		return "fifo"
	case mode&fs.ModeSocket != 0:
		return "socket"
	}
	return "special file"
}

// reject sets an entry aside with its reason. Its content is never logged.
func (q *Queue) reject(name, why string) {
	path := q.path("work", name)
	if os.Rename(path, q.path("bad", name)) != nil {
		os.RemoveAll(path)
	}
	os.Remove(path + ".next")
	os.WriteFile(q.path("bad", name+".why"), []byte(why+"\n"), 0o600)
}

// waiting reads NAME.next: how often an event could not be applied, and when it is due again.
func (q *Queue) waiting(name string) (tries, due int64, ok bool) {
	info, err := os.Lstat(q.path("work", name+".next"))
	if err != nil || !info.Mode().IsRegular() {
		return 0, 0, false
	}
	data, _ := os.ReadFile(q.path("work", name+".next"))
	f := append(strings.Fields(string(data)), "", "")
	tries, _ = strconv.ParseInt(f[0], 10, 64)
	due, _ = strconv.ParseInt(f[1], 10, 64)
	return tries, due, true
}

// Result is what became of one entry of Take: applied, or why it could not be.
type Result struct {
	Name    string
	Connect bool
	Profile string
	Why     string
}

// Finish writes the events that were applied to log, together, and deletes their entries: after, so a crash in between applies
// and writes them again, and none is lost. The others wait. A log that cannot be written stops nothing: its error is returned
// once the queue is in order.
func (q *Queue) Finish(log *eventlog.Log, store *users.Store, results []Result) error {
	var entries []eventlog.Entry
	var profiles []string
	for _, r := range results {
		if r.Why == "" {
			profiles = append(profiles, r.Profile)
		}
	}
	if len(profiles) > 0 {
		// Who holds each profile, read as it is now. A profile no user holds names none.
		holders, _ := store.Holders(profiles)
		for _, r := range results {
			if r.Why == "" {
				kind := eventlog.Disconnected
				if r.Connect {
					kind = eventlog.Connected
				}
				entries = append(entries, eventlog.Entry{Kind: kind, User: holders[r.Profile], Profile: r.Profile})
			}
		}
	}
	_, failed := log.AppendAll(entries)
	for _, r := range results {
		var err error
		if r.Why != "" {
			err = q.later(r.Name, r.Why)
		} else if err = remove(q.path("work", r.Name)); err == nil {
			// The entry first: without its mark it would count as one that is read for the first time.
			err = remove(q.path("work", r.Name+".next"))
		}
		failed = errors.Join(failed, err)
	}
	return failed
}

// later makes a good event that could not be applied now wait at least 30 seconds, then a minute, then five minutes, then
// until each next check. Nothing wakes the job at those times: the next event or the five-minute check does, so it is
// tried again by that check at the latest. It is never called malformed.
func (q *Queue) later(name, why string) error {
	tries, _, _ := q.waiting(name)
	tries = max(tries, 0) + 1
	wait := int64(240)
	switch tries {
	case 1:
		wait = 30
	case 2:
		wait = 60
	case 3:
		wait = 300
	}
	return os.WriteFile(q.path("work", name+".next"), fmt.Appendf(nil, "%d %d %s\n", tries, q.now().Unix()+wait, why), 0o600)
}

// list are the names in a folder, the hidden ones too, in their order.
func list(dir string) ([]string, error) {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return nil, err
	}
	names := make([]string, len(entries))
	for i, e := range entries {
		names[i] = e.Name()
	}
	return names, nil
}

func exists(path string) bool {
	_, err := os.Lstat(path)
	return !errors.Is(err, os.ErrNotExist)
}

func remove(path string) error {
	if err := os.Remove(path); err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	return nil
}

// resultOf reads one line of what the job says of a turn: "done NAME connect|disconnect PROFILE" or "later NAME WHY", by tabs.
func resultOf(line string) (Result, bool) {
	f := strings.Split(line, "\t")
	if len(f) < 3 || !nameForm.MatchString(f[1]) {
		return Result{}, false
	}
	switch {
	case f[0] == "done" && len(f) == 4 && (f[2] == "connect" || f[2] == "disconnect") && ledger.ID.MatchString(f[3]):
		return Result{Name: f[1], Connect: f[2] == "connect", Profile: f[3]}, true
	case f[0] == "later" && len(f) == 3 && f[2] != "":
		return Result{Name: f[1], Why: f[2]}, true
	}
	return Result{}, false
}

// owner is the user a file belongs to, and how many names it has.
func owner(info fs.FileInfo) (uid uint32, links uint64) {
	st, ok := info.Sys().(*syscall.Stat_t)
	if !ok {
		return ^uint32(0), 0
	}
	return st.Uid, uint64(st.Nlink)
}
