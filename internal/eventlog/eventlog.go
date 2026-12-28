// Package eventlog keeps the events the machine interface gives with events.since: a connection, its end, a change
// of settings rolled back. Each has a number of its own, Seq, one more than the one before, which a reader keeps as
// its cursor. The log is one file of JSON lines, events.jsonl, appended under events.jsonl.lock; past Rotate bytes it
// becomes events.1.jsonl, replacing the one before, so the oldest events go. Every event names its node and its
// engine. An event is written after what it tells has happened, and a crash in between may write it twice: a
// reader takes the log as "at least once".
package eventlog

import (
	"bufio"
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"syscall"
	"time"

	v1 "github.com/MohZeh/Darban-VPN/v2/api/v1"
	"github.com/MohZeh/Darban-VPN/v2/internal/ledger"
	"github.com/MohZeh/Darban-VPN/v2/internal/strictjson"
)

// The files of the log, in its folder.
const (
	File   = "events.jsonl"
	Old    = "events.1.jsonl"
	Rotate = 4 << 20
)

// The kinds of events written now.
const (
	Connected          = "connected"
	Disconnected       = "disconnected"
	SettingsRolledBack = "settings_rolled_back"
)

// Kinds are the kinds an event may have.
var Kinds = map[string]bool{Connected: true, Disconnected: true, SettingsRolledBack: true}

var detailForm = regexp.MustCompile(`^[A-Za-z0-9._:@+-]{1,128}$`)

// Log is the folder of one log.
type Log struct {
	Dir string
	Now func() time.Time
}

func (l *Log) path(name string) string { return filepath.Join(l.Dir, name) }

// Entry is one event to write. User, Profile and Detail may be "".
type Entry struct{ Kind, User, Profile, Detail string }

func (e Entry) check() error {
	if !Kinds[e.Kind] {
		return fmt.Errorf("no event kind %q", e.Kind)
	}
	for _, v := range []string{e.User, e.Profile, e.Detail} {
		if v != "" && !detailForm.MatchString(v) {
			return fmt.Errorf("not a value of an event: %q", v)
		}
	}
	return nil
}

// Append writes one event of kind, with its node and its engine, and gives it the next Seq. profile, user and detail
// may be "". It returns the event written.
func (l *Log) Append(kind, user, profile, detail string) (v1.Event, error) {
	out, err := l.AppendAll([]Entry{{Kind: kind, User: user, Profile: profile, Detail: detail}})
	if err != nil {
		return v1.Event{}, err
	}
	return out[0], nil
}

// AppendAll is Append for several events, in their order: the log is read once, to know the last Seq, and written and
// synced once. One that is no event stops them all, before anything is written.
func (l *Log) AppendAll(entries []Entry) ([]v1.Event, error) {
	if len(entries) == 0 {
		return nil, nil
	}
	for _, e := range entries {
		if err := e.check(); err != nil {
			return nil, err
		}
	}
	if err := os.MkdirAll(l.Dir, 0o700); err != nil {
		return nil, err
	}
	unlock, err := lock(l.path(File) + ".lock")
	if err != nil {
		return nil, err
	}
	defer unlock()
	last, err := l.last()
	if err != nil {
		return nil, err
	}
	now := time.Now()
	if l.Now != nil {
		now = l.Now()
	}
	out := make([]v1.Event, len(entries))
	var lines []byte
	for i, e := range entries {
		out[i] = v1.Event{Seq: last + 1 + uint64(i), Time: now.Unix(), Kind: e.Kind, Node: v1.NodeLocal, Engine: v1.EngineOpenVPN,
			User: e.User, Profile: e.Profile, Detail: e.Detail}
		line, err := json.Marshal(out[i])
		if err != nil {
			return nil, err
		}
		lines = append(append(lines, line...), '\n')
	}
	if info, err := os.Stat(l.path(File)); err == nil && info.Size() >= Rotate {
		if err := os.Rename(l.path(File), l.path(Old)); err != nil {
			return nil, err
		}
	}
	f, err := os.OpenFile(l.path(File), os.O_APPEND|os.O_CREATE|os.O_RDWR|syscall.O_NOFOLLOW, 0o600)
	if err != nil {
		return nil, err
	}
	// A line a stopped process left cut short is cut off, so these events begin a line of their own.
	if err := trimTorn(f); err != nil {
		f.Close()
		return nil, err
	}
	if _, err := f.Write(lines); err != nil {
		f.Close()
		return nil, err
	}
	if err := f.Sync(); err != nil {
		f.Close()
		return nil, err
	}
	return out, f.Close()
}

// last is the Seq of the newest event, 0 for none.
func (l *Log) last() (uint64, error) {
	for _, name := range []string{File, Old} {
		events, err := l.read(name)
		if err != nil {
			return 0, err
		}
		if len(events) > 0 {
			return events[len(events)-1].Seq, nil
		}
	}
	return 0, nil
}

// read are the events of one file, the oldest first. A last line cut short, by a process that stopped while it wrote
// it, is left out; any other line that is not an event is a damage, and stops the read (H6).
func (l *Log) read(name string) ([]v1.Event, error) {
	data, err := os.ReadFile(l.path(name))
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	var out []v1.Event
	complete := len(data) == 0 || data[len(data)-1] == '\n'
	scanner := bufio.NewScanner(bytes.NewReader(data))
	scanner.Buffer(make([]byte, 0, 64<<10), 1<<20)
	n := bytes.Count(data, []byte{'\n'})
	i := 0
	for scanner.Scan() {
		i++
		var e v1.Event
		if err := strictjson.Decode(scanner.Bytes(), &e); err != nil {
			if i > n && !complete {
				break
			}
			return nil, ledger.Damaged(l.path(name), "line %d: %v", i, err)
		}
		out = append(out, e)
	}
	return out, scanner.Err()
}

// Check reads the whole log, as Since does, and changes nothing. Its error names the file and the line that is damaged.
func (l *Log) Check() error {
	for _, name := range []string{Old, File} {
		if _, err := l.read(name); err != nil {
			return err
		}
	}
	return nil
}

// Repaired is what Repair did with one file.
type Repaired struct {
	Aside         string // where the damaged file is kept, as it was
	Kept, Dropped int    // the events kept, and the lines that are no events
}

// Repair writes each damaged file of the log again with the lines of it that are events, so the numbers go on after the
// newest of them. The damaged file is kept beside it, under a name of its own: nothing is deleted. A file that is not
// damaged is not touched.
func (l *Log) Repair() ([]Repaired, error) {
	unlock, err := lock(l.path(File) + ".lock")
	if err != nil {
		return nil, err
	}
	defer unlock()
	now := time.Now()
	if l.Now != nil {
		now = l.Now()
	}
	var out []Repaired
	for _, name := range []string{Old, File} {
		if _, err := l.read(name); err == nil {
			continue
		}
		data, err := os.ReadFile(l.path(name))
		if err != nil {
			return out, err
		}
		done := Repaired{Aside: fmt.Sprintf("%s.damaged-%d", l.path(name), now.Unix())}
		var good []byte
		for _, line := range bytes.Split(data, []byte{'\n'}) {
			var e v1.Event
			switch {
			case len(line) == 0:
			case strictjson.Decode(line, &e) != nil:
				done.Dropped++
			default:
				done.Kept++
				good = append(append(good, line...), '\n')
			}
		}
		// A second name first, so the damaged file is never without one.
		if err := os.Link(l.path(name), done.Aside); err != nil {
			return out, err
		}
		if err := ledger.Write(l.path(name), good); err != nil {
			return out, err
		}
		out = append(out, done)
	}
	return out, nil
}

// The size of a page of Since.
const (
	DefaultLimit = 100
	MaxLimit     = 1000
)

// Since are the events after the cursor since that keep takes (nil takes all), the oldest first, at most limit (0 is
// DefaultLimit), and the cursor to ask from next: the Seq of the last event looked at, so the events keep leaves out
// are not looked at again, or since when there is none newer.
func (l *Log) Since(since uint64, limit int, keep func(v1.Event) bool) ([]v1.Event, uint64, error) {
	if limit <= 0 {
		limit = DefaultLimit
	}
	limit = min(limit, MaxLimit)
	out := []v1.Event{}
	next := since
	for _, name := range []string{Old, File} {
		events, err := l.read(name)
		if err != nil {
			return nil, 0, err
		}
		for _, e := range events {
			if len(out) == limit {
				return out, next, nil
			}
			if e.Seq <= since {
				continue
			}
			next = e.Seq
			if keep == nil || keep(e) {
				out = append(out, e)
			}
		}
	}
	return out, next, nil
}

// trimTorn cuts off a last line that does not end.
func trimTorn(f *os.File) error {
	info, err := f.Stat()
	if err != nil || info.Size() == 0 {
		return err
	}
	tail := min(info.Size(), 64<<10)
	buf := make([]byte, tail)
	if _, err := f.ReadAt(buf, info.Size()-tail); err != nil {
		return err
	}
	if buf[len(buf)-1] == '\n' {
		return nil
	}
	cut := bytes.LastIndexByte(buf, '\n')
	if cut < 0 && info.Size() > tail {
		return ledger.Damaged(f.Name(), "a line longer than %d bytes", tail)
	}
	return f.Truncate(info.Size() - tail + int64(cut+1))
}
