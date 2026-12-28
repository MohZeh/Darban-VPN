package queue

import (
	"bytes"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/MohZeh/Darban-VPN/v2/internal/eventlog"
	"github.com/MohZeh/Darban-VPN/v2/internal/users"
)

const boot = "0b5f3c2e-7a41-4d7c-9a51-6f0e2d8c1b3a"

func newQueue(t *testing.T) *Queue {
	t.Helper()
	q := &Queue{Dir: t.TempDir(), Boot: boot, Now: func() time.Time { return time.Unix(1800000000, 0) }}
	for _, dir := range []string{"new", "work", "bad"} {
		if err := os.Mkdir(q.path(dir), 0o700); err != nil {
			t.Fatal(err)
		}
	}
	return q
}

func line(kind, name string, cs int) string {
	return fmt.Sprintf("darban-event 1 %s %s %s %d 1700000000000001 198.51.100.7 1a:2B - - - -\n", kind, name, boot, cs)
}

func put(t *testing.T, path, text string) {
	t.Helper()
	if err := os.WriteFile(path, []byte(text), 0o600); err != nil {
		t.Fatal(err)
	}
}

func take(t *testing.T, q *Queue, claim, limit int) Taken {
	t.Helper()
	got, err := q.Take("7-1", claim, limit)
	if err != nil {
		t.Fatal(err)
	}
	return got
}

func clients(taken Taken) []string {
	var out []string
	for _, e := range taken.Entries {
		out = append(out, e.Fields[1])
	}
	return out
}

func TestEventsAreGivenOldestFirstAndMovedOutOfReach(t *testing.T) {
	q := newQueue(t)
	put(t, q.path("new", "a"), line("connect", "late", 900))
	put(t, q.path("new", ".b"), strings.TrimSuffix(line("disconnect", "early", 20), "\n")+" @10.8.0.2\n")
	put(t, q.path("new", "c"), strings.TrimSuffix(line("connect", "shared", 100), "\n")+" 0123456789abcdef\n")
	got := take(t, q, 500, 500)
	if want := []string{"early", "shared", "late"}; !slices.Equal(clients(got), want) || got.Claimed != 3 || got.Left || got.Rejected != 0 {
		t.Fatalf("%+v", got)
	}
	if e := got.Entries[1]; len(e.Fields) != 13 || e.Fields[0] != "connect" || e.Fields[6] != "1a:2B" || e.Fields[11] != "0123456789abcdef" || e.Fields[12] != "-" || e.Again {
		t.Errorf("%+v", e)
	}
	if e := got.Entries[0]; e.Fields[11] != "-" || e.Fields[12] != "10.8.0.2" {
		t.Errorf("without a share, with an address in the tunnel: %+v", e)
	}
	if left, _ := list(q.path("new")); len(left) != 0 {
		t.Errorf("still in new/: %v", left)
	}
	if work, _ := list(q.path("work")); len(work) != 3 {
		t.Errorf("in work/: %v", work)
	}
}

func TestWhatIsNotAnEventIsSetAside(t *testing.T) {
	q := newQueue(t)
	outside := filepath.Join(q.Dir, "outside")
	put(t, outside, "keep")
	cases := map[string]struct {
		make func(path string)
		why  string
	}{
		"link":     {func(p string) { os.Symlink(outside, p) }, "a symbolic link"},
		"fifo":     {func(p string) { syscall.Mkfifo(p, 0o600) }, "not a regular file but a fifo"},
		"folder":   {func(p string) { os.Mkdir(p, 0o700); put(t, filepath.Join(p, "in"), "x") }, "not a regular file but a directory"},
		"empty":    {func(p string) { put(t, p, "") }, "not a regular file but a regular empty file"},
		"hard":     {func(p string) { put(t, p, line("connect", "bob", 5)); os.Link(p, filepath.Join(q.Dir, "second")) }, "a file with more than one hard link"},
		"long":     {func(p string) { put(t, p, strings.Repeat("a", 513)) }, "longer than 512 bytes"},
		"garbage":  {func(p string) { put(t, p, "secret-content\n") }, "not an event line"},
		"two":      {func(p string) { put(t, p, line("connect", "bob", 5)+line("connect", "carol", 5)) }, "not an event line"},
		"nul":      {func(p string) { put(t, p, strings.Replace(line("connect", "bob", 5), "bob", "b\x00ob", 1)) }, "not an event line"},
		"path":     {func(p string) { put(t, p, line("connect", "../../bob", 5)) }, "not an event line"},
		"address":  {func(p string) { put(t, p, strings.TrimSuffix(line("disconnect", "bob", 5), "\n")+" 10.8.0.2\n") }, "not an event line"},
		"old boot": {func(p string) { put(t, p, strings.Replace(line("connect", "bob", 5), "0b5f", "1b5f", 1)) }, "from another boot"},
	}
	for name, c := range cases {
		t.Run(name, func(t *testing.T) {
			c.make(q.path("work", "x-1"))
			got := take(t, q, 0, 500)
			if len(got.Entries) != 0 || got.Rejected != 1 || got.Last != "x-1: "+c.why {
				t.Fatalf("%+v", got)
			}
			if why, _ := os.ReadFile(q.path("bad", "x-1.why")); string(why) != c.why+"\n" {
				t.Errorf("the reason kept: %q", why)
			}
			if !exists(q.path("bad", "x-1")) || exists(q.path("work", "x-1")) {
				t.Error("it is not in bad/")
			}
			os.RemoveAll(q.path("bad", "x-1"))
			os.Remove(filepath.Join(q.Dir, "second"))
		})
	}
	if data, _ := os.ReadFile(outside); string(data) != "keep" {
		t.Errorf("the target of the link: %q", data)
	}
	// An entry of another user than the one new/ belongs to.
	put(t, q.path("work", "x-1"), line("connect", "bob", 5))
	uid := uint32(os.Getuid())
	if _, why, _ := read(q.path("work", "x-1"), uid+1); why != fmt.Sprintf("written by uid %d, not by OpenVPN's user", uid) {
		t.Errorf("another owner: %q", why)
	}
}

func TestAnEntryIsNeverOverwritten(t *testing.T) {
	q := newQueue(t)
	put(t, q.path("work", "7-1-1"), line("connect", "dave", 5))
	put(t, q.path("work", "7-1-2.next"), "1 9999999999 why\n")
	put(t, q.path("new", "a"), line("connect", "erin", 6))
	if got := take(t, q, 500, 500); !slices.Equal(clients(got), []string{"dave", "erin"}) || got.Entries[1].Name != "7-1-3" {
		t.Errorf("%+v", got)
	}
}

func TestATurnStopsAtItsLimits(t *testing.T) {
	q := newQueue(t)
	put(t, q.path("new", Rerun), "")
	for i := range 7 {
		put(t, q.path("new", fmt.Sprint("n", i)), line("connect", fmt.Sprint("c", i), 10-i))
	}
	got := take(t, q, 5, 3)
	if got.Claimed != 5 || !got.Left || !slices.Equal(clients(got), []string{"c4", "c3", "c2"}) {
		t.Errorf("%+v", got)
	}
	if left, _ := list(q.path("new")); len(left) != 2 || exists(q.path("new", Rerun)) {
		t.Errorf("in new/: %v", left)
	}
	if got := take(t, q, 0, 5); got.Claimed != 0 || got.Left || len(got.Entries) != 5 {
		t.Errorf("exactly the limit: %+v", got)
	}
}

func TestAnEventThatFailedWaitsLongerEachTime(t *testing.T) {
	q := newQueue(t)
	now := int64(1800000000)
	q.Now = func() time.Time { return time.Unix(now, 0) }
	put(t, q.path("work", "x-1"), line("connect", "alice", 5))
	if got := take(t, q, 0, 5); len(got.Entries) != 1 || got.Entries[0].Again {
		t.Fatalf("%+v", got)
	}
	for i, wait := range []int64{30, 60, 300, 240, 240} {
		if err := q.Finish(&eventlog.Log{Dir: filepath.Join(q.Dir, "log")}, &users.Store{Dir: q.path("users")}, []Result{{Name: "x-1", Why: "the link files were busy"}}); err != nil {
			t.Fatal(err)
		}
		want := fmt.Sprintf("%d %d the link files were busy\n", i+1, now+wait)
		if data, _ := os.ReadFile(q.path("work", "x-1.next")); string(data) != want {
			t.Fatalf("%q, not %q", data, want)
		}
		now += wait - 1
		if got := take(t, q, 0, 5); len(got.Entries) != 0 || got.Rejected != 0 {
			t.Fatalf("before its time: %+v", got)
		}
		now++
		if got := take(t, q, 0, 5); len(got.Entries) != 1 || !got.Entries[0].Again {
			t.Fatalf("at its time: %+v", got)
		}
	}
	if exists(filepath.Join(q.Dir, "log", eventlog.File)) {
		t.Error("an event that waits was written to the log")
	}
}

func TestWhatWasAppliedGoesToTheLogAndLeavesTheQueue(t *testing.T) {
	q := newQueue(t)
	for _, name := range []string{"x-1", "x-1.next", "x-2", "x-3"} {
		put(t, q.path("work", name), "")
	}
	logDir := filepath.Join(q.Dir, "log")
	var stdout, stderr bytes.Buffer
	in := "done\tx-1\tconnect\talice\nlater\tx-3\tthe CA lock was busy\ndone\tx-2\tdisconnect\tbob\n"
	args := []string{"finish", "--dir", q.Dir, "--log", logDir, "--users", q.path("users")}
	if rc := Run(args, strings.NewReader(in), &stdout, &stderr); rc != 0 || stdout.Len() > 0 {
		t.Fatalf("exit %d: %s%s", rc, &stdout, &stderr)
	}
	log := &eventlog.Log{Dir: logDir}
	got, _, err := log.Since(0, 0, nil)
	if err != nil || len(got) != 2 || got[0].Kind != "connected" || got[0].Profile != "alice" || got[1].Kind != "disconnected" || got[1].Profile != "bob" || got[1].Seq != 2 {
		t.Fatalf("%+v %v", got, err)
	}
	if work, _ := list(q.path("work")); !slices.Equal(work, []string{"x-3", "x-3.next"}) {
		t.Errorf("in work/: %v", work)
	}
	// A log that cannot be written keeps no event in the queue.
	put(t, filepath.Join(logDir, eventlog.File), "damage\n")
	if rc := Run(args, strings.NewReader("done\tx-3\tconnect\talice\n"), &stdout, &stderr); rc != 1 {
		t.Errorf("a damaged log: exit %d", rc)
	}
	if work, _ := list(q.path("work")); len(work) != 0 {
		t.Errorf("in work/ with a damaged log: %v", work)
	}
	// Nothing outside work/ can be named, and a line that is no result stops everything.
	put(t, q.path("work", "x-4"), "")
	for _, bad := range []string{"done\t../new\tconnect\talice", "done\tx-4\tconnect", "later\tx-4\t", "gone\tx-4\tconnect\talice"} {
		if rc := Run(args, strings.NewReader("done\tx-4\tconnect\talice\n"+bad+"\n"), &stdout, &stderr); rc != 1 || !exists(q.path("work", "x-4")) {
			t.Errorf("%q: exit %d", bad, rc)
		}
	}
}

func TestAQueueThatIsNotThereIsAnError(t *testing.T) {
	q := newQueue(t)
	put(t, q.path("new", "a"), line("connect", "alice", 5))
	os.Remove(q.path("work"))
	if _, err := q.Take("7-1", 5, 5); err == nil {
		t.Error("no work/, and no error")
	}
	if !exists(q.path("new", "a")) {
		t.Error("the event was lost")
	}
}
