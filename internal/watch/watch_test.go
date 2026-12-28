package watch

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/MohZeh/Darban-VPN/v2/internal/usage"
)

var (
	ann = strings.Repeat("a", 32)
	bob = strings.Repeat("b", 32)
)

const (
	one, two, three = "10.8.0.2", "10.8.0.3", "10.8.0.4"
	mib             = 1 << 20
)

// watched is the file as "user left address..." for each user.
func watched(t *testing.T, dir string) map[string][]string {
	t.Helper()
	f, err := Read(dir)
	if err != nil {
		t.Fatal(err)
	}
	out := map[string][]string{}
	if f != nil {
		for _, u := range f.Users {
			for _, a := range u.Addresses {
				out[u.ID] = append(out[u.ID], a.Address)
			}
		}
	}
	return out
}

func put(t *testing.T, dir string, asked int64, open map[string]string, left map[string]uint64) int {
	t.Helper()
	n, err := Put(dir, asked, open, left)
	if err != nil {
		t.Fatal(err)
	}
	return n
}

func joins(id, address string, left uint64, at int64) []User {
	return []User{{ID: id, Left: left, Addresses: []Address{{address, at}}}}
}

func TestTheFileIsWhoIsConnectedWithALimit(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "watch")
	// Somebody without a limit, or who may not connect, has nothing left here.
	if n := put(t, dir, 5000, map[string]string{one: ann, two: ann, three: ""}, map[string]uint64{ann: 7, bob: 9}); n != 1 {
		t.Fatalf("%d users are watched, not 1", n)
	}
	if got := watched(t, dir); !reflect.DeepEqual(got, map[string][]string{ann: {one, two}}) {
		t.Fatalf("%v", got)
	}
	// An older answer changes nothing.
	put(t, dir, 4000, map[string]string{three: bob}, map[string]uint64{bob: 9})
	if got := watched(t, dir); len(got[bob]) != 0 || len(got[ann]) != 2 {
		t.Errorf("an older answer was written: %v", got)
	}
	// A new connection joins, and takes the address from whoever had it. What was left stays.
	if err := Add(dir, append(joins(bob, two, 9, 5500), joins(ann, three, 3, 5500)...)); err != nil {
		t.Fatal(err)
	}
	f, err := Read(dir)
	if err != nil || len(f.Users) != 2 || f.Users[0].Left != 7 || f.Users[1].Left != 9 || f.Counted != 5000 {
		t.Fatalf("%+v, %v", f, err)
	}
	if got := watched(t, dir); !reflect.DeepEqual(got, map[string][]string{ann: {one, three}, bob: {two}}) {
		t.Fatalf("%v", got)
	}
	// An answer that was asked for before OpenVPN had them does not lose them; a later one does.
	left := map[string]uint64{ann: 6, bob: 9}
	put(t, dir, 5600, map[string]string{}, left)
	if got := watched(t, dir); !reflect.DeepEqual(got, map[string][]string{ann: {three}, bob: {two}}) {
		t.Errorf("a new connection was lost: %v", got)
	}
	put(t, dir, 5500+late+1, map[string]string{two: ann}, left)
	if got := watched(t, dir); !reflect.DeepEqual(got, map[string][]string{ann: {two}}) {
		t.Errorf("a connection that is over stays: %v", got)
	}
	// Without anybody the file goes.
	put(t, dir, 9000, map[string]string{two: ann}, nil)
	if _, err := os.Lstat(Path(dir)); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("the file is still there: %v", err)
	}
}

func TestADamagedFileIsWrittenAnewByAnAnswerOnly(t *testing.T) {
	dir := t.TempDir()
	for _, bad := range []string{"{", `{"counted":1,"users":[]}`, `{"counted":1,"users":[{"id":"x","left":1,"addresses":[{"address":"10.8.0.2","at":1}]}]}`,
		`{"counted":1,"users":[{"id":"` + ann + `","left":1,"addresses":[{"address":"::1","at":1}]}]}`} {
		if err := os.WriteFile(Path(dir), []byte(bad), 0o600); err != nil {
			t.Fatal(err)
		}
		if _, err := Read(dir); err == nil {
			t.Errorf("read: %s", bad)
		}
		if err := Add(dir, joins(ann, one, 5, 1)); err == nil {
			t.Errorf("a connection was added to: %s", bad)
		}
		put(t, dir, 1, map[string]string{one: ann}, map[string]uint64{ann: 5})
		if got := watched(t, dir); len(got[ann]) != 1 {
			t.Errorf("%v after %s", got, bad)
		}
	}
}

// eye is a watcher with counters the test moves.
type eye struct {
	w     Watcher
	now   usage.Reading
	fails error
}

func newEye() *eye {
	e := &eye{now: usage.Reading{Table: 3, Bytes: map[string]uint64{}}}
	e.w.Read = func() (usage.Reading, error) {
		bytes := map[string]uint64{}
		for a, n := range e.now.Bytes {
			bytes[a] = n
		}
		return usage.Reading{Table: e.now.Table, Bytes: bytes}, e.fails
	}
	return e
}

// looks moves the bytes at the address before each of n looks, and gives the looks that asked for the check.
func (e *eye) looks(n int, f *File, address string, bytes uint64) []int {
	var out []int
	for i := 1; i <= n; i++ {
		e.now.Bytes[address] += bytes
		if ask, _ := e.w.Look(f, nil); ask {
			out = append(out, i)
		}
	}
	return out
}

func file(counted int64, left uint64, addresses ...string) *File {
	u := User{ID: ann, Left: left}
	for _, a := range addresses {
		u.Addresses = append(u.Addresses, Address{a, counted})
	}
	return &File{Counted: counted, Users: []User{u}}
}

func TestTheCheckIsAskedForAtTheBorder(t *testing.T) {
	// The first look only sees where the counters are.
	e := newEye()
	e.now.Bytes[one] = 1 << 40
	if got := e.looks(8, file(1, 100*mib, one), one, 10*mib); got != nil {
		t.Fatalf("70 of 100 MiB: %v", got)
	}
	if got := e.looks(1, file(1, 100*mib, one), one, 10*mib); got == nil {
		t.Fatal("80 of 100 MiB did not ask")
	}
	// The addresses of a user count together.
	e = newEye()
	f := file(1, 100*mib, one, two)
	e.looks(1, f, one, 0)
	if got := append(e.looks(1, f, one, 40*mib), e.looks(1, f, two, 40*mib)...); len(got) != 1 {
		t.Errorf("two addresses: %v", got)
	}
	// Whoever has next to nothing left does not ask for each packet.
	e = newEye()
	e.looks(1, file(1, 10, one), one, 0)
	if got := e.looks(10, file(1, 10, one), one, mib/10); !reflect.DeepEqual(got, []int(nil)) {
		t.Errorf("less than 1 MiB: %v", got)
	}
	if got := e.looks(1, file(1, 10, one), one, mib/10); got == nil {
		t.Error("1 MiB with 10 bytes left did not ask")
	}
	// An address nobody watches is nothing.
	e = newEye()
	if got := e.looks(5, file(1, mib, one), two, 100*mib); got != nil {
		t.Errorf("another address: %v", got)
	}
}

// A user who moves without a pause is asked about at each reading once the end is near, and few times before.
func TestTheLastFifthNeedsNoWait(t *testing.T) {
	const speed = 120 * mib // in one reading, about 100 Mbit/s
	left := int64(20 << 30)
	e, f := newEye(), file(1, uint64(left), one)
	e.looks(1, f, one, 0)
	asks, looks, last := 0, 0, 0
	for left > 0 {
		left -= speed
		looks++
		if len(e.looks(1, f, one, speed)) == 1 {
			asks, last = asks+1, looks
			if left > 0 {
				f = file(int64(looks+1), uint64(left), one)
			}
		}
	}
	if asks > 8 || last != looks {
		t.Errorf("%d checks, the last at look %d, and the volume was used up at look %d", asks, last, looks)
	}
}

func TestACheckThatChangesNothingIsAskedForLessAndLess(t *testing.T) {
	e := newEye()
	f := file(1, 10*mib, one)
	e.looks(1, f, one, 0)
	got := e.looks(200, f, one, 10*mib)
	if want := []int{1, 2, 4, 8, 16, 32, 62, 92, 122, 152, 182}; !reflect.DeepEqual(got, want) {
		t.Fatalf("OpenVPN does not answer: %v, not %v", got, want)
	}
	// Each wait is twice the one before, up to 5 minutes, whatever the time between two readings is.
	if first, last := firstWait*Every, lastWait*Every; first != 10*time.Second || last != 5*time.Minute {
		t.Errorf("the waits are %v to %v", first, last)
	}
	// An answer in which the user has as much left as before, since nothing could be written, is no reason to hurry.
	if got := e.looks(10, file(2, 10*mib, one), one, 10*mib); got != nil {
		t.Errorf("nothing is counted: %v", got)
	}
	// One that counted something is: the next border asks at once.
	if got := e.looks(1, file(3, 9*mib, one), one, 10*mib); got == nil {
		t.Error("a new number did not ask")
	}
	// Somebody else is not held up.
	f = file(3, 9*mib, one)
	f.Users = append(f.Users, User{ID: bob, Left: 5 * mib, Addresses: []Address{{two, 3}}})
	if got := e.looks(1, f, two, 5*mib); got == nil {
		t.Error("another user waited")
	}
}

func TestCountersThatCannotBeRead(t *testing.T) {
	e := newEye()
	f := file(1, 10*mib, one)
	e.fails = errors.New("no table")
	// The first connection may come before the counters. Then the check loads them, or it is asked for less and less.
	if got := e.looks(20, f, one, 0); !reflect.DeepEqual(got, []int{2, 3, 5, 9, 17}) {
		t.Errorf("without counters: %v", got)
	}
	// Counters that are loaded after that began at 0.
	e.fails = nil
	if got := e.looks(1, f, one, 9*mib); got == nil {
		t.Error("what moved since the counters were loaded is lost")
	}
	// A later table begins at 0 too.
	e = newEye()
	e.looks(1, f, one, 5*mib)
	e.now = usage.Reading{Table: 4, Bytes: map[string]uint64{}}
	if got := e.looks(1, f, one, 9*mib); got == nil {
		t.Error("a new table was taken for the old one")
	}
	// A file that cannot be read is the same.
	e = newEye()
	asked := 0
	for range 20 {
		if ask, err := e.w.Look(nil, errors.New("damaged")); ask {
			asked++
		} else if err == nil {
			t.Fatal("no error")
		}
	}
	if asked != 5 {
		t.Errorf("a damaged file asked %d times", asked)
	}
}

func TestItEndsWithTheFileAndAsksWithAnother(t *testing.T) {
	dir := t.TempDir()
	put(t, dir, 1, map[string]string{one: ann}, map[string]uint64{ann: 10 * mib})
	e := newEye()
	ticks, done := make(chan time.Time), make(chan struct{})
	var said bytes.Buffer
	go func() { run(dir, &e.w, ticks, func() (int64, error) { return 100, nil }, &said); close(done) }()
	ticks <- time.Time{} // it looked once
	ticks <- time.Time{} // and once more
	if _, err := os.Lstat(filepath.Join(dir, RequestName)); err == nil {
		t.Error("it asked for nothing")
	}
	if err := os.Remove(Path(dir)); err != nil {
		t.Fatal(err)
	}
	select {
	case ticks <- time.Time{}:
	case <-done:
	}
	select {
	case <-done:
	case <-time.After(10 * time.Second):
		t.Fatal("it goes on without the file")
	}
	if said.Len() != 0 {
		t.Errorf("it said %s", said.String())
	}
	if err := request(dir); err != nil {
		t.Fatal(err)
	}
	if err := request(dir); err != nil {
		t.Errorf("a request that is there already: %v", err)
	}
	if info, err := os.Lstat(filepath.Join(dir, RequestName)); err != nil || !info.Mode().IsRegular() {
		t.Errorf("no request: %v", err)
	}
	if got := Run([]string{"--dir", dir}, &said); got != 0 {
		t.Errorf("without the file: %d", got)
	}
	if got := Run(nil, &said); got != 2 {
		t.Errorf("without a folder: %d", got)
	}
}

// A watcher that starts late does not know what was moved since the last answer: it asks once, and one that fails again and again
// does not ask each time.
func TestAStartAfterAGapAsksOnce(t *testing.T) {
	dir := t.TempDir()
	try := func(what string, f *File, up int64, want bool) {
		t.Helper()
		if got, err := missed(dir, f, up); err != nil || got != want {
			t.Errorf("%s: %v %v, want %v", what, got, err, want)
		}
	}
	joined := &File{Users: []User{{ID: ann, Left: mib, Addresses: []Address{{"10.8.0.2", 90000}, {"10.8.0.3", 90400}}}}}
	try("right after an answer", file(90000, mib, "10.8.0.2"), 91000, false)
	try("right after the first connection", joined, 91000, false)
	try("an answer of a time to come", file(99000, mib, "10.8.0.2"), 90500, false)
	try("long after an answer", file(90000, mib, "10.8.0.2"), 91001, true)
	try("again", file(90000, mib, "10.8.0.2"), 91500, false)
	try("long after the first connection, and again", joined, 97000, false)
	try("a minute later", joined, 97001, true)
	for _, mark := range []string{"", "x", "999999999"} {
		if err := os.WriteFile(filepath.Join(dir, startName), []byte(mark), 0o600); err != nil {
			t.Fatal(err)
		}
		try("with the mark "+mark, joined, 97500, true)
	}
	if got, err := missed(filepath.Join(dir, "none"), joined, 97500); got || err == nil {
		t.Errorf("without a mark: %v %v", got, err)
	}

	// The loop does so at its first look only.
	dir = t.TempDir()
	put(t, dir, 1, map[string]string{one: ann}, map[string]uint64{ann: 10 * mib})
	e := newEye()
	ticks, done := make(chan time.Time), make(chan struct{})
	var said bytes.Buffer
	up := int64(10000)
	go func() {
		run(dir, &e.w, ticks, func() (int64, error) { up += 10000; return up, nil }, &said)
		close(done)
	}()
	ticks <- time.Time{}
	if err := os.Remove(filepath.Join(dir, RequestName)); err != nil {
		t.Errorf("a late start asked for nothing: %v", err)
	}
	ticks <- time.Time{}
	if err := os.Remove(Path(dir)); err != nil {
		t.Fatal(err)
	}
	select {
	case ticks <- time.Time{}:
	case <-done:
	}
	<-done
	if _, err := os.Lstat(filepath.Join(dir, RequestName)); err == nil || said.Len() != 0 {
		t.Errorf("it asked again, or said %q", said.String())
	}
}
