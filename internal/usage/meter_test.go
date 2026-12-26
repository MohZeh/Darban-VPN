package usage

import (
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

const (
	home  = "10.8.0.2"
	other = "10.8.0.3"
)

// kernel is a meter with a table that was just loaded, and what its counters say.
type kernel struct {
	Meter
	table uint64
	bytes map[string]uint64
}

func newKernel() *kernel { return &kernel{table: 7, bytes: map[string]uint64{}} }

func (k *kernel) settle(all bool, said ...Traffic) []Traffic {
	now := Reading{All: all, Table: k.table, Bytes: map[string]uint64{}}
	for a, n := range k.bytes {
		now.Bytes[a] = n
	}
	return k.Settle(now, said)
}

func connected(profile string, start int64, bytes uint64) Traffic {
	return Traffic{Profile: profile, Start: start, Bytes: bytes, Open: true, Address: home}
}

func end(profile string, start int64, bytes uint64) Traffic {
	return Traffic{Profile: profile, Start: start, Bytes: bytes, Address: home}
}

func same(t *testing.T, what string, got []Traffic, want ...Traffic) {
	t.Helper()
	if !slices.Equal(got, want) {
		t.Errorf("%s:\n got %+v\nwant %+v", what, got, want)
	}
}

func TestTheEndOfASessionGetsWhatTheKernelCounted(t *testing.T) {
	k := newKernel()
	k.bytes[home] = 1000
	same(t, "an open session is what OpenVPN says", k.settle(true, connected("a", 100, 1050)), connected("a", 100, 1050))
	k.bytes[home] = 5000
	same(t, "a stale event", k.settle(true, end("a", 100, 1050)), end("a", 100, 5050))
	same(t, "the event again", k.settle(true, end("a", 100, 1050)), end("a", 100, 1050))

	// OpenVPN was asked by somebody else in between, and says so with the event.
	k = newKernel()
	k.bytes[home] = 1000
	k.settle(true, connected("a", 100, 1050))
	k.bytes[home] = 5000
	same(t, "a newer event", k.settle(true, end("a", 100, 3150)), end("a", 100, 3050+2000))
	// Without DCO, and when OpenVPN stops, the event has everything.
	k = newKernel()
	k.bytes[home] = 5000
	same(t, "a whole event", k.settle(true, end("a", 100, 5250)), end("a", 100, 5250))
	// A session no check saw, whose event OpenVPN never asked the kernel for.
	k = newKernel()
	k.bytes[home] = 5000
	same(t, "a session between two checks", k.settle(true, end("a", 100, 40)), end("a", 100, 5000))
	k.bytes[home] = 5600
	same(t, "the next one there has its own", k.settle(true, end("b", 200, 40)), end("b", 200, 600))
	// Two events of one session in one turn.
	k = newKernel()
	k.bytes[home] = 5000
	got := k.settle(true, end("a", 100, 40), end("a", 100, 40))
	if max(got[0].Bytes, got[1].Bytes) != 5000 {
		t.Errorf("an event twice in one turn: %+v", got)
	}
}

func TestWhoeverIsThereNowIsNotChargedToTheOneBefore(t *testing.T) {
	k := newKernel()
	k.bytes[home] = 1000
	k.settle(true, connected("a", 100, 1000))
	k.bytes[home] = 9000
	same(t, "a reconnection that moved 5000 already", k.settle(true, end("a", 100, 1000), connected("a", 200, 5000)),
		end("a", 100, 4000), connected("a", 200, 5000))
	k.bytes[home] = 10000
	same(t, "and its own end", k.settle(true, end("a", 200, 5000)), end("a", 200, 6000))

	// OpenVPN's number of the one who is there is larger than the packet filter's: nothing is left, and nothing is negative.
	k = newKernel()
	k.bytes[home] = 5000
	same(t, "OpenVPN counts more", k.settle(true, end("a", 100, 10), connected("b", 200, 5300)), end("a", 100, 10), connected("b", 200, 5300))

	// Two addresses do not mix, and one without a counter is left as it is.
	k = newKernel()
	k.bytes[home], k.bytes[other] = 700, 900
	b := end("b", 100, 10)
	b.Address = other
	c := end("c", 100, 10)
	c.Address = "10.8.0.9"
	want, wantB := end("a", 100, 700), b
	wantB.Bytes = 900
	same(t, "two addresses", k.settle(true, end("a", 100, 10), b, c), want, wantB, c)
}

func TestAnEndThatNobodyTold(t *testing.T) {
	k := newKernel()
	k.bytes[home] = 1000
	k.settle(true, connected("a", 100, 1000))
	k.bytes[home] = 4000
	same(t, "it is not open any more", k.settle(true), end("a", 100, 4000))
	same(t, "it is told once", k.settle(true))
	same(t, "its event comes after all", k.settle(true, end("a", 100, 1000)), end("a", 100, 1000))

	// An event without its address: the mark has it.
	k = newKernel()
	k.bytes[home] = 1000
	k.settle(true, connected("a", 100, 1000))
	k.bytes[home] = 4000
	bare := end("a", 100, 1000)
	bare.Address = ""
	same(t, "an event without an address", k.settle(true, bare), end("a", 100, 4000))
}

func TestWhileOpenVPNDoesNotAnswer(t *testing.T) {
	k := newKernel()
	k.bytes[home] = 5000
	same(t, "the end waits for a look that knows who is there", k.settle(false, end("a", 100, 1000)), end("a", 100, 1000))
	k.bytes[home] = 7000
	same(t, "and gets its rest then", k.settle(true, connected("a", 200, 1500)), connected("a", 200, 1500), end("a", 100, 5500))
	k = newKernel()
	k.bytes[home] = 1000
	k.settle(true, connected("a", 100, 1000))
	k.bytes[home] = 3000
	same(t, "nobody ended", k.settle(false))
	same(t, "the mark stays", k.settle(true, end("a", 100, 1000)), end("a", 100, 3000))
}

func TestATableThatIsLoadedAnew(t *testing.T) {
	k := newKernel()
	k.bytes[home] = 9000
	k.settle(true, connected("a", 100, 9000))
	k.table, k.bytes[home] = 8, 300
	same(t, "its counters began at 0", k.settle(true, end("a", 100, 9000)), end("a", 100, 9300))
	// A look that read the table before, and one that is older than the last.
	k.table, k.bytes[home] = 7, 50000
	same(t, "the old table says nothing", k.settle(true, end("a", 100, 9000)), end("a", 100, 9000))
	k.table, k.bytes[home] = 8, 200
	same(t, "nor does an older look", k.settle(true, end("a", 100, 9000)), end("a", 100, 9000))
	k.bytes[home] = 400
	same(t, "the mark did not go back", k.settle(true, end("b", 300, 0)), end("b", 300, 100))
}

func TestWhatCouldNotBeWrittenIsOwed(t *testing.T) {
	k := newKernel()
	k.Owe(end("a", 100, 5000))
	k.Owe(end("a", 100, 6000))
	k.Owe(connected("b", 100, 6000))
	owed := Traffic{Profile: "a", Start: 100, Bytes: 6000}
	same(t, "an end, once", k.settle(true), owed)
	same(t, "and then no more", k.settle(true))
	for i := range 2 * maxOwed {
		k.Owe(end(fmt.Sprintf("p%d", i), 1, 1))
	}
	if len(k.Owed) != maxOwed {
		t.Errorf("%d ends are owed", len(k.Owed))
	}
}

func TestTheFileOfTheMeter(t *testing.T) {
	path := filepath.Join(t.TempDir(), "meter.json")
	if _, ok := ReadMeter(path); ok {
		t.Error("there is none yet")
	}
	if err := os.WriteFile(path, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	m, ok := ReadMeter(path)
	if !ok || m.Table != 0 || len(m.Marks) != 0 {
		t.Fatalf("an empty one: %+v %v", m, ok)
	}
	m.Settle(Reading{All: true, Table: 3, Bytes: map[string]uint64{home: 10, other: 20}}, []Traffic{connected("a", 100, 11)})
	m.Owe(end("b", 50, 5))
	m.Write(path)
	got, ok := ReadMeter(path)
	if !ok || got.Table != 3 || len(got.Marks) != 2 || got.Marks[0].Session == nil || *got.Marks[0].Session != (Tail{"a", 100, 11}) ||
		got.Marks[1].Session != nil || got.Marks[1].Bytes != 20 || len(got.Owed) != 1 {
		t.Errorf("%+v %v", got, ok)
	}
	(&Meter{Table: 1}).Write(path)
	if _, ok := ReadMeter(path); !ok {
		t.Error("a meter without a mark is not read back")
	}
	for name, bad := range map[string]string{
		"not JSON": "{", "an unknown key": `{"table":1,"marks":[],"x":1}`, "no address": `{"table":1,"marks":[{"address":"x","bytes":1}]}`,
		"twice": `{"table":1,"marks":[{"address":"10.8.0.2","bytes":1},{"address":"10.8.0.2","bytes":1}]}`,
	} {
		if err := os.WriteFile(path, []byte(bad), 0o600); err != nil {
			t.Fatal(err)
		}
		if _, ok := ReadMeter(path); ok {
			t.Errorf("%s: it is read", name)
		}
		if _, err := os.Lstat(path); err == nil {
			t.Errorf("%s: it stays", name)
		}
	}
	// The largest: every address of the sets, and all that may be owed.
	long := strings.Repeat("a", 128)
	big := &Meter{Table: 1}
	for i := range 1024 {
		big.Marks = append(big.Marks, Mark{Address: fmt.Sprintf("255.255.%d.%d", 100+i/256, i%256), Bytes: MaxBytes, Session: &Tail{long, MaxBytes, MaxBytes}})
	}
	for i := range maxOwed {
		big.Owe(end(fmt.Sprintf("%s%03d", long[3:], i), MaxBytes, MaxBytes))
	}
	big.Write(path)
	if got, ok := ReadMeter(path); !ok || len(got.Marks) != 1024 || len(got.Owed) != maxOwed {
		t.Error("the largest meter does not fit")
	}
}

func TestWhatNftablesPrints(t *testing.T) {
	const table = `{"nftables": [{"metainfo": {"version": "1.0.9", "json_schema_version": 1}}, {"table": {"family": "ip", "name": "darban_volume", "handle": 12}}, ` +
		`{"set": {"family": "ip", "name": "up", "table": "darban_volume", "type": "ipv4_addr", "handle": 1, "size": 1024, "flags": ["dynamic"], ` +
		`"elem": [{"elem": {"val": "10.8.0.2", "counter": {"packets": 2, "bytes": 168}}}, {"elem": {"val": "10.8.0.3", "counter": {"packets": 1, "bytes": 84}}}], "stmt": [{"counter": null}]}}, ` +
		`{"set": {"family": "ip", "name": "down", "table": "darban_volume", "type": "ipv4_addr", "handle": 2, "size": 1024, "flags": "dynamic"%s}}, ` +
		`{"chain": {"family": "ip", "table": "darban_volume", "name": "sent", "handle": 3}}]}`
	r, err := ParseReading(fmt.Appendf(nil, table, `, "elem": [{"elem": {"val": "10.8.0.2", "counter": {"packets": 1, "bytes": 1000}}}]`))
	if err != nil || r.Table != 12 || len(r.Bytes) != 2 || r.Bytes[home] != 1168 || r.Bytes[other] != 84 {
		t.Errorf("%+v %v", r, err)
	}
	if r, err := ParseReading(fmt.Appendf(nil, table, "")); err != nil || r.Bytes[home] != 168 {
		t.Errorf("an empty set: %+v %v", r, err)
	}
	for name, bad := range map[string]string{
		"nothing": "", "no table": `{"nftables":[]}`,
		"no sets":    `{"nftables":[{"table":{"name":"darban_volume","handle":12}}]}`,
		"no counter": fmt.Sprintf(table, `, "elem": ["10.8.0.2"]`),
	} {
		if _, err := ParseReading([]byte(bad)); err == nil {
			t.Errorf("%s: it is taken", name)
		}
	}
}
