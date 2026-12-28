package ledger

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func call(t *testing.T, stdin string, args ...string) (int, string, string) {
	t.Helper()
	var stdout, stderr bytes.Buffer
	rc := Run(args, strings.NewReader(stdin), &stdout, &stderr)
	return rc, stdout.String(), stderr.String()
}

func writeText(t *testing.T, path, text string) {
	t.Helper()
	if err := os.WriteFile(path, []byte(text), 0o600); err != nil {
		t.Fatal(err)
	}
}

func readText(t *testing.T, path string) string {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return string(data)
}

// A record as ledger_update of v1.0.1 wrote it, after a connect and a disconnect.
const v101Client = "first_seen=1700000000000001\nlast_seen=1700000000500000\nlast_connect=1700000000000001\n" +
	"last_address=198.51.100.7\nsession_end=1700000000500000\nsession_received=1234\nsession_sent=5678\n" +
	"session_seconds=60\nsession_start=1699999940\n"

// An old client's ID is its name; a new one's is random, 16 characters.
const oldID, newID = "alice", "K7m2Qx9TpR4vW8nZ"

func event(kind, id, micro string) string {
	return kind + " " + id + " 0b5f3c2e-7a41-4d7c-9a51-6f0e2d8c1b3a 12345 " + micro + " 198.51.100.9 1A2B - - - -"
}

func TestARecordOfV101ReadsAndIsWrittenBackByteForByte(t *testing.T) {
	dir := t.TempDir()
	writeText(t, filepath.Join(dir, oldID), v101Client)
	c, exists, err := ReadClient(dir, oldID)
	if err != nil || !exists || c.LastSeen != "1700000000500000" || c.LastAddress != "198.51.100.7" {
		t.Fatalf("read: %+v %v %v", c, exists, err)
	}
	if err := WriteClient(dir, oldID, c); err != nil {
		t.Fatal(err)
	}
	if got := readText(t, filepath.Join(dir, oldID)); got != v101Client {
		t.Fatalf("written back:\n%s\nnot:\n%s", got, v101Client)
	}
	// An event applied again, as after a crash, changes nothing.
	rc, out, _ := call(t, event("connect", oldID, "1700000000000001")+"\n", "events", "--dir", dir)
	if rc != 0 || out != "event\t1\tok\n" || readText(t, filepath.Join(dir, oldID)) != v101Client {
		t.Fatalf("an event applied again: %d %q\n%s", rc, out, readText(t, filepath.Join(dir, oldID)))
	}
}

func TestEventsOfOldAndNewIDsAreAppliedOnceEachInAnyOrder(t *testing.T) {
	in := event("connect", oldID, "1700000000000003") + "\n" +
		event("connect", newID, "1700000000000002") + " 0123456789abcdef\n" +
		strings.Replace(event("disconnect", oldID, "1700000000000009"), "- - - -", "10 20 30 1699999990", 1) + "\n" +
		event("connect", oldID, "1700000000000001") + "\n" +
		"connect ../evil 0b5f3c2e-7a41-4d7c-9a51-6f0e2d8c1b3a 1 1700000000000001 - - - - - -\n"
	var results []string
	for _, order := range []string{in, reverse(in)} {
		dir := t.TempDir()
		rc, out, errText := call(t, order, "events", "--dir", dir)
		if rc != 0 || strings.Count(out, "\tok\n") != 4 || !strings.Contains(out, "failed\tnot an event") {
			t.Fatalf("events: %d %q %q", rc, out, errText)
		}
		results = append(results, readText(t, filepath.Join(dir, oldID))+"|"+readText(t, filepath.Join(dir, newID)))
		if _, err := os.Stat(filepath.Join(filepath.Dir(dir), "evil")); err == nil {
			t.Fatal("a path was written outside the folder")
		}
	}
	want := "first_seen=1700000000000001\nlast_seen=1700000000000009\nlast_connect=1700000000000003\n" +
		"last_address=198.51.100.9\nsession_end=1700000000000009\nsession_received=10\nsession_sent=20\n" +
		"session_seconds=30\nsession_start=1699999990\n|" +
		"first_seen=1700000000000002\nlast_seen=1700000000000002\nlast_connect=1700000000000002\nlast_address=198.51.100.9\n"
	if results[0] != want || results[1] != want {
		t.Fatalf("records:\n%s\n%s\nnot\n%s", results[0], results[1], want)
	}
}

func reverse(lines string) string {
	parts := strings.Split(strings.TrimSuffix(lines, "\n"), "\n")
	for i, j := 0, len(parts)-1; i < j; i, j = i+1, j-1 {
		parts[i], parts[j] = parts[j], parts[i]
	}
	return strings.Join(parts, "\n") + "\n"
}

func TestAKeyThisVersionDoesNotKnowIsKept(t *testing.T) {
	dir := t.TempDir()
	writeText(t, filepath.Join(dir, newID), "first_seen=1700000000000001\nlast_seen=1700000000000001\nrole=owner\nname=علی رضایی\n")
	if rc, out, _ := call(t, event("connect", newID, "1700000000000005")+"\n", "events", "--dir", dir); rc != 0 || out != "event\t1\tok\n" {
		t.Fatalf("%d %q", rc, out)
	}
	// The name, a key this version knows, keeps its value and goes with the others; the unknown key goes last.
	want := "first_seen=1700000000000001\nlast_seen=1700000000000005\nlast_connect=1700000000000005\nlast_address=198.51.100.9\n" +
		"name=علی رضایی\nrole=owner\n"
	if got := readText(t, filepath.Join(dir, newID)); got != want {
		t.Fatalf("%q", got)
	}
}

// damagedRecords are records that cannot be read, each for its own reason.
var damagedRecords = map[string]string{
	"empty":            "",
	"cut short":        "first_seen=1700000000000001\nlast_seen=17000",
	"not key=value":    "first_seen=1700000000000001\ngarbage\n",
	"upper case key":   "first_seen=1700000000000001\nLast_Seen=1700000000000001\n",
	"NUL":              "first_seen=1700000000000001\x00\n",
	"carriage return":  "first_seen=1700000000000001\r\n",
	"not UTF-8":        "first_seen=\xff\n",
	"value not a time": "first_seen=yesterday\n",
	"too large":        strings.Repeat("x=y\n", MaxFile/4+1),
}

func TestADamagedClientRecordStopsTheEventsOfThatClientAndIsLeftAsItWas(t *testing.T) {
	for why, text := range damagedRecords {
		dir := t.TempDir()
		path := filepath.Join(dir, oldID)
		writeText(t, path, text)
		old := time.Now().Add(-time.Hour)
		if err := os.Chtimes(path, old, old); err != nil {
			t.Fatal(err)
		}
		in := event("connect", oldID, "1700000000000009") + "\n" + event("connect", newID, "1700000000000009") + "\n"
		rc, out, _ := call(t, in, "events", "--dir", dir)
		if rc != 0 || out != "event\t1\tfailed\tthe record of the client cannot be read\nevent\t2\tok\n" {
			t.Errorf("%s: %d %q", why, rc, out)
		}
		info, err := os.Stat(path)
		if err != nil || readText(t, path) != text || !info.ModTime().Equal(old) {
			t.Errorf("%s: the record was changed", why)
		}
		if _, _, err := ReadClient(dir, oldID); !errors.Is(err, ErrDamaged) {
			t.Errorf("%s: read: %v", why, err)
		}
		if rc, out, errText := call(t, "", "client", "get", "--dir", dir, "--id", oldID); rc != 3 || out != "" || !strings.Contains(errText, "ERROR: damaged") {
			t.Errorf("%s: get: %d %q %q", why, rc, out, errText)
		}
		if rc, out, _ := call(t, "", "client", "check", "--dir", dir); rc != 0 || out != "damaged\t"+oldID+"\n" {
			t.Errorf("%s: check: %d %q", why, rc, out)
		}
		temps, _ := filepath.Glob(filepath.Join(dir, ".*"))
		if len(temps) != 0 {
			t.Errorf("%s: left %v", why, temps)
		}
	}
}

func TestARecordThatIsNotAFileIsDamaged(t *testing.T) {
	dir := t.TempDir()
	if err := os.Mkdir(filepath.Join(dir, oldID), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("/etc/passwd", filepath.Join(dir, newID)); err != nil {
		t.Fatal(err)
	}
	for _, id := range []string{oldID, newID} {
		if _, _, err := ReadClient(dir, id); !errors.Is(err, ErrDamaged) {
			t.Errorf("%s: %v", id, err)
		}
	}
}

// A write whose folder cannot be synced is in place, and says so with an error of its own. Any other error of a write
// leaves the old file.
func TestAWriteTheDiskDoesNotConfirm(t *testing.T) {
	path := filepath.Join(t.TempDir(), "record")
	if err := Write(path, []byte("a=1\n")); err != nil {
		t.Fatal(err)
	}
	restore := SyncForTests(func(string) error { return errors.New("the disk is broken") })
	defer restore()
	if err := Write(path, []byte("a=2\n")); !errors.Is(err, ErrUnsynced) {
		t.Errorf("a write without the sync of its folder: %v", err)
	}
	if got := readText(t, path); got != "a=2\n" {
		t.Errorf("the file holds %q", got)
	}
	// A folder in the place of the file: the rename fails.
	taken := filepath.Join(t.TempDir(), "taken")
	if err := os.MkdirAll(filepath.Join(taken, "inside"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := Write(taken, []byte("a=1\n")); err == nil || errors.Is(err, ErrUnsynced) {
		t.Errorf("a write that put nothing in place: %v", err)
	}
}

func TestClientGet(t *testing.T) {
	dir := t.TempDir()
	if rc, out, _ := call(t, "", "client", "get", "--dir", dir, "--id", newID); rc != 0 || out != "none\n" {
		t.Fatalf("none: %d %q", rc, out)
	}
	writeText(t, filepath.Join(dir, newID), "first_seen=1700000000000001\nlast_seen=1700000000000002\n")
	if rc, out, _ := call(t, "", "client", "get", "--dir", dir, "--id", newID); rc != 0 ||
		out != "client\t1700000000000001\t1700000000000002\t-\t-\t-\t-\t-\t-\t-\t-\t-\n" {
		t.Fatalf("get: %d %q", rc, out)
	}
	// The CA and the name of a new client: set in its record, which keeps what it held.
	ca := strings.Repeat("ab", 32)
	if rc, _, errText := call(t, "", "client", "set", "--dir", dir, "--id", newID, "--ca-id", ca, "--name", "Ali's phone"); rc != 0 {
		t.Fatalf("set: %d %s", rc, errText)
	}
	if rc, out, _ := call(t, "", "client", "get", "--dir", dir, "--id", newID); rc != 0 ||
		out != "client\t1700000000000001\t1700000000000002\t-\t-\t-\t-\t-\t-\t-\t"+ca+"\tAli's phone\n" {
		t.Fatalf("get after set: %d %q", rc, out)
	}
	if rc, _, _ := call(t, "", "client", "set", "--dir", dir, "--id", oldID, "--ca-id", ca); rc != 0 ||
		readText(t, filepath.Join(dir, oldID)) != "ca_id="+ca+"\n" {
		t.Fatalf("set without a record: %d %q", rc, readText(t, filepath.Join(dir, oldID)))
	}
	for _, args := range [][]string{{"--ca-id", "ABC"}, {"--name", " padded"}, {"--name", "a\tb"}, {"--name", strings.Repeat("x", 65)}, {}} {
		if rc, _, _ := call(t, "", append([]string{"client", "set", "--dir", dir, "--id", newID}, args...)...); rc == 0 {
			t.Errorf("set %q was taken", args)
		}
	}
	writeText(t, filepath.Join(dir, "broken"), "first_seen=")
	if rc, _, _ := call(t, "", "client", "set", "--dir", dir, "--id", "broken", "--ca-id", ca); rc != 3 || readText(t, filepath.Join(dir, "broken")) != "first_seen=" {
		t.Fatalf("a damaged record was written: %d", rc)
	}
	for _, args := range [][]string{{"client", "get", "--dir", dir}, {"client", "get", "--dir", dir, "--id", newID, "extra"},
		{"client"}, {"events"}, {"share", "get"}, {"share", "write", "--profile", "x.ovpn"}, {}, {"other"}} {
		if rc, _, errText := call(t, "", args...); rc != 2 || !strings.Contains(errText, "darban-core ledger") {
			t.Errorf("%q: %d", args, rc)
		}
	}
	for _, id := range []string{"../x", ".hidden", "server", "a/b", ""} {
		if rc, _, _ := call(t, "", "client", "get", "--dir", dir, "--id", id); rc == 0 {
			t.Errorf("%q was taken as an ID", id)
		}
	}
}

// profile makes a kept profile of name in dir.
func profile(t *testing.T, dir, name string) string {
	t.Helper()
	path := filepath.Join(dir, name+".ovpn")
	writeText(t, path, "client\nremote vpn.example.com 1194 udp\n")
	return path
}

func TestAShareRecordIsWrittenAsShareRecordWriteWroteIt(t *testing.T) {
	dir := t.TempDir()
	path := profile(t, dir, oldID)
	rc, _, errText := call(t, "", "share", "write", "--profile", path, "--id", "0123456789abcdef", "--name", oldID, "--serial", "1A2B",
		"--remote", "remote vpn.example.com 1194 udp", "--created", "1700000000", "--expires", "1700086400", "--protocol", "udp",
		"--boot", "0b5f3c2e-7a41-4d7c-9a51-6f0e2d8c1b3a", "--cs", "12345", "--us", "1700000000123456")
	if rc != 0 {
		t.Fatalf("write: %d %s", rc, errText)
	}
	want := "share_id=0123456789abcdef\nname=alice\nserial=1A2B\ncreated=1700000000\nexpires=1700086400\n" +
		"remote=remote vpn.example.com 1194 udp\nfile=" + FileID(path) + "\nprotocol=udp\n" +
		"created_boot=0b5f3c2e-7a41-4d7c-9a51-6f0e2d8c1b3a\ncreated_cs=12345\ncreated_us=1700000000123456\n"
	if got := readText(t, filepath.Join(dir, oldID+".share")); got != want {
		t.Fatalf("record:\n%s\nnot\n%s", got, want)
	}
	rc, out, _ := call(t, "", "share", "get", "--profile", path)
	if rc != 0 || out != "share\t0123456789abcdef\t1A2B\t1700000000\t1700086400\t0b5f3c2e-7a41-4d7c-9a51-6f0e2d8c1b3a\t12345\t"+
		"1700000000123456\tudp\t"+FileID(path)+"\t-\t-\tremote vpn.example.com 1194 udp\n" {
		t.Fatalf("get: %d %q", rc, out)
	}
	// Without the clocks and a serial, as a record made for a file from before.
	rc, _, errText = call(t, "", "share", "write", "--profile", path, "--id", "fedcba9876543210", "--name", oldID, "--serial", "",
		"--remote", "", "--created", "1700000000", "--expires", "1700086400")
	if rc != 0 || readText(t, filepath.Join(dir, oldID+".share")) != "share_id=fedcba9876543210\nname=alice\nserial=\ncreated=1700000000\n"+
		"expires=1700086400\nremote=\nfile="+FileID(path)+"\n" {
		t.Fatalf("write again: %d %s %q", rc, errText, readText(t, filepath.Join(dir, oldID+".share")))
	}
	// The file written again is another file: its record no longer describes it.
	writeText(t, path+".new", "client\nremote other.example.com 1194 udp\n")
	if err := os.Rename(path+".new", path); err != nil {
		t.Fatal(err)
	}
	if rc, out, _ := call(t, "", "share", "get", "--profile", path); rc != 0 || out != "none\n" {
		t.Fatalf("stale: %d %q", rc, out)
	}
}

func TestADamagedShareRecordIsLeftAsItWas(t *testing.T) {
	for why, text := range map[string]string{
		"empty":         "",
		"no share_id":   "name=alice\ncreated=1700000000\nexpires=1700086400\n",
		"bad share_id":  "share_id=XYZ\ncreated=1700000000\nexpires=1700086400\n",
		"bad expires":   "share_id=0123456789abcdef\ncreated=1700000000\nexpires=soon\n",
		"cut short":     "share_id=0123456789abcdef\ncreated=1700000000\nexpi",
		"not key=value": "share_id=0123456789abcdef\ncreated=1700000000\nexpires=1700086400\n???\n",
	} {
		dir := t.TempDir()
		path := profile(t, dir, oldID)
		record := filepath.Join(dir, oldID+".share")
		writeText(t, record, text)
		profile(t, dir, newID)
		if err := WriteShare(filepath.Join(dir, newID+".ovpn"), Share{ID: "0123456789abcdef", Name: newID, Created: "1", Expires: "2"}); err != nil {
			t.Fatal(err)
		}
		if rc, _, errText := call(t, "", "share", "get", "--profile", path); rc != 3 || !strings.Contains(errText, "damaged") {
			t.Errorf("%s: get: %d", why, rc)
		}
		if rc, _, _ := call(t, "", "share", "write", "--profile", path, "--id", "0123456789abcdef", "--name", oldID,
			"--created", "1700000000", "--expires", "1700086400"); rc != 3 {
			t.Errorf("%s: write: %d", why, rc)
		}
		if rc, _, _ := call(t, "", "share", "set", "--profile", path, "expires=1"); rc != 3 {
			t.Errorf("%s: set: %d", why, rc)
		}
		if got := readText(t, record); got != text {
			t.Errorf("%s: the record was changed to %q", why, got)
		}
		rc, out, _ := call(t, "", "share", "list", "--dir", dir)
		if rc != 0 || !strings.HasPrefix(out, "share\t"+newID+"\t0123456789abcdef\t") || !strings.Contains(out, "\ndamaged\talice\n") &&
			!strings.HasPrefix(out, "damaged\talice\n") {
			t.Errorf("%s: list: %d %q", why, rc, out)
		}
	}
}

func TestShareSet(t *testing.T) {
	dir := t.TempDir()
	path := profile(t, dir, newID)
	if err := WriteShare(path, Share{ID: "0123456789abcdef", Name: newID, Created: "1700000000", Expires: "1700086400"}); err != nil {
		t.Fatal(err)
	}
	if rc, _, errText := call(t, "", "share", "set", "--profile", path, "expires=1800000000"); rc != 0 {
		t.Fatalf("set: %d %s", rc, errText)
	}
	s, state, err := ReadShare(path)
	if err != nil || state != ShareOK || s.Expires != "1800000000" || s.Created != "1700000000" {
		t.Fatalf("%+v %v %v", s, state, err)
	}
	for _, arg := range []string{"file=1:2:3", "Expires=1", "nonsense=1", "expires=soon", "share_id="} {
		if rc, _, _ := call(t, "", "share", "set", "--profile", path, arg); rc == 0 {
			t.Errorf("%s was set", arg)
		}
	}
}
