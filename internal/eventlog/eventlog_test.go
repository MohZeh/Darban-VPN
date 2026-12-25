package eventlog

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestEventsHaveTheirNumberNodeAndEngine(t *testing.T) {
	l := &Log{Dir: t.TempDir(), Now: func() time.Time { return time.Unix(1796083200, 0) }}
	for _, k := range []string{Connected, Disconnected, SettingsRolledBack} {
		if _, err := l.Append(k, "", "k7m2p9xq4tw8n3ra", ""); err != nil {
			t.Fatal(err)
		}
	}
	got, next, err := l.Since(0, 0, nil)
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 3 || next != 3 {
		t.Fatalf("got %d events, next %d", len(got), next)
	}
	for i, e := range got {
		if e.Seq != uint64(i+1) || e.Node != "local" || e.Engine != "openvpn" || e.Time != 1796083200 {
			t.Errorf("event %d: %+v", i, e)
		}
	}
	got, next, _ = l.Since(1, 1, nil)
	if len(got) != 1 || got[0].Seq != 2 || next != 2 {
		t.Errorf("a page of one after 1: %+v, next %d", got, next)
	}
	got, next, _ = l.Since(3, 0, nil)
	if len(got) != 0 || next != 3 {
		t.Errorf("nothing newer: %+v, next %d", got, next)
	}
}

func TestAKindOrValueItDoesNotKnowIsRefused(t *testing.T) {
	l := &Log{Dir: t.TempDir()}
	if _, err := l.Append("exploded", "", "", ""); err == nil {
		t.Error("an unknown kind was written")
	}
	if _, err := l.Append(Connected, "", "a b\nc", ""); err == nil {
		t.Error("a line break was written")
	}
}

func TestATornLineIsCutAndTheNumbersGoOn(t *testing.T) {
	dir := t.TempDir()
	l := &Log{Dir: dir}
	if _, err := l.Append(Connected, "", "p1", ""); err != nil {
		t.Fatal(err)
	}
	f, err := os.OpenFile(filepath.Join(dir, File), os.O_APPEND|os.O_WRONLY, 0)
	if err != nil {
		t.Fatal(err)
	}
	f.WriteString(`{"seq":2,"ti`)
	f.Close()
	if got, _, err := l.Since(0, 0, nil); err != nil || len(got) != 1 {
		t.Fatalf("a torn last line is left out: %v %v", got, err)
	}
	e, err := l.Append(Disconnected, "", "p1", "")
	if err != nil || e.Seq != 2 {
		t.Fatalf("%+v %v", e, err)
	}
	if got, _, err := l.Since(0, 0, nil); err != nil || len(got) != 2 {
		t.Fatalf("after the next event: %v %v", got, err)
	}
}

func TestTheNumbersGoOnAfterTheLogTurns(t *testing.T) {
	dir := t.TempDir()
	l := &Log{Dir: dir}
	l.Append(Connected, "", "p1", "")
	if err := os.Rename(filepath.Join(dir, File), filepath.Join(dir, Old)); err != nil {
		t.Fatal(err)
	}
	e, err := l.Append(Connected, "", "p1", "")
	if err != nil || e.Seq != 2 {
		t.Fatalf("%+v %v", e, err)
	}
	got, _, _ := l.Since(0, 0, nil)
	if len(got) != 2 || got[0].Seq != 1 {
		t.Errorf("%+v", got)
	}
}

// A damaged line stops the readers and the writer. Check names it and changes nothing; Repair keeps every event that can
// be read, and the damaged file as it was, and the numbers go on.
func TestADamagedLogIsNamedAndRepaired(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, File)
	run := func(command string) (int, string, string) {
		var out, errText bytes.Buffer
		rc := Run([]string{command, "--dir", dir}, &out, &errText)
		return rc, out.String(), errText.String()
	}
	l := &Log{Dir: dir}
	for range 3 {
		if _, err := l.Append(Connected, "", "p1", ""); err != nil {
			t.Fatal(err)
		}
	}
	good, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, append(bytes.Clone(good), `{"seq":4,"ti`...), 0o600); err != nil {
		t.Fatal(err)
	}
	if rc, _, errText := run("check"); rc != 0 {
		t.Errorf("a last line cut short is no damage: %d, %s", rc, errText)
	}
	lines := bytes.SplitAfter(good, []byte{'\n'})
	bad := append(append(bytes.Clone(lines[0]), "\x00\x00 half\n"...), lines[2]...)
	if err := os.WriteFile(path, bad, 0o600); err != nil {
		t.Fatal(err)
	}
	if rc, _, errText := run("check"); rc != 1 || !strings.Contains(errText, path) || !strings.Contains(errText, "line 2") {
		t.Errorf("check of a damaged log: %d, %q", rc, errText)
	}
	if now, _ := os.ReadFile(path); !bytes.Equal(now, bad) {
		t.Error("check changed the log")
	}
	if _, err := l.Append(Connected, "", "p1", ""); err == nil {
		t.Error("an event was added to a damaged log")
	}
	if rc, out, errText := run("repair"); rc != 0 || !strings.Contains(out, "2 events are kept, and 1 lines") {
		t.Errorf("repair: %d, %q, %q", rc, out, errText)
	}
	aside, _ := filepath.Glob(path + ".damaged-*")
	if len(aside) != 1 {
		t.Fatalf("the damaged file is kept as %v", aside)
	}
	if kept, _ := os.ReadFile(aside[0]); !bytes.Equal(kept, bad) {
		t.Error("the damaged file is not kept as it was")
	}
	if e, err := l.Append(Connected, "", "p1", ""); err != nil || e.Seq != 4 {
		t.Errorf("the next event after a repair: %+v, %v", e, err)
	}
	if rc, out, _ := run("repair"); rc != 0 || !strings.Contains(out, "Nothing was changed") {
		t.Errorf("repair of a good log: %d, %q", rc, out)
	}
	if rc, _, _ := run("mend"); rc != 2 {
		t.Errorf("an unknown command: %d", rc)
	}
}

func TestSeveralEventsAreWrittenTogether(t *testing.T) {
	dir := t.TempDir()
	l := &Log{Dir: dir}
	if _, err := l.Append(Connected, "", "p1", ""); err != nil {
		t.Fatal(err)
	}
	got, err := l.AppendAll([]Entry{{Kind: Connected, Profile: "p2"}, {Kind: Disconnected, Profile: "p1"}})
	if err != nil || len(got) != 2 || got[0].Seq != 2 || got[1].Seq != 3 {
		t.Fatalf("%+v %v", got, err)
	}
	all, _, err := l.Since(0, 0, nil)
	if err != nil || len(all) != 3 || all[1] != got[0] || all[2] != got[1] {
		t.Fatalf("%+v %v", all, err)
	}
	// One that is no event stops them all.
	if _, err := l.AppendAll([]Entry{{Kind: Connected, Profile: "p3"}, {Kind: "exploded"}}); err == nil {
		t.Error("an unknown kind was written")
	}
	if _, err := l.AppendAll(nil); err != nil {
		t.Error(err)
	}
	if all, _, _ := l.Since(0, 0, nil); len(all) != 3 {
		t.Errorf("%d events, not 3", len(all))
	}
}
