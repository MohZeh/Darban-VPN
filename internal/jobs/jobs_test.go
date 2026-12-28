//go:build linux

package jobs

import (
	"errors"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"testing"

	v1 "github.com/MohZeh/Darban-VPN/v2/api/v1"
)

// holdRun takes the run file of a job, as the process of a job does, and returns what gives it back.
func holdRun(t *testing.T, s *Store, id string) func() {
	t.Helper()
	f, err := os.OpenFile(s.path(id, ".run"), os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		t.Fatal(err)
	}
	if err := syscall.Flock(int(f.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
		t.Fatal(err)
	}
	return func() { f.Close() }
}

func store(t *testing.T) *Store {
	t.Helper()
	s := Open(filepath.Join(t.TempDir(), "jobs"))
	now := int64(1_700_000_000)
	s.Now = func() int64 { return now }
	return s
}

func TestAJobIsReadBackByAnotherStore(t *testing.T) {
	s := store(t)
	j, err := s.New("geo.refresh", "alice", "g1:3", 2)
	if err != nil {
		t.Fatal(err)
	}
	release := holdRun(t, s, j.ID)
	if _, err := s.Begin(j.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Step(j.ID, 1, 2, nil); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Finish(j.ID, "ok"); err != nil {
		t.Fatal(err)
	}
	release()
	got, err := Open(s.Dir).Get(j.ID)
	if err != nil {
		t.Fatal(err)
	}
	if got.State != Done || got.Actor != "alice" || got.Gen != "g1:3" || got.Result != "ok" || got.Step != 2 || *got.Percent != 100 {
		t.Errorf("read back: %+v", got)
	}
	info, err := os.Stat(s.path(j.ID, ".json"))
	if err != nil || info.Mode().Perm() != 0o600 {
		t.Errorf("the file is %v, %v", info, err)
	}
	left, _ := filepath.Glob(filepath.Join(s.Dir, ".job.*"))
	if len(left) != 0 {
		t.Errorf("temporary files left: %v", left)
	}
}

func TestAJobThatWasRunningWhenItsProcessWentIsInterruptedNeverDone(t *testing.T) {
	s := store(t)
	j, _ := s.New("backup.now", "root", "", 1)
	release := holdRun(t, s, j.ID)
	s.Begin(j.ID)
	got, _ := s.Get(j.ID)
	if got.State != Running {
		t.Fatalf("a job whose process holds its run file is %s", got.State)
	}
	release() // the process is gone, as after a reboot
	got, err := Open(s.Dir).Get(j.ID)
	if err != nil {
		t.Fatal(err)
	}
	if got.State != Interrupted || got.Ended == 0 || got.Error == "" {
		t.Errorf("after the process went: %+v", got)
	}
	// It stays so, and a late word from a process that is not there changes nothing.
	if j, _ := s.Finish(j.ID, "done after all"); j.State != Interrupted {
		t.Errorf("a finished job was changed: %s", j.State)
	}
}

// A restore that was interrupted may be unfinished: its job says where to look, and one of another kind does not.
func TestAnInterruptedRestoreSaysWhatIsNext(t *testing.T) {
	for kind, want := range map[string]bool{"restore.run": true, "restore.resume": true, "backup.now": false} {
		s := store(t)
		j, err := s.New(kind, "root", "", 1)
		if err != nil {
			t.Fatal(err)
		}
		release := holdRun(t, s, j.ID)
		s.Begin(j.ID)
		release()
		got, err := s.Get(j.ID)
		if err != nil || got.State != Interrupted || strings.Contains(got.Error, "finish it or undo it") != want {
			t.Errorf("%s: %+v, %v", kind, got, err)
		}
	}
}

// An update that was interrupted may have left files of two versions.
func TestAnInterruptedUpdateSaysWhatIsNext(t *testing.T) {
	for _, kind := range []string{"update.run", "update.rollback"} {
		s := store(t)
		j, err := s.New(kind, "root", "", 1)
		if err != nil {
			t.Fatal(err)
		}
		release := holdRun(t, s, j.ID)
		s.Begin(j.ID)
		release()
		if got, err := s.Get(j.ID); err != nil || got.State != Interrupted || !strings.Contains(got.Error, "start it again") {
			t.Errorf("%s: %+v, %v", kind, got, err)
		}
	}
}

func TestAQueuedJobWhoseProcessNeverStartedIsInterruptedAfterTheGrace(t *testing.T) {
	s := store(t)
	j, _ := s.New("dns.refresh", "root", "", 1)
	if got, _ := s.Get(j.ID); got.State != Queued {
		t.Errorf("a job just made is %s", got.State)
	}
	start := s.Now()
	s.Now = func() int64 { return start + 61 }
	if got, _ := s.Get(j.ID); got.State != Interrupted {
		t.Errorf("a job never started is %s", got.State)
	}
}

func TestASecondJobGetsBusyWhileOneRunsAndNotAfter(t *testing.T) {
	s := store(t)
	first, err := s.New("geo.refresh", "root", "", 1)
	if err != nil {
		t.Fatal(err)
	}
	release := holdRun(t, s, first.ID)
	s.Begin(first.ID)
	if _, err := s.New("backup.now", "root", "", 1); !errors.Is(err, ErrBusy) {
		t.Errorf("a second job: %v", err)
	}
	s.Finish(first.ID, "")
	release()
	if _, err := s.New("backup.now", "root", "", 1); err != nil {
		t.Errorf("after the first ended: %v", err)
	}
}

func TestOnlyTheLastFinishedJobsAreKept(t *testing.T) {
	s := store(t)
	for i := 0; i < Kept+5; i++ {
		j, err := s.New("geo.refresh", "root", "", 1)
		if err != nil {
			t.Fatal(err)
		}
		s.Now = func() int64 { return 1_700_000_000 + int64(i) + 1 }
		s.Fail(j.ID, "x", "")
	}
	all, _ := s.List("", 0)
	if len(all) > Kept+1 {
		t.Errorf("%d jobs kept", len(all))
	}
}

func TestOutputIsTheLastLinesWithoutAnAddressOrAToken(t *testing.T) {
	s := store(t)
	j, _ := s.New("geo.refresh", "root", "", 1)
	token := strings.Repeat("ab", 32)
	lines := []string{
		"\x1b[32mOK\x1b[0m Link: https://vpn.example.com:8443/" + token,
		"token=" + token,
		"bare " + token + " word",
		"password: hunter2",
		"AGE-SECRET-KEY-1QQQQQQQQQQQQQQQQQQQQ",
		"",
		"fine line",
	}
	for i := 0; i < 40; i++ {
		lines = append(lines, "line "+string(rune('a'+i%26)))
	}
	s.Append(j.ID, lines)
	got, _ := s.Get(j.ID)
	if len(got.Output) != MaxOutput {
		t.Errorf("%d lines kept", len(got.Output))
	}
	s.Append(j.ID, lines[:7])
	got, _ = s.Get(j.ID)
	all := strings.Join(got.Output, "\n")
	for _, bad := range []string{token, "https://", "hunter2", "AGE-SECRET", "\x1b"} {
		if strings.Contains(all, bad) {
			t.Errorf("the output holds %q: %s", bad, all)
		}
	}
	if !strings.Contains(all, "fine line") || !strings.Contains(all, "[link]") {
		t.Errorf("the output lost what is fine: %s", all)
	}
	if got := Clean(strings.Repeat("é", 500)); len([]rune(got)) != MaxLine {
		t.Errorf("a long line is %d characters", len([]rune(got)))
	}
}

func TestPumpKeepsWhatAJobPrinted(t *testing.T) {
	s := store(t)
	j, _ := s.New("geo.refresh", "root", "", 1)
	if err := s.Pump(j.ID, strings.NewReader("one\ntwo https://x.example/secret\nthree")); err != nil {
		t.Fatal(err)
	}
	got, _ := s.Get(j.ID)
	if strings.Join(got.Output, "|") != "one|two [link]|three" {
		t.Errorf("output %v", got.Output)
	}
}

func TestAFileThatIsNotAJobIsRefused(t *testing.T) {
	s := store(t)
	j, _ := s.New("geo.refresh", "root", "", 1)
	if err := os.WriteFile(s.path(j.ID, ".json"), []byte(`{"format":1,"id":"`+strings.Repeat("0", 32)+`","kind":"x","state":"running"}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Get(j.ID); err == nil {
		t.Error("a file that names another job was read")
	}
	if _, err := s.Get("../x"); !errors.Is(err, ErrNotFound) {
		t.Errorf("a name that is not an ID: %v", err)
	}
}

func TestFactsAreKeptCleanedAndEndWithTheJob(t *testing.T) {
	s := store(t)
	j, _ := s.New("cert.get", "root", "", 3)
	release := holdRun(t, s, j.ID)
	defer release()
	if _, err := s.Begin(j.ID); err != nil {
		t.Fatal(err)
	}
	for name, value := range map[string]string{"outcome": "new", "address": "vpn.example.com", "note": "see https://x.example/" + strings.Repeat("a", 40)} {
		if _, err := s.Fact(j.ID, name, value); err != nil {
			t.Fatalf("%s: %v", name, err)
		}
	}
	if _, err := s.Fact(j.ID, "Bad-Name", "x"); err == nil {
		t.Error("a name that is not one was taken")
	}
	if _, err := s.Fact(j.ID, "address", ""); err != nil {
		t.Fatal(err)
	}
	got, _ := s.Get(j.ID)
	if got.Facts["outcome"] != "new" || got.Facts["note"] != "see [link]" || len(got.Facts) != 2 {
		t.Errorf("facts %v", got.Facts)
	}
	for i := len(got.Facts); i < MaxFacts; i++ {
		if _, err := s.Fact(j.ID, "f"+strconv.Itoa(i), "x"); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := s.Fact(j.ID, "one_more", "x"); err == nil {
		t.Errorf("more than %d facts were kept", MaxFacts)
	}
	if _, err := s.Fact(j.ID, "outcome", "renewed"); err != nil {
		t.Errorf("a fact that is there takes a new value: %v", err)
	}
	if _, err := s.Finish(j.ID, "done"); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Fact(j.ID, "outcome", "present"); err != nil {
		t.Fatal(err)
	}
	got, _ = s.Get(j.ID)
	if got.Facts["outcome"] != "renewed" || got.API().Facts["outcome"] != "renewed" {
		t.Errorf("a job that ended changed, or the API lost its facts: %v", got.Facts)
	}
	other, _ := s.New("geo.refresh", "root", "", 1)
	if raw, _ := os.ReadFile(s.path(other.ID, ".json")); strings.Contains(string(raw), "facts") {
		t.Errorf("a job without facts says facts: %s", raw)
	}
}

func TestAJobAsksForTheInstalledGeneration(t *testing.T) {
	s := store(t)
	s.Installed = filepath.Join(t.TempDir(), "darban")
	if err := os.WriteFile(s.Installed, []byte("#!/usr/bin/env bash\nDARBAN_GEN='g2:4'\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := s.New("geo.refresh", "root", "g1:4", 1); !errors.Is(err, ErrStale) {
		t.Fatalf("a stale generation: %v", err)
	}
	if list, err := s.List("", 0); err != nil || len(list) != 0 {
		t.Errorf("a refused job left %v, %v", list, err)
	}
	if _, err := s.New("geo.refresh", "person:0b8e4f2a6c1d49e7b3a5f8c2d6e04b19", "g2:4", 1); err != nil {
		t.Errorf("a fresh generation: %v", err)
	}
}

func TestTheActorsOfAJob(t *testing.T) {
	s := store(t)
	for _, actor := range []string{"person:0b8e4f2a", "program:0b8e4f2a", "root", "alice"} {
		j, err := s.New("geo.refresh", actor, "", 1)
		if err != nil || j.API().Actor != actor {
			t.Fatalf("%s: %+v, %v", actor, j, err)
		}
		if _, err := s.Fail(j.ID, "stop", ""); err != nil {
			t.Fatal(err)
		}
	}
	for _, actor := range []string{"", "person:", "program:", "a b", "web:1", "service:x"} {
		if _, err := s.New("geo.refresh", actor, "", 1); err == nil {
			t.Errorf("%q was taken as an actor", actor)
		}
	}
}

func TestAPartialJobIsNotAFailedOne(t *testing.T) {
	s := store(t)
	j, err := s.New("cert.get", "root", "", 3)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.Partial(j.ID, "what was done", "what was not"); err != nil {
		t.Fatal(err)
	}
	got, err := s.Get(j.ID)
	if err != nil {
		t.Fatal(err)
	}
	a := got.API()
	if a.State != v1.JobPartial || a.Result != "what was done" || a.Error != "what was not" || a.Code != "" || a.Ended == 0 || got.Live() {
		t.Errorf("a partial job: %+v", a)
	}
	// It has ended: nothing changes it, and another job may start.
	if again, err := s.Fail(j.ID, "later", "internal"); err != nil || again.State != Partial {
		t.Errorf("after the end: %+v, %v", again, err)
	}
	if _, err := s.New("geo.refresh", "root", "", 1); err != nil {
		t.Errorf("the next job: %v", err)
	}
}
