package users

import (
	"bytes"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

func call(f *fixture, args ...string) (int, string, string) {
	full := append(append([]string{}, args...), "--dir", f.store.Dir, "--identity", f.store.Identity.Path)
	var out, errText bytes.Buffer
	rc := Run(full, strings.NewReader(f.stdin), &out, &errText)
	return rc, out.String(), errText.String()
}

func TestEveryOptionOfACommandIsKnown(t *testing.T) {
	for name, spec := range commands {
		for _, option := range slices.Concat(spec[0], spec[1]) {
			if !slices.Contains(optionNames, option) {
				t.Errorf("%s: --%s is in no list of the options", name, option)
			}
		}
	}
}

// darban-core users, as the menu calls it.
func TestTheCommands(t *testing.T) {
	f, _ := upgraded(t)
	rc, out, errText := call(f, "create", "--name", "early", "--profile", alice, "--ledger", f.ledger)
	if rc != 4 || !strings.Contains(errText, "REFUSED: no_store") || out != "" {
		t.Errorf("create before migrate: %d %q %q", rc, out, errText)
	}
	rc, out, errText = call(f, "migrate", "--pki", f.pki, "--ledger", f.ledger, "--server-serial", "1000")
	if rc != 0 || !strings.HasPrefix(out, "made\nadopted\t"+alice+"\t") || !strings.HasSuffix(out, "damaged\tdave\n") {
		t.Fatalf("migrate: %d %q %q", rc, out, errText)
	}
	// The menu makes a client: its record first, then its certificate, then its user.
	id := cn(t)
	writeFile(t, filepath.Join(f.ledger, id), "ca_id="+caID+"\nname=Ali\n")
	rc, out, _ = call(f, "create", "--name", "Ali", "--profile", id, "--ledger", f.ledger)
	user, ok := strings.CutPrefix(strings.TrimSuffix(out, "\n"), "user\t")
	if rc != 0 || !ValidID(user) {
		t.Fatalf("create: %d %q", rc, out)
	}
	for _, c := range []struct {
		args []string
		want string
	}{
		{[]string{"set-volume", "--id", user, "--bytes", "1073741824"}, "user\t" + user + "\t2\n"},
		{[]string{"set-duration", "--id", user, "--days", "30"}, "user\t" + user + "\t3\n"},
		{[]string{"set-start", "--id", user, "--start", "1799000000"}, "user\t" + user + "\t4\n"},
		{[]string{"set-reset", "--id", user, "--reset", "30d"}, "user\t" + user + "\t5\n"},
		{[]string{"profile-rename", "--profile", id, "--name", "گوشی"}, "user\t" + user + "\t6\n"},
		{[]string{"get", "--id", user}, "user\t" + user + "\tactive\t-\t1073741824\t30d\t30\tat\t1799000000\t6\tAli\n" +
			"time\t" + user + "\trunning\t1801592000\n" +
			"usage\t" + user + "\t0\t1073741824\topen\t1801592000\n" +
			"profile\t" + id + "\tactive\t" + caID + "\tگوشی\n"},
		{[]string{"list", "--search", "ali", "--per-page", "10"}, "user\t" + user + "\tactive\t1\tAli\ntime\t" + user + "\trunning\t1801592000\nusage\t" + user +
			"\t0\t1073741824\topen\t1801592000\npage\t1\t1\t1\n"},
		// Asked before a certificate is issued: P1 is free again since the profile was renamed.
		{[]string{"profile-name", "--id", user}, "name\tP1\n"},
		{[]string{"profile-name", "--id", user, "--name", " Tablet "}, "name\tTablet\n"},
	} {
		if rc, out, errText := call(f, c.args...); !ok || rc != 0 || out != c.want {
			t.Errorf("%v: %d %q %q", c.args, rc, out, errText)
		}
	}
	rc, out, _ = call(f, "plan-create", "--name", "Monthly", "--kind", "base", "--bytes", "5", "--days", "30")
	plan := strings.Split(out, "\t")
	if rc != 0 || len(plan) != 9 || out != "plan\t"+plan[1]+"\tbase\t5\t30\tnever\tfirst\t1\tMonthly\n" {
		t.Fatalf("plan-create: %d %q", rc, out)
	}
	if rc, out, _ := call(f, "plan-list"); rc != 0 || out != "plan\t"+plan[1]+"\tbase\t5\t30\tnever\tfirst\t1\tMonthly\n" {
		t.Errorf("plan-list: %d %q", rc, out)
	}
	if rc, _, errText := call(f, "plan-remove", "--plan", plan[1]); rc != 0 {
		t.Errorf("plan-remove: %d %q", rc, errText)
	}
	// Refusals, and records that cannot be read.
	for _, c := range []struct {
		args []string
		rc   int
		want string
	}{
		{[]string{"rename", "--id", user, "--name", "x\nup /bin/sh"}, 4, "REFUSED: invalid"},
		{[]string{"rename", "--id", user, "--name", "x\r\nscript-security 2"}, 4, "REFUSED: invalid"},
		{[]string{"create", "--name", "x\nup /bin/sh", "--profile", cn(t), "--ledger", f.ledger}, 4, "REFUSED: invalid"},
		{[]string{"profile-add", "--id", user, "--profile", id, "--ledger", f.ledger}, 4, "REFUSED: in_use"},
		{[]string{"get", "--id", "ffffffffffffffffffffffffffffffff"}, 4, "REFUSED: not_found"},
		{[]string{"profile-name", "--id", user, "--name", "گوشی"}, 4, "REFUSED: invalid"},
		{[]string{"profile-name", "--id", user, "--name", "x\r\nscript-security 2"}, 4, "REFUSED: invalid"},
		{[]string{"profile-name", "--id", "ffffffffffffffffffffffffffffffff"}, 4, "REFUSED: not_found"},
		{[]string{"set-start", "--id", user, "--start", "tomorrow"}, 4, "REFUSED: invalid"},
		{[]string{"profile-add", "--id", user, "--profile", "dave", "--ledger", f.ledger}, 3, "ERROR: damaged"},
		{[]string{"get"}, 2, "darban-core users COMMAND"},
		{[]string{"get", "--id", user, "--name", "x"}, 2, "darban-core users COMMAND"},
		{[]string{"create", "--name", "x", "--profile", id}, 2, "darban-core users COMMAND"},
		{[]string{"list", "--path", "/etc"}, 2, "darban-core users COMMAND"},
		{[]string{"create", "--name", "x", "--owner", ownerID}, 2, "darban-core users COMMAND"},
		{[]string{"create-check", "--name", "x", "--caller", "service"}, 2, "darban-core users COMMAND"},
		{[]string{"create-check", "--name", "x", "--caller", "web:" + ownerID}, 2, "darban-core users COMMAND"},
		{[]string{"create-check", "--name", "x", "--caller", "person:x"}, 2, "darban-core users COMMAND"},
		{[]string{"create-check", "--name", "x", "--caller", "program:x"}, 2, "darban-core users COMMAND"},
		{[]string{"create-check", "--name", "x", "--caller", "program:" + ownerID}, 4, "REFUSED: program_refused"},
		{[]string{"create-check", "--name", "x", "--caller", "person:" + viewerID}, 4, "REFUSED: forbidden"},
		{[]string{"delete", "--id", user}, 2, "darban-core users COMMAND"},
	} {
		if rc, out, errText := call(f, c.args...); rc != c.rc || out != "" || !strings.Contains(errText, c.want) {
			t.Errorf("%q: %d %q %q", c.args, rc, out, errText)
		}
	}
	// No certificate is issued for a user whose time is up.
	if rc, _, errText := call(f, "set-start", "--id", user, "--start", "1700000000"); rc != 0 {
		t.Errorf("set-start: %d %q", rc, errText)
	}
	if rc, out, errText := call(f, "profile-name", "--id", user); rc != 4 || out != "" || !strings.Contains(errText, "REFUSED: user_expired") {
		t.Errorf("a profile for a user whose time is up: %d %q %q", rc, out, errText)
	}
	if data, _ := os.ReadFile(filepath.Join(f.ledger, "dave")); string(data) != "first_seen=not a time\n" {
		t.Errorf("a damaged record was written: %q", data)
	}
}
