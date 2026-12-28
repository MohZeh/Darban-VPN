package users

import (
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/MohZeh/Darban-VPN/v2/internal/ledger"
)

const serverRow = "V\t300101000000Z\t\t1000\tunknown\t/CN=darban-server\n"

func (f *fixture) sources() Sources {
	return Sources{PKI: f.pki, Ledger: f.ledger, ServerSerial: "1000"}
}

// ca writes the CA's database: the server's certificate, then rows.
func (f *fixture) ca(t *testing.T, rows ...string) {
	t.Helper()
	writeFile(t, filepath.Join(f.pki, "index.txt"), serverRow+strings.Join(rows, ""))
}

// row is a record of the database: state V, R, E, or X for a V whose time is over.
func row(state string, serial int, cn string) string {
	switch state {
	case "R":
		return fmt.Sprintf("R\t300101000000Z\t250101000000Z\t%d\tunknown\t/CN=%s\n", serial, cn)
	case "X":
		return fmt.Sprintf("V\t200101000000Z\t\t%d\tunknown\t/CN=%s\n", serial, cn)
	}
	return fmt.Sprintf("%s\t300101000000Z\t\t%d\tunknown\t/CN=%s\n", state, serial, cn)
}

func (f *fixture) follows(t *testing.T) bool {
	t.Helper()
	same, err := f.store.Follows(f.sources())
	if err != nil {
		t.Fatal(err)
	}
	return same
}

// A valid certificate no user holds becomes a user; the server's, a revoked and an expired one do not. A second run
// changes nothing, and is not even needed.
func TestAValidCertificateWithoutAUserGetsOne(t *testing.T) {
	f := migrated(t)
	valid, revoked, expired, past := cn(t), cn(t), cn(t), cn(t)
	if !f.follows(t) {
		t.Error("the users do not follow the CA right after the first run")
	}
	f.ca(t, row("V", 2001, valid), row("R", 2002, revoked), row("E", 2003, expired), row("X", 2004, past))
	if f.follows(t) {
		t.Error("a changed database is taken for the same")
	}
	if d, err := f.store.Check(f.sources(), ""); err != nil || !slices.Equal(d.Missing, []string{valid}) || len(d.Revoked)+len(d.Unlisted) != 0 {
		t.Errorf("the check: %+v, %v", d, err)
	}
	m, err := migrate(t, f)
	if err != nil || len(m.Adopted) != 1 || m.Adopted[0].Profile != valid || m.Made {
		t.Fatalf("the run: %+v, %v", m, err)
	}
	if u := byProfile(t, f.store, valid); u.Profiles[0].Status != ProfileActive || u.Status != Active {
		t.Errorf("the user made: %+v", u)
	}
	if page, _ := f.store.List(root, Query{Page: 1}); page.Total != 1 {
		t.Errorf("one user: %+v", page)
	}
	before := snapshot(t, f.store.Dir)
	if !f.follows(t) {
		t.Error("the users do not follow the CA after the run")
	}
	if m, err := migrate(t, f); err != nil || len(m.Adopted)+len(m.Revoked)+len(m.Unlisted) != 0 {
		t.Errorf("a second run: %+v, %v", m, err)
	}
	if snapshot(t, f.store.Dir) != before {
		t.Error("a second run wrote")
	}
	// After a restore the index of the profiles is gone, and the mark says nothing.
	if err := os.Remove(f.store.indexPath()); err != nil {
		t.Fatal(err)
	}
	if f.follows(t) {
		t.Error("a store without its index is taken for one that follows the CA")
	}
}

// A profile the CA has revoked is recorded as revoked: its user is no active user any more, and it can be removed.
func TestAProfileTheCAHasRevoked(t *testing.T) {
	f := migrated(t)
	one, two := cn(t), cn(t)
	u := create(t, f.store, root, NewUser{Name: "Kian", Profiles: []NewProfile{{ID: one}, {ID: two}}})
	f.ca(t, row("R", 2001, one), row("R", 2002, two))
	if n, err := f.store.Active(""); err != nil || n != 1 {
		t.Fatalf("before: %d, %v", n, err)
	}
	d, err := f.store.Check(f.sources(), u.ID)
	if err != nil || len(d.Revoked) != 2 || d.Revoked[0] != (Held{one, u.ID}) {
		t.Errorf("the check of the user: %+v, %v", d, err)
	}
	m, err := migrate(t, f)
	if err != nil || len(m.Revoked) != 2 || len(m.Adopted) != 0 {
		t.Fatalf("the run: %+v, %v", m, err)
	}
	if n, err := f.store.Active(""); err != nil || n != 0 {
		t.Errorf("after: %d active, %v", n, err)
	}
	if v, err := f.store.RemoveProfile(root, u.ID, one); err != nil || len(v.Profiles) != 1 {
		t.Errorf("removing a revoked one: %+v, %v", v, err)
	}
	if m, err := migrate(t, f); err != nil || len(m.Revoked) != 0 {
		t.Errorf("a removed one is not revoked again: %+v, %v", m, err)
	}
}

// A profile the CA's database does not have is named, with whether it is another CA's, and never changed by itself.
func TestAProfileTheCADoesNotHave(t *testing.T) {
	f := migrated(t)
	writeFile(t, filepath.Join(f.pki, "ca.crt"), testCA)
	here := caIDOf(f.pki)
	if here == "" {
		t.Fatal("the CA of the test has no ID")
	}
	other, ours, old := cn(t), cn(t), cn(t)
	writeFile(t, filepath.Join(f.ledger, other), "ca_id="+caID+"\nname=a\n")
	writeFile(t, filepath.Join(f.ledger, ours), "ca_id="+here+"\nname=b\n")
	f.ca(t, row("V", 2001, other), row("V", 2002, ours), row("V", 2003, old))
	if _, err := migrate(t, f); err != nil {
		t.Fatal(err)
	}
	f.ca(t)
	before := snapshotUsers(t, f.store.Dir)
	m, err := migrate(t, f)
	if err != nil || len(m.Unlisted) != 3 || len(m.Revoked)+len(m.Adopted) != 0 {
		t.Fatalf("the run: %+v, %v", m, err)
	}
	for _, p := range m.Unlisted {
		if p.Foreign != (p.Profile == other) {
			t.Errorf("%s: foreign %v", p.Profile, p.Foreign)
		}
	}
	if snapshotUsers(t, f.store.Dir) != before {
		t.Error("a user of it was changed")
	}

	// Removed, the one of another CA is forgotten, and those that may still connect are refused by the list.
	refused := func() []string {
		t.Helper()
		l, err := f.store.Limits(Refusals{PKI: f.pki})
		if err != nil {
			t.Fatal(err)
		}
		return l.Denied
	}
	if got := refused(); len(got) != 0 {
		t.Errorf("before a removal: %v", got)
	}
	for _, p := range []string{other, ours, old} {
		if _, err := f.store.RemoveProfile(root, "", p); err != nil {
			t.Fatal(err)
		}
	}
	want := []string{ours, old}
	slices.Sort(want)
	if got := refused(); !slices.Equal(got, want) {
		t.Errorf("after the removal: %v, want %v", got, want)
	}
	// The CA has them revoked: its CRL refuses them.
	f.ca(t, row("R", 2002, ours), row("R", 2003, old))
	if got := refused(); len(got) != 0 {
		t.Errorf("revoked in the CA: %v", got)
	}
	// A database that cannot be read, or is empty, adds none and drops none.
	list := filepath.Join(t.TempDir(), "darban-denied")
	writeFile(t, list, listFirst+"\n"+ours+"\n"+cn(t)+"\n")
	for _, bad := range []string{"", "V\tnot a row\n"} {
		writeFile(t, filepath.Join(f.pki, "index.txt"), bad)
		if l, err := f.store.Limits(Refusals{List: list, PKI: f.pki}); err != nil || !slices.Equal(l.Denied, []string{ours}) {
			t.Errorf("with the database %q: %v, %v", bad, l.Denied, err)
		}
	}
}

// snapshotUsers is snapshot without the mark, which a run may write.
func snapshotUsers(t *testing.T, dir string) string {
	t.Helper()
	files, err := filepath.Glob(filepath.Join(dir, "*.json"))
	if err != nil {
		t.Fatal(err)
	}
	var b strings.Builder
	for _, path := range files {
		data, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		b.WriteString(path + "\n" + string(data))
	}
	return b.String()
}

// A profile revoked or removed here whose certificate the CA has as valid, as after a restore of a backup from before the
// revocation, is named, and nothing is changed.
func TestARevokedProfileTheCAHasAsValid(t *testing.T) {
	f := migrated(t)
	revoked, removed, active, past := cn(t), cn(t), cn(t), cn(t)
	u := create(t, f.store, root, NewUser{Name: "Kian", Profiles: []NewProfile{{ID: revoked}, {ID: removed}, {ID: active}, {ID: past}}})
	for _, p := range []string{revoked, past} {
		if _, err := f.store.RevokeProfile(root, u.ID, p); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := f.store.RemoveProfile(root, u.ID, removed); err != nil {
		t.Fatal(err)
	}
	f.ca(t, row("V", 2001, revoked), row("V", 2002, removed), row("V", 2003, active), row("X", 2004, past))
	before := snapshotUsers(t, f.store.Dir)
	want := []Held{{revoked, u.ID}, {removed, u.ID}}
	if d, err := f.store.Check(f.sources(), ""); err != nil || !slices.Equal(d.Valid, want) {
		t.Errorf("the check: %+v, %v", d, err)
	}
	m, err := migrate(t, f)
	if err != nil || !slices.Equal(m.Valid, want) || len(m.Adopted)+len(m.Revoked)+len(m.Unlisted) != 0 {
		t.Errorf("the run: %+v, %v", m, err)
	}
	if snapshotUsers(t, f.store.Dir) != before {
		t.Error("a user was changed")
	}
	rc, out, _ := call(f, "ca-check", "--pki", f.pki, "--server-serial", "1000")
	if line := "valid\t" + revoked + "\t" + u.ID + "\nvalid\t" + removed + "\t" + u.ID + "\n"; rc != 0 || out != line {
		t.Errorf("ca-check: %d %q, want %q", rc, out, line)
	}
}

// A database that cannot be read, is empty, or lacks the server's certificate changes no user.
func TestADatabaseThatSaysNothingChangesNothing(t *testing.T) {
	f := migrated(t)
	one := cn(t)
	create(t, f.store, root, NewUser{Name: "Kian", Profiles: []NewProfile{{ID: one}}})
	before := snapshot(t, f.store.Dir)
	path := filepath.Join(f.pki, "index.txt")
	for what, data := range map[string]string{
		"empty":                  "",
		"half a row":             serverRow + "R\t3001",
		"without the server":     row("R", 2001, one),
		"a serial listed twice":  serverRow + serverRow,
		"a line that is no line": serverRow + "\n" + row("R", 2001, one),
	} {
		writeFile(t, path, data)
		if m, err := migrate(t, f); err == nil {
			t.Errorf("%s: %+v", what, m)
		}
		if _, err := f.store.Check(f.sources(), ""); err == nil {
			t.Errorf("%s: the check says something", what)
		}
		if same, _ := f.store.Follows(f.sources()); same {
			t.Errorf("%s: taken for the same", what)
		}
	}
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	if _, err := migrate(t, f); err == nil {
		t.Error("no database: no error")
	}
	if snapshot(t, f.store.Dir) != before {
		t.Error("a user was changed")
	}
}

// A run that stops half way leaves no mark, and the next one finishes it.
func TestARunThatStopsHalfWayIsFinishedByTheNext(t *testing.T) {
	f := migrated(t)
	one, two := cn(t), cn(t)
	u := create(t, f.store, root, NewUser{Name: "Kian", Profiles: []NewProfile{{ID: one}}})
	f.ca(t, row("R", 2001, one), row("V", 2002, two))
	whole, err := os.ReadFile(f.store.indexPath())
	if err != nil {
		t.Fatal(err)
	}
	// As after a stop between the index and the users: the index names a user who has no file.
	writeFile(t, f.store.indexPath(), string(whole)+two+"\t"+strings.Repeat("ab", 16)+"\n")
	if f.follows(t) {
		t.Fatal("the users follow a database they were not put right by")
	}
	m, err := migrate(t, f)
	if err != nil || !slices.Equal(m.Revoked, []string{one}) || len(m.Adopted) != 1 || !f.follows(t) {
		t.Fatalf("the next run: %+v, %v", m, err)
	}
	if v, err := f.store.Get(root, u.ID); err != nil || v.Profiles[0].Status != ProfileRevoked {
		t.Errorf("the revoked one: %+v, %v", v, err)
	}
	byProfile(t, f.store, two)

	// A client left for a later run leaves no mark either.
	bad := cn(t)
	writeFile(t, filepath.Join(f.ledger, bad), "first_seen=not a time\n")
	f.ca(t, row("R", 2001, one), row("V", 2002, two), row("V", 2003, bad))
	if m, err := migrate(t, f); err != nil || !slices.Equal(m.Damaged, []string{bad}) || f.follows(t) {
		t.Errorf("with a client left: %+v, %v", m, err)
	}
}

// A user whose file cannot be read stays refused as they were, and holds nobody else up.
func TestARefusalOutlivesADamagedFile(t *testing.T) {
	f := migrated(t)
	bad, good := cn(t), cn(t)
	b := create(t, f.store, root, NewUser{Name: "bad", Profiles: []NewProfile{{ID: bad}}})
	g := create(t, f.store, root, NewUser{Name: "good", Profiles: []NewProfile{{ID: good}}})
	for _, id := range []string{b.ID, g.ID} {
		if _, err := f.store.Suspend(root, id); err != nil {
			t.Fatal(err)
		}
	}
	list := filepath.Join(t.TempDir(), "darban-denied")
	writeFile(t, list, listFirst+"\n"+bad+"\n"+good+"\n")
	writeFile(t, f.store.userPath(b.ID), "{")
	want := []string{bad, good}
	slices.Sort(want)
	l, err := f.store.Limits(Refusals{List: list})
	if err != nil || !slices.Equal(l.Denied, want) || !slices.Equal(l.Damaged, []string{b.ID}) {
		t.Errorf("both suspended: %+v, %v", l, err)
	}
	if _, err := f.store.Resume(root, g.ID); err != nil {
		t.Fatal(err)
	}
	if l, err := f.store.Limits(Refusals{List: list}); err != nil || !slices.Equal(l.Denied, []string{bad}) {
		t.Errorf("the other resumed: %+v, %v", l, err)
	}
	rc, out, _ := call(f, "denied", "--list", list)
	if want := "denied\t" + bad + "\ndamaged\t" + b.ID + "\n"; rc != 0 || out != want {
		t.Errorf("denied: %d %q, want %q", rc, out, want)
	}
	// A list that cannot be read is an error, so whoever writes it leaves it; one that is not there, or that the script
	// does not read, refuses nobody.
	if _, err := f.store.Limits(Refusals{List: filepath.Dir(list)}); err == nil {
		t.Error("a list that cannot be read")
	}
	writeFile(t, list, bad+"\n")
	for _, path := range []string{list, list + ".none"} {
		if l, err := f.store.Limits(Refusals{List: path}); err != nil || len(l.Denied) != 0 {
			t.Errorf("%s: %+v, %v", path, l, err)
		}
	}
}

// ca-seen and ca-check, as the menu calls them.
func TestTheCommandsOfTheCA(t *testing.T) {
	f := migrated(t)
	args := func(cmd string, more ...string) []string {
		return append([]string{cmd, "--pki", f.pki, "--server-serial", "1000"}, more...)
	}
	missing, gone, revoked := cn(t), cn(t), cn(t)
	u := create(t, f.store, root, NewUser{Name: "Kian", Profiles: []NewProfile{{ID: gone}, {ID: revoked}}})
	if rc, out, _ := call(f, args("ca-seen")...); rc != 0 || out != "same\n" {
		t.Errorf("ca-seen: %d %q", rc, out)
	}
	f.ca(t, row("V", 2001, missing), row("R", 2002, revoked))
	if rc, out, _ := call(f, args("ca-seen")...); rc != 0 || out != "changed\n" {
		t.Errorf("ca-seen after a change: %d %q", rc, out)
	}
	user := "revoked\t" + revoked + "\t" + u.ID + "\nunlisted\t" + gone + "\t" + u.ID + "\tunsure\n"
	if rc, out, _ := call(f, args("ca-check")...); rc != 0 || out != "missing\t"+missing+"\n"+user {
		t.Errorf("ca-check: %d %q", rc, out)
	}
	if rc, out, _ := call(f, args("ca-check", "--id", u.ID)...); rc != 0 || out != user {
		t.Errorf("ca-check of a user: %d %q", rc, out)
	}
	writeFile(t, f.store.userPath(u.ID), "{")
	if rc, out, _ := call(f, args("ca-check")...); rc != 0 || out != "" {
		t.Errorf("ca-check with a user that cannot be read: %d %q", rc, out)
	}
	if _, err := migrate(t, f); err == nil || !strings.Contains(err.Error(), ledger.ErrDamaged.Error()) {
		t.Errorf("a run with a user that cannot be read: %v", err)
	}
}

// testCA is a CA certificate made for the tests; its key is kept nowhere.
const testCA = `-----BEGIN CERTIFICATE-----
MIIBWjCCAQCgAwIBAgIUWhWH65UPxLyPHElITlbaEJEyQXowCgYIKoZIzj0EAwIw
EjEQMA4GA1UEAwwHVGVzdCBDQTAgFw0yNjEyMjIxODQ3MzNaGA8yMTI2MTEyODE4
NDczM1owEjEQMA4GA1UEAwwHVGVzdCBDQTBZMBMGByqGSM49AgEGCCqGSM49AwEH
A0IABL6Uk5iWXGsB98jjV1YwqZ6UFFU5zqAzAKuUWc7QAXFY1D5/oHQud/44BYZZ
48ONT3FiMEXpYutBQzxrgisaJbajMjAwMB0GA1UdDgQWBBQTwJveANGMMy8kebPp
oa97DvDSKjAPBgNVHRMBAf8EBTADAQH/MAoGCCqGSM49BAMCA0gAMEUCIQCRafX9
sbB1S66on9xxzqN13XOg6vxlPsX/ZHwL3CwJqAIgZpdmrA0TVCDeJar27kExwIX/
/klhULwHkWKNi3Glufk=
-----END CERTIFICATE-----
`
