package users

import (
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/MohZeh/Darban-VPN/v2/internal/identity"
	"github.com/MohZeh/Darban-VPN/v2/internal/ledger"
	"github.com/MohZeh/Darban-VPN/v2/internal/usage"
)

func (f *fixture) deleting() DeleteSources { return DeleteSources{PKI: f.pki, ServerSerial: "1000"} }

// lines are the profiles of the index, by the user they name.
func (f *fixture) lines(t *testing.T, user string) []string {
	t.Helper()
	ix, _, err := f.store.loadIndex()
	if err != nil {
		t.Fatal(err)
	}
	var out []string
	for profile, u := range ix {
		if u == user {
			out = append(out, profile)
		}
	}
	return out
}

func TestADeletedUserIsGone(t *testing.T) {
	m := newMetered(t)
	other := cn(t)
	stays := create(t, m.store, root, NewUser{Name: "other", Profiles: []NewProfile{{ID: other}}})
	m.count(t, m.now(m.one, 300), m.now(m.two, 40), m.now(other, 7))

	// While a certificate is valid it says which, and the user is not deleted.
	m.ca(t, row("V", 2001, m.one), row("R", 2002, m.two), row("V", 2003, other))
	d, err := m.store.CheckDelete(root, m.user, m.deleting())
	if err != nil || d.Name != "limited" || !slices.Equal(d.Profiles, []string{m.one, m.two}) || !slices.Equal(d.Revoke, []string{m.one}) || len(d.Blocked) != 0 {
		t.Fatalf("the check: %+v, %v", d, err)
	}
	before := snapshotUsers(t, m.store.Dir)
	_, err = m.store.Delete(root, m.user, m.deleting())
	is(t, "with a valid certificate", err, identity.ErrConflict)
	if snapshotUsers(t, m.store.Dir) != before {
		t.Error("a refused deletion changed a user")
	}

	m.ca(t, row("R", 2001, m.one), row("R", 2002, m.two), row("V", 2003, other))
	gone, err := m.store.Delete(root, m.user, m.deleting())
	if err != nil || gone.ID != m.user || gone.Name != "limited" || gone.Profiles != 2 || gone.Used == nil || *gone.Used != 340 {
		t.Fatalf("the deletion: %+v, %v", gone, err)
	}
	_, err = m.store.Get(root, m.user)
	is(t, "the user", err, identity.ErrNotFound)
	_, err = m.store.Delete(root, m.user, m.deleting())
	is(t, "a second deletion", err, identity.ErrNotFound)
	page, err := m.store.List(root, Query{Page: 1})
	if err != nil || page.Total != 1 || page.Users[0].ID != stays.ID {
		t.Errorf("the list: %+v, %v", page, err)
	}
	if got := m.lines(t, m.user); len(got) != 0 {
		t.Errorf("lines of the index stay: %v", got)
	}
	if got := m.lines(t, stays.ID); !slices.Equal(got, []string{other}) {
		t.Errorf("the lines of the other user: %v", got)
	}
	// Following the CA brings nobody back.
	if r, err := migrate(t, m.fixture); err != nil || len(r.Adopted) != 0 {
		t.Errorf("following the CA: %+v, %v", r, err)
	}
}

// An event or a session's last bytes that come after the deletion are of nobody: nothing waits for them, and no file is made.
func TestWhatComesAfterADeletion(t *testing.T) {
	for _, stale := range []bool{false, true} {
		m := newMetered(t)
		index, err := os.ReadFile(m.store.indexPath())
		if err != nil {
			t.Fatal(err)
		}
		m.ca(t, row("R", 2001, m.one), row("R", 2002, m.two))
		if _, err := m.store.Delete(root, m.user, m.deleting()); err != nil {
			t.Fatal(err)
		}
		if stale {
			// The server stopped before the lines went out of the index.
			writeFile(t, m.store.indexPath(), string(index))
		}
		if out := m.count(t, m.end(m.one, 900)); out[0] != (Counted{}) {
			t.Errorf("stale index %v: the last bytes: %+v", stale, out[0])
		}
		if _, err := os.Lstat(usage.Path(m.store.UsageDir(), m.user)); !os.IsNotExist(err) {
			t.Errorf("stale index %v: a file of the usage was made: %v", stale, err)
		}
		if _, _, err := m.store.Connected(bootUp, []Seen{m.seen(m.one, 5, 0)}, ""); err != nil {
			t.Errorf("stale index %v: a connection: %v", stale, err)
		}
		if l, err := m.store.Limits(Refusals{PKI: m.pki}); err != nil || len(l.Denied) != 0 {
			t.Errorf("stale index %v: the list of the refused: %+v, %v", stale, l, err)
		}
		// The next user is made as ever, and a line that names nobody does not hold a profile.
		create(t, m.store, root, NewUser{Name: "next", Profiles: []NewProfile{{ID: cn(t)}}})
	}
}

// The bytes of the last 24 hours stay, of nobody, and then nothing does. The rest of the store is never touched.
func TestTheUsageOfADeletedUser(t *testing.T) {
	m := newMetered(t)
	other, bad := cn(t), cn(t)
	stays := create(t, m.store, root, NewUser{Name: "other", Profiles: []NewProfile{{ID: other}}})
	damaged := create(t, m.store, root, NewUser{Name: "damaged", Profiles: []NewProfile{{ID: bad}}})
	m.count(t, m.now(m.one, 300), m.now(m.two, 40), m.now(other, 7), m.now(bad, 9))
	total := func(what string, want uint64) {
		t.Helper()
		hours, unread, err := m.store.ServerHistory(24)
		var got uint64
		for _, h := range hours {
			got += h.Bytes
		}
		if err != nil || unread != 0 || got != want {
			t.Errorf("%s: %d bytes in 24 hours, unread %d, %v; want %d", what, got, unread, err, want)
		}
	}
	forget := func(what string, want int) {
		t.Helper()
		if n, err := m.store.ForgetUsage(root); err != nil || n != want {
			t.Errorf("%s: %d files went, %v; want %d", what, n, err, want)
		}
	}
	total("before", 356)
	path := usage.Path(m.store.UsageDir(), m.user)
	whole, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	m.ca(t, row("R", 2001, m.one), row("R", 2002, m.two), row("V", 2003, other), row("V", 2004, bad))
	if _, err := m.store.Delete(root, m.user, m.deleting()); err != nil {
		t.Fatal(err)
	}
	total("after the deletion", 356)
	left, err := os.ReadFile(path)
	if err != nil || strings.Contains(string(left), m.one) || strings.Contains(string(left), m.two) || strings.Contains(string(left), `"days"`) || strings.Contains(string(left), `"sessions"`) {
		t.Errorf("what stays: %s, %v", left, err)
	}
	if r, err := usage.Read(m.store.UsageDir(), m.user); err != nil || r.Used() != 0 {
		t.Errorf("it has a count: %+v, %v", r, err)
	}

	// A stop before the file was stripped: the next check strips it.
	writeFile(t, path, string(whole))
	writeFile(t, m.store.userPath(damaged.ID), "{")
	forget("within the day", 0)
	if now, err := os.ReadFile(path); err != nil || string(now) != string(left) {
		t.Errorf("a file left whole: %s, %v", now, err)
	}
	total("after the check", 356)

	m.at(m.start + 25*hour)
	// With no store to ask, nobody is gone.
	away := m.store.Dir + ".away"
	if err := os.Rename(m.store.Dir, away); err != nil {
		t.Fatal(err)
	}
	forget("without a store", 0)
	if err := os.Rename(away, m.store.Dir); err != nil {
		t.Fatal(err)
	}
	forget("a day later", 1)
	forget("again", 0)
	if _, err := os.Lstat(path); !os.IsNotExist(err) {
		t.Errorf("the file is still there: %v", err)
	}
	for _, id := range []string{stays.ID, damaged.ID} {
		if r, err := usage.Read(m.store.UsageDir(), id); err != nil || r == nil || r.Used() == 0 {
			t.Errorf("the usage of %s, who is there: %+v, %v", id, r, err)
		}
	}
	_, err = m.store.ForgetUsage(byPerson(ownerID))
	is(t, "for a person", err, identity.ErrForbidden)
}

// Usage that cannot be read does not hold a deletion up: the total is not known, and the file goes a day after its last write.
func TestDamagedUsageOfADeletedUser(t *testing.T) {
	m := newMetered(t)
	m.count(t, m.now(m.one, 300))
	path := usage.Path(m.store.UsageDir(), m.user)
	writeFile(t, path, "{")
	// The clock of the store is not the one the system gives a file its time by.
	written := time.Unix(m.store.now(), 0)
	if err := os.Chtimes(path, written, written); err != nil {
		t.Fatal(err)
	}
	m.ca(t, row("R", 2001, m.one), row("R", 2002, m.two))
	d, err := m.store.Delete(root, m.user, m.deleting())
	if err != nil || d.Used != nil {
		t.Fatalf("the deletion: %+v, %v", d, err)
	}
	info, err := os.Lstat(path)
	if err != nil {
		t.Fatal(err)
	}
	m.at(info.ModTime().Unix() + 60)
	if n, err := m.store.ForgetUsage(root); n != 0 || err != nil {
		t.Errorf("a minute later: %d, %v", n, err)
	}
	m.at(info.ModTime().Unix() + 25*hour)
	if n, err := m.store.ForgetUsage(root); n != 1 || err != nil {
		t.Errorf("a day later: %d, %v", n, err)
	}
}

// A certificate that may still connect and cannot be revoked here stops the deletion, whatever the user's file says of the
// profile; one that cannot connect does not.
func TestWhatStandsInTheWayOfADeletion(t *testing.T) {
	l := newLimited(t)
	writeFile(t, filepath.Join(l.pki, "ca.crt"), testCA)
	here := caIDOf(l.pki)
	accepts := filepath.Join(t.TempDir(), "ca.crt")
	writeFile(t, accepts, testCA)
	good, revoked, over := row("V", 2001, l.one), row("R", 2002, l.two), row("X", 2002, l.two)
	for _, c := range []struct {
		what, issuer, status, server, rows string
		revoke                             int
		blocked                            string
	}{
		{"revoked", here, ProfileRevoked, accepts, good + revoked, 1, ""},
		{"its time is over", here, ProfileActive, accepts, good + over, 1, ""},
		{"valid in the CA, revoked in the user", here, ProfileRevoked, accepts, good + row("V", 2002, l.two), 2, ""},
		{"valid in the CA, removed from the user", "", ProfileRemoved, accepts, good + row("V", 2002, l.two), 2, ""},
		{"lost, of this CA", here, ProfileActive, accepts, good, 1, BlockedLost},
		{"lost, of an unknown CA", "", ProfileActive, accepts, good, 1, BlockedLost},
		{"lost, and revoked in the user", here, ProfileRevoked, accepts, good, 1, BlockedLost},
		{"lost, and removed from the user", here, ProfileRemoved, accepts, good, 1, BlockedLost},
		{"of a CA the server does not accept", caID, ProfileActive, accepts, good, 1, ""},
		{"of another CA, and nobody knows which the server accepts", caID, ProfileActive, "", good, 1, BlockedOther},
		{"of another CA, which this one has too", caID, ProfileActive, "", good + revoked, 1, BlockedOther},
		{"of another CA, removed, with a CA file that is not there", caID, ProfileRemoved, accepts + ".gone", good, 1, BlockedOther},
	} {
		l.change(t, func(u *User) {
			p := &u.Profiles[1]
			p.Status, p.OpenVPN = c.status, nil
			if c.status != ProfileActive {
				p.Revoked = l.store.now()
			} else {
				p.Revoked = 0
			}
			if c.issuer != "" {
				p.OpenVPN = &OpenVPN{CAID: c.issuer}
			}
		})
		l.ca(t, c.rows)
		src := l.deleting()
		src.ServerCA = c.server
		d, err := l.store.CheckDelete(root, l.user, src)
		var why string
		if len(d.Blocked) == 1 && d.Blocked[0].Profile == l.two {
			why = d.Blocked[0].Why
		}
		if err != nil || len(d.Revoke) != c.revoke || why != c.blocked {
			t.Errorf("%s: %+v, %v; want %d to revoke, and blocked %q", c.what, d, err, c.revoke, c.blocked)
		}
		if c.blocked != "" {
			// Also once the other one is revoked.
			l.ca(t, strings.Replace(c.rows, good, row("R", 2001, l.one), 1))
			_, err := l.store.Delete(root, l.user, src)
			is(t, c.what, err, identity.ErrConflict)
		}
	}

	// The server's own certificate, under the name of a profile, is never one to revoke.
	l.change(t, func(u *User) { u.Profiles[1].OpenVPN = &OpenVPN{CAID: here} })
	writeFile(t, filepath.Join(l.pki, "index.txt"), good+row("V", 1000, l.two))
	if d, err := l.store.CheckDelete(root, l.user, l.deleting()); err != nil || len(d.Blocked) != 1 || d.Blocked[0].Why != BlockedServer ||
		slices.Contains(d.Revoke, l.two) {
		t.Errorf("the server's own: %+v, %v", d, err)
	}
	// A database that says nothing is no evidence.
	writeFile(t, filepath.Join(l.pki, "index.txt"), "")
	if _, err := l.store.CheckDelete(root, l.user, l.deleting()); err == nil {
		t.Error("an empty database was taken for one with nothing to revoke")
	}
	if _, err := l.store.Delete(root, l.user, l.deleting()); err == nil {
		t.Error("and the user was deleted")
	}
}

func TestWhoMayDeleteAUser(t *testing.T) {
	f := newShops(t)
	mine, theirs := f.service(t, "Mine", 1), f.service(t, "Theirs", 0)
	in := asked(t, "Sara", "r-1")
	u := create(t, f.store, mine, in)
	f.ca(t, row("R", 2001, in.Profiles[0].ID))
	for what, req := range map[string]identity.Request{"another service": theirs} {
		_, err := f.store.CheckDelete(req, u.ID, f.deleting())
		is(t, "the check for "+what, err, identity.ErrNotFound)
		_, err = f.store.Delete(req, u.ID, f.deleting())
		is(t, "the deletion for "+what, err, identity.ErrNotFound)
	}
	_, err := f.store.Delete(byPerson(viewerID), u.ID, f.deleting())
	is(t, "a viewer", err, identity.ErrForbidden)
	_, err = f.store.At(u.Version+1).CheckDelete(mine, u.ID, f.deleting())
	is(t, "another version", err, identity.ErrConflict)

	// Their one user is the cap of the service; deleted, they no longer count, and the reference went with them: the same
	// request makes a new user.
	_, err = f.store.Create(mine, asked(t, "Omid", "r-2"))
	is(t, "past the cap", err, ErrUserLimit)
	if _, err := f.store.Delete(mine, u.ID, f.deleting()); err != nil {
		t.Fatal(err)
	}
	again := create(t, f.store, mine, asked(t, "Sara", "r-1"))
	if again.ID == u.ID || f.total(t) != 1 {
		t.Errorf("the same request again gave %s, and there are %d users", again.ID, f.total(t))
	}
}

func TestAUserWhoCannotBeReadIsNotDeleted(t *testing.T) {
	l := newLimited(t)
	l.ca(t, row("R", 2001, l.one), row("R", 2002, l.two))
	writeFile(t, l.store.userPath(l.user), "{")
	_, err := l.store.CheckDelete(root, l.user, l.deleting())
	is(t, "the check", err, ledger.ErrDamaged)
	_, err = l.store.Delete(root, l.user, l.deleting())
	is(t, "the deletion", err, ledger.ErrDamaged)
	if data, err := os.ReadFile(l.store.userPath(l.user)); err != nil || string(data) != "{" {
		t.Errorf("the file: %q, %v", data, err)
	}

	// An index that cannot be read stays as it is, and the user of a file that can goes.
	next := cn(t)
	u := create(t, l.store, root, NewUser{Name: "next", Profiles: []NewProfile{{ID: next}}})
	l.ca(t, row("R", 2003, next))
	writeFile(t, l.store.indexPath(), "not an index\n")
	if _, err := l.store.Delete(root, u.ID, l.deleting()); err != nil && !errors.Is(err, ledger.ErrDamaged) {
		t.Errorf("with a damaged index: %v", err)
	}
	if data, err := os.ReadFile(l.store.indexPath()); err != nil || string(data) != "not an index\n" {
		t.Errorf("the index: %q, %v", data, err)
	}
}

func TestTheCommandsOfADeletion(t *testing.T) {
	m := newMetered(t)
	m.count(t, m.now(m.one, 300))
	m.ca(t, row("V", 2001, m.one), row("R", 2002, m.two))
	from := []string{"--pki", m.pki, "--server-serial", "1000"}
	rc, out, errText := call(m.fixture, append([]string{"delete-check", "--id", m.user}, from...)...)
	want := "user\t" + m.user + "\tlimited\nprofile\t" + m.one + "\nprofile\t" + m.two + "\nrevoke\t" + m.one + "\n"
	if rc != 0 || out != want {
		t.Errorf("delete-check: %d %q %q, want %q", rc, out, errText, want)
	}
	if rc, out, errText = call(m.fixture, append([]string{"delete", "--id", m.user}, from...)...); rc != 4 || out != "" || !strings.Contains(errText, "REFUSED: conflict") {
		t.Errorf("delete with a valid certificate: %d %q %q", rc, out, errText)
	}
	m.ca(t, row("R", 2002, m.two))
	if rc, out, _ = call(m.fixture, append([]string{"delete-check", "--id", m.user}, from...)...); rc != 0 || !strings.Contains(out, "blocked\t"+m.one+"\tlost\t") {
		t.Errorf("delete-check of a lost certificate: %d %q", rc, out)
	}
	if rc, _, errText = call(m.fixture, append([]string{"delete-check", "--id", m.user, "--if-version", "99"}, from...)...); rc != 4 || !strings.Contains(errText, "REFUSED: conflict") {
		t.Errorf("delete-check at another version: %d %q", rc, errText)
	}
	m.ca(t, row("R", 2001, m.one), row("R", 2002, m.two))
	if rc, out, errText = call(m.fixture, append([]string{"delete", "--id", m.user}, from...)...); rc != 0 || out != "deleted\t"+m.user+"\t300\t2\tlimited\n" {
		t.Errorf("delete: %d %q %q", rc, out, errText)
	}
	if rc, _, errText = call(m.fixture, append([]string{"delete", "--id", m.user}, from...)...); rc != 4 || !strings.Contains(errText, "REFUSED: not_found") {
		t.Errorf("delete again: %d %q", rc, errText)
	}
	if rc, out, errText = call(m.fixture, "forget-usage"); rc != 0 || out != "" {
		t.Errorf("forget-usage: %d %q %q", rc, out, errText)
	}
}
