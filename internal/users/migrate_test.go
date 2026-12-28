package users

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/MohZeh/Darban-VPN/v2/internal/identity"
	"github.com/MohZeh/Darban-VPN/v2/internal/ledger"
)

// A CA of a server upgraded from v1.0: its own certificate, renewed once; alice, made in v2.0 with a name and a CA in
// her record; bob, made before v2.0, without a record; carol, revoked; dave, whose record cannot be read; and eve,
// revoked once and issued again under the same name.
const upgradedIndex = "R\t300101000000Z\t250101000000Z\t0FFF\tunknown\t/CN=darban-server\n" +
	"V\t300101000000Z\t\t1000\tunknown\t/CN=darban-server\n" +
	"V\t300101000000Z\t\t1001\tunknown\t/CN=k3m9x2p7q4w8r5t6\n" +
	"V\t300101000000Z\t\t1002\tunknown\t/CN=bob\n" +
	"R\t300101000000Z\t250101000000Z\t1003\tunknown\t/CN=carol\n" +
	"V\t300101000000Z\t\t1004\tunknown\t/CN=dave\n" +
	"R\t300101000000Z\t250101000000Z\t1005\tunknown\t/CN=eve\n" +
	"E\t200101000000Z\t\t1006\tunknown\t/CN=eve\n"

const alice = "k3m9x2p7q4w8r5t6"

func upgraded(t *testing.T) (*fixture, map[string]string) {
	t.Helper()
	f := newFixture(t)
	writeFile(t, filepath.Join(f.pki, "index.txt"), upgradedIndex)
	files := map[string]string{
		filepath.Join(f.pki, "issued", alice+".crt"):  "-----BEGIN CERTIFICATE-----\nalice\n-----END CERTIFICATE-----\n",
		filepath.Join(f.pki, "private", alice+".key"): "-----BEGIN PRIVATE KEY-----\nalice\n-----END PRIVATE KEY-----\n",
		filepath.Join(f.pki, "issued", "bob.crt"):     "-----BEGIN CERTIFICATE-----\nbob\n-----END CERTIFICATE-----\n",
		filepath.Join(f.files, alice+".ovpn"):         "client\nremote vpn.example.com 1194\n",
		filepath.Join(f.files, "bob.ovpn"):            "client\nremote vpn.example.com 1194\n# bob\n",
		filepath.Join(f.ledger, alice):                "first_seen=1700000000123456\nca_id=" + caID + "\nname=" + persianName + "\noffered=darban-k3m9x2\n",
		filepath.Join(f.ledger, "dave"):               "first_seen=not a time\n",
	}
	for path, text := range files {
		writeFile(t, path, text)
	}
	return f, files
}

func migrate(t *testing.T, f *fixture) (Migration, error) {
	t.Helper()
	return f.store.Migrate(root, Sources{PKI: f.pki, Ledger: f.ledger, ServerSerial: "1000"})
}

// unchanged fails the test when a file is not, byte for byte, what it was.
func unchanged(t *testing.T, files map[string]string) {
	t.Helper()
	for path, text := range files {
		if data, err := os.ReadFile(path); err != nil || string(data) != text {
			t.Errorf("%s changed: %q, %v", path, data, err)
		}
	}
}

func byProfile(t *testing.T, s *Store, profile string) UserView {
	t.Helper()
	page, err := s.List(root, Query{Page: 1, Search: profile})
	if err != nil || page.Total != 1 {
		t.Fatalf("the user of %s: %+v, %v", profile, page, err)
	}
	return page.Users[0]
}

// Every existing client becomes a user with one profile, and nothing changes for its certificate, its key, its file
// or its record.
func TestMigration(t *testing.T) {
	f, files := upgraded(t)
	m, err := migrate(t, f)
	if err != nil {
		t.Fatal(err)
	}
	var adopted []string
	for _, a := range m.Adopted {
		adopted = append(adopted, a.Profile)
	}
	if !m.Made || strings.Join(adopted, " ") != alice+" bob carol eve" || !slices.Equal(m.Damaged, []string{"dave"}) ||
		len(m.Revoked) != 0 {
		t.Fatalf("the migration: %+v", m)
	}
	unchanged(t, files)
	s := f.store
	a := byProfile(t, s, alice)
	if a.Name != persianName || a.Volume != 0 || a.Duration != 0 || a.Reset != ResetNever ||
		a.Start != StartFirst || a.Started != 1700000000 || len(a.Profiles) != 1 {
		t.Errorf("alice: %+v", a)
	}
	if p := a.Profiles[0]; p.ID != alice || p.Name != "P1" || p.CAID() != caID || p.Status != ProfileActive || p.Engine != Engine {
		t.Errorf("alice's profile: %+v", p)
	}
	if b := byProfile(t, s, "bob"); b.Name != "bob" || b.Started != 0 || b.Profiles[0].OpenVPN != nil || b.Profiles[0].Status != ProfileActive {
		t.Errorf("bob, made before v2.0: %+v", b)
	}
	if c := byProfile(t, s, "carol"); c.Profiles[0].Status != ProfileRevoked || c.Profiles[0].Revoked == 0 {
		t.Errorf("carol, revoked: %+v", c)
	}
	if e := byProfile(t, s, "eve"); e.Profiles[0].Status != ProfileActive {
		t.Errorf("eve, issued again: %+v", e)
	}
	if page, _ := s.List(root, Query{Page: 1, Search: "darban-server"}); page.Total != 0 {
		t.Errorf("the server became a user: %+v", page)
	}
	// Made whole, in place: nothing is left beside it.
	entries, _ := os.ReadDir(filepath.Dir(s.Dir))
	for _, e := range entries {
		if strings.Contains(e.Name(), "migrate") {
			t.Errorf("left beside the store: %s", e.Name())
		}
	}

	// Again: nothing more, whatever the number of runs.
	before := snapshot(t, s.Dir)
	if m, err := migrate(t, f); err != nil || m.Made || len(m.Adopted) != 0 || len(m.Revoked) != 0 {
		t.Errorf("a second run: %+v, %v", m, err)
	}
	if after := snapshot(t, s.Dir); after != before {
		t.Errorf("a second run wrote:\n%s\nthen\n%s", before, after)
	}
	unchanged(t, files)

	// dave's record repaired, he becomes a user too; carol's certificate is revoked again, and stays as she was;
	// alice's is revoked since, and her profile says so.
	files[filepath.Join(f.ledger, "dave")] = "first_seen=1700000000000000\n"
	writeFile(t, filepath.Join(f.ledger, "dave"), files[filepath.Join(f.ledger, "dave")])
	writeFile(t, filepath.Join(f.pki, "index.txt"), strings.Replace(upgradedIndex, "V\t300101000000Z\t\t1001",
		"R\t300101000000Z\t260101000000Z\t1001", 1))
	m, err = migrate(t, f)
	if err != nil || len(m.Adopted) != 1 || m.Adopted[0].Profile != "dave" || !slices.Equal(m.Revoked, []string{alice}) {
		t.Fatalf("a run after a repair: %+v, %v", m, err)
	}
	if a := byProfile(t, s, alice); a.Profiles[0].Status != ProfileRevoked || a.Version != 2 {
		t.Errorf("alice revoked: %+v", a)
	}
	if page, _ := s.List(root, Query{Page: 1}); page.Total != 5 {
		t.Errorf("five users: %+v", page)
	}
	unchanged(t, files)
}

func snapshot(t *testing.T, dir string) string {
	t.Helper()
	var b strings.Builder
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range entries {
		data, _ := os.ReadFile(filepath.Join(dir, e.Name()))
		b.WriteString(e.Name() + "\n" + string(data))
	}
	return b.String()
}

// A migration that cannot know every client, or every user, writes nothing.
func TestAMigrationThatCannotReadWritesNothing(t *testing.T) {
	f, _ := upgraded(t)
	for what, c := range map[string]struct {
		index, serial string
		req           identity.Request
		want          error
	}{
		"a CA database that cannot be read": {"V\tnot a row\n", "1000", root, nil},
		"no server certificate":             {upgradedIndex, "2000", root, nil},
		"a serial that is not one":          {upgradedIndex, "x", root, identity.ErrInvalid},
		"a person through a console":        {upgradedIndex, "1000", byPerson(ownerID), identity.ErrForbidden},
	} {
		writeFile(t, filepath.Join(f.pki, "index.txt"), c.index)
		_, err := f.store.Migrate(c.req, Sources{PKI: f.pki, Ledger: f.ledger, ServerSerial: c.serial})
		if err == nil || c.want != nil && !errors.Is(err, c.want) {
			t.Errorf("%s: %v", what, err)
		}
		if _, err := os.Lstat(f.store.Dir); !errors.Is(err, os.ErrNotExist) {
			t.Errorf("%s: the store was made", what)
		}
	}
	// A user whose file cannot be read holds profiles nobody can name: the migration stops.
	writeFile(t, filepath.Join(f.pki, "index.txt"), upgradedIndex)
	if _, err := migrate(t, f); err != nil {
		t.Fatal(err)
	}
	u := byProfile(t, f.store, "bob")
	path := f.store.userPath(u.ID)
	writeFile(t, path, "{")
	writeFile(t, filepath.Join(f.pki, "index.txt"), upgradedIndex+"V\t300101000000Z\t\t1007\tunknown\t/CN=frank\n")
	before := snapshot(t, f.store.Dir)
	if _, err := migrate(t, f); !errors.Is(err, ledger.ErrDamaged) {
		t.Errorf("a damaged user: %v", err)
	}
	if after := snapshot(t, f.store.Dir); after != before {
		t.Error("a migration that stopped wrote")
	}
	if data, _ := os.ReadFile(path); !bytes.Equal(data, []byte("{")) {
		t.Errorf("the damaged user was written: %q", data)
	}
}
