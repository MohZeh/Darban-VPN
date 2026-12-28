package backup

import (
	"archive/tar"
	"bytes"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/MohZeh/Darban-VPN/v2/internal/identity"
	"github.com/MohZeh/Darban-VPN/v2/internal/users"
)

// rawTar is an archive of regular members, as they are given: no manifest is made, so only what readArchive checks
// before any checksum, the limits among it, decides.
func rawTar(t *testing.T, members []tarMember) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "raw.tar")
	f, err := os.Create(path)
	if err != nil {
		t.Fatal(err)
	}
	tw := tar.NewWriter(f)
	for _, m := range members {
		hdr := &tar.Header{Name: m.hdr.Name, Mode: 0o600, Typeflag: tar.TypeReg, Size: int64(len(m.data))}
		if err := tw.WriteHeader(hdr); err != nil {
			t.Fatal(err)
		}
		if _, err := tw.Write(m.data); err != nil {
			t.Fatal(err)
		}
	}
	if err := tw.Close(); err != nil {
		t.Fatal(err)
	}
	if err := f.Close(); err != nil {
		t.Fatal(err)
	}
	return path
}

func regular(name string, size int) tarMember {
	return tarMember{&tar.Header{Name: name}, bytes.Repeat([]byte("x"), size)}
}

// minimal is the required members, one byte each.
func minimal() []tarMember {
	out := make([]tarMember, 0, len(required))
	for _, name := range required {
		out = append(out, regular(name, 1))
	}
	return out
}

func wantRefused(t *testing.T, err error, want string) {
	t.Helper()
	if err == nil || !strings.Contains(err.Error(), want) {
		t.Fatalf("got %v, want a refusal with %q", err, want)
	}
}

func TestCheckLimitsAtTheEdge(t *testing.T) {
	t.Run("members", func(t *testing.T) {
		members := minimal()
		for n := 0; len(members) < MaxMembers; n++ {
			members = append(members, regular(fmt.Sprintf("clients/f%05d", n), 0))
		}
		if _, err := readArchive(rawTar(t, members)); err != nil {
			t.Fatalf("%d members: %v", MaxMembers, err)
		}
		members = append(members, regular("clients/one-more", 0))
		_, err := readArchive(rawTar(t, members))
		wantRefused(t, err, fmt.Sprintf("more than %d members", MaxMembers))
	})
	sizes := []struct {
		name string
		most int
	}{
		{"pki/index.txt", MaxIndex},
		{"pki/crl.pem", MaxCRL},
		{"server/crl.pem", MaxCRL},
		{"manifest.json", MaxManifest},
		{"pki/issued/alice.crt", MaxFile},
		{"clients/alice", MaxFile},
		{"server/server.conf", MaxFile},
		{"darban/identity", identity.MaxSize},
		{"users/0123456789abcdef0123456789abcdef.json", users.MaxRecord},
		{"users/plans.json", users.MaxPlansFile},
	}
	for _, c := range sizes {
		t.Run(c.name, func(t *testing.T) {
			for _, size := range []int{c.most, c.most + 1} {
				var members []tarMember
				for _, m := range minimal() {
					if m.hdr.Name != c.name {
						members = append(members, m)
					}
				}
				members = append(members, regular(c.name, size))
				_, err := readArchive(rawTar(t, members))
				if size == c.most && err != nil {
					t.Fatalf("%d bytes: %v", size, err)
				}
				if size > c.most {
					wantRefused(t, err, fmt.Sprintf("is larger than %d bytes", c.most))
				}
			}
		})
	}
	t.Run("together", func(t *testing.T) {
		members := minimal()
		left := MaxTotal - len(members)
		for n := 0; left > 0; n++ {
			size := min(left, MaxFile)
			members = append(members, regular(fmt.Sprintf("clients/f%03d", n), size))
			left -= size
		}
		if _, err := readArchive(rawTar(t, members)); err != nil {
			t.Fatalf("%d bytes together: %v", MaxTotal, err)
		}
		members = append(members, regular("clients/one-more", 1))
		_, err := readArchive(rawTar(t, members))
		wantRefused(t, err, fmt.Sprintf("together are larger than %d bytes", MaxTotal))
	})
}

// packInto packs o into a new folder; the error is Pack's, and the paths are where its output would be.
func packInto(t *testing.T, o PackOptions) (string, string, error) {
	t.Helper()
	dir := t.TempDir()
	o.Out, o.Inner = filepath.Join(dir, "archive.tar"), filepath.Join(dir, "inner.json")
	var out bytes.Buffer
	return o.Out, o.Inner, Pack(o, &out)
}

// leftNothing fails when a refused Pack left its archive or its manifest.
func leftNothing(t *testing.T, paths ...string) {
	t.Helper()
	for _, path := range paths {
		if exists(path) {
			t.Errorf("a refused backup left %s", path)
		}
	}
}

func TestPackCountsMembersAsCheck(t *testing.T) {
	o := fakeServer(t)
	archive, _, _ := packed(t, o)
	have := len(readTar(t, archive))
	for n := 0; n < MaxMembers-have; n++ {
		write(t, filepath.Join(o.Ledger, fmt.Sprintf("r%05d", n)), "first_seen=1\n")
	}
	archive, _, err := packInto(t, o)
	if err != nil {
		t.Fatalf("%d members: %v", MaxMembers, err)
	}
	if got := len(readTar(t, archive)); got != MaxMembers {
		t.Fatalf("the archive has %d members, not %d", got, MaxMembers)
	}
	if _, _, err := check(t, archive); err != nil {
		t.Fatalf("check of %d members: %v", MaxMembers, err)
	}
	write(t, filepath.Join(o.Ledger, "one-more"), "first_seen=1\n")
	archive, inner, err := packInto(t, o)
	wantRefused(t, err, fmt.Sprintf("more than %d members", MaxMembers))
	leftNothing(t, archive, inner)
}

// indexOf is a CA database of exactly size bytes: the rows of fakeServer, then revoked rows, the last one padded in
// the field OpenSSL keeps for a file name.
func indexOf(t *testing.T, size int) string {
	t.Helper()
	var b strings.Builder
	b.WriteString("V\t300101000000Z\t\t1000\tunknown\t/CN=server_abc\nV\t300101000000Z\t\t1001\tunknown\t/CN=alice\n")
	row := func(n int, file string) string {
		return fmt.Sprintf("R\t300101000000Z\t260101000000Z\t%X\t%s\t/CN=gone-%d\n", 0x2000+n, file, n)
	}
	n := 0
	for ; b.Len()+2*len(row(n, "unknown")) < size; n++ {
		b.WriteString(row(n, "unknown"))
	}
	last := row(n, "")
	b.WriteString(row(n, strings.Repeat("u", size-b.Len()-len(last))))
	if b.Len() != size {
		t.Fatalf("the index is %d bytes, not %d", b.Len(), size)
	}
	return b.String()
}

func TestPackIndexLimit(t *testing.T) {
	o := fakeServer(t)
	write(t, filepath.Join(o.PKI, "index.txt"), indexOf(t, MaxIndex))
	archive, _, err := packInto(t, o)
	if err != nil {
		t.Fatalf("an index of %d bytes: %v", MaxIndex, err)
	}
	if _, _, err := check(t, archive); err != nil {
		t.Fatalf("check of an index of %d bytes: %v", MaxIndex, err)
	}
	write(t, filepath.Join(o.PKI, "index.txt"), indexOf(t, MaxIndex+1))
	archive, inner, err := packInto(t, o)
	wantRefused(t, err, fmt.Sprintf("is larger than %d bytes", MaxIndex))
	leftNothing(t, archive, inner)
}

func TestPackRefusesWhatCheckRefuses(t *testing.T) {
	o := fakeServer(t)
	write(t, filepath.Join(o.Ledger, "mallory"), "first_seen=1\n`reboot`\n")
	archive, inner, err := packInto(t, o)
	wantRefused(t, err, "would not restore")
	wantRefused(t, err, "clients/mallory is not valid data")
	leftNothing(t, archive, inner)
}

func TestPackFailsWhenAFileCannotBeLookedAt(t *testing.T) {
	cases := []struct {
		name   string
		folder func(PackOptions) string
	}{
		{"a file of the closed list", func(o PackOptions) string { return o.Config }},
		{"a folder that is listed", func(o PackOptions) string { return o.Ledger }},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			o := fakeServer(t)
			// A file where a folder should be: looking into it is an error other than "not there" (ENOTDIR).
			folder := c.folder(o)
			if err := os.RemoveAll(folder); err != nil {
				t.Fatal(err)
			}
			write(t, folder, "not a folder\n")
			archive, inner, err := packInto(t, o)
			wantRefused(t, err, "cannot be read")
			leftNothing(t, archive, inner)
		})
	}
}

func TestPackRemovesStaleFolders(t *testing.T) {
	o := fakeServer(t)
	stale := filepath.Join(o.Backups, ".new.AbCd1234")
	write(t, filepath.Join(stale, "archive.tar"), "the CA's key, in plain text\n")
	write(t, filepath.Join(o.Backups, "notes.txt"), "kept\n")
	current := filepath.Join(o.Backups, ".new.Current1")
	if err := os.Mkdir(current, 0o700); err != nil {
		t.Fatal(err)
	}
	o.Out, o.Inner = filepath.Join(current, "archive.tar"), filepath.Join(current, "inner.json")
	var out bytes.Buffer
	if err := Pack(o, &out); err != nil {
		t.Fatalf("pack: %v", err)
	}
	if exists(stale) {
		t.Error("the folder a stopped backup left is still there")
	}
	for _, kept := range []string{o.Out, o.Inner, filepath.Join(o.Backups, "notes.txt")} {
		if !exists(kept) {
			t.Errorf("%s was removed", kept)
		}
	}
}
