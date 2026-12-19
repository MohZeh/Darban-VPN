//go:build linux

package homecopy

import (
	"bytes"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strconv"
	"syscall"
	"testing"
)

// profile is longer than the limit of the test that fails half way.
var profile = bytes.Repeat([]byte("remote 203.0.113.10 1194 udp\n"), 200)

// scene is a profile and a home of the user who runs the test.
func scene(t *testing.T) Copy {
	t.Helper()
	dir := t.TempDir()
	c := Copy{From: filepath.Join(dir, "kept.ovpn"), Home: filepath.Join(dir, "home"), Name: "alice.ovpn",
		UID: uint(os.Getuid()), GID: uint(os.Getgid())}
	if err := os.WriteFile(c.From, profile, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(c.Home, 0o755); err != nil {
		t.Fatal(err)
	}
	return c
}

func asRoot(t *testing.T) {
	t.Helper()
	was := euid
	euid = func() int { return 0 }
	t.Cleanup(func() { euid = was })
}

// copied runs the command, as the manager does, and gives its exit status.
func copied(c Copy) int {
	return Run([]string{"--from", c.From, "--home", c.Home, "--name", c.Name,
		"--uid", strconv.FormatUint(uint64(c.UID), 10), "--gid", strconv.FormatUint(uint64(c.GID), 10)}, io.Discard, io.Discard)
}

func empty(t *testing.T, dir string) {
	t.Helper()
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != 0 {
		t.Fatalf("%s holds %v", dir, entries)
	}
}

func TestTheCopyIsWholeAndPrivate(t *testing.T) {
	for _, root := range []bool{false, true} {
		c := scene(t)
		if root {
			// The home is this user's and so is the copy, so the checks and the chown of root pass without root.
			asRoot(t)
		}
		// The mode is 600 even with a umask that would take more away.
		was := syscall.Umask(0o277)
		rc := copied(c)
		syscall.Umask(was)
		if rc != 0 {
			t.Fatalf("root %v: exit %d", root, rc)
		}
		path := filepath.Join(c.Home, c.Name)
		got, err := os.ReadFile(path)
		if err != nil || !bytes.Equal(got, profile) {
			t.Fatalf("root %v: %d bytes, %v", root, len(got), err)
		}
		info, err := os.Lstat(path)
		if err != nil || info.Mode() != 0o600 {
			t.Fatalf("root %v: mode %v, %v", root, info.Mode(), err)
		}
	}
}

func TestRootGivesTheCopyToTheUser(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("only root can give a file away; Acceptance checks the owner on a real server")
	}
	c := scene(t)
	c.UID, c.GID = 12345, 12346
	if err := os.Chown(c.Home, int(c.UID), int(c.GID)); err != nil {
		t.Fatal(err)
	}
	if rc := copied(c); rc != 0 {
		t.Fatalf("exit %d", rc)
	}
	var st syscall.Stat_t
	if err := syscall.Lstat(filepath.Join(c.Home, c.Name), &st); err != nil || uint(st.Uid) != c.UID || uint(st.Gid) != c.GID {
		t.Fatalf("owner %d:%d, %v", st.Uid, st.Gid, err)
	}
}

func TestAHomeThatIsNotTheUsersOwnIsRefused(t *testing.T) {
	linked := scene(t)
	real := linked.Home
	linked.Home = filepath.Join(filepath.Dir(real), "link")
	if err := os.Symlink(real, linked.Home); err != nil {
		t.Fatal(err)
	}
	if rc := copied(linked); rc != 3 {
		t.Errorf("a home that is a link: exit %d", rc)
	}
	empty(t, real)

	file := scene(t)
	file.Home = file.From
	if rc := copied(file); rc != 3 {
		t.Errorf("a home that is a file: exit %d", rc)
	}
	missing := scene(t)
	missing.Home += "-none"
	if rc := copied(missing); rc != 3 {
		t.Errorf("a home that is missing: exit %d", rc)
	}

	other := scene(t)
	other.UID++
	asRoot(t)
	if rc := copied(other); rc != 3 {
		t.Errorf("as root, a home of another user: exit %d", rc)
	}
	empty(t, other.Home)
}

func TestNothingOfThatNameIsWrittenOver(t *testing.T) {
	c := scene(t)
	path := filepath.Join(c.Home, c.Name)
	if err := os.WriteFile(path, []byte("theirs"), 0o644); err != nil {
		t.Fatal(err)
	}
	if rc := copied(c); rc != 4 {
		t.Errorf("a file of that name: exit %d", rc)
	}
	if got, _ := os.ReadFile(path); string(got) != "theirs" {
		t.Errorf("the file is %q now", got)
	}

	// A link, to a file or to nothing, is neither followed nor replaced.
	for _, there := range []bool{true, false} {
		c := scene(t)
		path, target := filepath.Join(c.Home, c.Name), filepath.Join(filepath.Dir(c.Home), "target")
		if there {
			if err := os.WriteFile(target, []byte("theirs"), 0o644); err != nil {
				t.Fatal(err)
			}
		}
		if err := os.Symlink(target, path); err != nil {
			t.Fatal(err)
		}
		if rc := copied(c); rc != 4 {
			t.Errorf("a link of that name, its target there %v: exit %d", there, rc)
		}
		if to, err := os.Readlink(path); err != nil || to != target {
			t.Errorf("the link is gone: %q, %v", to, err)
		}
		if got, err := os.ReadFile(target); there && string(got) != "theirs" || !there && !errors.Is(err, os.ErrNotExist) {
			t.Errorf("through the link, the target is %q, %v", got, err)
		}
	}
}

func TestAFailureHalfWayLeavesNothing(t *testing.T) {
	// The limit on the size of a file makes a real write stop after 1024 bytes, as a full disk does.
	c := scene(t)
	var was syscall.Rlimit
	if err := syscall.Getrlimit(syscall.RLIMIT_FSIZE, &was); err != nil {
		t.Fatal(err)
	}
	limit := was
	limit.Cur = 1024
	if err := syscall.Setrlimit(syscall.RLIMIT_FSIZE, &limit); err != nil {
		t.Fatal(err)
	}
	err := write(c)
	if back := syscall.Setrlimit(syscall.RLIMIT_FSIZE, &was); back != nil {
		t.Fatal(back)
	}
	if !errors.Is(err, syscall.EFBIG) {
		t.Fatalf("the write ended with %v", err)
	}
	empty(t, c.Home)
	if rc := copied(c); rc != 0 {
		t.Fatalf("the next copy: exit %d", rc)
	}
}

func TestAProfileThatCannotBeReadMakesNoFile(t *testing.T) {
	c := scene(t)
	c.From += "-none"
	if rc := copied(c); rc != 1 {
		t.Errorf("exit %d", rc)
	}
	empty(t, c.Home)
}

func TestWhatCannotBeAskedFor(t *testing.T) {
	for _, name := range []string{"", ".", "..", "../alice.ovpn", "/tmp/alice.ovpn", "a/b"} {
		c := scene(t)
		c.Name = name
		if rc := copied(c); rc != 2 {
			t.Errorf("the name %q: exit %d", name, rc)
		}
		empty(t, c.Home)
	}
	c := scene(t)
	for _, args := range [][]string{
		{},
		{"--from", c.From, "--home", c.Home, "--name", c.Name},
		{"--from", c.From, "--home", c.Home, "--name", c.Name, "--uid", "-1", "--gid", "0"},
		{"--from", c.From, "--home", c.Home, "--name", c.Name, "--uid", "0", "--gid", "4294967295"},
		{"--from", c.From, "--home", c.Home, "--name", c.Name, "--uid", "0", "--gid", "0", "more"},
	} {
		if rc := Run(args, io.Discard, io.Discard); rc != 2 {
			t.Errorf("%q: exit %d", args, rc)
		}
	}
	empty(t, c.Home)
}
