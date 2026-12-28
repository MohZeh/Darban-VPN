package programs

import (
	"bytes"
	"crypto/ecdh"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"math/big"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/MohZeh/Darban-VPN/v2/internal/identity"
	"github.com/MohZeh/Darban-VPN/v2/internal/ledger"
)

// wireOf is the SSH wire format of each part: a 32-bit length, then the bytes.
func wireOf(parts ...[]byte) []byte {
	var b bytes.Buffer
	for _, p := range parts {
		binary.Write(&b, binary.BigEndian, uint32(len(p)))
		b.Write(p)
	}
	return b.Bytes()
}

func mpintOf(n *big.Int) []byte {
	b := n.Bytes()
	if len(b) > 0 && b[0]&0x80 != 0 {
		b = append([]byte{0}, b...)
	}
	return b
}

func line(typ string, blob []byte, comment string) string {
	return typ + " " + base64.StdEncoding.EncodeToString(blob) + " " + comment + "\n"
}

func ed25519Line(t *testing.T) (string, []byte) {
	t.Helper()
	pub, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	blob := wireOf([]byte("ssh-ed25519"), pub)
	return line("ssh-ed25519", blob, "shop@other-server"), blob
}

func ecdsaBlob(t *testing.T, c ecdh.Curve, typ, curve string, extra ...[]byte) []byte {
	t.Helper()
	k, err := c.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	// The uncompressed point, as the wire format has it.
	return wireOf(append([][]byte{[]byte(typ), []byte(curve), k.PublicKey().Bytes()}, extra...)...)
}

func rsaBlob(t *testing.T, bits int) []byte {
	t.Helper()
	k, err := rsa.GenerateKey(rand.Reader, bits)
	if err != nil {
		t.Fatal(err)
	}
	return wireOf([]byte("ssh-rsa"), mpintOf(big.NewInt(int64(k.E))), mpintOf(k.N))
}

// The strong types are taken, with the comment dropped; the blob is read whole, whatever its first word says.
func TestTheSSHKeysTaken(t *testing.T) {
	text, blob := ed25519Line(t)
	k, err := ParseSSHKey(text)
	if err != nil || k.Type != "ssh-ed25519" || k.Key != base64.StdEncoding.EncodeToString(blob) {
		t.Fatalf("ed25519: %+v, %v", k, err)
	}
	sum := sha256.Sum256(blob)
	if got := k.fingerprint(); got != "SHA256:"+base64.RawStdEncoding.EncodeToString(sum[:]) || strings.HasSuffix(got, "=") {
		t.Errorf("the fingerprint is not as ssh-keygen -l prints it: %s", got)
	}
	pub, _, _ := ed25519.GenerateKey(rand.Reader)
	good := map[string][]byte{
		"ecdsa-sha2-nistp256": ecdsaBlob(t, ecdh.P256(), "ecdsa-sha2-nistp256", "nistp256"),
		"ecdsa-sha2-nistp384": ecdsaBlob(t, ecdh.P384(), "ecdsa-sha2-nistp384", "nistp384"),
		"ecdsa-sha2-nistp521": ecdsaBlob(t, ecdh.P521(), "ecdsa-sha2-nistp521", "nistp521"),
		"sk-ecdsa-sha2-nistp256@openssh.com": ecdsaBlob(t, ecdh.P256(), "sk-ecdsa-sha2-nistp256@openssh.com", "nistp256",
			[]byte("ssh:")),
		"sk-ssh-ed25519@openssh.com": wireOf([]byte("sk-ssh-ed25519@openssh.com"), pub, []byte("ssh:")),
		"ssh-rsa":                    rsaBlob(t, 3072),
	}
	for typ, blob := range good {
		if _, err := ParseSSHKey(line(typ, blob, "")); err != nil {
			t.Errorf("%s: %v", typ, err)
		}
	}
	// Without a comment, and with spaces at the end.
	if _, err := ParseSSHKey("ssh-ed25519 " + base64.StdEncoding.EncodeToString(blob) + "  \r\n"); err != nil {
		t.Errorf("no comment: %v", err)
	}
}

func TestTheSSHKeysRefused(t *testing.T) {
	text, blob := ed25519Line(t)
	b64 := base64.StdEncoding.EncodeToString(blob)
	offCurve := wireOf([]byte("ecdsa-sha2-nistp256"), []byte("nistp256"), append([]byte{4}, bytes.Repeat([]byte{1}, 64)...))
	bad := map[string]string{
		"empty":           "",
		"DSA":             line("ssh-dss", wireOf([]byte("ssh-dss"), []byte("p")), ""),
		"a certificate":   line("ssh-ed25519-cert-v01@openssh.com", blob, ""),
		"options":         `command="/bin/sh" ` + text,
		"restrict":        "restrict " + text,
		"two keys":        text + text,
		"no data":         "ssh-ed25519\n",
		"not base64":      "ssh-ed25519 !!!!\n",
		"another type":    "ssh-rsa " + b64 + "\n",
		"something after": line("ssh-ed25519", append(append([]byte{}, blob...), 0, 0, 0, 0), ""),
		"short ed25519":   line("ssh-ed25519", wireOf([]byte("ssh-ed25519"), make([]byte, 31)), ""),
		"off the curve":   line("ecdsa-sha2-nistp256", offCurve, ""),
		"another curve":   line("ecdsa-sha2-nistp256", ecdsaBlob(t, ecdh.P384(), "ecdsa-sha2-nistp256", "nistp384"), ""),
		"sk without app":  line("sk-ssh-ed25519@openssh.com", wireOf([]byte("sk-ssh-ed25519@openssh.com"), make([]byte, 32)), ""),
		"RSA 2048":        line("ssh-rsa", rsaBlob(t, 2048), ""),
		"a private key":   "-----BEGIN OPENSSH PRIVATE KEY-----\nb3BlbnNzaC1rZXktdjEAAAAA\n-----END OPENSSH PRIVATE KEY-----\n",
		"too long":        "ssh-ed25519 " + strings.Repeat("A", MaxSSHKeyText),
		"a NUL":           strings.TrimSuffix(text, "\n") + "\x00",
	}
	for what, text := range bad {
		if _, err := ParseSSHKey(text); !errors.Is(err, identity.ErrInvalid) {
			t.Errorf("%s: %v", what, err)
		}
	}
	// A private key given by mistake is never said again.
	_, err := ParseSSHKey(bad["a private key"])
	if err == nil || strings.Contains(err.Error(), "b3BlbnNzaC1rZXktdjEAAAAA") {
		t.Errorf("a private key: %v", err)
	}
}

func keysFile(t *testing.T, s *Store) string {
	t.Helper()
	s.AuthorizedKeys = filepath.Join(t.TempDir(), "home", ".ssh", "authorized_keys")
	if err := os.MkdirAll(filepath.Dir(s.AuthorizedKeys), 0o750); err != nil {
		t.Fatal(err)
	}
	return s.AuthorizedKeys
}

func readKeys(t *testing.T, path string) string {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return string(data)
}

// authorized_keys is written whole after each change of a program: a key of one that is disabled or removed is in it no
// more, and every line runs the one command and nothing else.
func TestAuthorizedKeysFollowEveryChange(t *testing.T) {
	s, _ := newStore(t)
	path := keysFile(t, s)
	shop, _ := add(t, s, service("Shop"))
	bot, _ := add(t, s, service("Bot"))
	text, blob := ed25519Line(t)
	b64 := base64.StdEncoding.EncodeToString(blob)
	_, k, err := s.AddSSHKey(root, shop.ID, text)
	if err != nil || k.Program != shop.ID || k.Bits != 256 || !strings.HasPrefix(k.Fingerprint, "SHA256:") {
		t.Fatalf("add: %+v, %v", k, err)
	}
	want := `restrict,command="` + ConnectCommand + `" ssh-ed25519 ` + b64 + " program:" + shop.ID + "\n"
	got := readKeys(t, path)
	if !strings.Contains(got, want) || strings.Contains(got, "shop@other-server") {
		t.Fatalf("after ssh-add:\n%s", got)
	}
	for _, l := range strings.Split(strings.TrimSpace(got), "\n") {
		if !strings.HasPrefix(l, "#") && !strings.HasPrefix(l, `restrict,command="`+ConnectCommand+`" `) {
			t.Errorf("a line that is not restricted: %q", l)
		}
	}
	if info, err := os.Stat(path); err != nil || info.Mode().Perm() != 0o640 {
		t.Errorf("the mode of authorized_keys: %v, %v", info.Mode(), err)
	}
	// One key, one program.
	if _, _, err := s.AddSSHKey(root, bot.ID, text); !errors.Is(err, identity.ErrInvalid) {
		t.Errorf("the key of another program: %v", err)
	}
	steps := []struct {
		what string
		do   func() error
		in   bool
	}{
		{"disable", func() error { _, err := s.Disable(root, shop.ID); return err }, false},
		{"enable", func() error { _, err := s.Enable(root, shop.ID); return err }, true},
		{"set-access", func() error {
			_, err := s.SetAccess(root, shop.ID, []identity.Scope{identity.ScopeRead}, identity.ReachOwn, 0)
			return err
		}, true},
		{"new key", func() error { _, _, err := s.NewKey(root, shop.ID); return err }, true},
		{"remove the SSH key", func() error { _, err := s.RemoveSSHKey(root, shop.ID, k.Fingerprint); return err }, false},
	}
	for _, step := range steps {
		if err := step.do(); err != nil {
			t.Fatalf("%s: %v", step.what, err)
		}
		if strings.Contains(readKeys(t, path), b64) != step.in {
			t.Errorf("after %s the key is there: %v", step.what, !step.in)
		}
	}
	if _, err := s.RemoveSSHKey(root, shop.ID, k.Fingerprint); !errors.Is(err, identity.ErrNotFound) {
		t.Errorf("a key that is gone: %v", err)
	}
	if _, _, err := s.AddSSHKey(root, shop.ID, text); err != nil {
		t.Fatal(err)
	}
	if err := s.Remove(root, shop.ID); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(readKeys(t, path), b64) {
		t.Error("the key of a removed program is still in authorized_keys")
	}
	// The key of a removed program is free again.
	if _, _, err := s.AddSSHKey(root, bot.ID, text); err != nil {
		t.Errorf("the key of a removed program to another: %v", err)
	}
	if ok, err := s.SSHKeysCurrent(); !ok || err != nil {
		t.Errorf("current: %v, %v", ok, err)
	}
	os.WriteFile(path, []byte("ssh-ed25519 "+b64+"\n"), 0o640)
	if ok, err := s.SSHKeysCurrent(); ok || err != nil {
		t.Errorf("a file changed by hand: %v, %v", ok, err)
	}
	if err := s.WriteSSHKeys(); err != nil {
		t.Fatal(err)
	}
	if ok, _ := s.SSHKeysCurrent(); !ok {
		t.Error("written again, it is not current")
	}
}

// Without the account's folder the access is not remote: nothing is written, and the change is whole.
func TestNoAuthorizedKeysWithoutRemoteAccess(t *testing.T) {
	s, _ := newStore(t)
	s.AuthorizedKeys = filepath.Join(t.TempDir(), "none", ".ssh", "authorized_keys")
	p, _ := add(t, s, service("Shop"))
	text, _ := ed25519Line(t)
	if _, _, err := s.AddSSHKey(root, p.ID, text); err != nil {
		t.Fatalf("add without the account: %v", err)
	}
	if _, err := os.Stat(filepath.Dir(s.AuthorizedKeys)); err == nil {
		t.Error("a folder was made")
	}
	if err := s.WriteSSHKeys(); !errors.Is(err, ErrNoAccount) {
		t.Errorf("ssh-sync: %v", err)
	}
	if _, err := s.SSHKeysCurrent(); !errors.Is(err, ErrNoAccount) {
		t.Errorf("ssh-check: %v", err)
	}
}

// authorized_keys that cannot be written leaves the change kept, and says so: ErrSSHKeys, and the CLI's exit status 1.
func TestAKeyFileThatCannotBeWrittenKeepsTheChange(t *testing.T) {
	s, ended := newStore(t)
	path := keysFile(t, s)
	p, _ := add(t, s, console("Desk"))
	text, _ := ed25519Line(t)
	if _, _, err := s.AddSSHKey(root, p.ID, text); err != nil {
		t.Fatal(err)
	}
	// A folder where the file goes: no rename puts a file over it, also as root.
	os.Remove(path)
	os.Mkdir(path, 0o700)
	got, err := s.Disable(root, p.ID)
	if !errors.Is(err, ErrSSHKeys) || !got.Disabled {
		t.Fatalf("disable: %+v, %v", got, err)
	}
	if now, _ := s.Find(p.ID); !now.Disabled {
		t.Error("the change was not kept")
	}
	if len(ended.ids) != 1 {
		t.Errorf("the sessions were not ended: %v", ended.ids)
	}
	if err := s.Remove(root, p.ID); !errors.Is(err, ErrSSHKeys) {
		t.Errorf("remove: %v", err)
	}
	if _, err := s.Find(p.ID); !errors.Is(err, identity.ErrProgramRefused) {
		t.Errorf("the removal was not kept: %v", err)
	}
}

// SSH keys are root's alone: no person and no program reaches them.
func TestOnlyRootManagesSSHKeys(t *testing.T) {
	s, _ := newStore(t)
	p, _ := add(t, s, service("Shop"))
	text, _ := ed25519Line(t)
	owner := identity.Request{Channel: identity.ByPerson}
	if _, _, err := s.AddSSHKey(owner, p.ID, text); !errors.Is(err, identity.ErrForbidden) {
		t.Errorf("a person adds a key: %v", err)
	}
	if _, err := s.SSHKeys(owner, ""); !errors.Is(err, identity.ErrForbidden) {
		t.Errorf("a person lists the keys: %v", err)
	}
	if _, _, err := s.AddSSHKey(root, "0123456789abcdef0123456789abcdef", text); !errors.Is(err, identity.ErrNotFound) {
		t.Errorf("a program that is not there: %v", err)
	}
}

// A file of #236, without SSH keys, still reads; one with a key that is not whole does not.
func TestProgramsFileWithAndWithoutSSHKeys(t *testing.T) {
	s, _ := newStore(t)
	old := `{"version":1,"programs":[{"id":"0123456789abcdef0123456789abcdef","name":"Shop","kind":"service",` +
		`"scopes":["read"],"reach":"own","created":1800000000,"key_sha256":"` + strings.Repeat("a", 64) + `"}]}`
	os.MkdirAll(filepath.Dir(s.Path), 0o700)
	if err := os.WriteFile(s.Path, []byte(old), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Find("0123456789abcdef0123456789abcdef"); err != nil {
		t.Fatalf("a file without SSH keys: %v", err)
	}
	_, blob := ed25519Line(t)
	withKey := strings.Replace(old, `"key_sha256"`, `"ssh_keys":[{"type":"ssh-ed25519","key":"`+
		base64.StdEncoding.EncodeToString(blob)+`","added":1800000000}],"key_sha256"`, 1)
	os.WriteFile(s.Path, []byte(withKey), 0o600)
	keys, err := s.SSHKeys(root, "")
	if err != nil || len(keys) != 1 || keys[0].Type != "ssh-ed25519" {
		t.Fatalf("a file with a key: %+v, %v", keys, err)
	}
	broken := strings.Replace(withKey, `"type":"ssh-ed25519"`, `"type":"ssh-dss"`, 1)
	os.WriteFile(s.Path, []byte(broken), 0o600)
	if _, err := s.SSHKeys(root, ""); err == nil {
		t.Error("a file with a key of a type not taken was read")
	}
}

func TestTheSSHCommands(t *testing.T) {
	s, _ := newStore(t)
	path := keysFile(t, s)
	p, _ := add(t, s, service("Shop"))
	text, _ := ed25519Line(t)
	call := func(stdin string, args ...string) (int, string, string) {
		var out, errText bytes.Buffer
		rc := Run(append(args, "--identity", s.Identity.Path, "--keys", path), strings.NewReader(stdin), &out, &errText,
			func(string) *Store { return s })
		return rc, out.String(), errText.String()
	}
	rc, out, errText := call(text, "ssh-add", "--id", p.ID)
	f := strings.Split(strings.TrimSpace(out), "\t")
	if rc != 0 || len(f) != 6 || f[0] != "ssh" || f[1] != p.ID || f[2] != "ssh-ed25519" || f[3] != "256" {
		t.Fatalf("ssh-add: %d, %q, %q", rc, out, errText)
	}
	if rc, list, _ := call("", "ssh-list"); rc != 0 || list != out {
		t.Errorf("ssh-list: %d, %q", rc, list)
	}
	if rc, _, _ := call("", "ssh-check"); rc != 0 {
		t.Errorf("ssh-check: %d", rc)
	}
	if rc, _, errText := call("ssh-rsa AAAA\n", "ssh-add", "--id", p.ID); rc != 4 || !strings.HasPrefix(errText, "REFUSED: ") {
		t.Errorf("a bad key: %d, %q", rc, errText)
	}
	if rc, _, _ := call("", "ssh-remove", "--id", p.ID, "--fingerprint", f[4]); rc != 0 {
		t.Errorf("ssh-remove: %d", rc)
	}
	if rc, list, _ := call("", "ssh-list", "--id", p.ID); rc != 0 || list != "" {
		t.Errorf("ssh-list after the removal: %d, %q", rc, list)
	}
	os.WriteFile(path, []byte("ssh-ed25519 AAAA\n"), 0o640)
	if rc, _, errText := call("", "ssh-check"); rc != 1 || !strings.Contains(errText, "not what the programs give") {
		t.Errorf("ssh-check of a stale file: %d, %q", rc, errText)
	}
	if rc, _, _ := call("", "ssh-sync"); rc != 0 {
		t.Errorf("ssh-sync: %d", rc)
	}
	if rc, _, _ := call("", "ssh-check"); rc != 0 {
		t.Errorf("ssh-check after ssh-sync: %d", rc)
	}
	if rc, _, _ := call("", "ssh-remove", "--id", p.ID); rc != 2 {
		t.Errorf("ssh-remove without a fingerprint: %d", rc)
	}
}

// A change that was written, and that the disk did not confirm, is made: authorized_keys follows it, the sessions opened
// through the program end, and a new key is given. The caller is told, and of what failed after it too.
func TestAChangeTheDiskDidNotConfirmIsFollowed(t *testing.T) {
	s, e := newStore(t)
	path := keysFile(t, s)
	shop, _ := add(t, s, service("Shop"))
	text, blob := ed25519Line(t)
	b64 := base64.StdEncoding.EncodeToString(blob)
	if _, _, err := s.AddSSHKey(root, shop.ID, text); err != nil {
		t.Fatal(err)
	}
	restore := ledger.SyncForTests(func(string) error { return errors.New("input/output error") })
	defer restore()
	p, err := s.Disable(root, shop.ID)
	is(t, "disable", err, ledger.ErrUnsynced)
	if !p.Disabled || len(e.ids) != 1 || strings.Contains(readKeys(t, path), b64) {
		t.Errorf("after disable: %+v, sessions ended for %v, authorized_keys:\n%s", p, e.ids, readKeys(t, path))
	}
	if p, err = s.Enable(root, shop.ID); !errors.Is(err, ledger.ErrUnsynced) || p.Disabled || !strings.Contains(readKeys(t, path), b64) {
		t.Errorf("enable: %+v, %v", p, err)
	}
	_, key, err := s.NewKey(root, shop.ID)
	is(t, "new-key", err, ledger.ErrUnsynced)
	if got, err := s.ByKey(key); err != nil || got.ID != shop.ID {
		t.Errorf("the new key: %+v, %v", got, err)
	}
	// None of the three is lost: a folder stands where authorized_keys is.
	e.err = errors.New("no room")
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(path, "held"), 0o700); err != nil {
		t.Fatal(err)
	}
	err = s.Remove(root, shop.ID)
	for _, want := range []error{ledger.ErrUnsynced, ErrSSHKeys, ErrSessions} {
		is(t, "remove", err, want)
	}
	if _, err := s.Get(root, shop.ID); !errors.Is(err, identity.ErrNotFound) {
		t.Errorf("the removed program: %v", err)
	}
}
