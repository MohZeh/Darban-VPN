package programs

import (
	"bytes"
	"crypto/ecdh"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"fmt"
	"io/fs"
	"math/big"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"unicode/utf8"

	"github.com/MohZeh/Darban-VPN/v2/internal/identity"
)

// The SSH keys of the programs (#134, part 3). A program on another server comes in over SSH as the account darban-api,
// whose authorized_keys lets each key run one command, darban-core api --connect, and nothing else. A key belongs to one
// program: it is kept in programs.json with it, and authorized_keys is written whole from there, so a key of a program
// that is disabled or removed signs in no more (docs/design/program-access.md).

const (
	// DefaultAuthorizedKeys is the key file of the account darban-api. Its folder is there only while the access is
	// remote: without it nothing is written.
	DefaultAuthorizedKeys = "/var/lib/darban-api/.ssh/authorized_keys"
	// ConnectCommand is the one command a key of a program runs.
	ConnectCommand = "/usr/local/lib/darban/darban-core api --connect"
	// MaxSSHKeys is how many SSH keys one program has.
	MaxSSHKeys = 10
	// MaxSSHKeyText is the most ssh-add reads: a public key of RSA with 16384 bits is about 2,800 letters.
	MaxSSHKeyText = 16 << 10

	minRSABits = 3072
	maxRSABits = 16384
)

// sshKey is one SSH public key of a program, as the file keeps it: its type and its blob in base64. No comment and no
// option is kept: the line of authorized_keys is made here.
type sshKey struct {
	Type  string `json:"type"`
	Key   string `json:"key"`
	Added int64  `json:"added"`
}

// SSHKey is an SSH key of a program, as root's commands show it.
type SSHKey struct {
	Program     string
	Type        string
	Bits        int
	Fingerprint string
	Added       int64
}

// ErrSSHKeys is a change that is saved, after which authorized_keys of darban-api could not be written again. Until it
// is, the SSH keys that file held still sign in; the program keys they came with are refused all the same.
var ErrSSHKeys = errors.New("the change is saved, but authorized_keys of darban-api could not be written again")

// ErrNoAccount is that the access is not remote: the account darban-api has no key folder.
var ErrNoAccount = errors.New("the access is not remote: the account darban-api has no key folder")

// The key types taken: ed25519, the keys of a security key, ECDSA, and RSA from 3072 bits. DSA, certificates and any
// other are refused.
var sshTypes = []string{"ssh-ed25519", "sk-ssh-ed25519@openssh.com", "ecdsa-sha2-nistp256", "ecdsa-sha2-nistp384",
	"ecdsa-sha2-nistp521", "sk-ecdsa-sha2-nistp256@openssh.com", "ssh-rsa"}

// wire reads the strings of the SSH wire format (RFC 4251): each a 32-bit length, then that many bytes.
type wire struct{ rest []byte }

func (w *wire) next() ([]byte, bool) {
	if len(w.rest) < 4 {
		return nil, false
	}
	n := binary.BigEndian.Uint32(w.rest)
	if uint64(n) > uint64(len(w.rest)-4) {
		return nil, false
	}
	out := w.rest[4 : 4+n]
	w.rest = w.rest[4+n:]
	return out, true
}

// mpint is a positive mpint of the wire format, or nil.
func mpint(b []byte) *big.Int {
	if len(b) == 0 || b[0]&0x80 != 0 || (len(b) > 1 && b[0] == 0 && b[1]&0x80 == 0) {
		return nil
	}
	return new(big.Int).SetBytes(b)
}

// curves are the ECDSA curves, by the name the blob gives, with their bits.
var curves = map[string]struct {
	curve ecdh.Curve
	bits  int
}{"nistp256": {ecdh.P256(), 256}, "nistp384": {ecdh.P384(), 384}, "nistp521": {ecdh.P521(), 521}}

// checkBlob checks the blob of a key of typ, all of it, and returns how many bits the key has. The first word of a line
// says nothing by itself: the blob is read whole, and must be a key of that type with nothing after it.
func checkBlob(typ string, blob []byte) (int, error) {
	bad := func(why string) (int, error) {
		return 0, fmt.Errorf("%w: this is not a whole %s key: %s", identity.ErrInvalid, typ, why)
	}
	w := wire{rest: blob}
	name, ok := w.next()
	if !ok || string(name) != typ {
		return bad("its data names another type")
	}
	bits := 0
	switch typ {
	case "ssh-ed25519", "sk-ssh-ed25519@openssh.com":
		key, ok := w.next()
		if !ok || len(key) != 32 {
			return bad("an ed25519 key is 32 bytes")
		}
		bits = 256
	case "ecdsa-sha2-nistp256", "ecdsa-sha2-nistp384", "ecdsa-sha2-nistp521", "sk-ecdsa-sha2-nistp256@openssh.com":
		curve, ok := w.next()
		want := strings.TrimSuffix(strings.TrimPrefix(strings.TrimPrefix(typ, "sk-"), "ecdsa-sha2-"), "@openssh.com")
		c, known := curves[string(curve)]
		if !ok || !known || string(curve) != want {
			return bad("its curve is not the one of its type")
		}
		point, ok := w.next()
		if !ok {
			return bad("no point")
		}
		// NewPublicKey takes only a point of the curve, uncompressed: one that is not on it is refused.
		if _, err := c.curve.NewPublicKey(point); err != nil {
			return bad("its point is not on the curve")
		}
		bits = c.bits
	case "ssh-rsa":
		eb, ok1 := w.next()
		nb, ok2 := w.next()
		e, n := mpint(eb), mpint(nb)
		if !ok1 || !ok2 || e == nil || n == nil {
			return bad("no exponent or modulus")
		}
		if e.BitLen() > 32 || e.Cmp(big.NewInt(3)) < 0 || e.Bit(0) == 0 || n.Bit(0) == 0 {
			return bad("its exponent or modulus cannot be RSA")
		}
		bits = n.BitLen()
		if bits < minRSABits || bits > maxRSABits {
			return 0, fmt.Errorf("%w: an RSA key has %d to %d bits; this one has %d. Make an ed25519 key: ssh-keygen -t ed25519",
				identity.ErrInvalid, minRSABits, maxRSABits, bits)
		}
	}
	if strings.HasPrefix(typ, "sk-") {
		app, ok := w.next()
		if !ok || len(app) == 0 || len(app) > 255 || !utf8.Valid(app) {
			return bad("a key of a security key names its application")
		}
	}
	if len(w.rest) != 0 {
		return bad("something follows the key")
	}
	return bits, nil
}

// ParseSSHKey reads one public key from text, as a .pub file holds it: its type, its blob in base64, and a comment, which
// is dropped. One line, no options, only the types taken, and never a private key.
func ParseSSHKey(text string) (sshKey, error) {
	if len(text) > MaxSSHKeyText {
		return sshKey{}, fmt.Errorf("%w: a public key is one line of at most %d letters", identity.ErrInvalid, MaxSSHKeyText)
	}
	if strings.Contains(text, "PRIVATE KEY") {
		// Nothing of it is said again.
		return sshKey{}, fmt.Errorf("%w: this is a private key, which never leaves the program's server. Give the public "+
			"one, the file that ends in .pub", identity.ErrInvalid)
	}
	line := strings.TrimRight(text, " \t\r\n")
	if strings.ContainsAny(line, "\r\n\x00") || !utf8.ValidString(line) {
		return sshKey{}, fmt.Errorf("%w: give one public key, on one line", identity.ErrInvalid)
	}
	fields := strings.Fields(line)
	if len(fields) == 0 {
		return sshKey{}, fmt.Errorf("%w: no public key was given", identity.ErrInvalid)
	}
	if !slices.Contains(sshTypes, fields[0]) {
		for _, f := range fields[1:] {
			if slices.Contains(sshTypes, f) {
				return sshKey{}, fmt.Errorf("%w: give the key without options such as command= or from=: the core "+
					"writes the options itself", identity.ErrInvalid)
			}
		}
		return sshKey{}, fmt.Errorf("%w: the key types taken are ed25519, ed25519-sk, ecdsa, ecdsa-sk and RSA from %d bits",
			identity.ErrInvalid, minRSABits)
	}
	if len(fields) < 2 {
		return sshKey{}, fmt.Errorf("%w: the key has no data after its type", identity.ErrInvalid)
	}
	blob, err := base64.StdEncoding.Strict().DecodeString(fields[1])
	if err != nil {
		return sshKey{}, fmt.Errorf("%w: the data of the key is not base64", identity.ErrInvalid)
	}
	if _, err := checkBlob(fields[0], blob); err != nil {
		return sshKey{}, err
	}
	return sshKey{Type: fields[0], Key: base64.StdEncoding.EncodeToString(blob)}, nil
}

// blob is the key's data, and its bits, checked again: the file may have been changed by hand.
func (k sshKey) blob() ([]byte, int, error) {
	if !slices.Contains(sshTypes, k.Type) {
		return nil, 0, fmt.Errorf("%q is not a key type taken", k.Type)
	}
	blob, err := base64.StdEncoding.Strict().DecodeString(k.Key)
	if err != nil {
		return nil, 0, errors.New("the data of a key is not base64")
	}
	bits, err := checkBlob(k.Type, blob)
	return blob, bits, err
}

// Fingerprint is the SHA256 fingerprint of a key's blob, as ssh-keygen -l prints it.
func Fingerprint(blob []byte) string {
	sum := sha256.Sum256(blob)
	return "SHA256:" + base64.RawStdEncoding.EncodeToString(sum[:])
}

func (k sshKey) fingerprint() string {
	blob, _ := base64.StdEncoding.DecodeString(k.Key)
	return Fingerprint(blob)
}

// authorizedKeys is the whole of authorized_keys for the programs of f: one line for each key of each program that is
// not disabled, each restricted to the one command. The comment is the program's ID, for a person who reads the file.
func authorizedKeys(f *programsFile) []byte {
	var b bytes.Buffer
	b.WriteString("# Written by darban from /var/lib/darban/programs.json. A change made here is lost at the next one.\n")
	for _, p := range f.Programs {
		if p.Disabled {
			continue
		}
		for _, k := range p.SSH {
			fmt.Fprintf(&b, "restrict,command=\"%s\" %s %s program:%s\n", ConnectCommand, k.Type, k.Key, p.ID)
		}
	}
	return b.Bytes()
}

// writeKeys writes authorized_keys whole from f, when its folder is there: root's, of the folder's group, 0640, by
// rename. Without the folder the access is not remote, and it is ErrNoAccount.
func (s *Store) writeKeys(f *programsFile) error {
	if s.AuthorizedKeys == "" {
		return ErrNoAccount
	}
	dir := filepath.Dir(s.AuthorizedKeys)
	info, err := os.Lstat(dir)
	if errors.Is(err, fs.ErrNotExist) {
		return ErrNoAccount
	}
	if err != nil {
		return err
	}
	if !info.IsDir() {
		return fmt.Errorf("%s is not a folder", dir)
	}
	tmp, err := os.CreateTemp(dir, ".authorized_keys.*")
	if err != nil {
		return err
	}
	name := tmp.Name()
	defer os.Remove(name)
	data := authorizedKeys(f)
	_, err = tmp.Write(data)
	if err == nil {
		err = tmp.Chmod(0o640)
	}
	if err == nil {
		err = ownLike(tmp, info)
	}
	if err == nil {
		err = tmp.Sync()
	}
	if cerr := tmp.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		return err
	}
	if err := os.Rename(name, s.AuthorizedKeys); err != nil {
		return err
	}
	if d, err := os.Open(dir); err == nil {
		d.Sync()
		d.Close()
	}
	return nil
}

// syncKeys is writeKeys after a change was saved: no folder is no remote access, and nothing to write.
func (s *Store) syncKeys(f *programsFile) error {
	err := s.writeKeys(f)
	if err == nil || errors.Is(err, ErrNoAccount) {
		return nil
	}
	return fmt.Errorf("%w: %v. Until it is written, the SSH keys it held still sign in as darban-api, though the key of a "+
		"program that is disabled or removed is refused: run darban programs access remote again", ErrSSHKeys, err)
}

// WriteSSHKeys writes authorized_keys of darban-api again from programs.json, under the lock of the programs: what
// darban programs access remote does, and a restore after it. ErrNoAccount when the access is not remote.
func (s *Store) WriteSSHKeys() error {
	unlock, err := lock(s.Path + ".lock")
	if err != nil {
		return err
	}
	defer unlock()
	f, err := s.load()
	if err != nil {
		return err
	}
	return s.writeKeys(f)
}

// SSHKeysCurrent reports whether authorized_keys holds what programs.json gives. ErrNoAccount when the access is not
// remote.
func (s *Store) SSHKeysCurrent() (bool, error) {
	f, err := s.load()
	if err != nil {
		return false, err
	}
	if _, err := os.Lstat(filepath.Dir(s.AuthorizedKeys)); errors.Is(err, fs.ErrNotExist) || s.AuthorizedKeys == "" {
		return false, ErrNoAccount
	}
	data, err := os.ReadFile(s.AuthorizedKeys)
	if errors.Is(err, fs.ErrNotExist) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	return bytes.Equal(data, authorizedKeys(f)), nil
}

// AddSSHKey gives the program id the public key in text. Root's only, with no verb: a key is a new way into the server.
// A key is one program's only.
func (s *Store) AddSSHKey(req identity.Request, id, text string) (identity.Program, SSHKey, error) {
	k, err := ParseSSHKey(text)
	if err != nil {
		return identity.Program{}, SSHKey{}, err
	}
	k.Added = s.now().Unix()
	fp := k.fingerprint()
	var out SSHKey
	var p identity.Program
	err = s.write(req, "", func(f *programsFile) error {
		for _, other := range f.Programs {
			for _, have := range other.SSH {
				if have.fingerprint() == fp {
					return fmt.Errorf("%w: the key %s is already the program %s's: a key is one program's only",
						identity.ErrInvalid, fp, other.ID)
				}
			}
		}
		at := f.find(id)
		if at == nil {
			return identity.ErrNotFound
		}
		if len(at.SSH) >= MaxSSHKeys {
			return fmt.Errorf("%w: a program has at most %d SSH keys", identity.ErrInvalid, MaxSSHKeys)
		}
		at.SSH = append(at.SSH, k)
		_, bits, _ := k.blob()
		p, out = at.known(), SSHKey{Program: at.ID, Type: k.Type, Bits: bits, Fingerprint: fp, Added: k.Added}
		return nil
	})
	if !saved(err) {
		return identity.Program{}, SSHKey{}, err
	}
	return p, out, err
}

// RemoveSSHKey takes the key of fingerprint from the program id.
func (s *Store) RemoveSSHKey(req identity.Request, id, fingerprint string) (identity.Program, error) {
	return s.change(req, "", id, func(p *program) error {
		for i, k := range p.SSH {
			if k.fingerprint() == fingerprint {
				p.SSH = slices.Delete(p.SSH, i, i+1)
				return nil
			}
		}
		return fmt.Errorf("%w: the program has no SSH key %s", identity.ErrNotFound, fingerprint)
	})
}

// SSHKeys are the SSH keys of every program, or of the program id when it is not "", in the order they were added.
func (s *Store) SSHKeys(req identity.Request, id string) ([]SSHKey, error) {
	if req.Channel != identity.Root {
		return nil, identity.ErrForbidden
	}
	f, err := s.load()
	if err != nil {
		return nil, err
	}
	if id != "" && f.find(id) == nil {
		return nil, identity.ErrNotFound
	}
	out := []SSHKey{}
	for _, p := range f.Programs {
		if id != "" && p.ID != id {
			continue
		}
		for _, k := range p.SSH {
			_, bits, _ := k.blob()
			out = append(out, SSHKey{Program: p.ID, Type: k.Type, Bits: bits, Fingerprint: k.fingerprint(), Added: k.Added})
		}
	}
	return out, nil
}
