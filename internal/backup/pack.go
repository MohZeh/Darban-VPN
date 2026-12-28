package backup

import (
	"archive/tar"
	"bufio"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/MohZeh/Darban-VPN/v2/internal/identity"
	"github.com/MohZeh/Darban-VPN/v2/internal/programs"
	"github.com/MohZeh/Darban-VPN/v2/internal/usage"
	"github.com/MohZeh/Darban-VPN/v2/internal/users"
)

// PackOptions are the folders a backup is made of, and where it goes.
type PackOptions struct {
	Out, Inner                  string
	PKI, Server, Config, Ledger string
	// Identity is the identity directory's file; none when empty.
	Identity string
	// Programs is the store of the programs (internal/programs), programs.json; none when empty. It holds the hashes of
	// the keys and the SSH public keys, never a key (#134).
	Programs string
	// Users is the users' folder (internal/users): each user's file and the plans; none when empty. The index of the
	// profiles is not in a backup: the core makes it again from the users.
	Users string
	// Usage is the folder of what the users have used (internal/usage), each user's file; none when empty. A file that cannot
	// be read is left out: the count of one user stops no backup.
	Usage                 string
	Host, Version         string
	ServerIDFile, Backups string
	now                   func() time.Time
}

type source struct {
	member string
	data   []byte
	info   fs.FileInfo
}

// collect is the files of this server the closed list allows, sorted by their name in the archive. Each is read
// once, so its checksum is that of the bytes the archive holds. A file that is not there is not in the backup; one
// that cannot be looked at or read fails it, so a backup never leaves out a client because a disk erred.
func collect(o PackOptions) ([]source, error) {
	var found []source
	seen := map[string]bool{}
	add := func(member, path string) error {
		k, ok := memberKind(member)
		if !ok || seen[member] {
			return nil
		}
		info, err := os.Lstat(path)
		if errors.Is(err, fs.ErrNotExist) {
			return nil
		}
		if err != nil {
			return refuse("%s cannot be read: %v", path, err)
		}
		if !info.Mode().IsRegular() {
			return nil
		}
		if most := maxSize(k); info.Size() > most {
			return refuse("%s is larger than %d bytes", member, most)
		}
		data, err := readSmall(path, maxSize(k))
		if err != nil {
			return err
		}
		seen[member] = true
		found = append(found, source{member, data, info})
		return nil
	}
	var err error
	list := func(dir string) []string {
		entries, readErr := os.ReadDir(dir)
		if errors.Is(readErr, fs.ErrNotExist) {
			return nil
		}
		if readErr != nil {
			if err == nil {
				err = refuse("%s cannot be read: %v", dir, readErr)
			}
			return nil
		}
		names := make([]string, 0, len(entries))
		for _, e := range entries {
			names = append(names, e.Name())
		}
		sort.Strings(names)
		return names
	}
	try := func(member, path string) {
		if err == nil {
			err = add(member, path)
		}
	}
	for _, n := range []string{"ca.crt", "index.txt", "index.txt.attr", "serial", "crl.pem"} {
		try("pki/"+n, filepath.Join(o.PKI, n))
	}
	try("pki/private/ca.key", filepath.Join(o.PKI, "private", "ca.key"))
	for _, f := range []struct{ folder, suffix string }{{"issued", ".crt"}, {"private", ".key"}, {"reqs", ".req"}} {
		for _, n := range list(filepath.Join(o.PKI, f.folder)) {
			if strings.HasSuffix(n, f.suffix) {
				try("pki/"+f.folder+"/"+n, filepath.Join(o.PKI, f.folder, n))
			}
		}
	}
	for _, n := range []string{"ca.crt", "server.crt", "server.key", "tls-crypt.key", "crl.pem", "server.conf"} {
		try("server/"+n, filepath.Join(o.Server, n))
	}
	for _, n := range []string{"config", "domain", "endpoints"} {
		try("darban/"+n, filepath.Join(o.Config, n))
	}
	for _, n := range list(o.Ledger) {
		try("clients/"+n, filepath.Join(o.Ledger, n))
	}
	if o.Identity != "" {
		try("darban/identity", o.Identity)
	}
	if o.Programs != "" {
		try("darban/programs", o.Programs)
	}
	if o.Users != "" {
		for _, n := range list(o.Users) {
			try("users/"+n, filepath.Join(o.Users, n))
		}
	}
	if o.Usage != "" {
		for _, n := range list(o.Usage) {
			// What stays for a day of a user who was deleted is in no backup: only the usage of a user the backup holds is.
			user, ok := usage.UserFile(n)
			if _, statErr := os.Lstat(filepath.Join(o.Users, n)); ok && statErr == nil {
				if r, readErr := usage.Read(o.Usage, user); readErr == nil && r != nil {
					try("usage/"+n, filepath.Join(o.Usage, n))
				}
			}
		}
	}
	if err != nil {
		return nil, err
	}
	sort.Slice(found, func(i, j int) bool { return found[i].member < found[j].member })
	return found, nil
}

// readSmall reads a file of at most most bytes.
func readSmall(path string, most int64) ([]byte, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, refuse("%s cannot be read: %v", path, err)
	}
	defer f.Close()
	data, err := io.ReadAll(io.LimitReader(f, most+1))
	if err != nil {
		return nil, refuse("%s cannot be read: %v", path, err)
	}
	if int64(len(data)) > most {
		return nil, refuse("%s is larger than %d bytes", path, most)
	}
	return data, nil
}

// contentHash is the checksum of what a backup holds, without the manifest: equal for two backups of the same files. What the
// users have used is not in it: it changes every few minutes, and an automatic backup is made when something else did.
func contentHash(members map[string]Member) string {
	names := make([]string, 0, len(members))
	for n := range members {
		if !strings.HasPrefix(n, "usage/") {
			names = append(names, n)
		}
	}
	sort.Strings(names)
	var b strings.Builder
	for _, n := range names {
		fmt.Fprintf(&b, "%s %s\n", n, members[n].SHA256)
	}
	return sha256Hex([]byte(b.String()))
}

// Pack writes the archive and its inner manifest, and prints the facts the manager reads. Before it says the backup
// was made, it checks the archive it wrote as Check would before a restore (inspect): a backup that would not
// restore is removed and refused, so the manager neither moves "latest" to it nor prunes an older one for it.
func Pack(o PackOptions, stdout io.Writer) error {
	if o.now == nil {
		o.now = time.Now
	}
	if err := removeStale(o.Backups, filepath.Dir(o.Out)); err != nil {
		return err
	}
	inner, data, err := writeBackup(o)
	if err != nil {
		return err
	}
	if _, err := inspect(o.Out); err != nil {
		os.Remove(o.Out)
		return refuse("the backup just made would not restore, so it was not kept: %v", err)
	}
	if err := writeNew(o.Inner, data); err != nil {
		os.Remove(o.Out)
		return err
	}
	fmt.Fprintf(stdout, "content=%s\ncreated=%s\nca_fingerprint=%s\nvalid=%d\nrevoked=%d\nserver_id=%s\nsequence=%d\n",
		inner.Content, inner.Created, inner.CAFingerprint, inner.Clients.Valid, inner.Clients.Revoked, inner.ServerID,
		inner.Sequence)
	return nil
}

// removeStale removes the folders of backups that never finished, ".new." and 8 characters (lib/darban/backup.sh),
// from the folder of the backups: a stop or a power cut leaves one, with the CA's key in it. Backups are made under
// the CA lock, one at a time, so the only one under way is current, the folder the new archive goes into.
func removeStale(backups, current string) error {
	entries, err := os.ReadDir(backups)
	if errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	if err != nil {
		return refuse("%s cannot be read: %v", backups, err)
	}
	here, _ := os.Lstat(current)
	for _, e := range entries {
		if !strings.HasPrefix(e.Name(), ".new.") {
			continue
		}
		path := filepath.Join(backups, e.Name())
		info, err := os.Lstat(path)
		if err != nil || (here != nil && os.SameFile(info, here)) {
			continue
		}
		if err := os.RemoveAll(path); err != nil {
			return refuse("%s is left from a backup that did not finish, and cannot be removed: %v", path, err)
		}
	}
	return nil
}

// writeBackup writes the archive of the closed list to o.Out, and is its inner manifest, and that manifest as JSON. Its
// members are counted by the limits Check reads them with, before anything is written.
func writeBackup(o PackOptions) (*Inner, []byte, error) {
	sources, err := collect(o)
	if err != nil {
		return nil, nil, err
	}
	byName := map[string]*source{}
	for i := range sources {
		byName[sources[i].member] = &sources[i]
	}
	for _, need := range required {
		if byName[need] == nil {
			return nil, nil, refuse("%s is missing on this server", need)
		}
	}
	fingerprint, err := caFingerprint(byName["pki/ca.crt"].data)
	if err != nil {
		return nil, nil, err
	}
	id, err := ServerID(o.ServerIDFile)
	if err != nil {
		return nil, nil, err
	}
	sequence, err := nextSequence(o.Backups)
	if err != nil {
		return nil, nil, err
	}
	members := map[string]Member{}
	for _, s := range sources {
		members[s.member] = Member{SHA256: sha256Hex(s.data), Size: int64(len(s.data))}
	}
	valid, revoked := indexCounts(byName["pki/index.txt"].data)
	now := o.now()
	inner := Inner{
		Schema: Schema, Tool: "darban-ovpn", Version: o.Version, Created: now.UTC().Format("2006-01-02T15:04:05Z"),
		Host: o.Host, CAFingerprint: fingerprint, Clients: Clients{Valid: valid, Revoked: revoked},
		Content: contentHash(members), Members: members, Sequence: sequence, ServerID: id, Stores: &Stores{},
	}
	if _, ok := members["darban/identity"]; ok {
		inner.Stores.Identity = identity.FormatVersion
	}
	if _, ok := members["darban/programs"]; ok {
		inner.Stores.Programs = programs.FormatVersion
	}
	if holdsUnder(members, "users/") {
		inner.Stores.Users = users.FormatVersion
	}
	if holdsUnder(members, "usage/") {
		inner.Stores.Usage = usage.FormatVersion
	}
	data, err := encode(&inner, false)
	if err != nil {
		return nil, nil, err
	}
	// The same precondition Check reads the archive with, in the same order: the manifest, then each member.
	var size limits
	if err := size.member(); err != nil {
		return nil, nil, err
	}
	if err := size.file("manifest.json", kindManifest, int64(len(data))); err != nil {
		return nil, nil, err
	}
	for _, s := range sources {
		k, _ := memberKind(s.member)
		if err := size.member(); err != nil {
			return nil, nil, err
		}
		if err := size.file(s.member, k, int64(len(s.data))); err != nil {
			return nil, nil, err
		}
	}
	f, err := os.OpenFile(o.Out, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return nil, nil, err
	}
	if err := writeArchive(f, data, sources, now); err != nil {
		f.Close()
		os.Remove(o.Out)
		return nil, nil, err
	}
	if err := f.Close(); err != nil {
		os.Remove(o.Out)
		return nil, nil, err
	}
	return &inner, data, nil
}

// writeArchive writes the tar of the manifest and the sources to f, and syncs it.
func writeArchive(f *os.File, manifest []byte, sources []source, now time.Time) error {
	buffered := bufio.NewWriterSize(f, 1<<16)
	tw := tar.NewWriter(buffered)
	header := func(name string, size int64, mode fs.FileMode, mtime time.Time) *tar.Header {
		return &tar.Header{Typeflag: tar.TypeReg, Name: name, Size: size, Mode: int64(mode.Perm()),
			ModTime: mtime.Truncate(time.Second), Uname: "root", Gname: "root", Format: tar.FormatPAX}
	}
	if err := tw.WriteHeader(header("manifest.json", int64(len(manifest)), 0o600, now)); err != nil {
		return err
	}
	if _, err := tw.Write(manifest); err != nil {
		return err
	}
	for _, s := range sources {
		if err := tw.WriteHeader(header(s.member, int64(len(s.data)), s.info.Mode(), s.info.ModTime())); err != nil {
			return err
		}
		if _, err := tw.Write(s.data); err != nil {
			return err
		}
	}
	if err := tw.Close(); err != nil {
		return err
	}
	if err := buffered.Flush(); err != nil {
		return err
	}
	return f.Sync()
}

// writeNew writes a file that is not there yet, readable by root only, and syncs it.
func writeNew(path string, data []byte) error {
	return writeFile(path, data, true)
}

// writeFile is writeNew, with the sync optional.
func writeFile(path string, data []byte, durable bool) error {
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return err
	}
	if _, err := f.Write(data); err != nil {
		f.Close()
		return err
	}
	if durable {
		if err := f.Sync(); err != nil {
			f.Close()
			return err
		}
	}
	return f.Close()
}

// Outer prints the manifest kept beside an encrypted archive. recipient is the public key it is locked with, or "".
func Outer(innerPath, archive, encryption, recipient string, stdout io.Writer) error {
	var inner Inner
	if err := readManifest(innerPath, &inner); err != nil {
		return err
	}
	sum, err := sha256File(archive)
	if err != nil {
		return err
	}
	paths := make([]string, 0, len(inner.Members))
	for n := range inner.Members {
		paths = append(paths, n)
	}
	sort.Strings(paths)
	outer := OuterManifest{
		Archive: filepath.Base(archive), ArchiveSHA256: sum, CAFingerprint: inner.CAFingerprint, Clients: inner.Clients,
		Content: inner.Content, Created: inner.Created, Encryption: encryption, Host: inner.Host, Paths: paths,
		Schema: inner.Schema, Sequence: inner.Sequence, ServerID: inner.ServerID, Stores: inner.Stores,
		Tool: inner.Tool, Version: inner.Version,
	}
	if recipient != "" {
		outer.Recipient = KeyFingerprint(recipient)
	}
	data, err := encode(&outer, true)
	if err != nil {
		return err
	}
	_, err = stdout.Write(data)
	return err
}

// ServerID is the ID of this server in the file at path, 32 hexadecimal digits. When the file is not there, it is
// made once: a random ID goes to a temporary file beside it, which is synced, then linked to its name, which fails
// when another writer made it first, so an ID is never replaced (H6). A file that is there but cannot be read, or
// holds no ID, is an error, never a reason to write a new one.
func ServerID(path string) (string, error) {
	for try := 0; try < 2; try++ {
		data, err := os.ReadFile(path)
		if err == nil {
			id := strings.TrimSpace(string(data))
			if !serverID.MatchString(id) {
				return "", refuse("%s does not hold a server ID; look at it by hand", path)
			}
			return id, nil
		}
		if !errors.Is(err, fs.ErrNotExist) {
			return "", refuse("the server ID cannot be read: %v", err)
		}
		if err := makeServerID(path); err != nil && !errors.Is(err, fs.ErrExist) {
			return "", refuse("the server ID cannot be written: %v", err)
		}
	}
	return "", refuse("the server ID cannot be read")
}

func makeServerID(path string) error {
	raw := make([]byte, 16)
	if _, err := rand.Read(raw); err != nil {
		return err
	}
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	temp, err := os.CreateTemp(dir, ".server-id.*")
	if err != nil {
		return err
	}
	name := temp.Name()
	defer os.Remove(name)
	if _, err := temp.WriteString(hex.EncodeToString(raw) + "\n"); err != nil {
		temp.Close()
		return err
	}
	if err := temp.Chmod(0o600); err != nil {
		temp.Close()
		return err
	}
	if err := temp.Sync(); err != nil {
		temp.Close()
		return err
	}
	if err := temp.Close(); err != nil {
		return err
	}
	if err := os.Link(name, path); err != nil {
		return err
	}
	// The new name is kept only once its folder is on the disk too.
	d, err := os.Open(dir)
	if err != nil {
		return err
	}
	defer d.Close()
	return d.Sync()
}

// nextSequence is one more than the highest sequence of the backups in dir. A manifest that cannot be read, or one of
// v1.0, which has none, counts as 0.
func nextSequence(dir string) (uint64, error) {
	backups, err := listBackups(dir)
	if err != nil {
		return 0, err
	}
	var high uint64
	for _, b := range backups {
		high = max(high, b.sequence)
	}
	return high + 1, nil
}

// holdsUnder reports whether a backup holds a member in the folder: users/ is the users' store, a user's file or the plans.
func holdsUnder[T any](members map[string]T, folder string) bool {
	for name := range members {
		if strings.HasPrefix(name, folder) {
			return true
		}
	}
	return false
}
