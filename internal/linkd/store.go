//go:build linux

package linkd

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"
)

var (
	tokenRE = regexp.MustCompile(`^[0-9a-f]{64}$`)
	fieldRE = regexp.MustCompile(`^[a-z][a-z0-9_]{0,31}$`)
	nameRE  = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._@+-]{0,127}$`)
)

// knownFields come first in a record, in this order; darban may add others after them.
var knownFields = []string{"name", "expires", "created", "downloads"}

// syncHook, when the tests set it, stands for the disk: a func(*os.File) error.
var syncHook atomic.Value

// syncFile makes a written record durable before it takes the place of the old one.
func syncFile(f *os.File) error {
	if hook, ok := syncHook.Load().(func(*os.File) error); ok {
		return hook(f)
	}
	return f.Sync()
}

func tokenHash(token string) string {
	sum := sha256.Sum256([]byte(token))
	return hex.EncodeToString(sum[:])
}

// linkMode is the mode of every file this service writes in the store folder: its group is the service's own, so darban
// (root) and the service read it, and no one else.
const linkMode = 0o640

// placeFile writes a file of this service in the store folder, in place of one another account may have left there: a
// file of root cannot be written over, but a folder this service may write in lets it be replaced. By one rename, so
// darban reads the file before or this one, whole, and never finds none.
func placeFile(path, text string) {
	temp := path + ".new"
	if err := syscall.Unlink(temp); err != nil && !errors.Is(err, fs.ErrNotExist) {
		return
	}
	if err := os.WriteFile(temp, []byte(text), linkMode); err != nil {
		syscall.Unlink(temp)
		return
	}
	if err := os.Rename(temp, path); err != nil {
		syscall.Unlink(temp)
	}
}

// record is one link's .meta file: the fields this service uses, and every other one in the order of the file.
type record struct {
	name                        string
	expires, created, downloads int64
	extra                       []field
}

type field struct{ key, value string }

// Store is the folder of the link files.
type Store struct {
	dir  string
	mu   sync.Mutex
	logf func(format string, args ...any)
}

func newStore(dir string, logf func(string, ...any)) *Store { return &Store{dir: dir, logf: logf} }

// locked runs fn while this process holds the lock of the link files. The connections of this service, and darban
// removing a link, take turns on them: without the file lock, a download could write back the record of a link
// that darban was removing at that moment. Only one goroutine waits in flock; the others wait on the mutex.
func (s *Store) locked(fn func() error) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	f, err := os.OpenFile(filepath.Join(s.dir, ".lock"), os.O_RDONLY|os.O_CREATE|syscall.O_NOFOLLOW, 0o660)
	if err != nil {
		return err
	}
	defer f.Close()
	for {
		err = syscall.Flock(int(f.Fd()), syscall.LOCK_EX)
		if !errors.Is(err, syscall.EINTR) {
			break
		}
	}
	if err != nil {
		return &fs.PathError{Op: "flock", Path: f.Name(), Err: err}
	}
	return fn()
}

func (s *Store) path(key, suffix string) string { return filepath.Join(s.dir, key+suffix) }

// pyInt reads a whole number the way Python's int() does for the values darban writes: blanks around it, and a sign,
// are allowed.
func pyInt(v string) (int64, bool) {
	n, err := strconv.ParseInt(strings.TrimSpace(v), 10, 64)
	return n, err == nil
}

// parseRecord reads a .meta file. A file that is not ASCII, or lacks a valid name or expiry, is no record. A key
// given twice keeps its first place and its last value.
func parseRecord(data []byte) (*record, bool) {
	for _, b := range data {
		if b > 0x7f {
			return nil, false
		}
	}
	text := strings.ReplaceAll(strings.ReplaceAll(string(data), "\r\n", "\n"), "\r", "\n")
	values := map[string]string{}
	var order []string
	for _, line := range strings.SplitAfter(text, "\n") {
		line = strings.TrimSuffix(line, "\n")
		key, value, ok := strings.Cut(line, "=")
		if !ok {
			continue
		}
		if _, seen := values[key]; !seen {
			order = append(order, key)
		}
		values[key] = value
	}
	r := &record{name: values["name"]}
	expires, has := values["expires"]
	var ok bool
	if r.expires, ok = pyInt(expires); !has || !ok {
		return nil, false
	}
	for _, f := range []struct {
		key string
		to  *int64
	}{{"created", &r.created}, {"downloads", &r.downloads}} {
		if v, has := values[f.key]; has {
			if *f.to, ok = pyInt(v); !ok {
				return nil, false
			}
		}
	}
	for _, key := range order {
		if !isKnown(key) {
			r.extra = append(r.extra, field{key, values[key]})
		}
	}
	return r, true
}

// offeredRE is the name a profile is offered under, as darban writes it in the field "file" of a record: Latin
// letters, digits, - and _, at most 40 characters (internal/ledger, Offered).
var offeredRE = regexp.MustCompile(`^[A-Za-z0-9_-]{1,40}$`)

// offered is the name, without .ovpn, the profile of the link is offered under: the field "file" darban wrote, or
// the client's ID, which is the name of a client made before v1.1 and of a link made before this field.
func (r *record) offered() string {
	for _, f := range r.extra {
		if f.key == "file" && offeredRE.MatchString(f.value) {
			return f.value
		}
	}
	return r.name
}

func isKnown(key string) bool {
	for _, k := range knownFields {
		if k == key {
			return true
		}
	}
	return false
}

func nowSeconds() float64 { return float64(time.Now().UnixNano()) / 1e9 }

// read returns the record of a link that still works, or nil: one that is gone, expired, or unreadable.
func (s *Store) read(key string) *record {
	data, err := os.ReadFile(s.path(key, ".meta"))
	if err != nil {
		return nil
	}
	r, ok := parseRecord(data)
	if !ok || !nameRE.MatchString(r.name) || float64(r.expires) <= nowSeconds() {
		return nil
	}
	return r
}

// encode writes the record back with every field it had: darban adds fields this version may not know, such as
// when a link was made by a clock NTP cannot move, and a download must not lose them.
func (r *record) encode() []byte {
	var b bytes.Buffer
	b.WriteString("name=" + r.name + "\n")
	b.WriteString("expires=" + strconv.FormatInt(r.expires, 10) + "\n")
	b.WriteString("created=" + strconv.FormatInt(r.created, 10) + "\n")
	b.WriteString("downloads=" + strconv.FormatInt(r.downloads, 10) + "\n")
	for _, f := range r.extra {
		if fieldRE.MatchString(f.key) && !strings.Contains(f.value, "\n") {
			b.WriteString(f.key + "=" + f.value + "\n")
		}
	}
	return b.Bytes()
}

// write puts the record in place through a temp file, fsync and one rename, so a reader meets the old record or the
// new one, never half of one. A temp file this call made and could not finish is removed.
func (s *Store) write(key string, r *record) error {
	temp := s.path(key, ".tmp")
	// One that a crash of darban left is root's, and cannot be written over.
	syscall.Unlink(temp)
	f, err := os.OpenFile(temp, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, linkMode)
	if err != nil {
		return err
	}
	_, err = f.Write(r.encode())
	if err == nil {
		err = syncFile(f)
	}
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err == nil {
		err = os.Rename(temp, s.path(key, ".meta"))
	}
	if err != nil {
		os.Remove(temp)
		return err
	}
	if dir, err := os.Open(s.dir); err == nil {
		dir.Sync()
		dir.Close()
	}
	return nil
}

func (s *Store) drop(key string) {
	for _, suffix := range []string{".meta", ".ovpn", ".tmp"} {
		os.Remove(s.path(key, suffix))
	}
}

// describe is an error without the path it names: paths of link files carry the hash of a token.
func describe(err error) string {
	var pe *fs.PathError
	if errors.As(err, &pe) {
		return pe.Err.Error()
	}
	var le *os.LinkError
	if errors.As(err, &le) {
		return le.Err.Error()
	}
	return err.Error()
}

// Find returns the record of a working link, or nil. A link whose files cannot be reached is no link: it is
// answered as gone, never with a closed connection.
func (s *Store) Find(token string) *record {
	var r *record
	if err := s.locked(func() error { r = s.read(tokenHash(token)); return nil }); err != nil {
		s.logf("link files not reachable, link refused: %s", describe(err))
		return nil
	}
	return r
}

// Take returns the name the profile of a link is offered under, and the profile, and counts the download. The link
// stays until the first connection. ok is false for a link that is gone, and for one whose files cannot be read or
// written, which is refused as gone.
func (s *Store) Take(token string) (name string, data []byte, ok bool) {
	key := tokenHash(token)
	err := s.locked(func() error {
		r := s.read(key)
		if r == nil {
			return nil
		}
		profile, err := os.ReadFile(s.path(key, ".ovpn"))
		if err != nil {
			return nil
		}
		r.downloads++
		// darban removes a link only under the same lock, so the record cannot go while this writes it. A record
		// that cannot be written all the same, on a full disk for one, refuses the download as gone.
		if err := s.write(key, r); err != nil {
			s.logf("link record not written, download refused: %s: %s", r.name, describe(err))
			return nil
		}
		name, data, ok = r.offered(), profile, true
		return nil
	})
	if err != nil {
		s.logf("link files not reachable, download refused: %s", describe(err))
		return "", nil, false
	}
	return name, data, ok
}

// entries lists the names in the store folder.
func (s *Store) entries() ([]string, error) {
	list, err := os.ReadDir(s.dir)
	if err != nil {
		return nil, err
	}
	names := make([]string, len(list))
	for i, e := range list {
		names[i] = e.Name()
	}
	return names, nil
}

// LeaveIfEmpty is true when no link is left, and then .serving is gone. darban writes a link, then reads .serving
// under the same lock: either this sees that link and stays, or .serving is gone and darban starts the service.
func (s *Store) LeaveIfEmpty(serving string) bool {
	leave := false
	err := s.locked(func() error {
		names, err := s.entries()
		if err != nil {
			return err
		}
		for _, entry := range names {
			if key, isMeta := strings.CutSuffix(entry, ".meta"); isMeta && s.read(key) != nil {
				return nil
			}
		}
		if err := os.Remove(serving); err != nil && !errors.Is(err, fs.ErrNotExist) {
			return err
		}
		leave = true
		return nil
	})
	return err == nil && leave
}

// Purge removes what has expired and returns how many links remain.
func (s *Store) Purge() (int, error) {
	remaining := 0
	err := s.locked(func() error {
		names, err := s.entries()
		if err != nil {
			return err
		}
		now := time.Now()
		for _, entry := range names {
			if strings.HasSuffix(entry, ".ovpn") || strings.HasSuffix(entry, ".tmp") {
				// A link is written profile first, so a profile with no record for a while is left over.
				base := entry[:strings.LastIndexByte(entry, '.')]
				if _, err := os.Stat(s.path(base, ".meta")); err == nil {
					continue
				}
				path := filepath.Join(s.dir, entry)
				if info, err := os.Stat(path); err == nil && now.Sub(info.ModTime()) > time.Minute {
					os.Remove(path)
				}
				continue
			}
			key, isMeta := strings.CutSuffix(entry, ".meta")
			if !isMeta {
				continue
			}
			if s.read(key) != nil {
				remaining++
			} else {
				s.drop(key)
			}
		}
		return nil
	})
	return remaining, err
}
