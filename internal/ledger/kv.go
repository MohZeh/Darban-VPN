package ledger

import (
	"bytes"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"unicode/utf8"
)

// MaxFile is the largest record this reads. A record is a few hundred bytes; a bigger file is not one.
const MaxFile = 64 * 1024

// ErrDamaged marks a record that exists but cannot be read as one. Nothing is ever written over it.
var ErrDamaged = errors.New("damaged")

// ErrUnsynced marks a write that is in place, and whose folder could not be synced after it: every reader sees the new
// file now, and a power cut may still bring back the old one. So it is not known what stays. Any other error of a write
// means that the old file is there as it was.
var ErrUnsynced = errors.New("written, but not confirmed by the disk")

// field is one line of a record: key=value.
type field struct{ key, value string }

// keyText is a key: lower case only, so two keys that differ only in case can never both be read (H2).
var keyText = regexp.MustCompile(`^[a-z][a-z0-9_]{0,63}$`)

// damaged is the error of a record that cannot be read.
func damaged(path, why string, args ...any) error {
	return fmt.Errorf("%w: %s: %s", ErrDamaged, path, fmt.Sprintf(why, args...))
}

// parse reads the key=value lines every record of the manager is written in: one "key=value" a line, each line
// ended by a line break, the value everything after the first "=". A key given twice keeps its first place and its
// last value, as the readers in Bash did. Anything else is damage: no "=", a key that is not lower case, a byte
// that is not UTF-8 or is NUL or a carriage return, a last line without its line break (a write cut short), or an
// empty file, which no writer of the manager ever leaves.
func parse(path string, data []byte) ([]field, error) {
	if len(data) == 0 {
		return nil, damaged(path, "the file is empty")
	}
	if len(data) > MaxFile {
		return nil, damaged(path, "larger than %d bytes", MaxFile)
	}
	if !utf8.Valid(data) || bytes.ContainsAny(data, "\x00\r") {
		return nil, damaged(path, "not text")
	}
	if data[len(data)-1] != '\n' {
		return nil, damaged(path, "the last line is cut short")
	}
	var fields []field
	at := map[string]int{}
	for n, line := range bytes.Split(data[:len(data)-1], []byte("\n")) {
		key, value, ok := bytes.Cut(line, []byte("="))
		if !ok || !keyText.Match(key) {
			return nil, damaged(path, "line %d is not key=value", n+1)
		}
		if i, seen := at[string(key)]; seen {
			fields[i].value = string(value)
			continue
		}
		at[string(key)] = len(fields)
		fields = append(fields, field{string(key), string(value)})
	}
	return fields, nil
}

// format writes fields back in the same shape. A key or value that parse would not read back is refused.
func format(fields []field) ([]byte, error) {
	var b bytes.Buffer
	seen := map[string]bool{}
	for _, f := range fields {
		if !keyText.MatchString(f.key) || seen[f.key] {
			return nil, fmt.Errorf("the key %q cannot be written", f.key)
		}
		if !utf8.ValidString(f.value) || bytes.ContainsAny([]byte(f.value), "\x00\r\n") {
			return nil, fmt.Errorf("the value of %s cannot be written", f.key)
		}
		seen[f.key] = true
		b.WriteString(f.key)
		b.WriteByte('=')
		b.WriteString(f.value)
		b.WriteByte('\n')
	}
	if b.Len() == 0 || b.Len() > MaxFile {
		return nil, errors.New("a record must hold something, and be small")
	}
	return b.Bytes(), nil
}

// read reads the record at path. A record that is not there gives no fields and no error, so the caller may make a
// new one. One that is there but cannot be read, for whatever reason, gives an error, and the caller must stop.
func read(path string) (fields []field, exists bool, err error) {
	data, exists, err := ReadFile(path, MaxFile)
	if !exists || err != nil {
		return nil, exists, err
	}
	fields, err = parse(path, data)
	return fields, true, err
}

// ReadFile is the read of every store built on this layer, whatever its format. A file that is not there gives no
// bytes and no error, so the caller may make a new one. One that is there but is not a regular file, is larger than
// most, or cannot be read gives an error wrapping ErrDamaged, and the caller must stop without writing.
func ReadFile(path string, most int64) (data []byte, exists bool, err error) {
	info, err := os.Lstat(path)
	if errors.Is(err, fs.ErrNotExist) {
		return nil, false, nil
	}
	if err != nil {
		return nil, true, damaged(path, "%v", err)
	}
	if !info.Mode().IsRegular() {
		return nil, true, damaged(path, "not a regular file")
	}
	if info.Size() > most {
		return nil, true, damaged(path, "larger than %d bytes", most)
	}
	data, err = os.ReadFile(path)
	if err != nil {
		return nil, true, damaged(path, "%v", err)
	}
	if int64(len(data)) > most {
		return nil, true, damaged(path, "larger than %d bytes", most)
	}
	return data, true, nil
}

// Damaged is the error of a file of a store at path that cannot be read as one: it wraps ErrDamaged.
func Damaged(path, why string, args ...any) error { return damaged(path, why, args...) }

// Write is the write of every store built on this layer: see write. An error that wraps ErrUnsynced came after the new
// file was put in place.
func Write(path string, data []byte) error { return write(path, data) }

// WriteMany is Write without the sync of the folder, for a store that writes many files of one folder at once and
// then calls SyncDir once.
func WriteMany(path string, data []byte) error { return writeFile(path, data) }

// SyncDir syncs a folder, after WriteMany wrote files in it, or one was removed. Its error wraps ErrUnsynced.
func SyncDir(dir string) error { return syncDir(dir) }

// write puts data at path the one safe way (H6): a temporary file beside it, written and synced, renamed over it,
// and the folder synced, so after a crash the path holds either the old record or the new one, whole.
func write(path string, data []byte) error {
	if err := writeFile(path, data); err != nil {
		return err
	}
	return syncDir(filepath.Dir(path))
}

// writeFile is write without the sync of the folder, for a caller that writes many records and syncs it once.
func writeFile(path string, data []byte) error {
	dir, base := filepath.Split(path)
	if dir == "" {
		dir = "."
	}
	temp, err := os.CreateTemp(dir, "."+base+".")
	if err != nil {
		return err
	}
	name := temp.Name()
	ok := false
	defer func() {
		if !ok {
			temp.Close()
			os.Remove(name)
		}
	}()
	if err := temp.Chmod(0o600); err != nil {
		return err
	}
	if _, err := temp.Write(data); err != nil {
		return err
	}
	if err := temp.Sync(); err != nil {
		return err
	}
	if err := temp.Close(); err != nil {
		return err
	}
	if err := os.Rename(name, path); err != nil {
		return err
	}
	ok = true
	return nil
}

func syncDir(dir string) error {
	if err := syncFolder(dir); err != nil {
		return fmt.Errorf("%w: %v", ErrUnsynced, err)
	}
	return nil
}

// syncFolder is the sync itself. A test gives its own, with SyncForTests.
var syncFolder = func(dir string) error {
	d, err := os.Open(dir)
	if err != nil {
		return err
	}
	defer d.Close()
	return d.Sync()
}

// SyncForTests has fn stand for the sync of every folder, until the function it returns is called.
func SyncForTests(fn func(dir string) error) (restore func()) {
	saved := syncFolder
	syncFolder = fn
	return func() { syncFolder = saved }
}
