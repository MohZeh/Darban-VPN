package api

import (
	"bytes"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	v1 "github.com/MohZeh/Darban-VPN/v2/api/v1"
	"github.com/MohZeh/Darban-VPN/v2/internal/identity"
	"github.com/MohZeh/Darban-VPN/v2/internal/jobs"
	"github.com/MohZeh/Darban-VPN/v2/internal/ledger"
	"github.com/MohZeh/Darban-VPN/v2/internal/strictjson"
)

// DefaultUploads is the folder of the opened backup that is being uploaded for a restore (G18, part 2). It is in memory
// (/run) and root's alone, since an opened backup holds the CA key in the clear, and a reboot leaves none. Its files are on
// the disk only while darban checks or restores it: a preview opens them for some moments in /var/lib/darban/.drill.*, a
// folder of root's that it removes, and that darban sweep deletes after an hour if the preview was killed.
const DefaultUploads = "/run/darban-restore"

// UploadsFile is the name, in that folder, of what is known of the upload: there is one on the whole server. Its bytes
// are beside it: <upload>.part while parts come, and <restore>.tar once they are complete. darban sweep deletes them by
// these names and the times below (lib/darban/restore.sh), and a restore job its own at its end.
const UploadsFile = "upload.json"

const (
	uploadsVersion = 1
	// UploadIdle is how long an upload waits for its next part, and UploadLife how long a complete one waits for the
	// restore.
	UploadIdle = 15 * time.Minute
	UploadLife = time.Hour
	// uploadMargin is what must stay free beside the upload: /run is shared with the whole system.
	uploadMargin   = 8 << 20
	maxUploadsFile = 64 << 10
)

// upload is the one upload. Restore and SHA256 are set once it is complete.
type upload struct {
	ID       string `json:"id"`
	Person   string `json:"person"`
	Size     int64  `json:"size"`
	Received int64  `json:"received"`
	Expires  int64  `json:"expires"`
	Restore  string `json:"restore,omitempty"`
	SHA256   string `json:"sha256,omitempty"`
}

type uploadsFile struct {
	Version int     `json:"version"`
	Upload  *upload `json:"upload"`
}

// Validate is called by strictjson on the file it decoded.
func (f *uploadsFile) Validate() error {
	if f.Version != uploadsVersion {
		return fmt.Errorf("the upload has version %d, which this version does not know", f.Version)
	}
	// The file is written with an upload, never without: one that lacks it is not an empty store (H6).
	u := f.Upload
	if u == nil {
		return errors.New("no upload")
	}
	if !hexID.MatchString(u.ID) || u.Person == "" || u.Size < 1 || u.Size > v1.MaxUpload || u.Received < 1 ||
		u.Received > u.Size || u.Expires < 1 || (u.Restore == "") != (u.SHA256 == "") {
		return errors.New("the upload is not valid")
	}
	if u.Restore != "" && (!hexID.MatchString(u.Restore) || !hmacHex.MatchString(u.SHA256) || u.Received != u.Size) {
		return errors.New("the complete upload is not valid")
	}
	return nil
}

// file is the name of the upload's bytes.
func (u *upload) file() string {
	if u.Restore != "" {
		return u.Restore + ".tar"
	}
	return u.ID + ".part"
}

// changeUpload runs fn on the store under its lock, and saves it when fn says it changed something. An upload past its
// time, or whose bytes are gone (a restore job used them), is none. The lock is held while one part is written or the
// whole is read once, with no other taken under it.
func (s *Service) changeUpload(dir string, fn func(f *uploadsFile) (bool, error)) error {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	path := filepath.Join(dir, UploadsFile)
	unlock, err := lock(path + ".lock")
	if err != nil {
		return err
	}
	defer unlock()
	f := &uploadsFile{Version: uploadsVersion}
	data, exists, err := ledger.ReadFile(path, maxUploadsFile)
	if err != nil {
		return err
	}
	if exists {
		// Decoded from nothing: a key the file lacks must not read as the start of a new file (H6).
		f = &uploadsFile{}
		if err := strictjson.Decode(data, f); err != nil {
			return ledger.Damaged(path, "%v", err)
		}
	}
	if u := f.Upload; u != nil {
		if _, err := os.Lstat(filepath.Join(dir, u.file())); err != nil || u.Expires <= s.now().Unix() {
			f.Upload = nil
		}
	}
	changed, err := fn(f)
	if err != nil || !changed {
		return err
	}
	out, err := json.Marshal(f)
	if err != nil {
		return err
	}
	return ledger.Write(path, append(out, '\n'))
}

// uploadFiles are the files of the bytes of every upload in dir, one at a time but for what a stop left, and how many
// bytes they hold.
func uploadFiles(dir string) (files []string, size int64, err error) {
	for _, pattern := range []string{"*.part", "*.tar"} {
		names, err := filepath.Glob(filepath.Join(dir, pattern))
		if err != nil {
			return nil, 0, err
		}
		for _, name := range names {
			info, err := os.Lstat(name)
			if errors.Is(err, os.ErrNotExist) {
				continue
			}
			if err != nil {
				return nil, 0, err
			}
			files, size = append(files, name), size+info.Size()
		}
	}
	return files, size, nil
}

func newHexID() (string, error) {
	raw := make([]byte, 16)
	if _, err := rand.Read(raw); err != nil {
		return "", err
	}
	return hex.EncodeToString(raw), nil
}

var errNoUpload = fmt.Errorf("%w: no upload is here with this ID, or its time has ended", identity.ErrNotFound)

// receive takes one part of person's upload. A part that came before and whose answer was lost is taken again without a
// change, when it is the last one and has the same bytes; any other that does not start where the next one does is a
// conflict. The bytes are written before the state that counts them, so a stop between the two loses that part only. A
// first part begins a new upload, which takes the place of person's earlier one: the bytes of that one go last, once the
// new one is in the state, so a new one that is refused, or fails, leaves it whole.
func (s *Service) receive(dir, person string, p *v1.UploadPartParams) (*v1.UploadPart, error) {
	n := int64(len(p.Data))
	switch {
	case p.Size < 1 || p.Size > v1.MaxUpload:
		return nil, fmt.Errorf("%w: an upload is from 1 byte to %d MiB; a larger backup is restored over SSH: sudo darban restore",
			identity.ErrInvalid, v1.MaxUpload>>20)
	case n < 1 || n > v1.UploadPartSize:
		return nil, fmt.Errorf("%w: a part is from 1 byte to %d KiB", identity.ErrInvalid, v1.UploadPartSize>>10)
	case p.Offset < 0 || p.Offset > p.Size-n:
		return nil, fmt.Errorf("%w: the part is not within the size", identity.ErrInvalid)
	case p.Upload == "" && p.Offset != 0:
		return nil, fmt.Errorf("%w: a part after the first names its upload", identity.ErrInvalid)
	case p.Offset == 0 && (bytes.HasPrefix(p.Data, []byte("age-encryption.org/")) || bytes.HasPrefix(p.Data, []byte("-----BEGIN AGE"))):
		return nil, fmt.Errorf("%w: the backup is still locked: open it on your computer first, and upload the .tar", identity.ErrInvalid)
	}
	var out *v1.UploadPart
	var old []string
	var fresh string
	err := s.changeUpload(dir, func(f *uploadsFile) (bool, error) {
		u := f.Upload
		if p.Upload == "" {
			if u != nil && u.Person != person {
				return false, &limited{fmt.Errorf("%w: another person is uploading a backup", jobs.ErrBusy), u.Expires}
			}
			files, held, err := uploadFiles(dir)
			if err != nil {
				return false, err
			}
			free, err := freeSpace(dir)
			if err != nil {
				return false, err
			}
			if free+held < p.Size+uploadMargin {
				return false, fmt.Errorf("%w: there is no room in the memory of the server for the upload: restore it over SSH: sudo darban restore",
					ErrUnavailable)
			}
			id, err := newHexID()
			if err != nil {
				return false, err
			}
			u = &upload{ID: id, Person: person, Size: p.Size}
			f.Upload, old, fresh = u, files, filepath.Join(dir, u.file())
		} else if u == nil || u.ID != p.Upload || u.Person != person {
			return false, errNoUpload
		}
		path := filepath.Join(dir, u.file())
		switch {
		case u.Restore != "":
			return false, fmt.Errorf("%w: the upload is complete", ErrConflict)
		case p.Size != u.Size:
			return false, fmt.Errorf("%w: the size is not the one the upload began with", ErrConflict)
		case p.Offset == u.Received:
		case p.Offset+n == u.Received && sameBytes(path, p.Offset, p.Data):
			out = &v1.UploadPart{Upload: u.ID, Received: u.Received, Expires: u.Expires}
			return false, nil
		default:
			return false, fmt.Errorf("%w: the next part starts at %d", ErrConflict, u.Received)
		}
		if err := writePart(path, p.Offset, p.Data); err != nil {
			if errors.Is(err, syscall.ENOSPC) {
				return false, fmt.Errorf("%w: there is no room left in the memory of the server for the upload", ErrUnavailable)
			}
			return false, err
		}
		u.Received, u.Expires = u.Received+n, s.now().Add(UploadIdle).Unix()
		out = &v1.UploadPart{Upload: u.ID, Received: u.Received, Expires: u.Expires}
		return true, nil
	})
	// No other request names these files: the state has the new upload only, or never had it. What cannot be deleted now
	// is deleted by the next first part, or by darban sweep.
	if err != nil && !errors.Is(err, ledger.ErrUnsynced) {
		old = nil
		if fresh != "" {
			old = []string{fresh}
		}
	}
	for _, name := range old {
		_ = os.Remove(name)
	}
	return out, uploadFault(err)
}

func writePart(path string, offset int64, data []byte) error {
	f, err := os.OpenFile(path, os.O_CREATE|os.O_WRONLY, 0o600)
	if err != nil {
		return err
	}
	if _, err := f.WriteAt(data, offset); err != nil {
		f.Close()
		return err
	}
	return f.Close()
}

func sameBytes(path string, offset int64, data []byte) bool {
	f, err := os.Open(path)
	if err != nil {
		return false
	}
	defer f.Close()
	got := make([]byte, len(data))
	_, err = f.ReadAt(got, offset)
	return (err == nil || errors.Is(err, io.EOF)) && bytes.Equal(got, data)
}

// complete ends person's upload, once every byte of it is here and the whole is the file it was made of, and gives the ID
// its restore is asked for with. Asked again, it gives the same one.
func (s *Service) complete(dir, person string, p *v1.RestoreUploadParams) (string, error) {
	if !hmacHex.MatchString(p.SHA256) {
		return "", fmt.Errorf("%w: sha256 is 64 hexadecimal digits, in lower case", identity.ErrInvalid)
	}
	var id string
	err := s.changeUpload(dir, func(f *uploadsFile) (bool, error) {
		u := f.Upload
		switch {
		case u == nil || u.ID != p.Upload || u.Person != person:
			return false, errNoUpload
		case p.Size != u.Size:
			return false, fmt.Errorf("%w: the size is not the one the upload began with", ErrConflict)
		case u.Received != u.Size:
			return false, fmt.Errorf("%w: the upload is not complete: the next part starts at %d", ErrConflict, u.Received)
		}
		path := filepath.Join(dir, u.file())
		sum := u.SHA256
		if u.Restore == "" {
			var err error
			if sum, err = fileSum(path); err != nil {
				return false, err
			}
		}
		if sum != p.SHA256 {
			return false, fmt.Errorf("%w: the file that arrived is not the one with this sha256: upload it again", ErrConflict)
		}
		if id = u.Restore; id != "" {
			return false, nil
		}
		var err error
		if id, err = newHexID(); err != nil {
			return false, err
		}
		u.Restore, u.SHA256, u.Expires = id, sum, s.now().Add(UploadLife).Unix()
		to := filepath.Join(dir, u.file())
		if err := os.Rename(path, to); err != nil {
			return false, err
		}
		// darban sweep counts its time from here.
		return true, os.Chtimes(to, time.Time{}, s.now())
	})
	return id, uploadFault(err)
}

func fileSum(path string) (string, error) {
	f, err := os.Open(path)
	if err != nil {
		return "", err
	}
	defer f.Close()
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return "", err
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}

// uploaded reports whether the complete upload restore is person's, and still here.
func (s *Service) uploaded(dir, person, restore string) error {
	return uploadFault(s.changeUpload(dir, func(f *uploadsFile) (bool, error) {
		if u := f.Upload; u == nil || u.Restore == "" || u.Restore != restore || u.Person != person {
			return false, errNoUpload
		}
		return false, nil
	}))
}

// uploadFault is an error of the store as the interface says it: a fault of the folder is the core's, and names no file.
func uploadFault(err error) error {
	var lim *limited
	if err == nil || errors.As(err, &lim) || errors.Is(err, identity.ErrNotFound) || errors.Is(err, identity.ErrInvalid) ||
		errors.Is(err, ErrConflict) || errors.Is(err, ErrUnavailable) || errors.Is(err, ledger.ErrUnsynced) {
		return err
	}
	return fmt.Errorf("%w: the folder of the uploads cannot be used", ErrInternal)
}

// fingerprintHex is a SHA-256 fingerprint as a person types it, as 64 lowercase hexadecimal digits.
func fingerprintHex(text string) (string, error) {
	v := strings.ToLower(strings.TrimSpace(text))
	v = strings.ReplaceAll(strings.TrimPrefix(v, "sha256:"), ":", "")
	if !hmacHex.MatchString(v) {
		return "", fmt.Errorf("%w: the CA fingerprint is 64 hexadecimal digits, with or without colons", identity.ErrInvalid)
	}
	return v, nil
}
