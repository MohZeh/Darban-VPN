package api

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"time"

	"github.com/MohZeh/Darban-VPN/v2/internal/identity"
	"github.com/MohZeh/Darban-VPN/v2/internal/ledger"
	"github.com/MohZeh/Darban-VPN/v2/internal/strictjson"
)

// DownloadsFile is the name, in Dir, of the downloads open now: which backup each is of, as it was when the download
// was given, whose it is and until when. It holds a hash of each ID, never the ID. The bytes are read from the backup
// itself for each part, so there is no copy to leave behind.
const DownloadsFile = "downloads.json"

const (
	downloadsVersion = 1
	// DownloadLife is how long a download ID is served.
	DownloadLife = 10 * time.Minute
	// maxDownloads is the most open at once, and maxOwnDownloads of one person: a new one takes the place of their oldest.
	maxDownloads     = 64
	maxOwnDownloads  = 4
	maxDownloadsFile = 1 << 20
)

type grant struct {
	Hash    string `json:"hash"`
	Person  string `json:"person"`
	Archive string `json:"archive"`
	Size    int64  `json:"size"`
	// Modified is the archive's modification time, in nanoseconds: with the size, it tells that the file is still the one
	// whose checksum was compared when the download was given.
	Modified int64 `json:"modified"`
	Expires  int64 `json:"expires"`
}

type downloadsFile struct {
	Version   int     `json:"version"`
	Downloads []grant `json:"downloads"`
}

// Validate is called by strictjson on the file it decoded.
func (f *downloadsFile) Validate() error {
	if f.Version != downloadsVersion {
		return fmt.Errorf("the downloads have version %d, which this version does not know", f.Version)
	}
	if f.Downloads == nil || len(f.Downloads) > maxDownloads {
		return errors.New("no list of downloads, or too long a one")
	}
	seen := map[string]bool{}
	for i, g := range f.Downloads {
		if !hmacHex.MatchString(g.Hash) || seen[g.Hash] || g.Person == "" || g.Archive == "" || g.Size < 1 || g.Expires < 1 {
			return fmt.Errorf("download %d is not valid", i+1)
		}
		seen[g.Hash] = true
	}
	return nil
}

func downloadHash(id string) string {
	sum := sha256.Sum256([]byte(id))
	return hex.EncodeToString(sum[:])
}

// changeDownloads runs fn on the store under its lock, with those past their time gone, and saves it when fn says it
// changed something. The lock is held for one read and one write, with no other taken under it.
func (s *Service) changeDownloads(fn func(f *downloadsFile) (bool, error)) error {
	if err := os.MkdirAll(s.Dir, 0o700); err != nil {
		return err
	}
	path := filepath.Join(s.Dir, DownloadsFile)
	unlock, err := lock(path + ".lock")
	if err != nil {
		return err
	}
	defer unlock()
	f := &downloadsFile{Version: downloadsVersion, Downloads: []grant{}}
	data, exists, err := ledger.ReadFile(path, maxDownloadsFile)
	if err != nil {
		return err
	}
	if exists {
		// Decoded from nothing: a key the file lacks must not read as the start of a new file (H6).
		f = &downloadsFile{}
		if err := strictjson.Decode(data, f); err != nil {
			return ledger.Damaged(path, "%v", err)
		}
	}
	now := s.now().Unix()
	f.Downloads = slices.DeleteFunc(f.Downloads, func(g grant) bool { return g.Expires <= now })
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

// openDownload gives a new download ID for g, which names everything but the ID and the time.
func (s *Service) openDownload(g grant) (string, int64, error) {
	raw := make([]byte, 16)
	if _, err := rand.Read(raw); err != nil {
		return "", 0, err
	}
	id := hex.EncodeToString(raw)
	g.Hash, g.Expires = downloadHash(id), s.now().Add(DownloadLife).Unix()
	err := s.changeDownloads(func(f *downloadsFile) (bool, error) {
		own := 0
		for _, o := range f.Downloads {
			if o.Person == g.Person {
				own++
			}
		}
		// The oldest are first: each is added at the end.
		f.Downloads = slices.DeleteFunc(f.Downloads, func(o grant) bool {
			if o.Person == g.Person && own >= maxOwnDownloads {
				own--
				return true
			}
			return false
		})
		if len(f.Downloads) >= maxDownloads {
			return false, fmt.Errorf("%w: %d downloads are open; ask again in a few minutes", ErrUnavailable, maxDownloads)
		}
		f.Downloads = append(f.Downloads, g)
		return true, nil
	})
	return id, g.Expires, err
}

// download is the open download id of person; any other, or one past its time, is not_found.
func (s *Service) download(id, person string) (grant, error) {
	var found grant
	err := s.changeDownloads(func(f *downloadsFile) (bool, error) {
		hash := downloadHash(id)
		for _, g := range f.Downloads {
			if g.Hash == hash && g.Person == person {
				found = g
				return false, nil
			}
		}
		return false, fmt.Errorf("%w: no download is open with this ID, or its time has ended", identity.ErrNotFound)
	})
	return found, err
}
