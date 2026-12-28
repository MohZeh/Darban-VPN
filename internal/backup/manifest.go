package backup

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"regexp"

	"github.com/MohZeh/Darban-VPN/v2/internal/identity"
	"github.com/MohZeh/Darban-VPN/v2/internal/programs"
	"github.com/MohZeh/Darban-VPN/v2/internal/strictjson"
	"github.com/MohZeh/Darban-VPN/v2/internal/usage"
	"github.com/MohZeh/Darban-VPN/v2/internal/users"
)

// Clients are the counts of the CA database when the backup was made.
type Clients struct {
	Revoked int `json:"revoked"`
	Valid   int `json:"valid"`
}

// Member is what the inner manifest records of one member.
type Member struct {
	SHA256 string `json:"sha256"`
	Size   int64  `json:"size"`
}

// Stores are the versions of the stores a backup holds besides the CA, the server files and the settings. 0, or no
// key, is a store the backup does not hold; a version this one does not know refuses the backup, since it would not
// restore what that backup holds.
//
//   - identity: the identity directory, darban/identity, of identity.FormatVersion.
//   - users: the users and the plans, users/<ID>.json and users/plans.json, of users.FormatVersion.
//   - programs: the programs, darban/programs, of programs.FormatVersion (#134). Left out when the backup holds none, so
//     a backup without them reads as one of before.
//   - usage: what the users have used, usage/<ID>.json, of usage.FormatVersion (G21). Left out when the backup holds none.
type Stores struct {
	Identity int `json:"identity"`
	Users    int `json:"users"`
	Programs int `json:"programs,omitempty"`
	Usage    int `json:"usage,omitempty"`
}

// Inner is manifest.json, the first member of an archive. The fields are those of v1.0's lib/backup.py, which every
// backup has, and, from v2.0, server_id, sequence and stores, which a backup of v1.0 lacks.
type Inner struct {
	// CAFingerprint is the SHA-256 of the DER of the first certificate of pki/ca.crt, as lowercase hex.
	CAFingerprint string  `json:"ca_fingerprint"`
	Clients       Clients `json:"clients"`
	// Content is the SHA-256 of the lines "<member> <sha256>\n" of every member but the usage of the users, sorted: equal when
	// nothing changed that is worth another backup.
	Content string            `json:"content"`
	Created string            `json:"created"`
	Host    string            `json:"host"`
	Members map[string]Member `json:"members"`
	Schema  int               `json:"schema"`
	// Sequence is one more than the highest of the backups beside it when it was made: their order, whatever the
	// clock said (F-M09).
	Sequence uint64 `json:"sequence,omitempty"`
	// ServerID is the ID of the server that made it, 32 hexadecimal digits, made once (see ServerID).
	ServerID string  `json:"server_id,omitempty"`
	Stores   *Stores `json:"stores,omitempty"`
	Tool     string  `json:"tool"`
	Version  string  `json:"version"`
}

// OuterManifest is the manifest beside an encrypted archive, readable without the key: the inner manifest without its
// members, with their paths, and the name, checksum and lock of the archive.
type OuterManifest struct {
	Archive       string   `json:"archive"`
	ArchiveSHA256 string   `json:"archive_sha256"`
	CAFingerprint string   `json:"ca_fingerprint"`
	Clients       Clients  `json:"clients"`
	Content       string   `json:"content"`
	Created       string   `json:"created"`
	Encryption    string   `json:"encryption"`
	Host          string   `json:"host"`
	Paths         []string `json:"paths"`
	// Recipient is the fingerprint (KeyFingerprint) of the public key the archive is locked with; "" for a passphrase, and
	// for a backup made before this was written.
	Recipient string  `json:"recipient,omitempty"`
	Schema    int     `json:"schema"`
	Sequence  uint64  `json:"sequence,omitempty"`
	ServerID  string  `json:"server_id,omitempty"`
	Stores    *Stores `json:"stores,omitempty"`
	Tool      string  `json:"tool"`
	Version   string  `json:"version"`
}

var (
	hexDigest = regexp.MustCompile(`^[0-9a-f]{64}$`)
	serverID  = regexp.MustCompile(`^[0-9a-f]{32}$`)
)

// Validate is called by strictjson on the manifest it decoded, so what was checked is what is used.
func (m *Inner) Validate() error {
	if m.Schema != Schema || m.Members == nil {
		return refuse("manifest.json has a schema this version does not know")
	}
	if m.ServerID != "" && !serverID.MatchString(m.ServerID) {
		return refuse("manifest.json has a server ID that is not 32 hexadecimal digits")
	}
	if m.CAFingerprint != "" && !hexDigest.MatchString(m.CAFingerprint) {
		return refuse("manifest.json has a CA fingerprint that is not a SHA-256")
	}
	if err := m.Stores.check(); err != nil {
		return err
	}
	for member, listed := range m.Members {
		if !hexDigest.MatchString(listed.SHA256) || listed.Size < 0 {
			return refuse("manifest.json has no valid checksum for %s", safe(member))
		}
	}
	return nil
}

func (s *Stores) check() error {
	if s == nil {
		return nil
	}
	if s.Identity != 0 && s.Identity != identity.FormatVersion {
		return refuse("the backup holds an identity directory of version %d, which this version cannot restore", s.Identity)
	}
	if s.Users != 0 && s.Users != users.FormatVersion {
		return refuse("the backup holds users of version %d, which this version cannot restore", s.Users)
	}
	if s.Programs != 0 && s.Programs != programs.FormatVersion {
		return refuse("the backup holds programs of version %d, which this version cannot restore", s.Programs)
	}
	if s.Usage != 0 && s.Usage != usage.FormatVersion {
		return refuse("the backup holds the usage of the users at version %d, which this version cannot restore", s.Usage)
	}
	return nil
}

// readManifest decodes a manifest in a file strictly into v. A manifest lists every member, so it may be larger than
// strictjson.Read takes: up to MaxManifest, the size Pack and Check allow it.
func readManifest(path string, v any) error {
	f, err := os.Open(path)
	if err != nil {
		return err
	}
	defer f.Close()
	data, err := io.ReadAll(io.LimitReader(f, MaxManifest+1))
	if err != nil {
		return err
	}
	if len(data) > MaxManifest {
		return fmt.Errorf("%s is larger than %d bytes", path, MaxManifest)
	}
	return strictjson.Decode(data, v)
}

// readOuter is the outer manifest in a file, decoded strictly.
func readOuter(path string) (*OuterManifest, error) {
	var m OuterManifest
	if err := readManifest(path, &m); err != nil {
		return nil, err
	}
	if m.Schema != Schema {
		return nil, fmt.Errorf("%s has a schema this version does not know", path)
	}
	return &m, nil
}

// encode is a manifest as lib/backup.py wrote one: indented by one space, the keys in order, and a final newline
// only when asked.
func encode(v any, newline bool) ([]byte, error) {
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	enc.SetIndent("", " ")
	if err := enc.Encode(v); err != nil {
		return nil, err
	}
	data := buf.Bytes()
	if !newline {
		data = bytes.TrimSuffix(data, []byte("\n"))
	}
	return data, nil
}

func sha256Hex(data []byte) string {
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:])
}

func sha256File(path string) (string, error) {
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

// safe is a name from an archive as it may be said: quoted, with anything that is not printable escaped.
func safe(s string) string {
	if len(s) > 200 {
		s = s[:200] + "..."
	}
	return fmt.Sprintf("'%s'", bytes.Trim([]byte(fmt.Sprintf("%q", s)), `"`))
}
