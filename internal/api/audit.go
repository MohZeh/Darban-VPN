package api

import (
	"bytes"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"syscall"

	v1 "github.com/MohZeh/Darban-VPN/v2/api/v1"
	"github.com/MohZeh/Darban-VPN/v2/internal/identity"
	"github.com/MohZeh/Darban-VPN/v2/internal/ledger"
	"github.com/MohZeh/Darban-VPN/v2/internal/strictjson"
)

// The audit, in Dir: every request, one JSON line each (v1.AuditEntry), appended under its lock. When audit.jsonl
// passes AuditRotate it becomes audit.1.jsonl, replacing the one before, so the audit keeps between one and two
// files of it. An entry holds who asked, how, the verb, its target, the result and the time: never a token, a link,
// a password or the params.
const (
	AuditFile   = "audit.jsonl"
	AuditOld    = "audit.1.jsonl"
	AuditRotate = 4 << 20
)

// The pages of audit.list.
const (
	defaultPerPage = 50
	maxPerPage     = 200
)

func (s *Service) auditPath(name string) string { return filepath.Join(s.Dir, name) }

// audit appends one entry, with a new ID.
func (s *Service) audit(e v1.AuditEntry) error {
	raw := make([]byte, 16)
	if _, err := rand.Read(raw); err != nil {
		return err
	}
	e.ID = hex.EncodeToString(raw)
	line, err := json.Marshal(e)
	if err != nil {
		return err
	}
	if err := os.MkdirAll(s.Dir, 0o700); err != nil {
		return err
	}
	unlock, err := lock(s.auditPath(AuditFile) + ".lock")
	if err != nil {
		return err
	}
	defer unlock()
	if info, err := os.Stat(s.auditPath(AuditFile)); err == nil && info.Size() >= AuditRotate {
		if err := os.Rename(s.auditPath(AuditFile), s.auditPath(AuditOld)); err != nil {
			return err
		}
	}
	f, err := os.OpenFile(s.auditPath(AuditFile), os.O_APPEND|os.O_CREATE|os.O_RDWR|syscall.O_NOFOLLOW, 0o600)
	if err != nil {
		return err
	}
	if err := trimTorn(f); err != nil {
		f.Close()
		return err
	}
	if _, err := f.Write(append(line, '\n')); err != nil {
		f.Close()
		return err
	}
	if err := f.Sync(); err != nil {
		f.Close()
		return err
	}
	return f.Close()
}

// trimTorn cuts off the end of the audit a line that a process stopped in the middle of writing, so the next entry
// begins a line of its own. An entry is far shorter than the tail it looks in.
func trimTorn(f *os.File) error {
	info, err := f.Stat()
	if err != nil || info.Size() == 0 {
		return err
	}
	tail := min(info.Size(), 64<<10)
	buf := make([]byte, tail)
	if _, err := f.ReadAt(buf, info.Size()-tail); err != nil {
		return err
	}
	if buf[len(buf)-1] == '\n' {
		return nil
	}
	cut := bytes.LastIndexByte(buf, '\n')
	if cut < 0 && info.Size() > tail {
		return ledger.Damaged(f.Name(), "a line longer than %d bytes", tail)
	}
	return f.Truncate(info.Size() - tail + int64(cut+1))
}

// auditEntries are every entry kept, the oldest first. A last line cut short (the write of a process that stopped)
// is left out; any other line that is not an entry is a damage, and stops the read (H6).
func (s *Service) auditEntries() ([]v1.AuditEntry, error) {
	names := []string{AuditOld, AuditFile}
	files, err := s.auditFiles(names)
	if err != nil {
		return nil, err
	}
	var out []v1.AuditEntry
	for f, name := range names {
		if files[f] == nil {
			continue
		}
		lines := bytes.Split(files[f], []byte("\n"))
		// The text after the last line break is a line cut short, or nothing.
		lines = lines[:len(lines)-1]
		for i, line := range lines {
			var e v1.AuditEntry
			if err := strictjson.Decode(line, &e); err != nil {
				return nil, ledger.Damaged(s.auditPath(name), "line %d: %v", i+1, err)
			}
			out = append(out, e)
		}
	}
	return out, nil
}

// auditFiles are the bytes of the files of the audit, nil for one that is not there. They are read under the lock of the
// audit, so none turns over between them. The lock is let go before they are parsed: the entry of the request that reads
// them is written after its handler, under the same lock.
func (s *Service) auditFiles(names []string) ([][]byte, error) {
	if err := os.MkdirAll(s.Dir, 0o700); err != nil {
		return nil, err
	}
	unlock, err := lock(s.auditPath(AuditFile) + ".lock")
	if err != nil {
		return nil, err
	}
	defer unlock()
	files := make([][]byte, len(names))
	for i, name := range names {
		if files[i], _, err = ledger.ReadFile(s.auditPath(name), 2*AuditRotate); err != nil {
			return nil, err
		}
	}
	return files, nil
}

// auditList is the verb audit.list: the entries that match every filter given, the latest first, one page of them,
// and the addresses banned now, read-only.
func auditList(s *Service, c *Call) (Outcome, error) {
	p := c.Params.(*v1.AuditListParams)
	page, per := p.Page, p.PerPage
	if page == 0 {
		page = 1
	}
	if per == 0 {
		per = defaultPerPage
	}
	if page < 1 || per < 1 || per > maxPerPage {
		return Outcome{}, fmt.Errorf("%w: page from 1, per_page from 1 to %d", identity.ErrInvalid, maxPerPage)
	}
	all, err := s.auditEntries()
	if err != nil {
		return Outcome{}, err
	}
	match := []v1.AuditEntry{}
	for i := len(all) - 1; i >= 0; i-- {
		e := all[i]
		if p.Person != "" && e.Person != p.Person || p.Verb != "" && e.Verb != p.Verb || p.Code != "" && e.Code != p.Code ||
			p.Channel != "" && e.Channel != p.Channel || p.Program != "" && e.Program != p.Program || p.Since != 0 && e.Time < p.Since || p.Until != 0 && e.Time > p.Until {
			continue
		}
		match = append(match, e)
	}
	out := v1.Audit{Entries: []v1.AuditEntry{}, Total: len(match), Page: page, Pages: (len(match) + per - 1) / per,
		Bans: []v1.Ban{}}
	// Compared before it is multiplied: a page far past the end is empty, however large its number.
	if page <= out.Pages {
		from := (page - 1) * per
		out.Entries = match[from:min(from+per, len(match))]
	}
	if s.Bans != nil {
		bans, err := s.Bans()
		if err != nil {
			return Outcome{}, err
		}
		if bans != nil {
			out.Bans = bans
		}
	}
	return Outcome{Result: &out}, nil
}

// auditGet is the verb audit.get: one entry by its ID.
func auditGet(s *Service, c *Call) (Outcome, error) {
	id := c.Params.(*v1.IDParams).ID
	all, err := s.auditEntries()
	if err != nil {
		return Outcome{}, err
	}
	for i := range all {
		if all[i].ID == id {
			return Outcome{Result: &all[i], Target: id}, nil
		}
	}
	return Outcome{}, errors.Join(ErrNotFound, fmt.Errorf("no audit entry %q", id))
}
