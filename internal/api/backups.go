package api

import (
	"errors"
	"fmt"
	"io"

	v1 "github.com/MohZeh/Darban-VPN/v2/api/v1"
	"github.com/MohZeh/Darban-VPN/v2/internal/backup"
	"github.com/MohZeh/Darban-VPN/v2/internal/identity"
)

// The backups and the blocklist (G18, part 1). A backup is named by an ID, and its bytes leave the server part by part,
// as age locked them: no path comes in or goes out (H1), and nothing that age did not lock is ever handed out.
func init() {
	for name, h := range map[string]Handler{
		"backup.now":           backupNow,
		"backup.list":          backupList,
		"backup.download":      backupDownload,
		"backup.download_part": backupDownloadPart,
		"backup.set_key":       backupSetKey,
		"crl.fix":              crlFix,
	} {
		handlers[name] = h
	}
}

// DefaultBackups is the folder of the encrypted backups.
const DefaultBackups = "/var/backups/darban-pki"

// backupNow is the verb backup.now: the job backup.now, the backup of the menu. With no key to lock it with, or while a
// restore is unfinished, no job is started (unavailable).
func backupNow(s *Service, c *Call) (Outcome, error) {
	h, err := s.host()
	if err != nil {
		return Outcome{}, err
	}
	return h.startJob(c, "backup.now")
}

// backupList is the verb backup.list. It reads only the manifests, so it answers on a server whose CA is broken too.
func backupList(s *Service, c *Call) (Outcome, error) {
	h, err := s.host()
	if err != nil {
		return Outcome{}, err
	}
	list, err := backup.List(h.Backups)
	if err != nil {
		return Outcome{}, fmt.Errorf("%w: the backups cannot be read", ErrInternal)
	}
	out := v1.Backups{Backups: []v1.Backup{}}
	for _, b := range list {
		out.Backups = append(out.Backups, v1.Backup{ID: b.ID, Created: b.Created, Size: b.Size, SHA256: b.SHA256})
	}
	return Outcome{Result: &out}, nil
}

// backupFault is an error of internal/backup as the interface says it, without the name of a file.
func backupFault(err error) error {
	switch {
	case errors.Is(err, backup.ErrGone):
		return fmt.Errorf("%w: the backup is not there any more: see backup.list", identity.ErrNotFound)
	case errors.Is(err, backup.ErrChanged):
		return fmt.Errorf("%w: the file of the backup is damaged or was replaced: see backup.list, and make a new one", ErrConflict)
	}
	return fmt.Errorf("%w: the backup cannot be read", ErrInternal)
}

// backupDownload is the verb backup.download: an ID under which the same person reads the backup, part by part, until it
// expires. The file is compared with its manifest here, whole, so a damaged one is never begun.
func backupDownload(s *Service, c *Call) (Outcome, error) {
	h, err := s.host()
	if err != nil {
		return Outcome{}, err
	}
	person, err := c.person()
	if err != nil {
		return Outcome{}, err
	}
	id := c.Params.(*v1.BackupRef).Backup
	list, err := backup.List(h.Backups)
	if err != nil {
		return Outcome{}, fmt.Errorf("%w: the backups cannot be read", ErrInternal)
	}
	for _, b := range list {
		if b.ID != id {
			continue
		}
		f, info, err := backup.Open(h.Backups, b.Name)
		if err != nil {
			return Outcome{Target: id}, backupFault(err)
		}
		defer f.Close()
		sum, err := backup.Sum(f)
		if err != nil {
			return Outcome{Target: id}, backupFault(err)
		}
		if sum != b.SHA256 {
			return Outcome{Target: id}, backupFault(backup.ErrChanged)
		}
		download, expires, err := s.openDownload(grant{Person: person, Archive: b.Name, Size: info.Size(),
			Modified: info.ModTime().UnixNano()})
		if err != nil {
			return Outcome{Target: id}, err
		}
		return Outcome{Result: &v1.Download{Backup: id, Download: download, Size: info.Size(), SHA256: sum, Expires: expires},
			Target: id}, nil
	}
	// The ID is the caller's own text, so it is not repeated in the audit.
	return Outcome{}, fmt.Errorf("%w: no such backup", identity.ErrNotFound)
}

// backupDownloadPart is the verb backup.download_part: the bytes of an open download from an offset. A part may be asked
// for again until the download expires: an answer that was lost costs one part. A backup that was pruned meanwhile is
// not_found, and one that is another file now is a conflict, never a mix of two.
func backupDownloadPart(s *Service, c *Call) (Outcome, error) {
	h, err := s.host()
	if err != nil {
		return Outcome{}, err
	}
	p := c.Params.(*v1.DownloadPartParams)
	person, err := c.person()
	if err != nil {
		return Outcome{}, err
	}
	g, err := s.download(p.Download, person)
	if err != nil {
		return Outcome{}, err
	}
	if p.Offset < 0 || p.Offset >= g.Size {
		return Outcome{}, fmt.Errorf("%w: the offset is from 0 to one less than the size, %d", identity.ErrInvalid, g.Size)
	}
	f, info, err := backup.Open(h.Backups, g.Archive)
	if err != nil {
		return Outcome{}, backupFault(err)
	}
	defer f.Close()
	if info.Size() != g.Size || info.ModTime().UnixNano() != g.Modified {
		return Outcome{}, backupFault(backup.ErrChanged)
	}
	data := make([]byte, min(g.Size-p.Offset, v1.DownloadPartSize))
	if n, err := f.ReadAt(data, p.Offset); err != nil && !errors.Is(err, io.EOF) {
		return Outcome{}, backupFault(err)
	} else if n != len(data) {
		return Outcome{}, backupFault(backup.ErrChanged)
	}
	return Outcome{Result: &v1.DownloadPart{Download: p.Download, Offset: p.Offset, Size: g.Size, Data: data}}, nil
}

// backupSetKey is the verb backup.set_key, after the password again: darban backup set-key. The key is judged here,
// before anything runs: what is not a public key, a private key above all, reaches no command line, no file and no text.
func backupSetKey(s *Service, c *Call) (Outcome, error) {
	h, err := s.host()
	if err != nil {
		return Outcome{}, err
	}
	key := c.Params.(*v1.BackupSetKeyParams).PublicKey
	if err := backup.CheckKey(key); err != nil {
		return Outcome{}, fmt.Errorf("%w: %v", identity.ErrInvalid, err)
	}
	person, err := c.person()
	if err != nil {
		return Outcome{}, err
	}
	name := backup.KeyFingerprint(key)
	partial, records, err := h.darban("backup", "set-key", []string{"--caller", "person:" + person}, key)
	if err != nil {
		return Outcome{Target: name}, err
	}
	out := &v1.BackupKey{Fingerprint: name}
	if r := one(records, "backup_key"); r != nil {
		if out.Changed, err = number(field(*r, "changed")); err == nil {
			return Outcome{Result: out, Partial: partial, Target: name}, nil
		}
	}
	return Outcome{Result: out, Target: name, Partial: unread(partial, name, "the key was set, but when is not known: see the diagnostics")}, nil
}

// crlFix is the verb crl.fix: darban crl fix, the repair of the menu: it finishes a revocation that stopped half way and
// publishes the blocklist again when it is not whole. A connection of a revoked client that could not be ended, and links
// that are still there, are parts left undone.
func crlFix(s *Service, c *Call) (Outcome, error) {
	h, err := s.host()
	if err != nil {
		return Outcome{}, err
	}
	partial, records, err := h.darban("crl", "fix", nil)
	if err != nil {
		return Outcome{}, err
	}
	for _, r := range records {
		if r.Kind == "open_session" {
			partial = append(partial, v1.Partial{What: partSession, ID: field(r, "name"), Detail: "it is revoked, and cannot " +
				"connect again, but a connection it has open could not be ended, and may last until OpenVPN restarts"})
		}
	}
	out := &v1.CRLFixed{}
	if r := one(records, "crl"); r != nil {
		revoked, err1 := number(field(*r, "revoked"))
		next, err2 := number(field(*r, "next_update"))
		if err1 == nil && err2 == nil {
			out.Revoked, out.NextUpdate = int(revoked), next
			return Outcome{Result: out, Partial: partial}, nil
		}
	}
	return Outcome{Result: out, Partial: unread(partial, "-", "the blocklist was fixed, but could not be read afterwards: see status")}, nil
}
