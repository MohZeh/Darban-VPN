package api

import (
	"fmt"
	"regexp"

	v1 "github.com/MohZeh/Darban-VPN/v2/api/v1"
	"github.com/MohZeh/Darban-VPN/v2/internal/clijson"
	"github.com/MohZeh/Darban-VPN/v2/internal/identity"
)

// The restore (G18, part 2): the owner opens a backup on their computer, uploads the tar in parts, sees what it would put
// back, and starts the restore as a job. What a restore checks and how it changes the server is darban's alone, the same
// for the menu, the command line and here; the interface names an uploaded file by its ID and takes no path (H1).
func init() {
	for name, h := range map[string]Handler{
		"restore.upload_part": restoreUploadPart,
		"restore.upload":      restoreUpload,
		"restore.preview":     restorePreview,
		"restore.run":         restoreRun,
		"restore.resume":      restoreEnd,
		"restore.rollback":    restoreEnd,
	} {
		handlers[name] = h
	}
}

var (
	hexID = regexp.MustCompile(`^[0-9a-f]{32}$`)
	// restoreForm is the ID of a restore that began, as its journal has it (act_restore_apply).
	restoreForm = regexp.MustCompile(`^[0-9A-Za-z]{1,40}$`)
)

// restoreUploadPart is the verb restore.upload_part: the next bytes of an opened backup. They go to the folder of the
// uploads and nowhere else: not in the audit, the kept requests or a refusal.
func restoreUploadPart(s *Service, c *Call) (Outcome, error) {
	h, err := s.host()
	if err != nil {
		return Outcome{}, err
	}
	person, err := c.person()
	if err != nil {
		return Outcome{}, err
	}
	part, err := s.receive(h.Uploads, person, c.Params.(*v1.UploadPartParams))
	if err != nil {
		return Outcome{}, err
	}
	return Outcome{Result: part, Target: part.Upload}, nil
}

// restoreUpload is the verb restore.upload: the upload is whole, and gets the ID its restore is asked for with.
func restoreUpload(s *Service, c *Call) (Outcome, error) {
	h, err := s.host()
	if err != nil {
		return Outcome{}, err
	}
	person, err := c.person()
	if err != nil {
		return Outcome{}, err
	}
	id, err := s.complete(h.Uploads, person, c.Params.(*v1.RestoreUploadParams))
	if err != nil {
		return Outcome{}, err
	}
	return Outcome{Result: &v1.RestoreRef{Restore: id}, Target: id}, nil
}

// judgeRestore has darban check the uploaded backup as a restore would, in a folder that is removed afterwards, and
// returns what it would put back and the fingerprint as darban takes it. A backup that would not be restored is an
// error, with its reason in one word. Nothing is changed.
func (s *Service) judgeRestore(h *Host, c *Call, p v1.RestoreConfirmParams) (*v1.RestorePreview, string, error) {
	want, err := fingerprintHex(p.CAFingerprint)
	if err != nil {
		return nil, "", err
	}
	person, err := c.person()
	if err != nil {
		return nil, "", err
	}
	if err := s.uploaded(h.Uploads, person, p.Restore); err != nil {
		return nil, "", err
	}
	partial, records, err := h.darban("backup", "preview", []string{"--ca-fingerprint", want}, p.Restore)
	if err != nil {
		return nil, "", err
	}
	out, err := previewOf(records)
	if err != nil || len(partial) > 0 {
		return nil, "", fmt.Errorf("%w: darban backup preview gave no whole answer", ErrInternal)
	}
	out.Restore = p.Restore
	return out, want, nil
}

func previewOf(records []clijson.Record) (*v1.RestorePreview, error) {
	out := &v1.RestorePreview{Clashes: []string{}}
	r := one(records, "restore_preview")
	if r == nil {
		return nil, ErrInternal
	}
	var counts [5]int64
	for i, name := range []string{"created", "clients", "users", "persons", "programs"} {
		n, err := number(field(*r, name))
		if err != nil {
			return nil, err
		}
		counts[i] = n
	}
	out.Created, out.Clients, out.Users, out.Persons = counts[0], int(counts[1]), int(counts[2]), int(counts[3])
	out.Programs = int(counts[4])
	out.Version, out.CAFingerprint = field(*r, "version"), field(*r, "fingerprint")
	// Only a plain no is one: a word that is not known asks for the owner's yes.
	out.Unverified = field(*r, "unverified") != "no"
	for _, r := range records {
		if r.Kind == "clash" {
			out.Clashes = append(out.Clashes, field(r, "profile"))
		}
	}
	return out, nil
}

// restorePreview is the verb restore.preview. A clash or an unverified restore is part of the answer: restore.run refuses
// the first, and needs the owner's yes for the second.
func restorePreview(s *Service, c *Call) (Outcome, error) {
	h, err := s.host()
	if err != nil {
		return Outcome{}, err
	}
	p := c.Params.(*v1.RestoreConfirmParams)
	out, _, err := s.judgeRestore(h, c, *p)
	if err != nil {
		return Outcome{}, err
	}
	return Outcome{Result: out, Target: p.Restore}, nil
}

// restoreRun is the verb restore.run: the job restore.run on the uploaded backup. What the preview would say is asked
// again first, so a restore that would be refused starts no job and keeps its upload; the job decides for itself, under
// the lock, and deletes the upload however it ends.
func restoreRun(s *Service, c *Call) (Outcome, error) {
	h, err := s.host()
	if err != nil {
		return Outcome{}, err
	}
	p := c.Params.(*v1.RestoreRunParams)
	judged, want, err := s.judgeRestore(h, c, p.RestoreConfirmParams)
	if err != nil {
		return Outcome{}, err
	}
	if n := len(judged.Clashes); n > 0 {
		return Outcome{Target: p.Restore}, fmt.Errorf("%w: %d profiles are held by one user here and by another in the backup: see clashes of restore.preview",
			ErrProfileClash, n)
	}
	if judged.Unverified && !p.AcceptUnverified {
		return Outcome{Target: p.Restore}, fmt.Errorf("%w: what was issued or revoked after the backup cannot be known here, and accept_unverified was not given: unverified",
			ErrConflict)
	}
	args := []string{"--upload", p.Restore, "--ca-fingerprint", want}
	if p.AcceptUnverified {
		args = append(args, "--accept-unverified")
	}
	return h.startJob(c, "restore.run", args...)
}

// restoreEnd is the verbs restore.resume and restore.rollback: the job of that name, for the unfinished restore that
// status names, and no other that may have begun since.
func restoreEnd(s *Service, c *Call) (Outcome, error) {
	h, err := s.host()
	if err != nil {
		return Outcome{}, err
	}
	id := c.Params.(*v1.RestoreRef).Restore
	if !restoreForm.MatchString(id) {
		return Outcome{}, fmt.Errorf("%w: no such restore is unfinished: see status", identity.ErrNotFound)
	}
	return h.startJob(c, c.Verb.Name, "--restore", id)
}
