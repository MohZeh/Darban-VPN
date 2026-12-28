package api

import (
	"bytes"
	"encoding/base64"
	"errors"
	"fmt"
	"strconv"

	v1 "github.com/MohZeh/Darban-VPN/v2/api/v1"
	"github.com/MohZeh/Darban-VPN/v2/internal/clijson"
	"github.com/MohZeh/Darban-VPN/v2/internal/identity"
	"github.com/MohZeh/Darban-VPN/v2/internal/strictjson"
	"github.com/MohZeh/Darban-VPN/v2/internal/users"
)

// The last verbs of users and profiles (G7, G20): users.add_days and users.add_volume, darban user add-days and
// add-volume; users.expiring, darban expiring --json limited to what the caller reaches; and profiles.download, darban
// profile download, which returns the whole file of a profile and leaves nothing on the server.
func init() {
	handlers["users.add_days"] = usersAddDays
	handlers["users.add_volume"] = usersAddVolume
	handlers["users.expiring"] = usersExpiring
	handlers["profiles.download"] = profilesDownload
}

// usersAddDays is the verb users.add_days, with the bounds and refusals of groups.add_days.
func usersAddDays(s *Service, c *Call) (Outcome, error) {
	p := c.Params.(*v1.UsersAddDaysParams)
	if p.Days < 1 || p.Days > users.MaxDays {
		return Outcome{Target: p.User}, fmt.Errorf("%w: days to add are 1 to %d", identity.ErrInvalid, users.MaxDays)
	}
	return usersAdd(s, c, p.UserRef, "add-days", strconv.Itoa(p.Days), p.Reference, users.NamedDays(p.Reference, p.Days),
		func(u *users.User) bool { return u.Duration != 0 }, "this user has no time limit, so there is nothing to add days to")
}

// usersAddVolume is the verb users.add_volume, with the bounds and refusals of groups.add_volume.
func usersAddVolume(s *Service, c *Call) (Outcome, error) {
	p := c.Params.(*v1.UsersAddVolumeParams)
	if p.Volume < 1 || p.Volume > users.MaxVolume {
		return Outcome{Target: p.User}, fmt.Errorf("%w: bytes to add are 1 to %d", identity.ErrInvalid,
			uint64(users.MaxVolume))
	}
	return usersAdd(s, c, p.UserRef, "add-volume", strconv.FormatUint(p.Volume, 10), p.Reference,
		users.NamedVolume(p.Reference, p.Volume),
		func(u *users.User) bool { return u.Volume != 0 }, "this user has no volume limit, so there is nothing to add bytes to")
}

// usersAdd runs darban user add-days or add-volume, for the caller, on one user the caller reaches; darban checks the
// limit, the reference and the cap of a service again, on the user as they are under its lock. A user with no limit
// (limited is false) has nothing to add to. A reference is looked for before if_version and the limit.
func usersAdd(s *Service, c *Call, ref v1.UserRef, cmd, amount, reference string, n users.Named, limited func(*users.User) bool, none string) (Outcome, error) {
	h, err := s.host()
	if err != nil {
		return Outcome{}, err
	}
	u, err := h.user(c, ref.User)
	if err != nil {
		return Outcome{Target: ref.User}, err
	}
	caller, err := callerOf(c.Request)
	if err != nil {
		return Outcome{Target: ref.User}, err
	}
	opts := []string{"--caller", caller}
	if reference != "" {
		if out, done, err := h.again(c, u.ID, n); err != nil || done {
			return out, err
		}
		opts = append(opts, "--reference", reference)
	}
	if ref.IfVersion != 0 && ref.IfVersion != u.Version {
		return Outcome{Target: ref.User}, fmt.Errorf("%w: the user is at version %d", ErrConflict, u.Version)
	}
	if !limited(u) {
		return Outcome{Target: ref.User}, fmt.Errorf("%w: %s", identity.ErrInvalid, none)
	}
	partial, records, err := h.darban("user", cmd, opts, u.ID, amount)
	if err != nil {
		return Outcome{Target: u.ID}, err
	}
	now, partial := h.userAfter(c, u.ID, withOpenSession(partial, records, u.ID))
	return Outcome{Result: now, Partial: partial, Target: u.ID}, nil
}

// usersExpiring is the verb users.expiring: what darban expiring --json says, and of that only what the caller
// reaches. A certificate no user holds only a caller that reaches every user sees.
func usersExpiring(s *Service, c *Call) (Outcome, error) {
	h, err := s.host()
	if err != nil {
		return Outcome{}, err
	}
	p := c.Params.(*v1.UsersExpiringParams)
	if p.Days < 0 || p.Days > users.MaxDays {
		return Outcome{}, fmt.Errorf("%w: the days are 0 to %d", identity.ErrInvalid, users.MaxDays)
	}
	args := []string{"expiring", "--json"}
	if p.Days != 0 {
		args = append(args, "--days", strconv.Itoa(p.Days))
	}
	out, err := h.Darban(args...)
	if err != nil {
		return Outcome{}, fmt.Errorf("%w: darban expiring: %v", ErrInternal, err)
	}
	var doc clijson.ExpiringDoc
	if err := strictjson.Decode(bytes.TrimSpace(out), &doc); err != nil || doc.Kind != "expiring" {
		// While a restore is unfinished darban answers with a result that says why instead.
		var refused clijson.ResultDoc
		if strictjson.Decode(bytes.TrimSpace(out), &refused) == nil && refused.Kind == "result" {
			if _, err := FromResult(refused); err != nil {
				return Outcome{}, err
			}
		}
		return Outcome{}, fmt.Errorf("%w: darban expiring wrote no expiring document", ErrInternal)
	}
	r := v1.Expiring{Days: doc.Days, Certificates: []v1.CertificateEnd{}, Users: []v1.UserEnd{}}
	for _, cert := range doc.Certificates {
		var holder, owner string
		u, err := h.Users.Holder(cert.ID)
		switch {
		case err == nil:
			holder, owner = u.ID, u.Program
		case !errors.Is(err, identity.ErrNotFound):
			return Outcome{}, unreadable(c, err)
		}
		if c.reach(owner, holder != "") {
			r.Certificates = append(r.Certificates, v1.CertificateEnd{ID: cert.ID, Name: cert.Name, User: holder,
				Expires: cert.Expires, DaysLeft: cert.DaysLeft})
		}
	}
	for _, e := range doc.Users {
		u, err := h.Users.Read(e.ID)
		if errors.Is(err, identity.ErrNotFound) {
			continue
		}
		if err != nil {
			return Outcome{}, unreadable(c, err)
		}
		if c.Reaches(u.Program) {
			r.Users = append(r.Users, v1.UserEnd{ID: e.ID, Name: e.Name, Duration: e.Duration, Ends: e.Ends,
				DaysLeft: e.DaysLeft, Ended: e.Ended})
		}
	}
	return Outcome{Result: &r}, nil
}

// unreadable is the error of a user whose file cannot be read, met while every user is looked through: nobody can tell
// whose they are, so a caller that does not reach every user is not told which (H5).
func unreadable(c *Call, err error) error {
	if c.Decision.Access == identity.All {
		return err
	}
	return fmt.Errorf("%w: a file of the users cannot be read", ErrInternal)
}

// profilesDownload is the verb profiles.download: the whole file of one profile, through darban profile download. It is
// not a share: no link, no record, no file kept. The content is a private key: it is in this result only, never in an
// error, and requests.json withholds it (shownOnce).
func profilesDownload(s *Service, c *Call) (Outcome, error) {
	h, err := s.host()
	if err != nil {
		return Outcome{}, err
	}
	p := c.Params.(*v1.ProfilesDownloadParams)
	protocol, transport := p.Transport, p.Transport
	switch p.Transport {
	case v1.TransportUDP, v1.TransportTCP:
	case "":
		protocol, transport = "auto", h.Node.Transport()
	default:
		return Outcome{Target: p.Profile}, fmt.Errorf("%w: the transport is udp, tcp or empty", identity.ErrInvalid)
	}
	u, prof, err := h.profile(c, p.ProfileRef)
	if err != nil {
		return Outcome{Target: p.Profile}, err
	}
	// H4, here for the answer's code; darban checks it again under the CA lock.
	if _, err := h.Users.Servable(prof.ID); err != nil {
		return Outcome{Target: p.Profile}, err
	}
	partial, records, err := h.darban("profile", "download", []string{"--user", u.ID, "--protocol", protocol}, prof.ID)
	if err != nil {
		return Outcome{Target: p.Profile}, err
	}
	var file []byte
	for _, r := range records {
		if content := r.Fields["content"]; r.Kind == "profile_file" && content != nil {
			if file, err = base64.StdEncoding.DecodeString(*content); err != nil {
				file = nil
			}
		}
	}
	// Nothing on the server changes, so without the whole file the request failed.
	if len(partial) > 0 || len(file) == 0 {
		return Outcome{Target: p.Profile}, fmt.Errorf("%w: darban profile download gave no file", ErrInternal)
	}
	return Outcome{Result: &v1.ProfileFile{Profile: prof.ID, Name: prof.Name, Engine: prof.Engine,
		FileType: fileTypes[prof.Engine], Transport: transport, File: string(file)}, Target: prof.ID}, nil
}
