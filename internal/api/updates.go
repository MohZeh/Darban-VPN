package api

import (
	"fmt"
	"regexp"
	"slices"

	v1 "github.com/MohZeh/Darban-VPN/v2/api/v1"
	"github.com/MohZeh/Darban-VPN/v2/internal/identity"
)

// The updates (G18, part 3). A version is named by its number and comes from the official release, with the checksums and
// the installer of the menu: no URL, file or command comes in (H1). What is offered, and what can be put back, is darban's
// to say, the same for the menu and here.
func init() {
	for name, h := range map[string]Handler{
		"update.list":     updateList,
		"update.run":      updateRun,
		"update.rollback": updateRollback,
	} {
		handlers[name] = h
	}
}

// versionForm is a version of Darban, as valid_version of darban takes it (lib/darban/tool.sh).
var versionForm = regexp.MustCompile(`^[0-9]{1,6}\.[0-9]{1,6}\.[0-9]{1,6}(-(alpha|beta|rc)\.[0-9]{1,6})?$`)

// updateStates are the states darban update list gives. One that is not here is answered as unknown: it is never taken
// for "up to date".
var updateStates = []string{v1.UpdatesNew, v1.UpdatesCurrent, v1.UpdatesLimited, v1.UpdatesOffline, v1.UpdatesBad,
	v1.UpdatesOff, v1.UpdatesUnknown}

// updateList is the verb update.list: darban update list, which gives what the last check of the releases found, and
// asks GitHub again only when the menu would.
func updateList(s *Service, c *Call) (Outcome, error) {
	h, err := s.host()
	if err != nil {
		return Outcome{}, err
	}
	records, err := h.ask("update", "list")
	if err != nil {
		return Outcome{}, err
	}
	r := one(records, "versions")
	if r == nil {
		return Outcome{}, fmt.Errorf("%w: darban update list gave no whole answer", ErrInternal)
	}
	out := &v1.Updates{Current: field(*r, "installed"), State: field(*r, "state"), Offered: []v1.Release{}}
	if !slices.Contains(updateStates, out.State) {
		out.State = v1.UpdatesUnknown
	}
	if out.Checked, err = number(field(*r, "checked")); err != nil {
		return Outcome{}, err
	}
	for _, r := range records {
		if r.Kind != "release" {
			continue
		}
		published, err := number(field(r, "published"))
		if err != nil {
			return Outcome{}, err
		}
		// Only a plain no promises a way back.
		out.Offered = append(out.Offered, v1.Release{Version: field(r, "version"), Published: published,
			RaisesDataFormat: field(r, "raises_data_format") != "no"})
	}
	if r := one(records, "previous"); r != nil {
		out.Previous = &v1.Previous{Version: field(*r, "version"), Possible: field(*r, "possible") == "yes"}
		if e, ok := v1.ErrorByName("data_format_newer"); ok && !out.Previous.Possible {
			out.Previous.Code = e.Code
		}
	}
	return Outcome{Result: out}, nil
}

// updateRun is the verb update.run: the job update.run, for the version update.list offers and no other. The job looks
// it up again at the official release before it installs anything.
func updateRun(s *Service, c *Call) (Outcome, error) {
	h, err := s.host()
	if err != nil {
		return Outcome{}, err
	}
	version := c.Params.(*v1.VersionParams).Version
	if !versionForm.MatchString(version) {
		// The caller's own text is not repeated.
		return Outcome{}, fmt.Errorf("%w: version is a version of update.list, as 2.0.1", identity.ErrInvalid)
	}
	return h.startJob(c, "update.run", "--offered", version)
}

// updateRollback is the verb update.rollback: the job that puts back the version the latest update replaced.
func updateRollback(s *Service, c *Call) (Outcome, error) {
	h, err := s.host()
	if err != nil {
		return Outcome{}, err
	}
	return h.startJob(c, "update.rollback")
}
