package api

import (
	"errors"
	"fmt"
	"io/fs"
	"os"

	v1 "github.com/MohZeh/Darban-VPN/api/v1"
	"github.com/MohZeh/Darban-VPN/internal/identity"
	"github.com/MohZeh/Darban-VPN/internal/ledger"
	"github.com/MohZeh/Darban-VPN/internal/users"
)

// The users, their limits and the names of their profiles (G20): each is the store's own verb of internal/users, which is
// the whole action, as in the menu and on the command line. It runs the one check again under the users' lock, finds only
// the users the caller reaches (H5), and compares if_version there too (users.Store.At). Removing a profile is more than the
// store's change, so it is a command of darban (profilesRemove, verbs.go); so are the days of a user and their start, which
// decide who may connect (days.go).
func init() {
	handlers["users.list"] = usersList
	handlers["users.get"] = usersGet
	handlers["users.assign"] = usersAssign
	handlers["users.rename"] = usersRename
	handlers["users.set_volume"] = usersSetVolume
	handlers["users.set_reset"] = usersSetReset
	handlers["profiles.rename"] = profilesRename
}

// toChange is the server for a verb that changes the users' store itself. While a restore is unfinished it is refused, with
// the word darban refuses its own commands with: the restore replaces that store, and the change would be lost.
func (s *Service) toChange() (*Host, error) {
	h, err := s.host()
	if err != nil || h.Journal == "" {
		return h, err
	}
	switch _, err := os.Lstat(h.Journal); {
	case err == nil:
		return nil, fmt.Errorf("%w: restore_unfinished", ErrUnavailable)
	case !errors.Is(err, fs.ErrNotExist):
		return nil, fmt.Errorf("%w: whether a restore is unfinished cannot be read", ErrUnavailable)
	}
	return h, nil
}

// userOutcome is the answer of a verb of the store on the user id. A user's file that cannot be read is not told to a
// caller that does not reach every user (unreadable).
func (h *Host) userOutcome(c *Call, id string, u users.UserView, err error) (Outcome, error) {
	if errors.Is(err, ledger.ErrDamaged) {
		err = unreadable(c, err)
	}
	if err != nil {
		return Outcome{Target: id}, err
	}
	// A user that cannot be shown leaves the result empty, and run answers by what the verb did: failed for one that only
	// read, partial for one that changed the user.
	out, _ := h.apiUser(u)
	return Outcome{Result: out, Target: id}, nil
}

// usersList is the verb users.list: one page of the users the caller reaches, and the count of those only.
func usersList(s *Service, c *Call) (Outcome, error) {
	h, err := s.host()
	if err != nil {
		return Outcome{}, err
	}
	p := c.Params.(*v1.UsersListParams)
	q := users.Query{Search: p.Search, Status: p.Status, Program: p.Program, Page: p.Page, PerPage: p.PerPage}
	if q.Page == 0 {
		q.Page = 1
	}
	page, err := h.Users.List(c.Request, q)
	if errors.Is(err, ledger.ErrDamaged) {
		err = unreadable(c, err)
	}
	if err != nil {
		return Outcome{}, err
	}
	out := v1.UsersPage{Users: []v1.User{}, Total: page.Total, Page: page.Page, Pages: page.Pages, Damaged: page.Damaged}
	h.withoutGone(page.Users)
	for _, u := range page.Users {
		shown, err := h.userShown(u)
		if err != nil {
			return Outcome{}, err
		}
		out.Users = append(out.Users, *shown)
	}
	return Outcome{Result: &out}, nil
}

func usersGet(s *Service, c *Call) (Outcome, error) {
	h, err := s.host()
	if err != nil {
		return Outcome{}, err
	}
	p := c.Params.(*v1.UserRef)
	u, err := h.Users.At(p.IfVersion).Get(c.Request, p.User)
	return h.userOutcome(c, p.User, u, err)
}

// usersAssign is the verb users.assign: the owner, or root, gives the user to a service, or to the server.
func usersAssign(s *Service, c *Call) (Outcome, error) {
	h, err := s.toChange()
	if err != nil {
		return Outcome{}, err
	}
	p := c.Params.(*v1.UsersAssignParams)
	u, err := h.Users.At(p.IfVersion).Assign(c.Request, p.User, p.Program)
	return h.userOutcome(c, p.User, u, err)
}

func usersRename(s *Service, c *Call) (Outcome, error) {
	h, err := s.toChange()
	if err != nil {
		return Outcome{}, err
	}
	p := c.Params.(*v1.UsersRenameParams)
	u, err := h.Users.At(p.IfVersion).Rename(c.Request, p.User, p.Name)
	return h.userOutcome(c, p.User, u, err)
}

func usersSetVolume(s *Service, c *Call) (Outcome, error) {
	h, err := s.toChange()
	if err != nil {
		return Outcome{}, err
	}
	p := c.Params.(*v1.UsersSetVolumeParams)
	u, err := h.Users.At(p.IfVersion).SetVolume(c.Request, p.User, p.Volume)
	return h.userOutcome(c, p.User, u, err)
}

func usersSetReset(s *Service, c *Call) (Outcome, error) {
	h, err := s.toChange()
	if err != nil {
		return Outcome{}, err
	}
	p := c.Params.(*v1.UsersSetResetParams)
	u, err := h.Users.At(p.IfVersion).SetReset(c.Request, p.User, p.Reset)
	return h.userOutcome(c, p.User, u, err)
}

// profilesRename is the verb profiles.rename. The store finds a profile by its ID alone when no user is named; here the
// user is always named, as for every verb of a profile.
func profilesRename(s *Service, c *Call) (Outcome, error) {
	h, err := s.toChange()
	if err != nil {
		return Outcome{}, err
	}
	p := c.Params.(*v1.ProfilesRenameParams)
	if p.User == "" {
		return Outcome{Target: p.Profile}, identity.ErrNotFound
	}
	u, err := h.Users.RenameProfile(c.Request, p.User, p.Profile, p.Name)
	return h.userOutcome(c, p.Profile, u, err)
}
