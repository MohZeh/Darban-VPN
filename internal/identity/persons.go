package identity

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"slices"
	"sort"

	"github.com/MohZeh/Darban-VPN/v2/internal/ledger"
)

// View is a person as the verbs show them: never a password hash, a TOTP secret or a sign-in code.
type View struct {
	ID          string `json:"id"`
	Name        string `json:"name"`
	Role        Role   `json:"role"`
	Disabled    bool   `json:"disabled"`
	Origin      string `json:"origin"`
	Version     uint64 `json:"version"`
	Created     int64  `json:"created"`
	HasPassword bool   `json:"has_password"`
	TOTP        bool   `json:"totp"`
}

func (p *Person) view() View {
	return View{ID: p.ID, Name: p.Name, Role: p.Role, Disabled: p.Disabled, Origin: p.Origin, Version: p.Version,
		Created: p.Created, HasPassword: p.Password != nil, TOTP: p.TOTP != nil && p.TOTP.Active}
}

// Me is the answer of whoami: the person and the role, the program, and the verbs they may use on this channel, so a program builds its
// menus from the core's table.
type Me struct {
	Person  *View    `json:"person,omitempty"`
	Program *Program `json:"-"`
	Role    Role     `json:"role"`
	Verbs   []string `json:"verbs"`
}

// Whoami is the verb whoami.
func (s *Store) Whoami(req Request) (Me, error) {
	var me Me
	err := s.read(req, "whoami", func(_ *directory, d Decision) error {
		me.Role, me.Program, me.Verbs = d.Role, d.Program, Allowed(d, req.Channel)
		if d.Person != nil {
			v := d.Person.view()
			me.Person = &v
		}
		return nil
	})
	return me, err
}

// List is the verb persons.list: every person, in the order of their names, then of their IDs.
func (s *Store) List(req Request) ([]View, error) {
	var out []View
	err := s.read(req, "persons.list", func(dir *directory, _ Decision) error {
		for i := range dir.Persons {
			out = append(out, dir.Persons[i].view())
		}
		sort.Slice(out, func(i, j int) bool {
			if out[i].Name != out[j].Name {
				return out[i].Name < out[j].Name
			}
			return out[i].ID < out[j].ID
		})
		return nil
	})
	return out, err
}

// Get is the verb persons.get.
func (s *Store) Get(req Request, id string) (View, error) {
	var out View
	err := s.read(req, "persons.get", func(dir *directory, _ Decision) error {
		p, err := s.person(dir, id)
		if err != nil {
			return err
		}
		out = p.view()
		return nil
	})
	return out, err
}

// NewPerson is what persons.add is given. A person added through a console has no password: their first sign-in is by
// the one-time code SetupCode asks for (H7).
type NewPerson struct {
	Name      string
	Role      Role
	SetupCode bool
}

// SetupCode is a first sign-in code, shown once: only its hash is kept. Expires is in seconds since the epoch.
type SetupCode struct {
	Code    string `json:"code"`
	Expires int64  `json:"expires"`
}

// Add is the verb persons.add. It returns the person, and the first sign-in code when one was asked for.
func (s *Store) Add(req Request, in NewPerson) (View, *SetupCode, error) {
	var out View
	var code *SetupCode
	err := s.write(req, "persons.add", func(dir *directory, _ Decision) error {
		if !IsPersonRole(in.Role) {
			return fmt.Errorf("%w: %q is not a role of a person", ErrInvalid, in.Role)
		}
		p, err := s.newPerson(dir, in.Name, in.Role)
		if err != nil {
			return err
		}
		if in.SetupCode {
			if code, err = s.setup(p); err != nil {
				return err
			}
		}
		dir.Persons = append(dir.Persons, *p)
		out = p.view()
		return nil
	})
	return out, code, err
}

func (s *Store) newPerson(dir *directory, name string, role Role) (*Person, error) {
	name, err := CleanName(name)
	if err != nil {
		return nil, err
	}
	if s.Origin == nil {
		return nil, fmt.Errorf("%w: no server ID to record as the origin", ErrInvalid)
	}
	origin, err := s.Origin()
	if err != nil {
		return nil, err
	}
	id, err := dir.newID()
	if err != nil {
		return nil, err
	}
	return &Person{ID: id, Name: name, Role: role, Origin: origin, Version: 1, Created: s.now().Unix()}, nil
}

// setup gives p a new first sign-in code, which replaces any earlier one, and returns it.
func (s *Store) setup(p *Person) (*SetupCode, error) {
	code, err := randomHex(20)
	if err != nil {
		return nil, err
	}
	p.Setup = &Setup{Hash: SetupHash(code), Expires: s.now().Add(SetupLife).Unix()}
	return &SetupCode{Code: code, Expires: p.Setup.Expires}, nil
}

// SetupHash is how a first sign-in code is kept. internal/auth compares a code with it, and then removes it.
func SetupHash(code string) string {
	sum := sha256.Sum256([]byte(code))
	return hex.EncodeToString(sum[:])
}

// SetRole is the verb persons.set_role. Only an owner changes a role, only here, and never their own; the last owner
// is never demoted.
func (s *Store) SetRole(req Request, id string, role Role) (View, error) {
	var out View
	err := s.write(req, "persons.set_role", func(dir *directory, d Decision) error {
		p, err := s.person(dir, id)
		switch {
		case err != nil:
			return err
		case d.Person == nil || d.Person.ID == p.ID:
			return ErrSelfRole
		case !IsPersonRole(role):
			return fmt.Errorf("%w: %q is not a role of a person", ErrInvalid, role)
		case p.Role == role:
			out = p.view()
			return nil
		case p.Role == Owner && !p.Disabled && dir.owners() == 1:
			return ErrLastOwner
		}
		p.Role = role
		changed(p)
		out = p.view()
		return nil
	})
	return out, s.revoke(id, err)
}

// Disable is the verb persons.disable: the person stays, and can no longer act. The last owner is never disabled.
func (s *Store) Disable(req Request, id string) (View, error) {
	var out View
	err := s.write(req, "persons.disable", func(dir *directory, _ Decision) error {
		p, err := s.person(dir, id)
		switch {
		case err != nil:
			return err
		case p.Disabled:
			out = p.view()
			return nil
		case p.Role == Owner && dir.owners() == 1:
			return ErrLastOwner
		}
		p.Disabled = true
		changed(p)
		out = p.view()
		return nil
	})
	return out, s.revoke(id, err)
}

// Enable is the verb persons.enable: a disabled person may act again, with the password and the TOTP they had. The sessions
// from before they were disabled are ended first, so none comes back; when they cannot be, the person stays disabled.
// Enabling a person who is not disabled changes nothing, and ends nothing.
func (s *Store) Enable(req Request, id string) (View, error) {
	disabled := false
	err := s.read(req, "persons.enable", func(dir *directory, _ Decision) error {
		p, err := s.person(dir, id)
		if err == nil {
			disabled = p.Disabled
		}
		return err
	})
	if err == nil {
		// Before any session ends; the write below looks again, under the lock.
		err = s.Settled()
	}
	if err != nil {
		return View{}, err
	}
	// Outside the directory's lock, as every end of sessions: a disabled person opens none meanwhile. Sessions that ended
	// and that the disk did not confirm are in the folder the write below syncs again, so that one says whether both last.
	if disabled && s.Sessions != nil {
		if err := s.Sessions.Revoke(id); err != nil && !errors.Is(err, ledger.ErrUnsynced) {
			return View{}, fmt.Errorf("the person stays disabled: their old sessions could not be ended: %w", err)
		}
	}
	var out View
	err = s.write(req, "persons.enable", func(dir *directory, _ Decision) error {
		p, err := s.person(dir, id)
		if err != nil {
			return err
		}
		if p.Disabled {
			p.Disabled = false
			changed(p)
		}
		out = p.view()
		return nil
	})
	return out, err
}

// Remove is the verb persons.remove. The last owner is never removed.
func (s *Store) Remove(req Request, id string) error {
	err := s.write(req, "persons.remove", func(dir *directory, _ Decision) error {
		p, err := s.person(dir, id)
		if err != nil {
			return err
		}
		if p.Role == Owner && !p.Disabled && dir.owners() == 1 {
			return ErrLastOwner
		}
		dir.Persons = slices.DeleteFunc(dir.Persons, func(p Person) bool { return p.ID == id })
		return nil
	})
	return s.revoke(id, err)
}

// AddOwner is root's darban persons add-owner: an owner with the password root typed, or, with withCode, with a
// first sign-in code instead, which it returns. There is never a default password.
func (s *Store) AddOwner(req Request, name, password string, withCode bool) (View, *SetupCode, error) {
	var out View
	var code *SetupCode
	if withCode == (password != "") {
		return out, nil, fmt.Errorf("%w: either a password or a first sign-in code", ErrInvalid)
	}
	var hash *Password
	if password != "" {
		var err error
		if hash, err = HashPassword(password); err != nil {
			return out, nil, err
		}
	}
	err := s.write(req, "persons.add_owner", func(dir *directory, _ Decision) error {
		p, err := s.newPerson(dir, name, Owner)
		if err != nil {
			return err
		}
		p.Password = hash
		if withCode {
			if code, err = s.setup(p); err != nil {
				return err
			}
		}
		dir.Persons = append(dir.Persons, *p)
		out = p.view()
		return nil
	})
	return out, code, err
}

// ResetPassword is root's darban persons reset-password: a new password, typed by root, and any first sign-in code
// gone. The person's sessions end.
func (s *Store) ResetPassword(req Request, id, password string) error {
	hash, err := HashPassword(password)
	if err != nil {
		return err
	}
	err = s.write(req, "persons.reset_password", func(dir *directory, _ Decision) error {
		p := dir.find(id)
		if p == nil {
			return ErrNotFound
		}
		p.Password, p.Setup = hash, nil
		changed(p)
		return nil
	})
	return s.revoke(id, err)
}

// Reset2FA is root's darban persons reset-2fa: the person's TOTP is gone, and their sessions end.
func (s *Store) Reset2FA(req Request, id string) (View, error) {
	var out View
	err := s.write(req, "persons.reset_2fa", func(dir *directory, _ Decision) error {
		p, err := s.person(dir, id)
		if err != nil {
			return err
		}
		p.TOTP = nil
		changed(p)
		out = p.view()
		return nil
	})
	return out, s.revoke(id, err)
}
