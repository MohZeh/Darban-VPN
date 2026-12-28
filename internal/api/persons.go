package api

import (
	"errors"

	v1 "github.com/MohZeh/Darban-VPN/v2/api/v1"
	"github.com/MohZeh/Darban-VPN/v2/internal/identity"
	"github.com/MohZeh/Darban-VPN/v2/internal/ledger"
)

// The persons of the directory (G19a, #129): each verb is the store's own of internal/identity, which is the whole action,
// as in darban persons. It runs the one check again under the directory's lock, keeps the last owner and the caller's own
// role, compares if_version there (identity.Store.At), and ends the person's sessions after the change.
func init() {
	handlers["persons.list"] = personsList
	handlers["persons.get"] = personsGet
	handlers["persons.add"] = personsAdd
	handlers["persons.set_role"] = personsSetRole
	handlers["persons.disable"] = personsDisable
	handlers["persons.enable"] = personsEnable
	handlers["persons.remove"] = personsRemove
	handlers["persons.add_owner"] = personsAddOwner
	handlers["persons.reset_password"] = personsResetPassword
	handlers["persons.reset_2fa"] = personsReset2FA
}

// apiPerson is a person as the contract shows them: never a password hash, a TOTP secret or a sign-in code.
func apiPerson(p identity.View) v1.Person {
	return v1.Person{ID: p.ID, Name: p.Name, Role: string(p.Role), Disabled: p.Disabled, Origin: p.Origin, Version: p.Version,
		Created: p.Created, HasPassword: p.HasPassword, TOTP: p.TOTP}
}

// afterPerson is the rule of a change of a person: one that is saved, and after which their sessions could not be ended,
// is partial with why, never failed; so is one the disk did not confirm (unconfirmed). Any other error means nothing was
// changed.
func afterPerson(id string, result any, err error, why string) (Outcome, error) {
	out := Outcome{Result: result, Target: id, Partial: unconfirmed(err)}
	if errors.Is(err, identity.ErrSessions) {
		out.Partial = append(out.Partial, v1.Partial{What: partSession, ID: id, Detail: why})
	}
	if err != nil && len(out.Partial) == 0 {
		return Outcome{Target: id}, err
	}
	return out, nil
}

// unconfirmed is the part of a change that was written, and that the disk did not confirm (ledger.ErrUnsynced): its effect is
// not known. It is nil for any other error. A handler that has the result gives it all the same: what is shown once, as a
// key or a code, would be lost.
func unconfirmed(err error) []v1.Partial {
	if !errors.Is(err, ledger.ErrUnsynced) {
		return nil
	}
	return unknownEffect("the change was written, but the disk did not confirm it")
}

const personSessions = "the change is made, and every request checks the person again, but their sessions could not be ended"

func personsList(s *Service, c *Call) (Outcome, error) {
	list, err := s.Identity.List(c.Request)
	if err != nil {
		return Outcome{}, err
	}
	out := v1.Persons{Persons: []v1.Person{}}
	for _, p := range list {
		out.Persons = append(out.Persons, apiPerson(p))
	}
	return Outcome{Result: &out}, nil
}

func personsGet(s *Service, c *Call) (Outcome, error) {
	in := c.Params.(*v1.PersonRef)
	p, err := s.Identity.At(in.IfVersion).Get(c.Request, in.Person)
	out := apiPerson(p)
	return afterPerson(in.Person, &out, err, personSessions)
}

// added is the result of persons.add and persons.add_owner. The code is in this result only (shownOnce).
func added(p identity.View, code *identity.SetupCode, err error) (Outcome, error) {
	partial := unconfirmed(err)
	if err != nil && partial == nil {
		return Outcome{}, err
	}
	out := v1.PersonAdded{Person: apiPerson(p)}
	if code != nil {
		out.Setup = &v1.SetupCode{Code: code.Code, Expires: code.Expires}
	}
	return Outcome{Result: &out, Target: p.ID, Partial: partial}, nil
}

func personsAdd(s *Service, c *Call) (Outcome, error) {
	in := c.Params.(*v1.PersonsAddParams)
	return added(s.Identity.Add(c.Request, identity.NewPerson{Name: in.Name, Role: identity.Role(in.Role),
		SetupCode: in.SetupCode}))
}

func personsAddOwner(s *Service, c *Call) (Outcome, error) {
	in := c.Params.(*v1.PersonsAddOwnerParams)
	return added(s.Identity.AddOwner(c.Request, in.Name, in.Password, in.SetupCode))
}

func personsSetRole(s *Service, c *Call) (Outcome, error) {
	in := c.Params.(*v1.PersonsSetRoleParams)
	p, err := s.Identity.At(in.IfVersion).SetRole(c.Request, in.Person, identity.Role(in.Role))
	out := apiPerson(p)
	return afterPerson(in.Person, &out, err, personSessions)
}

func personsDisable(s *Service, c *Call) (Outcome, error) {
	in := c.Params.(*v1.PersonRef)
	p, err := s.Identity.At(in.IfVersion).Disable(c.Request, in.Person)
	out := apiPerson(p)
	return afterPerson(in.Person, &out, err, personSessions)
}

func personsEnable(s *Service, c *Call) (Outcome, error) {
	in := c.Params.(*v1.PersonRef)
	p, err := s.Identity.At(in.IfVersion).Enable(c.Request, in.Person)
	out := apiPerson(p)
	return afterPerson(in.Person, &out, err, personSessions)
}

func personsRemove(s *Service, c *Call) (Outcome, error) {
	in := c.Params.(*v1.PersonRef)
	err := s.Identity.At(in.IfVersion).Remove(c.Request, in.Person)
	return afterPerson(in.Person, &v1.Removed{ID: in.Person}, err, personSessions)
}

func personsResetPassword(s *Service, c *Call) (Outcome, error) {
	in := c.Params.(*v1.PersonsResetPasswordParams)
	return afterPerson(in.Person, &v1.Done{}, s.Identity.ResetPassword(c.Request, in.Person, in.Password), personSessions)
}

func personsReset2FA(s *Service, c *Call) (Outcome, error) {
	in := c.Params.(*v1.PersonRef)
	p, err := s.Identity.At(in.IfVersion).Reset2FA(c.Request, in.Person)
	out := apiPerson(p)
	return afterPerson(in.Person, &out, err, personSessions)
}
