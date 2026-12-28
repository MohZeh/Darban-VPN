package auth

import (
	"errors"
	"fmt"

	"github.com/MohZeh/Darban-VPN/v2/internal/identity"
	"github.com/MohZeh/Darban-VPN/v2/internal/ledger"
)

// ChangePassword is what account.password is given: the password again, the current code when TOTP is on, and the
// new password.
type ChangePassword struct {
	Recheck
	New string `json:"new_password"`
}

// Password is the verb account.password, with the password again: Recheck, then PasswordRechecked.
func (s *Service) Password(in ChangePassword) error {
	cur, err := s.recheckFor("account.password", in.Recheck)
	if err != nil {
		return err
	}
	return s.PasswordRechecked(cur, in.New)
}

// PasswordRechecked is the verb account.password for cur, what Recheck returned in the same request. The core refuses a short
// or common new password, and every other session of the person ends. The new password is hashed only after the old one was
// checked (B4-10).
func (s *Service) PasswordRechecked(cur Current, password string) (err error) {
	defer func() { s.noteRechecked("account.password", cur, err) }()
	if cur.proof == "" {
		return identity.ErrRecheck
	}
	hash, err := identity.HashPassword(password)
	if err != nil {
		return err
	}
	var seen string
	err = s.rechecked(cur, "account.password", func(p *identity.Person) {
		p.Password = hash
		seen = stamp(p)
	})
	return s.keepOnly(cur, seen, err)
}

// recheckFor is Recheck for verb, which records a refusal itself; once it passes, the verb records how it ended.
func (s *Service) recheckFor(verb string, in Recheck) (Current, error) {
	cur, err := s.Recheck(in)
	if err != nil {
		s.note(verb, in.Channel, in.Address, "", "", err)
	}
	return cur, err
}

func (s *Service) noteRechecked(verb string, cur Current, err error) {
	s.note(verb, cur.use.Channel, cur.use.Address, cur.Person, cur.Session, err)
}

// rechecked changes the person of cur for verb, under the directory's lock. Without the proof of Recheck it changes nothing,
// whatever the request says; and when the person's credentials are no longer those Recheck checked, as after a reset by
// root meanwhile, the session is one that has ended (B4-02).
func (s *Service) rechecked(cur Current, verb string, change func(p *identity.Person)) error {
	if cur.proof == "" {
		return identity.ErrRecheck
	}
	return s.Identity.Account(cur.Request, verb, func(p *identity.Person) (bool, error) {
		if stamp(p) != cur.proof {
			return false, ErrSession
		}
		change(p)
		return true, nil
	})
}

// Enrolment is a new TOTP secret, shown once, and the otpauth link of its QR code.
type Enrolment struct {
	Secret string `json:"secret"`
	URI    string `json:"uri"`
}

// TOTPEnroll is the verb account.totp_enroll, with the password again: Recheck, then TOTPEnrollRechecked.
func (s *Service) TOTPEnroll(in Recheck) (Enrolment, error) {
	cur, err := s.recheckFor("account.totp_enroll", in)
	if err != nil {
		return Enrolment{}, err
	}
	return s.TOTPEnrollRechecked(cur)
}

// TOTPEnrollRechecked is the verb account.totp_enroll for cur, what Recheck returned in the same request: a new secret, made
// and kept by the core, after the password and the current code when TOTP is on already. It signs in only once a code of it
// is confirmed (TOTPConfirm); until then a TOTP that is on keeps its old secret.
func (s *Service) TOTPEnrollRechecked(cur Current) (out Enrolment, err error) {
	defer func() { s.noteRechecked("account.totp_enroll", cur, err) }()
	secret, err := newSecret()
	if err != nil {
		return out, err
	}
	err = s.rechecked(cur, "account.totp_enroll", func(p *identity.Person) {
		if p.TOTP != nil && p.TOTP.Active {
			p.TOTP.Pending = secret
		} else {
			p.TOTP = &identity.TOTP{Secret: secret}
		}
		out = Enrolment{Secret: secret, URI: totpURI(secret, p.Name)}
	})
	// With ledger.ErrUnsynced the secret is kept, so it is given.
	if err != nil && !errors.Is(err, ledger.ErrUnsynced) {
		return Enrolment{}, err
	}
	return out, err
}

// Confirm is what account.totp_confirm is given: a code of the secret just enrolled.
type Confirm struct {
	Use
	Code string `json:"code"`
}

// TOTPConfirm is the verb account.totp_confirm: with a right code of the secret enrolled last, TOTP is on with that
// secret, and every other session of the person ends.
func (s *Service) TOTPConfirm(in Confirm) (err error) {
	var cur Current
	defer func() { s.note("account.totp_confirm", in.Channel, in.Address, cur.Person, cur.Session, err) }()
	if cur, err = s.checked(in.Use, "account.totp_confirm"); err != nil {
		return err
	}
	var seen string
	err = s.Identity.Account(cur.Request, "account.totp_confirm", func(p *identity.Person) (bool, error) {
		t := p.TOTP
		secret := ""
		switch {
		case t != nil && t.Pending != "":
			secret = t.Pending
		case t != nil && !t.Active:
			secret = t.Secret
		default:
			return false, fmt.Errorf("%w: no TOTP secret waits for a code", identity.ErrInvalid)
		}
		step, ok := checkCode(secret, in.Code, s.now(), 0)
		if !ok {
			return false, fmt.Errorf("%w: the code is not the secret's", ErrSignIn)
		}
		p.TOTP = &identity.TOTP{Secret: secret, Active: true, LastStep: max(step, t.LastStep)}
		seen = stamp(p)
		return true, nil
	})
	return s.keepOnly(cur, seen, err)
}

// TOTPDisable is the verb account.totp_disable, with the password again: Recheck, then TOTPDisableRechecked.
func (s *Service) TOTPDisable(in Recheck) error {
	cur, err := s.recheckFor("account.totp_disable", in)
	if err != nil {
		return err
	}
	return s.TOTPDisableRechecked(cur)
}

// TOTPDisableRechecked is the verb account.totp_disable for cur, what Recheck returned in the same request: after the password
// and the current code, TOTP is off, its secret gone, and every other session of the person ends.
func (s *Service) TOTPDisableRechecked(cur Current) (err error) {
	defer func() { s.noteRechecked("account.totp_disable", cur, err) }()
	var seen string
	err = s.rechecked(cur, "account.totp_disable", func(p *identity.Person) {
		p.TOTP = nil
		seen = stamp(p)
	})
	return s.keepOnly(cur, seen, err)
}
