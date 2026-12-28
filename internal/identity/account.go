package identity

import (
	"crypto/subtle"
	"os"
	"path/filepath"
)

// The ways internal/auth reaches a person's own password, TOTP and first sign-in code. Only that package calls them:
// the verbs of sign-in and of a person's account go through it, and these never return the secrets to anyone else.

// Secrets is a copy of the person with id as the directory holds them now, their password hash, TOTP and first
// sign-in code included. A person who is not there is ErrNotFound.
func (s *Store) Secrets(id string) (Person, error) {
	d, err := load(s.Path)
	if err != nil {
		return Person{}, err
	}
	p := d.find(id)
	if p == nil {
		return Person{}, ErrNotFound
	}
	return *p, nil
}

// BySetup is the ID of the person whose first sign-in code is code and has not expired. Every code of the directory
// is compared, each in a time that does not depend on where they differ. None is ErrNotFound.
func (s *Store) BySetup(code string) (string, error) {
	d, err := load(s.Path)
	if err != nil {
		return "", err
	}
	hash, found := SetupHash(code), ""
	for _, p := range d.Persons {
		if p.Setup != nil && subtle.ConstantTimeCompare([]byte(p.Setup.Hash), []byte(hash)) == 1 &&
			p.Setup.Expires > s.now().Unix() {
			found = p.ID
		}
	}
	if found == "" {
		return "", ErrNotFound
	}
	return found, nil
}

// Account runs fn on the actor's own person, under the directory's lock, after the check of verb for req. When fn
// returns true and no error, the person's version grows by one and the directory is saved; otherwise nothing is
// written. While a restore is unfinished it is refused (Settled), but for auth.login, which must go on: it keeps only the
// step of the last code taken. With an error that wraps ledger.ErrUnsynced the change is made (Then).
func (s *Store) Account(req Request, verb string, fn func(p *Person) (bool, error)) error {
	if err := os.MkdirAll(filepath.Dir(s.Path), 0o700); err != nil {
		return err
	}
	unlock, err := lock(s.Path + ".lock")
	if err != nil {
		return err
	}
	defer unlock()
	d, err := load(s.Path)
	if err != nil {
		return err
	}
	decision, err := s.check(d, req, verb)
	if err != nil {
		return err
	}
	if decision.Person == nil {
		return ErrForbidden
	}
	if verb != "auth.login" {
		if err := s.Settled(); err != nil {
			return err
		}
	}
	keep, err := fn(decision.Person)
	if err != nil || !keep {
		return err
	}
	changed(decision.Person)
	return Unconfirmed(save(s.Path, d))
}
