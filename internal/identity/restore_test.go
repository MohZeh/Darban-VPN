package identity

import (
	"errors"
	"os"
	"path/filepath"
	"testing"
)

// A person who is not enabled because a restore is unfinished keeps their sessions as they are, and the step of the last
// code is still kept at a sign-in.
func TestSettled(t *testing.T) {
	s, r, ids := staffed(t)
	owner := byPerson(ids[Owner])
	if _, err := s.Disable(owner, ids[Viewer]); err != nil {
		t.Fatal(err)
	}
	r.ids = nil
	journal := filepath.Join(filepath.Dir(s.Path), "restore.journal")
	if err := os.Mkdir(journal, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := s.Settled(); !errors.Is(err, ErrRestore) {
		t.Errorf("a journal that cannot be read: %v", err)
	}
	if err := os.Remove(journal); err != nil {
		t.Fatal(err)
	}
	if err := s.Settled(); err != nil {
		t.Errorf("no journal: %v", err)
	}
	if err := os.WriteFile(journal, []byte("id=1\nstate=swapped\ncreated=x\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Enable(owner, ids[Viewer]); !errors.Is(err, ErrRestore) || len(r.ids) != 0 {
		t.Errorf("enable: %v, sessions ended for %v", err, r.ids)
	}
	set := func(step int64) func(*Person) (bool, error) {
		return func(p *Person) (bool, error) {
			p.TOTP = &TOTP{Secret: "JBSWY3DPEHPK3PXP", Active: true, LastStep: step}
			return true, nil
		}
	}
	if err := s.Account(owner, "account.totp_confirm", set(1)); !errors.Is(err, ErrRestore) {
		t.Errorf("account.totp_confirm: %v", err)
	}
	if err := s.Account(owner, "auth.login", set(2)); err != nil {
		t.Errorf("auth.login: %v", err)
	}
	if p := mustLoad(s).find(ids[Owner]); p.TOTP == nil || p.TOTP.LastStep != 2 {
		t.Errorf("the owner: %+v", p.TOTP)
	}
}
