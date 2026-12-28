package api

import (
	"fmt"

	v1 "github.com/MohZeh/Darban-VPN/v2/api/v1"
	"github.com/MohZeh/Darban-VPN/v2/internal/auth"
	"github.com/MohZeh/Darban-VPN/v2/internal/identity"
)

// The person's own account (G19b, #126): each verb is the one of internal/auth, on the person of the session. The three
// that ask for the password again take what the admission got from auth.Service.Recheck (Call.Current), so the password and
// the code are checked once for a request: a wrong one counts as one wrong try, and a right code is not refused as used.
// That value says what was checked in fields only internal/auth sets, so no request, and no handler, can claim it.
func init() {
	handlers["account.sessions"] = accountSessions
	handlers["account.sessions_end"] = accountSessionsEnd
	handlers["account.password"] = accountPassword
	handlers["account.totp_enroll"] = accountTOTPEnroll
	handlers["account.totp_confirm"] = accountTOTPConfirm
	handlers["account.totp_disable"] = accountTOTPDisable
}

// accountDone is the answer of a change of the person's credentials, which ends their other sessions. When the sessions
// could not be written after it, each of them, the one asking too, still has the stamp of the old credentials, and is
// refused at its next use.
func accountDone(c *Call, err error) (Outcome, error) {
	return afterPerson(c.Current.Person, &v1.Done{}, err,
		"the change is made, but the list of sessions could not be written: no session of the person works any more, so sign in again")
}

func accountSessions(s *Service, c *Call) (Outcome, error) {
	list, err := s.Auth.List(c.Use)
	if err != nil {
		return Outcome{}, err
	}
	out := v1.AccountSessions{Sessions: []v1.AccountSession{}}
	for _, x := range list {
		out.Sessions = append(out.Sessions, v1.AccountSession{ID: x.ID, Channel: string(x.Channel), Address: x.Address,
			Created: x.Created, Seen: x.Seen, Current: x.Current})
	}
	return Outcome{Result: &out}, nil
}

// accountSessionsEnd is the verb account.sessions_end: one session by its ID, or every one but the session asking.
func accountSessionsEnd(s *Service, c *Call) (Outcome, error) {
	in := c.Params.(*v1.AccountSessionsEndParams)
	if in.Others == (in.Session != "") {
		return Outcome{}, fmt.Errorf("%w: either one session, or the others", identity.ErrInvalid)
	}
	if in.Others {
		ended, err := s.Auth.EndOthers(c.Use)
		if err != nil {
			return Outcome{}, err
		}
		return Outcome{Result: &v1.Ended{Ended: ended}, Target: c.Current.Person}, nil
	}
	if err := s.Auth.End(c.Use, in.Session); err != nil {
		return Outcome{Target: in.Session}, err
	}
	return Outcome{Result: &v1.Ended{Ended: 1}, Target: in.Session}, nil
}

func accountPassword(s *Service, c *Call) (Outcome, error) {
	return accountDone(c, s.Auth.PasswordRechecked(c.Current, c.Params.(*v1.AccountPasswordParams).NewPassword))
}

// accountTOTPEnroll is the verb account.totp_enroll. The secret is in this result only (shownOnce).
func accountTOTPEnroll(s *Service, c *Call) (Outcome, error) {
	e, err := s.Auth.TOTPEnrollRechecked(c.Current)
	partial := unconfirmed(err)
	if err != nil && partial == nil {
		return Outcome{Target: c.Current.Person}, err
	}
	return Outcome{Result: &v1.Enrolment{Secret: e.Secret, URI: e.URI}, Target: c.Current.Person, Partial: partial}, nil
}

func accountTOTPConfirm(s *Service, c *Call) (Outcome, error) {
	return accountDone(c, s.Auth.TOTPConfirm(auth.Confirm{Use: c.Use, Code: c.Params.(*v1.AccountTOTPConfirmParams).Code}))
}

func accountTOTPDisable(s *Service, c *Call) (Outcome, error) {
	return accountDone(c, s.Auth.TOTPDisableRechecked(c.Current))
}
