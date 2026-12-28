package auth

import (
	"bytes"
	"errors"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/MohZeh/Darban-VPN/v2/internal/identity"
	"github.com/MohZeh/Darban-VPN/v2/internal/ledger"
	"github.com/MohZeh/Darban-VPN/v2/internal/programs"
)

const (
	origin   = "0123456789abcdef0123456789abcdef"
	password = "violet staple 4 river"
	home     = "127.0.0.1"
	far      = "203.0.113.7"
)

func TestMain(m *testing.M) {
	identity.HashWorkForTests(1000)
	os.Exit(m.Run())
}

var root = identity.Request{Channel: identity.Root}

// fixture is a service in a folder of its own, with a clock the test moves.
type fixture struct {
	*Service
	now     time.Time
	entries []Entry
}

func newFixture(t *testing.T) *fixture {
	t.Helper()
	f := &fixture{now: time.Unix(1_800_000_000, 0)}
	f.Service = New(filepath.Join(t.TempDir(), "varlib", "identity.json"))
	f.Now = func() time.Time { return f.now }
	f.Record = func(e Entry) { f.entries = append(f.entries, e) }
	f.Identity.Origin = func() (string, error) { return origin, nil }
	return f
}

func (f *fixture) wait(d time.Duration) { f.now = f.now.Add(d) }

// owner is an owner who took their first sign-in link on the local channel, and their session.
func (f *fixture) owner(t *testing.T) Granted {
	t.Helper()
	_, code, err := f.Identity.AddOwner(root, "Owner", "", true)
	if err != nil {
		t.Fatal(err)
	}
	g, err := f.Setup(Setup{Code: code.Code, Password: password, Channel: Local, Address: home})
	if err != nil {
		t.Fatalf("setup: %v", err)
	}
	return g
}

// person is one more person, added by the owner, who took their link.
func (f *fixture) person(t *testing.T, owner Granted, role identity.Role) Granted {
	t.Helper()
	cur, err := f.Recheck(Recheck{Use: Use{Token: owner.Token, Channel: Local, Address: home}, Password: password})
	if err != nil {
		t.Fatalf("recheck: %v", err)
	}
	_, code, err := f.Identity.Add(cur.Request, identity.NewPerson{Name: string(role), Role: role, SetupCode: true})
	if err != nil {
		t.Fatal(err)
	}
	g, err := f.Setup(Setup{Code: code.Code, Password: password, Channel: Local, Address: home})
	if err != nil {
		t.Fatal(err)
	}
	return g
}

func use(g Granted, ch Channel, address string) Use {
	return Use{Token: g.Token, Channel: ch, Address: address}
}

func codeNow(t *testing.T, secret string, now time.Time) string {
	t.Helper()
	code, err := codeAt(secret, stepOf(now))
	if err != nil {
		t.Fatal(err)
	}
	return code
}

// H7: before the first sign-in there is no person and no session, and every request is refused.
func TestNothingBeforeTheFirstSignIn(t *testing.T) {
	f := newFixture(t)
	if list, err := f.Identity.List(root); err != nil || len(list) != 0 {
		t.Fatalf("persons: %v, %v", list, err)
	}
	someone := strings.Repeat("a", 32)
	if _, err := f.Login(Login{Person: someone, Password: password, Channel: Local, Address: home}); !errors.Is(err, ErrSignIn) {
		t.Errorf("login: %v", err)
	}
	for _, pw := range []string{"", "admin", "password", "darban"} {
		if _, err := f.Login(Login{Person: someone, Password: pw, Channel: Local, Address: "127.0.0.2"}); !errors.Is(err, ErrSignIn) &&
			!errors.Is(err, ErrSlowDown) {
			t.Errorf("a default password %q: %v", pw, err)
		}
	}
	if _, err := f.Setup(Setup{Code: strings.Repeat("0", 40), Password: password, Channel: Local, Address: home}); !errors.Is(err, ErrSetup) {
		t.Errorf("setup: %v", err)
	}
	u := Use{Token: strings.Repeat("0", 64), Channel: Local, Address: home}
	if _, err := f.Session(u); !errors.Is(err, ErrSession) {
		t.Errorf("session: %v", err)
	}
	if _, err := f.List(u); !errors.Is(err, ErrSession) {
		t.Errorf("sessions: %v", err)
	}
	if _, err := f.Recheck(Recheck{Use: u, Password: password}); !errors.Is(err, ErrSession) {
		t.Errorf("recheck: %v", err)
	}
	if _, err := os.Stat(filepath.Join(f.Dir, "identity.json")); !os.IsNotExist(err) {
		t.Errorf("a directory was made: %v", err)
	}
}

// The first sign-in link works once, and only in its 30 minutes; a weak password does not use it up.
func TestSetupCodeWorksOnce(t *testing.T) {
	f := newFixture(t)
	p, code, err := f.Identity.AddOwner(root, "Owner", "", true)
	if err != nil {
		t.Fatal(err)
	}
	in := Setup{Code: code.Code, Password: "password12", Channel: Local, Address: home}
	if _, err := f.Setup(in); !errors.Is(err, identity.ErrPassword) {
		t.Fatalf("a common password: %v", err)
	}
	in.Password = password
	g, err := f.Setup(in)
	if err != nil || g.Person != p.ID || len(g.Token) != 64 || g.Expires != f.now.Add(TotalLife).Unix() {
		t.Fatalf("setup: %+v, %v", g, err)
	}
	if _, err := f.Setup(in); !errors.Is(err, ErrSetup) {
		t.Errorf("the link again: %v", err)
	}
	if v, _ := f.Identity.Lookup(p.ID); !v.HasPassword {
		t.Error("no password after the setup")
	}
	if _, err := f.Login(Login{Person: p.ID, Password: password, Channel: Internet, Address: far}); err != nil {
		t.Errorf("login with the new password: %v", err)
	}
	_, late, err := f.Identity.AddOwner(root, "Late", "", true)
	if err != nil {
		t.Fatal(err)
	}
	f.wait(identity.SetupLife + time.Second)
	if _, err := f.Setup(Setup{Code: late.Code, Password: password, Channel: Local, Address: home}); !errors.Is(err, ErrSetup) {
		t.Errorf("an expired link: %v", err)
	}
	// B4-10: nothing is hashed before the code is found, so a wrong code with a weak password is a wrong code.
	if _, err := f.Setup(Setup{Code: strings.Repeat("0", 40), Password: "password12", Channel: Local, Address: home}); !errors.Is(err, ErrSetup) {
		t.Errorf("a wrong code with a weak password: %v", err)
	}
}

func TestSessionLife(t *testing.T) {
	f := newFixture(t)
	g := f.owner(t)
	u := use(g, Local, home)
	data, _ := os.ReadFile(filepath.Join(f.Dir, SessionsFile))
	if bytes.Contains(data, []byte(g.Token)) || !bytes.Contains(data, []byte(tokenHash(g.Token))) {
		t.Error("the sessions keep the token, or not its hash")
	}
	// Idle: each use moves the end of the 30 minutes; the 12 hours do not move.
	for range 24 {
		f.wait(IdleLife - time.Minute)
		if cur, err := f.Session(u); err != nil || cur.Person != g.Person || cur.Session != g.Session {
			t.Fatalf("after %v: %+v, %v", f.now.Sub(time.Unix(g.Expires, 0).Add(-TotalLife)), cur, err)
		}
	}
	f.wait(IdleLife - time.Minute)
	if _, err := f.Session(u); !errors.Is(err, ErrSession) {
		t.Errorf("after 12 hours: %v", err)
	}
	g, err := f.Login(Login{Person: g.Person, Password: password, Channel: Local, Address: home})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.Session(use(g, Internet, far)); !errors.Is(err, ErrSession) {
		t.Errorf("a local session from the internet: %v", err)
	}
	f.wait(IdleLife)
	if _, err := f.Session(use(g, Local, home)); !errors.Is(err, ErrSession) {
		t.Errorf("after 30 idle minutes: %v", err)
	}
	g, _ = f.Login(Login{Person: g.Person, Password: password, Channel: Local, Address: home})
	if err := f.Logout(use(g, Local, home)); err != nil {
		t.Fatal(err)
	}
	if _, err := f.Session(use(g, Local, home)); !errors.Is(err, ErrSession) {
		t.Errorf("after logout: %v", err)
	}
}

// A role change, disabling or removing a person, and root's reset of their password or TOTP end their sessions at
// once, through the identity directory's hook; darban-core persons reaches the same store (SessionsFor).
func TestChangesOfAPersonEndTheirSessions(t *testing.T) {
	f := newFixture(t)
	owner := f.owner(t)
	cur, err := f.Recheck(Recheck{Use: use(owner, Local, home), Password: password})
	if err != nil {
		t.Fatal(err)
	}
	steps := map[string]func(id string) error{
		"role":  func(id string) error { _, err := f.Identity.SetRole(cur.Request, id, identity.Viewer); return err },
		"off":   func(id string) error { _, err := f.Identity.Disable(cur.Request, id); return err },
		"gone":  func(id string) error { return f.Identity.Remove(cur.Request, id) },
		"reset": func(id string) error { return f.Identity.ResetPassword(root, id, "amber lantern 7 field") },
		"2fa": func(id string) error {
			sessions := SessionsFor(f.Identity.Path).(*Sessions)
			sessions.Now = f.Now
			s := &identity.Store{Path: f.Identity.Path, Sessions: sessions, Now: f.Now}
			_, err := s.Reset2FA(root, id)
			return err
		},
	}
	for name, step := range steps {
		g := f.person(t, owner, identity.Operator)
		if _, err := f.Session(use(g, Local, home)); err != nil {
			t.Fatal(err)
		}
		if err := step(g.Person); err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if _, err := f.Session(use(g, Local, home)); !errors.Is(err, ErrSession) {
			t.Errorf("%s: the session goes on: %v", name, err)
		}
	}
	if _, err := f.Session(use(owner, Local, home)); err != nil {
		t.Errorf("the owner's session ended too: %v", err)
	}
}

// persons.enable brings no old session back, also when the end of sessions failed at the disable; the person signs in again
// with the password they had.
func TestEnablingAPersonBringsNoSessionBack(t *testing.T) {
	f := newFixture(t)
	owner := f.owner(t)
	cur, err := f.Recheck(Recheck{Use: use(owner, Local, home), Password: password})
	if err != nil {
		t.Fatal(err)
	}
	g := f.person(t, owner, identity.Operator)
	kept := *f.Identity
	kept.Sessions = nil
	if _, err := kept.Disable(cur.Request, g.Person); err != nil {
		t.Fatal(err)
	}
	if _, err := f.Identity.Enable(cur.Request, g.Person); err != nil {
		t.Fatal(err)
	}
	if _, err := f.Session(use(g, Local, home)); !errors.Is(err, ErrSession) {
		t.Errorf("a session from before goes on: %v", err)
	}
}

// B4-02: a sign-in whose password was checked before a reset never holds a session after it, whichever step of the
// reset comes between the check and the session.
func TestSignInRacesAReset(t *testing.T) {
	f := newFixture(t)
	g := f.owner(t)
	addr := netip.MustParseAddr(home)
	const next = "amber lantern 7 field"

	// verify, then the reset (the directory, then the end of the sessions), then open.
	seen, err := f.verify(Local, addr, g.Person, "", password, "")
	if err != nil {
		t.Fatal(err)
	}
	if err := f.Identity.ResetPassword(root, g.Person, next); err != nil {
		t.Fatal(err)
	}
	if _, err := f.sessions().open(g.Person, "", Local, addr, seen, f.credentials, f.console); !errors.Is(err, ErrSignIn) {
		t.Errorf("a session opened after the reset: %v", err)
	}

	// verify, open, then a reset whose end of the sessions never ran (it stopped between the two steps).
	seen, err = f.verify(Local, addr, g.Person, "", next, "")
	if err != nil {
		t.Fatal(err)
	}
	late, err := f.sessions().open(g.Person, "", Local, addr, seen, f.credentials, f.console)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.Session(use(late, Local, home)); err != nil {
		t.Fatalf("the session before the reset: %v", err)
	}
	bare := &identity.Store{Path: f.Identity.Path, Now: f.Now}
	if err := bare.ResetPassword(root, g.Person, password); err != nil {
		t.Fatal(err)
	}
	if _, err := f.Session(use(late, Local, home)); !errors.Is(err, ErrSession) {
		t.Errorf("the session lives on after the reset: %v", err)
	}
	if _, err := f.Session(use(g, Local, home)); !errors.Is(err, ErrSession) {
		t.Errorf("the first session lives on after the resets: %v", err)
	}
}

func TestTOTP(t *testing.T) {
	f := newFixture(t)
	g := f.owner(t)
	u := use(g, Local, home)
	other, err := f.Login(Login{Person: g.Person, Password: password, Channel: Internet, Address: far})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.TOTPEnroll(Recheck{Use: u, Password: "amber lantern 7 field"}); !errors.Is(err, ErrSignIn) {
		t.Errorf("enrol without the password: %v", err)
	}
	f.wait(LongestWait)
	first, err := f.TOTPEnroll(Recheck{Use: u, Password: password})
	if err != nil || !strings.HasPrefix(first.URI, "otpauth://totp/Darban:Owner?") || !strings.Contains(first.URI, first.Secret) {
		t.Fatalf("enrol: %+v, %v", first, err)
	}
	// Not on before its first code.
	if _, err := f.Login(Login{Person: g.Person, Password: password, Channel: Local, Address: home}); err != nil {
		t.Errorf("login before the first code: %v", err)
	}
	if err := f.TOTPConfirm(Confirm{Use: u, Code: "000000"}); !errors.Is(err, ErrSignIn) {
		t.Errorf("a wrong first code: %v", err)
	}
	code := codeNow(t, first.Secret, f.now)
	if err := f.TOTPConfirm(Confirm{Use: u, Code: code}); err != nil {
		t.Fatalf("confirm: %v", err)
	}
	if _, err := f.Session(use(other, Internet, far)); !errors.Is(err, ErrSession) {
		t.Errorf("another session lives on after TOTP came on: %v", err)
	}
	login := Login{Person: g.Person, Password: password, Channel: Local, Address: home}
	if _, err := f.Login(login); !errors.Is(err, ErrTOTPRequired) {
		t.Errorf("login without the code: %v", err)
	}
	login.Code = code
	if _, err := f.Login(login); !errors.Is(err, ErrSignIn) {
		t.Errorf("the confirmed code again: %v", err)
	}
	f.wait(LongestWait + totpPeriod*time.Second)
	login.Code = codeNow(t, first.Secret, f.now)
	if _, err := f.Login(login); err != nil {
		t.Fatalf("login with the code: %v", err)
	}
	if _, err := f.Login(login); !errors.Is(err, ErrSignIn) {
		t.Errorf("a code used twice: %v", err)
	}
	f.wait(LongestWait)
	login.Code = "123456"
	if _, err := f.Login(login); !errors.Is(err, ErrSignIn) {
		t.Errorf("a wrong code: %v", err)
	}

	// A new phone: the password and the current code again; without the code it fails.
	f.wait(LongestWait + totpPeriod*time.Second)
	if _, err := f.TOTPEnroll(Recheck{Use: u, Password: password}); !errors.Is(err, ErrTOTPRequired) {
		t.Errorf("enrol again without the code: %v", err)
	}
	second, err := f.TOTPEnroll(Recheck{Use: u, Password: password, Code: codeNow(t, first.Secret, f.now)})
	if err != nil || second.Secret == first.Secret {
		t.Fatalf("enrol again: %+v, %v", second, err)
	}
	if p, _ := f.Identity.Secrets(g.Person); p.TOTP == nil || p.TOTP.Secret != first.Secret || p.TOTP.Pending != second.Secret {
		t.Errorf("the old secret must sign in until the new one is confirmed: %+v", p.TOTP)
	}
	f.wait(totpPeriod * time.Second)
	if err := f.TOTPConfirm(Confirm{Use: u, Code: codeNow(t, second.Secret, f.now)}); err != nil {
		t.Fatalf("confirm the new phone: %v", err)
	}
	f.wait(totpPeriod * time.Second)
	login.Code = codeNow(t, first.Secret, f.now)
	if _, err := f.Login(login); !errors.Is(err, ErrSignIn) {
		t.Errorf("the old phone still signs in: %v", err)
	}

	// Off: the password and the current code.
	f.wait(LongestWait + totpPeriod*time.Second)
	if err := f.TOTPDisable(Recheck{Use: u, Password: password}); !errors.Is(err, ErrTOTPRequired) {
		t.Errorf("off without the code: %v", err)
	}
	if err := f.TOTPDisable(Recheck{Use: u, Password: password, Code: codeNow(t, second.Secret, f.now)}); err != nil {
		t.Fatalf("off: %v", err)
	}
	login.Code = ""
	if _, err := f.Login(login); err != nil {
		t.Errorf("login after TOTP is off: %v", err)
	}
}

// RFC 6238, appendix B, the SHA-1 rows, cut to six digits.
func TestCodesOfRFC6238(t *testing.T) {
	secret := base32NoPad.EncodeToString([]byte("12345678901234567890"))
	for at, want := range map[int64]string{59: "287082", 1111111109: "081804", 1234567890: "005924", 2000000000: "279037"} {
		if got, err := codeAt(secret, at/totpPeriod); err != nil || got != want {
			t.Errorf("at %d: %s, %v, want %s", at, got, err, want)
		}
	}
	now := time.Unix(1111111109, 0)
	if step, ok := checkCode(secret, "081804", now, 0); !ok || step != stepOf(now) {
		t.Error("the code of now")
	}
	for _, bad := range []string{"81804", "0818040", "08180a", " 081804"} {
		if _, ok := checkCode(secret, bad, now, 0); ok {
			t.Errorf("%q taken", bad)
		}
	}
	if _, ok := checkCode(secret, "081804", now, stepOf(now)); ok {
		t.Error("a code of a step already used")
	}
}

func TestPasswordChange(t *testing.T) {
	f := newFixture(t)
	g := f.owner(t)
	other, _ := f.Login(Login{Person: g.Person, Password: password, Channel: VPN, Address: "10.8.0.2"})
	in := ChangePassword{Recheck: Recheck{Use: use(g, Local, home), Password: password}, New: "qwertyuiop1"}
	if err := f.Password(in); !errors.Is(err, identity.ErrPassword) {
		t.Errorf("a common new password: %v", err)
	}
	in.New = "amber lantern 7 field"
	if err := f.Password(in); err != nil {
		t.Fatal(err)
	}
	if _, err := f.Session(use(g, Local, home)); err != nil {
		t.Errorf("the session that changed it: %v", err)
	}
	if _, err := f.Session(use(other, VPN, "10.8.0.2")); !errors.Is(err, ErrSession) {
		t.Errorf("another session: %v", err)
	}
	if _, err := f.Login(Login{Person: g.Person, Password: password, Channel: Local, Address: home}); !errors.Is(err, ErrSignIn) {
		t.Errorf("the old password: %v", err)
	}
	f.wait(LongestWait)
	if _, err := f.Login(Login{Person: g.Person, Password: in.New, Channel: Local, Address: home}); err != nil {
		t.Errorf("the new password: %v", err)
	}
}

// The password again: what persons.add, persons.remove and backup.set_key need through a console (G18 calls it).
func TestRecheck(t *testing.T) {
	f := newFixture(t)
	g := f.owner(t)
	plain, err := f.Session(use(g, Local, home))
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := f.Identity.Add(plain.Request, identity.NewPerson{Name: "x", Role: identity.Viewer}); !errors.Is(err, identity.ErrRecheck) {
		t.Errorf("add with the session only: %v", err)
	}
	if _, err := f.Recheck(Recheck{Use: use(g, Local, home), Password: "amber lantern 7 field"}); !errors.Is(err, ErrSignIn) {
		t.Errorf("a wrong password: %v", err)
	}
	f.wait(LongestWait)
	cur, err := f.Recheck(Recheck{Use: use(g, Local, home), Password: password})
	if err != nil || !cur.Request.Rechecked || cur.Person != g.Person {
		t.Fatalf("recheck: %+v, %v", cur, err)
	}
	if _, _, err := f.Identity.Add(cur.Request, identity.NewPerson{Name: "x", Role: identity.Viewer}); err != nil {
		t.Errorf("add after the password again: %v", err)
	}
	if _, err := f.Identity.Check(plain.Request, "backup.set_key"); !errors.Is(err, identity.ErrRecheck) {
		t.Errorf("backup.set_key with the session only: %v", err)
	}
	if _, err := f.Identity.Check(cur.Request, "backup.set_key"); err != nil {
		t.Errorf("backup.set_key after the password again: %v", err)
	}
}

// What Recheck returned changes the account, and nothing else does: not a session alone, not a request that says it was
// checked, and not a check of credentials that root has reset since.
func TestOnlyARecheckChangesTheAccount(t *testing.T) {
	f := newFixture(t)
	g := f.owner(t)
	const next = "amber lantern 7 field"
	steps := map[string]func(cur Current) error{
		"password": func(cur Current) error { return f.PasswordRechecked(cur, next) },
		"enroll":   func(cur Current) error { _, err := f.TOTPEnrollRechecked(cur); return err },
		"disable":  func(cur Current) error { return f.TOTPDisableRechecked(cur) },
	}
	checked, err := f.Recheck(Recheck{Use: use(g, Local, home), Password: password})
	if err != nil {
		t.Fatal(err)
	}
	if err := f.Identity.ResetPassword(root, g.Person, password); err != nil {
		t.Fatal(err)
	}
	g, err = f.Login(Login{Person: g.Person, Password: password, Channel: Local, Address: home})
	if err != nil {
		t.Fatal(err)
	}
	plain, err := f.Session(use(g, Local, home))
	if err != nil {
		t.Fatal(err)
	}
	said := plain
	said.Request.Rechecked = true
	before, err := os.ReadFile(f.Identity.Path)
	if err != nil {
		t.Fatal(err)
	}
	for name, step := range steps {
		if err := step(plain); !errors.Is(err, identity.ErrRecheck) {
			t.Errorf("%s with a session: %v", name, err)
		}
		if err := step(said); !errors.Is(err, identity.ErrRecheck) {
			t.Errorf("%s with a request that says it was checked: %v", name, err)
		}
		if err := step(checked); !errors.Is(err, ErrSession) {
			t.Errorf("%s with a check from before a reset: %v", name, err)
		}
	}
	if after, _ := os.ReadFile(f.Identity.Path); !bytes.Equal(before, after) {
		t.Error("a refused change was written")
	}
	// Saved, and the other sessions not ended: an error of its own, never "nothing was changed".
	cur, err := f.Recheck(Recheck{Use: use(g, Local, home), Password: password})
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(f.Dir, SessionsFile), []byte("{"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := f.PasswordRechecked(cur, next); !errors.Is(err, identity.ErrSessions) {
		t.Errorf("a change without its sessions: %v", err)
	}
	if after, _ := os.ReadFile(f.Identity.Path); bytes.Equal(before, after) {
		t.Error("the new password was not saved")
	}
}

// Wrong attempts never lock an account: they slow it down per channel, ban an address for a while, and the
// internet never touches the local channel.
func TestWrongAttempts(t *testing.T) {
	f := newFixture(t)
	g := f.owner(t)
	wrong := func(address string, ch Channel) error {
		_, err := f.Login(Login{Person: g.Person, Password: "amber lantern 7 field", Channel: ch, Address: address})
		return err
	}
	// Spread over many addresses, each wrong attempt makes the next wait longer, up to 30 seconds.
	for i, want := range []int64{1, 2, 4, 8, 16, 30, 30} {
		addr := netip.AddrFrom4([4]byte{198, 51, 100, byte(i + 1)}).String()
		if err := wrong(addr, Internet); !errors.Is(err, ErrSignIn) {
			t.Fatalf("attempt %d: %v", i+1, err)
		}
		var r *Refusal
		probe := netip.AddrFrom4([4]byte{198, 51, 100, byte(i + 101)}).String()
		if err := wrong(probe, Internet); !errors.As(err, &r) || !errors.Is(err, ErrSlowDown) || r.Until-f.now.Unix() != want {
			t.Fatalf("after attempt %d: %v, want a wait of %d", i+1, err, want)
		}
		// The local channel is untouched.
		if _, err := f.Login(Login{Person: g.Person, Password: password, Channel: Local, Address: home}); err != nil {
			t.Fatalf("local after %d internet attempts: %v", i+1, err)
		}
		f.wait(time.Duration(want) * time.Second)
	}
	// Never locked: the right password, once the wait is over.
	if _, err := f.Login(Login{Person: g.Person, Password: password, Channel: Internet, Address: far}); err != nil {
		t.Fatalf("the right password from the internet: %v", err)
	}

	// From one address, BanAfter wrong attempts ban it, longer each time, up to 24 hours.
	nobody := func(i int) string { return strings.Repeat("0", 28) + string("0123456789abcdef"[i%16]) + "fff" }
	for round, want := range []time.Duration{15 * time.Minute, 30 * time.Minute, time.Hour, 2 * time.Hour,
		4 * time.Hour, 8 * time.Hour, 16 * time.Hour, 24 * time.Hour, 24 * time.Hour} {
		for i := range BanAfter {
			_, err := f.Login(Login{Person: nobody(i), Password: password, Channel: Internet, Address: far})
			if !errors.Is(err, ErrSignIn) {
				t.Fatalf("round %d, attempt %d: %v", round+1, i+1, err)
			}
		}
		var r *Refusal
		_, err := f.Login(Login{Person: g.Person, Password: password, Channel: Internet, Address: far})
		if !errors.As(err, &r) || !errors.Is(err, ErrBanned) || r.Until-f.now.Unix() != int64(want/time.Second) {
			t.Fatalf("round %d: %v, want a ban of %v", round+1, err, want)
		}
		// The core refuses a banned address with a session too; the same address on the local channel is not banned.
		if _, err := f.Session(use(g, Internet, far)); !errors.Is(err, ErrBanned) {
			t.Errorf("a session from a banned address: %v", err)
		}
		if _, err := f.Login(Login{Person: g.Person, Password: password, Channel: Local, Address: far}); err != nil {
			t.Errorf("the banned address on the local channel: %v", err)
		}
		f.wait(want + time.Second)
	}

	// The state lives in files: another run of the core sees the ban.
	for i := range BanAfter {
		f.Login(Login{Person: nobody(i), Password: password, Channel: VPN, Address: "10.8.0.9"})
	}
	again := New(f.Identity.Path)
	again.Now = f.Now
	if _, err := again.Login(Login{Person: g.Person, Password: password, Channel: VPN, Address: "10.8.0.9"}); !errors.Is(err, ErrBanned) {
		t.Errorf("another run: %v", err)
	}
	if list, err := again.Bans(VPN); err != nil || len(list) != 1 || list[0].Address != "10.8.0.9" {
		t.Errorf("bans: %+v, %v", list, err)
	}
	if err := f.Unban(VPN, "10.8.0.9"); err != nil {
		t.Fatalf("unban: %v", err)
	}
	if _, err := again.Login(Login{Person: g.Person, Password: password, Channel: VPN, Address: "10.8.0.9"}); err != nil {
		t.Errorf("after unban: %v", err)
	}
}

// H8: the address is the connection's own, one IP address; no header a proxy sets is ever read.
func TestNoProxyHeaders(t *testing.T) {
	for _, bad := range []string{"", "203.0.113.7, 10.0.0.1", "203.0.113.7:443", "[2001:db8::1]:443", "fe80::1%eth0",
		"unknown", " 203.0.113.7"} {
		if _, err := ParseAddress(bad); !errors.Is(err, identity.ErrInvalid) {
			t.Errorf("%q taken", bad)
		}
	}
	if a, err := ParseAddress("::ffff:203.0.113.7"); err != nil || a.String() != far {
		t.Errorf("an IPv4 address in IPv6: %v, %v", a, err)
	}
	headers := []string{"x-forwarded-for", "x-real-ip", "forwarded-for"}
	repo := filepath.Join("..", "..")
	for _, top := range []string{"cmd", "internal", "lib", "bin", "setup", "systemd"} {
		filepath.WalkDir(filepath.Join(repo, top), func(path string, d os.DirEntry, err error) error {
			if err != nil || d.IsDir() || strings.HasSuffix(path, "_test.go") {
				return err
			}
			data, err := os.ReadFile(path)
			if err != nil {
				return err
			}
			for _, h := range headers {
				if bytes.Contains(bytes.ToLower(data), []byte(h)) {
					t.Errorf("%s names %s", path, h)
				}
			}
			return nil
		})
	}
}

func TestSessionsOfAPerson(t *testing.T) {
	f := newFixture(t)
	g := f.owner(t)
	second, _ := f.Login(Login{Person: g.Person, Password: password, Channel: VPN, Address: "10.8.0.2"})
	third, _ := f.Login(Login{Person: g.Person, Password: password, Channel: Internet, Address: far})
	viewer := f.person(t, g, identity.Viewer)
	f.wait(time.Second)
	list, err := f.List(use(g, Local, home))
	if err != nil || len(list) != 3 || !list[0].Current || list[0].ID != g.Session {
		t.Fatalf("list: %+v, %v", list, err)
	}
	if err := f.End(use(viewer, Local, home), second.Session); !errors.Is(err, identity.ErrNotFound) {
		t.Errorf("another person's session: %v", err)
	}
	if err := f.End(use(g, Local, home), second.Session); err != nil {
		t.Fatal(err)
	}
	if _, err := f.Session(use(second, VPN, "10.8.0.2")); !errors.Is(err, ErrSession) {
		t.Errorf("an ended session: %v", err)
	}
	if ended, err := f.EndOthers(use(g, Local, home)); err != nil || ended != 1 {
		t.Fatalf("the others: %d, %v", ended, err)
	}
	if _, err := f.Session(use(third, Internet, far)); !errors.Is(err, ErrSession) {
		t.Errorf("another session after ending the others: %v", err)
	}
	if _, err := f.Session(use(viewer, Local, home)); err != nil {
		t.Errorf("another person's session ended: %v", err)
	}
	// Each request records who asked.
	last := f.entries[len(f.entries)-1]
	if last.Verb != "account.sessions_end" || last.Person != g.Person || last.Session != g.Session || last.Result != "ok" ||
		last.Address != home {
		t.Errorf("the record: %+v", last)
	}
}

// H6 and H2: a store that cannot be read stops the request, and is left as it was.
func TestDamagedStores(t *testing.T) {
	f := newFixture(t)
	g := f.owner(t)
	sessions := filepath.Join(f.Dir, SessionsFile)
	attempts := filepath.Join(f.Dir, "attempts-local.json")
	good, err := os.ReadFile(sessions)
	if err != nil {
		t.Fatal(err)
	}
	damages := map[string][]byte{
		"cut short":   good[:len(good)/2],
		"unknown key": bytes.Replace(good, []byte(`"version"`), []byte(`"extra": 1, "version"`), 1),
		"key in case": bytes.Replace(good, []byte(`"sessions"`), []byte(`"Sessions"`), 1),
		// A key that is missing is not an empty list.
		"no key":     []byte("{}"),
		"no version": []byte(`{"sessions": []}`),
		"no list":    []byte(`{"version": 1}`),
	}
	for name, data := range damages {
		os.WriteFile(sessions, data, 0o600)
		if _, err := f.Session(use(g, Local, home)); !errors.Is(err, ledger.ErrDamaged) {
			t.Errorf("sessions %s: %v", name, err)
		}
		if _, err := f.Login(Login{Person: g.Person, Password: password, Channel: Local, Address: home}); !errors.Is(err, ledger.ErrDamaged) {
			t.Errorf("login with sessions %s: %v", name, err)
		}
		if now, _ := os.ReadFile(sessions); !bytes.Equal(now, data) {
			t.Errorf("sessions %s were written over", name)
		}
	}
	os.WriteFile(sessions, good, 0o600)
	for _, text := range []string{`{"version": 1, "addresses": [], "accounts": [], "Accounts": []}`, "{}",
		`{"addresses": [], "accounts": []}`, `{"version": 1, "addresses": []}`, `{"version": 1, "accounts": []}`} {
		os.WriteFile(attempts, []byte(text), 0o600)
		if _, err := f.Login(Login{Person: g.Person, Password: password, Channel: Local, Address: home}); !errors.Is(err, ledger.ErrDamaged) {
			t.Errorf("login with the attempts %s: %v", text, err)
		}
		if now, _ := os.ReadFile(attempts); string(now) != text {
			t.Errorf("the attempts %s were written over: %s", text, now)
		}
	}
	if _, err := f.Login(Login{Person: g.Person, Password: password, Channel: Internet, Address: far}); err != nil {
		t.Errorf("another channel's attempts are their own: %v", err)
	}
}

func TestCommandLine(t *testing.T) {
	dir := t.TempDir()
	s := New(filepath.Join(dir, "identity.json"))
	s.Identity.Origin = func() (string, error) { return origin, nil }
	_, code, err := s.Identity.AddOwner(root, "Owner", "", true)
	if err != nil {
		t.Fatal(err)
	}
	call := func(stdin string, args ...string) (int, string, string) {
		var out, errOut bytes.Buffer
		rc := Run(append(args, "--dir", dir), strings.NewReader(stdin), &out, &errOut)
		return rc, out.String(), errOut.String()
	}
	rc, out, _ := call(`{"code": "`+code.Code+`", "password": "`+password+`", "channel": "local", "address": "127.0.0.1"}`, "setup")
	if rc != 0 || !strings.Contains(out, `"token":"`) {
		t.Fatalf("setup: %d %q", rc, out)
	}
	for name, in := range map[string]string{
		"an unknown key": `{"token": "x", "channel": "local", "address": "127.0.0.1", "admin": true}`,
		"a key in case":  `{"Token": "x", "channel": "local", "address": "127.0.0.1"}`,
		"a key twice":    `{"token": "x", "token": "y", "channel": "local", "address": "127.0.0.1"}`,
		"no session":     `{"token": "x", "channel": "local", "address": "127.0.0.1"}`,
	} {
		if rc, _, errText := call(in, "session"); rc != 4 || !strings.HasPrefix(errText, "REFUSED: ") {
			t.Errorf("%s: %d %q", name, rc, errText)
		}
	}
	if rc, out, _ := call("", "bans", "--channel", "internet"); rc != 0 || out != "{\"bans\":[]}\n" {
		t.Errorf("bans: %d %q", rc, out)
	}
	for _, args := range [][]string{{}, {"login", "--channel", "local"}, {"bans"}, {"unban", "--channel", "vpn"}, {"nothing"}} {
		if rc, _, errText := call("{}", args...); rc != 2 || !strings.Contains(errText, "darban-core auth") {
			t.Errorf("%v: %d", args, rc)
		}
	}
}

// A session is bound to the console it was opened through, and to the key it had then: no other console uses its token,
// and the session ends with the console.
func TestASessionIsOfItsConsole(t *testing.T) {
	f := newFixture(t)
	none := f.owner(t)
	made := func(name string, kind identity.Kind, reach identity.Reach) string {
		p, _, err := f.Programs.Add(root, programs.New{Name: name, Kind: kind, Scopes: identity.Scopes, Reach: reach})
		if err != nil {
			t.Fatal(err)
		}
		return p.ID
	}
	one, two := made("One", identity.Console, ""), made("Two", identity.Console, "")
	open := func(program string) Granted {
		t.Helper()
		g, err := f.Login(Login{Person: none.Person, Password: password, Channel: Local, Address: home, Program: program})
		if err != nil {
			t.Fatal(err)
		}
		return g
	}
	through := func(g Granted, program string) error {
		_, err := f.Session(Use{Token: g.Token, Channel: Local, Address: home, Program: program})
		return err
	}
	a := open(one)
	if cur, err := f.Session(Use{Token: a.Token, Channel: Local, Address: home, Program: one}); err != nil || cur.Request.Actor.Program != one {
		t.Errorf("through its own console: %+v, %v", cur, err)
	}
	for name, err := range map[string]error{"another console": through(a, two), "no console": through(a, ""),
		"a session of no console": through(none, one)} {
		if !errors.Is(err, ErrSession) {
			t.Errorf("%s: %v", name, err)
		}
	}
	if err := through(a, one); err != nil {
		t.Errorf("the session ended with a use through another: %v", err)
	}

	ends := map[string]func(id string) error{
		"disable": func(id string) error { _, err := f.Programs.Disable(root, id); return err },
		"new key": func(id string) error { _, _, err := f.Programs.NewKey(root, id); return err },
		"remove":  func(id string) error { return f.Programs.Remove(root, id) },
	}
	for name, end := range ends {
		id := made("With "+name, identity.Console, "")
		g := open(id)
		// A change whose end of the sessions never ran is enough: the session is asked about its console each time.
		sessions := f.Programs.Sessions
		f.Programs.Sessions = nil
		if err := end(id); err != nil {
			t.Fatal(err)
		}
		f.Programs.Sessions = sessions
		if err := through(g, id); !errors.Is(err, ErrSession) {
			t.Errorf("%s, with the sessions not ended: %v", name, err)
		}
	}
	for name, end := range ends {
		id := made("And "+name, identity.Console, "")
		open(id)
		if err := end(id); err != nil {
			t.Fatal(err)
		}
		if data, err := os.ReadFile(filepath.Join(f.Dir, SessionsFile)); err != nil || strings.Contains(string(data), id) {
			t.Errorf("%s left a session: %v", name, err)
		}
	}
	if err := through(a, one); err != nil {
		t.Errorf("the session of another console ended: %v", err)
	}
	if err := through(none, ""); err != nil {
		t.Errorf("root's own session ended: %v", err)
	}
}

// Nobody signs in through a service, through a console that is disabled, or through one that is not there.
func TestNoSignInThroughAnyOtherProgram(t *testing.T) {
	f := newFixture(t)
	g := f.owner(t)
	shop, _, err := f.Programs.Add(root, programs.New{Name: "Shop", Kind: identity.Service, Scopes: identity.Scopes, Reach: identity.ReachAll})
	if err != nil {
		t.Fatal(err)
	}
	off, _, err := f.Programs.Add(root, programs.New{Name: "Off", Kind: identity.Console, Scopes: identity.Scopes})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.Programs.Disable(root, off.ID); err != nil {
		t.Fatal(err)
	}
	for name, id := range map[string]string{"a service": shop.ID, "a disabled console": off.ID, "none": strings.Repeat("a", 32)} {
		if got, err := f.Login(Login{Person: g.Person, Password: password, Channel: Local, Address: home, Program: id}); err == nil {
			t.Errorf("%s: signed in: %+v", name, got)
		}
	}
	if data, err := os.ReadFile(filepath.Join(f.Dir, SessionsFile)); err != nil || strings.Contains(string(data), `"program"`) {
		t.Errorf("a session was opened: %v, %s", err, data)
	}
}

// On a disk that does not confirm its writes a person still signs in, with a code taken once, and uses the session. A
// change of their credentials is made, ends their other sessions, and says that it was not confirmed.
func TestOnADiskThatDoesNotConfirm(t *testing.T) {
	f := newFixture(t)
	g := f.owner(t)
	u := use(g, Local, home)
	secret, err := f.TOTPEnroll(Recheck{Use: u, Password: password})
	if err != nil {
		t.Fatal(err)
	}
	if err := f.TOTPConfirm(Confirm{Use: u, Code: codeNow(t, secret.Secret, f.now)}); err != nil {
		t.Fatal(err)
	}
	_, link, err := f.Identity.AddOwner(root, "New", "", true)
	if err != nil {
		t.Fatal(err)
	}
	f.wait(time.Minute)
	defer ledger.SyncForTests(func(string) error { return errors.New("input/output error") })()

	login := Login{Person: g.Person, Password: password, Code: codeNow(t, secret.Secret, f.now), Channel: Internet, Address: far}
	other, err := f.Login(login)
	if err != nil || other.Token == "" {
		t.Fatalf("login: %+v, %v", other, err)
	}
	if _, err := f.Login(login); !errors.Is(err, ErrSignIn) {
		t.Errorf("the same code twice: %v", err)
	}
	if _, err := f.Session(use(other, Internet, far)); err != nil {
		t.Errorf("the session: %v", err)
	}
	if list, err := f.List(u); err != nil || len(list) != 2 {
		t.Errorf("the sessions: %+v, %v", list, err)
	}
	f.wait(time.Minute)
	cur, err := f.Recheck(Recheck{Use: u, Password: password, Code: codeNow(t, secret.Secret, f.now)})
	if err != nil {
		t.Fatalf("recheck: %v", err)
	}
	const next = "amber lantern 7 field"
	if err := f.PasswordRechecked(cur, next); !errors.Is(err, ledger.ErrUnsynced) || errors.Is(err, identity.ErrSessions) {
		t.Errorf("a new password: %v", err)
	}
	if _, err := f.Session(use(other, Internet, far)); !errors.Is(err, ErrSession) {
		t.Errorf("another session lives on after the password changed: %v", err)
	}
	if _, err := f.Session(u); err != nil {
		t.Errorf("the session that made the change: %v", err)
	}
	f.wait(time.Minute)
	if cur, err = f.Recheck(Recheck{Use: u, Password: next, Code: codeNow(t, secret.Secret, f.now)}); err != nil {
		t.Fatalf("recheck with the new password: %v", err)
	}
	if e, err := f.TOTPEnrollRechecked(cur); !errors.Is(err, ledger.ErrUnsynced) || e.Secret == "" {
		t.Errorf("enrol: %+v, %v", e, err)
	}
	if err := f.TOTPDisableRechecked(cur); !errors.Is(err, ledger.ErrUnsynced) {
		t.Errorf("TOTP off: %v", err)
	}
	if _, err := f.Session(u); err != nil {
		t.Errorf("the session after TOTP went off: %v", err)
	}

	// The first sign-in: the password is set and the session is given, with the doubt.
	first, err := f.Setup(Setup{Code: link.Code, Password: password, Channel: Local, Address: home})
	if !errors.Is(err, ledger.ErrUnsynced) || first.Token == "" {
		t.Fatalf("setup: %+v, %v", first, err)
	}
	if _, err := f.Session(use(first, Local, home)); err != nil {
		t.Errorf("its session: %v", err)
	}
}
