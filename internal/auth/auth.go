// Package auth is the sign-in of persons, held by the core (G19b): the console only passes on what the person typed
// and the address of its own connection, and the core decides. A console process that was taken over can skip none of
// it.
//
// It keeps two kinds of store beside the identity directory (internal/identity), each root's only, read strictly
// (H2) and written on the ledger layer (H6): the sessions (sessions.json: only a SHA-256 of each token) and, for each
// channel, the wrong attempts (attempts-CHANNEL.json). Wrong attempts never lock an account: they ban an address for
// a while and slow an (account, channel) down, and the internet never touches the local channel.
//
// docs/design/sign-in.md has the rules.
package auth

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"net/netip"
	"path/filepath"
	"time"

	"github.com/MohZeh/Darban-VPN/v2/internal/identity"
	"github.com/MohZeh/Darban-VPN/v2/internal/ledger"
	"github.com/MohZeh/Darban-VPN/v2/internal/programs"
)

// Channel is the network a sign-in came over, as the console knows from the listener the connection reached. It is not
// identity.Channel: every request of this package is on the identity channel ByPerson.
type Channel string

const (
	Local    Channel = "local"
	VPN      Channel = "vpn"
	Internet Channel = "internet"
)

// Channels are the channels, each with its own attempts.
var Channels = []Channel{Local, VPN, Internet}

func validChannel(ch Channel) bool { return ch == Local || ch == VPN || ch == Internet }

// How long a session lasts: IdleLife after its last use, TotalLife in all.
const (
	IdleLife  = 30 * time.Minute
	TotalLife = 12 * time.Hour
)

// The refusals of this package. A wrong person, password, code, a disabled person and a person without a password
// are all ErrSignIn, so a refusal never tells which.
var (
	ErrSignIn       = errors.New("sign_in_failed")
	ErrTOTPRequired = errors.New("totp_required")
	ErrSetup        = errors.New("setup_failed")
	ErrSession      = errors.New("no_session")
	ErrBanned       = errors.New("address_banned")
	ErrSlowDown     = errors.New("slow_down")
)

// Refusal is ErrBanned or ErrSlowDown, with the time, in seconds since the epoch, before which asking again is
// refused the same way.
type Refusal struct {
	Err   error
	Until int64
}

func (r *Refusal) Error() string { return fmt.Sprintf("%v until %d", r.Err, r.Until) }
func (r *Refusal) Unwrap() error { return r.Err }

// Entry is what each request records: who asked, how, and the result. G8b writes it to the audit log.
type Entry struct {
	Time    int64   `json:"time"`
	Verb    string  `json:"verb"`
	Channel Channel `json:"channel"`
	Address string  `json:"address"`
	Person  string  `json:"person,omitempty"`
	Session string  `json:"session,omitempty"`
	Result  string  `json:"result"`
}

// Service is the sign-in of one server. Dir holds sessions.json and the attempts of each channel; Identity is the
// directory whose persons sign in, and Programs are the consoles they sign in through. The Sessions of both must be this
// service's (New does all of it).
type Service struct {
	Dir      string
	Identity *identity.Store
	Programs *programs.Store
	Record   func(Entry)
	Now      func() time.Time
}

// SessionsFile is the name of the sessions' store in Dir.
const SessionsFile = "sessions.json"

// New is the service of the identity directory at identityFile, with its stores in the same folder.
func New(identityFile string) *Service {
	s := &Service{Dir: filepath.Dir(identityFile)}
	s.Identity = &identity.Store{Path: identityFile, Sessions: s.sessions(), Now: s.now}
	s.Programs = programs.Open(s.Identity)
	s.Programs.Sessions, s.Programs.Now = s.sessions(), s.now
	return s
}

// Programs is the store of the programs beside the identity directory at identityFile, which ends the sessions kept
// there: what darban-core programs changes.
func Programs(identityFile string) *programs.Store { return New(identityFile).Programs }

// SessionsFor are the sessions kept beside the identity directory at identityFile: what darban-core persons ends
// when it changes a person.
func SessionsFor(identityFile string) identity.Sessions {
	return &Sessions{Path: filepath.Join(filepath.Dir(identityFile), SessionsFile)}
}

func (s *Service) now() time.Time {
	if s.Now != nil {
		return s.Now()
	}
	return time.Now()
}

func (s *Service) sessions() *Sessions {
	return &Sessions{Path: filepath.Join(s.Dir, SessionsFile), Now: s.now}
}

func (s *Service) attempts(ch Channel) *attempts {
	return &attempts{path: filepath.Join(s.Dir, "attempts-"+string(ch)+".json"), now: s.now}
}

func (s *Service) note(verb string, ch Channel, address, person, session string, err error) {
	if s.Record == nil {
		return
	}
	result := "ok"
	if err != nil {
		result = err.Error()
	}
	s.Record(Entry{Time: s.now().Unix(), Verb: verb, Channel: ch, Address: address, Person: person, Session: session,
		Result: result})
}

// ParseAddress is the address of the caller's own connection, as the console passes it: one IP address, without a
// port or a zone, an IPv4 address inside IPv6 taken as IPv4. Nothing else is taken: never a list, never the value of
// a header a proxy sets, which nothing in the core reads (H8; TestNoProxyHeaders).
func ParseAddress(text string) (netip.Addr, error) {
	addr, err := netip.ParseAddr(text)
	if err != nil || addr.Zone() != "" || !addr.IsValid() {
		return netip.Addr{}, fmt.Errorf("%w: %q is not the IP address of a connection", identity.ErrInvalid, text)
	}
	return addr.Unmap(), nil
}

func where(ch Channel, address string) (netip.Addr, error) {
	if !validChannel(ch) {
		return netip.Addr{}, fmt.Errorf("%w: no channel %q", identity.ErrInvalid, ch)
	}
	return ParseAddress(address)
}

// byPerson is the identity request of a person signed in through the console program.
func byPerson(person, program string) identity.Request {
	return identity.Request{Channel: identity.ByPerson, Actor: identity.Actor{Person: person, Program: program}}
}

// console is the stamp of a console's key as the programs hold it now, and whether a session may be held through it: it
// is there, not disabled, and a console. No console is darban-core auth, root's own.
func (s *Service) console(program string) (string, bool, error) {
	if program == "" {
		return "", true, nil
	}
	p, err := s.Programs.Find(program)
	if errors.Is(err, identity.ErrProgramRefused) {
		return "", false, nil
	}
	if err != nil {
		return "", false, err
	}
	return p.Stamp, !p.Disabled && p.Kind == identity.Console, nil
}

// Login is what auth.login is given. Code is the current TOTP code, needed only when the person's TOTP is on. Program is
// the ID of the console, from the admission of the machine interface and never from its request.
type Login struct {
	Person   string  `json:"person"`
	Password string  `json:"password"`
	Code     string  `json:"code,omitempty"`
	Channel  Channel `json:"channel"`
	Address  string  `json:"address"`
	Program  string  `json:"program,omitempty"`
}

// Granted is a new session. Token is shown here once; only its hash is kept. Expires is the end of TotalLife.
type Granted struct {
	Session string `json:"session"`
	Token   string `json:"token"`
	Person  string `json:"person"`
	Expires int64  `json:"expires"`
}

// Login is the verb auth.login.
func (s *Service) Login(in Login) (out Granted, err error) {
	defer func() { s.note("auth.login", in.Channel, in.Address, in.Person, out.Session, err) }()
	addr, err := where(in.Channel, in.Address)
	if err != nil {
		return out, err
	}
	seen, err := s.verify(in.Channel, addr, in.Person, in.Program, in.Password, in.Code)
	if err != nil {
		return out, err
	}
	return s.sessions().open(in.Person, in.Program, in.Channel, addr, seen, s.credentials, s.console)
}

// verify checks a person's password, and their code when their TOTP is on, under the attempts of ch: the one place a
// password is tried, so each try is counted. A wrong one slows the account down on ch and counts against the address;
// a right one clears both. It returns the stamp of the person's credentials it checked (stamp): a session opened
// after it is refused when they changed meanwhile (B4-02).
func (s *Service) verify(ch Channel, addr netip.Addr, person, program, password, code string) (string, error) {
	var seen string
	err := s.attempts(ch).guard(addr, person, func() error {
		p, err := s.Identity.Secrets(person)
		if errors.Is(err, identity.ErrNotFound) || err == nil && (p.Password == nil || p.Disabled) {
			identity.NoMatch(password)
			return ErrSignIn
		}
		if err != nil {
			return err
		}
		if !p.Password.Matches(password) {
			return ErrSignIn
		}
		err = s.Identity.Account(byPerson(person, program), "auth.login", func(now *identity.Person) (bool, error) {
			// The password changed while it was checked: this try is for the old one.
			if now.Password == nil || *now.Password != *p.Password {
				return false, ErrSignIn
			}
			seen = stamp(now)
			if now.TOTP == nil || !now.TOTP.Active {
				return false, nil
			}
			if code == "" {
				return false, ErrTOTPRequired
			}
			step, ok := checkCode(now.TOTP.Secret, code, s.now(), now.TOTP.LastStep)
			if !ok {
				return false, ErrSignIn
			}
			now.TOTP.LastStep = step
			return true, nil
		})
		// The code is taken for every reader from now on, though the disk did not confirm it, so the sign-in goes on. Were a
		// power cut to undo it, the same code would be good again only while it is a current one, and only with the password.
		if errors.Is(err, ledger.ErrUnsynced) {
			err = nil
		}
		if errors.Is(err, identity.ErrForbidden) {
			return ErrSignIn
		}
		return err
	})
	if err != nil {
		return "", err
	}
	return seen, nil
}

// stamp is what a session keeps of its person's credentials as they were when it began: a SHA-256 of their password
// hash, and of their TOTP secret while TOTP is on. A reset, a new password or a change of TOTP changes it; a code
// taken (TOTP.LastStep) or a secret still waiting for its first code (TOTP.Pending) does not, so signing in on one
// device never ends the sessions of another. Person.Version is not used for this: it also grows at each code taken.
func stamp(p *identity.Person) string {
	h := sha256.New()
	if p.Password != nil {
		fmt.Fprintf(h, "password\x00%d\x00%s\x00%s\x00", p.Password.Iterations, p.Password.Salt, p.Password.Hash)
	}
	if p.TOTP != nil && p.TOTP.Active {
		fmt.Fprintf(h, "totp\x00%s\x00", p.TOTP.Secret)
	}
	return hex.EncodeToString(h.Sum(nil))
}

// credentials is the stamp of person as the directory holds them now, and whether they may hold a session at all:
// they are there, not disabled, and have a password.
func (s *Service) credentials(person string) (string, bool, error) {
	p, err := s.Identity.Secrets(person)
	if errors.Is(err, identity.ErrNotFound) {
		return "", false, nil
	}
	if err != nil {
		return "", false, err
	}
	return stamp(&p), !p.Disabled && p.Password != nil, nil
}

// Setup is what auth.setup is given: the first sign-in code of the one-time link, and the password the person
// chooses. Program is as in Login.
type Setup struct {
	Code     string  `json:"code"`
	Password string  `json:"password"`
	Channel  Channel `json:"channel"`
	Address  string  `json:"address"`
	Program  string  `json:"program,omitempty"`
}

// Setup is the verb auth.setup: the code is taken once, the person's password set, and a session begins. The person
// may turn TOTP on next, from that session. A wrong or used code counts against the address. The new password is
// hashed only once the request is admitted (the address is not banned) and the code is found (B4-10): a stranger
// cannot make the core hash. An error with a Person means that their password is set and the code used, and only the
// session did not open; one that wraps ledger.ErrUnsynced says that the disk did not confirm the password, and comes with the
// session when it opened. Any other error changed nothing of them.
func (s *Service) Setup(in Setup) (out Granted, err error) {
	defer func() { s.note("auth.setup", in.Channel, in.Address, out.Person, out.Session, err) }()
	addr, err := where(in.Channel, in.Address)
	if err != nil {
		return out, err
	}
	var person, seen string
	var unsynced error
	set := false
	err = s.attempts(in.Channel).guard(addr, "", func() error {
		id, err := s.Identity.BySetup(in.Code)
		if errors.Is(err, identity.ErrNotFound) {
			return ErrSetup
		}
		if err != nil {
			return err
		}
		hash, err := identity.HashPassword(in.Password)
		if err != nil {
			return err
		}
		err = s.Identity.Account(byPerson(id, in.Program), "auth.setup", func(p *identity.Person) (bool, error) {
			if p.Setup == nil || p.Setup.Hash != identity.SetupHash(in.Code) || p.Setup.Expires <= s.now().Unix() {
				return false, ErrSetup
			}
			p.Password, p.Setup = hash, nil
			seen = stamp(p)
			return true, nil
		})
		if errors.Is(err, identity.ErrForbidden) {
			return ErrSetup
		}
		if errors.Is(err, ledger.ErrUnsynced) {
			unsynced, err = err, nil
		}
		person, set = id, err == nil
		return err
	})
	if err != nil && set {
		return Granted{Person: person}, errors.Join(unsynced, err)
	}
	if err != nil {
		return out, err
	}
	if out, err = s.sessions().open(person, in.Program, in.Channel, addr, seen, s.credentials, s.console); err != nil {
		return Granted{Person: person}, errors.Join(unsynced, err)
	}
	return out, unsynced
}

// Use is a request made with a session: its token, where it came from, and the console it came through, as in Login.
type Use struct {
	Token   string  `json:"token"`
	Channel Channel `json:"channel"`
	Address string  `json:"address"`
	Program string  `json:"program,omitempty"`
}

// Current is the session a request was made with: the identity request to check every verb with, and who it is.
type Current struct {
	Session string           `json:"session"`
	Person  string           `json:"person"`
	Request identity.Request `json:"-"`
	// use is the request the session was used with, and proof the stamp of the credentials Recheck checked in it, "" when it
	// did not. No other package can set them, so no caller can say that a password was checked.
	use   Use
	proof string
}

// Session is the session of a request, after these checks: the address is not banned on the channel, the token is
// of a session of that channel and that console that has expired neither way, and its person is still there and not
// disabled. The session's last use becomes now. Each verb's own check then runs on Current.Request (G8 calls this first).
func (s *Service) Session(in Use) (Current, error) {
	addr, err := where(in.Channel, in.Address)
	if err != nil {
		return Current{}, err
	}
	if until, err := s.attempts(in.Channel).banned(addr); err != nil {
		return Current{}, err
	} else if until > 0 {
		return Current{}, &Refusal{Err: ErrBanned, Until: until}
	}
	return s.sessions().use(in.Token, in.Program, in.Channel, addr, s.credentials, s.console)
}

// Logout is the verb auth.logout: the session ends.
func (s *Service) Logout(in Use) (err error) {
	var cur Current
	defer func() { s.note("auth.logout", in.Channel, in.Address, cur.Person, cur.Session, err) }()
	if cur, err = s.checked(in, "auth.logout"); err != nil {
		return err
	}
	return s.sessions().end(func(x *session) bool { return x.ID == cur.Session })
}

// checked is the session of a request, and the check of verb for it.
func (s *Service) checked(in Use, verb string) (Current, error) {
	cur, err := s.Session(in)
	if err != nil {
		return Current{}, err
	}
	if _, err := s.Identity.Check(cur.Request, verb); err != nil {
		return Current{}, err
	}
	return cur, nil
}

// Recheck is a request that gives the password again, with the current code when TOTP is on.
type Recheck struct {
	Use
	Password string `json:"password"`
	Code     string `json:"code,omitempty"`
}

// Recheck checks the password again, with the current code when the person's TOTP is on, for a verb that needs it
// (identity.NeedsRecheck): changing the password, turning TOTP on or off or enrolling it again, adding, enabling or
// removing a person or changing their role, a program and its access or key, the backup key, and a restore (G18). A wrong try counts as a wrong sign-in. The request it returns is the one
// to check that verb with, and passes its recheck. It is called once for a request: a code is taken once, so a second
// check of the same code would refuse it. The verbs of the person's own account take what it returns (PasswordRechecked,
// TOTPEnrollRechecked, TOTPDisableRechecked).
func (s *Service) Recheck(in Recheck) (Current, error) {
	cur, err := s.Session(in.Use)
	if err != nil {
		return Current{}, err
	}
	addr, _ := ParseAddress(in.Address)
	seen, err := s.verify(in.Channel, addr, cur.Person, in.Program, in.Password, in.Code)
	if err != nil {
		return Current{}, err
	}
	cur.Request.Rechecked, cur.use, cur.proof = true, in.Use, seen
	return cur, nil
}
