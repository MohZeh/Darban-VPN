package auth

import (
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"time"

	"github.com/MohZeh/Darban-VPN/v2/internal/identity"
	"github.com/MohZeh/Darban-VPN/v2/internal/ledger"
	"github.com/MohZeh/Darban-VPN/v2/internal/strictjson"
)

// The limits of the sessions' store: a person's oldest session ends when they open one more than MaxPerPerson.
const (
	MaxPerPerson    = 20
	maxSessions     = 20_000
	maxSessionsFile = 8 << 20
	formatVersion   = 1
)

// session is one session as it is kept: never its token, only the token's SHA-256. ID is public: the person's
// list of sessions names each by it.
type session struct {
	ID      string  `json:"id"`
	Hash    string  `json:"hash"`
	Person  string  `json:"person"`
	Channel Channel `json:"channel"`
	Address string  `json:"address"`
	Created int64   `json:"created"`
	Seen    int64   `json:"seen"`
	// Stamp is the stamp of the person's credentials the session was opened with (stamp). A session kept by an
	// older version has none, and is refused at its next use.
	Stamp string `json:"stamp,omitempty"`
	// Program is the console the session was opened through, and ProgramKey the stamp of its key then: the token is of
	// no use through another console, nor through this one once it has a new key. Both are empty for a session root
	// opened with darban-core auth, which no console can use.
	Program    string `json:"program,omitempty"`
	ProgramKey string `json:"program_key,omitempty"`
}

// Credentials is the stamp of a person's credentials as the directory holds them now, and whether they may hold a
// session at all (Service.credentials).
type Credentials func(person string) (stamp string, ok bool, err error)

// Console is the stamp of the key of a console as the programs hold it now, and whether sessions may be held through it
// at all (Service.console). It is "" and true for no console.
type Console func(program string) (stamp string, ok bool, err error)

type sessionFile struct {
	Version  int       `json:"version"`
	Sessions []session `json:"sessions"`
}

var (
	hex32 = regexp.MustCompile(`^[0-9a-f]{32}$`)
	hex64 = regexp.MustCompile(`^[0-9a-f]{64}$`)
)

// Validate is called by strictjson on the file it decoded.
func (f *sessionFile) Validate() error {
	if f.Version != formatVersion {
		return fmt.Errorf("the sessions have version %d, which this version does not know", f.Version)
	}
	if f.Sessions == nil || len(f.Sessions) > maxSessions {
		return errors.New("no list of sessions, or too long a one")
	}
	ids, hashes := map[string]bool{}, map[string]bool{}
	for i, x := range f.Sessions {
		addr, err := ParseAddress(x.Address)
		switch {
		case !hex32.MatchString(x.ID) || ids[x.ID]:
			return fmt.Errorf("session %d: no ID, or one twice", i+1)
		case !hex64.MatchString(x.Hash) || hashes[x.Hash]:
			return fmt.Errorf("session %d: no hash, or one twice", i+1)
		case !identity.ValidID(x.Person) || !validChannel(x.Channel):
			return fmt.Errorf("session %d: not a person or not a channel", i+1)
		case err != nil || addr.String() != x.Address:
			return fmt.Errorf("session %d: not an address", i+1)
		case x.Created < 1 || x.Seen < x.Created:
			return fmt.Errorf("session %d: the times are not valid", i+1)
		case x.Stamp != "" && !hex64.MatchString(x.Stamp):
			return fmt.Errorf("session %d: not a stamp", i+1)
		case (x.Program == "") != (x.ProgramKey == ""), x.Program != "" && !identity.ValidID(x.Program),
			x.ProgramKey != "" && !hex64.MatchString(x.ProgramKey):
			return fmt.Errorf("session %d: not a program", i+1)
		}
		ids[x.ID], hashes[x.Hash] = true, true
	}
	return nil
}

// Sessions is the store of the sessions of persons at Path. It is the Sessions of the identity directory and of the
// programs: a change of a person, or of a console, that must end sessions ends them here.
type Sessions struct {
	Path string
	Now  func() time.Time
}

func (s *Sessions) now() time.Time {
	if s.Now != nil {
		return s.Now()
	}
	return time.Now()
}

// Revoke ends every session of person.
func (s *Sessions) Revoke(person string) error {
	return s.end(func(x *session) bool { return x.Person == person })
}

// RevokeProgram ends every session opened through the console program.
func (s *Sessions) RevokeProgram(program string) error {
	return s.end(func(x *session) bool { return program != "" && x.Program == program })
}

// change runs fn on the store under its lock, with the sessions that expired already gone, and saves it. A store that
// is there but cannot be read stops it, and is left as it was (H6).
func (s *Sessions) change(fn func(f *sessionFile, now time.Time) error) error {
	if err := os.MkdirAll(filepath.Dir(s.Path), 0o700); err != nil {
		return err
	}
	unlock, err := lock(s.Path + ".lock")
	if err != nil {
		return err
	}
	defer unlock()
	f := &sessionFile{Version: formatVersion, Sessions: []session{}}
	data, exists, err := ledger.ReadFile(s.Path, maxSessionsFile)
	if err != nil {
		return err
	}
	if exists {
		// Decoded from nothing: a key the file lacks must not read as the start of a new file (H6).
		f = &sessionFile{}
		if err := strictjson.Decode(data, f); err != nil {
			return ledger.Damaged(s.Path, "%v", err)
		}
	}
	now := s.now()
	live := f.Sessions[:0]
	for _, x := range f.Sessions {
		if alive(x, now) {
			live = append(live, x)
		}
	}
	f.Sessions = live
	if err := fn(f, now); err != nil {
		return err
	}
	if err := f.Validate(); err != nil {
		return fmt.Errorf("the sessions would not be valid: %w", err)
	}
	out, err := json.MarshalIndent(f, "", " ")
	if err != nil {
		return err
	}
	return ledger.Write(s.Path, append(out, '\n'))
}

// placed is the error of a change of the sessions that need not outlive a power cut: a session that begins, or the last use
// of one. A write the disk did not confirm is in place for every reader, so it is no error. The worst a power cut does is
// to end a session that had begun, or to bring back one that use refuses again.
func placed(err error) error {
	if errors.Is(err, ledger.ErrUnsynced) {
		return nil
	}
	return err
}

func alive(x session, now time.Time) bool {
	t := now.Unix()
	return t < x.Seen+int64(IdleLife/time.Second) && t < x.Created+int64(TotalLife/time.Second)
}

func tokenHash(token string) string {
	sum := sha256.Sum256([]byte(token))
	return hex.EncodeToString(sum[:])
}

func random(n int) (string, error) {
	raw := make([]byte, n)
	if _, err := rand.Read(raw); err != nil {
		return "", err
	}
	return hex.EncodeToString(raw), nil
}

// open begins a session of person through the console program, and returns its token, which is not kept. seen is the stamp of the credentials
// the sign-in checked; under the sessions' lock it must still be the person's, or the sign-in is refused. A reset
// that saved the directory before this check is seen here; one that saves it after ends this session when it ends
// the person's sessions, which waits for this lock; one whose end of sessions never ran is caught by use (B4-02). The
// console is looked at here again in the same way, so none disabled or removed meanwhile gets a session.
func (s *Sessions) open(person, program string, ch Channel, addr netip.Addr, seen string, creds Credentials, console Console) (Granted, error) {
	token, err := random(32)
	if err != nil {
		return Granted{}, err
	}
	id, err := random(16)
	if err != nil {
		return Granted{}, err
	}
	var out Granted
	err = s.change(func(f *sessionFile, now time.Time) error {
		current, ok, err := creds(person)
		if err != nil {
			return err
		}
		if !ok || seen == "" || current != seen {
			return ErrSignIn
		}
		key, ok, err := console(program)
		if err != nil {
			return err
		}
		if !ok {
			return identity.ErrProgramRefused
		}
		var mine []int
		for i, x := range f.Sessions {
			if x.Person == person {
				mine = append(mine, i)
			}
		}
		if len(mine) >= MaxPerPerson {
			oldest := mine[0]
			for _, i := range mine {
				if f.Sessions[i].Seen < f.Sessions[oldest].Seen {
					oldest = i
				}
			}
			f.Sessions = append(f.Sessions[:oldest], f.Sessions[oldest+1:]...)
		}
		if len(f.Sessions) >= maxSessions {
			return errors.New("too many sessions are open on this server")
		}
		t := now.Unix()
		f.Sessions = append(f.Sessions, session{ID: id, Hash: tokenHash(token), Person: person, Channel: ch,
			Address: addr.String(), Created: t, Seen: t, Stamp: seen, Program: program, ProgramKey: key})
		out = Granted{Session: id, Token: token, Person: person, Expires: t + int64(TotalLife/time.Second)}
		return nil
	})
	return out, placed(err)
}

// use finds the session of token on ch, opened through the console program, and makes now its last use. Its person must
// still be allowed a session, with the credentials the session was opened with, and the console must still hold the key
// it had then; when not, the session ends. A token used through another console is no session, and its own is not touched.
func (s *Sessions) use(token, program string, ch Channel, addr netip.Addr, creds Credentials, console Console) (Current, error) {
	var cur Current
	hash := tokenHash(token)
	err := s.change(func(f *sessionFile, now time.Time) error {
		found := -1
		for i := range f.Sessions {
			if subtle.ConstantTimeCompare([]byte(f.Sessions[i].Hash), []byte(hash)) == 1 {
				found = i
			}
		}
		if found < 0 || f.Sessions[found].Channel != ch || f.Sessions[found].Program != program {
			return ErrSession
		}
		x := &f.Sessions[found]
		current, ok, err := creds(x.Person)
		if err != nil {
			return err
		}
		key, open, err := console(program)
		if err != nil {
			return err
		}
		if !ok || x.Stamp == "" || current != x.Stamp || !open || key != x.ProgramKey {
			f.Sessions = append(f.Sessions[:found], f.Sessions[found+1:]...)
			return nil
		}
		x.Seen, x.Address = now.Unix(), addr.String()
		cur = Current{Session: x.ID, Person: x.Person, Request: byPerson(x.Person, program)}
		return nil
	})
	if err = placed(err); err == nil && cur.Person == "" {
		err = ErrSession
	}
	return cur, err
}

// end ends the sessions that which picks.
func (s *Sessions) end(which func(*session) bool) error {
	return s.change(func(f *sessionFile, _ time.Time) error {
		kept := f.Sessions[:0]
		for i := range f.Sessions {
			if !which(&f.Sessions[i]) {
				kept = append(kept, f.Sessions[i])
			}
		}
		f.Sessions = kept
		return nil
	})
}

// SessionView is one of a person's own sessions, as account.sessions lists them.
type SessionView struct {
	ID      string  `json:"id"`
	Channel Channel `json:"channel"`
	Address string  `json:"address"`
	Created int64   `json:"created"`
	Seen    int64   `json:"seen"`
	Current bool    `json:"current"`
}

// List is the verb account.sessions: the caller's own sessions, the latest used first.
func (s *Service) List(in Use) (out []SessionView, err error) {
	var cur Current
	defer func() { s.note("account.sessions", in.Channel, in.Address, cur.Person, cur.Session, err) }()
	if cur, err = s.checked(in, "account.sessions"); err != nil {
		return nil, err
	}
	err = s.sessions().change(func(f *sessionFile, _ time.Time) error {
		out = []SessionView{}
		for _, x := range f.Sessions {
			if x.Person == cur.Person {
				out = append(out, SessionView{ID: x.ID, Channel: x.Channel, Address: x.Address, Created: x.Created,
					Seen: x.Seen, Current: x.ID == cur.Session})
			}
		}
		sort.Slice(out, func(i, j int) bool { return out[i].Seen > out[j].Seen })
		return nil
	})
	return out, placed(err)
}

// End is the verb account.sessions_end for one session of the caller's own, named by its ID. Another person's
// session is not_found.
func (s *Service) End(in Use, id string) (err error) {
	var cur Current
	defer func() { s.note("account.sessions_end", in.Channel, in.Address, cur.Person, cur.Session, err) }()
	if cur, err = s.checked(in, "account.sessions_end"); err != nil {
		return err
	}
	return s.sessions().change(func(f *sessionFile, _ time.Time) error {
		for i, x := range f.Sessions {
			if x.ID == id && x.Person == cur.Person {
				f.Sessions = append(f.Sessions[:i], f.Sessions[i+1:]...)
				return nil
			}
		}
		return identity.ErrNotFound
	})
}

// EndOthers is the verb account.sessions_end for every session of the caller's but the one asking. It returns how many ended.
func (s *Service) EndOthers(in Use) (ended int, err error) {
	var cur Current
	defer func() { s.note("account.sessions_end", in.Channel, in.Address, cur.Person, cur.Session, err) }()
	if cur, err = s.checked(in, "account.sessions_end"); err != nil {
		return 0, err
	}
	err = s.sessions().end(func(x *session) bool {
		other := x.Person == cur.Person && x.ID != cur.Session
		if other {
			ended++
		}
		return other
	})
	if err != nil {
		return 0, err
	}
	return ended, nil
}

// keepOnly ends every session of the caller's but the one asking, which now keeps seen, the stamp of the credentials
// the caller has just changed: their own change ends their other sessions, never the one that made it. The change is saved
// already, so a failure is identity.ErrSessions: the sessions then keep the old stamp, and each is refused at its next use.
// saved is what the save of that change ended with: when nothing was changed no session ends (identity.Then).
func (s *Service) keepOnly(cur Current, seen string, saved error) error {
	return identity.Then(saved, func() error { return s.keep(cur, seen) })
}

func (s *Service) keep(cur Current, seen string) error {
	err := s.sessions().change(func(f *sessionFile, _ time.Time) error {
		kept := f.Sessions[:0]
		for _, x := range f.Sessions {
			if x.Person == cur.Person && x.ID == cur.Session {
				x.Stamp = seen
			} else if x.Person == cur.Person {
				continue
			}
			kept = append(kept, x)
		}
		f.Sessions = kept
		return nil
	})
	if err != nil && !errors.Is(err, ledger.ErrUnsynced) {
		return fmt.Errorf("%w: %w", identity.ErrSessions, err)
	}
	return identity.Unconfirmed(err)
}
