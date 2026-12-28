package api

import (
	"errors"
	"fmt"
	"regexp"

	v1 "github.com/MohZeh/Darban-VPN/v2/api/v1"
	"github.com/MohZeh/Darban-VPN/v2/internal/identity"
	"github.com/MohZeh/Darban-VPN/v2/internal/programs"
)

// The programs (G24, docs/design/program-access.md): which program a request comes from, and the verbs the owner manages
// them with.
func init() {
	for name, h := range map[string]Handler{
		"programs.list":       programsList,
		"programs.get":        programsGet,
		"programs.add":        programsAdd,
		"programs.set_access": programsSetAccess,
		"programs.new_key":    programsNewKey,
		"programs.disable":    programsDisable,
		"programs.enable":     programsEnable,
		"programs.remove":     programsRemove,
	} {
		handlers[name] = h
	}
}

// keyForm is a program's key wherever it may stand in a text.
var keyForm = regexp.MustCompile(`(?i)` + programs.KeyPrefix + `[a-z0-9_-]+`)

// withoutKeys is text with every key of a program taken out: what an answer or the audit says of a request never holds
// one, wherever the caller put it.
func withoutKeys(text string) string { return keyForm.ReplaceAllString(text, programs.KeyPrefix+"...") }

// program is steps 4 and 5 of the admission: which program sent a request of the socket, what its kind allows, and
// whether the verb's scope is one of its scopes. Nothing about a person is looked up here and no password is hashed, so
// a service that was taken over cannot try a person's password, nor have an address banned.
func (s *Service) program(c *Call, req *v1.Request, entry *v1.AuditEntry) error {
	key := ""
	if req.Program != nil {
		key = req.Program.Key
	}
	p, err := s.Auth.Programs.ByKey(key)
	if errors.Is(err, identity.ErrProgramRefused) {
		// Wrong keys share a bucket of their own: guessing is slow, and holds up no program that has a right one.
		if spent := s.take("wrong-key", wrongKeyRate); spent != nil {
			return spent
		}
		return err
	}
	if err != nil {
		return fmt.Errorf("%w: the programs of this server cannot be read, so none is let in", ErrInternal)
	}
	c.Program, entry.Program = &p, p.ID
	verb := req.Verb
	if p.Kind == identity.Service {
		entry.Channel = string(identity.ByProgram)
		if req.Session != nil || req.Recheck != nil || preSession[verb] {
			return fmt.Errorf("%w: a service acts for itself: it signs no person in, and sends no session and no password",
				identity.ErrProgramNotAllowed)
		}
		return p.Allows(verb)
	}
	entry.Channel = string(identity.ByPerson)
	switch {
	case req.Session == nil && !preSession[verb]:
		return fmt.Errorf("%w: without a session a console may only sign a person in", identity.ErrProgramNotAllowed)
	case req.Session != nil && preSession[verb]:
		return fmt.Errorf("%w: auth.login and auth.setup come before any session", ErrBadRequest)
	case req.Recheck != nil && !identity.NeedsRecheck(verb):
		return fmt.Errorf("%w: recheck is sent only with a verb that needs the password again", ErrBadRequest)
	}
	return p.Allows(verb)
}

func apiProgram(p identity.Program) v1.Program {
	out := v1.Program{ID: p.ID, Name: p.Name, Kind: string(p.Kind), Scopes: []string{}, Reach: string(p.Reach), MaxUsers: p.MaxUsers,
		Disabled: p.Disabled, Created: p.Created}
	for _, sc := range p.Scopes {
		out.Scopes = append(out.Scopes, string(sc))
	}
	return out
}

// activeUsers puts how many active users a service has on it, as the users' store has them now. Left out means nobody can
// tell: a user's file that cannot be read may be one of the service's.
func (s *Service) activeUsers(p *v1.Program) {
	if p == nil || p.Kind != v1.ProgramService {
		return
	}
	h, err := s.host()
	if err != nil {
		return
	}
	if n, err := h.Users.Active(p.ID); err == nil {
		p.ActiveUsers = &n
	}
}

func scopesOf(names []string) []identity.Scope {
	out := []identity.Scope{}
	for _, name := range names {
		out = append(out, identity.Scope(name))
	}
	return out
}

// afterProgram is the rule of a change of a program: one that is saved, and after which the sessions opened through the
// program could not be ended, or authorized_keys of darban-api could not be written again, is partial, never failed. So is
// one the disk did not confirm (unconfirmed). Any other error means nothing was changed.
func afterProgram(id string, result any, err error) (Outcome, error) {
	out := Outcome{Result: result, Target: id, Partial: unconfirmed(err)}
	if errors.Is(err, programs.ErrSessions) {
		out.Partial = append(out.Partial, v1.Partial{What: partSession, ID: id,
			Detail: "the change is made, but the sessions opened through the program could not be ended: ask for it again"})
	}
	if errors.Is(err, programs.ErrSSHKeys) {
		out.Partial = append(out.Partial, v1.Partial{What: partSSH, ID: id,
			Detail: "the change is made, but authorized_keys of darban-api could not be written again: the SSH keys it held " +
				"still sign in, and the key of a program that is disabled or removed is refused. Root runs darban programs " +
				"access remote again"})
	}
	if err != nil && len(out.Partial) == 0 {
		return Outcome{Target: id}, err
	}
	return out, nil
}

func programsList(s *Service, c *Call) (Outcome, error) {
	list, err := s.Auth.Programs.List(c.Request)
	if err != nil {
		return Outcome{}, err
	}
	out := v1.Programs{Programs: []v1.Program{}}
	for _, p := range list {
		out.Programs = append(out.Programs, apiProgram(p))
	}
	return Outcome{Result: &out}, nil
}

func programsGet(s *Service, c *Call) (Outcome, error) {
	id := c.Params.(*v1.ProgramRef).Program
	p, err := s.Auth.Programs.Get(c.Request, id)
	if err != nil {
		return Outcome{Target: id}, err
	}
	out := apiProgram(p)
	s.activeUsers(&out)
	return Outcome{Result: &out, Target: id}, nil
}

// programsAdd is the verb programs.add. The key is in this result only (shownOnce).
func programsAdd(s *Service, c *Call) (Outcome, error) {
	in := c.Params.(*v1.ProgramsAddParams)
	p, key, err := s.Auth.Programs.Add(c.Request, programs.New{Name: in.Name, Kind: identity.Kind(in.Kind),
		Scopes: scopesOf(in.Scopes), Reach: identity.Reach(in.Reach), MaxUsers: in.MaxUsers})
	if err != nil && p.ID == "" {
		return Outcome{}, err
	}
	// Saved, with its key, even when authorized_keys was not written again, or the disk did not confirm it.
	return afterProgram(p.ID, &v1.ProgramKeyed{Program: apiProgram(p), Key: key}, err)
}

func programsSetAccess(s *Service, c *Call) (Outcome, error) {
	in := c.Params.(*v1.ProgramsSetAccessParams)
	p, err := s.Auth.Programs.SetAccess(c.Request, in.Program, scopesOf(in.Scopes), identity.Reach(in.Reach), in.MaxUsers)
	out := apiProgram(p)
	return afterProgram(in.Program, &out, err)
}

// programsNewKey is the verb programs.new_key. The key is in this result only (shownOnce), with a partial one too.
func programsNewKey(s *Service, c *Call) (Outcome, error) {
	id := c.Params.(*v1.ProgramRef).Program
	p, key, err := s.Auth.Programs.NewKey(c.Request, id)
	return afterProgram(id, &v1.ProgramKeyed{Program: apiProgram(p), Key: key}, err)
}

func programsDisable(s *Service, c *Call) (Outcome, error) {
	id := c.Params.(*v1.ProgramRef).Program
	p, err := s.Auth.Programs.Disable(c.Request, id)
	out := apiProgram(p)
	return afterProgram(id, &out, err)
}

func programsEnable(s *Service, c *Call) (Outcome, error) {
	id := c.Params.(*v1.ProgramRef).Program
	p, err := s.Auth.Programs.Enable(c.Request, id)
	out := apiProgram(p)
	return afterProgram(id, &out, err)
}

func programsRemove(s *Service, c *Call) (Outcome, error) {
	id := c.Params.(*v1.ProgramRef).Program
	return afterProgram(id, &v1.Removed{ID: id}, s.Auth.Programs.Remove(c.Request, id))
}
