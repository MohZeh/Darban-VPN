package api

import (
	"fmt"
	"slices"
	"sort"

	v1 "github.com/MohZeh/Darban-VPN/v2/api/v1"
	"github.com/MohZeh/Darban-VPN/v2/internal/auth"
	"github.com/MohZeh/Darban-VPN/v2/internal/buildinfo"
	"github.com/MohZeh/Darban-VPN/v2/internal/identity"
)

// handlers are the verbs the frame answers. Here are its own, the jobs of G15 it reads, and the sign-in of persons; the
// other files add theirs. Every verb marked built in internal/identity has one, and no other verb does
// (TestEveryBuiltVerbHasAHandler); the rest of the table is not_available. A handler runs only after the admission of
// Serve: none is reached any other way.
var handlers = map[string]Handler{
	"hello":       hello,
	"whoami":      whoami,
	"audit.list":  auditList,
	"audit.get":   auditGet,
	"jobs.list":   jobsList,
	"jobs.get":    jobsGet,
	"auth.login":  authLogin,
	"auth.setup":  authSetup,
	"auth.logout": authLogout,
}

// reachable are the verbs of names that have a handler.
func (s *Service) reachable(names []string) []string {
	out := []string{}
	for _, name := range names {
		if s.Handlers[name] != nil {
			out = append(out, name)
		}
	}
	sort.Strings(out)
	return out
}

// itself is the program of a call, as hello and whoami show it: never its key.
func itself(c *Call) *v1.Program {
	if c.Decision.Program == nil {
		return nil
	}
	p := apiProgram(*c.Decision.Program)
	return &p
}

// hello is the verb hello: the contract's version, the core's, the verbs the caller may use here, the same as whoami's, and
// the program it is.
func hello(s *Service, c *Call) (Outcome, error) {
	verbs := s.reachable(identity.Allowed(c.Decision, c.Request.Channel))
	return Outcome{Result: &v1.Hello{API: "v1", Version: buildinfo.Version, Verbs: verbs, Program: itself(c)}}, nil
}

// whoami is the verb whoami: the person and the role, the program, and the verbs they may use on this channel, now.
func whoami(s *Service, c *Call) (Outcome, error) {
	me, err := s.Identity.Whoami(c.Request)
	if err != nil {
		return Outcome{}, err
	}
	out := v1.Me{Role: string(me.Role), Verbs: s.reachable(me.Verbs), Program: itself(c)}
	if p := me.Person; p != nil {
		shown := apiPerson(*p)
		out.Person = &shown
	}
	s.activeUsers(out.Program)
	return Outcome{Result: &out}, nil
}

// jobStates are the states jobs.list filters by.
var jobStates = []string{v1.JobQueued, v1.JobRunning, v1.JobDone, v1.JobFailed, v1.JobInterrupted, v1.JobPartial}

// jobsList is the verb jobs.list: the jobs, the latest first, read from their files each time. The frame keeps none
// in memory, so a job is read the same by any process of the interface, before and after it restarts.
func jobsList(s *Service, c *Call) (Outcome, error) {
	state := c.Params.(*v1.JobsListParams).State
	if state != "" && !slices.Contains(jobStates, state) {
		return Outcome{}, fmt.Errorf("%w: no job state %q", identity.ErrInvalid, state)
	}
	list, err := s.Jobs.List(state, 0)
	if err != nil {
		return Outcome{}, err
	}
	out := v1.Jobs{Jobs: []v1.Job{}}
	for _, j := range list {
		out.Jobs = append(out.Jobs, j.API())
	}
	return Outcome{Result: &out}, nil
}

// jobsGet is the verb jobs.get.
func jobsGet(s *Service, c *Call) (Outcome, error) {
	id := c.Params.(*v1.IDParams).ID
	j, err := s.Jobs.Get(id)
	if err != nil {
		return Outcome{Target: id}, err
	}
	out := j.API()
	return Outcome{Result: &out, Target: id}, nil
}

func granted(g auth.Granted) *v1.Granted {
	return &v1.Granted{Session: g.Session, Token: g.Token, Person: g.Person, Expires: g.Expires}
}

// authLogin is the verb auth.login, before any session: internal/auth checks the person, under the attempts of the
// address.
func authLogin(s *Service, c *Call) (Outcome, error) {
	p := c.Params.(*v1.AuthLoginParams)
	g, err := s.Auth.Login(auth.Login{Person: p.Person, Password: p.Password, Code: p.Code, Channel: auth.Channel(p.Channel),
		Address: p.Address, Program: c.Program.ID})
	if err != nil {
		return Outcome{}, err
	}
	return Outcome{Result: granted(g), Target: g.Person}, nil
}

// authSetup is the verb auth.setup, before any session. A password that was set and a session that did not open is
// partial: the code is used, so the same request would only fail. One the disk did not confirm is partial too, with the
// session when it opened.
func authSetup(s *Service, c *Call) (Outcome, error) {
	p := c.Params.(*v1.AuthSetupParams)
	g, err := s.Auth.Setup(auth.Setup{Code: p.Code, Password: p.Password, Channel: auth.Channel(p.Channel), Address: p.Address,
		Program: c.Program.ID})
	if err != nil && g.Person == "" {
		return Outcome{}, err
	}
	out := Outcome{Result: granted(g), Target: g.Person, Partial: unconfirmed(err)}
	if g.Token == "" {
		out.Partial = append(out.Partial, v1.Partial{What: partSession, ID: g.Person,
			Detail: "the password is set, but no session was opened: sign in with it"})
	}
	return out, nil
}

// authLogout is the verb auth.logout: the session of the request ends.
func authLogout(s *Service, c *Call) (Outcome, error) {
	if err := s.Auth.Logout(c.Use); err != nil {
		return Outcome{}, err
	}
	return Outcome{Result: &v1.Done{}, Target: c.Session}, nil
}
