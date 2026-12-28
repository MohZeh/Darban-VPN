package api

import (
	"fmt"

	v1 "github.com/MohZeh/Darban-VPN/v2/api/v1"
	"github.com/MohZeh/Darban-VPN/v2/internal/identity"
	"github.com/MohZeh/Darban-VPN/v2/internal/users"
)

// The plans as the store holds them (G20): each verb is the store's own of internal/users, which runs the one check again
// under the users' lock, and compares if_version there. A plan is only values: changing or removing one changes no user
// made from it. Nothing here touches OpenVPN or the CA.
func init() {
	handlers["plans.list"] = plansList
	handlers["plans.get"] = plansGet
	handlers["plans.create"] = plansCreate
	handlers["plans.update"] = plansUpdate
	handlers["plans.remove"] = plansRemove
}

func apiPlan(p users.Plan) v1.Plan {
	return v1.Plan{ID: p.ID, Name: p.Name, Kind: p.Kind, Version: p.Version, Created: p.Created, Volume: p.Volume,
		Duration: p.Duration, Reset: p.Reset, Start: p.Start, Profiles: p.Profiles}
}

// plansList is the verb plans.list: every plan, or those of one kind.
func plansList(s *Service, c *Call) (Outcome, error) {
	h, err := s.host()
	if err != nil {
		return Outcome{}, err
	}
	kind := c.Params.(*v1.PlansListParams).Kind
	if kind != "" && kind != v1.PlanBase && kind != v1.PlanAddon {
		return Outcome{}, fmt.Errorf("%w: no kind of plan %q", identity.ErrInvalid, kind)
	}
	list, err := h.Users.Plans(c.Request)
	if err != nil {
		return Outcome{}, err
	}
	out := v1.Plans{Plans: []v1.Plan{}}
	for _, p := range list {
		if kind == "" || p.Kind == kind {
			out.Plans = append(out.Plans, apiPlan(p))
		}
	}
	return Outcome{Result: &out}, nil
}

// plansGet is the verb plans.get.
func plansGet(s *Service, c *Call) (Outcome, error) {
	h, err := s.host()
	if err != nil {
		return Outcome{}, err
	}
	in := c.Params.(*v1.PlanRef)
	p, err := h.Users.At(in.IfVersion).GetPlan(c.Request, in.Plan)
	if err != nil {
		return Outcome{Target: in.Plan}, err
	}
	out := apiPlan(p)
	return Outcome{Result: &out, Target: in.Plan}, nil
}

// plansCreate is the verb plans.create. A base plan whose reset or start is left out never resets, and starts at the first
// connection, as a user made without a plan.
func plansCreate(s *Service, c *Call) (Outcome, error) {
	h, err := s.toChange()
	if err != nil {
		return Outcome{}, err
	}
	in := c.Params.(*v1.PlansCreateParams)
	v := users.PlanValues{Name: in.Name, Kind: in.Kind, Volume: in.Volume, Duration: in.Duration, Reset: in.Reset,
		Start: in.Start, Profiles: in.Profiles}
	if v.Kind == users.Base {
		v.Reset, v.Start = or(v.Reset, users.ResetNever), or(v.Start, users.StartFirst)
	}
	p, err := h.Users.CreatePlan(c.Request, v)
	if err != nil {
		return Outcome{}, err
	}
	out := apiPlan(p)
	return Outcome{Result: &out, Target: p.ID}, nil
}

// plansUpdate is the verb plans.update: the store puts the values given on the plan as it is under its lock.
func plansUpdate(s *Service, c *Call) (Outcome, error) {
	h, err := s.toChange()
	if err != nil {
		return Outcome{}, err
	}
	in := c.Params.(*v1.PlansUpdateParams)
	p, err := h.Users.At(in.IfVersion).ChangePlan(c.Request, in.Plan, users.PlanChange{Name: in.Name, Volume: in.Volume,
		Duration: in.Duration, Reset: in.Reset, Start: in.Start, Profiles: in.Profiles})
	if err != nil {
		return Outcome{Target: in.Plan}, err
	}
	out := apiPlan(p)
	return Outcome{Result: &out, Target: in.Plan}, nil
}

func plansRemove(s *Service, c *Call) (Outcome, error) {
	h, err := s.toChange()
	if err != nil {
		return Outcome{}, err
	}
	in := c.Params.(*v1.PlanRef)
	if err := h.Users.At(in.IfVersion).RemovePlan(c.Request, in.Plan); err != nil {
		return Outcome{Target: in.Plan}, err
	}
	return Outcome{Result: &v1.Removed{ID: in.Plan}, Target: in.Plan}, nil
}
