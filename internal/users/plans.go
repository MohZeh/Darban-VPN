package users

import (
	"encoding/json"
	"errors"
	"fmt"
	"path/filepath"
	"sort"

	"github.com/MohZeh/Darban-VPN/v2/internal/identity"
	"github.com/MohZeh/Darban-VPN/v2/internal/ledger"
	"github.com/MohZeh/Darban-VPN/v2/internal/strictjson"
)

// The kinds of a plan. A base plan gives a new user its values; an add-on adds volume, days or profiles to a user
// (G23's users.addon). Either gives defaults only: the owner and operators change any user's values afterwards.
const (
	Base  = "base"
	Addon = "addon"
)

// Plan is one plan. Its ID is random and global, so the plans of several servers merge by it.
type Plan struct {
	ID      string `json:"id"`
	Name    string `json:"name"`
	Kind    string `json:"kind"`
	Version uint64 `json:"version"`
	Created int64  `json:"created"`
	// Volume in bytes and Duration in days: what a base plan gives, 0 for no limit; what an add-on adds.
	Volume   uint64 `json:"volume"`
	Duration int    `json:"duration"`
	// Reset and Start, for a base plan only: ResetNever or Reset30, and StartFirst or StartCreated.
	Reset string `json:"reset,omitempty"`
	Start string `json:"start,omitempty"`
	// Profiles is how many profiles a base plan's user starts with, or an add-on adds.
	Profiles int `json:"profiles"`
}

// plansFile is plans.json.
type plansFile struct {
	Format int    `json:"format"`
	Plans  []Plan `json:"plans"`
}

const plansName = "plans.json"

func (s *Store) plansPath() string { return filepath.Join(s.Dir, plansName) }

// Validate is called by strictjson on the plans it decoded.
func (f *plansFile) Validate() error {
	if f.Format != FormatVersion {
		return errFormat
	}
	if f.Plans == nil {
		return errors.New("no list of plans")
	}
	ids := map[string]bool{}
	for i := range f.Plans {
		p := &f.Plans[i]
		if err := p.valid(); err != nil {
			return fmt.Errorf("plan %d: %w", i+1, err)
		}
		if ids[p.ID] {
			return fmt.Errorf("plan %d: the ID %s appears twice", i+1, p.ID)
		}
		ids[p.ID] = true
	}
	return nil
}

func (p *Plan) valid() error {
	switch {
	case !ValidID(p.ID):
		return errors.New("the ID is not 32 hexadecimal digits")
	case p.Version < 1 || p.Created < 1:
		return errors.New("no version or no time of creation")
	}
	return p.values()
}

// values checks what a plan gives.
func (p *Plan) values() error {
	switch {
	case !ValidName(p.Name):
		return errors.New("the name is not valid")
	case p.Kind != Base && p.Kind != Addon:
		return fmt.Errorf("%q is not a kind of plan", p.Kind)
	case p.Volume > MaxVolume:
		return errors.New("the volume is too large")
	case p.Duration < 0 || p.Duration > MaxDays:
		return errors.New("the duration is out of range")
	case p.Profiles < 0 || p.Profiles > MaxProfiles:
		return errors.New("the number of profiles is out of range")
	case p.Kind == Base && p.Reset != ResetNever && p.Reset != Reset30:
		return fmt.Errorf("%q is not a reset", p.Reset)
	case p.Kind == Base && p.Start != StartFirst && p.Start != StartCreated:
		return fmt.Errorf("%q is not a start", p.Start)
	case p.Kind == Base && p.Profiles < 1:
		return errors.New("a base plan gives at least one profile")
	case p.Kind == Addon && (p.Reset != "" || p.Start != ""):
		return errors.New("an add-on has no reset and no start")
	}
	return nil
}

// ParsePlans reads plans.json, strictly (H2), and checks every plan in it. Backup checks a member with it.
func ParsePlans(data []byte) error {
	var f plansFile
	return strictjson.Decode(data, &f)
}

// loadPlans reads plans.json. Not there, there is no plan. There but not readable, it is an error wrapping
// ledger.ErrDamaged, and nothing may be written.
func (s *Store) loadPlans() (*plansFile, error) {
	data, exists, err := ledger.ReadFile(s.plansPath(), MaxPlansFile)
	if err != nil {
		return nil, err
	}
	if !exists {
		return &plansFile{Format: FormatVersion, Plans: []Plan{}}, nil
	}
	var f plansFile
	if err := strictjson.Decode(data, &f); err != nil {
		if other := otherFormat(data); other != nil {
			err = other
		}
		return nil, ledger.Damaged(s.plansPath(), "%v", err)
	}
	return &f, nil
}

func (s *Store) savePlans(f *plansFile) error {
	if err := f.Validate(); err != nil {
		return fmt.Errorf("the plans would not be valid: %w", err)
	}
	data, err := json.MarshalIndent(f, "", " ")
	if err != nil {
		return err
	}
	if len(data) >= MaxPlansFile {
		return errors.New("the plans would be too large")
	}
	return ledger.Write(s.plansPath(), append(data, '\n'))
}

func (f *plansFile) find(id string) *Plan {
	for i := range f.Plans {
		if f.Plans[i].ID == id {
			return &f.Plans[i]
		}
	}
	return nil
}

// plan is one plan, for a handler that has passed the check already.
func (s *Store) plan(id string) (*Plan, error) {
	f, err := s.loadPlans()
	if err != nil {
		return nil, err
	}
	p := f.find(id)
	if p == nil {
		return nil, identity.ErrNotFound
	}
	return p, nil
}

// Plans is the verb plans.list, in the order of the plans' names, then of their IDs. The plans are the server's and
// nobody's own, so a caller who reaches only their own users sees none.
func (s *Store) Plans(req identity.Request) ([]Plan, error) {
	var out []Plan
	err := s.read(req, "plans.list", func(d identity.Decision) error {
		var err error
		out, err = s.plans(d)
		return err
	})
	return out, err
}

func (s *Store) plans(d identity.Decision) ([]Plan, error) {
	out := []Plan{}
	if d.Access != identity.All {
		return out, nil
	}
	f, err := s.loadPlans()
	if err != nil {
		return nil, err
	}
	out = append(out, f.Plans...)
	sort.Slice(out, func(i, j int) bool {
		if out[i].Name != out[j].Name {
			return out[i].Name < out[j].Name
		}
		return out[i].ID < out[j].ID
	})
	return out, nil
}

// GetPlan is the verb plans.get.
func (s *Store) GetPlan(req identity.Request, id string) (Plan, error) {
	var out Plan
	err := s.read(req, "plans.get", func(d identity.Decision) error {
		if d.Access != identity.All {
			return identity.ErrNotFound
		}
		p, err := s.plan(id)
		if err != nil {
			return err
		}
		if err := s.wanted("plan", p.Version); err != nil {
			return err
		}
		out = *p
		return nil
	})
	return out, err
}

// PlanValues are what plans.create and plans.update are given: a plan without its ID, version and time.
type PlanValues struct {
	Name, Kind   string
	Volume       uint64
	Duration     int
	Reset, Start string
	Profiles     int
}

func (v PlanValues) plan() (Plan, error) {
	name, err := cleanName(v.Name)
	if err != nil {
		return Plan{}, err
	}
	p := Plan{Name: name, Kind: v.Kind, Volume: v.Volume, Duration: v.Duration, Reset: v.Reset, Start: v.Start,
		Profiles: v.Profiles}
	if err := p.values(); err != nil {
		return Plan{}, fmt.Errorf("%w: %v", identity.ErrInvalid, err)
	}
	return p, nil
}

// writePlans runs fn on the plans under the lock, then saves them.
func (s *Store) writePlans(req identity.Request, verb string, fn func(*plansFile) error) error {
	return s.write(req, verb, func(identity.Decision) error {
		f, err := s.loadPlans()
		if err != nil {
			return err
		}
		if err := fn(f); err != nil {
			return err
		}
		return s.savePlans(f)
	})
}

// CreatePlan is the verb plans.create.
func (s *Store) CreatePlan(req identity.Request, in PlanValues) (Plan, error) {
	p, err := in.plan()
	if err != nil {
		return Plan{}, err
	}
	err = s.writePlans(req, "plans.create", func(f *plansFile) error {
		if p.ID, err = newID(func(id string) bool { return f.find(id) != nil }); err != nil {
			return err
		}
		p.Version, p.Created = 1, s.now()
		f.Plans = append(f.Plans, p)
		return nil
	})
	return p, err
}

// UpdatePlan is the verb plans.update: new values for a plan. Its kind stays, and users made from it keep theirs.
func (s *Store) UpdatePlan(req identity.Request, id string, in PlanValues) (Plan, error) {
	return s.updatePlan(req, id, func(Plan) PlanValues { return in })
}

// PlanChange is what plans.update of the machine interface is given: each value that is not nil replaces the plan's.
type PlanChange struct {
	Name         *string
	Volume       *uint64
	Duration     *int
	Reset, Start *string
	Profiles     *int
}

// ChangePlan is the verb plans.update with only the values to change: the others are the plan's as it is under the lock, so
// two callers who change two values of one plan both keep theirs.
func (s *Store) ChangePlan(req identity.Request, id string, in PlanChange) (Plan, error) {
	if in == (PlanChange{}) {
		return Plan{}, fmt.Errorf("%w: no value to change", identity.ErrInvalid)
	}
	return s.updatePlan(req, id, func(old Plan) PlanValues {
		return PlanValues{Name: given(in.Name, old.Name), Kind: old.Kind, Volume: given(in.Volume, old.Volume),
			Duration: given(in.Duration, old.Duration), Reset: given(in.Reset, old.Reset), Start: given(in.Start, old.Start),
			Profiles: given(in.Profiles, old.Profiles)}
	})
}

// given is the value v points to, or old when there is none.
func given[T any](v *T, old T) T {
	if v == nil {
		return old
	}
	return *v
}

func (s *Store) updatePlan(req identity.Request, id string, next func(old Plan) PlanValues) (Plan, error) {
	var out Plan
	err := s.writePlans(req, "plans.update", func(f *plansFile) error {
		old := f.find(id)
		if old == nil {
			return identity.ErrNotFound
		}
		if err := s.wanted("plan", old.Version); err != nil {
			return err
		}
		p, err := next(*old).plan()
		if err != nil {
			return err
		}
		if old.Kind != p.Kind {
			return fmt.Errorf("%w: a plan keeps its kind", identity.ErrInvalid)
		}
		p.ID, p.Version, p.Created = old.ID, old.Version+1, old.Created
		*old = p
		out = p
		return nil
	})
	return out, err
}

// RemovePlan is the verb plans.remove. Users made from it keep their values, and the plan's ID.
func (s *Store) RemovePlan(req identity.Request, id string) error {
	return s.writePlans(req, "plans.remove", func(f *plansFile) error {
		for i := range f.Plans {
			if f.Plans[i].ID == id {
				if err := s.wanted("plan", f.Plans[i].Version); err != nil {
					return err
				}
				f.Plans = append(f.Plans[:i], f.Plans[i+1:]...)
				return nil
			}
		}
		return identity.ErrNotFound
	})
}
