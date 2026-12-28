package api

import (
	"fmt"
	"strconv"

	v1 "github.com/MohZeh/Darban-VPN/v2/api/v1"
	"github.com/MohZeh/Darban-VPN/v2/internal/identity"
	"github.com/MohZeh/Darban-VPN/v2/internal/users"
)

// users.create (G20) and users.addon (G23, docs/design/users-and-profiles.md): darban user create and darban user addon,
// the actions the menu runs, under the CA lock. Each is run for the caller (--caller), so the users' store checks the
// person, or the service, again, under its lock. What the store refuses is answered before any certificate is issued; a certificate
// signed whose issue then failed is partial, never failed.
func init() {
	handlers["users.create"] = usersCreate
	handlers["users.addon"] = usersAddon
}

// callerOf is the --caller of a request: who the check saw.
func callerOf(r identity.Request) (string, error) {
	switch {
	case r.Channel == identity.Root:
		return "root", nil
	case r.Channel == identity.ByPerson && identity.ValidID(r.Actor.Person):
		return string(r.Channel) + ":" + r.Actor.Person, nil
	case r.Channel == identity.ByProgram && identity.ValidID(r.Actor.Program):
		return string(r.Channel) + ":" + r.Actor.Program, nil
	}
	return "", fmt.Errorf("%w: no caller darban can be told of", ErrInternal)
}

// usersCreate is the verb users.create. The user is made with its first profile; each further one is darban profile
// add, as profiles.add does, and one that could not be added is partial. With a reference that made a user before, darban
// makes nothing, and neither does this: the user is that one, as they are now, with the profiles they have. A first
// request that stopped between its profiles left fewer than were asked for, and that is said (fewerProfiles).
func usersCreate(s *Service, c *Call) (Outcome, error) {
	h, err := s.host()
	if err != nil {
		return Outcome{}, err
	}
	p := c.Params.(*v1.UsersCreateParams)
	profiles := p.Profiles
	if len(profiles) == 0 {
		profiles = []v1.NewProfile{{}}
	}
	if len(profiles) > users.MaxProfiles {
		return Outcome{}, fmt.Errorf("%w: at most %d profiles", identity.ErrInvalid, users.MaxProfiles)
	}
	opts, err := createOptions(c, p, profiles[0])
	if err != nil {
		return Outcome{}, err
	}
	if p.Reference != "" {
		if err := users.CheckReference(p.Reference); err != nil {
			return Outcome{}, err
		}
		names := make([]string, len(profiles))
		for i, one := range profiles {
			names[i] = one.Name
		}
		opts = append(opts, "--reference", p.Reference, "--digest", users.CreateDigest(users.NewUser{Name: p.Name,
			Plan: p.Plan, Volume: p.Volume, Duration: p.Duration, Reset: p.Reset, Start: p.Start}, names))
	}
	partial, records, err := h.darban("user", "create", opts, p.Name)
	if err != nil {
		return Outcome{}, err
	}
	id := ""
	for _, r := range records {
		if r.Kind != "user" || r.Fields["id"] == nil || r.Fields["event"] == nil {
			continue
		}
		switch *r.Fields["event"] {
		case "created":
			id = *r.Fields["id"]
		case "again":
			id = *r.Fields["id"]
			now, partial := h.userAfter(c, id, h.fewerProfiles(c, id, len(profiles), partial))
			return Outcome{Result: now, Partial: partial, Target: id}, nil
		}
	}
	if id == "" {
		// A certificate may be signed, and no user made for it: the partial says which. Without one, what was done
		// is not known.
		if len(partial) == 0 {
			partial = unknownEffect("darban user create made no user and did not say why")
		}
		return Outcome{Result: &v1.User{Name: p.Name, Profiles: []v1.Profile{}}, Partial: partial}, nil
	}
	for i, more := range profiles[1:] {
		args := []string{id}
		if more.Name != "" {
			args = append(args, more.Name)
		}
		left, _, err := h.darban("profile", "add", opts[:2], args...)
		if err != nil {
			left = []v1.Partial{{What: partProfile, ID: id, Detail: fmt.Sprintf("the user is made, but profile %d of %d "+
				"could not be added (%v): add it with profiles.add", i+2, len(profiles), err)}}
		}
		partial = append(partial, left...)
	}
	now, partial := h.userAfter(c, id, partial)
	return Outcome{Result: now, Partial: partial, Target: id}, nil
}

// fewerProfiles adds to partial that the user id, whom this request made before, has had fewer profiles than the asked
// ones. Every profile they ever had counts, the revoked and the removed ones too: a profile taken away since was made. A
// user who cannot be read is said by userAfter. An add-on needs no such look: its profiles, its values and its reference
// are put on the user in one write.
func (h *Host) fewerProfiles(c *Call, id string, asked int, partial []v1.Partial) []v1.Partial {
	u, err := h.user(c, id)
	if err != nil || len(u.Profiles) >= asked {
		return partial
	}
	return append(partial, v1.Partial{What: partProfile, ID: id, Detail: fmt.Sprintf("the user is made, but has had %d of the "+
		"%d profiles this request asks for: unless the first request still runs, add the rest with profiles.add", len(u.Profiles), asked)})
}

// createOptions are the options of darban user create for p: the caller, which are the first two, then what the request gives. A value darban
// would refuse as a usage error is invalid here, before anything is run.
func createOptions(c *Call, p *v1.UsersCreateParams, first v1.NewProfile) ([]string, error) {
	caller, err := callerOf(c.Request)
	if err != nil {
		return nil, err
	}
	opts := []string{"--caller", caller}
	add := func(name, value string) { opts = append(opts, "--"+name, value) }
	if p.Plan != "" {
		if !users.ValidID(p.Plan) {
			return nil, fmt.Errorf("%w: not a plan's ID", identity.ErrInvalid)
		}
		add("plan", p.Plan)
	}
	if p.Volume != nil {
		if *p.Volume > users.MaxVolume {
			return nil, fmt.Errorf("%w: a volume is at most %d bytes", identity.ErrInvalid, uint64(users.MaxVolume))
		}
		add("volume", strconv.FormatUint(*p.Volume, 10))
	}
	if p.Duration != nil {
		if *p.Duration < 0 || *p.Duration > users.MaxDays {
			return nil, fmt.Errorf("%w: a duration is 0 to %d days", identity.ErrInvalid, users.MaxDays)
		}
		add("days", strconv.Itoa(*p.Duration))
	}
	switch p.Reset {
	case "":
	case users.ResetNever, users.Reset30:
		add("reset", p.Reset)
	default:
		return nil, fmt.Errorf("%w: reset is %s or %s", identity.ErrInvalid, users.ResetNever, users.Reset30)
	}
	switch p.Start {
	case "":
	case users.StartFirst, users.StartCreated:
		add("start", p.Start)
	default:
		return nil, fmt.Errorf("%w: start is %s or %s", identity.ErrInvalid, users.StartFirst, users.StartCreated)
	}
	if first.Name != "" {
		add("profile-name", first.Name)
	}
	return opts, nil
}

// usersAddon is the verb users.addon: darban user addon, for the caller, under the CA lock. The add-on's volume and days
// are added to the user's as they are under the users' lock, and each profile it gives is a new certificate. if_version
// is checked before anything is run; the add-on adds to the values as they are when it is written. A certificate issued
// for an add-on that could not be put on the user is partial. A reference is looked for before if_version.
func usersAddon(s *Service, c *Call) (Outcome, error) {
	h, err := s.host()
	if err != nil {
		return Outcome{}, err
	}
	p := c.Params.(*v1.UsersAddonParams)
	if !users.ValidID(p.Plan) {
		return Outcome{Target: p.User}, fmt.Errorf("%w: not a plan's ID", identity.ErrInvalid)
	}
	u, err := h.user(c, p.User)
	if err != nil {
		return Outcome{Target: p.User}, err
	}
	opts := []string{}
	if p.Reference != "" {
		if out, done, err := h.again(c, u.ID, users.NamedAddon(p.Reference, p.Plan)); err != nil || done {
			return out, err
		}
		opts = []string{"--reference", p.Reference}
	}
	if p.IfVersion != 0 && p.IfVersion != u.Version {
		return Outcome{Target: p.User}, fmt.Errorf("%w: the user is at version %d", ErrConflict, u.Version)
	}
	caller, err := callerOf(c.Request)
	if err != nil {
		return Outcome{}, err
	}
	partial, records, err := h.darban("user", "addon", append([]string{"--caller", caller}, opts...), u.ID, p.Plan)
	if err != nil {
		return Outcome{Target: u.ID}, err
	}
	now, partial := h.userAfter(c, u.ID, withOpenSession(partial, records, u.ID))
	return Outcome{Result: now, Partial: partial, Target: u.ID}, nil
}

// again is the answer of a request with a reference that was done on the user id before: the user as they are now, and
// nothing is changed. Without done the request goes on, and darban looks for the reference again under the users' lock.
func (h *Host) again(c *Call, id string, n users.Named) (Outcome, bool, error) {
	done, _, err := h.Users.Done(c.Request, id, n)
	if err != nil || !done {
		return Outcome{Target: id}, false, err
	}
	now, partial := h.userAfter(c, id, nil)
	return Outcome{Result: now, Partial: partial, Target: id}, true, nil
}
