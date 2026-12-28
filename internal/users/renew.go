package users

import (
	"errors"
	"fmt"

	"github.com/MohZeh/Darban-VPN/v2/internal/identity"
)

// users.renew (G10, #114, docs/design/users-and-profiles.md): new days and a new volume for a user, from a base plan or by
// value, and the count of the volume begins anew. The user, the days, the volume, the reference and the ID of the renewal are
// one write, which is the whole renewal: the count follows the ID (usage.Record.Follow), whenever the user's usage is next
// looked at. So a stop between two writes leaves no user with new days and an old count, and nothing is done twice.

// What becomes of the days and the volume that are left when a user is renewed before the end.
const (
	// RemainingFresh: they are lost, and the user gets exactly what the renewal gives.
	RemainingFresh = "fresh"
	// RemainingAdd: they are added to what the renewal gives.
	RemainingAdd = "add"
)

// Renewal is the last renewal of a user.
type Renewal struct {
	// ID is random (usage.Terms.Renewal). No verb shows it.
	ID string `json:"id"`
	// Time is when the user was renewed, and Remaining which way was used, RemainingFresh or RemainingAdd.
	Time      int64  `json:"time"`
	Remaining string `json:"remaining"`
	// Days are those of User.Duration that were carried over, 0 once other days were set (setDuration).
	Days int `json:"days,omitempty"`
	// Volume are the bytes that were carried over, 0 once another volume was set. They are not in User.Volume, which is the
	// limit of every period: they count beside it in the first one (User.carried).
	Volume uint64 `json:"volume,omitempty"`
}

// RenewalView is a Renewal as the verbs show it.
type RenewalView struct {
	Time      int64  `json:"time"`
	Remaining string `json:"remaining"`
	Days      int    `json:"days,omitempty"`
	Volume    uint64 `json:"volume,omitempty"`
}

func (r *Renewal) valid() error {
	switch {
	case !ValidID(r.ID) || r.Time < 1:
		return errors.New("the renewal has no ID or no time")
	case !validRemaining(r.Remaining):
		return errors.New("the renewal does not say what became of what was left")
	case r.Days < 0 || r.Days > MaxDays || r.Volume > MaxVolume:
		return errors.New("what the renewal carried over is out of range")
	}
	return nil
}

func validRemaining(way string) bool { return way == RemainingFresh || way == RemainingAdd }

// Renew is what users.renew is given: a base plan, a volume and days by value, which win over the plan's, or both. Without a
// plan both values are needed. Reset is ResetNever or Reset30 and Start is StartFirst or StartCreated, the moment of the
// renewal; "" is the plan's, or without a plan what the user has. Remaining is RemainingFresh or RemainingAdd, "" for Default,
// the server's setting.
type Renew struct {
	Plan               string
	Volume             *uint64
	Duration           *int
	Reset, Start       string
	Remaining, Default string
}

// Check refuses values that no user could have.
func (in Renew) Check() error {
	switch {
	case in.Plan == "" && (in.Volume == nil || in.Duration == nil):
		return fmt.Errorf("%w: a renewal takes a base plan, or both a volume and days", identity.ErrInvalid)
	case in.Plan != "" && !ValidID(in.Plan):
		return fmt.Errorf("%w: not a plan's ID", identity.ErrInvalid)
	case in.Remaining != "" && !validRemaining(in.Remaining):
		return fmt.Errorf("%w: what is left is %s or %s", identity.ErrInvalid, RemainingFresh, RemainingAdd)
	}
	return NewUser{Volume: in.Volume, Duration: in.Duration, Reset: in.Reset, Start: in.Start}.applyLimits(&User{}, 1)
}

// Renew is the verb users.renew. No profile is made and none is revoked, whatever the plan gives, and a suspended user stays
// suspended. With a reference it acts once. The caller counts what the open sessions moved first (Count), with an answer of
// OpenVPN it asked for before it took any lock, so that it stays in the period before.
func (s *Store) Renew(req identity.Request, id string, in Renew, reference string) (UserView, error) {
	if err := in.Check(); err != nil {
		return UserView{}, err
	}
	way := in.Remaining
	if way == "" {
		way = in.Default
	}
	if !validRemaining(way) {
		return UserView{}, fmt.Errorf("%w: what is left is %s or %s", identity.ErrInvalid, RemainingFresh, RemainingAdd)
	}
	return s.changeNamed(req, verbRenew, id, NamedRenewal(reference, in), func(u *User) error {
		return s.renew(u, in, way)
	})
}

// renew puts the renewal on u.
func (s *Store) renew(u *User, in Renew, way string) error {
	now := s.now()
	next := *u
	next.Plan = ""
	if next.Start == StartAt {
		next.Started = now
	} else {
		next.Started = 0
	}
	if in.Plan != "" {
		plan, err := s.plan(in.Plan)
		if err != nil {
			return err
		}
		if err := plan.onto(&next, now); err != nil {
			return err
		}
	}
	if err := (NewUser{Volume: in.Volume, Duration: in.Duration, Reset: in.Reset, Start: in.Start}).applyLimits(&next, now); err != nil {
		return err
	}
	r := &Renewal{Time: max(now, 1), Remaining: way}
	if way == RemainingAdd {
		var err error
		if r.Days, r.Volume, err = s.remaining(u, &next, now); err != nil {
			return err
		}
	}
	if next.Duration+r.Days > MaxDays {
		return fmt.Errorf("%w: with the %d days that are left it would be more than %d days", identity.ErrInvalid, r.Days, MaxDays)
	}
	if next.Volume+r.Volume > MaxVolume {
		return fmt.Errorf("%w: with the bytes that are left it would be more than %d bytes", identity.ErrInvalid, uint64(MaxVolume))
	}
	next.Duration += r.Days
	if next.Started == 0 && (next.Duration == 0 || r.Days > 0 && !u.waits()) {
		// Days that ran already do not wait again. Without days nothing waits, and the periods of the volume count from now.
		next.Started = now
	}
	var err error
	if r.ID, err = newID(func(string) bool { return false }); err != nil {
		return err
	}
	next.Renewal = r
	*u = next
	return nil
}

// remaining is what is left of u at now that next can take over: whole days, a day that has begun being one, and bytes. A user
// whose time is up has nothing left, also no volume. Where either has no limit there is nothing to add. The days that are left
// are never more than the user had: a start in the future is a clock that was wrong.
func (s *Store) remaining(u, next *User, now int64) (days int, volume uint64, err error) {
	if u.Ended(now) {
		return 0, 0, nil
	}
	if u.Duration > 0 && next.Duration > 0 {
		days = u.Duration
		if !u.waits() {
			days = min(days, int((u.Ends()-now+day-1)/day))
		}
	}
	if u.Volume > 0 && next.Volume > 0 {
		r, err := s.usage(u)
		if err != nil {
			return 0, 0, fmt.Errorf("%w: the usage of this user cannot be read, so nobody can tell what is left; a renewal that starts fresh does not need it", ErrUnread)
		}
		volume = u.left(r)
	}
	return days, volume, nil
}
