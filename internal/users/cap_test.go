package users

import (
	"errors"
	"strings"
	"sync"
	"testing"

	"github.com/MohZeh/Darban-VPN/v2/internal/identity"
)

// ended is a user of the service who does not count, because their time has ended.
func (f *shops) ended(t *testing.T, service identity.Request) UserView {
	t.Helper()
	u := create(t, f.store, service, asked(t, "ended", ""))
	got, err := f.store.SetStart(root, u.ID, StartAt, f.store.now()-30*86400)
	if err != nil {
		t.Fatal(err)
	}
	return got
}

// bare is a user of the service who does not count, because no profile of theirs is active.
func (f *shops) bare(t *testing.T, service identity.Request) UserView {
	t.Helper()
	u := create(t, f.store, service, asked(t, "bare", ""))
	got, err := f.store.RevokeProfile(root, u.ID, u.Profiles[0].ID)
	if err != nil {
		t.Fatal(err)
	}
	return got
}

// #134: every way a user of a service begins to count is refused at max_users, before a certificate is issued where one
// is, and done one below it. The owner is bound by nothing.
func TestTheCapOfAService(t *testing.T) {
	f := newShops(t)
	s := f.store
	days := f.plan(t, PlanValues{Name: "Days", Kind: Addon, Duration: 3})
	device := f.plan(t, PlanValues{Name: "A device", Kind: Addon, Profiles: 1})
	shop := f.service(t, "Shop", 0)
	for what, c := range map[string]struct {
		user func(*testing.T, identity.Request) UserView // who does not count, nil for a new one
		// check is what is asked before a certificate is issued, nil for a verb that has no such step.
		check, act func(req identity.Request, u UserView) error
	}{
		"users.create": {nil,
			func(req identity.Request, _ UserView) error {
				_, err := s.CheckCreate(req, asked(t, "new", ""))
				return err
			},
			func(req identity.Request, _ UserView) error { _, err := s.Create(req, asked(t, "new", "")); return err }},
		"profiles.add": {f.bare,
			func(req identity.Request, u UserView) error { _, err := s.ProfileName(req, u.ID, ""); return err },
			func(req identity.Request, u UserView) error {
				_, err := s.AddProfile(req, u.ID, NewProfile{ID: cn(t)})
				return err
			}},
		"users.add_days": {f.ended, nil,
			func(req identity.Request, u UserView) error { _, err := s.AddDays(req, u.ID, 5, ""); return err }},
		"users.renew": {f.ended, nil,
			func(req identity.Request, u UserView) error {
				_, err := s.Renew(req, u.ID, value(500, 30), "")
				return err
			}},
		"users.set_duration": {f.ended, nil,
			func(req identity.Request, u UserView) error { _, err := s.SetDuration(req, u.ID, 0); return err }},
		"users.set_start": {f.ended, nil,
			func(req identity.Request, u UserView) error {
				_, err := s.SetStart(req, u.ID, StartFirst, 0)
				return err
			}},
		"users.addon of days": {f.ended, nil,
			func(req identity.Request, u UserView) error {
				_, err := s.Addon(req, u.ID, days.ID, nil, "")
				return err
			}},
		"users.addon of a profile": {f.bare,
			func(req identity.Request, u UserView) error {
				_, _, err := s.AddonCheck(req, u.ID, device.ID, "")
				return err
			},
			func(req identity.Request, u UserView) error {
				_, err := s.Addon(req, u.ID, device.ID, []NewProfile{{ID: cn(t), Name: "P2"}}, "")
				return err
			}},
	} {
		t.Run(what, func(t *testing.T) {
			f.setCap(t, shop, 0)
			var u UserView
			if c.user != nil {
				u = c.user(t, shop)
			}
			create(t, s, shop, asked(t, "counts", ""))
			n, err := s.Active(shop.Actor.Program)
			if err != nil {
				t.Fatal(err)
			}
			f.setCap(t, shop, n)
			before := snapshot(t, s.Dir)
			if c.check != nil {
				is(t, "the check at the cap", c.check(shop, u), ErrUserLimit)
			}
			is(t, "at the cap", c.act(shop, u), ErrUserLimit)
			if snapshot(t, s.Dir) != before {
				t.Error("a refused change wrote something")
			}
			f.setCap(t, shop, n+1)
			if c.check != nil {
				if err := c.check(shop, u); err != nil {
					t.Errorf("the check one below: %v", err)
				}
			}
			if err := c.act(shop, u); err != nil {
				t.Errorf("one below the cap: %v", err)
			}
			if now, err := s.Active(shop.Actor.Program); err != nil || now != n+1 {
				t.Errorf("%d active, %v; want %d", now, err, n+1)
			}
		})
		// The same by the owner, with the service above its cap.
		t.Run(what+" by the owner", func(t *testing.T) {
			f.setCap(t, shop, 0)
			var u UserView
			if c.user != nil {
				u = c.user(t, shop)
			}
			create(t, s, shop, asked(t, "counts", ""))
			f.setCap(t, shop, 1)
			if err := c.act(byPerson(ownerID), u); err != nil {
				t.Errorf("the owner is bound: %v", err)
			}
		})
	}
}

// A cap lower than the users a service has cuts nobody off: what leaves the count as it is, or lower, is done.
func TestALoweredCap(t *testing.T) {
	f := newShops(t)
	s := f.store
	shop := f.service(t, "Shop", 0)
	u := create(t, s, shop, asked(t, "Sara", ""))
	create(t, s, shop, asked(t, "Omid", ""))
	f.setCap(t, shop, 1)
	for _, c := range []struct {
		what string
		act  func() error
	}{
		{"rename", func() error { _, err := s.Rename(shop, u.ID, "Sara B"); return err }},
		{"add_days", func() error { _, err := s.AddDays(shop, u.ID, 5, ""); return err }},
		{"set_duration", func() error { _, err := s.SetDuration(shop, u.ID, 90); return err }},
		{"profiles.add", func() error { _, err := s.AddProfile(shop, u.ID, NewProfile{ID: cn(t)}); return err }},
		{"suspend", func() error { _, err := s.Suspend(shop, u.ID); return err }},
		{"resume", func() error { _, err := s.Resume(shop, u.ID); return err }},
		{"a new user that does not count", func() error { _, err := s.Create(shop, NewUser{Name: "no profile"}); return err }},
	} {
		if err := c.act(); err != nil {
			t.Errorf("%s above the cap: %v", c.what, err)
		}
	}
	_, err := s.Create(shop, asked(t, "one more", ""))
	is(t, "one more", err, ErrUserLimit)
	// What a request did before is not asked of the cap again.
	f.setCap(t, shop, 0)
	made := create(t, s, shop, asked(t, "Reza", "r-1"))
	f.setCap(t, shop, 1)
	if got := create(t, s, shop, asked(t, "Reza", "r-1")); got.ID != made.ID {
		t.Errorf("a retry above the cap: %+v", got)
	}
}

// Requests at once do not take the last place twice.
func TestTheLastPlace(t *testing.T) {
	f := newShops(t)
	s := f.store
	shop := f.service(t, "Shop", 2)
	create(t, s, shop, asked(t, "first", ""))
	const n = 6
	requests, errs := make([]NewUser, n), make([]error, n)
	for i := range requests {
		requests[i] = asked(t, "u", "")
	}
	var wait sync.WaitGroup
	for i := range n {
		wait.Go(func() { _, errs[i] = s.Create(shop, requests[i]) })
	}
	wait.Wait()
	made := 0
	for _, err := range errs {
		if err == nil {
			made++
		} else if !errors.Is(err, ErrUserLimit) {
			t.Errorf("%v, want %v", err, ErrUserLimit)
		}
	}
	if active, err := s.Active(shop.Actor.Program); made != 1 || err != nil || active != 2 {
		t.Errorf("%d were made, %d active, %v", made, active, err)
	}
}

// A user's file that cannot be read may be one of the service's: no new user is made, and the service is not told whose
// file it is. A change of a user who counts already does not need the number.
func TestTheCapAndAFileThatCannotBeRead(t *testing.T) {
	f := newShops(t)
	s := f.store
	shop, free := f.service(t, "Shop", 10), f.service(t, "Free", 0)
	u := create(t, s, shop, asked(t, "Sara", ""))
	broken := create(t, s, root, asked(t, "broken", ""))
	writeFile(t, s.userPath(broken.ID), "{\n")
	_, err := s.CheckCreate(shop, asked(t, "Omid", ""))
	is(t, "the check", err, ErrUnread)
	_, err = s.Create(shop, asked(t, "Omid", ""))
	is(t, "a new user", err, ErrUnread)
	if err != nil && strings.Contains(err.Error(), broken.ID) {
		t.Errorf("the refusal names the user: %v", err)
	}
	if _, err := s.AddDays(shop, u.ID, 5, ""); err != nil {
		t.Errorf("a user who counts: %v", err)
	}
	if _, err := s.Create(free, asked(t, "Omid", "")); err != nil {
		t.Errorf("a service with no cap: %v", err)
	}
}
