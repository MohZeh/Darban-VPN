package users

import (
	"errors"
	"slices"
	"testing"

	"github.com/MohZeh/Darban-VPN/v2/internal/identity"
)

// G10: a suspended user is refused by Servable for every profile, and Denied names their active profiles for the
// connection script; a resume brings the profiles that are not revoked back, and a revoked one stays revoked.
func TestSuspendAndResume(t *testing.T) {
	f := migrated(t)
	s := f.store
	a, b, c := cn(t), cn(t), cn(t)
	u := create(t, s, root, NewUser{Name: "Kian", Profiles: []NewProfile{{ID: a}, {ID: b}, {ID: c}}})
	if _, err := s.RevokeProfile(root, u.ID, c); err != nil {
		t.Fatal(err)
	}
	if denied, err := s.Denied(); err != nil || len(denied) != 0 {
		t.Fatalf("nobody is suspended: %v %v", denied, err)
	}

	before, err := s.Read(u.ID)
	if err != nil {
		t.Fatal(err)
	}
	got, err := s.Suspend(root, u.ID)
	if err != nil || got.Status != Suspended || got.Version != before.Version+1 {
		t.Fatalf("suspend: %+v %v", got, err)
	}
	for _, p := range []string{a, b} {
		if _, err := s.Servable(p); !errors.Is(err, ErrNotServable) {
			t.Errorf("a profile of a suspended user: %v", err)
		}
	}
	want := []string{a, b}
	slices.Sort(want)
	if denied, err := s.Denied(); err != nil || !slices.Equal(denied, want) {
		t.Errorf("denied: %v %v, want %v (the revoked profile is refused by the CA, not listed)", denied, err, want)
	}
	again, err := s.Suspend(root, u.ID)
	if err != nil || again.Version != got.Version {
		t.Errorf("suspending again changes nothing: %+v %v", again, err)
	}

	back, err := s.Resume(root, u.ID)
	if err != nil || back.Status != Active {
		t.Fatalf("resume: %+v %v", back, err)
	}
	for _, p := range []string{a, b} {
		if _, err := s.Servable(p); err != nil {
			t.Errorf("a profile after the resume: %v", err)
		}
	}
	if _, err := s.Servable(c); !errors.Is(err, ErrNotServable) {
		t.Errorf("a revoked profile stays revoked after a resume: %v", err)
	}
	if denied, err := s.Denied(); err != nil || len(denied) != 0 {
		t.Errorf("denied after the resume: %v %v", denied, err)
	}
	if again, err := s.Resume(root, u.ID); err != nil || again.Version != back.Version {
		t.Errorf("resuming again changes nothing: %+v %v", again, err)
	}
}

// Only the owner and operators suspend; a viewer is forbidden, and an unknown user is not_found.
func TestSuspendRoles(t *testing.T) {
	f := migrated(t)
	s := f.store
	u := create(t, s, root, NewUser{Name: "Kian", Profiles: []NewProfile{{ID: cn(t)}}})
	for _, who := range []string{ownerID, operatorID} {
		if _, err := s.Suspend(byPerson(who), u.ID); err != nil {
			t.Errorf("%s: %v", who, err)
		}
		if _, err := s.Resume(byPerson(who), u.ID); err != nil {
			t.Errorf("%s: %v", who, err)
		}
	}
	for _, who := range []string{viewerID, disabledID} {
		if _, err := s.Suspend(byPerson(who), u.ID); !errors.Is(err, identity.ErrForbidden) {
			t.Errorf("%s suspends: %v", who, err)
		}
		if _, err := s.Resume(byPerson(who), u.ID); !errors.Is(err, identity.ErrForbidden) {
			t.Errorf("%s resumes: %v", who, err)
		}
	}
	if _, err := s.Suspend(root, "ffffffffffffffffffffffffffffffff"); !errors.Is(err, identity.ErrNotFound) {
		t.Errorf("a user that is not there: %v", err)
	}
}

// A suspended user still counts as an active one: suspending is not ending.
func TestASuspendedUserStillCounts(t *testing.T) {
	f := migrated(t)
	s := f.store
	u := create(t, s, root, NewUser{Name: "Kian", Profiles: []NewProfile{{ID: cn(t)}}})
	if _, err := s.Suspend(root, u.ID); err != nil {
		t.Fatal(err)
	}
	got, err := s.Read(u.ID)
	if err != nil || got.Status != Suspended || !counts(got, 1800000000) {
		t.Errorf("a suspended user: %+v %v", got, err)
	}
}
