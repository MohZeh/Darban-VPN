package users

import (
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/MohZeh/Darban-VPN/v2/internal/identity"
)

// planned is a migrated fixture with a base plan of 50 bytes and 30 days, and an add-on of 5 bytes.
type planned struct {
	*fixture
	base, addon Plan
}

func newPlanned(t *testing.T) *planned {
	t.Helper()
	p := &planned{fixture: migrated(t)}
	p.base = p.plan(t, PlanValues{Name: "Monthly", Kind: Base, Volume: 50, Duration: 30, Reset: ResetNever,
		Start: StartFirst, Profiles: 1})
	p.addon = p.plan(t, PlanValues{Name: "More", Kind: Addon, Volume: 5})
	return p
}

func (p *planned) plan(t *testing.T, v PlanValues) Plan {
	t.Helper()
	made, err := p.store.CreatePlan(root, v)
	if err != nil {
		t.Fatal(err)
	}
	return made
}

// user is a new user of the plan, or of none for "", with one active profile.
func (p *planned) user(t *testing.T, plan string) UserView {
	t.Helper()
	return create(t, p.store, root, NewUser{Name: "u", Plan: plan, Profiles: []NewProfile{{ID: cn(t)}}})
}

func TestAnAddonAddsToTheUser(t *testing.T) {
	p := newPlanned(t)
	s := p.store
	u := p.user(t, p.base.ID)
	got, err := s.Addon(byPerson(operatorID), u.ID, p.addon.ID, nil, "")
	if err != nil {
		t.Fatal(err)
	}
	if got.Volume != 55 || got.Duration != 30 || got.Version != u.Version+1 || got.Plan != p.base.ID || len(got.Profiles) != 1 {
		t.Errorf("the user after the add-on: %+v", got)
	}
	// It adds to the limits as they are now, each time.
	if _, err := s.SetVolume(root, u.ID, 7); err != nil {
		t.Fatal(err)
	}
	if got, err = s.Addon(root, u.ID, p.addon.ID, nil, ""); err != nil || got.Volume != 12 {
		t.Errorf("the add-on again: %+v, %v", got, err)
	}
}

func TestAnAddonWithProfiles(t *testing.T) {
	p := newPlanned(t)
	s := p.store
	devices := p.plan(t, PlanValues{Name: "Two more devices", Kind: Addon, Duration: 7, Profiles: 2})
	u := p.user(t, p.base.ID)
	names, _, err := s.AddonCheck(byPerson(operatorID), u.ID, devices.ID, "")
	if err != nil || !slices.Equal(names, []string{"P2", "P3"}) {
		t.Fatalf("addon-check: %q %v", names, err)
	}
	// As many certificates as the add-on gives, no other number.
	one := []NewProfile{{ID: cn(t), Name: names[0]}}
	if _, err := s.Addon(byPerson(operatorID), u.ID, devices.ID, one, ""); !errors.Is(err, identity.ErrInvalid) {
		t.Errorf("one certificate for two: %v", err)
	}
	two := append(one, NewProfile{ID: cn(t), Name: names[1]})
	got, err := s.Addon(byPerson(operatorID), u.ID, devices.ID, two, "")
	if err != nil {
		t.Fatal(err)
	}
	if len(got.Profiles) != 3 || got.Profiles[2].Name != "P3" || got.Duration != 37 || got.Volume != 50 ||
		got.Version != u.Version+1 {
		t.Errorf("after the add-on: %+v", got)
	}
	if holder, err := s.Holder(two[1].ID); err != nil || holder.ID != u.ID {
		t.Errorf("the index of the new profile: %v %v", holder, err)
	}
	// A suspended user gets no profile.
	if _, err := s.Suspend(root, u.ID); err != nil {
		t.Fatal(err)
	}
	if _, _, err := s.AddonCheck(root, u.ID, devices.ID, ""); !errors.Is(err, ErrNotServable) {
		t.Errorf("profiles for a suspended user: %v", err)
	}
}

// Every refusal of an add-on writes nothing: no user, no index.
func TestARefusedAddonChangesNothing(t *testing.T) {
	p := newPlanned(t)
	s := p.store
	days := p.plan(t, PlanValues{Name: "Days", Kind: Addon, Duration: 3})
	nothing := p.plan(t, PlanValues{Name: "Nothing", Kind: Addon})
	most := p.plan(t, PlanValues{Name: "Most", Kind: Addon, Volume: MaxVolume})
	device := p.plan(t, PlanValues{Name: "A device", Kind: Addon, Profiles: 1})
	limited, free := p.user(t, p.base.ID), p.user(t, "")
	taken := []NewProfile{{ID: free.Profiles[0].ID, Name: "P2"}}
	for _, c := range []struct {
		name       string
		req        identity.Request
		user, plan string
		profiles   []NewProfile
		check      error // what addon-check says, which no certificate is given to
		want       error
	}{
		{"a user that is not there", root, strings.Repeat("9", 32), p.addon.ID, nil, identity.ErrNotFound, identity.ErrNotFound},
		{"a plan that is not there", root, limited.ID, strings.Repeat("9", 32), nil, identity.ErrNotFound, identity.ErrNotFound},
		{"a base plan", root, limited.ID, p.base.ID, nil, identity.ErrInvalid, identity.ErrInvalid},
		{"an add-on of nothing", root, limited.ID, nothing.ID, nil, identity.ErrInvalid, identity.ErrInvalid},
		{"a volume past the largest", root, limited.ID, most.ID, nil, identity.ErrInvalid, identity.ErrInvalid},
		{"bytes on a user with no volume limit", root, free.ID, p.addon.ID, nil, identity.ErrInvalid, identity.ErrInvalid},
		{"days on a user with no time limit", root, free.ID, days.ID, nil, identity.ErrInvalid, identity.ErrInvalid},
		{"a viewer", byPerson(viewerID), limited.ID, p.addon.ID, nil, identity.ErrForbidden, identity.ErrForbidden},
		{"another user's certificate", root, limited.ID, device.ID, taken, nil, ErrInUse},
	} {
		user, _ := os.ReadFile(s.userPath(c.user))
		index, _ := os.ReadFile(s.indexPath())
		if _, _, err := s.AddonCheck(c.req, c.user, c.plan, ""); !errors.Is(err, c.check) {
			t.Errorf("%s: addon-check said %v, not %v", c.name, err, c.check)
		}
		if _, err := s.Addon(c.req, c.user, c.plan, c.profiles, ""); !errors.Is(err, c.want) {
			t.Errorf("%s: addon said %v, not %v", c.name, err, c.want)
		}
		userAfter, _ := os.ReadFile(s.userPath(c.user))
		indexAfter, _ := os.ReadFile(s.indexPath())
		if string(userAfter) != string(user) || string(indexAfter) != string(index) {
			t.Errorf("%s: something was written", c.name)
		}
	}
}

func TestTheAddonCommands(t *testing.T) {
	p := newPlanned(t)
	f := p.fixture
	u := p.user(t, p.base.ID)
	caller := "person:" + operatorID
	if rc, out, errText := call(f, "addon-check", "--id", u.ID, "--plan", p.addon.ID, "--caller", caller); rc != 0 || out != "" {
		t.Errorf("addon-check: %d %q %q", rc, out, errText)
	}
	for i, args := range [][]string{{"--caller", caller}, {"--caller", "root"}, nil} {
		rc, out, errText := call(f, append([]string{"addon", "--id", u.ID, "--plan", p.addon.ID}, args...)...)
		want := []string{
			"user\t" + u.ID + "\t2\nlimit\tvolume\t55\nlimit\tduration\t30\n",
			"user\t" + u.ID + "\t3\nlimit\tvolume\t60\nlimit\tduration\t30\n",
			"user\t" + u.ID + "\t4\nlimit\tvolume\t65\nlimit\tduration\t30\n",
		}[i]
		if rc != 0 || out != want {
			t.Errorf("addon %q: %d %q %q", args, rc, out, errText)
		}
	}
	// Certificates and names go together, with the ledger.
	id := cn(t)
	writeFile(t, filepath.Join(f.ledger, id), "ca_id="+caID+"\nname=x\n")
	for _, args := range [][]string{
		{"addon", "--id", u.ID, "--plan", p.addon.ID, "--certs", id},
		{"addon", "--id", u.ID, "--plan", p.addon.ID, "--certs", id, "--names", "P2"},
		{"addon", "--id", u.ID, "--plan", p.addon.ID, "--certs", id, "--names", "P2,P3", "--ledger", f.ledger},
		{"addon", "--id", u.ID, "--plan", p.addon.ID, "--caller", "service"},
	} {
		if rc, _, _ := call(f, args...); rc != 2 {
			t.Errorf("%v: %d", args, rc)
		}
	}
	device := p.plan(t, PlanValues{Name: "A device", Kind: Addon, Profiles: 1})
	if rc, out, errText := call(f, "addon-check", "--id", u.ID, "--plan", device.ID); rc != 0 || out != "name\tP2\n" {
		t.Errorf("addon-check of a device: %d %q %q", rc, out, errText)
	}
	if rc, _, errText := call(f, "addon", "--id", u.ID, "--plan", device.ID, "--certs", id, "--names", "P2", "--ledger", f.ledger); rc != 0 {
		t.Errorf("addon of a device: %d %q", rc, errText)
	}
	if _, got, _ := call(f, "get", "--id", u.ID); !strings.Contains(got, "profile\t"+id+"\tactive\t"+caID+"\tP2\n") {
		t.Errorf("the user with the device: %q", got)
	}
	rc, _, errText := call(f, "addon-check", "--id", u.ID, "--plan", p.addon.ID, "--caller", "person:"+viewerID)
	if rc != 4 || !strings.HasPrefix(errText, "REFUSED: forbidden") {
		t.Errorf("a viewer: %d %q", rc, errText)
	}
}
