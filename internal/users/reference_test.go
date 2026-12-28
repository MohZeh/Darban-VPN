package users

import (
	"errors"
	"fmt"
	"os"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/MohZeh/Darban-VPN/v2/internal/identity"
	"github.com/MohZeh/Darban-VPN/v2/internal/programs"
)

// shops is a planned fixture with programs: services that reach their own users, with a cap or with none.
type shops struct {
	*planned
	programs *programs.Store
}

func newShops(t *testing.T) *shops {
	t.Helper()
	p := newPlanned(t)
	ps := programs.Open(p.store.Identity)
	ps.Now = p.store.Now
	return &shops{p, ps}
}

func (f *shops) service(t *testing.T, name string, most int) identity.Request {
	t.Helper()
	p, _, err := f.programs.Add(root, programs.New{Name: name, Kind: identity.Service, Scopes: identity.Scopes,
		Reach: identity.ReachOwn, MaxUsers: most})
	if err != nil {
		t.Fatal(err)
	}
	return identity.Request{Channel: identity.ByProgram, Actor: identity.Actor{Program: p.ID}}
}

func (f *shops) setCap(t *testing.T, service identity.Request, most int) {
	t.Helper()
	if _, err := f.programs.SetAccess(root, service.Actor.Program, identity.Scopes, identity.ReachOwn, most); err != nil {
		t.Fatal(err)
	}
}

// total is how many users the store holds.
func (f *shops) total(t *testing.T) int {
	t.Helper()
	page, err := f.store.List(root, Query{Page: 1})
	if err != nil {
		t.Fatal(err)
	}
	return page.Total
}

// asked is a users.create with a reference, and a certificate of its own, as each run of the command has.
func asked(t *testing.T, name, reference string) NewUser {
	t.Helper()
	days, volume := 30, uint64(1000)
	return NewUser{Name: name, Duration: &days, Volume: &volume, Reference: reference, Profiles: []NewProfile{{ID: cn(t)}}}
}

// #134: a users.create with a reference makes one user, also when it is asked again months later. Other params, another verb and
// another program are told apart.
func TestACreateWithAReferenceActsOnce(t *testing.T) {
	f := newShops(t)
	s := f.store
	shop, bot := f.service(t, "Shop", 0), f.service(t, "Bot", 0)
	first := create(t, s, shop, asked(t, "Sara", "r-1"))
	if again, err := s.CheckCreate(shop, asked(t, "Sara", "r-1")); err != nil || again != first.ID {
		t.Errorf("the check of the same request: %q, %v", again, err)
	}
	// After the 24 hours of a request_id, and much more, and with the user changed since.
	if _, err := s.Rename(shop, first.ID, "Sara B"); err != nil {
		t.Fatal(err)
	}
	s.Now = func() time.Time { return time.Unix(1800000000, 0).AddDate(0, 2, 0) }
	if got := create(t, s, shop, asked(t, "Sara", "r-1")); got.ID != first.ID || got.Name != "Sara B" || len(got.Profiles) != 1 {
		t.Errorf("two months later: %+v", got)
	}
	if n := f.total(t); n != 1 {
		t.Fatalf("%d users, want 1", n)
	}
	before := snapshot(t, s.Dir)
	other := asked(t, "Sara", "r-1")
	*other.Duration = 31
	_, err := s.Create(shop, other)
	is(t, "other params", err, ErrReferenceUsed)
	_, err = s.CheckCreate(shop, asked(t, "Omid", "r-1"))
	is(t, "another name", err, ErrReferenceUsed)
	_, err = s.AddDays(shop, first.ID, 5, "r-1")
	is(t, "another verb", err, ErrReferenceUsed)
	for _, bad := range []string{"a b", strings.Repeat("a", 65), "drbp_abc", "x-DRBP_abc", "é"} {
		_, err := s.Create(shop, asked(t, "Sara", bad))
		is(t, "the reference "+bad, err, identity.ErrInvalid)
		if err != nil && strings.Contains(err.Error(), bad) {
			t.Errorf("the refusal repeats the text: %v", err)
		}
	}
	if snapshot(t, s.Dir) != before {
		t.Error("a refused request wrote something")
	}
	if got := create(t, s, bot, asked(t, "Sara", "r-1")); got.ID == first.ID || got.Program != bot.Actor.Program {
		t.Errorf("the same text of another program: %+v", got)
	}
	// Root and the persons share the server's own.
	servers := create(t, s, root, asked(t, "Sara", "r-1"))
	if got := create(t, s, byPerson(operatorID), asked(t, "Sara", "r-1")); got.ID != servers.ID || servers.ID == first.ID {
		t.Errorf("a person after root: %+v", got)
	}
	if n := f.total(t); n != 3 {
		t.Errorf("%d users, want 3", n)
	}
	// Without a reference each request acts.
	create(t, s, shop, asked(t, "Sara", ""))
	create(t, s, shop, asked(t, "Sara", ""))
	if n := f.total(t); n != 5 {
		t.Errorf("%d users, want 5", n)
	}
}

// The digest is of everything that was asked for, and of nothing else.
func TestTheDigestOfACreate(t *testing.T) {
	volume, days := uint64(5), 5
	base := NewUser{Name: "Sara"}
	seen := map[string]string{}
	for what, sum := range map[string]string{
		"a name":          CreateDigest(base, []string{""}),
		"two profiles":    CreateDigest(base, []string{"", ""}),
		"a named profile": CreateDigest(base, []string{"Phone"}),
		"another name":    CreateDigest(NewUser{Name: "Omid"}, []string{""}),
		"a plan":          CreateDigest(NewUser{Name: "Sara", Plan: "x"}, []string{""}),
		"a volume":        CreateDigest(NewUser{Name: "Sara", Volume: &volume}, []string{""}),
		"days":            CreateDigest(NewUser{Name: "Sara", Duration: &days}, []string{""}),
		"a reset":         CreateDigest(NewUser{Name: "Sara", Reset: Reset30}, []string{""}),
		"a start":         CreateDigest(NewUser{Name: "Sara", Start: StartFirst}, []string{""}),
	} {
		if other, twice := seen[sum]; twice || !digestText.MatchString(sum) {
			t.Errorf("%s and %s: %s", what, other, sum)
		}
		seen[sum] = what
	}
	// The check before the certificate, the creation after it, and the machine interface have one digest.
	check := NewUser{Name: "Sara", Reference: "r", ProfileName: "Phone"}
	after := NewUser{Name: "Sara", Reference: "other", ProfileName: "Phone", Profiles: []NewProfile{{ID: cn(t), Name: "Phone"}}}
	if check.named().digest != after.named().digest || check.named().digest != CreateDigest(base, []string{"Phone"}) {
		t.Error("the check, the creation and the machine interface make different digests")
	}
}

// Days, bytes and an add-on are added once, whatever the user is now: at another version, or with no limit any more.
func TestAnAdditionWithAReferenceActsOnce(t *testing.T) {
	f := newShops(t)
	s := f.store
	shop := f.service(t, "Shop", 0)
	u := create(t, s, shop, asked(t, "Sara", "made"))
	other := create(t, s, shop, asked(t, "Omid", "made-2"))
	for _, c := range []struct {
		what  string
		act   func(s *Store, id string) (UserView, error)
		other func() (UserView, error)
		days  int
		bytes uint64
	}{
		{"days", func(s *Store, id string) (UserView, error) { return s.AddDays(shop, id, 5, "r-days") },
			func() (UserView, error) { return s.AddDays(shop, u.ID, 6, "r-days") }, 35, 1000},
		{"bytes", func(s *Store, id string) (UserView, error) { return s.AddVolume(shop, id, 100, "r-bytes") },
			func() (UserView, error) { return s.AddVolume(shop, u.ID, 101, "r-bytes") }, 35, 1100},
		{"an add-on", func(s *Store, id string) (UserView, error) { return s.Addon(shop, id, f.addon.ID, nil, "r-addon") },
			func() (UserView, error) { return s.AddVolume(shop, u.ID, 5, "r-addon") }, 35, 1105},
	} {
		before, err := s.Read(u.ID)
		if err != nil {
			t.Fatal(err)
		}
		at := s.At(before.Version)
		got, err := c.act(at, u.ID)
		if err != nil || got.Duration != c.days || got.Volume != c.bytes || got.Version != before.Version+1 {
			t.Fatalf("%s: %+v, %v", c.what, got, err)
		}
		// The same request names the version before its own change: it is done, and no conflict.
		if again, err := c.act(at, u.ID); err != nil || again.Version != got.Version || again.Volume != got.Volume || again.Duration != got.Duration {
			t.Errorf("%s again: %+v, %v", c.what, again, err)
		}
		_, err = c.other()
		is(t, c.what+": another request", err, ErrReferenceUsed)
		// Only the named user is looked at.
		if got, err := c.act(s, other.ID); err != nil || got.Duration != c.days || got.Volume != c.bytes {
			t.Errorf("%s of another user: %+v, %v", c.what, got, err)
		}
	}
	if _, again, err := s.AddonCheck(shop, u.ID, f.addon.ID, "r-addon"); err != nil || !again {
		t.Errorf("addon-check: %v, %v", again, err)
	}
	// The limit the days went on is gone: what was done stays done.
	if _, err := s.SetDuration(root, u.ID, 0); err != nil {
		t.Fatal(err)
	}
	if got, err := s.AddDays(shop, u.ID, 5, "r-days"); err != nil || got.Duration != 0 {
		t.Errorf("days with no limit any more: %+v, %v", got, err)
	}
	_, err := s.AddDays(shop, u.ID, 5, "r-days-2")
	is(t, "a new request with no limit", err, identity.ErrInvalid)
	if done, _, err := s.Done(shop, u.ID, NamedDays("r-days", 5)); err != nil || !done {
		t.Errorf("Done: %v, %v", done, err)
	}
	if done, _, err := s.Done(shop, u.ID, NamedDays("r-days-2", 5)); err != nil || done {
		t.Errorf("Done of a refused request: %v, %v", done, err)
	}
}

// Requests at once with one reference: one acts, and all are answered with its user.
func TestAReferenceAskedAtOnce(t *testing.T) {
	f := newShops(t)
	s := f.store
	shop := f.service(t, "Shop", 1)
	const n = 8
	ids, errs, requests := make([]string, n), make([]error, n), make([]NewUser, n)
	for i := range requests {
		requests[i] = asked(t, "Sara", "r-1")
	}
	var wait sync.WaitGroup
	for i := range n {
		wait.Go(func() {
			u, err := s.Create(shop, requests[i])
			ids[i], errs[i] = u.ID, err
		})
	}
	wait.Wait()
	if err := errors.Join(errs...); err != nil {
		t.Fatal(err)
	}
	for _, id := range ids {
		if id != ids[0] {
			t.Errorf("two users: %v", ids)
		}
	}
	for i := range n {
		wait.Go(func() { _, errs[i] = s.AddDays(shop, ids[0], 5, "r-2") })
	}
	wait.Wait()
	if u, err := s.Read(ids[0]); errors.Join(errs...) != nil || err != nil || u.Duration != 35 || f.total(t) != 1 {
		t.Errorf("after the additions: %+v, %v, %v", u, err, errs)
	}
}

// A process that stops before the user is written leaves no reference, and one that stops after it leaves both: at most
// one user comes of the retry.
func TestAStopAroundTheWrite(t *testing.T) {
	f := newShops(t)
	s := f.store
	shop := f.service(t, "Shop", 0)
	u := create(t, s, shop, asked(t, "Sara", "r-1"))
	// The index is written first: this is the store as a stop between the two leaves it.
	if err := os.Remove(s.userPath(u.ID)); err != nil {
		t.Fatal(err)
	}
	made := create(t, s, shop, asked(t, "Sara", "r-1"))
	if made.ID == u.ID || f.total(t) != 1 {
		t.Errorf("after a stop before the write: %+v, %d users", made, f.total(t))
	}
	if got := create(t, s, shop, asked(t, "Sara", "r-1")); got.ID != made.ID || f.total(t) != 1 {
		t.Errorf("after a stop before the answer: %+v, %d users", got, f.total(t))
	}
}

// A user's file that cannot be read may hold the reference: nothing is made, and no user is named. A reference found in
// one that can be read is answered all the same.
func TestAReferenceAndAFileThatCannotBeRead(t *testing.T) {
	f := newShops(t)
	s := f.store
	shop := f.service(t, "Shop", 0)
	u := create(t, s, shop, asked(t, "Sara", "r-1"))
	broken := create(t, s, root, NewUser{Name: "broken"})
	writeFile(t, s.userPath(broken.ID), "{\n")
	if got := create(t, s, shop, asked(t, "Sara", "r-1")); got.ID != u.ID {
		t.Errorf("the one that was made: %+v", got)
	}
	before := snapshot(t, s.Dir)
	_, err := s.Create(shop, asked(t, "Omid", "r-2"))
	is(t, "a new reference", err, ErrUnread)
	if err != nil && strings.Contains(err.Error(), broken.ID) {
		t.Errorf("the refusal names the user: %v", err)
	}
	if snapshot(t, s.Dir) != before {
		t.Error("something was written")
	}
	// Without a reference, and with no cap, nobody has to know every user.
	create(t, s, shop, asked(t, "Omid", ""))
}

// A user keeps the last MaxReferences: the oldest goes, and then acts again.
func TestTheOldestReferenceGoes(t *testing.T) {
	f := newShops(t)
	s := f.store
	shop := f.service(t, "Shop", 0)
	u := create(t, s, shop, asked(t, "Sara", "made"))
	file, err := s.readUser(u.ID)
	if err != nil {
		t.Fatal(err)
	}
	file.References = nil
	for i := range MaxReferences {
		n := NamedDays(fmt.Sprintf("r-%d", i), 1)
		file.References = append(file.References, Reference{Reference: n.reference, Verb: n.verb, Program: shop.Actor.Program,
			Digest: n.digest, Time: 1800000000})
	}
	if err := s.writeUser(file); err != nil {
		t.Fatal(err)
	}
	add := func(reference string, want int) {
		t.Helper()
		if got, err := s.AddDays(shop, u.ID, 1, reference); err != nil || got.Duration != want {
			t.Fatalf("a day with %s: %+v, %v; want %d", reference, got, err, want)
		}
	}
	add("r-0", 30) // the oldest of a full user is known still
	add("one-more", 31)
	if file, err = s.readUser(u.ID); err != nil || len(file.References) != MaxReferences || file.References[0].Reference != "r-1" ||
		file.References[MaxReferences-1].Reference != "one-more" {
		t.Errorf("the references kept: %d, %v", len(file.References), err)
	}
	add("r-1", 31)
	add("r-0", 32) // it went, so it acts again
	file.References = append(file.References, Reference{Reference: "too-many", Verb: verbAddDays, Digest: strings.Repeat("a", 64), Time: 1})
	if err := file.Validate(); err == nil {
		t.Error("a user with more than the most is valid")
	}
}

// The largest user there can be, MaxProfiles and MaxReferences with the longest of everything, is written and read.
func TestAFullUserFits(t *testing.T) {
	f := newShops(t)
	s := f.store
	u := create(t, s, root, NewUser{Name: "full", Profiles: []NewProfile{{ID: cn(t), CAID: caID}}})
	file, err := s.readUser(u.ID)
	if err != nil {
		t.Fatal(err)
	}
	// Each of these letters is six bytes in the file.
	wide := strings.Repeat("<", 59)
	file.Name, file.Plan, file.Program = wide+"00000", strings.Repeat("a", 32), mineID
	file.Volume, file.Duration, file.Start, file.Started = MaxVolume, MaxDays, StartAt, 1800000000
	model := file.Profiles[0]
	model.Status, model.Revoked = ProfileRevoked, 1800000000
	file.Profiles = nil
	for i := range MaxProfiles {
		p := model
		p.ID, p.Name = fmt.Sprintf("%s%05d", strings.Repeat("x", 59), i), fmt.Sprintf("%s%05d", wide, i)
		file.Profiles = append(file.Profiles, p)
	}
	file.Renewal = &Renewal{ID: strings.Repeat("a", 32), Time: 253402300799, Remaining: RemainingFresh, Days: MaxDays, Volume: MaxVolume}
	for i := range MaxReferences {
		file.References = append(file.References, Reference{Reference: fmt.Sprintf("%s%05d", strings.Repeat("r", 59), i),
			Verb: verbAddVolume, Program: theirsID, Digest: strings.Repeat("f", 64), Time: 1800000000})
	}
	if err := file.Validate(); err != nil {
		t.Fatal(err)
	}
	if err := s.writeUser(file); err != nil {
		t.Fatal(err)
	}
	got, err := s.readUser(u.ID)
	if err != nil || len(got.Profiles) != MaxProfiles || len(got.References) != MaxReferences {
		t.Fatalf("read again: %v", err)
	}
	if info, err := os.Stat(s.userPath(u.ID)); err != nil || info.Size() >= MaxRecord {
		t.Errorf("its size: %v, %v", info, err)
	}
}

// What a file of a user may not hold as a reference.
func TestReferencesAreReadStrictly(t *testing.T) {
	s := migrated(t).store
	u := create(t, s, root, asked(t, "Sara", "r-1"))
	data, err := os.ReadFile(s.userPath(u.ID))
	if err != nil {
		t.Fatal(err)
	}
	good := string(data)
	if err := ParseUser(data); err != nil || strings.Count(good, `"r-1"`) != 1 {
		t.Fatalf("%v: %s", err, good)
	}
	verb := `"verb":"users.create"`
	for what, change := range map[string][2]string{
		"another verb":     {verb, `"verb":"users.rename"`},
		"no digest":        {`"digest":"`, `"digest":"x`},
		"not a reference":  {`"r-1"`, `"r 1"`},
		"an unknown key":   {verb, verb + `,"amount":1`},
		"a key twice":      {verb, verb + "," + verb},
		"not a program":    {verb, verb + `,"program":"x"`},
		"the old key":      {`"status"`, `"owner":"` + mineID + `","status"`},
		"the same twice":   {`"references":[`, `"references":[{"reference":"r-1","verb":"users.addon","digest":"` + strings.Repeat("a", 64) + `","time":5},`},
		"no time":          {`"time":1800000000`, `"time":0`},
		"the older format": {fmt.Sprintf(`"format":%d`, FormatVersion), `"format":2`},
	} {
		if text := strings.Replace(good, change[0], change[1], 1); text == good || ParseUser([]byte(text)) == nil {
			t.Errorf("%s is taken, or was not put in: %s", what, text)
		}
	}
}

// users.assign: whose the user is, for the owner and root only. The references stay with the program that asked: a retry of
// the service the user was taken from makes no second user, and is told nothing.
func TestAssign(t *testing.T) {
	f := newShops(t)
	s := f.store
	shop, bot := f.service(t, "Shop", 1), f.service(t, "Bot", 1)
	console, _, err := f.programs.Add(root, programs.New{Name: "Web", Kind: identity.Console, Scopes: identity.Scopes})
	if err != nil {
		t.Fatal(err)
	}
	u := create(t, s, shop, asked(t, "Sara", "r-1"))
	create(t, s, bot, asked(t, "Omid", "r-9"))
	to := bot.Actor.Program
	for what, c := range map[string]struct {
		req      identity.Request
		user, to string
		at       uint64
		want     error
	}{
		"an operator":                 {byPerson(operatorID), u.ID, to, 0, identity.ErrForbidden},
		"a service":                   {shop, u.ID, to, 0, identity.ErrProgramNotAllowed},
		"a user that is not there":    {root, strings.Repeat("9", 32), to, 0, identity.ErrNotFound},
		"a program that is not there": {root, u.ID, strings.Repeat("9", 32), 0, identity.ErrNotFound},
		"not an ID":                   {root, u.ID, "x", 0, identity.ErrNotFound},
		"a console":                   {root, u.ID, console.ID, 0, identity.ErrInvalid},
		"a version that is not now":   {root, u.ID, to, 9, identity.ErrConflict},
	} {
		_, err := s.At(c.at).Assign(c.req, c.user, c.to)
		is(t, what, err, c.want)
	}
	if now, err := s.Read(u.ID); err != nil || now.Version != u.Version {
		t.Fatalf("a refused change was made: %+v, %v", now, err)
	}
	// The cap of a service binds what it asks for, not the owner.
	got, err := s.At(u.Version).Assign(byPerson(ownerID), u.ID, to)
	if err != nil || got.Program != to || got.Version != u.Version+1 || names(got) != names(u) {
		t.Fatalf("given to another: %+v, %v", got, err)
	}
	if same, err := s.Assign(root, u.ID, to); err != nil || same.Version != got.Version {
		t.Errorf("given to the one it belongs to: %+v, %v", same, err)
	}
	_, err = s.Create(shop, asked(t, "Sara", "r-1"))
	is(t, "the first service asks again", err, ErrReferenceUsed)
	used := fmt.Sprint(err)
	if strings.Contains(used, u.ID) || strings.Contains(used, to) {
		t.Errorf("it is told of the user: %s", used)
	}
	if _, err = s.Create(shop, asked(t, "Other", "r-1")); fmt.Sprint(err) != used {
		t.Errorf("another request has other words: %v", err)
	}
	_, err = s.AddDays(shop, u.ID, 5, "r-1")
	is(t, "the first service adds to it", err, identity.ErrNotFound)
	// The text is free for the service the user belongs to now.
	if got, err := s.AddDays(bot, u.ID, 5, "r-1"); err != nil || got.Duration != 35 {
		t.Errorf("the same text of the service that has the user: %+v, %v", got, err)
	}
	if n := f.total(t); n != 2 {
		t.Errorf("%d users, want 2", n)
	}
	// Back, and then to the server.
	if _, err := s.Assign(root, u.ID, shop.Actor.Program); err != nil {
		t.Fatal(err)
	}
	if got := create(t, s, shop, asked(t, "Sara", "r-1")); got.ID != u.ID || got.Duration != 35 {
		t.Errorf("back with the first: %+v", got)
	}
	if got, err := s.Assign(root, u.ID, ""); err != nil || got.Program != "" {
		t.Errorf("to the server: %+v, %v", got, err)
	}
	_, err = s.Get(shop, u.ID)
	is(t, "the server's own", err, identity.ErrNotFound)
}

// Root finds the users of a program that was removed, and gives one to another, on the command line.
func TestTheUsersOfARemovedProgram(t *testing.T) {
	f := newShops(t)
	s := f.store
	shop, bot := f.service(t, "Shop", 0), f.service(t, "Bot", 0)
	u := create(t, s, shop, asked(t, "Sara", ""))
	create(t, s, bot, asked(t, "Omid", ""))
	servers := create(t, s, root, asked(t, "Reza", ""))
	gone := shop.Actor.Program
	if err := f.programs.Remove(root, gone); err != nil {
		t.Fatal(err)
	}
	line := "program\t" + u.ID + "\t" + gone + "\n"
	if rc, out, errText := call(f.fixture, "list", "--program", gone); rc != 0 || !strings.Contains(out, "\tSara\n"+line) ||
		!strings.Contains(out, "page\t1\t1\t1\n") {
		t.Errorf("list --program: %d %q %q", rc, out, errText)
	}
	if rc, out, _ := call(f.fixture, "list"); rc != 0 || !strings.Contains(out, line) || strings.Contains(out, "program\t"+servers.ID) {
		t.Errorf("list: %d %q", rc, out)
	}
	if page, err := s.List(bot, Query{Page: 1, Program: gone}); err != nil || page.Total != 0 {
		t.Errorf("another service finds them: %+v, %v", page, err)
	}
	_, err := s.List(root, Query{Page: 1, Program: "x"})
	is(t, "not an ID", err, identity.ErrInvalid)
	if rc, out, errText := call(f.fixture, "assign", "--id", u.ID, "--program", gone); rc != 4 || out != "" || !strings.HasPrefix(errText, "REFUSED: not_found") {
		t.Errorf("assign to the one that is gone: %d %q %q", rc, out, errText)
	}
	if rc, out, errText := call(f.fixture, "assign", "--id", u.ID, "--program", bot.Actor.Program); rc != 0 || out != "user\t"+u.ID+"\t2\n" {
		t.Errorf("assign: %d %q %q", rc, out, errText)
	}
	if _, err := s.Get(bot, u.ID); err != nil {
		t.Errorf("the service it was given to: %v", err)
	}
	if rc, out, _ := call(f.fixture, "assign", "--id", u.ID); rc != 0 || out != "user\t"+u.ID+"\t3\n" {
		t.Errorf("assign to the server: %d %q", rc, out)
	}
}

// What the commands of darban ask with a reference, and read.
func TestTheCommandsWithAReference(t *testing.T) {
	f := newShops(t)
	shop := f.service(t, "Shop", 1)
	caller := "program:" + shop.Actor.Program
	digest := strings.Repeat("a", 64)
	args := []string{"--name", "Sara", "--days", "30", "--caller", caller, "--reference", "r-1", "--digest", digest}
	if rc, out, errText := call(f.fixture, append([]string{"create-check"}, args...)...); rc != 0 || out != "" {
		t.Fatalf("create-check: %d %q %q", rc, out, errText)
	}
	// It has no profile, so it does not count, and the cap is not reached.
	rc, out, errText := call(f.fixture, append([]string{"create"}, args...)...)
	user, ok := strings.CutPrefix(strings.TrimSpace(out), "user\t")
	if rc != 0 || !ok {
		t.Fatalf("create: %d %q %q", rc, out, errText)
	}
	if rc, out, _ := call(f.fixture, append([]string{"create-check"}, args...)...); rc != 0 || out != "again\t"+user+"\n" {
		t.Errorf("create-check again: %d %q", rc, out)
	}
	args[len(args)-1] = strings.Repeat("b", 64)
	if rc, _, errText := call(f.fixture, append([]string{"create-check"}, args...)...); rc != 4 || !strings.HasPrefix(errText, "REFUSED: reference_used: ") {
		t.Errorf("another digest: %d %q", rc, errText)
	}
	for range 2 {
		if rc, out, errText := call(f.fixture, "add-days", "--id", user, "--days", "5", "--reference", "r-2", "--caller", caller); rc != 0 ||
			out != "user\t"+user+"\t2\nlimit\tduration\t35\n" {
			t.Errorf("add-days: %d %q %q", rc, out, errText)
		}
	}
	create(t, f.store, shop, asked(t, "Omid", ""))
	if rc, _, errText := call(f.fixture, "profile-name", "--id", user, "--caller", caller); rc != 4 || !strings.HasPrefix(errText, "REFUSED: user_limit_reached: ") {
		t.Errorf("profile-name at the cap: %d %q", rc, errText)
	}
	if rc, out, _ := call(f.fixture, "profile-name", "--id", user); rc != 0 || out != "name\tP1\n" {
		t.Errorf("profile-name of root: %d %q", rc, out)
	}
	for _, bad := range [][]string{
		{"create-check", "--name", "A", "--reference", ""}, {"create-check", "--name", "A", "--digest", digest},
		{"create-check", "--name", "A", "--reference", "r", "--digest", "x"}, {"add-days", "--id", user, "--days", "5", "--reference", ""},
		{"rename", "--id", user, "--name", "A", "--reference", "r"}, {"assign", "--program", shop.Actor.Program},
	} {
		if rc, _, _ := call(f.fixture, bad...); rc != 2 {
			t.Errorf("%q: %d, want 2", bad, rc)
		}
	}
}

// #134: root asks how many active users a service has, for the Programs screen, as its cap counts them.
func TestTheActiveUsersOfAProgramOnTheCommandLine(t *testing.T) {
	f := newShops(t)
	shop, bot := f.service(t, "Shop", 0), f.service(t, "Bot", 0)
	create(t, f.store, shop, asked(t, "Sara", ""))
	create(t, f.store, shop, asked(t, "Omid", ""))
	create(t, f.store, root, asked(t, "Reza", ""))
	for program, want := range map[string]string{shop.Actor.Program: "active\t2\n", bot.Actor.Program: "active\t0\n"} {
		if rc, out, errText := call(f.fixture, "active", "--program", program); rc != 0 || out != want {
			t.Errorf("active of %s: %d %q %q", program, rc, out, errText)
		}
	}
	if rc, _, _ := call(f.fixture, "active", "--program", "x"); rc != 4 {
		t.Errorf("a program that is no ID: %d", rc)
	}
	if rc, _, _ := call(f.fixture, "active"); rc != 2 {
		t.Errorf("without a program: %d", rc)
	}
}
