package users

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"strings"

	"github.com/MohZeh/Darban-VPN/v2/internal/identity"
	"github.com/MohZeh/Darban-VPN/v2/internal/programs"
)

// References (#134, docs/design/program-access.md): a request of users.create, users.add_days, users.add_volume,
// users.addon or users.renew may name one, a text of the caller's own, and then acts once for as long as the reference is kept.
// The reference is kept in the user's file, in the same write as the change, so there is never one without the other: it is one of
// the last MaxReferences, goes with a deleted user, and after a restore is as old as the backup. The store does not know what the
// text means, and no verb shows it.

// MaxReferences is how many references a user's file keeps: past it the oldest goes, and a request that names that one
// again acts again.
const MaxReferences = 1000

// ErrReferenceUsed is a reference the caller used already for another request, or whose user they no longer reach. It
// never says which.
var ErrReferenceUsed = errors.New("reference_used")

// Reference is one request that changed the user. Program is the service that asked, "" for root and for persons, who
// share the server's own: a reference belongs to the one that asked, also after the user is given to another (Assign).
type Reference struct {
	Reference string `json:"reference"`
	Verb      string `json:"verb"`
	Program   string `json:"program,omitempty"`
	// Digest is the SHA-256 of what was asked (digest).
	Digest string `json:"digest"`
	Time   int64  `json:"time"`
}

// The verbs that take a reference.
const (
	verbCreate    = "users.create"
	verbAddDays   = "users.add_days"
	verbAddVolume = "users.add_volume"
	verbAddon     = "users.addon"
	verbRenew     = "users.renew"
)

var (
	referenceText = regexp.MustCompile(`^[A-Za-z0-9._:-]{1,64}$`)
	digestText    = regexp.MustCompile(`^[0-9a-f]{64}$`)
	withReference = map[string]bool{verbCreate: true, verbAddDays: true, verbAddVolume: true, verbAddon: true, verbRenew: true}
)

// CheckReference refuses a text that cannot be a reference: one that is not 1 to 64 letters, digits and . _ : -, and one
// that looks like a program's key, which is kept nowhere. "" is no reference. The error does not repeat the text.
func CheckReference(text string) error {
	if text != "" && (!referenceText.MatchString(text) || strings.Contains(strings.ToLower(text), programs.KeyPrefix)) {
		return fmt.Errorf("%w: a reference is 1 to 64 letters, digits and . _ : -, and never a key", identity.ErrInvalid)
	}
	return nil
}

// validReferences is the part of User.Validate about the references.
func validReferences(list []Reference) error {
	if len(list) > MaxReferences {
		return fmt.Errorf("more than %d references", MaxReferences)
	}
	type key struct{ program, reference string }
	seen := map[key]bool{}
	for i, r := range list {
		k := key{r.Program, r.Reference}
		switch {
		case r.Reference == "" || CheckReference(r.Reference) != nil:
			return fmt.Errorf("reference %d: not a reference", i+1)
		case !withReference[r.Verb] || !digestText.MatchString(r.Digest):
			return fmt.Errorf("reference %d: no verb that takes one, or no digest", i+1)
		case r.Program != "" && !identity.ValidID(r.Program):
			return fmt.Errorf("reference %d: the program is not an ID", i+1)
		case r.Time < 1:
			return fmt.Errorf("reference %d: no time", i+1)
		case seen[k]:
			return fmt.Errorf("reference %d: the program used it twice", i+1)
		}
		seen[k] = true
	}
	return nil
}

// digest is what a reference keeps of a request: the SHA-256 of its verb and of what it asks for. The reference itself
// and if_version are no part of it: on a retry the user is at another version. Every digest is made here, whichever way
// the request came.
func digest(verb string, asked any) string {
	// What is asked for is numbers and texts: it always encodes.
	data, _ := json.Marshal(asked)
	sum := sha256.Sum256([]byte(verb + "\n" + string(data)))
	return hex.EncodeToString(sum[:])
}

// CreateDigest is the digest of a users.create that names its profiles so, "" for one without a name. The machine
// interface asks for it, because it adds each profile after the first with a command of its own (NewUser.Digest).
func CreateDigest(in NewUser, profiles []string) string {
	return digest(verbCreate, struct {
		Name, Plan   string
		Volume       *uint64
		Duration     *int
		Reset, Start string
		Profiles     []string
	}{in.Name, in.Plan, in.Volume, in.Duration, in.Reset, in.Start, profiles})
}

// Named is one request that may name a reference, with the digest of what it asks for. A Reference of "" names none.
type Named struct{ verb, reference, digest string }

// NamedDays is a users.add_days of so many days.
func NamedDays(reference string, days int) Named {
	return Named{verbAddDays, reference, digest(verbAddDays, days)}
}

// NamedVolume is a users.add_volume of so many bytes.
func NamedVolume(reference string, bytes uint64) Named {
	return Named{verbAddVolume, reference, digest(verbAddVolume, bytes)}
}

// NamedAddon is a users.addon of a plan.
func NamedAddon(reference, plan string) Named {
	return Named{verbAddon, reference, digest(verbAddon, plan)}
}

// NamedRenewal is a users.renew, as it was asked: without a way for what remains it names none, so a retry is the same
// request also when the server's setting has changed.
func NamedRenewal(reference string, in Renew) Named {
	return Named{verbRenew, reference, digest(verbRenew, struct {
		Plan                    string
		Volume                  *uint64
		Duration                *int
		Reset, Start, Remaining string
	}{in.Plan, in.Volume, in.Duration, in.Reset, in.Start, in.Remaining})}
}

// named is the users.create of in. Without a digest of the whole request it is of what in holds: at most one profile.
func (in NewUser) named() Named {
	sum := in.Digest
	if sum == "" {
		profiles := []string{""}
		if len(in.Profiles) > 0 {
			profiles = nil
			for _, p := range in.Profiles {
				profiles = append(profiles, p.Name)
			}
		}
		if in.ProfileName != "" {
			profiles[0] = in.ProfileName
		}
		sum = CreateDigest(in, profiles)
	}
	return Named{verbCreate, in.Reference, sum}
}

// askedBy is the program a reference of this decision belongs to: the service, or "" for root and persons.
func askedBy(d identity.Decision) string {
	if p := asker(d); p != nil {
		return p.ID
	}
	return ""
}

// reference is the reference of a program in the file of u, or nil.
func (u *User) reference(program, reference string) *Reference {
	for i := range u.References {
		if r := &u.References[i]; r.Reference == reference && r.Program == program {
			return r
		}
	}
	return nil
}

func usedError() error {
	return fmt.Errorf("%w: by another request, or its user is not the caller's any more; nothing was changed", ErrReferenceUsed)
}

// done reports whether n was done on u before, and refuses a reference that was used for something else.
func (n Named) done(d identity.Decision, u *User) (bool, error) {
	if n.reference == "" {
		return false, nil
	}
	if err := CheckReference(n.reference); err != nil {
		return false, err
	}
	r := u.reference(askedBy(d), n.reference)
	if r == nil {
		return false, nil
	}
	if r.Verb != n.verb || r.Digest != n.digest {
		return false, usedError()
	}
	return true, nil
}

// keep puts n among the references of u, which is written with the change next; the oldest goes when there are too many.
func (n Named) keep(d identity.Decision, u *User, now int64) {
	if n.reference == "" {
		return
	}
	u.References = append(u.References, Reference{Reference: n.reference, Verb: n.verb, Program: askedBy(d),
		Digest: n.digest, Time: now})
	if over := len(u.References) - MaxReferences; over > 0 {
		u.References = u.References[over:]
	}
}

// Done reports whether the request n of the caller on the user id was done before, with the user as they are now. The
// machine interface asks it first, before if_version and the limits of the verb: on a retry the user is at another
// version. The verb itself looks again under the lock.
func (s *Store) Done(req identity.Request, id string, n Named) (bool, UserView, error) {
	var out UserView
	done := false
	err := s.read(req, n.verb, func(d identity.Decision) error {
		u, err := s.reached(d, id)
		if err != nil {
			return err
		}
		out = s.view(u)
		done, err = n.done(d, u)
		return err
	})
	return done, out, err
}

// created is the user that a users.create with this reference made already, or nil. It looks at every user, because the
// caller names none. A user the caller no longer reaches is refused with the words of any other reference that was used,
// and no second user is made. When no user that can be read holds the reference, one that cannot be read may (ErrUnread).
func (s *Store) created(d identity.Decision, n Named) (*User, error) {
	if n.reference == "" {
		return nil, nil
	}
	if err := CheckReference(n.reference); err != nil {
		return nil, err
	}
	all, damaged, err := s.all()
	if err != nil {
		return nil, err
	}
	used := false
	for _, u := range all {
		r := u.reference(askedBy(d), n.reference)
		if r == nil {
			continue
		}
		if r.Verb == n.verb && r.Digest == n.digest && reaches(d, u) {
			return u, nil
		}
		used = true
	}
	switch {
	case used:
		return nil, usedError()
	case len(damaged) > 0:
		return nil, fmt.Errorf("%w: a user's file cannot be read, so nobody can tell whether the reference was used", ErrUnread)
	}
	return nil, nil
}
