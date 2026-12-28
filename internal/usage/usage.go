// Package usage keeps how many bytes each profile of a user moved (G21, docs/design/users-and-profiles.md): one file for
// each user, /var/lib/darban/usage/<USER ID>.json, with what counts in this period, the sessions it was counted from, and
// the bytes of the last 24 hours and 30 days. internal/users decides who is counted and what a limit means; this package
// counts, keeps the periods, and reads and writes the files.
//
// A session is counted once whatever says its numbers, and in whatever order: only what a number is above the one kept for
// that session is added (Count).
package usage

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"slices"

	"github.com/MohZeh/Darban-VPN/v2/internal/ledger"
	"github.com/MohZeh/Darban-VPN/v2/internal/strictjson"
)

// FormatVersion is the version of the files. A backup records it (backup.Stores.Usage).
const FormatVersion = 1

// The limits of a file.
const (
	// MaxFile is the most bytes of one user's file. A user of MaxProfiles profiles with the longest of everything fits
	// (TestTheLargestFileFits).
	MaxFile = 768 << 10
	// MaxProfiles is the most profiles of a file, as of a user.
	MaxProfiles = 500
	// MaxBytes is the largest number kept, 2^53: every reader of JSON has it exactly.
	MaxBytes = 1 << 53
	// Sessions is how many sessions of a profile are kept, the last ones.
	Sessions = 8
	// Hours and Days are how far back the history goes.
	Hours = 24
	Days  = 30

	hour = 3600
	day  = 24 * hour
)

// Record is one user's file. Every time is in seconds since the epoch.
type Record struct {
	Format int    `json:"format"`
	User   string `json:"user"`
	// Began is when this period began, and Resets when the next one does, 0 for never.
	Began  int64 `json:"began"`
	Resets int64 `json:"resets,omitempty"`
	// Limited says that the count is of a user with a volume limit. A first limit starts it anew.
	Limited bool `json:"limited,omitempty"`
	// Before is when the period before this one began, 0 when it is not kept. It comes back when the clock turns out to
	// have been ahead.
	Before int64 `json:"before,omitempty"`
	// Renewal is the ID of the last renewal of the user that this count began anew for, "" for none (Terms.Renewal). Turns is
	// how many periods have passed since then: what a renewal carried over counts in the first one only.
	Renewal string `json:"renewal,omitempty"`
	Turns   int    `json:"turns,omitempty"`
	// Boot is the boot of every session of the file.
	Boot string `json:"boot,omitempty"`
	// Hour and Day are the first hour and the first day of the lists of the profiles, counted from the epoch.
	Hour     int64     `json:"hour"`
	Day      int64     `json:"day"`
	Profiles []Profile `json:"profiles"`
}

// Profile is what one profile moved on one node.
type Profile struct {
	ID   string `json:"id"`
	Node string `json:"node"`
	// Used are the bytes of this period, and Before those of the one before it.
	Used   uint64 `json:"used"`
	Before uint64 `json:"before,omitempty"`
	// Gone is the latest start of a session that is not in Sessions any more.
	Gone     int64     `json:"gone,omitempty"`
	Sessions []Session `json:"sessions,omitempty"`
	// Hours and Days are the bytes of each hour from Record.Hour, and of each day (UTC) from Record.Day.
	Hours []uint64 `json:"hours,omitempty"`
	Days  []uint64 `json:"days,omitempty"`
}

// Session is a session and how many of its bytes are counted: its start, then the bytes.
type Session [2]uint64

var (
	userID  = regexp.MustCompile(`^[0-9a-f]{32}$`)
	bootID  = regexp.MustCompile(`^[0-9a-f-]{36}$`)
	nodeID  = regexp.MustCompile(`^[A-Za-z0-9._-]{1,32}$`)
	theFile = regexp.MustCompile(`^([0-9a-f]{32})\.json$`)
)

// UserFile reports whether name is the name of a user's file, and the user's ID.
func UserFile(name string) (string, bool) {
	m := theFile.FindStringSubmatch(name)
	if m == nil {
		return "", false
	}
	return m[1], true
}

// Path is the file of the user in the folder dir.
func Path(dir, user string) string { return filepath.Join(dir, user+".json") }

// Validate is called by strictjson on the record it decoded, so what was checked is what is used.
func (r *Record) Validate() error {
	switch {
	case r.Format != FormatVersion:
		return fmt.Errorf("format %d is not one this version knows", r.Format)
	case !userID.MatchString(r.User):
		return errors.New("the user is not an ID")
	case r.Began < 1 || r.Resets < 0 || r.Before < 0 || r.Hour < 0 || r.Day < 0:
		return errors.New("a time is out of range")
	case r.Renewal != "" && !userID.MatchString(r.Renewal) || r.Turns < 0:
		return errors.New("the renewal is not an ID, or its periods are out of range")
	case r.Boot != "" && !bootID.MatchString(r.Boot):
		return errors.New("the boot is not an ID")
	case r.Profiles == nil || len(r.Profiles) > MaxProfiles:
		return fmt.Errorf("no list of profiles, or more than %d", MaxProfiles)
	}
	type key struct{ id, node string }
	seen := map[key]bool{}
	for i := range r.Profiles {
		p := &r.Profiles[i]
		k := key{p.ID, p.Node}
		switch {
		case !ledger.ValidID(p.ID) || !nodeID.MatchString(p.Node) || seen[k]:
			return fmt.Errorf("profile %d: no ID or no node, or twice", i+1)
		case p.Used > MaxBytes || p.Before > MaxBytes || p.Gone < 0:
			return fmt.Errorf("profile %d: a number is out of range", i+1)
		case len(p.Sessions) > Sessions || len(p.Hours) > Hours || len(p.Days) > Days:
			return fmt.Errorf("profile %d: a list is too long", i+1)
		case len(p.Sessions) > 0 && r.Boot == "":
			return fmt.Errorf("profile %d: sessions of no boot", i+1)
		}
		seen[k] = true
		starts := map[uint64]bool{}
		for _, s := range p.Sessions {
			if s[0] < 1 || s[0] > MaxBytes || s[1] > MaxBytes || starts[s[0]] {
				return fmt.Errorf("profile %d: a session is not valid", i+1)
			}
			starts[s[0]] = true
		}
		for _, n := range slices.Concat(p.Hours, p.Days) {
			if n > MaxBytes {
				return fmt.Errorf("profile %d: a number is out of range", i+1)
			}
		}
	}
	return nil
}

// New is the record of a user who has used nothing.
func New(user string, now int64) *Record {
	now = max(now, 1)
	return &Record{Format: FormatVersion, User: user, Began: now, Hour: now / hour, Day: now / day, Profiles: []Profile{}}
}

// Parse reads a user's file, strictly, and checks it.
func Parse(data []byte) (*Record, error) {
	var r Record
	if err := strictjson.Decode(data, &r); err != nil {
		return nil, err
	}
	return &r, nil
}

// Read is the record of the user in the folder dir, nil when there is none. One that is there and cannot be read is an error
// that wraps ledger.ErrDamaged, and nothing may be written for that user.
func Read(dir, user string) (*Record, error) {
	path := Path(dir, user)
	data, there, err := ledger.ReadFile(path, MaxFile)
	if err != nil || !there {
		return nil, err
	}
	r, err := Parse(data)
	if err != nil {
		return nil, ledger.Damaged(path, "%v", err)
	}
	if r.User != user {
		return nil, ledger.Damaged(path, "it holds another user")
	}
	return r, nil
}

// encode is the file of r, at most most bytes. Should it be larger, the days are left out, then the hours, never what is
// counted: a full file stops no count.
func (r *Record) encode(most int) ([]byte, error) {
	if err := r.Validate(); err != nil {
		return nil, fmt.Errorf("the usage would not be valid: %w", err)
	}
	for _, drop := range []func(*Profile){nil, func(p *Profile) { p.Days = nil }, func(p *Profile) { p.Hours = nil }} {
		if drop != nil {
			for i := range r.Profiles {
				drop(&r.Profiles[i])
			}
		}
		data, err := json.Marshal(r)
		if err != nil {
			return nil, err
		}
		if len(data) < most {
			return append(data, '\n'), nil
		}
	}
	return nil, errors.New("the usage would be too large")
}

// Write writes r in dir when it is not what the file holds, and says whether it did. The caller holds the lock, and
// syncs the folder once after its last write (ledger.SyncDir).
func (r *Record) Write(dir string) (bool, error) {
	data, err := r.encode(MaxFile)
	if err != nil {
		return false, err
	}
	path := Path(dir, r.User)
	if old, err := os.ReadFile(path); err == nil && bytes.Equal(old, data) {
		return false, nil
	}
	return true, ledger.WriteMany(path, data)
}

// Used are the bytes of this period, of every profile that ever was the user's.
func (r *Record) Used() uint64 {
	var n uint64
	for _, p := range r.Profiles {
		n += p.Used
	}
	return n
}

// Terms are what a user's limits say of the count.
type Terms struct {
	// Limited is a user with a volume limit.
	Limited bool
	// Every is how many seconds a period lasts, counted from From; 0 is for ever.
	Every, From int64
	// Renewal is the ID of the user's last renewal, "" for none. It is random, and only compared for being the same: the
	// user's file and this one may come from two moments, as in a backup, and a number could then be the same by chance.
	Renewal string
	// Waiting is a user whose days wait for the first connection. A period that ends meanwhile is not one of theirs.
	Waiting bool
}

// next is the first reset after now, 0 for never.
func (t Terms) next(now int64) int64 {
	if t.Every <= 0 {
		return 0
	}
	if now < t.From {
		return t.From + t.Every
	}
	return t.From + ((now-t.From)/t.Every+1)*t.Every
}

// Restart begins the count anew at now: what was used before counts no more, and is not kept for a clock that turns out to
// have been ahead. The sessions stay, so an open one goes on from its last number, and so does the history. It is a first
// limit, and a renewal. Follow asks for it.
func (r *Record) Restart(now int64) {
	for i := range r.Profiles {
		r.Profiles[i].Used, r.Profiles[i].Before = 0, 0
	}
	r.Began, r.Before, r.Resets = max(now, 1), 0, 0
}

// Follow makes the period of r what the terms say at now. It may be asked at any time and as often as one likes, and gives
// the same: the record on the disk may be older than the terms, so whoever reads one, or counts, asks this first.
func (r *Record) Follow(t Terms, now int64) {
	if t.Limited && !r.Limited {
		r.Restart(now)
	}
	r.Limited = t.Limited
	if t.Renewal != r.Renewal {
		// Of a user who was never renewed the count goes on, whatever renewal the file knew.
		if t.Renewal != "" {
			r.Restart(now)
			r.Turns = 0
			if t.Every > 0 && !t.Waiting {
				// Seen late, or in a file that was lost: the first period may be over.
				r.Turns = int(max(now-t.From, 0) / t.Every)
			}
		}
		r.Renewal = t.Renewal
	}
	switch {
	case r.Before > 0 && now < r.Began:
		// The clock was ahead when this period began: the one before it goes on, with what was counted since.
		for i := range r.Profiles {
			p := &r.Profiles[i]
			p.Used, p.Before = sum(p.Before, p.Used), 0
		}
		r.Began, r.Before, r.Turns = r.Before, 0, max(r.Turns-1, 0)
	case t.Every > 0 && r.Resets > 0 && now >= r.Resets:
		for i := range r.Profiles {
			p := &r.Profiles[i]
			p.Before, p.Used = p.Used, 0
		}
		r.Before, r.Began = r.Began, max(r.Resets, min(t.next(now)-t.Every, now))
		// The end of a period of these terms, and not one left from while the days waited.
		if !t.Waiting && r.Resets > t.From && (r.Resets-t.From)%t.Every == 0 {
			r.Turns++
		}
	}
	r.Resets = t.next(now)
}

// Sample is what a source says of one session: how many bytes it has moved so far.
type Sample struct {
	Profile, Node string
	Start         int64
	Bytes         uint64
	// Open is a session that is open now. Of one that ended, a start that is older than those kept adds nothing: it was
	// counted, or it is lost.
	Open bool
	// Baseline is a session of which only what follows counts: it began before anything was counted here.
	Baseline bool
}

// Known reports whether the session of the sample is one that was counted before in this boot.
func (r *Record) Known(boot string, s Sample) bool {
	p := r.profile(s.Profile, s.Node)
	return p != nil && r.Boot == boot && slices.ContainsFunc(p.Sessions, func(k Session) bool { return k[0] == uint64(s.Start) })
}

func (r *Record) profile(id, node string) *Profile {
	for i := range r.Profiles {
		if r.Profiles[i].ID == id && r.Profiles[i].Node == node {
			return &r.Profiles[i]
		}
	}
	return nil
}

// Count adds what the sample has above the bytes kept for its session, which is known by the boot, the profile and the start,
// and gives how much that was. So the same number twice, or an older one after a newer one, adds nothing.
func (r *Record) Count(boot string, s Sample, now int64) (uint64, error) {
	if s.Start < 1 {
		return 0, nil
	}
	if r.Boot != boot {
		// The queue of the events is gone with the boot before, and so is every session.
		r.Boot = boot
		for i := range r.Profiles {
			r.Profiles[i].Sessions, r.Profiles[i].Gone = nil, 0
		}
	}
	p := r.profile(s.Profile, s.Node)
	if p == nil {
		if len(r.Profiles) >= MaxProfiles {
			return 0, fmt.Errorf("the usage has %d profiles already", MaxProfiles)
		}
		r.Profiles = append(r.Profiles, Profile{ID: s.Profile, Node: s.Node})
		p = &r.Profiles[len(r.Profiles)-1]
	}
	start, total, kept := uint64(s.Start), min(s.Bytes, MaxBytes), uint64(0)
	at := slices.IndexFunc(p.Sessions, func(k Session) bool { return k[0] == start })
	switch {
	case at >= 0:
		kept = p.Sessions[at][1]
		if total <= kept {
			return 0, nil
		}
		p.Sessions = slices.Delete(p.Sessions, at, at+1)
	case !s.Open && s.Start <= p.Gone:
		return 0, nil
	case s.Baseline:
		kept = total
	}
	// The one that moved last is the last of the list, and the first one goes when there are too many.
	p.Sessions = append(p.Sessions, Session{start, total})
	if len(p.Sessions) > Sessions {
		p.Gone = max(p.Gone, int64(p.Sessions[0][0]))
		p.Sessions = slices.Delete(p.Sessions, 0, 1)
	}
	added := total - kept
	if added == 0 {
		return 0, nil
	}
	p.Used = sum(p.Used, added)
	r.Hour = slide(r.Profiles, func(p *Profile) *[]uint64 { return &p.Hours }, r.Hour, now/hour, Hours)
	r.Day = slide(r.Profiles, func(p *Profile) *[]uint64 { return &p.Days }, r.Day, now/day, Days)
	put(&p.Hours, now/hour-r.Hour, added)
	put(&p.Days, now/day-r.Day, added)
	return added, nil
}

// LastHours are the bytes of all profiles in each of the last n hours, the oldest first and the one of now last.
func (r *Record) LastHours(now int64, n int) []uint64 {
	out := make([]uint64, n)
	for _, p := range r.Profiles {
		for i, b := range last(p.Hours, r.Hour, now/hour, n) {
			out[i] = sum(out[i], b)
		}
	}
	return out
}

// gone is the one profile of a record that is of nobody any more (Anonymous).
const gone = "deleted"

// Anonymous is what may stay of r once its user is deleted: the bytes of the last 24 hours, of all profiles together. There
// are no profile, no day, no session and no count in it. It is nil when nothing moved in those hours. Of a record that is
// anonymous already it is the same record, so a file is not written again for it.
func (r *Record) Anonymous(now int64) *Record {
	hours := r.LastHours(now, Hours)
	if !slices.ContainsFunc(hours, func(n uint64) bool { return n > 0 }) {
		return nil
	}
	if len(r.Profiles) == 1 {
		if p := r.Profiles[0]; p.ID == gone && p.Used == 0 && len(p.Sessions) == 0 && len(p.Days) == 0 {
			return r
		}
	}
	first := max(now/hour-Hours+1, 0)
	return &Record{Format: FormatVersion, User: r.User, Began: max(first*hour, 1), Hour: first, Day: now / day,
		Profiles: []Profile{{ID: gone, Node: "local", Hours: hours}}}
}

// LastDays are the bytes of p, one of r's profiles, in each of the last n days, the oldest first and the one of now last.
func (r *Record) LastDays(p *Profile, now int64, n int) []uint64 {
	return last(p.Days, r.Day, now/day, n)
}

// last are the n slots of a list up to the slot at, when first is the list's first one. A slot the list does not have is 0.
func last(list []uint64, first, at int64, n int) []uint64 {
	out := make([]uint64, n)
	for i := range out {
		if slot := at - int64(n-1-i) - first; slot >= 0 && slot < int64(len(list)) {
			out[i] = list[slot]
		}
	}
	return out
}

// slide moves the lists of every profile so that the slot at fits in them, and gives their new first slot. What is older
// than most slots goes. A clock set back to before the first slot begins the lists anew.
func slide(profiles []Profile, list func(*Profile) *[]uint64, first, at, most int64) int64 {
	drop := int64(0)
	switch {
	case at < first:
		first = at
		for i := range profiles {
			*list(&profiles[i]) = nil
		}
		return first
	case at >= first+most:
		drop = at - most + 1 - first
	}
	if drop > 0 {
		for i := range profiles {
			l := list(&profiles[i])
			*l = slices.Clone((*l)[min(drop, int64(len(*l))):])
		}
	}
	return first + drop
}

// put adds n to a slot of a list, which grows up to it.
func put(list *[]uint64, slot int64, n uint64) {
	for int64(len(*list)) <= slot {
		*list = append(*list, 0)
	}
	(*list)[slot] = sum((*list)[slot], n)
}

// sum is a + b, at most MaxBytes.
func sum(a, b uint64) uint64 { return min(a+b, MaxBytes) }
