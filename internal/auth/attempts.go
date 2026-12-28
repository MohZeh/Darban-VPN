package auth

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"sort"
	"time"

	"github.com/MohZeh/Darban-VPN/v2/internal/identity"
	"github.com/MohZeh/Darban-VPN/v2/internal/ledger"
	"github.com/MohZeh/Darban-VPN/v2/internal/strictjson"
)

// The rules of wrong attempts, on each channel apart. None ever locks an account.
const (
	// BanAfter wrong attempts from one address within BanWindow ban it: FirstBan the first time, twice as long each
	// time after, up to LongestBan. Its bans are forgotten BanMemory after the last one ends.
	BanAfter   = 5
	BanWindow  = 15 * time.Minute
	FirstBan   = 15 * time.Minute
	LongestBan = 24 * time.Hour
	BanMemory  = 24 * time.Hour
	// Each wrong attempt at an account on a channel, from any address, makes the next one wait: one second, twice as
	// long each time after, up to LongestWait. They are forgotten WaitMemory after the last one.
	LongestWait = 30 * time.Second
	WaitMemory  = time.Hour

	maxRecords      = 8192
	maxAttemptsFile = 4 << 20
)

// address is the wrong attempts from one address. Since is when the current run of Failures began; Until is the
// end of its ban, if it has or had one.
type address struct {
	Address  string `json:"address"`
	Failures int    `json:"failures"`
	Since    int64  `json:"since"`
	Bans     int    `json:"bans"`
	Until    int64  `json:"until,omitempty"`
}

// account is the wrong attempts at one person's account. Next is when they may try again.
type account struct {
	Person   string `json:"person"`
	Failures int    `json:"failures"`
	Last     int64  `json:"last"`
	Next     int64  `json:"next"`
}

type attemptsFile struct {
	Version   int       `json:"version"`
	Addresses []address `json:"addresses"`
	Accounts  []account `json:"accounts"`
}

// Validate is called by strictjson on the file it decoded.
func (f *attemptsFile) Validate() error {
	if f.Version != formatVersion {
		return fmt.Errorf("the attempts have version %d, which this version does not know", f.Version)
	}
	if f.Addresses == nil || f.Accounts == nil || len(f.Addresses) > maxRecords || len(f.Accounts) > maxRecords {
		return errors.New("no lists, or too long ones")
	}
	seen, persons := map[string]bool{}, map[string]bool{}
	for i, a := range f.Addresses {
		addr, err := ParseAddress(a.Address)
		if err != nil || addr.String() != a.Address || seen[a.Address] || a.Failures < 0 || a.Bans < 0 ||
			a.Since < 0 || a.Until < 0 {
			return fmt.Errorf("address %d is not valid", i+1)
		}
		seen[a.Address] = true
	}
	for i, a := range f.Accounts {
		if !identity.ValidID(a.Person) || persons[a.Person] || a.Failures < 0 || a.Last < 0 || a.Next < 0 {
			return fmt.Errorf("account %d is not valid", i+1)
		}
		persons[a.Person] = true
	}
	return nil
}

// attempts are the wrong attempts of one channel: a file, and a lock, of their own, so a flood on the internet never
// even waits on the local channel's lock.
type attempts struct {
	path string
	now  func() time.Time
}

func (a *attempts) load() (*attemptsFile, error) {
	data, exists, err := ledger.ReadFile(a.path, maxAttemptsFile)
	if err != nil {
		return nil, err
	}
	f := &attemptsFile{Version: formatVersion, Addresses: []address{}, Accounts: []account{}}
	if exists {
		// Decoded from nothing: a key the file lacks must not read as the start of a new file (H6).
		f = &attemptsFile{}
		if err := strictjson.Decode(data, f); err != nil {
			return nil, ledger.Damaged(a.path, "%v", err)
		}
	}
	return f, nil
}

func (a *attempts) save(f *attemptsFile, now int64) error {
	f.prune(now)
	if err := f.Validate(); err != nil {
		return fmt.Errorf("the attempts would not be valid: %w", err)
	}
	data, err := json.MarshalIndent(f, "", " ")
	if err != nil {
		return err
	}
	// An attempt that is written counts, whether or not a power cut may undo it.
	if err := ledger.Write(a.path, append(data, '\n')); err != nil && !errors.Is(err, ledger.ErrUnsynced) {
		return err
	}
	return nil
}

// banned is the end of the address's ban on the channel, or 0 when it has none now. It reads without the lock: a
// write replaces the whole file.
func (a *attempts) banned(addr netip.Addr) (int64, error) {
	f, err := a.load()
	if err != nil {
		return 0, err
	}
	now := a.now().Unix()
	if r := f.address(addr.String(), false); r != nil && r.Until > now {
		return r.Until, nil
	}
	return 0, nil
}

// guard runs try, under the channel's lock, unless the address is banned or the account must still wait. try's
// result is counted: ErrSignIn and ErrSetup are wrong attempts, at the account when person is not empty and from the
// address always; nil clears both; any other result counts nothing. An attempt refused for waiting counts against
// the address.
func (a *attempts) guard(addr netip.Addr, person string, try func() error) error {
	if err := os.MkdirAll(filepath.Dir(a.path), 0o700); err != nil {
		return err
	}
	unlock, err := lock(a.path + ".lock")
	if err != nil {
		return err
	}
	defer unlock()
	f, err := a.load()
	if err != nil {
		return err
	}
	now := a.now().Unix()
	from := f.address(addr.String(), true)
	if from.Until > now {
		return &Refusal{Err: ErrBanned, Until: from.Until}
	}
	var at *account
	if identity.ValidID(person) {
		at = f.account(person)
	}
	var result error
	if at != nil && at.Next > now && now-at.Last <= int64(WaitMemory/time.Second) {
		result = &Refusal{Err: ErrSlowDown, Until: at.Next}
	} else {
		result = try()
		switch {
		case result == nil:
			from.Failures = 0
			if at != nil {
				*at = account{Person: person}
			}
			return a.save(f, now)
		case !errors.Is(result, ErrSignIn) && !errors.Is(result, ErrSetup):
			return result
		}
		if at != nil {
			at.fail(now)
		}
	}
	from.fail(now)
	if err := a.save(f, now); err != nil {
		return err
	}
	return result
}

// fail counts a wrong attempt from the address, and bans it at BanAfter of them.
func (r *address) fail(now int64) {
	if r.Until > 0 && now-r.Until > int64(BanMemory/time.Second) {
		r.Bans, r.Until = 0, 0
	}
	if now-r.Since > int64(BanWindow/time.Second) {
		r.Failures, r.Since = 0, now
	}
	r.Failures++
	if r.Failures < BanAfter {
		return
	}
	r.Bans++
	ban := LongestBan
	if r.Bans <= 8 {
		ban = min(FirstBan<<(r.Bans-1), LongestBan)
	}
	r.Failures, r.Since, r.Until = 0, now, now+int64(ban/time.Second)
}

// fail counts a wrong attempt at the account, and sets when the next may come.
func (r *account) fail(now int64) {
	if now-r.Last > int64(WaitMemory/time.Second) {
		r.Failures = 0
	}
	r.Failures++
	wait := LongestWait
	if r.Failures <= 6 {
		wait = min(time.Second<<(r.Failures-1), LongestWait)
	}
	r.Last, r.Next = now, now+int64(wait/time.Second)
}

// address is the record of an address, made when create is set and there is none.
func (f *attemptsFile) address(text string, create bool) *address {
	for i := range f.Addresses {
		if f.Addresses[i].Address == text {
			return &f.Addresses[i]
		}
	}
	if !create {
		return nil
	}
	f.Addresses = append(f.Addresses, address{Address: text})
	return &f.Addresses[len(f.Addresses)-1]
}

func (f *attemptsFile) account(person string) *account {
	for i := range f.Accounts {
		if f.Accounts[i].Person == person {
			return &f.Accounts[i]
		}
	}
	f.Accounts = append(f.Accounts, account{Person: person})
	return &f.Accounts[len(f.Accounts)-1]
}

// prune drops what no rule needs any more, then, past maxRecords, the oldest.
func (f *attemptsFile) prune(now int64) {
	addresses := f.Addresses[:0]
	for _, r := range f.Addresses {
		quiet := r.Failures == 0 || now-r.Since > int64(BanWindow/time.Second)
		forgotten := r.Until == 0 || now-r.Until > int64(BanMemory/time.Second)
		if !quiet || !forgotten {
			addresses = append(addresses, r)
		}
	}
	sort.SliceStable(addresses, func(i, j int) bool {
		return max(addresses[i].Since, addresses[i].Until) > max(addresses[j].Since, addresses[j].Until)
	})
	f.Addresses = addresses[:min(len(addresses), maxRecords)]
	accounts := f.Accounts[:0]
	for _, r := range f.Accounts {
		if r.Failures > 0 && now-r.Last <= int64(WaitMemory/time.Second) {
			accounts = append(accounts, r)
		}
	}
	sort.SliceStable(accounts, func(i, j int) bool { return accounts[i].Last > accounts[j].Last })
	f.Accounts = accounts[:min(len(accounts), maxRecords)]
}

// Ban is a banned address, as darban-core auth bans lists them for root.
type Ban struct {
	Channel Channel `json:"channel"`
	Address string  `json:"address"`
	Until   int64   `json:"until"`
	Bans    int     `json:"bans"`
}

// Bans are the addresses banned now on ch.
func (s *Service) Bans(ch Channel) ([]Ban, error) {
	if !validChannel(ch) {
		return nil, fmt.Errorf("%w: no channel %q", identity.ErrInvalid, ch)
	}
	f, err := s.attempts(ch).load()
	if err != nil {
		return nil, err
	}
	out := []Ban{}
	now := s.now().Unix()
	for _, r := range f.Addresses {
		if r.Until > now {
			out = append(out, Ban{Channel: ch, Address: r.Address, Until: r.Until, Bans: r.Bans})
		}
	}
	return out, nil
}

// Unban is root's way to lift the ban of an address on ch, and forget its wrong attempts.
func (s *Service) Unban(ch Channel, text string) error {
	addr, err := where(ch, text)
	if err != nil {
		return err
	}
	a := s.attempts(ch)
	if err := os.MkdirAll(s.Dir, 0o700); err != nil {
		return err
	}
	unlock, err := lock(a.path + ".lock")
	if err != nil {
		return err
	}
	defer unlock()
	f, err := a.load()
	if err != nil {
		return err
	}
	if r := f.address(addr.String(), false); r != nil {
		*r = address{Address: r.Address}
	}
	return a.save(f, s.now().Unix())
}
