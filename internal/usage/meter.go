package usage

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"slices"

	"github.com/MohZeh/Darban-VPN/v2/internal/ledger"
	"github.com/MohZeh/Darban-VPN/v2/internal/strictjson"
)

// With DCO, the kernel moves the bytes and OpenVPN asks it for them only now and then, so the event of a disconnect says what
// OpenVPN last heard, not the last numbers. The counters of the kernel's own packet filter, two for each address in the tunnel, go on
// until the last packet. Meter is what they said at the last look and whose session was open there then; what they grew since,
// less what OpenVPN says of it, is the rest of the session that ended there. It lives in a tmpfs, as the counters live in the kernel.

const (
	// MaxMeter is the most bytes of the file of the meter.
	MaxMeter = 1 << 20
	// maxOwed is the most sessions kept because their user's usage could not be written.
	maxOwed = 256
	// MeterTable is the table of the counters.
	MeterTable = "darban_volume"
)

// Traffic is what is said of one session of a profile: how many bytes it moved, both ways together. Open is one that OpenVPN
// lists as connected now; the others are ends, as the event of the disconnect says them. Address is the one it has in the
// tunnel, when that is known.
type Traffic struct {
	Profile string
	Start   int64
	Bytes   uint64
	Open    bool
	Address string
}

// key is the session of t, whatever its bytes.
func (t Traffic) key() Tail { return Tail{Profile: t.Profile, Start: t.Start} }

// Reading is what the counters say now.
type Reading struct {
	// Path is the file of the meter.
	Path string
	// All says that every session that is open now is among those given with the reading.
	All bool
	// Table is the number the kernel gave the table: a later table has a larger one, and its counters began at 0.
	Table uint64
	// Bytes are those of each address, both ways together.
	Bytes map[string]uint64
}

// Meter is the file of the meter.
type Meter struct {
	Table uint64 `json:"table"`
	Marks []Mark `json:"marks"`
	// Owed are ends that could not be written yet, with all their bytes.
	Owed []Tail `json:"owed,omitempty"`
}

// Mark is one address at the last look: what its counters said, and the session that was open there, if any.
type Mark struct {
	Address string `json:"address"`
	Bytes   uint64 `json:"bytes"`
	Session *Tail  `json:"session,omitempty"`
}

// Tail is a session and the bytes known of it.
type Tail struct {
	Profile string `json:"profile"`
	Start   int64  `json:"start"`
	Bytes   uint64 `json:"bytes"`
}

func (t *Tail) is(s Traffic) bool { return t != nil && t.Profile == s.Profile && t.Start == s.Start }

func (t *Tail) valid() bool { return ledger.ValidID(t.Profile) && t.Start > 0 && t.Bytes <= MaxBytes }

// Validate is called by strictjson on the meter it decoded.
func (m *Meter) Validate() error {
	seen := map[string]bool{}
	for _, k := range m.Marks {
		if !tunnelAddress(k.Address) || seen[k.Address] || k.Session != nil && !k.Session.valid() {
			return errors.New("a mark is not valid")
		}
		seen[k.Address] = true
	}
	for _, t := range m.Owed {
		if !t.valid() {
			return errors.New("an end is not valid")
		}
	}
	return nil
}

func tunnelAddress(s string) bool {
	a, err := netip.ParseAddr(s)
	return err == nil && a.Is4()
}

// ReadMeter reads the file of the meter. An empty one is of a table that was just loaded. False is that there is none, or none
// that can be read: that one goes, so the next look begins with a new table.
func ReadMeter(path string) (*Meter, bool) {
	data, there, err := ledger.ReadFile(path, MaxMeter)
	if err == nil && !there {
		return nil, false
	}
	m := &Meter{}
	if err == nil && len(data) > 0 {
		err = strictjson.Decode(data, m)
	}
	if err != nil {
		os.Remove(path)
		return nil, false
	}
	return m, true
}

// Write writes the meter. One that cannot be written goes, since an old one would give what is counted now to somebody again.
func (m *Meter) Write(path string) {
	if m.Marks == nil {
		m.Marks = []Mark{}
	}
	data, err := json.Marshal(m)
	if err == nil && len(data) > MaxMeter {
		err = errors.New("too large")
	}
	if err == nil {
		err = ledger.WriteMany(path, data)
	}
	if err != nil {
		os.Remove(path)
	}
}

// Settle gives what is said of the sessions with the bytes the counters add to it, in the same order, then the ends that nobody
// told and those that are still owed. It moves the marks to the reading.
//
// What an address moved since its mark belongs to the sessions that were there since: the one of the mark, those that ended,
// and the one that is open now. OpenVPN's own numbers of them come off first, and what is left is of the one that ended last.
// OpenVPN counts a little more for each packet than the packet filter, so this never charges what it said twice.
func (m *Meter) Settle(now Reading, said []Traffic) []Traffic {
	out := slices.Clone(said)
	switch {
	case now.Table < m.Table:
		// Read before the table was loaded anew.
		return m.addOwed(out)
	case now.Table > m.Table:
		m.Table = now.Table
		for i := range m.Marks {
			m.Marks[i].Bytes = 0
		}
	}
	marks := map[string]Mark{}
	at := map[Tail]string{}
	for _, k := range m.Marks {
		marks[k.Address] = k
		if k.Session != nil {
			at[Tail{Profile: k.Session.Profile, Start: k.Session.Start}] = k.Address // as Traffic.key
		}
	}
	there := map[string][]int{}
	for i, t := range out {
		if t.Address == "" {
			// An event that does not say it: the mark of its session does.
			t.Address = at[t.key()]
			out[i].Address = t.Address
		}
		if t.Address != "" {
			there[t.Address] = append(there[t.Address], i)
		}
	}
	addresses := make([]string, 0, len(now.Bytes))
	for a := range now.Bytes {
		addresses = append(addresses, a)
	}
	slices.Sort(addresses)
	m.Marks = make([]Mark, 0, len(addresses))
	for _, a := range addresses {
		mark := marks[a]
		mark.Address = a
		if now.Bytes[a] < mark.Bytes && now.All {
			// Somebody looked later than this reading, and settled it.
			m.Marks = append(m.Marks, mark)
			continue
		}
		told, known, open, last := mark.Session == nil, uint64(0), -1, -1
		counted := map[Tail]uint64{}
		for _, i := range there[a] {
			t := &out[i]
			if mark.Session.is(*t) {
				told = true
				t.Bytes = max(t.Bytes, mark.Session.Bytes)
				counted[t.key()] = max(counted[t.key()], mark.Session.Bytes)
			}
			// The same session twice, as with an event that is applied again, comes off once.
			if had := counted[t.key()]; t.Bytes > had {
				known, counted[t.key()] = sum(known, t.Bytes-had), t.Bytes
			}
			if t.Open {
				if open < 0 || t.Start > out[open].Start {
					open = i
				}
			} else if last < 0 || t.Start > out[last].Start {
				last = i
			}
		}
		if !now.All {
			// Who is there now is not known, and how much of it is theirs neither. The next look that knows settles it.
			if last >= 0 {
				mark.Session, mark.Bytes = tail(out[last]), max(mark.Bytes, min(sum(mark.Bytes, known), now.Bytes[a]))
			}
			m.Marks = append(m.Marks, mark)
			continue
		}
		if !told && last < 0 {
			// It is not open any more, and its event is lost, or still to come.
			s := mark.Session
			out = append(out, Traffic{Profile: s.Profile, Start: s.Start, Bytes: s.Bytes, Address: a})
			last = len(out) - 1
		}
		if grown := now.Bytes[a] - mark.Bytes; last >= 0 && grown > known {
			out[last].Bytes = sum(out[last].Bytes, grown-known)
		}
		mark.Bytes, mark.Session = now.Bytes[a], nil
		if open >= 0 && (last < 0 || out[open].key() != out[last].key()) {
			mark.Session = tail(out[open])
		}
		m.Marks = append(m.Marks, mark)
	}
	return m.addOwed(out)
}

func tail(t Traffic) *Tail {
	return &Tail{Profile: t.Profile, Start: t.Start, Bytes: min(t.Bytes, MaxBytes)}
}

func (m *Meter) addOwed(out []Traffic) []Traffic {
	for _, t := range m.Owed {
		out = append(out, Traffic{Profile: t.Profile, Start: t.Start, Bytes: t.Bytes})
	}
	m.Owed = nil
	return out
}

// Owe keeps an end that could not be written, for the next look: its mark is gone by then.
func (m *Meter) Owe(t Traffic) {
	if t.Open || !tail(t).valid() {
		return
	}
	for i := range m.Owed {
		if m.Owed[i].is(t) {
			m.Owed[i].Bytes = max(m.Owed[i].Bytes, tail(t).Bytes)
			return
		}
	}
	if len(m.Owed) < maxOwed {
		m.Owed = append(m.Owed, *tail(t))
	}
}

// ParseReading reads the table of the counters as "nft -j list table" prints it.
func ParseReading(data []byte) (Reading, error) {
	var list struct {
		Nftables []struct {
			Table *struct {
				Name   string `json:"name"`
				Handle uint64 `json:"handle"`
			} `json:"table"`
			Set *struct {
				Name string            `json:"name"`
				Elem []json.RawMessage `json:"elem"`
			} `json:"set"`
		} `json:"nftables"`
	}
	r := Reading{Bytes: map[string]uint64{}}
	if err := json.Unmarshal(data, &list); err != nil {
		return r, fmt.Errorf("the counters: %w", err)
	}
	sets := 0
	for _, o := range list.Nftables {
		if o.Table != nil && o.Table.Name == MeterTable {
			r.Table = o.Table.Handle
		}
		if o.Set == nil || o.Set.Name != "up" && o.Set.Name != "down" {
			continue
		}
		sets++
		for _, raw := range o.Set.Elem {
			var e struct {
				Elem struct {
					Val     string `json:"val"`
					Counter *struct {
						Bytes uint64 `json:"bytes"`
					} `json:"counter"`
				} `json:"elem"`
			}
			if err := json.Unmarshal(raw, &e); err != nil || e.Elem.Counter == nil || !tunnelAddress(e.Elem.Val) {
				return r, errors.New("the counters: an address without its counter")
			}
			r.Bytes[e.Elem.Val] = sum(r.Bytes[e.Elem.Val], e.Elem.Counter.Bytes)
		}
	}
	if r.Table == 0 || sets != 2 {
		return r, errors.New("the counters: the table is not whole")
	}
	return r, nil
}
