package api

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"os"
	"path/filepath"
	"regexp"
	"sort"

	v1 "github.com/MohZeh/Darban-VPN/v2/api/v1"
	"github.com/MohZeh/Darban-VPN/v2/internal/identity"
	"github.com/MohZeh/Darban-VPN/v2/internal/ledger"
	"github.com/MohZeh/Darban-VPN/v2/internal/strictjson"
)

// RateFile is the name, in Dir, of the rate limits: one bucket of tokens for each service, each address of a console and
// each person, kept by a hash of who it is. Each request of a service takes a token from the service's bucket, and each of a
// console one from its address's, before anything costly runs, and then one from its person's after the check. Root has
// none.
const RateFile = "rate.json"

const (
	rateVersion = 1
	maxBuckets  = 20_000
	maxRateFile = 4 << 20
)

// rate is a bucket's size and how fast it fills again.
type rate struct {
	Burst     float64
	PerSecond float64
}

// callerRate is of each address of a console, before the session or the person is known; serviceRate is each service's;
// wrongKeyRate is of every request without the key of a program, together.
var (
	callerRate   = rate{Burst: 60, PerSecond: 2}
	serviceRate  = rate{Burst: 120, PerSecond: 4}
	wrongKeyRate = rate{Burst: 20, PerSecond: 0.2}
)

// personRates are each person's, by role, the tightest for viewers.
var personRates = map[identity.Role]rate{
	identity.Owner:    {Burst: 120, PerSecond: 4},
	identity.Operator: {Burst: 120, PerSecond: 4},
	identity.Viewer:   {Burst: 60, PerSecond: 2},
}

func personRate(role identity.Role) rate {
	if r, ok := personRates[role]; ok {
		return r
	}
	return personRates[identity.Viewer]
}

// callerBucket is the bucket of a request of p, before the core knows which person it is for: the service's own, or the one
// of the address a console says the person is at, which is that console's alone.
func callerBucket(p *identity.Program, req *v1.Request) (string, rate) {
	if p.Kind == identity.Service {
		return "program:" + p.ID, serviceRate
	}
	var address string
	if req.Session != nil {
		address = req.Session.Address
	} else {
		// auth.login and auth.setup: the address is in their params, read here only for the bucket; they are parsed
		// strictly next, and a wrong one is refused there.
		address = preSessionAddress(req)
	}
	return "console-address:" + p.ID + ":" + address, callerRate
}

// bucket is the bucket of who an admitted call is for: the person, or the service. Root has none.
func (c *Call) bucket() (string, rate) {
	switch c.Request.Channel {
	case identity.ByPerson:
		return "person:" + c.Request.Actor.Person, personRate(c.Decision.Role)
	case identity.ByProgram:
		return "program:" + c.Request.Actor.Program, serviceRate
	}
	return "", rate{}
}

type bucket struct {
	Key    string  `json:"key"`
	Tokens float64 `json:"tokens"`
	At     int64   `json:"at"`
}

type rateFile struct {
	Version int      `json:"version"`
	Buckets []bucket `json:"buckets"`
}

var keyHash = regexp.MustCompile(`^[0-9a-f]{32}$`)

// Validate is called by strictjson on the file it decoded.
func (f *rateFile) Validate() error {
	if f.Version != rateVersion {
		return fmt.Errorf("the rate limits have version %d, which this version does not know", f.Version)
	}
	if f.Buckets == nil || len(f.Buckets) > maxBuckets {
		return errors.New("no list of buckets, or too long a one")
	}
	seen := map[string]bool{}
	for i, b := range f.Buckets {
		if !keyHash.MatchString(b.Key) || seen[b.Key] || b.Tokens < 0 || math.IsNaN(b.Tokens) || b.At < 0 {
			return fmt.Errorf("bucket %d is not valid", i+1)
		}
		seen[b.Key] = true
	}
	return nil
}

// take takes one token from key's bucket of rate r, or refuses with ErrQuota until the bucket has one again. The
// file is small, and held under its lock only for one read and one write.
func (s *Service) take(key string, r rate) error { return s.takeN(key, r, 1) }

// takeN takes n tokens at once, or none: a request that counts for several (a group action) is refused whole.
func (s *Service) takeN(key string, r rate, n float64) error {
	if key == "" {
		return nil
	}
	sum := sha256.Sum256([]byte(key))
	hash := hex.EncodeToString(sum[:16])
	path := filepath.Join(s.Dir, RateFile)
	if err := os.MkdirAll(s.Dir, 0o700); err != nil {
		return err
	}
	unlock, err := lock(path + ".lock")
	if err != nil {
		return err
	}
	defer unlock()
	f := &rateFile{Version: rateVersion, Buckets: []bucket{}}
	data, exists, err := ledger.ReadFile(path, maxRateFile)
	if err != nil {
		return err
	}
	if exists {
		// Decoded from nothing: a key the file lacks must not read as the start of a new file (H6).
		f = &rateFile{}
		if err := strictjson.Decode(data, f); err != nil {
			return ledger.Damaged(path, "%v", err)
		}
	}
	now := s.now().UnixMilli()
	var mine *bucket
	kept := f.Buckets[:0]
	for _, b := range f.Buckets {
		// A bucket unused for an hour is full again (the slowest fills in 30 seconds), the same as none: it goes.
		if b.Key != hash && now-b.At > 3_600_000 {
			continue
		}
		kept = append(kept, b)
	}
	f.Buckets = kept
	for i := range f.Buckets {
		if f.Buckets[i].Key == hash {
			mine = &f.Buckets[i]
		}
	}
	if mine == nil {
		if len(f.Buckets) >= maxBuckets {
			sort.Slice(f.Buckets, func(i, j int) bool { return f.Buckets[i].At > f.Buckets[j].At })
			f.Buckets = f.Buckets[:maxBuckets-1]
		}
		f.Buckets = append(f.Buckets, bucket{Key: hash, Tokens: r.Burst, At: now})
		mine = &f.Buckets[len(f.Buckets)-1]
	}
	elapsed := float64(max(now-mine.At, 0)) / 1000
	mine.Tokens = math.Min(r.Burst, mine.Tokens+elapsed*r.PerSecond)
	mine.At = now
	refused := mine.Tokens < n
	if !refused {
		mine.Tokens -= n
	}
	out, err := json.Marshal(f)
	if err != nil {
		return err
	}
	// A count that is written counts, whether or not a power cut may undo it.
	if err := ledger.Write(path, append(out, '\n')); err != nil && !errors.Is(err, ledger.ErrUnsynced) {
		return err
	}
	if refused {
		wait := math.Ceil((n - mine.Tokens) / r.PerSecond)
		return &limited{err: fmt.Errorf("%w: ask again in %.0f seconds", ErrQuota, wait), until: now/1000 + int64(wait)}
	}
	return nil
}
