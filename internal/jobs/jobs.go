// Package jobs keeps the state of the long-running jobs of the manager (G15, #122): refreshing the lists, a backup, a
// restore, getting a certificate, an update. A job is one file in a folder, /var/lib/darban/jobs, that only this
// package writes, each time by one rename of a file written and synced beside it, so a reader never meets half a
// file and the state of a job is readable by any later darban-core, whatever restarted meanwhile.
//
// The files of the folder, for a job with the ID <id> (32 hexadecimal digits):
//
//	<id>.json   the state of the job (Job)
//	<id>.lock   held while that state is read, changed and written back
//	<id>.run    held by the process that runs the job, from before it says "running" until after it has said how the
//	            job ended. A reader that finds it not held, and the job not at its end, knows the process is gone.
//	.start.lock the job lock: held while a job is made, so two callers never both find no other job running
//
// Every lock is taken in that order of kinds and never while waiting for a person (docs/design/jobs.md).
package jobs

import (
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"time"

	v1 "github.com/MohZeh/Darban-VPN/v2/api/v1"
)

// Format is the version of the file. A later darban-core reads every format up to its own, so an update that
// replaces darban-core while a job runs can still say how the job ended.
const Format = 1

// The states of a job: those of api/v1, and nothing else.
const (
	Queued      = v1.JobQueued
	Running     = v1.JobRunning
	Done        = v1.JobDone
	Failed      = v1.JobFailed
	Interrupted = v1.JobInterrupted
	Partial     = v1.JobPartial
)

// Errors of the package.
var (
	// ErrBusy: another job is queued or running, and only one runs at a time (the code busy of api/v1).
	ErrBusy = errors.New("busy")
	// ErrNotFound: no such job.
	ErrNotFound = errors.New("not_found")
	// ErrStale: the tool was updated, or put back, since the request for the job was admitted.
	ErrStale = errors.New("stale")
)

// StartGrace is how long a job may be queued before its process holds its run file: the time systemd-run takes to
// start it. A queued job older than this whose process does not hold it never started.
const StartGrace = 60 * time.Second

// Kept is how many finished jobs stay in the folder; a new job removes the oldest beyond it.
const Kept = 100

// maxFile is the most a state file may be, so a damaged one is not read whole.
const maxFile = 1 << 20

// Job is the state of one job, as it is in its file.
type Job struct {
	Format int    `json:"format"`
	ID     string `json:"id"`
	Kind   string `json:"kind"`
	State  string `json:"state"`
	// Actor is who started it: whom the machine interface accepted ("person:ID",
	// "program:ID" or "root"), or for a job of the command line the user that ran sudo, or root. Gen is the generation
	// of the install the starting process ran under (DARBAN_GEN); empty in a checkout.
	Actor   string   `json:"actor"`
	Gen     string   `json:"gen"`
	Step    int      `json:"step"`
	Steps   int      `json:"steps"`
	Percent *int     `json:"percent"`
	Output  []string `json:"output"`
	Started int64    `json:"started"`
	Ended   int64    `json:"ended,omitempty"`
	Result  string   `json:"result,omitempty"`
	Error   string   `json:"error,omitempty"`
	Code    string   `json:"code,omitempty"`
	// Facts are what the job found, by name, for a caller to tell outcomes apart that its result and its code share:
	// cert.get says which certificate it got and why it failed (docs/design/jobs.md). Absent from a job without any.
	Facts map[string]string `json:"facts,omitempty"`
}

// API is the job as the machine interface says it (api/v1, jobs.get).
func (j Job) API() v1.Job {
	out := j.Output
	if out == nil {
		out = []string{}
	}
	return v1.Job{ID: j.ID, Kind: j.Kind, State: j.State, Step: j.Step, Steps: j.Steps, Percent: j.Percent, Output: out,
		Started: j.Started, Ended: j.Ended, Result: j.Result, Error: j.Error, Code: j.Code, Facts: j.Facts,
		Actor: j.Actor}
}

// Live is whether the job has not ended: it is queued or running.
func (j Job) Live() bool { return j.State == Queued || j.State == Running }

var (
	idPattern   = regexp.MustCompile(`^[0-9a-f]{32}$`)
	kindPattern = regexp.MustCompile(`^[a-z][a-z0-9_.]{0,31}$`)
	// A user of the command line has no colon in their name, so none can pass for a person of the machine interface.
	actorPattern = regexp.MustCompile(`^([A-Za-z_][A-Za-z0-9_.-]{0,31}|(person|program):[A-Za-z0-9_-]{1,64})$`)
	genPattern   = regexp.MustCompile(`^[A-Za-z0-9:._-]{0,64}$`)
	codePattern  = regexp.MustCompile(`^[a-z][a-z_]{0,31}$`)
	factPattern  = regexp.MustCompile(`^[a-z][a-z0-9_]{0,31}$`)
)

// MaxFacts is the most facts a job keeps; a fact's value is cleaned like a line of output (Clean).
const MaxFacts = 16

// ValidID is whether s can be the ID of a job.
func ValidID(s string) bool { return idPattern.MatchString(s) }

// Store is the folder of the jobs, and the time it reads.
type Store struct {
	Dir string
	Now func() int64
	// Installed is the script of darban as installed. When it is set, New refuses a job asked for under another
	// generation than the one that script carries now (ErrStale).
	Installed string
}

// Open is the store of a folder.
func Open(dir string) *Store { return &Store{Dir: dir, Now: func() int64 { return time.Now().Unix() }} }

func (s *Store) path(id, ext string) string { return filepath.Join(s.Dir, id+ext) }

func (s *Store) ensure() error {
	if err := os.MkdirAll(s.Dir, 0o700); err != nil {
		return err
	}
	return os.Chmod(s.Dir, 0o700)
}

// read is the job as its file says it, without looking at whether its process is alive.
func (s *Store) read(id string) (Job, error) {
	if !ValidID(id) {
		return Job{}, ErrNotFound
	}
	f, err := os.Open(s.path(id, ".json"))
	if errors.Is(err, os.ErrNotExist) {
		return Job{}, ErrNotFound
	}
	if err != nil {
		return Job{}, err
	}
	defer f.Close()
	data, err := io.ReadAll(io.LimitReader(f, maxFile+1))
	if err != nil {
		return Job{}, err
	}
	if len(data) > maxFile {
		return Job{}, fmt.Errorf("job %s: the file is larger than %d bytes", id, maxFile)
	}
	var j Job
	if err := json.Unmarshal(data, &j); err != nil {
		return Job{}, fmt.Errorf("job %s: %w", id, err)
	}
	if j.Format < 1 || j.ID != id || !kindPattern.MatchString(j.Kind) {
		return Job{}, fmt.Errorf("job %s: the file is not a job's", id)
	}
	switch j.State {
	case Queued, Running, Done, Failed, Interrupted, Partial:
	default:
		return Job{}, fmt.Errorf("job %s: %q is not a state", id, j.State)
	}
	if j.Output == nil {
		j.Output = []string{}
	}
	return j, nil
}

// write puts the job in its file by one rename of a synced temporary file in the same folder.
func (s *Store) write(j Job) error {
	j.Format = Format
	data, err := json.Marshal(j)
	if err != nil {
		return err
	}
	temp, err := os.CreateTemp(s.Dir, ".job.")
	if err != nil {
		return err
	}
	name := temp.Name()
	ok := false
	defer func() {
		if !ok {
			temp.Close()
			os.Remove(name)
		}
	}()
	if err := temp.Chmod(0o600); err != nil {
		return err
	}
	if _, err := temp.Write(append(data, '\n')); err != nil {
		return err
	}
	if err := temp.Sync(); err != nil {
		return err
	}
	if err := temp.Close(); err != nil {
		return err
	}
	if err := os.Rename(name, s.path(j.ID, ".json")); err != nil {
		return err
	}
	ok = true
	if d, err := os.Open(s.Dir); err == nil {
		d.Sync()
		d.Close()
	}
	return nil
}

// interruptedText says why a job that was running when its process went away is marked interrupted.
const interruptedText = "The job did not finish: the server restarted, or the job's process ended before it could say how it ended."

// interruptedNext is what to do next, for the kinds that may have left something half done, by their prefix.
func interruptedNext(kind string) string {
	if strings.HasPrefix(kind, "restore.") {
		return " If the restore is unfinished, the status of the server says so: finish it or undo it."
	}
	if strings.HasPrefix(kind, "update.") {
		return " The files of Darban may come from two versions: start it again, or run the installer over SSH if it does not start."
	}
	return ""
}

// alive is whether the process of a job that has not ended still exists.
func (s *Store) alive(j Job) bool {
	if yes, err := held(s.path(j.ID, ".run")); err != nil || yes {
		// A run file that cannot be looked at says nothing, so the job is left as it is.
		return true
	}
	if j.State == Queued && s.Now()-j.Started < int64(StartGrace/time.Second) {
		return true
	}
	return false
}

// Get is the job with this ID. A job that was running or queued whose process is gone is marked interrupted first, never
// done: this is the check at the first read after a boot, and after a crash too (docs/design/jobs.md).
func (s *Store) Get(id string) (Job, error) {
	j, err := s.read(id)
	if err != nil || !j.Live() || s.alive(j) {
		return j, err
	}
	unlock, err := lock(s.path(id, ".lock"))
	if err != nil {
		return Job{}, err
	}
	defer unlock()
	// Read again under the lock: the process may have said how the job ended while this waited.
	if j, err = s.read(id); err != nil || !j.Live() || s.alive(j) {
		return j, err
	}
	j.State = Interrupted
	j.Ended = s.Now()
	j.Error = interruptedText + interruptedNext(j.Kind)
	j.Code = ""
	if err := s.write(j); err != nil {
		return Job{}, err
	}
	return j, nil
}

// List is the jobs, the latest first, only those in state when it is not empty, and at most limit of them.
func (s *Store) List(state string, limit int) ([]Job, error) {
	entries, err := os.ReadDir(s.Dir)
	if errors.Is(err, os.ErrNotExist) {
		return []Job{}, nil
	}
	if err != nil {
		return nil, err
	}
	jobs := []Job{}
	for _, e := range entries {
		id, ok := strings.CutSuffix(e.Name(), ".json")
		if !ok || !ValidID(id) {
			continue
		}
		j, err := s.Get(id)
		if errors.Is(err, ErrNotFound) {
			continue
		}
		if err != nil {
			return nil, err
		}
		if state == "" || j.State == state {
			jobs = append(jobs, j)
		}
	}
	sort.Slice(jobs, func(a, b int) bool {
		if jobs[a].Started != jobs[b].Started {
			return jobs[a].Started > jobs[b].Started
		}
		return jobs[a].ID > jobs[b].ID
	})
	if limit > 0 && len(jobs) > limit {
		jobs = jobs[:limit]
	}
	return jobs, nil
}

var genLine = regexp.MustCompile(`(?m)^DARBAN_GEN='([^']*)'$`)

// InstalledGen is the generation the installed script of darban carries, "" when it has none or cannot be read.
func InstalledGen(script string) string {
	data, err := os.ReadFile(script)
	if err != nil {
		return ""
	}
	if m := genLine.FindSubmatch(data); m != nil {
		return string(m[1])
	}
	return ""
}

// stale is darban_generation_stale of lib/common.sh: the installed script carries another generation than gen.
func (s *Store) stale(gen string) bool {
	if gen == "" || s.Installed == "" {
		return false
	}
	now := InstalledGen(s.Installed)
	return now != "" && now != gen
}

// New makes a job in state queued, or ErrBusy when another is queued or running. The job lock is held only while
// this decides and writes, and is given back before the job's process takes any other lock.
func (s *Store) New(kind, actor, gen string, steps int) (Job, error) {
	if !kindPattern.MatchString(kind) || !actorPattern.MatchString(actor) || !genPattern.MatchString(gen) || steps < 1 || steps > 99 {
		return Job{}, errors.New("invalid")
	}
	if err := s.ensure(); err != nil {
		return Job{}, err
	}
	unlock, err := lock(filepath.Join(s.Dir, ".start.lock"))
	if err != nil {
		return Job{}, err
	}
	defer unlock()
	// Under the job lock: the files may have been replaced since the request was admitted.
	if s.stale(gen) {
		return Job{}, ErrStale
	}
	live, err := s.List(Queued, 0)
	if err != nil {
		return Job{}, err
	}
	running, err := s.List(Running, 0)
	if err != nil {
		return Job{}, err
	}
	if len(live)+len(running) > 0 {
		return Job{}, ErrBusy
	}
	raw := make([]byte, 16)
	if _, err := rand.Read(raw); err != nil {
		return Job{}, err
	}
	j := Job{Format: Format, ID: hex.EncodeToString(raw), Kind: kind, State: Queued, Actor: actor, Gen: gen, Steps: steps,
		Output: []string{}, Started: s.Now()}
	if err := s.write(j); err != nil {
		return Job{}, err
	}
	s.prune()
	return j, nil
}

// prune removes the oldest finished jobs beyond Kept, with their lock files.
func (s *Store) prune() {
	all, err := s.List("", 0)
	if err != nil {
		return
	}
	finished := 0
	for _, j := range all {
		if j.Live() {
			continue
		}
		finished++
		if finished > Kept {
			for _, ext := range []string{".json", ".lock", ".run"} {
				os.Remove(s.path(j.ID, ext))
			}
		}
	}
}

// update reads the job under its lock, lets change it, and writes it back. A job that has ended is not changed.
func (s *Store) update(id string, change func(*Job) error) (Job, error) {
	if !ValidID(id) {
		return Job{}, ErrNotFound
	}
	unlock, err := lock(s.path(id, ".lock"))
	if err != nil {
		return Job{}, err
	}
	defer unlock()
	j, err := s.read(id)
	if err != nil {
		return Job{}, err
	}
	if !j.Live() {
		return j, nil
	}
	if err := change(&j); err != nil {
		return Job{}, err
	}
	if err := s.write(j); err != nil {
		return Job{}, err
	}
	return j, nil
}

// Begin says the job runs. Its process holds its run file first.
func (s *Store) Begin(id string) (Job, error) {
	return s.update(id, func(j *Job) error { j.State = Running; return nil })
}

// Step says the job is at step n of steps, with the percent when it is known (nil when not).
func (s *Store) Step(id string, n, steps int, percent *int) (Job, error) {
	if n < 0 || steps < 1 || n > steps || steps > 99 || percent != nil && (*percent < 0 || *percent > 100) {
		return Job{}, errors.New("invalid")
	}
	return s.update(id, func(j *Job) error {
		j.Step, j.Steps, j.Percent = n, steps, percent
		return nil
	})
}

// Append adds lines of output, cleaned (Clean), keeping the last MaxOutput.
func (s *Store) Append(id string, lines []string) (Job, error) {
	return s.update(id, func(j *Job) error {
		for _, line := range lines {
			if line = Clean(line); line != "" {
				j.Output = append(j.Output, line)
			}
		}
		if len(j.Output) > MaxOutput {
			j.Output = append([]string(nil), j.Output[len(j.Output)-MaxOutput:]...)
		}
		return nil
	})
}

// Finish says the job is done, with its result.
func (s *Store) Finish(id, result string) (Job, error) {
	return s.update(id, func(j *Job) error {
		hundred := 100
		j.State, j.Step, j.Percent, j.Ended, j.Result = Done, j.Steps, &hundred, s.Now(), Clean(result)
		return nil
	})
}

// Fact says what the job found under a name, cleaned (Clean). A name that is there already takes the new value; an
// empty value removes it.
func (s *Store) Fact(id, name, value string) (Job, error) {
	if !factPattern.MatchString(name) {
		return Job{}, errors.New("invalid")
	}
	return s.update(id, func(j *Job) error {
		value = Clean(value)
		if value == "" {
			delete(j.Facts, name)
			return nil
		}
		if _, there := j.Facts[name]; !there && len(j.Facts) >= MaxFacts {
			return errors.New("invalid")
		}
		if j.Facts == nil {
			j.Facts = map[string]string{}
		}
		j.Facts[name] = value
		return nil
	})
}

// Partial says the job did part of what it was for: result is what was done, why is what was not.
func (s *Store) Partial(id, result, why string) (Job, error) {
	return s.update(id, func(j *Job) error {
		j.State, j.Ended, j.Result, j.Error, j.Code = Partial, s.Now(), Clean(result), Clean(why), ""
		return nil
	})
}

// Fail says the job failed, why, and by which code of api/v1 (the name, such as unavailable, or none).
func (s *Store) Fail(id, why, code string) (Job, error) {
	if code != "" && !codePattern.MatchString(code) {
		return Job{}, errors.New("invalid")
	}
	return s.update(id, func(j *Job) error {
		j.State, j.Ended, j.Error, j.Code = Failed, s.Now(), Clean(why), code
		return nil
	})
}
