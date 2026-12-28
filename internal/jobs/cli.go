package jobs

import (
	"bufio"
	"errors"
	"flag"
	"fmt"
	"io"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/MohZeh/Darban-VPN/v2/internal/clijson"
)

// Usage is the part of darban-core's usage about jobs.
const Usage = `
  darban-core job new --dir DIR --kind KIND --actor WHO [--gen GENERATION] [--installed SCRIPT] --steps N
  darban-core job begin|get|list|step|output|finish|partial|fail|pump --dir DIR [options]
jobs keep the state of the long-running jobs of the manager in DIR (lib/darban/jobs.sh, docs/design/jobs.md). new prints
the ID of the new job, or fails with "REFUSED: busy" when another job runs, or "REFUSED: stale" when SCRIPT carries
another generation than GENERATION. get and list print text, or with --json
the documents of api/v1's jobs.get and jobs.list. pump reads the output of a job on standard input.
`

var errUsage = errors.New("usage")

// Run is darban-core job. A refusal prints "REFUSED: busy", "REFUSED: stale" or "REFUSED: not_found" on standard error and exits 1.
func Run(args []string, stdin io.Reader, stdout, stderr io.Writer) int {
	err := run(args, stdin, stdout)
	switch {
	case err == nil:
		return 0
	case errors.Is(err, errUsage):
		fmt.Fprint(stderr, "Usage:"+Usage)
		return 2
	case errors.Is(err, ErrBusy), errors.Is(err, ErrNotFound), errors.Is(err, ErrStale):
		fmt.Fprintf(stderr, "REFUSED: %s\n", err)
		return 1
	}
	fmt.Fprintf(stderr, "ERROR: %s\n", err)
	return 1
}

func run(args []string, stdin io.Reader, stdout io.Writer) error {
	if len(args) == 0 {
		return errUsage
	}
	flags := flag.NewFlagSet("job "+args[0], flag.ContinueOnError)
	flags.SetOutput(io.Discard)
	var dir, id, kind, actor, gen, state, text, code, name, installed, result string
	var steps, n, limit int
	percent := -1
	var asJSON bool
	flags.StringVar(&dir, "dir", "", "")
	flags.StringVar(&id, "id", "", "")
	flags.StringVar(&kind, "kind", "", "")
	flags.StringVar(&actor, "actor", "", "")
	flags.StringVar(&gen, "gen", "", "")
	flags.StringVar(&state, "state", "", "")
	flags.StringVar(&text, "text", "", "")
	flags.StringVar(&code, "code", "", "")
	flags.StringVar(&name, "name", "", "")
	flags.StringVar(&installed, "installed", "", "")
	flags.StringVar(&result, "result", "", "")
	flags.IntVar(&steps, "steps", 0, "")
	flags.IntVar(&n, "n", 0, "")
	flags.IntVar(&limit, "limit", 0, "")
	flags.IntVar(&percent, "percent", -1, "")
	flags.BoolVar(&asJSON, "json", false, "")
	if err := flags.Parse(args[1:]); err != nil || flags.NArg() != 0 || dir == "" {
		return errUsage
	}
	s := Open(dir)
	needID := func() error {
		if !ValidID(id) {
			return ErrNotFound
		}
		return nil
	}
	var pct *int
	if percent >= 0 {
		pct = &percent
	}
	switch args[0] {
	case "new":
		s.Installed = installed
		j, err := s.New(kind, actor, gen, steps)
		if err != nil {
			return invalid(err)
		}
		fmt.Fprintln(stdout, j.ID)
	case "begin":
		if err := needID(); err != nil {
			return err
		}
		_, err := s.Begin(id)
		return err
	case "step":
		if err := needID(); err != nil {
			return err
		}
		if _, err := s.Step(id, n, steps, pct); err != nil {
			return invalid(err)
		}
		if text != "" {
			_, err := s.Append(id, []string{text})
			return err
		}
	case "output":
		if err := needID(); err != nil {
			return err
		}
		_, err := s.Append(id, []string{text})
		return err
	case "fact":
		if err := needID(); err != nil {
			return err
		}
		_, err := s.Fact(id, name, text)
		return invalid(err)
	case "finish":
		if err := needID(); err != nil {
			return err
		}
		_, err := s.Finish(id, text)
		return err
	case "partial":
		if err := needID(); err != nil {
			return err
		}
		_, err := s.Partial(id, result, text)
		return err
	case "fail":
		if err := needID(); err != nil {
			return err
		}
		_, err := s.Fail(id, text, code)
		return invalid(err)
	case "pump":
		if err := needID(); err != nil {
			return err
		}
		return s.Pump(id, stdin)
	case "get":
		if err := needID(); err != nil {
			return err
		}
		j, err := s.Get(id)
		if err != nil {
			return err
		}
		if asJSON {
			return clijson.WriteJob(stdout, j.API())
		}
		printJob(stdout, j)
	case "list":
		list, err := s.List(state, limit)
		if err != nil {
			return err
		}
		if asJSON {
			api := make([]any, 0, len(list))
			for _, j := range list {
				api = append(api, j.API())
			}
			return clijson.WriteJobs(stdout, s.Now(), api)
		}
		for _, j := range list {
			fmt.Fprintf(stdout, "%s\t%s\t%s\t%d\t%d\t%s\t%d\n", j.ID, j.Kind, j.State, j.Step, j.Steps, percentText(j.Percent), j.Started)
		}
	default:
		return errUsage
	}
	return nil
}

func invalid(err error) error {
	if err != nil && err.Error() == "invalid" {
		return errUsage
	}
	return err
}

func percentText(p *int) string {
	if p == nil {
		return "-"
	}
	return strconv.Itoa(*p)
}

// printJob is a job for a person: what darban job get says without --json.
func printJob(w io.Writer, j Job) {
	fmt.Fprintf(w, "job\t%s\n", j.ID)
	fmt.Fprintf(w, "kind\t%s\n", j.Kind)
	fmt.Fprintf(w, "state\t%s\n", j.State)
	fmt.Fprintf(w, "step\t%d of %d\n", j.Step, j.Steps)
	fmt.Fprintf(w, "percent\t%s\n", percentText(j.Percent))
	fmt.Fprintf(w, "actor\t%s\n", j.Actor)
	fmt.Fprintf(w, "started\t%s\n", time.Unix(j.Started, 0).UTC().Format("2006-01-02 15:04:05 UTC"))
	if j.Ended != 0 {
		fmt.Fprintf(w, "ended\t%s\n", time.Unix(j.Ended, 0).UTC().Format("2006-01-02 15:04:05 UTC"))
	}
	if j.Result != "" {
		fmt.Fprintf(w, "result\t%s\n", j.Result)
	}
	if j.Error != "" {
		fmt.Fprintf(w, "error\t%s\n", j.Error)
	}
	if j.Code != "" {
		fmt.Fprintf(w, "code\t%s\n", j.Code)
	}
	names := make([]string, 0, len(j.Facts))
	for k := range j.Facts {
		names = append(names, k)
	}
	sort.Strings(names)
	for _, k := range names {
		fmt.Fprintf(w, "fact\t%s\t%s\n", k, j.Facts[k])
	}
	for _, line := range j.Output {
		fmt.Fprintf(w, "output\t%s\n", line)
	}
}

// pumpEvery is how often the output a job printed is written to its file while the job prints.
const pumpEvery = 300 * time.Millisecond

// Pump reads the output of a job until it ends, and keeps its last lines in the job's file, cleaned (Clean). A
// line is never kept as it was printed; a line longer than a reader's buffer is cut, not lost.
func (s *Store) Pump(id string, r io.Reader) error {
	lines := make(chan string, 256)
	go func() {
		defer close(lines)
		br := bufio.NewReaderSize(r, 64<<10)
		for {
			line, err := br.ReadString('\n')
			if line != "" {
				lines <- strings.TrimRight(line, "\r\n")
			}
			if err != nil {
				return
			}
		}
	}()
	tick := time.NewTicker(pumpEvery)
	defer tick.Stop()
	var batch []string
	flush := func() error {
		if len(batch) == 0 {
			return nil
		}
		_, err := s.Append(id, batch)
		batch = batch[:0]
		return err
	}
	for {
		select {
		case line, open := <-lines:
			if !open {
				return flush()
			}
			batch = append(batch, line)
		case <-tick.C:
			if err := flush(); err != nil {
				// The job goes on printing: reading must not stop, or the job would block on a full pipe.
				for range lines {
				}
				return err
			}
		}
	}
}
