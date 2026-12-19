// Command mutation measures whether the tests of the CRL code catch faults. It plants one small fault at a time in the
// code that keeps a revoked client out, and runs the tests that should fail for it. A fault no test fails for has
// survived: it needs a test, or a line in allowed.tsv that says why nobody could see the difference.
//
//	bash scripts/build-core.sh && go run ./tests/mutation
//	go run ./tests/mutation -list    only checks the lists against the code and prints the mutations; runs no test
//
// The faults of the Go code are made from its syntax tree (golang.go), those of the Bash code are the rows of bash.tsv
// (bash.go). No file of the tree changes: Go takes the changed file with "go test -overlay", Bash runs in a copy.
package main

import (
	"errors"
	"flag"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"time"
)

// A mutation is one planted fault. Its key in allowed.tsv is everything but the line, which moves.
type mutation struct {
	file, function string
	before, after  string // the line as it is and as it is planted, for Go; the exact text and what replaces it, for Bash
	line           int
	what           string // what is planted, in words

	source []byte   // the whole file with the fault in it
	tests  []string // Bash: the tests that should catch it, tried in this order
	pkg    *target  // Go: the package whose tests should
	result result
}

func (m *mutation) key() string {
	return strings.Join([]string{m.file, m.function, m.before, m.after}, "\t")
}

func (m *mutation) place() string {
	if m.function == "-" {
		return fmt.Sprintf("%s:%d", m.file, m.line)
	}
	return fmt.Sprintf("%s:%d (%s)", m.file, m.line, m.function)
}

// An outcome is what a run of the tests says of a mutation. The zero value is broken, so that nothing counts as caught
// unless something said so.
type outcome int

const (
	broken     outcome = iota // the runner, a build step or a tool failed, so the run says nothing
	caught                    // a test failed, or the tests hung
	survived                  // every test passed
	uncompiled                // Go only: the compiler refuses the planted fault, so it is not counted
)

type result struct {
	outcome outcome
	detail  string // the test that caught it, or the end of the output of a run that says nothing
}

func main() {
	list := flag.Bool("list", false, "check the lists against the code and print the mutations; run no test")
	flag.Parse()
	summary, err := run(*list)
	if err != nil {
		fmt.Fprintln(os.Stderr, "mutation:", err)
		if summary == "" {
			summary = "## Mutation testing of the CRL code\n\nIt did not get to a result. The log says why.\n"
		}
	}
	if path := os.Getenv("GITHUB_STEP_SUMMARY"); path != "" && !*list {
		err = errors.Join(err, appendFile(path, summary))
	}
	if err != nil {
		os.Exit(1)
	}
}

// run returns the summary, and an error when the run is not a pass.
func run(list bool) (string, error) {
	root, err := repository()
	if err != nil {
		return "", err
	}
	golang, err := goMutations(root, targets)
	if err != nil {
		return "", err
	}
	bash, err := bashMutations(root, filepath.Join(root, "tests", "mutation", "bash.tsv"))
	if err != nil {
		return "", err
	}
	allowed, err := readAllowed(filepath.Join(root, "tests", "mutation", "allowed.tsv"))
	if err != nil {
		return "", err
	}
	all := append(append([]*mutation{}, golang...), bash...)
	if err := allowed.gone(all); err != nil {
		return "", err
	}
	if list {
		for _, m := range all {
			fmt.Printf("%s: %s: %s  ->  %s\n", m.place(), m.what, m.before, m.after)
		}
		fmt.Printf("%d mutations of the Go code and %d of the Bash code; %d allowed to survive.\n", len(golang), len(bash), len(allowed))
		return "", nil
	}
	work, err := os.MkdirTemp("", "darban-mutation.")
	if err != nil {
		return "", err
	}
	defer os.RemoveAll(work)
	start := time.Now()
	if err := runGo(root, work, golang); err != nil {
		return "", err
	}
	middle := time.Now()
	fmt.Printf("The Go mutations took %s.\n", middle.Sub(start).Round(time.Second))
	if err := runBash(root, work, bash); err != nil {
		return "", err
	}
	fmt.Printf("The Bash mutations took %s.\n", time.Since(middle).Round(time.Second))
	text, err := report(golang, bash, allowed)
	fmt.Print("\n", text)
	return text, err
}

// repository is the root of the checkout, from anywhere inside it.
func repository() (string, error) {
	out, err := exec.Command("git", "rev-parse", "--show-toplevel").Output()
	if err != nil {
		return "", fmt.Errorf("not in a checkout of the repository: %w", err)
	}
	return strings.TrimSpace(string(out)), nil
}

func appendFile(path, text string) error {
	f, err := os.OpenFile(path, os.O_APPEND|os.O_WRONLY|os.O_CREATE, 0o644)
	if err != nil {
		return err
	}
	_, err = f.WriteString(text)
	return errors.Join(err, f.Close())
}

// each calls do for every item, as many at once as there are processors.
func each[T any](items []T, do func(T)) {
	var wg sync.WaitGroup
	next := make(chan T)
	for range runtime.NumCPU() {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for item := range next {
				do(item)
			}
		}()
	}
	for _, item := range items {
		next <- item
	}
	close(next)
	wg.Wait()
}

// say prints one line for each mutation as it ends, so that the log of a job that is stopped still tells something.
func say(m *mutation) {
	word := map[outcome]string{broken: "BROKEN", caught: "caught", survived: "SURVIVED", uncompiled: "not compiled"}[m.result.outcome]
	fmt.Printf("%-12s %s: %s  ->  %s  [%s]\n", word, m.place(), m.before, m.after, m.result.detail)
}

// execute runs a command in dir for at most limit and returns its output and exit status. "timeout" puts the command
// in a process group of its own and stops the whole group; the output goes to a file, so a process that stays behind
// holds nothing up. hung is whether the limit stopped it; err is a command that did not run at all.
func execute(dir string, env []string, limit time.Duration, name string, args ...string) (out string, status int, hung bool, err error) {
	file, err := os.CreateTemp("", "darban-mutation-out.")
	if err != nil {
		return "", 0, false, err
	}
	defer os.Remove(file.Name())
	defer file.Close()
	limit = limit.Truncate(time.Second)
	cmd := exec.Command("timeout", append([]string{"-k", "5", strconv.Itoa(int(limit.Seconds())), name}, args...)...)
	cmd.Dir, cmd.Env = dir, append(os.Environ(), env...)
	cmd.Stdout, cmd.Stderr = file, file
	start := time.Now()
	err = cmd.Run()
	took := time.Since(start)
	var exit *exec.ExitError
	if err != nil && !errors.As(err, &exit) {
		return "", 0, false, err
	}
	data, err := os.ReadFile(file.Name())
	status = cmd.ProcessState.ExitCode()
	// 124: stopped at the limit. 137: it had to be killed, which can also be the system's doing, out of memory: so the
	// time must have passed too.
	return string(data), status, (status == 124 || status == 137) && took >= limit, err
}

// tail is the last lines of an output, for a run that says nothing.
func tail(text string, lines int) string {
	all := strings.Split(strings.TrimSpace(text), "\n")
	if len(all) > lines {
		all = all[len(all)-lines:]
	}
	return strings.Join(all, " / ")
}
