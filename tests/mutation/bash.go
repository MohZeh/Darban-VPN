package main

import (
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"slices"
	"strings"
	"sync"
	"time"
)

const suite = "tests/run-tests.sh"

var functionStart = regexp.MustCompile(`^([A-Za-z_][A-Za-z0-9_]*)\(\) *\{`)

// enclosing is the function each line of a Bash file is in, or "-" outside every function. A function starts at the
// left margin, and ends there or on its own line.
func enclosing(source string) []string {
	var all []string
	inside := "-"
	for _, line := range strings.Split(source, "\n") {
		if start := functionStart.FindStringSubmatch(line); start != nil && inside == "-" {
			all = append(all, start[1])
			if !strings.HasSuffix(strings.TrimRight(line, " "), "}") {
				inside = start[1]
			}
			continue
		}
		all = append(all, inside)
		if line == "}" {
			inside = "-"
		}
	}
	return all
}

// bashMutations reads the list: file, function, text, replacement, tests, what is planted. A text that is not exactly
// once in its function is an error, and so is a test that is not in the suite.
func bashMutations(root, list string) ([]*mutation, error) {
	entries, err := rows(list, 6)
	if err != nil {
		return nil, err
	}
	tests, err := os.ReadFile(filepath.Join(root, filepath.FromSlash(suite)))
	if err != nil {
		return nil, err
	}
	known := enclosing(string(tests))
	var all []*mutation
	var errs []error
	seen := map[string]bool{}
	for _, entry := range entries {
		m := &mutation{file: entry[0], function: entry[1], before: entry[2], after: entry[3], tests: strings.Fields(entry[4]), what: entry[5]}
		source, err := os.ReadFile(filepath.Join(root, filepath.FromSlash(m.file)))
		if err != nil {
			return nil, err
		}
		if err := m.apply(string(source)); err != nil {
			errs = append(errs, err)
			continue
		}
		if seen[m.key()] {
			errs = append(errs, fmt.Errorf("bash.tsv: a row is there twice: %s: %s", m.place(), m.after))
		}
		seen[m.key()] = true
		if len(m.tests) == 0 || m.what == "" {
			errs = append(errs, fmt.Errorf("bash.tsv: a row names no test, or not what it plants: %s: %s", m.place(), m.before))
		}
		for _, test := range m.tests {
			if !strings.HasPrefix(test, "test_") || !slices.Contains(known, test) {
				errs = append(errs, fmt.Errorf("bash.tsv: %s has no test %s", suite, test))
			}
		}
		all = append(all, m)
	}
	return all, errors.Join(errs...)
}

// apply finds the text of a row in its function and puts the replacement there.
func (m *mutation) apply(source string) error {
	if m.before == "" || m.before == m.after {
		return fmt.Errorf("bash.tsv: a row that changes nothing: %s: %s", m.file, m.before)
	}
	lines := strings.Split(source, "\n")
	found := 0
	for i, at := range enclosing(source) {
		if n := strings.Count(lines[i], m.before); at == m.function && n > 0 {
			found, m.line = found+n, i+1
		}
	}
	if found != 1 {
		return fmt.Errorf("bash.tsv: this text must be exactly once in %s of %s, and is there %d times; the code changed, so look at the row again: %s",
			m.function, m.file, found, m.before)
	}
	lines[m.line-1] = strings.Replace(lines[m.line-1], m.before, m.after, 1)
	m.source = []byte(strings.Join(lines, "\n"))
	return nil
}

// runBash runs the tests of each row in a copy of the tree that has its fault. Before and after them every test named
// runs in a copy that has none, as many at once, and must pass.
func runBash(root, work string, all []*mutation) error {
	core := filepath.Join(root, "bin", "darban-core-"+runtime.GOARCH)
	if _, err := os.Stat(core); err != nil {
		return fmt.Errorf("build it first, with scripts/build-core.sh: %w", err)
	}
	var names []string
	for _, m := range all {
		names = append(names, m.tests...)
	}
	slices.Sort(names)
	names = slices.Compact(names)
	limits := map[string]time.Duration{}
	var lock sync.Mutex
	control := func() error {
		clean, err := os.MkdirTemp(work, "clean.")
		if err != nil {
			return err
		}
		if err := copyTree(root, clean); err != nil {
			return err
		}
		var errs []error
		each(names, func(test string) {
			start := time.Now()
			got := tryTest(clean, core, test, 5*time.Minute)
			took := time.Since(start)
			lock.Lock()
			defer lock.Unlock()
			if got.outcome != survived {
				errs = append(errs, fmt.Errorf("a test does not pass on the code as it is, so nothing can be said: %s", got.detail))
			}
			if limits[test] == 0 {
				limits[test] = max(time.Minute, 4*took)
				fmt.Printf("without a fault, %s takes %s\n", test, took.Round(time.Second))
			}
		})
		return errors.Join(errs...)
	}
	if err := control(); err != nil {
		return err
	}
	each(all, func(m *mutation) {
		m.result = tryBash(root, work, core, m, limits)
		say(m)
	})
	return control()
}

// copyTree copies the files git tracks, as they are in the working tree.
func copyTree(root, to string) error {
	list, err := exec.Command("git", "-C", root, "ls-files", "-z").Output()
	if err != nil {
		return err
	}
	for _, name := range strings.Split(strings.TrimRight(string(list), "\x00"), "\x00") {
		from, path := filepath.Join(root, filepath.FromSlash(name)), filepath.Join(to, filepath.FromSlash(name))
		info, err := os.Stat(from)
		if err != nil {
			return err
		}
		data, err := os.ReadFile(from)
		if err != nil {
			return err
		}
		if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
			return err
		}
		if err := os.WriteFile(path, data, info.Mode().Perm()); err != nil {
			return err
		}
	}
	return nil
}

func tryBash(root, work, core string, m *mutation, limits map[string]time.Duration) result {
	dir, err := os.MkdirTemp(work, "bash.")
	if err != nil {
		return result{broken, err.Error()}
	}
	defer os.RemoveAll(dir)
	if err := copyTree(root, dir); err != nil {
		return result{broken, err.Error()}
	}
	path := filepath.Join(dir, filepath.FromSlash(m.file))
	// The file is there already, so it keeps its mode.
	if err := os.WriteFile(path, m.source, 0o644); err != nil {
		return result{broken, err.Error()}
	}
	// A replacement that is no Bash would make every test fail, and prove nothing.
	if out, err := exec.Command("bash", "-n", path).CombinedOutput(); err != nil {
		return result{broken, "what is planted is not valid Bash: " + tail(string(out), 3)}
	}
	for _, test := range m.tests {
		if got := tryTest(dir, core, test, limits[test]); got.outcome != survived {
			return got
		}
	}
	return result{survived, "passed: " + strings.Join(m.tests, " ")}
}

func tryTest(tree, core, test string, limit time.Duration) result {
	env := []string{"DARBAN_TEST_CORE=" + core, "DARBAN_TEST_PART=1/1", "DARBAN_TEST_EVIDENCE=", "DARBAN_REAL_EASYRSA="}
	out, status, hung, err := execute(tree, env, limit, "bash", suite, test)
	if err != nil {
		return result{broken, err.Error()}
	}
	got := judgeBash(out, status, hung)
	got.detail = test + ": " + got.detail
	return got
}

var (
	bashSummary = regexp.MustCompile(`(?m)^(\d+) tests, (\d+) passed, (\d+) failed, (\d+) tests skipped here$`)
	failedCheck = regexp.MustCompile(`(?m)^  FAIL (.*)$`)
)

// judgeBash: caught only when the suite got to its summary and counts a failed check there, or ran out of time. A fake
// server that could not be built, a suite that ended early and a test that skipped itself all say nothing.
func judgeBash(out string, status int, hung bool) result {
	if hung {
		return result{caught, "it hung"}
	}
	sum, check := bashSummary.FindStringSubmatch(out), failedCheck.FindStringSubmatch(out)
	switch {
	case sum == nil:
	case status == 1 && sum[3] != "0" && check != nil:
		return result{caught, check[1]}
	case status == 0 && sum[1] != "0" && sum[2] != "0" && sum[3] == "0" && sum[4] == "0":
		return result{survived, "every check passed"}
	}
	return result{broken, fmt.Sprintf("status %d and no failed check: %s", status, tail(out, 5))}
}
