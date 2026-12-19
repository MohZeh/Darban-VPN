package main

import (
	"errors"
	"fmt"
	"os"
	"strings"
)

// rows reads a file of tab-separated columns. A line that starts with # is a comment.
func rows(path string, columns int) ([][]string, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var all [][]string
	for i, line := range strings.Split(string(data), "\n") {
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		fields := strings.Split(line, "\t")
		if len(fields) != columns {
			return nil, fmt.Errorf("%s:%d: %d columns, not %d", path, i+1, len(fields), columns)
		}
		all = append(all, fields)
	}
	return all, nil
}

// allowList is the survivors that change nothing anyone can see: the key of each mutation, and the reason.
type allowList map[string]string

func readAllowed(path string) (allowList, error) {
	entries, err := rows(path, 5)
	if err != nil {
		return nil, err
	}
	list := allowList{}
	for _, entry := range entries {
		key, reason := strings.Join(entry[:4], "\t"), strings.TrimSpace(entry[4])
		if reason == "" {
			return nil, fmt.Errorf("allowed.tsv: an entry without a reason: %s", strings.Join(entry[:4], " | "))
		}
		if _, twice := list[key]; twice {
			return nil, fmt.Errorf("allowed.tsv: an entry is there twice: %s", strings.Join(entry[:4], " | "))
		}
		list[key] = reason
	}
	return list, nil
}

// gone is an error that names each entry whose mutation is no longer made.
func (list allowList) gone(all []*mutation) error {
	made := map[string]bool{}
	for _, m := range all {
		made[m.key()] = true
	}
	var errs []error
	for key := range list {
		if !made[key] {
			errs = append(errs, fmt.Errorf("allowed.tsv: its mutation is gone, so remove the entry: %s", strings.ReplaceAll(key, "\t", " | ")))
		}
	}
	return errors.Join(errs...)
}

// report is the summary, and an error when the run is not a pass: a survivor without a reason, an allowed mutation that
// did not survive, or a run that says nothing.
func report(golang, bash []*mutation, allowed allowList) (string, error) {
	var text, surviving, reasons, unsaid strings.Builder
	var errs []error
	fmt.Fprint(&text, "## Mutation testing of the CRL code\n\n",
		"One small fault at a time is planted in the code that keeps a revoked client out, and a test must fail for it.\n\n",
		"| Code | Mutations | Caught | Allowed to survive | Surviving | Runs that say nothing |\n|---|---|---|---|---|---|\n")
	for _, part := range []struct {
		name string
		all  []*mutation
	}{{"Go", golang}, {"Bash", bash}} {
		made, excused, count := 0, 0, map[outcome]int{}
		for _, m := range part.all {
			reason, isAllowed := allowed[m.key()]
			if m.result.outcome != uncompiled {
				made++
			}
			switch {
			case m.result.outcome == survived && isAllowed:
				excused++
				fmt.Fprintf(&reasons, "| %s | %s | %s | %s | %s |\n", m.place(), cell(m.before), cell(m.after), m.what, reason)
				continue
			case m.result.outcome == survived:
				errs = append(errs, fmt.Errorf("survived: %s: %s  ->  %s", m.place(), m.before, m.after))
				fmt.Fprintf(&surviving, "| %s | %s | %s | %s | none: it needs a test |\n", m.place(), cell(m.before), cell(m.after), m.what)
			case m.result.outcome == broken:
				errs = append(errs, fmt.Errorf("the run says nothing: %s: %s: %s", m.place(), m.after, m.result.detail))
				fmt.Fprintf(&unsaid, "| %s | %s | %s |\n", m.place(), cell(m.after), cell(m.result.detail))
			case isAllowed:
				errs = append(errs, fmt.Errorf("allowed.tsv: this mutation does not survive, so remove the entry: %s: %s", m.place(), m.after))
			}
			count[m.result.outcome]++
		}
		fmt.Fprintf(&text, "| %s | %d | %d | %d | %d | %d |\n", part.name, made, count[caught], excused, count[survived], count[broken])
		if count[caught] == 0 {
			errs = append(errs, fmt.Errorf("no mutation of the %s code was caught, so the run proves nothing", part.name))
		}
	}
	if surviving.Len()+reasons.Len() > 0 {
		fmt.Fprint(&text, "\nSurvivors. One without a reason needs a test; CONTRIBUTING.md says what to do.\n\n",
			"| Where | As it is | Planted | What is planted | Reason |\n|---|---|---|---|---|\n", surviving.String(), reasons.String())
	}
	if unsaid.Len() > 0 {
		fmt.Fprint(&text, "\nRuns that say nothing: the runner or a tool failed, not a test.\n\n| Where | Planted | The end of the output |\n|---|---|---|\n", unsaid.String())
	}
	return text.String() + "\n", errors.Join(errs...)
}

// cell is code in a cell of a Markdown table.
func cell(code string) string {
	code = strings.ReplaceAll(code, "|", "\\|")
	if strings.Contains(code, "`") {
		return "`` " + code + " ``"
	}
	return "`" + code + "`"
}
