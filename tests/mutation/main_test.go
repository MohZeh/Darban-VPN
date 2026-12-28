package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// Only a test that failed, or hung, is "caught". Everything else that can go wrong is "broken", which fails the run.
func TestJudge(t *testing.T) {
	const pass, fail = "=== RUN   TestA\n--- PASS: TestA (0.00s)\nPASS\n", "=== RUN   TestA\n    a_test.go:1: no\n--- FAIL: TestA (0.00s)\nFAIL\n"
	for _, c := range []struct {
		name   string
		out    string
		status int
		hung   bool
		want   outcome
	}{
		{"every test passed", pass, 0, false, survived},
		{"a test failed", fail, 1, false, caught},
		{"a case of a test failed", "--- FAIL: TestA (0.00s)\n    --- FAIL: TestA/b (0.00s)\nFAIL\n", 1, false, caught},
		{"the code panicked in a test", "--- FAIL: TestA (0.00s)\npanic: nil map [recovered]\n", 2, false, caught},
		{"Go stopped tests that hung", "panic: test timed out after 30s\n", 2, false, caught},
		{"the limit stopped them", "=== RUN   TestA\n", 124, true, caught},
		{"no test ran", "testing: warning: no tests to run\nPASS\n", 0, false, broken},
		{"it ended without a word", "", 0, false, broken},
		{"the program could not start", "fork/exec: no such file\n", 127, false, broken},
		{"killed for memory", "=== RUN   TestA\n", 137, false, broken},
	} {
		if got := judgeGo(c.out, c.status, c.hung); got.outcome != c.want {
			t.Errorf("Go, %s: %+v", c.name, got)
		}
	}
	for _, c := range []struct {
		name   string
		out    string
		status int
		hung   bool
		want   outcome
	}{
		{"every check passed", "test_a\n\n1 tests, 3 passed, 0 failed, 0 tests skipped here\n", 0, false, survived},
		{"a check failed", "test_a\n  FAIL it is refused (rc 0)\n\n1 tests, 2 passed, 1 failed, 0 tests skipped here\nFailed:\n", 1, false, caught},
		{"the limit stopped it", "test_a\n", 124, true, caught},
		{"no fake server", "fake server build FAILED\n", 2, false, broken},
		{"the suite ended early", "test_a\n  FAIL x\n\nThe run ended early, in test_a: the tests after it did not run.\n", 1, false, broken},
		{"no test matches", "No test matches: test_b\n", 1, false, broken},
		{"the test skipped itself", "test_a\n  SKIP no root\n\n1 tests, 0 passed, 0 failed, 1 tests skipped here\n", 0, false, broken},
		{"no bash", "timeout: failed to run command 'bash'\n", 127, false, broken},
	} {
		if got := judgeBash(c.out, c.status, c.hung); got.outcome != c.want {
			t.Errorf("Bash, %s: %+v", c.name, got)
		}
	}
	// As go test -c -overlay writes it: the path is that of the file put in place, not of the file it stands for.
	const changed = "/tmp/darban-mutation.2073903786/go.1132973123/changed.go"
	const header = "# github.com/MohZeh/Darban-VPN/v2/internal/certcheck [github.com/MohZeh/Darban-VPN/v2/internal/certcheck.test]\n"
	for _, line := range []string{":402:2: declared and not used: rest", ":8:2: \"strings\" imported and not used"} {
		if got := judgeBuild(changed, header+changed+line+"\n"); got.outcome != uncompiled || got.detail != changed+line {
			t.Errorf("a refusal of the compiler: %+v", got)
		}
	}
	for _, out := range []string{
		"", "go: no space left on device\n", header + "internal/certcheck/match.go:3:2: undefined: n\n",
		header + "/tmp/darban-mutation.2073903786/go.1132973123/fault.go:3:2: syntax error\n",
		header + "/tmp/darban-mutation.2073903786/go.999/changed.go:402:2: declared and not used: rest\n",
	} {
		if got := judgeBuild(changed, out); got.outcome != broken {
			t.Errorf("a build that failed with %q: %+v", out, got)
		}
	}
}

func TestGoFaults(t *testing.T) {
	source := `package p

var table = map[string]int{
	"a": 1,
	"b": 2,
}

func f(a, b int, ok bool) bool {
	if a > 3 && !ok {
		return false
	}
	return a == b
}

func g() (int, error) {
	total := 0
	total = 1
	return total, nil
}
`
	found, err := mutateFile("p.go", []byte(source), []string{"table", "f", "g"})
	if err != nil {
		t.Fatal(err)
	}
	got := map[string]bool{}
	for _, m := range found {
		got[m.after] = true
		if string(m.source) == source {
			t.Errorf("%s changes nothing", m.after)
		}
	}
	for _, want := range []string{
		"(nothing)", "if a >= 3 && !ok {", "if a <= 3 && !ok {", "if a > 4 && !ok {", "if a > 2 && !ok {", "if a > 3 || !ok {",
		"if !ok {", "if a > 3 {", "if a > 3 && ok {", "return true", "return a != b", "total := 1", "return total, plantedFault{}",
	} {
		if !got[want] {
			t.Errorf("no mutation to %q", want)
		}
	}
	if len(found) != 17 {
		for _, m := range found {
			t.Logf("%d: %s: %s -> %s", m.line, m.what, m.before, m.after)
		}
		t.Errorf("%d mutations", len(found))
	}
	if _, err := mutateFile("p.go", []byte(source), []string{"renamed"}); err == nil {
		t.Error("a function that is not there is no error")
	}
}

// The text of a row is exactly once in its function, or the run fails.
func TestBashRows(t *testing.T) {
	root := t.TempDir()
	put := func(name, text string) string {
		t.Helper()
		path := filepath.Join(root, filepath.FromSlash(name))
		if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte(text), 0o600); err != nil {
			t.Fatal(err)
		}
		return path
	}
	put(suite, "test_a() { :; }\ntest_b() {\n    :\n}\n")
	put("lib/x.sh", "one() { check; }\ntwo() {\n    check || return 1\n    twice; twice\n}\ncheck\n")
	for _, c := range []struct{ row, want string }{
		{"lib/x.sh\ttwo\tcheck || return 1\tcheck\ttest_a test_b\tw", ""},
		{"lib/x.sh\tone\tcheck\ttrue\ttest_a\tw", ""},
		{"lib/x.sh\t-\tcheck\ttrue\ttest_a\tw", ""},
		{"lib/x.sh\ttwo\ttwice\tonce\ttest_a\tw", "is there 2 times"},
		{"lib/x.sh\ttwo\tgone\tonce\ttest_a\tw", "is there 0 times"},
		{"lib/x.sh\tthree\tcheck\tonce\ttest_a\tw", "is there 0 times"},
		{"lib/x.sh\tone\tcheck\tcheck\ttest_a\tw", "changes nothing"},
		{"lib/x.sh\tone\tcheck\ttrue\ttest_c\tw", "has no test test_c"},
		{"lib/x.sh\tone\tcheck\ttrue\t\tw", "names no test"},
		{"lib/x.sh\tone\tcheck\ttrue\ttest_a", "5 columns, not 6"},
	} {
		found, err := bashMutations(root, put("list.tsv", "# a comment\n"+c.row+"\n"))
		if c.want == "" && (err != nil || len(found) != 1) || c.want != "" && (err == nil || !strings.Contains(err.Error(), c.want)) {
			t.Errorf("%q: %v", c.row, err)
		}
	}
	found, err := bashMutations(root, put("list.tsv", "lib/x.sh\t-\tcheck\ttrue\ttest_a\tw\n"))
	if err != nil || found[0].line != 6 || !strings.HasSuffix(string(found[0].source), "}\ntrue\n") {
		t.Errorf("the line outside the functions: %v %+v", err, found)
	}
}

func TestReportAndTheAllowList(t *testing.T) {
	one := func(o outcome, after string) *mutation {
		return &mutation{file: "f", function: "g", before: "a", after: after, what: "w", result: result{o, "d"}}
	}
	path := filepath.Join(t.TempDir(), "allowed.tsv")
	read := func(text string) (allowList, error) {
		t.Helper()
		if err := os.WriteFile(path, []byte(text), 0o600); err != nil {
			t.Fatal(err)
		}
		return readAllowed(path)
	}
	for _, text := range []string{"f\tg\ta\tb\t\n", "f\tg\ta\tb\t \n", "f\tg\ta\tb\n", "f\tg\ta\tb\twhy\nf\tg\ta\tb\twhy\n"} {
		if _, err := read(text); err == nil {
			t.Errorf("%q was taken", text)
		}
	}
	allowed, err := read("# comment\nf\tg\ta\tequal\tnobody sees it\n")
	if err != nil {
		t.Fatal(err)
	}
	if err := allowed.gone([]*mutation{one(caught, "b")}); err == nil {
		t.Error("an entry whose mutation is gone was taken")
	}
	good := []*mutation{one(caught, "b")}
	for _, c := range []struct {
		name string
		more *mutation
		want string
	}{
		{"nothing more", nil, ""},
		{"an allowed survivor", one(survived, "equal"), ""},
		{"one the compiler refuses", one(uncompiled, "c"), ""},
		{"a survivor", one(survived, "c"), "survived: "},
		{"an allowed one that is caught", one(caught, "equal"), "does not survive"},
		{"an allowed one the compiler refuses", one(uncompiled, "equal"), "does not survive"},
		{"a run that says nothing", one(broken, "c"), "says nothing"},
		{"an allowed one that says nothing", one(broken, "equal"), "says nothing"},
	} {
		golang := good
		if c.more != nil {
			golang = append([]*mutation{c.more}, good...)
		}
		_, err := report(golang, good, allowed)
		if c.want == "" && err != nil || c.want != "" && (err == nil || !strings.Contains(err.Error(), c.want)) {
			t.Errorf("%s: %v", c.name, err)
		}
	}
	if _, err := report(nil, good, allowed); err == nil {
		t.Error("a run that caught nothing passed")
	}
	text, _ := report([]*mutation{one(survived, "equal"), one(survived, "x || y"), one(caught, "b"), one(uncompiled, "c")}, good, allowed)
	for _, want := range []string{"| Go | 3 | 1 | 1 | 1 | 0 |", "| Bash | 1 | 1 | 0 | 0 | 0 |", "nobody sees it", "`x \\|\\| y`"} {
		if !strings.Contains(text, want) {
			t.Errorf("the summary lacks %q:\n%s", want, text)
		}
	}
}
