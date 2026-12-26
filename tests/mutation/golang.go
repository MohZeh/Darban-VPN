package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"maps"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"
)

// A target is a package and the functions and tables of it that decide about the CRL.
type target struct {
	dir   string
	names map[string][]string // by file
}

var targets = []*target{
	{"internal/certcheck", map[string][]string{
		"crl.go":       {"parseCRL", "signedBy", "signedByAny", "signatureAlgorithms"},
		"certcheck.go": {"crl"},
		// What Dropped compares, and whether the published CRL is evidence at all.
		"ends.go": {"SignedSerials", "Serials", "texts"},
		// Which CRL of a file is this tool's, and which stay in it.
		"several.go": {"signedOf", "belongsTo", "OtherCRLs", "others"},
	}},
	{"internal/caindex", map[string][]string{
		"views.go": {"CheckCRL"},
		// What CheckCRL compares with the database: a serial lost here is a revoked client nobody misses.
		"certs.go": {"CRLSerials"},
		// What the published CRL revokes and a new one no longer does, and what a CRL revokes and the database does not.
		"compare.go": {"Dropped", "Unknown", "serialsOn", "bySerial", "ended"},
	}},
}

// plantedError is a file the overlay adds to a package, for a "return nil" made into the return of an error.
const plantedError = "package %s\n\ntype plantedFault struct{}\n\nfunc (plantedFault) Error() string { return \"planted\" }\n"

// goMutations are the faults of every function and table named in the targets. A name that is not there is an error.
func goMutations(root string, targets []*target) ([]*mutation, error) {
	var all []*mutation
	for _, t := range targets {
		for _, file := range slices.Sorted(maps.Keys(t.names)) {
			source, err := os.ReadFile(filepath.Join(root, filepath.FromSlash(t.dir), file))
			if err != nil {
				return nil, err
			}
			found, err := mutateFile(t.dir+"/"+file, source, t.names[file])
			if err != nil {
				return nil, err
			}
			for _, m := range found {
				m.pkg = t
			}
			all = append(all, found...)
		}
	}
	return all, nil
}

// mutateFile makes the faults of the functions and package variables of a file that names lists.
func mutateFile(name string, source []byte, names []string) ([]*mutation, error) {
	set := token.NewFileSet()
	tree, err := parser.ParseFile(set, name, source, 0)
	if err != nil {
		return nil, err
	}
	w := &walker{path: name, source: source, set: set, seen: map[string]bool{string(source): true}, keys: map[string]int{}}
	for _, w.function = range names {
		before := len(w.found)
		for _, decl := range tree.Decls {
			switch d := decl.(type) {
			case *ast.FuncDecl:
				if d.Name.Name == w.function && d.Body != nil {
					w.walkFunction(d)
				}
			case *ast.GenDecl:
				for _, spec := range d.Specs {
					if value, ok := spec.(*ast.ValueSpec); ok && value.Names[0].Name == w.function {
						w.walkTable(value)
					}
				}
			}
		}
		if len(w.found) == before {
			return nil, fmt.Errorf("%s: nothing to change in %s: was it renamed or moved? See targets in tests/mutation/golang.go", name, w.function)
		}
	}
	return w.found, nil
}

type walker struct {
	path, function string
	source         []byte
	set            *token.FileSet
	last           string // the type of the last result of the function: "error", "bool" or another
	found          []*mutation
	seen           map[string]bool // the files made so far, so that no fault is counted twice
	keys           map[string]int
}

func (w *walker) offset(pos token.Pos) int { return w.set.Position(pos).Offset }

func (w *walker) text(n ast.Node) string {
	return string(w.source[w.offset(n.Pos()):w.offset(n.End())])
}

func oneLine(s string) string { return strings.Join(strings.Fields(s), " ") }

// plant makes the mutation that puts text in place of the source between two positions. It is shown by the whole lines
// it touches, as they are and as they become.
func (w *walker) plant(from, to token.Pos, text, what string) {
	start, end := w.offset(from), w.offset(to)
	lineStart, lineEnd := bytes.LastIndexByte(w.source[:start], '\n')+1, len(w.source)
	if i := bytes.IndexByte(w.source[end:], '\n'); i >= 0 {
		lineEnd = end + i
	}
	w.add(from, to, text, what, oneLine(string(w.source[lineStart:lineEnd])),
		oneLine(string(w.source[lineStart:start])+text+string(w.source[end:lineEnd])))
}

func (w *walker) add(from, to token.Pos, text, what, before, after string) {
	start, end := w.offset(from), w.offset(to)
	changed := string(w.source[:start]) + text + string(w.source[end:])
	if w.seen[changed] {
		return
	}
	w.seen[changed] = true
	if after == "" {
		after = "(nothing)"
	}
	m := &mutation{file: w.path, function: w.function, line: w.set.Position(from).Line, what: what, source: []byte(changed), before: before, after: after}
	// The same change on an equal line of the same function is another mutation, and gets a number.
	w.keys[m.key()]++
	if n := w.keys[m.key()]; n > 1 {
		m.after += fmt.Sprintf(" (number %d)", n)
	}
	w.found = append(w.found, m)
}

// walkTable removes each entry of a package variable that is a map or a list, one at a time.
func (w *walker) walkTable(value *ast.ValueSpec) {
	for _, v := range value.Values {
		table, ok := v.(*ast.CompositeLit)
		if !ok {
			continue
		}
		for i, entry := range table.Elts {
			to := table.Rbrace
			if i+1 < len(table.Elts) {
				to = table.Elts[i+1].Pos()
			}
			w.add(entry.Pos(), to, "", "an entry of the table removed", oneLine(w.text(entry)), "")
		}
	}
}

// turned is what each comparison becomes. Where there are two, the first moves only its edge.
var turned = map[token.Token][]token.Token{
	token.EQL: {token.NEQ}, token.NEQ: {token.EQL},
	token.LSS: {token.LEQ, token.GEQ}, token.LEQ: {token.LSS, token.GTR},
	token.GTR: {token.GEQ, token.LEQ}, token.GEQ: {token.GTR, token.LSS},
}

func (w *walker) walkFunction(d *ast.FuncDecl) {
	w.last = ""
	if d.Type.Results != nil {
		w.last = w.text(d.Type.Results.List[len(d.Type.Results.List)-1].Type)
	}
	ast.Inspect(d.Body, func(n ast.Node) bool {
		switch n := n.(type) {
		case *ast.BinaryExpr:
			w.binary(n)
		case *ast.IfStmt:
			w.negate(n.Cond)
		case *ast.ForStmt:
			if n.Cond != nil {
				w.negate(n.Cond)
			}
		case *ast.ReturnStmt:
			w.returned(n)
		case *ast.BasicLit:
			if n.Kind == token.INT {
				w.number(n)
			}
		case *ast.BranchStmt:
			w.plant(n.Pos(), n.End(), "", "a "+n.Tok.String()+" removed")
		case *ast.AssignStmt:
			// One that declares a name does not compile without it.
			if n.Tok != token.DEFINE {
				w.plant(n.Pos(), n.End(), "", "an assignment removed")
			}
		case *ast.ExprStmt:
			w.plant(n.Pos(), n.End(), "", "a call removed")
		}
		return true
	})
}

func (w *walker) binary(n *ast.BinaryExpr) {
	operator := func(to token.Token, what string) {
		w.plant(n.OpPos, n.OpPos+token.Pos(len(n.Op.String())), to.String(), what)
	}
	for i, to := range turned[n.Op] {
		if i == 0 && len(turned[n.Op]) == 2 {
			operator(to, "the edge of a comparison moved")
		} else {
			operator(to, "a comparison turned")
		}
	}
	switch n.Op {
	case token.LAND:
		operator(token.LOR, "or for and")
	case token.LOR:
		operator(token.LAND, "and for or")
	default:
		return
	}
	w.plant(n.Pos(), n.End(), w.text(n.Y), "a part of a condition removed")
	w.plant(n.Pos(), n.End(), w.text(n.X), "a part of a condition removed")
	w.negate(n.X)
	w.negate(n.Y)
}

// negate turns a condition that is neither a comparison, which binary turns, nor an "and" or "or", whose parts come
// here one by one.
func (w *walker) negate(cond ast.Expr) {
	switch c := cond.(type) {
	case *ast.BinaryExpr, *ast.ParenExpr:
	case *ast.UnaryExpr:
		if c.Op == token.NOT {
			w.plant(c.Pos(), c.End(), w.text(c.X), "a condition negated")
		}
	default:
		w.plant(c.Pos(), c.End(), "!"+w.text(c), "a condition negated")
	}
}

func (w *walker) returned(n *ast.ReturnStmt) {
	if len(n.Results) == 0 {
		return
	}
	last := n.Results[len(n.Results)-1]
	switch text := w.text(last); {
	case w.last == "error" && text == "nil":
		w.plant(last.Pos(), last.End(), "plantedFault{}", "an error returned for none")
	case w.last == "error":
		w.plant(last.Pos(), last.End(), "nil", "the error not returned")
	case w.last == "bool" && text == "true":
		w.plant(last.Pos(), last.End(), "false", "false returned for true")
	case w.last == "bool" && text == "false":
		w.plant(last.Pos(), last.End(), "true", "true returned for false")
	}
}

func (w *walker) number(n *ast.BasicLit) {
	value, err := strconv.Atoi(n.Value)
	if err != nil {
		return
	}
	w.plant(n.Pos(), n.End(), strconv.Itoa(value+1), "a number one higher")
	if value > 0 {
		w.plant(n.Pos(), n.End(), strconv.Itoa(value-1), "a number one lower")
	}
}

// runGo runs the tests of its package for each mutation. Before and after them the same tests run the same way on the
// code as it is, and must pass: without that, a test that fails would prove nothing.
func runGo(root, work string, all []*mutation) error {
	limits := map[*target]time.Duration{}
	control := func() error {
		for _, t := range targets {
			file := slices.Sorted(maps.Keys(t.names))[0]
			source, err := os.ReadFile(filepath.Join(root, filepath.FromSlash(t.dir), file))
			if err != nil {
				return err
			}
			start := time.Now()
			m := &mutation{file: t.dir + "/" + file, pkg: t, source: source}
			if got := tryGo(root, work, m, 2*time.Minute); got.outcome != survived {
				return fmt.Errorf("the tests of %s do not pass on the code as it is, so nothing can be said: %s", t.dir, got.detail)
			}
			if limits[t] == 0 {
				limits[t] = max(30*time.Second, 2*time.Since(start)).Truncate(time.Second)
			}
		}
		return nil
	}
	if err := control(); err != nil {
		return err
	}
	each(all, func(m *mutation) {
		m.result = tryGo(root, work, m, limits[m.pkg])
		say(m)
	})
	return control()
}

func tryGo(root, work string, m *mutation, limit time.Duration) result {
	fail := func(err error) result { return result{broken, err.Error()} }
	dir, err := os.MkdirTemp(work, "go.")
	if err != nil {
		return fail(err)
	}
	defer os.RemoveAll(dir)
	pkg := filepath.Join(root, filepath.FromSlash(m.pkg.dir))
	overlay, err := json.Marshal(map[string]any{"Replace": map[string]string{
		filepath.Join(root, filepath.FromSlash(m.file)): filepath.Join(dir, "changed.go"),
		filepath.Join(pkg, "planted_fault.go"):          filepath.Join(dir, "fault.go"),
	}})
	if err != nil {
		return fail(err)
	}
	fault := fmt.Appendf(nil, plantedError, path.Base(m.pkg.dir))
	for file, content := range map[string][]byte{"changed.go": m.source, "fault.go": fault, "overlay.json": overlay} {
		if err := os.WriteFile(filepath.Join(dir, file), content, 0o600); err != nil {
			return fail(err)
		}
	}
	// Built first and apart, so that a build that fails is never taken for a test that fails. vet would refuse some
	// faults the compiler takes.
	binary := filepath.Join(dir, "tests")
	out, status, _, err := execute(root, nil, 3*time.Minute, "go", "test", "-c", "-vet=off",
		"-overlay", filepath.Join(dir, "overlay.json"), "-o", binary, "./"+m.pkg.dir)
	if err != nil {
		return fail(err)
	}
	if status != 0 {
		return judgeBuild(filepath.Join(dir, "changed.go"), out)
	}
	out, status, hung, err := execute(pkg, nil, limit+5*time.Second,
		binary, "-test.v", "-test.failfast", "-test.timeout", limit.String())
	if err != nil {
		return fail(err)
	}
	return judgeGo(out, status, hung)
}

// judgeBuild: the compiler names a line of the changed file it refuses, by the path the overlay gave it. Any other
// failure, such as no space left or a toolchain that cannot be had, says nothing of the mutation.
func judgeBuild(changed, out string) result {
	refusal := regexp.MustCompile(`(?m)^` + regexp.QuoteMeta(changed) + `:\d+:\d+: .*$`)
	if line := refusal.FindString(out); line != "" {
		return result{uncompiled, line}
	}
	return result{broken, "the build failed: " + tail(out, 5)}
}

var failedTest = regexp.MustCompile(`(?m)^\s*--- FAIL: (\S+)`)

// judgeGo: caught only when a test says that it failed, as it also does when the code panics, or when the tests ran
// out of time.
func judgeGo(out string, status int, hung bool) result {
	if hung || strings.Contains(out, "panic: test timed out after ") {
		return result{caught, "the tests hung"}
	}
	if test := failedTest.FindStringSubmatch(out); test != nil && status != 0 {
		return result{caught, test[1]}
	}
	if status == 0 && strings.HasSuffix(strings.TrimSpace(out), "PASS") && strings.Contains(out, "--- PASS: ") {
		return result{survived, "every test passed"}
	}
	return result{broken, fmt.Sprintf("status %d and no test failed: %s", status, tail(out, 5))}
}
