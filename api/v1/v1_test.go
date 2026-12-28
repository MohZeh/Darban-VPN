package v1

import (
	"bufio"
	"bytes"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"regexp"
	"strings"
	"testing"

	"github.com/MohZeh/Darban-VPN/v2/internal/auth"
	"github.com/MohZeh/Darban-VPN/v2/internal/clijson"
	"github.com/MohZeh/Darban-VPN/v2/internal/identity"
	"github.com/MohZeh/Darban-VPN/v2/internal/mgmt"
	"github.com/MohZeh/Darban-VPN/v2/internal/strictjson"
	"github.com/MohZeh/Darban-VPN/v2/internal/users"
)

// The verbs of the contract are exactly those of the one policy table: a verb without a policy entry, or a policy
// verb without types, fails here (B4-09).
func TestVerbsAreThoseOfThePolicy(t *testing.T) {
	if got, want := strings.Join(Verbs(), " "), strings.Join(identity.Verbs(), " "); got != want {
		t.Errorf("api/v1 has\n%s\nthe policy has\n%s", got, want)
	}
	seen := map[string]bool{}
	for _, v := range verbs {
		if seen[v.Name] {
			t.Errorf("%s is listed twice", v.Name)
		}
		seen[v.Name] = true
		if !validArea(v.Area) {
			t.Errorf("%s: no area %q", v.Name, v.Area)
		}
		if _, ok := ErrorByCode(v.NotFoundCode()); !ok {
			t.Errorf("%s: its not_found %s is not in the table", v.Name, v.NotFoundCode())
		}
	}
}

// levels is how many objects and arrays a value of the type t may have open at once.
func levels(t *testing.T, typ reflect.Type, held int) int {
	t.Helper()
	if held > strictjson.MaxDepth {
		t.Fatalf("%s holds itself", typ)
	}
	switch typ.Kind() {
	case reflect.Pointer:
		return levels(t, typ.Elem(), held)
	case reflect.Slice, reflect.Array, reflect.Map:
		if typ.Elem().Kind() == reflect.Uint8 {
			return 0
		}
		return 1 + levels(t, typ.Elem(), held+1)
	case reflect.Struct:
		most := 0
		for i := range typ.NumField() {
			most = max(most, levels(t, typ.Field(i).Type, held+1))
		}
		return 1 + most
	}
	return 0
}

// What the contract sends and answers is far from the most levels a document may have, also inside the documents that hold
// it: a request, or a kept response, which is the result of a response, in an entry, in a list, in a file.
func TestTheContractIsFarFromTheDepth(t *testing.T) {
	const around = 4
	for _, v := range verbs {
		for _, value := range []any{v.Params(), v.Result()} {
			if n := around + levels(t, reflect.TypeOf(value), 0); n >= strictjson.MaxDepth/4 {
				t.Errorf("%s: %T needs %d levels of %d", v.Name, value, n, strictjson.MaxDepth)
			}
		}
	}
}

func validArea(a Area) bool {
	for _, known := range Areas {
		if a == known {
			return true
		}
	}
	return false
}

// sameJSON says whether two documents hold the same values, with numbers compared exactly.
func sameJSON(t *testing.T, a, b []byte) bool {
	t.Helper()
	read := func(data []byte) any {
		dec := json.NewDecoder(bytes.NewReader(data))
		dec.UseNumber()
		var v any
		if err := dec.Decode(&v); err != nil {
			t.Fatalf("%s: %v", data, err)
		}
		return v
	}
	return reflect.DeepEqual(read(a), read(b))
}

// decodeExact decodes data into v as the core does, and fails unless encoding v again gives the same values: a
// field the type has and the example lacks, or a value the type cannot hold, shows there.
func decodeExact(t *testing.T, where string, data []byte, v any) {
	t.Helper()
	if err := Decode(data, v); err != nil {
		t.Errorf("%s: %v", where, err)
		return
	}
	again, err := json.Marshal(v)
	if err != nil {
		t.Fatalf("%s: %v", where, err)
	}
	if !sameJSON(t, data, again) {
		t.Errorf("%s: the example and its type differ:\n%s\n%s", where, data, again)
	}
}

func readExample(t *testing.T, path string) Example {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var e Example
	if err := Decode(data, &e); err != nil {
		t.Fatalf("%s: %v", path, err)
	}
	if err := e.Request.Validate(); err != nil {
		t.Errorf("%s: the request: %v", path, err)
	}
	if err := e.Response.Validate(); err != nil {
		t.Errorf("%s: the response: %v", path, err)
	}
	if e.Response.RequestID != e.Request.RequestID {
		t.Errorf("%s: the answer's request_id is not the request's", path)
	}
	return e
}

var realKey = regexp.MustCompile(`drbp_[A-Za-z0-9_-]`)

// Every verb has one example, every example is a verb's, and each decodes into the verb's types exactly.
func TestEveryExampleDecodesIntoItsTypes(t *testing.T) {
	files, err := filepath.Glob(filepath.Join("examples", "*.json"))
	if err != nil {
		t.Fatal(err)
	}
	found := map[string]bool{}
	for _, path := range files {
		name := strings.TrimSuffix(filepath.Base(path), ".json")
		found[name] = true
		v, ok := Lookup(name)
		if !ok {
			t.Errorf("%s is the example of no verb", path)
			continue
		}
		e := readExample(t, path)
		if e.Request.Verb != name {
			t.Errorf("%s: the request is of %s", path, e.Request.Verb)
		}
		if e.Response.Status != StatusOK {
			t.Errorf("%s: a verb's example answers ok, not %s", path, e.Response.Status)
		}
		if (e.Request.Recheck != nil) != identity.NeedsRecheck(name) {
			t.Errorf("%s: the password again is in the example exactly when the verb needs it", path)
		}
		decodeExact(t, path+": params", e.Request.Params, v.Params())
		decodeExact(t, path+": result", e.Response.Result, v.Result())
		// Root alone sends no key of a program, and no example holds one that could be real.
		if (e.Request.Program != nil) != (e.Request.Session != nil || name == "hello" || name == "auth.login" || name == "auth.setup") {
			t.Errorf("%s: the program of the example: %+v", path, e.Request.Program)
		}
		if data, err := os.ReadFile(path); err != nil || realKey.Match(data) {
			t.Errorf("%s holds the key of a program: %v", path, err)
		}
	}
	for _, name := range Verbs() {
		if !found[name] {
			t.Errorf("%s has no example in examples/%s.json", name, name)
		}
	}
}

// The examples of the frame: an answer partial, and answers failed, each with a code of the table.
func TestTheFrameExamples(t *testing.T) {
	files, err := filepath.Glob(filepath.Join("examples", "frame", "*.json"))
	if err != nil {
		t.Fatal(err)
	}
	statuses := map[Status]bool{}
	for _, path := range files {
		e := readExample(t, path)
		statuses[e.Response.Status] = true
		v, ok := Lookup(e.Request.Verb)
		if !ok {
			t.Fatalf("%s: no verb %s", path, e.Request.Verb)
		}
		decodeExact(t, path+": params", e.Request.Params, v.Params())
		if e.Response.Status == StatusPartial {
			decodeExact(t, path+": result", e.Response.Result, v.Result())
		}
	}
	if !statuses[StatusPartial] || !statuses[StatusFailed] {
		t.Errorf("examples/frame/ shows a partial and a failed answer: %v", statuses)
	}
}

// The answer follows N30-13: only ok is success, partial says what was not done, failed carries a code of the table.
func TestResponseValidate(t *testing.T) {
	result := json.RawMessage(`{}`)
	for _, c := range []struct {
		name string
		r    Response
		ok   bool
	}{
		{"ok", Response{Status: StatusOK, Result: result}, true},
		{"ok without a result", Response{Status: StatusOK}, false},
		{"ok with an error", Response{Status: StatusOK, Result: result, Error: "internal", Code: "DRB-CORE-502"}, false},
		{"ok with a partial", Response{Status: StatusOK, Result: result, Partial: []Partial{{"user", "x", "y"}}}, false},
		{"partial", Response{Status: StatusPartial, Result: result, Partial: []Partial{{"user", "x", "y"}}}, true},
		{"partial without what", Response{Status: StatusPartial, Result: result}, false},
		{"partial with an error", Response{Status: StatusPartial, Result: result, Partial: []Partial{{"user", "x", "y"}},
			Error: "internal", Code: "DRB-CORE-502"}, false},
		{"failed", Response{Status: StatusFailed, Error: "last_owner", Code: "DRB-PERS-201"}, true},
		{"failed with a result", Response{Status: StatusFailed, Result: result, Error: "last_owner", Code: "DRB-PERS-201"}, false},
		{"failed with an unknown code", Response{Status: StatusFailed, Error: "last_owner", Code: "DRB-PERS-299"}, false},
		{"failed with another code's name", Response{Status: StatusFailed, Error: "busy", Code: "DRB-PERS-201"}, false},
		{"no status", Response{Result: result}, false},
		{"success", Response{Status: "success", Result: result}, false},
	} {
		if err := c.r.Validate(); (err == nil) != c.ok {
			t.Errorf("%s: %v", c.name, err)
		}
	}
	if StatusOK.Exit() != clijson.ExitOK || StatusPartial.Exit() != clijson.ExitPartial ||
		StatusFailed.Exit() != clijson.ExitFailed || ExitUsage != clijson.ExitUsage {
		t.Error("the exit statuses are not those of the commands of darban")
	}
}

var codeForm = regexp.MustCompile(`^DRB-([A-Z]+)-([1-5])([0-9]{2})$`)
var nameForm = regexp.MustCompile(`^[a-z][a-z0-9]*(_[a-z0-9]+)*$`)

// Every code is unique and of the form DRB-<AREA>-<NNN>; a name is one code's, except not_found, which is NNN 204
// in every area and nothing else is.
func TestTheErrorTable(t *testing.T) {
	codes, names := map[string]bool{}, map[string]string{}
	notFound := map[Area]bool{}
	for _, e := range Errors {
		m := codeForm.FindStringSubmatch(e.Code)
		if m == nil {
			t.Errorf("%s: not DRB-<AREA>-<NNN>", e.Code)
			continue
		}
		if !validArea(Area(m[1])) || e.Area() != Area(m[1]) {
			t.Errorf("%s: no area %s", e.Code, m[1])
		}
		if codes[e.Code] {
			t.Errorf("%s is in the table twice", e.Code)
		}
		codes[e.Code] = true
		if !nameForm.MatchString(e.Name) || e.Meaning == "" || len(e.From) == 0 {
			t.Errorf("%s: a name, a meaning, and what it stands for", e.Code)
		}
		if (m[2]+m[3] == "204") != (e.Name == NotFound) {
			t.Errorf("%s %s: not_found is NNN 204, and 204 is not_found", e.Code, e.Name)
		}
		if e.Name == NotFound {
			notFound[e.Area()] = true
			if e.Code != NotFoundIn(e.Area()) {
				t.Errorf("%s: not %s", e.Code, NotFoundIn(e.Area()))
			}
			continue
		}
		if earlier, twice := names[e.Name]; twice {
			t.Errorf("%s is the name of %s and %s", e.Name, earlier, e.Code)
		}
		names[e.Name] = e.Code
		if got, ok := ErrorByName(e.Name); !ok || got.Code != e.Code {
			t.Errorf("ErrorByName(%s) is not %s", e.Name, e.Code)
		}
	}
	for _, a := range Areas {
		if !notFound[a] {
			t.Errorf("the area %s has no not_found", a)
		}
	}
}

// The table only grows: every code of testdata/codes.txt, the codes as they were assigned, is still in the table
// with the same name. A new code is added to the table and to that file together; a line of the file is never
// changed or removed, and a number is never used again.
func TestTheErrorTableOnlyGrows(t *testing.T) {
	f, err := os.Open(filepath.Join("testdata", "codes.txt"))
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	assigned := map[string]bool{}
	scanner := bufio.NewScanner(f)
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		code, name, ok := strings.Cut(line, " ")
		if !ok {
			t.Fatalf("testdata/codes.txt: %q is not a code and a name", line)
		}
		if assigned[code] {
			t.Errorf("testdata/codes.txt: %s twice", code)
		}
		assigned[code] = true
		e, found := ErrorByCode(code)
		if !found {
			t.Errorf("%s %s was removed from the table; a code is never removed", code, name)
		} else if e.Name != name {
			t.Errorf("%s was %s and is now %s; a code never changes", code, name, e.Name)
		}
	}
	if err := scanner.Err(); err != nil {
		t.Fatal(err)
	}
	for _, e := range Errors {
		if !assigned[e.Code] {
			t.Errorf("%s %s is not in testdata/codes.txt: add it there too", e.Code, e.Name)
		}
	}
}

// The rows nothing raises any more say so, each alone in what it stands for, and they are exactly these: a row is never
// removed, renamed or numbered again, so a retired one stays in the table and in testdata/codes.txt.
func TestTheRetiredCodes(t *testing.T) {
	retired := map[string]bool{"DRB-AUTH-305": true, "DRB-PERS-202": true, "DRB-PERS-203": true, "DRB-CRED-204": true,
		"DRB-CRED-301": true, "DRB-CRED-302": true, "DRB-AUTH-302": true}
	for _, e := range Errors {
		says := false
		for _, from := range e.From {
			says = says || strings.HasPrefix(from, "retired")
		}
		if says != retired[e.Code] || says && len(e.From) != 1 {
			t.Errorf("%s %s stands for %q; retired: %v", e.Code, e.Name, e.From, retired[e.Code])
		}
		delete(retired, e.Code)
	}
	if len(retired) != 0 {
		t.Errorf("retired codes that are not in the table: %v", retired)
	}
	for _, v := range verbs {
		if v.Area == AreaCred {
			t.Errorf("%s has the retired area %s", v.Name, v.Area)
		}
	}
}

// Every refusal the core has now stands for a code of the table (B4-09).
func TestTheRefusalsOfTheCoreAreInTheTable(t *testing.T) {
	refusals := map[string]error{
		"internal/identity.ErrUnknownVerb":       identity.ErrUnknownVerb,
		"internal/identity.ErrNotBuilt":          identity.ErrNotBuilt,
		"internal/identity.ErrForbidden":         identity.ErrForbidden,
		"internal/identity.ErrNotFound":          identity.ErrNotFound,
		"internal/identity.ErrInvalid":           identity.ErrInvalid,
		"internal/identity.ErrSelfRole":          identity.ErrSelfRole,
		"internal/identity.ErrLastOwner":         identity.ErrLastOwner,
		"internal/identity.ErrPassword":          identity.ErrPassword,
		"internal/identity.ErrRecheck":           identity.ErrRecheck,
		"internal/identity.ErrConflict":          identity.ErrConflict,
		"internal/identity.ErrRestore":           identity.ErrRestore,
		"internal/identity.ErrProgramRefused":    identity.ErrProgramRefused,
		"internal/identity.ErrProgramNotAllowed": identity.ErrProgramNotAllowed,
		"internal/auth.ErrSignIn":                auth.ErrSignIn,
		"internal/auth.ErrTOTPRequired":          auth.ErrTOTPRequired,
		"internal/auth.ErrSetup":                 auth.ErrSetup,
		"internal/auth.ErrSession":               auth.ErrSession,
		"internal/auth.ErrBanned":                auth.ErrBanned,
		"internal/auth.ErrSlowDown":              auth.ErrSlowDown,
		"internal/users.ErrInUse":                users.ErrInUse,
		"internal/users.ErrNoStore":              users.ErrNoStore,
		"internal/users.ErrNotServable":          users.ErrNotServable,
		"internal/users.ErrEnded":                users.ErrEnded,
		"internal/users.ErrUsedUp":               users.ErrUsedUp,
		"internal/users.ErrReferenceUsed":        users.ErrReferenceUsed,
		"internal/users.ErrUserLimit":            users.ErrUserLimit,
		"internal/users.ErrUnread":               users.ErrUnread,
		"internal/mgmt.ErrBusy":                  mgmt.ErrBusy,
		"internal/mgmt.ErrNoInterface":           mgmt.ErrNoInterface,
		"internal/mgmt.ErrTimeout":               mgmt.ErrTimeout,
	}
	stands := map[string][]string{}
	for _, e := range Errors {
		for _, from := range e.From {
			stands[from] = append(stands[from], e.Code)
		}
	}
	for name, err := range refusals {
		if err == nil {
			t.Errorf("%s is nil", name)
		}
		codes := stands[name]
		if len(codes) == 0 {
			t.Errorf("%s stands for no code of the table", name)
		}
		// not_found is one in each area; every other refusal is one code.
		if !errors.Is(err, identity.ErrNotFound) && len(codes) != 1 {
			t.Errorf("%s stands for %v, not one code", name, codes)
		}
	}
	// The statuses of the commands of darban (lib/darban/paths.sh), and the two refusals of #198 and #199.
	for _, from := range []string{"ACT_INVALID (40)", "ACT_CONFLICT (41)", "ACT_NOT_FOUND (42)", "ACT_UNAVAILABLE (44)",
		"ACT_LIMIT (47)", "ACT_REFERENCE (48)",
		"restore_format_refused (#198)", "merge-check: a clash record (#199)"} {
		n := 0
		for _, e := range Errors {
			for _, f := range e.From {
				if strings.Contains(f, from) {
					n++
				}
			}
		}
		if n == 0 {
			t.Errorf("%s stands for no code of the table", from)
		}
	}
}

// fieldsNamed walks a type and its fields, and returns the JSON names that fold to name.
func fieldsNamed(typ reflect.Type, name string, seen map[reflect.Type]bool) []string {
	for typ.Kind() == reflect.Pointer || typ.Kind() == reflect.Slice || typ.Kind() == reflect.Array || typ.Kind() == reflect.Map {
		typ = typ.Elem()
	}
	if typ.Kind() != reflect.Struct || seen[typ] {
		return nil
	}
	seen[typ] = true
	var found []string
	for i := 0; i < typ.NumField(); i++ {
		f := typ.Field(i)
		tag, _, _ := strings.Cut(f.Tag.Get("json"), ",")
		if tag == "" {
			tag = f.Name
		}
		if strings.EqualFold(tag, name) || strings.EqualFold(f.Name, name) {
			found = append(found, typ.Name()+"."+f.Name)
		}
		found = append(found, fieldsNamed(f.Type, name, seen)...)
	}
	return found
}

// No request of the contract can say that the password was checked again: identity.Request.Rechecked is set only
// by internal/auth (B4-09). No request type has such a field, and a body that names it, in any letter case, is
// refused as an unknown key, in the frame and in every verb's params.
func TestNoRequestSetsRechecked(t *testing.T) {
	types := []reflect.Type{reflect.TypeOf(Request{})}
	for _, v := range verbs {
		types = append(types, reflect.TypeOf(v.Params()))
	}
	for _, typ := range types {
		if found := fieldsNamed(typ, "rechecked", map[reflect.Type]bool{}); len(found) > 0 {
			t.Errorf("%v has %v", typ, found)
		}
	}
	keys := []string{"rechecked", "Rechecked", "RECHECKED", "reChecked"}
	for _, key := range keys {
		frame := []byte(`{"verb":"whoami","params":{},"` + key + `":true}`)
		if err := Decode(frame, &Request{}); !strictjson.IsRefused(err) {
			t.Errorf("the frame with %q: %v, want a refusal", key, err)
		}
	}
	for _, name := range Verbs() {
		data, err := os.ReadFile(filepath.Join("examples", name+".json"))
		if err != nil {
			t.Fatal(err)
		}
		var e Example
		if err := Decode(data, &e); err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		var params map[string]json.RawMessage
		if err := json.Unmarshal(e.Request.Params, &params); err != nil {
			t.Fatal(err)
		}
		for _, key := range keys {
			with := map[string]json.RawMessage{key: json.RawMessage("true")}
			for k, v := range params {
				with[k] = v
			}
			body, _ := json.Marshal(with)
			v, _ := Lookup(name)
			if err := Decode(body, v.Params()); !strictjson.IsRefused(err) {
				t.Errorf("%s with %q: %v, want a refusal", name, key, err)
			}
		}
	}
}

// H2: keys twice, or that differ only in case, are refused before anything is decoded, in the frame and in the
// params; and a frame is one request from one way in.
func TestDecodeRefusesCaseVariantsAndDuplicates(t *testing.T) {
	for _, doc := range []string{
		`{"verb":"whoami","Verb":"hello","params":{}}`,
		`{"VERB":"whoami","params":{}}`,
		`{"verb":"whoami","verb":"hello","params":{}}`,
		`{"verb":"whoami","params":{},"session":{"token":"t","Token":"u","channel":"vpn","address":"10.8.0.2"}}`,
		`{"verb":"whoami","params":{}} {}`,
		// No request names who asks: the way in does.
		`{"verb":"whoami","params":{},"actor":{"id":1}}`,
		`{"verb":"whoami","params":{},"actor":{"service":"x"}}`,
		`{"verb":"whoami","params":{},"actor":{}}`,
		`{"verb":"whoami","params":{},"actor":null}`,
	} {
		if err := Decode([]byte(doc), &Request{}); !strictjson.IsRefused(err) {
			t.Errorf("%s: %v, want a refusal", doc, err)
		}
	}
	for _, doc := range []string{`{"user":"a","User":"b"}`, `{"USER":"a"}`, `{"user":"a","user":"b"}`} {
		if err := Decode([]byte(doc), &UserRef{}); !strictjson.IsRefused(err) {
			t.Errorf("%s: %v, want a refusal", doc, err)
		}
	}
	for _, doc := range []string{
		`{"verb":"","params":{}}`,
		`{"verb":"whoami"}`,
		`{"verb":"whoami","params":[]}`,
		`{"verb":"whoami","params":{},"session":{"token":"t","channel":"web","address":"a"}}`,
		`{"verb":"whoami","params":{},"session":{"token":"t","channel":"","address":"a"}}`,
	} {
		if err := Decode([]byte(doc), &Request{}); err == nil {
			t.Errorf("%s was taken", doc)
		}
	}
}

// The README and the changes note are there, and the README says the rule.
func TestTheStabilityRuleIsWritten(t *testing.T) {
	readme, err := os.ReadFile("README.md")
	if err != nil {
		t.Fatal(err)
	}
	for _, words := range []string{"v2.0.0", "CHANGES.md", "never reused", "only grows"} {
		if !bytes.Contains(readme, []byte(words)) {
			t.Errorf("README.md does not say %q", words)
		}
	}
	if _, err := os.Stat("CHANGES.md"); err != nil {
		t.Error(err)
	}
}
