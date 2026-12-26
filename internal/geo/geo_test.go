package geo

import (
	"bytes"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"
)

// serve is a source folder: each path of files is a list, any other is 404.
func serve(t *testing.T, files map[string]string) string {
	t.Helper()
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		content, ok := files[strings.TrimPrefix(r.URL.Path, "/")]
		if !ok {
			http.NotFound(w, r)
			return
		}
		fmt.Fprint(w, content)
	}))
	t.Cleanup(server.Close)
	return server.URL + "/"
}

func write(t *testing.T, path, content string) {
	t.Helper()
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
}

func read(t *testing.T, path string) string {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return string(data)
}

func folder(t *testing.T, dir string) []string {
	t.Helper()
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	var out []string
	for _, e := range entries {
		out = append(out, e.Name())
	}
	return out
}

func reason(err error) string {
	var r *Refused
	if errors.As(err, &r) {
		return r.Reason
	}
	return "not refused: " + fmt.Sprint(err)
}

func TestParseNet(t *testing.T) {
	good := map[string]string{
		"1.2.3.4":         "1.2.3.4/32",
		"1.2.3.4/32":      "1.2.3.4/32",
		"1.2.3.77/24":     "1.2.3.0/24",
		"203.0.114.0/24":  "203.0.114.0/24",
		"0.0.0.0/0":       "0.0.0.0/0",
		"255.255.255.255": "255.255.255.255/32",
	}
	for text, want := range good {
		n, ok := parseNet(text, false)
		if !ok || n.String() != want {
			t.Errorf("parseNet(%q) = %v, %v; want %s", text, n, ok, want)
		}
	}
	bad := []string{
		"", "hello", "1.2.3", "1.2.3.4.5", "256.1.1.1", "1.2.3.4/33", "1.2.3.4/", "1.2.3.4/-1", "1.2.3.4/024",
		"1.2.3.4/2x", "1.2.3.4/24/1", "01.2.3.4", "1.2.3.4 ", " 1.2.3.4", "1.2.3.4/255.255.255.0", "::1", "2001:db8::/32",
		"::ffff:1.2.3.4", "fe80::1%eth0", "1.2.3.4,5.6.7.8", "0x1.2.3.4", "1.2.3.4\x00",
	}
	for _, text := range bad {
		if n, ok := parseNet(text, false); ok {
			t.Errorf("parseNet(%q) = %v; want it refused", text, n)
		}
	}
	if _, ok := parseNet("1.2.3.77/24", true); ok {
		t.Error("a strict range with host bits set must be refused")
	}
	if _, ok := parseNet("1.2.3.0/24", true); !ok {
		t.Error("a strict range without host bits must pass")
	}
}

func TestBlockable(t *testing.T) {
	want := map[string]bool{
		"8.8.8.0/24":       true,
		"37.1.0.0/24":      true,
		"203.0.114.0/24":   true,
		"185.143.232.0/22": true,
		"10.0.0.0/8":       false,
		"10.1.2.0/24":      false,
		"172.16.0.0/12":    false,
		"172.32.0.0/16":    true,
		"192.168.1.0/24":   false,
		"127.0.0.0/8":      false,
		"169.254.1.0/24":   false,
		"100.64.0.0/10":    false,
		"198.18.0.0/15":    false,
		"203.0.113.0/24":   false,
		"224.0.0.0/24":     false,
		"240.0.0.0/8":      false,
		"0.0.0.0/8":        false,
		"0.0.0.0/4":        false, // shorter than /8
		"64.0.0.0/7":       false,
		"8.8.8.8/32":       true,
	}
	for text, ok := range want {
		n, parsed := parseNet(text, false)
		if !parsed {
			t.Fatalf("%s does not parse", text)
		}
		if got := Blockable(n); got != ok {
			t.Errorf("Blockable(%s) = %v; want %v", text, got, ok)
		}
	}
}

func TestEntry(t *testing.T) {
	n, err := Entry("203.0.114.77/24")
	if err != nil || n.String() != "203.0.114.0/24" {
		t.Errorf("Entry = %v, %v", n, err)
	}
	if n, err := Entry("8.8.8.8"); err != nil || n.String() != "8.8.8.8/32" {
		t.Errorf("Entry of an address = %v, %v", n, err)
	}
	for text, why := range map[string]string{
		"hello":      "not an IPv4 address or range",
		"1.2.3.4/33": "not an IPv4 address or range",
		"64.0.0.0/7": "a range larger than /8 would block too much",
		"10.0.0.1":   "a private or special address never goes out to the internet, so it needs no block",
		"224.0.0.1":  "a private or special address never goes out to the internet, so it needs no block",
	} {
		if _, err := Entry(text); reason(err) != why {
			t.Errorf("Entry(%q): %s; want %s", text, reason(err), why)
		}
	}
}

func TestCollapse(t *testing.T) {
	parse := func(texts ...string) []Net {
		var out []Net
		for _, text := range texts {
			n, ok := parseNet(text, false)
			if !ok {
				t.Fatal(text)
			}
			out = append(out, n)
		}
		return out
	}
	cases := []struct {
		in   []string
		want string
	}{
		{[]string{"37.1.1.0/24", "37.1.0.0/24"}, "37.1.0.0/23"},
		{[]string{"37.1.0.0/16", "37.1.5.0/24", "37.1.0.0/24"}, "37.1.0.0/16"},
		// Neighbours that are not siblings stay two ranges.
		{[]string{"37.1.1.0/24", "37.1.2.0/24"}, "37.1.1.0/24 37.1.2.0/24"},
		{[]string{"37.1.0.0/24", "37.1.0.128/25", "37.1.0.0/25"}, "37.1.0.0/24"},
		{[]string{"37.1.0.0/25", "37.1.0.128/25", "37.1.1.0/24"}, "37.1.0.0/23"},
		{[]string{"9.0.0.0/8", "8.0.0.0/8"}, "8.0.0.0/7"},
		{[]string{"5.5.5.5", "5.5.5.5/32"}, "5.5.5.5/32"},
		{[]string{"0.0.0.0/1", "128.0.0.0/1"}, "0.0.0.0/0"},
		{[]string{"37.2.0.0/24", "37.1.0.0/24"}, "37.1.0.0/24 37.2.0.0/24"},
		{nil, ""},
	}
	for _, c := range cases {
		got := strings.Join(netLines(collapse(parse(c.in...))), " ")
		if got != c.want {
			t.Errorf("collapse(%v) = %q; want %q", c.in, got, c.want)
		}
	}
}

func TestParseRanges(t *testing.T) {
	text := "# a comment\n\n2001:db8::/32\n10.0.0.0/8\n  37.1.0.0/24  \r\n37.1.1.0/24\n224.0.0.0/24\n"
	got, err := ParseRanges(text, "list")
	if err != nil {
		t.Fatal(err)
	}
	if strings.Join(netLines(got), " ") != "37.1.0.0/24 37.1.1.0/24" {
		t.Errorf("ParseRanges = %v", netLines(got))
	}

	// One bad line in a hundred is a header and passes; two refuse the list.
	var list strings.Builder
	for i := 0; i < 99; i++ {
		fmt.Fprintf(&list, "37.1.%d.0/24\n", i)
	}
	if _, err := ParseRanges(list.String()+"ip,country\n", "list"); err != nil {
		t.Errorf("a header line must pass: %v", err)
	}
	why := reason(func() error { _, err := ParseRanges(list.String()+"ip,country\nnot a range\n", "list.txt"); return err }())
	if why != "list.txt: 2 of its 101 lines are not address ranges" {
		t.Errorf("reason = %q", why)
	}
	for _, bad := range []string{"<html>\n<body>404</body>\n</html>\n", "1.2.3.4/99\n", "1.2.3\n", "01.2.3.4/24\n", "37.1.0.0/255.255.255.0\n"} {
		if _, err := ParseRanges(bad, "x"); !isRefused(err) {
			t.Errorf("%q must refuse the list: %v", bad, err)
		}
	}
	// An empty list, or one of comments only, is no refusal here: Fetch refuses it for having no range.
	if got, err := ParseRanges("# nothing\n", "x"); err != nil || len(got) != 0 {
		t.Errorf("comments only: %v, %v", got, err)
	}
}

func TestCleanName(t *testing.T) {
	good := map[string]string{
		"Example.COM":                    "example.com",
		"  example.com.  ":               "example.com",
		"a.b.c.d.example.org":            "a.b.c.d.example.org",
		"xn--80ak6aa92e.com":             "xn--80ak6aa92e.com",
		"_dmarc.example.com":             "_dmarc.example.com",
		"1.example.com":                  "1.example.com",
		"a-b.example.com":                "a-b.example.com",
		strings.Repeat("a", 63) + ".com": strings.Repeat("a", 63) + ".com",
	}
	for text, want := range good {
		if got, ok := CleanName(text); !ok || got != want {
			t.Errorf("CleanName(%q) = %q, %v; want %q", text, got, ok, want)
		}
	}
	bad := []string{
		"", "com", ".", "example", "example..com", ".example.com", "-a.example.com", "a-.example.com",
		"example.-com", "example.com-", "a b.com", "exa$mple.com", "example.com/path", "example.c_m", "a._b.com",
		strings.Repeat("a", 64) + ".com", strings.Repeat("a.", 127) + "com", "пример.рф", "*.example.com", "a@b.com",
		"1.2.3.4:80",
	}
	for _, text := range bad {
		if got, ok := CleanName(text); ok {
			t.Errorf("CleanName(%q) = %q; want it refused", text, got)
		}
	}
}

func TestParseNames(t *testing.T) {
	text := "# comment\ndomain:Ads.Example\nkeyword:adserver\nregexp:^a\\.b$\ndomain:attr.example@cn\n\nplain.example\n"
	got, err := ParseNames(text, "ads")
	if err != nil {
		t.Fatal(err)
	}
	if !got["ads.example"] || !got["attr.example"] || len(got) != 2 {
		t.Errorf("ParseNames = %v", sortedNames(got))
	}

	var list strings.Builder
	for i := 0; i < 99; i++ {
		fmt.Fprintf(&list, "domain:site%d.example\n", i)
	}
	if _, err := ParseNames(list.String()+"domain:not a name\n", "ads"); err != nil {
		t.Errorf("one bad name in a hundred must pass: %v", err)
	}
	why := reason(func() error {
		_, err := ParseNames(list.String()+"domain:not a name\ndomain:-bad-.example\n", "ads.txt")
		return err
	}())
	if why != "ads.txt: 2 of its 101 lines are not names" {
		t.Errorf("reason = %q", why)
	}
	if _, err := ParseNames("domain:\ndomain:x\nfull:..\n", "x"); !isRefused(err) {
		t.Errorf("a list of malformed names must be refused: %v", err)
	}
}

func fetchOptions(dir, source, country string) FetchOptions {
	return FetchOptions{Source: source, Country: country, Out: filepath.Join(dir, country+".v4")}
}

func TestFetchWritesTheMergedList(t *testing.T) {
	source := serve(t, map[string]string{
		"text/ir.txt":         "# Iran\n2001:db8::/32\n10.0.0.0/8\n37.1.1.0/24\n37.1.0.0/24\n",
		"text/arvancloud.txt": "185.143.232.0/22\n",
	})
	dir := t.TempDir()
	o := fetchOptions(dir, source, "ir")
	var out, errs bytes.Buffer
	if err := Fetch(o, &out, &errs); err != nil {
		t.Fatal(err)
	}
	if got := read(t, o.Out); got != "37.1.0.0/23\n185.143.232.0/22\n" {
		t.Errorf("list = %q", got)
	}
	if out.String() != "ranges=2 addresses=1536\n" {
		t.Errorf("output = %q", out.String())
	}
	for _, name := range []string{"derakcloud.txt", "iranserver.txt", "parspack.txt"} {
		if !strings.Contains(errs.String(), "note: text/"+name+" was not downloaded: ") {
			t.Errorf("no note for %s in %q", name, errs.String())
		}
	}
	if got := folder(t, dir); len(got) != 1 {
		t.Errorf("the folder holds %v, want the list alone", got)
	}
	if runtime.GOOS != "windows" {
		info, err := os.Stat(o.Out)
		if err != nil || info.Mode().Perm() != 0o600 {
			t.Errorf("mode = %v, %v; want 0600", info.Mode(), err)
		}
	}
	// A country with no CDN lists asks for none.
	other := serve(t, map[string]string{"text/af.txt": "46.1.0.0/24\n"})
	errs.Reset()
	if err := Fetch(fetchOptions(dir, other, "af"), &out, &errs); err != nil || errs.Len() != 0 {
		t.Errorf("af: %v, %q", err, errs.String())
	}
}

func TestFetchReadsAFileSource(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("the manager runs on Linux")
	}
	src := t.TempDir()
	if err := os.MkdirAll(filepath.Join(src, "text"), 0o755); err != nil {
		t.Fatal(err)
	}
	write(t, filepath.Join(src, "text", "ru.txt"), "46.2.0.0/24\n")
	dir := t.TempDir()
	o := fetchOptions(dir, "file://"+src+"/", "ru")
	if err := Fetch(o, &bytes.Buffer{}, &bytes.Buffer{}); err != nil {
		t.Fatal(err)
	}
	if got := read(t, o.Out); got != "46.2.0.0/24\n" {
		t.Errorf("list = %q", got)
	}
}

// A refused or failed fetch leaves the last list byte for byte, and nothing else in the folder.
func TestFetchKeepsTheLastListWhenItFails(t *testing.T) {
	last := "37.9.0.0/24\n37.9.2.0/24\n37.9.4.0/24\n37.9.6.0/24\n"
	var big strings.Builder
	for big.Len() <= maxBytes {
		big.WriteString("37.1.0.0/24\n")
	}
	truncated := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Length", "100000")
		fmt.Fprint(w, "37.1.0.0/24\n37.1.2.0/24\n")
		w.(http.Flusher).Flush()
		panic(http.ErrAbortHandler)
	}))
	defer truncated.Close()
	unreachable := httptest.NewServer(http.NotFoundHandler())
	gone := unreachable.URL + "/"

	cases := []struct {
		name   string
		source string
		why    string // part of the reason
	}{
		{"the server answers 500", serve500(t), "could not download text/ir.txt: HTTP 500"},
		{"the file is not there", serve(t, map[string]string{}), "could not download text/ir.txt: HTTP 404"},
		{"the server is gone", gone, "could not download text/ir.txt: "},
		{"the download stops half way", truncated.URL + "/", "could not download text/ir.txt: "},
		{"the list is larger than allowed", serve(t, map[string]string{"text/ir.txt": big.String()}), "text/ir.txt is larger than 5242880 bytes"},
		{"the list is not ASCII", serve(t, map[string]string{"text/ir.txt": "37.1.0.0/24\n\xd8\xa7\n"}), "is not a plain list of addresses"},
		{"the list is a web page", serve(t, map[string]string{"text/ir.txt": "<html>\n<body>\nOops\n</body>\n</html>\n"}), "text/ir.txt: 5 of its 5 lines are not address ranges"},
		{"the list has no range", serve(t, map[string]string{"text/ir.txt": "# nothing\n10.0.0.0/8\n2001:db8::/32\n"}), "the list of IR has no address range"},
		{"the list shrank to less than half", serve(t, map[string]string{"text/ir.txt": "37.1.0.0/24\n"}), "the new list has 1 ranges, less than half of the 4 of the last one"},
		{"a list of a CDN is a web page", serve(t, map[string]string{"text/ir.txt": last, "text/parspack.txt": "<html>\n"}), "text/parspack.txt: 1 of its 1 lines are not address ranges"},
	}
	// Only now, with every other server started: its port could be given to one of them.
	unreachable.Close()
	for _, c := range cases {
		dir := t.TempDir()
		o := fetchOptions(dir, c.source, "ir")
		write(t, o.Out, last)
		var out bytes.Buffer
		err := Fetch(o, &out, &bytes.Buffer{})
		if err == nil {
			t.Errorf("%s: no error", c.name)
			continue
		}
		if !isRefused(err) || !strings.Contains(reason(err), c.why) {
			t.Errorf("%s: %q, want %q", c.name, reason(err), c.why)
		}
		if out.Len() != 0 {
			t.Errorf("%s: printed %q", c.name, out.String())
		}
		if got := read(t, o.Out); got != last {
			t.Errorf("%s: the last list changed to %q", c.name, got)
		}
		if got := folder(t, dir); len(got) != 1 {
			t.Errorf("%s: the folder holds %v", c.name, got)
		}
	}
}

func serve500(t *testing.T) string {
	t.Helper()
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Error(w, "broken", http.StatusInternalServerError)
	}))
	t.Cleanup(server.Close)
	return server.URL + "/"
}

func TestFetchDoesNotWriteWhenTheLastListCannotBeRead(t *testing.T) {
	source := serve(t, map[string]string{"text/ir.txt": "37.1.0.0/24\n"})
	// A last list that is damaged, and one that is not a file at all: neither is replaced, and no list is made.
	dir := t.TempDir()
	o := fetchOptions(dir, source, "ir")
	write(t, o.Out, "37.9.0.0/24\nthe disk lost the rest\n")
	err := Fetch(o, &bytes.Buffer{}, &bytes.Buffer{})
	if err == nil || isRefused(err) {
		t.Errorf("a damaged list: %v", err)
	}
	if got := read(t, o.Out); got != "37.9.0.0/24\nthe disk lost the rest\n" {
		t.Errorf("the damaged list was changed: %q", got)
	}
	if got := folder(t, dir); len(got) != 1 {
		t.Errorf("the folder holds %v", got)
	}

	dir = t.TempDir()
	o = fetchOptions(dir, source, "ir")
	if err := os.Mkdir(o.Out, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := Fetch(o, &bytes.Buffer{}, &bytes.Buffer{}); err == nil {
		t.Error("a list that cannot be read as a file must not be replaced")
	}
	if info, err := os.Stat(o.Out); err != nil || !info.IsDir() {
		t.Errorf("the list was replaced: %v", err)
	}
}

func TestFetchRefusesABadCountry(t *testing.T) {
	for _, code := range []string{"", "i", "irn", "IR", "i1", "../", "i/"} {
		err := Fetch(FetchOptions{Source: "http://127.0.0.1:1/", Country: code, Out: filepath.Join(t.TempDir(), "x")}, &bytes.Buffer{}, &bytes.Buffer{})
		if !isRefused(err) || !strings.HasSuffix(reason(err), "is not a two-letter country code") {
			t.Errorf("country %q: %v", code, err)
		}
	}
}

func TestMerge(t *testing.T) {
	dir := t.TempDir()
	a := filepath.Join(dir, "a.v4")
	b := filepath.Join(dir, "b.v4")
	out := filepath.Join(dir, "blocked.v4")
	write(t, a, "37.1.0.0/24\n")
	write(t, b, "37.1.1.0/24\n99.1.0.0/16\n")
	var stdout bytes.Buffer
	if err := Merge(MergeOptions{Out: out, Lists: []string{a, b}, Extra: "1.2.3.4 10.0.0.1 224.0.0.0/24 99.1.5.0/24"}, &stdout); err != nil {
		t.Fatal(err)
	}
	if got := read(t, out); got != "1.2.3.4/32\n37.1.0.0/23\n99.1.0.0/16\n" || stdout.String() != "ranges=3\n" {
		t.Errorf("merged = %q, printed %q", got, stdout.String())
	}

	// Nothing left: the file goes, and its absence is not an error.
	stdout.Reset()
	if err := Merge(MergeOptions{Out: out, Extra: "10.0.0.1"}, &stdout); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(out); !os.IsNotExist(err) || stdout.String() != "ranges=0\n" {
		t.Errorf("the file stays (%v) or printed %q", err, stdout.String())
	}
	if err := Merge(MergeOptions{Out: out}, &stdout); err != nil {
		t.Errorf("nothing to merge, nothing to remove: %v", err)
	}

	// A bad extra entry, or a damaged list, writes nothing and removes nothing.
	write(t, out, "37.7.0.0/24\n")
	for _, o := range []MergeOptions{
		{Out: out, Lists: []string{a}, Extra: "not-an-address"},
		{Out: out, Lists: []string{a, filepath.Join(dir, "bad.v4")}},
	} {
		write(t, filepath.Join(dir, "bad.v4"), "37.1.0.0/24\ngarbage\n")
		if err := Merge(o, &stdout); err == nil {
			t.Errorf("%+v: no error", o)
		}
		if got := read(t, out); got != "37.7.0.0/24\n" {
			t.Errorf("%+v: the list changed to %q", o, got)
		}
	}
}

func TestRoutes(t *testing.T) {
	dir := t.TempDir()
	a := filepath.Join(dir, "ir.v4")
	b := filepath.Join(dir, "af.v4")
	out := filepath.Join(dir, "routes")
	write(t, a, "37.1.0.0/24\n37.2.0.0/16\n")
	write(t, b, "37.2.0.0/16\n90.1.0.0/24\n")
	var stdout bytes.Buffer
	// A /16 costs 163: the budget takes it, and no /24 (167) after it.
	if err := Routes(RoutesOptions{Lists: []string{a, b}, Out: out, Android: "yes", Budget: 163}, &stdout); err != nil {
		t.Fatal(err)
	}
	if got := read(t, out); got != "# darban-direct 1 android=yes\npush \"route 37.2.0.0 255.255.0.0 net_gateway\"\n" {
		t.Errorf("routes = %q", got)
	}
	want := fmt.Sprintf("list=%s ranges=2 sent=1 share=99.6\nlist=%s ranges=2 sent=0 share=0.0\nroutes=1\n", a, b)
	if stdout.String() != want {
		t.Errorf("printed %q, want %q", stdout.String(), want)
	}

	stdout.Reset()
	if err := Routes(RoutesOptions{Lists: []string{a, b}, Out: out, Android: "no", Budget: 100000}, &stdout); err != nil {
		t.Fatal(err)
	}
	lines := strings.Split(strings.TrimSpace(read(t, out)), "\n")
	if len(lines) != 4 || lines[0] != "# darban-direct 1 android=no" || lines[1] != `push "route 37.2.0.0 255.255.0.0 net_gateway"` ||
		lines[2] != `push "route 37.1.0.0 255.255.255.0 net_gateway"` || lines[3] != `push "route 90.1.0.0 255.255.255.0 net_gateway"` {
		t.Errorf("routes = %q", lines)
	}
	if !strings.HasSuffix(stdout.String(), "routes=3\n") {
		t.Errorf("printed %q", stdout.String())
	}
	if runtime.GOOS != "windows" {
		if info, err := os.Stat(out); err != nil || info.Mode().Perm() != 0o644 {
			t.Errorf("mode = %v, %v; want 0644", info.Mode(), err)
		}
	}

	// Empty lists are refused, and a damaged one is not read as empty.
	write(t, a, "")
	write(t, b, "")
	if err := Routes(RoutesOptions{Lists: []string{a, b}, Out: out, Android: "yes", Budget: 1000}, &stdout); reason(err) != "the lists are empty" {
		t.Errorf("empty lists: %v", err)
	}
	write(t, b, "oops\n")
	if err := Routes(RoutesOptions{Lists: []string{a, b}, Out: out, Android: "yes", Budget: 1000}, &stdout); err == nil || isRefused(err) {
		t.Errorf("a damaged list: %v", err)
	}
}

func TestNames(t *testing.T) {
	source := serve(t, map[string]string{
		"ads.txt":     "domain:ads.example\ndomain:tracker.example\nkeyword:adserver\n",
		"malware.txt": "domain:bad.example\nfull:Ads.Example\n",
		"broken.txt":  "domain:<html>\ndomain:</html>\n",
		"empty.txt":   "keyword:only\n",
		"small.txt":   "domain:a.example\n",
	})
	dir := t.TempDir()
	out := filepath.Join(dir, "names.txt")
	var stdout bytes.Buffer
	if err := Names(NamesOptions{Source: source, Files: []string{"ads.txt", "malware.txt"}, Out: out}, &stdout); err != nil {
		t.Fatal(err)
	}
	if got := read(t, out); got != "ads.example\nbad.example\ntracker.example\n" || stdout.String() != "names=3\n" {
		t.Errorf("names = %q, printed %q", got, stdout.String())
	}
	last := read(t, out)
	for file, why := range map[string]string{
		"broken.txt":  "broken.txt: 2 of its 2 lines are not names",
		"empty.txt":   "the list has no name",
		"small.txt":   "the new list has 1 names, less than half of the 3 of the last one",
		"missing.txt": "could not download missing.txt: HTTP 404",
	} {
		stdout.Reset()
		err := Names(NamesOptions{Source: source, Files: []string{file}, Out: out}, &stdout)
		if reason(err) != why {
			t.Errorf("%s: %q, want %q", file, reason(err), why)
		}
		if got := read(t, out); got != last || stdout.Len() != 0 {
			t.Errorf("%s: the list is %q, printed %q", file, got, stdout.String())
		}
	}
	// A last list that cannot be read is not written over.
	if err := os.Remove(out); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(out, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := Names(NamesOptions{Source: source, Files: []string{"ads.txt"}, Out: out}, &stdout); err == nil {
		t.Error("a list that cannot be read must not be replaced")
	}
}

func TestRPZ(t *testing.T) {
	dir := t.TempDir()
	list := filepath.Join(dir, "names-ads.txt")
	zone := filepath.Join(dir, "darban.rpz")
	write(t, list, "ads.example\nbad.example\nok.bad.example\nnot.bad.example\n")
	now := time.Unix(1700000000, 0)
	var stdout bytes.Buffer
	err := RPZ(RPZOptions{Lists: []string{list}, Block: "Extra.example not_a_name! -x.example", Allow: "bad.example Mine.example", Out: zone, Now: now}, &stdout)
	if err != nil {
		t.Fatal(err)
	}
	want := strings.Join([]string{
		"$ORIGIN darban.rpz.",
		"$TTL 300",
		"@ IN SOA localhost. root.localhost. 1700000000 3600 600 86400 300",
		"@ IN NS localhost.",
		"bad.example CNAME rpz-passthru.",
		"*.bad.example CNAME rpz-passthru.",
		"mine.example CNAME rpz-passthru.",
		"*.mine.example CNAME rpz-passthru.",
		"ads.example CNAME .",
		"*.ads.example CNAME .",
		"extra.example CNAME .",
		"*.extra.example CNAME .",
		"",
	}, "\n")
	if got := read(t, zone); got != want || stdout.String() != "blocked=2 allowed=2\n" {
		t.Errorf("zone = %q, printed %q", got, stdout.String())
	}
	// A list that cannot be read is never written as an empty zone.
	if err := os.Mkdir(filepath.Join(dir, "dir"), 0o700); err != nil {
		t.Fatal(err)
	}
	before := read(t, zone)
	if err := RPZ(RPZOptions{Lists: []string{filepath.Join(dir, "dir")}, Out: zone, Now: now}, &stdout); err == nil {
		t.Error("a list that cannot be read must stop the zone")
	}
	if read(t, zone) != before {
		t.Error("the zone was changed")
	}
}

func TestRun(t *testing.T) {
	dir := t.TempDir()
	run := func(args ...string) (int, string, string) {
		var out, errs bytes.Buffer
		status := Run(args, &out, &errs)
		return status, out.String(), errs.String()
	}
	if status, out, errs := run("entry", "203.0.114.9/24"); status != 0 || out != "203.0.114.0/24\n" || errs != "" {
		t.Errorf("entry: %d %q %q", status, out, errs)
	}
	if status, out, errs := run("entry", "10.1.1.1"); status != 2 || out != "" ||
		errs != "a private or special address never goes out to the internet, so it needs no block\n" {
		t.Errorf("entry refused: %d %q %q", status, out, errs)
	}
	if status, out, errs := run("name", "Example.COM."); status != 0 || out != "example.com\n" || errs != "" {
		t.Errorf("name: %d %q %q", status, out, errs)
	}
	if status, _, errs := run("name", "example"); status != 2 || errs != "not a name, such as example.com\n" {
		t.Errorf("name refused: %d %q", status, errs)
	}

	source := serve(t, map[string]string{"text/ir.txt": "37.1.0.0/24\n"})
	list := filepath.Join(dir, "ir.v4")
	status, out, errs := run("fetch", "--source", source, "--country", "ir", "--out", list)
	if status != 0 || out != "ranges=1 addresses=256\n" || !strings.Contains(errs, "note: text/arvancloud.txt") {
		t.Errorf("fetch: %d %q %q", status, out, errs)
	}
	status, out, errs = run("fetch", "--source", source, "--country", "xx", "--out", list)
	if status != 2 || out != "" || errs != "could not download text/xx.txt: HTTP 404\n" {
		t.Errorf("fetch refused: %d %q %q", status, out, errs)
	}
	if status, out, errs := run("merge", "--out", filepath.Join(dir, "blocked.v4"), "--list", list, "--extra", ""); status != 0 || out != "ranges=1\n" || errs != "" {
		t.Errorf("merge: %d %q %q", status, out, errs)
	}
	status, _, errs = run("merge", "--out", filepath.Join(dir, "blocked.v4"), "--extra", "nope")
	if status != 1 || !strings.HasPrefix(errs, "ERROR: ") {
		t.Errorf("merge with a bad extra: %d %q", status, errs)
	}

	for _, args := range [][]string{
		nil, {"bogus"}, {"fetch"}, {"fetch", "--source", source}, {"merge"}, {"entry"}, {"entry", "1.2.3.4", "5.6.7.8"},
		{"routes", "--list", list, "--out", "x", "--android", "maybe", "--budget", "5"},
		{"routes", "--list", list, "--out", "x", "--android", "yes"}, {"routes", "--list", list, "--out", "x", "--android", "yes", "--budget", "x"},
		{"names", "--source", source, "--out", "x"}, {"abroad", "--source", source}, {"name"}, {"rpz"}, {"merge", "--nope", "x"},
		{"merge", "--out", "x", "stray"},
	} {
		if status, out, errs := run(args...); status != 2 || out != "" || !strings.HasPrefix(errs, "Usage:") {
			t.Errorf("%v: %d %q %q", args, status, out, errs)
		}
	}
}
