package caindex

import (
	"encoding/pem"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/MohZeh/Darban-VPN/v2/internal/records"
)

// compared runs a comparison and gives its records in one line each, sorted: the order of a CRL is not a test's to say.
func compared(t *testing.T, view func(*records.Writer) error) (string, error) {
	t.Helper()
	var failed error
	out := output(t, func(w *records.Writer) { failed = view(w) })
	lines := strings.Split(strings.TrimSuffix(strings.ReplaceAll(out, "\t", " "), "\n"), "\n")
	slices.Sort(lines)
	return strings.Join(lines, "; "), failed
}

// named makes a CRL of p in a file of its own.
func (p *pki) named(name string, serials ...int64) string {
	p.t.Helper()
	path := filepath.Join(p.dir, name)
	if err := os.Rename(p.crl(serials...), path); err != nil {
		p.t.Fatal(err)
	}
	return path
}

func (p *pki) caFile() {
	p.t.Helper()
	p.write("ca.crt", string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: p.ca.Raw})))
}

func TestDropped(t *testing.T) {
	ends := func(at int64) string { return time.Unix(at, 0).UTC().Format("060102150405Z") }
	p := newPKI(t)
	p.caFile()
	p.row("V", "291231235959Z", "10", "/CN=server")
	p.row("V", "291231235959Z", "11", "/CN=not-revoked-any-more")
	p.row("R", "291231235959Z", "0012", "/CN=revoked")
	p.row("E", ends(now), "13", "/CN=ended-now")
	p.row("E", ends(now+1), "14", "/CN=ends-in-a-second")
	p.row("V", "bad", "15", "/CN=no-date")
	idx := p.index()
	o := Options{PKI: p.dir, Now: now}
	check := func(what, want string, published, kept []int64) {
		t.Helper()
		o.Published, o.CRL = p.named("published.pem", published...), p.named("new.pem", kept...)
		got, err := compared(t, func(w *records.Writer) error { return Dropped(w, idx, o) })
		if err != nil || got != want {
			t.Errorf("%s: got %q, %v, want %q", what, got, err, want)
		}
	}
	check("two that revoke nothing", "compared signed", nil, nil)
	check("the same", "compared signed", []int64{0x11, 0x12}, []int64{0x12, 0x11})
	check("one more", "compared signed", []int64{0x12}, []int64{0x11, 0x12})
	check("one that is still valid", "compared signed; dropped 11", []int64{0x11, 0x12}, []int64{0x12})
	check("all", "compared signed; dropped 11; dropped 12", []int64{0x11, 0x12}, nil)
	check("one that has ended", "compared signed", []int64{0x12, 0x13}, []int64{0x12})
	check("one that ends in a second", "compared signed; dropped 14", []int64{0x12, 0x14}, []int64{0x12})
	check("one whose end cannot be read", "compared signed; dropped 15", []int64{0x15}, nil)
	check("one the database does not have", "compared signed; dropped AB", []int64{0xAB}, nil)
	check("an expired one first, then a valid one", "compared signed; dropped 11; dropped 14", []int64{0x13, 0x11, 0x13, 0x14}, nil)
}

func TestUnknown(t *testing.T) {
	ends := func(at int64) string { return time.Unix(at, 0).UTC().Format("060102150405Z") }
	p := newPKI(t)
	p.row("V", "291231235959Z", "10", "/CN=server")
	p.row("V", "291231235959Z", "11", "/CN=valid")
	p.row("R", "291231235959Z", "0012", "/CN=revoked")
	p.row("R", "bad", "13", "/CN=revoked-no-date")
	p.row("E", ends(now), "14", "/CN=ended-now")
	p.row("E", ends(now+1), "15", "/CN=ends-in-a-second")
	p.row("V", "bad", "16", "/CN=no-date")
	idx := p.index()
	check := func(what, want string, serials ...int64) {
		t.Helper()
		o := Options{Now: now, CRL: p.crl(serials...)}
		got, err := compared(t, func(w *records.Writer) error { return Unknown(w, idx, o) })
		if err != nil || got != want {
			t.Errorf("%s: got %q, %v, want %q", what, got, err, want)
		}
	}
	check("a CRL that revokes nothing", "compared signed")
	check("what the database revokes", "compared signed", 0x12, 0x13)
	check("one that is valid there", "compared signed; unknown 11", 0x12, 0x11)
	check("one that has ended", "compared signed", 0x14, 0x12)
	check("one that ends in a second", "compared signed; unknown 15", 0x15)
	check("one whose end cannot be read", "compared signed; unknown 16", 0x16)
	check("one the database does not have", "compared signed; unknown AB", 0xAB)
	check("the known and the ended first", "compared signed; unknown 11; unknown 15", 0x12, 0x11, 0x14, 0x15)

	p.write("garbage.pem", "garbage\n")
	for crl, want := range map[string]string{
		filepath.Join(p.dir, "none.pem"):    "Could not read the serials of the CRL.",
		filepath.Join(p.dir, "garbage.pem"): "Could not read the serials of the CRL.",
		p.crl(0x12, -5):                     "Malformed serial in CRL.",
	} {
		got, err := compared(t, func(w *records.Writer) error { return Unknown(w, idx, Options{Now: now, CRL: crl}) })
		if err == nil || err.Error() != want || got != "" {
			t.Errorf("%s: got %q, %v, want %q", crl, got, err, want)
		}
	}
}

func TestDroppedWithoutEvidence(t *testing.T) {
	p, other := newPKI(t), newPKI(t)
	p.caFile()
	p.row("V", "291231235959Z", "11", "/CN=a")
	idx := p.index()
	o := Options{PKI: p.dir, Now: now, CRL: p.named("new.pem")}
	garbage := filepath.Join(p.dir, "garbage.pem")
	p.write("garbage.pem", "garbage\n")
	p.write("empty.pem", "")
	for what, published := range map[string]string{
		"missing": filepath.Join(p.dir, "none.pem"), "garbage": garbage, "empty": filepath.Join(p.dir, "empty.pem"),
		"signed by another CA": other.named("other.pem", 0x11), "with a malformed serial": p.named("malformed.pem", -5),
	} {
		o.Published = published
		got, err := compared(t, func(w *records.Writer) error { return Dropped(w, idx, o) })
		if err != nil || got != "compared none" {
			t.Errorf("a published CRL that is %s: got %q, %v", what, got, err)
		}
	}
}

func TestDroppedThatCannotCompareIsAnError(t *testing.T) {
	p := newPKI(t)
	p.caFile()
	p.row("V", "291231235959Z", "11", "/CN=a")
	idx := p.index()
	published := p.named("published.pem", 0x11)
	p.write("garbage.pem", "garbage\n")
	fails := func(what string, o Options) {
		t.Helper()
		o.Now = now
		got, err := compared(t, func(w *records.Writer) error { return Dropped(w, idx, o) })
		if err == nil || got != "" {
			t.Errorf("%s: got %q, %v", what, got, err)
		}
	}
	fails("a new CRL that is missing", Options{PKI: p.dir, Published: published, CRL: filepath.Join(p.dir, "none.pem")})
	fails("a new CRL that is none", Options{PKI: p.dir, Published: published, CRL: filepath.Join(p.dir, "garbage.pem")})
	fails("a new CRL with a malformed serial", Options{PKI: p.dir, Published: published, CRL: p.named("malformed.pem", -5)})
	fails("a published CRL that cannot be read", Options{PKI: p.dir, Published: p.dir, CRL: published})
	fails("a CA that cannot be read", Options{PKI: filepath.Join(p.dir, "none"), Published: published, CRL: published})
}

func TestHistory(t *testing.T) {
	row := func(state, serial, subject string) string {
		revoked := ""
		if state == "R" {
			revoked = "261101000000Z"
		}
		return strings.Join([]string{state, "291231235959Z", revoked, serial, "unknown", subject}, "\t")
	}
	const known, unknown = "history known", "history unknown"
	base := []string{row("V", "10", "/CN=server"), row("V", "0A", "/CN=alice"), row("R", "0B", "/CN=bob")}
	for _, c := range []struct {
		what         string
		backup, live []string
		sameCA       bool
		crl          []int64
		want         string
	}{
		{"the same", base, base, true, []int64{0xB}, known},
		{"V to E is only time passing", base, []string{base[0], row("E", "0A", "/CN=alice"), base[2]}, true, nil, known},
		{"issued since", base, append(base[:3:3], row("V", "0C", "/CN=carol")), true, nil, known + "; undone C carol"},
		{"issued since, and ended", base, append(base[:3:3], row("E", "0C", "/CN=carol")), true, nil, known + "; undone C carol"},
		{"issued and revoked since, by both", base, append(base[:3:3], row("R", "0C", "/CN=carol")), true, []int64{0xB, 0xC}, known + "; undone C carol"},
		{"revoked since", base, []string{base[0], row("R", "0A", "/CN=alice"), base[2]}, true, nil, known + "; undone A alice"},
		{"revoked since E in the backup", []string{row("E", "0A", "/CN=alice")}, []string{row("R", "0A", "/CN=alice")}, true, nil, known + "; undone A alice"},
		{"revoked in the backup and not here", base, []string{base[0], base[1], row("V", "0B", "/CN=bob")}, true, nil, known + "; revoked B bob"},
		{"revoked in the backup and not here, but on the CRL", base, []string{base[0], base[1], row("V", "0B", "/CN=bob")}, true, []int64{0xB}, known + "; revoked B bob"},
		{"only in the backup", base, base[:1], true, nil, known},
		{"the name of the backup first", base, []string{row("R", "0A", "/CN=other")}, true, nil, known + "; undone A alice"},
		{"no name in the backup", []string{row("V", "0A", "/O=x")}, []string{row("R", "0A", "/CN=here")}, true, nil, known + "; undone A here"},
		{"no name at all", base, []string{row("V", "0C", "/O=x")}, true, nil, known + "; undone C"},
		{"revoked in the backup, without a name", []string{row("R", "0B", "/O=x")}, []string{row("V", "0B", "/CN=here")}, true, nil, known + "; revoked B"},
		{"a name before other parts", base, []string{row("V", "0C", "/C=US/CN=x/CN=carol/O=y")}, true, nil, known + "; undone C carol"},
		{"an empty database here", base, nil, true, nil, unknown},
		{"a database of another CA", base, []string{row("V", "0C", "/CN=carol")}, false, nil, unknown},
		{"another CA, and the CRL tells", base, []string{row("V", "0C", "/CN=carol")}, false, []int64{0xA, 0xB}, unknown + "; undone A alice"},
		{"a serial twice here", base, []string{base[1], row("R", "000A", "/CN=alice"), row("V", "0C", "/CN=carol")}, true, nil, unknown},
		{"a serial twice here, and the CRL tells", base, []string{base[1], row("R", "0A", "/CN=alice")}, true, []int64{0xA, 0xC}, unknown + "; undone A alice; undone C"},
		{"a malformed database here still names", base, []string{"not a record", row("V", "0C", "/CN=carol\x00"), row("V", "0C", "/CN=later")}, true, []int64{0xC}, unknown + "; undone C carol"},
		{"an empty backup", nil, []string{row("V", "0C", "/CN=carol")}, true, nil, known + "; undone C carol"},
	} {
		p, here := newPKI(t), newPKI(t)
		for dir, rows := range map[*pki][]string{p: c.backup, here: c.live} {
			text := strings.Join(rows, "\n")
			if text != "" {
				text += "\n"
			}
			dir.write("index.txt", text)
		}
		backup, err := Read(p.dir)
		if err != nil {
			t.Fatal(err)
		}
		o := Options{PKI: p.dir, Live: here.dir, SameCA: c.sameCA}
		if c.crl != nil {
			o.CRL = here.crl(c.crl...)
		}
		got, err := compared(t, func(w *records.Writer) error { return History(w, backup, o) })
		if err != nil || got != c.want {
			t.Errorf("%s: got %q, %v, want %q", c.what, got, err, c.want)
		}
	}
}

func TestHistoryKeepsTheOrderOfTheDatabase(t *testing.T) {
	p, here := newPKI(t), newPKI(t)
	p.write("index.txt", "")
	for _, serial := range []string{"0D", "0B", "0C"} {
		here.row("V", "291231235959Z", serial, "/CN=n"+serial)
	}
	here.index()
	backup, err := Read(p.dir)
	if err != nil {
		t.Fatal(err)
	}
	got := output(t, func(w *records.Writer) {
		if err := History(w, backup, Options{Live: here.dir, SameCA: true, CRL: here.crl(0xA)}); err != nil {
			t.Error(err)
		}
	})
	if want := "history\tknown\nundone\tD\tn0D\nundone\tB\tn0B\nundone\tC\tn0C\nundone\tA\n"; got != want {
		t.Errorf("got %q, want %q", got, want)
	}
}

func TestHistoryWithoutAReadableDatabaseOrCRL(t *testing.T) {
	p := newPKI(t)
	p.row("V", "291231235959Z", "0A", "/CN=alice")
	backup := p.index()
	o := Options{Live: filepath.Join(p.dir, "none"), SameCA: true, CRL: p.named("live.pem", 0xA)}
	if got, err := compared(t, func(w *records.Writer) error { return History(w, backup, o) }); err != nil || got != "history unknown; undone A alice" {
		t.Errorf("no database here: %q, %v", got, err)
	}
	o.CRL = filepath.Join(p.dir, "none.pem")
	if got, err := compared(t, func(w *records.Writer) error { return History(w, backup, o) }); err == nil || got != "" {
		t.Errorf("a CRL that cannot be read: %q, %v", got, err)
	}
}

// Every comparison reads the CRL of the CA of its PKI, also when the CRL of another CA comes first in the file.
func TestTheCRLOfAnotherCAIsNotCompared(t *testing.T) {
	p, other := newPKI(t), newPKI(t)
	p.caFile()
	p.row("V", "291231235959Z", "10", "/CN=server")
	p.row("R", "291231235959Z", "12", "/CN=revoked")
	idx := p.index()
	p.write("two.pem", mustRead(t, other.named("other.pem", 0x10))+mustRead(t, p.named("own.pem", 0x12)))
	two := filepath.Join(p.dir, "two.pem")
	o := Options{PKI: p.dir, Now: now, ServerSerial: "10", CRL: two, Published: two}
	if err := CheckCRL(idx, o); err != nil {
		t.Errorf("complete: %v", err)
	}
	if got, err := compared(t, func(w *records.Writer) error { return Unknown(w, idx, o) }); err != nil || got != "compared signed" {
		t.Errorf("unknown: got %q, %v", got, err)
	}
	if got, err := compared(t, func(w *records.Writer) error { return Dropped(w, idx, o) }); err != nil || got != "compared signed" {
		t.Errorf("dropped, the same file: got %q, %v", got, err)
	}
	o.CRL = p.named("none.pem")
	if got, err := compared(t, func(w *records.Writer) error { return Dropped(w, idx, o) }); err != nil || got != "compared signed; dropped 12" {
		t.Errorf("dropped: got %q, %v", got, err)
	}
	o.CRL = two
	if names, err := pendingNames(idx, o); err != nil || len(names) != 0 {
		t.Errorf("pending: got %q, %v", names, err)
	}
}
