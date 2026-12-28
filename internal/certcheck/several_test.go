package certcheck

import (
	"encoding/pem"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/MohZeh/Darban-VPN/v2/internal/cafile"
)

// spoiled is a CRL with one byte of its signature changed.
func spoiled(t *testing.T, crl []byte) []byte {
	t.Helper()
	block, _ := pem.Decode(crl)
	block.Bytes[len(block.Bytes)-3] ^= 0x01
	if _, err := parseCRL(block.Bytes); err != nil {
		t.Fatal(err)
	}
	return pem.EncodeToMemory(block)
}

// The CRL of a CA is read wherever it is in the file.
func TestTheCRLOfACAIsFoundInAFileOfSeveral(t *testing.T) {
	ca, other, third := newCA(t, "TestCA"), newCA(t, "OtherCA"), newCA(t, "ThirdCA")
	dir := t.TempDir()
	last, next := epochNow.Add(-time.Hour), epochNow.Add(time.Hour)
	caFile, thirdFile := write(t, dir, "ca.crt", ca.pem), write(t, dir, "third.crt", third.pem)
	own, foreign := makeCRL(t, ca, last, next, 0x0B), makeCRL(t, other, last, next.Add(time.Hour), 0x0C)
	broken := pemOf(t, "X509 CRL", []byte("not der"))
	for what, file := range map[string]string{
		"first": write(t, dir, "first.pem", own, foreign), "second": write(t, dir, "second.pem", foreign, own),
		"after one that does not parse": write(t, dir, "broken.pem", broken, own),
		"after a certificate and text":  write(t, dir, "text.pem", other.pem, []byte("text\n"), foreign, []byte("text\n"), own),
	} {
		if got, err := SignedSerials(file, caFile); err != nil || strings.Join(got, " ") != "B" {
			t.Errorf("%s: signed serials %q, %v", what, got, err)
		}
		if got, err := Serials(file, caFile); err != nil || strings.Join(got, " ") != "B" {
			t.Errorf("%s: serials %q, %v", what, got, err)
		}
		if got, err := CRLEnd(file, caFile); err != nil || !got.Equal(next) {
			t.Errorf("%s: ends %v, %v", what, got, err)
		}
		rc, got, errText := call(t, "", "crl", "--file", file, "--ca", caFile, "--serials")
		if rc != 0 || got["crl"][0] != "crl\t"+itoa(last.Unix())+"\t"+itoa(next.Unix())+"\tok" || strings.Join(got["serial"], " ") != "serial\tB" {
			t.Errorf("%s: rc %d, %q, %q, %s", what, rc, got["crl"], got["serial"], errText)
		}
	}
	// Without one of this CA it is the first, and it is not said to be signed.
	second := filepath.Join(dir, "second.pem")
	for what, by := range map[string]string{"no CA": "", "a CA file that is missing": filepath.Join(dir, "none.crt"), "a CA that signed none": thirdFile} {
		if got, err := Serials(second, by); err != nil || strings.Join(got, " ") != "C" {
			t.Errorf("%s: %q, %v", what, got, err)
		}
	}
	if _, got, _ := call(t, "", "crl", "--file", second, "--ca", thirdFile); !strings.HasSuffix(got["crl"][0], "\tbad") {
		t.Errorf("a CA that signed none: %q", got["crl"])
	}
}

// What stays in the CRL file when this tool puts its own CRL in it.
func TestOtherCRLs(t *testing.T) {
	ca, other, third, twin := newCA(t, "TestCA"), newCA(t, "OtherCA"), newCA(t, "ThirdCA"), newCA(t, "TestCA")
	dir := t.TempDir()
	last, next := epochNow.Add(-time.Hour), epochNow.Add(time.Hour)
	caFile := write(t, dir, "ca.crt", ca.pem)
	alone, two := write(t, dir, "alone.crt", ca.pem), write(t, dir, "two.crt", other.pem, ca.pem)
	twins := write(t, dir, "twins.crt", ca.pem, twin.pem)
	missing := filepath.Join(dir, "none.crt")
	own, foreign, strange := makeCRL(t, ca, last, next, 0x0B), makeCRL(t, other, last, next, 0x0C), makeCRL(t, third, last, next)
	twinCRL := makeCRL(t, twin, last, next, 0x0D)
	broken := pemOf(t, "X509 CRL", []byte("not der"))
	join := func(parts ...[]byte) string {
		var all []byte
		for _, part := range parts {
			all = append(all, part...)
		}
		return string(all)
	}
	for _, c := range []struct {
		what, server string
		file         [][]byte
		want         string
	}{
		{"the other after ours", two, [][]byte{own, foreign}, join(foreign)},
		{"the other before ours", two, [][]byte{foreign, own}, join(foreign)},
		{"the other alone", two, [][]byte{foreign}, join(foreign)},
		{"ours alone", two, [][]byte{own}, ""},
		{"two others, in their order", two, [][]byte{strange, own, foreign}, join(strange, foreign)},
		{"text around them", two, [][]byte{[]byte("text\n"), foreign, []byte("text\n"), other.pem}, join(foreign)},
		{"ours twice", two, [][]byte{own, foreign, makeCRL(t, ca, last, next)}, join(foreign)},
		{"ours with a broken signature", two, [][]byte{spoiled(t, own), foreign}, join(foreign)},
		{"the other's with a signature nobody here verifies", two, [][]byte{own, spoiled(t, foreign)}, join(spoiled(t, foreign))},
		{"a block that does not parse", two, [][]byte{broken, foreign}, join(foreign)},
		{"a server that trusts this CA alone", alone, [][]byte{own, foreign}, ""},
		{"another CA of the same name", twins, [][]byte{own, twinCRL}, join(twinCRL)},
		{"a CA file that is missing", missing, [][]byte{own, foreign}, join(foreign)},
		{"a CA file nobody named", "", [][]byte{own, foreign}, join(foreign)},
		{"a CA file that is missing, and ours broken", missing, [][]byte{spoiled(t, own), foreign}, join(foreign)},
	} {
		file := write(t, dir, "live.pem", c.file...)
		got, err := OtherCRLs(file, caFile, c.server)
		if err != nil || string(got) != c.want {
			t.Errorf("%s: %v, got\n%s\nwant\n%s", c.what, err, got, c.want)
		}
	}
	// A file that holds no CRL never blocks a repair.
	for _, file := range []string{missing, write(t, dir, "text.pem", []byte("text\n")), write(t, dir, "empty.pem")} {
		if got, err := OtherCRLs(file, caFile, two); err != nil || got != nil {
			t.Errorf("%s: %q, %v", file, got, err)
		}
	}
	// What is there and cannot be read is not the same as no CRL, and without this tool's CA nobody knows which is ours.
	if got, err := OtherCRLs(dir, caFile, two); err == nil || got != nil {
		t.Errorf("a CRL file that cannot be read: %q, %v", got, err)
	}
	live := write(t, dir, "live.pem", own, foreign)
	if got, err := OtherCRLs(live, missing, two); err == nil || got != nil {
		t.Errorf("this tool's CA missing: %q, %v", got, err)
	}
	var stdout, stderr strings.Builder
	if rc := Run([]string{"crl-others", "--file", live, "--ca", caFile, "--server", two}, nil, &stdout, &stderr); rc != 0 || stdout.String() != join(foreign) {
		t.Errorf("crl-others: rc %d, %q, %s", rc, stdout.String(), stderr.String())
	}
	if rc, _, _ := call(t, "", "crl-others", "--file", live, "--ca", missing); rc != 1 {
		t.Errorf("crl-others without this tool's CA: rc %d", rc)
	}
}

// Which CAs of the server have a CRL in the file.
func TestOtherCAs(t *testing.T) {
	ca, other, third, twin := newCA(t, "TestCA"), newCA(t, "OtherCA"), newCA(t, "ThirdCA"), newCA(t, "TestCA")
	dir := t.TempDir()
	last, next := epochNow.Add(-time.Hour), epochNow.Add(time.Hour)
	caFile := write(t, dir, "ca.crt", ca.pem)
	server := write(t, dir, "server.crt", other.pem, ca.pem, third.pem, twin.pem)
	own, foreign := makeCRL(t, ca, last, next), makeCRL(t, other, last, next)
	row := func(of authority, has string) string {
		return "ca\t" + cafile.ID(of.cert) + "\t" + has + "\t" + of.cert.Subject.CommonName
	}
	for _, c := range []struct {
		what string
		file [][]byte
		want []string
	}{
		{"ours alone", [][]byte{own}, []string{row(other, "no"), row(third, "no"), row(twin, "no")}},
		{"one other, before ours", [][]byte{foreign, own}, []string{row(other, "yes"), row(third, "no"), row(twin, "no")}},
		{"one other, after ours", [][]byte{own, foreign}, []string{row(other, "yes"), row(third, "no"), row(twin, "no")}},
		{"after a block that does not parse", [][]byte{pemOf(t, "X509 CRL", []byte("not der")), foreign}, []string{row(other, "yes"), row(third, "no"), row(twin, "no")}},
		{"a signature nobody here verifies", [][]byte{own, spoiled(t, foreign)}, []string{row(other, "yes"), row(third, "no"), row(twin, "no")}},
		{"each", [][]byte{own, foreign, makeCRL(t, third, last, next), makeCRL(t, twin, last, next)}, []string{row(other, "yes"), row(third, "yes"), row(twin, "yes")}},
	} {
		rc, got, errText := call(t, "", "crl-cas", "--file", write(t, dir, "live.pem", c.file...), "--ca", caFile, "--server", server)
		if rc != 0 || strings.Join(got["ca"], "\n") != strings.Join(c.want, "\n") {
			t.Errorf("%s: rc %d %s, got %q, want %q", c.what, rc, errText, got["ca"], c.want)
		}
	}
	live := write(t, dir, "live.pem", own)
	if rc, got, _ := call(t, "", "crl-cas", "--file", live, "--ca", caFile, "--server", caFile); rc != 0 || len(got) != 0 {
		t.Errorf("a server with this CA alone: rc %d, %q", rc, got)
	}
	missing := filepath.Join(dir, "none")
	for _, args := range [][]string{{missing, caFile, server}, {live, missing, server}, {live, caFile, missing}} {
		if rc, got, _ := call(t, "", "crl-cas", "--file", args[0], "--ca", args[1], "--server", args[2]); rc != 1 || len(got) != 0 {
			t.Errorf("%q: rc %d, %q", args, rc, got)
		}
	}
}

func TestUsageOfTheCommandsAboutSeveralCRLs(t *testing.T) {
	file := write(t, t.TempDir(), "x.pem", newCA(t, "TestCA").pem)
	for _, args := range [][]string{
		{"crl-others", "--file", file}, {"crl-others", "--file", "-", "--ca", file}, {"crl-others", "--ca", file},
		{"crl-others", "--file", file, "--ca", file, "--serials"}, {"crl-others", "--file", file, "--ca", file, "--key", file},
		{"crl-cas", "--file", file, "--ca", file}, {"crl-cas", "--file", file, "--server", file},
		{"crl", "--file", file, "--server", file}, {"info", "--file", file, "--server", file},
	} {
		if rc, got, _ := call(t, "", args...); rc != 2 || len(got) != 0 {
			t.Errorf("%q: rc %d, %q", args, rc, got)
		}
	}
}
