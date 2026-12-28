package backup

import (
	"archive/tar"
	"bytes"
	"crypto/x509"
	"encoding/asn1"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"unicode/utf8"

	"github.com/MohZeh/Darban-VPN/v2/internal/identity"
	"github.com/MohZeh/Darban-VPN/v2/internal/programs"
	"github.com/MohZeh/Darban-VPN/v2/internal/settings"
	"github.com/MohZeh/Darban-VPN/v2/internal/strictjson"
	"github.com/MohZeh/Darban-VPN/v2/internal/usage"
	"github.com/MohZeh/Darban-VPN/v2/internal/users"
)

type member struct {
	name string
	kind kind
	data []byte
}

// Check reads the archive whole, in memory, and checks it (inspect). Only when all of that passed are the members
// written into stage, which must be empty, under the names of the closed list. Then it prints the facts restore.sh
// reads.
func Check(archive, stage string, stdout io.Writer) error {
	return checkInto(archive, stage, stdout, true)
}

// CheckScratch is Check for a staging folder that is thrown away at once (the restore drill): the same checks and the
// same files, but nothing is synced to disk, because nothing in it has to survive a power cut.
func CheckScratch(archive, stage string, stdout io.Writer) error {
	return checkInto(archive, stage, stdout, false)
}

func checkInto(archive, stage string, stdout io.Writer, durable bool) error {
	entries, err := os.ReadDir(stage)
	if err != nil {
		return err
	}
	if len(entries) != 0 {
		return refuse("the staging folder is not empty")
	}
	c, err := inspect(archive)
	if err != nil {
		return err
	}
	// Written only now, each under its name of the closed list, in folders made here: nothing of the archive decides
	// where a file goes.
	for _, m := range c.members {
		path := filepath.Join(stage, filepath.FromSlash(m.name))
		if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
			return err
		}
		if err := writeFile(path, m.data, durable); err != nil {
			return err
		}
	}
	created, host, version := c.inner.Created, c.inner.Host, c.inner.Version
	if !createdPattern.MatchString(created) {
		created = ""
	}
	if !hostPattern.MatchString(host) {
		host = ""
	}
	if !versionPattern.MatchString(version) {
		version = ""
	}
	valid, revoked := indexCounts(c.byName["pki/index.txt"].data)
	people, persons, progs := 0, 0, 0
	for _, m := range c.members {
		if m.kind == kindUser {
			people++
		}
	}
	if m := c.byName["darban/identity"]; m != nil {
		if persons, err = identity.Count(m.data); err != nil {
			return err
		}
	}
	if m := c.byName["darban/programs"]; m != nil {
		if progs, err = programs.Count(m.data); err != nil {
			return err
		}
	}
	fmt.Fprintf(stdout, "schema=%d\ncreated=%s\nhost=%s\nversion=%s\nca_fingerprint=%s\nvalid=%d\nrevoked=%d\nserver_id=%s\nsequence=%d\nusers=%d\npersons=%d\nprograms=%d\n",
		Schema, created, host, version, c.fingerprint, valid, revoked, c.inner.ServerID, c.inner.Sequence, people, persons, progs)
	return nil
}

// inspected is an archive that passed inspect.
type inspected struct {
	members     []member
	byName      map[string]*member
	inner       Inner
	fingerprint string
}

// inspect reads an archive whole, in memory, and checks it: every member against the closed list and the limits, the
// manifest inside, each member against its checksum there, and each member's bytes as the kind of file its name says.
// It writes nothing. Check runs it before anything is restored, and Pack on the archive it just made.
func inspect(archive string) (*inspected, error) {
	members, err := readArchive(archive)
	if err != nil {
		return nil, err
	}
	byName := map[string]*member{}
	for i := range members {
		byName[members[i].name] = &members[i]
	}
	// C.16.4: an archive whose schema is not known is never restored.
	manifest := byName["manifest.json"]
	if manifest == nil {
		return nil, refuse("the archive has no manifest.json, so its schema is not known")
	}
	var inner Inner
	if err := strictjson.Decode(manifest.data, &inner); err != nil {
		if strictjson.IsRefused(err) {
			return nil, refuse("manifest.json is not valid: %s", strings.TrimPrefix(err.Error(), "json: "))
		}
		return nil, err
	}
	var files, odd []string
	for _, m := range members {
		if m.name != "manifest.json" {
			files = append(files, m.name)
			if _, listed := inner.Members[m.name]; !listed {
				odd = append(odd, m.name)
			}
		}
	}
	for name := range inner.Members {
		if byName[name] == nil || name == "manifest.json" {
			odd = append(odd, say(name))
		}
	}
	if len(odd) != 0 {
		sort.Strings(odd)
		return nil, refuse("the members do not match manifest.json: %s", strings.Join(odd, ", "))
	}
	sort.Strings(files)
	for _, name := range files {
		m, listed := byName[name], inner.Members[name]
		if sha256Hex(m.data) != listed.SHA256 || int64(len(m.data)) != listed.Size {
			return nil, refuse("%s does not match its checksum in manifest.json", name)
		}
	}
	for _, name := range files {
		m := byName[name]
		if err := checkData(m.kind, m.data); err != nil {
			return nil, refuse("%s is not valid data: %s", name, err)
		}
	}
	// A store the manifest names is in the archive, and one in the archive is named, so a restore never takes one
	// for another or loses one.
	holds := inner.Stores != nil && inner.Stores.Identity != 0
	if holds != (byName["darban/identity"] != nil) {
		return nil, refuse("manifest.json and the members do not agree on the identity directory")
	}
	if (inner.Stores != nil && inner.Stores.Programs != 0) != (byName["darban/programs"] != nil) {
		return nil, refuse("manifest.json and the members do not agree on the programs")
	}
	if (inner.Stores != nil && inner.Stores.Users != 0) != holdsUnder(byName, "users/") {
		return nil, refuse("manifest.json and the members do not agree on the users")
	}
	if (inner.Stores != nil && inner.Stores.Usage != 0) != holdsUnder(byName, "usage/") {
		return nil, refuse("manifest.json and the members do not agree on the usage of the users")
	}
	fingerprint, err := caFingerprint(byName["pki/ca.crt"].data)
	if err != nil {
		return nil, err
	}
	if inner.CAFingerprint != "" && inner.CAFingerprint != fingerprint {
		return nil, refuse("manifest.json names another CA than the one pki/ca.crt holds")
	}
	return &inspected{members, byName, inner, fingerprint}, nil
}

var (
	createdPattern = regexp.MustCompile(`^([0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}Z)?$`)
	hostPattern    = regexp.MustCompile(`^[A-Za-z0-9.-]{0,64}$`)
	versionPattern = regexp.MustCompile(`^[0-9A-Za-z.+-]{0,40}$`)
)

// readArchive is every regular member of an archive, after each header was checked: a path out of place, a member
// twice, a folder or file the closed list does not have, a link or a device, or one too large refuses it.
func readArchive(archive string) ([]member, error) {
	f, err := os.Open(archive)
	if err != nil {
		return nil, refuse("the archive cannot be read: %v", err)
	}
	defer f.Close()
	tr := tar.NewReader(f)
	seen := map[string]bool{}
	var members []member
	var size limits
	for {
		hdr, err := tr.Next()
		if err == io.EOF {
			break
		}
		if err != nil {
			if errors.Is(err, tar.ErrInsecurePath) && hdr != nil {
				return nil, refuse("member %s has a path that is not allowed", safe(hdr.Name))
			}
			return nil, refuse("the archive cannot be read: %v", err)
		}
		if err := size.member(); err != nil {
			return nil, err
		}
		name := strings.TrimPrefix(hdr.Name, "./")
		dir := hdr.Typeflag == tar.TypeDir
		if dir {
			name = strings.TrimRight(name, "/")
		}
		if !pathAllowed(name) {
			return nil, refuse("member %s has a path that is not allowed", safe(hdr.Name))
		}
		if seen[name] {
			return nil, refuse("member %s appears twice", say(name))
		}
		seen[name] = true
		if dir {
			if !dirs[name] {
				return nil, refuse("folder %s is not one a backup holds", say(name))
			}
			continue
		}
		if hdr.Typeflag != tar.TypeReg {
			return nil, refuse("member %s is not a regular file (links and devices are refused)", say(name))
		}
		k, ok := memberKind(name)
		if !ok {
			return nil, refuse("member %s is not one a backup holds", say(name))
		}
		if err := size.file(name, k, hdr.Size); err != nil {
			return nil, err
		}
		data, err := io.ReadAll(io.LimitReader(tr, hdr.Size+1))
		if err != nil || int64(len(data)) != hdr.Size {
			return nil, refuse("the archive cannot be read: member %s is cut short", name)
		}
		members = append(members, member{name, k, data})
	}
	for _, need := range required {
		if !seen[need] {
			return nil, refuse("%s is missing", need)
		}
	}
	return members, nil
}

func pathAllowed(name string) bool {
	if name == "" || strings.HasPrefix(name, "/") || strings.Contains(name, `\`) {
		return false
	}
	for _, part := range strings.Split(name, "/") {
		if part == "" || part == "." || part == ".." {
			return false
		}
	}
	return true
}

// say is a name as a message may hold it: as it is when it is plain, quoted and escaped otherwise.
func say(name string) string {
	for _, r := range name {
		if r < 0x21 || r > 0x7e {
			return safe(name)
		}
	}
	return name
}

// caFingerprint is the SHA-256 of the DER of the first certificate in a PEM file, as lowercase hex.
func caFingerprint(data []byte) (string, error) {
	for rest := data; ; {
		var block *pem.Block
		block, rest = pem.Decode(rest)
		if block == nil {
			return "", refuse("pki/ca.crt holds no certificate")
		}
		if block.Type == "CERTIFICATE" {
			return sha256Hex(block.Bytes), nil
		}
	}
}

// indexCounts are the valid and revoked clients of a CA database, as lib/backup.py counted them.
func indexCounts(data []byte) (valid, revoked int) {
	for _, line := range strings.Split(universal(string(data)), "\n") {
		fields := strings.Split(line, "\t")
		if len(fields) < 6 || !strings.Contains(fields[5], "/CN=") {
			continue
		}
		switch fields[0] {
		case "V":
			valid++
		case "R":
			revoked++
		}
	}
	return valid, revoked
}

// universal is text with each line ending made "\n", as Python reads a file in text mode.
func universal(text string) string {
	return strings.ReplaceAll(strings.ReplaceAll(text, "\r\n", "\n"), "\r", "\n")
}

var (
	attrLine    = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_]*[ \t]*=.*$`)
	serialText  = regexp.MustCompile(`^[0-9A-Fa-f]{1,64}\r?\n?$`)
	settingKey  = regexp.MustCompile(`^[ \t]*[A-Za-z_][A-Za-z0-9_]*[ \t]*$`)
	domainText  = regexp.MustCompile(`^[A-Za-z0-9.:-]{0,253}\r?\n?$`)
	recordLine  = regexp.MustCompile(`^[a-z_][a-z0-9_]*=.*$`)
	indexStates = map[string]bool{"V": true, "R": true, "E": true}
)

// checkData checks the bytes of a member as the kind of file its name says. It decides nothing beyond that: what each
// one means is checked where it is used, such as the CA and its key, the CRL or server.conf by restore.sh.
func checkData(k kind, data []byte) error {
	if err := plainText(data); err != nil {
		return err
	}
	text := string(data)
	switch k {
	case kindCert:
		return pemBlocks(data, func(b *pem.Block) error {
			if b.Type != "CERTIFICATE" {
				return fmt.Errorf("it holds a PEM block of type %q, not a certificate", b.Type)
			}
			if _, err := x509.ParseCertificate(b.Bytes); err != nil {
				return fmt.Errorf("a certificate cannot be parsed: %v", err)
			}
			return nil
		})
	case kindKey:
		return pemBlocks(data, func(b *pem.Block) error {
			if !strings.HasSuffix(b.Type, "PRIVATE KEY") {
				return fmt.Errorf("it holds a PEM block of type %q, not a private key", b.Type)
			}
			// A key encrypted the old way (Proc-Type) holds no DER until it is opened.
			if _, encrypted := b.Headers["Proc-Type"]; !encrypted {
				return wellFormed(b.Bytes)
			}
			return nil
		})
	case kindRequest:
		return pemBlocks(data, func(b *pem.Block) error {
			if b.Type != "CERTIFICATE REQUEST" && b.Type != "NEW CERTIFICATE REQUEST" {
				return fmt.Errorf("it holds a PEM block of type %q, not a certificate request", b.Type)
			}
			return wellFormed(b.Bytes)
		})
	case kindIndex:
		for i, line := range lines(text) {
			if line == "" {
				continue
			}
			fields := strings.Split(line, "\t")
			if len(fields) != 6 || !indexStates[fields[0]] {
				return fmt.Errorf("line %d is not a row of a CA database", i+1)
			}
		}
	case kindAttr:
		for i, line := range lines(text) {
			if line != "" && !attrLine.MatchString(line) {
				return fmt.Errorf("line %d is not a setting", i+1)
			}
		}
	case kindSerial:
		if !serialText.MatchString(text) {
			return errors.New("it is not one hexadecimal number")
		}
	case kindSettings:
		for i, line := range lines(text) {
			trimmed := strings.TrimSpace(line)
			if trimmed == "" || strings.HasPrefix(trimmed, "#") {
				continue
			}
			key, _, found := strings.Cut(line, "=")
			if !found || !settingKey.MatchString(key) {
				return fmt.Errorf("line %d is not a setting", i+1)
			}
		}
	case kindDomain:
		if !domainText.MatchString(text) {
			return errors.New("it is not one address")
		}
	case kindEndpoints:
		return settings.CheckEndpoints(text)
	case kindRecord:
		for i, line := range lines(text) {
			if line != "" && !recordLine.MatchString(line) {
				return fmt.Errorf("line %d is not a record", i+1)
			}
		}
	case kindIdentity:
		return identity.Parse(data)
	case kindPrograms:
		_, err := programs.Count(data)
		return err
	case kindUser:
		return users.ParseUser(data)
	case kindPlans:
		return users.ParsePlans(data)
	case kindUsage:
		_, err := usage.Parse(data)
		return err
	}
	return nil
}

// plainText refuses bytes that are not UTF-8 text: a NUL, or a control character other than a tab or a line end.
func plainText(data []byte) error {
	if !utf8.Valid(data) {
		return errors.New("it is not UTF-8 text")
	}
	for _, c := range data {
		if (c < 0x20 && c != '\t' && c != '\n' && c != '\r') || c == 0x7f {
			return errors.New("it holds a control character")
		}
	}
	return nil
}

func lines(text string) []string {
	return strings.Split(strings.TrimSuffix(universal(text), "\n"), "\n")
}

// pemBlocks calls each on every PEM block of data; there must be one at least, and nothing after the last that
// looks like the start of another.
func pemBlocks(data []byte, each func(*pem.Block) error) error {
	count := 0
	rest := data
	for {
		var block *pem.Block
		block, rest = pem.Decode(rest)
		if block == nil {
			break
		}
		count++
		if err := each(block); err != nil {
			return err
		}
	}
	if count == 0 {
		return errors.New("it holds no PEM block")
	}
	if bytes.Contains(rest, []byte("-----BEGIN")) {
		return errors.New("a PEM block cannot be read")
	}
	return nil
}

// wellFormed checks that der is one ASN.1 value and nothing more.
func wellFormed(der []byte) error {
	var value asn1.RawValue
	rest, err := asn1.Unmarshal(der, &value)
	if err != nil {
		return fmt.Errorf("its DER cannot be read: %v", err)
	}
	if len(rest) != 0 {
		return errors.New("its DER has bytes after its end")
	}
	return nil
}
