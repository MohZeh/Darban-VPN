package backup

import (
	"archive/tar"
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io"
	"math/big"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/MohZeh/Darban-VPN/v2/internal/identity"
)

const serverConf = Mark + `
port 1194
proto udp4
dev tun
topology subnet
server 10.8.0.0 255.255.255.0
ca ca.crt
cert server.crt
key server.key
tls-crypt tls-crypt.key
crl-verify /etc/openvpn/server/crl.pem
dh none
tls-version-min 1.2
data-ciphers AES-256-GCM:AES-128-GCM:CHACHA20-POLY1305
keepalive 10 60
explicit-exit-notify 1
persist-key
persist-tun
user nobody
group nogroup
management /run/openvpn-server/darban.sock unix
verb 3
push "redirect-gateway def1 bypass-dhcp"
push "dhcp-option DNS 1.1.1.1"
`

func write(t *testing.T, path, text string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(text), 0o600); err != nil {
		t.Fatal(err)
	}
}

func keyPEM(t *testing.T, key *ecdsa.PrivateKey) string {
	der, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	return string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der}))
}

func certPEM(t *testing.T, template, parent *x509.Certificate, key *ecdsa.PrivateKey, signer *ecdsa.PrivateKey) string {
	der, err := x509.CreateCertificate(rand.Reader, template, parent, &key.PublicKey, signer)
	if err != nil {
		t.Fatal(err)
	}
	return string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}))
}

// fakeServer is the folders of a server of this tool: a CA, a client, the server files, settings and a record.
// identityFile is an identity directory with one owner.
const identityFile = `{"version": 1, "persons": [{"id": "0123456789abcdef0123456789abcdef", "name": "Owner", ` +
	`"role": "owner", "origin": "fedcba9876543210fedcba9876543210", "version": 1, "created": 1800000000}]}` + "\n"

func fakeServer(t *testing.T) PackOptions {
	t.Helper()
	root := t.TempDir()
	caKey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	caTemplate := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "TestCA"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour), IsCA: true,
		BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign | x509.KeyUsageCRLSign}
	ca := certPEM(t, caTemplate, caTemplate, caKey, caKey)
	issue := func(cn string, serial int64) (string, string) {
		key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		tpl := &x509.Certificate{SerialNumber: big.NewInt(serial), Subject: pkix.Name{CommonName: cn},
			NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour)}
		return certPEM(t, tpl, caTemplate, key, caKey), keyPEM(t, key)
	}
	serverCert, serverKey := issue("server_abc", 0x1000)
	aliceCert, aliceKey := issue("alice", 0x1001)
	o := PackOptions{PKI: filepath.Join(root, "pki"), Server: filepath.Join(root, "server"),
		Config: filepath.Join(root, "cfg"), Ledger: filepath.Join(root, "clients"), Host: "vpn1", Version: "1.1.0",
		ServerIDFile: filepath.Join(root, "varlib", "server-id"), Backups: filepath.Join(root, "backups"),
		Identity: filepath.Join(root, "varlib", "identity.json")}
	write(t, filepath.Join(o.PKI, "ca.crt"), ca)
	write(t, filepath.Join(o.PKI, "private", "ca.key"), keyPEM(t, caKey))
	write(t, filepath.Join(o.PKI, "index.txt"), "V\t300101000000Z\t\t1000\tunknown\t/CN=server_abc\n"+
		"V\t300101000000Z\t\t1001\tunknown\t/CN=alice\nR\t300101000000Z\t260101000000Z\t1002\tunknown\t/CN=bob\n")
	write(t, filepath.Join(o.PKI, "index.txt.attr"), "unique_subject = no\n")
	write(t, filepath.Join(o.PKI, "serial"), "1003\n")
	write(t, filepath.Join(o.PKI, "issued", "server_abc.crt"), serverCert)
	write(t, filepath.Join(o.PKI, "issued", "alice.crt"), aliceCert)
	write(t, filepath.Join(o.PKI, "private", "alice.key"), aliceKey)
	write(t, filepath.Join(o.PKI, "private", "server_abc.key"), serverKey)
	write(t, filepath.Join(o.PKI, "issued", "notes.txt"), "not a certificate\n")
	write(t, filepath.Join(o.Server, "ca.crt"), ca)
	write(t, filepath.Join(o.Server, "server.crt"), serverCert)
	write(t, filepath.Join(o.Server, "server.key"), serverKey)
	write(t, filepath.Join(o.Server, "tls-crypt.key"), "-----BEGIN OpenVPN Static key V1-----\n00ff\n-----END OpenVPN Static key V1-----\n")
	write(t, filepath.Join(o.Server, "server.conf"), serverConf)
	write(t, filepath.Join(o.Server, "nat.nft"), "table ip darban {}\n")
	write(t, filepath.Join(o.Config, "config"), "DOWNLOAD_SSH_HOST=\nDOWNLOAD_SSH_PORT=22\n# a note\n")
	write(t, filepath.Join(o.Config, "domain"), "vpn.example.com\n")
	write(t, filepath.Join(o.Config, "backup.conf"), "BACKUP_RECIPIENT=age1x\n")
	write(t, filepath.Join(o.Ledger, "alice"), "first_seen=1\nlast_seen=2\n")
	write(t, filepath.Join(o.Ledger, ".alice.tmp"), "half\n")
	write(t, o.Identity, identityFile)
	if err := os.MkdirAll(o.Backups, 0o700); err != nil {
		t.Fatal(err)
	}
	return o
}

// The list of the server's endpoints, where there is one, comes out of a check as it went in. A server without it has a
// backup without it, and one that no profile could be made from refuses the archive, and the backup.
func TestTheEndpointsRoundTrip(t *testing.T) {
	o := fakeServer(t)
	good, _, _ := packed(t, o)
	for _, m := range readTar(t, good) {
		if m.hdr.Name == "darban/endpoints" {
			t.Error("a server without endpoints has them in its backup")
		}
	}
	const list = "# ways in\n1 direct vpn.example.com 1194 udp\n2 relay 203.0.113.9 8443 tcp\n"
	write(t, filepath.Join(o.Config, "endpoints"), list)
	good, _, _ = packed(t, o)
	_, stage, err := check(t, good)
	if err != nil {
		t.Fatalf("check: %v", err)
	}
	if got, err := os.ReadFile(filepath.Join(stage, "darban", "endpoints")); err != nil || string(got) != list {
		t.Errorf("the endpoints in the stage: %q, %v", got, err)
	}
	many := ""
	for i := range 17 {
		many += fmt.Sprintf("%d direct vpn.example.com 1194 udp\n", i+1)
	}
	for name, bad := range map[string]string{
		"code":             "1 direct $(reboot) 1194 udp\n",
		"no port":          "1 direct vpn.example.com 0 udp\n",
		"no address":       "1 relay 1.2.3.999 1194 udp\n",
		"an order twice":   "1 direct vpn.example.com 1194 udp\n01 relay a.example.com 1194 udp\n",
		"nothing":          "# none\n",
		"too many of them": many,
	} {
		broken := changed(t, good, false, func(ms []tarMember) []tarMember {
			for i := range ms {
				if ms[i].hdr.Name == "darban/endpoints" {
					ms[i].data = []byte(bad)
				}
			}
			return ms
		})
		if _, _, err := check(t, broken); err == nil || !strings.Contains(err.Error(), "darban/endpoints is not valid data") {
			t.Errorf("%s: %v", name, err)
		}
		write(t, filepath.Join(o.Config, "endpoints"), bad)
		dir := t.TempDir()
		again := o
		again.Out, again.Inner = filepath.Join(dir, "archive.tar"), filepath.Join(dir, "inner.json")
		if err := Pack(again, &bytes.Buffer{}); err == nil {
			t.Errorf("%s: a backup was made", name)
		}
	}
}

// packed is a backup of o, as archive.tar and inner.json in a new folder.
func packed(t *testing.T, o PackOptions) (string, string, string) {
	t.Helper()
	dir := t.TempDir()
	o.Out, o.Inner = filepath.Join(dir, "archive.tar"), filepath.Join(dir, "inner.json")
	var out bytes.Buffer
	if err := Pack(o, &out); err != nil {
		t.Fatalf("pack: %v", err)
	}
	return o.Out, o.Inner, out.String()
}

type tarMember struct {
	hdr  *tar.Header
	data []byte
}

func readTar(t *testing.T, path string) []tarMember {
	t.Helper()
	f, err := os.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	tr := tar.NewReader(f)
	var out []tarMember
	for {
		hdr, err := tr.Next()
		if err == io.EOF {
			return out
		}
		if err != nil {
			t.Fatal(err)
		}
		data, _ := io.ReadAll(tr)
		out = append(out, tarMember{hdr, data})
	}
}

// changed is a copy of a good archive, changed by change; the manifest follows the change unless keep is set.
func changed(t *testing.T, good string, keep bool, change func([]tarMember) []tarMember) string {
	t.Helper()
	members := readTar(t, good)
	var manifest map[string]any
	if err := json.Unmarshal(members[0].data, &manifest); err != nil {
		t.Fatal(err)
	}
	rest := change(members[1:])
	if !keep {
		listed := map[string]any{}
		for _, m := range rest {
			if m.hdr.Typeflag == tar.TypeReg {
				listed[m.hdr.Name] = map[string]any{"sha256": sha256Hex(m.data), "size": len(m.data)}
			}
		}
		manifest["members"] = listed
	}
	data, _ := json.Marshal(manifest)
	out := filepath.Join(t.TempDir(), "changed.tar")
	f, err := os.Create(out)
	if err != nil {
		t.Fatal(err)
	}
	tw := tar.NewWriter(f)
	all := append([]tarMember{{&tar.Header{Name: "manifest.json", Mode: 0o600, Size: int64(len(data)), Typeflag: tar.TypeReg}, data}}, rest...)
	for _, m := range all {
		m.hdr.Size = int64(len(m.data))
		if m.hdr.Typeflag != tar.TypeReg {
			m.hdr.Size = 0
		}
		if err := tw.WriteHeader(m.hdr); err != nil {
			t.Fatal(err)
		}
		tw.Write(m.data)
	}
	tw.Close()
	f.Close()
	return out
}

func check(t *testing.T, archive string) (string, string, error) {
	t.Helper()
	stage := t.TempDir()
	var out bytes.Buffer
	err := Check(archive, stage, &out)
	return out.String(), stage, err
}

func TestPackThenCheck(t *testing.T) {
	o := fakeServer(t)
	archive, inner, facts := packed(t, o)
	for _, want := range []string{"valid=2\n", "revoked=1\n", "sequence=1\n", "server_id="} {
		if !strings.Contains(facts, want) {
			t.Errorf("pack facts lack %q: %s", want, facts)
		}
	}
	names := map[string]bool{}
	for _, m := range readTar(t, archive) {
		names[m.hdr.Name] = true
		if m.hdr.Uname != "root" || m.hdr.Uid != 0 {
			t.Errorf("%s is not root's", m.hdr.Name)
		}
	}
	for _, want := range []string{"manifest.json", "pki/ca.crt", "pki/private/ca.key", "pki/issued/alice.crt",
		"server/server.conf", "darban/config", "darban/domain", "darban/identity", "clients/alice"} {
		if !names[want] {
			t.Errorf("the archive lacks %s", want)
		}
	}
	for _, never := range []string{"server/nat.nft", "darban/backup.conf", "pki/issued/notes.txt", "clients/.alice.tmp"} {
		if names[never] {
			t.Errorf("the archive holds %s", never)
		}
	}
	out, stage, err := check(t, archive)
	if err != nil {
		t.Fatalf("check: %v", err)
	}
	for _, want := range []string{"schema=1\n", "host=vpn1\n", "version=1.1.0\n", "valid=2\n", "revoked=1\n", "sequence=1\n", "users=0\n", "persons=1\n"} {
		if !strings.Contains(out, want) {
			t.Errorf("check lacks %q: %s", want, out)
		}
	}
	got, err := os.ReadFile(filepath.Join(stage, "server", "server.conf"))
	if err != nil || string(got) != serverConf {
		t.Errorf("server.conf in the stage: %q, %v", got, err)
	}
	// The outer manifest: the inner one without members, with paths and the archive's checksum.
	var buf bytes.Buffer
	if err := Outer(inner, archive, "recipient", testKey, &buf); err != nil {
		t.Fatal(err)
	}
	var m OuterManifest
	if err := json.Unmarshal(buf.Bytes(), &m); err != nil {
		t.Fatal(err)
	}
	sum, _ := sha256File(archive)
	if m.ArchiveSHA256 != sum || m.Encryption != "recipient" || m.Sequence != 1 || len(m.ServerID) != 32 ||
		m.Stores == nil || m.Stores.Identity != 1 || m.Clients.Valid != 2 || len(m.Paths) == 0 {
		t.Errorf("outer manifest: %+v", m)
	}
	if m.Recipient != KeyFingerprint(testKey) || strings.Contains(buf.String(), testKey) {
		t.Errorf("the manifest names the key by its fingerprint only: %q", m.Recipient)
	}
	if strings.Contains(buf.String(), `"members"`) {
		t.Error("the outer manifest lists the members' checksums")
	}
}

func TestCheckRefuses(t *testing.T) {
	o := fakeServer(t)
	good, _, _ := packed(t, o)
	reg := func(name, data string) tarMember {
		return tarMember{&tar.Header{Name: name, Mode: 0o600, Typeflag: tar.TypeReg}, []byte(data)}
	}
	replace := func(name, data string) func([]tarMember) []tarMember {
		return func(ms []tarMember) []tarMember {
			for i := range ms {
				if ms[i].hdr.Name == name {
					ms[i].data = []byte(data)
				}
			}
			return ms
		}
	}
	add := func(m tarMember) func([]tarMember) []tarMember {
		return func(ms []tarMember) []tarMember { return append(ms, m) }
	}
	cases := []struct {
		name   string
		keep   bool
		change func([]tarMember) []tarMember
		want   string
	}{
		{"extra member", false, add(reg("pki/evil.sh", "#!/bin/sh\n")), "not one a backup holds"},
		{"extra folder", false, add(tarMember{&tar.Header{Name: "etc/", Typeflag: tar.TypeDir, Mode: 0o700}, nil}), "is not one a backup holds"},
		{"symlink", false, add(tarMember{&tar.Header{Name: "clients/link", Typeflag: tar.TypeSymlink, Linkname: "/etc/shadow"}, nil}), "not a regular file"},
		{"hard link", false, add(tarMember{&tar.Header{Name: "clients/hard", Typeflag: tar.TypeLink, Linkname: "pki/ca.crt"}, nil}), "not a regular file"},
		{"twice", false, add(reg("darban/domain", "evil.example.com\n")), "appears twice"},
		{"too big", false, add(reg("clients/big", strings.Repeat("x", MaxFile+1))), "larger than"},
		{"absolute", false, add(reg("/etc/cron.d/evil", "x\n")), "not allowed"},
		{"dot dot", false, add(reg("clients/../../evil", "x\n")), "not allowed"},
		{"tampered", true, replace("pki/serial", "1004\n"), "does not match its checksum"},
		{"serial not hex", false, replace("pki/serial", "$(reboot)\n"), "pki/serial is not valid data"},
		{"settings with code", false, replace("darban/config", "DOWNLOAD_SSH_PORT=22\n$(rm -rf /)\n"), "darban/config is not valid data: line 2"},
		{"domain with code", false, replace("darban/domain", "a.example;reboot\n"), "darban/domain is not valid data"},
		{"record with code", false, replace("clients/alice", "first_seen=1\n`reboot`\n"), "clients/alice is not valid data"},
		{"index row", false, replace("pki/index.txt", "V\tnot a row\n"), "pki/index.txt is not valid data"},
		{"certificate", false, replace("pki/issued/alice.crt", "-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----\n"), "pki/issued/alice.crt is not valid data"},
		{"no PEM", false, replace("server/server.key", "#!/bin/sh\n"), "server/server.key is not valid data"},
		{"NUL", false, replace("server/server.conf", Mark+"\n\x00"), "server/server.conf is not valid data"},
		{"another CA", false, replace("pki/ca.crt", certOf(t)), "another CA"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			bad := changed(t, good, c.keep, c.change)
			_, stage, err := check(t, bad)
			if err == nil || !strings.Contains(err.Error(), c.want) {
				t.Fatalf("got %v, want %q", err, c.want)
			}
			if entries, _ := os.ReadDir(stage); len(entries) != 0 {
				t.Errorf("a refused archive wrote %d entries into the stage", len(entries))
			}
		})
	}
}

// CheckScratch writes the same files and prints the same facts as Check, and refuses a bad archive the same way.
func TestCheckScratchIsCheckWithoutTheSync(t *testing.T) {
	o := fakeServer(t)
	good, _, _ := packed(t, o)
	wantOut, wantStage, err := check(t, good)
	if err != nil {
		t.Fatal(err)
	}
	stage := t.TempDir()
	var out bytes.Buffer
	if err := CheckScratch(good, stage, &out); err != nil {
		t.Fatal(err)
	}
	if out.String() != wantOut {
		t.Errorf("facts differ:\n%s\n%s", out.String(), wantOut)
	}
	files := func(root string) map[string]string {
		got := map[string]string{}
		filepath.Walk(root, func(p string, fi os.FileInfo, err error) error {
			if err == nil && fi.Mode().IsRegular() {
				b, _ := os.ReadFile(p)
				rel, _ := filepath.Rel(root, p)
				got[filepath.ToSlash(rel)] = string(b)
			}
			return nil
		})
		return got
	}
	a, b := files(stage), files(wantStage)
	if len(a) == 0 || len(a) != len(b) {
		t.Fatalf("%d files, want %d", len(a), len(b))
	}
	for n, v := range b {
		if a[n] != v {
			t.Errorf("%s differs", n)
		}
	}
	bad := changed(t, good, false, func(ms []tarMember) []tarMember {
		return append(ms, tarMember{&tar.Header{Name: "pki/evil.sh", Mode: 0o600, Typeflag: tar.TypeReg}, []byte("x")})
	})
	badStage := t.TempDir()
	if err := CheckScratch(bad, badStage, io.Discard); err == nil || !strings.Contains(err.Error(), "not one a backup holds") {
		t.Fatalf("got %v", err)
	}
	if entries, _ := os.ReadDir(badStage); len(entries) != 0 {
		t.Errorf("a refused archive wrote %d entries", len(entries))
	}
}

// certOf is a certificate of another CA, so the manifest's fingerprint no longer matches pki/ca.crt.
func certOf(t *testing.T) string {
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	tpl := &x509.Certificate{SerialNumber: big.NewInt(7), Subject: pkix.Name{CommonName: "Other"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour), IsCA: true, BasicConstraintsValid: true}
	return certPEM(t, tpl, tpl, key, key)
}

func TestCheckRefusesManifests(t *testing.T) {
	o := fakeServer(t)
	good, _, _ := packed(t, o)
	edit := func(f func(string) string) string {
		ms := readTar(t, good)
		ms[0].data = []byte(f(string(ms[0].data)))
		out := filepath.Join(t.TempDir(), "m.tar")
		file, _ := os.Create(out)
		tw := tar.NewWriter(file)
		for _, m := range ms {
			m.hdr.Size = int64(len(m.data))
			tw.WriteHeader(m.hdr)
			tw.Write(m.data)
		}
		tw.Close()
		file.Close()
		return out
	}
	cases := map[string]struct {
		edit func(string) string
		want string
	}{
		"unknown key":     {func(s string) string { return strings.Replace(s, `"schema"`, `"extra": 1, "schema"`, 1) }, "unknown key"},
		"key in case":     {func(s string) string { return strings.Replace(s, `"host"`, `"Host"`, 1) }, "differs only in case"},
		"key twice":       {func(s string) string { return strings.Replace(s, `"host": "vpn1"`, `"host": "vpn1", "host": "x"`, 1) }, "twice"},
		"schema":          {func(s string) string { return strings.Replace(s, `"schema": 1`, `"schema": 2`, 1) }, "schema this version does not know"},
		"not JSON":        {func(string) string { return "{" }, "manifest.json is not valid"},
		"identity":        {func(s string) string { return strings.Replace(s, `"identity": 1`, `"identity": 2`, 1) }, "identity directory of version 2"},
		"a store no more": {func(s string) string { return strings.Replace(s, `"identity": 1`, `"credit": 1, "identity": 1`, 1) }, "unknown key"},
		"bad server ID":   {func(s string) string { return strings.Replace(s, `"server_id": "`, `"server_id": "x`, 1) }, "server ID"},
	}
	for name, c := range cases {
		t.Run(name, func(t *testing.T) {
			_, _, err := check(t, edit(c.edit))
			if err == nil || !strings.Contains(err.Error(), c.want) {
				t.Fatalf("got %v, want %q", err, c.want)
			}
		})
	}
	// A manifest of v1.0 has no server_id, sequence or stores, and its backup no store: it is restored.
	if err := os.Remove(o.Identity); err != nil {
		t.Fatal(err)
	}
	good, _, _ = packed(t, o)
	_, _, err := check(t, edit(func(s string) string {
		var m map[string]any
		json.Unmarshal([]byte(s), &m)
		delete(m, "server_id")
		delete(m, "sequence")
		delete(m, "stores")
		data, _ := json.Marshal(m)
		return string(data)
	}))
	if err != nil {
		t.Fatalf("a manifest of v1.0: %v", err)
	}
}

// G19a: the identity directory is a member of the closed list, recorded in the manifest's stores, and comes out of
// a check as it went in; one that is not valid, or that the manifest does not name, refuses the archive.
func TestTheIdentityDirectoryRoundTrips(t *testing.T) {
	o := fakeServer(t)
	good, _, _ := packed(t, o)
	_, stage, err := check(t, good)
	if err != nil {
		t.Fatalf("check: %v", err)
	}
	got, err := os.ReadFile(filepath.Join(stage, "darban", "identity"))
	if err != nil || string(got) != identityFile {
		t.Fatalf("the identity directory in the stage: %q, %v", got, err)
	}
	if err := identity.Parse(got); err != nil {
		t.Errorf("it does not read as a directory: %v", err)
	}
	without := changed(t, good, false, func(ms []tarMember) []tarMember {
		var out []tarMember
		for _, m := range ms {
			if m.hdr.Name != "darban/identity" {
				out = append(out, m)
			}
		}
		return out
	})
	if _, _, err := check(t, without); err == nil || !strings.Contains(err.Error(), "do not agree on the identity directory") {
		t.Errorf("a manifest naming a directory the archive lacks: %v", err)
	}
	damaged := changed(t, good, false, func(ms []tarMember) []tarMember {
		for i := range ms {
			if ms[i].hdr.Name == "darban/identity" {
				ms[i].data = []byte(strings.Replace(identityFile, `"role": "owner"`, `"role": "root"`, 1))
			}
		}
		return ms
	})
	if _, _, err := check(t, damaged); err == nil || !strings.Contains(err.Error(), "darban/identity is not valid data") {
		t.Errorf("a directory that is not valid: %v", err)
	}
	// A server without a directory makes a backup without one, which says so.
	if err := os.Remove(o.Identity); err != nil {
		t.Fatal(err)
	}
	archive, inner, _ := packed(t, o)
	if _, _, err := check(t, archive); err != nil {
		t.Fatalf("a backup without a directory: %v", err)
	}
	var m Inner
	if err := readManifest(inner, &m); err != nil || m.Stores == nil || m.Stores.Identity != 0 {
		t.Errorf("its manifest: %+v, %v", m.Stores, err)
	}
	if _, ok := m.Members["darban/identity"]; ok {
		t.Error("it holds a directory")
	}
}

func TestCheckNeedsAnEmptyStage(t *testing.T) {
	o := fakeServer(t)
	good, _, _ := packed(t, o)
	stage := t.TempDir()
	write(t, filepath.Join(stage, "x"), "x")
	if err := Check(good, stage, io.Discard); err == nil || !strings.Contains(err.Error(), "not empty") {
		t.Fatalf("got %v", err)
	}
}

func TestServerIDIsMadeOnce(t *testing.T) {
	path := filepath.Join(t.TempDir(), "state", "server-id")
	first, err := ServerID(path)
	if err != nil || len(first) != 32 {
		t.Fatalf("first: %q %v", first, err)
	}
	again, err := ServerID(path)
	if err != nil || again != first {
		t.Fatalf("again: %q %v, want %q", again, err, first)
	}
	info, _ := os.Stat(path)
	if info.Mode().Perm() != 0o600 {
		t.Errorf("mode %v", info.Mode().Perm())
	}
	// A file that holds no ID is never replaced (H6).
	write(t, path, "damaged\n")
	if _, err := ServerID(path); err == nil {
		t.Fatal("a damaged ID was accepted")
	}
	if data, _ := os.ReadFile(path); string(data) != "damaged\n" {
		t.Errorf("the damaged file was replaced: %q", data)
	}
	if entries, _ := os.ReadDir(filepath.Dir(path)); len(entries) != 1 {
		t.Errorf("a temporary file was left: %d entries", len(entries))
	}
}

// backupSet makes archives with manifests in dir: sequence i+1 and the modification time times[i].
func backupSet(t *testing.T, dir string, times []time.Time) []string {
	var names []string
	for i, when := range times {
		name := "darban-pki-h-" + when.UTC().Format("20060102T150405Z") + "-" + string(rune('a'+i)) + ".tar.age"
		write(t, filepath.Join(dir, name), "age")
		m := OuterManifest{Schema: Schema, Sequence: uint64(i + 1), Archive: name}
		data, _ := json.Marshal(m)
		write(t, filepath.Join(dir, manifestOf(name)), string(data))
		os.Chtimes(filepath.Join(dir, name), when, when)
		names = append(names, name)
	}
	return names
}

func exists(path string) bool { _, err := os.Lstat(path); return err == nil }

func TestPruneWithAClockSetBack(t *testing.T) {
	// F-M09: the clock went back a year before the newest backup was made. By modification time it is the oldest,
	// so it would be deleted; by sequence it is the newest, and it stays.
	dir := t.TempDir()
	base := time.Now()
	var times []time.Time
	for i := 0; i < 15; i++ {
		times = append(times, base.Add(time.Duration(i)*time.Hour))
	}
	times = append(times, base.AddDate(-1, 0, 0))
	names := backupSet(t, dir, times)
	newest := names[len(names)-1]
	os.Symlink(newest, filepath.Join(dir, "latest.tar.age"))
	if err := Prune(dir, 14, newest); err != nil {
		t.Fatal(err)
	}
	if !exists(filepath.Join(dir, newest)) || !exists(filepath.Join(dir, manifestOf(newest))) {
		t.Fatal("the backup just made was pruned")
	}
	for _, gone := range names[:2] {
		if exists(filepath.Join(dir, gone)) || exists(filepath.Join(dir, manifestOf(gone))) {
			t.Errorf("%s, of the lowest sequences, was kept", gone)
		}
	}
	for _, kept := range names[2:] {
		if !exists(filepath.Join(dir, kept)) {
			t.Errorf("%s was pruned", kept)
		}
	}
	// The next sequence follows the highest, whatever the times.
	if next, _ := nextSequence(dir); next != 17 {
		t.Errorf("next sequence %d, want 17", next)
	}
}

func TestPruneKeepsWhatLatestNames(t *testing.T) {
	dir := t.TempDir()
	var times []time.Time
	for i := 0; i < 5; i++ {
		times = append(times, time.Now().Add(time.Duration(i)*time.Minute))
	}
	names := backupSet(t, dir, times)
	os.Symlink(names[0], filepath.Join(dir, "latest.tar.age"))
	if err := Prune(dir, 2, names[4]); err != nil {
		t.Fatal(err)
	}
	for i, want := range []bool{true, false, false, true, true} {
		if exists(filepath.Join(dir, names[i])) != want {
			t.Errorf("%s: kept %v, want %v", names[i], !want, want)
		}
	}
}

func TestPruneOrdersBackupsOfV10AfterNewerOnes(t *testing.T) {
	dir := t.TempDir()
	old := filepath.Join(dir, "darban-pki-h-20990101T000000Z.tar.age")
	write(t, old, "age")
	write(t, filepath.Join(dir, manifestOf(filepath.Base(old))), `{"schema": 1, "archive": "x"}`)
	names := backupSet(t, dir, []time.Time{time.Now().AddDate(-2, 0, 0)})
	if err := Prune(dir, 1, ""); err != nil {
		t.Fatal(err)
	}
	if exists(old) || !exists(filepath.Join(dir, names[0])) {
		t.Error("a backup of v1.0 with a later time outranked a newer one with a sequence")
	}
}

func TestValue(t *testing.T) {
	o := fakeServer(t)
	archive, inner, _ := packed(t, o)
	manifest := filepath.Join(t.TempDir(), "m.json")
	var buf bytes.Buffer
	if err := Outer(inner, archive, "passphrase", "", &buf); err != nil {
		t.Fatal(err)
	}
	write(t, manifest, buf.String())
	var out bytes.Buffer
	if err := Value(manifest, archive, "encryption", &out); err != nil || out.String() != "passphrase\n" {
		t.Fatalf("%q %v", out.String(), err)
	}
	f, _ := os.OpenFile(archive, os.O_APPEND|os.O_WRONLY, 0)
	f.WriteString("x")
	f.Close()
	if err := Value(manifest, archive, "created", io.Discard); err != errNoValue {
		t.Fatalf("an archive changed since: %v", err)
	}
}

func TestConfForms(t *testing.T) {
	dir := t.TempDir()
	conf := filepath.Join(dir, "server.conf")
	run := func(text string) (string, string, error) {
		write(t, conf, text)
		var out, notes bytes.Buffer
		err := Conf(conf, "/etc/openvpn/server", "nobody", &out, &notes)
		return out.String(), notes.String(), err
	}
	out, _, err := run(serverConf)
	if err != nil || out != serverConf {
		t.Fatalf("UDP is not written back byte for byte: %v\n%s", err, out)
	}
	out, _, err = run(strings.Replace(serverConf, "proto udp4", "proto tcp4-server", 1))
	if err != nil || !strings.Contains(out, "port 1194\nproto tcp4-server\n") || strings.Contains(out, "explicit-exit-notify") {
		t.Fatalf("TCP: %v\n%s", err, out)
	}
	both := strings.Replace(strings.Replace(serverConf, "port 1194", "local * 1194 udp", 1), "proto udp4", "local * 443 tcp", 1)
	out, notes, err := run(both + "port-share 127.0.0.1 1500 /run/darban-port-share\n")
	if err != nil || !strings.Contains(out, "local * 1194 udp\nlocal * 443 tcp\ndev tun") || strings.Contains(out, "port-share") ||
		!strings.Contains(notes, "port-share, is not restored") || !strings.Contains(out, "explicit-exit-notify 1") {
		t.Fatalf("both: %v\n%s\n%s", err, out, notes)
	}
	for text, want := range map[string]string{
		strings.Replace(both, "local * 443 tcp", "local * 1195 udp", 1):     "names udp twice",
		serverConf + "local * 443 tcp\n":                                    "neither one port and proto",
		serverConf + "local 0.0.0.0 443 tcp\n":                              "line 25, local",
		strings.Replace(serverConf, "proto udp4", "proto tcp6", 1):          "line 3, proto",
		serverConf + "up /bin/sh\n":                                         "line 25, up",
		"port 1194\n":                                                       "not made by this tool's setup",
		strings.Replace(serverConf, "server 10.8.0.0", "server 8.8.8.0", 1): "line 6, server",
	} {
		if _, _, err := run(text); err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("got %v, want %q", err, want)
		}
	}
	_, notes, err = run(strings.Replace(serverConf, "dh none", "dh dh.pem", 1))
	if err != nil || !strings.Contains(notes, "line 12, dh, differs from the template") {
		t.Errorf("a template line that differs: %v %q", err, notes)
	}
}

// The user OpenVPN runs as is this server's, whichever of the two the backup names. Another one is not read.
func TestConfUser(t *testing.T) {
	conf := filepath.Join(t.TempDir(), "server.conf")
	own := strings.Replace(serverConf, "user nobody\ngroup nogroup\n", "user darban-openvpn\ngroup darban-openvpn\n", 1)
	other := strings.Replace(serverConf, "user nobody\ngroup nogroup\n", "user www-data\ngroup root\n", 1)
	for _, c := range []struct{ name, backup, user, want, notes string }{
		{"nobody on nobody", serverConf, "nobody", serverConf, ""},
		{"its own on its own", own, "darban-openvpn", own, ""},
		{"nobody on its own", serverConf, "darban-openvpn", own, ""},
		{"its own on nobody", own, "nobody", serverConf, ""},
		{"another on its own", other, "darban-openvpn", own, "NOTE: line 19, user, differs from the template; the template is used\n" +
			"NOTE: line 20, group, differs from the template; the template is used\n"},
	} {
		write(t, conf, c.backup)
		var out, notes bytes.Buffer
		if rc := Run([]string{"conf", "--conf", conf, "--server-dir", "/etc/openvpn/server", "--user", c.user}, &out, &notes); rc != 0 ||
			out.String() != c.want || notes.String() != c.notes {
			t.Errorf("%s: %d %q\n%s", c.name, rc, notes.String(), out.String())
		}
	}
	for _, user := range []string{"", "root", "www-data"} {
		var out, notes bytes.Buffer
		if rc := Run([]string{"conf", "--conf", conf, "--server-dir", "/etc/openvpn/server", "--user", user}, &out, &notes); rc != 2 || out.Len() != 0 {
			t.Errorf("the user %q is taken: %d", user, rc)
		}
	}
}

func TestRunExitCodes(t *testing.T) {
	var out, errText bytes.Buffer
	if rc := Run([]string{"check", "--archive", "x"}, &out, &errText); rc != 2 || !strings.Contains(errText.String(), "darban-core backup") {
		t.Errorf("a usage error: %d %q", rc, errText.String())
	}
	errText.Reset()
	dir := t.TempDir()
	if rc := Run([]string{"check", "--archive", filepath.Join(dir, "none.tar"), "--stage", dir}, &out, &errText); rc != 2 ||
		!strings.HasPrefix(errText.String(), "REFUSED: the archive cannot be read") {
		t.Errorf("a missing archive: %d %q", rc, errText.String())
	}
}
