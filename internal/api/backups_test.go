package api

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"testing"
	"time"

	v1 "github.com/MohZeh/Darban-VPN/v2/api/v1"
	"github.com/MohZeh/Darban-VPN/v2/internal/backup"
	"github.com/MohZeh/Darban-VPN/v2/internal/identity"
)

const (
	ageHeader = "age-encryption.org/v1\n"
	publicKey = "age1qyqszqgpqyqszqgpqyqszqgpqyqszqgpqyqszqgpqyqszqgpqyqs3290gq"
)

// backupServer is a server with an empty folder of backups.
func backupServer(t *testing.T) *server {
	t.Helper()
	srv := newServer(t)
	srv.Host.Backups = t.TempDir()
	return srv
}

// backup writes a backup of data and its manifest, and returns its ID as backup.list gives it.
func (srv *server) backup(name string, sequence uint64, data []byte) string {
	srv.t.Helper()
	archive := "darban-pki-" + name + ".tar.age"
	sum := sha256.Sum256(data)
	manifest, err := json.Marshal(&backup.OuterManifest{Archive: archive, ArchiveSHA256: hex.EncodeToString(sum[:]),
		Created: "2026-12-16T08:00:00Z", Encryption: "recipient", Paths: []string{}, Schema: backup.Schema, Sequence: sequence})
	if err != nil {
		srv.t.Fatal(err)
	}
	for file, text := range map[string][]byte{archive: data, "darban-pki-" + name + ".manifest.json": manifest} {
		if err := os.WriteFile(filepath.Join(srv.Host.Backups, file), text, 0o600); err != nil {
			srv.t.Fatal(err)
		}
	}
	id := sha256.Sum256([]byte(archive))
	return hex.EncodeToString(id[:8])
}

func (srv *server) opened(id string) v1.Download {
	srv.t.Helper()
	var d v1.Download
	result(srv.t, srv.as(srv.owner, "backup.download", fmt.Sprintf(`{"backup":%q}`, id)), &d)
	return d
}

func (srv *server) part(m member, download string, offset int64) v1.Response {
	srv.t.Helper()
	return srv.as(m, "backup.download_part", fmt.Sprintf(`{"download":%q,"offset":%d}`, download, offset))
}

// locked is a file as age leaves one, of size bytes.
func locked(size int) []byte {
	data := []byte(ageHeader)
	for i := 0; len(data) < size; i++ {
		data = append(data, byte(i%251))
	}
	return data
}

func TestABackupIsListedAndReadInParts(t *testing.T) {
	srv := backupServer(t)
	data := locked(v1.DownloadPartSize*2 + 777)
	srv.backup("host-a-20261215T080000Z", 1, locked(100))
	id := srv.backup("host-a-20261216T080000Z", 2, data)
	// What is no whole backup is not listed: no manifest, a manifest that cannot be read, a link.
	os.WriteFile(filepath.Join(srv.Host.Backups, "darban-pki-alone.tar.age"), data, 0o600)
	os.WriteFile(filepath.Join(srv.Host.Backups, "darban-pki-bad.tar.age"), data, 0o600)
	os.WriteFile(filepath.Join(srv.Host.Backups, "darban-pki-bad.manifest.json"), []byte("{"), 0o600)
	var list v1.Backups
	resp := srv.as(srv.owner, "backup.list", `{}`)
	result(t, resp, &list)
	if len(list.Backups) != 2 || list.Backups[0].ID != id || list.Backups[0].Size != int64(len(data)) ||
		list.Backups[0].Created != time.Date(2026, 12, 16, 8, 0, 0, 0, time.UTC).Unix() {
		t.Fatalf("the list: %+v", list)
	}
	if strings.Contains(string(resp.Result), "host-a") {
		t.Errorf("the list names the server: %s", resp.Result)
	}
	d := srv.opened(id)
	if d.Size != int64(len(data)) || d.SHA256 != list.Backups[0].SHA256 || d.Expires != srv.now.Add(DownloadLife).Unix() || len(d.Download) != 32 {
		t.Fatalf("the download: %+v", d)
	}
	var whole []byte
	for int64(len(whole)) < d.Size {
		var p v1.DownloadPart
		result(t, srv.part(srv.owner, d.Download, int64(len(whole))), &p)
		if len(p.Data) == 0 || len(p.Data) > v1.DownloadPartSize || p.Size != d.Size || p.Offset != int64(len(whole)) {
			t.Fatalf("a part: offset %d, %d bytes of %d", p.Offset, len(p.Data), p.Size)
		}
		whole = append(whole, p.Data...)
	}
	if !bytes.Equal(whole, data) {
		t.Error("the parts are not the backup")
	}
	// The last part does not end it: until it expires, any part is given again.
	var again v1.DownloadPart
	result(t, srv.part(srv.owner, d.Download, 5), &again)
	if !bytes.Equal(again.Data, data[5:5+v1.DownloadPartSize]) {
		t.Error("a part read again is another")
	}
	for _, offset := range []int64{-1, d.Size, d.Size + 1} {
		if resp := srv.part(srv.owner, d.Download, offset); resp.Error != "invalid" {
			t.Errorf("offset %d: %+v", offset, resp)
		}
	}
	srv.now = srv.now.Add(DownloadLife)
	notFound(t, "a download past its time", srv.part(srv.owner, d.Download, 0))
	if len(srv.asked) != 0 {
		t.Errorf("a download ran darban: %v", srv.asked)
	}
}

func TestADownloadIsOfWhoBeganIt(t *testing.T) {
	srv := backupServer(t)
	d := srv.opened(srv.backup("x", 1, locked(100)))
	other := srv.add(identity.Owner)
	notFound(t, "the download of another owner", srv.part(other, d.Download, 0))
	notFound(t, "a download nobody began", srv.part(srv.owner, strings.Repeat("0", 32), 0))
	// Reading the list is for the staff; the bytes are an owner's only.
	for _, role := range []identity.Role{identity.Operator, identity.Viewer} {
		m := srv.add(role)
		if resp := srv.part(m, d.Download, 0); resp.Error != "role_forbidden" {
			t.Errorf("%s reads a part: %+v", role, resp)
		}
	}
	// Each person holds a few at once: a new one ends their oldest, and nobody else's.
	id := srv.backup("y", 2, locked(50))
	for range maxOwnDownloads {
		srv.opened(id)
	}
	notFound(t, "the oldest of too many", srv.part(srv.owner, d.Download, 0))
	// The store holds no ID.
	newest := srv.opened(id)
	data, err := os.ReadFile(filepath.Join(srv.Dir, DownloadsFile))
	if err != nil || bytes.Contains(data, []byte(newest.Download)) {
		t.Errorf("%s holds a download's ID: %v, %s", DownloadsFile, err, data)
	}
}

// H1: a backup is named by its ID only, and what is handed out is a file age has locked, the same from the first part to
// the last.
func TestNothingButALockedBackupIsHandedOut(t *testing.T) {
	srv := backupServer(t)
	id := srv.backup("x", 1, locked(100))
	for _, name := range []string{"", "/etc/shadow", "../darban-pki-x.tar.age", "darban-pki-x.tar.age", "latest.tar.age",
		"https://example.com/b.tar.age", strings.ToUpper(id) + "0", id + "/../x"} {
		resp := srv.as(srv.owner, "backup.download", fmt.Sprintf(`{"backup":%q}`, name))
		notFound(t, fmt.Sprintf("backup %q", name), resp)
		if name != "" && strings.Contains(resp.Detail, name) {
			t.Errorf("the refusal repeats %q: %s", name, resp.Detail)
		}
	}
	// A key left in the folder under the name of a backup, with a manifest that agrees, is still not given out.
	plain := srv.backup("plain", 2, []byte("-----BEGIN PRIVATE KEY-----\nnot locked by age\n"))
	if resp := srv.as(srv.owner, "backup.download", fmt.Sprintf(`{"backup":%q}`, plain)); resp.Error != "conflict" {
		t.Errorf("a file age did not lock: %+v", resp)
	}
	path := filepath.Join(srv.Host.Backups, "darban-pki-x.tar.age")
	d := srv.opened(id)
	// Another file of the same size in its place: an error, never parts of two.
	changed := locked(100)
	changed[99]++
	os.WriteFile(path, changed, 0o600)
	os.Chtimes(path, time.Now(), time.Now().Add(time.Minute))
	resp := srv.part(srv.owner, d.Download, 0)
	if resp.Error != "conflict" || strings.Contains(resp.Detail, "darban-pki") {
		t.Errorf("a backup that was replaced: %+v", resp)
	}
	// And that file does not begin a download, since its manifest names other bytes.
	if resp := srv.as(srv.owner, "backup.download", fmt.Sprintf(`{"backup":%q}`, id)); resp.Error != "conflict" {
		t.Errorf("a backup that is not as its manifest says: %+v", resp)
	}
	gone := srv.backup("gone", 3, locked(100))
	d = srv.opened(gone)
	os.Remove(filepath.Join(srv.Host.Backups, "darban-pki-gone.tar.age"))
	notFound(t, "a backup pruned meanwhile", srv.part(srv.owner, d.Download, 0))
	if runtime.GOOS != "windows" {
		id := srv.backup("linked", 4, locked(100))
		d := srv.opened(id)
		path := filepath.Join(srv.Host.Backups, "darban-pki-linked.tar.age")
		os.Rename(path, filepath.Join(srv.Host.Backups, "elsewhere"))
		if err := os.Symlink("elsewhere", path); err != nil {
			t.Fatal(err)
		}
		if resp := srv.part(srv.owner, d.Download, 0); resp.Error != "conflict" {
			t.Errorf("a link in the place of the backup: %+v", resp)
		}
		notFound(t, "a link is not listed", srv.as(srv.owner, "backup.download", fmt.Sprintf(`{"backup":%q}`, id)))
	}
}

// A part asked for again with its request_id is read again, and kept nowhere, and a damaged store of downloads is refused and left as it was (H6).
func TestWhatADownloadKeeps(t *testing.T) {
	srv := backupServer(t)
	data := append(locked(100), []byte("a part of the backup")...)
	d := srv.opened(srv.backup("x", 1, data))
	params := fmt.Sprintf(`{"download":%q,"offset":0}`, d.Download)
	first := srv.withID(srv.owner, "backup.download_part", "part-1", params)
	var p v1.DownloadPart
	result(t, first, &p)
	var again v1.DownloadPart
	if result(t, srv.withID(srv.owner, "backup.download_part", "part-1", params), &again); !bytes.Equal(again.Data, p.Data) {
		t.Errorf("a part again under its ID: %+v", again)
	}
	if _, err := os.Stat(filepath.Join(srv.Dir, RequestsFile)); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("a part is in the store of request IDs: %v", err)
	}
	encoded, _ := json.Marshal(p.Data)
	for _, file := range []string{DownloadsFile, AuditFile} {
		kept, err := os.ReadFile(filepath.Join(srv.Dir, file))
		if err != nil || bytes.Contains(kept, encoded[1:40]) || bytes.Contains(kept, []byte(d.Download)) {
			t.Errorf("%s: %v, or it holds a part or its ID", file, err)
		}
	}
	path := filepath.Join(srv.Dir, DownloadsFile)
	for _, text := range []string{"", "{}", `{"version":1}`, `{"downloads":[]}`, `{"version":2,"downloads":[]}`, `{"version":1,"downloads":null}`, "not json"} {
		if err := os.WriteFile(path, []byte(text), 0o600); err != nil {
			t.Fatal(err)
		}
		if resp := srv.part(srv.owner, d.Download, 0); resp.Error != "internal" {
			t.Errorf("a store of %q: %+v", text, resp)
		}
		if now, _ := os.ReadFile(path); string(now) != text {
			t.Errorf("the damaged store was written over: %q", now)
		}
	}
}

func (srv *server) setKey(key string) v1.Response {
	srv.t.Helper()
	params, _ := json.Marshal(v1.BackupSetKeyParams{PublicKey: key})
	return srv.send(Socket, v1.Request{Verb: "backup.set_key", Session: session(srv.owner), Params: params,
		Recheck: &v1.Recheck{Password: password}})
}

func TestTheBackupKeyIsAPublicOne(t *testing.T) {
	srv := backupServer(t)
	params := fmt.Sprintf(`{"public_key":%q}`, publicKey)
	if resp := srv.as(srv.owner, "backup.set_key", params); resp.Error != "reauth_required" {
		t.Errorf("without the password again: %+v", resp)
	}
	private := "AGE-SECRET-KEY-1" + strings.Repeat("Q", 58)
	for what, key := range map[string]string{"a private key": private, "in lower case": strings.ToLower(private),
		"a wrong letter": publicKey[:61] + "p", "a path": "/root/key.txt", "a URL": "https://example.com/key.txt",
		"a command": "age1$(id)", "an option": "--recipients-file=/root/key.txt", "nothing": ""} {
		resp := srv.setKey(key)
		if resp.Error != "invalid" || key != "" && strings.Contains(resp.Detail, key) {
			t.Errorf("%s: %+v", what, resp)
		}
	}
	if len(srv.asked) != 0 {
		t.Fatalf("darban was asked %v", srv.asked)
	}
	audit, err := os.ReadFile(filepath.Join(srv.Dir, AuditFile))
	if err != nil || strings.Contains(strings.ToUpper(string(audit)), "SECRET-KEY") {
		t.Errorf("the audit holds a private key: %v", err)
	}
	name := backup.KeyFingerprint(publicKey)
	srv.answer = doc("backup set-key", "ok", 0, "null", `{"kind":"backup_key","fields":{"fingerprint":"`+name+`","changed":"1796083200"}}`)
	var set v1.BackupKey
	result(t, srv.setKey(publicKey), &set)
	want := []string{"backup", "set-key", "--json", "--caller", "person:" + srv.owner.id, "--", publicKey}
	if set != (v1.BackupKey{Fingerprint: name, Changed: 1796083200}) || len(srv.asked) != 1 || !slices.Equal(srv.asked[0], want) {
		t.Errorf("%+v; darban was asked %v, want %v", set, srv.asked, want)
	}
	// The same key again, set before its time was written down.
	srv.answer = doc("backup set-key", "ok", 0, "null", `{"kind":"backup_key","fields":{"fingerprint":"`+name+`","changed":"0"}}`)
	result(t, srv.setKey(publicKey), &set)
	if set.Changed != 0 {
		t.Errorf("a key with no time: %+v", set)
	}
	// Done, and not said when.
	srv.answer = doc("backup set-key", "ok", 0, "null", "")
	if resp := srv.setKey(publicKey); resp.Status != v1.StatusPartial || resp.Partial[0].What != partResult {
		t.Errorf("without its record: %+v", resp)
	}
}

func TestBackupNowIsAJobAndSaysWhyNot(t *testing.T) {
	srv := backupServer(t)
	job := strings.Repeat("ab", 16)
	srv.answer = doc("job start", "ok", 0, "null", `{"kind":"job","fields":{"id":"`+job+`","what":"backup.now"}}`)
	operator := srv.add(identity.Operator)
	var ref v1.JobRef
	result(t, srv.as(operator, "backup.now", `{}`), &ref)
	want := []string{"job", "start", "--json", "--actor", "person:" + operator.id, "--", "backup.now"}
	if ref.Job != job || len(srv.asked) != 1 || !slices.Equal(srv.asked[0], want) {
		t.Errorf("%+v; darban was asked %v, want %v", ref, srv.asked, want)
	}
	for _, word := range []string{"restore_unfinished", "no_key", "no_age"} {
		srv.answer = doc("job start", "failed", 1, "unavailable", `{"kind":"why","fields":{"word":"`+word+`"}}`)
		if resp := srv.as(operator, "backup.now", `{}`); resp.Error != "unavailable" || !strings.HasSuffix(resp.Detail, ": "+word) {
			t.Errorf("%s: %+v", word, resp)
		}
	}
	// A path or a name of a file is no parameter of it.
	if resp := srv.as(operator, "backup.now", `{"to":"/root/b.tar"}`); resp.Error != "bad_request" {
		t.Errorf("a path: %+v", resp)
	}
}

func TestTheBlocklistIsFixed(t *testing.T) {
	srv := backupServer(t)
	crl := `{"kind":"crl","fields":{"revoked":"6","next_update":"1798675200"}}`
	var fixed v1.CRLFixed
	srv.answer = doc("crl fix", "ok", 0, "null", `{"kind":"repair","fields":{"what":"none"}},`+crl)
	result(t, srv.as(srv.owner, "crl.fix", `{}`), &fixed)
	if fixed != (v1.CRLFixed{Revoked: 6, NextUpdate: 1798675200}) || len(srv.asked) != 1 ||
		!slices.Equal(srv.asked[0], []string{"crl", "fix", "--json", "--"}) {
		t.Errorf("%+v; darban was asked %v", fixed, srv.asked)
	}
	srv.answer = doc("crl fix", "ok", 0, "null", `{"kind":"repair","fields":{"what":"crl"}},{"kind":"open_session","fields":{"name":"`+saraProfile+`"}},`+crl)
	resp := srv.as(srv.owner, "crl.fix", `{}`)
	if resp.Status != v1.StatusPartial || len(resp.Partial) != 1 || resp.Partial[0].What != partSession || resp.Partial[0].ID != saraProfile {
		t.Errorf("a session that stayed open: %+v", resp)
	}
	srv.answer = doc("crl fix", "partial", 3, "error", `{"kind":"repair","fields":{"what":"crl"}},{"kind":"partial","fields":{"what":"links","id":"-","detail":"left"}},`+crl)
	resp = srv.as(srv.owner, "crl.fix", `{}`)
	if resp.Status != v1.StatusPartial || len(resp.Partial) != 1 || resp.Partial[0].What != "links" {
		t.Errorf("links that are left: %+v", resp)
	}
	srv.answer = doc("crl fix", "ok", 0, "null", "")
	if resp = srv.as(srv.owner, "crl.fix", `{}`); resp.Status != v1.StatusPartial || resp.Partial[0].What != partResult {
		t.Errorf("without its record: %+v", resp)
	}
	srv.answer = doc("crl fix", "failed", 1, "unavailable", "")
	if resp = srv.as(srv.owner, "crl.fix", `{}`); resp.Error != "unavailable" {
		t.Errorf("a repair that failed: %+v", resp)
	}
}
