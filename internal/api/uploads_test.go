package api

import (
	"bytes"
	"crypto/sha256"
	"encoding/base64"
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
	"github.com/MohZeh/Darban-VPN/v2/internal/identity"
)

// uploadServer is a server with a folder of uploads that is not made yet, and room in it.
func uploadServer(t *testing.T) *server {
	t.Helper()
	srv := newServer(t)
	srv.Host.Uploads = filepath.Join(t.TempDir(), "uploads")
	room(t, 1<<30)
	return srv
}

func room(t *testing.T, bytes int64) {
	t.Helper()
	saved := freeSpace
	freeSpace = func(string) (int64, error) { return bytes, nil }
	t.Cleanup(func() { freeSpace = saved })
}

// sendPart sends data as the part of upload at offset, of a file of size bytes.
func (srv *server) sendPart(m member, upload string, offset, size int64, data []byte) v1.Response {
	srv.t.Helper()
	params, err := json.Marshal(v1.UploadPartParams{Upload: upload, Offset: offset, Size: size, Data: data})
	if err != nil {
		srv.t.Fatal(err)
	}
	return srv.as(m, "restore.upload_part", string(params))
}

func (srv *server) seal(m member, upload string, size int, sum string) v1.Response {
	srv.t.Helper()
	return srv.as(m, "restore.upload", fmt.Sprintf(`{"upload":%q,"size":%d,"sha256":%q}`, upload, size, sum))
}

func sumOf(data []byte) string {
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:])
}

// uploadWhole uploads a small file whole and returns the ID of its restore.
func (srv *server) uploadWhole(m member, data []byte) string {
	srv.t.Helper()
	var p v1.UploadPart
	result(srv.t, srv.sendPart(m, "", 0, int64(len(data)), data), &p)
	var r v1.RestoreRef
	result(srv.t, srv.seal(m, p.Upload, len(data), sumOf(data)), &r)
	return r.Restore
}

func want(t *testing.T, what, name string, resp v1.Response) {
	t.Helper()
	if resp.Error != name {
		t.Errorf("%s: %+v, want %s", what, resp, name)
	}
}

func TestAnOpenedBackupIsUploadedInParts(t *testing.T) {
	srv := uploadServer(t)
	data := bytes.Repeat([]byte("an opened backup, with the CA key\n"), 40_000)
	size, step := int64(len(data)), int64(v1.UploadPartSize)
	if size <= 2*step || size >= 3*step {
		t.Fatalf("%d bytes are not three parts", size)
	}
	var p v1.UploadPart
	result(t, srv.sendPart(srv.owner, "", 0, size, data[:step]), &p)
	if !hexID.MatchString(p.Upload) || p.Received != step || p.Expires != srv.now.Add(UploadIdle).Unix() {
		t.Fatalf("the first part: %+v", p)
	}
	id := p.Upload
	// The answer was lost: the same part again changes nothing, and other bytes in its place are refused.
	srv.now = srv.now.Add(time.Minute)
	first := p
	if result(t, srv.sendPart(srv.owner, id, 0, size, data[:step]), &p); p != first {
		t.Errorf("the last part again: %+v, want %+v", p, first)
	}
	want(t, "other bytes for the last part", "conflict", srv.sendPart(srv.owner, id, 0, size, data[1:step+1]))
	resp := srv.sendPart(srv.owner, id, 2*step, size, data[2*step:])
	if want(t, "a part out of turn", "conflict", resp); !strings.HasSuffix(resp.Detail, fmt.Sprintf("starts at %d", step)) {
		t.Errorf("it does not say where the next part starts: %q", resp.Detail)
	}
	want(t, "another size", "conflict", srv.sendPart(srv.owner, id, step, size+1, data[step:2*step]))
	want(t, "the end before every part came", "conflict", srv.seal(srv.owner, id, len(data), sumOf(data)))
	result(t, srv.sendPart(srv.owner, id, step, size, data[step:2*step]), &p)
	if p.Received != 2*step || p.Expires != srv.now.Add(UploadIdle).Unix() {
		t.Errorf("the second part: %+v", p)
	}
	want(t, "a part before the last one", "conflict", srv.sendPart(srv.owner, id, 0, size, data[:step]))
	result(t, srv.withID(srv.owner, "restore.upload_part", "part-3", fmt.Sprintf(`{"upload":%q,"offset":%d,"size":%d,"data":%q}`,
		id, 2*step, size, base64.StdEncoding.EncodeToString(data[2*step:]))), &p)
	if p.Received != size {
		t.Errorf("the last part: %+v", p)
	}
	want(t, "another checksum", "conflict", srv.seal(srv.owner, id, len(data), sumOf(data[1:])))
	want(t, "a checksum that is none", "invalid", srv.seal(srv.owner, id, len(data), "SHA256:"+sumOf(data)))
	want(t, "another size at the end", "conflict", srv.seal(srv.owner, id, len(data)-1, sumOf(data)))
	var r, again v1.RestoreRef
	result(t, srv.seal(srv.owner, id, len(data), sumOf(data)), &r)
	result(t, srv.seal(srv.owner, id, len(data), sumOf(data)), &again)
	if !hexID.MatchString(r.Restore) || r.Restore == id || again != r {
		t.Errorf("the restore is %+v, and asked again %+v", r, again)
	}
	want(t, "a part after the end", "conflict", srv.sendPart(srv.owner, id, 2*step, size, data[2*step:]))
	path := filepath.Join(srv.Host.Uploads, r.Restore+".tar")
	if got, err := os.ReadFile(path); err != nil || !bytes.Equal(got, data) {
		t.Errorf("the file that arrived: %d bytes, %v", len(got), err)
	}
	if _, err := os.Stat(filepath.Join(srv.Host.Uploads, id+".part")); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("the part file is still there: %v", err)
	}
	if runtime.GOOS != "windows" {
		for name, mode := range map[string]os.FileMode{srv.Host.Uploads: 0o700, path: 0o600} {
			if info, err := os.Stat(name); err != nil || info.Mode().Perm() != mode {
				t.Errorf("%s: %v, %v", filepath.Base(name), info.Mode(), err)
			}
		}
	}
	// The bytes are in that file and nowhere else.
	for _, file := range []string{RequestsFile, AuditFile} {
		kept, err := os.ReadFile(filepath.Join(srv.Dir, file))
		if err != nil || bytes.Contains(kept, []byte("an opened backup")) ||
			bytes.Contains(kept, []byte(base64.StdEncoding.EncodeToString(data[2*step:])[4:60])) {
			t.Errorf("%s: %v, or it holds bytes of the upload", file, err)
		}
	}
	if len(srv.asked) != 0 {
		t.Errorf("darban was asked %v", srv.asked)
	}
}

func TestThereIsOneUploadAndItIsItsPersons(t *testing.T) {
	srv := uploadServer(t)
	other := srv.add(identity.Owner)
	want(t, "an operator", "role_forbidden", srv.sendPart(srv.add(identity.Operator), "", 0, 4, []byte("data")))
	var p v1.UploadPart
	result(t, srv.sendPart(srv.owner, "", 0, 8, []byte("data")), &p)
	resp := srv.sendPart(other, "", 0, 4, []byte("mine"))
	if want(t, "another owner meanwhile", "busy", resp); resp.Until != p.Expires {
		t.Errorf("until %d, want %d", resp.Until, p.Expires)
	}
	want(t, "another owner's part of it", "not_found", srv.sendPart(other, p.Upload, 4, 8, []byte("more")))
	want(t, "another owner's end of it", "not_found", srv.seal(other, p.Upload, 8, sumOf([]byte("datamore"))))
	// A new one of the same person takes the place of theirs.
	old := p.Upload
	result(t, srv.sendPart(srv.owner, "", 0, 8, []byte("DATA")), &p)
	want(t, "the upload it replaced", "not_found", srv.sendPart(srv.owner, old, 4, 8, []byte("more")))
	if names, _ := filepath.Glob(filepath.Join(srv.Host.Uploads, "*.part")); len(names) != 1 {
		t.Errorf("the files are %v", names)
	}
	// No part for a quarter of an hour: it is dropped, and another person may begin.
	srv.now = srv.now.Add(UploadIdle)
	want(t, "a part after its time", "not_found", srv.sendPart(srv.owner, p.Upload, 4, 8, []byte("more")))
	mine := srv.uploadWhole(other, []byte("mine"))
	want(t, "while a whole one waits", "busy", srv.sendPart(srv.owner, "", 0, 4, []byte("data")))
	// The restore used it: its file is gone, and so is the upload.
	if err := os.Remove(filepath.Join(srv.Host.Uploads, mine+".tar")); err != nil {
		t.Fatal(err)
	}
	id := srv.uploadWhole(srv.owner, []byte("data"))
	for range 3 { // in steps, so the owner's session does not end meanwhile
		srv.now = srv.now.Add(UploadLife / 3)
		srv.as(srv.owner, "hello", `{}`)
	}
	want(t, "a restore of one past its time", "not_found",
		srv.as(srv.owner, "restore.preview", fmt.Sprintf(`{"restore":%q,"ca_fingerprint":%q}`, id, caHex)))
	if len(srv.asked) != 0 {
		t.Errorf("darban was asked %v", srv.asked)
	}
}

// A new upload takes the place of the person's earlier one only once it is there: one that finds no room, or cannot be
// written, leaves the earlier one whole. The room of the earlier one counts as free, since it goes.
func TestAnUploadThatDoesNotBeginLeavesTheEarlierOne(t *testing.T) {
	srv := uploadServer(t)
	var p v1.UploadPart
	result(t, srv.sendPart(srv.owner, "", 0, 8, []byte("data")), &p)
	first := p.Upload
	files := func() []string {
		names, _ := filepath.Glob(filepath.Join(srv.Host.Uploads, "*.part"))
		return names
	}
	// Four bytes are held by the earlier upload.
	room(t, 100+uploadMargin-5)
	want(t, "no room", "unavailable", srv.sendPart(srv.owner, "", 0, 100, []byte("more")))
	if got := files(); len(got) != 1 || filepath.Base(got[0]) != first+".part" {
		t.Errorf("after one without room: %v", got)
	}
	// A folder in the place of the state: the bytes are written, and the state is not.
	state := filepath.Join(srv.Host.Uploads, UploadsFile)
	whole, err := os.ReadFile(state)
	if err != nil {
		t.Fatal(err)
	}
	room(t, 100+uploadMargin-4)
	restore := srv.Now
	srv.Now = func() time.Time {
		// The time is asked for last once the part is written, just before the state is.
		if len(files()) == 2 {
			os.Remove(state)
			os.MkdirAll(filepath.Join(state, "inside"), 0o700)
		}
		return restore()
	}
	want(t, "a state that cannot be written", "internal", srv.sendPart(srv.owner, "", 0, 100, []byte("more")))
	srv.Now = restore
	if got := files(); len(got) != 1 || filepath.Base(got[0]) != first+".part" {
		t.Errorf("after one that failed: %v", got)
	}
	os.RemoveAll(state)
	if err := os.WriteFile(state, whole, 0o600); err != nil {
		t.Fatal(err)
	}
	if result(t, srv.sendPart(srv.owner, first, 4, 8, []byte("more")), &p); p.Received != 8 {
		t.Errorf("the earlier upload goes on: %+v", p)
	}
	// With just enough room, counting what the earlier one holds.
	room(t, 100+uploadMargin-8)
	result(t, srv.sendPart(srv.owner, "", 0, 100, []byte("more")), &p)
	if got := files(); len(got) != 1 || filepath.Base(got[0]) != p.Upload+".part" {
		t.Errorf("after a new one: %v", got)
	}
	want(t, "the upload it replaced", "not_found", srv.sendPart(srv.owner, first, 4, 8, []byte("more")))
}

func TestWhatAnUploadRefuses(t *testing.T) {
	srv := uploadServer(t)
	for what, c := range map[string]struct {
		upload       string
		offset, size int64
		data         []byte
	}{
		"nothing":                {"", 0, 4, nil},
		"no size":                {"", 0, 0, []byte("data")},
		"more than the size":     {"", 0, 3, []byte("data")},
		"more than 32 MiB":       {"", 0, v1.MaxUpload + 1, []byte("data")},
		"too large a part":       {"", 0, v1.MaxUpload, make([]byte, v1.UploadPartSize+1)},
		"a negative offset":      {"", -1, 4, []byte("data")},
		"a later part of no one": {"", 4, 8, []byte("data")},
		"a backup still locked":  {"", 0, 4096, locked(4096)},
	} {
		want(t, what, "invalid", srv.sendPart(srv.owner, c.upload, c.offset, c.size, c.data))
	}
	for _, id := range []string{"../../root/x", "/etc/passwd", "https://example.com/b.tar", "$(id)", strings.Repeat("a", 32)} {
		resp := srv.sendPart(srv.owner, id, 0, 4, []byte("data"))
		if want(t, "the upload "+id, "not_found", resp); strings.Contains(resp.Detail, id) {
			t.Errorf("%q is repeated: %q", id, resp.Detail)
		}
	}
	if names, _ := filepath.Glob(filepath.Join(srv.Host.Uploads, "*.part")); len(names) != 0 {
		t.Errorf("a refused part left %v", names)
	}
	var p v1.UploadPart
	room(t, 4+uploadMargin-1)
	want(t, "no room", "unavailable", srv.sendPart(srv.owner, "", 0, 4, []byte("data")))
	room(t, 4+uploadMargin)
	result(t, srv.sendPart(srv.owner, "", 0, 4, []byte("data")), &p)
	// A damaged store is refused and left as it was (H6): nothing reads as an empty one.
	path := filepath.Join(srv.Host.Uploads, UploadsFile)
	for _, text := range []string{"", "{}", `{"version":1}`, `{"version":1,"upload":null}`, `{"upload":{}}`, `{"version":1,"upload":{}}`,
		`{"version":2}`, "not json"} {
		if err := os.WriteFile(path, []byte(text), 0o600); err != nil {
			t.Fatal(err)
		}
		for _, upload := range []string{"", p.Upload} {
			resp := srv.sendPart(srv.owner, upload, 0, 4, []byte("data"))
			if want(t, "a store of "+text, "internal", resp); strings.Contains(resp.Detail, srv.Host.Uploads) {
				t.Errorf("the refusal names the folder: %q", resp.Detail)
			}
		}
		if now, _ := os.ReadFile(path); string(now) != text {
			t.Errorf("the damaged store was written over: %q", now)
		}
	}
}

const (
	caHex   = "4a9c1e770bd25f83c6219ae03b58f4126da7b90e45c38f721de6942b5ac807f1"
	caLabel = "4A:9C:1E:77:0B:D2:5F:83:C6:21:9A:E0:3B:58:F4:12:6D:A7:B9:0E:45:C3:8F:72:1D:E6:94:2B:5A:C8:07:F1"
)

// restoring has darban answer backup preview with these records, or refuse it with why, and job start with a job.
func (srv *server) restoring(records string, refusal ...string) string {
	job := strings.Repeat("ab", 16)
	srv.asked = nil
	srv.Host.Darban = func(args ...string) ([]byte, error) {
		srv.asked = append(srv.asked, args)
		switch {
		case args[0] == "job":
			return []byte(doc("job start", "ok", 0, "null", `{"kind":"job","fields":{"id":"`+job+`","what":"`+args[len(args)-1]+`"}}`)), nil
		case len(refusal) == 2:
			return []byte(doc("backup preview", "failed", 1, refusal[0], `{"kind":"why","fields":{"word":"`+refusal[1]+`"}}`)), nil
		}
		return []byte(doc("backup preview", "ok", 0, "null", records)), nil
	}
	return job
}

func previewRecord(unverified string) string {
	return `{"kind":"restore_preview","fields":{"created":"1796000000","version":"1.1.0","fingerprint":"` + caLabel +
		`","clients":"41","users":"38","persons":"3","unverified":"` + unverified + `","programs":"2"}}`
}

func TestARestoreIsPreviewedAndRunByItsID(t *testing.T) {
	srv := uploadServer(t)
	id := srv.uploadWhole(srv.owner, []byte("data"))
	params := fmt.Sprintf(`{"restore":%q,"ca_fingerprint":%q}`, id, caHex)
	job := srv.restoring(previewRecord("no"))
	ask := []string{"backup", "preview", "--json", "--ca-fingerprint", caHex, "--", id}
	// The fingerprint as a person types it.
	for _, text := range []string{caHex, caLabel, "SHA256:" + caLabel, " sha256:" + caHex + " "} {
		var p v1.RestorePreview
		srv.asked = nil
		result(t, srv.as(srv.owner, "restore.preview", fmt.Sprintf(`{"restore":%q,"ca_fingerprint":%q}`, id, text)), &p)
		if p.Restore != id || p.Created != 1796000000 || p.Version != "1.1.0" || p.CAFingerprint != caLabel || p.Clients != 41 ||
			p.Users != 38 || p.Persons != 3 || p.Programs != 2 || p.Clashes == nil || len(p.Clashes) != 0 || p.Unverified {
			t.Errorf("%q: %+v", text, p)
		}
		if len(srv.asked) != 1 || !slices.Equal(srv.asked[0], ask) {
			t.Errorf("%q: darban was asked %v, want %v", text, srv.asked, ask)
		}
	}
	var ref v1.JobRef
	srv.asked = nil
	result(t, srv.again(srv.owner, "restore.run", "", params), &ref)
	run := []string{"job", "start", "--json", "--actor", "person:" + srv.owner.id, "--", "restore.run", "--upload", id, "--ca-fingerprint", caHex}
	if ref.Job != job || len(srv.asked) != 2 || !slices.Equal(srv.asked[0], ask) || !slices.Equal(srv.asked[1], run) {
		t.Errorf("%+v; darban was asked %v, want %v and %v", ref, srv.asked, ask, run)
	}

	// What was revoked since cannot be known: the owner says yes to that too, or nothing starts.
	srv.restoring(previewRecord("yes"))
	var p v1.RestorePreview
	if result(t, srv.as(srv.owner, "restore.preview", params), &p); !p.Unverified {
		t.Errorf("an unverified restore: %+v", p)
	}
	srv.asked = nil
	resp := srv.again(srv.owner, "restore.run", "", params)
	if want(t, "without accept_unverified", "conflict", resp); !strings.HasSuffix(resp.Detail, ": unverified") || len(srv.asked) != 1 {
		t.Errorf("%+v; darban was asked %v", resp, srv.asked)
	}
	accepted := strings.TrimSuffix(params, "}") + `,"accept_unverified":true}`
	srv.asked = nil
	result(t, srv.again(srv.owner, "restore.run", "", accepted), &ref)
	if len(srv.asked) != 2 || !slices.Equal(srv.asked[1], append(slices.Clone(run), "--accept-unverified")) {
		t.Errorf("darban was asked %v", srv.asked)
	}

	// A profile two users would hold: shown by the preview, and no job whatever was accepted.
	srv.restoring(previewRecord("no") + `,{"kind":"clash","fields":{"profile":"` + saraProfile + `"}}`)
	if result(t, srv.as(srv.owner, "restore.preview", params), &p); !slices.Equal(p.Clashes, []string{saraProfile}) {
		t.Errorf("a clash: %+v", p)
	}
	srv.asked = nil
	want(t, "a restore with a clash", "profile_clash", srv.again(srv.owner, "restore.run", "", accepted))
	if len(srv.asked) != 1 {
		t.Errorf("darban was asked %v", srv.asked)
	}

	for _, c := range [][3]string{{"invalid", "invalid", "other_ca"}, {"invalid", "invalid", "bad_backup"}, {"conflict", "conflict", "older_than_ca"},
		{"unavailable", "unavailable", "not_set_up"}, {"unavailable", "unavailable", "restore_unfinished"}, {"not_found", "not_found", "upload_gone"}} {
		srv.restoring("", c[1], c[2])
		for _, verb := range []string{"restore.preview", "restore.run"} {
			srv.asked = nil
			resp := srv.again(srv.owner, verb, "", params)
			if want(t, verb+" "+c[2], c[0], resp); !strings.HasSuffix(resp.Detail, ": "+c[2]) || len(srv.asked) != 1 {
				t.Errorf("%s: %+v; darban was asked %v", verb, resp, srv.asked)
			}
		}
	}
	srv.restoring("")
	want(t, "a preview without its record", "internal", srv.as(srv.owner, "restore.preview", params))
	want(t, "and no restore on it", "internal", srv.again(srv.owner, "restore.run", "", params))
}

// No path, URL or option is taken in the place of an ID or a fingerprint, and none reaches darban (H1).
func TestARestoreTakesNoPath(t *testing.T) {
	srv := uploadServer(t)
	id := srv.uploadWhole(srv.owner, []byte("data"))
	other := srv.add(identity.Owner)
	srv.restoring(previewRecord("no"))
	want(t, "another owner's upload", "not_found", srv.again(other, "restore.run", "", fmt.Sprintf(`{"restore":%q,"ca_fingerprint":%q}`, id, caHex)))
	want(t, "no fingerprint", "invalid", srv.again(srv.owner, "restore.run", "", fmt.Sprintf(`{"restore":%q}`, id)))
	for _, text := range []string{"/root/darban-pki.tar", "../" + id, "https://example.com/b.tar", "--accept-unverified", "a b", ""} {
		for _, verb := range []string{"restore.preview", "restore.run"} {
			resp := srv.again(srv.owner, verb, "", fmt.Sprintf(`{"restore":%q,"ca_fingerprint":%q}`, text, caHex))
			if want(t, verb+" of "+text, "not_found", resp); text != "" && strings.Contains(resp.Detail, text) {
				t.Errorf("%q is repeated: %q", text, resp.Detail)
			}
			want(t, verb+" with the fingerprint "+text, "invalid", srv.again(srv.owner, verb, "", fmt.Sprintf(`{"restore":%q,"ca_fingerprint":%q}`, id, text)))
		}
		for _, verb := range []string{"restore.resume", "restore.rollback"} {
			want(t, verb+" of "+text, "not_found", srv.as(srv.owner, verb, fmt.Sprintf(`{"restore":%q}`, text)))
		}
	}
	for _, params := range []string{`{"file":"/root/b.tar"}`, fmt.Sprintf(`{"restore":%q,"ca_fingerprint":%q,"path":"/root/b.tar"}`, id, caHex)} {
		want(t, params, "bad_request", srv.as(srv.owner, "restore.run", params))
	}
	if len(srv.asked) != 0 {
		t.Errorf("darban was asked %v", srv.asked)
	}
}

func TestAnUnfinishedRestoreIsEndedByItsID(t *testing.T) {
	srv := uploadServer(t)
	const id = "2026121608000012345"
	job := srv.restoring("")
	for _, verb := range []string{"restore.resume", "restore.rollback"} {
		srv.asked = nil
		var ref v1.JobRef
		result(t, srv.as(srv.owner, verb, `{"restore":"`+id+`"}`), &ref)
		ask := []string{"job", "start", "--json", "--actor", "person:" + srv.owner.id, "--", verb, "--restore", id}
		if ref.Job != job || len(srv.asked) != 1 || !slices.Equal(srv.asked[0], ask) {
			t.Errorf("%+v; darban was asked %v, want %v", ref, srv.asked, ask)
		}
		for reason, word := range map[string]string{"not_found": "no_such_restore", "conflict": "undoing"} {
			srv.Host.Darban = func(...string) ([]byte, error) {
				return []byte(doc("job start", "failed", 1, reason, `{"kind":"why","fields":{"word":"`+word+`"}}`)), nil
			}
			if resp := srv.as(srv.owner, verb, `{"restore":"`+id+`"}`); resp.Error != reason || !strings.HasSuffix(resp.Detail, ": "+word) {
				t.Errorf("%s: %+v", word, resp)
			}
		}
		srv.restoring("")
	}
	// status names it, whoever began it.
	srv.Host.Darban = func(...string) ([]byte, error) {
		return []byte(`{"version":1,"kind":"status","generated":5,"ok":false,"counts":{"ok":0,"warn":0,"bad":1,"info":0},` +
			`"checks":[{"group":"backup","level":"bad","text":"A restore is unfinished"}],"vpn_network":null,` +
			`"restore":{"id":"` + id + `","state":"open","created":1796000000}}`), nil
	}
	var st v1.ServerStatus
	result(t, srv.as(srv.owner, "status", `{}`), &st)
	if st.Restore == nil || *st.Restore != (v1.UnfinishedRestore{ID: id, State: v1.RestoreOpen, Created: 1796000000}) {
		t.Errorf("status: %+v", st.Restore)
	}
}
