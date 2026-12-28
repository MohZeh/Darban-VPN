package backup

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/MohZeh/Darban-VPN/v2/internal/identity"
	"github.com/MohZeh/Darban-VPN/v2/internal/programs"
	"github.com/MohZeh/Darban-VPN/v2/internal/strictjson"
)

// programsOf is the store of the programs of the fake server, beside its identity directory: a service with an SSH key and
// a console. It returns the keys of the two, which a backup must never hold.
func programsOf(t *testing.T, o *PackOptions) []string {
	t.Helper()
	o.Programs = filepath.Join(filepath.Dir(o.Identity), programs.File)
	s := programs.Open(&identity.Store{Path: o.Identity})
	s.AuthorizedKeys = ""
	root := identity.Request{Channel: identity.Root}
	shop, shopKey, err := s.Add(root, programs.New{Name: "Shop", Kind: identity.Service,
		Scopes: []identity.Scope{identity.ScopeRead, identity.ScopeManage}, Reach: identity.ReachOwn, MaxUsers: 500})
	if err != nil {
		t.Fatal(err)
	}
	_, consoleKey, err := s.Add(root, programs.New{Name: "Console", Kind: identity.Console,
		Scopes: []identity.Scope{identity.ScopeRead, identity.ScopeAdmin}})
	if err != nil {
		t.Fatal(err)
	}
	pub, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	var blob []byte
	for _, part := range [][]byte{[]byte("ssh-ed25519"), pub} {
		blob = binary.BigEndian.AppendUint32(blob, uint32(len(part)))
		blob = append(blob, part...)
	}
	if _, _, err := s.AddSSHKey(root, shop.ID, "ssh-ed25519 "+base64.StdEncoding.EncodeToString(blob)+" shop@other\n"); err != nil {
		t.Fatal(err)
	}
	return []string{shopKey, consoleKey}
}

// #134: the programs are a member of their own, darban/programs, recorded in the manifest's stores, and come out of a
// check as they went in, with how many there are. The keys of the programs are in no member: only their hashes and the
// SSH public keys. One that is not valid, or that the manifest does not name, refuses the archive.
func TestTheProgramsRoundTrip(t *testing.T) {
	o := fakeServer(t)
	keys := programsOf(t, &o)
	want, err := os.ReadFile(o.Programs)
	if err != nil {
		t.Fatal(err)
	}
	good, inner, _ := packed(t, o)
	facts, stage, err := check(t, good)
	if err != nil {
		t.Fatalf("check: %v", err)
	}
	if !strings.Contains(facts, "programs=2\n") {
		t.Errorf("the facts do not say how many programs: %s", facts)
	}
	got, err := os.ReadFile(filepath.Join(stage, "darban", "programs"))
	if err != nil || string(got) != string(want) {
		t.Fatalf("the programs in the stage: %q, %v", got, err)
	}
	if !strings.Contains(string(got), "ssh-ed25519") || !strings.Contains(string(got), "key_sha256") {
		t.Errorf("the member lacks the SSH key or the hashes: %s", got)
	}
	var m Inner
	if err := readManifest(inner, &m); err != nil || m.Stores == nil || m.Stores.Programs != programs.FormatVersion {
		t.Errorf("its manifest: %+v, %v", m.Stores, err)
	}
	// No key of a program is anywhere in the archive.
	for _, member := range readTar(t, good) {
		for _, key := range keys {
			if strings.Contains(string(member.data), key) || strings.Contains(string(member.data), strings.TrimPrefix(key, programs.KeyPrefix)) {
				t.Errorf("%s holds the key of a program", member.hdr.Name)
			}
		}
	}
	without := changed(t, good, false, func(ms []tarMember) []tarMember {
		var out []tarMember
		for _, m := range ms {
			if m.hdr.Name != "darban/programs" {
				out = append(out, m)
			}
		}
		return out
	})
	if _, _, err := check(t, without); err == nil || !strings.Contains(err.Error(), "do not agree on the programs") {
		t.Errorf("a manifest naming programs the archive lacks: %v", err)
	}
	damaged := changed(t, good, false, func(ms []tarMember) []tarMember {
		for i := range ms {
			if ms[i].hdr.Name == "darban/programs" {
				ms[i].data = []byte(strings.Replace(string(want), `"service"`, `"other"`, 1))
			}
		}
		return ms
	})
	if _, _, err := check(t, damaged); err == nil || !strings.Contains(err.Error(), "darban/programs is not valid data") {
		t.Errorf("programs that are not valid: %v", err)
	}
	// The manifest as pack wrote it, indented, with only the version of the programs changed.
	members := readTar(t, good)
	if !strings.Contains(string(members[0].data), `"programs": 1`) {
		t.Fatalf("the manifest holds no programs of version 1: %s", members[0].data)
	}
	members[0].data = []byte(strings.Replace(string(members[0].data), `"programs": 1`, `"programs": 2`, 1))
	if _, _, err := check(t, writeTar(t, members)); err == nil || !strings.Contains(err.Error(), "programs of version 2") {
		t.Errorf("programs of a version this one does not know: %v", err)
	}
}

// #134: a backup of a server without programs, as every backup made before the member, holds none and says nothing of
// them, so a build of data format 6 that knows no programs in a backup reads it as before. A restore of it leaves the
// programs of the server as they are (lib/darban/restore.sh), as it leaves an identity directory the backup lacks.
func TestABackupWithoutProgramsIsOneOfBefore(t *testing.T) {
	o := fakeServer(t)
	o.Programs = filepath.Join(filepath.Dir(o.Identity), programs.File)
	archive, inner, _ := packed(t, o)
	facts, stage, err := check(t, archive)
	if err != nil {
		t.Fatalf("check: %v", err)
	}
	if !strings.Contains(facts, "programs=0\n") {
		t.Errorf("the facts: %s", facts)
	}
	if _, err := os.Stat(filepath.Join(stage, "darban", "programs")); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("a member of programs came out of a backup without them: %v", err)
	}
	data, err := os.ReadFile(inner)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(data), `"programs"`) {
		t.Errorf("the manifest names programs it does not hold: %s", data)
	}
}

// format6Stores are the stores of a manifest as a build of data format 6 from before the member read them.
type format6Stores struct {
	Identity int `json:"identity"`
	Users    int `json:"users"`
}

func (*format6Stores) Validate() error { return nil }

// #134, the decision of the data format (formats.go): a build of format 6 from before the member takes no backup that
// holds programs. Its manifest names a store that build does not know, which its strict decode refuses, and the
// member's name is in no closed list of it. So the format is not raised: nothing is taken wrongly or lost in silence.
func TestABuildOfFormat6RefusesABackupWithPrograms(t *testing.T) {
	o := fakeServer(t)
	programsOf(t, &o)
	_, inner, _ := packed(t, o)
	data, err := os.ReadFile(inner)
	if err != nil {
		t.Fatal(err)
	}
	var whole map[string]any
	if err := json.Unmarshal(data, &whole); err != nil {
		t.Fatal(err)
	}
	stores, err := encode(whole["stores"], false)
	if err != nil {
		t.Fatal(err)
	}
	var old format6Stores
	if err := strictjson.Decode(stores, &old); err == nil {
		t.Errorf("the stores of a backup with programs read as those of format 6: %s", stores)
	}
	if _, known := memberKind("darban/programs"); !known {
		t.Error("darban/programs is not in the closed list of this version")
	}
}
