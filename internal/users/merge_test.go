package users

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/MohZeh/Darban-VPN/v2/internal/ledger"
)

// A profile that two users hold is damage: no winner is picked, and the error names the profile and both users.
func TestIndexOfRefusesAProfileHeldByTwoUsers(t *testing.T) {
	a := &User{ID: "00000000000000000000000000000001", Profiles: []Profile{{ID: "p1"}}}
	b := &User{ID: "00000000000000000000000000000002", Profiles: []Profile{{ID: "p1"}}}
	ix, err := indexOf("profiles.index", []*User{a, b})
	is(t, "two users, one profile", err, ledger.ErrDamaged)
	if ix != nil || err == nil || !strings.Contains(err.Error(), "p1") ||
		!strings.Contains(err.Error(), a.ID) || !strings.Contains(err.Error(), b.ID) {
		t.Errorf("index %v, error %v: the profile and both users must be named", ix, err)
	}
	if ix, err = indexOf("profiles.index", []*User{a, {ID: b.ID, Profiles: []Profile{{ID: "p2"}}}}); err != nil || len(ix) != 2 {
		t.Errorf("two users, two profiles: %v, %v", ix, err)
	}
}

// A backup of another server whose user holds a profile this server's user holds is reported, and nothing is written.
func TestMergeClashesNamesTheProfileAndBothUsers(t *testing.T) {
	f := migrated(t)
	shared := cn(t)
	mine := create(t, f.store, root, NewUser{Name: "ali", Profiles: []NewProfile{{ID: shared}}})
	create(t, f.store, root, NewUser{Name: "other", Profiles: []NewProfile{{ID: cn(t)}}})
	data, err := os.ReadFile(f.store.userPath(mine.ID))
	if err != nil {
		t.Fatal(err)
	}
	backup := filepath.Join(t.TempDir(), "users")
	theirs := "00000000000000000000000000000abc"
	writeFile(t, filepath.Join(backup, theirs+".json"), strings.ReplaceAll(string(data), mine.ID, theirs))
	before, _ := os.ReadDir(f.store.Dir)
	clashes, err := f.store.MergeClashes(backup)
	if err != nil || len(clashes) != 1 || clashes[0] != (Clash{shared, mine.ID, theirs}) {
		t.Fatalf("clashes %+v, error %v", clashes, err)
	}
	if after, _ := os.ReadDir(f.store.Dir); len(after) != len(before) {
		t.Errorf("the store changed: %d files, then %d", len(before), len(after))
	}
	// The same user on this server and in the backup is no clash: this server's copy stays.
	same := filepath.Join(t.TempDir(), "users")
	writeFile(t, filepath.Join(same, mine.ID+".json"), string(data))
	if clashes, err = f.store.MergeClashes(same); err != nil || len(clashes) != 0 {
		t.Errorf("the same user: %+v, %v", clashes, err)
	}
}
