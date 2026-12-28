package users

import (
	"fmt"
	"os"
	"sort"

	"github.com/MohZeh/Darban-VPN/v2/internal/ledger"
)

// Clash is a profile that a restore would leave held by two users: Live holds it on this server, Backup is the user
// of the backup that holds it too, or another user of the backup when Live is empty.
type Clash struct {
	Profile, Live, Backup string
}

// MergeClashes are the profiles the users of backupDir would share with another user if a restore put them next to
// the users of this store: a user's file this server has stays as it is, and a file only the backup has comes back, so
// only those are looked at. Nothing is written. A user or a store that cannot be read wraps ledger.ErrDamaged.
func (s *Store) MergeClashes(backupDir string) ([]Clash, error) {
	live, damaged, err := s.all()
	if err != nil {
		return nil, err
	}
	if len(damaged) > 0 {
		return nil, ledger.Damaged(s.userPath(damaged[0]), "it cannot be read, so the users of the backup cannot be compared with it")
	}
	held := map[string]string{}
	have := map[string]bool{}
	for _, u := range live {
		have[u.ID] = true
		for _, p := range u.Profiles {
			held[p.ID] = u.ID
		}
	}
	entries, err := os.ReadDir(backupDir)
	if err != nil {
		if os.IsNotExist(err) {
			return nil, nil
		}
		return nil, ledger.Damaged(backupDir, "%v", err)
	}
	b := &Store{Dir: backupDir}
	var out []Clash
	for _, e := range entries {
		id, ok := UserFile(e.Name())
		if !ok || have[id] {
			continue
		}
		u, err := b.readUser(id)
		if err != nil {
			return nil, fmt.Errorf("the user %s of the backup: %w", id, err)
		}
		for _, p := range u.Profiles {
			if other, there := held[p.ID]; there && other != id {
				out = append(out, Clash{p.ID, other, id})
				continue
			}
			held[p.ID] = id
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Profile < out[j].Profile })
	return out, nil
}
