package identity

import (
	"errors"
	"path/filepath"
	"strings"

	"github.com/MohZeh/Darban-VPN/v2/internal/ledger"
)

// journalFile is the journal of a restore that is not finished (lib/darban/restore.sh), beside the directory.
const journalFile = "restore.journal"

// ErrRestore is a change of a person or a program while a restore is unfinished. Nothing was changed.
var ErrRestore = errors.New("unavailable: restore_unfinished")

// Settled returns ErrRestore while a restore, or its rollback, may still replace the directory and the programs: a change
// made then would be lost. The states committed and cleanup are past that, and nothing undoes such a restore any more. Any
// other state is not, nor is a journal that cannot be read. A change calls it under the lock it writes under, which the
// restore takes too when it replaces the file, after its journal is there. So a change either comes before the restore
// or is refused.
func (s *Store) Settled() error {
	data, exists, err := ledger.ReadFile(filepath.Join(filepath.Dir(s.Path), journalFile), MaxSize)
	if err != nil {
		return ErrRestore
	}
	if !exists {
		return nil
	}
	state := ""
	for line := range strings.Lines(string(data)) {
		if value, ok := strings.CutPrefix(strings.TrimSuffix(line, "\n"), "state="); ok {
			state = value
		}
	}
	if state == "committed" || state == "cleanup" {
		return nil
	}
	return ErrRestore
}
