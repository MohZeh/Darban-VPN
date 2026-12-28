package identity

import (
	"errors"
	"fmt"

	"github.com/MohZeh/Darban-VPN/v2/internal/ledger"
)

// Unconfirmed is the error of a save, as a change that is saved says it. One that wraps ledger.ErrUnsynced came after the
// new file was put in place: every reader sees the change, and only a power cut may undo it. Any other is as it was.
func Unconfirmed(err error) error {
	if errors.Is(err, ledger.ErrUnsynced) {
		return fmt.Errorf("the change is saved, but the disk did not confirm it, so a power cut may undo it: %w", err)
	}
	return err
}

// Then runs next, what must follow a change, when the change is in place: saved is nil, or wraps ledger.ErrUnsynced. The
// error it returns holds saved and that of next, neither lost. When nothing was changed next does not run.
func Then(saved error, next func() error) error {
	if saved != nil && !errors.Is(saved, ledger.ErrUnsynced) {
		return saved
	}
	err := next()
	if saved != nil && errors.Is(err, ledger.ErrUnsynced) {
		return saved // The same said twice.
	}
	return errors.Join(saved, err)
}
