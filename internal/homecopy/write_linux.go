//go:build linux

package homecopy

import (
	"errors"
	"fmt"
	"io"
	"os"
	"os/signal"
	"syscall"
)

// euid is who writes; a test stands in for root with it.
var euid = os.Geteuid

// finish writes the copy without being stopped half way by Ctrl-C or a closed terminal: it takes a moment, and a copy
// only begun must not stay.
func finish(c Copy) error {
	signal.Ignore(syscall.SIGINT, syscall.SIGTERM, syscall.SIGHUP)
	return write(c)
}

func write(c Copy) (err error) {
	folder, err := syscall.Open(c.Home, syscall.O_RDONLY|syscall.O_DIRECTORY|syscall.O_NOFOLLOW|syscall.O_CLOEXEC, 0)
	if err != nil {
		return fmt.Errorf("%w: %s: %w", ErrHome, c.Home, err)
	}
	defer syscall.Close(folder)
	root := euid() == 0
	if root {
		var st syscall.Stat_t
		if err := syscall.Fstat(folder, &st); err != nil {
			return fmt.Errorf("%w: %s: %w", ErrHome, c.Home, err)
		}
		if uint(st.Uid) != c.UID {
			return fmt.Errorf("%w: %s", ErrHome, c.Home)
		}
	}
	data, err := os.ReadFile(c.From)
	if err != nil {
		return err
	}
	fd, err := syscall.Openat(folder, c.Name, syscall.O_WRONLY|syscall.O_CREAT|syscall.O_EXCL|syscall.O_NOFOLLOW|syscall.O_CLOEXEC, 0o600)
	if errors.Is(err, syscall.EEXIST) {
		return fmt.Errorf("%w: %s", ErrTaken, c.Name)
	}
	if err != nil {
		return &os.PathError{Op: "openat", Path: c.Name, Err: err}
	}
	file := os.NewFile(uintptr(fd), c.Name)
	// A copy only begun is no copy: it goes, so nothing half written stays in that home.
	defer func() {
		if closing := file.Close(); err == nil {
			err = closing
		}
		if err != nil {
			err = errors.Join(err, syscall.Unlinkat(folder, c.Name))
		}
	}()
	if root {
		if err := file.Chown(int(c.UID), int(c.GID)); err != nil {
			return err
		}
	}
	if err := file.Chmod(0o600); err != nil {
		return err
	}
	if n, err := file.Write(data); err != nil {
		return err
	} else if n != len(data) {
		return io.ErrShortWrite
	}
	return file.Sync()
}
