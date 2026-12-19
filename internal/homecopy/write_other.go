//go:build !linux

package homecopy

import "errors"

// finish fails outside Linux: the copy needs openat, as a server has it.
func finish(Copy) error { return errors.New("the copy for an SSH user is written on Linux only") }
