// Package homecopy writes the copy of a profile in the home of the SSH user who downloads it. Root writes there, in a
// folder another user owns and can change at any moment, so the folder is opened once, without following a link, and
// everything after that goes through the open folder and the open file, never by the path again. The copy is only ever
// a new file: nothing already there is written over, a link included.
package homecopy

import (
	"errors"
	"flag"
	"fmt"
	"io"
	"math"
	"strings"
)

// Usage is this package's part of the usage text of darban-core.
const Usage = `
darban-core home-copy --from FILE --home DIR --name NAME --uid N --gid N
  writes FILE as the new file NAME in DIR, the home of the user N: mode 600, theirs when root writes it, and on the
  disk before it returns. Exit 3: DIR is a link, no folder, or as root not that user's own. Exit 4: NAME is taken. A
  copy that fails half way is removed again (exit 1).
`

var (
	// ErrHome: the home is a link, no folder, or not that user's own.
	ErrHome = errors.New("the home is a link or not its own")
	// ErrTaken: something of that name is there, a link included.
	ErrTaken = errors.New("a file of that name is there")
)

// Copy is one copy to write.
type Copy struct {
	From     string
	Home     string
	Name     string
	UID, GID uint
}

// valid says whether the copy can be asked for. A name with a slash would leave the open folder, and the highest ID
// means "leave it as it is" to fchown.
func (c Copy) valid() bool {
	return c.From != "" && c.Home != "" && c.Name != "" && c.Name != "." && c.Name != ".." &&
		!strings.ContainsAny(c.Name, "/\x00") && c.UID < math.MaxUint32 && c.GID < math.MaxUint32
}

// Run is darban-core home-copy.
func Run(args []string, stdout, stderr io.Writer) int {
	flags := flag.NewFlagSet("home-copy", flag.ContinueOnError)
	flags.SetOutput(io.Discard)
	var c Copy
	flags.StringVar(&c.From, "from", "", "")
	flags.StringVar(&c.Home, "home", "", "")
	flags.StringVar(&c.Name, "name", "", "")
	flags.UintVar(&c.UID, "uid", math.MaxUint32, "")
	flags.UintVar(&c.GID, "gid", math.MaxUint32, "")
	if err := flags.Parse(args); err != nil || flags.NArg() != 0 || !c.valid() {
		fmt.Fprint(stderr, strings.TrimPrefix(Usage, "\n"))
		return 2
	}
	err := finish(c)
	if err == nil {
		return 0
	}
	fmt.Fprintf(stderr, "ERROR: %s\n", err)
	switch {
	case errors.Is(err, ErrHome):
		return 3
	case errors.Is(err, ErrTaken):
		return 4
	}
	return 1
}
