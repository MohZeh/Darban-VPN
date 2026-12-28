package identity

import (
	"bufio"
	"errors"
	"flag"
	"fmt"
	"io"
	"strconv"
	"strings"

	"github.com/MohZeh/Darban-VPN/v2/internal/ledger"
	"github.com/MohZeh/Darban-VPN/v2/internal/records"
)

// Usage is the part of darban-core's usage about persons.
const Usage = `
darban-core persons COMMAND [options]: the identity directory, for root on this server (lib/darban/persons.sh).
  list --file FILE
           prints "person ID ROLE STATE NAME" for each person: STATE active or disabled
  add-owner --file FILE --server-id FILE --name NAME (--password-stdin | --setup-code)
           adds an owner with the password on the first line of standard input, or with a first sign-in code
           instead; prints "person ID", then "setup CODE EXPIRES" for the code, good once until EXPIRES (epoch)
  reset-password --file FILE --id ID --password-stdin
           gives a person the password on standard input; their sessions end
  reset-2fa --file FILE --id ID
           removes a person's TOTP; their sessions end
A change that is saved, and that the disk did not confirm, or whose sessions could not be ended, is "ERROR: the change is
saved, but ..." with exit status 1, after what the command prints. A directory that cannot be read is "ERROR: damaged: PATH: REASON" with exit status 3, and is left as it was. A refusal
by the rules (no such person, a weak password, a restore that is unfinished, ...) is "REFUSED: REASON" with exit status 4. Other errors exit 1.
`

var errUsage = errors.New("usage")

// Run is darban-core persons. serverID reads, or makes once, this server's ID in a file (backup.ServerID); sessions
// gives the console sessions kept beside a directory's file (auth.SessionsFor), which a change of a person ends.
func Run(args []string, stdin io.Reader, stdout, stderr io.Writer, serverID func(string) (string, error),
	sessions func(file string) Sessions) int {
	err := run(args, stdin, stdout, serverID, sessions)
	switch {
	case err == nil:
		return 0
	case errors.Is(err, errUsage):
		fmt.Fprint(stderr, Usage)
		return 2
	// The change is saved, so this is no damage of the directory, whatever kept the sessions from ending.
	case errors.Is(err, ErrSessions), errors.Is(err, ledger.ErrUnsynced):
	case errors.Is(err, ledger.ErrDamaged):
		fmt.Fprintf(stderr, "ERROR: %s\n", err)
		return 3
	case refusal(err):
		fmt.Fprintf(stderr, "REFUSED: %s\n", err)
		return 4
	}
	// One line, though two things may have gone wrong after a change (Then).
	fmt.Fprintf(stderr, "ERROR: %s\n", strings.ReplaceAll(err.Error(), "\n", "; "))
	return 1
}

func refusal(err error) bool {
	for _, e := range []error{ErrForbidden, ErrNotFound, ErrInvalid, ErrPassword, ErrLastOwner, ErrSelfRole,
		ErrNotBuilt, ErrUnknownVerb, ErrRecheck, ErrRestore} {
		if errors.Is(err, e) {
			return true
		}
	}
	return false
}

func run(args []string, stdin io.Reader, stdout io.Writer, serverID func(string) (string, error),
	sessions func(string) Sessions) error {
	if len(args) == 0 {
		return errUsage
	}
	flags := flag.NewFlagSet("persons", flag.ContinueOnError)
	flags.SetOutput(io.Discard)
	file := flags.String("file", "", "")
	idFile := flags.String("server-id", "", "")
	name := flags.String("name", "", "")
	id := flags.String("id", "", "")
	fromStdin := flags.Bool("password-stdin", false, "")
	setupCode := flags.Bool("setup-code", false, "")
	if err := flags.Parse(args[1:]); err != nil || flags.NArg() != 0 || *file == "" {
		return errUsage
	}
	given := map[string]bool{}
	flags.Visit(func(f *flag.Flag) { given[f.Name] = true })
	only := func(names ...string) bool {
		if len(given) != len(names)+1 {
			return false
		}
		for _, n := range names {
			if !given[n] {
				return false
			}
		}
		return true
	}
	store := &Store{Path: *file, Origin: func() (string, error) { return serverID(*idFile) }}
	if sessions != nil {
		store.Sessions = sessions(*file)
	}
	root := Request{Channel: Root}
	w := records.NewWriter(stdout)
	switch args[0] {
	case "list":
		if !only() {
			return errUsage
		}
		persons, err := store.List(root)
		if err != nil {
			return err
		}
		for _, p := range persons {
			state := "active"
			if p.Disabled {
				state = "disabled"
			}
			w.Write("person", p.ID, string(p.Role), state, p.Name)
		}
	case "add-owner":
		if !(only("server-id", "name", "password-stdin") && *fromStdin) && !(only("server-id", "name", "setup-code") && *setupCode) {
			return errUsage
		}
		password := ""
		if *fromStdin {
			var err error
			if password, err = readPassword(stdin); err != nil {
				return err
			}
		}
		p, code, err := store.AddOwner(root, *name, password, *setupCode)
		// Saved, though the disk did not confirm it: the code is given, or it would be lost.
		if err != nil && !errors.Is(err, ledger.ErrUnsynced) {
			return err
		}
		w.Write("person", p.ID)
		if code != nil {
			w.Write("setup", code.Code, strconv.FormatInt(code.Expires, 10))
		}
		if werr := w.Flush(); werr != nil {
			return werr
		}
		return err
	case "reset-password":
		if !only("id", "password-stdin") || !*fromStdin {
			return errUsage
		}
		password, err := readPassword(stdin)
		if err != nil {
			return err
		}
		if err := store.ResetPassword(root, *id, password); err != nil {
			return err
		}
	case "reset-2fa":
		if !only("id") {
			return errUsage
		}
		if _, err := store.Reset2FA(root, *id); err != nil {
			return err
		}
	default:
		return errUsage
	}
	return w.Flush()
}

// readPassword is the first line of in, without its line break.
func readPassword(in io.Reader) (string, error) {
	line, err := bufio.NewReader(io.LimitReader(in, 4*MaxPassword+2)).ReadString('\n')
	if err != nil && err != io.EOF {
		return "", err
	}
	return strings.TrimSuffix(line, "\n"), nil
}
