package programs

import (
	"errors"
	"flag"
	"fmt"
	"io"
	"strconv"
	"strings"

	"github.com/MohZeh/Darban-VPN/v2/internal/identity"
	"github.com/MohZeh/Darban-VPN/v2/internal/ledger"
	"github.com/MohZeh/Darban-VPN/v2/internal/records"
)

// DefaultIdentity is the identity directory of a server; the programs are kept beside it.
const DefaultIdentity = "/var/lib/darban/identity.json"

// Usage is the part of darban-core's usage about programs.
const Usage = `
darban-core programs COMMAND [options] [--identity FILE] [--keys KEYFILE]: the programs that use the machine interface,
for root on this server (docs/design/program-access.md). They are kept in programs.json beside FILE
(` + DefaultIdentity + `), and their SSH keys are written to KEYFILE (` + DefaultAuthorizedKeys + `).
  list                   prints "program ID KIND STATE SCOPES REACH MAX_USERS CREATED NAME" for each: KIND service or
                         console, STATE active or disabled, SCOPES as read,manage, REACH own, all or "-", MAX_USERS
                         the most active users a service may have or "-" for no cap
  get --id ID            prints that line for one
  add --name NAME --kind service|console --scopes SCOPE,... [--reach own|all] [--max-users N]
                         makes a program; prints its line, then "key KEY". The key is shown this once and is not kept
  set-access --id ID --scopes SCOPE,... [--reach own|all] [--max-users N]
                         all of it anew: without --max-users, or with 0, the service has no cap
  new-key --id ID        prints the line, then "key KEY": the old key is of no use at once
  disable --id ID
  enable --id ID
  remove --id ID         its users stay, as the server's own (darban-core users list --program ID)
  ssh-add --id ID        gives the program the SSH public key on standard input, one line as a .pub file holds it:
                         ed25519, ed25519-sk, ecdsa, ecdsa-sk, or RSA from 3072 bits; no options; the comment is
                         dropped. Prints "ssh PROGRAM TYPE BITS FINGERPRINT ADDED". A key is one program's only
  ssh-remove --id ID --fingerprint SHA256:...
  ssh-list [--id ID]     prints that line for each SSH key, of every program or of one
  ssh-sync               writes authorized_keys of darban-api again from the programs: only while the access is
                         remote (darban programs access remote), or it is "ERROR" with exit status 1
  ssh-check              exit status 0 when authorized_keys of darban-api is what the programs give, 1 when it is not
                         or the access is not remote
The SSH keys are root's alone, with no verb of the interface: a key is a way into the server. Each key of a program that
is not disabled may run "` + ConnectCommand + `" as darban-api, and nothing else. A change of
a program writes authorized_keys again; when that fails the change holds, and the command says so and exits with
status 1.
SCOPE is read, manage, settings, network or admin. A service has a reach; a console has none, and has the scope read.
Disabling or removing a console, or giving it a new key, ends the sessions opened through it; when they could not be
ended the change holds, and the command says so and exits with status 1. So it does when the disk did not confirm a
change. A store that cannot be read is
"ERROR: damaged: PATH: REASON" with exit status 3, and is left as it was. A refusal is "REFUSED: REASON" with exit
status 4.
`

var errUsage = errors.New("usage")

// Run is darban-core programs. open is the store beside the identity directory at a path, with the sessions it ends
// (auth.Programs). ssh-add reads its key from stdin.
func Run(args []string, stdin io.Reader, stdout, stderr io.Writer, open func(identityFile string) *Store) int {
	err := run(args, stdin, stdout, open)
	switch {
	case err == nil:
		return 0
	case errors.Is(err, errUsage):
		fmt.Fprint(stderr, Usage)
		return 2
	// The change is saved, so this is no damage of the programs, whatever kept the sessions from ending or the keys from
	// being written.
	case errors.Is(err, ErrSessions), errors.Is(err, ErrSSHKeys), errors.Is(err, ledger.ErrUnsynced),
		errors.Is(err, ErrNoAccount), errors.Is(err, errStale):
	case errors.Is(err, ledger.ErrDamaged):
		fmt.Fprintf(stderr, "ERROR: %s\n", err)
		return 3
	case errors.Is(err, identity.ErrNotFound), errors.Is(err, identity.ErrInvalid), errors.Is(err, identity.ErrForbidden),
		errors.Is(err, identity.ErrRestore):
		fmt.Fprintf(stderr, "REFUSED: %s\n", err)
		return 4
	}
	// One line, though more than one thing may have gone wrong after a change.
	fmt.Fprintf(stderr, "ERROR: %s\n", strings.ReplaceAll(err.Error(), "\n", "; "))
	return 1
}

// options are the options of each command besides --identity: those it needs, then those it may have.
var options = map[string][2][]string{
	"list":       {nil, nil},
	"get":        {{"id"}, nil},
	"add":        {{"name", "kind", "scopes"}, {"reach", "max-users"}},
	"set-access": {{"id", "scopes"}, {"reach", "max-users"}},
	"new-key":    {{"id"}, nil},
	"disable":    {{"id"}, nil},
	"enable":     {{"id"}, nil},
	"remove":     {{"id"}, nil},
	"ssh-add":    {{"id"}, nil},
	"ssh-remove": {{"id", "fingerprint"}, nil},
	"ssh-list":   {nil, {"id"}},
	"ssh-sync":   {nil, nil},
	"ssh-check":  {nil, nil},
}

// errStale is authorized_keys that is not what the programs give.
var errStale = errors.New("authorized_keys of darban-api is not what the programs give: darban programs access remote " +
	"writes it again")

func run(args []string, stdin io.Reader, stdout io.Writer, open func(string) *Store) error {
	if len(args) == 0 {
		return errUsage
	}
	takes, known := options[args[0]]
	if !known {
		return errUsage
	}
	flags := flag.NewFlagSet("programs", flag.ContinueOnError)
	flags.SetOutput(io.Discard)
	file := flags.String("identity", DefaultIdentity, "")
	keys := flags.String("keys", DefaultAuthorizedKeys, "")
	values := map[string]*string{}
	for _, names := range takes {
		for _, name := range names {
			values[name] = flags.String(name, "", "")
		}
	}
	if err := flags.Parse(args[1:]); err != nil || flags.NArg() != 0 || *file == "" {
		return errUsage
	}
	for _, name := range takes[0] {
		if *values[name] == "" {
			return errUsage
		}
	}
	o := func(name string) string {
		if v := values[name]; v != nil {
			return *v
		}
		return ""
	}
	store, root := open(*file), identity.Request{Channel: identity.Root}
	store.AuthorizedKeys = *keys
	w := records.NewWriter(stdout)
	line := func(p identity.Program) {
		state, reach := "active", string(p.Reach)
		if p.Disabled {
			state = "disabled"
		}
		if reach == "" {
			reach = "-"
		}
		var scopes []string
		for _, sc := range p.Scopes {
			scopes = append(scopes, string(sc))
		}
		most := "-"
		if p.MaxUsers > 0 {
			most = strconv.Itoa(p.MaxUsers)
		}
		w.Write("program", p.ID, string(p.Kind), state, strings.Join(scopes, ","), reach, most,
			strconv.FormatInt(p.Created, 10), p.Name)
	}
	var p identity.Program
	var key string
	var err error
	most := 0
	if text := o("max-users"); text != "" {
		if most, err = strconv.Atoi(text); err != nil {
			return fmt.Errorf("%w: --max-users is a whole number", identity.ErrInvalid)
		}
	}
	switch args[0] {
	case "list":
		list, err := store.List(root)
		if err != nil {
			return err
		}
		for _, p := range list {
			line(p)
		}
		return w.Flush()
	case "get":
		p, err = store.Get(root, o("id"))
	case "add":
		p, key, err = store.Add(root, New{Name: o("name"), Kind: identity.Kind(o("kind")), Scopes: scopesOf(o("scopes")),
			Reach: identity.Reach(o("reach")), MaxUsers: most})
	case "set-access":
		p, err = store.SetAccess(root, o("id"), scopesOf(o("scopes")), identity.Reach(o("reach")), most)
	case "new-key":
		p, key, err = store.NewKey(root, o("id"))
	case "disable":
		p, err = store.Disable(root, o("id"))
	case "enable":
		p, err = store.Enable(root, o("id"))
	case "remove":
		return store.Remove(root, o("id"))
	case "ssh-add":
		text, rerr := io.ReadAll(io.LimitReader(stdin, MaxSSHKeyText+1))
		if rerr != nil {
			return rerr
		}
		var k SSHKey
		if _, k, err = store.AddSSHKey(root, o("id"), string(text)); !saved(err) {
			return err
		}
		sshLine(w, k)
		if werr := w.Flush(); werr != nil {
			return werr
		}
		return err
	case "ssh-remove":
		_, err = store.RemoveSSHKey(root, o("id"), o("fingerprint"))
		return err
	case "ssh-list":
		keys, err := store.SSHKeys(root, o("id"))
		if err != nil {
			return err
		}
		for _, k := range keys {
			sshLine(w, k)
		}
		return w.Flush()
	case "ssh-sync":
		return store.WriteSSHKeys()
	case "ssh-check":
		current, err := store.SSHKeysCurrent()
		if err == nil && !current {
			err = errStale
		}
		return err
	}
	// With ErrSessions, ErrSSHKeys or ledger.ErrUnsynced the change is saved: the new key is given, or it would be lost.
	if !saved(err) && !errors.Is(err, ErrSessions) {
		return err
	}
	line(p)
	if key != "" {
		w.Write("key", key)
	}
	if werr := w.Flush(); werr != nil {
		return werr
	}
	return err
}

func scopesOf(text string) []identity.Scope {
	out := []identity.Scope{}
	for _, sc := range strings.Split(text, ",") {
		out = append(out, identity.Scope(sc))
	}
	return out
}

func sshLine(w *records.Writer, k SSHKey) {
	w.Write("ssh", k.Program, k.Type, strconv.Itoa(k.Bits), k.Fingerprint, strconv.FormatInt(k.Added, 10))
}
