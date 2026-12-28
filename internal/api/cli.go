package api

import (
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/user"
	"slices"
	"strconv"
	"time"

	v1 "github.com/MohZeh/Darban-VPN/v2/api/v1"
	"github.com/MohZeh/Darban-VPN/v2/internal/strictjson"
)

// Usage is the help of darban-core api.
const Usage = `Usage:
  darban-core api [--dir DIR] [--identity FILE] [--jobs DIR] [the server's options]
      One request of the machine interface on stdin, one response on stdout, as root: the channel root.
  darban-core api --socket [--dir DIR] [--identity FILE] [--jobs DIR] [the server's options]
      One connection of darban-api.socket, a program's: the peer must be root or of the group darban-api, and each
      request holds the program's key (darban-core programs). The whole request comes within 30 seconds, and each part
      of the response is read within 60, or the connection ends; the action itself has no limit.
  darban-core api --connect
      The command an SSH key of a program runs, as the account darban-api, never as root: one request on stdin, at most
      1 MiB, passed to ` + SocketPath + `, and the response printed as it came. Its arguments and
      SSH_ORIGINAL_COMMAND are not read. Its exit status: 0 the core answered (its status is in the response), 1 the
      socket did not answer and a response core_unavailable was printed, 2 run as root, 4 the response was cut.
  The server's options, each with its default: --users /var/lib/darban/users, --events /var/lib/darban/events,
      --links /run/darban-links, --server-conf /etc/openvpn/server/server.conf, --darban /usr/local/sbin/darban,
      --backups /var/backups/darban-pki, --uploads /run/darban-restore.
The exit status is 0 for ok, 3 for partial, 1 for failed, and 2 for a mistake in the command.
`

// SocketGroup is the group whose processes may connect to the core's socket.
const SocketGroup = "darban-api"

// process is what the entry point learns from the process it runs in. Main fills it from the system; a test gives
// its own.
type process struct {
	euid int
	// peer is the uid of the process at the other end of stdin, a Unix socket, and whether it is root or of
	// SocketGroup.
	peer func() (uid int, allowed bool, err error)
	// request and stall are the limits of a peer of the socket (limits.go); root has none.
	request, stall time.Duration
}

func systemProcess(stdin *os.File) process {
	return process{
		euid: os.Geteuid(), request: RequestLimit, stall: WriteStall,
		peer: func() (int, bool, error) {
			uid, err := peerUID(stdin)
			if err != nil {
				return -1, false, err
			}
			if uid == 0 {
				return uid, true, nil
			}
			return uid, inGroup(uid, SocketGroup), nil
		},
	}
}

// inGroup reports whether the account of uid is of the group name, as its primary group or a supplementary one.
func inGroup(uid int, name string) bool {
	g, err := user.LookupGroup(name)
	if err != nil {
		return false
	}
	u, err := user.LookupId(strconv.Itoa(uid))
	if err != nil {
		return false
	}
	groups, err := u.GroupIds()
	return err == nil && (u.Gid == g.Gid || slices.Contains(groups, g.Gid))
}

// paths are the stores the entry point opens, and its clock (the system's when nil).
type paths struct {
	dir, identity, jobs string
	now                 func() time.Time
	// The server of the verbs of G8c; "" is the default of each.
	users, events, links, serverConf, darban, backups, uploads string
}

func or(v, def string) string {
	if v == "" {
		return def
	}
	return v
}

// Main is darban-core api.
func Main(args []string, stdin *os.File, stdout, stderr io.Writer) int {
	if connecting(args) {
		return connect(systemConnector(), stdin, stdout, stderr)
	}
	return run(systemProcess(stdin), paths{dir: DefaultDir, identity: DefaultIdentity, jobs: DefaultJobs}, args, stdin, stdout,
		stderr)
}

func run(proc process, at paths, args []string, stdin io.Reader, stdout, stderr io.Writer) int {
	way, err := wayIn(proc, &at, args)
	if errors.Is(err, flag.ErrHelp) {
		fmt.Fprint(stdout, Usage)
		return v1.ExitOK
	}
	if err != nil {
		fmt.Fprintf(stderr, "ERROR: %v\n", err)
		if errors.Is(err, errUsage) {
			fmt.Fprint(stderr, Usage)
			return v1.ExitUsage
		}
		return v1.ExitFailed
	}
	s := New(at.dir, at.identity, at.jobs)
	s.Host = LocalHost(or(at.users, DefaultUsers), or(at.events, DefaultEvents), or(at.links, DefaultLinks),
		or(at.serverConf, DefaultServerConf), or(at.darban, DefaultDarban), s.Identity)
	s.Host.Backups, s.Host.Uploads = or(at.backups, DefaultBackups), or(at.uploads, DefaultUploads)
	if at.now != nil {
		s.Now, s.Auth.Now = at.now, at.now
		s.Jobs.Now = func() int64 { return at.now().Unix() }
	}
	s.AuditFailed = func(err error) { fmt.Fprintf(stderr, "WARNING: the audit entry was not written: %v\n", err) }
	var resp v1.Response
	request, stall := time.Duration(0), time.Duration(0)
	if way == Socket {
		request, stall = proc.request, proc.stall
	}
	body, err := readWithin(stdin, strictjson.MaxSize+1, request)
	switch {
	case errors.Is(err, errTimedOut):
		resp = s.Refuse(way, fmt.Errorf("%w: no whole request came within %s: write it, then close the writing side", ErrBadRequest,
			request))
	case err != nil:
		resp = s.Refuse(way, fmt.Errorf("%w: the request could not be read: %v", ErrBadRequest, err))
	case len(body) > strictjson.MaxSize:
		resp = s.Refuse(way, fmt.Errorf("%w: a request is at most %d bytes", ErrBadRequest, strictjson.MaxSize))
	default:
		resp = s.Serve(way, body)
	}
	out, err := json.Marshal(resp)
	if err != nil {
		fmt.Fprintf(stderr, "ERROR: %v\n", err)
		return v1.ExitFailed
	}
	// A reader that stopped reading does not hold the process: what was asked is done, and the audit has it.
	if err := writeWithin(stdout, append(out, '\n'), stall); err != nil {
		fmt.Fprintf(stderr, "ERROR: the response was not read: %v\n", err)
	}
	return resp.Status.Exit()
}

var errUsage = errors.New("usage")

// wayIn is the way a request comes in, from how the process was started: the core's socket, or root. A way the process
// is not is refused: the channel is never the caller's to choose.
func wayIn(proc process, at *paths, args []string) (Way, error) {
	flags := flag.NewFlagSet("darban-core api", flag.ContinueOnError)
	flags.SetOutput(io.Discard)
	socket := flags.Bool("socket", false, "")
	flags.StringVar(&at.dir, "dir", at.dir, "")
	flags.StringVar(&at.identity, "identity", at.identity, "")
	flags.StringVar(&at.jobs, "jobs", at.jobs, "")
	flags.StringVar(&at.users, "users", at.users, "")
	flags.StringVar(&at.events, "events", at.events, "")
	flags.StringVar(&at.links, "links", at.links, "")
	flags.StringVar(&at.serverConf, "server-conf", at.serverConf, "")
	flags.StringVar(&at.darban, "darban", at.darban, "")
	flags.StringVar(&at.backups, "backups", at.backups, "")
	flags.StringVar(&at.uploads, "uploads", at.uploads, "")
	if err := flags.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return "", err
		}
		return "", fmt.Errorf("%w: %v", errUsage, err)
	}
	if flags.NArg() > 0 {
		return "", fmt.Errorf("%w: no argument %q", errUsage, flags.Arg(0))
	}
	if proc.euid != 0 {
		return "", errors.New("darban-core api runs as root")
	}
	if *socket {
		uid, allowed, err := proc.peer()
		if err != nil {
			return "", fmt.Errorf("the caller of the socket is not known: %v", err)
		}
		if !allowed {
			return "", fmt.Errorf("the process of uid %d is neither root nor of the group %s", uid, SocketGroup)
		}
		return Socket, nil
	}
	return Sudo, nil
}

// Refuse is the response failed for err, before the request is read: audited as any other.
func (s *Service) Refuse(way Way, err error) v1.Response {
	resp := failure(err, v1.AreaCore, "")
	e := v1.AuditEntry{Time: s.now().Unix(), Caller: string(way), Channel: way.channel(), Verb: "-",
		Status: resp.Status, Code: resp.Code}
	if aerr := s.audit(e); aerr != nil && s.AuditFailed != nil {
		s.AuditFailed(aerr)
	}
	return resp
}
