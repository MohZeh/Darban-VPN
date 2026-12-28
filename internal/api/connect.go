package api

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"time"

	v1 "github.com/MohZeh/Darban-VPN/v2/api/v1"
	"github.com/MohZeh/Darban-VPN/v2/internal/strictjson"
)

// darban-core api --connect is the one command an SSH key of a program runs, as the account darban-api (#134,
// docs/design/program-access.md). It passes one request from its standard input to the core's socket and the response
// back, as they are. It understands nothing of either, keeps nothing and logs nothing: the program's key is in the
// request. Who the program is, and what it may do, the core decides behind the socket, as for a program on the server.

// SocketPath is where darban-api.socket listens. It is fixed: nothing of the environment or of the command line moves it.
const SocketPath = "/run/darban/api.sock"

// The exit statuses of darban-core api --connect.
const (
	// ConnectAnswered: the core answered, and its response was passed as it came. Its status is in it.
	ConnectAnswered = 0
	// ConnectUnavailable: the socket did not answer, or closed without a response. A response core_unavailable was
	// printed, so the program reads JSON all the same.
	ConnectUnavailable = 1
	// ConnectRefused: it was run as root. Nothing was read or sent.
	ConnectRefused = 2
	// ConnectCut: the response was cut, because the core stopped half way or the reader went away.
	ConnectCut = 4
)

// AnswerLimit is the most time --connect waits for each part of the core's answer. The core's own verbs that take long
// run as jobs, and update.list waits at most about 40 seconds for GitHub; this is far above both, and only keeps a
// session of a core that never answers from staying for good.
const AnswerLimit = 15 * time.Minute

// connecting reports whether the command is darban-core api --connect. The first argument says it; the others, and
// SSH_ORIGINAL_COMMAND, are not read: the key's forced command is the whole command.
func connecting(args []string) bool { return len(args) > 0 && args[0] == "--connect" }

// connector is what --connect learns from the system: a test gives its own.
type connector struct {
	euid   int
	socket string
	// request is how long the request may take to come; stall, how long a part of the response may wait for its
	// reader; answer, how long the core may take for each part of its answer.
	request, stall, answer time.Duration
}

func systemConnector() connector {
	return connector{euid: os.Geteuid(), socket: SocketPath, request: RequestLimit, stall: WriteStall, answer: AnswerLimit}
}

// coreUnavailable is the response of the contract a program reads when the socket gives none.
func coreUnavailable(why string) []byte {
	e, _ := v1.ErrorByName("core_unavailable")
	out, _ := json.Marshal(v1.Response{Status: v1.StatusFailed, Error: e.Name, Code: e.Code,
		Detail: "the core did not answer: " + why})
	return append(out, '\n')
}

func connect(c connector, stdin io.Reader, stdout, stderr io.Writer) int {
	if c.euid == 0 {
		fmt.Fprintln(stderr, "ERROR: darban-core api --connect runs as the account darban-api, never as root. Root asks with darban-core api.")
		return ConnectRefused
	}
	// One byte more than a request may have: the core then refuses it as too large, and says so in its own response.
	// A request that did not come in time is passed as far as it came, and the core refuses it the same way.
	body, err := readWithin(stdin, strictjson.MaxSize+1, c.request)
	if err != nil && !errors.Is(err, errTimedOut) {
		body = nil
	}
	conn, err := net.DialTimeout("unix", c.socket, 10*time.Second)
	if err != nil {
		writeWithin(stdout, coreUnavailable("its socket could not be reached"), c.stall)
		return ConnectUnavailable
	}
	defer conn.Close()
	conn.SetWriteDeadline(time.Now().Add(c.request))
	if _, err := conn.Write(body); err != nil {
		writeWithin(stdout, coreUnavailable("the request could not be passed to it"), c.stall)
		return ConnectUnavailable
	}
	if u, ok := conn.(*net.UnixConn); ok {
		u.CloseWrite()
	}
	passed := 0
	buf := make([]byte, responsePart)
	for {
		conn.SetReadDeadline(time.Now().Add(c.answer))
		n, err := conn.Read(buf)
		if n > 0 {
			if werr := writeWithin(stdout, buf[:n], c.stall); werr != nil {
				return ConnectCut
			}
			passed += n
		}
		switch {
		case err == nil:
			continue
		case errors.Is(err, io.EOF) && passed > 0:
			return ConnectAnswered
		case passed == 0:
			writeWithin(stdout, coreUnavailable("it closed the connection without a response"), c.stall)
			return ConnectUnavailable
		default:
			return ConnectCut
		}
	}
}
