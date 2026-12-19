// Package mgmt speaks to OpenVPN's management interface: one connection, one command, the reply read to its end,
// then quit, all under one deadline, and one lock around it so two callers never collide. The interface takes one
// connection at a time, and the menu, the five-minute check and the API all use it.
package mgmt

import (
	"bufio"
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"strings"
	"time"
)

var (
	// ErrNoInterface: server.conf has no management line this package may use.
	ErrNoInterface = errors.New("no usable management interface in server.conf")
	// ErrBusy: another caller held the lock for the whole wait.
	ErrBusy = errors.New("the management interface is busy, try again in a moment")
	// ErrTimeout: the interface did not finish its reply before the deadline.
	ErrTimeout = errors.New("the management interface did not answer in time")
)

// maxReply bounds what one command may bring back.
const maxReply = 4 << 20

// LockFile is the lock every caller shares. It is under /run, which stays writable for the units that run with
// /etc read-only (ProtectSystem=full), and it is not in /run/openvpn-server, which OpenVPN removes on a restart.
// DARBAN_MGMT_LOCK replaces it, for tests only.
const LockFile = "/run/darban-mgmt.lock"

func lockPath() string {
	if p := os.Getenv("DARBAN_MGMT_LOCK"); p != "" {
		return p
	}
	return LockFile
}

// Endpoint is the management interface of a server.conf: a unix socket, or a TCP port on localhost.
type Endpoint struct {
	Network string // "unix" or "tcp"
	Address string // a path, or host:port
	Lock    string // the lock file all callers share
}

func isDigits(s string) bool {
	if s == "" {
		return false
	}
	for _, c := range s {
		if c < '0' || c > '9' {
			return false
		}
	}
	return true
}

// FromConf reads the one management line of server.conf: "management PATH unix" or "management HOST PORT" with a
// local host. It is nil for no line, more than one, a password file, or a TCP address that is not this machine.
func FromConf(serverConf string) *Endpoint {
	data, err := os.ReadFile(serverConf)
	if err != nil {
		return nil
	}
	var lines [][]string
	for _, line := range strings.Split(string(data), "\n") {
		if w := strings.Fields(line); len(w) > 0 && w[0] == "management" {
			lines = append(lines, w)
		}
	}
	if len(lines) != 1 || len(lines[0]) != 3 {
		return nil
	}
	dir := filepath.Dir(serverConf)
	address, port := lines[0][1], lines[0][2]
	if port == "unix" {
		// openvpn-server@.service runs in the server directory, so a relative path resolves there.
		if !filepath.IsAbs(address) {
			address = filepath.Join(dir, address)
		}
		return &Endpoint{"unix", address, lockPath()}
	}
	if (address == "127.0.0.1" || address == "localhost" || address == "::1") && isDigits(port) {
		return &Endpoint{"tcp", net.JoinHostPort(address, port), lockPath()}
	}
	return nil
}

// done says whether a line ends the reply to the command. Lines that begin with ">" are real-time messages
// (the banner among them), never part of a reply.
func done(command, line string) bool {
	if strings.HasPrefix(line, "ERROR:") {
		return true
	}
	switch strings.Fields(command)[0] {
	case "status", "version", "help":
		return line == "END"
	}
	return strings.HasPrefix(line, "SUCCESS:")
}

// Exchange sends one command and returns the lines of its reply, the line that ends it included. The whole
// exchange, the wait for the lock included, ends at timeout. A reply that does not end by then is ErrTimeout. Sent says
// of an error whether the command had gone out.
func Exchange(e *Endpoint, command string, timeout time.Duration) ([]string, error) {
	if e == nil {
		return nil, ErrNoInterface
	}
	if strings.TrimSpace(command) == "" || strings.ContainsAny(command, "\r\n\x00") {
		return nil, errors.New("not a command for the management interface")
	}
	deadline := time.Now().Add(timeout)
	wait := timeout / 3
	if wait > 2*time.Second {
		wait = 2 * time.Second
	}
	unlock, err := lock(e.Lock, time.Now().Add(wait))
	if err != nil {
		return nil, err
	}
	defer unlock()
	left := time.Until(deadline)
	if left <= 0 {
		return nil, ErrTimeout
	}
	conn, err := net.DialTimeout(e.Network, e.Address, left)
	if err != nil {
		var ne net.Error
		if errors.As(err, &ne) && ne.Timeout() {
			return nil, ErrTimeout
		}
		return nil, fmt.Errorf("the management interface cannot be reached: %w", err)
	}
	defer conn.Close()
	conn.SetDeadline(deadline)
	// The command goes out at once: the banner, which OpenVPN sends on its own, is read with the rest as a message.
	if _, err := conn.Write([]byte(command + "\n")); err != nil {
		return nil, sentError{timeoutOr(err)}
	}
	var reply []string
	size := 0
	reader := bufio.NewReaderSize(conn, 64<<10)
	for {
		line, err := reader.ReadString('\n')
		if err != nil && line == "" {
			return nil, sentError{timeoutOr(err)}
		}
		line = strings.TrimRight(line, "\r\n")
		if size += len(line) + 1; size > maxReply {
			return nil, sentError{errors.New("the management interface sent too long a reply")}
		}
		if strings.HasPrefix(line, ">") {
			continue
		}
		reply = append(reply, line)
		if done(command, line) {
			break
		}
		if err != nil {
			return nil, sentError{timeoutOr(err)}
		}
	}
	// Quit only after the reply: OpenVPN drops the answer to a command that arrives together with it.
	conn.Write([]byte("quit\n"))
	return reply, nil
}

// sentError is an error after the command was written: OpenVPN may have done it. Its text is that of the error.
type sentError struct{ error }

func (e sentError) Unwrap() error { return e.error }

// Sent reports whether err came after the command of Exchange was written, so that OpenVPN may have done it. Any other
// error came before, and nothing was done.
func Sent(err error) bool {
	var s sentError
	return errors.As(err, &s)
}

func timeoutOr(err error) error {
	var ne net.Error
	if errors.As(err, &ne) && ne.Timeout() {
		return ErrTimeout
	}
	return fmt.Errorf("the management interface ended its reply early: %w", err)
}

// Names are the clients a reply to "status 3" lists as connected: one CLIENT_LIST row each, with a name. A half-open
// connection, whose name is UNDEF, is not one.
func Names(reply []string) map[string]bool {
	names := map[string]bool{}
	for _, line := range reply {
		fields := strings.Split(line, "\t")
		if len(fields) > 1 && fields[0] == "CLIENT_LIST" && fields[1] != "" && fields[1] != "UNDEF" {
			names[fields[1]] = true
		}
	}
	return names
}
