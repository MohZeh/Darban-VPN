//go:build linux

package linkd

import (
	"bufio"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"regexp"
	"strconv"
	"sync"
	"time"
)

const (
	// One address keeps at most this many connections open, so a client that sends its request a byte at a time
	// from one address cannot hold the service, and a person elsewhere still opens a link.
	perAddress = 8
	// With port-share, a connection is counted for its address once OpenVPN's file names it, which takes a moment.
	// At most this many wait for it (M24-06): beyond them, a connection is refused at once.
	maxPending = 16
	// All connections together. The unit allows 64 tasks, which goroutines do not use up, but memory is not free.
	maxOpen = 256
	// The time to write an answer, once the request is read.
	writeTimeout = 30 * time.Second
	// What is still read, and dropped, of a request that was refused for its size, and for how long.
	lingerBytes = 65536
	lingerTime  = time.Second
	// How long port-share's file is looked for, at most: 25 tries, 20 ms apart.
	sharedTries = 25
	sharedPause = 20 * time.Millisecond
)

// OpenVPN Connect adds a query to the address of a profile it imports (tls-cryptv2, deviceID, action), so /file takes one.
// It changes nothing, and is never logged: deviceID names a device.
var pathRE = regexp.MustCompile(`^/l/([0-9a-f]{64})(/file(?:\?.*)?)?$`)

type options struct {
	dir, cert, key, host string
	port                 int
	idleExit             int
	bind                 string
	portShareDir         string
	interval             time.Duration
	certCheck            time.Duration
	deadline             time.Duration
	roots                *x509.CertPool // what a certificate must lead to; nil: the roots of this system. For the tests.
}

type refusal struct {
	since time.Time
	more  int
}

type server struct {
	opts     options
	store    *Store
	certs    *certSource
	tls      *tls.Config
	listener net.Listener
	// With port-share: the folder of OpenVPN's files, which give the real address of a connection it hands over.
	portShareDir string
	serving      string
	out          io.Writer

	outMu sync.Mutex

	mu         sync.Mutex
	open       int
	openFrom   map[string]int
	pending    int
	mostWaited int // the most connections that waited for their address at once, for the tests
	refused    map[string]*refusal

	closed chan struct{}
	once   sync.Once
}

func (s *server) logf(format string, args ...any) {
	s.outMu.Lock()
	defer s.outMu.Unlock()
	fmt.Fprintf(s.out, format+"\n", args...)
}

// prefix is the network an address belongs to, /24 or /48, so the journal shows where refusals come from without
// the address of anyone.
func prefix(address string) string {
	addr, err := netip.ParseAddr(address)
	if err != nil {
		return "an unknown network"
	}
	addr = addr.Unmap()
	bits := 48
	if addr.Is4() {
		bits = 24
	}
	p, err := addr.Prefix(bits)
	if err != nil {
		return "an unknown network"
	}
	return p.String()
}

// noteRefused writes a refused connection to the journal: once a minute for each reason, with the number refused
// for it since the line before, so a flood cannot fill the journal.
func (s *server) noteRefused(key, line string) {
	now := time.Now()
	s.mu.Lock()
	r := s.refused[key]
	if r != nil && now.Sub(r.since) < time.Minute {
		r.more++
		s.mu.Unlock()
		return
	}
	more := 0
	if r != nil {
		more = r.more
	}
	if len(s.refused) >= 1024 {
		for k, old := range s.refused {
			if now.Sub(old.since) >= time.Minute {
				delete(s.refused, k)
			}
		}
	}
	s.refused[key] = &refusal{since: now}
	s.mu.Unlock()
	if more > 0 {
		line += fmt.Sprintf(" (and %d more since the last line about it)", more)
	}
	s.logf("%s", line)
}

func (s *server) refuseFrom(address string) {
	p := prefix(address)
	s.noteRefused("address "+p, fmt.Sprintf("connection refused: %d already open from an address in %s", perAddress, p))
}

// admit counts a connection for its address, or refuses it: true when it may go on.
func (s *server) admit(address string) bool {
	s.mu.Lock()
	full, busy := s.open >= maxOpen, s.openFrom[address] >= perAddress
	if !full && !busy {
		s.open++
		s.openFrom[address]++
	}
	s.mu.Unlock()
	switch {
	case full:
		s.noteRefused("open", fmt.Sprintf("connection refused: %d connections are open", maxOpen))
	case busy:
		s.refuseFrom(address)
	}
	return !full && !busy
}

// release gives back what admit counted.
func (s *server) release(address string) {
	s.mu.Lock()
	s.open--
	if s.openFrom[address] <= 1 {
		delete(s.openFrom, address)
	} else {
		s.openFrom[address]--
	}
	s.mu.Unlock()
}

// admitWaiting counts a connection whose address OpenVPN has not named yet, or refuses it.
func (s *server) admitWaiting() bool {
	s.mu.Lock()
	full, waiting := s.open >= maxOpen, s.pending >= maxPending
	if !full && !waiting {
		s.open++
		s.pending++
		s.mostWaited = max(s.mostWaited, s.pending)
	}
	s.mu.Unlock()
	switch {
	case full:
		s.noteRefused("open", fmt.Sprintf("connection refused: %d connections are open", maxOpen))
	case waiting:
		s.noteRefused("waiting", fmt.Sprintf("connection refused: %d connections are waiting for OpenVPN to name their address", maxPending))
	}
	return !full && !waiting
}

// named counts a waiting connection for the address OpenVPN gave, or refuses it.
func (s *server) named(address string) bool {
	s.mu.Lock()
	s.pending--
	busy := s.openFrom[address] >= perAddress
	if busy {
		s.open--
	} else {
		s.openFrom[address]++
	}
	s.mu.Unlock()
	if busy {
		s.refuseFrom(address)
	}
	return !busy
}

func (s *server) isShared(peer netip.Addr) bool {
	return s.portShareDir != "" && peer == netip.AddrFrom4([4]byte{127, 0, 0, 1})
}

func (s *server) serve() error {
	for {
		conn, err := s.listener.Accept()
		if err != nil {
			select {
			case <-s.closed:
				return nil
			default:
			}
			var ne net.Error
			if errors.As(err, &ne) && ne.Timeout() {
				continue
			}
			// Out of file descriptors, for one: the next connection may do better.
			time.Sleep(50 * time.Millisecond)
			continue
		}
		// The deadline runs from here: the TLS handshake, the wait for port-share's file and the whole request
		// must fit in it.
		start := time.Now()
		conn.SetDeadline(start.Add(s.opts.deadline))
		peer, err := netip.ParseAddrPort(conn.RemoteAddr().String())
		if err != nil {
			conn.Close()
			continue
		}
		peer = netip.AddrPortFrom(peer.Addr().Unmap(), peer.Port())
		if s.isShared(peer.Addr()) {
			// Counted once its file is read, in a goroutine of its own: the accept loop never waits for it.
			if !s.admitWaiting() {
				conn.Close()
				continue
			}
			go func() {
				address, ok := sharedAddress(s.portShareDir, peer, sharedTries, sharedPause, start.Add(s.opts.deadline))
				if !ok {
					address = peer.Addr().String()
				}
				if !s.named(address) {
					conn.Close()
					return
				}
				s.handle(conn, address)
			}()
			continue
		}
		address := peer.Addr().String()
		if !s.admit(address) {
			conn.Close()
			continue
		}
		go s.handle(conn, address)
	}
}

func (s *server) close() {
	s.once.Do(func() {
		close(s.closed)
		s.listener.Close()
	})
}

// handle serves one connection, counted for address, and gives the count back.
func (s *server) handle(raw net.Conn, address string) {
	defer raw.Close()
	conn := tls.Server(raw, s.tls)
	defer conn.Close()
	// Given back before the connection closes, so a client that sees it closed may connect again at once.
	defer s.release(address)
	// Failed handshakes from scanners are routine here, and say nothing worth a line.
	if err := conn.Handshake(); err != nil {
		return
	}
	req, err := readRequest(bufio.NewReader(conn))
	var answer []byte
	var se *statusError
	switch {
	case errors.As(err, &se):
		answer = errorResponse(req, se)
	case err != nil:
		return
	default:
		answer = s.answer(req, address)
	}
	conn.SetDeadline(time.Now().Add(writeTimeout))
	conn.Write(answer)
	if se != nil && (se.code == 414 || se.code == 431) {
		linger(conn)
	}
}

// linger ends the answer to a request that was not read whole, and drops a little more of it: a connection closed with
// data still unread is reset, and the client might lose the answer.
func linger(conn *tls.Conn) {
	conn.CloseWrite()
	conn.SetReadDeadline(time.Now().Add(lingerTime))
	io.CopyN(io.Discard, conn, lingerBytes)
}

func (s *server) send(req *request, code int, body []byte, contentType string, extra ...header) []byte {
	headers := []header{
		{"Content-Type", contentType},
		{"Content-Length", strconv.Itoa(len(body))},
		{"Cache-Control", "no-store"},
		{"Referrer-Policy", "no-referrer"},
		{"X-Robots-Tag", "noindex"},
		{"X-Content-Type-Options", "nosniff"},
		{"Content-Security-Policy", "default-src 'none'; style-src 'unsafe-inline'"},
		{"Vary", "Accept-Language, User-Agent"},
	}
	return response(req, code, append(headers, extra...), body)
}

const htmlType = "text/html; charset=utf-8"

func (s *server) answer(req *request, address string) []byte {
	lang := language(req.header("Accept-Language"))
	gone := func() []byte { return s.send(req, 410, gonePage(lang), htmlType) }
	switch req.method {
	case "GET":
	case "POST":
		return gone()
	default:
		return errorResponse(req, &statusError{501, fmt.Sprintf("Unsupported method (%s)", quoted(req.method))})
	}
	match := pathRE.FindStringSubmatch(req.target)
	if match == nil || !tokenRE.MatchString(match[1]) {
		return gone()
	}
	token := match[1]
	if match[2] != "" {
		name, data, ok := s.store.Take(token)
		if !ok {
			return gone()
		}
		s.logf("profile downloaded: %s from %s", name, address)
		return s.send(req, 200, data, "application/x-openvpn-profile",
			header{"Content-Disposition", `attachment; filename="` + name + `.ovpn"`})
	}
	r := s.store.Find(token)
	if r == nil {
		return gone()
	}
	browser := req.header("User-Agent")
	return s.send(req, 200, linkPage(lang, browser, r.offered(), token, s.importFrom(browser, req.header("Host"))), htmlType)
}

// importFrom is the host, with its port, that OpenVPN Connect can import the profile from, as the page was opened with
// it; "" when it cannot, or when that is in doubt. Only Android is known to import from an address, and the app
// refuses a certificate it does not trust, with no way past it.
func (s *server) importFrom(browser, header string) string {
	if device(browser) != "android" {
		return ""
	}
	host, ok := hostName(header)
	if !ok || !s.certs.trustedFor(host, s.opts.roots) {
		return ""
	}
	return header
}
