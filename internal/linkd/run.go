//go:build linux

package linkd

import (
	"crypto/sha256"
	"crypto/tls"
	"encoding/hex"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"os"
	"os/signal"
	"path/filepath"
	"runtime"
	"strconv"
	"syscall"
	"time"
)

var errUsage = errors.New("usage")

// seconds is a flag of seconds that may have a fraction, such as --interval 0.2.
type seconds struct{ d *time.Duration }

func (s seconds) String() string { return "" }
func (s seconds) Set(v string) error {
	f, err := strconv.ParseFloat(v, 64)
	if err != nil || f < 0 || f > 86400 {
		return errors.New("not a number of seconds")
	}
	*s.d = time.Duration(f * float64(time.Second))
	return nil
}

func parseOptions(args []string) (options, error) {
	o := options{
		idleExit:  60,
		bind:      "0.0.0.0",
		interval:  10 * time.Second,
		certCheck: time.Minute,
		deadline:  20 * time.Second,
	}
	flags := flag.NewFlagSet("linkd", flag.ContinueOnError)
	flags.SetOutput(io.Discard)
	flags.StringVar(&o.dir, "dir", "", "")
	flags.StringVar(&o.cert, "cert", "", "")
	flags.StringVar(&o.key, "key", "", "")
	// The address in the links. The pages use relative paths, so it is only accepted, for the service's command line.
	flags.StringVar(&o.host, "host", "", "")
	flags.IntVar(&o.port, "port", -1, "")
	// 0: never ends by itself, while port-share sends the TCP port of OpenVPN here.
	flags.IntVar(&o.idleExit, "idle-exit", o.idleExit, "")
	flags.StringVar(&o.bind, "bind", o.bind, "")
	flags.StringVar(&o.portShareDir, "port-share-dir", "", "")
	flags.Var(seconds{&o.interval}, "interval", "")
	flags.Var(seconds{&o.certCheck}, "cert-check", "")
	flags.Var(seconds{&o.deadline}, "deadline", "")
	if err := flags.Parse(args); err != nil || flags.NArg() != 0 {
		return o, errUsage
	}
	if o.dir == "" || o.cert == "" || o.key == "" || o.host == "" || o.port < 0 || o.port > 65535 ||
		(o.bind != "0.0.0.0" && o.bind != "127.0.0.1") || o.interval <= 0 || o.deadline <= 0 {
		return o, errUsage
	}
	return o, nil
}

// start listens, reads the certificate and begins the watch; serve then answers connections. Log lines go to out.
func start(o options, out io.Writer) (*server, error) {
	listener, err := net.Listen("tcp4", net.JoinHostPort(o.bind, strconv.Itoa(o.port)))
	if err != nil {
		return nil, err
	}
	s := &server{
		opts:     o,
		listener: listener,
		out:      out,
		openFrom: map[string]int{},
		refused:  map[string]*refusal{},
		closed:   make(chan struct{}),
		serving:  filepath.Join(o.dir, ".serving"),
	}
	s.store = newStore(o.dir, s.logf)
	// The files of OpenVPN count only for a service that only OpenVPN reaches.
	if o.portShareDir != "" && o.bind == "127.0.0.1" {
		s.portShareDir = o.portShareDir
	}
	if s.certs, err = newCertSource(o.cert, o.key); err != nil {
		listener.Close()
		return nil, fmt.Errorf("the certificate for the links does not load: %w", err)
	}
	s.tls = &tls.Config{MinVersion: tls.VersionTLS12, GetCertificate: s.certs.get}
	return s, nil
}

// watch removes what expired, checks the certificate's files, and ends the service once no link is left for
// --idle-exit seconds. A link whose client connected is darban's to end: it sees the connections, this service not.
func (s *server) watch() {
	var idleSince, checked time.Time
	ticker := time.NewTicker(s.opts.interval)
	defer ticker.Stop()
	for {
		select {
		case <-s.closed:
			return
		case <-ticker.C:
		}
		if s.opts.certCheck > 0 && time.Since(checked) >= s.opts.certCheck {
			checked = time.Now()
			s.checkCert()
		}
		remaining, err := s.store.Purge()
		if err != nil {
			s.logf("link files not reachable: %s", describe(err))
			continue
		}
		switch {
		case remaining > 0:
			idleSince = time.Time{}
		case idleSince.IsZero():
			idleSince = time.Now()
		case s.opts.idleExit > 0 && time.Since(idleSince) >= time.Duration(s.opts.idleExit)*time.Second:
			if s.store.LeaveIfEmpty(s.serving) {
				s.close()
				return
			}
			idleSince = time.Time{}
		}
	}
}

// checkCert is the check of the certificate's files between two ticks: a renewal by another tool reaches the links
// that are open, and connections in progress are not touched.
func (s *server) checkCert() {
	changed, err := s.certs.check()
	if err != nil {
		s.logf("certificate not reloaded, the previous one stays: %s", describe(err))
	} else if changed {
		s.logf("certificate reloaded: its files changed")
	}
}

func (s *server) reloadOnHangup(marker string) {
	hangup := make(chan os.Signal, 1)
	signal.Notify(hangup, syscall.SIGHUP)
	go func() {
		for range hangup {
			if err := s.certs.reload(); err != nil {
				s.logf("certificate not reloaded, the previous one stays: %s", describe(err))
			} else {
				s.logf("certificate reloaded")
			}
		}
	}()
	// darban reloads only a process that says it can: an older one would end on SIGHUP.
	placeFile(marker, strconv.Itoa(os.Getpid())+"\n")
}

// sayServing writes .serving: this process, and the program it runs, so darban counts on it only while that program
// is the one installed. After an update the next link starts the new one.
func (s *server) sayServing() {
	source, err := os.Executable()
	if err != nil {
		return
	}
	if real, err := filepath.EvalSymlinks(source); err == nil {
		source = real
	}
	// The sum of what runs, which an update may have replaced under the same name since it started.
	data, err := os.ReadFile("/proc/self/exe")
	if err != nil {
		return
	}
	sum := sha256.Sum256(data)
	placeFile(s.serving, fmt.Sprintf("%d\n%s\n%s\n", os.Getpid(), hex.EncodeToString(sum[:]), source))
}

// Run runs "darban-core linkd" until no link is left, and returns the exit status.
func Run(args []string, stdout, stderr io.Writer) int {
	o, err := parseOptions(args)
	if err != nil {
		fmt.Fprint(stderr, "Usage:"+Usage)
		return 2
	}
	// The unit allows 64 tasks: the threads of Go stay well below that on a server of any size.
	runtime.GOMAXPROCS(min(runtime.NumCPU(), 2))
	s, err := start(o, stdout)
	if err != nil {
		fmt.Fprintf(stderr, "ERROR: %s\n", err)
		return 1
	}
	s.reloadOnHangup(filepath.Join(o.dir, ".reloadable"))
	s.sayServing()
	go s.watch()
	note := ""
	if s.portShareDir != "" {
		note = ", behind OpenVPN port-share"
	}
	s.logf("listening on TCP %s:%d%s", o.bind, o.port, note)
	s.serve()
	return 0
}
