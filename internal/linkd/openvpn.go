//go:build linux

package linkd

import (
	"errors"
	"fmt"
	"net/netip"
	"path/filepath"
	"regexp"
	"strings"
	"syscall"
	"time"
)

// What OpenVPN's port-share writes in each file: the address of the client it hands over, as [AF_INET]a.b.c.d:port.
var sharedRE = regexp.MustCompile(`^\[AF_INET6?\]([0-9A-Fa-f.:]{2,45}):[0-9]{1,5}$`)

// sharedAddress is the real address of a connection OpenVPN's port-share handed over. It hands this service each
// connection to its TCP port that is not OpenVPN, from 127.0.0.1, and writes a file named by the address this
// service sees as its peer, which holds the client's real address. It is read while the connection is open, since
// OpenVPN removes it when the connection closes; it may come a moment after the connection, so it is looked for a
// few times, never past the deadline. Only that file counts, never a header (H8). ok is false when there is no
// file, or it holds no address.
func sharedAddress(dir string, peer netip.AddrPort, tries int, pause time.Duration, until time.Time) (string, bool) {
	path := filepath.Join(dir, fmt.Sprintf("[AF_INET]%s:%d", peer.Addr(), peer.Port()))
	for try := 0; try < tries; try++ {
		if try > 0 {
			if time.Now().Add(pause).After(until) {
				return "", false
			}
			time.Sleep(pause)
		}
		fd, err := syscall.Open(path, syscall.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK|syscall.O_CLOEXEC, 0)
		if errors.Is(err, syscall.ENOENT) {
			continue
		}
		if err != nil {
			return "", false
		}
		var st syscall.Stat_t
		buf := make([]byte, 128)
		n := 0
		err = syscall.Fstat(fd, &st)
		if err == nil && st.Mode&syscall.S_IFMT != syscall.S_IFREG {
			err = syscall.EINVAL
		}
		if err == nil {
			n, err = syscall.Read(fd, buf)
		}
		syscall.Close(fd)
		if err != nil || n < 0 {
			return "", false
		}
		match := sharedRE.FindStringSubmatch(strings.TrimSpace(string(buf[:n])))
		if match == nil {
			// Not written whole yet: OpenVPN writes it right after the connection.
			continue
		}
		addr, err := netip.ParseAddr(match[1])
		if err != nil || addr.Zone() != "" {
			return "", false
		}
		return addr.String(), true
	}
	return "", false
}
