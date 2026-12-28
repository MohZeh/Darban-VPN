package node

import (
	"errors"
	"os"
	"path/filepath"
	"testing"

	v1 "github.com/MohZeh/Darban-VPN/v2/api/v1"
)

// fake is an engine in memory: the shared parts of a node are tested against it.
type fake struct {
	conns []Conn
	ended []string
	err   error
	nets  []Net
}

func (f *fake) Name() string { return "fake" }
func (f *fake) Conns() ([]Conn, error) {
	return append([]Conn(nil), f.conns...), f.err
}
func (f *fake) Nets() ([]Net, error) { return f.nets, nil }
func (f *fake) End(id string) error {
	for i, c := range f.conns {
		if c.ID == id {
			f.conns = append(f.conns[:i], f.conns[i+1:]...)
			f.ended = append(f.ended, id)
			return nil
		}
	}
	return ErrNoConn
}

// owners: p1 and p2 are user u1's, whom a1 owns; p3 is u2's, whom nobody owns; p9 is no user's.
func owners(profile string) (string, string, bool) {
	switch profile {
	case "p1", "p2":
		return "u1", "a1", true
	case "p3":
		return "u2", "", true
	}
	return "", "", false
}

func all(string, bool) bool             { return true }
func own(person string, held bool) bool { return held && person == "a1" }

func newFake() (*Node, *fake) {
	f := &fake{conns: []Conn{
		{ID: "7", Name: "p2", Transport: "tcp", Since: 200},
		{ID: "3", Name: "p1", Transport: "udp", Address: "198.51.100.23", Since: 100, BytesIn: 5, BytesOut: 6},
		{ID: "9", Name: "p3", Transport: "udp", Since: 150},
		{ID: "4", Name: "p9", Transport: "udp", Since: 50},
	}}
	return &Node{ID: v1.NodeLocal, Engine: f}, f
}

func TestEverySessionNamesItsNodeAndEngine(t *testing.T) {
	n, _ := newFake()
	list, err := n.Sessions(owners, all, "", "")
	if err != nil {
		t.Fatal(err)
	}
	if len(list) != 4 {
		t.Fatalf("got %d sessions, want 4", len(list))
	}
	for _, s := range list {
		if s.Node != "local" || s.Engine != "fake" {
			t.Errorf("session %s: node %q engine %q", s.ID, s.Node, s.Engine)
		}
	}
	if list[0].ID != "4" || list[1].ID != "3" || list[1].User != "u1" || list[1].BytesIn != 5 || list[0].User != "" {
		t.Errorf("not in the order they began, or without their user: %+v", list)
	}
}

func TestACallerSeesOnlyTheSessionsItReaches(t *testing.T) {
	n, _ := newFake()
	list, _ := n.Sessions(owners, own, "", "")
	if len(list) != 2 || list[0].Profile != "p1" || list[1].Profile != "p2" {
		t.Errorf("a caller who reaches only their own sees %+v, want only p1 and p2", list)
	}
	list, _ = n.Sessions(owners, all, "", "p3")
	if len(list) != 1 || list[0].ID != "9" {
		t.Errorf("one profile: %+v", list)
	}
	list, _ = n.Sessions(owners, all, "u1", "")
	if len(list) != 2 {
		t.Errorf("one user: %+v", list)
	}
}

func TestAnEngineThatCannotSayIsAnError(t *testing.T) {
	n, f := newFake()
	f.err = errors.New("down")
	if _, err := n.Sessions(owners, all, "", ""); err == nil {
		t.Error("no error")
	}
}

// N30-13: the caller's list is never the state. The session is read again just before it is ended, and an ID that is
// now gone, or another caller's, ends nothing.
func TestEndReadsTheSessionsAgainFirst(t *testing.T) {
	n, f := newFake()
	if _, err := n.End(owners, own, "9"); !errors.Is(err, ErrNoConn) {
		t.Errorf("another's session: %v, want ErrNoConn", err)
	}
	if _, err := n.End(owners, own, "4"); !errors.Is(err, ErrNoConn) {
		t.Errorf("a session of no user: %v, want ErrNoConn", err)
	}
	if len(f.ended) != 0 {
		t.Fatalf("ended %v", f.ended)
	}
	c, err := n.End(owners, own, "3")
	if err != nil || c.Name != "p1" || len(f.ended) != 1 {
		t.Fatalf("own session: %v %+v %v", err, c, f.ended)
	}
	// The caller still lists 3, but it has ended since.
	if _, err := n.End(owners, own, "3"); !errors.Is(err, ErrNoConn) {
		t.Errorf("a session that ended since: %v, want ErrNoConn", err)
	}
	if len(f.ended) != 1 {
		t.Errorf("ended %v", f.ended)
	}
}

func TestFreeIsNeverBelowZero(t *testing.T) {
	if Free(253, 22) != 231 || Free(253, 300) != 0 {
		t.Error(Free(253, 22), Free(253, 300))
	}
}

func TestParseStatus(t *testing.T) {
	reply := []string{
		"TITLE\tOpenVPN 2.7.0",
		"HEADER\tCLIENT_LIST\tCommon Name\tReal Address\tVirtual Address\tVirtual IPv6 Address\tBytes Received\tBytes Sent\tConnected Since\tConnected Since (time_t)\tUsername\tClient ID\tPeer ID\tData Channel Cipher",
		"CLIENT_LIST\tk7m2p9xq4tw8n3ra\tudp4:198.51.100.23:51234\t10.8.0.14\t\t734003200\t52428800\t2026-12-06 10:30:00\t1796077800\tUNDEF\t17\t0\tAES-256-GCM",
		"CLIENT_LIST\th3ve8zb5c2mq7xks\ttcp4-server:203.0.113.9:40000\t10.8.0.15\t\t1\t2\t2026-12-06 10:31:00\t1796077860\tUNDEF\t18\t1\tAES-256-GCM",
		"CLIENT_LIST\tUNDEF\t192.0.2.1:1000\t\t\t0\t0\t2026-12-06 10:32:00\t1796077920\tUNDEF\t19\t2\tnone",
		"CLIENT_LIST\tolder\t192.0.2.2:1194\t10.8.0.16\t\t3\t4\t2026-12-06 10:33:00\t1796077980\tUNDEF\t20\t3\tAES-256-GCM",
		"END",
	}
	got := ParseStatus(reply, "udp")
	if len(got) != 3 {
		t.Fatalf("got %+v", got)
	}
	want := Conn{ID: "17", Name: "k7m2p9xq4tw8n3ra", Transport: "udp", Address: "198.51.100.23", VPNAddress: "10.8.0.14",
		Since: 1796077800, BytesIn: 734003200, BytesOut: 52428800}
	if got[0] != want {
		t.Errorf("got %+v, want %+v", got[0], want)
	}
	if got[1].Transport != "tcp" || got[1].Address != "203.0.113.9" || got[1].ID != "18" {
		t.Errorf("tcp: %+v", got[1])
	}
	if got[2].Transport != "udp" || got[2].Address != "192.0.2.2" {
		t.Errorf("an address without its protocol takes the server's: %+v", got[2])
	}
}

func TestTCPInterface(t *testing.T) {
	dir := t.TempDir()
	conf := filepath.Join(dir, "server.conf")
	for text, want := range map[string]bool{
		"management 127.0.0.1 7505\n":          true,
		"management /run/darban.sock unix\n":   false,
		"port 1194\n":                          false,
		"management 127.0.0.1 7505\nproto tcp": true,
	} {
		if err := os.WriteFile(conf, []byte(text), 0o600); err != nil {
			t.Fatal(err)
		}
		if got := TCPInterface(conf); got != want {
			t.Errorf("%q: %v, want %v", text, got, want)
		}
	}
	if err := os.WriteFile(conf, []byte("proto tcp4-server\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if confTransport(conf) != "tcp" {
		t.Error("proto tcp4-server is tcp")
	}
}
