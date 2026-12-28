package node

import (
	"errors"
	"net/netip"
	"os"
	"path/filepath"
	"testing"

	v1 "github.com/MohZeh/Darban-VPN/v2/api/v1"
)

func network(prefix, server string) Net {
	return Net{Prefix: netip.MustParsePrefix(prefix), Server: netip.MustParseAddr(server)}
}

func noUsers([]string) map[string]string { return nil }

func states(m v1.NetworkAddresses) map[string]int {
	n := map[string]int{}
	for _, a := range m.Addresses {
		n[a.State]++
	}
	return n
}

func TestTheMapOfANetwork(t *testing.T) {
	n, f := newFake()
	f.nets = []Net{network("10.8.0.0/24", "10.8.0.1")}
	read := func() v1.NetworkAddresses {
		t.Helper()
		out, err := n.Addresses(func(profiles []string) map[string]string { return map[string]string{"p1": "u1"} })
		if err != nil || len(out.Networks) != 1 {
			t.Fatalf("%+v, %v", out, err)
		}
		return out.Networks[0]
	}

	f.conns = nil
	m := read()
	if m.Engine != "fake" || m.CIDR != "10.8.0.0/24" || m.Size != 253 || *m.Free != 253 || states(m)[v1.AddressFree] != 253 || len(m.Addresses) != 254 {
		t.Errorf("nobody is connected: %+v", m)
	}
	if m.Addresses[0] != (v1.Address{Address: "10.8.0.1", State: v1.AddressServer}) || m.Addresses[253].Address != "10.8.0.254" {
		t.Errorf("the server's own is not the first, or the broadcast address is there: %+v", m.Addresses)
	}

	// Two profiles, one of no user. One without an address yet, and one of another network, are in no address of this one.
	f.conns = []Conn{{ID: "1", Name: "p1", VPNAddress: "10.8.0.2"}, {ID: "2", Name: "p9", VPNAddress: "10.8.0.200"},
		{ID: "3", Name: "p2"}, {ID: "4", Name: "p3", VPNAddress: "10.9.0.7"}}
	m = read()
	if *m.Free != 251 || states(m)[v1.AddressConnected] != 2 || states(m)[v1.AddressFree] != 251 {
		t.Errorf("two are connected: %+v", m)
	}
	if m.Addresses[1] != (v1.Address{Address: "10.8.0.2", State: v1.AddressConnected, User: "u1", Profile: "p1"}) ||
		m.Addresses[199] != (v1.Address{Address: "10.8.0.200", State: v1.AddressConnected, Profile: "p9"}) {
		t.Errorf("the two: %+v, %+v", m.Addresses[1], m.Addresses[199])
	}

	f.conns = nil
	for a := netip.MustParseAddr("10.8.0.2"); a != netip.MustParseAddr("10.8.0.255"); a = a.Next() {
		f.conns = append(f.conns, Conn{ID: "1", Name: "p1", VPNAddress: a.String()})
	}
	if m = read(); *m.Free != 0 || states(m)[v1.AddressConnected] != 253 || states(m)[v1.AddressFree] != 0 {
		t.Errorf("full: free %d, %v", *m.Free, states(m))
	}

	f.err = errors.New("down")
	if m = read(); m.Free != nil || len(m.Addresses) != 0 || m.Size != 253 {
		t.Errorf("an engine that cannot say: %+v", m)
	}
}

// A second network, and one too large to list, need no other field.
func TestTwoNetworksAndALargeOne(t *testing.T) {
	n, f := newFake()
	f.nets = []Net{network("10.8.0.0/24", "10.8.0.1"), network("fd00:1::/64", "fd00:1::1"), network("10.64.0.0/16", "10.64.0.1")}
	f.conns = []Conn{{ID: "1", Name: "p1", VPNAddress: "fd00:1::9"}, {ID: "2", Name: "p2", VPNAddress: "10.64.3.4"}}
	out, err := n.Addresses(noUsers)
	if err != nil || len(out.Networks) != 3 {
		t.Fatalf("%+v, %v", out, err)
	}
	for i, free := range []int{253, 1<<30 - 1, 65532} {
		if m := out.Networks[i]; *m.Free != free {
			t.Errorf("%s: %d free, want %d", m.CIDR, *m.Free, free)
		}
	}
	if m := out.Networks[2]; len(m.Addresses) != 2 || m.Addresses[0].State != v1.AddressServer || m.Addresses[1].Address != "10.64.3.4" {
		t.Errorf("a large network lists what is not free: %+v", m.Addresses)
	}
}

func TestWhatServerConfSaysOfTheNetworkAndTheCertificates(t *testing.T) {
	dir := t.TempDir()
	conf := filepath.Join(dir, "server.conf")
	put := func(text string) *OpenVPN {
		if err := os.WriteFile(conf, []byte(text), 0o600); err != nil {
			t.Fatal(err)
		}
		return &OpenVPN{Conf: conf}
	}
	if err := os.WriteFile(filepath.Join(dir, "server.crt"), []byte("file"), 0o600); err != nil {
		t.Fatal(err)
	}
	o := put("server 10.77.0.0 255.255.255.0\ncert server.crt\ncrl-verify crl.pem\n")
	if nets, err := o.Nets(); err != nil || len(nets) != 1 || nets[0] != network("10.77.0.0/24", "10.77.0.1") {
		t.Errorf("the network: %+v, %v", nets, err)
	}
	if pem, err := o.ServerCert(); err != nil || string(pem) != "file" {
		t.Errorf("the certificate: %q, %v", pem, err)
	}
	if file, err := o.CRL(); err != nil || file != filepath.Join(dir, "crl.pem") {
		t.Errorf("the CRL: %q, %v", file, err)
	}
	o = put("server 10.77.0.0 255.255.0.0\n<cert>\ninline\n</cert>\ncrl-verify a\ncrl-verify b\n")
	if nets, err := o.Nets(); err != nil || len(nets) != 0 {
		t.Errorf("a network that is no /24: %+v, %v", nets, err)
	}
	if pem, err := o.ServerCert(); err != nil || string(pem) != "\ninline\n" {
		t.Errorf("a certificate in server.conf: %q, %v", pem, err)
	}
	if _, err := o.CRL(); err == nil {
		t.Error("two CRLs are no error")
	}
	o = put("verb 3\n")
	if _, err := o.ServerCert(); err == nil {
		t.Error("no certificate is no error")
	}
	if _, err := o.CRL(); err == nil {
		t.Error("no CRL is no error")
	}
	if _, err := (&OpenVPN{Conf: filepath.Join(dir, "gone")}).Nets(); err == nil {
		t.Error("no server.conf is no error")
	}
}
