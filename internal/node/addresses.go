package node

import (
	"net/netip"
	"slices"

	v1 "github.com/MohZeh/Darban-VPN/v2/api/v1"
)

// Net is a VPN network of an engine: Server is the engine's own address in it, which no client gets, and nor does a client
// get the first address of the network or the last.
type Net struct {
	Prefix netip.Prefix
	Server netip.Addr
}

// maxListed is the largest network whose free addresses are listed one by one; of a larger one only the others are.
const maxListed = 256

// size is how many addresses the clients of n can have.
func (n Net) size() int {
	bits := n.Prefix.Addr().BitLen() - n.Prefix.Bits()
	if bits > 30 {
		return 1 << 30
	}
	return max(1<<bits-3, 0)
}

// last is the last address of n.
func (n Net) last() netip.Addr {
	b := n.Prefix.Masked().Addr().AsSlice()
	for i := n.Prefix.Bits(); i < len(b)*8; i++ {
		b[i/8] |= 0x80 >> (i % 8)
	}
	a, _ := netip.AddrFromSlice(b)
	return a
}

// Addresses is the map of the node's VPN networks, from one question to the engine. An address belongs to a profile only
// while it is connected: that is all an engine without fixed addresses knows. holders gives the user of each of the
// profiles that are connected. An engine that cannot say who is connected leaves its networks with no addresses.
func (n *Node) Addresses(holders func(profiles []string) map[string]string) (v1.Addresses, error) {
	out := v1.Addresses{Networks: []v1.NetworkAddresses{}}
	nets, err := n.Engine.Nets()
	if err != nil || len(nets) == 0 {
		return out, err
	}
	conns, connsErr := n.Engine.Conns()
	held := map[netip.Addr]string{}
	profiles := []string{}
	for _, c := range conns {
		if a, err := netip.ParseAddr(c.VPNAddress); err == nil {
			held[a] = c.Name
			profiles = append(profiles, c.Name)
		}
	}
	users := map[string]string{}
	if len(profiles) > 0 {
		users = holders(profiles)
	}
	for _, network := range nets {
		m := v1.NetworkAddresses{Engine: n.Engine.Name(), CIDR: network.Prefix.String(), Size: network.size(),
			Addresses: []v1.Address{}}
		if connsErr == nil {
			taken := 0
			m.Addresses, taken = network.addresses(held, users)
			free := Free(m.Size, taken)
			m.Free = &free
		}
		out.Networks = append(out.Networks, m)
	}
	return out, nil
}

// addresses are those of n in their order, and how many of them clients hold.
func (n Net) addresses(held map[netip.Addr]string, users map[string]string) ([]v1.Address, int) {
	out := []v1.Address{}
	taken := 0
	first, last := n.Prefix.Masked().Addr(), n.last()
	add := func(a netip.Addr) {
		profile, connected := held[a]
		switch {
		case a == n.Server:
			out = append(out, v1.Address{Address: a.String(), State: v1.AddressServer})
		case a == first || a == last:
		case connected:
			taken++
			out = append(out, v1.Address{Address: a.String(), State: v1.AddressConnected, User: users[profile], Profile: profile})
		default:
			out = append(out, v1.Address{Address: a.String(), State: v1.AddressFree})
		}
	}
	if n.size() < maxListed {
		for a := first; n.Prefix.Contains(a); a = a.Next() {
			add(a)
		}
		return out, taken
	}
	some := []netip.Addr{n.Server}
	for a := range held {
		if a != n.Server && n.Prefix.Contains(a) {
			some = append(some, a)
		}
	}
	slices.SortFunc(some, netip.Addr.Compare)
	for _, a := range some {
		add(a)
	}
	return out, taken
}
