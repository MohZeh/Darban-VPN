// Package node is the one layer between the machine interface and the VPN engines: every action that touches OpenVPN
// goes through a Node. Today there is one node, this server ("local"), with one engine, OpenVPN, which it reaches only
// through internal/mgmt, the single path to the management interface. The parts every engine shares (who a
// connection belongs to, which of them the caller reaches, the node and the engine on every record, the free
// addresses) are here, and are tested against a fake engine (node_test.go).
package node

import (
	"errors"
	"fmt"
	"sort"

	v1 "github.com/MohZeh/Darban-VPN/v2/api/v1"
)

// Conn is one connection as an engine sees it. Name is the common name of its certificate, which is the profile's ID
// (G5). Address is the client's real address, for display only: behind a relay every client has the relay's, so no
// decision depends on it (H9).
type Conn struct {
	ID         string
	Name       string
	Transport  string // udp or tcp
	Address    string
	VPNAddress string
	Since      int64
	BytesIn    uint64
	BytesOut   uint64
}

// Engine is what a node needs of a VPN engine.
type Engine interface {
	// Name is the engine's name in every record: v1.EngineOpenVPN.
	Name() string
	// Conns are the connections now. An engine that cannot say is an error.
	Conns() ([]Conn, error)
	// End ends the connection id. One that is not there is ErrNoConn; ErrNoAnswer means it may have ended. Any other
	// error means nothing was ended.
	End(id string) error
	// Nets are the VPN networks it gives its clients addresses from; none when it has none that can be counted.
	Nets() ([]Net, error)
}

// ErrNoConn is a connection the engine does not have (now).
var ErrNoConn = errors.New("no such connection")

// ErrNoAnswer is an engine that was asked to end a connection and did not say whether it did.
var ErrNoAnswer = errors.New("the engine did not confirm the end of the connection")

// Node is one server and its engine.
type Node struct {
	ID     string
	Engine Engine
}

// Local is this server, with OpenVPN through the management interface of serverConf.
func Local(serverConf string) *Node {
	return &Node{ID: v1.NodeLocal, Engine: &OpenVPN{Conf: serverConf}}
}

// Owner is who holds a profile: its user and the person who owns that user ("" for the owner's and operators').
// ok is false for a profile no user holds.
type Owner func(profile string) (user, person string, ok bool)

// Session is c as the machine interface shows it, with the node and the engine.
func (n *Node) Session(c Conn, user string) v1.VPNSession {
	return v1.VPNSession{ID: c.ID, User: user, Profile: c.Name, Node: n.ID, Engine: n.Engine.Name(),
		Transport: c.Transport, Address: c.Address, VPNAddress: c.VPNAddress, Since: c.Since, BytesIn: c.BytesIn,
		BytesOut: c.BytesOut}
}

// Sessions are the connections now that the caller reaches, of one user or one profile when those are given, by
// the time they began and then their IDs. A connection of a profile no user holds is not one of a user, and only a
// caller that reaches every user sees it, with no user. reach says whether the caller reaches the objects of a person.
func (n *Node) Sessions(owner Owner, reach func(person string, held bool) bool, user, profile string) ([]v1.VPNSession, error) {
	conns, err := n.Engine.Conns()
	if err != nil {
		return nil, err
	}
	out := []v1.VPNSession{}
	for _, c := range conns {
		u, person, held := owner(c.Name)
		if !reach(person, held) || (user != "" && u != user) || (profile != "" && c.Name != profile) {
			continue
		}
		out = append(out, n.Session(c, u))
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Since != out[j].Since {
			return out[i].Since < out[j].Since
		}
		return out[i].ID < out[j].ID
	})
	return out, nil
}

// End ends the connection id, after it reads the connections, and who holds its profile, again just before: the
// caller's list may be old, and the ID may now be another connection's or none, or the profile another person's. Only one of a profile the caller reaches is ended; any other is
// ErrNoConn, as one that is not there (H5). It returns the connection it ended.
func (n *Node) End(owner Owner, reach func(person string, held bool) bool, id string) (Conn, error) {
	conns, err := n.Engine.Conns()
	if err != nil {
		return Conn{}, err
	}
	for _, c := range conns {
		if c.ID != id {
			continue
		}
		_, person, held := owner(c.Name)
		if !reach(person, held) {
			break
		}
		if err := n.Engine.End(id); err != nil {
			return Conn{}, err
		}
		return c, nil
	}
	return Conn{}, fmt.Errorf("%w: %s", ErrNoConn, id)
}

// Transport is the server's own transport, for a link or a connection that does not say its own: udp unless the
// engine says otherwise.
func (n *Node) Transport() string {
	if t, ok := n.Engine.(interface{ Transport() string }); ok {
		return t.Transport()
	}
	return v1.TransportUDP
}

// Free is how many addresses of a pool of size are left when connected hold one each: never below 0.
func Free(size, connected int) int { return max(size-connected, 0) }
