package ledger

import (
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
)

// ID is the ID of a client: the common name of its certificate, the name of its record in the ledger, and of its
// files. Both kinds are IDs: a name, as clients made before v2.0 have, and a random one. It is safe as a file name.
var ID = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._@+-]{0,127}$`)

// ValidID reports whether id can name a client's record.
func ValidID(id string) bool { return ID.MatchString(id) && id != "server" }

// Client is the record of when a client was seen, /var/lib/darban/clients/<ID>. Every value is a string as the file
// holds it, empty when the file has none. A key this version does not know is kept as it is, after the others.
type Client struct {
	FirstSeen       string // first_seen: microseconds since 1970, 16 digits
	LastSeen        string // last_seen
	LastConnect     string // last_connect
	LastAddress     string // last_address: the address the client last connected from
	SessionEnd      string // session_end: when the last session ended
	SessionReceived string // session_received: bytes the server received in it
	SessionSent     string // session_sent
	SessionSeconds  string // session_seconds
	SessionStart    string // session_start: seconds since 1970
	CAID            string // ca_id: the CA that issued the certificate (internal/cafile); "" before v2.0: the one CA
	Name            string // name: what a person calls the client, in any script; "" when it is its ID
	Offered         string // offered: the name its profile is offered under, fixed when it was made (Offered)
	other           []field
}

var (
	microText   = regexp.MustCompile(`^[0-9]{16}$`)
	addressText = regexp.MustCompile(`^[0-9A-Fa-f.:]{1,45}$`)
	countText   = regexp.MustCompile(`^[0-9]{1,20}$`)
	caIDText    = regexp.MustCompile(`^[0-9a-f]{64}$`)
	offeredText = regexp.MustCompile(`^[A-Za-z0-9_-]{1,40}$`)
	// NameText is a client's name: 1 to 64 characters, none a control character, not starting or ending with a space.
	NameText = regexp.MustCompile(`^[^\p{C}\s](?:[^\p{C}]{0,62}[^\p{C}\s])?$`)
)

// clientKeys are the keys of a client's record, in the order they are written, each with the form of its value.
var clientKeys = []struct {
	key  string
	form *regexp.Regexp
	of   func(*Client) *string
}{
	{"first_seen", microText, func(c *Client) *string { return &c.FirstSeen }},
	{"last_seen", microText, func(c *Client) *string { return &c.LastSeen }},
	{"last_connect", microText, func(c *Client) *string { return &c.LastConnect }},
	{"last_address", addressText, func(c *Client) *string { return &c.LastAddress }},
	{"session_end", microText, func(c *Client) *string { return &c.SessionEnd }},
	{"session_received", countText, func(c *Client) *string { return &c.SessionReceived }},
	{"session_sent", countText, func(c *Client) *string { return &c.SessionSent }},
	{"session_seconds", countText, func(c *Client) *string { return &c.SessionSeconds }},
	{"session_start", countText, func(c *Client) *string { return &c.SessionStart }},
	{"ca_id", caIDText, func(c *Client) *string { return &c.CAID }},
	{"name", NameText, func(c *Client) *string { return &c.Name }},
	{"offered", offeredText, func(c *Client) *string { return &c.Offered }},
}

// ClientPath is the path of the record of id in dir.
func ClientPath(dir, id string) (string, error) {
	if !ValidID(id) {
		return "", fmt.Errorf("not a client ID: %q", id)
	}
	return filepath.Join(dir, id), nil
}

// ReadClient reads the record of id. A client never seen has none: a zero Client and exists false. A record that
// cannot be read, or holds a value of a known key in another form, is an error wrapping ErrDamaged.
func ReadClient(dir, id string) (c Client, exists bool, err error) {
	path, err := ClientPath(dir, id)
	if err != nil {
		return c, false, err
	}
	fields, exists, err := read(path)
	if err != nil || !exists {
		return c, exists, err
	}
	c, err = clientOf(path, fields)
	return c, true, err
}

func clientOf(path string, fields []field) (Client, error) {
	var c Client
	for _, f := range fields {
		known := false
		for _, k := range clientKeys {
			if f.key != k.key {
				continue
			}
			known = true
			// An empty value is no value, as the writers in Bash never wrote one, and their readers skipped it.
			if f.value != "" && !k.form.MatchString(f.value) {
				return Client{}, damaged(path, "%s is not a value of its kind", f.key)
			}
			*k.of(&c) = f.value
		}
		if !known {
			c.other = append(c.other, f)
		}
	}
	return c, nil
}

// bytes is the record as it is written: the known keys with a value in their order, as ledger_update of v1.0 wrote
// them, then the others as they were read.
func (c *Client) bytes() ([]byte, error) {
	var fields []field
	for _, k := range clientKeys {
		if v := *k.of(c); v != "" {
			fields = append(fields, field{k.key, v})
		}
	}
	return format(append(fields, c.other...))
}

// WriteClient writes the record of id, safely (write). The caller holds the CA lock.
func WriteClient(dir, id string, c Client) error {
	path, err := ClientPath(dir, id)
	if err != nil {
		return err
	}
	data, err := c.bytes()
	if err != nil {
		return err
	}
	return write(path, data)
}

// SetClient sets the CA and the name of a client, those given, in its record; one is made when it has none. A record
// that cannot be read is left as it is. The caller holds the CA lock.
func SetClient(dir, id, caID, name string) error {
	c, _, err := ReadClient(dir, id)
	if err != nil {
		return err
	}
	if caID != "" {
		if !caIDText.MatchString(caID) {
			return fmt.Errorf("not the ID of a CA: %q", caID)
		}
		c.CAID = caID
	}
	if name != "" {
		if !NameText.MatchString(name) {
			return fmt.Errorf("not a name for a client: %q", name)
		}
		c.Name = name
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	return WriteClient(dir, id, c)
}

// Event is what one connection event tells the ledger, as lib/darban/events.sh reads it from the queue.
type Event struct {
	Connect bool   // connect, or disconnect: a session ended
	ID      string // the client's common name
	Micro   string // when, in microseconds since 1970, 16 digits
	Address string // the address it connected from, or ""
	// The session that ended, for a disconnect: bytes received and sent, its seconds, when it started. "" for none.
	Received, Sent, Seconds, Start string
}

// later reports whether the 16-digit time a is later than b, or b is not one.
func later(a, b string) bool {
	if b == "" {
		return true
	}
	x, _ := strconv.ParseUint(a, 10, 64)
	y, _ := strconv.ParseUint(b, 10, 64)
	return x > y
}

// Apply adds an event to the record. Each value moves one way only, so an event applied twice, or two in another
// order, end the same (ledger_update of v1.0).
func (c *Client) Apply(e Event) {
	if c.FirstSeen == "" || later(c.FirstSeen, e.Micro) {
		c.FirstSeen = e.Micro
	}
	if later(e.Micro, c.LastSeen) {
		c.LastSeen = e.Micro
	}
	if e.Connect {
		if later(e.Micro, c.LastConnect) {
			c.LastConnect = e.Micro
			if e.Address != "" {
				c.LastAddress = e.Address
			}
		}
		return
	}
	if later(e.Micro, c.SessionEnd) {
		c.SessionEnd, c.SessionReceived, c.SessionSent, c.SessionSeconds, c.SessionStart = e.Micro, e.Received, e.Sent, e.Seconds, e.Start
	}
}

// valid checks an event the way the queue's own pattern did (EVENT_RE of lib/darban/config.sh).
func (e Event) valid() bool {
	if !ValidID(e.ID) || !microText.MatchString(e.Micro) {
		return false
	}
	if e.Address != "" && !addressText.MatchString(e.Address) {
		return false
	}
	for _, v := range []string{e.Received, e.Sent, e.Seconds, e.Start} {
		if v != "" && !countText.MatchString(v) {
			return false
		}
	}
	return true
}
