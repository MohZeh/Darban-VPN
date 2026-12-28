// Package clijson is the JSON of the commands of darban that a program calls: list --json, status --json,
// expiring --json, and the result of each command that changes something (G7, #111). Every document is one typed
// struct, made by encoding/json, and starts with "version" and "kind": a field is only ever added, and a change of
// meaning raises the version. Bash never writes JSON.
package clijson

import (
	"bytes"
	"encoding/json"
	"io"
	"sort"
	"strconv"

	"github.com/MohZeh/Darban-VPN/v2/internal/caindex"
)

// Version is the version of every document below.
const Version = 1

// Write encodes doc on one line, without escaping <, > and &, which are no HTML here.
func Write(w io.Writer, doc any) error {
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(doc); err != nil {
		return err
	}
	_, err := w.Write(buf.Bytes())
	return err
}

// ListDoc is darban list --json.
type ListDoc struct {
	Version   int      `json:"version"`
	Kind      string   `json:"kind"` // "list"
	Generated int64    `json:"generated"`
	WarnDays  int64    `json:"warn_days"`
	Summary   Summary  `json:"summary"`
	Clients   []Client `json:"clients"`
	// Hidden is how many revoked clients the list left out (without --all).
	Hidden int `json:"hidden"`
	// Pending are the IDs of clients revoked in the CA that the published CRL does not list yet.
	Pending []string `json:"pending"`
}

// Summary counts the clients as the table of darban list does: the revoked ones hidden included.
type Summary struct {
	Valid        int `json:"valid"`
	Revoked      int `json:"revoked"`
	Expired      int `json:"expired"`
	ExpiringSoon int `json:"expiring_soon"`
}

// Client is one certificate of the list. A client made before v2.0 has no name of its own: its name is its ID.
type Client struct {
	ID    string `json:"id"`
	Name  string `json:"name"`
	State string `json:"state"` // valid, expired, revoked, bad_date or other
	// Expires is the end of the certificate in seconds since the epoch, with the day, and the whole days left of a
	// valid one; null when the date cannot be read, or the certificate is not valid.
	Expires    *int64  `json:"expires"`
	ExpiresDay *string `json:"expires_day"`
	DaysLeft   *int64  `json:"days_left"`
	// LastSeen is when a valid client was last seen, in seconds since the epoch; null when never, or not known.
	LastSeen *int64 `json:"last_seen"`
	// Connected is whether the server says the client is connected now.
	Connected       bool `json:"connected"`
	ProfileOnServer bool `json:"profile_on_server"`
	// Blocked is why this tool will not revoke the valid certificate (ambiguous, name, missing, unreadable, mismatch,
	// server), null when it would.
	Blocked *string `json:"blocked"`
}

var stateOf = map[string]string{"VALID": "valid", "EXPIRED": "expired", "REVOKED": "revoked", "BAD-DATE": "bad_date"}

func rank(state string) int {
	switch state {
	case "valid":
		return 1
	case "expired":
		return 2
	case "revoked":
		return 3
	}
	return 4
}

// Clients is the list of idx as the JSON describes it, valid first, then by name and ID.
func Clients(idx *caindex.Index, o caindex.Options, t caindex.TableOptions) ([]Client, caindex.Listing) {
	l := caindex.Describe(idx, o)
	blocked := map[string]string{}
	for _, b := range l.Blocks {
		blocked[b.CN] = b.Why
	}
	out := make([]Client, 0, len(l.Entries))
	for _, e := range l.Entries {
		c := Client{ID: e.CN, Name: e.Name, State: stateOf[e.Label]}
		if c.State == "" {
			c.State = "other"
		}
		if c.Name == "" {
			c.Name = e.CN
		}
		if e.Expires > 0 {
			ex, day := e.Expires, caindex.Day(e.Expires)
			c.Expires, c.ExpiresDay = &ex, &day
			if c.State == "valid" {
				left := (ex - o.Now) / 86400
				c.DaysLeft = &left
			}
		}
		if c.State == "valid" {
			if us, err := strconv.ParseInt(e.SeenUS, 10, 64); err == nil && len(e.SeenUS) == 16 {
				seen := us / 1000000
				c.LastSeen = &seen
			}
			c.Connected = t.Online[e.CN]
			if why, ok := blocked[e.CN]; ok {
				c.Blocked = &why
			}
		}
		c.ProfileOnServer = c.State != "revoked" && t.ProfileKept(e.CN)
		out = append(out, c)
	}
	sort.SliceStable(out, func(i, j int) bool {
		a, b := out[i], out[j]
		if rank(a.State) != rank(b.State) {
			return rank(a.State) < rank(b.State)
		}
		if a.Name != b.Name {
			return a.Name < b.Name
		}
		return a.ID < b.ID
	})
	return out, l
}

// List is darban list --json: the clients of idx, and what the table says in its last line.
func List(w io.Writer, idx *caindex.Index, o caindex.Options, t caindex.TableOptions) error {
	clients, l := Clients(idx, o, t)
	doc := ListDoc{Version: Version, Kind: "list", Generated: o.Now, WarnDays: o.WarnDays, Clients: clients,
		Hidden: l.Hidden, Pending: l.Pending}
	if doc.Pending == nil {
		doc.Pending = []string{}
	}
	doc.Summary.Revoked = l.Hidden
	for _, c := range clients {
		switch c.State {
		case "valid":
			doc.Summary.Valid++
			if c.DaysLeft != nil && *c.DaysLeft <= o.WarnDays {
				doc.Summary.ExpiringSoon++
			}
		case "revoked":
			doc.Summary.Revoked++
		default:
			doc.Summary.Expired++
		}
	}
	return Write(w, doc)
}
