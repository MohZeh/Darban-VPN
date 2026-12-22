package clijson

import (
	"bufio"
	"fmt"
	"io"
	"strconv"
	"strings"
	"unicode/utf8"
)

// StatusDoc is darban status --json: the checks of the diagnostics, as they are in the checklist, and the VPN
// network. Ok is whether no check is bad: the exit status of darban status says the same.
type StatusDoc struct {
	Version   int           `json:"version"`
	Kind      string        `json:"kind"` // "status"
	Generated int64         `json:"generated"`
	Ok        bool          `json:"ok"`
	Counts    StatusCounts  `json:"counts"`
	Checks    []StatusCheck `json:"checks"`
	// Network is null when server.conf names no single /24 for the VPN.
	Network *Network `json:"vpn_network"`
	// Restore is a restore that stopped half way; null when there is none.
	Restore *Restore `json:"restore"`
	// Engines are the VPN engines of the server, and whether the service of each runs.
	Engines []Engine `json:"engines"`
	// LinkService is idle (no link is open, so it does not run), running, or failing.
	LinkService string `json:"link_service"`
}

// Engine is one VPN engine.
type Engine struct {
	Engine  string `json:"engine"`
	Running bool   `json:"running"`
}

// Restore is an unfinished restore: its ID; its state, open (it can be finished or undone), committed (only finished)
// or undoing (only undone); and when its backup was made, 0 when that is not known.
type Restore struct {
	ID      string `json:"id"`
	State   string `json:"state"`
	Created int64  `json:"created"`
}

// StatusCounts counts the checks by their level.
type StatusCounts struct {
	Ok   int `json:"ok"`
	Warn int `json:"warn"`
	Bad  int `json:"bad"`
	Info int `json:"info"`
}

// StatusCheck is one line of the checklist.
type StatusCheck struct {
	Group string `json:"group"`
	Level string `json:"level"` // ok, warn, bad or info
	Text  string `json:"text"`
}

// Network is the VPN network of server.conf. PoolSize is how many addresses the server hands to clients: a /24 holds
// 254 hosts, and the server keeps one. Connected is how many of them the clients connected now hold, and Free what
// is left; both are null when the server cannot say who is connected.
type Network struct {
	CIDR      string `json:"cidr"`
	PoolSize  int    `json:"pool_size"`
	Connected *int   `json:"connected"`
	Free      *int   `json:"free"`
}

// PoolSize of a /24: 254 hosts, less the server's own address.
const PoolSize = 253

// Status reads the records of act_health ("check GROUP LEVEL TEXT", "network CIDR CONNECTED|-", "engine NAME yes|no",
// "links idle|running|failing", and "restore ID STATE CREATED" while one is unfinished) and writes the document. A record
// it does not know, or that does not fit, fails it, and nothing is written.
func Status(r io.Reader, w io.Writer, now int64) error {
	doc := StatusDoc{Version: Version, Kind: "status", Generated: now, Checks: []StatusCheck{},
		Engines: []Engine{}}
	scanner := bufio.NewScanner(r)
	scanner.Buffer(make([]byte, 0, 64<<10), 4<<20)
	n := 0
	for scanner.Scan() {
		n++
		line := scanner.Text()
		if !utf8.ValidString(line) || strings.ContainsRune(line, 0) {
			return fmt.Errorf("record %d: not UTF-8 text", n)
		}
		f := strings.Split(line, "\t")
		switch {
		case f[0] == "check" && len(f) == 4:
			switch f[2] {
			case "ok":
				doc.Counts.Ok++
			case "warn":
				doc.Counts.Warn++
			case "bad":
				doc.Counts.Bad++
			case "info":
				doc.Counts.Info++
			default:
				return fmt.Errorf("record %d: %q is not a level", n, f[2])
			}
			doc.Checks = append(doc.Checks, StatusCheck{Group: f[1], Level: f[2], Text: f[3]})
		case f[0] == "network" && len(f) == 3:
			net := &Network{CIDR: f[1], PoolSize: PoolSize}
			if f[2] != "-" {
				c, err := strconv.Atoi(f[2])
				if err != nil || c < 0 {
					return fmt.Errorf("record %d: %q is not a number of clients", n, f[2])
				}
				free := max(PoolSize-c, 0)
				net.Connected, net.Free = &c, &free
			}
			doc.Network = net
		case f[0] == "restore" && len(f) == 4:
			created, err := strconv.ParseInt(f[3], 10, 64)
			if err != nil || created < 0 || f[1] == "" || f[2] != "open" && f[2] != "committed" && f[2] != "undoing" {
				return fmt.Errorf("record %d: not an unfinished restore", n)
			}
			doc.Restore = &Restore{ID: f[1], State: f[2], Created: created}
		case f[0] == "engine" && len(f) == 3 && f[1] != "" && (f[2] == "yes" || f[2] == "no"):
			doc.Engines = append(doc.Engines, Engine{Engine: f[1], Running: f[2] == "yes"})
		case f[0] == "links" && len(f) == 2 && (f[1] == "idle" || f[1] == "running" || f[1] == "failing"):
			doc.LinkService = f[1]
		default:
			return fmt.Errorf("record %d: not a record of the status", n)
		}
	}
	if err := scanner.Err(); err != nil {
		return err
	}
	doc.Ok = doc.Counts.Bad == 0
	return Write(w, doc)
}
