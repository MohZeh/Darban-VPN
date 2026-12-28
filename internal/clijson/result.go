package clijson

import (
	"bufio"
	"fmt"
	"io"
	"strings"
	"unicode/utf8"

	"github.com/MohZeh/Darban-VPN/v2/internal/records"
)

// Exit statuses of the commands that change something. A caller reads the number; the document says more.
const (
	ExitOK      = 0
	ExitFailed  = 1
	ExitUsage   = 2
	ExitPartial = 3
)

// ResultDoc is the result of a command that changes something, with --json: what happened, and the records of
// what the action did (internal/records, Kinds). Status is "ok" only when Exit is 0; "partial" is that something
// was done and something was not, and a record of kind "partial" says which (never success); "failed" is that
// nothing was changed, with the Reason.
type ResultDoc struct {
	Version int    `json:"version"`
	Kind    string `json:"kind"` // "result"
	Command string `json:"command"`
	Status  string `json:"status"` // ok, partial or failed
	Exit    int    `json:"exit"`
	// Reason says why it failed or stopped: invalid, conflict, not_found, unavailable, busy (darban job start, while another job runs),
	// or error; null when ok.
	Reason  *string  `json:"reason"`
	Records []Record `json:"records"`
}

// Record is one record of the action: its kind, and its fields by name.
type Record struct {
	Kind   string             `json:"kind"`
	Fields map[string]*string `json:"fields"`
}

// Result reads the records of an action from r and writes the document. A record of a kind records.Kinds does not
// have, or with another number of fields, fails it, and nothing is written.
func Result(r io.Reader, w io.Writer, command, status string, exit int, reason string) error {
	switch status {
	case "ok", "partial", "failed":
	default:
		return fmt.Errorf("%q is not a status", status)
	}
	if (status == "ok") != (exit == ExitOK) || (status == "partial") != (exit == ExitPartial) {
		return fmt.Errorf("status %s does not go with exit status %d", status, exit)
	}
	doc := ResultDoc{Version: Version, Kind: "result", Command: command, Status: status, Exit: exit, Records: []Record{}}
	if reason != "" {
		doc.Reason = &reason
	}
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
		names, known := records.Kinds[f[0]]
		if !known {
			return fmt.Errorf("record %d: no kind %q", n, f[0])
		}
		if len(f)-1 != len(names) {
			return fmt.Errorf("record %d: %s has %d fields, not %d", n, f[0], len(f)-1, len(names))
		}
		rec := Record{Kind: f[0], Fields: map[string]*string{}}
		for i, name := range names {
			value := f[i+1]
			if value == "" {
				return fmt.Errorf("record %d: field %s is empty", n, strings.TrimSuffix(name, "?"))
			}
			if strings.HasSuffix(name, "?") && value == "-" {
				rec.Fields[strings.TrimSuffix(name, "?")] = nil
			} else {
				rec.Fields[strings.TrimSuffix(name, "?")] = &value
			}
		}
		doc.Records = append(doc.Records, rec)
	}
	if err := scanner.Err(); err != nil {
		return err
	}
	found := false
	for _, rec := range doc.Records {
		found = found || rec.Kind == "partial"
	}
	if status == "partial" && !found {
		return fmt.Errorf("a partial result has no partial record")
	}
	if status != "partial" && found {
		// Something left undone is never reported as done or as nothing changed.
		return fmt.Errorf("a partial record does not go with status %s", status)
	}
	return Write(w, doc)
}
