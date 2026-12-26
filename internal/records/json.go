package records

import (
	"bufio"
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"strings"
	"unicode/utf8"
)

// Kinds are the records the actions of the manager write on fd 3 (lib/darban/core.sh, record), by their first
// field, with the names of the fields after it. A name ending in "?" is a field where "-" means none: it becomes
// null. The manager writes "-" for an empty field, since a field is never empty. The table of each kind is its
// contract: a field is only ever added at the end.
var Kinds = map[string][]string{
	// act_client_table, from darban-core index --view table.
	"cakey":   {"state"},
	"hidden":  {"count"},
	"empty":   {},
	"head":    {"text"},
	"tail":    {"text"},
	"block":   {"name", "reason", "serial?"},
	"pending": {"name"},
	"row":     {"rank", "name", "label", "expires", "day?", "state", "last_seen?", "text"},
	// act_client_create, act_client_revoke, act_profile_write, act_file_delete, act_link_cancel.
	"client":       {"name", "event"},
	"revoked":      {"name", "serial"},
	"open_session": {"name"},
	"profile":      {"name", "path"},
	"deleted":      {"name", "path"},
	"cancelled":    {"name"},
	// act_shares_list: the links still open and the files kept on the server.
	"link": {"name", "meta", "expires", "downloads"},
	"file": {"name", "path", "expires?", "read?"},
	// act_sessions: the clients connected now.
	"session": {"name", "address?", "since?", "epoch?", "received?", "sent?", "transport?"},
	// The actions of Settings, Advanced, Blocked destinations and DNS on this server: a setting and its new value.
	"setting":   {"name", "value"},
	"blocked":   {"address"},
	"unblocked": {"address"},
	"name":      {"list", "change", "name"},
	// Maintenance, backup, restore and update.
	"restarted":        {"what"},
	"repair":           {"what"},
	"target":           {"name"},
	"installed":        {"package"},
	"backup":           {"archive"},
	"restored":         {"created"},
	"updated":          {"version"},
	"restored_version": {"version"},
	// darban update list (G18): what the last check of the releases found (docs/design/machine-api.md), when one last
	// worked and the version installed; the release it offers, when it was published (0: not known) and whether there is
	// no way back from it (yes or no); and the version kept for going back, and whether it can be put back.
	"versions": {"state", "checked", "installed"},
	"release":  {"version", "published", "raises_data_format"},
	"previous": {"version", "possible"},
	// The commands of users and profiles without the menu (darban user, darban profile): a user made, renamed or
	// given a limit; a profile added to a user, renamed or removed; and what a command that stopped half way did
	// and did not do.
	"user":   {"id", "event"},
	"member": {"user", "profile", "event"},
	"limit":  {"user", "what", "value"},
	// darban user renew (G10): what became of what was left, fresh or add, and the days and the bytes that were carried over.
	"renewal": {"user", "remaining", "days", "volume"},
	// darban batch (G10): one for each user asked, in the order asked: ok, partial or failed, and the reason ("-" for none).
	"item":    {"user", "status", "reason"},
	"partial": {"what", "id", "detail"},
	// darban profile link: the link made, by its ID (the name of its files), when it expires, and its address.
	"share": {"id", "expires", "url"},
	// darban profile download: the whole profile, in base64. It holds a private key, and only the machine interface asks.
	"profile_file": {"name", "content"},
	// darban job start: the job that was started, by its ID, and its kind (G15).
	"job": {"id", "what"},
	// darban backup set-key and darban crl fix (G18): the key backups are locked with, by a short fingerprint, and when it
	// became the key (0 when that was not written down); and the CRL that is published, with how many certificates it
	// lists and when it must be renewed.
	"backup_key": {"fingerprint", "changed"},
	"crl":        {"revoked", "next_update"},
	// darban programs access (#134): the ways in of programs after the command, off, local or remote.
	"access": {"state"},
	// darban programs (#134): a program as darban-core programs lists it, with its active users when it is a service
	// and they can be told; the key of a program, shown this once; an SSH key of a program; a program removed; an SSH key
	// taken from a program. The key
	// is never written on fd 3, whose records go through a file: lib/darban/programs.sh keeps it in memory and hands it
	// to darban-core cli result through a pipe.
	"program":         {"id", "type", "state", "scopes", "reach?", "max_users?", "created", "name", "active_users?"},
	"program_key":     {"program", "key"},
	"ssh_key":         {"program", "type", "bits", "fingerprint", "added"},
	"program_removed": {"id"},
	"ssh_key_removed": {"program", "fingerprint"},
	// Why a command changed nothing, in one word, beside the reason of its document: restore_unfinished, no_key, no_age,
	// and those of act_restore_preview and job_why_not.
	"why": {"word"},
	// darban backup preview (G18): what a restore of an uploaded backup would put back: when it was made (seconds since
	// the epoch, 0 when it does not say), by which version, the fingerprint of its CA, how many valid clients, users and
	// persons it holds, whether this server cannot know what was revoked after it (yes or no), and how many programs it
	// holds (#134: added at the end, by the rule above). And each profile that a
	// user of it and another of this server both hold.
	"restore_preview": {"created", "version?", "fingerprint", "clients", "users", "persons", "unverified", "programs"},
	"clash":           {"profile"},
	// darban settings (G16): a plan, with its expiry and its effects, and each line of its difference; a change applied,
	// with the deadline of its confirmation; its end, confirmed or rolled back; and the change that waits, with the
	// seconds left. sessions_cut is null when OpenVPN cannot say how many are connected; links_move says that links made
	// before the change, or while it waits and is then rolled back, may stop opening; cert_mismatch, that the certificate
	// of the link page is not for the new server address.
	"plan":        {"id", "expires", "sessions_cut?", "resend_profiles", "links_open", "links_move", "cert_mismatch"},
	"change":      {"where", "field", "old?", "new?"},
	"applied":     {"plan", "deadline"},
	"confirmed":   {"plan"},
	"rolled_back": {"plan"},
	"waiting":     {"plan", "deadline", "left", "links_move"},
	// darban settings certs: the source of the link page's certificate now, null when there is none, and for each source
	// the key link_cert takes, whether it can be chosen now, and why not.
	"link_cert":   {"source?"},
	"cert_source": {"source", "available", "reason?"},
}

// MaxInput is the most JSON reads.
const MaxInput = 64 << 20

// JSON reads records from r and writes them to w as a JSON array, one object a record: "kind", then its fields by
// their names in Kinds. All or nothing: a record of a kind Kinds does not have, with another number of fields, with
// an empty field or with text that is not UTF-8 fails it, and nothing is written.
func JSON(r io.Reader, w io.Writer) error {
	data, err := io.ReadAll(io.LimitReader(r, MaxInput+1))
	if err != nil {
		return err
	}
	if len(data) > MaxInput {
		return fmt.Errorf("more than %d bytes of records", MaxInput)
	}
	var out bytes.Buffer
	out.WriteByte('[')
	scanner := bufio.NewScanner(bytes.NewReader(data))
	scanner.Buffer(make([]byte, 0, 64<<10), MaxInput)
	n := 0
	for scanner.Scan() {
		line := scanner.Text()
		n++
		if strings.ContainsRune(line, 0) || !utf8.ValidString(line) {
			return fmt.Errorf("record %d: not UTF-8 text", n)
		}
		fields := strings.Split(line, "\t")
		names, known := Kinds[fields[0]]
		if !known {
			return fmt.Errorf("record %d: no kind %q", n, fields[0])
		}
		if len(fields)-1 != len(names) {
			return fmt.Errorf("record %d: %s has %d fields, not %d", n, fields[0], len(fields)-1, len(names))
		}
		if n > 1 {
			out.WriteByte(',')
		}
		out.WriteString(`{"kind":`)
		writeString(&out, fields[0])
		for i, name := range names {
			value := fields[i+1]
			if value == "" {
				return fmt.Errorf("record %d: field %s is empty", n, strings.TrimSuffix(name, "?"))
			}
			out.WriteByte(',')
			optional := strings.HasSuffix(name, "?")
			writeString(&out, strings.TrimSuffix(name, "?"))
			out.WriteByte(':')
			if optional && value == "-" {
				out.WriteString("null")
			} else {
				writeString(&out, value)
			}
		}
		out.WriteByte('}')
	}
	if err := scanner.Err(); err != nil {
		return err
	}
	out.WriteString("]\n")
	_, err = w.Write(out.Bytes())
	return err
}

func writeString(out *bytes.Buffer, s string) {
	encoded, _ := json.Marshal(s) // a string of valid UTF-8 always encodes
	out.Write(encoded)
}
