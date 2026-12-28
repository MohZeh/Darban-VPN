package caindex

import (
	"fmt"
	"os"
	"strconv"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/MohZeh/Darban-VPN/v2/internal/records"
)

// TableOptions are what the table of "darban list" needs besides Options: what the manager in Bash knows of the
// terminal and of the server.
type TableOptions struct {
	Profiles string          // the folder of the profiles kept on the server, <name>.ovpn
	Online   map[string]bool // the clients connected now; empty when the server cannot say
	Events   bool            // the server records connection events, so a client never seen is "never"
	Bytes    bool            // the locale is not UTF-8: Bash counts and prints bytes, not characters
	Style    map[string]string
}

// StyleKeys are the colours and symbols of lib/ui.sh the table uses, by their names there.
var StyleKeys = []string{"C_BOLD", "C_RESET", "C_GREEN", "C_DIM", "C_RED", "C_YELLOW", "S_SEP", "S_ELL", "S_OK", "S_DOT"}

// Table writes the table of "darban list" as list_clients in lib/darban/clients.sh laid it out, from the records of
// List:
//
//	hidden  <revoked clients not listed>
//	empty   when there is no client at all: nothing else follows
//	head    <the first line>
//	tail    <what follows the rows: the totals and the line on revoked clients>
//	block   <name> <why it cannot be revoked here> <serial or ->, as List writes it
//	pending <name>, as List writes it
//	row     <rank> <name> <label> <expiry epoch> <expiry day or -> <state of the name> <last seen or -> <line>
//
// The text of head, tail and each line is escaped for printf %b: a backslash is written "\\" and a line break
// "\n". The manager sorts the rows by their first seven fields, in its locale, as before, and prints the lines in
// that order between head and tail; it adds the blocks and the pending names after the tail.
func Table(w *records.Writer, idx *Index, o Options, t TableOptions) {
	l := listOf(idx, o)
	w.Write("hidden", strconv.Itoa(l.hidden))
	if len(l.rows) == 0 && l.hidden == 0 {
		w.Write("empty")
		return
	}
	s := func(key string) string { return t.Style[key] }
	nameW := 6
	for _, r := range l.rows {
		if n := t.length(r.shown()); n > nameW {
			nameW = n
		}
	}
	if nameW > 32 {
		nameW = 32
	}
	if len(l.rows) > 0 {
		w.Write("head", escape(fmt.Sprintf("  %s%-*s  %-8s  %-10s  %5s  %-10s  %s%s\n", s("C_BOLD"), nameW, "CLIENT", "STATUS",
			"EXPIRES", "DAYS", "LAST SEEN", "PROFILE", s("C_RESET"))))
	} else {
		w.Write("head", escape("  No active clients.\n"))
	}
	valid, revoked, expired, soon := 0, l.hidden, 0, 0
	lines := make([]string, len(l.rows))
	for i, r := range l.rows {
		shown := t.printable(r.shown())
		if t.length(shown) > nameW {
			shown = t.prefix(shown, nameW-1) + s("S_ELL")
		}
		color := s("C_RED")
		switch r.label {
		case "VALID":
			color = s("C_GREEN")
		case "REVOKED":
			color = s("C_DIM")
		}
		var line strings.Builder
		line.WriteString("  " + pad(shown, nameW) + "  " + color + pad(r.label, 8) + s("C_RESET") + "  ")
		if r.epoch > 0 {
			line.WriteString(r.day)
		} else {
			line.WriteString("?         ")
		}
		if r.label == "VALID" {
			days := (r.epoch - o.Now) / 86400
			if days <= o.WarnDays {
				soon++
				line.WriteString("  " + s("C_YELLOW") + fmt.Sprintf("%5d", days) + s("C_RESET"))
			} else {
				line.WriteString(fmt.Sprintf("  %5d", days))
			}
			valid++
		} else {
			line.WriteString("      -")
			if r.label == "REVOKED" {
				revoked++
			} else {
				expired++
			}
		}
		seen := "-"
		if r.label == "VALID" {
			seen = lastSeen(r.cn, t.Online, t.Events, r.seen, o.Now)
		}
		line.WriteString("  " + pad(seen, 10))
		profile := "-"
		if (r.label == "VALID" || r.state != "V") && t.profileKept(r.cn) {
			profile = s("S_OK") + " on server"
		}
		if r.label == "VALID" && t.Online[r.cn] {
			profile += "  " + s("C_GREEN") + s("S_DOT") + " connected" + s("C_RESET")
		}
		line.WriteString("  " + profile)
		lines[i] = line.String()
	}
	tail := fmt.Sprintf("\n  %d valid %s %d revoked %s %d expired", valid, s("S_SEP"), revoked, s("S_SEP"), expired)
	if soon > 0 {
		tail += fmt.Sprintf(" %s %s%d expiring within %d days%s", s("S_SEP"), s("C_YELLOW"), soon, o.WarnDays, s("C_RESET"))
	}
	switch {
	case o.All:
		tail += "\n  " + s("C_DIM") + "Revoked clients stay in the CA index because the CRL depends on them." + s("C_RESET") + "\n"
	case l.hidden > 0:
		tail += "\n  " + s("C_DIM") + "Revoked clients are hidden. To see them: sudo darban list --all" + s("C_RESET") + "\n"
	default:
		tail += "\n"
	}
	w.Write("tail", escape(tail))
	for _, b := range l.blocks {
		w.Write("block", b.cn, b.why, b.serial)
	}
	for _, cn := range l.pending {
		w.Write("pending", cn)
	}
	for i, r := range l.rows {
		w.Write("row", r.rank, r.cn, r.label, r.e, r.day, r.state, r.seen, escape(lines[i]))
	}
}

// lastSeen is last_seen_label of lib/darban/events.sh.
func lastSeen(cn string, online map[string]bool, events bool, us string, now int64) string {
	if online[cn] {
		return "now"
	}
	if len(us) != 16 || !digits(us) {
		if events {
			return "never"
		}
		return "-"
	}
	value, _ := strconv.ParseInt(us, 10, 64)
	seconds := now - value/1000000
	if seconds < 0 {
		seconds = 0
	}
	switch {
	case seconds < 3600:
		if seconds < 60 {
			return "1 min ago"
		}
		return fmt.Sprintf("%d min ago", seconds/60)
	case seconds < 86400:
		return fmt.Sprintf("%d h ago", seconds/3600)
	}
	return fmt.Sprintf("%d d ago", seconds/86400)
}

// ProfileKept is [[ -s $OUT_DIR/<name>.ovpn ]]: a file there, by its link too, that is not empty.
func (t TableOptions) ProfileKept(cn string) bool {
	return t.profileKept(cn)
}

func (t TableOptions) profileKept(cn string) bool {
	if t.Profiles == "" {
		return false
	}
	info, err := os.Stat(t.Profiles + "/" + cn + ".ovpn")
	return err == nil && info.Size() > 0
}

// length is ${#text} of Bash: characters in a UTF-8 locale, where a byte that is not UTF-8 counts as one, and
// bytes in any other.
func (t TableOptions) length(text string) int {
	if t.Bytes {
		return len(text)
	}
	return utf8.RuneCountInString(text)
}

// prefix is ${text:0:n} of Bash, counted as length counts.
func (t TableOptions) prefix(text string, n int) string {
	if n <= 0 {
		return ""
	}
	if t.Bytes {
		if n < len(text) {
			return text[:n]
		}
		return text
	}
	for i := range text {
		if n == 0 {
			return text[:i]
		}
		n--
	}
	return text
}

// printable is ${text//[^[:print:]]/?} of Bash, safe_text of lib/darban/clients.sh: each character the locale
// cannot print becomes "?".
func (t TableOptions) printable(text string) string {
	var b strings.Builder
	if t.Bytes {
		for i := 0; i < len(text); i++ {
			if c := text[i]; c >= 0x20 && c < 0x7f {
				b.WriteByte(c)
			} else {
				b.WriteByte('?')
			}
		}
		return b.String()
	}
	for _, r := range text {
		if printableRune(r) {
			b.WriteRune(r)
		} else {
			b.WriteByte('?')
		}
	}
	return b.String()
}

// printableRune is iswprint of the GNU C library in a UTF-8 locale: a character Unicode assigns that is not a
// control, a line or paragraph separator, or a space other than the ASCII one and the no-break spaces.
func printableRune(r rune) bool {
	switch {
	case r == utf8.RuneError:
		return false
	case r < 0x80:
		return r >= 0x20 && r < 0x7f
	case unicode.Is(unicode.Cc, r), unicode.Is(unicode.Cs, r), unicode.Is(unicode.Co, r),
		unicode.Is(unicode.Zl, r), unicode.Is(unicode.Zp, r):
		return false
	case unicode.Is(unicode.Zs, r):
		return r == 0xa0 || r == 0x2007 || r == 0x202f
	}
	return unicode.In(r, unicode.L, unicode.M, unicode.N, unicode.P, unicode.S, unicode.Cf)
}

// pad is printf %-<width>s of Bash, which counts bytes.
func pad(text string, width int) string {
	if len(text) >= width {
		return text
	}
	return text + strings.Repeat(" ", width-len(text))
}

// escape writes text for printf %b: only a backslash and a line break are written as escapes.
func escape(text string) string {
	return strings.ReplaceAll(strings.ReplaceAll(text, `\`, `\\`), "\n", `\n`)
}
