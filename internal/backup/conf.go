package backup

import (
	"fmt"
	"io"
	"os"
	"regexp"
	"strconv"
	"strings"
)

// server.conf. Lines of the template are written as the template has them; their value is never read, and a
// difference is only reported. The parameters below are read, each with a strict pattern. Any other line refuses
// the restore. The listeners come in one of three forms: "port N" with "proto udp4" (UDP only) or "proto tcp4-server"
// (TCP only), or two lines "local * N udp" and "local * M tcp" without either (both). explicit-exit-notify is
// written with a UDP listener only. A port-share line is not restored: the link service it needs is set up again in
// Settings.
var template = map[string]bool{"dev": true, "topology": true, "ca": true, "cert": true, "key": true,
	"tls-crypt": true, "crl-verify": true, "dh": true, "tls-version-min": true, "explicit-exit-notify": true,
	"persist-key": true, "persist-tun": true, "user": true, "group": true, "management": true,
	"script-security": true, "client-connect": true, "client-disconnect": true}

// openvpnUsers are the users OpenVPN runs as on a server of this tool, each with its group: one of its own, which the
// setup makes (lib/common.sh), or nobody, on a server set up before that.
var openvpnUsers = map[string]string{"darban-openvpn": "darban-openvpn", "nobody": "nogroup"}

const octet = `(?:25[0-5]|2[0-4][0-9]|1[0-9][0-9]|[1-9]?[0-9])`
const ipv4 = octet + `(?:\.` + octet + `){3}`

var (
	localLine     = regexp.MustCompile(`^\* ([0-9]{1,5}) (udp|tcp)$`)
	portShareLine = regexp.MustCompile(`^127\.0\.0\.1 [0-9]{1,5} /[A-Za-z0-9/_.-]{1,200}$`)
	udpProto      = regexp.MustCompile(`^udp[46]?$`)
	portValue     = regexp.MustCompile(`^[0-9]{1,5}$`)
	serverValue   = regexp.MustCompile(`^(` + ipv4 + `) 255\.255\.255\.0$`)
	keepaliveLine = regexp.MustCompile(`^([0-9]{1,4}) ([0-9]{1,4})$`)
	verbValue     = regexp.MustCompile(`^(?:[0-9]|1[01])$`)
	dnsPush       = regexp.MustCompile(`^"dhcp-option DNS ` + ipv4 + `"$`)
	ciphers       = map[string]bool{"AES-256-GCM": true, "AES-128-GCM": true, "CHACHA20-POLY1305": true}
)

func privateNet(value string) bool {
	parts := strings.Split(value, ".")
	n := make([]int, 4)
	for i, p := range parts {
		n[i], _ = strconv.Atoi(p)
	}
	if n[3] != 0 {
		return false
	}
	return n[0] == 10 || (n[0] == 172 && n[1] >= 16 && n[1] <= 31) || (n[0] == 192 && n[1] == 168)
}

// splitLines splits text at every line boundary Python's str.splitlines knows, as lib/backup.py read server.conf.
func splitLines(text string) []string {
	var out []string
	start := 0
	runes := []rune(text)
	for i := 0; i < len(runes); i++ {
		switch runes[i] {
		case '\r':
			out = append(out, string(runes[start:i]))
			if i+1 < len(runes) && runes[i+1] == '\n' {
				i++
			}
			start = i + 1
		case '\n', '\v', '\f', 0x1c, 0x1d, 0x1e, 0x85, 0x2028, 0x2029:
			out = append(out, string(runes[start:i]))
			start = i + 1
		}
	}
	if start < len(runes) {
		out = append(out, string(runes[start:]))
	}
	return out
}

func port(text string) (int, bool) {
	value, err := strconv.Atoi(text)
	return value, err == nil && value >= 1 && value <= 65535
}

// Conf prints server.conf written again from the template, with only the allowed parameters read from the old one.
// user is the one OpenVPN runs as on this server: it is written, with its group, whichever of openvpnUsers the old one names.
// Notes go to stderr. A line that is not allowed refuses it, naming the lines.
func Conf(path, serverDir, user string, stdout, stderr io.Writer) error {
	raw, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	lines := splitLines(strings.ToValidUTF8(string(raw), "�"))
	if len(lines) == 0 || strings.TrimSpace(lines[0]) != Mark {
		return refuse("server.conf in the backup was not made by this tool's setup")
	}
	canonical := map[string]string{
		"dev": "dev tun", "topology": "topology subnet", "ca": "ca ca.crt",
		"cert": "cert server.crt", "key": "key server.key", "tls-crypt": "tls-crypt tls-crypt.key",
		"crl-verify": "crl-verify " + strings.TrimRight(serverDir, "/") + "/crl.pem", "dh": "dh none",
		"tls-version-min": "tls-version-min 1.2", "explicit-exit-notify": "explicit-exit-notify 1",
		"persist-key": "persist-key", "persist-tun": "persist-tun", "user": "user " + user, "group": "group " + openvpnUsers[user],
		"management": "management /run/openvpn-server/darban.sock unix",
	}
	other := map[string]bool{}
	for u, g := range openvpnUsers {
		other["user "+u], other["group "+g] = true, true
	}
	values := map[string]string{}
	var push, refused, notes []string
	local := map[string]string{}
	for i, rawLine := range lines[1:] {
		number := i + 2
		line := strings.TrimSpace(rawLine)
		if line == "" || strings.HasPrefix(line, "#") || strings.HasPrefix(line, ";") {
			continue
		}
		word := strings.Fields(line)[0]
		rest := strings.TrimSpace(line[len(word):])
		if template[word] {
			if got := strings.Join(strings.Fields(line), " "); canonical[word] != "" && got != canonical[word] && !other[got] {
				notes = append(notes, fmt.Sprintf("line %d, %s, differs from the template; the template is used", number, word))
			}
			continue
		}
		ok := false
		switch word {
		case "local":
			if m := localLine.FindStringSubmatch(rest); m != nil {
				p, valid := port(m[1])
				_, taken := local[m[2]]
				if valid && !taken {
					local[m[2]] = strconv.Itoa(p)
					continue
				}
				if taken {
					refused = append(refused, fmt.Sprintf("line %d, local, names %s twice", number, m[2]))
					continue
				}
			}
			refused = append(refused, fmt.Sprintf("line %d, local", number))
			continue
		case "port-share":
			if portShareLine.MatchString(rest) {
				notes = append(notes, fmt.Sprintf("line %d, port-share, is not restored; turn it on again in Settings > 2", number))
				continue
			}
		case "proto":
			ok = rest == "udp4" || rest == "tcp4-server"
			if !ok && udpProto.MatchString(rest) {
				notes = append(notes, fmt.Sprintf("line %d, proto, differs from the template; proto udp4 is used", number))
				rest, ok = "udp4", true
			}
		case "port":
			_, valid := port(rest)
			ok = portValue.MatchString(rest) && valid
		case "server":
			m := serverValue.FindStringSubmatch(rest)
			ok = m != nil && privateNet(m[1])
		case "data-ciphers":
			ok = rest != ""
			for _, c := range strings.Split(rest, ":") {
				ok = ok && ciphers[c]
			}
		case "keepalive":
			if m := keepaliveLine.FindStringSubmatch(rest); m != nil {
				a, _ := strconv.Atoi(m[1])
				b, _ := strconv.Atoi(m[2])
				ok = a >= 1 && b >= 2*a
			}
		case "verb":
			ok = verbValue.MatchString(rest)
		case "push":
			if rest == `"redirect-gateway def1 bypass-dhcp"` || dnsPush.MatchString(rest) {
				push = append(push, line)
				continue
			}
		}
		_, twice := values[word]
		switch {
		case ok && twice:
			refused = append(refused, fmt.Sprintf("line %d, %s, is there twice", number, word))
		case ok:
			values[word] = rest
		default:
			refused = append(refused, fmt.Sprintf("line %d, %s", number, word))
		}
	}
	var listeners []string
	udp := false
	if len(local) != 0 {
		_, hasPort := values["port"]
		_, hasProto := values["proto"]
		if hasPort || hasProto || len(local) != 2 {
			refused = append(refused, "the listeners are neither one port and proto, nor two local lines, one udp and one tcp")
		}
		listeners = []string{"local * " + local["udp"] + " udp", "local * " + local["tcp"] + " tcp"}
		udp = true
	} else {
		// A backup from before TCP may lack proto: the template had it, and it was never read.
		if _, has := values["port"]; !has {
			refused = append(refused, "port is missing")
		}
		proto := values["proto"]
		if proto == "" {
			proto = "udp4"
		}
		listeners = []string{"port " + values["port"], "proto " + proto}
		udp = proto == "udp4"
	}
	if _, has := values["server"]; !has {
		refused = append(refused, "server is missing")
	}
	if len(refused) != 0 {
		return refuse("server.conf in the backup has lines this tool does not restore: %s", strings.Join(refused, "; "))
	}
	or := func(key, fallback string) string {
		if v, has := values[key]; has {
			return v
		}
		return fallback
	}
	out := append([]string{Mark}, listeners...)
	out = append(out, canonical["dev"], canonical["topology"], "server "+values["server"], canonical["ca"],
		canonical["cert"], canonical["key"], canonical["tls-crypt"], canonical["crl-verify"], canonical["dh"],
		canonical["tls-version-min"], "data-ciphers "+or("data-ciphers", "AES-256-GCM:AES-128-GCM:CHACHA20-POLY1305"),
		"keepalive "+or("keepalive", "10 60"))
	if udp {
		out = append(out, canonical["explicit-exit-notify"])
	}
	out = append(out, canonical["persist-key"], canonical["persist-tun"], canonical["user"], canonical["group"],
		canonical["management"], "verb "+or("verb", "3"))
	out = append(out, push...)
	for _, note := range notes {
		fmt.Fprintf(stderr, "NOTE: %s\n", note)
	}
	_, err = fmt.Fprintln(stdout, strings.Join(out, "\n"))
	return err
}
