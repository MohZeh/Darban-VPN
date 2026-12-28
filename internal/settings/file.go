package settings

import (
	"bufio"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"regexp"
	"strconv"
	"strings"

	v1 "github.com/MohZeh/Darban-VPN/v2/api/v1"
)

// MaxFile is the most of a settings file, or of a server.conf, that is read.
const MaxFile = 1 << 20

// Pair is one line of a settings file.
type Pair struct{ Key, Value string }

var skipRE = regexp.MustCompile(`^[[:space:]]*(#|$)`)

// Parse reads a settings file as load_config does: one key=value a line, split at the first "=", lines that are
// empty or start with # skipped. Nothing is ever run.
func Parse(r io.Reader) ([]Pair, error) {
	data, err := io.ReadAll(io.LimitReader(r, MaxFile+1))
	if err != nil {
		return nil, err
	}
	if len(data) > MaxFile {
		return nil, fmt.Errorf("more than %d bytes", MaxFile)
	}
	var out []Pair
	sc := bufio.NewScanner(strings.NewReader(string(data)))
	sc.Buffer(make([]byte, 0, 64<<10), MaxFile)
	for sc.Scan() {
		key, value, _ := strings.Cut(sc.Text(), "=")
		if skipRE.MatchString(key) {
			continue
		}
		out = append(out, Pair{key, value})
	}
	return out, sc.Err()
}

// Bad are the keys of the file whose value the schema refuses, each once, in the order they first come; the last
// value of a key is the one that counts, as in load_config. A key the schema does not have is not its to judge:
// load_config reports it.
func Bad(pairs []Pair) []string {
	last := map[string]string{}
	var order []string
	for _, p := range pairs {
		if _, seen := last[p.Key]; !seen {
			order = append(order, p.Key)
		}
		last[p.Key] = p.Value
	}
	var bad []string
	for _, key := range order {
		k, ok := Find(key)
		if !ok || k.File != key {
			continue
		}
		if k.Check(last[key]) != nil {
			bad = append(bad, key)
		}
	}
	return bad
}

// Files are the files settings.get reads.
type Files struct {
	Config     string // /etc/darban/config
	Address    string // /etc/darban/domain
	ServerConf string
	Endpoints  string // /etc/darban/endpoints (G4)
}

func readSmall(path string) (string, error) {
	f, err := os.Open(path)
	if err != nil {
		return "", err
	}
	defer f.Close()
	data, err := io.ReadAll(io.LimitReader(f, MaxFile+1))
	if err != nil {
		return "", err
	}
	if len(data) > MaxFile {
		return "", fmt.Errorf("%s: more than %d bytes", path, MaxFile)
	}
	return string(data), nil
}

// UserEndingDays is from how many days before their end a user needs attention, by the settings cfg (Config): the default
// when it is not set, or when cfg is nil because the file could not be read.
func UserEndingDays(cfg map[string]string) int { return number(cfg, "user_ending_days") }

// UserVolumePercent is from what part of their volume a user needs attention, in percent, as UserEndingDays.
func UserVolumePercent(cfg map[string]string) int { return number(cfg, "user_volume_percent") }

// number is the setting name, a number with a default, by cfg.
func number(cfg map[string]string, name string) int {
	k, _ := Find(name)
	value := cfg[k.File]
	if value == "" || k.Check(value) != nil {
		value = k.Default
	}
	n, _ := strconv.Atoi(value)
	return n
}

// Config is the settings file as load_config reads it: each key of the schema its value, a value the schema
// refuses its default, the names from before other countries came read as the new ones. A file that is not there
// gives every default.
func Config(path string) (map[string]string, error) {
	out := map[string]string{}
	for _, k := range Keys {
		if k.Where == InConfig {
			out[k.File] = k.Default
		}
	}
	text, err := readSmall(path)
	if errors.Is(err, fs.ErrNotExist) {
		return out, nil
	}
	if err != nil {
		return nil, err
	}
	pairs, err := Parse(strings.NewReader(text))
	if err != nil {
		return nil, err
	}
	var oldIran, oldDirect string
	seen := map[string]bool{}
	for _, p := range pairs {
		switch p.Key {
		case "BLOCK_IRAN":
			oldIran = p.Value
			continue
		case "IRAN_DIRECT":
			oldDirect = p.Value
			continue
		}
		if k, ok := Find(p.Key); ok && k.File == p.Key {
			out[p.Key] = p.Value
			seen[p.Key] = true
		}
	}
	if out["BLOCK_COUNTRIES"] == "" && oldIran == "yes" {
		out["BLOCK_COUNTRIES"] = "ir"
	}
	if !seen["COUNTRY_DIRECT"] || out["COUNTRY_DIRECT"] == "" {
		out["COUNTRY_DIRECT"] = oldDirect
		if oldDirect == "" {
			out["COUNTRY_DIRECT"] = "no"
		}
	}
	noAccess := false
	for file, value := range out {
		k, _ := Find(file)
		if k.Check(value) != nil {
			out[file] = k.Default
			// Without its port and its user, the download access is off, as in load_config.
			noAccess = noAccess || file == "DOWNLOAD_SSH_PORT" || file == "DOWNLOAD_SSH_USER"
		}
	}
	if noAccess {
		out["DOWNLOAD_SSH_HOST"] = ""
	}
	return out, nil
}

// Listeners are what OpenVPN listens on, from server.conf alone, in one of the three forms of server_listeners:
// the mode (udp, tcp or both) and the port of each. ok is false for any other shape.
func Listeners(conf string) (mode string, udp, tcp int, ok bool) {
	var ports, protos, locals []string
	for _, line := range strings.Split(conf, "\n") {
		f := strings.Fields(line)
		if len(f) == 0 {
			continue
		}
		switch f[0] {
		case "port":
			ports = append(ports, line)
		case "proto":
			protos = append(protos, line)
		case "local":
			locals = append(locals, line)
		}
	}
	port := func(s string) int {
		if len(s) < 1 || len(s) > 5 || strings.Trim(s, "0123456789") != "" {
			return 0
		}
		n, _ := strconv.Atoi(s)
		if n < 1 || n > 65535 {
			return 0
		}
		return n
	}
	if len(locals) == 0 {
		if len(ports) != 1 || len(protos) != 1 {
			return "", 0, 0, false
		}
		p, pr := strings.Fields(ports[0]), strings.Fields(protos[0])
		if len(p) != 2 || len(pr) != 2 || port(p[1]) == 0 {
			return "", 0, 0, false
		}
		switch pr[1] {
		case "udp4":
			return "udp", port(p[1]), 0, true
		case "tcp4-server":
			return "tcp", 0, port(p[1]), true
		}
		return "", 0, 0, false
	}
	if len(ports) > 0 || len(protos) > 0 || len(locals) != 2 {
		return "", 0, 0, false
	}
	for _, l := range locals {
		f := strings.Fields(l)
		if len(f) != 4 || f[1] != "*" || port(f[2]) == 0 {
			return "", 0, 0, false
		}
		switch {
		case f[3] == "udp" && udp == 0:
			udp = port(f[2])
		case f[3] == "tcp" && tcp == 0:
			tcp = port(f[2])
		default:
			return "", 0, 0, false
		}
	}
	return "both", udp, tcp, true
}

// directive is the value of the last line of server.conf that starts with key, as conf_value reads it.
func directive(conf, key string) string {
	v := ""
	for _, line := range strings.Split(conf, "\n") {
		f := strings.Fields(line)
		if len(f) > 0 && f[0] == key {
			v = strings.Join(f[1:], " ")
		}
	}
	return v
}

// shareRE is the port-share line this tool writes; a line someone else wrote shares the port with something else.
var shareRE = regexp.MustCompile(`^port-share 127\.0\.0\.1 [0-9]{1,5} ` + shareDir + `$`)

// shareDir is where OpenVPN writes a file for each connection it hands to the link service (PORT_SHARE_DIR).
const shareDir = "/run/darban-port-share"

// Server are the settings of server.conf: the listeners, whether the TCP port is shared with the link page, the
// routing, the DNS pushed, the VPN network, the ciphers, the keepalive and the log detail.
func Server(conf string) map[string]string {
	out := map[string]string{}
	if mode, udp, tcp, ok := Listeners(conf); ok {
		out["protocol"] = mode
		if udp > 0 {
			out["udp_port"] = strconv.Itoa(udp)
		}
		if tcp > 0 {
			out["tcp_port"] = strconv.Itoa(tcp)
		}
	}
	out["port_share"], out["routing"] = "no", "split"
	var dns []string
	for _, line := range strings.Split(conf, "\n") {
		f := strings.Fields(line)
		if shareRE.MatchString(strings.Join(f, " ")) {
			out["port_share"] = "yes"
		}
		if len(f) >= 2 && f[0] == "push" && strings.HasPrefix(f[1], `"redirect-gateway`) {
			out["routing"] = "full"
		}
		if len(f) >= 4 && f[0] == "push" && f[1] == `"dhcp-option` && f[2] == "DNS" {
			dns = append(dns, strings.Trim(f[3], `"`))
		}
		if len(f) >= 3 && f[0] == "server" && f[2] == "255.255.255.0" && out["vpn_network"] == "" {
			out["vpn_network"] = f[1]
		}
	}
	out["client_dns"] = strings.Join(dns, " ")
	out["data_ciphers"] = directive(conf, "data-ciphers")
	out["keepalive"] = directive(conf, "keepalive")
	out["verb"] = directive(conf, "verb")
	return out
}

// MaxEndpoints is the most rows of the endpoint list (ENDPOINT_MAX).
const MaxEndpoints = 16

var endpointRow = regexp.MustCompile(`^[0-9]{1,3} (direct|relay) [A-Za-z0-9.-]{1,253} [0-9]{1,5} (udp|tcp)$`)

// CheckEndpoints is whether text is an endpoint list the profiles can be made from, by the rules of endpoint_list: 1 to
// 16 rows, each of the right form, with an address and a port that can be, and an order of its own.
func CheckEndpoints(text string) error {
	seen := map[int]bool{}
	for i, line := range strings.Split(text, "\n") {
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		if !endpointRow.MatchString(line) {
			return fmt.Errorf("line %d is not an endpoint", i+1)
		}
		f := strings.Fields(line)
		order, _ := strconv.Atoi(f[0])
		if port, _ := strconv.Atoi(f[3]); port < 1 || port > 65535 || !Endpoint(f[2]) {
			return fmt.Errorf("line %d has an address or a port that cannot be", i+1)
		}
		if seen[order] {
			return fmt.Errorf("line %d has the order of another line", i+1)
		}
		seen[order] = true
	}
	if len(seen) == 0 || len(seen) > MaxEndpoints {
		return fmt.Errorf("it has %d endpoints, not 1 to %d", len(seen), MaxEndpoints)
	}
	return nil
}

// Endpoints are the rows of the endpoint list of G4, "ORDER KIND ADDRESS PORT udp|tcp", as "ADDRESS PORT proto",
// in their order; a row of another form is left out, as the profiles leave it out.
func Endpoints(path string) ([]string, error) {
	text, err := readSmall(path)
	if errors.Is(err, fs.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	type row struct {
		order int
		text  string
	}
	var rows []row
	for _, line := range strings.Split(text, "\n") {
		if !endpointRow.MatchString(line) {
			continue
		}
		f := strings.Fields(line)
		order, _ := strconv.Atoi(f[0])
		rows = append(rows, row{order, f[2] + " " + f[3] + " " + f[4]})
	}
	// A stable sort by order, small enough to do by hand.
	for i := 1; i < len(rows); i++ {
		for j := i; j > 0 && rows[j].order < rows[j-1].order; j-- {
			rows[j], rows[j-1] = rows[j-1], rows[j]
		}
	}
	out := []string{}
	for _, r := range rows {
		out = append(out, r.text)
	}
	return out, nil
}

// AddressHint is what settings.get says of a server address that is an IP: a DNS name lets the server move to
// another address without breaking the profiles already shared.
const AddressHint = "a DNS name is better than an IP address: the server can move without breaking profiles already shared"

// Get is every setting of the schema with its value now, read from the files, and the endpoint list.
func Get(f Files) (*v1.Settings, error) {
	cfg, err := Config(f.Config)
	if err != nil {
		return nil, err
	}
	conf, err := readSmall(f.ServerConf)
	if err != nil {
		return nil, err
	}
	server := Server(conf)
	address := ""
	if text, err := readSmall(f.Address); err == nil {
		address = strings.TrimSpace(strings.SplitN(text, "\n", 2)[0])
	} else if !errors.Is(err, fs.ErrNotExist) {
		return nil, err
	}
	out := &v1.Settings{Settings: []v1.Setting{}}
	for _, k := range Keys {
		if k.Hidden {
			continue
		}
		var value string
		switch k.Where {
		case InConfig:
			value = cfg[k.File]
			if value == "" {
				value = k.Default
			}
		case InServer:
			value = server[k.Name]
		case InAddress:
			value = address
		case InLinks:
			// Only the core can say: settings.get asks "darban settings certs" (internal/api).
		}
		s := k.API(value)
		if k.Name == "server_address" && IPv4(value) {
			s.Hint = AddressHint
		}
		out.Settings = append(out.Settings, s)
	}
	if out.Endpoints, err = Endpoints(f.Endpoints); err != nil {
		return nil, err
	}
	return out, nil
}
