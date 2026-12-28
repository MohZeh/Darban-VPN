// Package settings is the one schema of Darban's settings (G17, #124): each key, its type, its allowed values or its
// rule, its group (2 applied at once, 3 through plan, apply and confirm), whether OpenVPN restarts, and its scope.
// The menu's checks (load_config and the act_set_ functions of lib/darban) call "darban-core config check", and
// settings.get of the machine interface reads the same table, so the menu and the interface refuse the same values.
// The settings file stays key=value, read here as data, never sourced. docs/design/settings.md says more.
package settings

import (
	"fmt"
	"regexp"
	"strconv"
	"strings"

	v1 "github.com/MohZeh/Darban-VPN/v2/api/v1"
)

// The kinds of a value.
const (
	KindChoice = "choice"
	KindNumber = "number"
	KindText   = "text"
	KindList   = "list"
)

// The scopes of a setting: one for every node, or each node's own.
const (
	ScopeGlobal = "global"
	ScopeNode   = "node"
)

// Where a setting is kept.
const (
	InConfig  = "config"      // /etc/darban/config, under File
	InServer  = "server.conf" // OpenVPN's server.conf
	InAddress = "domain"      // /etc/darban/domain, the server address
	InLinks   = "links"       // the certificate of the link page, under /etc/darban/link-cert: lib/darban/certs.sh reads it
)

// Key is one setting of the schema.
type Key struct {
	Name    string // its name in the interface and in darban settings
	File    string // its key in the settings file, when it is kept there
	Where   string
	Kind    string
	Choices []string
	Min     int64
	Max     int64
	Pattern string // the rule of a text, or of each item of a list
	// Items bounds the length of a list; 0: no bound.
	MinItems, MaxItems int
	// Empty: an empty value is allowed, and stands for the default.
	Empty   bool
	Default string
	Group   int
	Restart bool
	Scope   string
	// Hidden: checked in the file, but kept out of settings.get and settings.set (set by hand only).
	Hidden bool
	re     *regexp.Regexp
}

// Check is nil when value is allowed for the key, and says why when it is not.
func (k *Key) Check(value string) error {
	if value == "" {
		if k.Empty {
			return nil
		}
		return fmt.Errorf("%s may not be empty", k.Name)
	}
	if strings.ContainsAny(value, "\n\r\x00") {
		return fmt.Errorf("%s is one line", k.Name)
	}
	switch k.Kind {
	case KindChoice:
		for _, c := range k.Choices {
			if value == c {
				return nil
			}
		}
		return fmt.Errorf("%s is one of %s", k.Name, strings.Join(k.Choices, ", "))
	case KindNumber:
		if !k.re.MatchString(value) {
			return fmt.Errorf("%s is a whole number from %d to %d", k.Name, k.Min, k.Max)
		}
		n, err := strconv.ParseInt(value, 10, 64)
		if err != nil || n < k.Min || n > k.Max || (k.Name == "tcp_port" && n != 443 && n < 1024) {
			return fmt.Errorf("%s is a whole number from %d to %d", k.Name, k.Min, k.Max)
		}
		return nil
	case KindList:
		items := Items(value)
		if len(items) == 0 || len(items) < k.MinItems || (k.MaxItems > 0 && len(items) > k.MaxItems) {
			return fmt.Errorf("%s has %d to %d items", k.Name, max(k.MinItems, 1), k.MaxItems)
		}
		// The file holds a list as its items separated by one space.
		if value != strings.Join(items, " ") && k.Where == InConfig && !k.commas() {
			return fmt.Errorf("%s is its items separated by one space", k.Name)
		}
		for _, item := range items {
			if !k.re.MatchString(item) || !k.item(item) {
				return fmt.Errorf("%s: %q does not fit %s", k.Name, item, k.Pattern)
			}
		}
		return nil
	}
	if !k.re.MatchString(value) || !k.item(value) {
		return fmt.Errorf("%s does not fit %s", k.Name, k.Pattern)
	}
	return nil
}

// commas is whether the list may also be separated by commas, as DNS addresses are typed.
func (k *Key) commas() bool { return k.Name == "dns_upstream" || k.Name == "client_dns" }

// item is the rule of a value that a pattern alone cannot say.
func (k *Key) item(v string) bool {
	switch k.Name {
	case "server_address":
		return Endpoint(v)
	case "download_ssh_host":
		return IPv4(v) || Domain(v)
	case "dns_upstream", "client_dns":
		return IPv4(v)
	case "vpn_network":
		return Subnet(v)
	case "keepalive":
		f := strings.Fields(v)
		a, _ := strconv.Atoi(f[0])
		b, _ := strconv.Atoi(f[1])
		return a >= 1 && b >= 2*a
	}
	return true
}

// Items are the words of a list value, separated by spaces or, for addresses of DNS, commas.
func Items(value string) []string {
	return strings.FieldsFunc(value, func(r rune) bool { return r == ' ' || r == ',' || r == '\t' })
}

// API is the key as settings.get gives it, with value.
func (k *Key) API(value string) v1.Setting {
	s := v1.Setting{SettingValue: v1.SettingValue{Key: k.Name}, Group: k.Group, Restart: k.Restart, Kind: k.Kind,
		Scope: k.Scope, Pattern: k.Pattern}
	if k.Kind == KindList {
		s.Values = Items(value)
		if s.Values == nil {
			s.Values = []string{}
		}
	} else {
		s.Value = value
	}
	if k.Kind == KindChoice {
		s.Choices = k.Choices
		s.Pattern = ""
	}
	if k.Kind == KindNumber {
		lo, hi := k.Min, k.Max
		s.Min, s.Max = &lo, &hi
		s.Pattern = ""
	}
	return s
}

const (
	hostRE  = `^[A-Za-z0-9.-]{1,253}$`
	nameRE  = `^[a-z0-9._-]+$`
	rangeRE = `^[0-9]{1,3}(\.[0-9]{1,3}){3}/[0-9]{1,2}$`
	ipv4RE  = `^[0-9]{1,3}(\.[0-9]{1,3}){3}$`
)

// Keys is the schema: every setting, in the order of the menu. The rules are those of the menu's checks, so a file
// the menu wrote is never refused here, and a value refused here is refused by the menu too.
var Keys = []*Key{
	// Settings.
	{Name: "server_address", Where: InAddress, Kind: KindText, Pattern: hostRE, Group: v1.GroupConfirm, Scope: ScopeNode},
	{Name: "download_ssh_host", File: "DOWNLOAD_SSH_HOST", Kind: KindText, Pattern: hostRE, Empty: true, Group: v1.GroupAtOnce, Scope: ScopeNode},
	{Name: "download_ssh_port", File: "DOWNLOAD_SSH_PORT", Kind: KindNumber, Min: 1, Max: 65535, Default: "22", Group: v1.GroupAtOnce, Scope: ScopeNode},
	{Name: "download_ssh_user", File: "DOWNLOAD_SSH_USER", Kind: KindText, Pattern: `^[a-z_][a-z0-9_-]{0,31}$`, Default: "root", Group: v1.GroupAtOnce, Scope: ScopeNode},
	{Name: "client_days", File: "CLIENT_CERT_DAYS", Kind: KindNumber, Min: 1, Max: 3650, Empty: true, Group: v1.GroupAtOnce, Scope: ScopeGlobal},
	{Name: "link_hours", File: "LINK_HOURS", Kind: KindNumber, Min: 1, Max: 72, Empty: true, Default: "24", Group: v1.GroupAtOnce, Scope: ScopeGlobal},
	{Name: "user_ending_days", File: "USER_ENDING_DAYS", Kind: KindNumber, Min: 1, Max: 30, Empty: true, Default: "3", Group: v1.GroupAtOnce, Scope: ScopeGlobal},
	{Name: "user_volume_percent", File: "USER_VOLUME_PERCENT", Kind: KindNumber, Min: 50, Max: 99, Empty: true, Default: "90", Group: v1.GroupAtOnce, Scope: ScopeGlobal},
	{Name: "renew_remaining", File: "RENEW_REMAINING", Kind: KindChoice, Choices: []string{"fresh", "add"}, Empty: true, Default: "fresh", Group: v1.GroupAtOnce, Scope: ScopeGlobal},
	{Name: "link_port", File: "LINK_PORT", Kind: KindNumber, Min: 1, Max: 65535, Empty: true, Group: v1.GroupConfirm, Scope: ScopeNode},
	// Where the certificate of the link page comes from. It never takes a path, so no person can make root open
	// a file of their choice: "own" is the files the owner gave once in the menu, over SSH.
	{Name: "link_cert", Where: InLinks, Kind: KindChoice, Choices: []string{"letsencrypt", "tool", "own", "self"}, Group: v1.GroupConfirm, Scope: ScopeNode},
	{Name: "update_check", File: "UPDATE_CHECK", Kind: KindChoice, Choices: []string{"yes", "no"}, Default: "yes", Group: v1.GroupAtOnce, Scope: ScopeNode},
	{Name: "share_id_in_profile", File: "SHARE_ID_IN_PROFILE", Kind: KindChoice, Choices: []string{"yes", "no"}, Default: "no", Group: v1.GroupAtOnce, Scope: ScopeGlobal, Hidden: true},
	// Advanced: server.conf and the NAT rules, through plan, apply and confirm.
	{Name: "protocol", Where: InServer, Kind: KindChoice, Choices: []string{"udp", "tcp", "both"}, Group: v1.GroupConfirm, Restart: true, Scope: ScopeNode},
	{Name: "udp_port", Where: InServer, Kind: KindNumber, Min: 1024, Max: 65535, Empty: true, Group: v1.GroupConfirm, Restart: true, Scope: ScopeNode},
	{Name: "tcp_port", Where: InServer, Kind: KindNumber, Min: 443, Max: 65535, Empty: true, Group: v1.GroupConfirm, Restart: true, Scope: ScopeNode},
	{Name: "port_share", Where: InServer, Kind: KindChoice, Choices: []string{"yes", "no"}, Default: "no", Group: v1.GroupConfirm, Restart: true, Scope: ScopeNode},
	{Name: "routing", Where: InServer, Kind: KindChoice, Choices: []string{"full", "split"}, Group: v1.GroupConfirm, Restart: true, Scope: ScopeNode},
	{Name: "client_dns", Where: InServer, Kind: KindList, Pattern: ipv4RE, MinItems: 1, MaxItems: 2, Empty: true, Group: v1.GroupConfirm, Restart: true, Scope: ScopeNode},
	{Name: "vpn_network", Where: InServer, Kind: KindText, Pattern: ipv4RE, Group: v1.GroupConfirm, Restart: true, Scope: ScopeNode},
	{Name: "data_ciphers", Where: InServer, Kind: KindText, Pattern: `^(AES-256-GCM|AES-128-GCM|CHACHA20-POLY1305)(:(AES-256-GCM|AES-128-GCM|CHACHA20-POLY1305))*$`, Empty: true, Group: v1.GroupConfirm, Restart: true, Scope: ScopeNode},
	{Name: "keepalive", Where: InServer, Kind: KindText, Pattern: `^[ 	]*[0-9]{1,3}[ 	]+[0-9]{1,4}[ 	]*$`, Empty: true, Group: v1.GroupConfirm, Restart: true, Scope: ScopeNode},
	{Name: "verb", Where: InServer, Kind: KindNumber, Min: 0, Max: 6, Empty: true, Group: v1.GroupConfirm, Restart: true, Scope: ScopeNode},
	{Name: "tcp_mss", File: "TCP_MSS", Kind: KindNumber, Min: 536, Max: 1460, Empty: true, Default: "1330", Group: v1.GroupConfirm, Scope: ScopeNode},
	// Blocked destinations.
	{Name: "countries", File: "BLOCK_COUNTRIES", Kind: KindList, Pattern: `^[a-z]{2}$`, MaxItems: 10, Empty: true, Group: v1.GroupAtOnce, Scope: ScopeGlobal},
	{Name: "country_direct", File: "COUNTRY_DIRECT", Kind: KindChoice, Choices: []string{"no", "yes", "no-android"}, Default: "no", Group: v1.GroupAtOnce, Scope: ScopeGlobal},
	// Only the form of a range: darban-core geo entry checks what each one is when it is blocked.
	{Name: "blocked_addresses", File: "BLOCK_EXTRA", Kind: KindList, Pattern: rangeRE, Empty: true, Group: v1.GroupAtOnce, Scope: ScopeGlobal},
	// DNS on this server.
	{Name: "dns_server", File: "DNS_SERVER", Kind: KindChoice, Choices: []string{"yes", "no"}, Default: "no", Group: v1.GroupAtOnce, Restart: true, Scope: ScopeNode},
	{Name: "dns_upstream", File: "DNS_UPSTREAM", Kind: KindList, Pattern: ipv4RE, MinItems: 1, MaxItems: 2, Empty: true, Group: v1.GroupAtOnce, Scope: ScopeNode},
	{Name: "dns_tls", File: "DNS_TLS", Kind: KindChoice, Choices: []string{"yes", "no"}, Default: "no", Group: v1.GroupAtOnce, Scope: ScopeNode},
	{Name: "dns_force", File: "DNS_FORCE", Kind: KindChoice, Choices: []string{"yes", "no"}, Default: "yes", Group: v1.GroupAtOnce, Scope: ScopeNode},
	{Name: "dns_dnssec", File: "DNS_DNSSEC", Kind: KindChoice, Choices: []string{"yes", "no"}, Default: "yes", Group: v1.GroupAtOnce, Scope: ScopeNode},
	{Name: "name_lists", File: "NAME_LISTS", Kind: KindList, Pattern: `^(abroad|ads|malware)$`, MaxItems: 3, Empty: true, Group: v1.GroupAtOnce, Scope: ScopeNode},
	// Only the form of a name: darban-core geo name checks each one when it is added.
	{Name: "names_block", File: "NAMES_BLOCK", Kind: KindList, Pattern: nameRE, Empty: true, Group: v1.GroupAtOnce, Scope: ScopeNode},
	{Name: "names_allow", File: "NAMES_ALLOW", Kind: KindList, Pattern: nameRE, Empty: true, Group: v1.GroupAtOnce, Scope: ScopeNode},
}

func init() {
	for _, k := range Keys {
		if k.Where == "" {
			k.Where = InConfig
		}
		pattern := k.Pattern
		if k.Kind == KindNumber {
			// As many digits as the largest value has, as the menu's checks allow (valid_link_hours: 1 or 2).
			pattern = fmt.Sprintf(`^[0-9]{1,%d}$`, len(strconv.FormatInt(k.Max, 10)))
		}
		if k.Kind == KindChoice {
			pattern = "^.*$"
		}
		k.re = regexp.MustCompile(pattern)
	}
}

// Find is the key of a name of the interface, or of the settings file.
func Find(name string) (*Key, bool) {
	for _, k := range Keys {
		if k.Name == name || (k.File != "" && k.File == name) {
			return k, true
		}
	}
	return nil, false
}

// IPv4 is whether v is a dotted IPv4 address, each part 0 to 255 (valid_ipv4).
func IPv4(v string) bool {
	parts := strings.Split(v, ".")
	if len(parts) != 4 {
		return false
	}
	for _, p := range parts {
		if len(p) < 1 || len(p) > 3 {
			return false
		}
		n, err := strconv.Atoi(p)
		if err != nil || n < 0 || n > 255 || strings.TrimLeft(p, "0123456789") != "" {
			return false
		}
	}
	return true
}

var labelRE = regexp.MustCompile(`^[A-Za-z0-9]([A-Za-z0-9-]*[A-Za-z0-9])?$`)

// Domain is whether v is a hostname of at least two labels (valid_domain).
func Domain(v string) bool {
	if len(v) > 253 || !strings.Contains(v, ".") || strings.HasPrefix(v, ".") || strings.HasSuffix(v, ".") ||
		strings.Contains(v, "..") {
		return false
	}
	for _, l := range strings.Split(v, ".") {
		if len(l) > 63 || !labelRE.MatchString(l) {
			return false
		}
	}
	return true
}

// Endpoint is an IPv4 address when it is digits and dots only, else a hostname (valid_endpoint).
func Endpoint(v string) bool {
	if strings.Trim(v, "0123456789.") == "" {
		return IPv4(v)
	}
	return Domain(v)
}

// Private is whether an IPv4 address is in a private, loopback or shared range (is_private_ip).
func Private(v string) bool {
	p := strings.Split(v, ".")
	if len(p) != 4 {
		return false
	}
	a, _ := strconv.Atoi(p[0])
	b, _ := strconv.Atoi(p[1])
	return a == 10 || a == 127 || (a == 192 && b == 168) || (a == 172 && b >= 16 && b <= 31) || (a == 100 && b >= 64 && b <= 127)
}

// Subnet is a private network ending in .0, not loopback or shared (valid_subnet).
func Subnet(v string) bool {
	return IPv4(v) && strings.HasSuffix(v, ".0") && Private(v) && !strings.HasPrefix(v, "127.") && !strings.HasPrefix(v, "100.")
}
