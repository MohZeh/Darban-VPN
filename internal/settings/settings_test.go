package settings

import (
	"bytes"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	v1 "github.com/MohZeh/Darban-VPN/v2/api/v1"
)

// The rules are those of the menu's checks (lib/darban): each case is a value the menu takes or refuses.
func TestTheSchemaRefusesWhatTheMenuRefuses(t *testing.T) {
	cases := []struct {
		key   string
		ok    []string
		refus []string
	}{
		{"LINK_HOURS", []string{"1", "24", "72", "07", ""}, []string{"0", "73", "007", "1.5", "x", "24 "}},
		{"USER_ENDING_DAYS", []string{"1", "3", "30", "07", ""}, []string{"0", "31", "007", "-1", "2.5", "x"}},
		{"USER_VOLUME_PERCENT", []string{"50", "90", "99", ""}, []string{"0", "49", "100", "090", "90%", "x"}},
		{"RENEW_REMAINING", []string{"fresh", "add", ""}, []string{"lost", "Add", "fresh "}},
		{"CLIENT_CERT_DAYS", []string{"1", "3650", "0365", ""}, []string{"0", "3651", "03650"}},
		{"LINK_PORT", []string{"1", "65535", "8443"}, []string{"0", "65536", "123456"}},
		{"DOWNLOAD_SSH_PORT", []string{"22", "65535"}, []string{"", "0", "65536"}},
		{"DOWNLOAD_SSH_USER", []string{"root", "_x", "a-b_1"}, []string{"", "Root", "1a", strings.Repeat("a", 33)}},
		{"DOWNLOAD_SSH_HOST", []string{"", "203.0.113.10", "vpn.example.com", "1.2.3"}, []string{"vpn", "a..b", "-a.b", "a_b.com"}},
		{"server_address", []string{"203.0.113.10", "vpn.example.com"}, []string{"1.2.3", "300.1.1.1", "vpn", ""}},
		{"UPDATE_CHECK", []string{"yes", "no"}, []string{"", "on"}},
		{"BLOCK_COUNTRIES", []string{"", "ir", "ir af"}, []string{"IR", "ir  af", "irn", "a b c d e f g h i j k" + "", "ir af cn ru kz tm uz tj kg az am"}},
		{"COUNTRY_DIRECT", []string{"no", "yes", "no-android"}, []string{"", "android"}},
		{"BLOCK_EXTRA", []string{"", "1.2.3.4/32 9.9.9.0/24"}, []string{"1.2.3.4", "1.2.3.4/32,9.9.9.0/24"}},
		{"DNS_SERVER", []string{"yes", "no"}, []string{""}},
		{"DNS_UPSTREAM", []string{"", "1.1.1.1", "1.1.1.1 9.9.9.9", "1.1.1.1,9.9.9.9"}, []string{"1.1.1.1 9.9.9.9 8.8.8.8", "1.1.1.256", "one.one"}},
		{"NAME_LISTS", []string{"", "ads", "abroad ads malware"}, []string{"porn", "ads ads ads ads"}},
		{"NAMES_BLOCK", []string{"", "example.com a.b"}, []string{"Example.com", "a;b"}},
		{"TCP_MSS", []string{"", "536", "1460", "1330"}, []string{"535", "1461", "0", "01330"}},
		{"verb", []string{"0", "6"}, []string{"7", "10"}},
		{"keepalive", []string{"10 60", " 10  60 "}, []string{"10 19", "10", "0 0", "1000 9999"}},
		{"data_ciphers", []string{"AES-256-GCM", "AES-256-GCM:CHACHA20-POLY1305:AES-128-GCM"}, []string{"AES-256-CBC", "AES-256-GCM:"}},
		{"vpn_network", []string{"10.9.0.0", "192.168.50.0"}, []string{"10.9.0.1", "8.8.8.0", "127.1.0.0", "100.64.0.0"}},
		{"tcp_port", []string{"443", "1024", "65535"}, []string{"80", "1023"}},
		{"udp_port", []string{"1024", "65535"}, []string{"443", "1023"}},
	}
	for _, c := range cases {
		k, ok := Find(c.key)
		if !ok {
			t.Fatalf("no key %s", c.key)
		}
		for _, v := range c.ok {
			if err := k.Check(v); err != nil {
				t.Errorf("%s=%q is refused: %v", c.key, v, err)
			}
		}
		for _, v := range c.refus {
			if k.Check(v) == nil {
				t.Errorf("%s=%q is taken", c.key, v)
			}
		}
	}
}

// Every key has a group, a scope and a kind; plans, roles, link lifetime and blocked destinations are global, the
// port, the protocol and DNS per node (#124).
func TestEveryKeyHasItsGroupAndScope(t *testing.T) {
	seen := map[string]bool{}
	for _, k := range Keys {
		if seen[k.Name] {
			t.Errorf("%s twice", k.Name)
		}
		seen[k.Name] = true
		if k.Group != v1.GroupAtOnce && k.Group != v1.GroupConfirm {
			t.Errorf("%s: group %d", k.Name, k.Group)
		}
		if k.Scope != ScopeGlobal && k.Scope != ScopeNode {
			t.Errorf("%s: scope %q", k.Name, k.Scope)
		}
		if k.Default != "" && k.Check(k.Default) != nil {
			t.Errorf("%s: its default %q is refused", k.Name, k.Default)
		}
	}
	for name, scope := range map[string]string{"link_hours": ScopeGlobal, "user_ending_days": ScopeGlobal, "user_volume_percent": ScopeGlobal, "renew_remaining": ScopeGlobal, "countries": ScopeGlobal, "blocked_addresses": ScopeGlobal,
		"protocol": ScopeNode, "udp_port": ScopeNode, "dns_server": ScopeNode, "name_lists": ScopeNode} {
		if k, _ := Find(name); k.Scope != scope {
			t.Errorf("%s: scope %s, want %s", name, k.Scope, scope)
		}
	}
	for _, name := range []string{"server_address", "protocol", "udp_port", "tcp_port", "routing", "client_dns", "vpn_network",
		"port_share", "data_ciphers", "keepalive", "verb", "tcp_mss", "link_port", "link_cert"} {
		// OpenVPN restarts only for what server.conf holds.
		restart := name != "server_address" && name != "tcp_mss" && name != "link_port" && name != "link_cert"
		if k, _ := Find(name); k.Group != v1.GroupConfirm || k.Restart != restart {
			t.Errorf("%s: group %d, restart %v; want 3, restart %v", name, k.Group, k.Restart, restart)
		}
	}
}

// config check of a file says each key it refuses, once, in the order of the file; a key it does not know is not
// its to judge.
func TestACheckOfAFileNamesTheKeysItRefuses(t *testing.T) {
	in := "# a comment\n\nLINK_HOURS=99\nUNKNOWN=1\nDNS_TLS=maybe\nLINK_HOURS=12\nTCP_MSS=9\nDOWNLOAD_SSH_PORT=22\n"
	var out, errOut bytes.Buffer
	if rc := Run([]string{"check", "--file", "-"}, strings.NewReader(in), &out, &errOut); rc != 1 {
		t.Fatalf("rc %d, %s", rc, errOut.String())
	}
	// The last LINK_HOURS counts, as in load_config.
	if out.String() != "DNS_TLS\nTCP_MSS\n" {
		t.Errorf("refused %q", out.String())
	}
	out.Reset()
	if rc := Run([]string{"check", "--file", "-"}, strings.NewReader("LINK_HOURS=24\n"), &out, &errOut); rc != 0 || out.Len() != 0 {
		t.Errorf("a good file: %d %q", rc, out.String())
	}
	if rc := Run([]string{"check", "--key", "link_hours", "--value", "73"}, nil, &out, &errOut); rc != 1 {
		t.Errorf("a value out of range: %d", rc)
	}
	if rc := Run([]string{"check", "--key", "LINK_HOURS", "--value", "72"}, nil, &out, &errOut); rc != 0 {
		t.Errorf("a good value by the file's name: %d", rc)
	}
	if rc := Run([]string{"check", "--key", "nothing", "--value", "1"}, nil, &out, &errOut); rc != 2 {
		t.Errorf("no such key: %d", rc)
	}
	if rc := Run([]string{"check", "--key", "link_hours"}, nil, &out, &errOut); rc != 2 {
		t.Errorf("no value: %d", rc)
	}
}

func TestAFileTheCheckCannotJudgeIsNeverJudgedGood(t *testing.T) {
	// 1 says some keys are refused, and names them; a file that cannot be read or is too large is 2, so a reader
	// that takes 1 with no key for "nothing refused" never takes an unjudged file for a good one.
	var out, errOut bytes.Buffer
	big := "LINK_HOURS=24\n" + strings.Repeat("#", MaxFile)
	if rc := Run([]string{"check", "--file", "-"}, strings.NewReader(big), &out, &errOut); rc != 2 || out.Len() != 0 {
		t.Errorf("a file over MaxFile: %d, %q", rc, out.String())
	}
	out.Reset()
	if rc := Run([]string{"check", "--file", filepath.Join(t.TempDir(), "none")}, nil, &out, &errOut); rc != 2 || out.Len() != 0 {
		t.Errorf("a missing file: %d, %q", rc, out.String())
	}
}

func write(t *testing.T, dir, name, text string) string {
	t.Helper()
	path := filepath.Join(dir, name)
	if err := os.WriteFile(path, []byte(text), 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

const serverConf = `port 1543
proto udp4
dev tun
server 10.8.0.0 255.255.255.0
push "redirect-gateway def1 bypass-dhcp"
push "dhcp-option DNS 1.1.1.1"
push "dhcp-option DNS 9.9.9.9"
keepalive 10 60
data-ciphers AES-256-GCM:CHACHA20-POLY1305
verb 3
`

// settings.get reads the files as the menu does: a value refused is its default, the old names of Iran are read as
// the new ones, and an address that is an IP is told a DNS name is better.
func TestGetReadsTheFilesAsTheMenuDoes(t *testing.T) {
	dir := t.TempDir()
	f := Files{
		Config:     write(t, dir, "config", "LINK_HOURS=99\nBLOCK_IRAN=yes\nIRAN_DIRECT=no-android\nDNS_UPSTREAM=1.1.1.1 9.9.9.9\nNAMES_BLOCK=a.com b.com\n"),
		Address:    write(t, dir, "domain", "203.0.113.10\n"),
		ServerConf: write(t, dir, "server.conf", serverConf),
		Endpoints:  write(t, dir, "endpoints", "2 relay relay.example.com 443 tcp\n1 direct vpn.example.com 1543 udp\nbad row\n"),
	}
	got, err := Get(f)
	if err != nil {
		t.Fatal(err)
	}
	values := map[string]v1.Setting{}
	for _, s := range got.Settings {
		values[s.Key] = s
	}
	for key, want := range map[string]string{"link_hours": "24", "user_ending_days": "3", "user_volume_percent": "90", "renew_remaining": "fresh", "country_direct": "no-android", "protocol": "udp", "udp_port": "1543",
		"tcp_port": "", "routing": "full", "vpn_network": "10.8.0.0", "keepalive": "10 60", "verb": "3", "server_address": "203.0.113.10",
		"download_ssh_port": "22", "tcp_mss": "1330", "dns_server": "no", "port_share": "no"} {
		if values[key].Value != want {
			t.Errorf("%s = %q, want %q", key, values[key].Value, want)
		}
	}
	for key, want := range map[string][]string{"countries": {"ir"}, "dns_upstream": {"1.1.1.1", "9.9.9.9"},
		"client_dns": {"1.1.1.1", "9.9.9.9"}, "names_block": {"a.com", "b.com"}, "blocked_addresses": {}} {
		if !slices.Equal(values[key].Values, want) {
			t.Errorf("%s = %q, want %q", key, values[key].Values, want)
		}
	}
	if values["server_address"].Hint == "" {
		t.Error("an IP address is not told a DNS name is better")
	}
	if _, hidden := values["share_id_in_profile"]; hidden {
		t.Error("a hidden key is shown")
	}
	if !slices.Equal(got.Endpoints, []string{"vpn.example.com 1543 udp", "relay.example.com 443 tcp"}) {
		t.Errorf("endpoints %q", got.Endpoints)
	}
	if lh := values["link_hours"]; lh.Min == nil || *lh.Min != 1 || *lh.Max != 72 || lh.Group != v1.GroupAtOnce || lh.Scope != ScopeGlobal {
		t.Errorf("link_hours: %+v", lh)
	}
}

// port_share is yes only for the line this tool writes: one handing the port to another program is not its to turn off.
func TestPortShareIsThisToolsLine(t *testing.T) {
	const both = "local * 1543 udp\nlocal * 443 tcp\n"
	for conf, want := range map[string]string{
		both: "no",
		both + "port-share 127.0.0.1 1500 /run/darban-port-share\n":  "yes",
		both + "port-share 127.0.0.1 8443\n":                         "no",
		both + "#port-share 127.0.0.1 1500 /run/darban-port-share\n": "no",
	} {
		if got := Server(conf)["port_share"]; got != want {
			t.Errorf("%q: %q, want %q", conf, got, want)
		}
	}
}

func TestListenersOfTheThreeForms(t *testing.T) {
	for conf, want := range map[string][3]any{
		"port 1543\nproto udp4\n":                  {"udp", 1543, 0},
		"port 443\nproto tcp4-server\n":            {"tcp", 0, 443},
		"local * 1543 udp\nlocal * 443 tcp\n":      {"both", 1543, 443},
		"port 1543\nproto udp\n":                   {"", 0, 0},
		"local * 1543 udp\nlocal * 1544 udp\n":     {"", 0, 0},
		"port 1543\nproto udp4\nlocal * 443 tcp\n": {"", 0, 0},
		"port 99999\nproto udp4\n":                 {"", 0, 0},
	} {
		mode, udp, tcp, _ := Listeners(conf)
		if mode != want[0] || udp != want[1] || tcp != want[2] {
			t.Errorf("%q: %s %d %d, want %v", conf, mode, udp, tcp, want)
		}
	}
}

func TestNameListsSayTheirSizeAndRefresh(t *testing.T) {
	dir := t.TempDir()
	write(t, dir, "names-ads.info", "date 2026-12-01\nnames 1234\n")
	config := write(t, dir, "config", "NAMES_ALLOW=a.com b.com c.com\n")
	got, err := NameLists(dir, config)
	if err != nil {
		t.Fatal(err)
	}
	by := map[string]v1.NameList{}
	for _, l := range got.Lists {
		by[l.ID] = l
	}
	if l := by["ads"]; l.Size != 1234 || l.Refreshed == 0 || l.Kind != ListDownloaded {
		t.Errorf("ads: %+v", l)
	}
	if l := by["abroad"]; l.Size != 0 || l.Refreshed != 0 {
		t.Errorf("a list never downloaded: %+v", l)
	}
	if l := by["names_allow"]; l.Size != 3 || l.Kind != ListOwn {
		t.Errorf("the own allowed names: %+v", l)
	}
	if len(got.Lists) != 5 {
		t.Errorf("%d lists", len(got.Lists))
	}
}
