#!/usr/bin/env bash
# Diagnostics.
# A part of bin/darban, which sources it after lib/darban/paths.sh and lib/darban/config.sh.

check() {
    # check <ok|bad|warn|info> <text>: one line of the diagnostics checklist.
    local symbol=$S_INFO color=''
    case $1 in
        ok) symbol=$S_OK color=$C_GREEN HEALTH_OK=$((HEALTH_OK + 1)) ;;
        bad) symbol=$S_BAD color=$C_RED HEALTH_BAD=$((HEALTH_BAD + 1)) ;;
        warn) symbol=$S_WARN color=$C_YELLOW HEALTH_WARN=$((HEALTH_WARN + 1)) ;;
    esac
    if [[ $1 == bad || $1 == warn ]]; then HEALTH_PROBLEMS+=("$(printf '  %s%s%s %s' "$color" "$symbol" "$C_RESET" "$(with_action "$2")")"); fi
    printf '  %s%s%s %s\n' "$color" "$symbol" "$C_RESET" "$(with_action "$2")" || true
    # The same line as a record, for darban status --json: its group, its level and its text.
    { record check "$HEALTH_GROUP" "$1" "${2//[$'\t\n']/ }"; } 2>/dev/null || true
}
group() { HEALTH_GROUP=$1; printf '\n %s%s%s\n' "$C_GROUP" "$1" "$C_RESET" || true; }
server_ca_file() {
    # The file "ca" of server.conf names, from the server's folder when the path is relative.
    local file
    file=$(darban_conf_single ca 2>/dev/null) || return 1
    [[ $file == /* ]] || file=$DARBAN_SERVER_DIR/$file
    printf '%s\n' "$file"
}
server_ca_health() {
    # MZX-R-11: the CA file of server.conf may hold several CA certificates, as OpenVPN allows; this tool's CA must be
    # one of them, or the clients it makes cannot connect. Lists each CA, with its ID (ca_id).
    local file rows rc=0 id until name kind
    if ! file=$(server_ca_file); then
        check bad "server.conf names no CA file (one 'ca' line), so OpenVPN cannot check its clients"
        return 0
    fi
    rows=$("$DARBAN_CORE" ca check --server "$file" --tool "$DARBAN_PKI/ca.crt" 2>&1) || rc=$?
    while IFS=$'\t' read -r _ id until name kind; do
        [[ $id =~ ^[0-9a-f]{64}$ ]] || continue
        if [[ $kind == tool ]]; then kind="this tool's CA"; else kind='another CA'; fi
        check info "CA in $(safe_text "$file"): $(safe_text "$name"), $kind, ID ${id:0:16}${S_ELL}, until $(date -u -d "@$until" +%F 2>/dev/null || echo '?')"
    done <<<"$rows"
    if (( rc != 0 )); then
        check bad "The CA file of server.conf cannot be used with this tool's CA, so the clients it makes cannot connect: $(safe_text "$(grep -m1 '^ERROR: ' <<<"$rows" | sed 's/^ERROR: //')")"
    fi
}
server_ca_crl_health() {
    # OpenVPN knows which clients of a CA are revoked only from a CRL of that CA in the CRL file. This tool keeps such
    # a CRL when it publishes its own, and makes none for another CA.
    local file rows id has name
    file=$(server_ca_file) || return 0
    rows=$("$DARBAN_CORE" cert crl-cas --file "$DARBAN_CRL" --ca "$DARBAN_PKI/ca.crt" --server "$file" 2>/dev/null) || return 0
    while IFS=$'\t' read -r _ id has name; do
        [[ $has == no ]] || continue
        check warn "$DARBAN_CRL has no CRL of another CA that server.conf trusts, $(safe_text "$name") (ID ${id:0:16}${S_ELL}), so OpenVPN does not know which of its clients are revoked $S_ARROW add the CRL of that CA to the end of the file"
    done <<<"$rows"
}
openvpn_reads() {
    # openvpn_reads <file>: OpenVPN reads the CRL at start as root, and again, after a change, as the user server.conf
    # names; its connection script always runs as that user. Without a user it stays root, which reads anything.
    local user
    user=$(darban_conf_single user 2>/dev/null) || return 0
    [[ $user != root ]] || return 0
    # Without its account nothing can be asked, and openvpn_user_health says so.
    if [[ $user == "$DARBAN_OPENVPN_NAME" ]] && ! darban_openvpn_account_there; then return 0; fi
    runuser -u "$user" -- test -r "$1" 2>/dev/null
}
openvpn_user_health() {
    # The user OpenVPN runs as, the one server.conf names. A server set up by this version has one of its own; one from
    # before it keeps nobody.
    local user pid now
    user=$(darban_conf_single user 2>/dev/null) || user=root
    if [[ $user == "$DARBAN_OPENVPN_NAME" ]] && ! darban_openvpn_account_there; then
        check bad "The account $DARBAN_OPENVPN_NAME, which server.conf runs OpenVPN as, is missing, so OpenVPN will not start again $S_ARROW $(events_turn_on)"
        return 0
    fi
    if pid=$(openvpn_pid) && now=$(darban_process_user "$pid") && [[ -n $now && $now != "$user" ]]; then
        check warn "OpenVPN runs as $(safe_text "$now") until it restarts, not as $(safe_text "$user"), the user server.conf names $S_ARROW sudo systemctl restart $DARBAN_UNIT"
    elif [[ $user == nobody ]]; then
        check info 'OpenVPN runs as nobody, a user other programs may run as too. A new install gives it a user of its own'
    elif [[ $user == "$DARBAN_OPENVPN_NAME" ]] && ! darban_openvpn_account_ours; then
        check warn "The account $DARBAN_OPENVPN_NAME, which OpenVPN runs as, was changed: it should be a system user with no home, no login shell and a group of its own $S_ARROW getent passwd $DARBAN_OPENVPN_NAME"
    elif [[ $user == "$DARBAN_OPENVPN_NAME" ]]; then
        check ok "OpenVPN runs as a user of its own, $DARBAN_OPENVPN_NAME"
    fi
}
link_service_health() {
    # Only while a link is open does the service run; then its HTTPS answer is checked, not only its files.
    # HEALTH_LINKS says the same in one word, for act_status_records.
    local port want
    HEALTH_LINKS=idle
    if ! systemctl is-active --quiet darban-links.service 2>/dev/null; then
        check info 'No link is open, so the link service is not running'
        return 0
    fi
    HEALTH_LINKS=failing
    port=$(awk -F= '$1 == "LINK_PORT" {print $2; exit}' "$LINK_ENV" 2>/dev/null)
    if ! cert_key_matches "$LINK_CERT" "$LINK_KEY"; then
        check bad "The link certificate and its key do not belong together, so a link may not open $S_ARROW Settings $S_CRUMB 5"
        return 0
    fi
    want=$(cert_fingerprint "$LINK_CERT")
    if [[ -n $want && $(served_link_cert_fingerprint) == "$want" ]]; then
        HEALTH_LINKS=running
        check ok "The link service answers over HTTPS${port:+ on TCP $port} with the link certificate"
    else
        check bad "The link service does not answer over HTTPS with the link certificate, so open links may not open $S_ARROW sudo systemctl restart darban-links.service"
    fi
}
link_access_wrong() {
    # link_access_wrong <path> <mode> <user:group>...: 0, with the path printed, when it is there and is not one of them.
    local path=$1 mode=$2 owner
    shift 2
    [[ -e $path || -L $path ]] || return 1
    for owner; do if darban_link_is "$path" "$owner" "$mode"; then return 1; fi; done
    # A link that ended while this looked is no fault.
    [[ -e $path || -L $path ]] || return 1
    printf '%s\n' "$path"
}
link_access_faults() {
    # What the link service must read, or must not, whose owner, group or mode is another: one path a line.
    local ours=root:$DARBAN_LINK_NAME file id
    link_access_wrong "$CONFIG_DIR" 711 root:root || true
    link_access_wrong "$LINK_PAIRS" 750 "$ours" || true
    if id=$(link_pair_current); then
        link_access_wrong "$LINK_PAIRS/pairs" 750 "$ours" || true
        link_access_wrong "$LINK_PAIRS/pairs/$id" 750 "$ours" || true
        for file in fullchain.pem privkey.pem; do link_access_wrong "$LINK_PAIRS/pairs/$id/$file" 640 "$ours" || true; done
    fi
    link_access_wrong "$LINK_DIR" 2770 "$ours" || true
    link_access_wrong "$LINK_DIR/.lock" 660 "$ours" "$DARBAN_LINK_NAME:$DARBAN_LINK_NAME" || true
    for file in "$LINK_DIR"/*.meta "$LINK_DIR"/*.ovpn "$LINK_DIR"/*.tmp "$LINK_DIR"/*.url "$LINK_DIR/.serving" "$LINK_DIR/.reloadable"; do
        link_access_wrong "$file" 640 "$ours" "$DARBAN_LINK_NAME:$DARBAN_LINK_NAME" || true
    done
    link_access_wrong "$LINK_URL_DIR" 700 root:root || true
    for file in "$LINK_URL_DIR"/*.url; do link_access_wrong "$file" 600 root:root || true; done
    if port_share_on; then link_access_wrong "$PORT_SHARE_DIR" 2750 "$(darban_conf_single user 2>/dev/null || echo root):$DARBAN_LINK_NAME" || true; fi
}
link_access_health() {
    # The link service has a user of its own: that user, and the owner, the group and the mode of each thing it reads and
    # of the addresses of the links, which it must not.
    local faults count
    if ! darban_link_account_ours; then
        check bad "The account $DARBAN_LINK_NAME, which the link service runs as, is missing or was changed, so links do not open $S_ARROW sudo bash -c 'curl -fsSL https://github.com/$DARBAN_REPO/releases/download/v$DARBAN_VERSION/get.sh | bash -s -- --version v$DARBAN_VERSION'"
        return 0
    fi
    faults=$(link_access_faults)
    if [[ -z $faults ]]; then
        check ok "The link service has a user of its own, $DARBAN_LINK_NAME, and reads only the links and their certificate"
        return 0
    fi
    count=$(grep -c . <<<"$faults")
    if (( count == 1 )); then count=''; else count=" (and $(( count - 1 )) more)"; fi
    check bad "The owner, the group or the mode of $(safe_text "$(head -n 1 <<<"$faults")")$count is wrong, so links may not open, or others may read them $S_ARROW sudo darban links-setup"
}
check_expiry() {
    # check_expiry <label> <epoch>
    if (( $2 <= $(date -u +%s) )); then check bad "$1 EXPIRED on $(date -u -d "@$2" +%Y-%m-%d)"
    elif (( $(days_until "$2") <= EXPIRY_WARN_DAYS )); then check warn "$1 valid until $(describe_expiry "$2") $S_ARROW renew soon (not automated)"
    else check ok "$1 valid until $(describe_expiry "$2")"; fi
}
network_rules_health() {
    # What the kernel runs now is checked, not what a file says: a flushed chain or an old network must not pass.
    local net nat=$CONFIG_DIR/nat.nft fix reinstall live_iface route_iface mss
    if ! nft list table ip darban >/dev/null 2>&1; then
        if [[ -f $nat ]]; then
            check bad "The NAT rules of this tool are not loaded $S_ARROW sudo systemctl restart darban-nat.service"
        else
            check info 'NAT table of this tool not found; NAT may be managed elsewhere'
        fi
        return 0
    fi
    # The rules run now, but the file that loads them at boot is gone.
    if [[ ! -f $nat ]] && [[ -e /etc/systemd/system/darban-nat.service ]]; then
        check warn "The NAT rules run now, but $nat is gone, so after a reboot clients have no internet through the VPN $S_ARROW sudo bash -c 'curl -fsSL https://github.com/$DARBAN_REPO/releases/download/v$DARBAN_VERSION/get.sh | bash -s -- --version v$DARBAN_VERSION'"
    fi
    net=$(darban_conf_net)
    if ! valid_ipv4 "${net:-}"; then
        check info 'NAT table present; the VPN network in server.conf is not a single /24, so it was not compared'
        return 0
    fi
    # A file that is already right only needs loading; otherwise the installer writes it again.
    reinstall="sudo bash -c 'curl -fsSL https://github.com/$DARBAN_REPO/releases/download/v$DARBAN_VERSION/get.sh | bash -s -- --version v$DARBAN_VERSION'"
    if [[ -f $nat ]] && grep -Fq "ip saddr $net/24 ip daddr 169.254.0.0/16 drop" "$nat" && grep -Fq "ip saddr $net/24 oifname" "$nat"; then
        fix='sudo systemctl restart darban-nat.service'
    else
        fix=$reinstall
    fi
    if ! darban_live_nat_ok "$net"; then
        check bad "NAT does not match the VPN network $net/24 of server.conf, so clients cannot reach the internet through the VPN $S_ARROW $fix"
    else
        # The rule can be right for the network and still send traffic out through the wrong interface.
        live_iface=$(nft list chain ip darban postrouting 2>/dev/null | grep -F "ip saddr $net/24 oifname " | darban_nat_iface)
        route_iface=$(darban_default_iface)
        if [[ -n $live_iface ]] && ! ip link show dev "$live_iface" >/dev/null 2>&1; then
            check bad "NAT sends VPN traffic out through $(safe_text "$live_iface"), which this server no longer has, so clients cannot reach the internet through the VPN $S_ARROW $reinstall"
        elif [[ $live_iface =~ ^[A-Za-z0-9_.@-]+$ && $route_iface =~ ^[A-Za-z0-9_.@-]+$ && $live_iface != "$route_iface" ]]; then
            check warn "NAT sends VPN traffic out through $(safe_text "$live_iface"), but the default route uses $(safe_text "$route_iface"). If that is not on purpose $S_ARROW sudo sed -i 's/oifname \"$live_iface\"/oifname \"$route_iface\"/' $nat && sudo systemctl restart darban-nat.service"
        else
            check ok "NAT for the VPN network $net/24 present"
        fi
    fi
    # With client-to-client, OpenVPN passes traffic between clients itself, so it never reaches these rules.
    if awk '$1 == "client-to-client" {found = 1} END {exit !found}' "$DARBAN_SERVER_CONF" 2>/dev/null; then
        check bad "VPN clients reach each other: server.conf has client-to-client, so OpenVPN passes their traffic itself, past the firewall $S_ARROW remove that line, then: sudo systemctl restart openvpn-server@server"
    elif darban_live_isolation_ok "$net"; then
        check ok 'VPN clients are kept apart, and away from the cloud metadata service'
    else
        check bad "VPN clients may reach each other, or the cloud metadata service $S_ARROW $fix"
    fi
    mss=$(darban_mss)
    if darban_live_mss_ok "$net"; then
        check ok "TCP MSS for VPN traffic is limited to $mss in both directions"
    else
        check warn "The TCP MSS rule for VPN traffic is missing or different from the configured $mss; on some networks websites may not load $S_ARROW $reinstall"
    fi
    blocked_health "$net"
    dns_server_health "$net"
}
conntrack_drops() {
    # The kernel's count of connections it dropped since boot, summed over CPUs. The column is found by the name
    # "drop" in the header line, because the order of columns differs between kernels; 0 when the file, the header
    # or the column is missing.
    local total=0 col=-1 i first=1 h
    while read -r -a h; do
        if (( first )); then
            first=0
            for i in "${!h[@]}"; do [[ ${h[i]} == drop ]] && col=$i; done
            (( col >= 0 )) || break
            continue
        fi
        [[ ${h[col]:-} =~ ^[0-9a-fA-F]+$ ]] && total=$((total + 16#${h[col]}))
    done < <(cat "$CONNTRACK_STAT" 2>/dev/null)
    echo "$total"
}
conntrack_health() {
    # NAT keeps one entry per connection in the kernel's tracking table. When it is full, the kernel drops new
    # connections and logs only a line in the kernel log, so nothing tells the owner. The size is the kernel's own;
    # this tool does not change it. 80% is early enough to act before users notice; at 95% drops are about to start.
    # The drop counter is how the tool knows they have started.
    local count max pct dropped
    count=$(cat "$CONNTRACK_DIR/nf_conntrack_count" 2>/dev/null) || count=''
    max=$(cat "$CONNTRACK_DIR/nf_conntrack_max" 2>/dev/null) || max=''
    if [[ ! $count =~ ^[0-9]+$ || ! $max =~ ^[0-9]+$ ]] || (( max == 0 )); then
        check info 'Connection tracking table: not available (the kernel module is not loaded yet)'
        return 0
    fi
    pct=$((count * 100 / max))
    if (( pct >= 95 )); then
        dropped=$(conntrack_drops)
        # A count of drops is since boot, so it says that users could not open sites, at those times, not that they cannot now.
        # With none counted, the table is only about to fill: nobody is turned away yet.
        if (( dropped > 0 )); then dropped="the kernel has dropped $dropped new connections since boot, so VPN users could not open sites at those times"
        else dropped='new connections are about to be dropped, and once they are, VPN users cannot open sites'; fi
        check bad "Connection tracking table is $pct% full ($count of $max): $dropped $S_ARROW find what floods it (a client with a runaway app, or a scan) and disconnect it; or raise the limit: sudo sysctl -w net.netfilter.nf_conntrack_max=<number>"
    elif (( pct >= 80 )); then
        check warn "Connection tracking table is $pct% full ($count of $max): when it is full, new connections are dropped $S_ARROW look for a client that opens too many connections, or fewer clients per server"
    else
        check ok "Connection tracking table: $count of $max entries ($pct%)"
    fi
}
act_health() {
    local version state enabled dco port proto listeners='' e crl_err host resolved next last value issue exports pending rows mine
    if [[ -n $SERVER_PROBLEM ]]; then
        group 'Server'
        check bad "$SERVER_PROBLEM"
        # The checks below report what they cannot read, so raw errors from missing files add nothing.
        exec 2>/dev/null
    fi
    group 'OpenVPN'
    version=$(engine_version_line || true)
    if [[ -n $version ]]; then check info "$version"; else check warn 'openvpn binary not found in PATH'; fi
    state=$(systemctl is-active "$DARBAN_UNIT" 2>/dev/null || true)
    enabled=$(systemctl is-enabled "$DARBAN_UNIT" 2>/dev/null || true)
    if [[ $state == active ]]; then HEALTH_ENGINE=yes; else HEALTH_ENGINE=no; fi
    if [[ $state == active ]]; then check ok "Service active (start at boot: ${enabled:-unknown})"; else check bad "Service ${state:-unknown} ($DARBAN_UNIT)"; fi
    openvpn_user_health
    if listeners=$(server_listeners); then
        while read -r proto port; do
            if openvpn_listening "$proto" "$port" "$(openvpn_pid 2>/dev/null || true)"; then
                check ok "Listening on ${proto^^} $port"
            elif port_listening "$proto" "$port"; then
                check bad "$(safe_text "$(port_owner "$proto" "$port")") holds ${proto^^} $port, so OpenVPN cannot listen there $S_ARROW stop it, or choose another port: Settings $S_CRUMB 2"
            else
                check bad "Nothing listening on ${proto^^} $port"
            fi
            if [[ $proto == tcp && -n $LINK_PORT && $port == "$LINK_PORT" ]]; then
                check bad "The OpenVPN TCP port $port is also the link port, so links cannot open $S_ARROW Settings $S_CRUMB 4"
            fi
        done <<<"$listeners"
        if [[ $(server_mode) == both ]] && ! openvpn_at_least "$OPENVPN_BOTH_MIN"; then
            check bad "UDP and TCP together need OpenVPN $OPENVPN_BOTH_MIN or newer; this server has ${version:-an unknown version} $S_ARROW sudo apt install --only-upgrade openvpn"
        fi
        port_share_health
    else
        listeners=''
        check bad "server.conf has no listener form this tool knows: one 'port' with 'proto udp4' or 'proto tcp4-server', or the two 'local' lines of both"
    fi
    if [[ -d /sys/module/ovpn ]]; then dco=ovpn; elif [[ -d /sys/module/ovpn_dco_v2 ]]; then dco=ovpn_dco_v2; else dco=''; fi
    check info "DCO kernel module: ${dco:-not loaded}"
    if server_tls_ok; then check ok 'tls-crypt key matches what profiles embed'; else check bad "server.conf tls-crypt does not use $TLS_KEY"; fi
    if value=$(server_data_ciphers); then check info "Data ciphers: $value"; else check bad 'data-ciphers is repeated or malformed'; fi
    if engine_sessions_available; then check ok 'Management interface: single-client disconnect available'; else check info 'Management interface: not configured (revocation offers a full restart instead)'; fi
    if engine_sessions_available && engine_sessions_open_to_all; then
        check warn "Management interface: a TCP port on localhost, which any local user can send commands to $S_ARROW in server.conf use: management /run/openvpn-server/darban.sock unix"
    fi

    group 'Certificates'
    if e=$(cert_end_epoch "$DARBAN_PKI/ca.crt"); then check_expiry 'CA certificate' "$e"; else check bad 'CA certificate unreadable'; fi
    server_ca_health
    if e=$(darban_server_cert_end_epoch); then
        check_expiry 'Server certificate' "$e"
    else
        check bad 'Server certificate unreadable'
    fi
    # Which program got the links' Let's Encrypt certificate, and how it renews.
    if value=$(link_cert_client); then check info "Link certificate from Let's Encrypt by $value; $(link_cert_renewal_text)"; fi

    group 'Revocation (CRL)'
    # What OpenVPN does with a broken CRL depends on when it breaks: gone at start, OpenVPN does not start; gone
    # while it runs, it keeps the last list it read; expired, or unreadable once it changed, every connection is
    # refused. So each of these is red, and none is called harmless.
    if ! darban_crl_configured; then
        check bad "server.conf has no single 'crl-verify $DARBAN_CRL'"
    elif [[ ! -e $DARBAN_CRL ]]; then
        check bad "The CRL file $DARBAN_CRL is missing. OpenVPN does not start without it, and a running one keeps the last list it read $S_ARROW Maintenance $S_CRUMB 2"
    elif crl_err=$(C_RED='' C_RESET='' darban_verify_crl "$DARBAN_CRL" 2>&1) && e=$(darban_crl_expiry_epoch "$DARBAN_CRL"); then
        if (( e - $(date -u +%s) < 7 * 86400 )); then
            check warn "Published CRL valid and complete, but its next update is due $(describe_expiry "$e"). Once it passes, every connection is refused $S_ARROW Maintenance $S_CRUMB 2"
        else
            check ok "Published CRL valid and complete; next update $(describe_expiry "$e")"
        fi
    else
        check bad "Published CRL problem: ${crl_err##*ERROR: } $S_ARROW Maintenance $S_CRUMB 2"
    fi
    server_ca_crl_health
    if [[ -e $DARBAN_CRL ]] && ! openvpn_reads "$DARBAN_CRL"; then
        check bad "OpenVPN runs as $(darban_conf_single user 2>/dev/null) and cannot read the CRL. When the file changes, every connection may be refused, or the last list it read stays in use $S_ARROW sudo chmod 644 $DARBAN_CRL"
    fi
    if [[ -e $DARBAN_DENIED ]] && engine_deny_ready && ! openvpn_reads "$DARBAN_DENIED"; then
        check bad "OpenVPN runs as $(darban_conf_single user 2>/dev/null) and cannot read the list of the profiles it refuses, so a user who is suspended, whose time is up or whose volume is used up can connect $S_ARROW sudo chmod 644 $DARBAN_DENIED"
    fi
    pending=$(revocation_pending_names 2>/dev/null | join_lines) || pending=''
    if [[ -n $pending ]]; then check bad "Revoked but NOT blocked yet: $(safe_text "$pending") $S_ARROW Maintenance $S_CRUMB 2"; fi
    rows=$(share_rows 2>/dev/null) || rows=''
    pending=$(share_names revoked "$rows" | join_lines) || pending=''
    if [[ -n $pending ]]; then check bad "Revocation unfinished, link or profile still on server: $(safe_text "$pending") $S_ARROW Maintenance $S_CRUMB 2"; fi
    pending=$(share_names unknown "$rows" | join_lines) || pending=''
    if [[ -n $pending ]]; then check warn "Link or file with a certificate this tool cannot identify: $(safe_text "$pending") $S_ARROW Links and files (menu 6)"; fi
    if systemctl is-active --quiet darban-crl.timer 2>/dev/null; then
        next=$(systemctl show -p NextElapseUSecRealtime --value darban-crl.timer 2>/dev/null || true)
        check ok "Daily renewal timer active${next:+; next run $next}"
    else
        check bad 'Daily renewal timer (darban-crl.timer) is not active'
    fi
    last=$(systemctl show -p Result --value darban-crl.service 2>/dev/null || true)
    if systemctl is-failed --quiet darban-crl.service 2>/dev/null; then
        check bad "Last renewal run FAILED $S_ARROW journalctl -u darban-crl.service"
    else
        check info "Last renewal run: ${last:-unknown}"
    fi

    group 'Network (read-only)'
    value=$(sysctl -n net.ipv4.ip_forward 2>/dev/null || true)
    case $value in
        1) check ok 'IPv4 forwarding enabled' ;;
        0) check bad 'IPv4 forwarding disabled: VPN clients have no internet access' ;;
        *) check info 'IPv4 forwarding: unknown' ;;
    esac
    # ufw can be turned on long after the setup, and then it quietly blocks the VPN.
    if [[ -n $listeners ]] && command -v ufw >/dev/null && value=$(ufw status 2>/dev/null) && [[ $value == *'Status: active'* ]]; then
        # Only an ALLOW rule counts: a DENY rule for the same port, or tun0 named in another rule, is not one. Each
        # listener needs its own, with its own protocol.
        issue=''
        while read -r proto port; do
            if ! ufw_allows "$proto" "$port" "$value"; then
                check bad "ufw is active and blocks ${proto^^} $port $S_ARROW sudo ufw allow $port/$proto"
                issue=1
            fi
        done <<<"$listeners"
        if [[ -n $issue ]]; then
            :
        elif ! grep -Eq '[[:space:]]ALLOW FWD[[:space:]].*[[:space:]]on tun0([[:space:]]|$)' <<<"$value"; then
            check bad "ufw is active and blocks forwarding from the VPN $S_ARROW sudo ufw route allow in on tun0 out on $(ip -4 route show default 2>/dev/null | awk '{for (i=1; i<NF; i++) if ($i=="dev") {print $(i+1); exit}}')"
        else
            check ok 'ufw allows the VPN'
        fi
    fi
    network_rules_health
    conntrack_health

    group 'Temporary links'
    link_service_health
    link_access_health

    group 'Connection events'
    events_health
    ledger_health
    eventlog_health
    limits_health

    group 'Backup of the CA'
    backup_health

    group 'Programs'
    access_health

    group 'Profiles & downloads'
    host=$(domain)
    if valid_domain "$host"; then
        resolved=$(getent ahostsv4 "$host" 2>/dev/null | awk 'NR==1 {print $1}' || true)
        if [[ -z $resolved ]]; then
            check warn "Server address $host does not resolve to IPv4"
        elif mine=$(address_elsewhere "$host"); then
            # As after a restore from another server: profiles made now would connect to that one.
            check warn "Server address $host $S_ARROW $resolved is not this server, which is $mine $S_ARROW Settings $S_CRUMB 1, then share each client again"
        else
            check ok "Server address $host $S_ARROW $resolved"
        fi
    else
        check bad "Server address not set $S_ARROW Settings $S_CRUMB 1"
    fi
    if [[ -n $DOWNLOAD_SSH_HOST ]]; then check ok "Download endpoint $DOWNLOAD_SSH_USER@$DOWNLOAD_SSH_HOST:$DOWNLOAD_SSH_PORT"; fi
    home_copy_health
    for issue in "${CONFIG_ISSUES[@]}"; do check warn "$issue"; done
    exports=$(find "$OUT_DIR" -maxdepth 1 -type f -name '*.ovpn' 2>/dev/null | wc -l)
    if (( exports > 0 )); then
        check info "$exports profile(s) kept on the server; each is deleted when its time is up or its client connects $S_ARROW menu 6"
        # Without the timer, a file whose time is up waits for the five-minute check.
        if [[ -e $UNIT_DIR/darban-expire.service ]] && compgen -G "$OUT_DIR/*.share" >/dev/null \
            && ! systemctl is-active --quiet darban-expire.timer 2>/dev/null; then
            check warn "The timer that deletes a kept file at its time is not set, so the five-minute check deletes it, up to five minutes late $S_ARROW sudo systemctl start darban-sweep.service"
        fi
    else
        check ok 'No profiles left on the server'
    fi
    # The exit status tells a script or a monitor the same thing the checklist tells a person.
    (( HEALTH_BAD == 0 ))
}
act_status_records() {
    # act_status_records: the diagnostics of act_health as records, check <group> <level> <text>, and the VPN network:
    # network <A.B.C.0/24> <clients connected now, or - when the server cannot say>. Its text goes nowhere. Returns what
    # act_health returns: 0 when no check is bad. No network record when server.conf names no single /24. While a restore is
    # unfinished: restore <its ID> <open|committed|undoing, restore_state> <when its backup was made, 0 when not known>.
    # And what the checks found, for a program: engine <name> <yes|no, whether its service runs>, and links <idle|running|
    # failing>, the link service.
    local rc=0 net rows count=- id
    act_health >/dev/null || rc=$?
    net=$(darban_conf_net 2>/dev/null) || net=''
    if valid_ipv4 "${net:-}"; then
        if engine_sessions_available && rows=$(engine_sessions 2>/dev/null); then
            count=$(grep -c . <<<"$rows") || count=0
        fi
        record network "$net/24" "$count"
    fi
    record engine openvpn "$HEALTH_ENGINE"
    record links "$HEALTH_LINKS"
    id=$(journal_value id) || id=''
    if [[ $id =~ ^[0-9A-Za-z]{1,40}$ ]]; then record restore "$id" "$(restore_state)" "$(restore_epoch "$(journal_value created)")"; fi
    return "$rc"
}
scr_health_view() {
    # Diagnostics in the menu: one line that says whether all is well, then only what needs attention, and the
    # whole checklist on request. A script and "darban status" get the whole checklist.
    local full rc=0 line
    if (( ! UI_TTY )); then act_health; return; fi
    full=$(mktemp) || { act_health; return; }
    darban_tmp_register "$full"
    HEALTH_BAD=0 HEALTH_WARN=0 HEALTH_OK=0 HEALTH_PROBLEMS=()
    act_health >"$full" 2>&1 || rc=$?
    if (( HEALTH_BAD == 0 && HEALTH_WARN == 0 )); then
        ok "All $HEALTH_OK checks passed."
    else
        if (( HEALTH_BAD > 0 )); then
            fail "$HEALTH_BAD problem(s)$( (( HEALTH_WARN > 0 )) && printf ' and %s warning(s)' "$HEALTH_WARN"), out of $(( HEALTH_OK + HEALTH_BAD + HEALTH_WARN )) checks:"
        else
            warn "$HEALTH_WARN warning(s), out of $(( HEALTH_OK + HEALTH_WARN )) checks:"
        fi
        for line in "${HEALTH_PROBLEMS[@]}"; do printf '%s\n' "$line"; done
    fi
    say
    if choose_one 'See every check?' 'No, back to the menu' 'Show all checks' && (( CHOSEN == 2 )); then
        cat -- "$full"
    fi
    rm -f -- "$full"
    return "$rc"
}
