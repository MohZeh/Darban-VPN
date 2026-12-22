#!/usr/bin/env bash
# DNS on this server.
# A part of bin/darban, which sources it after lib/darban/paths.sh and lib/darban/config.sh.

# ---------- DNS on this server ----------
# Unbound answers clients on this server's VPN address and passes each question to the upstream DNS: it never asks
# the name servers of sites itself, so they see that DNS and never this server. It sends no part of an address on
# (no EDNS Client Subnet), and can reach the upstream over TLS. Clients can be made to use it: their DNS to any other
# server is sent to it. The next part, lists of blocked names, builds on this.
dns_gateway() {
    # This server's address inside the VPN: the first of its /24.
    local net
    net=$(darban_conf_net) || return 1
    valid_ipv4 "${net:-}" || return 1
    printf '%s.1\n' "${net%.0}"
}
dns_upstream() { printf '%s' "${DNS_UPSTREAM:-$DEFAULT_CLIENT_DNS}"; }
dns_tls_name() {
    # The name each known DNS proves with its certificate over TLS; an address without one cannot be checked.
    case $1 in
        1.1.1.1|1.0.0.1) printf cloudflare-dns.com ;;
        9.9.9.9|149.112.112.112) printf dns.quad9.net ;;
        8.8.8.8|8.8.4.4) printf dns.google ;;
        94.140.14.14|94.140.15.15) printf dns.adguard-dns.com ;;
        *) return 1 ;;
    esac
}
dns_tls_possible() { local item; for item in $1; do dns_tls_name "$item" >/dev/null || return 1; done; }
on_off() { if [[ $1 == yes ]]; then printf on; else printf off; fi; }
dns_server_summary() {
    if [[ $DNS_SERVER != yes ]]; then printf off; return 0; fi
    printf 'on, asks %s%s' "$(dns_upstream)" "$([[ $DNS_TLS == yes ]] && printf ' over TLS')"
}
unbound_installed() { command -v unbound-checkconf >/dev/null 2>&1; }
dns_root_data_installed() { [[ -s $DNS_ROOT_DATA ]]; }
unbound_root_key() {
    # Unbound does not start without the root key of DNSSEC, even with the check off: Ubuntu's own file names it.
    # It is taken from dns-root-data when Unbound has none yet, and Unbound keeps it up to date from then on.
    [[ -s $UNBOUND_ROOT_KEY ]] && return 0
    [[ -s $DNS_ROOT_DATA ]] || return 1
    install -d -m 755 "${UNBOUND_ROOT_KEY%/*}" && cp -- "$DNS_ROOT_DATA" "$UNBOUND_ROOT_KEY" && chmod 644 "$UNBOUND_ROOT_KEY" || return 1
    chown unbound:unbound "$UNBOUND_ROOT_KEY" 2>/dev/null || true
}
unbound_conf_text() {
    # unbound_conf_text <gateway>: the tool's own file of Unbound, from the settings in memory.
    local net=${1%.1}.0 item name
    cat <<EOF
# Written by Darban OVPN, Settings > DNS on this server. A change here is written over at the next change there.
server:
    interface: $1
    # The VPN address exists only while OpenVPN runs; Unbound may start first.
    ip-freebind: yes
    access-control: $net/24 allow
    do-ip6: no
    hide-identity: yes
    hide-version: yes
    qname-minimisation: yes
    # No subnetcache module: no part of a client's address, or of this server's, goes to any DNS.
EOF
    # respip applies the zone of blocked names, when there is one.
    if names_in_use && [[ -s $UNBOUND_RPZ ]]; then
        if [[ $DNS_DNSSEC == yes ]]; then printf '    module-config: "respip validator iterator"\n'; else printf '    module-config: "respip iterator"\n'; fi
    elif [[ $DNS_DNSSEC == yes ]]; then
        printf '    module-config: "validator iterator"\n'
    else
        printf '    module-config: "iterator"\n'
    fi
    if [[ $DNS_TLS == yes ]]; then printf '    tls-cert-bundle: /etc/ssl/certs/ca-certificates.crt\n'; fi
    if [[ $DNS_FORCE == yes ]]; then
        printf '    # Firefox then keeps its own DNS over HTTPS off, and asks this server.\n    local-zone: "use-application-dns.net." always_nxdomain\n'
    fi
    printf 'forward-zone:\n    name: "."\n'
    if [[ $DNS_TLS == yes ]]; then
        printf '    forward-tls-upstream: yes\n'
        for item in $(dns_upstream); do name=$(dns_tls_name "$item") || return 1; printf '    forward-addr: %s@853#%s\n' "$item" "$name"; done
    else
        for item in $(dns_upstream); do printf '    forward-addr: %s\n' "$item"; done
    fi
    if names_in_use && [[ -s $UNBOUND_RPZ ]]; then
        printf 'rpz:\n    name: "darban.rpz."\n    zonefile: "%s"\n    rpz-log: no\n' "$UNBOUND_RPZ"
    fi
}
unbound_apply() {
    # Unbound's file and its drop-in from the settings in memory, checked, then Unbound started again with them. When
    # anything fails, the file that ran stays and so does Unbound; DNS_WHY says what failed.
    local gateway new old had_old=0 out
    config_checked || { DNS_WHY=$CONFIG_WHY; return 1; }
    gateway=$(dns_gateway) || { DNS_WHY='server.conf has no single /24 VPN network'; return 1; }
    unbound_root_key || { DNS_WHY="the root key of DNSSEC, $UNBOUND_ROOT_KEY, is missing, and the package dns-root-data that has it is not installed"; return 1; }
    install -d -m 755 "$UNBOUND_DIR" "${UNBOUND_DROPIN%/*}" || { DNS_WHY="could not make $UNBOUND_DIR"; return 1; }
    new=$(mktemp "$UNBOUND_DIR/.darban.XXXXXXXX") || return 1
    darban_tmp_register "$new"
    old=$(mktemp) || return 1
    darban_tmp_register "$old"
    unbound_conf_text "$gateway" >"$new" && chmod 644 "$new" || { DNS_WHY='could not write its file'; return 1; }
    if ! unbound-checkconf "$new" >/dev/null 2>&1; then DNS_WHY='unbound-checkconf refused the new file'; return 1; fi
    printf '[Service]\n# Clients have no DNS while Unbound is down: it starts again at once.\nRestart=always\nRestartSec=2\n' >"$UNBOUND_DROPIN.new" \
        && chmod 644 "$UNBOUND_DROPIN.new" && mv -f -- "$UNBOUND_DROPIN.new" "$UNBOUND_DROPIN" || { DNS_WHY='could not write its drop-in'; return 1; }
    if [[ -f $UNBOUND_CONF ]]; then cp -a -- "$UNBOUND_CONF" "$old" && had_old=1; fi
    mv -f -- "$new" "$UNBOUND_CONF"
    # The whole configuration, with the other files of Unbound, is what it starts with.
    if ! out=$(unbound-checkconf 2>&1); then
        if (( had_old )); then cp -a -- "$old" "$UNBOUND_CONF"; else rm -f -- "$UNBOUND_CONF"; fi
        DNS_WHY="unbound-checkconf refused the whole configuration: $(safe_text "$(tail -n 1 <<<"$out")")"
        return 1
    fi
    systemctl daemon-reload >/dev/null 2>&1 || true
    # Ubuntu's package would make this server itself ask 127.0.0.1, where this Unbound does not answer: the server's
    # own DNS stays as it is.
    systemctl disable --now unbound-resolvconf.service >/dev/null 2>&1 || true
    if systemctl enable unbound.service >/dev/null 2>&1 && systemctl restart unbound.service >/dev/null 2>&1 \
        && systemctl is-active --quiet unbound.service; then
        return 0
    fi
    # Its own last words say why, so the menu shows them.
    out=$(journalctl -u unbound.service -n 5 --no-pager -o cat 2>/dev/null | grep -v '^$' | tail -n 1) || out=''
    if (( had_old )); then cp -a -- "$old" "$UNBOUND_CONF"; else rm -f -- "$UNBOUND_CONF"; fi
    systemctl restart unbound.service >/dev/null 2>&1 || true
    DNS_WHY="Unbound did not start with the new file${out:+: $(safe_text "$out")}; see: journalctl -u unbound"
    return 1
}
dns_push_file() {
    # dns_push_file <addresses>: server.conf in CONF_TEMP, pushing those DNS servers instead of the ones it pushes.
    local item
    config_checked || { fail "$CONFIG_WHY. Nothing was changed."; return 1; }
    if darban_failpoint dns_push; then fail 'server.conf could not be written.'; return 1; fi
    new_conf_file || return
    awk '!($1=="push" && $2=="\"dhcp-option" && $3=="DNS")' "$DARBAN_SERVER_CONF" >"$CONF_TEMP" || return 1
    for item in $1; do engine_push "dhcp-option DNS $item" >>"$CONF_TEMP" || return 1; done
}
dns_redirect_apply() {
    # The flag that sends clients' DNS here, then NAT written again from it. Needs the lock. It always follows
    # another change of DNS on this server, so a failure never says that nothing was changed.
    local BLOCKED_NOTE=''
    if [[ $DNS_SERVER == yes && $DNS_FORCE == yes ]]; then
        : >"$DARBAN_DNS_REDIRECT" && chmod 600 "$DARBAN_DNS_REDIRECT" || return 1
    else
        rm -f -- "$DARBAN_DNS_REDIRECT"
    fi
    if darban_failpoint dns_redirect; then fail "The new rules did not load.${BLOCKED_NOTE- Nothing was changed.}"; return 1; fi
    blocked_apply
}
ufw_dns_open() {
    # With ufw active, clients' DNS to this server passes only with a rule; the setup's record takes it away again.
    command -v ufw >/dev/null 2>&1 || return 0
    ufw status 2>/dev/null | grep -q '^Status: active' || return 0
    ufw status 2>/dev/null | grep -q '53 on tun0' && return 0
    ufw allow in on tun0 to any port 53 comment Darban-OVPN >/dev/null 2>&1 || { warn 'ufw did not take the rule for DNS: ufw allow in on tun0 to any port 53'; return 0; }
    record_added 'ufw_dns tun0 tagged'
}
dns_live_take() {
    # dns_live_take <name prefix>: Unbound's file and the zone of blocked names as they are, for dns_live_back.
    local item
    for item in "$UNBOUND_CONF:conf" "$UNBOUND_RPZ:rpz"; do
        rm -f -- "$1.${item##*:}"
        if [[ -f ${item%:*} ]]; then cp -a -- "${item%:*}" "$1.${item##*:}" || return 1; fi
    done
}
dns_live_back() {
    # dns_live_back <name prefix>: what dns_live_take kept, put back, Unbound started again with it, and the redirect
    # written again from the settings in memory, which the caller has put back first. Each step is tried and keeps its
    # own failure: returns 0 only when every step came back; otherwise DNS_BACK_WHY names the parts that did not.
    local item name bad=''
    for item in "$UNBOUND_CONF:conf" "$UNBOUND_RPZ:rpz"; do
        name=${item##*:}
        if darban_failpoint "dns_back_$name"; then bad+=" $name"; continue; fi
        if [[ -f $1.$name ]]; then cp -a -- "$1.$name" "${item%:*}" || bad+=" $name"; else rm -f -- "${item%:*}" || bad+=" $name"; fi
    done
    if darban_failpoint dns_back_restart || ! systemctl restart unbound.service >/dev/null 2>&1; then bad+=' restart'; fi
    if darban_failpoint dns_back_redirect || ! dns_redirect_apply; then bad+=' redirect'; fi
    DNS_BACK_WHY=${bad# }
    [[ -z $bad ]]
}
dns_back_report() {
    # dns_back_report <name prefix> <what failed> <the line for a full rollback>: the one line a failed change ends with, true to what dns_live_back did.
    if dns_live_back "$1"; then
        fail "$3"
    else
        fail "$2, and these parts did not come back: ${DNS_BACK_WHY// /, }. Check: sudo darban status"
    fi
}
dns_settings_commit() {
    # dns_settings_commit <DNS_FORCE as it was>: Unbound and the redirect from the settings in memory, then the
    # settings saved. When a step fails, the steps before it are taken back, so Unbound, the rules and the file
    # agree. The caller puts its own settings in memory back. Needs the lock.
    local old_force=$1 snap
    snap=$(mktemp "$CONFIG_DIR/.dns-snap.XXXXXXXX") || return 1
    darban_tmp_register "$snap"
    darban_tmp_register "$snap.conf"
    darban_tmp_register "$snap.rpz"
    dns_live_take "$snap" || return 1
    unbound_apply || { fail "DNS on this server was not changed: $DNS_WHY."; return 1; }
    if ! dns_redirect_apply; then
        DNS_FORCE=$old_force
        dns_back_report "$snap" 'The rules that send DNS here did not load' \
            'The rules that send DNS here did not load, so Unbound and the rules were put back as they were.'
        return 1
    fi
    if ! save_config; then
        DNS_FORCE=$old_force
        dns_back_report "$snap" 'The setting could not be saved' \
            'The setting could not be saved, so Unbound and the rules were put back as they were.'
        return 1
    fi
}
dns_unbound_stop() {
    # The tool's files of Unbound gone. Unbound that the tool installed stops; one that was here before goes on
    # without the tool's file.
    rm -f -- "$UNBOUND_CONF" "$UNBOUND_DROPIN" "$UNBOUND_RPZ"
    systemctl daemon-reload >/dev/null 2>&1 || true
    if grep -qx 'package unbound' "$CONFIG_DIR/.server-setup-started" 2>/dev/null || [[ -e $CONFIG_DIR/.unbound-installed ]]; then
        systemctl disable --now unbound.service >/dev/null 2>&1 || true
    else
        systemctl restart unbound.service >/dev/null 2>&1 || true
    fi
}
dns_clients_told() {
    # dns_clients_told <addresses>: server.conf pushing these DNS servers, applied. Best effort, for taking a change back.
    dns_push_file "$1" && conf_apply "DNS $1" "$CONF_TEMP" >/dev/null
}
scr_set_dns_server() {
    local gateway
    conf_ready || return 1
    if [[ $DNS_SERVER == yes ]]; then
        kv Now on
        bullet "clients go back to asking $(dns_upstream) themselves; OpenVPN restarts once"
        say
        confirm_choice 'Turn DNS on this server off?' 'No, keep it on' 'Turn it off' caution || { cancelled; return 0; }
        act_dns_server_off
        return 0
    fi
    if ! conf_full_tunnel; then info 'In a split tunnel, clients keep their own DNS. Switch to the full tunnel first (Settings > Advanced > 1).'; return 0; fi
    gateway=$(dns_gateway) || { warn "This works with a single 'server A.B.C.0 255.255.255.0' line in server.conf."; return 1; }
    kv Now off
    info "Clients ask this server, at $gateway, for every name, and it asks $(dns_upstream). It never asks the name servers of sites itself, so they see that DNS and never this server."
    bullet 'this is what blocking names, the next part of this menu, will need'
    bullet 'installs Unbound, if it is not here yet'
    if [[ $DNS_FORCE == yes ]]; then bullet 'DNS that clients send to other servers comes here too (item 4)'; fi
    bullet 'while Unbound is down, clients cannot open any name: it starts again by itself, and Diagnostics watch it'
    restart_notice
    say
    confirm_choice 'Turn DNS on this server on?' 'No, keep it off' 'Turn it on' caution || { cancelled; return 0; }
    act_dns_server_on "$gateway"
}
act_dns_server_off() {
    # act_dns_server_off: clients ask the upstream DNS themselves again, with one restart of OpenVPN, and Unbound
    # stops. Record: setting dns_server off. ACT_CONFLICT: a change of settings waits; 1: it stays on.
    local gateway
    dns_push_file "$(dns_upstream)" || return
    conf_apply "DNS $(dns_upstream)" "$CONF_TEMP" || return 1
    ca_lock || return 1
    DNS_SERVER=no
    dns_redirect_apply || warn 'The rules that send DNS here could not be taken away; see: sudo darban status'
    if ! save_config; then
        # Unbound and its files are still here: only the rules and what clients are told go back.
        DNS_SERVER=yes
        gateway=$(dns_gateway) || gateway=''
        dns_redirect_apply || warn 'The rules that send DNS here could not be put back; see: sudo darban status'
        if [[ -n $gateway ]] && dns_clients_told "$gateway"; then
            fail 'The setting could not be saved, so DNS on this server stays on.'
        else
            fail "The setting could not be saved, and clients could not be told to ask this server again: check $DARBAN_SERVER_CONF and sudo darban status."
        fi
        return 1
    fi
    dns_unbound_stop
    record setting dns_server off
    audit 'DNS on this server turned off'
    ok "DNS on this server is off. Clients ask $(dns_upstream) again."
}
act_dns_server_on() {
    # act_dns_server_on <gateway, the server's address in the VPN>: Unbound installed if it is not, started, and
    # clients told to ask it, with one restart of OpenVPN. Record: setting dns_server on. ACT_CONFLICT: a change of
    # settings waits; 1: nothing else was changed, or what it turned on went back.
    local gateway=$1 installed=0 record_root=0
    valid_ipv4 "$gateway" || { warn 'The gateway is not an IPv4 address.'; return "$ACT_INVALID"; }
    config_checked || { fail "$CONFIG_WHY. Nothing was changed."; return 1; }
    # Before anything is installed; asked again under the lock.
    change_held || return
    if ! unbound_installed || ! dns_root_data_installed; then
        info "Installing Unbound${S_ELL}"
        # dns-root-data holds the root key of DNSSEC: Unbound does not start without it, and only recommends it.
        if ! unbound_installed; then installed=1; fi
        if ! dns_root_data_installed; then record_root=1; fi
        if ! apt-get -o DPkg::Lock::Timeout=120 -y -q --no-install-recommends install unbound dns-root-data >/dev/null; then
            fail 'Unbound could not be installed. Nothing was changed.'
            return 1
        fi
        if (( installed )); then record_added 'package unbound'; : >"$CONFIG_DIR/.unbound-installed" || true; fi
        if (( record_root )); then record_added 'package dns-root-data'; fi
    fi
    ca_lock || return 1
    change_held || return
    DNS_SERVER=yes
    # The blocked names chosen while it was off take effect with it.
    if names_in_use && ! names_zone_write; then warn "The blocked names are not used yet: $NAMES_WHY. Settings > DNS on this server > 9 makes them again."; fi
    if ! unbound_apply; then
        fail "Unbound did not start: $DNS_WHY. Nothing else was changed."
        if (( installed )); then systemctl disable --now unbound.service >/dev/null 2>&1 || true; fi
        return 1
    fi
    ufw_dns_open
    if ! dns_push_file "$gateway" || ! conf_apply "DNS on this server, $gateway" "$CONF_TEMP"; then
        DNS_SERVER=no
        rm -f -- "$UNBOUND_CONF"
        systemctl restart unbound.service >/dev/null 2>&1 || true
        return 1
    fi
    ca_lock || return 1
    dns_redirect_apply || warn 'The rules that send DNS here did not load; see: sudo darban status'
    if ! save_config; then
        # Everything it turned on goes back: the rules, what clients are told, and Unbound.
        DNS_SERVER=no
        dns_redirect_apply || warn 'The rules that send DNS here could not be taken away; see: sudo darban status'
        if dns_clients_told "$(dns_upstream)"; then
            fail 'The setting could not be saved, so DNS on this server was turned off again.'
        else
            fail "The setting could not be saved, and clients could not be told $(dns_upstream) again: check $DARBAN_SERVER_CONF and sudo darban status."
        fi
        dns_unbound_stop
        return 1
    fi
    record setting dns_server on
    audit "DNS on this server turned on, upstream $(dns_upstream)"
    ok "DNS on this server is on: clients ask $gateway, which asks $(dns_upstream)."
}
scr_set_dns_upstream() {
    local DNS_LIST=''
    kv Current "$(dns_upstream)"
    info 'The DNS this server asks for each name. The name servers of sites see this one, and never this server.'
    # Google passes the first three parts of the address that asks, here this server's, on to each site's DNS
    # (EDNS Client Subnet). Cloudflare and Quad9 on these addresses do not.
    show_presets 'Cloudflare' '1.1.1.1 1.0.0.1' "Google, tells each site's DNS part of this server's address" '8.8.8.8 8.8.4.4' \
        'Quad9, blocks known malicious sites' '9.9.9.9 149.112.112.112' 'AdGuard, blocks ads and trackers' '94.140.14.14 94.140.15.15'
    say
    prompt_valid "Choose 1-${#PRESETS[@]}, or type one or two IPv4 addresses (Enter = cancel): " valid_dns_choice 'Enter a number from the list, or one or two IPv4 addresses, such as 1.1.1.1 9.9.9.9.' || return 0
    if [[ $DNS_LIST == "$(dns_upstream)" ]]; then info 'Same as now; nothing changed.'; return 0; fi
    act_set_dns_upstream "$DNS_LIST"
}
act_set_dns_upstream() {
    # act_set_dns_upstream <one or two IPv4 addresses>: the DNS this server asks; Unbound takes it at once when DNS
    # on this server is on. DNS over TLS turns off when TLS cannot be checked with it. Record: setting
    # dns_upstream <addresses>. ACT_INVALID: not one or two addresses; ACT_CONFLICT: a change of settings waits.
    local old=$DNS_UPSTREAM old_tls=$DNS_TLS
    valid_dns "$1" || { warn 'Enter one or two IPv4 addresses, such as 1.1.1.1 9.9.9.9.'; return "$ACT_INVALID"; }
    DNS_UPSTREAM=$1
    if [[ $DNS_TLS == yes ]] && ! dns_tls_possible "$DNS_UPSTREAM"; then
        DNS_TLS=no
        warn "TLS cannot be checked with $DNS_UPSTREAM, so DNS over TLS turns off. The four DNS of the list have it."
    fi
    # Before the question of whether DNS on this server is on: another session may have turned it on or off meanwhile.
    ca_lock || return 1
    change_held || return
    if [[ $DNS_SERVER != yes ]]; then
        save_config || { fail 'The setting could not be saved.'; return 1; }
        record setting dns_upstream "$DNS_UPSTREAM"
        saved "upstream DNS $DNS_UPSTREAM" 'when DNS on this server is turned on'
        return 0
    fi
    if ! dns_settings_commit "$DNS_FORCE"; then DNS_UPSTREAM=$old DNS_TLS=$old_tls; return 1; fi
    record setting dns_upstream "$DNS_UPSTREAM"
    audit "DNS on this server asks $DNS_UPSTREAM"
    ok "Applied: this server asks $DNS_UPSTREAM. Nothing restarted but Unbound."
}
act_dns_toggle() {
    # act_dns_toggle <DNS_TLS|DNS_FORCE|DNS_DNSSEC> <label>: one switch of DNS on this server turned the other way,
    # applied to Unbound at once when it is on. Record: setting <setting> <yes|no>. ACT_CONFLICT: a change of settings
    # waits.
    local name=$1 label=$2 old new force_was
    case $name in DNS_TLS|DNS_FORCE|DNS_DNSSEC) ;; *) warn "$name is not a switch of DNS on this server."; return "$ACT_INVALID" ;; esac
    old=${!name}
    if [[ $old == yes ]]; then new=no; else new=yes; fi
    if [[ $name == DNS_TLS && $new == yes ]] && ! dns_tls_possible "$(dns_upstream)"; then
        info "TLS cannot be checked with $(dns_upstream). Choose one of the four DNS of the list first (item 2)."
        return 0
    fi
    printf -v "$name" '%s' "$new"
    # Before the question of whether DNS on this server is on, as in act_set_dns_upstream.
    ca_lock || return 1
    change_held || return
    if [[ $DNS_SERVER != yes ]]; then
        save_config || { fail 'The setting could not be saved.'; return 1; }
        record setting "$name" "$new"
        saved "$label $(on_off "$new")" 'when DNS on this server is turned on'
        return 0
    fi
    if [[ $name == DNS_FORCE ]]; then force_was=$old; else force_was=$DNS_FORCE; fi
    if ! dns_settings_commit "$force_was"; then printf -v "$name" '%s' "$old"; return 1; fi
    record setting "$name" "$new"
    audit "DNS on this server: $label $(on_off "$new")"
    ok "Applied: $label $(on_off "$new"). Nothing restarted but Unbound."
}
scr_set_dns_tls() {
    kv Now "$(on_off "$DNS_TLS")"
    info "This server asks the upstream DNS over TLS, port 853, so the network of this server's provider cannot read or change the names it asks. It works with the four DNS of the list."
    say
    confirm_choice "Turn DNS over TLS $( [[ $DNS_TLS == yes ]] && printf off || printf on)?" 'No, keep it as it is' 'Change it' caution || { cancelled; return 0; }
    act_dns_toggle DNS_TLS 'DNS over TLS'
}
scr_set_dns_force() {
    kv Now "$(on_off "$DNS_FORCE")"
    info "DNS that a client sends to any other server goes to this one, and DNS over TLS from clients is refused, so the names this server blocks hold. DNS over HTTPS cannot be told from other web traffic, and still passes; Firefox is told to keep its own off."
    say
    confirm_choice "Turn this $( [[ $DNS_FORCE == yes ]] && printf off || printf on)?" 'No, keep it as it is' 'Change it' caution || { cancelled; return 0; }
    act_dns_toggle DNS_FORCE 'clients use it'
}
scr_set_dns_dnssec() {
    kv Now "$(on_off "$DNS_DNSSEC")"
    info "The answers of signed names are checked, so a forged answer is refused. Turn it off only if a name that should open does not."
    say
    confirm_choice "Turn the DNSSEC check $( [[ $DNS_DNSSEC == yes ]] && printf off || printf on)?" 'No, keep it as it is' 'Change it' caution || { cancelled; return 0; }
    act_dns_toggle DNS_DNSSEC 'the DNSSEC check'
}
dns_server_health() {
    # dns_server_health <VPN network>: Unbound runs with the tool's file, clients are told to ask it, and the rules
    # that send their DNS here run. Nothing here sends a question, so the lines say "runs", not "answers".
    local gateway=${1%.0}.1 pushed
    [[ $DNS_SERVER == yes ]] || return 0
    if [[ ! -f $UNBOUND_CONF ]] || ! grep -q "^    interface: $gateway\$" "$UNBOUND_CONF"; then
        check bad "DNS on this server is on, but Unbound's file does not set $gateway as its address $S_ARROW sudo darban, then Settings > DNS on this server > 2, and choose the same DNS"
    elif ! systemctl is-active --quiet unbound.service 2>/dev/null; then
        check bad "DNS on this server does not run, so clients cannot open any name $S_ARROW sudo systemctl restart unbound; then: journalctl -u unbound"
    else
        check ok "DNS on this server runs on $gateway and asks $(dns_upstream)$([[ $DNS_TLS == yes ]] && printf ' over TLS')"
    fi
    pushed=$(conf_dns)
    if [[ $pushed != "$gateway" ]]; then
        check bad "DNS on this server is on, but clients are told to ask ${pushed:-nothing} $S_ARROW sudo darban, then Settings > DNS on this server > 1, off and on again"
    fi
    if [[ $DNS_FORCE == yes ]] && ! darban_live_dns_redirect_ok "$1"; then
        check warn "Clients can still use another DNS: the rules that send it here are not loaded $S_ARROW sudo systemctl restart darban-nat.service"
    fi
    names_health
}
dns_restore_path() {
    case $1 in conf) printf '%s' "$UNBOUND_CONF" ;; rpz) printf '%s' "$UNBOUND_RPZ" ;; redirect) printf '%s' "$DARBAN_DNS_REDIRECT" ;; dropin) printf '%s' "$UNBOUND_DROPIN" ;; esac
}
dns_restore_take() {
    # dns_restore_take <folder>: Unbound's file, its drop-in, the zone of blocked names and the flag that sends
    # clients' DNS here, as they are before a restore builds them from the backup, for dns_restore_back. A copy that
    # cannot be made fails the whole step: an empty copy would delete the file at a rollback.
    local item file
    for item in conf rpz redirect dropin; do
        file=$(dns_restore_path "$item")
        rm -f -- "$1/dns.$item"
        if [[ -f $file ]]; then cp -a -- "$file" "$1/dns.$item" && cmp -s -- "$file" "$1/dns.$item" || return 1; fi
    done
    sync -- "$1" 2>/dev/null || sync
}
dns_unit_state() {
    # dns_unit_state <unit>: "active enabled", each yes or no, as the rollback of a restore puts them back.
    printf '%s %s' "$(systemctl is-active --quiet "$1" 2>/dev/null && printf yes || printf no)" \
        "$([[ $(systemctl is-enabled "$1" 2>/dev/null) == enabled ]] && printf yes || printf no)"
}
dns_restore_back() {
    # dns_restore_back <folder> <Unbound "active enabled"> <unbound-resolvconf "active enabled">: what
    # dns_restore_take kept, each file through a temp file beside it, synced, then renamed; a file that was not
    # there is taken away. Then Unbound as it ran. True only when every file is as it was and every service step
    # worked and left the unit as it was; otherwise DNS_RB_WHY says which did not, one sentence for each, and the
    # caller does not call the DNS "as it was". Every step is tried, so a run again finishes what one left. Failpoints,
    # for the tests: dns_rb_enable, dns_rb_disable, dns_rb_stop, dns_rb_restart, dns_rb_active, dns_rb_resolvconf.
    local item file temp failed=0 bad=''
    DNS_RB_WHY=''
    for item in conf rpz redirect dropin; do
        file=$(dns_restore_path "$item")
        if [[ -f $1/dns.$item ]]; then
            temp=''
            if install -d -m 755 "${file%/*}" && temp=$(mktemp "${file%/*}/.darban-back.XXXXXXXX") \
                && cp -a -- "$1/dns.$item" "$temp" && { sync -- "$temp" 2>/dev/null || sync; } && mv -f -- "$temp" "$file"; then
                sync -- "${file%/*}" 2>/dev/null || true
            else
                [[ -z $temp ]] || rm -f -- "$temp"
            fi
            cmp -s -- "$1/dns.$item" "$file" || failed=1
        else
            rm -f -- "$file"
            [[ ! -e $file ]] || failed=1
        fi
    done
    (( ! failed )) || bad+="Unbound's files, the zone of blocked names or the flag that sends DNS here were not put back. "
    if unbound_installed; then
        systemctl daemon-reload >/dev/null 2>&1 || true
        if [[ ${2#* } == yes ]]; then
            if darban_failpoint dns_rb_enable || ! systemctl enable unbound.service >/dev/null 2>&1; then bad+='Unbound could not be enabled at boot again. '; fi
        elif darban_failpoint dns_rb_disable || ! systemctl disable unbound.service >/dev/null 2>&1; then
            bad+='Unbound could not be disabled at boot again. '
        fi
        if [[ ${2% *} != yes ]]; then
            if darban_failpoint dns_rb_stop || ! systemctl stop unbound.service >/dev/null 2>&1; then bad+='Unbound could not be stopped again. '; fi
        elif darban_failpoint dns_rb_restart || ! systemctl restart unbound.service >/dev/null 2>&1; then
            bad+='Unbound did not start again with its previous file; see: journalctl -u unbound. '
        fi
        # Checked, not assumed: the unit is running when it ran, and is not when it did not.
        if darban_failpoint dns_rb_active || [[ $(dns_unit_state unbound.service | cut -d' ' -f1) != "${2% *}" ]]; then
            if [[ ${2% *} == yes ]]; then bad+='Unbound is not running, as it did before the restore. '; else bad+='Unbound runs, though it did not before the restore. '; fi
        fi
        # unbound_apply turns Ubuntu's unbound-resolvconf off; it comes back only when it was on.
        if [[ ${3#* } == yes ]]; then
            if darban_failpoint dns_rb_resolvconf || ! systemctl enable unbound-resolvconf.service >/dev/null 2>&1; then bad+='unbound-resolvconf could not be enabled again. '; fi
        fi
        if [[ ${3% *} == yes ]] && ! systemctl start unbound-resolvconf.service >/dev/null 2>&1; then bad+='unbound-resolvconf could not be started again. '; fi
    fi
    DNS_RB_WHY=${bad% }
    [[ -z $bad ]]
}
dns_restore_check() {
    # After a restore: a server.conf that tells clients to ask a DNS on this server, which this server does not run,
    # would leave them without names. They are told to ask the upstream DNS instead, and the setting turns off.
    local net gateway upstream
    net=$(darban_conf_net) || return 0
    valid_ipv4 "${net:-}" || return 0
    gateway=${net%.0}.1
    grep -qx "push \"dhcp-option DNS $gateway\"" "$DARBAN_SERVER_CONF" 2>/dev/null || return 0
    if unbound_installed; then
        # The restored settings are what Unbound's file and the zone of blocked names are built from: the file here
        # may be for another VPN network, or for other settings. restore_nat writes the rules that send DNS here.
        load_config
        if [[ $DNS_SERVER == yes ]]; then
            if names_in_use && ! names_zone_write; then warn "The blocked names are not used yet: $NAMES_WHY. Settings > DNS on this server > 9 makes them again."; fi
            if unbound_apply; then return 0; fi
            warn "Unbound could not be set up from the restored settings: $DNS_WHY."
        elif [[ -f $UNBOUND_CONF ]]; then
            return 0
        fi
    fi
    upstream=$(awk -F= '$1=="DNS_UPSTREAM" {v=$2} END {print v}' "$CONFIG_FILE" 2>/dev/null)
    valid_dns "${upstream:-$DEFAULT_CLIENT_DNS}" || upstream=$DEFAULT_CLIENT_DNS
    upstream=${upstream:-$DEFAULT_CLIENT_DNS}
    awk '!($1=="push" && $2=="\"dhcp-option" && $3=="DNS")' "$DARBAN_SERVER_CONF" >"$DARBAN_SERVER_CONF.dns" || return 1
    for gateway in $upstream; do engine_push "dhcp-option DNS $gateway" >>"$DARBAN_SERVER_CONF.dns" || return 1; done
    chmod 644 "$DARBAN_SERVER_CONF.dns" && { sync -- "$DARBAN_SERVER_CONF.dns" 2>/dev/null || sync; } \
        && mv -f -- "$DARBAN_SERVER_CONF.dns" "$DARBAN_SERVER_CONF" || { rm -f -- "$DARBAN_SERVER_CONF.dns"; return 1; }
    sed -i '/^DNS_SERVER=/d' "$CONFIG_FILE" 2>/dev/null || true
    rm -f -- "$DARBAN_DNS_REDIRECT"
    warn "DNS on this server was on in the backup, but this server does not run it: clients ask $upstream instead. Turn it on again in Settings > DNS on this server."
}
