#!/usr/bin/env bash
# Plan, apply, and confirm or roll back a change of settings (G16, #123): darban settings plan|apply|confirm|pending|
# rollback. A plan reads server.conf, the NAT file and the settings, prepares the new files with the code of the menu, and
# keeps them with the hash of every file it read. An apply writes a durable record of the change, arms a timer, and only
# then puts the files in place, and last marks the record complete. Only a person's confirm keeps the change, and only a
# complete one: without it, the timer at the deadline, the boot unit after a reboot, or a confirm that comes late or finds
# the apply stopped half way puts the old files back, under the CA lock, the same lock a confirm takes, so one of the two
# decides. A change of port-share moves the link service too: its state is in the record, and a rollback brings it back.
# docs/design/plan-apply-confirm.md says what each step writes and reports.
# A part of bin/darban, which sources it after lib/darban/network.sh.
#
# Exit status of darban settings: 0 done, 1 failed (nothing was changed), 2 usage, 3 done in part (a rollback that did
# not finish: the change still waits, and the timer tries again).

settings_usage() {
    cat <<'EOF2'
Usage: darban settings plan KEY=VALUE... [--json]
       darban settings apply PLAN [--json]
       darban settings confirm PLAN [--json]
       darban settings pending [--json]
       darban settings certs [--json]
       darban settings rollback [PLAN] [--boot] [--json]
       darban settings set KEY=VALUE... [--json]
A plan's KEY is port (a server on one protocol), udp_port, tcp_port, protocol (udp, tcp or both), routing (full or
split), client_dns (one or two IPv4 addresses), vpn_network (a private /24 such as 10.9.0.0), data_ciphers, keepalive
("10 60"), verb (0 to 6), tcp_mss (536 to 1460, 0 for the default), port_share (yes or no: the OpenVPN TCP port also
serves the link page), link_port, server_address, link_cert or restart (yes). link_cert is where the certificate of the
link page comes from: letsencrypt (the one this tool got), tool (one another tool got on this server), own (your own
files, given once in the menu) or self (self-signed); it takes no path, and nothing is asked of the network. A plan says
what changes and is good for 10 minutes; apply puts it in place, and without confirm within 120 seconds the change is
rolled back. certs says which of the four can be chosen now.
set changes the settings that apply at once, with no plan: download_ssh_host, download_ssh_port, download_ssh_user,
client_days (0 for the default), link_hours, user_ending_days (1 to 30: from how many days before their end a user
needs attention), user_volume_percent (50 to 99: from how much of their volume used), renew_remaining (fresh or add: what
a renewal does with the days and the volume that are left), update_check, countries, country_direct, blocked_addresses, dns_server, dns_upstream, dns_tls, dns_force, dns_dnssec, name_lists, names_block and
names_allow. A list is its items separated by spaces; an empty one is none.
Exit status: 0 done, 1 failed, 2 usage, 3 done in part: the record "partial" says what is left.
EOF2
}
settings_bad() {
    printf 'ERROR: %s\n\n' "$1" >&2
    settings_usage >&2
}

# ---------- the files ----------
change_waiting() { [[ -d $CHANGE_DIR/pending ]]; }
change_held() {
    # For every other writer of the files of change_path (server.conf, the NAT file, the settings file and the address
    # file), and of the certificate of the link page: a rollback puts back whole files, so nothing else changes them while a change waits for its confirmation.
    # A writer asks under the CA lock, before it changes anything, since a change can begin to wait while it waits for
    # the lock; one that downloads or installs first asks before that too. ACT_CONFLICT: a change waits.
    change_waiting || return 0
    fail 'A change of settings waits for its confirmation, so nothing else changes them now. See it: sudo darban settings pending'
    return "$ACT_CONFLICT"
}
change_held_version() {
    # change_held_version [what]: for Restore previous version, since an older version may have no "darban settings", and
    # for the uninstall of the tool ("uninstalling the tool"): neither the timer nor the boot unit could roll the change
    # back then. So it waits until the change is confirmed or rolled back.
    change_waiting || return 0
    fail "A change of settings waits for its confirmation. Confirm it, or let it roll back, before ${1:-going back to an older version}. See it: sudo darban settings pending"
    info 'Nothing was changed.'
    return 1
}
change_path() {
    # change_path <name>: where the file of a plan goes.
    case $1 in
        server.conf) printf '%s\n' "$DARBAN_SERVER_CONF" ;;
        nat) printf '%s\n' "$CONFIG_DIR/nat.nft" ;;
        config) printf '%s\n' "$CONFIG_FILE" ;;
        domain) printf '%s\n' "$DOMAIN_FILE" ;;
        # Read by a plan of link_cert, and never written as a file: one rename switches the pair (change_pair_put).
        cert) printf '%s\n' "$LINK_CERT" ;;
        *) return 1 ;;
    esac
}
change_moves_links() {
    # The change that waits gives links another address: one made now stops opening when the change is rolled back.
    change_waiting && [[ $(change_field "$CHANGE_DIR/pending/record" links_move) == true ]]
}
change_hash() {
    # change_hash <file>: the SHA-256 of its content, or "absent".
    if [[ -e $1 ]]; then sha256sum <"$1" | awk '{print $1}'; else printf 'absent\n'; fi
}
change_field() {
    # change_field <file> <key>: the value of a "key<TAB>value" line.
    awk -F '\t' -v k="$2" '$1 == k {print $2; exit}' "$1" 2>/dev/null
}
change_now() { date -u +%s; }
change_new_id() { od -An -N16 -tx1 /dev/urandom | tr -d ' \n'; }
valid_change_id() { [[ $1 =~ ^[0-9a-f]{32}$ ]]; }
change_dirs() {
    install -d -m 700 "$CHANGE_DIR" "$CHANGE_DIR/plans" || { fail "Could not make $CHANGE_DIR."; return 1; }
}
change_outcome() {
    # change_outcome <plan>: confirmed or rolled_back, when that change has ended; nothing when it has not.
    awk -F '\t' -v p="$1" '$1 == p {o = $2} END {if (o != "") print o}' "$CHANGE_DIR/outcomes" 2>/dev/null || true
}
change_outcome_note() {
    # change_outcome_note <plan>: "incomplete" when a confirm rolled that change back because it was not whole.
    awk -F '\t' -v p="$1" '$1 == p {n = $4} END {if (n != "") print n}' "$CHANGE_DIR/outcomes" 2>/dev/null || true
}
change_outcome_write() {
    # change_outcome_write <plan> <confirmed|rolled_back> [incomplete]: the final result, kept with the last 19 others;
    # written whole and renamed, so a reader meets the old file or the new one. The note is for a later confirm.
    local tmp
    tmp=$(mktemp "$CHANGE_DIR/.outcomes.XXXXXXXX") || return 1
    { if [[ -f $CHANGE_DIR/outcomes ]]; then tail -n 19 "$CHANGE_DIR/outcomes"; fi; printf '%s\t%s\t%s' "$1" "$2" "$(change_now)"; if [[ -n ${3:-} ]]; then printf '\t%s' "$3"; fi; echo; } >"$tmp" \
        && chmod 600 "$tmp" && sync && mv -f -- "$tmp" "$CHANGE_DIR/outcomes" || { rm -f -- "$tmp"; return 1; }
}
change_complete() { [[ -f $CHANGE_DIR/pending/complete ]]; }
change_mark_complete() {
    # The mark that every step of the apply worked, and the only thing a confirm keeps a change for. The files of the
    # apply are synced first, so the mark never reaches the disk before them; then it is written whole and renamed.
    local mark=$CHANGE_DIR/pending/complete
    CHANGE_STEP='writing that the change is complete'
    if darban_failpoint change_complete; then return 1; fi
    sync && change_now >"$mark.new" && sync && mv -f -- "$mark.new" "$mark" && sync
}
change_die() {
    # For the tests only: DARBAN_TEST_FAIL=change_die_<where> kills this process there, as SIGKILL or a lost machine
    # would, with whatever it had written by then.
    if darban_failpoint "change_die_$1"; then kill -KILL "$$" "$BASHPID"; fi
}
change_forget() {
    # change_forget <plan>: the pending record goes, and the timer stops. Only after the outcome is written.
    local gone=$CHANGE_DIR/.gone-$1
    if [[ -d $CHANGE_DIR/pending ]]; then mv -f -T -- "$CHANGE_DIR/pending" "$gone" 2>/dev/null && rm -rf -- "$gone"; fi
    change_disarm "$1"
}
change_arm() {
    # change_arm <plan> <seconds> [boot]: the transient timer that runs the rollback then, and again every CHANGE_RETRY
    # seconds after each run, until one finishes and stops it. At boot it is only queued (--no-block): a unit that
    # OpenVPN's start waits for must not wait for systemd's jobs itself.
    local block=()
    if [[ ${3:-} == boot ]]; then block=(--no-block); fi
    change_disarm "$1"
    systemd-run "${block[@]}" --quiet --collect --unit="darban-settings-rollback-$1" --description='Darban rollback of a change of settings' \
        --on-active="$2" --on-unit-inactive="$CHANGE_RETRY" --timer-property=AccuracySec=1s -- \
        "$SBIN_DIR/darban" settings rollback "$1" >/dev/null 2>&1
}
# Only queued: stopping the timer waits for nothing, at boot or while the rollback it started is still running.
change_disarm() { systemctl --no-block stop "darban-settings-rollback-$1.timer" >/dev/null 2>&1 || true; }
change_sessions() {
    # The clients connected now, whom the restart disconnects; "-" when OpenVPN cannot say.
    local out
    engine_sessions_available || { printf -- '-\n'; return 0; }
    out=$(engine_sessions 2>/dev/null) || { printf -- '-\n'; return 0; }
    if [[ -z $out ]]; then printf '0\n'; else wc -l <<<"$out" | tr -d ' '; fi
}

# ---------- a plan: the new files, from the current ones ----------
change_line() {
    # change_line <where> <field> <old> <new>: one line of the difference, when the values differ.
    [[ $3 != "$4" ]] || return 0
    printf '%s\t%s\t%s\t%s\n' "$1" "$2" "${3:--}" "${4:--}" >>"$CHANGE_WORK/changes"
}
change_conf() {
    # change_conf <key> <value>: one directive of the working server.conf, in its old place or at the end.
    conf_set_directive "$1" "$2" "$CHANGE_WORK/.t" "$CHANGE_WORK/server.conf" && mv -f -- "$CHANGE_WORK/.t" "$CHANGE_WORK/server.conf"
}
change_value() { awk -v k="$1" '$1==k {$1=""; sub(/^ /,""); v=$0} END {print v}' "$CHANGE_WORK/server.conf"; }
change_dns_of() {
    awk '$1=="push" && $2=="\"dhcp-option" && $3=="DNS" {gsub(/"/,"",$4); s = s (s == "" ? "" : " ") $4} END {print s}' "$1"
}
change_full_tunnel() { grep -Eq '^[[:space:]]*push[[:space:]]+"redirect-gateway' "$CHANGE_WORK/server.conf"; }
change_key_port() {
    local value=$1 mode udp tcp share='' old problem
    [[ $value =~ ^[0-9]{1,5}$ ]] || { warn 'The port is a number from 1024 to 65535 (443 for TCP).'; return "$ACT_INVALID"; }
    value=$((10#$value))
    mode=$(server_mode "$CHANGE_WORK/server.conf") || { warn 'server.conf has no listener form this tool knows.'; return "$ACT_UNAVAILABLE"; }
    udp=$(listener_port udp "$CHANGE_WORK/server.conf") || udp=''
    tcp=$(listener_port tcp "$CHANGE_WORK/server.conf") || tcp=''
    case $mode in
        udp)
            old=$udp
            valid_port "$value" || { warn 'The UDP port is a number from 1024 to 65535.'; return "$ACT_INVALID"; }
            if [[ $value != "$old" ]] && darban_port_busy udp "$value"; then CHANGE_WHY=port_in_use; warn "UDP $value is in use by another program."; return "$ACT_CONFLICT"; fi
            udp=$value ;;
        tcp)
            old=$tcp
            problem=$(tcp_port_problem "$value" "$old")
            case $problem in
                range) warn 'The TCP port is a number from 1024 to 65535, or 443.'; return "$ACT_INVALID" ;;
                link) warn "TCP $value is the link port."; return "$ACT_INVALID" ;;
                busy) CHANGE_WHY=port_in_use; warn "TCP $value is in use by another program."; return "$ACT_CONFLICT" ;;
            esac
            tcp=$value ;;
        *) warn 'OpenVPN listens on UDP and TCP here: change one of the two ports from the menu (Settings > 2 > 4).'; return "$ACT_INVALID" ;;
    esac
    [[ $value != "$old" ]] || return 0
    if [[ -n $tcp ]]; then share=$(conf_port_share "$CHANGE_WORK/server.conf" 2>/dev/null) || share=''; fi
    conf_listeners_file "$udp" "$tcp" "$share" "$CHANGE_WORK/.t" "$CHANGE_WORK/server.conf" && mv -f -- "$CHANGE_WORK/.t" "$CHANGE_WORK/server.conf" || return 1
    change_line server.conf port "$old" "$value"
    CHANGE_RESEND=true
    if [[ -n $share ]]; then CHANGE_LINKS_MOVE=true; fi
}
change_key_routing() {
    local value=$1 old=split item dns
    case $value in full|split) ;; *) warn 'routing is full or split.'; return "$ACT_INVALID" ;; esac
    if change_full_tunnel; then old=full; fi
    [[ $value != "$old" ]] || return 0
    dns=$(change_dns_of "$CHANGE_WORK/server.conf")
    if [[ $value == split ]]; then
        if [[ $DNS_SERVER == yes ]]; then warn 'In a split tunnel clients keep their own DNS: turn DNS on this server off first.'; return "$ACT_CONFLICT"; fi
        awk '!($1=="push" && ($2=="\"redirect-gateway" || ($2=="\"dhcp-option" && $3=="DNS")))' "$CHANGE_WORK/server.conf" >"$CHANGE_WORK/.t" \
            && mv -f -- "$CHANGE_WORK/.t" "$CHANGE_WORK/server.conf" || return 1
        change_line server.conf routing full split
        change_line server.conf client_dns "$dns" ''
        return 0
    fi
    engine_push 'redirect-gateway def1 bypass-dhcp' >>"$CHANGE_WORK/server.conf" || return 1
    change_line server.conf routing split full
    if [[ -z $dns ]]; then
        for item in $DEFAULT_CLIENT_DNS; do engine_push "dhcp-option DNS $item" >>"$CHANGE_WORK/server.conf" || return 1; done
        change_line server.conf client_dns '' "$DEFAULT_CLIENT_DNS"
    fi
}
change_key_client_dns() {
    local DNS_LIST='' old item
    valid_dns "$1" || { warn 'client_dns is one or two IPv4 addresses, such as 1.1.1.1 9.9.9.9.'; return "$ACT_INVALID"; }
    if [[ $DNS_SERVER == yes ]]; then warn 'DNS on this server is on: clients ask this server. Its own DNS is set in Settings > DNS on this server.'; return "$ACT_CONFLICT"; fi
    change_full_tunnel || { warn 'In a split tunnel clients keep their own DNS: set routing=full first, or in the same plan before it.'; return "$ACT_CONFLICT"; }
    old=$(change_dns_of "$CHANGE_WORK/server.conf")
    [[ $DNS_LIST != "$old" ]] || return 0
    awk '!($1=="push" && $2=="\"dhcp-option" && $3=="DNS")' "$CHANGE_WORK/server.conf" >"$CHANGE_WORK/.t" && mv -f -- "$CHANGE_WORK/.t" "$CHANGE_WORK/server.conf" || return 1
    for item in $DNS_LIST; do engine_push "dhcp-option DNS $item" >>"$CHANGE_WORK/server.conf" || return 1; done
    change_line server.conf client_dns "$old" "$DNS_LIST"
}
change_key_vpn_network() {
    local candidate=$1 current mask clash
    valid_subnet "$candidate" || { warn 'vpn_network is a private network ending in .0, such as 10.9.0.0.'; return "$ACT_INVALID"; }
    read -r current mask < <(awk '$1=="server" {print $2, $3; exit}' "$CHANGE_WORK/server.conf") || true
    if ! valid_ipv4 "${current:-}" || [[ ${mask:-} != 255.255.255.0 ]]; then
        warn "This works with a single 'server A.B.C.0 255.255.255.0' line in server.conf; this server has another layout."
        return "$ACT_UNAVAILABLE"
    fi
    [[ -f $CHANGE_WORK/nat ]] || { warn 'NAT on this server was not set up by this tool, so it cannot follow a new network.'; return "$ACT_UNAVAILABLE"; }
    [[ $candidate != "$current" ]] || return 0
    if clash=$(subnet_conflict "$candidate"); then warn "$candidate/24 overlaps the existing route $clash."; return "$ACT_CONFLICT"; fi
    change_conf server "$candidate 255.255.255.0" || return 1
    if [[ $DNS_SERVER == yes ]]; then
        sed -i "s#^push \"dhcp-option DNS ${current%.0}\.1\"\$#push \"dhcp-option DNS ${candidate%.0}.1\"#" "$CHANGE_WORK/server.conf" || return 1
        change_line server.conf client_dns "${current%.0}.1" "${candidate%.0}.1"
    fi
    sed -i -e "s#$current/24#$candidate/24#g" -e "s#dnat to ${current%.0}\.1\$#dnat to ${candidate%.0}.1#" -e "s#!= ${current%.0}\.1 #!= ${candidate%.0}.1 #" "$CHANGE_WORK/nat" || return 1
    change_line server.conf server "$current 255.255.255.0" "$candidate 255.255.255.0"
    change_line nat vpn_network "$current/24" "$candidate/24"
}
change_key_data_ciphers() {
    local old
    valid_ciphers "$1" || { warn 'data_ciphers is AES-256-GCM, AES-128-GCM and CHACHA20-POLY1305, separated by colons.'; return "$ACT_INVALID"; }
    old=$(change_value data-ciphers)
    [[ $1 != "$old" ]] || return 0
    change_conf data-ciphers "$1" || return 1
    change_line server.conf data-ciphers "$old" "$1"
    CHANGE_RESEND=true
}
change_key_keepalive() {
    local value old
    valid_keepalive "$1" || { warn 'keepalive is two numbers such as "10 60", the second at least twice the first.'; return "$ACT_INVALID"; }
    value=$(awk '{print $1, $2}' <<<"$1")
    old=$(change_value keepalive)
    [[ $value != "$old" ]] || return 0
    change_conf keepalive "$value" || return 1
    change_line server.conf keepalive "$old" "$value"
}
change_key_verb() {
    local old
    valid_verb "$1" || { warn 'verb is a number from 0 to 6.'; return "$ACT_INVALID"; }
    old=$(change_value verb)
    [[ $1 != "$old" ]] || return 0
    change_conf verb "$1" || return 1
    change_line server.conf verb "$old" "$1"
}
change_listener_port() {
    # change_listener_port <udp|tcp> <port>: one of the listeners on another port, in any of the three forms, as the
    # menu's Settings > 2 > 4 checks it.
    local proto=$1 value=$2 udp tcp old share='' problem
    udp=$(listener_port udp "$CHANGE_WORK/server.conf") || udp=''
    tcp=$(listener_port tcp "$CHANGE_WORK/server.conf") || tcp=''
    [[ $value =~ ^[0-9]{1,5}$ ]] || { warn "${proto}_port is a number from 1024 to 65535$( [[ $proto == tcp ]] && printf ', or 443')."; return "$ACT_INVALID"; }
    value=$((10#$value))
    if [[ $proto == udp ]]; then
        [[ -n $udp ]] || { warn 'OpenVPN does not listen on UDP here: set protocol first, in the same plan before it.'; return "$ACT_INVALID"; }
        old=$udp
        valid_port "$value" || { warn 'The UDP port is a number from 1024 to 65535.'; return "$ACT_INVALID"; }
        if [[ $value != "$old" ]] && darban_port_busy udp "$value"; then CHANGE_WHY=port_in_use; warn "UDP $value is in use by another program."; return "$ACT_CONFLICT"; fi
        udp=$value
    else
        [[ -n $tcp ]] || { warn 'OpenVPN does not listen on TCP here: set protocol first, in the same plan before it.'; return "$ACT_INVALID"; }
        old=$tcp
        problem=$(tcp_port_problem "$value" "$old")
        case $problem in
            range) warn 'The TCP port is a number from 1024 to 65535, or 443.'; return "$ACT_INVALID" ;;
            link) warn "TCP $value is the link port."; return "$ACT_INVALID" ;;
            busy) CHANGE_WHY=port_in_use; warn "TCP $value is in use by another program."; return "$ACT_CONFLICT" ;;
        esac
        tcp=$value
    fi
    [[ $value != "$old" ]] || return 0
    if [[ -n $tcp ]]; then share=$(conf_port_share "$CHANGE_WORK/server.conf" 2>/dev/null) || share=''; fi
    conf_listeners_file "$udp" "$tcp" "$share" "$CHANGE_WORK/.t" "$CHANGE_WORK/server.conf" && mv -f -- "$CHANGE_WORK/.t" "$CHANGE_WORK/server.conf" || return 1
    change_line server.conf "${proto}_port" "$old" "$value"
    CHANGE_RESEND=true
    if [[ $proto == tcp && -n $share ]]; then CHANGE_LINKS_MOVE=true; fi
}
change_key_udp_port() { change_listener_port udp "$1"; }
change_key_tcp_port() { change_listener_port tcp "$1"; }
change_key_protocol() {
    # protocol=udp|tcp|both: the listeners of Settings > 2 > 3. A port the new form needs and the old one had not is a
    # free one, as the menu offers it; the plan shows it, and a udp_port or tcp_port after it in the plan moves it.
    local new=$1 mode udp tcp old_udp old_tcp version
    case $new in udp|tcp|both) ;; *) warn 'protocol is udp, tcp or both.'; return "$ACT_INVALID" ;; esac
    mode=$(server_mode "$CHANGE_WORK/server.conf") || { warn 'server.conf has no listener form this tool knows.'; return "$ACT_UNAVAILABLE"; }
    [[ $new != "$mode" ]] || return 0
    if [[ $new == both ]] && ! openvpn_at_least "$OPENVPN_BOTH_MIN"; then
        version=$(openvpn_version) || version=''
        warn "Both needs OpenVPN $OPENVPN_BOTH_MIN or newer; this server has ${version:-an unknown version}."
        return "$ACT_UNAVAILABLE"
    fi
    if conf_port_share "$CHANGE_WORK/server.conf" >/dev/null 2>&1; then
        warn "The TCP port is shared with the link page: stop sharing it first, with port_share=no in the same plan, or change the protocol from the menu (Settings $S_CRUMB 2 $S_CRUMB 3)."
        return "$ACT_CONFLICT"
    fi
    old_udp=$(listener_port udp "$CHANGE_WORK/server.conf") || old_udp=''
    old_tcp=$(listener_port tcp "$CHANGE_WORK/server.conf") || old_tcp=''
    udp=$old_udp tcp=$old_tcp
    if [[ $new != tcp && -z $udp ]]; then udp=$(darban_free_port udp "$tcp" "$LINK_PORT"); fi
    if [[ $new != udp && -z $tcp ]]; then tcp=$(darban_free_port tcp "$udp" "$LINK_PORT"); fi
    if [[ $new == udp ]]; then tcp=''; fi
    if [[ $new == tcp ]]; then udp=''; fi
    conf_listeners_file "$udp" "$tcp" '' "$CHANGE_WORK/.t" "$CHANGE_WORK/server.conf" && mv -f -- "$CHANGE_WORK/.t" "$CHANGE_WORK/server.conf" || return 1
    change_line server.conf protocol "$mode" "$new"
    change_line server.conf udp_port "$old_udp" "$udp"
    change_line server.conf tcp_port "$old_tcp" "$tcp"
    CHANGE_RESEND=true
}
change_key_port_share() {
    # port_share=yes|no: the OpenVPN TCP port also serves the link page (Settings > 2 > 5), as set_port_share checks it.
    # The line of server.conf is here; the link service follows it (change_services_before, change_services_after).
    local new=$1 old=no udp tcp share='' link rc=0
    case $new in yes|no) ;; *) warn 'port_share is yes or no.'; return "$ACT_INVALID" ;; esac
    conf_port_share "$CHANGE_WORK/server.conf" >/dev/null 2>&1 || rc=$?
    if (( rc == 2 )); then warn 'server.conf has a port-share line this tool did not write. Change it by hand, or remove it first.'; return "$ACT_UNAVAILABLE"; fi
    if (( rc == 0 )); then old=yes; fi
    [[ $new != "$old" ]] || return 0
    udp=$(listener_port udp "$CHANGE_WORK/server.conf") || udp=''
    tcp=$(listener_port tcp "$CHANGE_WORK/server.conf") || tcp=''
    if [[ $new == yes ]]; then
        [[ -n $tcp ]] || { warn 'OpenVPN does not listen on TCP here, so it has no port to share: set protocol=tcp or protocol=both in the same plan.'; return "$ACT_INVALID"; }
        link=$(change_link_port_in "$CHANGE_WORK/config")
        share=$(darban_free_port tcp "$tcp" "$udp" "$link") || return 1
    else
        # Links get a port of their own again. One that was never chosen is chosen here, since nothing else writes the
        # settings file while the change waits.
        change_need_config || return
        if [[ -z $(change_link_port_in "$CHANGE_WORK/config") ]]; then
            link=$(next_link_port) || { CHANGE_WHY=port_in_use; warn "Ports ${LINK_PORT_CHOICES// /, } are all used by other programs: add link_port to the same plan."; return "$ACT_CONFLICT"; }
            change_config_set LINK_PORT "$link" || return 1
            change_line config LINK_PORT '' "$link"
        fi
    fi
    conf_listeners_file "$udp" "$tcp" "$share" "$CHANGE_WORK/.t" "$CHANGE_WORK/server.conf" && mv -f -- "$CHANGE_WORK/.t" "$CHANGE_WORK/server.conf" || return 1
    change_line server.conf port_share "$old" "$new"
    CHANGE_LINKS_MOVE=true
}
change_link_port_in() {
    # change_link_port_in <settings file>: its link port, or nothing when none was chosen yet.
    awk -F= '$1 == "LINK_PORT" && $2 ~ /^[0-9]+$/ {v = $2} END {if (v != "") print v}' "$1" 2>/dev/null || true
}
change_config_get() {
    # change_config_get <setting>: its value in the plan's copy of the settings file, read as load_config reads it.
    local CONFIG_FILE=$CHANGE_WORK/config
    ( load_config >/dev/null 2>&1; (( ! CONFIG_UNCHECKED )) || exit 1; printf '%s' "${!1}" )
}
change_config_set() {
    # change_config_set <setting> <value>: the plan's copy of the settings file with that setting changed, written by
    # config_write as save_config writes it, so a plan and the menu give the same file.
    local CONFIG_FILE=$CHANGE_WORK/config
    ( load_config >/dev/null 2>&1; (( ! CONFIG_UNCHECKED )) || exit 1
      printf -v "$1" '%s' "$2"; config_write "$CHANGE_WORK/.c" ) && mv -f -- "$CHANGE_WORK/.c" "$CHANGE_WORK/config"
}
change_need_config() {
    [[ -f $CHANGE_WORK/config ]] && return 0
    warn "$CONFIG_FILE is missing, so this setting cannot be planned. Set it from the menu."
    return "$ACT_UNAVAILABLE"
}
change_key_link_port() {
    # link_port=N: the TCP port of the link page (Settings > 4), as act_set_link_port checks it.
    local value=$1 old tcp
    change_need_config || return
    valid_link_port "$value" || { warn 'link_port is a number from 1 to 65535.'; return "$ACT_INVALID"; }
    value=$((10#$value))
    if conf_port_share "$CHANGE_WORK/server.conf" >/dev/null 2>&1; then
        warn "Links use the OpenVPN TCP port while it is shared with the link page: turn sharing off first, with port_share=no in the same plan, or from the menu (Settings $S_CRUMB 2 $S_CRUMB 5)."
        return "$ACT_CONFLICT"
    fi
    tcp=$(listener_port tcp "$CHANGE_WORK/server.conf" 2>/dev/null) || tcp=''
    if [[ $value == "$tcp" ]]; then warn "TCP $value is the OpenVPN TCP port."; return "$ACT_CONFLICT"; fi
    old=$(change_config_get LINK_PORT) || return 1
    [[ $value != "$old" ]] || return 0
    if tcp_port_taken "$value"; then CHANGE_WHY=port_in_use; warn "TCP $value is already used by another program."; return "$ACT_CONFLICT"; fi
    change_config_set LINK_PORT "$value" || return 1
    change_line config LINK_PORT "$old" "$value"
    CHANGE_LINKS_MOVE=true
}
change_key_tcp_mss() {
    # tcp_mss=N, or 0 or empty for the default: the TCP MSS of the NAT rules (Advanced), written by darban_nat_rules
    # as mss_apply writes them.
    local value=$1 old net iface
    change_need_config || return
    if [[ $value == 0 ]]; then value=''; fi
    if [[ -n $value ]] && ! config_valid tcp_mss "$value"; then
        warn "tcp_mss is a whole number from $DARBAN_MSS_MIN to $DARBAN_MSS_MAX, or 0 for the default."
        return "$ACT_INVALID"
    fi
    if [[ -n $value ]]; then value=$((10#$value)); fi
    if [[ $value == "$DARBAN_MSS_DEFAULT" ]]; then value=''; fi
    [[ -f $CHANGE_WORK/nat ]] || { warn 'NAT on this server was not set up by this tool, so it has no TCP MSS rule to change.'; return "$ACT_UNAVAILABLE"; }
    old=$(change_config_get TCP_MSS) || return 1
    [[ $value != "$old" ]] || return 0
    net=$(darban_conf_net "$CHANGE_WORK/server.conf")
    iface=$(darban_nat_iface "$CHANGE_WORK/nat" 2>/dev/null) || iface=''
    if ! valid_ipv4 "${net:-}" || [[ ! $iface =~ ^[A-Za-z0-9_.@-]+$ ]]; then
        warn 'server.conf has no single /24 VPN network, or NAT names no outgoing interface.'
        return "$ACT_UNAVAILABLE"
    fi
    DARBAN_MSS=${value:-$DARBAN_MSS_DEFAULT} darban_nat_rules "$net" "$iface" >"$CHANGE_WORK/nat" || return 1
    change_config_set TCP_MSS "$value" || return 1
    change_line config TCP_MSS "$old" "$value"
    change_line nat tcp_mss "${old:-$DARBAN_MSS_DEFAULT}" "${value:-$DARBAN_MSS_DEFAULT}"
}
change_key_server_address() {
    # server_address=HOST: the address new profiles point to (Settings > 1), as act_set_domain writes it.
    local value=${1,,} old
    valid_server_address "$value" || { warn 'server_address is a hostname such as vpn.example.com, or an IPv4 address such as 203.0.113.10.'; return "$ACT_INVALID"; }
    [[ -f $CHANGE_WORK/domain ]] || { warn "$DOMAIN_FILE is missing: set the server address from the menu first (Settings $S_CRUMB 1)."; return "$ACT_UNAVAILABLE"; }
    old=$(head -n 1 "$CHANGE_WORK/domain")
    [[ $value != "$old" ]] || return 0
    printf '%s\n' "$value" >"$CHANGE_WORK/domain" || return 1
    change_line domain address "$old" "$value"
    CHANGE_RESEND=true
    CHANGE_LINKS_MOVE=true
}
change_cert_service_ready() {
    # The running link service can take another certificate while it runs. One that has just started says so a moment
    # later. 0 too when none runs.
    local attempt
    for attempt in 1 2 3 4 5 6 7 8 9 10; do
        if ! systemctl is-active --quiet darban-links.service 2>/dev/null || link_service_reloadable; then return 0; fi
        sleep 0.2
    done
    return 1
}
change_cert_ready() {
    # change_cert_ready <host> <source>: that source has a certificate for the link page now (LCC_*), and the running
    # link service can take it. The plan asks it, and the apply again under the lock. ACT_UNAVAILABLE: it cannot be chosen.
    if ! link_cert_choice "$1" "$2"; then warn "$(link_cert_why "$2" "$LCC_REASON")"; return "$ACT_UNAVAILABLE"; fi
    change_cert_service_ready && return 0
    warn 'The link service still runs the version from before the last update, which cannot take another certificate while it runs. It ends a minute after the last link; or restart it, which stops a download in progress: sudo systemctl restart darban-links.service'
    return "$ACT_UNAVAILABLE"
}
change_key_link_cert() {
    # link_cert=letsencrypt|tool|own|self: where the certificate of the link page comes from (Settings > 5). Nothing is
    # asked of the network, and a path is never taken or shown. Only "source" is kept in the plan (cert): the apply copies
    # or makes the pair. A certificate of the same source that was renewed there is a change too.
    local new=$1 host old end_old='' end_new='' same=no lines
    case $new in letsencrypt|tool|own|self) ;; *) warn 'link_cert is letsencrypt, tool, own or self. It takes no path.'; return "$ACT_INVALID" ;; esac
    if [[ -f $CHANGE_WORK/cert ]]; then warn 'link_cert is in this plan twice.'; return "$ACT_INVALID"; fi
    printf 'cert\t%s\n' "$(change_hash "$LINK_CERT")" >>"$CHANGE_WORK/reads" || return 1
    host=$(head -n 1 "$CHANGE_WORK/domain" 2>/dev/null) || host=''
    old=$(link_cert_choice_now)
    change_cert_ready "$host" "$new" || return
    if [[ $new == self ]]; then
        # One that is self-signed already and can still be used stays; another is made only for another address or age.
        if [[ $old == self ]] && link_cert_usable "$host"; then same=yes; fi
        end_new=$(date -u -d '+90 days' +%F)
    else
        if [[ $old == "$new" ]] && cmp -s -- "$LCC_CERT" "$LINK_CERT" && cmp -s -- "$LCC_KEY" "$LINK_KEY"; then same=yes; fi
        end_new=$(cert_end_date "$LCC_CERT") || end_new=''
    fi
    [[ $same == no ]] || return 0
    if [[ -s $LINK_CERT ]]; then end_old=$(cert_end_date "$LINK_CERT") || end_old=''; fi
    printf 'source\t%s\n' "$new" >"$CHANGE_WORK/cert" || return 1
    lines=$(wc -l <"$CHANGE_WORK/changes")
    change_line links link_cert "$old" "$new"
    change_line links valid_until "$end_old" "$end_new"
    # The same source and the same last day, and another certificate.
    if [[ $(wc -l <"$CHANGE_WORK/changes") == "$lines" ]]; then change_line links certificate current renewed; fi
}
change_key_restart() {
    # restart=yes: OpenVPN restarted, as Settings > 6 does, with the rollback of every plan around it.
    [[ $1 == yes ]] || { warn 'restart takes yes.'; return "$ACT_INVALID"; }
    change_line openvpn restart no yes
}
change_prepare() {
    # change_prepare <folder> <key=value>...: the current files and their hashes, then each key in its order on the
    # copies, but port_share=no before the others, which it can make possible, and port_share=yes after them, since it
    # needs the listeners. link_cert comes last of all, since the certificate has to be for the server address of the plan.
    # Sets CHANGE_RESEND, CHANGE_LINKS_MOVE and CHANGE_CERT_MISMATCH, and writes "services" in the folder when the link
    # service changes too, and "cert" when its certificate does. Returns what the first key that is refused returns, with
    # its reason said.
    local pair key value name old new rc=0
    local -a first=() rest=() last=() certs=()
    CHANGE_WORK=$1
    shift
    for pair in "$@"; do
        case $pair in port_share=no) first+=("$pair") ;; port_share=yes) last+=("$pair") ;; link_cert=*) certs+=("$pair") ;; *) rest+=("$pair") ;; esac
    done
    set -- "${first[@]}" "${rest[@]}" "${last[@]}" "${certs[@]}"
    CHANGE_RESEND=false
    CHANGE_LINKS_MOVE=false
    CHANGE_CERT_MISMATCH=false
    : >"$CHANGE_WORK/changes"
    : >"$CHANGE_WORK/reads"
    for name in server.conf nat config domain; do
        printf '%s\t%s\n' "$name" "$(change_hash "$(change_path "$name")")" >>"$CHANGE_WORK/reads"
    done
    cp -- "$DARBAN_SERVER_CONF" "$CHANGE_WORK/server.conf" || return 1
    if [[ -f $CONFIG_DIR/nat.nft ]]; then cp -- "$CONFIG_DIR/nat.nft" "$CHANGE_WORK/nat" || return 1; fi
    if [[ -f $CONFIG_FILE ]]; then cp -- "$CONFIG_FILE" "$CHANGE_WORK/config" || return 1; fi
    if [[ -f $DOMAIN_FILE ]]; then cp -- "$DOMAIN_FILE" "$CHANGE_WORK/domain" || return 1; fi
    for pair in "$@"; do
        key=${pair%%=*} value=${pair#*=}
        case " $CHANGE_KEYS " in *" $key "*) ;; *) warn "No such key: $(safe_text "$key")."; return "$ACT_INVALID" ;; esac
        "change_key_$key" "$value" || { rc=$?; return "$rc"; }
    done
    install -d -m 700 "$CHANGE_WORK/files" || return 1
    if ! cmp -s -- "$CHANGE_WORK/server.conf" "$DARBAN_SERVER_CONF"; then
        server_listeners "$CHANGE_WORK/server.conf" >/dev/null || { warn 'The prepared server.conf is not in a form this tool knows.'; return 1; }
        mv -f -- "$CHANGE_WORK/server.conf" "$CHANGE_WORK/files/server.conf" || return 1
    fi
    if [[ -f $CHANGE_WORK/nat ]] && ! cmp -s -- "$CHANGE_WORK/nat" "$CONFIG_DIR/nat.nft"; then
        nft -c -f "$CHANGE_WORK/nat" >/dev/null 2>&1 || { warn 'nft refused the prepared NAT rules.'; return 1; }
        mv -f -- "$CHANGE_WORK/nat" "$CHANGE_WORK/files/nat" || return 1
    fi
    if [[ -f $CHANGE_WORK/config ]] && ! cmp -s -- "$CHANGE_WORK/config" "$CONFIG_FILE"; then
        "$DARBAN_CORE" config check --file "$CHANGE_WORK/config" >/dev/null 2>&1 || { warn 'The prepared settings file has a value the schema refuses.'; return 1; }
        mv -f -- "$CHANGE_WORK/config" "$CHANGE_WORK/files/config" || return 1
    fi
    if [[ -f $CHANGE_WORK/domain ]] && ! cmp -s -- "$CHANGE_WORK/domain" "$DOMAIN_FILE"; then
        mv -f -- "$CHANGE_WORK/domain" "$CHANGE_WORK/files/domain" || return 1
        # Said, not refused: the link page still opens, with a warning of the browser, until its certificate follows.
        if [[ ! -f $CHANGE_WORK/cert && -s $LINK_CERT ]] && ! cert_covers "$LINK_CERT" "$(head -n 1 "$CHANGE_WORK/files/domain")"; then CHANGE_CERT_MISMATCH=true; fi
    fi
    old=$(change_share_of "$DARBAN_SERVER_CONF")
    new=$(change_share_of "$(change_file_of "$CHANGE_WORK" server.conf)")
    if [[ $old != "$new" ]]; then
        printf 'share_old\t%s\nshare_new\t%s\n' "$old" "$new" >"$CHANGE_WORK/services" || return 1
        change_services_check "$CHANGE_WORK" || return
    fi
    rm -f -- "$CHANGE_WORK/server.conf" "$CHANGE_WORK/nat" "$CHANGE_WORK/config" "$CHANGE_WORK/domain"
}
change_where() {
    case $1 in nat) printf 'NAT' ;; config) printf 'settings' ;; domain) printf 'server address' ;; links) printf 'link page' ;; openvpn) printf 'OpenVPN' ;; *) printf '%s' "$1" ;; esac
}
change_say() {
    # change_say <changes file>: the difference, for a person.
    local where field old new
    while IFS=$'\t' read -r where field old new; do
        if [[ $old == - ]]; then old=none; fi
        if [[ $new == - ]]; then new=none; fi
        bullet "$(change_where "$where"): $field, $(safe_text "$old") to $(safe_text "$new")"
    done <"$1"
}
change_show() {
    # change_show <key=value>...: what the menu's change would change, from the same code as a plan, before the
    # menu asks. Nothing is kept and no lock is taken; the action checks everything again under the lock.
    local work CHANGE_WHY='' rc=0
    work=$(mktemp -d) || return 0
    change_prepare "$work" "$@" >/dev/null 2>&1 || rc=$?
    if (( rc == 0 )) && [[ -s $work/changes ]]; then
        printf '%sWhat changes:%s\n' "$C_BOLD" "$C_RESET" || true
        change_say "$work/changes"
        say
    fi
    rm -rf -- "$work"
}
change_prune_plans() {
    local dir now expires
    now=$(change_now)
    for dir in "$CHANGE_DIR"/plans/*/ "$CHANGE_DIR"/plans/.new-*/; do
        [[ -d $dir ]] || continue
        expires=$(change_field "$dir/plan" expires)
        if [[ ! $expires =~ ^[0-9]+$ ]] || (( expires <= now )); then rm -rf -- "$dir"; fi
    done
}

# ---------- the link service, for a change of port-share ----------
# An apply changes what runs now: OpenVPN's line, the folder of port-share, links.env and the link service. What the next
# boot reads changes only at confirm: the service enabled, its drop-in and the tmpfiles rule. A boot chooses what it
# starts before the boot unit runs, so a service the apply had disabled would stay down in the boot that rolls the change
# back. pending/services holds the state from before: "state" (share_old and share_new, the local port of the link page
# or "-"; enabled; active) and a copy of each file that was there ("dropin", "rule", "env").
change_file_of() {
    # change_file_of <plan> <name>: the file as the plan makes it, or the one in place when the plan leaves it.
    if [[ -f $1/files/$2 ]]; then printf '%s\n' "$1/files/$2"; else change_path "$2"; fi
}
change_share_of() {
    # change_share_of <server.conf>: the local port this tool's port-share line hands links to, or "-".
    conf_port_share "$1" 2>/dev/null || printf -- '-\n'
}
change_services() { [[ -d $CHANGE_DIR/pending/services ]]; }
change_services_get() { change_field "$CHANGE_DIR/pending/services/state" "$1"; }
change_services_path() {
    case $1 in dropin) printf '%s\n' "$LINK_UNIT_DROPIN" ;; rule) printf '%s\n' "$PORT_SHARE_TMPFILES" ;; env) printf '%s\n' "$LINK_ENV" ;; *) return 1 ;; esac
}
change_links_enabled() { if systemctl is-enabled --quiet darban-links.service >/dev/null 2>&1; then printf 'yes\n'; else printf 'no\n'; fi; }
change_services_check() {
    # change_services_check <plan>: the link service can do what the plan asks of it, as this server is now. The plan asks
    # it, and the apply again under the lock, before anything changes. ACT_CONFLICT: a port clashes, or is taken
    # (CHANGE_WHY port_in_use); ACT_UNAVAILABLE: no server address, or no certificate the link page can use.
    local share host port tcp
    [[ -f $1/services ]] || return 0
    share=$(change_field "$1/services" share_new)
    if [[ $share != - ]]; then
        host=$(head -n 1 "$(change_file_of "$1" domain)" 2>/dev/null) || host=''
        [[ -n $host ]] && valid_server_address "$host" || { warn "Set the server address first: Settings $S_CRUMB 1."; return "$ACT_UNAVAILABLE"; }
        # With link_cert in the plan it is the new certificate that counts, and change_cert_ready asks about that one.
        if [[ ! -f $1/cert ]] && ! link_cert_usable "$host" 0; then
            warn "The link page has no certificate it can use for $(safe_text "$host"). Add link_cert to the same plan, such as link_cert=self, or get one first: Settings $S_CRUMB 5."
            return "$ACT_UNAVAILABLE"
        fi
        if darban_port_busy tcp "$share"; then CHANGE_WHY=port_in_use; warn "TCP $share on this server, chosen for the link page, is used by another program now. Make the plan again."; return "$ACT_CONFLICT"; fi
        return 0
    fi
    port=$(change_link_port_in "$(change_file_of "$1" config)")
    tcp=$(listener_port tcp "$(change_file_of "$1" server.conf)") || tcp=''
    if [[ -z $port || $port == "$tcp" ]]; then warn 'Links need a port of their own, other than the OpenVPN TCP port: add link_port to the same plan.'; return "$ACT_CONFLICT"; fi
    if tcp_port_taken "$port"; then CHANGE_WHY=port_in_use; warn "TCP $port, the port for links, is used by $(safe_text "$(tcp_port_program "$port")"): add another link_port to the same plan."; return "$ACT_CONFLICT"; fi
}
change_services_save() {
    # change_services_save <record> <plan>: the state of the link service now, into a record that is being made.
    local name path active=no
    [[ -f $2/services ]] || return 0
    install -d -m 700 "$1/services" || return 1
    for name in dropin rule env; do
        path=$(change_services_path "$name") || return 1
        if [[ -e $path ]]; then cp -a -- "$path" "$1/services/$name" || return 1; fi
    done
    if systemctl is-active --quiet darban-links.service 2>/dev/null; then active=yes; fi
    { cat -- "$2/services" && printf 'enabled\t%s\nactive\t%s\n' "$(change_links_enabled)" "$active"; } >"$1/services/state"
}
change_services_file_back() {
    # change_services_file_back <dropin|rule|env>: the file as the record has it, by one rename, or gone when there was none.
    local saved=$CHANGE_DIR/pending/services/$1 path
    path=$(change_services_path "$1") || return 1
    if [[ -e $saved ]]; then
        if cmp -s -- "$saved" "$path"; then return 0; fi
        [[ -d ${path%/*} ]] || install -d -m 755 "${path%/*}" || return 1
        cp -a -- "$saved" "$path.new" && sync && mv -f -- "$path.new" "$path" || { rm -f -- "$path.new"; return 1; }
    else
        rm -f -- "$path" || return 1
        if [[ $1 == dropin ]]; then rmdir -- "${path%/*}" 2>/dev/null || true; fi
    fi
}
change_services_boot_same() {
    # What the next boot reads is as the record has it: always so, unless a confirm began to change it.
    local name path saved
    [[ $(change_links_enabled) == "$(change_services_get enabled)" ]] || return 1
    for name in dropin rule; do
        path=$(change_services_path "$name") saved=$CHANGE_DIR/pending/services/$name
        if [[ -e $saved ]]; then cmp -s -- "$saved" "$path" || return 1; elif [[ -e $path ]]; then return 1; fi
    done
}
change_services_boot_back() {
    # change_services_boot_back [boot]: what the next boot reads, as it was before the change. This boot has already
    # chosen what it starts, so at boot the link service is queued to start, or not to, and never waited for.
    local want
    change_services || return 0
    if change_services_boot_same; then return 0; fi
    want=$(change_services_get enabled)
    change_services_file_back dropin && change_services_file_back rule || return 1
    systemctl daemon-reload || return 1
    if [[ $want == yes ]]; then systemctl enable darban-links.service >/dev/null 2>&1 || return 1
    else systemctl disable darban-links.service >/dev/null 2>&1 || return 1; fi
    change_services_boot_same || return 1
    if [[ ${1:-} == boot ]]; then
        if [[ $want == yes ]]; then want=start; else want=stop; fi
        systemctl --no-block "$want" darban-links.service >/dev/null 2>&1 || return 1
    fi
}
change_services_before() {
    # change_services_before <old|new> [boot]: before OpenVPN starts with the files of that side: what the next boot reads
    # is the old state, and the folder of port-share is there when OpenVPN needs it.
    local rule
    change_services || return 0
    if [[ $1 == old ]] && { darban_failpoint change_boot_back || ! change_services_boot_back "${2:-}"; }; then CHANGE_STEP='putting back what starts the link page at boot'; return 1; fi
    if [[ $(change_services_get "share_$1") == - ]]; then return 0; fi
    # The rule itself stays away until the confirm, so this one is for now only.
    CHANGE_STEP="making $PORT_SHARE_DIR for OpenVPN"
    rule=$(mktemp --suffix=.conf) || return 1
    darban_tmp_register "$rule"
    port_share_rule_write "$rule" && port_share_dir_make "$rule" || return 1
}
change_services_after() {
    # change_services_after <old|new> [boot]: once OpenVPN runs with the files of that side: the link service listens where
    # they say, and has to answer there. One that did not run before the change is started as well as it can be, and
    # does not hold a rollback up. At boot only links.env is put back: the service, when enabled, starts after the unit.
    local share must=yes
    change_services || return 0
    share=$(change_services_get "share_$1")
    if [[ $1 == old && $(change_services_get active) != yes ]]; then must=no; fi
    if [[ ${2:-} == boot ]]; then
        change_services_file_back env || { CHANGE_STEP="writing $LINK_ENV"; return 1; }
        if [[ $share == - ]]; then rm -rf -- "$PORT_SHARE_DIR"; fi
        return 0
    fi
    # The settings file may be another one now, and the port of links is read from it.
    LINK_PORT=$(change_link_port_in "$CONFIG_FILE")
    if [[ $share != - ]]; then
        if darban_failpoint "change_links_$1" || ! port_share_service_now "$(domain)"; then
            if [[ $must == yes ]]; then CHANGE_STEP="the link page answering on 127.0.0.1:$share"; return 1; fi
        fi
        return 0
    fi
    if [[ -z $LINK_PORT ]]; then
        # Links never had a port of their own before the change, so none from then can be open on one.
        systemctl stop darban-links.service >/dev/null 2>&1 || true
    elif darban_failpoint "change_links_$1" || ! link_service_own_port; then
        if [[ $must == yes ]]; then CHANGE_STEP="the link page answering on TCP $LINK_PORT"; return 1; fi
    fi
    if [[ $1 == old ]]; then
        if ! systemctl is-active --quiet darban-links.service 2>/dev/null; then change_services_file_back env || { CHANGE_STEP="writing $LINK_ENV"; return 1; }; fi
        rm -rf -- "$PORT_SHARE_DIR"
    fi
}
change_services_keep() {
    # A confirm: what the next boot reads follows the change. Fails when it does not, whatever it had changed by then.
    change_services || return 0
    if darban_failpoint change_keep; then return 1; fi
    if [[ $(change_services_get share_new) != - ]]; then
        port_share_boot_on && [[ $(change_links_enabled) == yes ]]
    else
        port_share_boot_off
        [[ ! -e $LINK_UNIT_DROPIN && ! -e $PORT_SHARE_TMPFILES && $(change_links_enabled) == no ]]
    fi
}

# ---------- the certificate of the link page ----------
# Every certificate and its key have a folder of their own (certs.sh), and one rename says which is in use. A change of
# link_cert copies or makes the new pair before the record, so a source that does not work changes nothing. pending/pair
# holds the ID of the pair from before ("old", "-" when there was none) and of the new one ("new"), and whether the link
# service ran ("active"); never a path or a key. Both folders stay as long as the change waits (link_pair_waits).
change_pair() { [[ -f $CHANGE_DIR/pending/pair ]]; }
change_pair_get() { change_field "$CHANGE_DIR/pending/pair" "$1"; }
change_cert_make() {
    # change_cert_make <plan>: the new pair in a folder of its own, checked there, as the server is now. Nothing uses it
    # yet. Sets CHANGE_PAIR_OLD and CHANGE_PAIR_NEW. ACT_UNAVAILABLE: the source has none any more, or the pair in use
    # could not be put back; 1: it could not be copied or made.
    local source host dir rc=0
    CHANGE_PAIR_OLD='' CHANGE_PAIR_NEW=''
    [[ -f $1/cert ]] || return 0
    source=$(change_field "$1/cert" source)
    host=$(head -n 1 "$(change_file_of "$1" domain)" 2>/dev/null) || host=''
    change_cert_ready "$host" "$source" || return
    link_pair_migrate || true
    if [[ ! -e $LINK_CERT && ! -e $LINK_KEY ]]; then
        CHANGE_PAIR_OLD=-
    elif ! link_pair_layout || ! CHANGE_PAIR_OLD=$(link_pair_current); then
        warn "The link page's certificate and key are not a pair this tool can put back, so a plan cannot change them. Change the certificate from the menu: Settings $S_CRUMB 5."
        return "$ACT_UNAVAILABLE"
    fi
    dir=$(link_pair_new) || { fail 'The new certificate could not be put in a folder of its own.'; return 1; }
    CHANGE_PAIR_NEW=${dir##*/}
    if darban_failpoint change_cert_copy; then rc=1
    elif [[ $source == self ]]; then link_pair_make "$dir" "$host" || rc=1
    elif [[ $source == letsencrypt ]]; then link_pair_copy "$dir" "$LCC_KIND" "$LCC_CERT" "$LCC_KEY" "$host" || rc=1
    else link_pair_copy "$dir" "$LCC_KIND" "$LCC_CERT" "$LCC_KEY" "$host" "$LCC_CERT" "$LCC_KEY" "$source" || rc=1
    fi
    if (( rc == 0 )); then change_die pair_made; return 0; fi
    change_cert_drop
    fail 'The new certificate could not be copied or made whole.'
    return 1
}
change_cert_drop() {
    # The new pair of an apply that stopped before its record: nothing ever used it.
    if [[ -n $CHANGE_PAIR_NEW ]]; then rm -rf -- "$LINK_PAIRS/pairs/$CHANGE_PAIR_NEW"; fi
    CHANGE_PAIR_NEW=''
}
change_pair_save() {
    # change_pair_save <record>: the two pairs, into a record that is being made.
    local active=no
    [[ -n $CHANGE_PAIR_NEW ]] || return 0
    if systemctl is-active --quiet darban-links.service 2>/dev/null; then active=yes; fi
    printf 'old\t%s\nnew\t%s\nactive\t%s\n' "$CHANGE_PAIR_OLD" "$CHANGE_PAIR_NEW" "$active" >"$1/pair"
}
change_pair_put() {
    # change_pair_put <old|new>: the pair of that side in use, by one rename. At boot this is all there is to do: the link
    # service starts after the boot unit, and reads the pair then.
    local id
    change_pair || return 0
    CHANGE_STEP='switching the certificate of the link page'
    if darban_failpoint "change_pair_$1"; then return 1; fi
    id=$(change_pair_get "$1")
    if [[ $id == - ]]; then link_pair_none; return; fi
    [[ $id =~ ^[A-Za-z0-9]+$ && -s $LINK_PAIRS/pairs/$id/fullchain.pem && -s $LINK_PAIRS/pairs/$id/privkey.pem ]] || return 1
    if link_pair_layout && [[ $(link_pair_current) == "$id" ]]; then return 0; fi
    link_pair_switch "$id"
}
change_pair_serve() {
    # change_pair_serve <old|new>: the link service, when it runs, answers with the pair of that side, without stopping a
    # download. One that ran before the change and shares the OpenVPN TCP port has to run; any other that is not running
    # reads the pair when it starts.
    local want active rc=0
    change_pair || return 0
    CHANGE_STEP='the link page answering with its certificate'
    active=$(change_pair_get active)
    if [[ $(change_pair_get "$1") == - ]]; then
        # There was no certificate, so no link page either.
        systemctl stop darban-links.service >/dev/null 2>&1 || true
        return 0
    fi
    if darban_failpoint "change_cert_$1"; then return 1; fi
    want=$(cert_fingerprint "$LINK_CERT") || want=''
    [[ -n $want ]] || return 1
    if systemctl is-active --quiet darban-links.service 2>/dev/null && [[ $(served_link_cert_fingerprint) == "$want" ]]; then return 0; fi
    change_cert_service_ready || true
    link_service_take || rc=$?
    case $rc in
        0) return 0 ;;
        2|4)
            if [[ $active != yes ]] || ! port_share_on; then return 0; fi
            if port_share_service_now "$(domain)" && link_service_serves "$want"; then return 0; fi ;;
        # One that cannot reload came after the apply; the old certificate matters more than its download.
        3) if [[ $1 == old ]] && link_service_restart 2>/dev/null && link_service_serves "$want"; then return 0; fi ;;
    esac
    return 1
}
change_pair_keep() {
    # A confirm, before its record goes, so one that died before this is made up for (change_ended): certbot's renewals of
    # this tool's certificate reach the links, as when the menu takes it (use_own_cert).
    change_pair && [[ $(link_cert_source) == letsencrypt ]] || return 0
    record_added "certbot_cert $CERT_NAME" || true
    set_link_renew_hook present || true
}
change_ended() {
    # change_ended <plan> <its outcome> [boot]: the outcome was written just before a crash: the change ended, and only its
    # record was left, with what a confirm does after its outcome.
    if [[ $2 == confirmed ]]; then change_pair_keep; fi
    change_forget "$1"
    change_links_end "${3:-}"
}
change_links_end() {
    # change_links_end [boot]: after a change ended, kept or rolled back, and its record went: the pair it no longer needs
    # goes, and a renewal that was put off is taken. Not at boot: nothing is started or waited for then, and the
    # five-minute check takes it.
    change_die ended
    link_pair_settle || true
    if [[ ${1:-} != boot ]]; then link_refresh_finish || true; fi
}

# ---------- putting files in place ----------
change_put_file() {
    # change_put_file <source> <target>: a copy beside the target, with its mode and owner, synced, then one rename.
    local tmp
    tmp=$(mktemp "${2%/*}/.darban-change.XXXXXXXX") || return 1
    if ! cat -- "$1" >"$tmp" || ! chmod --reference="$2" "$tmp" || ! chown --reference="$2" "$tmp" || ! sync || ! mv -f -- "$tmp" "$2"; then
        rm -f -- "$tmp"
        return 1
    fi
}
change_unbound_file() {
    # change_unbound_file: Unbound's file of this tool, from the settings and the gateway of server.conf, checked and
    # put in place by a rename, without starting Unbound: at boot, unbound.service starts after this and reads it.
    local gateway new
    gateway=$(dns_gateway) || { DNS_WHY='server.conf has no single /24 VPN network'; return 1; }
    new=$(mktemp "$UNBOUND_DIR/.darban.XXXXXXXX") || { DNS_WHY="could not write in $UNBOUND_DIR"; return 1; }
    darban_tmp_register "$new"
    if ! unbound_conf_text "$gateway" >"$new" || ! chmod 644 "$new"; then DNS_WHY='could not write its file'; return 1; fi
    if ! unbound-checkconf "$new" >/dev/null 2>&1; then DNS_WHY='unbound-checkconf refused the file'; return 1; fi
    mv -f -- "$new" "$UNBOUND_CONF" || { DNS_WHY='could not put its file in place'; return 1; }
}
change_restarts() {
    # change_restarts <folder of files> <changes>: OpenVPN restarts for them: server.conf changes, or a restart was asked.
    [[ -f $1/server.conf ]] || awk -F '\t' '$1 == "openvpn" && $2 == "restart" {f = 1} END {exit !f}' "$2" 2>/dev/null
}
change_put() {
    # change_put <old|new> [boot]: the files of that side of the waiting change in place, the NAT rules loaded, OpenVPN
    # restarted on its listeners when it has to be (change_restarts), Unbound on the gateway of the VPN network when it
    # moved, and the link service when the TCP port is shared with it or no longer is, or its certificate is another one.
    # Each step makes something so, whatever it was before, so this runs again after it stopped anywhere. CHANGE_STEP says
    # what failed.
    # At boot (darban-settings-boot.service, ordered before OpenVPN, darban-nat, Unbound and the link service) nothing is
    # restarted or waited for: OpenVPN's start waits for this unit, so a restart here would wait for that start, which
    # waits for it (a deadlock until the unit's timeout). The services start after it, with the files as they are now; one
    # that is somehow running already is only queued to restart (--no-block).
    local side=$1 boot=${2:-} dir=$CHANGE_DIR/pending/$1 file name target moved restarts=no
    moved=$(change_moved "$CHANGE_DIR/pending/changes")
    if change_restarts "$dir" "$CHANGE_DIR/pending/changes"; then restarts=yes; fi
    for file in "$dir"/*; do
        [[ -f $file ]] || continue
        name=${file##*/}
        target=$(change_path "$name") || { CHANGE_STEP="an unknown file $name"; return 1; }
        if darban_failpoint "change_put_$name" || ! change_put_file "$file" "$target"; then CHANGE_STEP="writing $target"; return 1; fi
        change_die "after_$name"
    done
    # The NAT file replaces its own table whole (darban_nat_rules), so loading it again is harmless.
    if [[ -f $dir/nat ]] && { darban_failpoint change_nft || ! nft -f "$CONFIG_DIR/nat.nft" >/dev/null 2>&1; }; then CHANGE_STEP='loading the NAT rules'; return 1; fi
    change_pair_put "$side" || return 1
    change_die after_pair
    change_services_before "$side" "$boot" || return 1
    change_die before_openvpn
    if [[ $boot == boot ]]; then
        if [[ $restarts == yes ]] && systemctl is-active --quiet "$DARBAN_UNIT" && ! systemctl --no-block restart "$DARBAN_UNIT"; then CHANGE_STEP='queueing a restart of OpenVPN'; return 1; fi
        if [[ $moved == yes && $DNS_SERVER == yes ]]; then
            change_unbound_file || { CHANGE_STEP="DNS on this server moving back: $DNS_WHY"; return 1; }
            if systemctl is-active --quiet unbound.service; then systemctl --no-block restart unbound.service >/dev/null 2>&1 || true; fi
        fi
        change_services_after "$side" boot
        return
    fi
    if [[ $restarts == yes ]] && { ! systemctl restart "$DARBAN_UNIT" || ! wait_for_listeners; }; then CHANGE_STEP="OpenVPN coming back on $(listeners_label)"; return 1; fi
    change_die after_openvpn
    if [[ $moved == yes && $DNS_SERVER == yes ]] && ! unbound_apply; then CHANGE_STEP="DNS on this server moving: $DNS_WHY"; return 1; fi
    change_services_after "$side" || return 1
    change_die after_links
    change_pair_serve "$side" || return 1
    change_die after_cert
}
change_moved() { if awk -F '\t' '$2 == "vpn_network" {f = 1} END {exit !f}' "$1" 2>/dev/null; then printf 'yes'; else printf 'no'; fi; }
change_rollback_locked() {
    # change_rollback_locked [plan] [boot] [incomplete]: under the CA lock, the pending change, or only that plan's, is
    # rolled back: its old files put back and checked as an apply is, or at boot only put back, for the services to start
    # with them (change_put). Only when every step worked is the outcome written, with the note given, and the record
    # removed. ACT_PARTIAL: a step failed, the record stays and the timer tries again; nothing says the settings are back.
    local want=${1:-} boot=${2:-} note=${3:-} plan known pending=$CHANGE_DIR/pending CHANGE_STEP=''
    change_waiting || return 0
    plan=$(change_field "$pending/record" plan)
    valid_change_id "$plan" || { fail "The record of the waiting change, $pending/record, cannot be read."; return 1; }
    # The timer of a change that has ended stops, so it does not run again every CHANGE_RETRY seconds.
    [[ -z $want || $want == "$plan" ]] || { change_disarm "$want"; return 0; }
    known=$(change_outcome "$plan")
    if [[ -n $known ]]; then
        change_ended "$plan" "$known" "$boot"
        info "The change $plan had ended already: $known."
        return 0
    fi
    critical_begin
    # From here on the new files are not all in place, so the change can no longer be confirmed, even when this
    # rollback stops half way.
    rm -f -- "$pending/complete" && sync || warn "Could not remove $pending/complete."
    if ! change_put old "$boot"; then
        critical_end
        urgent "The previous settings are NOT all back: $CHANGE_STEP failed. The change still waits, and the rollback is tried again in $CHANGE_RETRY seconds. See: sudo darban status"
        audit "settings change $plan: rollback did not finish ($CHANGE_STEP)"
        record partial settings "$plan" "rollback did not finish: $CHANGE_STEP" || true
        return "$ACT_PARTIAL"
    fi
    critical_end
    change_outcome_write "$plan" rolled_back "$note" || { urgent "The previous settings are back, but $CHANGE_DIR/outcomes could not be written."; record partial settings "$plan" 'the outcome could not be written' || true; return "$ACT_PARTIAL"; }
    change_forget "$plan"
    audit "settings change $plan was not confirmed and was rolled back"
    eventlog_add settings_rolled_back '' "$plan"
    if [[ $boot == boot ]]; then
        ok "Rolled back: the settings are as they were before the change $plan; OpenVPN starts with them."
    else
        ok "Rolled back: the settings are as they were before the change $plan. OpenVPN is listening on $(listeners_label)."
    fi
    record rolled_back "$plan"
    change_links_end "$boot"
}

# ---------- the actions ----------
act_settings_plan() {
    # act_settings_plan <key=value>...: a plan of the change, kept 10 minutes. Records: plan <ID> <expires>
    # <sessions cut or -> <resend profiles> <links open> <links move> <certificate not for the new address>, then change
    # <where> <field> <old or -> <new or -> for each line.
    # ACT_INVALID: a key or value refused, or nothing changes; ACT_CONFLICT: a change waits, or the value clashes
    # (CHANGE_WHY port_in_use for a port in use); ACT_UNAVAILABLE: this server's files are not in a form for it.
    local id work now expires sessions=0 links restarts=no where field old new rc=0
    change_dirs || return 1
    ca_lock || return 1
    if change_waiting; then fail 'A change waits for its confirmation; confirm it or let it roll back first. See it: sudo darban settings pending'; return "$ACT_CONFLICT"; fi
    server_listeners >/dev/null || { fail "server.conf has no listener form this tool knows."; return "$ACT_UNAVAILABLE"; }
    change_prune_plans
    id=$(change_new_id)
    valid_change_id "$id" || return 1
    work=$CHANGE_DIR/plans/.new-$id
    install -d -m 700 "$work" || return 1
    change_prepare "$work" "$@" || rc=$?
    if (( rc == 0 )) && [[ ! -s $work/changes ]]; then info 'Each value is the current one already; there is nothing to change.'; rc=$ACT_INVALID; fi
    if (( rc != 0 )); then rm -rf -- "$work"; return "$rc"; fi
    now=$(change_now)
    expires=$((now + CHANGE_PLAN_LIFE))
    # Nobody is disconnected by a change OpenVPN does not restart for.
    if change_restarts "$work/files" "$work/changes"; then restarts=yes sessions=$(change_sessions); fi
    links=$(links_open_count)
    printf 'id\t%s\nmade\t%s\nexpires\t%s\nsessions\t%s\nresend\t%s\nlinks_open\t%s\nlinks_move\t%s\n' "$id" "$now" "$expires" "$sessions" "$CHANGE_RESEND" "$links" "$CHANGE_LINKS_MOVE" >"$work/plan" \
        && sync && mv -f -T -- "$work" "$CHANGE_DIR/plans/$id" || { rm -rf -- "$work"; fail 'The plan could not be written.'; return 1; }
    ok "Plan $id, good for $((CHANGE_PLAN_LIFE / 60)) minutes:"
    change_say "$CHANGE_DIR/plans/$id/changes"
    if [[ $restarts == yes ]]; then
        bullet "OpenVPN restarts: ${sessions/#-/the} connected clients are disconnected for a few seconds"
    else
        bullet 'OpenVPN does not restart, so nobody is disconnected'
    fi
    if [[ $CHANGE_LINKS_MOVE == true ]]; then bullet "the address of links changes: the links open now ($links) may stop opening, so share them again"; fi
    if [[ $CHANGE_CERT_MISMATCH == true ]]; then bullet 'the certificate of the link page is not for the new address, so browsers warn until it follows: add link_cert to the plan, or change it afterwards'; fi
    if [[ -f $CHANGE_DIR/plans/$id/cert ]]; then bullet 'the link page takes the other certificate while it runs: no download stops'; fi
    if [[ $CHANGE_RESEND == true ]]; then bullet 'profiles must be shared again, since they carry this setting'; fi
    info "Apply it: sudo darban settings apply $id"
    record plan "$id" "$expires" "$sessions" "$CHANGE_RESEND" "$links" "$CHANGE_LINKS_MOVE" "$CHANGE_CERT_MISMATCH"
    while IFS=$'\t' read -r where field old new; do record change "$where" "$field" "$old" "$new"; done <"$CHANGE_DIR/plans/$id/changes"
}
act_settings_apply() {
    # act_settings_apply <plan>: the plan in place, after the pending record and the timer, and the record marked
    # complete. Record: applied <plan> <deadline>. ACT_NOT_FOUND: no such plan, or expired; ACT_CONFLICT: a change waits,
    # or (CHANGE_WHY plan_stale) a file the plan read has changed, or (port_in_use) a port was taken since; ACT_UNAVAILABLE:
    # OpenVPN is not running, the link page has no certificate any more, the one the plan chose is gone, or the timer could
    # not be armed; 1: the new certificate could not be copied, and nothing was changed; or a step did not work (OpenVPN or
    # the link page did not come back, the mark could not be written) and the change was rolled back;
    # ACT_PARTIAL: and the rollback did not finish.
    local id=$1 plan pending new_dir file name target now expires deadline actor=root CHANGE_STEP='' rc=0
    valid_change_id "$id" || { fail 'A plan ID is 32 hexadecimal digits.'; return "$ACT_NOT_FOUND"; }
    change_dirs || return 1
    ca_lock || return 1
    plan=$CHANGE_DIR/plans/$id pending=$CHANGE_DIR/pending new_dir=$CHANGE_DIR/pending.new
    [[ -f $plan/plan ]] || { fail 'No plan has this ID: it may have expired. Make it again: sudo darban settings plan'; return "$ACT_NOT_FOUND"; }
    now=$(change_now)
    expires=$(change_field "$plan/plan" expires)
    if [[ ! $expires =~ ^[0-9]+$ ]] || (( expires <= now )); then
        rm -rf -- "$plan"
        fail 'This plan has expired. Make it again: sudo darban settings plan'
        return "$ACT_NOT_FOUND"
    fi
    if change_waiting; then fail 'Another change waits for its confirmation. See it: sudo darban settings pending'; return "$ACT_CONFLICT"; fi
    while IFS=$'\t' read -r name file; do
        target=$(change_path "$name") || return 1
        if [[ $(change_hash "$target") != "$file" ]]; then
            CHANGE_WHY=plan_stale
            if [[ $name == cert ]]; then target='the certificate of the link page'; fi
            fail "The settings changed since this plan was made ($target). Nothing was changed; make the plan again."
            return "$ACT_CONFLICT"
        fi
    done <"$plan/reads"
    systemctl is-active --quiet "$DARBAN_UNIT" || { fail 'OpenVPN is not running; fix that first (sudo darban status). Nothing was changed.'; return "$ACT_UNAVAILABLE"; }
    change_services_check "$plan" || { rc=$?; info 'Nothing was changed.'; return "$rc"; }
    # Before the record: a certificate that cannot be taken changes nothing.
    change_cert_make "$plan" || { rc=$?; info 'Nothing was changed.'; return "$rc"; }
    if [[ ${SUDO_USER:-} =~ ^[A-Za-z_][A-Za-z0-9_.-]{0,31}$ ]]; then actor=$SUDO_USER; fi
    # The durable record first: the old files, the new ones, the state of the link service when it changes too, the two
    # pairs when its certificate does, and the deadline, synced, then one rename.
    rm -rf -- "$new_dir"
    install -d -m 700 "$new_dir" "$new_dir/old" "$new_dir/new" || { change_cert_drop; return 1; }
    for file in "$plan"/files/*; do
        [[ -f $file ]] || continue
        name=${file##*/}
        target=$(change_path "$name") || { change_cert_drop; return 1; }
        cp -a -- "$target" "$new_dir/old/$name" && cp -- "$file" "$new_dir/new/$name" || { rm -rf -- "$new_dir"; change_cert_drop; fail 'The record of the change could not be written. Nothing was changed.'; return 1; }
    done
    deadline=$((now + CHANGE_WAIT))
    cp -- "$plan/changes" "$new_dir/changes" && change_services_save "$new_dir" "$plan" && change_pair_save "$new_dir" \
        && printf 'plan\t%s\napplied\t%s\ndeadline\t%s\nactor\t%s\nlinks_move\t%s\n' "$id" "$now" "$deadline" "$actor" "$(change_field "$plan/plan" links_move)" >"$new_dir/record" \
        && sync && mv -T -- "$new_dir" "$pending" && sync \
        || { rm -rf -- "$new_dir"; change_cert_drop; fail 'The record of the change could not be written. Nothing was changed.'; return 1; }
    # Then the timer, which rolls it back whatever happens to this process, the program that asked or the VPN.
    if darban_failpoint change_arm || ! change_arm "$id" "$CHANGE_WAIT"; then
        rm -rf -- "$pending"
        change_cert_drop
        fail 'The timer that would roll the change back could not be armed (systemd-run). Nothing was changed.'
        return "$ACT_UNAVAILABLE"
    fi
    rm -rf -- "$plan"
    change_die pending
    critical_begin
    if ! change_put new || ! change_mark_complete; then
        critical_end
        warn "The change did not work: $CHANGE_STEP failed. Putting the previous settings back${S_ELL}"
        change_rollback_locked "$id" || rc=$?
        if (( rc != 0 )); then return "$ACT_PARTIAL"; fi
        fail 'Nothing was changed: the previous settings are back.'
        return 1
    fi
    critical_end
    audit "settings change $id applied; it is rolled back unless confirmed by $(date -u -d "@$deadline" '+%H:%M:%S UTC')"
    ok "Applied. OpenVPN is listening on $(listeners_label)."
    warn "Check that clients still connect, then confirm within $CHANGE_WAIT seconds, or it is rolled back: sudo darban settings confirm $id"
    record applied "$id" "$deadline"
}
change_say_incomplete() { fail 'The change was not complete, so it was not kept: it was rolled back.'; }
act_settings_confirm() {
    # act_settings_confirm <plan>: a person keeps the change. Only this writes "confirmed", and nothing in this tool
    # calls it by itself. Record: confirmed <plan>. ACT_NOT_FOUND: no such change; ACT_CONFLICT with CHANGE_WHY
    # confirm_expired: too late, and the change is rolled back (here, when the timer has not yet); ACT_CONFLICT without
    # it: the change is not complete, and is rolled back here; ACT_PARTIAL: such a rollback did not finish, or what starts
    # the link page at boot could be neither changed nor put back; 1: it could not be kept now, and still waits.
    local id=$1 plan deadline known rc=0
    valid_change_id "$id" || { fail 'A plan ID is 32 hexadecimal digits.'; return "$ACT_NOT_FOUND"; }
    change_dirs || return 1
    ca_lock || return 1
    plan=$(change_field "$CHANGE_DIR/pending/record" plan)
    known=$(change_outcome "$id")
    if change_waiting && [[ $plan == "$id" && -z $known ]]; then
        deadline=$(change_field "$CHANGE_DIR/pending/record" deadline)
        if [[ ! $deadline =~ ^[0-9]+$ ]] || (( $(change_now) >= deadline )); then
            warn "Too late: the change $id was to be confirmed by $(date -u -d "@${deadline:-0}" '+%H:%M:%S UTC'). Putting the previous settings back${S_ELL}"
            change_rollback_locked "$id" || rc=$?
            if (( rc != 0 )); then return "$ACT_PARTIAL"; fi
            CHANGE_WHY=confirm_expired
            fail 'The change was not confirmed in time, so it was rolled back.'
            return "$ACT_CONFLICT"
        fi
        # This holds the CA lock, which an apply holds until its end: a change without the mark is one whose apply (or
        # rollback) stopped half way, never one still going on.
        if ! change_complete; then
            warn "The change $id is not complete: it stopped half way, so it cannot be kept. Putting the previous settings back${S_ELL}"
            change_rollback_locked "$id" '' incomplete || rc=$?
            if (( rc != 0 )); then return "$ACT_PARTIAL"; fi
            change_say_incomplete
            return "$ACT_CONFLICT"
        fi
        # Before the outcome: were this process to die between the two, the change is not confirmed, and its rollback
        # puts back what the next boot reads too.
        if ! change_services_keep; then
            change_services_boot_back || rc=$?
            fail 'What starts the link page at boot could not be changed, so the change is not confirmed: it still waits, and is rolled back at its deadline.'
        elif change_die kept; ! change_outcome_write "$id" confirmed; then
            change_services_boot_back || rc=$?
            fail "The confirmation could not be written to $CHANGE_DIR/outcomes."
        else
            # OpenVPN hands over no connection any more, so nothing needs the folder.
            if change_services && [[ $(change_services_get share_new) == - ]]; then rm -rf -- "$PORT_SHARE_DIR"; fi
            change_die confirmed
            change_pair_keep
            change_forget "$id"
            audit "settings change $id confirmed"
            ok 'Confirmed: the change stays.'
            record confirmed "$id"
            change_links_end
            return 0
        fi
        (( rc != 0 )) || return 1
        record partial settings "$id" 'what starts the link page at boot is neither the old state nor the new one' || true
        return "$ACT_PARTIAL"
    fi
    if change_waiting && [[ $plan == "$id" ]]; then change_ended "$id" "$known"; fi
    case $known in
        confirmed) info 'This change was confirmed already; it stays.'; record confirmed "$id" ;;
        rolled_back)
            if [[ $(change_outcome_note "$id") == incomplete ]]; then change_say_incomplete; return "$ACT_CONFLICT"; fi
            CHANGE_WHY=confirm_expired; fail 'The change was not confirmed in time, so it was rolled back.'; return "$ACT_CONFLICT" ;;
        *) fail 'No change with this ID waits for its confirmation. See: sudo darban settings pending'; return "$ACT_NOT_FOUND" ;;
    esac
}
act_settings_pending() {
    # act_settings_pending: the change that waits, and the seconds left. Records: waiting <plan> <deadline> <seconds
    # left> <links move>, then change <where> <field> <old or -> <new or -> for each line; none when nothing waits. The text says
    # when the change is not complete; this takes no lock, so that may be an apply still going on.
    local plan deadline left moves=false where field old new
    if ! change_waiting; then info 'No change waits for its confirmation.'; return 0; fi
    plan=$(change_field "$CHANGE_DIR/pending/record" plan)
    deadline=$(change_field "$CHANGE_DIR/pending/record" deadline)
    valid_change_id "$plan" && [[ $deadline =~ ^[0-9]+$ ]] || { fail "The record of the waiting change cannot be read."; return 1; }
    left=$((deadline - $(change_now)))
    if (( left < 0 )); then left=0; fi
    kv Change "$plan"
    kv Left "$left seconds"
    change_say "$CHANGE_DIR/pending/changes"
    if change_moves_links; then moves=true; bullet 'the address of links changes: a link made now may stop opening if the change is rolled back'; fi
    if change_complete; then
        info "Keep it: sudo darban settings confirm $plan"
    else
        warn "Not complete: it is still being applied, or that stopped half way. One that stopped cannot be kept; it is rolled back at its deadline, or now with: sudo darban settings rollback $plan"
    fi
    record waiting "$plan" "$deadline" "$left" "$moves"
    while IFS=$'\t' read -r where field old new; do record change "$where" "$field" "$old" "$new"; done <"$CHANGE_DIR/pending/changes"
}
act_settings_certs() {
    # act_settings_certs: where the certificate of the link page comes from, and which of the four sources link_cert can
    # take now. It asks no network, changes nothing and takes no lock. Records: link_cert <source or ->, then cert_source
    # <source> <yes|no> <reason or -> for each (link_cert_choice names the reasons). No path: only Details in the menu
    # shows one.
    local host now source
    host=$(domain)
    now=$(link_cert_choice_now)
    kv 'In use' "${now:-none}"
    record link_cert "${now:--}"
    for source in letsencrypt tool own self; do
        if link_cert_choice "$host" "$source"; then
            kv "$source" 'can be chosen'
            record cert_source "$source" yes -
        else
            kv "$source" "$(link_cert_why "$source" "$LCC_REASON")"
            record cert_source "$source" no "$LCC_REASON"
        fi
    done
}
act_settings_rollback() {
    # act_settings_rollback [plan] [boot]: the timer's and the boot unit's, and root's to give up a change early. Record:
    # rolled_back <plan>. ACT_PARTIAL: it did not finish, the change still waits; at boot, the timer is armed to try again.
    local want=${1:-} boot=${2:-} plan rc=0
    if [[ -n $want ]] && ! valid_change_id "$want"; then fail 'A plan ID is 32 hexadecimal digits.'; return "$ACT_NOT_FOUND"; fi
    if ! change_waiting; then info 'No change waits; there is nothing to roll back.'; if [[ -n $want ]]; then change_disarm "$want"; fi; return 0; fi
    plan=$(change_field "$CHANGE_DIR/pending/record" plan)
    if ! ca_lock; then
        if [[ -n $boot ]] && valid_change_id "$plan"; then change_arm "$plan" "$CHANGE_RETRY" boot || true; fi
        return 1
    fi
    change_rollback_locked "$want" "$boot" || rc=$?
    if (( rc != 0 )) && [[ -n $boot ]] && valid_change_id "$plan"; then change_arm "$plan" "$CHANGE_RETRY" boot || true; fi
    return "$rc"
}

# ---------- group 2: darban settings set (G17) ----------
# Each setter runs the act_ function of the menu's screen, under the CA lock the caller took, so the value now is the
# one the file holds under the lock, never one a caller saw. A value that is the current one already changes nothing
# and is not an error.
settings_same() { info "$1 is $2 already; nothing changed."; record setting "$1" "${2:-none}"; }
settings_set_download_ssh_host() {
    if [[ $1 == "$DOWNLOAD_SSH_HOST" ]]; then settings_same download_ssh_host "$1"; return 0; fi
    act_set_download_access "$1" "$DOWNLOAD_SSH_PORT" "$DOWNLOAD_SSH_USER"
}
settings_set_download_ssh_port() {
    if [[ $1 == "$DOWNLOAD_SSH_PORT" ]]; then settings_same download_ssh_port "$1"; return 0; fi
    act_set_download_access "$DOWNLOAD_SSH_HOST" "$1" "$DOWNLOAD_SSH_USER"
}
settings_set_download_ssh_user() {
    if [[ $1 == "$DOWNLOAD_SSH_USER" ]]; then settings_same download_ssh_user "$1"; return 0; fi
    act_set_download_access "$DOWNLOAD_SSH_HOST" "$DOWNLOAD_SSH_PORT" "$1"
}
settings_set_client_days() {
    local value=${1:-0}
    if [[ $value == 0 && -z $CLIENT_CERT_DAYS ]] || { [[ $value =~ ^[0-9]+$ ]] && [[ $((10#$value)) == "$CLIENT_CERT_DAYS" ]]; }; then
        settings_same client_days "${CLIENT_CERT_DAYS:-default}"; return 0
    fi
    act_set_client_days "$value"
}
settings_set_link_hours() {
    if [[ $1 =~ ^[0-9]{1,2}$ && $((10#$1)) == "$(link_hours)" ]]; then settings_same link_hours "$(link_hours)"; return 0; fi
    act_set_link_hours "$1"
}
settings_set_user_ending_days() {
    local value=${1:-3}
    if [[ $value =~ ^[0-9]{1,2}$ && $((10#$value)) == "$(user_ending_days)" ]]; then
        settings_same user_ending_days "$(user_ending_days)"; return 0
    fi
    act_set_user_ending_days "$value"
}
settings_set_user_volume_percent() {
    local value=${1:-90}
    if [[ $value =~ ^[0-9]{1,2}$ && $((10#$value)) == "$(user_volume_percent)" ]]; then
        settings_same user_volume_percent "$(user_volume_percent)"; return 0
    fi
    act_set_user_volume_percent "$value"
}
settings_set_renew_remaining() {
    local value=${1:-fresh}
    if [[ $value == "$(renew_remaining)" ]]; then settings_same renew_remaining "$value"; return 0; fi
    act_set_renew_remaining "$value"
}
settings_set_update_check() {
    case $1 in yes|no) ;; *) warn 'update_check is yes or no.'; return "$ACT_INVALID" ;; esac
    if [[ $1 == "$UPDATE_CHECK" ]]; then settings_same update_check "$1"; return 0; fi
    act_toggle_update_notice
}
settings_set_countries() {
    local want
    want=$(printf '%s' "$1" | tr -s ' ' | sed 's/^ //; s/ $//')
    if [[ $want == "$BLOCK_COUNTRIES" ]]; then settings_same countries "$want"; return 0; fi
    act_set_countries "$want"
}
settings_set_country_direct() {
    if [[ $1 == "$COUNTRY_DIRECT" ]]; then settings_same country_direct "$1"; return 0; fi
    act_set_country_mode "$1"
}
settings_set_blocked_addresses() {
    # The whole list of the owner's own blocked addresses, each written as its network, in one change of the rules.
    local item entry items=() list=()
    read -ra items <<<"$1"
    for item in "${items[@]}"; do
        valid_block_entry "$item" || { warn "$(safe_text "$item") is not a public IPv4 address, or a range of them no larger than /8."; return "$ACT_INVALID"; }
        entry=$("$DARBAN_CORE" geo entry "$item") || return "$ACT_INVALID"
        [[ " ${list[*]} " == *" $entry "* ]] || list+=("$entry")
    done
    if (( ${#list[@]} > BLOCK_EXTRA_MAX )); then fail "At most $BLOCK_EXTRA_MAX addresses of your own can be blocked."; return "$ACT_INVALID"; fi
    if [[ ${list[*]} == "$BLOCK_EXTRA" ]]; then settings_same blocked_addresses "$BLOCK_EXTRA"; return 0; fi
    blocked_needs_full_tunnel || return "$ACT_CONFLICT"
    blocked_commit "$BLOCK_COUNTRIES" "${list[*]}" || return
    record setting blocked_addresses "${BLOCK_EXTRA:-none}"
    audit "blocked destinations: own addresses ${BLOCK_EXTRA:-none}"
    ok "Saved: $(address_label "$(blocked_extra_count)") of your own blocked. Applied at once."
}
settings_set_dns_server() {
    local gateway
    case $1 in yes|no) ;; *) warn 'dns_server is yes or no.'; return "$ACT_INVALID" ;; esac
    if [[ $1 == "$DNS_SERVER" ]]; then settings_same dns_server "$1"; return 0; fi
    if [[ $1 == no ]]; then act_dns_server_off; return; fi
    conf_ready || return 1
    conf_full_tunnel || { warn 'In a split tunnel, clients keep their own DNS. Switch to the full tunnel first (routing=full).'; return "$ACT_CONFLICT"; }
    gateway=$(dns_gateway) || { warn "This works with a single 'server A.B.C.0 255.255.255.0' line in server.conf."; return "$ACT_UNAVAILABLE"; }
    act_dns_server_on "$gateway"
}
settings_set_dns_upstream() {
    local DNS_LIST=''
    valid_dns "$1" || { warn 'dns_upstream is one or two IPv4 addresses, such as 1.1.1.1 9.9.9.9.'; return "$ACT_INVALID"; }
    if [[ $DNS_LIST == "$(dns_upstream)" ]]; then settings_same dns_upstream "$DNS_LIST"; return 0; fi
    act_set_dns_upstream "$DNS_LIST"
}
settings_dns_switch() {
    # settings_dns_switch <setting> <name> <label> <yes|no>
    case $4 in yes|no) ;; *) warn "$2 is yes or no."; return "$ACT_INVALID" ;; esac
    if [[ $4 == "${!1}" ]]; then settings_same "$2" "$4"; return 0; fi
    act_dns_toggle "$1" "$3"
    # act_dns_toggle leaves a switch as it was when TLS cannot be checked with the upstream DNS, and says so.
    [[ ${!1} == "$4" ]] || return "$ACT_CONFLICT"
}
settings_set_dns_tls() { settings_dns_switch DNS_TLS dns_tls 'DNS over TLS' "$1"; }
settings_set_dns_force() { settings_dns_switch DNS_FORCE dns_force 'clients use it' "$1"; }
settings_set_dns_dnssec() { settings_dns_switch DNS_DNSSEC dns_dnssec 'the DNSSEC check' "$1"; }
settings_set_name_lists() {
    local want
    want=$(printf '%s' "$1" | tr -s ' ' | sed 's/^ //; s/ $//')
    if [[ $want == "$NAME_LISTS" ]]; then settings_same name_lists "$want"; return 0; fi
    act_set_name_lists "$want"
}
settings_own_names() {
    # settings_own_names <block|allow> <names>: the whole list of the owner's own names of that kind, each checked by
    # darban-core geo name, in one change of the zone, as act_own_name makes it.
    local kind=$1 item entry items=() list=() new_block=$NAMES_BLOCK new_allow=$NAMES_ALLOW current
    read -ra items <<<"$2"
    for item in "${items[@]}"; do
        entry=$("$DARBAN_CORE" geo name "$item") || { warn "$(safe_text "$item") is not a name, such as example.com."; return "$ACT_INVALID"; }
        [[ " ${list[*]} " == *" $entry "* ]] || list+=("$entry")
    done
    if (( ${#list[@]} > NAMES_OWN_MAX )); then fail "At most $NAMES_OWN_MAX names of each kind."; return "$ACT_INVALID"; fi
    if [[ $kind == block ]]; then current=$NAMES_BLOCK new_block="${list[*]}"; else current=$NAMES_ALLOW new_allow="${list[*]}"; fi
    if [[ ${list[*]} == "$current" ]]; then settings_same "names_$kind" "$current"; return 0; fi
    names_commit "$NAME_LISTS" "$new_block" "$new_allow" || return
    record setting "names_$kind" "${list[*]:-none}"
    audit "blocked names: $kind list ${list[*]}"
    ok "Saved: $(names_count_label "${list[*]}") to $kind. $(names_effect)"
}
settings_set_names_block() { settings_own_names block "$1"; }
settings_set_names_allow() { settings_own_names allow "$1"; }
act_settings_set() {
    # act_settings_set <key=value>...: the settings of group 2, each through the act_ function of its menu screen, in
    # the order given, under the CA lock. Records: setting <key> <value> for each. ACT_INVALID: a key that is not of
    # group 2; ACT_CONFLICT before any of them: a change of settings waits for its confirmation; another code: what the
    # first setting refused returns, and nothing was changed; ACT_PARTIAL: a later one was refused or stopped half way
    # after others were changed, with a partial record for each that was not.
    local pair rest key value i=0 rc=0
    ca_lock || return 1
    change_held || return
    config_checked || { fail "$CONFIG_WHY. Nothing was changed."; return "$ACT_UNAVAILABLE"; }
    for pair in "$@"; do
        key=${pair%%=*}
        case " $SETTINGS_SET_KEYS " in *" $key "*) ;; *) warn "$(safe_text "$key") is not a setting that applies at once; a plan changes it (darban settings plan)."; return "$ACT_INVALID" ;; esac
    done
    for pair in "$@"; do
        key=${pair%%=*} value=${pair#*=}
        "settings_set_$key" "$value" || rc=$?
        if (( rc != 0 )); then
            if (( i == 0 && rc != ACT_PARTIAL )); then return "$rc"; fi
            # The one that stopped wrote its own partial record when it was done in part; each after it was not
            # changed at all.
            if (( rc != ACT_PARTIAL )); then record partial setting "$key" 'it was not changed' || true; fi
            for rest in "${@:i+2}"; do
                record partial setting "${rest%%=*}" 'it was not changed' || true
            done
            return "$ACT_PARTIAL"
        fi
        i=$((i + 1))
    done
}

# ---------- the command ----------
settings_report() {
    # settings_report <status> <records>: with --json, the document of darban-core cli result on the real standard
    # output (fd 5), with CHANGE_WHY as the reason when an action set one.
    local rc=$1 data=$2 status=ok exit=0 reason=''
    case $rc in
        0) ;;
        "$ACT_PARTIAL") status=partial exit=3 reason=error ;;
        *)
            status=failed exit=1
            case $rc in
                "$ACT_INVALID") reason=invalid ;;
                "$ACT_CONFLICT") reason=conflict ;;
                "$ACT_NOT_FOUND") reason=not_found ;;
                "$ACT_UNAVAILABLE") reason=unavailable ;;
                *) reason=error ;;
            esac
            if [[ -n ${CHANGE_WHY:-} ]]; then reason=$CHANGE_WHY; fi ;;
    esac
    if [[ $status == partial && $'\n'$data != *$'\npartial\t'* ]]; then
        data+=${data:+$'\n'}$'partial\tsettings\t-\tit stopped half way: see the messages above'
    fi
    if (( SETTINGS_JSON )); then
        { if [[ -n $data ]]; then printf '%s\n' "$data"; fi; } \
            | "$DARBAN_CORE" cli result --command "$SETTINGS_COMMAND" --status "$status" --exit "$exit" ${reason:+--reason "$reason"} >&5 \
            || darban_error 'The result could not be written as JSON.'
    elif [[ $status == partial ]]; then
        warn 'Done in part (exit code 3): the lines above say what is left.'
    fi
}
settings_exec() {
    # settings_exec <verb> [argument]...: in the subshell of run_action.
    local verb=$1 data='' rc=0
    shift
    if (( SETTINGS_JSON )); then exec 5>&1 1>&2; fi
    CHANGE_WHY=''
    capture_records data "act_settings_$verb" "$@" || rc=$?
    settings_report "$rc" "$data"
    return "$rc"
}
settings_command() {
    # settings_command plan|apply|confirm|pending|certs|rollback|set [argument]...: darban settings.
    local verb=${1:-} arg boot='' key
    local -a words=()
    case $verb in -h|--help|help|'') settings_usage; if [[ -z $verb ]]; then return 2; fi; return 0 ;; esac
    shift
    SETTINGS_JSON=0
    while (( $# )); do
        arg=$1
        shift
        case $arg in
            --json) SETTINGS_JSON=1 ;;
            --boot) [[ $verb == rollback ]] || { settings_bad '--boot is for settings rollback.'; return 2; }; boot=boot ;;
            # What follows is words, never options: the machine interface passes the values of a request after it.
            --) words+=("$@"); break ;;
            *) words+=("$arg") ;;
        esac
    done
    case $verb in
        plan)
            (( ${#words[@]} >= 1 )) || { settings_bad 'settings plan takes at least one KEY=VALUE.'; return 2; }
            for arg in "${words[@]}"; do
                key=${arg%%=*}
                [[ $arg == *=* ]] && [[ " $CHANGE_KEYS " == *" $key "* ]] || { settings_bad "$(safe_text "$arg") is not KEY=VALUE with a key of: $CHANGE_KEYS."; return 2; }
            done ;;
        set)
            (( ${#words[@]} >= 1 )) || { settings_bad 'settings set takes at least one KEY=VALUE.'; return 2; }
            for arg in "${words[@]}"; do
                key=${arg%%=*}
                [[ $arg == *=* ]] && [[ " $SETTINGS_SET_KEYS " == *" $key "* ]] || { settings_bad "$(safe_text "$arg") is not KEY=VALUE with a key of: $SETTINGS_SET_KEYS."; return 2; }
            done ;;
        apply|confirm) (( ${#words[@]} == 1 )) || { settings_bad "settings $verb takes the ID of a plan."; return 2; } ;;
        pending|certs) (( ${#words[@]} == 0 )) || { settings_bad "settings $verb takes no argument."; return 2; } ;;
        rollback)
            (( ${#words[@]} <= 1 )) || { settings_bad 'settings rollback takes the ID of a plan, or none.'; return 2; }
            words=("${words[0]:-}" "$boot") ;;
        *) settings_bad "No such command: settings $(safe_text "$verb")"; return 2 ;;
    esac
    SETTINGS_COMMAND="settings $verb"
    run_action settings_exec "$verb" "${words[@]}"
    case $ACTION_RAW_RC in
        0) return 0 ;;
        "$ACT_PARTIAL") return 3 ;;
    esac
    return 1
}
