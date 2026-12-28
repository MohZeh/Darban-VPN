#!/usr/bin/env bash
# The settings of this tool: the server address, the download access, client days and links.
# A part of bin/darban, which sources it after lib/darban/paths.sh and lib/darban/config.sh.

# ---------- actions ----------
scr_set_domain() {
    local old value resolved
    old=$(domain)
    kv Current "${old:-not set}"
    say
    info 'Only new or shared-again .ovpn files use this address.'
    info 'Use a DNS-only record (no Cloudflare orange-cloud proxy) for this VPN service.'
    say
    prompt_valid 'New hostname or IP, e.g. vpn.example.com (Esc = cancel): ' valid_server_address \
        'Enter a hostname such as vpn.example.com, or an IPv4 address such as 203.0.113.10.' || return 0
    value=${REPLY,,}
    [[ $value != "$old" ]] || { info 'Same as the current address; nothing changed.'; return 0; }
    if command -v getent >/dev/null; then
        resolved=$(getent ahostsv4 "$value" 2>/dev/null | awk 'NR==1 {print $1}' || true)
        if [[ -z $resolved ]]; then
            warn 'This name does not resolve to an IPv4 address yet. Check the DNS record before clients use it.'
        elif valid_ipv4 "$DOWNLOAD_SSH_HOST" && [[ $resolved != "$DOWNLOAD_SSH_HOST" ]]; then
            warn "It resolves to $resolved, but this VPS is $DOWNLOAD_SSH_HOST. Make sure that is intentional."
        else
            ok "Resolves to $resolved."
        fi
    fi
    confirm_choice "Save $value as the server address?" 'No, keep the current one' "Save $value" normal || { cancelled; return 0; }
    act_set_domain "$value" "$old"
}
valid_server_address() { config_valid server_address "$1"; }
act_set_domain() {
    # act_set_domain <address> [the address before, for the audit log]: the address new profiles point to, under
    # the CA lock. Record: setting domain <address>. ACT_INVALID: not a hostname or an IPv4 address; ACT_CONFLICT: a
    # change of settings waits for its confirmation.
    local value=$1 old=${2-$(domain)} tmp
    valid_server_address "$value" || { warn 'Enter a hostname such as vpn.example.com, or an IPv4 address such as 203.0.113.10.'; return "$ACT_INVALID"; }
    ca_lock || return 1
    change_held || return
    tmp=$(mktemp "$CONFIG_DIR/.domain.XXXXXXXX") || return 1
    darban_tmp_register "$tmp"
    if ! printf '%s\n' "$value" >"$tmp" || ! chmod 600 "$tmp" || ! mv -f -- "$tmp" "$DOMAIN_FILE"; then
        fail 'Could not save the address.'; return 1
    fi
    record setting domain "$value"
    audit "server address changed: ${old:-unset} -> $value"
    ok 'Saved.'
    info 'Profiles downloaded earlier still use the old address; share them again (menu 5).'
}
valid_ssh_host() { config_valid download_ssh_host "$1"; }
valid_ssh_port() { config_valid download_ssh_port "$1"; }
valid_ssh_user() { config_valid download_ssh_user "$1"; }
scr_set_download_access() {
    local host=$DOWNLOAD_SSH_HOST port=$DOWNLOAD_SSH_PORT user=$DOWNLOAD_SSH_USER
    info 'The SSH address, port and user that the download commands for a profile kept on the server use (scp, sftp). Set them when you reach this server by another name or port than the one shown. No restart is needed.'
    say
    while :; do
        ask "SSH address${host:+ [$host]} (Enter = keep, Esc = cancel): " || { cancelled; return 0; }
        if [[ -n $REPLY ]]; then host=$REPLY; fi
        if valid_ssh_host "$host"; then break; fi
        warn 'Enter a hostname or an IPv4 address.'; host=$DOWNLOAD_SSH_HOST
    done
    while :; do
        ask "SSH port [$port] (Enter = keep, Esc = cancel): " || { cancelled; return 0; }
        if [[ -n $REPLY ]]; then port=$REPLY; fi
        if valid_ssh_port "$port"; then break; fi
        warn 'Enter a number from 1 to 65535.'; port=$DOWNLOAD_SSH_PORT
    done
    while :; do
        ask "SSH user [$user] (Enter = keep, Esc = cancel): " || { cancelled; return 0; }
        if [[ -n $REPLY ]]; then user=$REPLY; fi
        if valid_ssh_user "$user"; then break; fi
        warn 'Enter a valid Linux user name.'; user=$DOWNLOAD_SSH_USER
    done
    act_set_download_access "$host" "$port" "$user"
}
act_set_download_access() {
    # act_set_download_access <host> <port> <user>: where the download commands of a kept profile reach this server.
    # Record: setting download_access <user@host:port>. ACT_INVALID: one of them is not valid; ACT_CONFLICT: a change of
    # settings waits for its confirmation, as for every setting saved here.
    local host=$1 port=$2 user=$3
    valid_ssh_host "$host" && valid_ssh_port "$port" && valid_ssh_user "$user" || { warn 'Enter a hostname or an IPv4 address, a port from 1 to 65535 and a valid Linux user name.'; return "$ACT_INVALID"; }
    if [[ $user != root ]]; then info "$OUT_DIR is readable by root only, so $user gets a private copy of a profile when it is shared."; fi
    DOWNLOAD_SSH_HOST=$host DOWNLOAD_SSH_PORT=$port DOWNLOAD_SSH_USER=$user
    save_setting 'Could not save the settings.' || return
    record setting download_access "$user@$host:$port"
    audit "download access changed: $user@$host:$port"
    saved "$user@$host:$port" 'to the download commands shown from now on'
}
scr_set_client_days() {
    kv Current "${CLIENT_CERT_DAYS:-Easy-RSA default}"
    info 'How long a new client profile works. Common values: 365 (one year), 730 (two years), 1825 (five years); 0 keeps the Easy-RSA default of 825 days. Certificates are not renewed automatically.'
    say
    if ! ask 'Days a new client certificate lasts, 1 to 3650; 0 = Easy-RSA default (Esc = cancel): ' || [[ -z $REPLY ]]; then cancelled; return 0; fi
    act_set_client_days "$REPLY"
}
act_set_client_days() {
    # act_set_client_days <days, 1 to 3650, or 0 for the Easy-RSA default>: how long a new client certificate lasts.
    # Record: setting client_days <days or default>. ACT_INVALID: another value, and nothing changed.
    if [[ $1 == 0 ]]; then
        CLIENT_CERT_DAYS=''
    elif valid_client_days "$1"; then
        CLIENT_CERT_DAYS=$((10#$1))
    else
        warn 'Enter a number from 0 to 3650. Nothing changed.'
        return "$ACT_INVALID"
    fi
    save_setting 'Could not save the settings.' || return
    record setting client_days "${CLIENT_CERT_DAYS:-default}"
    audit "new client lifetime changed: ${CLIENT_CERT_DAYS:-default}"
    saved "new clients last ${CLIENT_CERT_DAYS:-the Easy-RSA default}${CLIENT_CERT_DAYS:+ days}" 'to clients created from now on'
}
scr_set_link_hours() {
    kv Current "$(hours_label "$(link_hours)")"
    info 'A link or a file kept on the server is removed after this time, or as soon as its client connects, whichever comes first. Common values: 1, 6, 24 (the default), 48 or 72.'
    say
    prompt_valid 'Hours, 1 to 72 (Esc = cancel): ' valid_link_hours 'Enter a whole number of hours from 1 to 72.' || return 0
    act_set_link_hours "$REPLY"
}
act_set_link_hours() {
    # act_set_link_hours <hours, 1 to 72>: how long a link or a kept file lasts. Record: setting link_hours <hours>.
    valid_link_hours "$1" || { warn 'Enter a whole number of hours from 1 to 72.'; return "$ACT_INVALID"; }
    LINK_HOURS=$((10#$1))
    save_setting 'Could not save the setting.' || return
    record setting link_hours "$LINK_HOURS"
    audit "share lifetime changed: $LINK_HOURS hours"
    saved "shares expire after $(hours_label "$LINK_HOURS")" 'from the next share'
}
scr_set_user_ending_days() {
    kv Current "$(days_label "$(user_ending_days)") before the end"
    info 'From this many days before their time ends, a user is on the "needs attention" list of the programs that manage this server. Common values: 1, 3 (the default), 7 or 30.'
    say
    prompt_valid 'Days, 1 to 30 (Esc = cancel): ' valid_user_ending_days 'Enter a whole number of days from 1 to 30.' || return 0
    act_set_user_ending_days "$REPLY"
}
act_set_user_ending_days() {
    # act_set_user_ending_days <days, 1 to 30>: how long before their end overview.attention lists a user. Record:
    # setting user_ending_days <days>.
    valid_user_ending_days "$1" || { warn 'Enter a whole number of days from 1 to 30.'; return "$ACT_INVALID"; }
    USER_ENDING_DAYS=$((10#$1))
    save_setting 'Could not save the setting.' || return
    record setting user_ending_days "$USER_ENDING_DAYS"
    audit "users need attention before their end changed: $USER_ENDING_DAYS days"
    saved "a user needs attention from $(days_label "$USER_ENDING_DAYS") before the end" 'at once'
}
scr_set_user_volume_percent() {
    kv Current "from $(user_volume_percent)% used"
    info 'From this much of their volume used, a user is on the "needs attention" list of the programs that manage this server. Common values: 80, 90 (the default) or 95.'
    say
    prompt_valid 'Percent, 50 to 99 (Esc = cancel): ' valid_user_volume_percent 'Enter a whole number of percent from 50 to 99.' || return 0
    act_set_user_volume_percent "$REPLY"
}
act_set_user_volume_percent() {
    # act_set_user_volume_percent <percent, 50 to 99>: how much of their volume a user has used when overview.attention begins to
    # list them. Record: setting user_volume_percent <percent>.
    valid_user_volume_percent "$1" || { warn 'Enter a whole number of percent from 50 to 99.'; return "$ACT_INVALID"; }
    USER_VOLUME_PERCENT=$((10#$1))
    save_setting 'Could not save the setting.' || return
    record setting user_volume_percent "$USER_VOLUME_PERCENT"
    audit "users need attention near their volume limit changed: $USER_VOLUME_PERCENT percent"
    saved "a user needs attention from $USER_VOLUME_PERCENT% of the volume" 'at once'
}
scr_set_renew_remaining() {
    local now other
    now=$(renew_remaining)
    if [[ $now == fresh ]]; then other=add; else other=fresh; fi
    kv Current "a renewal $(renew_remaining_label "$now")"
    info 'When you renew a user who still has days and volume left. Start fresh: the user gets exactly the new days and volume, and'
    info 'what is left is lost. Add what is left: 5 days and 10 GB left, renewed with 30 days and 50 GB, give 35 days and 60 GB.'
    info 'It is what Enter means at each renewal, and what a program gets that does not say. Each renewal can choose the other.'
    say
    choose_one 'What does a renewal do with what is left?' "No change: it $(renew_remaining_label "$now")" "From now on it $(renew_remaining_label "$other")" || { cancelled; return 0; }
    if (( CHOSEN == 1 )); then cancelled; return 0; fi
    act_set_renew_remaining "$other"
}
act_set_renew_remaining() {
    # act_set_renew_remaining <fresh|add>: what a renewal does with the days and the volume that are left, when it does not say
    # itself. Record: setting renew_remaining <fresh|add>.
    if [[ -z $1 ]] || ! valid_renew_remaining "$1"; then warn 'renew_remaining is fresh or add.'; return "$ACT_INVALID"; fi
    RENEW_REMAINING=$1
    save_setting 'Could not save the setting.' || return
    record setting renew_remaining "$RENEW_REMAINING"
    audit "what a renewal does with what is left changed: $RENEW_REMAINING"
    saved "a renewal $(renew_remaining_label "$RENEW_REMAINING")" 'at once'
}
scr_set_link_port() {
    kv Current "$(link_port_summary)"
    local free='' candidate
    if port_share_on; then
        info "Links use TCP $(listener_port tcp), the port OpenVPN shares with the link page. To give links a port of their own, turn sharing off first (Settings $S_CRUMB 2 $S_CRUMB 5)."
        return 0
    fi
    info 'The TCP port of the link page. It must be open in your provider firewall, and no other program may use it.'
    for candidate in $LINK_PORT_CHOICES; do tcp_port_taken "$candidate" || free+="${free:+, }$candidate"; done
    if [[ -n $free ]]; then info "Free now: $free"; fi
    say
    prompt_valid 'New port, 1 to 65535 (Esc = cancel): ' valid_link_port 'Enter a number from 1 to 65535.' || return 0
    act_set_link_port "$REPLY"
}
act_set_link_port() {
    # act_set_link_port <port>: the TCP port of the link page. Record: setting link_port <port>. ACT_INVALID: not a
    # port; ACT_CONFLICT: the OpenVPN TCP port or one another program uses. Nothing changed then.
    valid_link_port "$1" || { warn 'Enter a number from 1 to 65535.'; return "$ACT_INVALID"; }
    if [[ $((10#$1)) == "$(listener_port tcp 2>/dev/null)" ]]; then
        warn "TCP $((10#$1)) is the OpenVPN TCP port (Settings $S_CRUMB 2). Nothing changed."
        return "$ACT_CONFLICT"
    fi
    if tcp_port_taken "$((10#$1))"; then
        warn "TCP $((10#$1)) is already used by $(safe_text "$(tcp_port_program "$((10#$1))")"). Nothing changed."
        return "$ACT_CONFLICT"
    fi
    LINK_PORT=$((10#$1))
    save_setting 'Could not save the setting.' || return
    record setting link_port "$LINK_PORT"
    audit "share link port changed: $LINK_PORT"
    saved "TCP $LINK_PORT" 'from the next link'
}
scr_restart_openvpn() {
    local state
    state=$(systemctl is-active "$DARBAN_UNIT" 2>/dev/null || true)
    kv Service "${state:-unknown}"
    say
    info 'Creating and revoking clients do not need a restart.'
    info 'Use this after editing server.conf by hand, or when the service has stopped.'
    say
    confirm_choice 'Restart OpenVPN now? This drops ALL connected VPN users for a few seconds.' 'No, do not restart' 'Restart OpenVPN' caution restart || { cancelled; return 0; }
    act_restart_openvpn
}
act_restart_openvpn() {
    # act_restart_openvpn: restarts OpenVPN, under the CA lock, and waits for its listeners. Record: restarted
    # openvpn. 1: it did not come back up.
    local listeners rc=0
    ca_lock || return 1
    info "Restarting OpenVPN${S_ELL}"
    listeners=$(listeners_label 2>/dev/null) || listeners=''
    critical_begin
    systemctl restart "$DARBAN_UNIT" || rc=$?
    if (( rc == 0 )); then
        if [[ -n $listeners ]]; then
            wait_for_listeners || rc=1
        else
            systemctl is-active --quiet "$DARBAN_UNIT" || rc=1
        fi
    fi
    critical_end
    if (( rc != 0 )); then
        urgent "OpenVPN did not come back up${listeners:+ on $listeners}. Check: journalctl -u $DARBAN_UNIT -n 50 --no-pager"
        audit 'OpenVPN restart from the menu FAILED'
        return 1
    fi
    record restarted openvpn
    audit 'OpenVPN restarted from the menu'
    if [[ -n $listeners ]]; then
        ok "OpenVPN is running and listening on $listeners."
    else
        ok 'OpenVPN is running.'
        warn 'server.conf has no listener form this tool knows, so the listeners were not checked.'
    fi
}
