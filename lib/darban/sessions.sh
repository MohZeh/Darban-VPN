#!/usr/bin/env bash
# OpenVPN's management interface: who is connected now, and ending a session.
# A part of bin/darban, which sources it after lib/darban/paths.sh and lib/darban/config.sh.

mgmt_core() {
    # mgmt_core <available|status|kill> [options]: darban-core mgmt on server.conf. The core speaks the protocol to the
    # end of the reply under one deadline, and holds one lock under /run, so the menu, the five-minute check and the machine
    # interface never use the interface at once. Its status: 0 done, 1 failed, 2 no usable interface (one local management line:
    # a unix socket, or TCP on localhost), 3 kill: no such session, 4 busy.
    [[ -x $DARBAN_CORE ]] || return 1
    "$DARBAN_CORE" mgmt "$1" --conf "$DARBAN_SERVER_CONF" --timeout "$MGMT_TIMEOUT" "${@:2}"
}
connected_rows() {
    # One line per connected client, tab-separated: name, address, connected since, since as epoch, bytes received,
    # bytes sent, transport, address in the tunnel or -. Fails when the interface cannot answer. OpenVPN 2.7 writes the real address with the
    # socket's protocol first, as udp4:198.51.100.7:51234 or tcp4-server:198.51.100.7:51234: the address loses that
    # prefix and its port, and the transport is udp or tcp, or empty when there is no prefix, as with older OpenVPN.
    # The address is for display only: behind a relay every client has the relay's address.
    local reply
    reply=$(mgmt_core status 2>/dev/null) || return 1
    awk -F '\t' '$1=="CLIENT_LIST" && $2!="" && $2!="UNDEF" {
        a = $3; t = ""
        if (match(a, /^(udp[46]?|tcp[46]?(-server)?):/)) { t = substr(a, 1, 3); a = substr(a, RLENGTH + 1) }
        sub(/:[0-9]+$/, "", a)
        print $2 "\t" a "\t" $8 "\t" $9 "\t" $6 "\t" $7 "\t" t "\t" ($4 == "" ? "-" : $4) }' <<<"$reply"
}
duration_since() {
    # duration_since <epoch>: "3 h 12 min", "12 min", or "?" when the epoch is not a number.
    local seconds
    [[ ${1:-} =~ ^[0-9]+$ ]] || { printf '?\n'; return; }
    seconds=$(( $(date -u +%s) - $1 ))
    (( seconds >= 0 )) || seconds=0
    if (( seconds >= 86400 )); then printf '%s d %s h\n' $(( seconds / 86400 )) $(( seconds % 86400 / 3600 ))
    elif (( seconds >= 3600 )); then printf '%s h %s min\n' $(( seconds / 3600 )) $(( seconds % 3600 / 60 ))
    else printf '%s min\n' $(( seconds / 60 )); fi
}
human_bytes() {
    # human_bytes <bytes>: "1.2 GB", "340 MB", "12 KB".
    [[ ${1:-} =~ ^[0-9]+$ ]] || { printf '?\n'; return; }
    awk -v b="$1" 'BEGIN { split("B KB MB GB TB", u, " "); i = 1; while (b >= 1000 && i < 5) { b /= 1000; i++ }
        if (i == 1) printf "%d %s\n", b, u[i]; else printf "%.1f %s\n", b, u[i] }'
}
wait_for_connection() {
    # The only proof of the whole path, including the provider's firewall, which nothing here can see.
    # Returns 1 when it cannot help, so the caller pauses instead.
    local name=$1 attempt rows row address ports label rc
    (( UI_TTY )) && mgmt_available || return 1
    label=$(client_label "$name")
    # Each listener with its own protocol: "UDP 1194 is", or "UDP 1194 and TCP 443 are".
    ports=$(server_listeners 2>/dev/null | awk '{printf "%s%s %s", (NR > 1 ? " and " : ""), toupper($1), $2} END {print (NR > 1 ? " are" : (NR ? " is" : ""))}') || ports=''
    [[ -n $ports ]] || ports='the OpenVPN port is'
    say
    info "Waiting for $label to connect. Press Enter or Esc to stop waiting."
    for (( attempt = 0; attempt < 200; attempt++ )); do
        rows=$(connected_rows 2>/dev/null) || rows=''
        row=$(awk -F '\t' -v n="$name" '$1==n {print; exit}' <<<"$rows")
        if [[ -n $row ]]; then
            IFS=$'\t' read -r _ address _ <<<"$row"
            ok "$label is connected from $(safe_text "$address"). The server and your provider's firewall let the VPN through."
            # The server sees the connection, not the device's internet or DNS: only the device can show those.
            info 'To check the internet too, open a website on that device.'
            pause
            return 0
        fi
        rc=0
        ask_line '' '' 3 || rc=$?
        if (( rc <= 128 )); then
            info 'Stopped waiting. Later, check: menu 3, Connected now.'
            return 0
        fi
    done
    warn "$label did not connect in 10 minutes. Check that $ports open in your server provider's firewall."
    pause
}
mgmt_kill_client() {
    # Disconnect one CN. Returns 0 = killed, 3 = no such session, 2 = no usable interface, 1 = failed or busy.
    local rc=0
    mgmt_core kill --name "$1" >/dev/null 2>&1 || rc=$?
    case $rc in 0|2|3) return "$rc" ;; *) return 1 ;; esac
}
link_sees_connections() {
    # Connection events end a link at the first connection. Without them, the five-minute check asks the management
    # interface, as root; the link service cannot reach it. One local management line is enough.
    if events_lines_on && events_units_installed; then return 0; fi
    mgmt_available
}
mgmt_available() {
    # True only when mgmt_kill_client could really use it: one local management line in server.conf (a unix socket, or
    # TCP on localhost), as darban-core mgmt reads it. Plain Bash, so darban list starts no extra process.
    local spec addr port extra
    spec=$(awk '$1=="management" {n++; s=$2 "\t" $3 "\t" $4} END {if(n==1) print s}' "$DARBAN_SERVER_CONF" 2>/dev/null)
    [[ -n $spec ]] || return 1
    IFS=$'\t' read -r addr port extra <<<"$spec"
    [[ -z $extra ]] || return 1
    [[ $port == unix ]] && return 0
    [[ $addr == 127.0.0.1 || $addr == localhost || $addr == ::1 ]] && [[ $port =~ ^[0-9]+$ ]]
}
mgmt_is_tcp() {
    # True when the one management line of server.conf is a TCP port on localhost: every local process, of any user,
    # can then send OpenVPN commands. A unix socket lets only root in.
    local spec
    spec=$(awk '$1=="management" {n++; s=$3} END {if(n==1) print s}' "$DARBAN_SERVER_CONF" 2>/dev/null)
    [[ $spec =~ ^[0-9]+$ ]]
}
