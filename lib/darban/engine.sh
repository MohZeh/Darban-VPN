#!/usr/bin/env bash
# The engine boundary: what only OpenVPN has. The shared parts of the tool (users, plans, limits, blocked
# destinations, DNS, the screens) reach OpenVPN through the functions of this file, never through its details.
# OpenVPN is the only engine.
# A part of bin/darban, which sources it after lib/darban/paths.sh and lib/darban/config.sh.
#
# The boundary:
#   engine_issue <name> [days]                     issues the certificate and key of a client
#   engine_profile_name, engine_profile_check, engine_profile_write   the profile of a client, from the endpoint list (clients.sh)
#   engine_revoke <name> <serial>                  revokes a client and publishes the CRL
#   engine_revoke_all <0|1> [<name> <serial>]...   revokes several clients and publishes one CRL
#   engine_sessions_available, engine_sessions     who is connected now, with their bytes
#   engine_sessions_open_to_all                    the interface that says so takes commands from any local process
#   engine_moves_itself                            OpenVPN moves the bytes itself (no DCO)
#   engine_kernel_moves                            the kernel moves the bytes, and OpenVPN asks it for them (DCO)
#   engine_end_session <name>                      ends the session of one client
#   events_lines_on, events_blocker, enable_events, event_lines_removal, engine_event_lines, events_user,
#   events_group                                   the lines of server.conf that report connections and their ends
#   engine_push <option>, engine_pushed_routes     what the server pushes to its clients
#   openvpn_version, openvpn_at_least, engine_version_line   the OpenVPN here
# The modules it owns keep OpenVPN's details of their own: lib/darban/sessions.sh (the management interface and its
# status) and lib/darban/pki.sh (Easy-RSA and the CRL). scripts/check-modules.py checks that no other module uses
# those details. No function of the boundary asks anything or reads the terminal.

# ---------- the OpenVPN here ----------
openvpn_version() { { openvpn --version 2>/dev/null || true; } | awk 'NR == 1 && $1 == "OpenVPN" && $2 ~ /^[0-9]+\.[0-9]+(\.[0-9]+)?/ {sub(/[^0-9.].*$/, "", $2); print $2}'; }
openvpn_at_least() {
    # openvpn_at_least <version>: the OpenVPN here is that version or newer. Unknown counts as older.
    local have
    have=$(openvpn_version) || return 1
    [[ -n $have && $(printf '%s\n%s\n' "$1" "$have" | sort -V | head -n 1) == "$1" ]]
}
engine_version_line() {
    # "OpenVPN 2.6.12": the first two words the binary says, for Diagnostics; nothing without it.
    openvpn --version 2>/dev/null | awk 'NR==1 {print $1, $2}'
}

# ---------- issuing and revoking ----------
engine_issue() {
    # engine_issue <name> [days]: the certificate and key of a new client, under the CA lock. Without [days], the
    # time Easy-RSA gives.
    if [[ -n ${2:-} ]]; then
        EASYRSA_CERT_EXPIRE=$2 run_easyrsa build-client-full "$1" nopass
    else
        run_easyrsa build-client-full "$1" nopass
    fi
}
engine_revoke() {
    # engine_revoke <name> <serial>: revoked in the CA, then a CRL that lists it, published (lib/darban/pki.sh). 1: not
    # revoked; ACT_PARTIAL: revoked in the CA, but the CRL that lists it was not published.
    revoke_and_publish "$@"
}
engine_revoke_all() {
    # engine_revoke_all <0|1> [<name> <serial>]...: several clients revoked in the CA, then one CRL that lists them all; with 1
    # a CRL also when none is given. What it sets and returns: revoke_all_and_publish (lib/darban/pki.sh).
    revoke_all_and_publish "$@"
}

# ---------- sessions ----------
engine_sessions_available() { mgmt_available; }
# True when any local process may send the engine commands: a management interface on a TCP port, not a unix socket.
engine_sessions_open_to_all() { mgmt_is_tcp; }
engine_sessions_option() {
    # engine_sessions_option: fills ENGINE_SESSIONS_OPTION with the option that makes darban-core index --view table ask
    # for who is connected itself, in the same call: no further process, with the same lock and deadline.
    ENGINE_SESSIONS_OPTION=(--management "$DARBAN_SERVER_CONF")
}
# What the server needs before it can say who is connected, for the words of a screen.
engine_sessions_need() { printf 'a local management interface in server.conf'; }
engine_sessions() {
    # One line per connected client, tab-separated: name, address, connected since, since as epoch, bytes received,
    # bytes sent, transport, address in the tunnel or - (connected_rows, lib/darban/sessions.sh). Fails when the server
    # cannot answer.
    connected_rows
}
engine_kernel_moves() {
    # engine_kernel_moves: the kernel moves the bytes of the sessions itself (DCO), so OpenVPN may not know the last numbers of one
    # that ends. A device OpenVPN moves the bytes of has tun_flags.
    [[ -e $VPN_DEVICE && ! -e $VPN_DEVICE/tun_flags ]]
}
engine_moves_itself() {
    # engine_moves_itself: OpenVPN runs, and moves the bytes itself. Neither this nor engine_kernel_moves holds while it does not run.
    [[ -e $VPN_DEVICE/tun_flags ]]
}
engine_end_session() {
    # engine_end_session <name>: 0 ended, 3 no session, 1 not confirmed, 2 no way to end one session.
    mgmt_kill_client "$1"
}

# ---------- connections that are refused ----------
engine_deny_write() {
    # engine_deny_write <profile>...: the profiles OpenVPN refuses at connect: the list the connection script reads
    # (bin/darban-ovpn-event), written whole under a temporary name, then renamed. None given: it refuses none.
    local new=$DARBAN_DENIED.new
    darban_tmp_register "$new"
    {
        printf '# darban-denied 1\n'
        if (( $# )); then printf '%s\n' "$@"; fi
    } >"$new" && chmod 644 -- "$new" || { rm -f -- "$new"; return 1; }
    # The same list again is not written again.
    if cmp -s -- "$new" "$DARBAN_DENIED"; then rm -f -- "$new"; return 0; fi
    mv -f -- "$new" "$DARBAN_DENIED" || { rm -f -- "$new"; return 1; }
}
engine_deny_is() {
    # engine_deny_is <profile>...: the list is there already, with these profiles and no other.
    cmp -s -- "$DARBAN_DENIED" <(printf '# darban-denied 1\n'; if (( $# )); then printf '%s\n' "$@"; fi)
}
engine_deny_ready() {
    # engine_deny_ready: OpenVPN runs the connection script, and the script is one that reads the list.
    events_lines_on && grep -q 'darban-denied' "$EVENT_SCRIPT" 2>/dev/null
}

# ---------- connection events ----------
# OpenVPN runs $EVENT_SCRIPT at each connection and at the end of each session, through these lines of server.conf.
# The queue the script fills is lib/darban/events.sh's.
events_user() {
    # The user OpenVPN runs the script as: the one server.conf names, or root without one.
    local user
    user=$(darban_conf_single user 2>/dev/null) || user=root
    [[ $user =~ ^[a-z_][a-z0-9_-]{0,31}$ ]] || return 1
    printf '%s\n' "$user"
}
events_group() {
    local group user
    if ! group=$(darban_conf_single group 2>/dev/null); then
        user=$(events_user) || return 1
        group=$(id -gn "$user" 2>/dev/null) || return 1
    fi
    [[ $group =~ ^[a-z_][a-z0-9_-]{0,31}$ ]] || return 1
    printf '%s\n' "$group"
}
events_lines_on() {
    # server.conf runs this tool's script at each connection and at the end of each session, once each.
    awk -v s="$EVENT_SCRIPT" '
        $1=="client-connect" {c++; if ($2!=s || NF!=2) bad=1}
        $1=="client-disconnect" {d++; if ($2!=s || NF!=2) bad=1}
        END {exit !(c==1 && d==1 && !bad)}' "$DARBAN_SERVER_CONF" 2>/dev/null
}
events_blocker() {
    # Prints why the lines for connection events cannot go into server.conf, and returns 0. Returns 1 when nothing
    # stands in the way.
    local value rc=0 user limit
    if [[ $(head -n 1 "$DARBAN_SERVER_CONF" 2>/dev/null) != '# Created by Darban OVPN server-setup.' ]]; then
        printf "server.conf was not made by this tool's setup, so no script is added to it\n"; return 0
    fi
    if awk -v s="$EVENT_SCRIPT" '($1=="client-connect" || $1=="client-disconnect") && $2!=s {f=1} END {exit !f}' "$DARBAN_SERVER_CONF"; then
        printf 'server.conf already runs another client-connect or client-disconnect script\n'; return 0
    fi
    value=$(darban_conf_single script-security 2>/dev/null) || rc=$?
    if (( rc == 2 )); then printf 'server.conf sets script-security more than once\n'; return 0; fi
    if (( rc == 0 )) && [[ $value != 2 && $value != 3 ]]; then
        printf 'server.conf sets script-security %s, which lets OpenVPN run no script\n' "$(safe_text "$value")"; return 0
    fi
    if ! user=$(events_user) || ! events_group >/dev/null; then printf 'server.conf names a user or group this tool cannot use\n'; return 0; fi
    # The real script, as OpenVPN's user: a folder or a file system it cannot run from shows here. Without a client
    # name it writes nothing.
    if [[ ! -f $EVENT_SCRIPT ]] || ! runuser -u "$user" -- env -i script_type=client-connect "$EVENT_SCRIPT" </dev/null >/dev/null 2>&1; then
        printf '%s cannot run %s\n' "$user" "$EVENT_SCRIPT"; return 0
    fi
    # The limit counts every process of that user on the server, so a small one can make the script fail to start,
    # and OpenVPN then refuses the connection. 64 is a choice, not a proven line.
    limit=$(systemctl show -p LimitNPROC --value "$DARBAN_UNIT" 2>/dev/null) || limit=''
    if [[ $limit =~ ^[0-9]+$ ]] && (( limit <= 64 )); then
        printf "OpenVPN's service lets %s run only %s processes (LimitNPROC), so the script could refuse connections\n" "$user" "$limit"; return 0
    fi
    # Without it, OpenVPN's user could link a file of root's into the queue; the worker refuses such a link anyway.
    if [[ $(sysctl -n fs.protected_hardlinks 2>/dev/null) != 1 ]]; then
        printf 'the kernel lets a user link files it does not own (fs.protected_hardlinks is not 1)\n'; return 0
    fi
    if ! events_mounted; then printf 'the event queue %s is not mounted\n' "$EVENT_DIR"; return 0; fi
    return 1
}
enable_events() {
    # darban enable-events, which install.sh runs once the script and the units are in place: the lines go into
    # server.conf with one restart, and the previous file comes back if OpenVPN does not. Only when every check
    # passes; otherwise it says why and changes nothing, and links end when they expire, or when the five-minute check
    # sees the connection.
    local reason value rc=0
    local -a add=()
    value=$(darban_conf_single script-security 2>/dev/null) || value=''
    if events_lines_on && [[ $value == 2 || $value == 3 ]]; then ok 'Connection events are on.'; return 0; fi
    if reason=$(events_blocker); then info "Connection events stay off: $reason."; return 0; fi
    conf_ready || { info 'Connection events stay off for now. Running the installer again tries once more.'; return 0; }
    info 'Turning on connection events: OpenVPN restarts once, so connected users drop for a few seconds and reconnect by themselves.'
    new_conf_file || return 1
    if [[ -z $value ]]; then add+=('script-security 2'); fi
    if ! events_lines_on; then add+=("client-connect $EVENT_SCRIPT" "client-disconnect $EVENT_SCRIPT"); fi
    { awk 1 "$DARBAN_SERVER_CONF" && printf '%s\n' "${add[@]}"; } >"$CONF_TEMP" || return 1
    conf_apply 'connection events' "$CONF_TEMP" || rc=$?
    if (( rc != 0 )); then info 'Connection events stay off. Running the installer again tries once more.'; return 0; fi
    printf '%s\n' "${add[@]}" >>"$EVENT_LINES_FILE" || true
    chmod 600 "$EVENT_LINES_FILE" 2>/dev/null || true
    ok 'Connection events are on: a link now ends at the first connection the server sees.'
}
event_lines_removal() {
    # The command that takes this tool's lines out of server.conf, and then the script: in that order, since
    # OpenVPN refuses connections while it names a script that is gone.
    local expr="\\#$EVENT_SCRIPT#d"
    if grep -qx 'script-security 2' "$EVENT_LINES_FILE" 2>/dev/null; then expr+="; /^script-security 2\$/d"; fi
    printf "sudo sed -i '%s' %s && sudo systemctl restart %s && sudo rm %s" "$expr" "$DARBAN_SERVER_CONF" "$DARBAN_UNIT" "$EVENT_SCRIPT"
}
engine_event_lines() {
    # The lines that turn connection events on, for a server.conf a restore made again.
    printf 'script-security 2\nclient-connect %s\nclient-disconnect %s\n' "$EVENT_SCRIPT" "$EVENT_SCRIPT"
}

# ---------- what the server pushes ----------
engine_push() {
    # engine_push <option>: the line of server.conf that pushes it, push "<option>". An option with a quote, a
    # backslash or a control character is refused.
    [[ -n $1 && $1 != *[[:cntrl:]]* && $1 != *'"'* && $1 != *'\'* ]] || return 1
    printf 'push "%s"\n' "$1"
}
engine_pushed_routes() {
    # engine_pushed_routes <file>: how many routes the file pushes. Fails without any.
    grep -c '^push "route ' "$1" 2>/dev/null
}

# ---------- profiles ----------
# A profile holds the directives of PROFILE_DIRECTIVES only (config.sh) and the four inline blocks of its keys.
# Every value written into it is checked first: a line break, a carriage return or any other control character in
# one of them refuses the whole profile, and nothing is written. A client's name goes into it only when it is a name
# a certificate can have (valid_existing_name): free text, such as a Persian name, never reaches a directive.
engine_profile_name() {
    # engine_profile_name <name>: a name a profile, and the name of its file, may hold. Otherwise it says so, and
    # fails.
    if [[ $1 == *[[:cntrl:]]* ]]; then
        warn 'The profile was not written: its client name holds a line break or another control character.'; return 1
    fi
    valid_existing_name "$1" || { warn "The profile was not written: \"$(safe_text "$1")\" is not a client name."; return 1; }
}
engine_profile_check() {
    # engine_profile_check <name> <endpoints> <ciphers> [share]: every value of the profile is one it may hold.
    # Otherwise it says which one is not, and fails.
    local name=$1 endpoints=$2 ciphers=$3 share=${4:-} what='' line host port proto
    engine_profile_name "$name" || return 1
    if [[ ${endpoints//$'\n'/} == *[[:cntrl:]]* ]]; then what='server address'
    elif [[ $ciphers == *[[:cntrl:]]* ]]; then what='cipher list'
    elif [[ $share == *[[:cntrl:]]* ]]; then what='share identity'
    fi
    if [[ -n $what ]]; then
        warn "The profile was not written: its $what holds a line break or another control character."; return 1
    fi
    [[ $ciphers =~ ^[A-Za-z0-9_:-]+$ ]] || { warn 'The profile was not written: the cipher list is malformed.'; return 1; }
    [[ -z $share || $share =~ ^[0-9a-f]{16}$ ]] || { warn 'The profile was not written: the share identity is malformed.'; return 1; }
    [[ -n $endpoints ]] || { warn 'The profile was not written: the server has no endpoint.'; return 1; }
    while IFS= read -r line; do
        read -r host port proto <<<"$line"
        if [[ ! $line =~ $ENDPOINT_RE ]] || ! valid_endpoint "$host" || (( 10#$port < 1 || 10#$port > 65535 )); then
            warn 'The profile was not written: an endpoint of the server is malformed.'; return 1
        fi
    done <<<"$endpoints"
}
engine_profile_write() {
    # engine_profile_write <file> <name> <endpoints> <ciphers> [share]: the profile of <name> in <file>, a new file
    # the caller made and removes when this fails. Nothing is written when a value is refused.
    local file=$1
    shift
    engine_profile_check "$@" || return 1
    assemble_profile "$@" >"$file" && profile_complete "$file" && profile_allowed "$file"
}
profile_transport() {
    # profile_transport <endpoints>: the lines of a profile that say where and how it connects. One endpoint: its
    # proto and one remote. More: a remote each, with its protocol, and 5 seconds for each before the next.
    # explicit-exit-notify with any UDP remote, so a client that stops ends its session at once; TCP has its own end.
    # Nothing but checked endpoints reaches the file: no newline, no control character.
    local endpoints=$1 count host port proto udp=0 line
    count=$(grep -c . <<<"$endpoints")
    (( count >= 1 )) || return 1
    while IFS= read -r line; do
        [[ $line =~ $ENDPOINT_RE ]] || return 1
        read -r host port proto <<<"$line"
        valid_endpoint "$host" && (( 10#$port >= 1 && 10#$port <= 65535 )) || return 1
        if [[ $proto == udp ]]; then udp=1; fi
        if (( count == 1 )); then
            printf 'proto %s4\nremote %s %s\n' "$proto" "$host" "$((10#$port))" || return 1
        else
            printf 'remote %s %s %s4\n' "$host" "$((10#$port))" "$proto" || return 1
        fi
    done <<<"$endpoints"
    if (( count > 1 )); then printf 'server-poll-timeout 5\n' || return 1; fi
    if (( udp )); then printf 'explicit-exit-notify 1\n' || return 1; fi
}
assemble_profile() {
    # assemble_profile <name> <endpoints> <ciphers> [share]. Every step is checked explicitly: callers use this from
    # an if, where errexit does not apply.
    local name=$1 endpoints=$2 ciphers=$3 share=${4:-} transport
    transport=$(profile_transport "$endpoints") || return 1
    cat <<EOF || return 1
client
dev tun
$transport
resolv-retry infinite
nobind
remote-cert-tls server
tls-version-min 1.2
data-ciphers $ciphers
auth-nocache
persist-tun
verb 3
# The name OpenVPN Connect shows for this profile, instead of the server address. Other clients ignore it.
setenv FRIENDLY_NAME "${PROFILE_FRIENDLY:-$name}"
EOF
    # Which share this copy is, sent to the server at each connection: a connection of another copy of the same
    # client then leaves this one. Only with SHARE_ID_IN_PROFILE=yes.
    if [[ -n $share ]]; then printf 'setenv UV_DARBAN_SHARE %s\npush-peer-info\n' "$share" || return 1; fi
    cat <<EOF || return 1

<ca>
EOF
    openssl x509 -in "$DARBAN_PKI/ca.crt" -outform PEM || return 1
    printf '</ca>\n<cert>\n' || return 1
    openssl x509 -in "$DARBAN_PKI/issued/$name.crt" -outform PEM || return 1
    printf '</cert>\n<key>\n' || return 1
    if [[ -n $PROFILE_PASSWORD ]]; then
        # PBKDF2 with 600000 rounds: the password is short, so guessing it from a stolen file must be slow.
        openssl pkcs8 -topk8 -in "$DARBAN_PKI/private/$name.key" -v2 aes-256-cbc -v2prf hmacWithSHA256 -iter 600000 \
            -passout stdin <<<"$PROFILE_PASSWORD" || return 1
    else
        cat -- "$DARBAN_PKI/private/$name.key" || return 1
    fi
    printf '</key>\n<tls-crypt>\n' || return 1
    cat -- "$TLS_KEY" || return 1
    printf '</tls-crypt>\n'
}
profile_complete() {
    awk '/^<(ca|cert|key|tls-crypt)>$/ {o[$0]++} /^<\/(ca|cert|key|tls-crypt)>$/ {c[$0]++}
        END {exit !(o["<ca>"]==1 && o["<cert>"]==1 && o["<key>"]==1 && o["<tls-crypt>"]==1 &&
                    c["</ca>"]==1 && c["</cert>"]==1 && c["</key>"]==1 && c["</tls-crypt>"]==1)}' "$1"
}
profile_allowed() {
    # profile_allowed <file>: every line is one this tool writes. Outside the blocks: an empty line, a comment, or a
    # directive of PROFILE_DIRECTIVES, setenv only for FRIENDLY_NAME and UV_DARBAN_SHARE. Inside them: PEM, base64
    # or hex lines, and comments. No control character but the line breaks.
    LC_ALL=C awk -v allowed="$PROFILE_DIRECTIVES" '
        BEGIN { n = split(allowed, list, " "); for (i = 1; i <= n; i++) ok[list[i]] = 1 }
        /[\001-\011\013-\037\177]/ { bad = 1; exit }
        block != "" {
            if ($0 == "</" block ">") { block = ""; next }
            if ($0 ~ /^[A-Za-z0-9+\/=]*$/ || $0 ~ /^-----(BEGIN|END) [A-Za-z0-9 ]+-----$/ || $0 ~ /^#[ -~]*$/) next
            bad = 1; exit
        }
        /^<(ca|cert|key|tls-crypt)>$/ { block = substr($0, 2, length($0) - 2); next }
        /^$/ || /^#[ -~]*$/ { next }
        !($1 in ok) || ($1 == "setenv" && $2 != "FRIENDLY_NAME" && $2 != "UV_DARBAN_SHARE") { bad = 1; exit }
        END { exit (bad || block != "") }' "$1"
}
