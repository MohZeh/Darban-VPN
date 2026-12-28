#!/usr/bin/env bash
# Real acceptance test for a disposable Ubuntu 24.04 or 26.04 machine ONLY, such as a CI runner: it installs
# packages and a kernel, creates a CA and changes the network and firewall. Run as root; it refuses without
# --i-know. The questions are answered in a real terminal, as a person would. Clients connect over loopback,
# and one more runs in its own network namespace to send real traffic through the tunnel and the NAT.
set -Eeuo pipefail
# shellcheck source=tests/lib-ids.sh
. "$(dirname "${BASH_SOURCE[0]}")/lib-ids.sh"
[[ ${1:-} == --i-know ]] || { echo 'This reconfigures the machine. Use only on a disposable one: acceptance-ci.sh --i-know [1|2]' >&2; exit 2; }
# After the install and the first client, the checks come in two parts, so CI runs each on a runner of its own:
# 1 is revocation, the CRL, the ends of sessions, the connection events and what a program changes; 2 is the settings,
# the network, links and files, certbot, the update and the removal. With no part named, both run, one after the other.
PART=${2:-all}
[[ $PART == all || $PART == 1 || $PART == 2 ]] || { echo "No such part: $PART. The parts are 1 and 2." >&2; exit 2; }
part() { [[ $PART == all || $PART == "$1" ]]; }
cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.."
LOG=$(mktemp -d)
PIDFILE=$LOG/client.pid
UNIT=openvpn-server@server.service
NS=darban-test
. /etc/os-release
dump() {
    journalctl -u "$UNIT" -n 40 --no-pager || true
    tail -n 30 "$LOG"/*.log 2>/dev/null || true
    # What the install itself was doing: its own log, and any apt or dpkg still running, such as one that waits.
    tail -n 60 /var/log/darban-setup.log 2>/dev/null || true
    ps -eo pid,etimes,args | grep -E '[a]pt|[d]pkg|[u]nattended' || true
    ip netns del "$NS" 2>/dev/null || true
}
trap 'echo "FAILED at line $LINENO"; dump' ERR
setup_times() {
    # setup_times <label>: how long each slow part of the setup took, in the summary of every run, not only a failed
    # one, so the weekly runs keep a record of how long installs take. The lines hold labels and times only.
    local times
    times=$(grep '^==' /var/log/darban-setup.log 2>/dev/null || true)
    printf 'Setup times:\n%s\n' "${times:-none recorded}"
    if [[ -n ${GITHUB_STEP_SUMMARY:-} ]]; then
        printf '**Setup times, %s**\n\n```\n%s\n```\n' "$1" "${times:-none recorded}" >>"$GITHUB_STEP_SUMMARY"
    fi
}

connect() {
    # connect <profile> <log> [device pidfile]: 0 when the tunnel comes up within 20 seconds. A second client at
    # the same time takes another device and pid file.
    local attempt dev=${3:-tun9} pidfile=${4:-$PIDFILE}
    rm -f "$pidfile"
    openvpn --config "$1" --route-nopull --dev "$dev" --daemon --writepid "$pidfile" --log "$2" --verb 3
    for attempt in $(seq 1 20); do
        if grep -q 'Initialization Sequence Completed' "$2"; then return 0; fi
        sleep 1
    done
    return 1
}
refused() {
    # refused <profile> <log> <server says>: 0 once the server's log says why it refused this client, and the
    # tunnel never came up; 1 if it came up. Waiting the 20 seconds of connect would prove no more.
    local attempt since
    since=$(date +%s)
    rm -f "$PIDFILE"
    openvpn --config "$1" --route-nopull --dev tun9 --daemon --writepid "$PIDFILE" --log "$2" --verb 3
    for attempt in $(seq 1 40); do
        if grep -q 'Initialization Sequence Completed' "$2"; then return 1; fi
        if journalctl -u "$UNIT" --since "@$since" --no-pager 2>/dev/null | grep -qi -- "$3"; then
            sleep 1
            ! grep -q 'Initialization Sequence Completed' "$2"
            return
        fi
        sleep 0.5
    done
    echo "FAIL: in 20 seconds the server neither let this client in nor said: $3"
    return 1
}
stop_client() {
    # stop_client <pidfile>: SIGTERM, then wait until the client has ended. A profile with explicit-exit-notify first
    # tells the server it leaves, which takes about a second, and only then gives its device back; the next client
    # on that device would otherwise find it taken.
    local pid attempt
    [[ -s $1 ]] || return 0
    pid=$(cat "$1")
    kill "$pid" 2>/dev/null || return 0
    for attempt in $(seq 1 100); do kill -0 "$pid" 2>/dev/null || return 0; sleep 0.1; done
}
disconnect() { if [[ -s $PIDFILE ]]; then stop_client "$PIDFILE"; sleep 0.5; fi; }
in_terminal() {
    # in_terminal <name> <seconds> <command...>: answers the command from $LOG/<name>.keys in a real terminal.
    local name=$1 seconds=$2
    shift 2
    python3 tests/pty-drive.py --timeout "$seconds" "$LOG/$name.keys" -- "$@" | tee "$LOG/$name.log"
}

# The install command, typed by the runner's own user into an interactive shell, through the real sudo: the
# form that cannot take answers is refused before any download, and the documented form gets past that check.
# A version that does not exist stops the documented form at the download, before anything is installed.
if [[ -n ${SUDO_USER:-} && $SUDO_USER != root ]]; then
    keys=$(runuser -u "$SUDO_USER" -- mktemp -d)
    cat > "$LOG/old-form.keys" <<'EOF'
CHECK$ => cat setup/get.sh | sudo bash -s -- --version v0.0.0-rc.99\r
CHECK$ => exit\r
EOF
    cat > "$LOG/new-form.keys" <<'EOF'
CHECK$ => sudo bash -c 'cat setup/get.sh | bash -s -- --version v0.0.0-rc.99'\r
CHECK$ => exit\r
EOF
    install -o "$SUDO_USER" -m 600 "$LOG/old-form.keys" "$LOG/new-form.keys" "$keys/"
    for form in old-form new-form; do
        runuser -u "$SUDO_USER" -- env PS1='CHECK$ ' python3 tests/pty-drive.py --timeout 60 "$keys/$form.keys" -- bash --norc --noprofile -i | tee "$LOG/$form.log" || true
    done
    grep -q 'sudo keeps the keys you press' "$LOG/old-form.log"
    grep -qF "latest/download/get.sh | bash -s -- --version v0.0.0-rc.99'" "$LOG/old-form.log"
    if grep -q 'Downloading' "$LOG/old-form.log"; then echo 'FAIL: the old form downloaded before it was refused.'; exit 1; fi
    if grep -q 'sudo keeps the keys you press' "$LOG/new-form.log"; then echo 'FAIL: the documented form was refused.'; exit 1; fi
    grep -q 'Downloading v0.0.0-rc.99' "$LOG/new-form.log"
    rm -rf -- "$keys"
    echo 'PASS: "curl ... | sudo bash" is refused at once; "sudo bash -c '"'"'curl ... | bash'"'"'" goes on.'
fi

# The two versions cover both firewall paths: ufw on and answering its question, and ufw off.
USE_UFW=0
if [[ $VERSION_ID == 26.04 ]]; then
    USE_UFW=1
    command -v ufw >/dev/null || apt-get -y -q install ufw >/dev/null
    ufw --force enable
fi

# 127.0.0.1 keeps the clients off the internet; the manager accepts it as the profile address.
# A runner's kernel may already have the ovpn module, so one version also proves the real kernel install.
setup_args=()
if [[ $VERSION_ID == 24.04 ]]; then setup_args+=(--install-kernel); fi
{
    printf 'Server address => 127.0.0.1\\r\n'
    printf 'VPN port [ => 1194\\r\n'
    if (( USE_UFW )); then printf 'Enter: Add the two rules => \\r\n'; fi
    printf 'Enter: Install now => \\r\n'
    printf '[5/5] Starting OpenVPN\n'
    printf 'OpenVPN is running on UDP 1194\n'
} > "$LOG/setup.keys"
# 20 minutes: on 24.04 the download is about 187 MB, most of it the HWE kernel's modules (167 MB). It
# usually takes one or two minutes, but a runner's mirror has taken more than ten.
in_terminal setup 1200 bash setup/server-setup.sh "${setup_args[@]}"
grep -E 'Detected address|could not be detected' "$LOG/setup.log"
grep -qx setup_complete /etc/darban/.server-setup-started
if grep -q 'Unpacking\|Setting up' "$LOG/setup.log"; then echo 'FAIL: apt output reached the install screen.'; exit 1; fi
echo 'PASS: a real install in a real terminal, on a quiet screen.'
setup_times "Ubuntu $VERSION_ID, acceptance"
if (( USE_UFW )); then
    ufw status | grep '^1194/udp' >/dev/null
    ufw status | grep 'tun0' >/dev/null
    echo 'PASS: Enter added the two ufw rules.'
    # G26: the rules carry the tag, and a rule of the owner's on another port is not the setup's to remove.
    ufw status | grep '^1194/udp.*Darban-OVPN' >/dev/null
    ufw allow 18999/udp comment owner-rule >/dev/null
    echo 'PASS: the setup tagged its ufw rules, and an owner rule was added beside them (checked after removal).'
fi

# G26: a second setup at once is refused, and changes nothing.
( flock -n 8 || exit 1; if bash setup/install.sh >"$LOG/second-setup.log" 2>&1; then echo 'FAIL: a second setup ran while the first held the lock.'; exit 1; fi ) 8>>/run/darban-setup.lock
grep 'Another setup is running' "$LOG/second-setup.log" >/dev/null
echo 'PASS: two setups at once: the second is refused.'

bash setup/install.sh
darban-crl-maintain --check
# G2: darban-core is the one of this machine's architecture, and runs. On the arm64 runner this is the arm64 binary.
ARCH=$(dpkg --print-architecture)
CORE=/usr/local/lib/darban/darban-core
core_machine() { od -An -t x1 -j 18 -N 2 "$1" | tr -d ' \n'; }
# e_machine of the ELF header, little-endian: 0x3e is x86-64, 0xb7 is AArch64.
case $ARCH in amd64) want_machine=3e00 ;; arm64) want_machine=b700 ;; *) echo "FAIL: no darban-core for $ARCH."; exit 1 ;; esac
got_machine=$(core_machine "$CORE")
core_says=$("$CORE" version)
echo "darban-core on this $ARCH server: ELF e_machine bytes $got_machine (want $want_machine), version $core_says (VERSION $(cat VERSION))"
if command -v file >/dev/null; then file -L "$CORE"; fi
[[ $got_machine == "$want_machine" ]] || { echo "FAIL: the installed darban-core is not an $ARCH binary."; exit 1; }
[[ $core_says == "$(cat VERSION)" ]] || { echo 'FAIL: the installed darban-core is not this version.'; exit 1; }
darban list >/dev/null
echo "PASS: the installed darban-core is the $ARCH binary of this version, and the list uses it."
if [[ -n ${GITHUB_STEP_SUMMARY:-} ]]; then
    echo "darban-core on $ARCH: e_machine $got_machine, version $core_says" >>"$GITHUB_STEP_SUMMARY"
fi
systemctl start darban-crl.service
systemctl is-active --quiet darban-crl.timer
systemctl is-active --quiet darban-nat.service
nft list table ip darban >/dev/null
darban status
# Connection events: the install turned them on, with the lines in server.conf and the queue in a tmpfs of its own.
CONF=/etc/openvpn/server/server.conf
EVENT_SCRIPT=/usr/local/libexec/darban-ovpn-event
EVENTS=/run/darban-events
LEDGER=/var/lib/darban/clients
# The user OpenVPN runs as on a server this version sets up.
VPN_USER=darban-openvpn
runs_as_own_user() {
    # runs_as_own_user <when>: the running OpenVPN is a process of that user, and not only its server.conf says so.
    # systemd calls it started a moment before it leaves root.
    local now attempt
    for attempt in $(seq 1 20); do
        now=$(stat -c %U "/proc/$(systemctl show -p MainPID --value "$UNIT")")
        [[ $now != "$VPN_USER" ]] || return 0
        sleep 0.2
    done
    echo "FAIL: $1 OpenVPN runs as $now, not as $VPN_USER."
    exit 1
}
# The tmpfs of the queue can stay a moment after its unit stopped.
unmounted() { local i; for i in $(seq 1 10); do mountpoint -q "$EVENTS" || return 0; sleep 1; done; return 1; }
grep -qx "user $VPN_USER" "$CONF" && grep -qx "group $VPN_USER" "$CONF"
[[ $(getent passwd "$VPN_USER" | cut -d: -f5-) == 'Darban OpenVPN:/nonexistent:/usr/sbin/nologin' ]]
runs_as_own_user 'after the setup'
grep -qx 'script-security 2' "$CONF"
grep -qx "client-connect $EVENT_SCRIPT" "$CONF"
grep -qx "client-disconnect $EVENT_SCRIPT" "$CONF"
[[ $(findmnt -n -o FSTYPE "$EVENTS") == tmpfs ]]
[[ -e $EVENTS/.mounted ]]
[[ $(stat -c '%U %a' "$EVENTS/new") == "$VPN_USER 700" && $(stat -c '%U %a' "$EVENTS/work") == 'root 700' ]]
systemctl is-active --quiet darban-events.path
systemctl is-active --quiet darban-sweep.timer
systemctl is-active --quiet darban-watch.path && systemctl is-active --quiet darban-sweep.path
if systemctl is-active --quiet darban-watch.service; then echo 'FAIL: the watcher of the volumes runs with nobody to watch.'; exit 1; fi
runuser -u "$VPN_USER" -- test -x "$EVENT_SCRIPT"
darban status >"$LOG/events-on.log"
grep 'Connection events are seen' "$LOG/events-on.log" >/dev/null
grep "OpenVPN runs as a user of its own, $VPN_USER" "$LOG/events-on.log" >/dev/null
echo 'PASS: the install turns on connection events, with their queue in a tmpfs of its own.'

cat > "$LOG/welcome.keys" <<'EOF'
Open UDP 1194 in your server
Enter: Create a client => \r
Client name [client1] => accept1\r
Enter: Temporary link => {Keep it on the server}\r
Kept on the server
Enter: Windows => \r
Enter: Copy the command => {Do not copy}\r
Waiting for accept1 to connect => \r
Choose [0-9, Esc = exit] => {Exit}\r
EOF
in_terminal welcome 60 darban welcome
cp "/root/openvpn-clients/$(cn_of accept1).ovpn" "$LOG/old.ovpn"
echo 'PASS: the first client was created from the end of the install.'

connect "$LOG/old.ovpn" "$LOG/a.log"
echo 'PASS: a real client connected.'
# E10' and T19: the connection reaches the client record within seconds, from the hook OpenVPN really ran.
for attempt in $(seq 1 10); do
    if grep -q '^last_connect=' "$LEDGER/$(cn_of accept1)" 2>/dev/null; then break; fi
    sleep 1
done
grep -q '^last_connect=' "$LEDGER/$(cn_of accept1)"
grep -qx 'last_address=127.0.0.1' "$LEDGER/$(cn_of accept1)"
echo "PASS: the real connection reached the client record in about $attempt s: $(tr '\n' ' ' <"$LEDGER/$(cn_of accept1)")"
# E3 and E10': the same connection deletes the file kept on the server, with its record.
for attempt in $(seq 1 10); do
    if [[ ! -e "/root/openvpn-clients/$(cn_of accept1).ovpn" ]]; then break; fi
    sleep 1
done
[[ ! -e "/root/openvpn-clients/$(cn_of accept1).ovpn" && ! -e "/root/openvpn-clients/$(cn_of accept1).share" ]]
echo "PASS: the connection deleted the file kept on the server in about $attempt s."
for attempt in $(seq 1 10); do
    if darban connected | grep accept1 >/dev/null; then break; fi
    sleep 1
done
darban connected | grep accept1 >/dev/null
echo 'PASS: the connected client is listed.'
# G27: the row of the real session. OpenVPN 2.7 writes its address as udp4:127.0.0.1:<port>; the table shows the
# address alone, the protocol, how long it is connected, and its traffic, which the handshake and pings already make.
ping -c 3 -W 2 -I tun9 "$(ip -4 -o addr show dev tun9 | awk '{split($4, a, "/"); split(a[1], o, "."); print o[1] "." o[2] "." o[3] ".1"}')" >/dev/null 2>&1 || true
row=$(darban connected | grep -E '^  accept1 ')
printf '%s\n' "$row"
[[ $row =~ ^\ \ accept1\ +127\.0\.0\.1\ +UDP\ +[0-9]+\ (min|h\ [0-9]+\ min|d\ [0-9]+\ h)\ +[0-9.]+\ [KMGT]?B\ /\ [0-9.]+\ [KMGT]?B$ ]]
[[ $row != *udp4:* && $row != *'0 B / 0 B'* ]]
echo 'PASS: Connected now shows the real address, the protocol, the duration and the traffic of the session.'

# The tool waits for the connection after sharing, and another SSH user gets a copy it can read.
cat > "$LOG/share.keys" <<'EOF'
Choose [0-9, Esc = exit] => {Share a profile}\r
Number or name => accept1\r
Enter: Temporary link => {Keep it on the server}\r
Enter: Windows => \r
Enter: Copy the command => {Do not copy}\r
accept1 is connected from => \r
Choose [0-9, Esc = exit] => {Exit}\r
EOF
in_terminal share 60 darban
if [[ -n ${SUDO_USER:-} && $SUDO_USER != root ]]; then
    home=$(getent passwd "$SUDO_USER" | cut -d: -f6)
    # On the server, the copy is named by the client's ID too (H1); the command saves it under its name.
    [[ $(stat -c '%U %a' "$home/$(cn_of accept1).ovpn") == "$SUDO_USER 600" ]]
    rm -f -- "$home/$(cn_of accept1).ovpn"
    echo 'PASS: the SSH user gets a private copy of the profile.'
fi
echo 'PASS: the tool saw the real connection after sharing.'

# The socket of programs, for both parts: a request of the console api_key, as the user of a program.
api_send() {
    # api_send <request> [<key>]: one connection of the socket, with the key of a program, the console's when none is given;
    # prints the response.
    printf '{"program":{"key":"%s"},%s' "${2:-$api_key}" "${1#\{}" | runuser -u darban-program-ci -- python3 -I -c '
import socket, sys
c = socket.socket(socket.AF_UNIX)
c.settimeout(30)
c.connect("/run/darban/api.sock")
c.sendall(sys.stdin.buffer.read())
c.shutdown(socket.SHUT_WR)
while True:
    data = c.recv(65536)
    if not data:
        break
    sys.stdout.buffer.write(data)
'
}
api_field() { python3 -I -c 'import json, sys
value = json.load(sys.stdin)
for key in sys.argv[1].split("."):
    value = value[key]
print(value)' "$1"; }
api_login() {
    # api_login: a new session of the owner; sets api_session, the "session" object of a request.
    local out token
    out=$(api_send "{\"verb\":\"auth.login\",\"params\":{\"person\":\"$api_person\",\"password\":\"$api_password\",\"channel\":\"local\",\"address\":\"127.0.0.1\"}}")
    token=$(api_field result.token <<<"$out") || { echo "FAIL: no session: $out"; exit 1; }
    api_session="{\"token\":\"$token\",\"channel\":\"local\",\"address\":\"127.0.0.1\"}"
}
api_ok() {
    # api_ok <verb> <params> [<more of the request>]: asks as the owner who signed in, prints the response, and fails
    # unless it is ok.
    local out
    out=$(api_send "{\"verb\":\"$1\",\"session\":$api_session,${3:-}\"params\":$2}")
    [[ $(api_field status <<<"$out") == ok ]] || { echo "FAIL: $1 through the socket: $out" >&2; return 1; }
    printf '%s\n' "$out"
}

# ---------- part 1: revocation, the CRL, the ends of sessions and the connection events ----------
if part 1; then

# Revoked while connected: only this session ends, without restarting OpenVPN for everyone.
printf '4\naccept1\naccept1\n0\n' | darban | tee "$LOG/revoke.log"
grep -q "Active session of $(cn_of accept1) disconnected" "$LOG/revoke.log"
echo 'PASS: revoking ends the active session of that client alone.'
disconnect

# G8c and B4-05: a revoke through the machine interface is the whole revocation, the CA marks the certificate R.
api_user=$(darban user create apirev --json | python3 -c 'import json, sys; print(next(r["fields"]["id"] for r in json.load(sys.stdin)["records"] if r["kind"] == "user"))')
api_cn=$(darban profile add "$api_user" --json | python3 -c 'import json, sys; print(next(r["fields"]["name"] for r in json.load(sys.stdin)["records"] if r["kind"] == "client"))')
printf '{"verb":"profiles.revoke","params":{"user":"%s","profile":"%s"}}\n' "$api_user" "$api_cn" | "$CORE" api | tee "$LOG/api-revoke.json"
python3 -c 'import json, sys; d = json.load(open(sys.argv[1])); sys.exit(d["status"] != "ok")' "$LOG/api-revoke.json" \
    || { echo 'FAIL: profiles.revoke through the API was not ok.'; exit 1; }
awk -F '\t' -v cn="$api_cn" '$1 == "R" && $6 ~ ("/CN=" cn "($|/)") {found = 1} END {exit !found}' /root/pki/index.txt \
    || { echo 'FAIL: the profile revoked through the API is not R in the CA index.'; exit 1; }
echo 'PASS: profiles.revoke through the API marks the certificate R in the CA index.'

# T68: refused by the CRL that revoke published, and OpenVPN says why.
refused "$LOG/old.ovpn" "$LOG/b.log" 'certificate revoked' || { echo 'FAIL: the revoked profile still connects.'; exit 1; }
disconnect
echo 'PASS: the revoked profile was refused.'

printf '1\naccept1\n0\n' | darban
# A copy: the first connection deletes the file kept on the server, and sharing it by a link takes it off too.
cp "/root/openvpn-clients/$(cn_of accept1).ovpn" "$LOG/accept1.ovpn"
connect "$LOG/accept1.ovpn" "$LOG/c.log"
echo 'PASS: a new certificate under the same name connects.'
disconnect
refused "$LOG/old.ovpn" "$LOG/d.log" 'certificate revoked' || { echo 'FAIL: the old profile connects after the name was reused.'; exit 1; }
disconnect
echo 'PASS: the old profile stays refused after the name was reused.'

# The user OpenVPN runs as reads each new CRL: a client revoked while another is connected loses its session and is refused
# from then on, with no restart, and the other one stays connected.
printf '1\nown1\n0\n' | darban >/dev/null
cp "/root/openvpn-clients/$(cn_of own1).ovpn" "$LOG/own1.ovpn"
connect "$LOG/accept1.ovpn" "$LOG/own-stays.log" tun8 "$LOG/own-stays.pid"
connect "$LOG/own1.ovpn" "$LOG/own1.log"
own_pid=$(systemctl show -p MainPID --value "$UNIT")
printf '4\nown1\nown1\n0\n' | darban | tee "$LOG/own1-revoke.log"
grep -q "Active session of $(cn_of own1) disconnected" "$LOG/own1-revoke.log"
disconnect
refused "$LOG/own1.ovpn" "$LOG/own1-refused.log" 'certificate revoked' || { echo 'FAIL: a client revoked while another is connected still connects.'; exit 1; }
disconnect
kill -0 "$(cat "$LOG/own-stays.pid")"
[[ $(grep -c 'Initialization Sequence Completed' "$LOG/own-stays.log") == 1 ]] || { echo 'FAIL: a revocation ended the session of another client.'; exit 1; }
darban connected | grep accept1 >/dev/null || { echo 'FAIL: after the revocation of another client, accept1 is not connected.'; exit 1; }
[[ $(systemctl show -p MainPID --value "$UNIT") == "$own_pid" ]] || { echo 'FAIL: a revocation restarted OpenVPN.'; exit 1; }
runs_as_own_user 'after a revocation'
stop_client "$LOG/own-stays.pid"
sleep 0.5
echo "PASS: OpenVPN, as $VPN_USER, refuses a revoked client from the new CRL without a restart, and another client stays connected."

# A CRL that OpenVPN, as its own user, cannot read once it changed: Diagnostics name it, and even a valid client
# is refused. Readable again, the client connects.
CRL_FILE=/etc/openvpn/server/crl.pem
chmod 600 "$CRL_FILE"; touch "$CRL_FILE"
if darban status >"$LOG/crl-600.log"; then echo 'FAIL: a CRL OpenVPN cannot read passed the diagnostics.'; exit 1; fi
grep "OpenVPN runs as $VPN_USER and cannot read the CRL" "$LOG/crl-600.log" >/dev/null
if connect "$LOG/accept1.ovpn" "$LOG/crl-600-client.log"; then echo 'FAIL: a client connected with a CRL OpenVPN cannot read.'; exit 1; fi
disconnect
chmod 644 "$CRL_FILE"; touch "$CRL_FILE"
connect "$LOG/accept1.ovpn" "$LOG/crl-644-client.log"
disconnect
darban status >/dev/null
echo 'PASS: a CRL OpenVPN cannot read is named, refuses every client, and works again once readable.'

# server.conf may trust a second CA, whose CRL is in the same file: this tool keeps it when it publishes its own, so a
# client on that CRL stays refused, and Diagnostics name the CA while its CRL is not there.
OTHER_PKI=/root/pki-other
other_ca() { EASYRSA_PKI=$OTHER_PKI EASYRSA_BATCH=1 EASYRSA_ALGO=ec EASYRSA_CURVE=prime256v1 EASYRSA_CRL_DAYS=180 /usr/share/easy-rsa/easyrsa "$@" </dev/null >>"$LOG/other-ca.log" 2>&1; }
other_profile() {
    # other_profile <name>: accept1's file with the certificate and the key of a client of the other CA.
    sed '/<cert>/,/<\/cert>/d; /<key>/,/<\/key>/d' "$LOG/accept1.ovpn" >"$LOG/$1.ovpn"
    printf '<cert>\n%s\n</cert>\n<key>\n%s\n</key>\n' "$(openssl x509 -in "$OTHER_PKI/issued/$1.crt")" "$(cat "$OTHER_PKI/private/$1.key")" >>"$LOG/$1.ovpn"
}
crls_in_file() { grep -c -- '-----BEGIN X509 CRL-----' "$CRL_FILE"; }
other_ca init-pki
EASYRSA_REQ_CN='Other CA' other_ca build-ca nopass
for name in other-ok other-listed; do
    other_ca build-client-full "$name" nopass
    other_profile "$name"
done
other_ca revoke other-listed
other_ca gen-crl
two_conf_before=$(cat "$CONF")
cat /etc/openvpn/server/ca.crt "$OTHER_PKI/ca.crt" >/etc/openvpn/server/two-cas.crt
chmod 644 /etc/openvpn/server/two-cas.crt
sed -i 's/^ca .*/ca two-cas.crt/' "$CONF"
darban status >"$LOG/two-cas-one-crl.log" || true
grep 'has no CRL of another CA that server.conf trusts, Other CA' "$LOG/two-cas-one-crl.log" >/dev/null || { echo 'FAIL: Diagnostics do not name the CA whose CRL is not in the file.'; exit 1; }
cat "$OTHER_PKI/crl.pem" >>"$CRL_FILE"
systemctl restart "$UNIT"
darban status >"$LOG/two-cas-two-crls.log"
if grep 'has no CRL of another CA' "$LOG/two-cas-two-crls.log" >/dev/null; then echo 'FAIL: Diagnostics name a CA whose CRL is in the file.'; exit 1; fi
darban-crl-maintain --renew
[[ $(crls_in_file) == 2 ]] || { echo 'FAIL: after a renewal the CRL of the other CA is not in the file.'; exit 1; }
printf '1\ntwo1\n0\n' | darban >/dev/null
printf '4\ntwo1\ntwo1\n0\n' | darban >/dev/null
[[ $(crls_in_file) == 2 ]] || { echo 'FAIL: after a revocation the CRL of the other CA is not in the file.'; exit 1; }
connect "$LOG/other-ok.ovpn" "$LOG/other-ok.log" || { echo 'FAIL: a client of the other CA does not connect.'; exit 1; }
disconnect
sleep 1
refused "$LOG/other-listed.ovpn" "$LOG/other-listed.log" 'certificate revoked' || { echo 'FAIL: a client on the CRL of the other CA connects.'; exit 1; }
disconnect
connect "$LOG/accept1.ovpn" "$LOG/two-cas-own.log" || { echo 'FAIL: a client of this CA does not connect on a server with two CAs.'; exit 1; }
disconnect
sleep 1
refused "$LOG/own1.ovpn" "$LOG/two-cas-own1.log" 'certificate revoked' || { echo 'FAIL: a revoked client of this CA connects on a server with two CAs.'; exit 1; }
disconnect
printf '%s\n' "$two_conf_before" >"$CONF"
rm -f /etc/openvpn/server/two-cas.crt
rm -rf /root/pki-other
darban-crl-maintain --renew
[[ $(crls_in_file) == 1 ]] || { echo 'FAIL: with one CA again, the file holds more than its CRL.'; exit 1; }
systemctl restart "$UNIT"
darban status >/dev/null
echo 'PASS: on a server with two CAs both CRLs stay in the file, and a client on either is refused.'

# T67 and C.15.1: when the server records the end of a session. It runs client-disconnect when it closes the
# session, which may be well after the device went away; a kill -9 must still be recorded in time. The product
# default (keepalive 10 60) takes about two minutes; this test's server uses keepalive 2 10, so it notices a dead
# client in about 20 seconds. Only the test's copy of the config changes: it is put back before the restart below.
PROFILE=$LOG/accept1.ovpn
KEEPALIVE_OLD=$(grep -E '^keepalive ' "$CONF")
disconnect
sed -i 's/^keepalive .*/keepalive 2 10/' "$CONF"
systemctl restart "$UNIT"
# By the client's name: its record is named by its ID (#110).
session_end() { awk -F= '$1=="session_end" {print $2}' "$LEDGER/$(cn_of "${1:-accept1}")" 2>/dev/null || true; }
wait_session_end() {
    # wait_session_end <value before> <seconds> [client]: prints how long the record took, or fails.
    local start=$SECONDS
    while (( SECONDS - start < $2 )); do
        if [[ -n $(session_end "${3:-}") && $(session_end "${3:-}") != "$1" ]]; then echo $(( SECONDS - start )); return 0; fi
        sleep 1
    done
    return 1
}
# A client killed with kill -9 leaves its in-kernel (DCO) interface behind, and the next client could not take it.
kill_client() { kill -9 "$(cat "${1:-$PIDFILE}")"; sleep 1; ip link del "${2:-tun9}" 2>/dev/null || true; }
# A client stopped by SIGTERM and one killed with kill -9 wait for the same timeout of the server, about two
# minutes, so they wait side by side: two clients, each with its own device.
printf '1\nt67kill\n0\n' | darban >/dev/null
cp "/root/openvpn-clients/$(cn_of t67kill).ovpn" "$LOG/t67kill.ovpn"
connect "$PROFILE" "$LOG/t67-term.log"; before=$(session_end)
connect "$LOG/t67kill.ovpn" "$LOG/t67-kill.log" tun8 "$LOG/t67kill.pid"; before_kill=$(session_end t67kill)
kill -TERM "$(cat "$PIDFILE")"
kill_client "$LOG/t67kill.pid" tun8
wait_session_end "$before" 60 >"$LOG/t67-term.took" || true &
term_wait=$!
took=$(wait_session_end "$before_kill" 60 t67kill) || { echo 'FAIL: the end of a session after kill -9 was not recorded in 60 seconds.'; exit 1; }
wait "$term_wait"
[[ -s $LOG/t67-term.took ]] || { echo 'FAIL: the end of a session after SIGTERM was not recorded in 60 seconds.'; exit 1; }
echo "T67: client stopped by SIGTERM: the end recorded after $(cat "$LOG/t67-term.took") s"
echo "T67: client killed with kill -9: the end recorded after ${took} s"
if (( took >= 40 )); then echo 'FAIL: the end of a killed session took 40 seconds or more.'; exit 1; fi
sleep 1
connect "$PROFILE" "$LOG/t67-again.log"; before=$(session_end)
kill_client
connect "$PROFILE" "$LOG/t67-again2.log"
took=$(wait_session_end "$before" 60) || { echo 'FAIL: a new session of the same name did not end the old one in 60 seconds.'; exit 1; }
echo "T67: the same name connecting again: the old session's end recorded after ${took} s"
before=$(session_end)
sed -i "s/^keepalive .*/$KEEPALIVE_OLD/" "$CONF"
systemctl restart "$UNIT"
# OpenVPN closes every session when it stops, so the end is recorded at once (PR 0 and round 17).
took=$(wait_session_end "$before" 30) || { echo 'FAIL: the end of a session at a server restart was not recorded in 30 seconds.'; exit 1; }
echo "T67: server restarted: the end recorded after ${took} s"
disconnect
journalctl -u "$UNIT" --since '-10min' --no-pager | grep -Ei 'client-disconnect|Inactivity timeout|SIGTERM|exit notification|soft,|restart' | tail -n 12 || true
echo 'PASS: the end of every session was recorded, a killed one within 40 seconds.'

# T70, EV1, C.14.2 and C.15.5: 500 events from the product's own script, as OpenVPN's user, all at once, while real clients
# connect again and again. The real worker takes them all: none is lost, the queue empties, its watcher stays up.
before=$(awk -F= '$1=="last_connect" {print $2}' "$LEDGER/$(cn_of accept1)")
for batch in 0 1 2 3 4; do
    for i in $(seq $(( batch * 100 + 1 )) $(( batch * 100 + 100 ))); do
        runuser -u "$VPN_USER" -- env -i script_type=client-connect common_name="load$i" trusted_ip=192.0.2.1 "$EVENT_SCRIPT" &
    done
    connect "$PROFILE" "$LOG/t70-$batch.log"; disconnect
done
wait
for attempt in $(seq 1 60); do
    if [[ -z $(find "$EVENTS/new" "$EVENTS/work" -mindepth 1 2>/dev/null) ]]; then break; fi
    sleep 1
done
left=$(find "$EVENTS/new" "$EVENTS/work" -mindepth 1 2>/dev/null | wc -l)
seen=$(find "$LEDGER" -name 'load*' | wc -l)
echo "T70: after ${attempt} s: $seen of 500 events applied, $left left in the queue"
[[ $left == 0 && $seen == 500 ]]
[[ -z $(ls -A "$EVENTS/bad") ]]
systemctl is-active --quiet darban-events.path
[[ $(awk -F= '$1=="last_connect" {print $2}' "$LEDGER/$(cn_of accept1)") != "$before" ]]
rm -f "$LEDGER"/load*
echo 'PASS: 500 events at once and real connections: none lost, the queue empties, and its watcher stays up.'

# T28, T45, T59 and C.15.7: without its mount, or before its folders are ready, or when it is full, the script
# writes nothing on /run itself, exits 0, and the client connects; Diagnostics say so.
systemctl stop 'run-darban\x2devents.mount'
for attempt in $(seq 1 10); do
    if ! mountpoint -q "$EVENTS"; then break; fi
    sleep 1
done
if mountpoint -q "$EVENTS"; then
    echo 'FAIL: the queue is still mounted after its unit stopped:'
    findmnt -n "$EVENTS" || true
    systemctl status 'run-darban\x2devents.mount' darban-events-setup.service darban-events.path --no-pager || true
    systemctl list-dependencies --reverse 'run-darban\x2devents.mount' --no-pager || true
    exit 1
fi
runuser -u "$VPN_USER" -- env -i script_type=client-connect common_name="$(cn_of accept1)" "$EVENT_SCRIPT"
[[ -z $(ls -A "$EVENTS" 2>/dev/null) ]]
connect "$PROFILE" "$LOG/no-mount.log"; disconnect
darban status >"$LOG/no-mount-status.log" || true
grep "The event queue $EVENTS is not mounted" "$LOG/no-mount-status.log" >/dev/null
systemctl restart darban-events-setup.service darban-events.path
[[ -e $EVENTS/.mounted ]]
rm -f "$EVENTS/.mounted"
runuser -u "$VPN_USER" -- env -i script_type=client-connect common_name="$(cn_of accept1)" "$EVENT_SCRIPT"
[[ -z $(find "$EVENTS/tmp" "$EVENTS/new" -mindepth 1) ]]
darban status >"$LOG/no-mark.log" || true
grep 'is not mounted' "$LOG/no-mark.log" >/dev/null
systemctl restart darban-events-setup.service
head -c 3M /dev/zero >"$EVENTS/work/fill" 2>/dev/null || true
connect "$PROFILE" "$LOG/full.log"; disconnect
darban status >"$LOG/full-status.log" || true
grep 'is full, so new connections are not seen' "$LOG/full-status.log" >/dev/null
rm -f "$EVENTS/work/fill" "$EVENTS"/bad/*
darban status >/dev/null
echo 'PASS: no mount, no mark or a full queue: nothing lands on /run, every client still connects, and Diagnostics say so.'

# T26, T41, T43, T57, C.15.3 and C.15.12: the checks before the lines are written. A small process limit refuses a
# connection through the hook, so it keeps the lines out; so does script-security 1; and a restart that fails is
# rolled back.
cp -a "$CONF" "$LOG/server.conf.events"
mkdir -p "/etc/systemd/system/$UNIT.d"
printf '[Service]\nLimitNPROC=10\n' >"/etc/systemd/system/$UNIT.d/acceptance-nproc.conf"
systemctl daemon-reload && systemctl restart "$UNIT"
sleepers=()
for i in $(seq 1 10); do runuser -u "$VPN_USER" -- sleep 300 & sleepers+=($!); done
sleep 1
if connect "$PROFILE" "$LOG/nproc.log"; then echo 'FAIL: a client connected although the hook could not start.'; exit 1; fi
disconnect
darban status >"$LOG/nproc-status.log" || true
grep "lets $VPN_USER run only 10 processes (LimitNPROC)" "$LOG/nproc-status.log" >/dev/null
sed -i '/darban-ovpn-event/d; /^script-security 2$/d' "$CONF"; systemctl restart "$UNIT"
darban enable-events | tee "$LOG/nproc-enable.log"
grep "lets $VPN_USER run only 10 processes (LimitNPROC)" "$LOG/nproc-enable.log" >/dev/null
if grep -q darban-ovpn-event "$CONF"; then echo 'FAIL: the lines were written under a small process limit.'; exit 1; fi
kill "${sleepers[@]}" 2>/dev/null || true; wait "${sleepers[@]}" 2>/dev/null || true
rm -f "/etc/systemd/system/$UNIT.d/acceptance-nproc.conf"; systemctl daemon-reload
printf 'script-security 1\n' >>"$CONF"; systemctl restart "$UNIT"
darban enable-events | tee "$LOG/ss1.log"
grep 'sets script-security 1, which lets OpenVPN run no script' "$LOG/ss1.log" >/dev/null
if grep -q darban-ovpn-event "$CONF"; then echo 'FAIL: the lines were written with script-security 1.'; exit 1; fi
sed -i '/^script-security 1$/d' "$CONF"
printf '[Service]\nExecStartPre=/bin/sh -c "! grep -q darban-ovpn-event %s"\n' "$CONF" >"/etc/systemd/system/$UNIT.d/acceptance-events.conf"
systemctl daemon-reload && systemctl restart "$UNIT"
darban enable-events | tee "$LOG/events-rollback.log"
grep 'Rolled back' "$LOG/events-rollback.log" >/dev/null
if grep -q darban-ovpn-event "$CONF"; then echo 'FAIL: the lines stayed after a failed restart.'; exit 1; fi
systemctl is-active --quiet "$UNIT"
rm -rf "/etc/systemd/system/$UNIT.d"; systemctl daemon-reload
darban enable-events | tee "$LOG/events-again.log"
grep 'Connection events are on: a link now ends at the first connection' "$LOG/events-again.log" >/dev/null
grep -qx "client-connect $EVENT_SCRIPT" "$CONF"
connect "$PROFILE" "$LOG/events-back.log"; disconnect
echo 'PASS: a small process limit, script-security 1 or a failed restart keep the lines out, and nothing else changes.'

darban list --all

# T0 (#115): facts about OpenVPN 2.7 with a UDP and a TCP socket in one process, for the design of T1, from a
# temporary OpenVPN of its own. The facts go to the summary as seen; it fails only if the installed server changed.
# Only recorded numbers, no check: the pull request does not run it (MEASURE is set weekly, by hand, or with the label scale).
if [[ ${MEASURE:-0} == 1 ]]; then
bash tests/openvpn-facts-ci.sh --i-know
systemctl is-active --quiet "$UNIT"
connect "$PROFILE" "$LOG/after-facts.log"; disconnect
echo 'PASS: after the facts test, the installed server still runs and a client connects.'
fi

# ---------- T1 (#116): UDP only, TCP only, or both, against the real OpenVPN ----------
T1_TCP=4443
t1_summary() { if [[ -n ${GITHUB_STEP_SUMMARY:-} ]]; then printf '%s\n' "$*" >>"$GITHUB_STEP_SUMMARY"; fi; echo "$*"; }
# t1_connect_ns <profile> <log> <seconds>: a client in the namespace; T1_SECONDS is how long it took to connect.
T1_SECONDS=''
t1_connect_ns() {
    local start now
    rm -f "$LOG/t1ns.pid"
    start=$(date +%s%N)
    ip netns exec "$NS-t" openvpn --config "$1" --route-nopull --dev tun7 --daemon --writepid "$LOG/t1ns.pid" --log "$2" --verb 3
    while :; do
        now=$(date +%s%N)
        if grep -q 'Initialization Sequence Completed' "$2"; then T1_SECONDS=$(awk -v n=$(( (now - start) / 100000000 )) 'BEGIN {printf "%.1f", n / 10}'); return 0; fi
        if (( (now - start) / 1000000000 >= $3 )); then T1_SECONDS="more than $3"; return 1; fi
        sleep 0.2
    done
}
t1_disconnect_ns() { stop_client "$LOG/t1ns.pid"; sleep 0.5; }
# t1_transport <log>: the protocol a client log ended on.
t1_transport() { if grep -q 'TCP connection established' "$1"; then echo TCP; elif grep -q 'UDPv4 link remote' "$1"; then echo UDP; else echo unknown; fi; }
t1_conf_before=$(cat "$CONF")
t1_summary '#### T1: UDP only, TCP only, or both'

# Both, from the menu: UDP 1194 stays, and TCP comes beside it, each with its own socket.
printf '7\n2\n3\n%s\n2\n0\n0\n0\n' "$T1_TCP" | darban | tee "$LOG/t1-both.log"
grep -qx 'local \* 1194 udp' "$CONF" && grep -qx "local \\* $T1_TCP tcp" "$CONF"
if grep -q '^port \|^proto ' "$CONF"; then echo 'FAIL: both left a port or proto line.'; exit 1; fi
grep -qx 'explicit-exit-notify 1' "$CONF"
ss -H -lun 'sport = :1194' | grep -q . && ss -H -ltn "sport = :$T1_TCP" | grep -q LISTEN
if (( USE_UFW )); then ufw allow "$T1_TCP/tcp" >/dev/null; fi
darban status >"$LOG/t1-status.log" 2>&1 || true
grep "Listening on TCP $T1_TCP" "$LOG/t1-status.log" >/dev/null
printf '1\nt1both\n0\n' | darban >/dev/null
cp "/root/openvpn-clients/$(cn_of t1both).ovpn" "$LOG/t1both.ovpn"
grep -qx "remote 127.0.0.1 $T1_TCP tcp4" "$LOG/t1both.ovpn" && grep -qx 'server-poll-timeout 5' "$LOG/t1both.ovpn"
# T2 (#117): sharing asks the protocol once when the server has both: 1 automatic, 2 UDP only, 3 TCP only. Each choice
# keeps only its own remote lines, and Enter gives the profile of before.
printf '5\nt1both\n3\n2\n0\n' | darban | tee "$LOG/t2-share-tcp.log"
grep -q 'Which protocol should this profile use?' "$LOG/t2-share-tcp.log"
grep -qx 'proto tcp4' "/root/openvpn-clients/$(cn_of t1both).ovpn" && grep -qx "remote 127.0.0.1 $T1_TCP" "/root/openvpn-clients/$(cn_of t1both).ovpn"
if grep -q ' udp4$' "/root/openvpn-clients/$(cn_of t1both).ovpn"; then echo 'FAIL: a profile shared as TCP only has a UDP remote.'; exit 1; fi
printf '5\nt1both\n2\n2\n0\n' | darban >/dev/null
grep -qx 'proto udp4' "/root/openvpn-clients/$(cn_of t1both).ovpn" && grep -qx 'remote 127.0.0.1 1194' "/root/openvpn-clients/$(cn_of t1both).ovpn"
if grep -q ' tcp4$' "/root/openvpn-clients/$(cn_of t1both).ovpn"; then echo 'FAIL: a profile shared as UDP only has a TCP remote.'; exit 1; fi
printf '5\nt1both\n\n2\n0\n' | darban >/dev/null
cmp -s <(sed '/^setenv UV_DARBAN_SHARE /d' "/root/openvpn-clients/$(cn_of t1both).ovpn") <(sed '/^setenv UV_DARBAN_SHARE /d' "$LOG/t1both.ovpn")
echo 'PASS: sharing with both asks the protocol; UDP only and TCP only have one remote each, and Enter gives the profile of before.'
connect "$LOG/t1both.ovpn" "$LOG/t1-both-client.log"
[[ $(t1_transport "$LOG/t1-both-client.log") == UDP ]] || { echo 'FAIL: a profile with both did not start on UDP.'; exit 1; }
disconnect
echo 'PASS: both listens on UDP and TCP, and a profile with both connects over UDP first.'

# A TCP connection of a client ends its UDP connection: one OpenVPN knows each name once.
sed -e "/ udp4$/d" -e '/^server-poll-timeout/d' "$LOG/t1both.ovpn" >"$LOG/t1both-tcp.ovpn"
connect "$LOG/t1both.ovpn" "$LOG/t1-same-udp.log"
connect "$LOG/t1both-tcp.ovpn" "$LOG/t1-same-tcp.log" tun8 "$LOG/t1-tcp.pid"
[[ $(t1_transport "$LOG/t1-same-tcp.log") == TCP ]]
# The rows of Connected now for t1both, with its PROTOCOL column (G27, #153).
t1_rows() { darban connected 2>/dev/null | awk '$1 == "t1both"' || true; }
# The UDP client tries again once it is dropped, and may take the name back for a moment: what counts is that the
# name is never listed twice, and that its one session is the TCP one.
seen_tcp=0
for attempt in $(seq 1 30); do
    rows=$(t1_rows)
    if (( $(grep -c . <<<"$rows" || true) > 1 )); then echo 'FAIL: t1both is listed twice, over UDP and TCP at once.'; exit 1; fi
    if awk '$3 == "TCP" {found = 1} END {exit !found}' <<<"$rows"; then seen_tcp=1; break; fi
    sleep 0.5
done
(( seen_tcp )) || { echo "FAIL: the TCP connection of t1both did not take its session: $(t1_rows)"; exit 1; }
stop_client "$LOG/t1-tcp.pid"
disconnect
echo 'PASS: a TCP connection of a client ends its UDP connection; the name is never listed twice.'

# With UDP dropped in the client's own network, a profile with both reaches TCP.
ip netns add "$NS-t"
ip link add dt4 type veth peer name dt5
ip link set dt5 netns "$NS-t"
ip addr add 198.18.0.9/30 dev dt4
ip link set dt4 up
ip netns exec "$NS-t" ip link set lo up
ip netns exec "$NS-t" ip addr add 198.18.0.10/30 dev dt5
ip netns exec "$NS-t" ip link set dt5 up
sed 's/^remote 127\.0\.0\.1 /remote 198.18.0.9 /' "$LOG/t1both.ovpn" >"$LOG/t1ns.ovpn"
t1_connect_ns "$LOG/t1ns.ovpn" "$LOG/t1-ns-open.log" 30
t1_summary "- UDP open, from a network namespace: connected in $T1_SECONDS s, over $(t1_transport "$LOG/t1-ns-open.log")."
t1_disconnect_ns
ip netns exec "$NS-t" nft add table inet t1drop
ip netns exec "$NS-t" nft add chain inet t1drop out '{ type filter hook output priority 0; policy accept; }'
ip netns exec "$NS-t" nft add rule inet t1drop out udp dport 1194 drop
t1_connect_ns "$LOG/t1ns.ovpn" "$LOG/t1-ns-dropped.log" 60 || { echo "FAIL: with UDP dropped, the client did not reach TCP ($T1_SECONDS s)."; exit 1; }
[[ $(t1_transport "$LOG/t1-ns-dropped.log") == TCP ]]
t1_summary "- **UDP dropped in the client's network: reached TCP in $T1_SECONDS s.**"
t1_disconnect_ns
ip netns exec "$NS-t" nft delete table inet t1drop
echo "PASS: with UDP dropped, a profile with both reaches TCP, in $T1_SECONDS s."

# G21: the usage of a user, counted by the real OpenVPN over UDP and TCP: the open session at the check, the rest with its end, and the
# volume, which ends the session at the check and refuses the profile until there is more. The five-minute timer is off meanwhile.
vol_user=$("$CORE" users list --dir /var/lib/darban/users --identity /var/lib/darban/identity.json --search t1both | awk -F '\t' '$1 == "user" && $5 == "t1both" {print $2}')
[[ $vol_user =~ ^[0-9a-f]{32}$ ]] || { echo 'FAIL: t1both is no user.'; exit 1; }
# The setup picks the VPN network by itself; the server is its first address.
vol_server=$(awk '$1 == "server" {sub(/0$/, "1", $2); print $2; exit}' "$CONF")
vol_usage() { "$CORE" users get --dir /var/lib/darban/users --identity /var/lib/darban/identity.json --id "$vol_user" | awk -F '\t' -v f="$1" '$1 == "usage" {print $f}'; }
vol_move() { ip netns exec "$NS-t" ping -q -c 50 -i 0.05 -s 1200 -W 2 "$vol_server" >"$LOG/vol-ping.log" || { cat "$LOG/vol-ping.log"; echo 'FAIL: nothing answers inside the tunnel.'; exit 1; }; }
vol_open() { [[ -n $(t1_rows) ]]; }
vol_check() { systemctl start darban-sweep.service || { journalctl -u darban-sweep.service -n 20 --no-pager; echo 'FAIL: the five-minute check failed.'; exit 1; }; }
# vol-limit.py sample <address> <file> writes the time and the bytes of the address every tenth of a second, as the kernel's counters
# say them, until <file>.stop is there. vol-limit.py say <file> <used before the session> <volume> <used after it> <protocol> puts the
# session on OpenVPN's scale and says how long after the limit the last byte came, and how much came after it.
cat >"$LOG/vol-limit.py" <<'PY'
import json, os, subprocess, sys, time
if sys.argv[1] == 'sample':
    address, path = sys.argv[2:4]
    with open(path, 'w') as out:
        while not os.path.exists(path + '.stop'):
            got = subprocess.run(['nft', '-j', 'list', 'table', 'ip', 'darban_volume'], capture_output=True, text=True)
            if got.returncode == 0:
                table, total = 0, 0
                for item in json.loads(got.stdout)['nftables']:
                    table = item.get('table', {}).get('handle', table)
                    for e in item.get('set', {}).get('elem', []):
                        if e['elem']['val'] == address:
                            total += e['elem']['counter']['bytes']
                print(time.time(), table, total, file=out, flush=True)
            time.sleep(0.1)
    sys.exit()
path, before, volume, after, proto = sys.argv[2], int(sys.argv[3]), int(sys.argv[4]), int(sys.argv[5]), sys.argv[6]
rows = [line.split() for line in open(path)]
rows = [(float(t), int(n)) for t, table, n in rows if table == rows[0][1]]
first, last = rows[0][1], rows[-1][1]
scale = (after - before) / (last - first)
passed = next(t for t, n in rows if before + (n - first) * scale >= volume)
end = next(t for t, n in rows if n == last)
start = next(t for t, n in rows if n > first)
speed = (after - before) / (end - start)
late = max(0.0, end - passed)
print(f'- Volume limit over {proto}: the last byte came {late:.1f} s after the volume was used up, at {speed * 8 / 1e6:.0f} Mbit/s, with '
      f'{(after - volume) / 1e6:.1f} MB more than the volume; at 100 Mbit/s that time is {late * 12.5:.0f} MB. Goal: about 13 s and 160 MB.')
sys.exit(late > 20 or after < volume)
PY
vol_cut() {
    # vol_cut <name for the files> <how it is called> <profile>: the limit in the middle of a connection, without the five-minute check: the
    # watcher sees it, and asks for the check. The client moves what it can, both ways, and the volume is about 45 seconds of that,
    # so four readings or more.
    darban user set-volume "$vol_user" 1000000000000 >/dev/null
    vol_check
    vol_before=$(vol_usage 3)
    t1_connect_ns "$3" "$LOG/vol-cut-$1.log" 30 || { echo "FAIL: no connection over $2 to use up the volume."; exit 1; }
    vol_address=$(ip netns exec "$NS-t" ip -4 -o address show dev tun7 | awk '{sub(/\/.*/, "", $4); print $4; exit}')
    for _ in $(seq 1 20); do if grep -F "\"$vol_address\"" /run/darban-watch/users.json >/dev/null 2>&1; then break; fi; sleep 0.5; done
    grep -F "\"$vol_address\"" /run/darban-watch/users.json >/dev/null || { echo "FAIL: over $2 a connected user with a limit is not watched."; journalctl -u darban-events.service -n 20 --no-pager; exit 1; }
    # The counters are loaded right after the file is written.
    if [[ $1 == no-dco ]]; then for _ in $(seq 1 10); do if [[ -e /run/darban-watch/counters ]]; then break; fi; sleep 0.5; done; fi
    if [[ $1 == no-dco && ! -e /run/darban-watch/counters ]]; then echo 'FAIL: without DCO the counters are not loaded for the watcher.'; exit 1; fi
    # The unit is active a moment before systemd has given the process its limits and started the program: only the program counts.
    for _ in $(seq 1 20); do
        vol_pid=$(systemctl show -p MainPID --value darban-watch.service)
        if [[ $vol_pid =~ ^[1-9][0-9]*$ && $(readlink "/proc/$vol_pid/exe") == "$CORE" ]]; then break; fi
        vol_pid=''
        sleep 0.5
    done
    [[ -n $vol_pid ]] || { echo 'FAIL: the watcher does not run.'; systemctl status darban-watch.path darban-watch.service --no-pager || true; exit 1; }
    # What the watcher does not need is not there for it, and it has the one capability.
    vol_caps=$(awk '$1 == "CapBnd:" {print $2}' "/proc/$vol_pid/status")
    [[ $vol_caps == 0000000000001000 ]] || { echo "FAIL: the watcher has not CAP_NET_ADMIN alone: $vol_caps."; exit 1; }
    for path in /etc/openvpn /etc/darban /var/lib/darban /run/darban-events /run/openvpn-server /etc/ssh /var/log; do
        [[ -d $path && -n $(ls -A "$path") ]] || continue
        [[ -z $(nsenter -t "$vol_pid" -m -- ls -A "$path" 2>/dev/null) ]] || { echo "FAIL: the watcher sees what is in $path."; exit 1; }
    done
    if [[ $1 == UDP ]]; then
        # A watcher that starts long after the last answer does not know what was moved since: it asks for the check.
        sleep 11
        vol_counted() { python3 -c 'import json; print(json.load(open("/run/darban-watch/users.json"))["counted"])'; }
        vol_old=$(vol_counted)
        rm -f /run/darban-watch/asked-at-start
        systemctl restart darban-watch.service
        for _ in $(seq 1 20); do if (( $(vol_counted) > vol_old )); then break; fi; sleep 0.5; done
        (( $(vol_counted) > vol_old )) || { journalctl -u darban-watch.service -u darban-sweep.service -n 20 --no-pager; echo 'FAIL: a watcher that started again asked for no check.'; exit 1; }
        echo 'PASS: a watcher that starts again asks for the check.'
    fi
    python3 -I "$LOG/vol-limit.py" sample "$vol_address" "$LOG/vol-cut-$1.samples" &
    vol_sampler=$!
    sleep 1
    ip netns exec "$NS-t" timeout 180 ping -q -f -s 1300 "$vol_server" >"$LOG/vol-flood.log" 2>&1 &
    vol_flood=$!
    sleep 5
    vol_speed=$(awk 'NR == 1 {t = $1; b = $3} {n = $1; m = $3} END {printf "%d", (m - b) / (n - t - 1)}' "$LOG/vol-cut-$1.samples")
    (( vol_speed > 100000 )) || { cat "$LOG/vol-flood.log"; echo "FAIL: over $2 the client moves only $vol_speed bytes a second."; exit 1; }
    vol_limit=$(( vol_before + vol_speed * 50 ))
    darban user set-volume "$vol_user" "$vol_limit" >/dev/null
    for _ in $(seq 1 240); do if [[ $(vol_usage 5) == used_up ]]; then break; fi; sleep 0.5; done
    [[ $(vol_usage 5) == used_up ]] || { echo "FAIL: over $2 the volume is not used up after 120 s: $(vol_usage 3) of $vol_limit bytes."; cat /run/darban-watch/users.json || true; journalctl -u darban-watch.service -u darban-sweep.service -n 40 --no-pager; exit 1; }
    for _ in $(seq 1 40); do if ! vol_open; then break; fi; sleep 0.5; done
    if vol_open; then echo "FAIL: over $2 the session stays open after the volume."; exit 1; fi
    sleep 5
    kill "$vol_flood" 2>/dev/null || true
    wait "$vol_flood" || true
    : >"$LOG/vol-cut-$1.samples.stop"
    wait "$vol_sampler"
    t1_disconnect_ns
    vol_said=$(python3 -I "$LOG/vol-limit.py" say "$LOG/vol-cut-$1.samples" "$vol_before" "$vol_limit" "$(vol_usage 3)" "$2") \
        || { echo "FAIL: ${vol_said:-the samples cannot be read}"; journalctl -u darban-watch.service -u darban-sweep.service -n 40 --no-pager; exit 1; }
    t1_summary "$vol_said"
    # It ends at its next reading.
    for _ in $(seq 1 30); do if ! systemctl is-active --quiet darban-watch.service; then break; fi; sleep 0.5; done
    if systemctl is-active --quiet darban-watch.service || [[ -e /run/darban-watch/users.json ]]; then echo 'FAIL: the watcher goes on without anybody to watch.'; exit 1; fi
    echo "PASS: over $2 the watcher ends a session in the middle, soon after the volume is used up, and then ends itself."
}
systemctl stop darban-sweep.timer
sed 's/^remote 127\.0\.0\.1 /remote 198.18.0.9 /' "$LOG/t1both-tcp.ovpn" >"$LOG/t1ns-tcp.ovpn"
runs_as_own_user 'with DCO'
for vol_proto in UDP TCP; do
    vol_profile=$LOG/t1ns.ovpn; if [[ $vol_proto == TCP ]]; then vol_profile=$LOG/t1ns-tcp.ovpn; fi
    darban user set-volume "$vol_user" 0 >/dev/null
    darban user set-volume "$vol_user" 1000000000 | grep 'so the count starts now' >/dev/null
    t1_connect_ns "$vol_profile" "$LOG/vol-$vol_proto.log" 30 || { echo "FAIL: no connection over $vol_proto."; tail -n 20 "$LOG/vol-$vol_proto.log"; exit 1; }
    [[ $(t1_transport "$LOG/vol-$vol_proto.log") == "$vol_proto" ]]
    vol_move
    vol_check
    vol_seen=$(vol_usage 3)
    # 50 packets of 1228 bytes each way are 122,800 bytes inside the tunnel; OpenVPN adds some tens of bytes to each.
    (( vol_seen >= 122800 && vol_seen < 200000 )) || { echo "FAIL: over $vol_proto the check counted $vol_seen bytes, not about 125,000."; exit 1; }
    vol_move
    t1_disconnect_ns
    for _ in $(seq 1 60); do if (( $(vol_usage 3) > vol_seen )); then break; fi; sleep 0.5; done
    vol_used=$(vol_usage 3)
    (( vol_used >= 245600 && vol_used < 400000 )) || { echo "FAIL: over $vol_proto the end of the session makes it $vol_used bytes, not about 250,000."; journalctl -u darban-events.service -n 20 --no-pager; exit 1; }
    vol_check
    [[ $(vol_usage 3) == "$vol_used" ]] || { echo 'FAIL: a check after the end of the session counted it again.'; exit 1; }

    # A session that no check saw: only its event and the kernel's counters tell of it.
    t1_connect_ns "$vol_profile" "$LOG/vol-$vol_proto-short.log" 30 || { echo "FAIL: no second connection over $vol_proto."; tail -n 20 "$LOG/vol-$vol_proto-short.log"; exit 1; }
    vol_ended=$(session_end t1both)
    vol_move
    t1_disconnect_ns
    wait_session_end "$vol_ended" 30 t1both >/dev/null || { echo "FAIL: over $vol_proto the end of a session was not recorded in 30 seconds."; exit 1; }
    for _ in $(seq 1 60); do if (( $(vol_usage 3) >= vol_used + 122800 )); then break; fi; sleep 0.5; done
    vol_short=$(( $(vol_usage 3) - vol_used ))
    (( vol_short >= 122800 && vol_short < 200000 )) || { echo "FAIL: over $vol_proto a session between two checks counted $vol_short bytes, not about 125,000."; journalctl -u darban-events.service -n 20 --no-pager; exit 1; }
    vol_used=$(( vol_used + vol_short ))
    # 100,000 bytes more than now: the next packets use them up, and the check ends the session.
    darban user set-volume "$vol_user" "$(( vol_used + 100000 ))" >/dev/null
    t1_connect_ns "$vol_profile" "$LOG/vol-$vol_proto-2.log" 30
    for _ in $(seq 1 20); do if vol_open; then break; fi; sleep 0.5; done
    vol_open || { echo 'FAIL: the session of the user is not listed.'; exit 1; }
    vol_move
    vol_check
    [[ $(vol_usage 5) == used_up ]] || { echo "FAIL: the volume is not used up: $(vol_usage 3) bytes."; exit 1; }
    for _ in $(seq 1 20); do if ! vol_open; then break; fi; sleep 0.5; done
    if vol_open; then echo 'FAIL: the session of a user whose volume is used up stays open.'; exit 1; fi
    t1_disconnect_ns
    if t1_connect_ns "$vol_profile" "$LOG/vol-$vol_proto-3.log" 8; then echo 'FAIL: a user whose volume is used up connects.'; exit 1; fi
    t1_disconnect_ns
    # More volume lets the same profile in, and over TCP a renewal does, which starts the count again.
    if [[ $vol_proto == UDP ]]; then darban user add-volume "$vol_user" 100000000 >/dev/null
    else
        darban user renew "$vol_user" --volume 100000000 --days 0 >/dev/null
        [[ $(vol_usage 3) == 0 && $(vol_usage 5) == open ]] || { echo "FAIL: after the renewal $(vol_usage 3) bytes are used, not 0."; exit 1; }
    fi
    t1_connect_ns "$vol_profile" "$LOG/vol-$vol_proto-4.log" 30 || { echo "FAIL: over $vol_proto the same profile does not connect with volume again."; tail -n 20 "$LOG/vol-$vol_proto-4.log"; exit 1; }
    t1_disconnect_ns

    vol_cut "$vol_proto" "$vol_proto" "$vol_profile"
    t1_summary "- Usage over $vol_proto: $vol_used bytes counted for 368,400 inside the tunnel, in two sessions, one of which no check saw."
    echo "PASS: over $vol_proto the usage of a user is counted, and once the volume is used up the check ends the session and the profile is refused until there is more, by an addition or a renewal."
done
# The same once where OpenVPN moves the bytes itself: the counters are loaded for the watcher alone, and go with the last user it watches.
if [[ -e /sys/class/net/tun0/tun_flags ]]; then
    echo 'NOTE: this server has no DCO, so the limits above were without it.'
else
    vol_start=$SECONDS
    cp -p -- "$CONF" "$LOG/vol-server.conf"
    printf 'disable-dco\n' >>"$CONF"
    systemctl restart "$UNIT"
    for _ in $(seq 1 20); do if [[ -e /sys/class/net/tun0/tun_flags ]]; then break; fi; sleep 0.5; done
    [[ -e /sys/class/net/tun0/tun_flags ]] || { echo 'FAIL: with disable-dco OpenVPN does not move the bytes itself.'; exit 1; }
    runs_as_own_user 'without DCO'
    # A session that ends by itself: its end is recorded, with what it moved.
    darban user set-volume "$vol_user" 0 >/dev/null
    darban user set-volume "$vol_user" 1000000000 >/dev/null
    t1_connect_ns "$LOG/t1ns.ovpn" "$LOG/vol-no-dco-end.log" 30 || { echo 'FAIL: no connection without DCO.'; tail -n 20 "$LOG/vol-no-dco-end.log"; exit 1; }
    vol_ended=$(session_end t1both)
    vol_move
    t1_disconnect_ns
    wait_session_end "$vol_ended" 30 t1both >/dev/null || { echo 'FAIL: without DCO the end of a session was not recorded in 30 seconds.'; exit 1; }
    for _ in $(seq 1 60); do if (( $(vol_usage 3) >= 122800 )); then break; fi; sleep 0.5; done
    vol_used=$(vol_usage 3)
    (( vol_used >= 122800 && vol_used < 200000 )) || { echo "FAIL: without DCO the end of a session makes it $vol_used bytes, not about 125,000."; journalctl -u darban-events.service -n 20 --no-pager; exit 1; }
    for _ in $(seq 1 30); do if ! systemctl is-active --quiet darban-watch.service; then break; fi; sleep 0.5; done
    echo "PASS: without DCO, as $VPN_USER, the end of a session is recorded with its usage."
    vol_cut no-dco 'UDP without DCO' "$LOG/t1ns.ovpn"
    if [[ -e /run/darban-watch/counters ]] || nft list table ip darban_volume >/dev/null 2>&1; then echo 'FAIL: without DCO the counters stay after the last user with a limit.'; exit 1; fi
    cp -p -- "$LOG/vol-server.conf" "$CONF"
    systemctl restart "$UNIT"
    for _ in $(seq 1 20); do if [[ -e /sys/class/net/tun0 && ! -e /sys/class/net/tun0/tun_flags ]]; then break; fi; sleep 0.5; done
    [[ -e /sys/class/net/tun0 && ! -e /sys/class/net/tun0/tun_flags ]] || { echo 'FAIL: the server does not use DCO again.'; exit 1; }
    echo "PASS: without DCO the watcher does the same, and its counters go with the last user ($((SECONDS - vol_start)) s for this part)."
fi
darban user set-volume "$vol_user" 0 >/dev/null
systemctl start darban-sweep.timer

# A measurement, never a failure: 300 ms more and 10% loss on UDP alone, and which protocol the client ends on.
if [[ ${MEASURE:-0} != 1 ]]; then
    t1_summary '- UDP with 300 ms delay and 10% loss: not measured in a pull request, it runs weekly, by hand, or with the label scale.'
elif ip netns exec "$NS-t" tc qdisc add dev dt5 root handle 1: prio 2>/dev/null \
    && ip netns exec "$NS-t" tc qdisc add dev dt5 parent 1:3 handle 30: netem delay 300ms loss 10% 2>/dev/null \
    && ip netns exec "$NS-t" tc filter add dev dt5 protocol ip parent 1:0 prio 3 u32 match ip protocol 17 0xff flowid 1:3 2>/dev/null; then
    if t1_connect_ns "$LOG/t1ns.ovpn" "$LOG/t1-ns-netem.log" 90; then
        sleep 20
        t1_summary "- UDP with 300 ms delay and 10% loss (tc netem): connected in $T1_SECONDS s, over $(t1_transport "$LOG/t1-ns-netem.log"); after 20 s more: $(if grep -q 'SIGUSR1' "$LOG/t1-ns-netem.log"; then echo 'it restarted on the way'; else echo 'still on it'; fi). A measurement, not a check."
    else
        t1_summary "- UDP with 300 ms delay and 10% loss (tc netem): did not connect in 90 s. A measurement, not a check."
    fi
    t1_disconnect_ns
    ip netns exec "$NS-t" tc qdisc del dev dt5 root 2>/dev/null || true
else
    t1_summary '- UDP with 300 ms delay and 10% loss: not measured, tc netem is not available here.'
fi

# TCP only, from the menu: the namespace client with a TCP-only profile connects.
printf '7\n2\n2\n2\n0\n0\n0\n' | darban | tee "$LOG/t1-tcp.log"
grep -qx "port $T1_TCP" "$CONF" && grep -qx 'proto tcp4-server' "$CONF"
if grep -q 'explicit-exit-notify' "$CONF"; then echo 'FAIL: TCP only kept explicit-exit-notify.'; exit 1; fi
printf '1\nt1tcp\n0\n' | darban >/dev/null
cp "/root/openvpn-clients/$(cn_of t1tcp).ovpn" "$LOG/t1tcp.ovpn"
grep -qx 'proto tcp4' "$LOG/t1tcp.ovpn"
if grep -q 'explicit-exit-notify' "$LOG/t1tcp.ovpn"; then echo 'FAIL: a TCP-only profile has explicit-exit-notify.'; exit 1; fi
connect "$LOG/t1tcp.ovpn" "$LOG/t1-tcp-client.log"
[[ $(t1_transport "$LOG/t1-tcp-client.log") == TCP ]]
disconnect
echo 'PASS: TCP only listens on TCP alone, and a TCP-only profile connects.'

# Rollback: a TCP port another program takes after the screen checked it, as one starting at that moment would, so
# OpenVPN cannot bind it when it restarts.
rm -f "$LOG/t1-in"; mkfifo "$LOG/t1-in"
darban <"$LOG/t1-in" >"$LOG/t1-rollback.log" 2>&1 &
t1_darban=$!
exec 7>"$LOG/t1-in"
printf '7\n2\n4\n4444\n' >&7
for attempt in $(seq 1 60); do grep -q 'Apply TCP 4444 now?' "$LOG/t1-rollback.log" && break; sleep 0.5; done
grep -q 'Apply TCP 4444 now?' "$LOG/t1-rollback.log"
python3 -c 'import socket, time; s = socket.socket(); s.bind(("0.0.0.0", 4444)); s.listen(); time.sleep(60)' &
holder=$!
for attempt in $(seq 1 20); do ss -H -ltn 'sport = :4444' | grep -q LISTEN && break; sleep 0.2; done
printf '2\n0\n0\n0\n' >&7
exec 7>&-
wait "$t1_darban" || true
kill "$holder" 2>/dev/null || true; wait "$holder" 2>/dev/null || true
cat "$LOG/t1-rollback.log"
grep 'Rolled back' "$LOG/t1-rollback.log" >/dev/null
grep -qx "port $T1_TCP" "$CONF"
systemctl is-active --quiet "$UNIT"
ss -H -ltn "sport = :$T1_TCP" | grep -q LISTEN
echo 'PASS: a TCP port that is taken when OpenVPN restarts is rolled back.'

# port-share: the OpenVPN TCP port also serves the link page. An OpenVPN client connects, an HTTPS request to the
# same port gets the page, and the link service counts the real address, read from OpenVPN's file.
t1_share_start=$(date +%s); sleep 1
printf '7\n2\n5\n2\n0\n0\n0\n' | darban | tee "$LOG/t1-share.log"
grep -Eq "^port-share 127\.0\.0\.1 [0-9]+ /run/darban-port-share$" "$CONF"
local_port=$(awk '$1=="port-share" {print $3}' "$CONF")
journalctl -u "$UNIT" --since "@$t1_share_start" --no-pager | grep 'PORT SHARE PROXY: proxy starting' >/dev/null
[[ $(stat -c '%U %G %a' /run/darban-port-share) == "$VPN_USER darban-link 2750" ]]
runs_as_own_user 'with a shared port'
systemctl is-enabled --quiet darban-links.service
systemctl is-active --quiet darban-links.service
ss -H -ltn "sport = :$local_port" | grep -q '127.0.0.1'
curl -ks -o "$LOG/t1-probe.html" -w '%{http_code}\n' "https://127.0.0.1:$T1_TCP/" | tee "$LOG/t1-probe.code"
[[ $(cat "$LOG/t1-probe.code") == 410 ]]
connect "$LOG/t1tcp.ovpn" "$LOG/t1-share-client.log"
disconnect
url=$(printf '5\nt1tcp\n1\n1\n0\n' | darban | grep -oE 'https://[^ ]+/l/[0-9a-f]{64}')
[[ $url == "https://127.0.0.1:$T1_TCP/l/"* ]] || { echo "FAIL: the link does not use the shared port: $url"; exit 1; }
# From the namespace, so the real address differs from the proxy's 127.0.0.1.
ip netns exec "$NS-t" curl -ksf "https://198.18.0.9:$T1_TCP${url#https://127.0.0.1:$T1_TCP}/file" -o "$LOG/t1-share.ovpn"
grep -q '^client$' "$LOG/t1-share.ovpn"
journalctl -u darban-links.service -n 20 --no-pager | tee "$LOG/t1-links.log" | grep 'profile downloaded: t1tcp from 198.18.0.10' >/dev/null
echo 'PASS: with port-share, a client connects, the same port answers HTTPS with the link page, and the link service sees the real address.'
# Once the last link is gone, the page still answers, as the service stays up while the port is shared.
rm -f /run/darban-links/*.meta /run/darban-links/*.ovpn /run/darban-link-urls/*.url
sleep 75
systemctl is-active --quiet darban-links.service
[[ $(curl -ks -o /dev/null -w '%{http_code}' "https://127.0.0.1:$T1_TCP/") == 410 ]]
echo 'PASS: with port-share, the link page still answers after the last link is gone.'
# The same as a change of settings that nobody confirms (#123): the line, what starts at boot, the folder and the link
# page come back with the rollback. The unit the timer would start at its deadline runs it here, without the wait.
t1_plan() { darban settings plan "$@" | tee -a "$LOG/t1-share-plans.log" | sed -n 's/.*Plan \([0-9a-f]\{32\}\), good for.*/\1/p'; }
t1_share_state() {
    sha256sum "$CONF" /etc/darban/config /etc/darban/links.env
    systemctl is-enabled darban-links.service || true
    systemctl is-active darban-links.service || true
    sha256sum /etc/tmpfiles.d/darban-port-share.conf /etc/systemd/system/darban-links.service.d/darban-port-share.conf 2>/dev/null || true
    stat -c '%U %G %a' /run/darban-port-share 2>/dev/null || echo 'no folder'
}
t1_page() { curl -ks --max-time 10 -o /dev/null -w '%{http_code}' "https://127.0.0.1:$T1_TCP/" || true; }
t1_unconfirmed() {
    # t1_unconfirmed <plan>: its time runs out, and the timer's unit rolls it back.
    local attempt
    systemctl is-active --quiet "darban-settings-rollback-$1.timer"
    systemctl start "darban-settings-rollback-$1.service"
    for attempt in $(seq 1 60); do [[ -e /var/lib/darban/settings/pending ]] || break; sleep 0.5; done
    [[ ! -e /var/lib/darban/settings/pending ]]
    grep -q "^$1"$'\t'"rolled_back"$'\t' /var/lib/darban/settings/outcomes
}
t1_same_state() {
    # t1_same_state <what> <state before>
    local now
    now=$(t1_share_state)
    [[ $now == "$2" ]] || { echo "FAIL: $1: not as before the change."; diff <(printf '%s\n' "$2") <(printf '%s\n' "$now") || true; exit 1; }
}
t1_state=$(t1_share_state)
plan=$(t1_plan port_share=no)
darban settings apply "$plan"
if grep -q '^port-share' "$CONF"; then echo 'FAIL: port_share=no left the line.'; exit 1; fi
[[ $(t1_page) != 410 ]]
systemctl is-enabled --quiet darban-links.service
connect "$LOG/t1tcp.ovpn" "$LOG/t1-share-off-client.log"; disconnect
t1_unconfirmed "$plan"
t1_same_state 'port_share=no, not confirmed' "$t1_state"
[[ $(t1_page) == 410 ]]
connect "$LOG/t1tcp.ovpn" "$LOG/t1-share-back-client.log"
[[ $(t1_page) == 410 ]]
disconnect
echo 'PASS: port_share=no that is not confirmed is rolled back: the same port serves a VPN client and the link page again.'
# The certificate of that page, as a change of settings (#123): a self-signed one, then the owner's own files, given once
# in the menu and chosen later by a plan. A VPN client stays connected through all of it, and a request in progress gets
# its page.
# Not in /tmp: the five-minute check has a /tmp of its own.
t1_own=$(mktemp -d /root/darban-own.XXXXXX)
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes -keyout "$t1_own/ca.key" -out "$t1_own/ca.crt" -days 30 -subj '/CN=Darban acceptance CA' 2>/dev/null
openssl req -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes -keyout "$t1_own/site.key" -out "$t1_own/site.csr" -subj /CN=127.0.0.1 2>/dev/null
t1_sign() {
    # t1_sign <days>: a certificate of that CA for the key, at the same path each time, as a renewal writes it.
    openssl x509 -req -in "$t1_own/site.csr" -CA "$t1_own/ca.crt" -CAkey "$t1_own/ca.key" -CAcreateserial -days "$1" \
        -extfile <(printf 'subjectAltName=IP:127.0.0.1\n') -out "$t1_own/site.pem" 2>/dev/null
}
t1_sign 20
cp "$t1_own/ca.crt" /usr/local/share/ca-certificates/darban-acceptance.crt
update-ca-certificates >/dev/null 2>&1
t1_served() {
    # The certificate the shared port answers with.
    timeout 10 openssl s_client -connect "127.0.0.1:$T1_TCP" </dev/null 2>/dev/null | openssl x509 -noout -fingerprint -sha256 2>/dev/null | sed 's/^.*=//' || true
}
t1_fp() { openssl x509 -in "$1" -noout -fingerprint -sha256 | sed 's/^.*=//'; }
printf '7\n5\n2\n2\n%s\n%s\n0\n0\n' "$t1_own/site.pem" "$t1_own/site.key" | darban | tee "$LOG/t1-own.log"
grep 'Links use the trusted certificate from' "$LOG/t1-own.log" >/dev/null
[[ $(t1_served) == "$(t1_fp "$t1_own/site.pem")" ]]
printf '7\n5\n2\n3\n2\n0\n0\n' | darban | tee "$LOG/t1-self.log"
t1_self=$(t1_fp /etc/darban/link-cert.pem)
[[ $t1_self != "$(t1_fp "$t1_own/site.pem")" && $(t1_served) == "$t1_self" ]]
# What settings.get asks, and how long it takes.
t1_certs_from=$(date +%s%N)
darban settings certs --json | tee "$LOG/t1-certs.json"
echo "darban settings certs took $(( ($(date +%s%N) - t1_certs_from) / 1000000 )) ms"
grep -q '"own"' "$LOG/t1-certs.json"
if grep -qF "$t1_own" "$LOG/t1-certs.json"; then echo 'FAIL: settings certs shows the path of a file.'; exit 1; fi
# A link of another client: t1tcp connects below, which ends its own links.
url=$(printf '5\naccept1\n1\n1\n0\n' | darban | grep -oE 'https://[^ ]+/l/[0-9a-f]{64}')
t1_link_pid=$(systemctl show -p MainPID --value darban-links.service)
t1_vpn_pid=$(systemctl show -p MainPID --value "$UNIT")
t1_state=$(t1_share_state)
connect "$LOG/t1tcp.ovpn" "$LOG/t1-cert-client.log"
plan=$(t1_plan link_cert=own)
rm -f "$LOG/go-cert" "$LOG/go-cert.ready"
python3 tests/held-request.py "$url" "$LOG/go-cert" >"$LOG/held-cert.out" 2>&1 &
held=$!
for attempt in $(seq 1 100); do [[ -e $LOG/go-cert.ready ]] && break; sleep 0.1; done
darban settings apply "$plan"
: > "$LOG/go-cert"
wait "$held" || { echo "FAIL: a change of the certificate cut a request in progress: $(head -c 300 "$LOG/held-cert.out")"; exit 1; }
grep -q 'Download profile' "$LOG/held-cert.out"
[[ $(t1_served) == "$(t1_fp "$t1_own/site.pem")" ]]
t1_unconfirmed "$plan"
[[ $(t1_served) == "$t1_self" ]] || { echo 'FAIL: the link page does not answer with the old certificate after the rollback.'; exit 1; }
t1_same_state 'link_cert=own, not confirmed' "$t1_state"
plan=$(t1_plan link_cert=own)
darban settings apply "$plan"
darban settings confirm "$plan"
[[ $(t1_served) == "$(t1_fp "$t1_own/site.pem")" && $(t1_page) == 410 ]]
[[ $(find /etc/darban/link-cert/pairs -mindepth 1 -maxdepth 1 | wc -l) == 1 ]]
# A renewal while a change waits is put off. The end of the change did not take it, as when the process died there, so
# the five-minute check does, in its real unit, where /etc is read-only but for /etc/darban. Its timer stops meanwhile, so
# that the check does not run before this asks for it.
systemctl stop darban-sweep.timer
plan=$(t1_plan link_cert=self)
darban settings apply "$plan"
t1_old=$(t1_fp "$t1_own/site.pem")
t1_sign 25
darban reload-links
[[ -s /etc/darban/link-cert/refresh-due ]]
[[ $(t1_fp /etc/darban/link-cert.pem) != "$(t1_fp "$t1_own/site.pem")" ]]
if DARBAN_TEST_FAIL=change_die_ended darban settings rollback "$plan"; then echo 'FAIL: the rollback was to die at its end.'; exit 1; fi
[[ ! -e /var/lib/darban/settings/pending && -s /etc/darban/link-cert/refresh-due && $(t1_served) == "$t1_old" ]]
systemctl start darban-sweep.service
journalctl -u darban-sweep.service -n 20 --no-pager | tee "$LOG/t1-sweep.log"
[[ ! -e /etc/darban/link-cert/refresh-due ]] || { echo 'FAIL: the five-minute check left the renewal of the link certificate undone.'; exit 1; }
[[ $(t1_served) == "$(t1_fp "$t1_own/site.pem")" && $(t1_served) != "$t1_old" ]] || { echo 'FAIL: the link page does not answer with the renewed certificate.'; exit 1; }
systemctl start darban-sweep.timer
echo 'PASS: a renewal put off by a change of settings is taken by the five-minute check, in its own unit.'
plan=$(t1_plan link_cert=self)
darban settings apply "$plan"
darban settings confirm "$plan"
[[ $(t1_served) == "$(t1_fp /etc/darban/link-cert.pem)" && $(t1_served) != "$(t1_fp "$t1_own/site.pem")" ]]
# The same client, on the connection it began with, and the same two services.
[[ $(grep -c 'Initialization Sequence Completed' "$LOG/t1-cert-client.log") == 1 ]] && kill -0 "$(cat "$PIDFILE")"
if grep -Eq 'SIGUSR1|Connection reset|process restarting' "$LOG/t1-cert-client.log"; then echo 'FAIL: a change of the certificate cut the VPN client off.'; exit 1; fi
[[ $(systemctl show -p MainPID --value "$UNIT") == "$t1_vpn_pid" && $(systemctl show -p MainPID --value darban-links.service) == "$t1_link_pid" ]] \
    || { echo 'FAIL: a change of the certificate restarted a service.'; exit 1; }
disconnect
if journalctl -t darban --no-pager | grep -F "$t1_own" >/dev/null; then echo 'FAIL: the journal names the path of the certificate files.'; exit 1; fi
rm -f /run/darban-links/*.meta /run/darban-links/*.ovpn /run/darban-link-urls/*.url
rm -rf "$t1_own" /usr/local/share/ca-certificates/darban-acceptance.crt
update-ca-certificates --fresh >/dev/null 2>&1
echo 'PASS: link_cert that is not confirmed is rolled back, and confirmed it stays, with the shared port, the VPN client and a request in progress undisturbed.'
printf '7\n2\n5\n2\n0\n0\n0\n' | darban | tee "$LOG/t1-share-off.log"
if grep -q '^port-share' "$CONF"; then echo 'FAIL: port-share stayed after it was turned off.'; exit 1; fi
if systemctl is-enabled --quiet darban-links.service; then echo 'FAIL: the link service stayed enabled.'; exit 1; fi
[[ ! -e /etc/tmpfiles.d/darban-port-share.conf && ! -e /etc/systemd/system/darban-links.service.d/darban-port-share.conf ]]
echo 'PASS: port-share off: the line, the folder and the always-on link service go.'
# The mirror: sharing turned on as a change of settings, and not confirmed. Then confirmed, both ways.
t1_state=$(t1_share_state)
plan=$(t1_plan port_share=yes)
darban settings apply "$plan"
[[ $(t1_page) == 410 ]]
connect "$LOG/t1tcp.ovpn" "$LOG/t1-share-on-client.log"; disconnect
if systemctl is-enabled --quiet darban-links.service; then echo 'FAIL: the link service starts at boot before the change is confirmed.'; exit 1; fi
t1_unconfirmed "$plan"
t1_same_state 'port_share=yes, not confirmed' "$t1_state"
[[ $(t1_page) != 410 ]]
connect "$LOG/t1tcp.ovpn" "$LOG/t1-share-unshared-client.log"; disconnect
plan=$(t1_plan port_share=yes)
darban settings apply "$plan"
darban settings confirm "$plan"
systemctl is-enabled --quiet darban-links.service
[[ -e /etc/tmpfiles.d/darban-port-share.conf && $(t1_page) == 410 ]]
plan=$(t1_plan port_share=no)
darban settings apply "$plan"
darban settings confirm "$plan"
if grep -q '^port-share' "$CONF"; then echo 'FAIL: port_share=no, confirmed, left the line.'; exit 1; fi
if systemctl is-enabled --quiet darban-links.service; then echo 'FAIL: port_share=no, confirmed, left the link service enabled.'; exit 1; fi
[[ ! -e /etc/tmpfiles.d/darban-port-share.conf && ! -e /etc/systemd/system/darban-links.service.d/darban-port-share.conf && ! -e /run/darban-port-share ]]
echo 'PASS: port_share=yes that is not confirmed is rolled back, and confirmed, on and off, it stays.'

# Back to UDP 1194 alone: server.conf is as before T1, byte for byte.
printf '7\n2\n1\n1194\n2\n0\n0\n0\n' | darban | tee "$LOG/t1-udp.log"
[[ $(cat "$CONF") == "$t1_conf_before" ]] || { echo 'FAIL: back to UDP only, server.conf differs from before.'; diff <(printf '%s\n' "$t1_conf_before") "$CONF" || true; exit 1; }
if (( USE_UFW )); then ufw delete allow "$T1_TCP/tcp" >/dev/null || true; fi
ip netns del "$NS-t"
ip link del dt4 2>/dev/null || true
connect "$PROFILE" "$LOG/t1-back.log"; disconnect
echo 'PASS: back to UDP only, server.conf is the same as before, byte for byte, and the first profile connects.'

# What a program changes on the server, asked through the socket as a console asks, against the real OpenVPN, NAT and age:
# a user suspended and resumed, a setting that waits for its confirmation, and a backup. Only when this part runs alone:
# part 2 checks that the install opened nothing for programs, on a server where nothing opened it before.
if [[ $PART == 1 ]]; then
    darban programs access local
    useradd --system --no-create-home --shell /usr/sbin/nologin --groups darban-api darban-program-ci
    api_made=$("$CORE" programs add --name 'CI console' --kind console --scopes read,manage,settings,network,admin)
    api_key=$(awk -F '\t' '$1 == "key" {print $2}' <<<"$api_made")
    api_password=$(openssl rand -hex 16)
    out=$(printf 'Acceptance\n%s\n%s\n' "$api_password" "$api_password" | darban persons add-owner)
    api_person=$(sed -n 's/.*with the ID \([0-9a-f]\{32\}\).*/\1/p' <<<"$out")
    [[ -n $api_person ]] || { echo "FAIL: no owner to sign in: $out"; exit 1; }
    api_login

    s_user=$(darban user create apisuspend --json | python3 -c 'import json, sys; print(next(r["fields"]["id"] for r in json.load(sys.stdin)["records"] if r["kind"] == "user"))')
    s_cn=$(darban profile add "$s_user" --json | python3 -c 'import json, sys; print(next(r["fields"]["name"] for r in json.load(sys.stdin)["records"] if r["kind"] == "client"))')
    api_ok profiles.download "{\"user\":\"$s_user\",\"profile\":\"$s_cn\"}" | api_field result.file >"$LOG/api-suspend.ovpn"
    s_open() { darban connected | grep apisuspend >/dev/null; }
    connect "$LOG/api-suspend.ovpn" "$LOG/api-suspend-1.log"
    s_open || { echo 'FAIL: the session of the user is not listed.'; darban connected; exit 1; }
    out=$(api_ok users.suspend "{\"user\":\"$s_user\"}")
    [[ $(api_field result.status <<<"$out") == suspended ]] || { echo "FAIL: users.suspend: $out"; exit 1; }
    for _ in $(seq 1 10); do s_open || break; sleep 0.5; done
    if s_open; then echo 'FAIL: the session of a suspended user stays open.'; darban connected; exit 1; fi
    disconnect
    refused "$LOG/api-suspend.ovpn" "$LOG/api-suspend-2.log" 'Failed running command (--client-connect)' \
        || { echo 'FAIL: a suspended user connects.'; tail -n 15 "$LOG/api-suspend-2.log"; exit 1; }
    disconnect
    out=$(api_ok users.resume "{\"user\":\"$s_user\"}")
    [[ $(api_field result.status <<<"$out") == active ]] || { echo "FAIL: users.resume: $out"; exit 1; }
    connect "$LOG/api-suspend.ovpn" "$LOG/api-suspend-3.log" || { echo 'FAIL: the same profile does not connect after users.resume.'; tail -n 30 "$LOG/api-suspend-3.log"; exit 1; }
    disconnect
    echo 'PASS: users.suspend through the socket ends the real session and refuses the profile, and users.resume lets the same file in.'

    # The management interface serves one program at a time. While another holds it, a suspension cannot end the session;
    # the next five-minute check does.
    connect "$LOG/api-suspend.ovpn" "$LOG/api-suspend-4.log" || { echo 'FAIL: the profile does not connect again.'; tail -n 30 "$LOG/api-suspend-4.log"; exit 1; }
    s_socket=$(awk '$1 == "management" && $3 == "unix" {print $2}' "$CONF")
    [[ -S $s_socket ]] || { echo "FAIL: no management socket: $s_socket"; exit 1; }
    python3 -c 'import socket, sys, time
s = socket.socket(socket.AF_UNIX); s.connect(sys.argv[1]); s.recv(100); open(sys.argv[2], "w").close(); time.sleep(120)' "$s_socket" "$LOG/mgmt-held" &
    s_holder=$!
    for _ in $(seq 1 40); do [[ ! -e $LOG/mgmt-held ]] || break; sleep 0.25; done
    [[ -e $LOG/mgmt-held ]] || { echo 'FAIL: the management socket could not be held.'; exit 1; }
    out=$(darban user suspend "$s_user" --json) || { echo "FAIL: the suspension failed: $out"; exit 1; }
    kill "$s_holder"; wait "$s_holder" 2>/dev/null || true
    grep -q '"open_session"' <<<"$out" || { echo "FAIL: the suspension does not say that the session is open: $out"; exit 1; }
    darban sweep
    for _ in $(seq 1 10); do s_open || break; sleep 0.5; done
    if s_open; then echo 'FAIL: the five-minute check leaves the session of a suspended user open.'; darban connected; exit 1; fi
    disconnect
    echo 'PASS: a session that a suspension could not end is ended by the next five-minute check.'

    # A user with two profiles, one of them connected, is deleted: the session ends, neither profile connects again, and nothing
    # brings the user back.
    d_user=$(darban user create apidelete --json | python3 -c 'import json, sys; print(next(r["fields"]["id"] for r in json.load(sys.stdin)["records"] if r["kind"] == "user"))')
    darban profile add "$d_user" Tablet >/dev/null
    d_users() { "$CORE" users list --dir /var/lib/darban/users --identity /var/lib/darban/identity.json --search "$1" | grep -c '^user' || true; }
    d_open() { darban connected | grep apidelete >/dev/null; }
    mapfile -t d_profiles < <("$CORE" users get --dir /var/lib/darban/users --identity /var/lib/darban/identity.json --id "$d_user" | awk -F '\t' '$1 == "profile" {print $2}')
    [[ ${#d_profiles[@]} == 2 && $(d_users apidelete) == 1 ]] || { echo "FAIL: the user has ${#d_profiles[@]} profiles, not 2."; exit 1; }
    for id in "${d_profiles[@]}"; do
        api_ok profiles.download "{\"user\":\"$d_user\",\"profile\":\"$id\"}" | api_field result.file >"$LOG/api-delete-$id.ovpn"
    done
    connect "$LOG/api-delete-${d_profiles[0]}.ovpn" "$LOG/api-delete-1.log" || { echo 'FAIL: the profile does not connect before the deletion.'; tail -n 30 "$LOG/api-delete-1.log"; exit 1; }
    d_open || { echo 'FAIL: the session of the user is not listed.'; darban connected; exit 1; }
    out=$(api_ok users.delete "{\"user\":\"$d_user\"}")
    [[ $(api_field result.id <<<"$out") == "$d_user" ]] || { echo "FAIL: users.delete: $out"; exit 1; }
    for _ in $(seq 1 10); do d_open || break; sleep 0.5; done
    if d_open; then echo 'FAIL: the session of a deleted user stays open.'; darban connected; exit 1; fi
    disconnect
    for id in "${d_profiles[@]}"; do
        refused "$LOG/api-delete-$id.ovpn" "$LOG/api-delete-2.log" 'certificate revoked' || { echo 'FAIL: a profile of a deleted user connects.'; tail -n 15 "$LOG/api-delete-2.log"; exit 1; }
        disconnect
    done
    darban sweep
    printf '0\n' | darban >/dev/null
    [[ $(d_users apidelete) == 0 && $(d_users "${d_profiles[0]}") == 0 ]] || { echo 'FAIL: the deleted user is back in the list.'; exit 1; }
    out=$(api_send "{\"verb\":\"users.get\",\"session\":$api_session,\"params\":{\"user\":\"$d_user\"}}")
    [[ $(api_field status <<<"$out") == failed ]] || { echo "FAIL: users.get finds a deleted user: $out"; exit 1; }
    echo 'PASS: users.delete through the socket ends the real session, neither profile connects again, and the five-minute check brings nobody back.'

    # A certificate whose user could not be made gets one when the menu opens.
    rc=0
    out=$(DARBAN_TEST_FAIL=users_create darban user create nouser --json) || rc=$?
    [[ $rc == 3 ]] || { echo "FAIL: a user that was not made is not partial: $rc $out"; exit 1; }
    s_users() { "$CORE" users list --dir /var/lib/darban/users --identity /var/lib/darban/identity.json --search nouser | grep -c '^user' || true; }
    printf '0\n' | darban >/dev/null
    [[ $(s_users) == 1 ]] || { echo 'FAIL: the menu did not make a user for a valid certificate.'; exit 1; }
    darban profile revoke "$(cn_of nouser)" --yes >/dev/null
    echo 'PASS: a valid certificate without a user gets one when the menu opens.'

    # TCP MSS is a setting of group 3 that restarts nothing: planned, applied, waiting, confirmed.
    s_mss() { grep -c -F "tcp option maxseg size > $1 tcp option maxseg size set $1" /etc/darban/nat.nft || true; }
    s_change() {
        # s_change <value>: tcp_mss through plan, apply and confirm; the change waits between the last two.
        local plan pending
        plan=$(api_ok settings.plan "{\"changes\":[{\"key\":\"tcp_mss\",\"value\":\"$1\"}]}" | api_field result.plan)
        api_ok settings.apply "{\"plan\":\"$plan\"}" >/dev/null
        pending=$(api_ok settings.pending '{}')
        [[ $(api_field result.pending.plan <<<"$pending") == "$plan" ]] || { echo "FAIL: the applied change does not wait: $pending"; return 1; }
        api_ok settings.confirm "{\"plan\":\"$plan\"}" >/dev/null
        pending=$(api_ok settings.pending '{}')
        [[ $(api_field result.pending <<<"$pending") == None ]] || { echo "FAIL: a confirmed change still waits: $pending"; return 1; }
    }
    s_change 1400
    grep -qx 'TCP_MSS=1400' /etc/darban/config
    [[ $(s_mss 1400) == 4 ]] || { echo 'FAIL: settings.confirm did not keep the TCP MSS in the rules.'; exit 1; }
    nft list chain ip darban forward | grep 'maxseg size set 1400' >/dev/null
    s_change 0
    [[ $(s_mss 1330) == 4 ]] || { echo 'FAIL: 0 did not bring the default TCP MSS back.'; exit 1; }
    if grep -q '^TCP_MSS=' /etc/darban/config; then echo 'FAIL: the default TCP MSS left a line in the config file.'; exit 1; fi
    echo 'PASS: a setting changed through the socket waits for its confirmation, and confirmed, it is in the rules and stays.'

    # A backup with the key of the owner: a job, listed when it is done, and opened by that key alone.
    apt-get -o Acquire::Retries=3 -y -q install age >/dev/null
    age-keygen -o "$LOG/owner.key" 2>/dev/null
    api_ok backup.set_key "{\"public_key\":\"$(age-keygen -y "$LOG/owner.key")\"}" "\"recheck\":{\"password\":\"$api_password\"}," >/dev/null
    job=$(api_ok backup.now '{}' | api_field result.job)
    for (( try = 0; try < 150; try++ )); do
        out=$(api_ok jobs.get "{\"id\":\"$job\"}")
        case $(api_field result.state <<<"$out") in queued|running) sleep 0.2 ;; *) break ;; esac
    done
    [[ $(api_field result.state <<<"$out") == 'done' ]] || { echo "FAIL: backup.now did not end done: $out"; journalctl -u "darban-job-$job" --no-pager | tail -n 40; exit 1; }
    archive=$(readlink -f /var/backups/darban-pki/latest.tar.age)
    out=$(api_ok backup.list '{}')
    python3 -I -c 'import json, sys; b, = json.load(sys.stdin)["result"]["backups"]; assert b["sha256"] == sys.argv[1], b' "$(sha256sum "$archive" | cut -d' ' -f1)" <<<"$out" \
        || { echo "FAIL: backup.list does not hold the backup just made: $out"; exit 1; }
    age -d -i "$LOG/owner.key" -o "$LOG/api-backup.tar" "$archive"
    tar -tf "$LOG/api-backup.tar" | grep -x 'pki/private/ca.key' >/dev/null
    rm -f "$LOG/api-backup.tar"
    echo 'PASS: backup.now through the socket makes an archive that backup.list names and only the key of the owner opens.'

    darban programs access off
    if systemctl is-active --quiet darban-api.socket || [[ -e /run/darban/api.sock ]]; then echo 'FAIL: access off left the socket.'; exit 1; fi
    userdel darban-program-ci
fi
fi

# ---------- part 2: the settings, the network, links and files, certbot, the update and the removal ----------
if part 2; then
if [[ $PART == 2 ]]; then
    # Part 1 did not run here: the first client is still connected, and its profile is the one of the install.
    disconnect
    cp "$LOG/old.ovpn" "$LOG/accept1.ovpn"
    PROFILE=$LOG/accept1.ovpn
fi

# Advanced settings against the real service: a good change is applied, and a broken one is rolled back.
printf '7\n6\n2\n149.112.112.112\n2\n0\n0\n0\n' | darban
grep -q 'dhcp-option DNS 149.112.112.112' /etc/openvpn/server/server.conf
systemctl is-active --quiet "$UNIT"
mkdir -p "/etc/systemd/system/$UNIT.d"
printf '[Service]\nExecStartPre=/bin/sh -c "! grep -q 198.51.100.1 /etc/openvpn/server/server.conf"\n' > "/etc/systemd/system/$UNIT.d/acceptance.conf"
systemctl daemon-reload
printf '7\n6\n2\n198.51.100.1\n2\n0\n0\n0\n' | darban | tee "$LOG/rollback.log"
grep -q 'Rolled back' "$LOG/rollback.log"
if grep -q 198.51.100.1 /etc/openvpn/server/server.conf; then echo 'FAIL: the broken change stayed.'; exit 1; fi
grep -q 'dhcp-option DNS 149.112.112.112' /etc/openvpn/server/server.conf
systemctl is-active --quiet "$UNIT"
rm -rf "/etc/systemd/system/$UNIT.d"
systemctl daemon-reload
echo 'PASS: a change that stops the service is rolled back.'

printf '7\n6\n3\n10.99.0.0\n2\n0\n0\n0\n' | darban
grep -q '^server 10.99.0.0 255.255.255.0' /etc/openvpn/server/server.conf
grep -q '10.99.0.0/24' /etc/darban/nat.nft
nft list table ip darban | grep '10.99.0.0/24' >/dev/null
connect "$LOG/accept1.ovpn" "$LOG/e.log"
echo 'PASS: a client connects after the VPN network changed.'
disconnect

# The whole promise: a client elsewhere gets its internet and its DNS through the tunnel and the NAT.
# Docker on a runner sets the FORWARD policy to DROP. The tool warns about this; with ufw, its rules allow it.
if (( ! USE_UFW )); then
    iptables -I FORWARD -i tun0 -j ACCEPT
    iptables -I FORWARD -o tun0 -j ACCEPT
fi
ip netns add "$NS"
ip link add dt0 type veth peer name dt1
ip link set dt1 netns "$NS"
ip addr add 198.18.0.1/30 dev dt0
ip link set dt0 up
ip netns exec "$NS" ip link set lo up
ip netns exec "$NS" ip addr add 198.18.0.2/30 dev dt1
ip netns exec "$NS" ip link set dt1 up
ip netns exec "$NS" ip route add default via 198.18.0.1
mkdir -p "/etc/netns/$NS"
printf 'nameserver 9.9.9.9\n' > "/etc/netns/$NS/resolv.conf"
sed 's/^remote .*/remote 198.18.0.1 1194/' "$LOG/accept1.ovpn" > "$LOG/ns.ovpn"
ip netns exec "$NS" openvpn --config "$LOG/ns.ovpn" --daemon --writepid "$LOG/ns.pid" --log "$LOG/f.log" --verb 3
for attempt in $(seq 1 20); do
    if grep -q 'Initialization Sequence Completed' "$LOG/f.log"; then break; fi
    sleep 1
done
grep -q 'Initialization Sequence Completed' "$LOG/f.log"
ip netns exec "$NS" ip route get 1.1.1.1 | grep 'dev tun' >/dev/null
grep -q 'dhcp-option DNS 149.112.112.112' "$LOG/f.log"
through_vpn=$(ip netns exec "$NS" curl -4 -fsS --max-time 30 https://api.ipify.org)
from_server=$(curl -4 -fsS --max-time 30 https://api.ipify.org)
echo "Address seen through the VPN: $through_vpn; address of the server: $from_server"
[[ -n $through_vpn && $through_vpn == "$from_server" ]]
echo 'PASS: real traffic and DNS go through the tunnel and the NAT.'
# Blocked destinations, with the real kernel: a blocked address is refused at once through the VPN, so it never
# sees the server's address, and it is reachable again once unblocked. TCP, since runners do not pass ping.
reaches() { ip netns exec "$NS" timeout 10 bash -c 'exec 3<>/dev/tcp/9.9.9.9/443' 2>/dev/null; }
reached_before=0
if reaches; then reached_before=1; fi
printf '7\n7\n3\n9.9.9.9\n0\n0\n0\n' | darban | tee "$LOG/block.log"
grep -q 'Blocked: 9.9.9.9/32' "$LOG/block.log"
nft list set ip darban blocked | grep -q '9\.9\.9\.9'
# The rules as the kernel lists them, for the log: Diagnostics must recognize this form.
nft list chain ip darban forward
darban status >"$LOG/block-status.log" 2>&1 || true
grep -q 'Blocked destinations are refused: 1 range (1 address of your own)' "$LOG/block-status.log"
started=$SECONDS
if reaches; then echo 'FAIL: a blocked address was reached through the VPN.'; exit 1; fi
if (( reached_before && SECONDS - started > 5 )); then echo 'FAIL: a blocked address was not refused at once; the client waited.'; exit 1; fi
printf '7\n7\n4\n1\n0\n0\n0\n' | darban | tee "$LOG/unblock.log"
grep -q 'Unblocked: 9.9.9.9/32' "$LOG/unblock.log"
# The set as the kernel holds it now, for the log, and the address asked for a few times: one slow answer from
# outside the runner is not a rule that stayed.
nft list set ip darban blocked
if nft list set ip darban blocked | grep -q '9\.9\.9\.9'; then echo 'FAIL: the unblocked address is still in the live set.'; exit 1; fi
reached_after=0
for attempt in 1 2 3; do
    if reaches; then reached_after=1; break; fi
    sleep 2
done
if (( ! reached_before )); then
    echo 'NOTE: this runner could not reach 9.9.9.9:443 through the VPN at all, so only the rules are judged.'
elif (( reached_after )); then
    echo 'PASS: a blocked address is refused at once through the VPN, and reached again once unblocked.'
else
    echo 'FAIL: an address that was unblocked is still not reached through the VPN, three times.'; exit 1
fi
# The sites of a country outside the VPN, with a real OpenVPN 2 client: after its next connection, an address of Iran goes
# through the client's own network, and any other through the tunnel. The list used is the real list of Iran: a runner
# that cannot download it skips this, and says so.
ns_reconnect() {
    local pid attempt
    pid=$(cat "$LOG/ns.pid")
    kill "$pid" 2>/dev/null || true
    for attempt in $(seq 1 20); do kill -0 "$pid" 2>/dev/null || break; sleep 0.5; done
    ip netns exec "$NS" openvpn --config "$LOG/ns.ovpn" --daemon --writepid "$LOG/ns.pid" --log "$LOG/f.log" --verb 3
    for attempt in $(seq 1 20); do
        if grep -q 'Initialization Sequence Completed' "$LOG/f.log"; then return 0; fi
        sleep 1
    done
    return 1
}
printf '7\n7\n1\n1\n2\n0\n0\n0\n' | darban | tee "$LOG/iran.log"
if grep -q 'Saved: blocked countries Iran' "$LOG/iran.log"; then
    printf '7\n7\n2\n2\n0\n0\n0\n' | darban | tee "$LOG/direct.log"
    grep -q 'Saved: their sites outside the VPN' "$LOG/direct.log"
    iran_ip=$(awk 'NR == 2 {print $3}' /etc/openvpn/server/darban-direct.routes)
    ns_reconnect
    ip netns exec "$NS" ip route get "$iran_ip" | tee "$LOG/route-iran.txt"
    if grep -q 'dev tun' "$LOG/route-iran.txt"; then echo "FAIL: $iran_ip of Iran still goes through the tunnel."; exit 1; fi
    grep -q 'dev dt1' "$LOG/route-iran.txt"
    ip netns exec "$NS" ip route get 1.1.1.1 | grep 'dev tun' >/dev/null
    darban status >"$LOG/direct-status.log" 2>&1 || true
    grep -q 'Their sites go outside the VPN' "$LOG/direct-status.log"
    # Back as it was: no country takes the routes along, and the next connection has none.
    printf '7\n7\n1\n1\n2\n0\n0\n0\n' | darban | tee "$LOG/iran-off.log"
    grep -q 'Saved: no country is blocked now.' "$LOG/iran-off.log"
    if [[ -e /etc/openvpn/server/darban-direct.routes || -e /etc/openvpn/server/darban-direct-small.routes ]]; then echo 'FAIL: the routes stayed after the countries were turned off.'; exit 1; fi
    ns_reconnect
    ip netns exec "$NS" ip route get "$iran_ip" | grep 'dev tun' >/dev/null
    echo 'PASS: with the sites of Iran outside the VPN, a real client sends Iran through its own network, and nothing else.'
else
    echo 'NOTE: this runner could not download the list of Iran, so sites outside the VPN were not judged.'
    printf '7\n7\n0\n0\n0\n' | darban >/dev/null || true
fi
# DNS on this server, with the real Unbound and a real client: clients are told to ask it, and DNS they send to
# another server, here one that does not exist, is answered by it all the same. Over TLS too, then off again.
cat >"$LOG/ask.py" <<'PY'
import random, socket, struct, sys
server = sys.argv[1]
ident = random.randrange(65536)
qtail = struct.pack('>HH', 1, 1)
query = struct.pack('>HHHHHH', ident, 0x0100, 1, 0, 0, 0) + b'\x07example\x03com\x00' + qtail
sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
sock.settimeout(5)
try:
    sock.sendto(query, (server, 53))
    data, _ = sock.recvfrom(4096)
except OSError:
    print('no answer'); sys.exit(1)
got, flags, _, answers = struct.unpack('>HHHH', data[:8])
print('rcode %d, %d answers' % (flags & 0xF, answers))
sys.exit(0 if got == ident and flags & 0xF == 0 and answers > 0 else 1)
PY
dns_net=$(awk '$1=="server" {print $2; exit}' /etc/openvpn/server/server.conf)
dns_gateway=${dns_net%.0}.1
printf '7\n8\n1\n2\n0\n0\n0\n' | darban | tee "$LOG/dns-on.log"
if ! grep -q "DNS on this server is on: clients ask $dns_gateway" "$LOG/dns-on.log"; then
    # Why Unbound did not start, for the log of this run.
    journalctl -u unbound.service -n 60 --no-pager || true
    unbound-checkconf || true
    ls -la /etc/unbound /etc/unbound/unbound.conf.d || true
    cat /etc/unbound/unbound.conf || true
    ss -lunp | grep ':53 ' || true
    echo 'FAIL: DNS on this server did not turn on.'
    exit 1
fi
systemctl is-active --quiet unbound
ns_reconnect
grep -q "dhcp-option DNS $dns_gateway" "$LOG/f.log"
ip netns exec "$NS" python3 -I "$LOG/ask.py" "$dns_gateway"
# 192.0.2.53 is a documentation address: no DNS answers there, unless the server sends the question to its own.
ip netns exec "$NS" python3 -I "$LOG/ask.py" 192.0.2.53
darban status >"$LOG/dns-status.log" 2>&1 || true
grep -q "DNS on this server runs on $dns_gateway" "$LOG/dns-status.log"
if grep -q 'Clients can still use another DNS' "$LOG/dns-status.log"; then echo 'FAIL: Diagnostics do not see the rules that send DNS here.'; exit 1; fi
# A name of the owner's own: the real Unbound answers "no such name" for it, and answers again once it is removed.
printf '7\n8\n7\nexample.com\n0\n0\n0\n' | darban | tee "$LOG/name-block.log"
grep -q 'Blocked: example.com.' "$LOG/name-block.log"
answer=$(ip netns exec "$NS" python3 -I "$LOG/ask.py" "$dns_gateway" || true)
if [[ $answer != 'rcode 3, 0 answers' ]]; then echo "FAIL: a blocked name was answered: $answer"; exit 1; fi
printf '7\n8\n7\n1\n0\n0\n0\n' | darban | tee "$LOG/name-unblock.log"
grep -q 'Removed: example.com.' "$LOG/name-unblock.log"
ip netns exec "$NS" python3 -I "$LOG/ask.py" "$dns_gateway"
echo 'PASS: a blocked name answers "no such name" through the real Unbound, and answers again once removed.'
printf '7\n8\n3\n2\n0\n0\n0\n' | darban | tee "$LOG/dns-tls.log"
grep -q 'Applied: DNS over TLS on' "$LOG/dns-tls.log"
ip netns exec "$NS" python3 -I "$LOG/ask.py" "$dns_gateway"
printf '7\n8\n3\n2\n0\n0\n0\n' | darban >/dev/null
printf '7\n8\n1\n2\n0\n0\n0\n' | darban | tee "$LOG/dns-off.log"
grep -q 'DNS on this server is off' "$LOG/dns-off.log"
ns_reconnect
if ip netns exec "$NS" python3 -I "$LOG/ask.py" 192.0.2.53; then echo 'FAIL: DNS is still sent to this server after it was turned off.'; exit 1; fi
if [[ -e /etc/unbound/unbound.conf.d/darban.conf ]]; then echo "FAIL: the tool's file of Unbound stayed."; exit 1; fi
echo 'PASS: DNS on this server answers a real client, over TLS too, catches DNS sent elsewhere, and goes when turned off.'
if modinfo -k "$(uname -r)" ovpn >/dev/null 2>&1; then
    ip -d link show tun0 | grep -w ovpn >/dev/null
    nft list table ip darban_volume | grep 'iifname "tun0"' >/dev/null || { echo 'FAIL: with DCO the counters of the usage are not loaded.'; exit 1; }
    echo 'PASS: the server uses the in-kernel ovpn module (DCO).'
fi
# A path with a smaller MTU that drops IP fragments, as many mobile and home networks do: without the TCP
# size rule a website does not load through the VPN, with it it does. Fragments are dropped before the
# kernel would put them together again.
# Two sources, so a site that answers one runner's address with a short page does not decide it: exactly 300000
# bytes from Cloudflare's speed test, or Google's page, at least 10000 bytes. Redirects are followed, since from some
# addresses Google first answers with a short redirect. Prints what arrived; true when either one loaded.
website() {
    local fixed page
    fixed=$(ip netns exec "$NS" curl -4 -sS -o /dev/null --max-time 20 -w '%{size_download}' 'https://speed.cloudflare.com/__down?bytes=300000' 2>/dev/null || true)
    page=$(ip netns exec "$NS" curl -4 -sS -L --max-redirs 5 -o /dev/null --max-time 20 -w '%{size_download}' https://www.google.com/ 2>/dev/null || true)
    [[ $fixed =~ ^[0-9]+$ ]] || fixed=0
    [[ $page =~ ^[0-9]+$ ]] || page=0
    printf '%s of 300000 bytes from Cloudflare, %s bytes of Google' "$fixed" "$page"
    (( fixed == 300000 || page >= 10000 ))
}
# With the default TCP MSS of 1330, a packet of the tunnel is about 1420 bytes, so it fits; one of 1460 does not.
ip link set dt0 mtu 1440
ip netns exec "$NS" ip link set dt1 mtu 1440
nft add table ip darbantest
nft add chain ip darbantest pre '{ type filter hook prerouting priority -500; }'
nft add rule ip darbantest pre iifname dt0 ip frag-off '&' 0x3fff != 0 drop
ip netns exec "$NS" nft add table ip darbantest
ip netns exec "$NS" nft add chain ip darbantest pre '{ type filter hook prerouting priority -500; }'
ip netns exec "$NS" nft add rule ip darbantest pre iifname dt1 ip frag-off '&' 0x3fff != 0 drop
for handle in $(nft -a list chain ip darban forward | awk '/maxseg/ {print $NF}'); do nft delete rule ip darban forward handle "$handle"; done
without_loaded=0
without=$(website) && without_loaded=1
echo "Without the TCP size rule, on a 1440-byte path that drops fragments: $without"
darban status >"$LOG/no-mss.log" 2>&1 || true
grep -q 'The TCP MSS rule for VPN traffic is missing or different' "$LOG/no-mss.log"
systemctl restart darban-nat.service
with_loaded=0
with=$(website) && with_loaded=1
echo "With the rule: $with"
if (( ! with_loaded )); then echo 'FAIL: a website did not load through the VPN on a path with a smaller MTU.'; exit 1; fi
if (( without_loaded )); then
    echo 'NOTE: this runner did not lose large packets even without the rule, so only the result with it is judged.'
fi
darban status >"$LOG/mss.log" 2>&1
grep -q 'TCP MSS for VPN traffic is limited to 1330 in both directions' "$LOG/mss.log"
# The runner's real conntrack table: the line appears, as a count or as a neutral note (the table is never filled here).
grep -q 'Connection tracking table' "$LOG/mss.log"
# The same path to the server itself: a page on this server, opened from a device that is connected to it,
# as a temporary link is. Those connections never pass the forward chain.
vpn_net=$(awk '$1=="server" {print $2; exit}' /etc/openvpn/server/server.conf)
server_vpn_ip=${vpn_net%.0}.1
mkdir -p "$LOG/www" && head -c 300000 /dev/urandom > "$LOG/www/big"
(cd "$LOG/www" && exec python3 -m http.server 18080 --bind "$server_vpn_ip") >/dev/null 2>&1 &
www_pid=$!
if (( USE_UFW )); then ufw allow in on tun0 to any port 18080 proto tcp >/dev/null; fi
sleep 1
local_size=$(ip netns exec "$NS" curl -4 -sS -o /dev/null --max-time 20 -w '%{size_download}' "http://$server_vpn_ip:18080/big" 2>/dev/null || true)
echo "From a connected client to the server itself, on that path: ${local_size:-0} bytes arrived"
kill "$www_pid" 2>/dev/null || true
if (( USE_UFW )); then ufw delete allow in on tun0 to any port 18080 proto tcp >/dev/null; fi
if [[ ${local_size:-0} != 300000 ]]; then echo 'FAIL: a connected client could not download from the server itself on a path with a smaller MTU.'; exit 1; fi
echo 'PASS: a connected client downloads from the server itself on a path with a smaller MTU.'
nft delete table ip darbantest
ip netns exec "$NS" nft delete table ip darbantest
ip link set dt0 mtu 1500
ip netns exec "$NS" ip link set dt1 mtu 1500
echo 'PASS: websites load through the VPN on a path with a smaller MTU that drops fragments.'
# Clients are kept apart, and the cloud metadata service is out of their reach. First without the rule, to
# show what it prevents on this runner, then with it.
printf '1\naccept2\n0\n' | darban
ip netns add "$NS-b"
ip link add dt2 type veth peer name dt3
ip link set dt3 netns "$NS-b"
ip addr add 198.18.0.5/30 dev dt2
ip link set dt2 up
ip netns exec "$NS-b" ip link set lo up
ip netns exec "$NS-b" ip addr add 198.18.0.6/30 dev dt3
ip netns exec "$NS-b" ip link set dt3 up
ip netns exec "$NS-b" ip route add default via 198.18.0.5
sed 's/^remote .*/remote 198.18.0.5 1194/' "/root/openvpn-clients/$(cn_of accept2).ovpn" > "$LOG/ns-b.ovpn"
ip netns exec "$NS-b" openvpn --config "$LOG/ns-b.ovpn" --daemon --writepid "$LOG/ns-b.pid" --log "$LOG/g.log" --verb 3
for attempt in $(seq 1 20); do
    if grep -q 'Initialization Sequence Completed' "$LOG/g.log"; then break; fi
    sleep 1
done
grep -q 'Initialization Sequence Completed' "$LOG/g.log"
first_ip=$(grep -oE 'net_addr_v4_add: [0-9.]+' "$LOG/f.log" | awk '{print $2}' | head -n 1)
metadata() { ip netns exec "$NS" curl -s -o /dev/null -w '%{http_code}' --max-time 5 -H Metadata:true 'http://169.254.169.254/metadata/instance?api-version=2021-02-01' || true; }
nft delete chain ip darban forward
reach=no; if ip netns exec "$NS-b" ping -c 2 -W 2 "$first_ip" >/dev/null 2>&1; then reach=yes; fi
code=$(metadata)
echo "Without the rule: one client reaches another: $reach; metadata service answers: $code"
# The check after the rule proves something only if the path is really open without it.
if [[ $reach != yes ]]; then echo 'FAIL: without the rule one client could not reach another, so the test would prove nothing.'; exit 1; fi
metadata_here=1
if [[ $code == 000 ]]; then metadata_here=0; echo 'NOTE: no metadata service answers on this runner, so only client-to-client is judged.'; fi
if darban status >"$LOG/no-rule.log" 2>&1; then echo 'FAIL: status reported missing isolation as healthy.'; exit 1; fi
grep -q 'VPN clients may reach each other' "$LOG/no-rule.log"
systemctl restart darban-nat.service
darban status >"$LOG/rule.log" 2>&1
grep -q 'VPN clients are kept apart' "$LOG/rule.log"
if ip netns exec "$NS-b" ping -c 2 -W 2 "$first_ip" >/dev/null 2>&1; then echo 'FAIL: one client reaches another.'; exit 1; fi
# Any HTTP answer, 401 or 404 included, means the service was reached.
if (( metadata_here )) && [[ $(metadata) != 000 ]]; then echo 'FAIL: a client reaches the cloud metadata service.'; exit 1; fi
# An empty chain must not pass as protection.
nft flush chain ip darban forward
if darban status >"$LOG/flushed.log" 2>&1; then echo 'FAIL: status reported an empty chain as healthy.'; exit 1; fi
grep -q 'VPN clients may reach each other' "$LOG/flushed.log"
systemctl restart darban-nat.service
darban status >/dev/null
echo 'PASS: clients are kept apart, and away from the cloud metadata service, and status sees when they are not.'
kill "$(cat "$LOG/ns-b.pid")" 2>/dev/null || true
kill "$(cat "$LOG/ns.pid")" 2>/dev/null || true
sleep 1
ip netns del "$NS-b"
ip link del dt2 2>/dev/null || true
ip netns del "$NS"
ip link del dt0 2>/dev/null || true
rm -rf "/etc/netns/$NS"
if (( ! USE_UFW )); then
    iptables -D FORWARD -i tun0 -j ACCEPT
    iptables -D FORWARD -o tun0 -j ACCEPT
fi

# A real temporary link: it can be opened again until the client connects, and then it ends.
url=$(printf '5\naccept1\n1\n1\n0\n' | darban | grep -oE 'https://[^ ]+/l/[0-9a-f]{64}')
curl -ksf "$url" | grep 'Download profile' >/dev/null
# Clients that send their request a byte at a time, from one address, must not keep a person elsewhere from opening
# a link: the unit allows 64 tasks, one thread for each connection.
slow=$(python3 tests/slow-clients.py "$url" 80 40) || { echo "FAIL: slow clients from one address kept the link from opening: $slow"; exit 1; }
# The page opening proves something only while that address really held its 8 connections.
[[ $slow == 'held 8 slow connections; the page opened: yes' ]] || { echo "FAIL: the slow clients were not held as they should be: $slow"; exit 1; }
echo "PASS: slow clients from one address do not keep the link from opening ($slow)."
# A new link does not restart the service, which would cut a request in progress: one for the first link waits half
# sent while a second link is made, and then gets its page.
pid=$(systemctl show -p MainPID --value darban-links.service)
rm -f "$LOG/go" "$LOG/go.ready"
python3 tests/held-request.py "$url" "$LOG/go" >"$LOG/held.out" 2>&1 &
held=$!
for attempt in $(seq 1 100); do [[ -e $LOG/go.ready ]] && break; sleep 0.1; done
url2=$(printf '5\naccept1\n1\n1\n0\n' | darban | grep -oE 'https://[^ ]+/l/[0-9a-f]{64}')
: > "$LOG/go"
wait "$held" || { echo "FAIL: a new link cut a request in progress: $(head -c 300 "$LOG/held.out")"; exit 1; }
grep -q 'Download profile' "$LOG/held.out"
[[ $(systemctl show -p MainPID --value darban-links.service) == "$pid" ]] || { echo 'FAIL: a new link restarted the link service.'; exit 1; }
curl -ksf "$url2" | grep 'Download profile' >/dev/null
echo 'PASS: a new link reaches the running link service without a restart, and a request in progress gets its page.'

# The link service sees only what it needs. From inside its mount namespace, the link key and the link files are
# there, which also shows that nsenter reached it; every path its unit hides, that has something in it here, shows
# nothing there. It may open no unix socket, so the management interface is out of its reach too.
pid=$(systemctl show -p MainPID --value darban-links.service)
[[ $pid =~ ^[1-9][0-9]*$ ]]
inside() { nsenter -t "$pid" -m -- "$@"; }
inside test -s /etc/darban/link-key.pem
[[ -n $(inside ls -A /run/darban-links) ]]
hidden=0
for path in /etc/openvpn /etc/letsencrypt /var/backups/darban-pki /var/lib/darban /run/darban-events /run/darban-link-urls /run/openvpn-server /etc/shadow /etc/gshadow /etc/ssh /etc/ssl/private /var/log; do
    if [[ -d $path && -n $(ls -A "$path") ]]; then
        [[ -z $(inside ls -A "$path" 2>/dev/null) ]] || { echo "FAIL: the link service sees what is in $path."; exit 1; }
    elif [[ -f $path && -s $path ]]; then
        if inside test -s "$path"; then echo "FAIL: the link service can read $path."; exit 1; fi
    else
        continue
    fi
    hidden=$((hidden + 1))
done
# /etc/openvpn, /run/openvpn-server, /etc/shadow, /etc/gshadow, /etc/ssh and /var/log always have something in
# them here.
(( hidden >= 6 )) || { echo "FAIL: only $hidden of the hidden paths could be checked."; exit 1; }
families=$(systemctl show -p RestrictAddressFamilies --value darban-links.service)
[[ $families == *AF_INET* && $families != *AF_UNIX* ]] || { echo "FAIL: the link service may open: $families"; exit 1; }
echo "PASS: the link service sees the link key and its files, and none of $hidden paths it has no use for, and opens no unix socket."
[[ $(systemctl show -p SystemCallFilter --value darban-links.service) == *read* ]] || { echo 'FAIL: the link service has no system call filter.'; exit 1; }
memory=$(systemctl show -p MemoryMax --value darban-links.service)
[[ $memory == 201326592 && $(cat "/sys/fs/cgroup$(systemctl show -p ControlGroup --value darban-links.service)/memory.max") == "$memory" ]] \
    || { echo "FAIL: the running link service has no memory limit of 192 MiB: $memory"; exit 1; }
# A number to compare from one run to the next, not a gate: lower means less exposed.
exposure=$(systemd-analyze security darban-links.service 2>/dev/null | sed -n 's/.*Overall exposure level for [^:]*: *//p' || true)
echo "systemd-analyze security, darban-links.service: ${exposure:-not reported}"
if [[ -n ${GITHUB_STEP_SUMMARY:-} ]]; then echo "Link service exposure (systemd-analyze security): ${exposure:-not reported}" >> "$GITHUB_STEP_SUMMARY"; fi
# server.conf is 644, as OpenVPN packages keep it: the unit hides it, which the list above checked, and not its mode.
# #140: the service runs as a user of its own. Root and that user's group share the link files; the addresses of the
# links, the CA and the settings are root's alone.
[[ $(stat -c %U "/proc/$pid") == darban-link ]] || { echo "FAIL: the link service runs as $(stat -c %U "/proc/$pid")."; exit 1; }
[[ $(getent passwd darban-link | cut -d: -f6,7) == /nonexistent:/usr/sbin/nologin ]] || { echo 'FAIL: darban-link has a home or a shell.'; exit 1; }
key=$(printf '%s' "${url##*/}" | sha256sum | awk '{print $1}')
owned() {
    # owned <path> <user group mode>
    [[ $(stat -c '%U %G %a' "$1") == "$2" ]] || { echo "FAIL: $1 is $(stat -c '%U %G %a' "$1"), not $2."; exit 1; }
}
owned /run/darban-links 'root darban-link 2770'
[[ $(stat -c '%G %a' /run/darban-links/.lock) == 'darban-link 660' ]]
owned "/run/darban-links/$key.ovpn" 'root darban-link 640'
owned "/run/darban-links/$key.meta" 'root darban-link 640'
owned /run/darban-link-urls 'root root 700'
owned "/run/darban-link-urls/$key.url" 'root root 600'
owned /etc/darban 'root root 711'
owned /etc/darban/link-cert 'root darban-link 750'
owned "$(readlink -f /etc/darban/link-key.pem)" 'root darban-link 640'
if compgen -G '/run/darban-links/*.url' >/dev/null; then echo 'FAIL: an address is beside the link files.'; exit 1; fi
for path in "/run/darban-links/$key.meta" "/run/darban-links/$key.ovpn" /etc/darban/link-key.pem; do
    runuser -u darban-link -- test -r "$path" || { echo "FAIL: darban-link cannot read $path."; exit 1; }
done
for path in "/run/darban-link-urls/$key.url" /root/pki/private/ca.key /root/pki/ca.crt /etc/darban/config /usr/local/lib/darban/common.sh; do
    [[ -s $path ]] || { echo "FAIL: $path is not there to be tested."; exit 1; }
    if runuser -u darban-link -- test -r "$path"; then echo "FAIL: darban-link can read $path."; exit 1; fi
done
darban status >"$LOG/links-status.log" 2>&1 || true
grep 'The link service has a user of its own, darban-link' "$LOG/links-status.log" >/dev/null
chmod 644 "/run/darban-link-urls/$key.url"
darban status >"$LOG/links-status-bad.log" 2>&1 || true
grep "$key.url is wrong" "$LOG/links-status-bad.log" >/dev/null || { echo 'FAIL: the diagnostics do not see a wrong mode.'; exit 1; }
darban links-setup
owned "/run/darban-link-urls/$key.url" 'root root 600'
[[ $(systemctl show -p MainPID --value darban-links.service) == "$pid" ]] || { echo 'FAIL: links-setup restarted a service that was right.'; exit 1; }
echo 'PASS: the link service runs as darban-link, reads the links and their certificate, and not the addresses, the CA or the settings.'
# F-M05: the limits of the unit hold for what runs in it, not only on paper. The same unit with another program: a system
# call outside @system-service gets EPERM, and a unix socket EAFNOSUPPORT, which systemd gives for a family that is not
# allowed. Outside the unit, the same user gets neither.
cat >/run/darban-linkprobe.py <<'PY'
import ctypes, errno, socket
libc = ctypes.CDLL(None, use_errno=True)
ctypes.set_errno(0)
libc.ptrace(16, 99999999, None, None)  # PTRACE_ATTACH, to a process that cannot exist
call = errno.errorcode.get(ctypes.get_errno(), "none")
try:
    socket.socket(socket.AF_UNIX, socket.SOCK_STREAM).close()
    family = "opened"
except OSError as e:
    family = errno.errorcode.get(e.errno, str(e.errno))
print(f"ptrace={call} unix={family}")
PY
chmod 644 /run/darban-linkprobe.py
sed -e 's#^ExecStart=.*#ExecStart=/usr/bin/python3 -I /run/darban-linkprobe.py\nStandardOutput=file:/run/darban-linkprobe.out#' -e '/^ExecReload=/d' -e '/^EnvironmentFile=/d' \
    -e 's/^Type=simple/Type=oneshot/' /etc/systemd/system/darban-links.service >/run/systemd/system/darban-linkprobe.service
systemctl daemon-reload
systemctl start darban-linkprobe.service || { journalctl -u darban-linkprobe.service -n 20 --no-pager; exit 1; }
probe=$(cat /run/darban-linkprobe.out)
control=$(runuser -u darban-link -- /usr/bin/python3 -I /run/darban-linkprobe.py)
rm -f /run/darban-linkprobe.py /run/darban-linkprobe.out /run/systemd/system/darban-linkprobe.service
systemctl daemon-reload
[[ $control == 'ptrace=ESRCH unix=opened' ]] || { echo "FAIL: the control outside the unit says: $control"; exit 1; }
[[ $probe == 'ptrace=EPERM unix=EAFNOSUPPORT' ]] || { echo "FAIL: inside the unit of the link service: $probe"; exit 1; }
if [[ -n ${GITHUB_STEP_SUMMARY:-} ]]; then
    { printf '<details><summary>@system-service, %s</summary>\n\n```\n' "$(systemctl --version | head -n 1)"
      systemd-analyze syscall-filter @system-service
      printf '```\n\n</details>\n'; } >>"$GITHUB_STEP_SUMMARY"
fi
echo "PASS: inside the unit of the link service, $probe; outside it, $control."
# A port under 1024, as 443, with the one capability the unit gives.
link_answers() {
    # link_answers <url>: it opens within a few seconds.
    local attempt
    for attempt in $(seq 1 40); do
        if [[ $(curl -ks --max-time 5 -o /dev/null -w '%{http_code}' "$1") == 200 ]]; then return 0; fi
        sleep 0.25
    done
    return 1
}
low_port=''
for port in 443 465 563 636 989 1013; do
    owner=$(ss -H -ltnp "sport = :$port")
    if [[ -z $owner ]]; then low_port=$port; break; fi
    # What has it is said. A program of this tool, or one an earlier check left, is a fault of its own; one of the runner
    # stays, and the next port proves the same.
    echo "NOTE: TCP $port is in use on this runner: $owner"
    pids=$(grep -oE 'pid=[0-9]+' <<<"$owner" | sed 's/^pid=//' | sort -u | paste -sd, -) || pids=''
    holder=''
    if [[ -n $pids ]]; then holder=$(ps -o pid,ppid,user,cgroup,args -p "$pids") || holder=''; fi
    printf '%s\n' "${holder:-no process is named for it}"
    if grep -E 'darban|openvpn|unbound|pebble|tests/' <<<"$owner $holder" >/dev/null; then echo "FAIL: TCP $port is held by this tool or by an earlier check."; exit 1; fi
done
[[ -n $low_port ]] || { echo 'FAIL: no port under 1024 is free here, so the capability of the link service cannot be tested.'; exit 1; }
cp /etc/darban/links.env "$LOG/links.env.before"
sed -i "s/^LINK_PORT=.*/LINK_PORT=$low_port/" /etc/darban/links.env
systemctl restart darban-links.service
link_answers "https://127.0.0.1:$low_port/l/${url##*/}" || { echo "FAIL: the link service does not answer on TCP $low_port."; journalctl -u darban-links.service -n 20 --no-pager; exit 1; }
[[ $(stat -c %U "/proc/$(systemctl show -p MainPID --value darban-links.service)") == darban-link ]]
cp "$LOG/links.env.before" /etc/darban/links.env
systemctl restart darban-links.service
link_answers "$url" || { echo 'FAIL: the link does not open after the port is back.'; exit 1; }
echo "PASS: the link service binds TCP $low_port as darban-link."
curl -ksf -H 'Accept-Language: fa-IR,fa;q=0.9' "$url" | grep 'dir="rtl"' >/dev/null
curl -ksf "$url/file" -o "$LOG/link.ovpn"
grep -q '<key>' "$LOG/link.ovpn"
# The app shows the name the profile is offered under. When part 1 ran here, accept1 was revoked and made again, and
# the revoked client still has the name, so the new one is offered as darban- and the start of its ID (#186), apart
# from the old, blocked files. Part 2 alone has the first accept1, offered under its own name.
if [[ $PART == all ]]; then friendly="darban-$(cn_of accept1 | cut -c1-6)"; else friendly=accept1; fi
grep -qx "setenv FRIENDLY_NAME \"$friendly\"" "$LOG/link.ovpn" \
    || { echo "FAIL: the linked profile is not shown as $friendly: $(grep FRIENDLY_NAME "$LOG/link.ovpn")"; exit 1; }
[[ $(curl -ks -o /dev/null -w '%{http_code}' "$url/file") == 200 ]]
# The service wrote the record again to count the download, so it is its own now; root still reads it.
owned "/run/darban-links/$key.meta" 'darban-link darban-link 640'
connect "$LOG/link.ovpn" "$LOG/link-client.log"
for attempt in $(seq 1 30); do
    if [[ $(curl -ks -o /dev/null -w '%{http_code}' "$url") == 410 ]]; then break; fi
    sleep 1
done
[[ $(curl -ks -o /dev/null -w '%{http_code}' "$url") == 410 ]]
disconnect
# With connection events on, the event of that connection ended the link, not the link service.
journalctl -t darban --no-pager | grep "temporary link ended: $(cn_of accept1) connected" >/dev/null
if journalctl -u darban-links.service --no-pager | grep '[0-9a-f]\{64\}' >/dev/null; then echo 'FAIL: a token reached the log.'; exit 1; fi
[[ ! -e /run/darban-link-urls/$key.url ]] || { echo 'FAIL: the address of a link that ended is left.'; exit 1; }
echo 'PASS: the temporary link works until the first connection, which its event ends, and keeps tokens out of the log.'

# D3 for a file kept on the server: T50 and T63. Its time is kept by the real timer, within seconds; a timer left
# from a file shared again only runs the check, which leaves the newer file.
KEPT=/root/openvpn-clients
gone_within() { local i; for i in $(seq 1 "$2"); do if [[ ! -e $1 ]]; then return 0; fi; sleep 1; done; return 1; }
printf '1\nkept1\n0\n' | darban >"$LOG/kept1.log"
[[ -s "$KEPT/$(cn_of kept1).share" ]]
systemctl is-active --quiet darban-expire.timer
if grep -q UV_DARBAN_SHARE "$KEPT/$(cn_of kept1).ovpn"; then echo 'FAIL: a profile names its share while the flag is off.'; exit 1; fi
due=$(( $(date +%s) + 8 ))
sed -i "s/^expires=.*/expires=$due/" "$KEPT/$(cn_of kept1).share"
systemctl start darban-sweep.service
systemctl list-timers darban-expire.timer --all --no-pager | tee "$LOG/expire-timer.log"
gone_within "$KEPT/$(cn_of kept1).ovpn" 30 || { echo 'FAIL: the file was still there 30 seconds after the time it was given.'; exit 1; }
late=$(( $(date +%s) - due ))
echo "T50: a file kept on the server went ${late} s after its time"
(( late <= 6 )) || { echo 'FAIL: the file went more than 6 seconds after its time.'; exit 1; }
[[ ! -e "$KEPT/$(cn_of kept1).share" ]]
journalctl -t darban --no-pager | grep "$(cn_of kept1).ovpn, its time was up" >/dev/null
printf '1\nkept2\n0\n' | darban >/dev/null
systemctl stop darban-expire.timer
systemd-run --quiet --unit=darban-expire --on-calendar="@$(( $(date +%s) + 4 ))" --timer-property=AccuracySec=1s
since=$(date +%s)
sleep 10
journalctl -u darban-expire.service --since "@$since" --no-pager | tee "$LOG/expire-stale.log"
grep -E 'Finished|Deactivated successfully' "$LOG/expire-stale.log" >/dev/null
[[ -s "$KEPT/$(cn_of kept2).ovpn" ]] || { echo 'FAIL: a timer left from an older file deleted a newer one.'; exit 1; }
systemctl is-active --quiet darban-expire.timer
echo 'PASS: a kept file goes by the real timer within seconds of its time, and a timer left over deletes nothing newer.'

# T23 and T55: "file read" follows the access time of the copy the SSH user fetches, and is not claimed without
# access times.
if [[ -n ${SUDO_USER:-} && $SUDO_USER != root ]]; then
    home=$(getent passwd "$SUDO_USER" | cut -d: -f6)
    kept2_copy=$home/$(cn_of kept2).ovpn
    printf '5\nkept2\n2\n0\n' | darban >/dev/null
    [[ -s $kept2_copy ]] || { echo 'FAIL: no download copy for kept2 in the SSH user home.'; exit 1; }
    printf '6\n\n0\n' | darban >"$LOG/kept-unread.log"
    grep -E 'kept2 .*left .*not read yet' "$LOG/kept-unread.log" >/dev/null
    sleep 1.2
    runuser -u "$SUDO_USER" -- cat "$kept2_copy" >/dev/null
    printf '6\n\n0\n' | darban >"$LOG/kept-read.log"
    grep -E 'kept2 .*left .*file read' "$LOG/kept-read.log" >/dev/null
    grep 'Darban cannot tell by whom' "$LOG/kept-read.log" >/dev/null
    mount --bind "$home" "$home"
    mount -o remount,bind,noatime "$home"
    printf '6\n\n0\n' | darban >"$LOG/kept-noatime.log"
    umount "$home"
    if grep -E 'kept2 .*(file read|not read yet)' "$LOG/kept-noatime.log" >/dev/null; then echo 'FAIL: a read was claimed without access times.'; exit 1; fi
    echo 'PASS: menu 6 says a kept file was read once its copy was read, and claims nothing without access times.'
fi

# R24-B04: an SSH user whose home is not its own gets no copy there, as root, with the real owner checked.
if [[ -n ${SUDO_USER:-} && $SUDO_USER != root ]]; then
    useradd -M -d /home/darban-other -s /usr/sbin/nologin darban-other
    install -d -o root -g root -m 755 /home/darban-other
    cp /etc/darban/config "$LOG/config.saved"
    sed -i '/^DOWNLOAD_SSH_USER=/d' /etc/darban/config
    echo 'DOWNLOAD_SSH_USER=darban-other' >>/etc/darban/config
    printf '5\nkept2\n2\n0\n' | darban >"$LOG/other-home.log" 2>&1 || true
    grep 'is a link or not its own, so no copy was made' "$LOG/other-home.log" >/dev/null
    if compgen -G '/home/darban-other/*.ovpn' >/dev/null; then echo 'FAIL: a copy was made in a home its user does not own.'; exit 1; fi
    cp "$LOG/config.saved" /etc/darban/config
    userdel darban-other
    rm -rf /home/darban-other
    echo 'PASS: an SSH user whose home is not its own gets no copy there.'
fi

# T56, C.11 and E13 in part: only with the flag does a profile name its share; a real OpenVPN 2.6 client then sends
# it, and the server gets it: a connection naming another share leaves the file, and one naming its own deletes it.
echo 'SHARE_ID_IN_PROFILE=yes' >>/etc/darban/config
printf '1\nkept3\n0\n' | darban >/dev/null
id=$(sed -n 's/^share_id=//p' "$KEPT/$(cn_of kept3).share")
grep -qx "setenv UV_DARBAN_SHARE $id" "$KEPT/$(cn_of kept3).ovpn"
grep -qx 'push-peer-info' "$KEPT/$(cn_of kept3).ovpn"
cp "$KEPT/$(cn_of kept3).ovpn" "$LOG/kept3.ovpn"
sed -i 's/^share_id=.*/share_id=0123456789abcdef/' "$KEPT/$(cn_of kept3).share"
connect "$LOG/kept3.ovpn" "$LOG/kept3-a.log"
for attempt in $(seq 1 15); do
    if grep -q '^last_connect=' "$LEDGER/$(cn_of kept3)" 2>/dev/null; then break; fi
    sleep 1
done
grep -q '^last_connect=' "$LEDGER/$(cn_of kept3)"
sleep 2
disconnect
[[ -s "$KEPT/$(cn_of kept3).ovpn" ]] || { echo 'FAIL: a connection naming another share deleted the file, so the server did not get the name.'; exit 1; }
sed -i "s/^share_id=.*/share_id=$id/" "$KEPT/$(cn_of kept3).share"
connect "$LOG/kept3.ovpn" "$LOG/kept3-b.log"
gone_within "$KEPT/$(cn_of kept3).ovpn" 15 || { echo 'FAIL: a connection naming its own share left the file.'; exit 1; }
disconnect
sed -i '/^SHARE_ID_IN_PROFILE=/d' /etc/darban/config
echo 'PASS: with the flag, a real OpenVPN 2.6 client sends the share its profile names, and only that share ends.'

# A broken server: diagnostics say so by exit status, and the tool can still be updated.
mv /root/pki/ca.crt /root/pki/ca.crt.keep
if darban status >"$LOG/broken.log" 2>&1; then echo 'FAIL: status reported a broken CA as healthy.'; exit 1; fi
grep -q 'CA or OpenVPN server configuration is missing' "$LOG/broken.log"
bash setup/install.sh
mv /root/pki/ca.crt.keep /root/pki/ca.crt
darban status >/dev/null
echo 'PASS: a broken server is reported, can be updated, and recovers.'

# An install from before clients were kept apart gets the rule from an update.
awk '/# Clients cannot reach each other/ {skip=1} skip && /^    }$/ {skip=0; next} !skip' /etc/darban/nat.nft > "$LOG/old-nat.nft"
cp "$LOG/old-nat.nft" /etc/darban/nat.nft
systemctl restart darban-nat.service
if nft list chain ip darban forward >/dev/null 2>&1; then echo 'FAIL: the old layout still has the rule.'; exit 1; fi
bash setup/install.sh
nft list chain ip darban forward >/dev/null
grep -q 'chain forward' /etc/darban/nat.nft
darban status >"$LOG/updated.log" 2>&1
grep -q 'VPN clients are kept apart' "$LOG/updated.log"
echo 'PASS: an update adds the rule to an older install.'

# The TCP MSS: an update from v1.0.1, whose rules limit it to 1280, moves them to 1330. A number set in
# Settings > Advanced stays through an update, Diagnostics report it, and a number out of range is refused.
mss_rules() { grep -c -F "tcp flags syn tcp option maxseg size > $1 tcp option maxseg size set $1" /etc/darban/nat.nft || true; }
sed -i 's/maxseg size > 1330 tcp option maxseg size set 1330/maxseg size > 1280 tcp option maxseg size set 1280/' /etc/darban/nat.nft
systemctl restart darban-nat.service
darban status >"$LOG/mss-old.log" 2>&1 || true
grep -q 'The TCP MSS rule for VPN traffic is missing or different from the configured 1330' "$LOG/mss-old.log"
bash setup/install.sh | tee "$LOG/mss-update.log"
grep -q 'TCP MSS for VPN traffic is limited to 1330\.$' "$LOG/mss-update.log"
[[ $(mss_rules 1330) == 4 && $(mss_rules 1280) == 0 ]] || { echo 'FAIL: the update did not move the TCP MSS rules to 1330.'; exit 1; }
nft list chain ip darban forward | grep 'maxseg size set 1330' >/dev/null
darban status >"$LOG/mss-new.log" 2>&1
grep -q 'TCP MSS for VPN traffic is limited to 1330 in both directions' "$LOG/mss-new.log"
printf '7\n6\n9\n1461\n\n0\n0\n0\n' | darban >"$LOG/mss-refused.log" 2>&1
grep -q 'Enter a whole number from 536 to 1460, or 0 for the default.' "$LOG/mss-refused.log"
if grep -q '^TCP_MSS=' /etc/darban/config; then echo 'FAIL: a TCP MSS out of range was saved.'; exit 1; fi
printf '7\n6\n9\n1400\n0\n0\n0\n' | darban | tee "$LOG/mss-set.log"
grep -q 'Saved: TCP MSS 1400' "$LOG/mss-set.log"
grep -qx 'TCP_MSS=1400' /etc/darban/config
nft list chain ip darban output | grep 'maxseg size set 1400' >/dev/null
bash setup/install.sh
[[ $(mss_rules 1400) == 4 ]] || { echo 'FAIL: an update did not keep the TCP MSS set in Settings > Advanced.'; exit 1; }
nft list chain ip darban forward | grep 'maxseg size set 1400' >/dev/null
darban status >"$LOG/mss-custom.log" 2>&1
grep -q 'TCP MSS for VPN traffic is limited to 1400 in both directions' "$LOG/mss-custom.log"
printf '7\n6\n9\n0\n0\n0\n0\n' | darban >/dev/null
[[ $(mss_rules 1330) == 4 ]] || { echo 'FAIL: 0 did not bring the TCP MSS rules back to 1330.'; exit 1; }
if grep -q '^TCP_MSS=' /etc/darban/config; then echo 'FAIL: the default TCP MSS left a line in the config file.'; exit 1; fi
echo 'PASS: an update moves TCP MSS from 1280 to 1330, keeps a number set in Settings > Advanced, and Diagnostics report it.'

# NAT left on another network, as a network change cut off half way could leave it, is found and put right.
net=$(awk '$1=="server" {print $2; exit}' /etc/openvpn/server/server.conf)
sed -i "s#$net/24#10.123.0.0/24#g" /etc/darban/nat.nft
systemctl restart darban-nat.service
if darban status >"$LOG/mismatch.log" 2>&1; then echo 'FAIL: status reported NAT for another network as healthy.'; exit 1; fi
grep -q "NAT does not match the VPN network $net/24" "$LOG/mismatch.log"
bash setup/install.sh
grep -q "ip saddr $net/24 oifname" /etc/darban/nat.nft
darban status >/dev/null
echo 'PASS: NAT for another network is reported, and the installer puts it right.'

# An outgoing interface that is gone, as a new image can rename it, is found and put right.
sed -i 's/oifname "[^"]*"/oifname "gone0"/' /etc/darban/nat.nft
systemctl restart darban-nat.service
if darban status >"$LOG/iface.log" 2>&1; then echo 'FAIL: status reported NAT through a missing interface as healthy.'; exit 1; fi
grep -q 'out through gone0, which this server no longer has' "$LOG/iface.log"
bash setup/install.sh | tee "$LOG/iface-install.log"
grep -q 'NAT used gone0' "$LOG/iface-install.log"
route_iface=$(ip -4 route show default | awk '{for (i=1; i<NF; i++) if ($i=="dev") {print $(i+1); exit}}')
grep -q "oifname \"$route_iface\" masquerade" /etc/darban/nat.nft
darban status >/dev/null
echo 'PASS: NAT through a missing interface is reported, and the installer moves it to the default route.'

# A NAT file edited by hand is not repaired, but the installer says it did not check it.
cp -a /etc/darban/nat.nft "$LOG/nat.kept"
sed -i 's/ oifname "[^"]*"//' /etc/darban/nat.nft
bash setup/install.sh 2>"$LOG/skip-install.log"
grep -q 'NOTE: the NAT rules were not checked' "$LOG/skip-install.log"
cp -a "$LOG/nat.kept" /etc/darban/nat.nft
darban status >/dev/null
echo 'PASS: a NAT file the installer cannot check is reported, not passed over.'

# The NAT file is gone while its rules still run: Diagnostics warn before a reboot would cut clients off, and the
# installer writes it again.
rm -f /etc/darban/nat.nft
darban status >"$LOG/nat-gone.log" || true
grep 'is gone, so after a reboot clients have no internet' "$LOG/nat-gone.log" >/dev/null
bash setup/install.sh | tee "$LOG/nat-gone-install.log"
[[ -s /etc/darban/nat.nft ]]
grep 'was missing; it is written again from server.conf' "$LOG/nat-gone-install.log" >/dev/null
darban status >"$LOG/nat-back.log"
if grep 'is gone' "$LOG/nat-back.log" >/dev/null; then echo 'FAIL: the NAT file is still called gone.'; exit 1; fi
echo 'PASS: a NAT file that is gone is reported before a reboot, and the installer writes it again.'

# This tool's Let's Encrypt certificate from a real ACME server: Pebble, Let's Encrypt's test server, and certbot
# from Ubuntu, which the tool installs itself. Issued with this tool's hook; a renewal by certbot reaches the open
# link through that hook. Further down, an uninstall keeps the certificate without the hook.
timeout 300 bash tests/pebble-start.sh "$LOG" </dev/null
REQUESTS_CA_BUNDLE=$(cat "$LOG/pebble-ca")
export REQUESTS_CA_BUNDLE
mkdir -p /etc/letsencrypt
printf 'server = https://localhost:14000/dir\n' > /etc/letsencrypt/cli.ini
cp /etc/darban/domain "$LOG/domain.before"
echo links-test.localhost > /etc/darban/domain
LE_CONF=/etc/letsencrypt/renewal/darban-ovpn-links.conf
LE_LIVE=/etc/letsencrypt/live/darban-ovpn-links
printf '7\n5\n2\n0\n0\n' | darban | tee "$LOG/le-issue.log"
grep "New certificate from Let's Encrypt for links-test.localhost" "$LOG/le-issue.log" >/dev/null
grep -qx 'renew_hook = /usr/local/sbin/darban reload-links' "$LE_CONF"
cmp -s /etc/darban/link-cert.pem "$LE_LIVE/fullchain.pem"
echo "PASS: Let's Encrypt (Pebble) issues the links' certificate, and certbot keeps this tool's hook."

link_fp() { openssl x509 -in /etc/darban/link-cert.pem -noout -fingerprint -sha256 | sed 's/^.*=//'; }
served_fp() {
    local port
    port=$(awk -F= '$1 == "LINK_PORT" {print $2; exit}' /etc/darban/links.env)
    timeout 5 openssl s_client -connect "127.0.0.1:$port" -servername links-test.localhost </dev/null 2>/dev/null \
        | openssl x509 -noout -fingerprint -sha256 2>/dev/null | sed 's/^.*=//'
}
printf '5\naccept2\n1\n1\n0\n' | darban | tee "$LOG/le-link.log"
grep -oE 'https://[^ ]+/l/[0-9a-f]{64}' "$LOG/le-link.log" >/dev/null
[[ $(served_fp) == "$(link_fp)" ]]
before=$(link_fp)
# A reload, not a restart: the same process serves the new certificate, so a download in progress goes on.
before_pid=$(systemctl show -p MainPID --value darban-links.service)
certbot renew --no-random-sleep-on-renew --force-renewal --cert-name darban-ovpn-links 2>&1 | tee "$LOG/le-renew.log"
cmp -s /etc/darban/link-cert.pem "$LE_LIVE/fullchain.pem"
[[ $(link_fp) != "$before" ]]
for attempt in $(seq 1 10); do
    if [[ $(served_fp) == "$(link_fp)" ]]; then break; fi
    sleep 0.5
done
[[ $(served_fp) == "$(link_fp)" ]]
[[ $(systemctl show -p MainPID --value darban-links.service) == "$before_pid" ]] || { echo 'FAIL: the link service was restarted, not reloaded.'; exit 1; }
journalctl -u darban-links.service --no-pager | grep 'certificate reloaded' >/dev/null
echo "PASS: certbot's renewal reaches the open link through this tool's hook, by a reload."
# The job cert.get, through systemd-run, as a program starts it. The unit gets no variable of this shell, so certbot's
# trust of Pebble goes through the manager's environment while it runs.
cert_job() {
    local out id try json
    out=$(darban job start cert.get)
    id=$(sed -n 's/.*Started job \([0-9a-f]\{32\}\).*/\1/p' <<<"$out")
    [[ -n $id ]] || { echo "FAIL: cert.get did not start: $out"; exit 1; }
    for (( try = 0; try < 330; try++ )); do
        json=$(darban job get "$id" --json)
        [[ $json == *'"state":"queued"'* || $json == *'"state":"running"'* ]] || break
        sleep 1
    done
    printf '%s\n' "$json" | tee "$LOG/cert-job-$1.json"
    printf '%s\n' "$id" > "$LOG/cert-job-$1.id"
}
cert_job_has() {
    # cert_job_has <name> <text>: the job's JSON has that text; if not, what the job and its unit said, and a failure.
    grep -F "$2" "$LOG/cert-job-$1.json" >/dev/null && return 0
    echo "FAIL: the cert.get job $1 has no $2:"
    cat "$LOG/cert-job-$1.json"
    darban job get "$(cat "$LOG/cert-job-$1.id")" || true
    journalctl -u "darban-job-$(cat "$LOG/cert-job-$1.id")" --no-pager | tail -n 40 || true
    exit 1
}
systemctl set-environment "REQUESTS_CA_BUNDLE=$REQUESTS_CA_BUNDLE"
# A certificate counts as here only when the system trusts its issuer, as it trusts Let's Encrypt's: Pebble makes a
# root of its own each run, which its management port gives, so it is trusted for these two jobs only.
curl -fsS --max-time 10 --cacert "$REQUESTS_CA_BUNDLE" https://localhost:15000/roots/0 -o /usr/local/share/ca-certificates/darban-pebble.crt
update-ca-certificates >/dev/null 2>&1
cert_job present
cert_job_has present '"state":"done"'
cert_job_has present '"outcome":"present"'
cert_job_has present '"counted":"no"'
echo 'PASS: cert.get with a certificate that is here and not due ends at once, with nothing asked.'
# A new one: certbot forgets this tool's certificate, and the job asks Pebble again. The links use this tool's, so the
# new one reaches them through the hook, by a reload.
certbot delete --non-interactive --cert-name darban-ovpn-links >"$LOG/le-delete.log" 2>&1
before=$(link_fp) before_pid=$(systemctl show -p MainPID --value darban-links.service)
cert_job new
cert_job_has new '"state":"done"'
cert_job_has new '"outcome":"new"'
cert_job_has new '"counted":"yes"'
cert_job_has new '"address":"links-test.localhost"'
grep -qx 'renew_hook = /usr/local/sbin/darban reload-links' "$LE_CONF"
cmp -s /etc/darban/link-cert.pem "$LE_LIVE/fullchain.pem"
[[ $(link_fp) != "$before" ]]
for attempt in $(seq 1 10); do
    if [[ $(served_fp) == "$(link_fp)" ]]; then break; fi
    sleep 0.5
done
[[ $(served_fp) == "$(link_fp)" ]]
[[ $(systemctl show -p MainPID --value darban-links.service) == "$before_pid" ]] || { echo 'FAIL: the link service was restarted by cert.get.'; exit 1; }
if ss -H -ltn 'sport = :80' | grep -q .; then echo 'FAIL: something still listens on TCP 80 after cert.get.'; exit 1; fi
systemctl unset-environment REQUESTS_CA_BUNDLE
rm -f /usr/local/share/ca-certificates/darban-pebble.crt
update-ca-certificates --fresh >/dev/null 2>&1
echo "PASS: cert.get gets a new certificate from Pebble through systemd-run, and the links that use this tool's take it by a reload."

# G15 (#122): a job started through the core's socket, with darban-api restarted while it runs. The units are the ones the
# install put in place, opened by darban programs access local (#134); the client is a user of the group darban-api, as a
# program is. G24 (#134): root makes two programs. The owner signs in through the console, and every request of theirs holds its key;
# the service asks for itself. The job is a real geo.refresh. It only loads the owner's own ranges again, and the test holds the CA lock, which
# that needs, so it runs for as long as the restart takes (the job waits 15 seconds for the lock).
# H7: the install opened nothing.
[[ $(darban programs access) == *'Access for programs is off'* ]] || { echo 'FAIL: access for programs is not off after the install.'; exit 1; }
if systemctl is-enabled --quiet darban-api.socket || getent group darban-api >/dev/null || [[ -e /run/darban/api.sock ]]; then
    echo 'FAIL: the install opened a way in for programs.'; exit 1
fi
darban programs access local
[[ $(stat -c '%U %G %a' /run/darban/api.sock) == 'root darban-api 660' ]] || { echo 'FAIL: the socket is not root darban-api 0660.'; exit 1; }
useradd --system --no-create-home --shell /usr/sbin/nologin --groups darban-api darban-program-ci
api_made=$("$CORE" programs add --name 'CI console' --kind console --scopes read,manage,settings,network,admin)
api_key=$(awk -F '\t' '$1 == "key" {print $2}' <<<"$api_made")
api_console=$(awk -F '\t' '$1 == "program" {print $2}' <<<"$api_made")
[[ $api_key == drbp_* && -n $api_console ]] || { echo 'FAIL: root made no console.'; exit 1; }
api_password=$(openssl rand -hex 16)
out=$(printf 'Acceptance\n%s\n%s\n' "$api_password" "$api_password" | darban persons add-owner)
api_person=$(sed -n 's/.*with the ID \([0-9a-f]\{32\}\).*/\1/p' <<<"$out")
[[ -n $api_person ]] || { echo "FAIL: no owner to sign in: $out"; exit 1; }
api_login
# A public range: the tool refuses any other.
darban settings set 'blocked_addresses=93.184.216.0/24' >"$LOG/api-block.log"
exec 7>>/run/darban.lock
flock -w 30 7
out=$(api_send "{\"verb\":\"geo.refresh\",\"request_id\":\"acc-geo-1\",\"session\":$api_session,\"params\":{}}")
job=$(api_field result.job <<<"$out") || { echo "FAIL: geo.refresh did not start a job: $out"; exit 1; }
unit=darban-job-$job
for (( try = 0; try < 50; try++ )); do
    out=$(api_send "{\"verb\":\"jobs.get\",\"session\":$api_session,\"params\":{\"id\":\"$job\"}}")
    [[ $(api_field result.state <<<"$out") == queued ]] || break
    sleep 0.1
done
[[ $(api_field result.state <<<"$out") == running ]] || { echo "FAIL: the job is not running: $out"; exit 1; }
job_pid=$(systemctl show -p MainPID --value "$unit")
(( job_pid > 0 )) || { echo "FAIL: the job has no process of its own unit $unit."; exit 1; }
# A connection that is open and has sent nothing, so a service of the interface is running when it is restarted.
runuser -u darban-program-ci -- python3 -I -c '
import socket, time
c = socket.socket(socket.AF_UNIX)
c.connect("/run/darban/api.sock")
time.sleep(30)
' &
held=$!
for (( try = 0; try < 50; try++ )); do
    [[ -z $(systemctl list-units --plain --no-legend --state=running 'darban-api@*.service') ]] || break
    sleep 0.1
done
[[ -n $(systemctl list-units --plain --no-legend --state=running 'darban-api@*.service') ]] || { echo 'FAIL: no service of darban-api to restart.'; exit 1; }
systemctl stop 'darban-api@*.service'
systemctl restart darban-api.socket
kill "$held" 2>/dev/null || true
wait "$held" 2>/dev/null || true
out=$(api_send "{\"verb\":\"jobs.get\",\"session\":$api_session,\"params\":{\"id\":\"$job\"}}")
[[ $(api_field result.state <<<"$out") == running ]] || { echo "FAIL: after the restart the job is not running: $out"; exit 1; }
[[ $(systemctl show -p MainPID --value "$unit") == "$job_pid" ]] || { echo 'FAIL: the process of the job changed across the restart.'; exit 1; }
[[ $(systemctl list-units --all --plain --no-legend 'darban-job-*' | awk '{print $1}') == "$unit.service" ]] \
    || { echo 'FAIL: not exactly one unit of a job.'; systemctl list-units --all 'darban-job-*'; exit 1; }
flock -u 7
exec 7>&-
for (( try = 0; try < 100; try++ )); do
    out=$(api_send "{\"verb\":\"jobs.get\",\"session\":$api_session,\"params\":{\"id\":\"$job\"}}")
    [[ $(api_field result.state <<<"$out") == running ]] || break
    sleep 0.2
done
printf '%s\n' "$out" | tee "$LOG/api-job.json"
[[ $(api_field result.state <<<"$out") == 'done' ]] || { echo 'FAIL: the job did not end done.'; journalctl -u "$unit" --no-pager | tail -n 40; exit 1; }
[[ $(api_field result.step <<<"$out") == 1 && $(api_field result.steps <<<"$out") == 1 && $(api_field result.percent <<<"$out") == 100 ]]
grep -F 'Your own addresses are loaded again.' "$LOG/api-job.json" >/dev/null
[[ $(api_field result.actor <<<"$out") == "person:$api_person" ]] || { echo 'FAIL: the job is not of the person who asked.'; exit 1; }
[[ $(journalctl -u "$unit" --no-pager -o cat | grep -c '^Started ') == 1 ]] || { echo 'FAIL: the unit of the job did not start exactly once.'; journalctl -u "$unit" --no-pager; exit 1; }
# The session ends and another begins: the job reads the same.
before=$(api_field result <<<"$out")
api_send "{\"verb\":\"auth.logout\",\"session\":$api_session,\"params\":{}}" >/dev/null
out=$(api_send "{\"verb\":\"jobs.get\",\"session\":$api_session,\"params\":{\"id\":\"$job\"}}")
[[ $(api_field status <<<"$out") == failed ]] || { echo "FAIL: the ended session still reads: $out"; exit 1; }
api_login
out=$(api_send "{\"verb\":\"jobs.get\",\"session\":$api_session,\"params\":{\"id\":\"$job\"}}")
[[ $(api_field result <<<"$out") == "$before" ]] || { echo "FAIL: the job reads otherwise in a new session: $out"; exit 1; }
# profiles.download: the file a program gets through the socket really connects. The server's own name is put back for
# the time of the download, so the profile points where the tunnel tests connect.
cp /etc/darban/domain "$LOG/domain.links"
cp "$LOG/domain.before" /etc/darban/domain
dl_user=$(darban user create apidl --json | python3 -c 'import json, sys; print(next(r["fields"]["id"] for r in json.load(sys.stdin)["records"] if r["kind"] == "user"))')
dl_cn=$(darban profile add "$dl_user" --json | python3 -c 'import json, sys; print(next(r["fields"]["name"] for r in json.load(sys.stdin)["records"] if r["kind"] == "client"))')
out=$(api_send "{\"verb\":\"profiles.download\",\"session\":$api_session,\"params\":{\"user\":\"$dl_user\",\"profile\":\"$dl_cn\"}}")
[[ $(api_field status <<<"$out") == ok ]] || { echo "FAIL: profiles.download through the socket was not ok: $(api_field error <<<"$out")"; exit 1; }
api_field result.file <<<"$out" >"$LOG/api-download.ovpn"
cp "$LOG/domain.links" /etc/darban/domain
disconnect
connect "$LOG/api-download.ovpn" "$LOG/api-download-client.log" \
    || { echo 'FAIL: the file of profiles.download does not connect.'; tail -n 30 "$LOG/api-download-client.log"; exit 1; }
disconnect
echo 'PASS: the file from profiles.download connects.'
# G21: the days of that user, with the real client. They wait for the first connection, which begins them; once they are
# over, the five-minute check ends the session and OpenVPN refuses the profile; with more days the same file connects.
dl_json=/var/lib/darban/users/$dl_user.json
dl_started() { python3 -c 'import json, sys; print(json.load(open(sys.argv[1])).get("started", 0))' "$dl_json"; }
dl_open() { darban connected | grep apidl >/dev/null; }
darban user set-days "$dl_user" 30 | grep 'count from the next connection' >/dev/null
[[ $(dl_started) == 0 ]] || { echo 'FAIL: days that wait have a start.'; exit 1; }
connect "$LOG/api-download.ovpn" "$LOG/days-1.log" || { echo 'FAIL: a user whose days wait does not connect.'; tail -n 30 "$LOG/days-1.log"; exit 1; }
for _ in $(seq 1 20); do if [[ $(dl_started) != 0 ]]; then break; fi; sleep 0.5; done
(( $(dl_started) > $(date +%s) - 60 )) || { echo 'FAIL: the first connection did not begin the days.'; journalctl -u darban-events.service --no-pager | tail -n 20; exit 1; }
dl_open || { echo 'FAIL: the session is not listed.'; exit 1; }
python3 -c 'import json, sys; p = sys.argv[1]; u = json.load(open(p)); u["started"] -= 31 * 86400; json.dump(u, open(p, "w"))' "$dl_json"
systemctl start darban-sweep.service
for _ in $(seq 1 10); do if ! dl_open; then break; fi; sleep 0.5; done
grep -qx "$dl_cn" /etc/openvpn/server/darban-denied || { echo 'FAIL: the check did not write the list of refused connections.'; journalctl -u darban-sweep.service --no-pager | tail -n 10; exit 1; }
if dl_open; then echo 'FAIL: the session of a user whose time is up stays open.'; darban connected; exit 1; fi
disconnect
refused "$LOG/api-download.ovpn" "$LOG/days-2.log" 'Failed running command (--client-connect)' \
    || { echo 'FAIL: a user whose time is up connects.'; tail -n 15 "$LOG/days-2.log"; journalctl -u "$UNIT" --no-pager | tail -n 15; exit 1; }
disconnect
darban user add-days "$dl_user" 30 >/dev/null
connect "$LOG/api-download.ovpn" "$LOG/days-3.log" || { echo 'FAIL: the same profile does not connect with more days.'; tail -n 30 "$LOG/days-3.log"; exit 1; }
# G22 (#132): the overview, while that client is connected. Its user has 29 days left: they need attention only once the owner
# sets user_ending_days to 30, through the interface, and no more when it is 3 again.
in_attention() {
    # in_attention: "listed" when the user of the client is in overview.attention, else "absent".
    api_send "{\"verb\":\"overview.attention\",\"session\":$api_session,\"params\":{}}" | python3 -I -c '
import json, sys
r = json.load(sys.stdin)["result"]
assert r["unread"] == []
print("listed" if any(i["kind"] == "user_expiring" and i["object"] == sys.argv[1] for i in r["items"]) else "absent")' "$dl_user"
}
ending_days() {
    # ending_days <days>: sets user_ending_days to another value than it has, then in_attention.
    local out
    out=$(api_send "{\"verb\":\"settings.set\",\"session\":$api_session,\"params\":{\"changes\":[{\"key\":\"user_ending_days\",\"value\":\"$1\"}]}}")
    [[ $(api_field status <<<"$out") == ok ]] && grep -qx "USER_ENDING_DAYS=$1" /etc/darban/config || { echo "FAIL: settings.set user_ending_days $1: $out" >&2; return 1; }
    in_attention
}
[[ $(in_attention) == absent ]] || { echo 'FAIL: a user with 29 days left needs attention from 3 days before the end.'; exit 1; }
[[ $(ending_days 30) == listed ]] || { echo 'FAIL: a user with 29 days left is missing with user_ending_days 30.'; exit 1; }
for verb in overview.addresses overview.attention overview.health; do
    started=${EPOCHREALTIME/./}
    out=$(api_send "{\"verb\":\"$verb\",\"session\":$api_session,\"params\":{}}")
    printf '%s took %d ms\n' "$verb" "$(( (${EPOCHREALTIME/./} - started) / 1000 ))"
    printf '%s\n' "$out" >"$LOG/api-$verb.json"
    python3 -I - "$verb" "$dl_user" "$dl_cn" "$LOG/api-$verb.json" <<'EOF' || { echo "FAIL: $verb: $out"; exit 1; }
import json, sys
verb, user, profile, path = sys.argv[1:]
answer = json.load(open(path))
assert answer["status"] == "ok"
r = answer["result"]
if verb == "overview.addresses":
    net, = r["networks"]
    held = [a for a in net["addresses"] if a["state"] == "connected"]
    # A session of an earlier test may not have timed out yet, so the free ones are counted from the map.
    assert net["engine"] == "openvpn" and net["size"] == 253 and net["free"] == 253 - len(held)
    assert [a for a in held if a.get("user") == user and a["profile"] == profile]
elif verb == "overview.attention":
    assert r["unread"] == [] and r["more"] == 0
    assert [i for i in r["items"] if i["kind"] == "user_expiring" and i["object"] == user and i["name"] == "apidl"]
else:
    assert r["engines"] == [{"engine": "openvpn", "running": True}] and r["sessions"] >= 1
    assert r["networks"][0]["free"] == 253 - r["sessions"] and r["link_service"] in ("idle", "running")
EOF
done
# G21 (#131): the history of that user and of the server, from the files of the usage.
usage_user=$(api_send "{\"verb\":\"usage.user\",\"session\":$api_session,\"params\":{\"user\":\"$dl_user\"}}")
usage_server=$(api_send "{\"verb\":\"usage.server\",\"session\":$api_session,\"params\":{}}")
python3 -I - "$dl_user" "$dl_cn" "$usage_user" "$usage_server" <<'EOF' || { echo "FAIL: the history of the usage: $usage_user $usage_server"; exit 1; }
import json, sys
user, profile, one, server = sys.argv[1:]
one, server = json.loads(one), json.loads(server)
assert one["status"] == "ok" and server["status"] == "ok"
one, server = one["result"], server["result"]
assert one["user"] == user and len(one["days"]) == 30 and all(d["start"] % 86400 == 0 for d in one["days"])
moved = [p for d in one["days"] for p in d["profiles"]]
assert all(p["profile"] == profile and p["node"] == "local" for p in moved) and sum(p["bytes"] for p in moved) == one["used"]
total = sum(h["bytes"] for h in server["hours"])
assert server["node"] == "local" and server["unread"] == 0 and len(server["hours"]) == 24 and total >= one["used"]
print("the user moved", one["used"], "bytes, the server", total)
EOF
echo 'PASS: the history gives the days of a user, split by profile, and the hours of the server.'
[[ $(ending_days 3) == absent ]] || { echo 'FAIL: user_ending_days 3 does not hold again.'; exit 1; }
echo 'PASS: user_ending_days says from when a user needs attention.'
echo 'PASS: the overview shows the connected client, what needs attention, and the health of the server.'
disconnect
echo 'PASS: the days begin at the first connection, their end disconnects and refuses the user, and more days let the same profile in.'
# G24 (#134): a service that reaches only the users it made. It makes one, changes that one and no other, and is refused a
# setting, a session and a sign-in; its user stays when the service is removed. Asked twice with one reference it makes one
# user and one certificate, and past its max_users it is refused before a certificate is issued.
api_made=$("$CORE" programs add --name 'CI shop' --kind service --scopes read,manage,settings --reach own --max-users 1)
shop_key=$(awk -F '\t' '$1 == "key" {print $2}' <<<"$api_made")
shop=$(awk -F '\t' '$1 == "program" {print $2}' <<<"$api_made")
out=$(api_send '{"verb":"users.create","request_id":"acc-shop-1","params":{"name":"apishop","duration":30,"reference":"acc-1"}}' "$shop_key")
shop_user=$(api_field result.id <<<"$out") || { echo "FAIL: the service made no user: $out"; exit 1; }
[[ $(api_field status <<<"$out") == ok ]] || { echo "FAIL: users.create of the service: $out"; exit 1; }
shop_certs=$(wc -l < /root/pki/index.txt)
out=$(api_send '{"verb":"users.create","request_id":"acc-shop-2","params":{"name":"apishop","duration":30,"reference":"acc-1"}}' "$shop_key")
[[ $(api_field status <<<"$out") == ok && $(api_field result.id <<<"$out") == "$shop_user" ]] \
    || { echo "FAIL: the same reference was not answered with its user: $out"; exit 1; }
out=$(api_send '{"verb":"users.create","params":{"name":"apishop2","duration":30,"reference":"acc-2"}}' "$shop_key")
[[ $(api_field error <<<"$out") == user_limit_reached ]] || { echo "FAIL: a user past max_users: $out"; exit 1; }
[[ $(wc -l < /root/pki/index.txt) == "$shop_certs" ]] || { echo 'FAIL: a retry, or a refused user, was given a certificate.'; exit 1; }
out=$(api_send "{\"verb\":\"users.add_days\",\"params\":{\"user\":\"$shop_user\",\"days\":5}}" "$shop_key")
[[ $(api_field status <<<"$out") == ok && $(api_field result.duration <<<"$out") == 35 ]] || { echo "FAIL: the service does not change its own user: $out"; exit 1; }
for request in "{\"verb\":\"users.add_days\",\"params\":{\"user\":\"$dl_user\",\"days\":5}}" \
    "{\"verb\":\"sessions.list\",\"params\":{\"user\":\"$dl_user\"}}"; do
    out=$(api_send "$request" "$shop_key")
    [[ $(api_field error <<<"$out") == not_found ]] || { echo "FAIL: the service reaches a user it did not make, ${request%%,*}: $out"; exit 1; }
done
# Its list holds its own user and counts no other; another's is not there for it. The owner sees both.
out=$(api_send '{"verb":"users.list","params":{}}' "$shop_key")
[[ $(api_field status <<<"$out") == ok && $(api_field result.total <<<"$out") == 1 && $out == *"$shop_user"* && $out != *"$dl_user"* ]] \
    || { echo "FAIL: the service does not list its own user only: $out"; exit 1; }
out=$(api_send "{\"verb\":\"users.get\",\"params\":{\"user\":\"$shop_user\"}}" "$shop_key")
[[ $(api_field result.name <<<"$out") == apishop ]] || { echo "FAIL: the service does not read its own user: $out"; exit 1; }
out=$(api_send "{\"verb\":\"users.get\",\"params\":{\"user\":\"$dl_user\"}}" "$shop_key")
[[ $(api_field error <<<"$out") == not_found ]] || { echo "FAIL: the service reads a user it did not make: $out"; exit 1; }
out=$(api_send "{\"verb\":\"users.list\",\"session\":$api_session,\"params\":{\"per_page\":500}}")
[[ $(api_field status <<<"$out") == ok && $out == *"$shop_user"* && $out == *"$dl_user"* ]] \
    || { echo "FAIL: the owner does not list both users: $out"; exit 1; }
# A person added through the console signs in with the one-time code; a viewer lists the users and changes none.
out=$(api_send "{\"verb\":\"persons.add\",\"session\":$api_session,\"recheck\":{\"password\":\"$api_password\"},\"params\":{\"name\":\"CI viewer\",\"role\":\"viewer\",\"setup_code\":true}}")
viewer_code=$(api_field result.setup.code <<<"$out") || { echo "FAIL: persons.add gave no code: $(api_field error <<<"$out")"; exit 1; }
viewer=$(api_field result.person.id <<<"$out")
viewer_password=$(openssl rand -hex 16)
out=$(api_send "{\"verb\":\"auth.setup\",\"params\":{\"code\":\"$viewer_code\",\"password\":\"$viewer_password\",\"channel\":\"local\",\"address\":\"127.0.0.1\"}}")
viewer_token=$(api_field result.token <<<"$out") || { echo "FAIL: the code of a new person opened no session: $(api_field error <<<"$out")"; exit 1; }
viewer_session="{\"token\":\"$viewer_token\",\"channel\":\"local\",\"address\":\"127.0.0.1\"}"
out=$(api_send "{\"verb\":\"users.list\",\"session\":$viewer_session,\"params\":{\"per_page\":500}}")
[[ $(api_field status <<<"$out") == ok && $out == *"$shop_user"* ]] || { echo "FAIL: the viewer does not list the users: $out"; exit 1; }
out=$(api_send "{\"verb\":\"users.rename\",\"session\":$viewer_session,\"params\":{\"user\":\"$shop_user\",\"name\":\"renamed\"}}")
[[ $(api_field error <<<"$out") == role_forbidden ]] || { echo "FAIL: the viewer was not refused a change: $out"; exit 1; }
out=$(api_send "{\"verb\":\"persons.remove\",\"session\":$api_session,\"recheck\":{\"password\":\"$api_password\"},\"params\":{\"person\":\"$viewer\"}}")
[[ $(api_field status <<<"$out") == ok ]] || { echo "FAIL: the viewer was not removed: $out"; exit 1; }
out=$(api_send "{\"verb\":\"whoami\",\"session\":$viewer_session,\"params\":{}}")
[[ $(api_field error <<<"$out") == session_expired ]] || { echo "FAIL: the session of a removed person: $out"; exit 1; }
if grep -rqF -e "$viewer_code" -e "$viewer_password" /var/lib/darban /etc/darban; then echo 'FAIL: a code or a password of a person is in a file.'; exit 1; fi
echo 'PASS: a service lists only its own user, and a person added through a console signs in with a code and changes nothing as a viewer.'
# The owner reaches the user of the service, through the console.
for verb in suspend resume; do
    out=$(api_send "{\"verb\":\"users.$verb\",\"session\":$api_session,\"params\":{\"user\":\"$shop_user\"}}")
    [[ $(api_field status <<<"$out") == ok ]] || { echo "FAIL: the owner's users.$verb on the user of the service: $out"; exit 1; }
done
for request in '{"verb":"settings.set","params":{"changes":[{"key":"link_hours","value":"48"}]}}' '{"verb":"settings.get","params":{}}' \
    "{\"verb\":\"users.list\",\"session\":$api_session,\"params\":{}}" \
    "{\"verb\":\"auth.login\",\"params\":{\"person\":\"$api_person\",\"password\":\"$api_password\",\"channel\":\"local\",\"address\":\"127.0.0.1\"}}"; do
    out=$(api_send "$request" "$shop_key")
    [[ $(api_field error <<<"$out") == program_not_allowed ]] || { echo "FAIL: the service was not refused ${request%%,*}: $out"; exit 1; }
done
out=$(api_send '{"verb":"users.list","params":{}}')
[[ $(api_field error <<<"$out") == program_not_allowed ]] || { echo "FAIL: the console acts without a session: $out"; exit 1; }
"$CORE" programs remove --id "$shop"
out=$(api_send '{"verb":"users.list","params":{}}' "$shop_key")
[[ $(api_field error <<<"$out") == program_refused ]] || { echo "FAIL: the key of a removed program: $out"; exit 1; }
"$CORE" users get --dir /var/lib/darban/users --identity /var/lib/darban/identity.json --id "$shop_user" >/dev/null \
    || { echo 'FAIL: the user of a removed service is gone.'; exit 1; }
# The owner gives the user of the removed service to another, which then finds it.
api_made=$("$CORE" programs add --name 'CI shop 2' --kind service --scopes read --reach own)
shop2_key=$(awk -F '\t' '$1 == "key" {print $2}' <<<"$api_made")
shop2=$(awk -F '\t' '$1 == "program" {print $2}' <<<"$api_made")
out=$(api_send "{\"verb\":\"users.assign\",\"session\":$api_session,\"params\":{\"user\":\"$shop_user\",\"program\":\"$shop2\"}}")
[[ $(api_field status <<<"$out") == ok && $(api_field result.program <<<"$out") == "$shop2" ]] || { echo "FAIL: users.assign: $out"; exit 1; }
out=$(api_send '{"verb":"users.list","params":{}}' "$shop2_key")
[[ $(api_field result.total <<<"$out") == 1 && $out == *"$shop_user"* ]] || { echo "FAIL: the service does not find the user it was given: $out"; exit 1; }
"$CORE" programs remove --id "$shop2"
"$CORE" programs remove --id "$api_console"
out=$(api_send "{\"verb\":\"whoami\",\"session\":$api_session,\"params\":{}}")
[[ $(api_field error <<<"$out") == program_refused ]] || { echo "FAIL: a session through a removed console: $out"; exit 1; }
if grep -rqF -e "${shop_key#drbp_}" -e "${shop2_key#drbp_}" -e "${api_key#drbp_}" /var/lib/darban /etc/darban; then echo 'FAIL: the key of a program is in a file.'; exit 1; fi
echo 'PASS: a person signs in through a console, and a service makes one user for one reference, none past its cap, reaches only that one, and is refused a setting and a sign-in.'
# #134: the example of docs/en/programs.md, that very file, through the socket: one user for one reference, the same
# user when asked again, and past the cap the plain message of user_limit_reached, with its own exit status.
example=$(mktemp --suffix=.py)
install -m 0644 docs/examples/darban_program.py "$example"
api_made=$("$CORE" programs add --name 'CI example' --kind service --scopes read,manage --reach own --max-users 1)
example_key=$(awk -F '\t' '$1 == "key" {print $2}' <<<"$api_made")
example_id=$(awk -F '\t' '$1 == "program" {print $2}' <<<"$api_made")
out=$(runuser -u darban-program-ci -- env DARBAN_PROGRAM_KEY="$example_key" python3 -I "$example" --name example1 --reference ex-1 2>&1) \
    || { echo "FAIL: the example of the guides through the socket: $out"; exit 1; }
[[ $out == *'user '*' example1'* && $out == *'(the same user)'* ]] || { echo "FAIL: the example did not get the same user again: $out"; exit 1; }
rc=0
out=$(runuser -u darban-program-ci -- env DARBAN_PROGRAM_KEY="$example_key" python3 -I "$example" --name example2 --reference ex-2 2>&1) || rc=$?
[[ $rc == 3 && $out == *'as many users as the owner allowed'* ]] || { echo "FAIL: the example past the cap ($rc): $out"; exit 1; }
"$CORE" programs remove --id "$example_id"
echo 'PASS: the example of the guides makes one user through the socket, gets it again, and says so at the cap.'
darban settings set 'blocked_addresses=' >>"$LOG/api-block.log"
# A refused request leaves no failed unit behind.
[[ -z $(systemctl list-units --all --plain --no-legend --state=failed 'darban-api@*.service') ]] || { echo 'FAIL: a failed unit of a request stayed.'; systemctl list-units --all --state=failed 'darban-api@*'; exit 1; }
# #134: a program on another server, over SSH as darban-api with its own key, and nothing else with that key.
if ! command -v sshd >/dev/null; then apt-get install -y -qq openssh-server >"$LOG/sshd-install.log" 2>&1; fi
systemctl start ssh.socket 2>/dev/null || systemctl start ssh
darban programs access remote
[[ $(darban programs access) == *'Access for programs is remote'* ]] || { echo 'FAIL: access is not remote.'; exit 1; }
ssh-keygen -q -t ed25519 -N '' -C 'ci@shop' -f "$LOG/shop-ssh"
api_made=$("$CORE" programs add --name 'CI remote shop' --kind service --scopes read,manage --reach own)
remote_key=$(awk -F '\t' '$1 == "key" {print $2}' <<<"$api_made")
remote=$(awk -F '\t' '$1 == "program" {print $2}' <<<"$api_made")
"$CORE" programs ssh-add --id "$remote" <"$LOG/shop-ssh.pub"
darban status >"$LOG/remote-status.log" 2>&1 || true
grep -F 'sshd lets darban-api in with the keys of the programs' "$LOG/remote-status.log" >/dev/null || { echo 'FAIL: Diagnostics do not say sshd lets darban-api in.'; grep -A8 'Programs' "$LOG/remote-status.log"; exit 1; }
# Another source of keys in the configuration of sshd is a warning, and the line it names ends it, by the real sshd -T.
sshd_more=/etc/ssh/sshd_config.d/00-darban-ci.conf
[[ -d ${sshd_more%/*} ]] || { echo 'FAIL: sshd has no folder for more configuration.'; exit 1; }
cp "$LOG/shop-ssh.pub" /etc/ssh/darban-ci-ca.pub
printf 'AuthorizedKeysCommand /usr/bin/true\nAuthorizedKeysCommandUser nobody\nTrustedUserCAKeys /etc/ssh/darban-ci-ca.pub\n' >"$sshd_more"
darban status >"$LOG/remote-status.log" 2>&1 || true
for said in 'sshd also asks /usr/bin/true for keys of darban-api' 'sshd also takes certificates of the CA in /etc/ssh/darban-ci-ca.pub for darban-api'; do
    grep -F "$said" "$LOG/remote-status.log" >/dev/null || { echo "FAIL: Diagnostics do not say: $said"; grep -A8 'Programs' "$LOG/remote-status.log"; exit 1; }
done
printf 'Match User darban-api\nAuthorizedKeysCommand none\nTrustedUserCAKeys none\n' >>"$sshd_more"
darban status >"$LOG/remote-status.log" 2>&1 || true
if grep -F 'sshd also' "$LOG/remote-status.log"; then echo 'FAIL: the warnings stay after what they say was done.'; exit 1; fi
grep -F 'sshd lets darban-api in with the keys of the programs' "$LOG/remote-status.log" >/dev/null || { echo 'FAIL: Diagnostics do not say sshd lets darban-api in.'; exit 1; }
rm -f "$sshd_more" /etc/ssh/darban-ci-ca.pub
echo 'PASS: Diagnostics warn of keys sshd takes for darban-api from elsewhere, and no more once sshd_config ends it.'
ssh_opts=(-i "$LOG/shop-ssh" -o BatchMode=yes -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -o LogLevel=ERROR -o ConnectTimeout=10)
remote_ssh() {
    # remote_ssh [OPTION...] [COMMAND...]: ssh as darban-api with the program's key. The options go before the address,
    # and what follows them is the command the client asks for.
    local -a opts=()
    while [[ ${1:-} == -* ]]; do
        opts+=("$1")
        if [[ $1 == -[oRL] ]]; then opts+=("$2"); shift; fi
        shift
    done
    timeout 30 ssh "${ssh_opts[@]}" "${opts[@]}" darban-api@127.0.0.1 "$@"
}
out=$(printf '{"program":{"key":"%s"},"verb":"users.create","params":{"name":"sshshop","duration":30}}' "$remote_key" | remote_ssh)
# Exactly one JSON document: no banner and no message of the day around it.
python3 -I -c 'import json, sys; json.loads(sys.stdin.read())' <<<"$out" || { echo "FAIL: over SSH the output is not one JSON document: $out"; exit 1; }
[[ $(api_field status <<<"$out") == ok && $(api_field result.name <<<"$out") == sshshop ]] || { echo "FAIL: the service made no user over SSH: $out"; exit 1; }
# The example of the guides, the same file, over SSH as a program on another server runs it.
out=$(DARBAN_PROGRAM_KEY="$remote_key" timeout 120 python3 -I "$example" --ssh darban-api@127.0.0.1 --ssh-identity "$LOG/shop-ssh" \
    --ssh-option StrictHostKeyChecking=no --ssh-option UserKnownHostsFile=/dev/null --ssh-option LogLevel=ERROR \
    --name sshexample --reference ssh-ex-1 2>&1) || { echo "FAIL: the example of the guides over SSH: $out"; exit 1; }
[[ $out == *'user '*' sshexample'* && $out == *'(the same user)'* ]] || { echo "FAIL: the example over SSH did not get the same user again: $out"; exit 1; }
# The key runs nothing else: no command, no PTY, no sftp, no forwarding of a port or of a Unix socket.
out=$(remote_ssh id </dev/null 2>&1 || true)
[[ $out != *uid=* && $out == *'"status":"failed"'* ]] || { echo "FAIL: ssh ... id: $out"; exit 1; }
out=$(remote_ssh -tt tty </dev/null 2>&1 || true)
[[ $out != */dev/pts* ]] || { echo "FAIL: the key got a PTY: $out"; exit 1; }
if printf 'ls /\n' | timeout 30 sftp -b - "${ssh_opts[@]}" darban-api@127.0.0.1 >"$LOG/sftp.log" 2>&1; then echo 'FAIL: sftp worked with the key of a program.'; exit 1; fi
# A forward that is refused ends ssh at once with 255; one that works would hold it until the timeout.
for forward in 127.0.0.1:18082:127.0.0.1:22 /tmp/darban-fwd.sock:127.0.0.1:22; do
    rc=0
    remote_ssh -N -o ExitOnForwardFailure=yes -R "$forward" </dev/null >"$LOG/fwd-r.log" 2>&1 || rc=$?
    if (( rc != 255 )) || [[ -e /tmp/darban-fwd.sock ]]; then echo "FAIL: the remote forward $forward was not refused ($rc)."; cat "$LOG/fwd-r.log"; exit 1; fi
done
for forward in 127.0.0.1:18081:127.0.0.1:22 127.0.0.1:18083:/run/darban/api.sock; do
    remote_ssh -N -L "$forward" </dev/null >"$LOG/fwd-l.log" 2>&1 &
    fwd=$!
    sleep 2
    got=$(timeout 5 python3 -I -c '
import socket, sys
c = socket.create_connection(("127.0.0.1", int(sys.argv[1])), timeout=3)
c.sendall(b"{}")
try:
    print(c.recv(100))
except OSError:
    print(b"")
' "${forward:10:5}" 2>/dev/null || true)
    kill "$fwd" 2>/dev/null || true
    wait "$fwd" 2>/dev/null || true
    [[ $got != *SSH-* && $got != *status* ]] || { echo "FAIL: a local forward reached $forward: $got"; exit 1; }
done
# A disabled program's key signs in no more.
"$CORE" programs disable --id "$remote"
if printf '{}' | remote_ssh >"$LOG/disabled-ssh.log" 2>&1; then echo 'FAIL: the key of a disabled program still signs in.'; exit 1; fi
grep -F 'Permission denied' "$LOG/disabled-ssh.log" >/dev/null || { echo 'FAIL: the key of a disabled program was not refused by sshd.'; cat "$LOG/disabled-ssh.log"; exit 1; }
echo 'PASS: a service makes a user over SSH as darban-api, its key gives no command, PTY, sftp or forwarding, and its key goes with the program.'
"$CORE" programs remove --id "$remote"
# Back to local: the account goes with its home; the group stays with its members, and the socket with it, through the
# update below.
darban programs access local
if getent passwd darban-api >/dev/null || [[ -e /var/lib/darban-api ]]; then echo 'FAIL: the SSH account or its home stayed.'; exit 1; fi
getent group darban-api | grep -q darban-program-ci || { echo 'FAIL: the group lost its members.'; exit 1; }
userdel darban-program-ci
echo 'PASS: a job started through the socket runs on while darban-api is restarted, ends done with its steps, in one unit, and reads the same in a new session.'
cp "$LOG/domain.before" /etc/darban/domain
# A hook of another certificate, which nothing of this tool may touch.
OTHER_CONF=/etc/letsencrypt/renewal/other-site.conf
printf '[renewalparams]\nauthenticator = standalone\nrenew_hook = /usr/local/bin/other-hook\n' > "$OTHER_CONF"
cp "$OTHER_CONF" "$LOG/other-site.before"

# G2: a new darban-core that does not run here is never put in place. The update stops before it replaces anything,
# says why, and the installed version stays whole: a script that fails, and a binary cut short as by a broken download.
current=$(darban version)
broken=$(mktemp -d)
cp -r setup bin lib systemd VERSION "$broken/"
core_before=$(sha256sum <"$CORE")
for kind in fails truncated; do
    if [[ $kind == fails ]]; then printf '#!/bin/sh\nexit 1\n' >"$broken/bin/darban-core-$ARCH"; else head -c 65536 "bin/darban-core-$ARCH" >"$broken/bin/darban-core-$ARCH"; fi
    if bash "$broken/setup/install.sh" >"$LOG/broken-core-$kind.log" 2>&1; then echo "FAIL: an install with a darban-core that $kind went on."; exit 1; fi
    grep -F 'The new darban-core does not run on this server' "$LOG/broken-core-$kind.log" >/dev/null
    grep -F 'The installed one stays; nothing was replaced.' "$LOG/broken-core-$kind.log" >/dev/null
    [[ $(sha256sum <"$CORE") == "$core_before" ]] || { echo "FAIL: a darban-core that $kind replaced the installed one."; exit 1; }
    [[ $(darban version) == "$current" && $(cat /usr/local/lib/darban/.installed) == "$current" ]]
    [[ -z $(find /usr/local/lib/darban -maxdepth 1 -name '.darban-core.*') ]] || { echo 'FAIL: the trial copy was left behind.'; exit 1; }
    darban list >/dev/null
done
rm -rf -- "$broken"
echo 'PASS: a new darban-core that fails, or is cut short, leaves the installed one and the whole version in place.'

# H4, on the real service: no link opens for a user who is suspended, whose time is up, or who is revoked (below).
link_for() { printf '5\n%s\n1\n1\n0\n' "$1" | darban | grep -oE 'https://[^ ]+/l/[0-9a-f]{64}'; }
link_code_of() { curl -ks --max-time 10 -o /dev/null -w '%{http_code}' "$1/file" || true; }
darban user create h4user --days 30 >"$LOG/h4-create.log" 2>&1
h4_file=$(grep -l '"name": *"h4user"' /var/lib/darban/users/*.json | head -n 1)
[[ -s $h4_file ]]
h4_id=$(basename "$h4_file" .json)
h4_started() { python3 -c 'import json, sys; p = sys.argv[1]; u = json.load(open(p)); u["started"] = int(sys.argv[2]); json.dump(u, open(p, "w"))' "$h4_file" "$1"; }
url=$(link_for h4user); link_answers "$url"
darban user suspend "$h4_id"
[[ $(link_code_of "$url") == 410 ]] || { echo 'FAIL: the link of a suspended user opens.'; exit 1; }
darban user resume "$h4_id"
[[ $(link_code_of "$url") == 410 ]]
h4_end=$(( $(date +%s) + 1800 ))
h4_started $(( h4_end - 30 * 86400 ))
url=$(link_for h4user); link_answers "$url"
[[ $(sed -n 's/^expires=//p' "/run/darban-links/$(printf '%s' "${url##*/}" | sha256sum | awk '{print $1}').meta") == "$h4_end" ]] || { echo 'FAIL: a link outlives the time of its user.'; exit 1; }
h4_started $(( $(date +%s) - 31 * 86400 ))
systemctl start darban-sweep.service
[[ $(link_code_of "$url") == 410 ]] || { echo 'FAIL: the link of a user whose time is up opens.'; exit 1; }
if [[ -n $(link_for h4user || true) ]]; then echo 'FAIL: a user whose time is up gets a new link.'; exit 1; fi
h4_started "$(date +%s)"
echo 'PASS: a link of a suspended user, or of one whose time is up, does not open, and no link outlives the time of its user.'

# #140: the link service of the version before ran as root, with the addresses beside the link files. Its unit and its
# files are put so here, with a link open; the update then gives them to darban-link, and the link still opens.
root_unit() { sed -i -e 's/^User=.*/User=root/' -e 's/^Group=.*/Group=root/' -e '/^AmbientCapabilities=/d' -e 's/^UMask=.*/UMask=0077/' "$1"; }
link_runs_as() { [[ $(stat -c %U "/proc/$(systemctl show -p MainPID --value darban-links.service)") == "$1" ]]; }
url=$(link_for h4user); link_answers "$url"
key=$(printf '%s' "${url##*/}" | sha256sum | awk '{print $1}')
systemctl stop darban-links.service
bash -c 'source /usr/local/lib/darban/common.sh; darban_link_files_back && darban_link_account_remove'
if getent passwd darban-link >/dev/null || getent group darban-link >/dev/null; then echo 'FAIL: darban-link is still there.'; exit 1; fi
chmod 700 /usr/local/lib/darban
root_unit /etc/systemd/system/darban-links.service
systemctl daemon-reload
systemctl start darban-links.service
link_answers "$url"; link_runs_as root
owned "/run/darban-links/$key.url" 'root root 600'

# A real update and the way back. The new version is this one under another number, its darban-core built for it.
next=$(mktemp -d)
cp -r setup bin lib systemd VERSION scripts go.mod cmd internal api "$next/"
sed -i 's/^DARBAN_VERSION=.*/DARBAN_VERSION=9.9.9/' "$next/bin/darban"
echo 9.9.9 > "$next/VERSION"
bash "$next/scripts/build-core.sh" "$ARCH" >/dev/null
bash "$next/setup/install.sh"
[[ $(darban version) == 9.9.9 && $("$CORE" version) == 9.9.9 ]]
link_runs_as darban-link || { echo 'FAIL: after the update the link service does not run as darban-link.'; exit 1; }
link_answers "$url" || { echo 'FAIL: a link made before the update does not open after it.'; exit 1; }
owned "/run/darban-links/$key.ovpn" 'root darban-link 640'
owned "/run/darban-link-urls/$key.url" 'root root 600'
[[ ! -e /run/darban-links/$key.url ]]
echo 'PASS: an update moves the link service from root to darban-link, and a link made before it opens after it.'
# An update leaves the access as it was: open stays open.
systemctl is-enabled --quiet darban-api.socket && [[ -S /run/darban/api.sock ]] || { echo 'FAIL: the update closed the access for programs.'; exit 1; }
# The update placed the manager's modules where bin/darban sources them.
gen=$(sed -n "s/^DARBAN_GEN='\([^:']*\):[0-9]*'\$/\1/p" /usr/local/sbin/darban)
[[ -n $gen ]] || { echo 'FAIL: the update gave the manager no generation.'; exit 1; }
for module in "$next"/lib/darban/*.sh "$next"/lib/darban/screens/*.sh; do
    module=${module#"$next"/lib/darban/}
    # Whole, with one line more: the mark of the generation of this install (#164).
    cmp -s "$next/lib/darban/$module" <(sed '$d' "/usr/local/lib/darban/modules/$module") || { echo "FAIL: the update did not place $module."; exit 1; }
    tail -n 1 "/usr/local/lib/darban/modules/$module" | grep -F "DARBAN_GEN-} != '$gen:'" >/dev/null || { echo "FAIL: $module has no mark of this install."; exit 1; }
done
systemctl is-active --quiet "$UNIT"
# T34 and C.12.12: the version restored here has no connection events, as rc.10: their units go first, and the
# script and its lines stay, so every client still connects.
# The install marked the server with its data format, and numbered the copy of the version it replaced (B4-01); this code
# reads the same format, so going back to it is allowed.
[[ $(cat /var/lib/darban/data-format) == "$(awk -F= '$1 == "DARBAN_DATA_FORMAT" {print $2; exit}' lib/common.sh)" ]]
newest=$(find /var/backups/darban -mindepth 1 -maxdepth 1 -type d | sort | tail -n 1)
[[ $(cat "$newest/sequence") =~ ^[0-9]+$ ]] || { echo 'FAIL: the stored copy has no sequence number.'; exit 1; }
rm -f "$newest/units/"darban-events* "$newest/units/"darban-sweep* "$newest/units/"run-darban*
# This way back is between two versions with the user of the link service; the one to a version without it comes after.
cp systemd/darban-links.service "$newest/units/"
printf '9\n4\n2\n' | darban | tee "$LOG/restore.log"
[[ $(darban version) == "$current" ]]
grep 'does not use connection events' "$LOG/restore.log" >/dev/null
grep "These stay, so connections keep working: $EVENT_SCRIPT" "$LOG/restore.log" >/dev/null
[[ ! -e /etc/systemd/system/darban-events.path ]]
unmounted
[[ -x $EVENT_SCRIPT ]]
grep -qx "client-connect $EVENT_SCRIPT" "$CONF"
connect "$PROFILE" "$LOG/restored.log"; disconnect
darban status >/dev/null
[[ $("$CORE" version) == "$current" ]] || { echo 'FAIL: Restore previous version did not bring back its darban-core.'; exit 1; }
bash setup/install.sh | tee "$LOG/events-reinstall.log"
grep 'Connection events are on.$' "$LOG/events-reinstall.log" >/dev/null
systemctl is-active --quiet darban-events.path
echo 'PASS: an update installs, Restore previous version goes back, and an older version keeps every client connecting.'
# #140: back to a version whose link service runs as root: it works, with the link that is open, and no account is left.
newest=$(find /var/backups/darban -mindepth 1 -maxdepth 1 -type d | sort | tail -n 1)
root_unit "$newest/units/darban-links.service"
url=$(link_for h4user); link_answers "$url"
key=$(printf '%s' "${url##*/}" | sha256sum | awk '{print $1}')
printf '9\n4\n2\n' | darban | tee "$LOG/restore-root-links.log"
grep 'Restored v' "$LOG/restore-root-links.log" >/dev/null
link_runs_as root || { echo 'FAIL: the older unit does not run as root.'; exit 1; }
link_answers "$url" || { echo 'FAIL: an open link does not open on the older version.'; exit 1; }
owned "/run/darban-links/$key.url" 'root root 600'
owned /etc/darban 'root root 700'
if getent passwd darban-link >/dev/null || getent group darban-link >/dev/null || [[ -e /var/lib/darban/link-group ]]; then echo 'FAIL: the older version is left with the account darban-link.'; exit 1; fi
bash setup/install.sh >"$LOG/link-user-reinstall.log" 2>&1 || { cat "$LOG/link-user-reinstall.log"; exit 1; }
link_runs_as darban-link
link_answers "$url" || { echo 'FAIL: the link does not open after the update that follows.'; exit 1; }
darban profile revoke "$(cn_of h4user)" --yes
[[ $(link_code_of "$url") == 410 ]] || { echo 'FAIL: the link of a revoked user opens.'; exit 1; }
darban status >/dev/null
echo 'PASS: going back to a version whose link service runs as root leaves it working, and a revoked user'"'"'s link does not open.'

# G2: a server of v1.0 updates itself with its own get.sh, which knows one archive, darban-ovpn.tar.gz. That get.sh,
# from the v1.0.1 release, installs this version's release files, served by a stand-in for curl from a local folder,
# and the archive it takes carries darban-core for both architectures: the one of this machine is the one installed.
assets=$(mktemp -d)
# As root, git would not read the runner's checkout; any time does for these files.
SOURCE_DATE_EPOCH=$(date +%s) bash scripts/build-release.sh "$assets/release" >/dev/null
curl -fsSL --retry 5 --retry-all-errors --retry-delay 5 --max-time 120 -o "$assets/get-v1.0.1.sh" https://github.com/MohZeh/Darban-VPN/releases/download/v1.0.1/get.sh
grep -qx 'ARCHIVE=darban-ovpn.tar.gz' "$assets/get-v1.0.1.sh"
mkdir "$assets/bin"
cat >"$assets/bin/curl" <<'STUB'
#!/usr/bin/env bash
out='' url=''
while (( $# )); do case $1 in -o) out=$2; shift 2 ;; --proto|--proto-redir|--retry|--max-time) shift 2 ;; -*) shift ;; *) url=$1; shift ;; esac; done
echo "$url" >>"$ASSETS/curl.log"
[[ -e $ASSETS/release/${url##*/} ]] || exit 22
cp "$ASSETS/release/${url##*/}" "$out"
STUB
chmod 755 "$assets/bin/curl"
mkdir "$assets/universal"
tar -xzf "$assets/release/darban-ovpn.tar.gz" -C "$assets/universal" "bin/darban-core-$ARCH"
PATH="$assets/bin:$PATH" ASSETS=$assets bash "$assets/get-v1.0.1.sh" --version "v$current" </dev/null | tee "$LOG/v1.0-update.log"
# It is as it was released, so it asks under the old name of the repository, which GitHub redirects.
grep -x "https://github.com/MohZeh/Darban-OVPN/releases/download/v$current/darban-ovpn.tar.gz" "$assets/curl.log" >/dev/null
cmp -s "$assets/universal/bin/darban-core-$ARCH" "$CORE" || { echo "FAIL: the update by v1.0's get.sh did not install the $ARCH darban-core."; exit 1; }
[[ $(darban version) == "$current" && $("$CORE" version) == "$current" && $(core_machine "$CORE") == "$want_machine" ]]
darban list >/dev/null
darban status >/dev/null
rm -rf -- "$assets"
echo "PASS: the get.sh of v1.0.1 updates to this version from darban-ovpn.tar.gz, with the $ARCH darban-core."

# Removing only the tool keeps the VPN running, and installing it again finds everything. The links' Let's Encrypt
# certificate stays, and certbot renews it without this tool's hook; a new install gives the hook back.
url=$(link_for accept1); link_answers "$url"
printf 'uninstall\n' | darban uninstall | tee "$LOG/uninstall.log"
[[ ! -e /usr/local/sbin/darban ]]
systemctl is-active --quiet "$UNIT"
if grep -q '^renew_hook' "$LE_CONF"; then echo "FAIL: this tool's hook stayed in certbot's renewal file."; exit 1; fi
cmp -s "$OTHER_CONF" "$LOG/other-site.before"
grep 'certbot still renews it' "$LOG/uninstall.log" >/dev/null
grep 'sudo certbot delete --cert-name darban-ovpn-links' "$LOG/uninstall.log" >/dev/null
grep 'Do not delete it while the VPN is in use' "$LOG/uninstall.log" >/dev/null
[[ -s /etc/darban/nat.nft && -d /var/lib/darban/users ]]
# Q2 and T20: the units and the queue of connection events go; the script and its lines stay, with no restart.
[[ ! -e /etc/systemd/system/darban-events.path && ! -e /etc/systemd/system/darban-sweep.timer && ! -e /etc/systemd/system/darban-expire.service ]]
[[ ! -e /etc/systemd/system/darban-watch.path && ! -e /etc/systemd/system/darban-watch.service && ! -e /etc/systemd/system/darban-sweep.path && ! -e /run/darban-watch ]]
if systemctl is-active --quiet darban-expire.timer; then echo 'FAIL: the timer for kept files is still set after an uninstall.'; exit 1; fi
# #134: the uninstall leaves no unit, account, group, home or socket of the programs.
if [[ -e /etc/systemd/system/darban-api.socket || -e /etc/systemd/system/darban-api@.service || -e /run/darban/api.sock || -e /var/lib/darban-api ]] \
    || getent passwd darban-api >/dev/null || getent group darban-api >/dev/null; then
    echo 'FAIL: something of the access for programs stayed after the uninstall.'; exit 1
fi
# #140: nor the user, the group and the folders of the link service, which ran until now.
for path in /run/darban-links /run/darban-link-urls /var/lib/darban/link-group /etc/systemd/system/darban-links.service; do
    if [[ -e $path ]]; then echo "FAIL: still present after the uninstall: $path"; exit 1; fi
done
if getent passwd darban-link >/dev/null || getent group darban-link >/dev/null; then echo 'FAIL: darban-link stayed after the uninstall.'; exit 1; fi
[[ -z $(find /etc/darban -nogroup) ]] || { echo 'FAIL: the uninstall left files of a group that is gone.'; exit 1; }
# The user of OpenVPN stays, since OpenVPN goes on and does not start without it, and the uninstall says so.
grep 'Kept, and OpenVPN does not start without it' "$LOG/uninstall.log" >/dev/null
getent passwd "$VPN_USER" >/dev/null
runs_as_own_user 'after an uninstall'
unmounted
[[ -x $EVENT_SCRIPT ]]
grep -qx "client-connect $EVENT_SCRIPT" "$CONF"
grep 'Kept, so connections go on without a restart' "$LOG/uninstall.log" >/dev/null
connect "$PROFILE" "$LOG/uninstalled.log"; disconnect
echo 'PASS: after an uninstall the event script stays, and every client still connects.'
serial=$(openssl x509 -in "$LE_LIVE/cert.pem" -noout -serial)
certbot renew --no-random-sleep-on-renew --force-renewal --cert-name darban-ovpn-links 2>&1 | tee "$LOG/le-renew-after.log"
[[ $(openssl x509 -in "$LE_LIVE/cert.pem" -noout -serial) != "$serial" ]]
echo "PASS: after an uninstall, certbot from Ubuntu renews the kept certificate without this tool's hook."
# not_tested <what and why>: said in the log and in the run's summary, so a green run shows what it did not test.
not_tested() {
    echo "SKIPPED: $1"
    if [[ -n ${GITHUB_STEP_SUMMARY:-} ]]; then echo "Not tested: $1" >>"$GITHUB_STEP_SUMMARY"; fi
}
# certbot from the snap, which the tool uses for an IP address, when this runner can install it. It fails nothing, and the
# snap store can take the whole five minutes, so CI asks for it weekly only.
if [[ ${SNAP_CERTBOT:-0} != 1 ]]; then
    echo 'SKIPPED: the renewal by certbot from the snap, which runs weekly.'
elif timeout 300 snap install --classic certbot >"$LOG/snap.log" 2>&1; then
    serial=$(openssl x509 -in "$LE_LIVE/cert.pem" -noout -serial)
    # The snap's certbot against the test ACME server is this runner's question, not the tool's: a limit, and a
    # failure is named instead of failing the run. The renewal by Ubuntu's certbot above is the check.
    if timeout 120 /snap/bin/certbot renew --non-interactive --no-random-sleep-on-renew --force-renewal --cert-name darban-ovpn-links </dev/null >"$LOG/le-renew-snap.log" 2>&1 \
        && [[ $(openssl x509 -in "$LE_LIVE/cert.pem" -noout -serial) != "$serial" ]]; then
        echo "PASS: certbot from the snap renews it too."
    else
        not_tested "certbot from the snap did not renew against the test ACME server here: $(grep -v '^ *$' "$LOG/le-renew-snap.log" | tail -n 2 | tr '\n' ' ')"
    fi
    snap remove certbot >/dev/null 2>&1 || true
else
    not_tested "certbot from the snap could not be installed on this runner: $(tail -n 1 "$LOG/snap.log")"
fi
# An account of that name that this tool did not make stops the install before it changes anything, and is left.
useradd --system --shell /usr/sbin/nologin darban-link
if bash setup/install.sh >"$LOG/foreign-account.log" 2>&1; then echo 'FAIL: the install took over an account it did not make.'; exit 1; fi
grep 'that this tool did not make' "$LOG/foreign-account.log" >/dev/null
[[ ! -e /usr/local/sbin/darban ]]
getent passwd darban-link >/dev/null
userdel darban-link
bash setup/install.sh
darban status >/dev/null
systemctl is-active --quiet darban-events.path
grep -qx 'renew_hook = /usr/local/sbin/darban reload-links' "$LE_CONF"
cmp -s "$OTHER_CONF" "$LOG/other-site.before"
echo 'PASS: the tool can be removed and installed again without touching the VPN, and gets its hook back.'

# acme.sh without snap runs in the short job (tests/acme-short-ci.sh), not here.

# Full removal: keep a backup, keep the links' Let's Encrypt certificate, keep any kernel the setup added, then confirm.
kernel_answer=''
if [[ $(bash /usr/local/lib/darban/remove-server.sh --kernel-status) == removable ]]; then kernel_answer='1\n'; fi
removed_id=$(cn_of accept1)
vpn_uid=$(id -u "$VPN_USER"); vpn_gid=$(id -g "$VPN_USER")
printf "1\\n1\\n${kernel_answer}remove-everything\\n" | darban remove-all | tee "$LOG/remove-all.log"
grep "Kept the Let's Encrypt certificate darban-ovpn-links" "$LOG/remove-all.log" >/dev/null
[[ -s $LE_LIVE/fullchain.pem ]]
if grep -q '^renew_hook' "$LE_CONF"; then echo "FAIL: this tool's hook stayed after Remove everything."; exit 1; fi
cmp -s "$OTHER_CONF" "$LOG/other-site.before"
echo "PASS: Remove everything keeps the certificate when asked, without this tool's hook."
if systemctl is-active --quiet "$UNIT"; then echo 'FAIL: OpenVPN still runs after removal.'; exit 1; fi
if systemctl is-active --quiet darban-expire.timer; then echo 'FAIL: the timer for kept files is still set after removal.'; exit 1; fi
for path in /root/pki /etc/openvpn/server /root/openvpn-clients /etc/darban /usr/local/sbin/darban /etc/apt/sources.list.d/openvpn-aptrepo.list /var/log/darban-setup.log \
    "$EVENT_SCRIPT" "$LEDGER" /etc/systemd/system/darban-events.path /etc/systemd/system/darban-sweep.timer /etc/systemd/system/darban-watch.path /etc/systemd/system/darban-watch.service /etc/systemd/system/darban-sweep.path /run/darban-watch /etc/systemd/system/darban-expire.service '/etc/systemd/system/run-darban\x2devents.mount' \
    /etc/systemd/system/darban-geo.service /etc/systemd/system/darban-geo.timer /etc/systemd/system/darban-settings-boot.service /run/darban-links /run/darban-link-urls; do
    if [[ -e $path ]]; then echo "FAIL: still present after removal: $path"; exit 1; fi
done
if getent passwd darban-link >/dev/null || getent group darban-link >/dev/null; then echo 'FAIL: darban-link is still there after removal.'; exit 1; fi
if getent passwd "$VPN_USER" >/dev/null || getent group "$VPN_USER" >/dev/null; then echo "FAIL: $VPN_USER is still there after removal."; exit 1; fi
left=$(find /etc /run /root /tmp /var/lib/darban /var/log /var/backups /usr/local/lib /usr/local/libexec \( -uid "$vpn_uid" -o -gid "$vpn_gid" \) -print 2>/dev/null || true)
[[ -z $left ]] || { echo 'FAIL: the removal left files of the user of OpenVPN, which is gone:'; echo "$left"; exit 1; }
if dpkg-query -W -f='${Status}' openvpn 2>/dev/null | grep 'install ok installed' >/dev/null; then echo 'FAIL: the openvpn package is still installed.'; exit 1; fi
if nft list table ip darban >/dev/null 2>&1; then echo 'FAIL: the NAT table is still loaded.'; exit 1; fi
if nft list table ip darban_volume >/dev/null 2>&1; then echo 'FAIL: the counters of the usage are still loaded.'; exit 1; fi
if (( USE_UFW )) && ufw status | grep '1194\|tun0' >/dev/null; then echo 'FAIL: the ufw rules are still there.'; exit 1; fi
if (( USE_UFW )); then ufw status | grep '^18999/udp' >/dev/null || { echo "FAIL: the owner's ufw rule was removed."; exit 1; }; ufw delete allow 18999/udp >/dev/null; echo "PASS: the owner's ufw rule survived the removal."; fi
# Of the data of the tool, only the record of the certificates issued stays, with the certificate that was kept.
if [[ -e /var/lib/darban && $(ls -A /var/lib/darban) != link-certificates.log ]]; then echo 'FAIL: the removal left data of the tool:'; ls -lA /var/lib/darban; exit 1; fi
backup=$(ls -t /root/darban-backup-*.tar.gz | head -n 1)
tar -tzPf "$backup" >"$LOG/removal-backup.txt"
grep '^/var/lib/darban/users/.' "$LOG/removal-backup.txt" >/dev/null || { echo 'FAIL: the backup in /root holds no users.'; exit 1; }
tar -xzPOf "$backup" "/var/lib/darban/clients/$removed_id" | grep accept1 >/dev/null || { echo 'FAIL: the backup in /root does not hold the names of the clients.'; exit 1; }
echo 'PASS: the backup of the removal holds the users and the names of the clients.'
echo 'PASS: full removal left nothing behind except the backup and the kernel.'

# ---------- T2 (#117): the setup with --proto tcp and --proto both, and what its removal takes ----------
# The server is gone, so the setup runs again, unattended: once for TCP only and once for both. The UDP default is the
# install every other check of this run used.
# #120: where ufw is off, the first of the two runs with no Python on the server at all: the install, and then what
# this tool does every day. ufw is a Python program itself, so where it is on, its rules could not be made.
PYTHON_AWAY=()
python_back() {
    local path
    for path in "${PYTHON_AWAY[@]}"; do mv -T -- "$path.darban-away" "$path"; done
    PYTHON_AWAY=()
}
python_away() {
    # Every Python of the system is renamed, so nothing finds one by its name or its path. Ubuntu's command-not-found
    # goes with it: apt update runs that Python program when it is there, and a server without Python has none.
    local path
    for path in /usr/bin/python* /usr/local/bin/python* /usr/lib/cnf-update-db; do
        [[ -e $path || -L $path ]] || continue
        mv -T -- "$path" "$path.darban-away"
        PYTHON_AWAY+=("$path")
    done
    hash -r
    if command -v python3 || command -v python || /usr/bin/python3 -c '' 2>/dev/null; then echo 'FAIL: a Python can still be run.'; exit 1; fi
}
# It comes back however this ends.
trap python_back EXIT
without_python_failed() {
    # without_python_failed <what> [log]: says what failed and shows all the output of that step.
    echo "FAIL: without Python, $1"
    if [[ -s ${2:-} ]]; then cat "$2"; fi
    exit 1
}
without_python() {
    # After the setup of the server, which installs OpenVPN only: the tool itself, then what it does every day: a
    # client, a copy for the SSH user, a link that opens. The server has TCP only and the address 127.0.0.1, so a share
    # asks for no protocol and a link for no trusted certificate: the answers are the same as for the links above.
    local url home copy id log=$LOG/nopython
    bash setup/install.sh >"$log-install.log" 2>&1 || without_python_failed 'setup/install.sh failed.' "$log-install.log"
    darban status >"$log-status.log" 2>&1 || without_python_failed 'darban status reports a problem.' "$log-status.log"
    printf '1\nnopython\n0\n' | darban >"$log-client.log" 2>&1 || without_python_failed 'the menu failed while it made a client.' "$log-client.log"
    id=$(cn_of nopython) || without_python_failed 'the new client has no ID.' "$log-client.log"
    [[ -s /root/openvpn-clients/$id.ovpn ]] || without_python_failed 'no client was made.' "$log-client.log"
    if [[ -n ${SUDO_USER:-} && $SUDO_USER != root ]]; then
        home=$(getent passwd "$SUDO_USER" | cut -d: -f6) || without_python_failed "the home of $SUDO_USER was not found."
        copy=$home/$id.ovpn
        printf '5\nnopython\n2\n0\n' | darban >"$log-copy.log" 2>&1 || without_python_failed 'the menu failed while it made a copy.' "$log-copy.log"
        [[ -s $copy ]] || without_python_failed "$SUDO_USER got no copy of the profile." "$log-copy.log"
        [[ $(stat -c '%U %a' "$copy") == "$SUDO_USER 600" ]] || without_python_failed "the copy is not private to $SUDO_USER: $(stat -c '%U %a' "$copy")"
        cmp "$copy" "/root/openvpn-clients/$id.ovpn" || without_python_failed 'the copy is not the profile.'
        rm -f -- "$copy"
    else
        not_tested 'the copy for an SSH user without Python: this run has no SUDO_USER'
    fi
    printf '5\nnopython\n1\n1\n0\n' | darban >"$log-link.log" 2>&1 || without_python_failed 'the menu failed while it made a link.' "$log-link.log"
    url=$(grep -oE 'https://[^ ]+/l/[0-9a-f]{64}' "$log-link.log") || without_python_failed 'no link was made.' "$log-link.log"
    curl -ksSf --max-time 10 -o "$log-page.html" "$url" 2>"$log-curl.log" || without_python_failed 'the link does not open.' "$log-curl.log"
    grep 'Download profile' "$log-page.html" >/dev/null || without_python_failed 'the link opens another page.' "$log-page.html"
    if command -v python3 || [[ -e /usr/bin/python3 ]]; then without_python_failed 'a Python came back during the test, so it shows nothing.'; fi
    echo 'PASS: with no Python on the server: the setup, the install, darban status, a new client, the copy for the SSH user, and a link that opens.'
}
if (( USE_UFW )); then not_tested 'an install without Python here: ufw is on, and is a Python program itself (the other Ubuntu version tests it)'; fi
for t2_proto in tcp both; do
    t2_args=(--host 127.0.0.1 --yes --proto "$t2_proto" --tcp-port 4443)
    if [[ $t2_proto == both ]]; then t2_args+=(--port 1194); fi
    if (( USE_UFW )); then t2_args+=(--open-ufw); fi
    if [[ $t2_proto == tcp ]] && (( ! USE_UFW )); then python_away; fi
    bash setup/server-setup.sh "${t2_args[@]}" 2>&1 | tee "$LOG/t2-$t2_proto-setup.log"
    grep -qx setup_complete /etc/darban/.server-setup-started
    systemctl is-active --quiet "$UNIT"
    ss -H -ltn 'sport = :4443' | grep -q LISTEN
    if [[ $t2_proto == tcp ]]; then
        grep -qx 'port 4443' /etc/openvpn/server/server.conf && grep -qx 'proto tcp4-server' /etc/openvpn/server/server.conf
        if grep -q '^explicit-exit-notify' /etc/openvpn/server/server.conf; then echo 'FAIL: TCP only has explicit-exit-notify.'; exit 1; fi
        if ss -H -lun 'sport = :1194' | grep -q .; then echo 'FAIL: TCP only listens on UDP.'; exit 1; fi
    else
        grep -qx 'local \* 1194 udp' /etc/openvpn/server/server.conf && grep -qx 'local \* 4443 tcp' /etc/openvpn/server/server.conf
        ss -H -lun 'sport = :1194' | grep -q .
    fi
    if (( USE_UFW )); then
        ufw status | grep '^4443/tcp.*Darban-OVPN' >/dev/null
        grep -qx 'ufw_tcp_port 4443 tagged' /etc/darban/.server-setup-started
        if [[ $t2_proto == tcp ]] && ufw status | grep '^1194/udp' >/dev/null; then echo 'FAIL: TCP only opened UDP in ufw.'; exit 1; fi
        # A rule of the owner's on another TCP port is not the setup's to remove.
        ufw allow 18998/tcp comment owner-rule >/dev/null
    fi
    if (( ${#PYTHON_AWAY[@]} )); then without_python; python_back; hash -r; fi
    bash /usr/local/lib/darban/remove-server.sh --yes 2>&1 | tee "$LOG/t2-$t2_proto-remove.log"
    if systemctl is-active --quiet "$UNIT"; then echo "FAIL: OpenVPN still runs after the removal of the $t2_proto setup."; exit 1; fi
    if [[ -e /etc/openvpn/server/server.conf || -e /etc/darban || -e /var/lib/darban ]]; then echo "FAIL: the $t2_proto setup left its files."; exit 1; fi
    if (( USE_UFW )); then
        if ufw status | grep '^4443/tcp' >/dev/null; then echo "FAIL: the TCP ufw rule of the $t2_proto setup is still there."; exit 1; fi
        ufw status | grep '^18998/tcp' >/dev/null || { echo "FAIL: the owner's TCP ufw rule was removed."; exit 1; }
        ufw delete allow 18998/tcp >/dev/null
    fi
    echo "PASS: the setup with --proto $t2_proto works, and its removal takes the TCP rule it added and nothing else."
done
fi
if [[ $PART == all ]]; then echo 'All acceptance checks passed.'; else echo "All acceptance checks of part $PART passed."; fi
