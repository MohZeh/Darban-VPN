#!/usr/bin/env bash
# A measurement, for a disposable machine only: a server with two CAs in its ca file. It asserts nothing; it says who
# connects and what the server's log says. measure-two-cas.sh --i-know
set -uo pipefail
[[ ${1:-} == --i-know && $EUID == 0 ]] || exit 2
cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.."
. /etc/os-release
export DEBIAN_FRONTEND=noninteractive
UNIT=openvpn-server@server.service SRV=/etc/openvpn/server ONE=/root/pki TWO=/root/pki2 W=$(mktemp -d)
CONF=$SRV/server.conf CORE=/usr/local/lib/darban/darban-core TOOL=1
[[ $VERSION_ID != 22.04 ]] || TOOL=0
out() { local line; for line in "$@"; do printf '%s\n' "$line"; printf '%s\n' "$line" >>"${GITHUB_STEP_SUMMARY:-/dev/null}"; done; }
must() { "$@" >"$W/must.log" 2>&1 || { echo "SETUP FAILED: $*"; tail -n 40 "$W/must.log"; exit 1; }; }
rsa() { local pki=$1; shift; EASYRSA_PKI=$pki EASYRSA_BATCH=1 EASYRSA_ALGO=ec EASYRSA_CURVE=prime256v1 EASYRSA_CRL_DAYS=180 /usr/share/easy-rsa/easyrsa "$@" </dev/null; }

keep() { mkdir -p "$W/kept$1" && cp -- "$1/issued/$2.crt" "$1/private/$2.key" "$W/kept$1/" || { echo "SETUP FAILED: no files of $2"; exit 1; }; }
out "### Ubuntu $VERSION_ID"
if (( TOOL )); then
    must bash setup/server-setup.sh --yes --host 127.0.0.1 --port 1194
else
    must apt-get -y -q install openvpn easy-rsa
    must rsa "$ONE" init-pki
    EASYRSA_REQ_CN='First CA' must rsa "$ONE" build-ca nopass
    must rsa "$ONE" build-server-full server nopass
    must install -m 644 "$ONE/ca.crt" "$SRV/ca.crt"
    must install -m 644 "$ONE/issued/server.crt" "$SRV/server.crt"
    must install -m 600 "$ONE/private/server.key" "$SRV/server.key"
    must openvpn --genkey secret "$SRV/tls-crypt.key"
    cat >"$CONF" <<CONF
port 1194
proto udp4
dev tun
topology subnet
server 10.77.0.0 255.255.255.0
ca ca.crt
cert server.crt
key server.key
tls-crypt tls-crypt.key
crl-verify $SRV/crl.pem
dh none
data-ciphers AES-256-GCM:AES-128-GCM
keepalive 10 60
explicit-exit-notify 1
persist-key
persist-tun
user nobody
group nogroup
verb 3
CONF
fi
sed -i 's/^verb .*/verb 4/' "$CONF"
out "OpenVPN $(openvpn --version | awk 'NR == 1 {print $2}'), $(openssl version)"

must rsa "$TWO" init-pki
EASYRSA_REQ_CN='Second CA' must rsa "$TWO" build-ca nopass
must rsa "$TWO" build-client-full b-ok nopass
keep "$TWO" b-ok
must rsa "$TWO" build-client-full b-listed nopass
keep "$TWO" b-listed
must rsa "$TWO" revoke b-listed
must rsa "$TWO" gen-crl
must rsa "$ONE" build-client-full a-ok nopass
keep "$ONE" a-ok
must rsa "$ONE" build-client-full a-listed nopass
keep "$ONE" a-listed
must rsa "$ONE" revoke a-listed
must rsa "$ONE" gen-crl
cat "$ONE/ca.crt" "$TWO/ca.crt" >"$SRV/two-cas.crt"
chmod 644 "$SRV/two-cas.crt"
sed -i 's/^ca .*/ca two-cas.crt/' "$CONF"

crls() { cat "$@" >"$W/crl" && install -m 644 "$W/crl" "$SRV/crl.new" && mv -f "$SRV/crl.new" "$SRV/crl.pem"; }
held() { grep -c 'BEGIN X509 CRL' "$SRV/crl.pem"; }
restart() { systemctl restart "$UNIT"; sleep 2; systemctl is-active "$UNIT" >/dev/null || { out 'the server does not start'; journalctl -u "$UNIT" -n 30 --no-pager; }; }
profile() {
    # profile <pki> <name>: a client's file, always with the first CA, which made the server's certificate.
    printf 'client\ndev tun\nproto udp4\nremote 127.0.0.1 1194\nnobind\nremote-cert-tls server\nconnect-retry-max 1\nhand-window 10\nexplicit-exit-notify 1\n<ca>\n%s\n</ca>\n<cert>\n%s\n</cert>\n<key>\n%s\n</key>\n<tls-crypt>\n%s\n</tls-crypt>\n' \
        "$(cat "$ONE/ca.crt")" "$(openssl x509 -in "$W/kept$1/$2.crt")" "$(cat "$W/kept$1/$2.key")" "$(cat "$SRV/tls-crypt.key")"
}
up() {
    # up <file> <device>: 0 when the client connects in 12 seconds.
    local n
    : >"$W/$2.log"; : >"$W/$2.pid"
    openvpn --config "$1" --route-nopull --dev "$2" --daemon --writepid "$W/$2.pid" --log "$W/$2.log" --verb 3
    for n in $(seq 1 24); do
        if grep -q 'Initialization Sequence Completed' "$W/$2.log" 2>/dev/null; then return 0; fi
        if grep -q 'AUTH_FAILED\|process exiting' "$W/$2.log" 2>/dev/null; then return 1; fi
        sleep 0.5
    done
    return 1
}
down() { local n; [[ -s $W/$1.pid ]] || return 0; kill "$(cat "$W/$1.pid")" 2>/dev/null; for n in $(seq 1 60); do kill -0 "$(cat "$W/$1.pid")" 2>/dev/null || break; sleep 0.1; done; sleep 0.5; }
try() {
    # try <what> <pki> <name>
    local since said
    profile "$2" "$3" >"$W/c.ovpn"
    sleep 1; since=$(date +%s)
    if up "$W/c.ovpn" tun9; then said=CONNECTED; else said='not connected'; fi
    sleep 1; down tun9
    out "- $1: **$said**"
    journalctl -u "$UNIT" --since "@$since" --no-pager -o cat | grep -E 'VERIFY|CRL|certificate revoked|client-connect|Peer Connection Initiated|MULTI: Learn' | sed -E 's/^[0-9-]+ [0-9:]+ //' | sort -u | head -n 8 | while IFS= read -r line; do out "    - \`$line\`"; done
}
four() {
    restart
    out "" "**$1** (CRLs in the file: $(held))"
    try 'first CA, valid' "$ONE" a-ok
    try 'first CA, on its CRL' "$ONE" a-listed
    try 'second CA, valid' "$TWO" b-ok
    try 'second CA, on the CRL of the second CA' "$TWO" b-listed
}
crls "$ONE/crl.pem"; four 'The CRL of the first CA only'
crls "$ONE/crl.pem" "$TWO/crl.pem"; four 'Both CRLs, the first first'
crls "$TWO/crl.pem" "$ONE/crl.pem"; four 'Both CRLs, the second first'
(( TOOL )) || exit 0

# ---------- what the tool does with such a server ----------
out '' "**The tool, Ubuntu $VERSION_ID**"
bash setup/install.sh >"$W/i1.log" 2>&1; out "- install with the second CRL first: status $?: \`$(tail -n 2 "$W/i1.log" | paste -sd ' ')\`"
crls "$ONE/crl.pem" "$TWO/crl.pem"; restart
bash setup/install.sh >"$W/i2.log" 2>&1; out "- install with the first CRL first: status $?; CRLs in the file after it: $(held)"
tail -n 25 "$W/i2.log"
darban list >"$W/list.log" 2>&1 || true
grep -c 'client-connect' "$CONF" || darban enable-events
sed -i 's/^verb .*/verb 4/' "$CONF"; restart
darban status >"$W/status.log" 2>&1; out "- darban status: exit $?"
cat "$W/status.log"
grep -i ' CA\|CRL\|blocklist' "$W/status.log" | while IFS= read -r line; do out "    - \`$line\`"; done
echo '--- list'; darban list
crls "$ONE/crl.pem" "$TWO/crl.pem"
out "- CRLs in the file before a renewal: $(held)"
try 'second CA, on the CRL of the second CA, before it' "$TWO" b-listed
darban-crl-maintain --auto; out "- after darban-crl-maintain --auto (not due): $(held)"
darban-crl-maintain --renew 2>&1 | tee "$W/renew.log" | tail -n 6; out "- after darban-crl-maintain --renew: $(held)"
out "    - \`$(tail -n 1 "$W/renew.log")\`"
try 'the same client after it' "$TWO" b-listed
crls "$ONE/crl.pem" "$TWO/crl.pem"

field() { python3 -c 'import json, sys; print(next(r["fields"][sys.argv[2]] for r in json.load(sys.stdin)["records"] if r["kind"] == sys.argv[1]))' "$1" "$2"; }
user=$(darban user create twin --json | tee "$W/user.json" | field user id)
cn=$(darban profile add "$user" --json | tee "$W/profile.json" | field client name)
[[ -n $cn ]] || { cat "$W/user.json" "$W/profile.json"; exit 1; }
out "- after creating a user with a profile, CRLs in the file: $(held)"
must rsa "$TWO" build-client-full "$cn" nopass
keep "$TWO" "$cn"; keep "$ONE" "$cn"
get() { "$CORE" users get --dir /var/lib/darban/users --identity /var/lib/darban/identity.json --id "$user" | grep -E '^(usage|user|days)' | tr '\t' ' ' | paste -sd ';'; }
seen() { grep -E '^(last_seen|last_connect|session_)' "/var/lib/darban/clients/$cn" 2>/dev/null | paste -sd ' '; }
check() { sleep 4; systemctl start darban-sweep.service; sleep 1; }
darban user set-volume "$user" 1000000000
out '' '**A certificate of the second CA with the name of a profile of the first**'
check; out "- before: \`$(get)\` \`$(seen)\`"
try 'second CA, the profile active' "$TWO" "$cn"
check; out "- after it: \`$(get)\` \`$(seen)\`"
try 'first CA, the profile itself' "$ONE" "$cn"
check; out "- after it: \`$(get)\`"
profile "$ONE" "$cn" >"$W/own.ovpn"; profile "$TWO" "$cn" >"$W/other.ovpn"
up "$W/own.ovpn" tun9 && echo own up; up "$W/other.ovpn" tun8 && echo other up; sleep 2; tail -n 4 "$W/tun9.log" "$W/tun8.log"
cat >"$W/sessions.py" <<'PY'
import socket, sys, time
s = socket.socket(socket.AF_UNIX)
s.connect("/run/openvpn-server/darban.sock")
s.sendall(b"status 2\nquit\n")
s.settimeout(5)
data = b""
while True:
    part = s.recv(65536)
    if not part:
        break
    data += part
lines = [line for line in data.decode().splitlines() if line.startswith("CLIENT_LIST")]
print(sum(sys.argv[1] in line for line in lines), "of", len(lines))
PY
out "- both at once: sessions of the name on the server: $(python3 "$W/sessions.py" "$cn")"
down tun8; down tun9
darban user suspend "$user"; cat "$SRV/darban-denied"
try 'second CA, the user suspended' "$TWO" "$cn"
darban user resume "$user"; check
try 'second CA, the user resumed' "$TWO" "$cn"
darban user set-volume "$user" 1; check; out "- volume of 1 byte: \`$(get)\`"
try 'second CA, the volume used up' "$TWO" "$cn"
darban user set-volume "$user" 0; check
darban profile revoke "$cn" --yes; out "- the profile revoked: status $?; CRLs in the file: $(held)"
check; cat "$SRV/darban-denied"
try 'first CA, the profile revoked' "$ONE" "$cn"
try 'second CA, the profile of the first revoked' "$TWO" "$cn"
try 'second CA, on the CRL of the second CA, after that revocation' "$TWO" b-listed
darban list --json | head -c 3000
darban status >"$W/status2.log" 2>&1; out "- darban status at the end: exit $?"; grep -i ' CA\|CRL\|blocklist\|refuse' "$W/status2.log"
exit 0
