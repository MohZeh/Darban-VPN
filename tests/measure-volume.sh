#!/usr/bin/env bash
# Facts and times for the design of the volume limit. Sourced by tests/scale-ci.sh on the branch measure/volume-facts only.
CORE=/usr/local/lib/darban/darban-core
MEASURE=${MEASURE_BIN:?}
M=$(mktemp -d /tmp/dvm.XXXXXX); chmod 755 "$M"
note() { printf 'FACT: %s\n' "$*"; printf -- '- %s\n' "$*" >>"${GITHUB_STEP_SUMMARY:-/dev/null}"; }
ms() { awk -v a="$1" 'BEGIN {printf "%.1f", a / 1000}'; }
LOGD=/var/lib/darban/events
set +eEu; trap - ERR
systemctl stop darban-sweep.timer darban-events.path; sleep 2

# ---------- D: real OpenVPN ----------
modprobe ovpn 2>/dev/null && note "the ovpn module is in this kernel $(uname -r)" || note "no ovpn module in this kernel $(uname -r), so no DCO here"
mkdir -p "$M/pki" "$M/env"; chmod 1777 "$M/env"
cd "$M/pki"
cat >x.cnf <<'E2'
[req]
distinguished_name = dn
[dn]
[ca]
basicConstraints = critical,CA:TRUE
keyUsage = critical,keyCertSign,cRLSign
subjectKeyIdentifier = hash
[server]
basicConstraints = CA:FALSE
keyUsage = digitalSignature
extendedKeyUsage = serverAuth
[client]
basicConstraints = CA:FALSE
keyUsage = digitalSignature
extendedKeyUsage = clientAuth
E2
openssl req -x509 -config x.cnf -extensions ca -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes -keyout ca.key -out ca.crt -days 3 -subj /CN=dvm-ca 2>/dev/null
for n in server c1 c2; do k=client; [[ $n == server ]] && k=server
    openssl req -new -config x.cnf -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes -keyout $n.key -out $n.csr -subj "/CN=$n" 2>/dev/null
    openssl x509 -req -in $n.csr -CA ca.crt -CAkey ca.key -set_serial "0x$(openssl rand -hex 8)" -days 3 -extfile x.cnf -extensions $k -out $n.crt 2>/dev/null; done
cd - >/dev/null
for i in 1 2 3; do ip netns add "dvm$i"; ip link add "dva$i" type veth peer name "dvb$i"; ip link set "dvb$i" netns "dvm$i"; ip addr add "198.18.5$i.1/24" dev "dva$i"; ip link set "dva$i" up
    ip netns exec "dvm$i" ip link set lo up; ip netns exec "dvm$i" ip addr add "198.18.5$i.2/24" dev "dvb$i"; ip netns exec "dvm$i" ip link set "dvb$i" up; done
ip netns exec dvm3 ip route add default via 198.18.53.1
iptables -I FORWARD -j ACCEPT 2>/dev/null || true
head -c 300000000 /dev/zero >"$M/big"; ip netns exec dvm3 python3 -m http.server -d "$M" 8099 >/dev/null 2>&1 & 
cat >"$M/hook.sh" <<E3
#!/bin/bash
read -r up _ </proc/uptime
f=$M/env/\$up-\$\$
env | grep -E '^(script_type|common_name|trusted_ip|trusted_port|ifconfig_pool_remote_ip|bytes_received|bytes_sent|time_unix|time_duration)=' | sort >\$f.t; mv \$f.t \$f.env
exit 0
E3
chmod 755 "$M/hook.sh"
cat >"$M/srv.conf" <<E4
local 0.0.0.0 11950 udp
local 0.0.0.0 11950 tcp
dev mv0
dev-type tun
topology subnet
server 10.77.0.0 255.255.255.0
ca $M/pki/ca.crt
cert $M/pki/server.crt
key $M/pki/server.key
dh none
data-ciphers AES-256-GCM
keepalive 10 60
persist-key
persist-tun
user nobody
group nogroup
script-security 2
client-connect $M/hook.sh
client-disconnect $M/hook.sh
management $M/m.sock unix
verb 3
E4
cl() { cat >"$M/$1.conf" <<E5
client
dev tun
nobind
proto $3
remote 198.18.5$2.1 11950
ca $M/pki/ca.crt
cert $M/pki/$1.crt
key $M/pki/$1.key
remote-cert-tls server
data-ciphers AES-256-GCM
route-nopull
route 198.18.53.0 255.255.255.0
explicit-exit-notify 1
verb 3
E5
if [[ $3 != udp4 ]]; then sed -i /explicit-exit/d "$M/$1.conf"; fi; }
cl c1 1 udp4; cl c2 2 tcp4
up() { ip netns exec "dvm$2" openvpn --config "$M/$1.conf" --daemon --writepid "$M/$1$3.pid" --log "$M/$1$3.log"; for i in $(seq 60); do grep -q 'Initialization Sequence Completed' "$M/$1$3.log" 2>/dev/null && return 0; sleep 0.25; done; tail -n 20 "$M/$1$3.log"; return 1; }
srv() { openvpn --config "$M/srv.conf" --daemon --writepid "$M/srv.pid" --log-append "$M/srv.log"; for i in $(seq 60); do [[ -S $M/m.sock ]] && return 0; sleep 0.25; done; tail "$M/srv.log"; return 1; }
st() { "$CORE" mgmt status --conf "$M/srv.conf" --timeout 3 | awk -F '\t' '$1 == "CLIENT_LIST" {print $2, "addr=" $4, "rx=" $6, "tx=" $7, "since=" $9, "cid=" $11, "real=" $3}'; }
events() { for f in $(ls "$M/env"/*.env 2>/dev/null | sort -V); do printf 'EVENT: %s ' "$(basename "$f" .env)"; tr '\n' ' ' <"$f"; echo; done; rm -f "$M/env"/*.env; }
get() { ip netns exec "dvm$1" curl -s -o /dev/null --max-time "$2" -w '%{size_download}' http://198.18.53.2:8099/big || true; }
srv; grep -aiE 'dco|device' "$M/srv.log" | head -5
# As the event's path unit would: status asked as soon as the hook has written.
( for i in $(seq 400); do if compgen -G "$M/env/*.env" >/dev/null; then st | sed 's/^/AT-EVENT: /'; break; fi; sleep 0.01; done ) & w=$!
up c1 1; wait $w; echo '== status after c1'; st
up c2 2; echo '== status after c2'; st; events
echo '== downloads without a quota'; get 1 4; echo; get 2 4; echo; echo '== status'; st
echo '== a second connection of c1 while the first is open'
sleep 1; up c1 1 again; sleep 1; echo '== status'; st; events
kill "$(cat "$M/c1.pid")" 2>/dev/null; sleep 1
echo '== clean end of c2'; st; kill "$(cat "$M/c2.pid")"; sleep 2; events; echo '== status'; st
echo '== c1 vanishes, and connects again at once'; get 1 2; echo; st; kill -9 "$(cat "$M/c1again.pid")"; up c1 1 third; sleep 1; st; events
echo '== the server restarts'; up c2 2 b; get 1 2; echo; st; kill -USR1 "$(cat "$M/srv.pid")"; sleep 15; events; st
echo '== the server stops'; kill "$(cat "$M/srv.pid")"; sleep 3; events; rm -f "$M/m.sock"; srv; sleep 20; st; events
echo '== the quota: 60 MB for both together'
a=$(st | awk '{sub(/addr=/, "", $2); print $2}'); echo "addresses: $a"
quota() { printf 'table ip dvm\ndelete table ip dvm\ntable ip dvm {\n quota u1 { over %s bytes }\n map who { type ipv4_addr : quota; elements = { %s } }\n chain up { type filter hook prerouting priority filter; policy accept; iifname "mv0" quota name ip saddr map @who drop; }\n chain down { type filter hook postrouting priority filter; policy accept; oifname "mv0" quota name ip daddr map @who drop; }\n}\n' "$1" "$(for x in $a; do printf '%s : "u1", ' "$x"; done)"; }
st; quota 60000000 | nft -f -
get 1 6 >"$M/g1" & get 2 6 >"$M/g2"; wait $! || true
echo "got c1=$(cat "$M/g1") c2=$(cat "$M/g2") together=$(( $(cat "$M/g1") + $(cat "$M/g2") ))"; st; nft list table ip dvm
echo '== replaced every 20 ms during a download: does the stream go on'
quota 100000000000 >"$M/q"; ( for i in $(seq 100); do nft -f "$M/q"; sleep 0.02; done ) & get 1 5; echo; wait $! || true
echo '== traffic to the server itself, over and under the quota'
quota 1000 | nft -f -; ip netns exec dvm1 ping -c 5 -i 0.2 -s 1000 -W 1 10.77.0.1 | tail -2; nft list table ip dvm | grep quota
for p in "$M"/*.pid; do kill "$(cat "$p")" 2>/dev/null || true; done; nft delete table ip dvm || true
ip -d link show dev mv0 2>/dev/null | head -3 || true
for i in 1 2 3; do ip netns del "dvm$i"; done
