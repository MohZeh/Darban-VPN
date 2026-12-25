#!/usr/bin/env bash
# Facts and times for the design of the volume limit. Sourced by tests/scale-ci.sh on the branch measure/volume-facts only.
CORE=/usr/local/lib/darban/darban-core
MEASURE=${MEASURE_BIN:?}
M=$(mktemp -d /tmp/dvm.XXXXXX); chmod 755 "$M"
note() { printf 'FACT: %s\n' "$*"; printf -- '- %s\n' "$*" >>"${GITHUB_STEP_SUMMARY:-/dev/null}"; }
ms() { awk -v a="$1" 'BEGIN {printf "%.1f", a / 1000}'; }
LOGD=/var/lib/darban/events
systemctl stop darban-sweep.timer darban-events.path; sleep 2

# ---------- A: event_apply ----------
stage_nolog() { rm -rf "$M/nolog"; mkdir -p "$M/nolog/lib/modules"; cp lib/common.sh lib/ui.sh "$M/nolog/lib/"
    (cd lib/darban && find . -name '*.sh' | cpio -pdm "$M/nolog/lib/modules" 2>/dev/null)
    sed "s#^source /usr/local/lib/darban/#source $M/nolog/lib/#" bin/darban >"$M/nolog/darban"
    sed -i 's#^eventlog_add() {#eventlog_add() { return 0#; ' "$M/nolog/lib/modules/events.sh"
    sed -i 's#^eventlog_add() { return 0$#eventlog_add() { return 0;#' "$M/nolog/lib/modules/events.sh"; bash -n "$M/nolog/lib/modules/events.sh"; }
worker() { # worker <what> <command>
    local s t r best=999999999
    for r in 1 2 3; do write_events 1; s=$(now_us); bash -c "$2" >"$M/worker.log" 2>&1 || { cat "$M/worker.log"; return 1; }; t=$(( $(now_us) - s )); (( t < best )) && best=$t; queue_empty || return 1; done
    note "$1: $(ms "$best") ms for $CONNECTED events, $(ms $(( best / CONNECTED ))) ms each (best of 3)"
}
stage_nolog
s=$(now_us); for i in $(seq 50); do "$CORE" version >/dev/null 2>&1 || true; done; note "starting darban-core and nothing else: $(ms $(( ($(now_us) - s) / 50 ))) ms"
for fill in 0 28000; do
    mkdir -p "$LOGD"; rm -f "$LOGD"/events*.jsonl; [[ $fill == 0 ]] || "$MEASURE" log-fill "$LOGD" "$fill"
    size=$(stat -c %s "$LOGD/events.jsonl" 2>/dev/null || echo 0)
    s=$(now_us); for i in $(seq 20); do "$CORE" eventlog append --dir "$LOGD" --kind connected --profile scale-0001 --users /var/lib/darban/users; done
    note "eventlog append, log of $size bytes: $(ms $(( ($(now_us) - s) / 20 ))) ms a call"
    worker "darban events, log of $size bytes" 'darban events'
    "$MEASURE" log-many "$M/log$fill" 253 || true
    "$MEASURE" log-many "$LOGD" 253
done
rm -f "$LOGD"/events*.jsonl
worker 'darban events without the write to the log of events' "bash $M/nolog/darban events"
boot=$(cat /proc/sys/kernel/random/boot_id)
rows=$(head -n "$CONNECTED" "$SHARED/connections" | while read -r n c; do echo "connect $n $boot 100 $(now_us) 198.51.100.7 $c - - - - -"; done)
for i in 1 2 3; do s=$(now_us); "$CORE" ledger events --dir "$LEDGER" <<<"$rows" >/dev/null || true; note "ledger events, $CONNECTED rows in one call: $(ms $(( $(now_us) - s ))) ms"; done
write_events 1
PS4='+ ${EPOCHREALTIME} ${FUNCNAME[0]:-main} ' bash -x /usr/local/sbin/darban events >/dev/null 2>"$M/ev.trace" || true
profile events 'darban events, traced' "$M/ev.trace"

# ---------- B: the store, the users, the check ----------
"$MEASURE" store /var/lib/darban/measure-usage; rm -rf /var/lib/darban/measure-usage
for i in 1 2 3; do s=$(now_us); "$CORE" users denied --dir /var/lib/darban/users --identity /var/lib/darban/identity.json >/dev/null 2>"$M/denied.err" || cat "$M/denied.err"; note "users denied, $CLIENTS users: $(ms $(( $(now_us) - s ))) ms"; done
for i in 1 2 3; do s=$(now_us); darban sweep >/dev/null 2>&1 || true; note "darban sweep as it is, $CLIENTS users: $(ms $(( $(now_us) - s ))) ms"; done

# ---------- C: nft ----------
table() { # table <users> <addresses> <bytes left> <device>
    printf 'table ip dvm\ndelete table ip dvm\ntable ip dvm {\n'
    awk -v n="$1" -v b="$3" 'BEGIN {for (i = 1; i <= n; i++) printf " quota u%032x { over %d bytes }\n", i, b}'
    printf ' map who { type ipv4_addr : quota; elements = { '
    awk -v n="$2" -v u="$1" 'BEGIN {for (i = 1; i <= n; i++) printf "%s10.77.0.%d : \"u%032x\"", (i > 1 ? ", " : ""), i + 1, (i - 1) % u + 1}'
    printf ' } }\n chain up { type filter hook prerouting priority filter; policy accept; iifname "%s" quota name ip saddr map @who drop; }\n' "$4"
    printf ' chain down { type filter hook postrouting priority filter; policy accept; oifname "%s" quota name ip daddr map @who drop; }\n}\n' "$4"
}
table 253 253 1000000000 mv0 >"$M/t253"
if nft -f "$M/t253"; then
    for i in 1 2 3; do s=$(now_us); for k in $(seq 10); do nft -f "$M/t253"; done; note "nft: replacing a table of 253 quotas and 253 addresses: $(ms $(( ($(now_us) - s) / 10 ))) ms"; done
    s=$(now_us); nft delete table ip dvm; note "nft: deleting it: $(ms $(( $(now_us) - s ))) ms"
else note 'nft REFUSED the table'; fi
table 1 1 1 mv0 | sed 's/over 1 bytes/over 0 bytes/' >"$M/t0"; if nft -c -f "$M/t0"; then note 'nft takes a quota over 0 bytes'; else note 'nft refuses a quota over 0 bytes'; fi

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
