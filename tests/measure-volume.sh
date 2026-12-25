#!/usr/bin/env bash
# Which bytes the end of a session has, with DCO and without. Sourced by tests/scale-ci.sh on the branch measure/end-bytes only.
CORE=/usr/local/lib/darban/darban-core
M=$(mktemp -d /tmp/dvm.XXXXXX); chmod 755 "$M"
set +eEu; trap - ERR
systemctl stop darban-sweep.timer darban-events.path; sleep 1
modprobe ovpn 2>/dev/null; openvpn --version | head -1; uname -r
systemctl cat openvpn-server@server.service | grep ExecStart
mkdir -p "$M/pki" "$M/env" "$M/www"; chmod 1777 "$M/env"
cd "$M/pki" || exit 1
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
for n in server c1; do k=client; [[ $n == server ]] && k=server
    openssl req -new -config x.cnf -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes -keyout $n.key -out $n.csr -subj "/CN=$n" 2>/dev/null
    openssl x509 -req -in $n.csr -CA ca.crt -CAkey ca.key -set_serial "0x$(openssl rand -hex 8)" -days 3 -extfile x.cnf -extensions $k -out $n.crt 2>/dev/null; done
cd - >/dev/null || exit 1
for i in 1 3; do ip netns add "dvm$i"; ip link add "dva$i" type veth peer name "dvb$i"; ip link set "dvb$i" netns "dvm$i"; ip addr add "198.18.5$i.1/24" dev "dva$i"; ip link set "dva$i" up
    ip netns exec "dvm$i" ip link set lo up; ip netns exec "dvm$i" ip addr add "198.18.5$i.2/24" dev "dvb$i"; ip netns exec "dvm$i" ip link set "dvb$i" up; done
ip netns exec dvm3 ip route add default via 198.18.53.1
sysctl -qw net.ipv4.ip_forward=1; iptables -I FORWARD -j ACCEPT 2>/dev/null
head -c 2000000 /dev/zero >"$M/www/f"; ip netns exec dvm3 python3 -m http.server -d "$M/www" 8099 >/dev/null 2>&1 & web=$!
cat >"$M/hook.sh" <<E3
#!/bin/bash
read -r up _ </proc/uptime
f=$M/env/\$up-\$\$
printf '%s rx=%s tx=%s after=%s\n' "\$script_type" "\$bytes_received" "\$bytes_sent" "\$time_duration" >\$f.t; mv \$f.t \$f.env
exit 0
E3
chmod 755 "$M/hook.sh"
srv() { # <extra line> <status interval or ->
    { printf 'local 0.0.0.0 11950 udp\nlocal 0.0.0.0 11950 tcp\ndev mv0\ndev-type tun\ntopology subnet\nserver 10.77.0.0 255.255.255.0\nca %s/pki/ca.crt\ncert %s/pki/server.crt\nkey %s/pki/server.key\ndh none\ndata-ciphers AES-256-GCM\nkeepalive 2 6\npersist-key\npersist-tun\nuser nobody\ngroup nogroup\nscript-security 2\nclient-connect %s/hook.sh\nclient-disconnect %s/hook.sh\nmanagement %s/m.sock unix\nverb 3\n' "$M" "$M" "$M" "$M" "$M" "$M"
      [[ $1 == dco ]] || echo disable-dco
      [[ $2 == - ]] || echo "status $M/status.log $2"; } >"$M/srv.conf"
    rm -f "$M/m.sock" "$M/srv.log" "$M"/env/*
    openvpn --config "$M/srv.conf" --daemon --writepid "$M/srv.pid" --log "$M/srv.log"
    for _ in $(seq 60); do grep -q 'Initialization Sequence Completed' "$M/srv.log" 2>/dev/null && [[ -S $M/m.sock ]] && return 0; sleep 0.1; done; tail "$M/srv.log"; return 1; }
cl() { # <proto>
    printf 'client\ndev tun\nnobind\nproto %s4\nremote 198.18.51.1 11950\nca %s/pki/ca.crt\ncert %s/pki/c1.crt\nkey %s/pki/c1.key\nremote-cert-tls server\ndata-ciphers AES-256-GCM\nroute-nopull\nroute 198.18.53.0 255.255.255.0\nverb 3\n' "$1" "$M" "$M" "$M" >"$M/c1.conf"
    if [[ $1 == udp ]]; then echo 'explicit-exit-notify 1' >>"$M/c1.conf"; fi
    rm -f "$M/c1$2.log"
    ip netns exec dvm1 openvpn --config "$M/c1.conf" --daemon --writepid "$M/c1$2.pid" --log "$M/c1$2.log"
    for _ in $(seq 60); do grep -q 'Initialization Sequence Completed' "$M/c1$2.log" 2>/dev/null && return 0; sleep 0.1; done; tail -n 20 "$M/c1$2.log"; return 1; }
st() { "$CORE" mgmt status --conf "$M/srv.conf" --timeout 3 | awk -F '\t' '$1 == "CLIENT_LIST" {print $6 + $7}'; }
get() { ip netns exec dvm1 curl -s -o /dev/null --max-time 5 -w '%{size_download}' http://198.18.53.2:8099/f; }
tun() { echo $(( $(cat /sys/class/net/mv0/statistics/rx_bytes) + $(cat /sys/class/net/mv0/statistics/tx_bytes) )); }
wire() { echo $(( $(cat /sys/class/net/dva1/statistics/rx_bytes) + $(cat /sys/class/net/dva1/statistics/tx_bytes) )); }
# Nothing of a case may be left for the next: a client killed at once leaves its DCO interface, and the route on it.
clean() {
    local p d
    for p in $(ip netns pids dvm1); do kill -9 "$p" 2>/dev/null; done
    p=$(cat "$M/srv.pid" 2>/dev/null) && [[ -n $p ]] && kill "$p" 2>/dev/null
    for _ in $(seq 50); do [[ -z $(ip netns pids dvm1) ]] && ! kill -0 "${p:-0}" 2>/dev/null && break; sleep 0.1; done
    for d in $(ip -n dvm1 -o link show | awk -F ': ' '{print $2}' | grep '^tun'); do ip -n dvm1 link del "$d"; done
    ip link del mv0 2>/dev/null; rm -f "$M"/*.pid
}
row() { printf 'ENDS\t%s\n' "$*"; }
row "mode proto status-line asked-between end | event-total wire tun downloaded seconds"
one() { # <mode> <proto> <interval> <asked> <end>
    local g1='' g2='' w='' early='' t='' e='' s='' at line sum n=0
    srv "$1" "$3" || { row "$* | no server"; return; }
    if [[ $1 == dco ]] && grep -qi 'disabling data channel offload' "$M/srv.log"; then row "$* | no DCO"; fi
    cl "$2" '' || { row "$* | no client"; clean; return; }
    sleep 0.3; w=$(wire); g1=$(get)
    if [[ $4 == yes ]]; then sleep 0.3; s=$(st); fi
    g2=$(get); sleep 0.3; w=$(( $(wire) - w )); t=$(tun); grep -qs client-disconnect "$M"/env/*.env && early=" ENDED BEFORE"; at=$(date +%s%N)
    case $5 in
        clean) kill "$(cat "$M/c1.pid")" ;;
        vanish) kill -9 "$(cat "$M/c1.pid")" ;;
        kill) python3 - "$M/m.sock" <<'PY'
import socket, sys, time
s = socket.socket(socket.AF_UNIX); s.connect(sys.argv[1]); time.sleep(0.2); s.sendall(b"client-kill 0\n"); time.sleep(0.2); print(s.recv(4096).decode().split("\r\n")[-2])
PY
            ;;
        replace) cl "$2" b ;;
        restart) kill -USR1 "$(cat "$M/srv.pid")" ;;
        stop) kill "$(cat "$M/srv.pid")" ;;
    esac
    while (( n++ < 250 )); do e=$(cat "$M"/env/*.env 2>/dev/null | grep client-disconnect | head -1); [[ -n $e ]] && break; sleep 0.1; done
    line=$(( ($(date +%s%N) - at) / 100000000 ))
    sum=$(awk '{gsub(/[a-z_]+=/, ""); print $2 + $3}' <<<"$e")
    row "$1 $2 $3 $4 $5 | ${sum:-none} $w $t $(( g1 + g2 )) $((line / 10)).$((line % 10))${s:+ (asked: $s)}$early"
    clean
}

# ---------- the same traffic, by OpenVPN and by nftables ----------
count_nft() { nft -j list table ip dvmc | python3 -c 'import json,sys
n=0
def walk(x):
    global n
    if isinstance(x, dict):
        if "counter" in x and isinstance(x["counter"], dict): n += x["counter"].get("bytes", 0)
        else: [walk(v) for v in x.values()]
    elif isinstance(x, list): [walk(v) for v in x]
for o in json.load(sys.stdin)["nftables"]:
    if "set" in o: walk(o["set"].get("elem", []))
print(n)'; }
table() { nft -f - <<'N1'
table ip dvmc
delete table ip dvmc
table ip dvmc {
 set up { type ipv4_addr; size 1024; flags dynamic; counter; }
 set down { type ipv4_addr; size 1024; flags dynamic; counter; }
 chain u { type filter hook prerouting priority filter; policy accept; iifname "mv0" update @up { ip saddr }; }
 chain d { type filter hook postrouting priority filter; policy accept; oifname "mv0" update @down { ip daddr }; }
}
N1
}
row "nft: mode proto what | openvpn nft"
for mode in dco nodco; do for proto in udp tcp; do
    srv $mode - && table && cl $proto '' && sleep 0.3
    b=$(st); a=$(count_nft); g=$(get); g=$g+$(get); sleep 0.5; row "nft: $mode $proto downloads $g | $(( $(st) - b )) $(( $(count_nft) - a ))"
    b=$(st); a=$(count_nft); ip netns exec dvm1 ping -q -c 500 -i 0.005 -s 100 10.77.0.1 | tail -2 | head -1; sleep 0.5; row "nft: $mode $proto 500-small-pings | $(( $(st) - b )) $(( $(count_nft) - a ))"
    # The end by itself: what nftables still holds once the session is gone.
    b=$(st); a=$(count_nft); g=$(get); kill "$(cat "$M/c1.pid")"
    for _ in $(seq 100); do e=$(cat "$M"/env/*.env 2>/dev/null | grep client-disconnect | head -1); [[ -n $e ]] && break; sleep 0.1; done
    row "nft: $mode $proto a-download-of-$g-and-the-end | $(( $(awk '{gsub(/[a-z_]+=/, ""); print $2 + $3}' <<<"$e") - b )) $(( $(count_nft) - a ))"
    clean
done; done
nft delete table ip dvmc
# ---------- what the counting costs the traffic ----------
head -c 400000000 /dev/zero >"$M/www/big"
row "speed: mode proto table | MB/s of five downloads of 400 MB, in turn without and with the counters"
for mode in dco nodco; do for proto in udp tcp; do
    srv $mode - && cl $proto '' && sleep 0.3; off=''; on=''; coff=''; con=''
    busy() { awk '/^cpu / {print $2 + $3 + $4 + $7 + $8 + $9}' /proc/stat; }
    big() { ip netns exec dvm1 curl -s -o /dev/null --max-time 60 -w '%{speed_download} %{size_download}' http://198.18.53.2:8099/big | awk '{printf "%d%s ", $1 / 1000000, ($2 == 400000000 ? "" : "(SHORT)")}'; }
    big >/dev/null
    for _ in 1 2 3 4 5; do
        nft delete table ip dvmc 2>/dev/null; c=$(busy); off+=$(big); coff+="$(( $(busy) - c )) "
        table; c=$(busy); on+=$(big); con+="$(( $(busy) - c )) "
    done
    row "speed: $mode $proto without | $off cpu-ticks $coff"; row "speed: $mode $proto with | $on cpu-ticks $con"
    nft delete table ip dvmc; clean
done; done

# ---------- what reading the numbers more often costs ----------
ticks() { awk '{print $14 + $15}' "/proc/$(cat "$M/srv.pid")/stat"; }
row "cost: status-line sessions | cpu-ms-of-openvpn in 30 s"
for every in 60 1; do
    srv dco $every || continue
    kill "$(cat "$M/srv.pid")"; sleep 1; echo duplicate-cn >>"$M/srv.conf"; sed -i 's/^keepalive .*/keepalive 10 60/' "$M/srv.conf"; rm -f "$M/m.sock" "$M/srv.log"
    openvpn --config "$M/srv.conf" --daemon --writepid "$M/srv.pid" --log "$M/srv.log"; sleep 1
    cl udp '' ; sed -i 's/^verb 3/verb 1/' "$M/c1.conf"
    for i in $(seq 199); do ip netns exec dvm1 openvpn --config "$M/c1.conf" --daemon --log /dev/null; sleep 0.05; done
    for _ in $(seq 60); do n=$("$CORE" mgmt status --conf "$M/srv.conf" --timeout 3 | grep -c '^CLIENT_LIST'); (( n >= 200 )) && break; sleep 1; done
    sleep 5; a=$(ticks); sleep 30; row "cost: $every $n | $(( ($(ticks) - a) * 1000 / $(getconf CLK_TCK) ))"
    clean
done

# ---------- the line in server.conf, with the unit's own --status ----------
conf=/etc/openvpn/server/server.conf; f=/run/openvpn-server/status-server.log
seen() { local i last='' now='' n=0; for i in $(seq 50); do now=$(stat -c %Y.%y "$f"); [[ $now == "$last" ]] || (( n++ )); last=$now; sleep 0.1; done; echo "$n"; }
ls -l "$f"; row "unit: as it is | written $(seen) time(s) in 5 s"
cp -p "$conf" "$M/conf"; echo "status $f 1" >>"$conf"; systemctl restart openvpn-server@server.service; sleep 3
row "unit: with the line | $(systemctl is-active openvpn-server@server.service), written $(seen) time(s) in 5 s"; ls -l "$f"; head -3 "$f"
cp -p "$M/conf" "$conf"; systemctl restart openvpn-server@server.service
kill $web 2>/dev/null; for i in 1 3; do ip netns del "dvm$i"; done
