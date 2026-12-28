#!/usr/bin/env bash
# The way from the releases before this code to this code and back, on a disposable machine such as a CI runner.
# First, short, v1.0.0-rc.10, which had no connection events: the update turns them on. Then runs of darban during
# updates. Then, whole, v1.0.1, the release most servers have: the update with a client connected and a link open, the
# way back refused by the data format and then taken, what v1.0.1 does with what this code wrote, its own uninstall, and
# this code installed again. Last, the server is removed and set up by this code, with a user of its own for OpenVPN, which
# is nobody until then. A client connects after every step. Ends with this code installed, with a server.
#   upgrade-ci.sh --i-know
set -Eeuo pipefail
# shellcheck source=tests/lib-ids.sh
. "$(dirname "${BASH_SOURCE[0]}")/lib-ids.sh"
[[ ${1:-} == --i-know ]] || { echo 'This reconfigures the machine. Usage: upgrade-ci.sh --i-know' >&2; exit 2; }
cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.."
RC=v1.0.0-rc.10
LOG=$(mktemp -d)
PIDFILE=$LOG/client.pid
UNIT=openvpn-server@server.service
CONF=/etc/openvpn/server/server.conf
EVENT_SCRIPT=/usr/local/libexec/darban-ovpn-event
LEDGER=/var/lib/darban/clients
trap 'echo "FAILED at line $LINENO"; journalctl -u "$UNIT" -n 30 --no-pager || true; tail -n 20 "$LOG"/*.log 2>/dev/null || true' ERR

connect() {
    # connect <profile> <log>: 0 when the tunnel comes up within 20 seconds.
    local attempt
    rm -f "$PIDFILE"
    openvpn --config "$1" --route-nopull --dev tun9 --daemon --writepid "$PIDFILE" --log "$2" --verb 3
    for attempt in $(seq 1 20); do
        if grep -q 'Initialization Sequence Completed' "$2"; then return 0; fi
        sleep 1
    done
    return 1
}
refused() {
    # refused <profile> <log> <server says>: 0 once the server's log says why it refused this client, and the tunnel
    # never came up; 1 if it came up, or if neither came in 20 seconds.
    local attempt since
    since=$(date +%s)
    rm -f "$PIDFILE"
    openvpn --config "$1" --route-nopull --dev tun9 --daemon --writepid "$PIDFILE" --log "$2" --verb 3
    for attempt in $(seq 1 40); do
        if grep -q 'Initialization Sequence Completed' "$2"; then return 1; fi
        if journalctl -u "$UNIT" --since "@$since" --no-pager 2>/dev/null | grep -i -- "$3" >/dev/null; then
            sleep 1
            ! grep -q 'Initialization Sequence Completed' "$2"
            return
        fi
        sleep 0.5
    done
    return 1
}
disconnect() {
    # A profile with explicit-exit-notify tells the server it leaves first, so wait until the client has ended.
    local pid attempt
    if [[ -s $PIDFILE ]]; then
        pid=$(cat "$PIDFILE"); kill "$pid" 2>/dev/null || true
        for attempt in $(seq 1 100); do kill -0 "$pid" 2>/dev/null || break; sleep 0.1; done
        sleep 0.5
    fi
}
# How many times OpenVPN started since <epoch>.
starts_since() { journalctl -u "$UNIT" --since "@$1" --no-pager | grep -c 'Initialization Sequence Completed' || true; }
link_of() { printf '5\n%s\n1\n1\n0\n' "$1" | darban | grep -oE 'https://[^ ]+/l/[0-9a-f]{64}'; }
gone_within() {
    # gone_within <url> <seconds>: the link answers 410 within that time.
    local attempt
    for attempt in $(seq 1 "$2"); do
        if [[ $(curl -ks -o /dev/null -w '%{http_code}' "$1") == 410 ]]; then return 0; fi
        sleep 1
    done
    return 1
}
last_connect() { awk -F= '$1=="last_connect" {print $2}' "$LEDGER/$1" 2>/dev/null || true; }
link_code() { curl -ks --max-time 10 -o /dev/null -w '%{http_code}' "$1" || true; }
openvpn_runs_as() { stat -c %U "/proc/$(systemctl show -p MainPID --value "$UNIT")"; }
own_account() { getent passwd darban-openvpn >/dev/null || getent group darban-openvpn >/dev/null; }
file_gone() { local attempt; for attempt in $(seq 1 15); do [[ -e $1 ]] || return 0; sleep 1; done; return 1; }
account() { getent passwd darban-link >/dev/null || getent group darban-link >/dev/null; }
release() {
    # release <tag> <folder>: the release itself, checked against its own checksums, unpacked in that folder.
    local base=https://github.com/MohZeh/Darban-VPN/releases/download/$1 file
    mkdir "$2"
    for file in darban-ovpn.tar.gz SHA256SUMS; do
        curl -fsSL --retry 5 --retry-all-errors --retry-delay 5 --max-time 120 -o "$2/$file" "$base/$file"
    done
    (cd "$2" && grep ' darban-ovpn.tar.gz$' SHA256SUMS | sha256sum -c - && tar -xzf darban-ovpn.tar.gz)
}

# ---------- v1.0.0-rc.10: a server without connection events, and a file it kept without a record ----------
release "$RC" "$LOG/rc"
(cd "$LOG/rc" && bash setup/server-setup.sh --yes --host 127.0.0.1 --port 1194) >"$LOG/setup.log" 2>&1
(cd "$LOG/rc" && bash setup/install.sh)
[[ $(darban version) == 1.0.0-rc.10 ]]
if grep -q darban-ovpn-event "$CONF"; then echo 'FAIL: rc.10 wrote event lines.'; exit 1; fi
printf '1\nup1\n0\n' | darban >/dev/null
cp /root/openvpn-clients/up1.ovpn "$LOG/up1.ovpn"
connect "$LOG/up1.ovpn" "$LOG/rc10.log"; disconnect
# A file rc.10 keeps on the server, which knows nothing of records.
printf '1\nup2\n0\n' | darban >/dev/null
cp /root/openvpn-clients/up2.ovpn "$LOG/up2.ovpn"
echo "PASS: $RC from its release sets up the server, and a client connects."

# E11: updating turns connection events on, with one restart of OpenVPN, and a link then ends by the event.
grep 'maxseg size set 1280' /etc/darban/nat.nft >/dev/null
start=$(date +%s); sleep 1
bash setup/install.sh | tee "$LOG/upgrade.log"
# rc.10, like v1.0.1, limits TCP MSS to 1280; the update moves every rule to 1330, the default now.
grep 'TCP MSS for VPN traffic is limited to 1330\.$' "$LOG/upgrade.log" >/dev/null
[[ $(grep -c -F 'tcp option maxseg size > 1330 tcp option maxseg size set 1330' /etc/darban/nat.nft) == 4 ]]
if grep 'maxseg size set 1280' /etc/darban/nat.nft >/dev/null; then echo 'FAIL: the update left a TCP MSS rule of 1280.'; exit 1; fi
nft list chain ip darban forward | grep 'maxseg size set 1330' >/dev/null
grep 'Turning on connection events: OpenVPN restarts once' "$LOG/upgrade.log" >/dev/null
grep 'Connection events are on: a link now ends at the first connection' "$LOG/upgrade.log" >/dev/null
grep -qx "client-connect $EVENT_SCRIPT" "$CONF"
starts=$(starts_since "$start")
echo "OpenVPN started $starts time(s) during the update"
[[ $starts == 1 ]]
url=$(link_of up1)
connect "$LOG/up1.ovpn" "$LOG/updated.log"
gone_within "$url" 30
disconnect
grep -q '^last_connect=' "$LEDGER/up1"
journalctl -t darban --no-pager | grep 'temporary link ended: up1 connected' >/dev/null
# G21: what each user moves is counted from this update on, and from 0. The update says so once.
grep 'NEW: what each user downloads and uploads is counted from now on, from 0' "$LOG/upgrade.log" >/dev/null
echo 'PASS: the update from rc.10 restarts OpenVPN once, turns connection events on, and the event ends the link.'

# L1 and T31: the file rc.10 kept gets a record at the first check, with the whole time from then, and its first
# connection after that deletes it.
systemctl start darban-sweep.service
[[ -s /root/openvpn-clients/up2.share ]]
expires=$(sed -n 's/^expires=//p' /root/openvpn-clients/up2.share)
(( expires > $(date +%s) + 86400 - 600 ))
journalctl -t darban --no-pager | grep 'profile kept on the server from before: /root/openvpn-clients/up2.ovpn' >/dev/null
connect "$LOG/up2.ovpn" "$LOG/up2.log"
gone=0; file_gone /root/openvpn-clients/up2.ovpn || gone=$?
disconnect
(( gone == 0 )) || { echo 'FAIL: the connection left the file kept from rc.10.'; exit 1; }
echo 'PASS: a file rc.10 kept gets its whole time after the update, and its first connection then deletes it.'

# ---------- runs of darban during updates ----------
# N4 (#164): darban started again and again, while updates replace the files and Restore previous version puts the
# last ones back, never runs files of two installs, and no run fails for that. Two copies of this code tell their
# files apart: each file the manager sources adds the letter of its copy to PROBE, and "darban probe" prints the
# letter of the manager, then those.
probe_tree() {
    local dir=$LOG/probe-$1 file
    mkdir "$dir"
    cp -r setup bin lib systemd VERSION "$dir/"
    for file in "$dir"/lib/common.sh "$dir"/lib/ui.sh "$dir"/lib/darban/*.sh "$dir"/lib/darban/screens/*.sh; do
        printf 'PROBE+=%s\n' "$1" >>"$file"
    done
    [[ $(tail -n 1 "$dir/bin/darban") == 'main "$@"' ]]
    sed -i '$d' "$dir/bin/darban"
    printf '%s\n' "if [[ \${1-} == probe ]]; then printf '%s\\n' \"$1\${PROBE-}\"; exit 0; fi" 'main "$@"' >>"$dir/bin/darban"
}
probe_runs() {
    # probe_runs <log>: "darban probe" until $LOG/probe.stop is there; one line per run, its status and what it printed.
    local out rc
    while [[ ! -e $LOG/probe.stop ]]; do
        rc=0; out=$(/usr/local/sbin/darban probe 2>>"$LOG/probe-wait.txt") || rc=$?
        printf '%s %s\n' "$rc" "$out" >>"$1"
    done
}
sourced=$(grep -c '^source /usr/local/lib/darban/' bin/darban)
want_a=A$(printf "%${sourced}s" '' | tr ' ' A)
want_b=B$(printf "%${sourced}s" '' | tr ' ' B)
probe_tree A; probe_tree B
(cd "$LOG/probe-A" && bash setup/install.sh) >"$LOG/probe-install-0.log" 2>&1
[[ $(/usr/local/sbin/darban probe) == "$want_a" ]]
grep -x "DARBAN_GEN='[^':]*:$sourced'" /usr/local/sbin/darban >/dev/null
grep -x "DARBAN_GEN='[^':]*:1'" /usr/local/sbin/darban-crl-maintain >/dev/null
probe_runs "$LOG/probe-runs-1.txt" & runner1=$!
probe_runs "$LOG/probe-runs-2.txt" & runner2=$!
for round in $(seq 1 10); do
    letter=B; if (( round % 2 == 0 )); then letter=A; fi
    (cd "$LOG/probe-$letter" && bash setup/install.sh) >"$LOG/probe-install-$round.log" 2>&1
    /usr/local/sbin/darban-crl-maintain --check >/dev/null
done
# The last update put A in place; the way back goes to B, the version it replaced.
printf '9\n4\n2\n' | /usr/local/sbin/darban >"$LOG/probe-restore.log" 2>&1
grep 'Restored v' "$LOG/probe-restore.log" >/dev/null
sleep 2
touch "$LOG/probe.stop"; wait "$runner1" "$runner2"
[[ $(/usr/local/sbin/darban probe) == "$want_b" ]]
/usr/local/sbin/darban-crl-maintain --check >/dev/null
cat "$LOG"/probe-runs-*.txt >"$LOG/probe-runs.txt"
runs=$(wc -l <"$LOG/probe-runs.txt")
bad=$(grep -cvx -e "0 $want_a" -e "0 $want_b" "$LOG/probe-runs.txt" || true)
waited=$(grep -c '^Darban OVPN is being updated; this command starts again in a moment\.$' "$LOG/probe-wait.txt" || true)
echo "darban probe ran $runs times during 10 updates and a way back; $waited run(s) met files of two installs and started again."
if (( bad )); then
    echo "FAIL: $bad run(s) mixed two installs or failed:"; grep -vx -e "0 $want_a" -e "0 $want_b" "$LOG/probe-runs.txt" | sort | uniq -c | head -n 20
    exit 1
fi
grep -x "0 $want_a" "$LOG/probe-runs.txt" >/dev/null && grep -x "0 $want_b" "$LOG/probe-runs.txt" >/dev/null
(( waited > 0 )) || { echo 'FAIL: no run met an update half way, so this proved nothing.'; exit 1; }
echo 'PASS: runs during updates and a way back each ran the files of one install, and none failed for it.'

# ---------- v1.0.1: the update, and the whole way back ----------
REL=v1.0.1
bash /usr/local/lib/darban/remove-server.sh --yes >"$LOG/remove.log" 2>&1
release "$REL" "$LOG/rel"
(cd "$LOG/rel" && bash setup/server-setup.sh --yes --host 127.0.0.1 --port 1194) >"$LOG/rel-setup.log" 2>&1
(cd "$LOG/rel" && bash setup/install.sh) >"$LOG/rel-install.log" 2>&1
[[ $(darban version) == "${REL#v}" ]]
# rel1 is connected all through the update, rel2 has an open link, rel3 has its file on the server, rel4 is revoked.
for name in rel1 rel2 rel3 rel4; do
    printf '1\n%s\n0\n' "$name" | darban >/dev/null
    cp "/root/openvpn-clients/$name.ovpn" "$LOG/$name.ovpn"
done
[[ -s /root/openvpn-clients/rel3.share ]]
printf '4\nrel4\nrel4\n0\n' | darban >/dev/null
refused "$LOG/rel4.ovpn" "$LOG/rel4-before.log" 'certificate revoked' || { echo "FAIL: $REL itself lets a client it revoked in."; exit 1; }
disconnect
url=$(link_of rel2)
[[ $(link_code "$url") == 200 ]]
rel_status=0; darban status >"$LOG/rel-status-before.log" 2>&1 || rel_status=$?
grep 'maxseg size set 1280' /etc/darban/nat.nft >/dev/null
cp "$CONF" "$LOG/rel-server.conf"
connect "$LOG/rel1.ovpn" "$LOG/rel1.log"
client=$(cat "$PIDFILE")
echo "PASS: $REL from its release sets up the server, with a client connected, a link open and a client revoked."

# T1 (#116): server.conf stays byte for byte, so OpenVPN needs no restart and the session goes on.
start=$(date +%s); sleep 1
bash setup/install.sh | tee "$LOG/rel-update.log"
[[ $(darban version) == "$(cat VERSION)" ]]
cmp "$LOG/rel-server.conf" "$CONF" || { echo "FAIL: the update changed server.conf of a UDP server from $REL."; diff "$LOG/rel-server.conf" "$CONF" || true; exit 1; }
[[ $(starts_since "$start") == 0 ]] || { echo "FAIL: the update from $REL restarted OpenVPN."; exit 1; }
# OpenVPN keeps nobody, the user of a server this version did not set up, and no other user is made.
grep -qx 'user nobody' "$CONF"
[[ $(openvpn_runs_as) == nobody ]]
if own_account; then echo 'FAIL: the update made a user for an OpenVPN that runs as nobody.'; exit 1; fi
kill -0 "$client"
[[ $(grep -c 'Initialization Sequence Completed' "$LOG/rel1.log") == 1 ]] || { echo 'FAIL: the update broke the open session.'; exit 1; }
darban connected | grep rel1 >/dev/null
disconnect
# It moves TCP MSS from the 1280 of v1.0.1 to 1330 in every rule.
[[ $(grep -c -F 'tcp option maxseg size > 1330 tcp option maxseg size set 1330' /etc/darban/nat.nft) == 4 ]]
if grep 'maxseg size set 1280' /etc/darban/nat.nft >/dev/null; then echo 'FAIL: the update left a TCP MSS rule of 1280.'; exit 1; fi
darban status >"$LOG/rel-status.log" 2>&1 || true
grep 'Listening on UDP 1194' "$LOG/rel-status.log" >/dev/null
grep 'OpenVPN runs as nobody, a user other programs may run as too' "$LOG/rel-status.log" >/dev/null
[[ $(stat -c %U /run/darban-events/new) == nobody ]]
# The link v1.0.1 made: served now by darban-core as its own user, and ended by the connection.
account
[[ $(link_code "$url") == 200 ]] || { echo "FAIL: a link of $REL does not open after the update."; exit 1; }
[[ $(stat -c %U "/proc/$(systemctl show -p MainPID --value darban-links.service)") == darban-link ]]
[[ $(systemctl show -p MemoryMax --value darban-links.service) == 201326592 ]] || { echo 'FAIL: the update left the unit of the link service without its memory limit.'; exit 1; }
before=$(last_connect rel2)
connect "$LOG/rel2.ovpn" "$LOG/rel2.log"
gone_within "$url" 30
disconnect
# The connection of an OpenVPN that runs as nobody still reaches the client record.
for attempt in $(seq 1 10); do
    if [[ $(last_connect rel2) != "$before" ]]; then break; fi
    sleep 1
done
[[ $(last_connect rel2) != "$before" ]] || { echo 'FAIL: after the update a connection was not recorded.'; exit 1; }
[[ -z $(ls -A /run/darban-events/bad) ]]
echo "PASS: after the update from $REL OpenVPN still runs as nobody, a client connects, and its connection is recorded."
# The file v1.0.1 kept, by its own record.
[[ -s /root/openvpn-clients/rel3.ovpn && -s /root/openvpn-clients/rel3.share ]]
connect "$LOG/rel3.ovpn" "$LOG/rel3.log"
gone=0; file_gone /root/openvpn-clients/rel3.ovpn || gone=$?
disconnect
(( gone == 0 )) || { echo "FAIL: the connection left the file kept from $REL."; exit 1; }
refused "$LOG/rel4.ovpn" "$LOG/rel4-updated.log" 'certificate revoked' || { echo "FAIL: after the update, a client $REL revoked connects."; exit 1; }
disconnect
echo "PASS: the update from $REL changes no line of server.conf, breaks no session, and takes over its link, its kept file and its revocation."

# B4-01: v1.0.1 reads data format 1 only, and the update marked the server with the format of this code, so going back
# is refused before anything changes; the stored copy stays.
darban settings set user_ending_days=7 >/dev/null
grep -qx 'USER_ENDING_DAYS=7' /etc/darban/config
format=$(awk -F= '$1 == "DARBAN_DATA_FORMAT" {print $2; exit}' lib/common.sh)
[[ $(cat /var/lib/darban/data-format) == "$format" ]]
entry_before=$(sha256sum </usr/local/sbin/darban)
gen_before=$(grep "^DARBAN_GEN='" /usr/local/sbin/darban)
copies_before=$(find /var/backups/darban -mindepth 1 -maxdepth 1 -type d | sort | tr '\n' ' ')
printf '9\n4\n0\n0\n' | darban 2>&1 | tee "$LOG/restore-refused.log"
grep -F "Going back to $REL is not possible." "$LOG/restore-refused.log" >/dev/null
grep -F 'would lose the names of clients, and the users and their profiles' "$LOG/restore-refused.log" >/dev/null
if grep -F 'Restored v' "$LOG/restore-refused.log" >/dev/null; then echo 'FAIL: a refused restore said it restored.'; exit 1; fi
# Nothing changed: the version, the manager and its generation, the stored copies, and the marker.
[[ $(darban version) == "$(cat VERSION)" ]]
[[ $(sha256sum </usr/local/sbin/darban) == "$entry_before" && $(grep "^DARBAN_GEN='" /usr/local/sbin/darban) == "$gen_before" ]] || { echo 'FAIL: a refused restore changed the manager.'; exit 1; }
[[ $(find /var/backups/darban -mindepth 1 -maxdepth 1 -type d | sort | tr '\n' ' ') == "$copies_before" ]] || { echo 'FAIL: a refused restore changed the stored copies.'; exit 1; }
[[ $(cat /var/lib/darban/data-format) == "$format" ]]
echo "PASS: going back to $REL, which cannot read the data of this code, is refused, and nothing changed."
# An install of a version that reads less than the server's data is refused before it writes, and again under the lock,
# when the marker rose while it waited. The newer data is a marker one above the format of this code.
installed_files() { find /usr/local/sbin /usr/local/libexec /usr/local/lib/darban /etc/systemd/system /etc/darban/config /etc/darban/nat.nft /var/backups/darban "$CONF" -type f -printf '%p %s %C@\n' | sort; }
MARK=/var/lib/darban/data-format
echo "$((format + 1))" >"$MARK"
files_before=$(installed_files)
if bash setup/install.sh >"$LOG/newer-data.log" 2>&1; then echo 'FAIL: an install went on over data of a newer format.'; exit 1; fi
grep -F "cannot read the data of this server, which a newer version of Darban OVPN keeps (data format $((format + 1));" "$LOG/newer-data.log" >/dev/null
[[ $(installed_files) == "$files_before" && $(cat "$MARK") == "$((format + 1))" ]] || { echo 'FAIL: a refused install changed files.'; exit 1; }
echo "$format" >"$MARK"
exec 7>>/run/darban.lock
flock 7
bash setup/install.sh >"$LOG/newer-data-late.log" 2>&1 7>&- &
late=$!
for attempt in $(seq 1 60); do if grep -F 'waiting up to 60s' "$LOG/newer-data-late.log" >/dev/null; then break; fi; sleep 0.5; done
grep -F 'waiting up to 60s' "$LOG/newer-data-late.log" >/dev/null || { echo 'FAIL: the install did not wait for the lock.'; exit 1; }
echo "$((format + 1))" >"$MARK"
flock -u 7; exec 7>&-
if wait "$late"; then echo 'FAIL: an install went on over data that rose to a newer format while it waited.'; exit 1; fi
grep -F 'cannot read the data of this server' "$LOG/newer-data-late.log" >/dev/null
[[ $(installed_files) == "$files_before" && $(cat "$MARK") == "$((format + 1))" ]] || { echo 'FAIL: an install refused under the lock changed files.'; exit 1; }
echo 'PASS: an install over data of a newer format is refused, before it writes and under the lock, and no file changed.'
# A restore that is allowed, against real files: this code installed a second time stores itself as the previous
# version, which reads the same data format, so going back to it succeeds, and the copy of v1.0.1 is still there. The
# marker is damaged before it: the version installed answers for the data, the install goes on and writes it again.
echo junk >"$MARK"
bash setup/install.sh >"$LOG/second-install.log" 2>&1
[[ $(cat "$MARK") == "$format" ]] || { echo 'FAIL: an install left the damaged marker.'; exit 1; }
if grep 'NEW: what each user downloads' "$LOG/second-install.log" >/dev/null; then echo 'FAIL: a second install says again that the count begins.'; exit 1; fi
copies_after_install=$(find /var/backups/darban -mindepth 1 -maxdepth 1 -type d | wc -l)
printf '9\n4\n2\n' | darban 2>&1 | tee "$LOG/restore-same-format.log"
grep -F "Restored v$(cat VERSION)." "$LOG/restore-same-format.log" >/dev/null
[[ $(find /var/backups/darban -mindepth 1 -maxdepth 1 -type d | wc -l) == $((copies_after_install - 1)) ]] || { echo 'FAIL: the copy that was restored is not used up.'; exit 1; }
[[ $(darban version) == "$(cat VERSION)" && $(cat /var/lib/darban/data-format) == "$format" ]]
darban status >/dev/null
echo 'PASS: going back to a version that reads the same data format is allowed, and it works.'

# The way back itself: the marker is taken away, as on a server whose data never left the format v1.0.1 reads. OpenVPN is
# not restarted; what v1.0.1 does not know goes, with the user of the link service; a link this code made still opens.
rm -f /var/lib/darban/data-format
url=$(link_of rel2)
[[ $(link_code "$url") == 200 ]]
start=$(date +%s); sleep 1
printf '9\n4\n2\n' | darban | tee "$LOG/restore.log"
[[ $(darban version) == "${REL#v}" ]]
[[ $(starts_since "$start") == 0 ]] || { echo "FAIL: going back to $REL restarted OpenVPN."; exit 1; }
cmp "$LOG/rel-server.conf" "$CONF" || { echo "FAIL: going back to $REL changed server.conf."; exit 1; }
systemctl is-active --quiet darban-events.path
systemctl is-active --quiet darban-sweep.timer
for unit in darban-api.socket darban-geo.timer darban-geo.service darban-settings-boot.service darban-watch.path darban-watch.service darban-sweep.path; do
    [[ ! -e /etc/systemd/system/$unit ]] || { echo "FAIL: $REL does not know $unit, and it stayed."; exit 1; }
done
if account; then echo "FAIL: the account darban-link stayed, which $REL does not know."; exit 1; fi
[[ $(link_code "$url") == 200 ]] || { echo "FAIL: a link of this code does not open on $REL."; journalctl -u darban-links.service -n 20 --no-pager; exit 1; }
rm -f -- /run/darban-events/bad/*
connect "$LOG/rel2.ovpn" "$LOG/rel2-back.log"
gone_within "$url" 40
disconnect
for name in rel1 rel3; do connect "$LOG/$name.ovpn" "$LOG/$name-back.log"; disconnect; done
# The event script of this code stays: every line it writes must be one that version reads.
for attempt in $(seq 1 20); do if [[ -z $(find /run/darban-events/new /run/darban-events/work -mindepth 1) ]]; then break; fi; sleep 1; done
[[ -z $(ls -A /run/darban-events/bad) ]] || { head -n 3 /run/darban-events/bad/*; echo "FAIL: $REL does not read the connection events of the script that stays."; exit 1; }
refused "$LOG/rel4.ovpn" "$LOG/rel4-back.log" 'certificate revoked' || { echo "FAIL: back on $REL, a revoked client connects."; exit 1; }
disconnect
echo "PASS: back on $REL without a restart: every client connects, a revoked one does not, and a link of this code opens and ends."

# A setting v1.0.1 does not know, USER_ENDING_DAYS: it is named in Diagnostics and breaks nothing. A save by v1.0.1 keeps it.
status=0; darban status >"$LOG/rel-status-back.log" 2>&1 || status=$?
grep -F 'Unknown setting ignored in /etc/darban/config: USER_ENDING_DAYS' "$LOG/rel-status-back.log" >/dev/null
[[ $status == "$rel_status" ]] || { echo "FAIL: darban status of $REL ends with $status after the way back, and with $rel_status before the update."; diff "$LOG/rel-status-before.log" "$LOG/rel-status-back.log" || true; exit 1; }
printf '7\n3\n6\n0\n0\n' | darban >/dev/null
grep -qx 'LINK_HOURS=6' /etc/darban/config
grep -qx 'USER_ENDING_DAYS=7' /etc/darban/config || { echo "FAIL: a save by $REL lost USER_ENDING_DAYS."; exit 1; }
# And it still revokes.
printf '4\nrel3\nrel3\n0\n' | darban >/dev/null
refused "$LOG/rel3.ovpn" "$LOG/rel3-revoked.log" 'certificate revoked' || { echo "FAIL: a client revoked by $REL after the way back connects."; exit 1; }
disconnect
echo "PASS: $REL names the setting it does not know, keeps it when it saves, and revokes as before."

# T54 and T20: v1.0.1's own uninstall leaves the event script and its lines.
printf 'uninstall\n' | darban uninstall | tee "$LOG/uninstall.log"
[[ ! -e /usr/local/sbin/darban ]]
[[ -x $EVENT_SCRIPT ]]
grep -qx "client-connect $EVENT_SCRIPT" "$CONF"
systemctl is-active --quiet "$UNIT"
connect "$LOG/rel1.ovpn" "$LOG/uninstalled.log"; disconnect
echo "PASS: after $REL's own uninstall, the script and its lines stay, and a client connects."

# The data stays without the tool, and is judged all the same: data of a newer format is refused, and so is a damaged
# marker that no installed version answers for. With the marker gone, the install below goes on.
for value in "$((format + 1))" junk; do
    echo "$value" >"$MARK"
    if bash setup/install.sh >"$LOG/data-left.log" 2>&1; then echo "FAIL: without the tool, an install went on with the marker \"$value\"."; exit 1; fi
    grep -F 'Nothing was changed.' "$LOG/data-left.log" >/dev/null
    [[ ! -e /usr/local/sbin/darban && ! -e /usr/local/lib/darban && $(cat "$MARK") == "$value" ]] || { echo 'FAIL: a refused install wrote files.'; exit 1; }
done
rm -f "$MARK"
echo 'PASS: data left without the tool is judged before an install, and nothing is written when it is refused.'

# T66: this code installed again finds its lines, needs no restart, and sees connections again.
before=$(last_connect rel1)
start=$(date +%s); sleep 1
bash setup/install.sh | tee "$LOG/reinstall.log"
grep 'Connection events are on\.$' "$LOG/reinstall.log" >/dev/null
[[ $(starts_since "$start") == 0 ]]
systemctl is-active --quiet darban-events.path
connect "$LOG/rel1.ovpn" "$LOG/reinstalled.log"
for attempt in $(seq 1 10); do
    if [[ $(last_connect rel1) != "$before" ]]; then break; fi
    sleep 1
done
[[ $(last_connect rel1) != "$before" ]]
disconnect
for name in rel3 rel4; do
    refused "$LOG/$name.ovpn" "$LOG/$name-reinstalled.log" 'certificate revoked' || { echo "FAIL: installed again, the revoked $name connects."; exit 1; }
    disconnect
done
darban status >"$LOG/reinstalled-status.log" 2>&1 || { cat "$LOG/reinstalled-status.log"; exit 1; }
if grep 'Unknown setting' "$LOG/reinstalled-status.log" >/dev/null; then echo 'FAIL: this code does not know its own setting.'; exit 1; fi
printf '7\n0\n0\n' | darban | grep 'Users ending soon  *7 days before the end' >/dev/null
echo 'PASS: installed again, it needs no restart, the connection reaches the client record, and its setting is in force.'

# The server that ran as nobody is removed, and one set up by this version has a user of its own.
bash /usr/local/lib/darban/remove-server.sh --yes >"$LOG/rel-remove.log" 2>&1
if own_account; then echo 'FAIL: darban-openvpn is there after the removal of a server that ran as nobody.'; exit 1; fi
bash setup/server-setup.sh --yes --host 127.0.0.1 --port 1194 >"$LOG/own-setup.log" 2>&1
bash setup/install.sh >"$LOG/own-install.log" 2>&1
grep -qx 'user darban-openvpn' "$CONF" && grep -qx 'group darban-openvpn' "$CONF"
[[ $(openvpn_runs_as) == darban-openvpn && $(stat -c %U /run/darban-events/new) == darban-openvpn ]]
printf '1\nown1\n0\n' | darban >/dev/null
own_id=$(cn_of own1)
cp "/root/openvpn-clients/$own_id.ovpn" "$LOG/own1.ovpn"
connect "$LOG/own1.ovpn" "$LOG/own1.log"
for attempt in $(seq 1 10); do
    if [[ -n $(last_connect "$own_id") ]]; then break; fi
    sleep 1
done
[[ -n $(last_connect "$own_id") ]] || { echo 'FAIL: a connection to OpenVPN with a user of its own was not recorded.'; exit 1; }
disconnect
echo 'PASS: a server set up again by this version runs OpenVPN as darban-openvpn, and a connection is recorded.'
echo 'All upgrade checks passed.'
