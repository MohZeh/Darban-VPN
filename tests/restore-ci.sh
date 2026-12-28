#!/usr/bin/env bash
# D5 on a disposable machine, such as a CI runner: a real backup encrypted with age, a restore refused for a client
# revoked since, an archive changed to run a program refused before any change, and the way back from a lost server:
# everything removed, a new server with a new CA, the backup restored, and the profiles made before connecting. Last,
# DNS on this server with the real Unbound, over a restore that is undone and one that is done.
#   restore-ci.sh --i-know
set -Eeuo pipefail
# shellcheck source=tests/lib-ids.sh
. "$(dirname "${BASH_SOURCE[0]}")/lib-ids.sh"
[[ ${1:-} == --i-know ]] || { echo 'This reconfigures the machine. Usage: restore-ci.sh --i-know' >&2; exit 2; }
cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.."
LOG=$(mktemp -d)
PIDFILE=$LOG/client.pid
UNIT=openvpn-server@server.service
CONF=/etc/openvpn/server/server.conf
KEPT=/root/openvpn-clients
BACKUPS=/var/backups/darban-pki
trap 'echo "FAILED at line $LINENO"; journalctl -u "$UNIT" -n 30 --no-pager || true; tail -n 30 "$LOG"/*.log 2>/dev/null || true' ERR

# What connect runs OpenVPN under: nothing, or "ip netns exec NAME" for a client in a network of its own.
CLIENT_IN=()
connect() {
    # connect <profile> <log>: 0 when the tunnel comes up within 20 seconds.
    local attempt
    rm -f "$PIDFILE"
    "${CLIENT_IN[@]}" openvpn --config "$1" --route-nopull --dev tun9 --daemon --writepid "$PIDFILE" --log "$2" --verb 3
    for attempt in $(seq 1 20); do
        if grep -q 'Initialization Sequence Completed' "$2"; then return 0; fi
        sleep 1
    done
    return 1
}
disconnect() {
    # A profile with explicit-exit-notify tells the server it leaves first, so wait until the client has ended.
    local pid attempt
    if [[ -s $PIDFILE ]]; then
        pid=$(cat "$PIDFILE"); kill "$pid" 2>/dev/null || true
        for attempt in $(seq 1 100); do kill -0 "$pid" 2>/dev/null || break; sleep 0.1; done
        sleep 0.5; ip link del tun9 2>/dev/null || true
    fi
}
fingerprint() { openssl x509 -in /root/pki/ca.crt -noout -fingerprint -sha256 | sed 's/^[^=]*=//'; }
# The user the running OpenVPN is a process of, and what server.conf and the queue of events say of it.
runs_as() {
    # runs_as <user> <group>. systemd calls OpenVPN started a moment before it leaves root.
    local attempt
    for attempt in $(seq 1 20); do
        [[ $(stat -c %U "/proc/$(systemctl show -p MainPID --value "$UNIT")") != "$1" ]] || break
        sleep 0.2
    done
    [[ $(stat -c %U "/proc/$(systemctl show -p MainPID --value "$UNIT")") == "$1" ]] \
        && grep -qx "user $1" "$CONF" && grep -qx "group $2" "$CONF" \
        && [[ $(stat -c '%U %G %a' /run/darban-events/new) == "$1 $2 700" ]]
}
recorded() {
    # recorded <profile> <log> <client ID>: the profile connects, and the connection reaches the client record.
    local before attempt found=1
    before=$(awk -F= '$1 == "last_connect" {print $2}' "/var/lib/darban/clients/$3" 2>/dev/null || true)
    connect "$1" "$2" || return 1
    for attempt in $(seq 1 15); do
        if [[ $(awk -F= '$1 == "last_connect" {print $2}' "/var/lib/darban/clients/$3" 2>/dev/null || true) != "$before" ]]; then found=0; break; fi
        sleep 1
    done
    disconnect
    return "$found"
}
state() { sha256sum /root/pki/index.txt /root/pki/ca.crt "$CONF" /etc/openvpn/server/crl.pem; }

apt-get -o Acquire::Retries=3 -qq update
apt-get -o Acquire::Retries=3 -y -q install age >/dev/null
bash setup/server-setup.sh --yes --host 127.0.0.1 --port 1194 >"$LOG/setup.log" 2>&1
bash setup/install.sh >"$LOG/install.log" 2>&1
age-keygen -o "$LOG/owner.key" 2>/dev/null
recipient=$(age-keygen -y "$LOG/owner.key")
# Each profile is named by the client's random ID (#110).
for name in a1 b1; do printf '1\n%s\n0\n' "$name" | darban >/dev/null; cp "$KEPT/$(cn_of "$name").ovpn" "$LOG/$name.ovpn"; done
printf '4\nb1\nb1\n0\n' | darban >/dev/null
# A TCP MSS set in Settings > Advanced goes into the backup with the tool's settings.
printf '7\n6\n9\n1400\n0\n0\n0\n' | darban >/dev/null
grep -qx 'TCP_MSS=1400' /etc/darban/config
darban settings set user_ending_days=7 >/dev/null
grep -qx 'USER_ENDING_DAYS=7' /etc/darban/config
# T1 (#116): the server listens on UDP and TCP when the backup is made, so the restore on a new server below brings
# both back. a1's profile, pointed at the TCP port, proves the TCP listener after it.
printf '7\n2\n3\n4443\n2\n0\n0\n0\n' | darban >"$LOG/both.log" 2>&1
grep -qx 'local \* 1194 udp' "$CONF" && grep -qx 'local \* 4443 tcp' "$CONF"
sed -e 's/^proto udp4$/proto tcp4/' -e 's/^remote 127.0.0.1 1194$/remote 127.0.0.1 4443/' "$LOG/a1.ovpn" >"$LOG/a1-tcp.ovpn"
grep -qx 'remote 127.0.0.1 4443' "$LOG/a1-tcp.ovpn"
connect "$LOG/a1-tcp.ovpn" "$LOG/a1-tcp-before.log"; disconnect

# #134: two programs go into the backup: a service with a user it made, through the example of the guides, and an SSH
# key, and a console, through which the owner signs in. Access is remote, so authorized_keys of darban-api holds the key.
darban programs access remote >/dev/null
useradd --system --no-create-home --shell /usr/sbin/nologin --groups darban-api darban-restore-ci
example=$(mktemp --suffix=.py)
install -m 0644 docs/examples/darban_program.py "$example"
program_made() {
    # program_made <name> [<option>...]: makes a program with darban programs add --json; prints its ID and its key.
    darban programs add "$@" --json | python3 -I -c 'import json, sys
records = json.load(sys.stdin)["records"]
print(next(r["fields"]["id"] for r in records if r["kind"] == "program"),
      next(r["fields"]["key"] for r in records if r["kind"] == "program_key"))'
}
program_send() {
    # program_send <key> <request without its program>: one request on the socket, as a program of this server.
    printf '{"program":{"key":"%s"},%s' "$1" "${2#\{}" | runuser -u darban-restore-ci -- python3 -I -c '
import socket, sys
c = socket.socket(socket.AF_UNIX)
c.settimeout(30)
c.connect("/run/darban/api.sock")
c.sendall(sys.stdin.buffer.read())
c.shutdown(socket.SHUT_WR)
sys.stdout.buffer.write(b"".join(iter(lambda: c.recv(65536), b"")))'
}
read -r shop shop_key < <(program_made Shop)
read -r desk desk_key < <(program_made Desk --kind console)
ssh-keygen -q -t ed25519 -N '' -C 'ci@restore' -f "$LOG/shop-ssh"
darban programs ssh-add Shop <"$LOG/shop-ssh.pub" >/dev/null
ssh_body=$(cut -d' ' -f2 "$LOG/shop-ssh.pub")
grep -qF "$ssh_body" /var/lib/darban-api/.ssh/authorized_keys
shopper=$(runuser -u darban-restore-ci -- env DARBAN_PROGRAM_KEY="$shop_key" python3 -I "$example" --name shopper --reference r-1 | awk '$1 == "user" {print $2}')
[[ -n $shopper ]] || { echo 'FAIL: the example of the guides made no user before the backup.'; exit 1; }

# D5: Backup now with the owner's public key. The server encrypts it, and only the owner's key opens it.
printf '8\n4\n%s\n0\n0\n' "$recipient" | darban | tee "$LOG/backup.log"
grep 'Backup made:' "$LOG/backup.log" >/dev/null
grep 'This copy is on this server' "$LOG/backup.log" >/dev/null
fp=$(fingerprint)
grep -F "$fp" "$LOG/backup.log" >/dev/null
archive=$(readlink -f "$BACKUPS/latest.tar.age")
[[ $(stat -c '%U %a' "$BACKUPS") == 'root 700' && $(stat -c '%a' "$archive") == 600 ]]
if tar -tf "$archive" >/dev/null 2>&1; then echo 'FAIL: the backup can be read without the key.'; exit 1; fi
age -d -i "$LOG/owner.key" -o "$LOG/backup.tar" "$archive"
tar -tf "$LOG/backup.tar" | tee "$LOG/members.log"
grep -qx 'pki/private/ca.key' "$LOG/members.log"
if grep -q 'nat.nft\|backup.conf\|\.ovpn$' "$LOG/members.log"; then echo 'FAIL: the backup holds a file outside its list.'; exit 1; fi
# a1, and shopper, the user the example of the guides made for the service above; b1 is revoked.
python3 -c 'import json, sys; m = json.load(open(sys.argv[1])); assert m["schema"] == 1 and m["clients"] == {"valid": 3, "revoked": 1}, m' "${archive%.tar.age}.manifest.json"
echo 'PASS: Backup now makes an archive only the owner can open, with the closed list and a manifest.'

# R18-11 and C.16.3: the daily backup comes after the CRL job. Starting darban-crl.service runs darban-backup.service
# once it succeeds; that makes a backup when something changed, and none when nothing did.
backups() { find "$BACKUPS" -maxdepth 1 -name 'darban-pki-*.tar.age' | wc -l; }
backup_ended() {
    # The unit is a oneshot: while it runs it is "activating", which is-active does not count as active.
    [[ $(systemctl show -p ActiveState --value darban-backup.service) =~ ^(inactive|failed)$ ]]
}
daily_backup_after_crl_job() {
    # Starts the CRL job, and waits until the backup it starts has really run, and ended: a unit that never ran
    # reports success too, so its invocation must be a new one. A run still going on ends first: a start that meets it
    # joins it, and gives no new invocation.
    local before attempt
    for attempt in $(seq 1 60); do if backup_ended; then break; fi; sleep 1; done
    before=$(systemctl show -p InvocationID --value darban-backup.service)
    systemctl start darban-crl.service
    for attempt in $(seq 1 60); do
        if [[ $(systemctl show -p InvocationID --value darban-backup.service) != "$before" ]] \
            && backup_ended; then
            [[ $(systemctl show -p Result --value darban-backup.service) == success ]]
            return
        fi
        sleep 1
    done
    echo 'FAIL: the CRL job did not start the daily backup.'
    return 1
}
count=$(backups)
daily_backup_after_crl_job
[[ $(backups) == "$count" ]]
mkdir -p /var/lib/darban/clients
printf 'first_seen=1\n' > /var/lib/darban/clients/zz-ci
daily_backup_after_crl_job
[[ $(backups) == $((count + 1)) ]]
rm -f /var/lib/darban/clients/zz-ci
echo 'PASS: a successful CRL job runs the daily backup, which makes one only when something changed.'

# #134: the backup holds the programs and no key of one. It is restored here, after the daily backups above, whose
# check needs nothing changed since. Restored on this same server, after the service was removed,
# it brings back both programs, the service's user as its own, and its SSH key in authorized_keys; a session opened
# through the console before the restore ends.
grep -qx 'darban/programs' "$LOG/members.log"
if grep -qaF -e "${shop_key#drbp_}" -e "${desk_key#drbp_}" "$LOG/backup.tar"; then echo 'FAIL: the key of a program is in the backup.'; exit 1; fi
owner_password=$(openssl rand -hex 16)
out=$(printf 'Restore CI\n%s\n%s\n' "$owner_password" "$owner_password" | darban persons add-owner)
owner=$(sed -n 's/.*with the ID \([0-9a-f]\{32\}\).*/\1/p' <<<"$out")
out=$(program_send "$desk_key" "{\"verb\":\"auth.login\",\"params\":{\"person\":\"$owner\",\"password\":\"$owner_password\",\"channel\":\"local\",\"address\":\"127.0.0.1\"}}")
token=$(python3 -I -c 'import json, sys; print(json.load(sys.stdin)["result"]["token"])' <<<"$out") || { echo "FAIL: no session through the console: $out"; exit 1; }
session="{\"token\":\"$token\",\"channel\":\"local\",\"address\":\"127.0.0.1\"}"
[[ $(program_send "$desk_key" "{\"verb\":\"whoami\",\"session\":$session,\"params\":{}}") == *'"status":"ok"'* ]]
darban programs remove Shop --yes >/dev/null
if grep -qF "$ssh_body" /var/lib/darban-api/.ssh/authorized_keys; then echo 'FAIL: the SSH key of a removed program stayed.'; exit 1; fi
printf '2\n' | darban restore "$LOG/backup.tar" --ca-fingerprint "$fp" 2>&1 | tee "$LOG/programs-restore.log"
grep 'The programs of the backup replace those of this server' "$LOG/programs-restore.log" >/dev/null
darban programs list >"$LOG/programs.log"
grep -qF "($shop)" "$LOG/programs.log" && grep -qF "($desk)" "$LOG/programs.log" || { echo 'FAIL: the restore did not bring back both programs.'; cat "$LOG/programs.log"; exit 1; }
grep -qF "$ssh_body" /var/lib/darban-api/.ssh/authorized_keys || { echo 'FAIL: the SSH key of the program is not back in authorized_keys.'; exit 1; }
out=$(program_send "$shop_key" '{"verb":"users.list","params":{}}')
[[ $out == *'"status":"ok"'* && $out == *"$shopper"* && $out == *'"total":1'* ]] || { echo "FAIL: the service does not find its user after the restore: $out"; exit 1; }
out=$(runuser -u darban-restore-ci -- env DARBAN_PROGRAM_KEY="$shop_key" python3 -I "$example" --name shopper --reference r-1)
[[ $out == *"user $shopper "* ]] || { echo "FAIL: the reference of before gave another user after the restore: $out"; exit 1; }
out=$(program_send "$desk_key" "{\"verb\":\"whoami\",\"session\":$session,\"params\":{}}")
[[ $out == *session_expired* ]] || { echo "FAIL: a session through the console from before the restore: $out"; exit 1; }
darban programs access off >/dev/null
userdel darban-restore-ci
echo 'PASS: a backup with two programs, restored on the same server, keeps them, the user of the service and its SSH key, and ends the console sessions.'

# T22, I13 and C.16.1: a client issued and revoked on this server after the backup is never valid again: the
# backup is older than the CA in use, so it is refused, and names it.
printf '1\nc1\n0\n' | darban >/dev/null
printf '4\nc1\nc1\n0\n' | darban >/dev/null
before=$(state)
if printf '2\n' | darban restore "$LOG/backup.tar" --ca-fingerprint "$fp" 2>&1 | tee "$LOG/revoked-since.log"; then echo 'FAIL: the restore would make c1 valid again.'; exit 1; fi
grep 'this backup is older than the CA in use here' "$LOG/revoked-since.log" >/dev/null
grep "$(cn_of c1) (serial " "$LOG/revoked-since.log" >/dev/null
[[ $(state) == "$before" ]]
systemctl is-active --quiet "$UNIT"
echo 'PASS: a restore older than the CA in use is refused, and names the client issued and revoked since.'

# T64 and C.15.9: the same archive with a line that runs a program is refused before anything changes.
python3 - "$LOG/backup.tar" "$LOG/up.tar" <<'PY'
import hashlib, io, json, sys, tarfile
src = tarfile.open(sys.argv[1])
files = {m.name: src.extractfile(m).read() for m in src.getmembers() if m.isreg()}
files['server/server.conf'] += b'up /bin/sh\n'
manifest = json.loads(files.pop('manifest.json'))
manifest['members'] = {n: {'sha256': hashlib.sha256(d).hexdigest(), 'size': len(d)} for n, d in files.items()}
with tarfile.open(sys.argv[2], 'w') as tar:
    for name, data in [('manifest.json', json.dumps(manifest).encode())] + sorted(files.items()):
        info = tarfile.TarInfo(name); info.size = len(data); info.mode = 0o600
        tar.addfile(info, io.BytesIO(data))
PY
if printf '2\n' | darban restore "$LOG/up.tar" --ca-fingerprint "$fp" 2>&1 | tee "$LOG/up.log"; then echo 'FAIL: an archive with "up /bin/sh" was restored.'; exit 1; fi
grep 'lines this tool does not restore' "$LOG/up.log" >/dev/null
grep 'Nothing on this server was changed' "$LOG/up.log" >/dev/null
[[ $(state) == "$before" && ! -e /var/lib/darban/restore.journal ]]
systemctl is-active --quiet "$UNIT"
echo 'PASS: an archive changed to run a program is refused, and nothing changes.'

# A user deleted since the backup: on this server the backup does not make their certificate valid again.
darban user delete a1 --yes >"$LOG/delete.log"
before=$(state)
if printf '2\n' | darban restore "$LOG/backup.tar" --ca-fingerprint "$fp" 2>&1 | tee "$LOG/deleted-since.log"; then echo 'FAIL: the restore would make the certificate of a deleted user valid again.'; exit 1; fi
grep 'this backup is older than the CA in use here' "$LOG/deleted-since.log" >/dev/null
[[ $(state) == "$before" ]]
if connect "$LOG/a1.ovpn" "$LOG/deleted.log"; then echo 'FAIL: a profile of a deleted user connects.'; exit 1; fi
disconnect
echo 'PASS: on the same server a backup from before a user was deleted leaves their certificate revoked.'

# T53 and T33: the server is lost. A new one, with a new CA, gets the backup back, anchored by a profile from a
# device. Its revocations since cannot be known, and the restore says so.
# The restores above left what they replaced, which goes too; the encrypted backups stay.
compgen -G "$BACKUPS/pre-restore-*" >/dev/null
bash /usr/local/lib/darban/remove-server.sh --yes >"$LOG/remove.log" 2>&1
[[ ! -e /root/pki ]]
if [[ -e /var/lib/darban ]]; then echo 'FAIL: the removal left data of the tool:'; ls -lA /var/lib/darban; exit 1; fi
if compgen -G "$BACKUPS/pre-restore-*" >/dev/null; then echo 'FAIL: the removal left the CA a restore had replaced.'; exit 1; fi
compgen -G "$BACKUPS/*.tar.age" >/dev/null
echo 'PASS: Remove everything takes the data of the tool and the replaced CA, and leaves the encrypted backups.'
bash setup/server-setup.sh --yes --host 127.0.0.1 --port 1194 >"$LOG/setup2.log" 2>&1
bash setup/install.sh >"$LOG/install2.log" 2>&1
[[ $(fingerprint) != "$fp" ]]
[[ $(grep -c -F 'tcp option maxseg size > 1330 tcp option maxseg size set 1330' /etc/darban/nat.nft) == 4 ]]
if connect "$LOG/a1.ovpn" "$LOG/before-restore.log"; then echo 'FAIL: a profile of the old CA connected to the new one.'; exit 1; fi
disconnect
host=$(hostname -s | tr -cd 'A-Za-z0-9.-')
[[ -d /var/lib/darban/clients ]] || install -d -m 700 /var/lib/darban/clients
install -m 600 /dev/null /var/lib/darban/clients/stranger-record
printf '%s\n' "${host:-server}" | darban restore "$LOG/backup.tar" --ca-from "$LOG/a1.ovpn" 2>&1 | tee "$LOG/restore.log"
grep 'Revocations and certificates issued after' "$LOG/restore.log" >/dev/null
grep 'then deleted' "$LOG/restore.log" >/dev/null
# G26: a record the backup does not have is reported, in the summary and in Diagnostics, and not deleted.
grep 'stranger-record' "$LOG/restore.log" >/dev/null
[[ -e /var/lib/darban/clients/stranger-record ]]
darban status 2>&1 | grep 'stranger-record' >/dev/null
echo 'PASS: a record the backup does not have was reported, and left.'
grep 'Restored the backup of' "$LOG/restore.log" >/dev/null
[[ $(fingerprint) == "$fp" ]]
systemctl is-active --quiet "$UNIT"
systemctl is-enabled --quiet "$UNIT"
grep -qx "client-connect /usr/local/libexec/darban-ovpn-event" "$CONF"
connect "$LOG/a1.ovpn" "$LOG/after-restore.log"
disconnect
users_named() { /usr/local/lib/darban/darban-core users list --dir /var/lib/darban/users --identity /var/lib/darban/identity.json --search "$1" | awk -F '\t' -v n="$1" '$1 == "user" && $5 == n' | grep -c . || true; }
[[ $(users_named a1) == 1 ]] || { echo 'FAIL: the user deleted after the backup did not come back with it.'; exit 1; }
echo 'PASS: on a new server, the backup comes back, and a profile made before connects, also that of a user deleted after it.'
grep -qx 'local \* 1194 udp' "$CONF" && grep -qx 'local \* 4443 tcp' "$CONF"
if grep -q '^port \|^proto ' "$CONF"; then echo 'FAIL: the restored server.conf of both has a port or proto line.'; exit 1; fi
grep -qx 'explicit-exit-notify 1' "$CONF"
ss -H -ltn 'sport = :4443' | grep -q LISTEN
connect "$LOG/a1-tcp.ovpn" "$LOG/a1-tcp-after.log"; disconnect
grep -q 'TCP connection established' "$LOG/a1-tcp-after.log"
echo 'PASS: a backup of a server with UDP and TCP comes back with both, and a client connects over TCP.'
grep -qx 'TCP_MSS=1400' /etc/darban/config
grep -qx 'USER_ENDING_DAYS=7' /etc/darban/config
[[ $(grep -c -F 'tcp option maxseg size > 1400 tcp option maxseg size set 1400' /etc/darban/nat.nft) == 4 ]]
nft list chain ip darban forward | grep 'maxseg size set 1400' >/dev/null
darban status >"$LOG/mss-status.log" 2>&1 || true
grep 'TCP MSS for VPN traffic is limited to 1400 in both directions' "$LOG/mss-status.log" >/dev/null
echo 'PASS: the TCP MSS set before the backup comes back with it, in the NAT rules too, and Diagnostics report it.'
if connect "$LOG/b1.ovpn" "$LOG/revoked.log"; then echo 'FAIL: a client revoked before the backup connected.'; exit 1; fi
disconnect
journalctl -u "$UNIT" --since '-60s' --no-pager | grep -i 'certificate revoked' >/dev/null
echo 'PASS: a client revoked before the backup is still refused.'
darban status >"$LOG/status.log" || true
grep 'revocations and certificates issued after it cannot be known' "$LOG/status.log" >/dev/null
darban restore --acknowledge | grep 'Acknowledged' >/dev/null
darban status >"$LOG/status2.log" || true
if grep 'revocations and certificates issued after it cannot be known' "$LOG/status2.log" >/dev/null; then echo 'FAIL: the warning stayed after it was acknowledged.'; exit 1; fi
printf '1\nd1\n0\n' | darban >/dev/null
cp "$KEPT/$(cn_of d1).ovpn" "$LOG/d1.ovpn"
connect "$LOG/d1.ovpn" "$LOG/new-client.log"
disconnect
echo 'PASS: Diagnostics warn until the owner acknowledges, and the restored CA issues clients that connect.'

# The user OpenVPN runs as is this server's, never the backup's. A server set up before OpenVPN had a user of its own
# runs it as nobody: this one is made into such a server, takes the backup of a server with darban-openvpn, and keeps
# nobody. Then the other way: a new server takes the backup of that one, and keeps darban-openvpn.
runs_as darban-openvpn darban-openvpn || { echo 'FAIL: after the restores OpenVPN does not run as darban-openvpn.'; exit 1; }
sed -i 's/^user darban-openvpn$/user nobody/; s/^group darban-openvpn$/group nogroup/' "$CONF"
systemctl restart "$UNIT"
systemctl restart darban-events-setup.service darban-events.path
runs_as nobody nogroup
a1_id=$(cn_of a1)
own_backup() {
    # own_backup <file>: Backup now, opened with the owner's key. A server that has the key asks only whether to use it.
    local answer=$recipient
    if grep -qx "BACKUP_RECIPIENT=$recipient" /etc/darban/backup.conf 2>/dev/null; then answer=1; fi
    printf '8\n4\n%s\n0\n0\n' "$answer" | darban >"$1.log"
    grep 'Backup made:' "$1.log" >/dev/null
    rm -f "$1"
    age -d -i "$LOG/owner.key" -o "$1" "$(readlink -f "$BACKUPS/latest.tar.age")"
}
own_backup "$LOG/nobody.tar"
tar -xOf "$LOG/nobody.tar" server/server.conf | grep -x 'user nobody' >/dev/null
bash /usr/local/lib/darban/remove-server.sh --yes >"$LOG/remove3.log" 2>&1
bash setup/server-setup.sh --yes --host 127.0.0.1 --port 1194 >"$LOG/setup3.log" 2>&1
bash setup/install.sh >"$LOG/install3.log" 2>&1
printf '%s\n' "${host:-server}" | darban restore "$LOG/nobody.tar" --ca-from "$LOG/a1.ovpn" >"$LOG/restore-nobody.log" 2>&1 || { cat "$LOG/restore-nobody.log"; exit 1; }
runs_as darban-openvpn darban-openvpn || { echo 'FAIL: the backup of a server with nobody changed the user of OpenVPN here.'; grep -E '^(user|group) ' "$CONF"; exit 1; }
recorded "$LOG/a1.ovpn" "$LOG/a1-own.log" "$a1_id" || { echo 'FAIL: after that restore a connection was not recorded.'; exit 1; }
echo 'PASS: the backup of a server that ran OpenVPN as nobody, restored on a new server, keeps darban-openvpn there, and a client connects.'
own_backup "$LOG/own.tar"
tar -xOf "$LOG/own.tar" server/server.conf | grep -x 'user darban-openvpn' >/dev/null
sed -i 's/^user darban-openvpn$/user nobody/; s/^group darban-openvpn$/group nogroup/' "$CONF"
systemctl restart "$UNIT"
systemctl restart darban-events-setup.service darban-events.path
printf '2\n' | darban restore "$LOG/own.tar" --ca-fingerprint "$fp" >"$LOG/restore-own.log" 2>&1 || { cat "$LOG/restore-own.log"; exit 1; }
runs_as nobody nogroup || { echo 'FAIL: the backup of a server with darban-openvpn changed the user of OpenVPN here.'; grep -E '^(user|group) ' "$CONF"; exit 1; }
recorded "$LOG/a1.ovpn" "$LOG/a1-nobody.log" "$a1_id" || { echo 'FAIL: after the restore on a server with nobody a connection was not recorded.'; exit 1; }
echo 'PASS: the backup of a server with darban-openvpn, restored where OpenVPN runs as nobody, keeps nobody there, and a client connects.'

# DNS on this server, with the real Unbound and a real client, over a restore. The backup and this server ask two
# different DNS, both of this test, and each gives every name its own address. So the answer a client gets says which
# settings Unbound runs with: no answer, or that of the other DNS, fails the check.
dns_began=$SECONDS
NS=darban-dns
backup_dns=198.51.100.53 backup_answer=192.0.2.101
server_dns=203.0.113.53 server_answer=192.0.2.202
elsewhere=192.0.2.53
cat >"$LOG/upstreams.py" <<'PY'
import socket, struct, sys, threading
def serve(address, answer):
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.bind((address, 53))
    while True:
        data, peer = sock.recvfrom(4096)
        end = 12
        while end < len(data) and data[end]:
            end += data[end] + 1
        question = data[12:end + 5]
        if len(question) < 5:
            continue
        found = question[-4:-2] == b'\x00\x01'
        reply = data[:2] + struct.pack('>HHHHH', 0x8180, 1, found, 0, 0) + question
        if found:
            reply += b'\xc0\x0c' + struct.pack('>HHIH', 1, 1, 60, 4) + socket.inet_aton(answer)
        sock.sendto(reply, peer)
for pair in sys.argv[1:]:
    threading.Thread(target=serve, args=pair.split('=')).start()
PY
cat >"$LOG/ask.py" <<'PY'
# The address a DNS gives for a name nobody asked before, or "none".
import os, socket, struct, sys, time
name = os.urandom(8).hex().encode()
ident = os.urandom(2)
query = ident + struct.pack('>HHHHH', 0x0100, 1, 0, 0, 0) + bytes([len(name)]) + name + b'\x07example\x03com\x00\x00\x01\x00\x01'
for attempt in range(3):
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.settimeout(2)
    try:
        sock.connect((sys.argv[1], 53))
        sock.send(query)
        data = sock.recv(4096)
    except OSError:
        # A port that is not open yet refuses at once: the wait makes the three tries last some seconds.
        time.sleep(1)
        continue
    flags, _, answers = struct.unpack('>HHH', data[2:8])
    if data[:2] == ident and flags & 0xF == 0 and answers == 1:
        print(socket.inet_ntoa(data[len(query) + 12:len(query) + 16]))
        sys.exit()
print('none')
PY
ask() { python3 -I "$LOG/ask.py" "$1"; }
names_over_vpn() {
    # names_over_vpn <log>: a1 connects from a network of its own, and asks for a name twice: the DNS it is told to ask,
    # and a DNS elsewhere, where none answers, so an answer comes only when this server sends the question to its own.
    # Sets NAMES to both answers.
    NAMES='no tunnel'
    CLIENT_IN=(ip netns exec "$NS")
    if connect "$LOG/a1-dns.ovpn" "$1"; then
        NAMES='not told to ask this server'
        if grep -q "dhcp-option DNS ${gateway}[,']" "$1"; then
            ip netns exec "$NS" ip route add "$elsewhere/32" dev tun9
            NAMES="$(ip netns exec "$NS" python3 -I "$LOG/ask.py" "$gateway") $(ip netns exec "$NS" python3 -I "$LOG/ask.py" "$elsewhere")"
        fi
    fi
    disconnect
    CLIENT_IN=()
}
names_are() {
    # names_are <answer> <when>: a client gets that answer both times.
    names_over_vpn "$LOG/dns-client.log"
    [[ $NAMES == "$1 $1" ]] && return 0
    echo "FAIL: $2, a client that asks for a name gets: $NAMES; wanted $1 twice."
    cat /etc/unbound/unbound.conf.d/darban.conf || true
    journalctl -u unbound.service -n 30 --no-pager || true
    exit 1
}
dns_set() { darban settings set "$1" >"$LOG/dns-set.log" 2>&1 || { cat "$LOG/dns-set.log"; echo "FAIL: $1 was not set."; exit 1; }; }
gateway=$(awk '$1 == "server" {print $2; exit}' "$CONF")
gateway=${gateway%.0}.1
ip addr add "$backup_dns/32" dev lo
ip addr add "$server_dns/32" dev lo
python3 -I "$LOG/upstreams.py" "$backup_dns=$backup_answer" "$server_dns=$server_answer" >"$LOG/upstreams.log" 2>&1 &
upstreams=$!
[[ $(ask "$backup_dns") == "$backup_answer" && $(ask "$server_dns") == "$server_answer" ]] || { cat "$LOG/upstreams.log"; echo 'FAIL: the two DNS of this test do not answer.'; exit 1; }
ip netns add "$NS"
ip link add dns0 type veth peer name dns1
ip link set dns1 netns "$NS"
ip addr add 198.18.0.1/30 dev dns0
ip link set dns0 up
ip netns exec "$NS" ip link set lo up
ip netns exec "$NS" ip addr add 198.18.0.2/30 dev dns1
ip netns exec "$NS" ip link set dns1 up
sed 's/^remote .*/remote 198.18.0.1 1194/' "$LOG/a1.ovpn" >"$LOG/a1-dns.ovpn"
# The two DNS sign nothing, so the DNSSEC check is off.
dns_set dns_dnssec=no
dns_set "dns_upstream=$backup_dns"
dns_set dns_server=yes
names_are "$backup_answer" 'before the backup'
own_backup "$LOG/dns.tar"
dns_set "dns_upstream=$server_dns"
names_are "$server_answer" 'after the backup, with another DNS set'
# The restore stops once OpenVPN runs with the restored files, as at a crash. Unbound has the settings of the backup by
# then, so there is something to undo.
printf '2\n' | DARBAN_TEST_RESTORE_STOP=after:started darban restore "$LOG/dns.tar" --ca-fingerprint "$fp" >"$LOG/dns-stopped.log" 2>&1 || true
grep -qx 'state=starting' /var/lib/darban/restore.journal || { cat "$LOG/dns-stopped.log"; echo 'FAIL: the restore did not stop half way.'; exit 1; }
half=$(ask "$gateway")
[[ $half == "$backup_answer" ]] || { echo "FAIL: half way, Unbound does not have the settings of the backup: $half"; exit 1; }
darban restore --rollback >"$LOG/dns-undone.log" 2>&1 || { cat "$LOG/dns-undone.log"; exit 1; }
grep -q 'The restore was undone' "$LOG/dns-undone.log"
[[ ! -e /var/lib/darban/restore.journal ]]
names_are "$server_answer" 'after a restore that stopped half way and was undone'
systemctl is-enabled --quiet unbound.service
echo 'PASS: a restore that stops half way and is undone leaves the DNS of this server as it was, and a client gets its answers.'
printf '2\n' | darban restore "$LOG/dns.tar" --ca-fingerprint "$fp" >"$LOG/dns-restored.log" 2>&1 || { cat "$LOG/dns-restored.log"; exit 1; }
names_are "$backup_answer" 'after the restore'
systemctl is-enabled --quiet unbound.service
echo 'PASS: after a restore Unbound asks the DNS of the backup, and a client gets its answers.'
# The check itself: without Unbound the same client gets no answer.
systemctl stop unbound.service
names_over_vpn "$LOG/dns-client.log"
[[ $NAMES == 'none none' ]] || { echo "FAIL: with Unbound stopped a client still gets: $NAMES"; exit 1; }
kill "$upstreams"
ip netns del "$NS"
echo "PASS: with Unbound stopped the same client gets no answer. The DNS checks took $((SECONDS - dns_began)) seconds."
echo 'All restore checks passed.'
