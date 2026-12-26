#!/usr/bin/env bash
# Removes Darban OVPN only. OpenVPN, the PKI, the CRL, server.conf and client profiles are kept.
set -Eeuo pipefail
LIB=/usr/local/lib/darban
SBIN=/usr/local/sbin
UNITS=/etc/systemd/system
LINKS=/run/darban-links
# The addresses of the links, which only root reads.
LINK_URLS=/run/darban-link-urls
CONFIG_DIR=/etc/darban
LE_DIR=/etc/letsencrypt
# The deploy hook this tool puts in certbot's renewal file of the links' certificate.
RENEW_HOOK='/usr/local/sbin/darban reload-links'
CERT_NAME=darban-ovpn-links
# The script OpenVPN runs for connection events; it stays, with its lines in server.conf.
EVENT_SCRIPT=/usr/local/libexec/darban-ovpn-event
PENDING_CHANGE=/var/lib/darban/settings/pending
# What stays: the users, managers and programs; the backups of the CA; the profiles; and acme.sh, where the tool got it.
STATE_DIR=/var/lib/darban
PKI_BACKUPS=/var/backups/darban-pki
OUT_DIR=/root/openvpn-clients
ACME_HOME=/var/lib/darban-acme
# The opened backup a program uploads for a restore, which goes.
RESTORE_UPLOADS=/run/darban-restore

[[ ${1:-} == --yes ]] || { echo 'This removes the Darban OVPN tool. To confirm: uninstall.sh --yes' >&2; exit 2; }
[[ $EUID == 0 ]] || { echo 'Run with sudo/root.' >&2; exit 1; }
# A change of settings that waits for its confirmation is rolled back by this tool, from a timer or at boot: without the
# tool it would stay for good, unconfirmed. Only remove-server.sh, which removes OpenVPN too, passes --everything.
if [[ ${2:-} != --everything && -d $PENDING_CHANGE ]]; then
    echo 'A change of settings waits for its confirmation. Confirm it, or let it roll back, before uninstalling the tool. See it: sudo darban settings pending' >&2
    echo 'Nothing was changed.' >&2
    exit 1
fi
# The library beside this script, read now: it is removed below.
here=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)
# shellcheck source=lib/common.sh
if [[ -r $here/common.sh ]]; then source "$here/common.sh"; fi
# The timer for the next file kept on the server, before anything else: it would start a tool that is going.
systemctl stop darban-expire.timer >/dev/null 2>&1 || true

# The links' Let's Encrypt certificate stays, and certbot goes on renewing it. Only this tool's hook in its
# renewal file goes, since the program it runs is removed: the certificate of this tool's own name, and any the
# setup recorded. A hook someone else set stays.
kept_certs=()
hook_left=()
while IFS= read -r name; do
    [[ -n $name && -f $LE_DIR/renewal/$name.conf ]] || continue
    kept_certs+=("$name")
    if ! declare -F darban_renew_hook >/dev/null \
        || ! darban_renew_hook absent "$LE_DIR/renewal/$name.conf" "$RENEW_HOOK" "${DARBAN_RENEW_HOOK_OLD:-systemctl try-restart darban-links.service}"; then
        hook_left+=("$name")
    fi
done < <({ printf '%s\n' "$CERT_NAME"; awk '$1=="certbot_cert" && $2 ~ /^[A-Za-z0-9._-]+$/ {print $2}' "$CONFIG_DIR/.server-setup-started" 2>/dev/null || true; } | sort -u)

# Connection events: their units and queue go. The script and its lines in server.conf stay, so OpenVPN needs no
# restart and every connection goes on: without its queue, the script writes nothing and exits 0.
events_kept=0
server_conf=${DARBAN_SERVER_CONF:-/etc/openvpn/server/server.conf}
if grep -q "^client-connect $EVENT_SCRIPT\$" "$server_conf" 2>/dev/null; then events_kept=1; fi
if declare -F darban_events_units_remove >/dev/null; then
    darban_events_units_remove "$UNITS"
else
    systemctl stop darban-expire.timer >/dev/null 2>&1 || true
    for unit in darban-events.path darban-watch.path darban-sweep.path darban-sweep.timer darban-watch.service darban-events.service darban-sweep.service darban-expire.service darban-events-setup.service 'run-darban\x2devents.mount'; do
        systemctl disable --now "$unit" >/dev/null 2>&1 || true
        rm -f -- "$UNITS/$unit"
    done
fi
# The counters of what each client moved, in a table of their own. The rules that give clients internet stay.
nft delete table ip darban_volume >/dev/null 2>&1 || true
# The ways in of programs: the socket, the SSH account with its processes and home, the group, and their units. A request
# under way is ended too, since its program goes. A group or an account of that name this tool did not make stays.
systemctl stop 'darban-api@*.service' >/dev/null 2>&1 || true
if declare -F darban_api_remove >/dev/null; then
    darban_api_remove "$UNITS" || echo 'WARNING: the account or the group darban-api could not be removed. See: getent passwd darban-api; getent group darban-api' >&2
fi
systemctl disable --now darban-crl.timer >/dev/null 2>&1 || true
systemctl disable --now darban-geo.timer >/dev/null 2>&1 || true
systemctl disable darban-settings-boot.service >/dev/null 2>&1 || true
# Enabled only while port-share is on; its drop-in goes with it.
systemctl disable --now darban-links.service >/dev/null 2>&1 || true
rm -rf -- "$UNITS/darban-links.service.d"
rm -f -- "$UNITS/darban-crl.timer" "$UNITS/darban-crl.service" "$UNITS/darban-links.service" "$UNITS/darban-backup.service" \
    "$UNITS/darban-geo.timer" "$UNITS/darban-geo.service" "$UNITS/darban-settings-boot.service"
# Links hold copies of profiles with private keys.
rm -rf -- "$LINKS" "$LINK_URLS"
# The user and the group the link service ran as, once it has stopped; ones this tool did not make stay.
if declare -F darban_link_account_remove >/dev/null; then
    darban_link_account_remove || echo 'WARNING: the account or the group darban-link could not be removed. See: getent passwd darban-link; getent group darban-link' >&2
fi
# The user OpenVPN runs as stays while server.conf names it, or OpenVPN still runs as it: OpenVPN would not start without
# it. remove-server.sh has stopped OpenVPN and removed server.conf before this.
openvpn_user_kept=0
if declare -F darban_openvpn_account_remove >/dev/null && darban_openvpn_account_ours; then
    if darban_openvpn_account_named || { [[ ${2:-} != --everything ]] && pgrep -u "$DARBAN_OPENVPN_NAME" >/dev/null 2>&1; }; then
        openvpn_user_kept=1
    elif ! darban_openvpn_account_remove; then
        echo 'WARNING: the account or the group darban-openvpn could not be removed. See: getent passwd darban-openvpn; getent group darban-openvpn' >&2
    fi
fi
systemctl daemon-reload >/dev/null 2>&1 || true
# The folders of a restore, a drill or a backup that stopped hold a CA key in the clear, and only this tool would delete
# them later. An unfinished restore still needs its own, for a new install to finish it.
if [[ ! -e $STATE_DIR/restore.journal ]]; then
    find "$STATE_DIR" -mindepth 1 -maxdepth 1 -type d '(' -name '.restore-stage.*' -o -name '.drill.*' ')' -exec rm -rf -- {} + 2>/dev/null || true
    find "$PKI_BACKUPS" -mindepth 1 -maxdepth 1 -type d -name '.new.*' -exec rm -rf -- {} + 2>/dev/null || true
    rm -rf -- "$RESTORE_UPLOADS"
fi
rm -f -- "$SBIN/darban" "$SBIN/darban-crl-maintain" /usr/local/libexec/darban-backup-send
rm -rf -- "$LIB"

cat <<'EOF'
Darban OVPN was removed.

Kept: OpenVPN, /root/pki, the CRL and server.conf.
EOF
if [[ -e $CONFIG_DIR/nat.nft ]]; then
    printf '\nKept, and the VPN needs it. Do not delete it while the VPN is in use:\n'
    printf '  %s   (the rules that give clients internet, and the settings)\n' "$CONFIG_DIR"
else
    printf '\nKept, for a new install of the tool:\n'
    printf '  %s   (the settings)\n' "$CONFIG_DIR"
fi
if (( openvpn_user_kept )); then
    printf '\nKept, and OpenVPN does not start without it:\n  %s   (the system user OpenVPN runs as)\n' "$DARBAN_OPENVPN_NAME"
fi
if [[ -d $STATE_DIR ]]; then
    printf '\nKept, so a new install of the tool finds them again. Delete it only if you will not install the tool again:\n'
    printf '  %s   (the users and their limits, what they have used, the managers and the programs)\n' "$STATE_DIR"
fi
cat <<'EOF'

Kept, delete these yourself if unwanted:
  /root/openvpn-clients   (profiles that contain private keys)
  /var/backups/darban     (older copies of the tool)
  /var/backups/darban-pki (backups of the CA; the .age files are encrypted)
EOF
if [[ -e $STATE_DIR/restore.journal ]]; then
    printf '\nA restore is unfinished. Install the tool again, then finish it: sudo darban restore --resume\n\n'
fi
for path in "$PKI_BACKUPS"/pre-restore-*; do
    [[ -d $path ]] || continue
    printf '  %s   (the CA a restore replaced, NOT encrypted; nothing deletes it by itself any more)\n' "$path"
done
# By the records of the copies this tool made in the homes of SSH users.
for entry in "$OUT_DIR"/.homecopy.*; do
    [[ -f $entry && ! -L $entry ]] || continue
    path=$(sed -n 's/^path=//p' "$entry") || path=''
    if [[ -n $path && ( -e $path || -L $path ) ]]; then
        printf '  %s   (a copy of a profile, with a private key; nothing deletes it by itself any more)\n' "$path"
    fi
done
if [[ -d $ACME_HOME ]]; then
    printf '  %s   (acme.sh and the certificate it got for the links; its timer still renews it)\n' "$ACME_HOME"
    printf '    To stop the timer: sudo systemctl disable --now darban-acme.timer\n'
fi
for name in "${kept_certs[@]}"; do
    printf '  %s/live/%s   (the links'"'"' Let'"'"'s Encrypt certificate; certbot still renews it)\n' "$LE_DIR" "$name"
    printf '    To delete it: sudo certbot delete --cert-name %s\n' "$name"
done
if (( events_kept )); then
    removal="\\#$EVENT_SCRIPT#d"
    if grep -qx 'script-security 2' "$CONFIG_DIR/.event-lines" 2>/dev/null; then removal+='; /^script-security 2$/d'; fi
    printf '\nKept, so connections go on without a restart:\n'
    printf '  %s   (OpenVPN runs it at each connection; it no longer records anything)\n' "$EVENT_SCRIPT"
    printf '  its lines in %s: client-connect and client-disconnect%s\n' "$server_conf" \
        "$(grep -qx 'script-security 2' "$CONFIG_DIR/.event-lines" 2>/dev/null && printf ', and script-security 2')"
    printf '  A new install of the tool uses them again.\n'
    printf "  To remove them, in this order: sudo sed -i '%s' %s && sudo systemctl restart openvpn-server@server && sudo rm %s\n" \
        "$removal" "$server_conf" "$EVENT_SCRIPT"
fi
if [[ -e $CONFIG_DIR/backup-send.conf ]]; then
    printf '\nKept: %s/backup-send.conf   (the passwords and tokens for sending backups elsewhere; delete it if you no longer use them)\n' "$CONFIG_DIR"
    printf '  The small files darban-send-* in %s/backup-hooks no longer work. Delete them too.\n' "$CONFIG_DIR"
fi
if [[ -e $(dirname -- "$server_conf")/darban-denied ]]; then
    printf '\nKept: %s/darban-denied   (the profiles of users who are suspended, whose time is up or whose volume is used up, which the kept script above still refuses)\n' "$(dirname -- "$server_conf")"
    printf '  To let them connect again, empty it: sudo rm %s/darban-denied\n' "$(dirname -- "$server_conf")"
fi
for name in "${hook_left[@]}"; do
    printf 'WARNING: could not remove this tool'"'"'s hook from %s/renewal/%s.conf. Delete the line "renew_hook = %s" there yourself.\n' "$LE_DIR" "$name" "$RENEW_HOOK" >&2
done
cat <<'EOF'

Nothing renews the CRL any more. Renew it yourself before it expires, or OpenVPN may refuse clients.
EOF
