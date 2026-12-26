#!/usr/bin/env bash
# Removes what setup/server-setup.sh created: OpenVPN, the CA, client profiles, NAT, and this tool.
# It works only from the record that setup left, so a server it did not set up is never touched.
# Packages are removed only if setup added them and nothing else would be removed along with them.
#   remove-server.sh --yes [--backup] [--kernel] [--keep-certificate]
#   remove-server.sh --kernel-status   prints: removable, running or none
set -Euo pipefail
umask 077

PKI=/root/pki
SERVER_DIR=/etc/openvpn/server
OUT_DIR=/root/openvpn-clients
CONFIG_DIR=/etc/darban
APT_KEY=/etc/apt/keyrings/openvpn-repo-public.asc
APT_LIST=/etc/apt/sources.list.d/openvpn-aptrepo.list
SYSCTL_FILE=/etc/sysctl.d/99-darban.conf
MODULES_FILE=/etc/modules-load.d/darban-ovpn.conf
NAT_UNIT=/etc/systemd/system/darban-nat.service
BACKUP_DIR=/root
TOOL_BACKUPS=/var/backups/darban
SETUP_LOG=/var/log/darban-setup.log
LOCK_FILE=/run/darban.lock
UNIT=openvpn-server@server.service
MARKER=$CONFIG_DIR/.server-setup-started
CERT_LOG=/var/lib/darban/link-certificates.log
# What the tool keeps of this server: the users, their limits and what they have used, the names of the clients, when each was seen, the
# managers and the programs with their keys, the jobs, the events, and a change of settings that waits.
STATE_DIR=/var/lib/darban
# The marks that the groups of programs and of the link service are this tool's, each a GID.
API_MARK=$STATE_DIR/api-group
LINK_MARK=$STATE_DIR/link-group
# The encrypted backups of the CA, which stay, and beside them what a restore replaced, which is not encrypted.
PKI_BACKUPS=/var/backups/darban-pki
# The opened backup a program uploads for a restore.
RESTORE_UPLOADS=/run/darban-restore
# The script OpenVPN ran for connection events.
EVENT_SCRIPT=/usr/local/libexec/darban-ovpn-event
# acme.sh, which the tool installs only on a server without snap, with all it got, and the timer that renews it.
ACME_HOME=/var/lib/darban-acme
ACME_UNITS=/etc/systemd/system
export DEBIAN_FRONTEND=noninteractive NEEDRESTART_MODE=l

FAILED=()
KEPT=()
KEPT_FILES=''
TO_PURGE=()
HOME_COPIES_KEPT=()
here=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)
try() { "$@" || FAILED+=("$*"); }
recorded() { awk -v kind="$1" '$1==kind && $2 ~ /^[a-z0-9][a-z0-9+.:-]+$/ {print $2}' "$MARKER" | sort -u; }
base_names() { sed 's/:.*//' | sort -u; }

kernel_status() {
    local list
    list=$(recorded kernel)
    if [[ -z $list ]]; then echo none; return 0; fi
    if grep -Fxq -- "linux-image-$(uname -r)" <<<"$list"; then echo running; else echo removable; fi
}
apt_exact() {
    # apt_exact <purge|remove> <package>...: exactly these packages, or none if apt would have to remove anything
    # else too.
    local action=$1 removed extra
    shift
    (( $# > 0 )) || return 0
    if ! removed=$(apt-get -s "$action" "$@" | awk '$1=="Remv" {print $2}' | base_names); then
        FAILED+=("simulating the removal of: $*")
        return 0
    fi
    extra=$(grep -Fvx -f <(printf '%s\n' "$@" | base_names) <<<"$removed" || true)
    if [[ -n $extra ]]; then
        KEPT+=("$* (removing them would also remove: ${extra//$'\n'/ })")
        return 0
    fi
    try apt-get -o DPkg::Lock::Timeout=300 -y -q "$action" "$@"
}
purge_exact() { apt_exact purge "$@"; }
# certbot's packages: purging them deletes /etc/letsencrypt, and with it a certificate that is kept.
CERTBOT_PACKAGES='certbot|python3-certbot'
remove_kept_certbot() {
    # remove_kept_certbot <package>...: when the certificate is kept, certbot's packages are removed, not purged,
    # so /etc/letsencrypt stays. The other packages land in TO_PURGE, for a purge as usual. It runs in this shell,
    # not in a subshell, so what apt_exact adds to FAILED and KEPT reaches the summary.
    local -a keep=()
    local pkg
    TO_PURGE=()
    for pkg in "$@"; do
        [[ -n $pkg ]] || continue
        if (( KEEP_CERT )) && [[ ${pkg%%:*} =~ ^($CERTBOT_PACKAGES)$ ]]; then keep+=("$pkg"); else TO_PURGE+=("$pkg"); fi
    done
    apt_exact remove "${keep[@]}" >&2
}
home_copies_remove() {
    # home_copies_remove: the copies of profiles this tool made in the homes of SSH users, by the records beside the
    # profiles, with the check of the tool itself (home_copy_drop, lib/darban/shares.sh): a copy goes only while it is the
    # very file the tool made, never through a link. Prints the path of each one that stays.
    [[ -r $here/modules/core.sh && -r $here/modules/shares.sh ]] || return 0
    (
        # shellcheck source=lib/darban/core.sh
        source "$here/modules/core.sh"
        # shellcheck source=lib/darban/shares.sh
        source "$here/modules/shares.sh"
        audit() { logger -t darban -p authpriv.notice -- "$*" 2>/dev/null || true; }
        HC_DONE='' HC_KEPT=''
        while IFS= read -r entry; do
            home_copy_read "$entry" || continue
            home_copy_drop "$entry" 'everything was removed' >/dev/null || true
            if [[ -e $HC_PATH || -L $HC_PATH ]]; then printf '%s\n' "$HC_PATH"; fi
        done < <(home_copy_entries)
    )
}
state_remove() {
    # state_remove: everything in $STATE_DIR but the marks of the accounts, which uninstall.sh reads and deletes, and the
    # record of the certificates issued when the certificate is kept.
    local -a keep=('!' -name "${API_MARK##*/}" '!' -name "${LINK_MARK##*/}")
    [[ -d $STATE_DIR && ! -L $STATE_DIR ]] || return 0
    if (( KEEP_CERT )); then keep+=('!' -name "${CERT_LOG##*/}"); fi
    find "$STATE_DIR" -mindepth 1 -maxdepth 1 "${keep[@]}" -exec rm -rf -- {} +
}

ALLOW=0 BACKUP=0 KERNEL=0 KEEP_CERT=0
case "$#:${1:-}" in
    1:--kernel-status)
        [[ -r $MARKER ]] || { echo none; exit 0; }
        kernel_status
        exit 0 ;;
esac
while (( $# )); do
    case $1 in
        --yes) ALLOW=1 ;;
        --backup) BACKUP=1 ;;
        --kernel) KERNEL=1 ;;
        --keep-certificate) KEEP_CERT=1 ;;
        *) printf 'Usage: remove-server.sh --yes [--backup] [--kernel] [--keep-certificate]\n' >&2; exit 2 ;;
    esac
    shift
done
(( ALLOW )) || { echo 'This permanently removes OpenVPN, the CA and all client profiles. To confirm: remove-server.sh --yes' >&2; exit 2; }
[[ $EUID == 0 ]] || { echo 'Run with sudo/root.' >&2; exit 1; }
[[ -r $MARKER ]] || { echo 'This server was not set up by server-setup.sh, so nothing was removed.' >&2; exit 1; }
if (( KERNEL )) && [[ $(kernel_status) != removable ]]; then
    echo 'The kernel cannot be removed: the system is running it, or setup did not install one. Nothing was removed.' >&2
    exit 1
fi

# The CA lock: inherited from the menu, or taken here, so the daily CRL job cannot run in the middle.
if ! { true >&9; } 2>/dev/null; then exec 9>>"$LOCK_FILE"; fi
flock -w 60 9 || { echo 'Another Darban operation is running. Try again in a minute.' >&2; exit 1; }
# As the menu refuses: the restore holds the only copy of what it moved, and only the tool can finish it.
if [[ -e $STATE_DIR/restore.journal ]]; then
    echo 'A restore is unfinished, so nothing was removed. Finish it: sudo darban restore --resume, or undo it: sudo darban restore --rollback' >&2
    exit 1
fi
# Said before anything goes: what is behind a link belongs to a place this script does not know.
if [[ -L $STATE_DIR ]]; then
    printf '%s is a link, so nothing was removed. Put its folder there instead of the link, then run this again.\n' "$STATE_DIR" >&2
    exit 1
fi

backup_file=''
if (( BACKUP )); then
    backup_file=$BACKUP_DIR/darban-backup-$(date -u +%Y%m%dT%H%M%S).tar.gz
    paths=()
    for path in "$PKI" "$SERVER_DIR" "$OUT_DIR" "$CONFIG_DIR" "$STATE_DIR"; do
        if [[ -e $path ]]; then paths+=("$path"); fi
    done
    # A program may write in $STATE_DIR meanwhile, and tar then fails: it is tried again. The folders of a restore or a
    # drill that stopped are no part of this server.
    backed_up=0
    for attempt in 1 2 3; do
        if tar --exclude="$STATE_DIR/.restore-stage.*" --exclude="$STATE_DIR/.drill.*" -czPf "$backup_file" -- "${paths[@]}"; then backed_up=1; break; fi
        if (( attempt < 3 )); then sleep 1; fi
    done
    (( backed_up )) || { echo 'The backup failed, so nothing was removed.' >&2; rm -f -- "$backup_file"; exit 1; }
    chmod 600 "$backup_file"
    printf 'Backup written: %s\n' "$backup_file"
fi

# Read the record first: it is deleted further down, and a failure must leave it for another attempt.
mapfile -t added_packages < <(recorded package)
mapfile -t added_deps < <(recorded dep)
mapfile -t added_kernel < <(recorded kernel)
forward_before=$(awk '$1=="ip_forward_before" {print $2}' "$MARKER")
ufw_port=$(awk '$1=="ufw_port" {print $2}' "$MARKER")
ufw_tcp_port=$(awk '$1=="ufw_tcp_port" {print $2}' "$MARKER")
ufw_iface=$(awk '$1=="ufw_iface" {print $2}' "$MARKER")
ufw_dns=$(awk '$1=="ufw_dns" {print $2}' "$MARKER")
# A rule recorded "tagged" carries the setup's comment; it is deleted only while it still does, so a rule the owner
# added or replaced since stays. A record from before the comment existed has no word, and is deleted as it was.
ufw_port_tagged=$(awk '$1=="ufw_port" {print $3}' "$MARKER")
ufw_tcp_port_tagged=$(awk '$1=="ufw_tcp_port" {print $3}' "$MARKER")
ufw_iface_tagged=$(awk '$1=="ufw_iface" {print $3}' "$MARKER")
ufw_dns_tagged=$(awk '$1=="ufw_dns" {print $3}' "$MARKER")
mapfile -t certificates < <(awk '$1=="certbot_cert" && $2 ~ /^[A-Za-z0-9._-]+$/ {print $2}' "$MARKER" | sort -u)
mapfile -t apt_added < <(awk '$1=="apt_added" {print $2}' "$MARKER")
mapfile -t apt_saved < <(awk '$1=="apt_saved" {print $2}' "$MARKER")
certbot_venv=$(awk '$1=="certbot_venv" {print $2}' "$MARKER")
# The test certificates from Let's Encrypt's staging server, which nothing uses, and acme.sh with its folder.
mapfile -t staging_certs < <(awk '$1=="staging_cert" && $2 ~ /^[A-Za-z0-9._-]+$/ {print $2}' "$MARKER" | sort -u)
acme_home=$(awk '$1=="acme_sh" {print $2; exit}' "$MARKER")
# The client names, read before the CA goes: only their profiles leave the profile folder.
mapfile -t client_names < <(awk -F '\t' 'NF>=6 && $6 ~ /\/CN=/ {cn=$6; sub(/^.*\/CN=/,"",cn); sub(/\/.*/,"",cn); print cn}' "$PKI/index.txt" 2>/dev/null | sort -u)

echo 'Stopping OpenVPN and NAT...'
# The timer for the next kept file first: it would start a check of files that are about to go.
systemctl stop darban-expire.timer >/dev/null 2>&1 || true
# And the timer of a change of settings that waits: it would put files back into what is being removed.
systemctl stop 'darban-settings-rollback-*.timer' >/dev/null 2>&1 || true
# Then everything else of this tool that writes in $STATE_DIR: what starts the others first.
for unit in darban-api.socket darban-events.path darban-watch.path darban-sweep.path darban-watch.service darban-sweep.timer darban-crl.timer darban-geo.timer 'darban-api@*.service' 'darban-job-*.service' \
    'darban-settings-rollback-*.service' darban-events.service darban-sweep.service darban-expire.service darban-crl.service darban-geo.service \
    darban-backup.service darban-links.service; do
    systemctl stop "$unit" >/dev/null 2>&1 || true
done
systemctl disable --now "$UNIT" >/dev/null 2>&1 || true
systemctl disable --now darban-nat.service >/dev/null 2>&1 || true
modprobe -r ovpn >/dev/null 2>&1 || true
try rm -f -- "$NAT_UNIT" "$SYSCTL_FILE" "$MODULES_FILE"
systemctl daemon-reload >/dev/null 2>&1 || true
# Only undone if setup is what turned it on; other software on this server may need it.
if [[ $forward_before == 0 ]]; then sysctl -q -w net.ipv4.ip_forward=0 >/dev/null 2>&1 || true; fi

# Only the rules the setup added; anything else in ufw stays.
if command -v ufw >/dev/null; then
    ufw_rules=$(ufw status 2>/dev/null || true)
    if [[ $ufw_port =~ ^[0-9]+$ ]] && { [[ $ufw_port_tagged != tagged ]] || grep -Eq "^$ufw_port/udp[[:space:]].*#[[:space:]]*Darban-OVPN$" <<<"$ufw_rules"; }; then
        ufw delete allow "$ufw_port/udp" >/dev/null 2>&1 || true
    fi
    if [[ $ufw_tcp_port =~ ^[0-9]+$ ]] && { [[ $ufw_tcp_port_tagged != tagged ]] || grep -Eq "^$ufw_tcp_port/tcp[[:space:]].*#[[:space:]]*Darban-OVPN$" <<<"$ufw_rules"; }; then
        ufw delete allow "$ufw_tcp_port/tcp" >/dev/null 2>&1 || true
    fi
    if [[ $ufw_iface =~ ^[A-Za-z0-9_.@-]+$ ]] && { [[ $ufw_iface_tagged != tagged ]] || grep -Eq "on ${ufw_iface}[[:space:]].*ALLOW FWD.*on tun0.*#[[:space:]]*Darban-OVPN$" <<<"$ufw_rules"; }; then
        ufw route delete allow in on tun0 out on "$ufw_iface" >/dev/null 2>&1 || true
    fi
    if [[ $ufw_dns == tun0 ]] && { [[ $ufw_dns_tagged != tagged ]] || grep -Eq "^53 on tun0[[:space:]].*#[[:space:]]*Darban-OVPN$" <<<"$ufw_rules"; }; then
        ufw delete allow in on tun0 to any port 53 >/dev/null 2>&1 || true
    fi
fi
# DNS on this server: the tool's file of Unbound and its drop-in. Unbound itself goes with the packages, when the tool
# installed it; one that was here before goes on without them.
if [[ -e /etc/unbound/unbound.conf.d/darban.conf || -e /etc/systemd/system/unbound.service.d/darban.conf ]]; then
    try rm -f -- /etc/unbound/unbound.conf.d/darban.conf /etc/systemd/system/unbound.service.d/darban.conf /etc/unbound/darban.rpz
    rmdir /etc/systemd/system/unbound.service.d 2>/dev/null || true
    systemctl daemon-reload >/dev/null 2>&1 || true
    systemctl try-restart unbound.service >/dev/null 2>&1 || true
fi

# port-share: the folder OpenVPN wrote its files in, its tmpfiles entry, and the link service kept up for it.
if [[ -e /etc/tmpfiles.d/darban-port-share.conf || -e /etc/systemd/system/darban-links.service.d/darban-port-share.conf ]]; then
    systemctl disable --now darban-links.service >/dev/null 2>&1 || true
    try rm -f -- /etc/tmpfiles.d/darban-port-share.conf /etc/systemd/system/darban-links.service.d/darban-port-share.conf
    rmdir /etc/systemd/system/darban-links.service.d 2>/dev/null || true
    try rm -rf -- /run/darban-port-share
    systemctl daemon-reload >/dev/null 2>&1 || true
fi

# The certificates for temporary links that this tool got, then the certbot it installed, if any. A kept
# certificate stays in /etc/letsencrypt with the record of what was issued, and a new install uses it again:
# Let's Encrypt gives 5 a week for one address, and deleting one does not give it back.
if (( KEEP_CERT )); then
    for name in "${certificates[@]}"; do
        until=$(openssl x509 -in "/etc/letsencrypt/live/$name/cert.pem" -noout -enddate 2>/dev/null | cut -d= -f2)
        until=$(date -u -d "$until" +%Y-%m-%d 2>/dev/null || true)
        printf 'Kept the Let'"'"'s Encrypt certificate %s in /etc/letsencrypt%s; a new install here uses it again.\n' "$name" "${until:+, valid until $until}"
        if grep -Eqx '(package|snap) certbot' "$MARKER"; then
            printf 'The certbot this setup installed is removed, so nothing renews it; a new install renews it when a link needs it.\n'
        else
            printf 'certbot still renews it. Its hook to this tool goes with the tool, and a new install adds it back.\n'
        fi
        printf 'To delete it: sudo rm -rf /etc/letsencrypt/live/%s /etc/letsencrypt/archive/%s /etc/letsencrypt/renewal/%s.conf %s\n' \
            "$name" "$name" "$name" "$CERT_LOG"
    done
else
    for name in "${certificates[@]}"; do
        for bin in /snap/bin/certbot "${certbot_venv:+$certbot_venv/bin/certbot}" "$(command -v certbot 2>/dev/null || true)"; do
            if [[ -n $bin && -x $bin ]]; then "$bin" delete --non-interactive --cert-name "$name" >/dev/null 2>&1 || true; break; fi
        done
    done
    rm -f -- "$CERT_LOG"
    rmdir -- "${CERT_LOG%/*}" 2>/dev/null || true
fi
# A test certificate from the staging server goes in every case: it cannot serve a link.
for name in "${staging_certs[@]}"; do
    for bin in /snap/bin/certbot "${certbot_venv:+$certbot_venv/bin/certbot}" "$(command -v certbot 2>/dev/null || true)"; do
        if [[ -n $bin && -x $bin ]]; then "$bin" delete --non-interactive --cert-name "$name" >/dev/null 2>&1 || true; break; fi
    done
done
# acme.sh, only from the folder this tool gives it, with its account, what it got and its staging test, and the
# timer of this tool that renews it. Nothing of it is in root's home or crontab.
if [[ $acme_home == "$ACME_HOME" ]]; then
    systemctl disable --now darban-acme.timer >/dev/null 2>&1 || true
    try rm -f -- "$ACME_UNITS/darban-acme.timer" "$ACME_UNITS/darban-acme.service"
    systemctl daemon-reload >/dev/null 2>&1 || true
    try rm -rf -- "$ACME_HOME"
    printf 'Removed acme.sh, which this setup installed, with the certificates it got.\n'
fi
if grep -qx 'snap certbot' "$MARKER" && command -v snap >/dev/null; then try snap remove certbot; fi
# Only v1.0.0-beta.1 made this folder, and only under this exact name.
if [[ $certbot_venv == /opt/darban-certbot ]]; then try rm -rf -- "$certbot_venv"; fi

echo 'Removing packages this setup added...'
remove_kept_certbot "${added_packages[@]}"
purge_exact "${TO_PURGE[@]}"
if (( ${#added_deps[@]} > 0 )); then
    # Only dependencies nothing else uses any more, and never another program's orphans.
    mapfile -t orphans < <(apt-get -s autoremove | awk '$1=="Remv" {print $2}' | base_names | grep -Fx -f <(printf '%s\n' "${added_deps[@]}" | base_names) || true)
    remove_kept_certbot "${orphans[@]}"
    purge_exact "${TO_PURGE[@]}"
fi
if (( KERNEL )); then
    purge_exact "${added_kernel[@]}"
fi

echo 'Removing the repository, server files and CA...'
# Files that were here before the setup go back; files it created go away. An older record names neither.
if (( ${#apt_added[@]} + ${#apt_saved[@]} == 0 )); then apt_added=("$APT_LIST" "$APT_KEY"); fi
for file in "${apt_added[@]}"; do
    if [[ $file == "$APT_LIST" || $file == "$APT_KEY" ]]; then try rm -f -- "$file"; fi
done
for file in "${apt_saved[@]}"; do
    if [[ ($file == "$APT_LIST" || $file == "$APT_KEY") && -e $CONFIG_DIR/saved/${file##*/} ]]; then try cp -a -- "$CONFIG_DIR/saved/${file##*/}" "$file"; fi
done
# Only what the setup and the tool created: another file there belongs to someone else.
try rm -f -- "$SERVER_DIR"/server.conf "$SERVER_DIR"/server.conf.darban-*backup.* "$SERVER_DIR"/ca.crt "$SERVER_DIR"/server.crt \
    "$SERVER_DIR"/server.key "$SERVER_DIR"/crl.pem "$SERVER_DIR"/tls-crypt.key "$SERVER_DIR"/.darban-* "$SERVER_DIR"/darban-direct.routes "$SERVER_DIR"/darban-direct-small.routes "$SERVER_DIR"/darban-denied
if [[ -d $SERVER_DIR ]] && ! rmdir -- "$SERVER_DIR" 2>/dev/null; then
    KEPT_FILES=$SERVER_DIR
fi
# Never the whole folder: a file someone else put there, before or after the setup, stays.
for name in "${client_names[@]}"; do
    if [[ $name =~ ^[A-Za-z0-9][A-Za-z0-9._@+-]*$ ]]; then try rm -f -- "$OUT_DIR/$name.ovpn" "$OUT_DIR/$name.share"; fi
done
# The copies in the homes of SSH users first: their records go with the folder.
mapfile -t HOME_COPIES_KEPT < <(home_copies_remove)
if (( ${#HOME_COPIES_KEPT[@]} > 0 )); then
    echo 'Kept: copies of profiles that changed after this tool made them, or could not be deleted. Each holds a private key; delete them if you do not need them:'
    printf '  %s\n' "${HOME_COPIES_KEPT[@]}"
fi
try rm -f -- "$OUT_DIR"/.profile.* "$OUT_DIR"/.share.* "$OUT_DIR"/.homecopy.* "$OUT_DIR"/.homecopy-new.*
if [[ -d $OUT_DIR ]] && ! rmdir -- "$OUT_DIR" 2>/dev/null; then
    KEPT_FILES+="${KEPT_FILES:+ and in }$OUT_DIR"
fi
try rm -rf -- "$PKI"
# server.conf, which named it, is gone, and OpenVPN with it.
try rm -f -- "$EVENT_SCRIPT" /usr/local/libexec/darban-backup-send
try state_remove
try rm -rf -- "$RESTORE_UPLOADS"
# What a restore replaced holds a CA key in the clear, and so does the folder of a backup that stopped half way. The
# encrypted backups beside them stay.
old_ca=0
for path in "$PKI_BACKUPS"/pre-restore-* "$PKI_BACKUPS"/.new.*; do
    [[ -d $path && ! -L $path ]] || continue
    if [[ ${path##*/} == pre-restore-* ]]; then old_ca=1; fi
    try rm -rf -- "$path"
done

if (( ${#FAILED[@]} > 0 )); then
    echo 'Some steps failed; the tool and its record were kept so this can be run again:' >&2
    printf '  %s\n' "${FAILED[@]}" >&2
    printf 'Run again after fixing the cause: sudo bash %s --yes\n' "${BASH_SOURCE[0]}" >&2
    exit 1
fi

bash "$here/uninstall.sh" --yes --everything >/dev/null || { echo 'Could not remove the tool itself; run uninstall.sh --yes.' >&2; exit 1; }
rm -rf -- "$CONFIG_DIR" "$TOOL_BACKUPS"
rm -f -- "$SETUP_LOG"
# uninstall.sh deletes the mark of each group it removed. One stays only for a group it could not remove, which a new
# install then still knows as its own.
for mark in "$API_MARK" "$LINK_MARK"; do
    [[ -f $mark ]] || continue
    group=darban-${mark##*/}
    if [[ $(getent group "${group%-group}" 2>/dev/null | cut -d: -f3) != "$(<"$mark")" ]]; then rm -f -- "$mark"; fi
done
rmdir -- "$STATE_DIR" 2>/dev/null || true
rmdir -- "$PKI_BACKUPS" 2>/dev/null || true

echo
echo 'OpenVPN, the CA, the users, client profiles, NAT and this tool were removed.'
if (( old_ca )); then echo 'Deleted too: the copy of the CA that a restore had replaced, which was not encrypted.'; fi
if [[ -n $backup_file ]]; then
    printf 'The backup holds the CA private key and is not encrypted. Move it off the server and keep it encrypted, or delete it: %s\n' "$backup_file"
fi
if (( ${#added_kernel[@]} > 0 && ! KERNEL )); then
    printf 'The Virtual HWE kernel was kept. It is safe to leave installed.\n'
fi
# Encrypted for the owner's key, and the one way back to this CA.
if [[ -d $PKI_BACKUPS ]]; then
    printf 'Kept: the encrypted backups of the CA in %s. Delete them once you have a copy elsewhere, or no longer need this CA.\n' "$PKI_BACKUPS"
fi
if (( ${#KEPT[@]} > 0 )); then
    echo 'Kept because other software depends on them:'
    printf '  %s\n' "${KEPT[@]}"
fi
if [[ -n $KEPT_FILES ]]; then
    printf 'Kept, because this setup did not create them: the other files in %s\n' "$KEPT_FILES"
fi
echo 'Close the VPN port in your provider firewall; this tool cannot reach it.'
