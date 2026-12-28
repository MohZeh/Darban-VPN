#!/usr/bin/env bash
# Darban OVPN installer for an EXISTING OpenVPN server and PKI. Also used for updates.
set -Eeuo pipefail
umask 077
[[ $EUID == 0 ]] || { echo 'Run install.sh with sudo/root.' >&2; exit 1; }
cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.."
VERSION=$(cat VERSION)

for file in setup/install.sh setup/server-setup.sh setup/get.sh setup/uninstall.sh setup/remove-server.sh bin/darban bin/darban-crl-maintain bin/darban-ovpn-event bin/darban-backup-send lib/common.sh lib/ui.sh lib/darban/*.sh lib/darban/screens/*.sh; do
    bash -n "$file" || exit 1
done
for cmd in bash openssl awk grep date mktemp flock install mv systemctl ss sort timeout dpkg; do
    command -v "$cmd" >/dev/null || { echo "Missing dependency: $cmd" >&2; exit 1; }
done
# darban-core is built for amd64 and arm64. A release archive carries the one for this server, or both; a checkout
# has the one scripts/build-core.sh built.
ARCH=$(dpkg --print-architecture)
case $ARCH in
    amd64|arm64) ;;
    *) echo "Darban OVPN runs on amd64 and arm64 servers; this one is ${ARCH//[^[:alnum:]_.-]/?}. Nothing was installed." >&2; exit 1 ;;
esac
CORE=bin/darban-core-$ARCH
[[ -f $CORE ]] || { echo "This copy of Darban OVPN has no $CORE for this server. Nothing was installed. In a checkout, build it first: bash scripts/build-core.sh" >&2; exit 1; }
source ./lib/common.sh
darban_require_root
refuse_newer_data() {
    # A version that reads an older format than the data of this server is not installed over it, whether the tool is
    # still installed or only its data is left.
    local why
    why=$(darban_data_refusal "$VERSION")
    [[ -z $why ]] || { darban_error "$why"; exit 1; }
}
# Before anything is written, and again under the lock below.
refuse_newer_data
darban_setup_lock || exit 1
server_checks() {
    # The same checks as the manager and the CRL maintainer.
    darban_preflight || return 1
    [[ -s $DARBAN_SERVER_DIR/tls-crypt.key ]] || { echo 'Missing TLS-crypt server key.' >&2; return 1; }
    darban_crl_configured || { echo 'OpenVPN crl-verify is missing or points elsewhere.' >&2; return 1; }
    darban_verify_crl "$DARBAN_CRL" || { echo 'The current CRL is not valid or complete.' >&2; return 1; }
    systemctl is-active --quiet "$DARBAN_UNIT" || { echo 'OpenVPN server is not running.' >&2; return 1; }
    darban_server_serial >/dev/null || {
        echo "Cannot read the server certificate from server.conf ('cert' directive or inline <cert>)." >&2; return 1;
    }
    local mode owner
    mode=$(stat -c '%a' "$DARBAN_PKI/private/ca.key")
    owner=$(stat -c '%u' "$DARBAN_PKI/private/ca.key")
    if [[ $owner != 0 ]] || (( (8#$mode & 077) != 0 )); then
        echo 'CA private key must belong to root and must not permit group/other access.' >&2
        return 1
    fi
}
# Each update keeps the version it replaces, for Setup > Restore previous version.
LIB=$DARBAN_LIB
# Nobody but root lists it or reads its files; the accounts darban-link and darban-api only run darban-core in it.
install -d -o root -g root -m 711 "$LIB"
# The new darban-core runs once, from a copy beside where it goes, before anything is replaced: one that does not run
# here, such as a broken download, leaves the installed version whole. The copy that ran is the one put in place, and
# until then it is the one the checks below use: the CRL check of lib/common.sh needs darban-core, and an update from
# v1.0, or a first install, has none in place yet.
CORE_NEW=$(darban_core_stage "$CORE" "$LIB/darban-core" "$VERSION") || exit 1
darban_tmp_register "$CORE_NEW"
trap darban_tmp_cleanup EXIT
DARBAN_CORE=$CORE_NEW
# An update replaces only the tool, so a server problem must not block the version that may fix it.
UPDATING=0
if [[ -e /usr/local/sbin/darban ]]; then UPDATING=1; fi
if ! server_checks; then
    if (( ! UPDATING )); then echo 'Preflight FAILED; nothing installed.' >&2; exit 1; fi
    echo 'WARNING: this server has a problem; see: sudo darban status. The tool is still being updated.' >&2
fi
# The link service runs as a user of its own, darban-link, which this install makes. One that someone else made is never
# taken over.
if darban_link_foreign; then echo 'Nothing was installed or replaced.' >&2; exit 1; fi

# The installed files are replaced under the lock every writer of the server takes, so the CRL renewal, a connection
# event, the daily lists or a change in the menu waits instead of running a mix of two versions (M24-08). A restore
# that stopped half way owns the CA and OpenVPN, and its journal refuses this lock to anyone else; the files of the
# tool are neither, so they are replaced all the same, and the restore is finished just below, once this lock is
# given back: darban restore --resume takes it itself.
# Each file goes in place by one rename, so a reader never meets half of it. bin/darban and darban-crl-maintain, and
# every file they source, carry this generation, so a run that starts while they are replaced and meets two of them
# waits and starts again instead of running a mix (#164). Each install has its own, even of the same version.
GEN=$(date -u +%Y%m%dT%H%M%SZ).$$.$RANDOM$RANDOM
DARBAN_RESTORE_OWNER=1 darban_lock 60 || { echo 'INSTALL INCOMPLETE: another Darban operation holds the lock. Nothing was replaced. Run the same command again.' >&2; exit 1; }
refuse_newer_data
darban_link_account_make || { echo 'INSTALL INCOMPLETE: the user of the link service could not be made. Nothing was replaced. Run the same command again.' >&2; exit 1; }
# OpenVPN of a server with a user of its own does not start without that user. A server.conf that names nobody stays as it
# is, and no account is made for it.
if darban_openvpn_account_named && ! darban_openvpn_account_there; then
    darban_openvpn_account_make || echo "WARNING: server.conf runs OpenVPN as $DARBAN_OPENVPN_NAME, which is not on this server, so OpenVPN will not start again. The tool is still being installed." >&2
fi
# Written last, so a run that stops half way is repaired by the next one, even with the same version.
rm -f -- "$LIB/.installed"
if [[ -e /usr/local/sbin/darban && -e $LIB/common.sh ]]; then
    backup_dir="/var/backups/darban/$(date -u +%Y%m%dT%H%M%S)"
    # The order of the stored copies is a number each install gives its own, one more than the highest there is, so a
    # clock moved back never makes an old copy the latest one. Copies stored before the number was written count as 0.
    stored_top=0
    while IFS= read -r stored_dir; do
        stored_seq=$(darban_backup_sequence "$stored_dir")
        if (( stored_seq > stored_top )); then stored_top=$stored_seq; fi
    done < <(darban_backups_ordered /var/backups/darban)
    install -d -o root -g root -m 700 /var/backups/darban "$backup_dir" "$backup_dir/sbin" "$backup_dir/lib" "$backup_dir/units"
    printf '%s\n' "$((stored_top + 1))" >"$backup_dir/sequence"
    # An install that stopped half way may have left only some of these, and the repair must still go on.
    for file in /usr/local/sbin/darban /usr/local/sbin/darban-crl-maintain; do
        if [[ -e $file ]]; then cp -a -- "$file" "$backup_dir/sbin/"; fi
    done
    cp -a -- "$LIB/." "$backup_dir/lib/"
    # The new darban-core waiting beside the old one is not part of the version replaced.
    rm -f -- "$backup_dir/lib/${CORE_NEW##*/}"
    for file in /etc/systemd/system/darban-crl.service /etc/systemd/system/darban-crl.timer /etc/systemd/system/darban-links.service /etc/systemd/system/darban-backup.service /etc/systemd/system/darban-geo.service /etc/systemd/system/darban-geo.timer /etc/systemd/system/darban-settings-boot.service; do
        if [[ -e $file ]]; then cp -a -- "$file" "$backup_dir/units/"; fi
    done
    # The units of connection events, and of the socket of programs, when the version replaced had them: going back to
    # it keeps them.
    for unit in $DARBAN_EVENT_UNITS $DARBAN_API_UNITS; do
        if [[ -e /etc/systemd/system/$unit ]]; then cp -a -- "/etc/systemd/system/$unit" "$backup_dir/units/"; fi
    done
    # The newest three are enough.
    darban_backups_ordered /var/backups/darban | head -n -3 | xargs -r rm -rf --
fi

# darban-core first, by one rename: the new lib/common.sh checks the CRL with it, also in the daily renewal, which may
# run while this install goes on.
darban_core_place "$CORE_NEW" "$LIB/darban-core"
DARBAN_CORE=$LIB/darban-core
darban_place_file 600 lib/common.sh "$LIB/common.sh" sourced "$GEN"
darban_place_file 600 lib/ui.sh "$LIB/ui.sh" sourced "$GEN"
darban_place_file 700 setup/get.sh "$LIB/get.sh"
darban_place_file 700 setup/uninstall.sh "$LIB/uninstall.sh"
darban_place_file 700 setup/remove-server.sh "$LIB/remove-server.sh"
# The manager's modules, which bin/darban sources from $LIB/modules. They come before the manager itself, so a run
# that stops half way never leaves a manager that sources a module it does not have.
# The screens are in a folder of their own, as in lib/darban.
install -d -o root -g root -m 700 "$LIB/modules" "$LIB/modules/screens"
for module in lib/darban/*.sh lib/darban/screens/*.sh; do
    darban_place_file 600 "$module" "$LIB/modules/${module#lib/darban/}" sourced "$GEN"
done
darban_place_file 700 bin/darban-crl-maintain /usr/local/sbin/darban-crl-maintain entry "$GEN"
darban_place_file 700 bin/darban /usr/local/sbin/darban entry "$GEN"
# This version is in place, so the data is of its format from now on: Restore previous version refuses a version that
# reads less (B4-01). Never lowered, and written under the lock, before anything runs that could write in the new format.
OLD_DATA_FORMAT=$(darban_data_format)
darban_data_format_mark || { echo 'INSTALL INCOMPLETE: could not write the data format of this server. Run the same command again.' >&2; exit 1; }
# The lists of blocked destinations are made by darban-core now, and so are the link service and the backups of the
# CA: the scripts that did that in an older version go.
rm -f -- "$LIB/geolist.py" "$LIB/linkd.py" "$LIB/backup.py"
install -o root -g root -m 644 systemd/darban-crl.service /etc/systemd/system/darban-crl.service
install -o root -g root -m 644 systemd/darban-crl.timer /etc/systemd/system/darban-crl.timer
install -o root -g root -m 644 systemd/darban-links.service /etc/systemd/system/darban-links.service
install -o root -g root -m 644 systemd/darban-backup.service /etc/systemd/system/darban-backup.service
# The daily list of blocked destinations; Settings turns its timer on and off.
install -o root -g root -m 644 systemd/darban-geo.service /etc/systemd/system/darban-geo.service
install -o root -g root -m 644 systemd/darban-geo.timer /etc/systemd/system/darban-geo.timer
# At boot, a change of settings that was not confirmed before the reboot is rolled back (docs/design/plan-apply-confirm.md).
install -o root -g root -m 644 systemd/darban-settings-boot.service /etc/systemd/system/darban-settings-boot.service
# Connection events. The script OpenVPN runs lives outside $LIB, where OpenVPN's user can run it, so no uninstall
# or restore of any version leaves server.conf naming a script that is gone.
install -d -o root -g root -m 755 /usr/local/libexec
darban_place_file 755 bin/darban-ovpn-event /usr/local/libexec/darban-ovpn-event
# The sender of backups (Maintenance 5), which the stubs in the hooks folder start: root's alone.
darban_place_file 700 bin/darban-backup-send /usr/local/libexec/darban-backup-send
for unit in darban-events-setup.service darban-events.path darban-events.service darban-sweep.timer darban-sweep.service darban-sweep.path darban-watch.path darban-watch.service darban-expire.service; do
    install -o root -g root -m 644 "systemd/$unit" "/etc/systemd/system/$unit"
done
# systemd names the unit of a mount after its path.
install -o root -g root -m 644 systemd/darban-events.mount '/etc/systemd/system/run-darban\x2devents.mount'
# The socket of programs and its service, never enabled here: an install opens no way in, and an update leaves it as it
# was, open or closed (darban programs access). A socket that is open takes the new service at its next connection, and
# is not restarted, so a request under way, such as the update.run that started this, keeps its answer. A unit of that
# name that this tool did not install is left as it is.
for unit in $DARBAN_API_UNITS; do
    if darban_api_unit_ours "/etc/systemd/system/$unit"; then
        install -o root -g root -m 644 "systemd/$unit" "/etc/systemd/system/$unit"
    else
        echo "WARNING: /etc/systemd/system/$unit was not installed by this tool, so it is left as it is and programs cannot be let in. Remove it, then install again." >&2
    fi
done
systemctl daemon-reload
if ! systemctl enable darban-settings-boot.service >/dev/null 2>&1; then
    echo 'NOTE: darban-settings-boot.service could not be enabled, so a change of settings still waiting at a reboot is not rolled back at boot. See: systemctl status darban-settings-boot.service' >&2
fi
flock -u 9; exec 9>&-

# A restore of the CA that stopped half way is finished before anything below touches OpenVPN or the CRL.
if [[ -e $DARBAN_RESTORE_JOURNAL ]]; then
    /usr/local/sbin/darban restore --resume </dev/null || { echo 'INSTALL INCOMPLETE: a restore of the CA is unfinished. See: sudo darban status' >&2; exit 1; }
fi
# The link service of a version before this one ran as root, and one from before v2.0 ran lib/linkd.py, which is gone now.
# Its files get the group of its new user, and one that runs is started again as that user: it serves the same link files,
# so the links that are open keep working, and only a download in progress at that moment is cut.
/usr/local/sbin/darban links-setup </dev/null || echo 'WARNING: the link service is not ready on this version, so open links may not open. Try again: sudo darban links-setup' >&2

# What the install writes in /etc/darban and the NAT file, it writes under the lock every writer of the server's
# configuration takes, so a CRL renewal or a change in the menu never meets half of it.
darban_lock 60 || { echo 'INSTALL INCOMPLETE: another Darban operation holds the lock. Run the same command again.' >&2; exit 1; }
# Download hints live in a config file instead of the script; an existing file is kept as is.
CONFIG_DIR=/etc/darban
# Nobody but root lists it, and its files are root's alone; the link service passes through it to its certificate.
install -d -o root -g root -m 711 "$CONFIG_DIR"
if [[ ! -e $CONFIG_DIR/config ]]; then
    ssh_host=$(ip -4 route get 1.1.1.1 2>/dev/null | awk '{for(i=1;i<NF;i++) if($i=="src") {print $(i+1); exit}}' || true)
    ssh_port=$( { sshd -T 2>/dev/null || true; } | awk '$1=="port" && p=="" {p=$2} END {print p}')
    ssh_user=${SUDO_USER:-root}
    [[ $ssh_user =~ ^[a-z_][a-z0-9_-]{0,31}$ ]] || ssh_user=root
    printf 'DOWNLOAD_SSH_HOST=%s\nDOWNLOAD_SSH_PORT=%s\nDOWNLOAD_SSH_USER=%s\n' "$ssh_host" "${ssh_port:-22}" "$ssh_user" >"$CONFIG_DIR/config"
    chmod 600 "$CONFIG_DIR/config"
fi
# The CRL check below takes the same lock itself.
flock -u 9; exec 9>&-

systemctl enable --now darban-crl.timer >/dev/null 2>&1 || true
if ! systemctl is-active --quiet darban-crl.timer; then
    echo 'INSTALL INCOMPLETE: CRL timer is not active. Inspect systemctl status darban-crl.timer' >&2
    exit 1
fi
# Checks the current CRL without replacing it or restarting OpenVPN. One run under the hardened unit also
# proves the sandbox allows the job; it only renews if renewal is due. An update reports a failure and goes on.
if ! /usr/local/sbin/darban-crl-maintain --check >/dev/null || ! systemctl start darban-crl.service; then
    if (( ! UPDATING )); then
        echo 'INSTALL INCOMPLETE: CRL check or service failed. Inspect journalctl -u darban-crl.service' >&2
        exit 1
    fi
    echo 'WARNING: the CRL check did not pass; see: sudo darban status.' >&2
fi
# The NAT file is written again from server.conf, so an install from before clients were kept apart gets
# that rule, and a network change that stopped half way is put right. Without success the install is not
# marked complete, so running the same command again tries once more.
darban_lock 60 || { echo 'INSTALL INCOMPLETE: another Darban operation holds the lock. Run the same command again.' >&2; exit 1; }
NAT_FILE=/etc/darban/nat.nft
NAT_UNIT=/etc/systemd/system/darban-nat.service
# A file that is gone, while the unit that loads it at boot is still there, is written again: the rules run now,
# but after a reboot clients would have no internet. Its interface comes from the rules that run, else from the
# default route.
if [[ -f $NAT_FILE || -e $NAT_UNIT ]]; then
    vpn_net=$(darban_conf_net)
    if [[ -f $NAT_FILE ]]; then
        nat_iface=$(darban_nat_iface "$NAT_FILE")
    else
        echo "$NAT_FILE was missing; it is written again from server.conf."
        nat_iface=$(nft list chain ip darban postrouting 2>/dev/null | darban_nat_iface || true)
        [[ -n $nat_iface ]] || nat_iface=$(darban_default_iface)
    fi
    # An interface that is gone, for example renamed by a new image, leaves clients without internet: NAT then
    # follows the default route. One that still exists is kept, because it may be chosen on purpose.
    if [[ -n $nat_iface ]] && ! ip link show dev "$nat_iface" >/dev/null 2>&1; then
        route_iface=$(darban_default_iface)
        if [[ $route_iface =~ ^[A-Za-z0-9_.@-]+$ ]]; then
            echo "NAT used $nat_iface, which this server no longer has; it now uses $route_iface, the interface of the default route."
            nat_iface=$route_iface
        fi
    fi
    if valid_ipv4 "${vpn_net:-}" && [[ $nat_iface =~ ^[A-Za-z0-9_.@-]+$ ]]; then
        darban_nat_rules "$vpn_net" "$nat_iface" > "$NAT_FILE.new"
        chmod 600 "$NAT_FILE.new"
        if cmp -s -- "$NAT_FILE.new" "$NAT_FILE" && darban_live_nat_ok "$vpn_net" && darban_live_isolation_ok "$vpn_net" && darban_live_mss_ok "$vpn_net"; then
            rm -f -- "$NAT_FILE.new"
        elif nft -c -f "$NAT_FILE.new" && { [[ ! -f $NAT_FILE ]] || cp -a -- "$NAT_FILE" "$NAT_FILE.before"; } && mv -f -- "$NAT_FILE.new" "$NAT_FILE" \
            && nft -f "$NAT_FILE" && darban_live_nat_ok "$vpn_net" && darban_live_isolation_ok "$vpn_net" && darban_live_mss_ok "$vpn_net"; then
            rm -f -- "$NAT_FILE.before"
            echo "The NAT rules are up to date: VPN clients are kept apart from each other, and TCP MSS for VPN traffic is limited to $(darban_mss)."
        else
            if [[ -f $NAT_FILE.before ]]; then mv -f -- "$NAT_FILE.before" "$NAT_FILE"; nft -f "$NAT_FILE" || true; fi
            rm -f -- "$NAT_FILE.new"
            echo 'INSTALL INCOMPLETE: could not load the NAT rules that keep VPN clients apart. Run the same command again; if it fails again, see: sudo darban status' >&2
            exit 1
        fi
    else
        # A file edited by hand is left as it is, so an update never blocks; but it is not passed over in silence.
        echo "NOTE: the NAT rules were not checked, because server.conf has no single /24 VPN network or $NAT_FILE names no outgoing interface. See: sudo darban status" >&2
    fi
fi
flock -u 9; exec 9>&-
# The links' Let's Encrypt certificate, kept through an uninstall, gets this tool's hook back, so a renewal by
# certbot reaches the links again. A hook someone else set there stays.
LE_RENEWAL=/etc/letsencrypt/renewal/darban-ovpn-links.conf
if [[ -e $LE_RENEWAL ]] && ! darban_renew_hook present "$LE_RENEWAL" '/usr/local/sbin/darban reload-links' "$DARBAN_RENEW_HOOK_OLD"; then
    echo "NOTE: could not add this tool's hook to $LE_RENEWAL. certbot still renews the links' certificate; links take a renewal with the next link." >&2
fi
# Connection events: the queue and its jobs first, then the lines in server.conf, which the tool writes only when
# every check passes, with one restart and the way back. Without them, links end when they expire, or when the
# five-minute check sees the connection.
if systemctl enable --now 'run-darban\x2devents.mount' darban-events-setup.service darban-events.path darban-sweep.timer darban-sweep.path darban-watch.path >/dev/null 2>&1; then
    # The watcher of the volumes goes on as the new version, when it runs.
    systemctl try-restart darban-watch.service >/dev/null 2>&1 || true
    /usr/local/sbin/darban enable-events </dev/null || echo 'NOTE: connection events were not turned on. Running the same command again tries once more; see: sudo darban status' >&2
else
    echo 'NOTE: the queue of connection events did not start, so they stay off. See: systemctl status darban-events-setup.service' >&2
fi
printf '%s\n' "$VERSION" > "$LIB/.installed"
if (( UPDATING && OLD_DATA_FORMAT < 7 )); then
    echo 'NEW: what each user downloads and uploads is counted from now on, from 0: nothing from before this update is counted. A volume limit a user already has acts from now on: once it is used up, OpenVPN refuses the user. To see it: sudo darban, menu 2.'
fi
printf 'Darban OVPN v%s is installed. To open it: sudo darban\n' "$VERSION"
