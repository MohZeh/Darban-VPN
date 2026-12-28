#!/usr/bin/env bash
# Shared internal checks for Darban OVPN.
# This file is sourced by root-owned manager/maintenance executables.

DARBAN_LIB=/usr/local/lib/darban
# The part of the tool written in Go. It compares the CRL with the CA index here, and reads the index for the
# list and the diagnostics of the manager. setup/install.sh puts it there.
DARBAN_CORE=$DARBAN_LIB/darban-core
DARBAN_PKI=/root/pki
DARBAN_EASYRSA=/usr/share/easy-rsa/easyrsa
DARBAN_SERVER_DIR=/etc/openvpn/server
DARBAN_SERVER_CONF=$DARBAN_SERVER_DIR/server.conf
DARBAN_CRL=$DARBAN_SERVER_DIR/crl.pem
DARBAN_UNIT=openvpn-server@server.service
# Root-owned /run, not the world-writable /run/lock, so other users cannot pre-create or redirect it.
DARBAN_LOCK=/run/darban.lock
# One setup or install at a time. A file of its own, so the CA lock above is never taken twice by the same run.
DARBAN_SETUP_LOCK=/run/darban-setup.lock
# A restore of the CA that has not finished; while it is there, nothing starts OpenVPN.
DARBAN_RESTORE_JOURNAL=/var/lib/darban/restore.journal
# Set only by the restore itself, which may hold the lock while its journal is there.
DARBAN_RESTORE_OWNER=0

# The format of what this tool keeps in /var/lib/darban: the records of the clients, the users and their profiles, what they have used, the
# identity directory. internal/backup's formats table names the version of each store at each
# format, and its test reads this line. This is the highest format this version reads and writes. A version that changes any of them for
# an older version's reader raises it, in the same change. v1.0.x has no such line and reads format 1 only. Restore
# previous version compares it with the server's own marker, and refuses a version that reads less (B4-01).
# Keep it one plain line, as it is: the stored copy of a version is judged by reading this line from its own files.
DARBAN_DATA_FORMAT=7
# The format of this server's data, written by every install and raised by whatever raises it. It never goes down.
DARBAN_DATA_FORMAT_FILE=/var/lib/darban/data-format
DARBAN_TMP_FILES=()
DARBAN_TMP_DIRS=()
# Only 'darban-crl-maintain --renew --allow-crl-shrink' sets this; it is never read from the environment.
DARBAN_ALLOW_CRL_SHRINK=0

# The units of connection events, in the order they stop: the watchers, the jobs, then the queue and its tmpfs.
# darban-expire.service is started only by darban-expire.timer, a timer the tool sets itself, which has no file.
DARBAN_EVENT_UNITS='darban-events.path darban-watch.path darban-sweep.path darban-sweep.timer darban-watch.service darban-events.service darban-sweep.service darban-expire.service darban-events-setup.service run-darban\x2devents.mount'
# The folder of the watcher of the volumes (docs/design/users-and-profiles.md): who is watched, and its request for the check.
DARBAN_WATCH_DIR=/run/darban-watch
# The ways in of programs (#134, docs/design/program-access.md): the group of the socket and the SSH account, of one
# name; the account's home, root's; the mark that the group is this tool's, its GID; and the units of the socket.
DARBAN_API_NAME=darban-api
DARBAN_API_SOCKET=/run/darban/api.sock
DARBAN_API_HOME=/var/lib/darban-api
DARBAN_API_MARK=/var/lib/darban/api-group
DARBAN_API_GECOS='Darban machine interface'
DARBAN_API_UNITS='darban-api.socket darban-api@.service'
# The link service (#140, docs/design/link-service-privileges.md): its system user and group, of one name; the folder of
# the link files, which root and that group share; the folder of the addresses of the links, root's alone; the folder of
# the certificate it serves; and the mark that the group is this tool's, its GID.
DARBAN_LINK_NAME=darban-link
DARBAN_LINK_DIR=/run/darban-links
DARBAN_LINK_URLS=/run/darban-link-urls
DARBAN_LINK_CERTS=/etc/darban/link-cert
# The files of port-share, which the service reads through its group, and the tmpfiles rule that makes their folder.
DARBAN_SHARE_DIR=/run/darban-port-share
DARBAN_SHARE_RULE=/etc/tmpfiles.d/darban-port-share.conf
DARBAN_LINK_MARK=/var/lib/darban/link-group
DARBAN_LINK_GECOS='Darban link service'
# The system user and group OpenVPN runs as on a server this version set up, of one name. A server from before it keeps
# nobody: server.conf names the user, and everything here reads it from there.
DARBAN_OPENVPN_NAME=darban-openvpn
DARBAN_OPENVPN_GECOS='Darban OpenVPN'
darban_error() { printf 'ERROR: %s\n' "$*" >&2 || true; }
darban_account_end() {
    # darban_account_end <account>: every process of that account of this tool is ended, before the account goes.
    local try
    pkill -KILL -u "$1" >/dev/null 2>&1 || true
    for try in 1 2 3 4 5 6 7 8 9 10; do
        pgrep -u "$1" >/dev/null 2>&1 || break
        sleep 0.2
    done
}
darban_api_group_ours() {
    # darban_api_group_ours: 0 when the group darban-api is there and this tool made it: its GID is the one of the mark.
    local gid
    gid=$(getent group "$DARBAN_API_NAME" 2>/dev/null | cut -d: -f3) || return 1
    [[ -n $gid && $gid == "$(cat -- "$DARBAN_API_MARK" 2>/dev/null)" ]]
}
darban_api_account_ours() {
    # darban_api_account_ours: 0 when the account darban-api is there and this tool made it: its comment and home.
    local line
    line=$(getent passwd "$DARBAN_API_NAME" 2>/dev/null) || return 1
    [[ $(cut -d: -f5,6 <<<"$line") == "$DARBAN_API_GECOS:$DARBAN_API_HOME" ]]
}
darban_api_unit_ours() {
    # darban_api_unit_ours <unit file>: 0 when it is not there, or is one this tool installed.
    [[ ! -e $1 ]] || head -n 1 -- "$1" 2>/dev/null | grep -q '^# Darban: '
}
darban_api_account_remove() {
    # darban_api_account_remove: the SSH account of programs goes, with its home: its processes are ended first, so no
    # connection over SSH is left. The group stays, with its members. An account this tool did not make is left as it
    # is, and so is its home; returns 1 when the account of this tool could not be removed.
    local gid
    if ! darban_api_account_ours; then
        if ! getent passwd "$DARBAN_API_NAME" >/dev/null 2>&1; then rm -rf -- "$DARBAN_API_HOME"; fi
        return 0
    fi
    gid=$(getent group "$DARBAN_API_NAME" 2>/dev/null | cut -d: -f3) || gid=''
    darban_account_end "$DARBAN_API_NAME"
    userdel -- "$DARBAN_API_NAME" >/dev/null 2>&1 || return 1
    # userdel takes the group of the same name with it when nobody else is in it: it is made again, with its GID, so
    # its mark still holds and the socket still has its group.
    if [[ -n $gid ]] && ! getent group "$DARBAN_API_NAME" >/dev/null 2>&1; then
        groupadd --system --gid "$gid" -- "$DARBAN_API_NAME" >/dev/null 2>&1 || return 1
    fi
    rm -rf -- "$DARBAN_API_HOME"
}
darban_api_remove() {
    # darban_api_remove <unit folder> [keep-group]: the ways in of programs go, as at an uninstall, or before going back
    # to a version that does not have them: the socket stops, the SSH account goes with its home, and the units of this
    # tool, the socket file and, unless keep-group, the group of this tool and its mark. A request under way finishes:
    # its process is not ended. Returns 1 when something of this tool is left.
    local unit rc=0
    systemctl disable --now darban-api.socket >/dev/null 2>&1 || true
    darban_api_account_remove || rc=1
    for unit in $DARBAN_API_UNITS; do
        if darban_api_unit_ours "$1/$unit"; then rm -f -- "$1/$unit"; fi
    done
    systemctl daemon-reload >/dev/null 2>&1 || true
    rm -f -- "$DARBAN_API_SOCKET"
    if [[ ${2:-} != keep-group ]] && darban_api_group_ours; then
        groupdel -- "$DARBAN_API_NAME" >/dev/null 2>&1 || rc=1
    fi
    if [[ ${2:-} != keep-group ]] && ! getent group "$DARBAN_API_NAME" >/dev/null 2>&1; then rm -f -- "$DARBAN_API_MARK"; fi
    return "$rc"
}
darban_link_gid() { getent group "$DARBAN_LINK_NAME" 2>/dev/null | cut -d: -f3; }
darban_link_group_ours() {
    # darban_link_group_ours: 0 when the group darban-link is there and this tool made it: its GID is the one of the mark.
    local gid
    gid=$(darban_link_gid) || return 1
    [[ -n $gid && $gid == "$(cat -- "$DARBAN_LINK_MARK" 2>/dev/null)" ]]
}
darban_link_account_ours() {
    # darban_link_account_ours: 0 when the account darban-link is there and this tool made it: in the group of this tool,
    # with its comment, no home and no shell.
    local line
    darban_link_group_ours && line=$(getent passwd "$DARBAN_LINK_NAME" 2>/dev/null) || return 1
    [[ $(cut -d: -f4- <<<"$line") == "$(darban_link_gid):$DARBAN_LINK_GECOS:/nonexistent:/usr/sbin/nologin" ]]
}
darban_link_foreign() {
    # darban_link_foreign: 0, with the reason and the way out said, when an account or a group darban-link is there that
    # this tool did not make. It is never taken over.
    if getent passwd "$DARBAN_LINK_NAME" >/dev/null 2>&1 && ! darban_link_account_ours; then
        darban_error "An account $DARBAN_LINK_NAME is on this server that this tool did not make. The link page runs as an account of that name, so it is needed. If nothing uses it, remove it and run the same command again: sudo userdel $DARBAN_LINK_NAME"
        return 0
    fi
    if getent group "$DARBAN_LINK_NAME" >/dev/null 2>&1 && ! darban_link_group_ours; then
        darban_error "A group $DARBAN_LINK_NAME is on this server that this tool did not make. The link page runs in a group of that name, so it is needed. If nothing uses it, remove it and run the same command again: sudo groupdel $DARBAN_LINK_NAME"
        return 0
    fi
    return 1
}
darban_link_account_make() {
    # darban_link_account_make: the system user and group of the link service, once; the group is marked with its GID. What
    # was made here goes again when the rest fails.
    local gid made=0
    if darban_link_account_ours; then return 0; fi
    if darban_link_foreign; then return 1; fi
    if ! darban_link_group_ours; then
        groupadd --system -- "$DARBAN_LINK_NAME" >/dev/null 2>&1 || { darban_error "The group $DARBAN_LINK_NAME could not be made."; return 1; }
        made=1
        gid=$(darban_link_gid) || gid=''
        if [[ ! $gid =~ ^[0-9]+$ ]] || ! mkdir -p -- "${DARBAN_LINK_MARK%/*}" || ! (umask 077; printf '%s\n' "$gid" >"$DARBAN_LINK_MARK"); then
            groupdel -- "$DARBAN_LINK_NAME" >/dev/null 2>&1 || true
            darban_error "The group $DARBAN_LINK_NAME could not be marked as this tool's, so it was removed again."
            return 1
        fi
    fi
    if useradd --system --gid "$DARBAN_LINK_NAME" --home-dir /nonexistent --no-create-home --shell /usr/sbin/nologin \
        --comment "$DARBAN_LINK_GECOS" -- "$DARBAN_LINK_NAME" >/dev/null 2>&1; then return 0; fi
    if (( made )); then groupdel -- "$DARBAN_LINK_NAME" >/dev/null 2>&1 && rm -f -- "$DARBAN_LINK_MARK"; fi
    darban_error "The account $DARBAN_LINK_NAME could not be made."
    return 1
}
darban_link_rule_write() {
    # darban_link_rule_write <file> <user of OpenVPN> <darban-link|root>: the tmpfiles rule of port-share, for a link
    # service in that group. OpenVPN's user writes a file in the first folder for each connection it hands over, and the
    # service reads it through the group, which setgid gives each file. The folder of the links too: the service starts at
    # boot then, and its unit needs it. tmpfiles makes both again at each boot, before OpenVPN starts.
    local mode=2770
    if [[ $3 == root ]]; then mode=0700; fi
    printf '# Darban OVPN: the files of OpenVPN port-share, for the link service.\nd %s 2750 %s %s -\nd %s %s root %s -\n' \
        "$DARBAN_SHARE_DIR" "$2" "$3" "$DARBAN_LINK_DIR" "$mode" "$3" >"$1" && chmod 644 "$1"
}
darban_link_share_group() {
    # darban_link_share_group <darban-link|root> [another rule file]: port-share, where it is on, for a link service in
    # that group: its tmpfiles rule, and the folder and the files that are there now. Without this, an uninstall would
    # leave a rule that names a group that is gone, and OpenVPN no folder after a reboot.
    local file user rc=0
    for file in "$DARBAN_SHARE_RULE" "${2:-}"; do
        [[ -n $file && -f $file ]] || continue
        user=$(awk -v dir="$DARBAN_SHARE_DIR" '$1 == "d" && $2 == dir {print $4; exit}' "$file")
        [[ $user =~ ^[a-z_][a-z0-9_-]{0,31}$ ]] || continue
        darban_link_rule_write "$file.new" "$user" "$1" && mv -f -- "$file.new" "$file" || { rm -f -- "$file.new"; rc=1; }
    done
    if [[ -d $DARBAN_SHARE_DIR && ! -L $DARBAN_SHARE_DIR ]]; then
        chgrp -hR -- "$1" "$DARBAN_SHARE_DIR" && chmod 2750 -- "$DARBAN_SHARE_DIR" || rc=1
    fi
    return "$rc"
}
darban_link_account_remove() {
    # darban_link_account_remove: the user and the group of the link service go, once the service has stopped, at an
    # uninstall or before going back to a version that does not have them. The certificate of the links, which stays, is
    # root's alone again, so no later group with the same GID can read its key. An account or a group this tool did not
    # make stays. Returns 1 when something of this tool is left.
    local rc=0
    if darban_link_account_ours; then
        darban_account_end "$DARBAN_LINK_NAME"
        userdel -- "$DARBAN_LINK_NAME" >/dev/null 2>&1 || rc=1
    fi
    if [[ -d $DARBAN_LINK_CERTS ]]; then
        chgrp -hR -- root "$DARBAN_LINK_CERTS" && chmod -R g-rwx -- "$DARBAN_LINK_CERTS" || rc=1
    fi
    if [[ -d ${DARBAN_LINK_CERTS%/*} ]]; then chmod 00700 -- "${DARBAN_LINK_CERTS%/*}" || rc=1; fi
    darban_link_share_group root || rc=1
    # userdel takes the group of the same name with it, as a rule.
    if (( rc == 0 )) && darban_link_group_ours; then groupdel -- "$DARBAN_LINK_NAME" >/dev/null 2>&1 || rc=1; fi
    if ! getent group "$DARBAN_LINK_NAME" >/dev/null 2>&1; then rm -f -- "$DARBAN_LINK_MARK"; fi
    return "$rc"
}
darban_openvpn_account_there() { getent passwd "$DARBAN_OPENVPN_NAME" >/dev/null 2>&1; }
darban_openvpn_account_ours() {
    # darban_openvpn_account_ours: 0 when the account darban-openvpn is there as this tool makes it: a system user in the
    # group of its name, with its comment, no home and no shell.
    local line uid gid
    line=$(getent passwd "$DARBAN_OPENVPN_NAME" 2>/dev/null) && gid=$(getent group "$DARBAN_OPENVPN_NAME" 2>/dev/null | cut -d: -f3) || return 1
    uid=$(cut -d: -f3 <<<"$line")
    [[ $uid =~ ^[0-9]+$ && -n $gid ]] && (( uid > 0 && uid < 1000 )) \
        && [[ $(cut -d: -f4- <<<"$line") == "$gid:$DARBAN_OPENVPN_GECOS:/nonexistent:/usr/sbin/nologin" ]]
}
darban_openvpn_account_named() {
    # darban_openvpn_account_named: 0 when server.conf runs OpenVPN as darban-openvpn, so it does not start without it.
    awk -v name="$DARBAN_OPENVPN_NAME" '($1 == "user" || $1 == "group") && $2 == name {f = 1} END {exit !f}' "$DARBAN_SERVER_CONF" 2>/dev/null
}
darban_openvpn_foreign() {
    # darban_openvpn_foreign: 0, with the reason and the way out said, when an account or a group darban-openvpn is there
    # that this tool did not make. It is never taken over. The one server.conf names already is OpenVPN's.
    if darban_openvpn_account_ours; then return 1; fi
    if darban_openvpn_account_there; then
        if darban_openvpn_account_named; then return 1; fi
        darban_error "An account $DARBAN_OPENVPN_NAME is on this server that this tool did not make. OpenVPN runs as an account of that name, so it is needed. If nothing uses it, remove it and run the same command again: sudo userdel $DARBAN_OPENVPN_NAME"
        return 0
    fi
    if getent group "$DARBAN_OPENVPN_NAME" >/dev/null 2>&1; then
        darban_error "A group $DARBAN_OPENVPN_NAME is on this server that this tool did not make. OpenVPN runs in a group of that name, so it is needed. If nothing uses it, remove it and run the same command again: sudo groupdel $DARBAN_OPENVPN_NAME"
        return 0
    fi
    return 1
}
darban_openvpn_account_make() {
    # darban_openvpn_account_make: the system user of OpenVPN and its group, once. Before server.conf names them.
    if darban_openvpn_foreign; then return 1; fi
    if darban_openvpn_account_there; then return 0; fi
    if useradd --system --user-group --home-dir /nonexistent --no-create-home --shell /usr/sbin/nologin \
        --comment "$DARBAN_OPENVPN_GECOS" -- "$DARBAN_OPENVPN_NAME" >/dev/null 2>&1; then return 0; fi
    darban_error "The account $DARBAN_OPENVPN_NAME could not be made."
    return 1
}
darban_openvpn_account_remove() {
    # darban_openvpn_account_remove: the user of OpenVPN goes with its group, once OpenVPN has stopped and no server.conf
    # names it. One this tool did not make stays. Returns 1 when the account of this tool could not be removed.
    darban_openvpn_account_ours || return 0
    darban_account_end "$DARBAN_OPENVPN_NAME"
    userdel -- "$DARBAN_OPENVPN_NAME" >/dev/null 2>&1 || return 1
    # userdel takes the group of the same name with it, as a rule.
    if getent group "$DARBAN_OPENVPN_NAME" >/dev/null 2>&1; then groupdel -- "$DARBAN_OPENVPN_NAME" >/dev/null 2>&1 || return 1; fi
}
# The user a process runs as, by its name; what is not a name when that user is gone.
darban_process_user() { stat -c %U -- "/proc/$1" 2>/dev/null; }
darban_link_is() {
    # darban_link_is <path> <user:group> <mode>: 0 when the path, never through a link, is exactly so.
    [[ ! -L $1 && $(stat -c '%U:%G %a' -- "$1" 2>/dev/null) == "$2 $3" ]]
}
darban_link_file_set() {
    # darban_link_file_set <group> <mode> <file>: that group and mode for a file of the links. The link service, or the
    # end of a link, may take a file away at any moment: one that is gone needs nothing, so it is no failure.
    if chgrp -- "$1" "$3" 2>/dev/null && chmod "$2" -- "$3" 2>/dev/null; then return 0; fi
    [[ ! -e $3 && ! -L $3 ]]
}
darban_link_files_grant() {
    # darban_link_files_grant: the folder of the link files is there, root's and of the group darban-link, and the service
    # reads every file root put in it. The files of a version before it had this user get its group, and the addresses of
    # links that version kept beside them move to their own folder. While a file is changed the folder is closed to the
    # service, so it cannot put a symlink in the place of one; nothing is changed, and nothing closed, when all is right.
    # Under the CA lock.
    local gid file mode rc=0
    gid=$(darban_link_gid) || gid=''
    if [[ ! $gid =~ ^[0-9]+$ || -L $DARBAN_LINK_DIR ]]; then return 1; fi
    if [[ ! -d $DARBAN_LINK_DIR ]]; then install -d -o root -g "$DARBAN_LINK_NAME" -m 2770 "$DARBAN_LINK_DIR"; return; fi
    if darban_link_is "$DARBAN_LINK_DIR" "root:$DARBAN_LINK_NAME" 2770 && ! compgen -G "$DARBAN_LINK_DIR/*.url" >/dev/null \
        && [[ -z $(find "$DARBAN_LINK_DIR" -maxdepth 1 -type f -uid "$EUID" \( ! -gid "$gid" -o ! -name .lock ! -perm 640 -o -name .lock ! -perm 660 \) -print -quit) ]]; then
        return 0
    fi
    chown root:root -- "$DARBAN_LINK_DIR" && chmod 00700 -- "$DARBAN_LINK_DIR" || return 1
    while IFS= read -r -d '' file; do
        mode=640
        if [[ ${file##*/} == .lock ]]; then mode=660; fi
        darban_link_file_set "$DARBAN_LINK_NAME" "$mode" "$file" || rc=1
    done < <(find "$DARBAN_LINK_DIR" -maxdepth 1 -type f -uid "$EUID" ! -name '*.url' -print0 2>/dev/null)
    for file in "$DARBAN_LINK_DIR"/*.url; do
        [[ -e $file || -L $file ]] || continue
        if [[ -f $file && ! -L $file && -O $file ]]; then
            install -d -o root -g root -m 700 "$DARBAN_LINK_URLS" && mv -fT -- "$file" "$DARBAN_LINK_URLS/${file##*/}" || rc=1
        else
            rm -f -- "$file" || rc=1
        fi
    done
    chown "root:$DARBAN_LINK_NAME" -- "$DARBAN_LINK_DIR" && chmod 2770 -- "$DARBAN_LINK_DIR" || rc=1
    return "$rc"
}
darban_link_files_back() {
    # darban_link_files_back: the link files as a version before the user darban-link keeps them, with its link service
    # stopped: root's alone, with the addresses of the links beside them, so the links that are open go on there.
    local file rc=0
    if [[ -d $DARBAN_LINK_DIR && ! -L $DARBAN_LINK_DIR ]]; then
        chown root:root -- "$DARBAN_LINK_DIR" && chmod 00700 -- "$DARBAN_LINK_DIR" || return 1
        find "$DARBAN_LINK_DIR" -maxdepth 1 -type f -exec chown root:root -- {} + || rc=1
        find "$DARBAN_LINK_DIR" -maxdepth 1 -type f -exec chmod 600 -- {} + || rc=1
        for file in "$DARBAN_LINK_URLS"/*.url; do
            [[ -f $file ]] || continue
            mv -fT -- "$file" "$DARBAN_LINK_DIR/${file##*/}" || rc=1
        done
    fi
    if (( rc == 0 )); then rm -rf -- "$DARBAN_LINK_URLS"; fi
    return "$rc"
}
darban_events_units_remove() {
    # darban_events_units_remove <unit folder>: stops and removes the units of connection events and their queue,
    # the timer for the next kept file first. The script and its lines in server.conf stay: without its queue the
    # script writes nothing, and connections go on as before.
    local unit
    systemctl stop darban-expire.timer >/dev/null 2>&1 || true
    for unit in $DARBAN_EVENT_UNITS; do systemctl disable --now "$unit" >/dev/null 2>&1 || true; done
    for unit in $DARBAN_EVENT_UNITS; do rm -f -- "$1/$unit"; done
    rm -rf -- "$DARBAN_WATCH_DIR"
    systemctl daemon-reload >/dev/null 2>&1 || true
    # The tmpfs can stay a moment after its unit stopped; until it is gone, the script would still write there.
    for unit in 1 2 3 4 5 6 7 8 9 10 11 12 13 14 15 16 17 18 19 20; do
        mountpoint -q /run/darban-events 2>/dev/null || return 0
        sleep 0.5
    done
}
darban_setup_lock() {
    # Held by file descriptor 8 until the script ends. The file is root-only, in the root-owned /run.
    local old_umask
    old_umask=$(umask); umask 077
    exec 8>>"$DARBAN_SETUP_LOCK" || { umask "$old_umask"; printf 'Cannot open %s.
' "$DARBAN_SETUP_LOCK" >&2; return 1; }
    umask "$old_umask"
    flock -n 8 || { printf 'Another setup is running; wait until it is done, then run this again. Nothing was changed.
' >&2; return 1; }
}
darban_require_root() { (( EUID == 0 )) || { darban_error 'Run with sudo/root.'; return 1; }; }
darban_lock() {
    local wait=${1:-15}
    exec 9>>"$DARBAN_LOCK"
    if ! flock -n 9; then
        printf 'Another Darban OpenVPN operation (e.g. the CRL timer) is running; waiting up to %ss...\n' "$wait" >&2 || true
        flock -w "$wait" 9 || { darban_error 'Another Darban OpenVPN operation is still running. Retry in a minute.'; return 1; }
    fi
    # Checked once the lock is held: a restore killed while this waited leaves its journal, and owns the CA and
    # OpenVPN until it is finished. Only the restore itself goes on (C.16.9).
    if [[ -e $DARBAN_RESTORE_JOURNAL ]] && (( DARBAN_RESTORE_OWNER != 1 )); then
        flock -u 9 2>/dev/null || true
        exec 9>&-
        darban_error 'A restore is unfinished, so nothing is changed. Finish it: sudo darban restore --resume'
        return 1
    fi
}
# Temp files registered here are removed by an EXIT trap even after Ctrl+C or an aborted step.
darban_tmp_register() { DARBAN_TMP_FILES+=("$1"); }
darban_tmp_register_dir() { DARBAN_TMP_DIRS+=("$1"); }
darban_tmp_cleanup() {
    local file
    for file in "${DARBAN_TMP_FILES[@]}"; do rm -f -- "$file" || true; done
    DARBAN_TMP_FILES=()
    for file in "${DARBAN_TMP_DIRS[@]}"; do rm -rf -- "$file" || true; done
    DARBAN_TMP_DIRS=()
}
darban_core_stage() {
    # darban_core_stage <new darban-core> <target> [version]: copies the new binary to a temp file beside the
    # target and runs "version" from that copy, which must print the version given, or any version without one.
    # Prints the copy's path for darban_core_place. When the trial fails, the copy is gone, nothing was replaced, and
    # the reason is said: a file that does not run on this server, such as one for another architecture or a broken
    # download, never takes the place of one that does.
    local new=$1 target=$2 want=${3:-} temp said rc=0 how
    temp=$(mktemp "${target%/*}/.darban-core.XXXXXXXX") || { darban_error "Could not make a temp file beside $target."; return 1; }
    # Two accounts without any right run it too: darban-link, the link service, and darban-api, the programs that come in
    # over SSH. It holds nothing secret, and the rest of the library stays root's alone.
    if ! cp -- "$new" "$temp" || ! chmod 755 -- "$temp"; then
        rm -f -- "$temp"
        darban_error "Could not copy the new darban-core beside $target. The installed one stays; nothing was replaced."
        return 1
    fi
    said=$(timeout 20 "$temp" version 2>/dev/null) || rc=$?
    said=${said//[^[:print:]]/?}
    if (( rc != 0 )) || ! [[ $said =~ ^[0-9]+\.[0-9]+\.[0-9]+(-(alpha|beta|rc)\.[0-9]+)?$ ]]; then
        rm -f -- "$temp"
        how="failed with status $rc"
        if (( rc == 0 )); then how='gave no version'; fi
        darban_error "The new darban-core does not run on this server (\"darban-core version\" $how). The installed one stays; nothing was replaced."
        return 1
    fi
    if [[ -n $want && $said != "$want" ]]; then
        rm -f -- "$temp"
        darban_error "The new darban-core is version ${said:0:40}, not $want. The installed one stays; nothing was replaced."
        return 1
    fi
    printf '%s\n' "$temp"
}
darban_core_place() {
    # darban_core_place <copy from darban_core_stage, or nothing> <target>: one rename, so the target is always a
    # whole binary, the old one or the new one.
    [[ -n $1 ]] || return 0
    mv -f -- "$1" "$2" || { rm -f -- "$1"; darban_error "Could not put the new darban-core in place at $2."; return 1; }
}
darban_data_format_marked() {
    # darban_data_format_marked: the format the marker names. A server with no marker is of format 1, as every v1.0.x one.
    # 1 and no word when the marker is damaged: it is not a number.
    local value=''
    if [[ ! -e $DARBAN_DATA_FORMAT_FILE ]]; then printf '1\n'; return 0; fi
    IFS= read -r value 2>/dev/null <"$DARBAN_DATA_FORMAT_FILE" || true
    if [[ $value =~ ^[0-9]{1,3}$ ]] && (( 10#$value >= 1 )); then printf '%d\n' "$((10#$value))"; else return 1; fi
}
darban_data_format() {
    # darban_data_format: the format of this server's data. A damaged marker is taken as the format of this version, so
    # nothing older is trusted with it.
    darban_data_format_marked || printf '%s\n' "$DARBAN_DATA_FORMAT"
}
darban_data_refusal() {
    # darban_data_refusal <version>: why this version, of that number, must not be installed over the data of this server;
    # nothing when it may. For setup/install.sh, whose own library this is: the one of the version installed now, if any,
    # is $DARBAN_LIB/common.sh. A damaged marker says nothing, and this version must not answer for it, as it may be the
    # older one: the version installed now does, which read the data until today. When neither says, it is refused, with
    # the way on. setup/get.sh, which runs alone, has the same rule in data_refusal, in the same words.
    local have damaged=0
    have=$(darban_data_format_marked) || { damaged=1; have=$(darban_stored_data_format "$DARBAN_LIB/common.sh"); }
    if (( damaged && have == 1 )); then
        printf '%s\n' "$DARBAN_DATA_FORMAT_FILE is damaged, so it is not known whether v$1 can read the data of this server. Nothing was changed. If this server never had a version of Darban OVPN newer than v$1, remove that file and run the same command again. If it had one, remove that file and install that version instead."
    elif (( have > DARBAN_DATA_FORMAT )); then
        printf '%s\n' "v$1 cannot read the data of this server, which a newer version of Darban OVPN keeps (data format $have; v$1 reads up to $DARBAN_DATA_FORMAT). It would lose the names of clients, and the users and their profiles. Nothing was changed. Install the version this server had, or a newer one. To use v$1 anyway, first bring back a snapshot of the whole server from when it had v$1."
    fi
}
darban_data_format_mark() {
    # darban_data_format_mark: raises the marker to the format of this version; never lowers it. A damaged one is written
    # again: the install asked darban_data_refusal before. One rename.
    local now temp
    if now=$(darban_data_format_marked) && (( now >= DARBAN_DATA_FORMAT )); then return 0; fi
    mkdir -p -- "${DARBAN_DATA_FORMAT_FILE%/*}" || { darban_error "Could not make ${DARBAN_DATA_FORMAT_FILE%/*}."; return 1; }
    temp=$(mktemp -- "$DARBAN_DATA_FORMAT_FILE.XXXXXXXX") || { darban_error 'Could not make a temp file for the data format.'; return 1; }
    if printf '%s\n' "$DARBAN_DATA_FORMAT" >"$temp" && mv -f -- "$temp" "$DARBAN_DATA_FORMAT_FILE"; then return 0; fi
    rm -f -- "$temp"
    darban_error "Could not write $DARBAN_DATA_FORMAT_FILE."
    return 1
}
darban_stored_data_format() {
    # darban_stored_data_format <lib/common.sh of a stored version>: the highest data format that version reads. A copy
    # with no such line, as every v1.0.x, or one that cannot be read, reads format 1 only.
    local value=''
    if [[ -f $1 ]]; then value=$(awk -F= '$1 == "DARBAN_DATA_FORMAT" {print $2; exit}' "$1" 2>/dev/null) || value=''; fi
    if [[ $value =~ ^[0-9]{1,3}$ ]] && (( 10#$value >= 1 )); then printf '%d\n' "$((10#$value))"; else printf '1\n'; fi
}
darban_backup_sequence() {
    # darban_backup_sequence <folder of a stored version>: its number in the order the installs stored them, or 0 for
    # one stored before the number was written.
    local seq=0
    if [[ -f $1/sequence ]]; then IFS= read -r seq <"$1/sequence" || true; fi
    if [[ $seq =~ ^[0-9]{1,9}$ ]]; then printf '%d\n' "$((10#$seq))"; else printf '0\n'; fi
}
darban_backups_ordered() {
    # darban_backups_ordered <folder of the stored versions>: each stored version's folder, the oldest first. The order
    # is the number each install gave its copy, never the clock, which may have moved back; copies without a number
    # come first, by name, and so do two with the same number.
    local dir
    for dir in "$1"/*; do
        [[ -d $dir ]] || continue
        printf '%09d\t%s\n' "$(darban_backup_sequence "$dir")" "$dir"
    done | LC_ALL=C sort | cut -f2-
}
darban_generation_stale() {
    # darban_generation_stale <entry script> <generation of this process>: true when the script installed now carries
    # another generation than the one this process started with, that is, the files were replaced meanwhile.
    local now
    [[ -n ${2-} ]] || return 1
    now=$(sed -n "s/^DARBAN_GEN='\([^']*\)'\$/\1/p" "$1" 2>/dev/null | head -n 1) || now=''
    [[ -n $now && $now != "$2" ]]
}
# How a file the manager sources ends once installed, with the generation of the install for @GEN@. bin/darban and
# darban-crl-maintain count the files they sourced from their own generation, and a run that met another waits and
# starts again (#164). Outside them DARBAN_GEN is not set, and the line does nothing.
DARBAN_GEN_MARK="[[ \${DARBAN_GEN-} != '@GEN@:'* ]] || DARBAN_GEN_SEEN=\$((\${DARBAN_GEN_SEEN-0} + 1))"
darban_place_file() {
    # darban_place_file <mode> <file> <target> [sourced|entry <generation>]: like install -o root -g root -m <mode>,
    # but the copy is written beside the target and takes its place by one rename. A reader never meets half a file,
    # and a script that is running keeps the one it started with. "sourced" ends the copy with DARBAN_GEN_MARK;
    # "entry", for bin/darban and darban-crl-maintain, writes the generation and the number of files the script
    # sources into its line DARBAN_GEN=''.
    local mode=$1 src=$2 dst=$3 kind=${4-} gen=${5-} temp count ok=1
    temp=$(mktemp -- "${dst%/*}/.${dst##*/}.XXXXXXXX") || { darban_error "Could not make a temp file beside $dst."; return 1; }
    case $kind in
        sourced)
            { cat -- "$src" && if [[ -n $(tail -c 1 -- "$src") ]]; then printf '\n'; fi \
                && printf '%s\n' "${DARBAN_GEN_MARK//@GEN@/$gen}"; } >"$temp" || ok=0 ;;
        entry)
            count=$(grep -c '^source /usr/local/lib/darban/' "$src") || ok=0
            if (( ok )); then
                sed "s/^DARBAN_GEN=''\$/DARBAN_GEN='$gen:$count'/" "$src" >"$temp" && [[ $(grep -cx "DARBAN_GEN='$gen:$count'" "$temp") == 1 ]] || ok=0
            fi ;;
        *) cat -- "$src" >"$temp" || ok=0 ;;
    esac
    if (( ok )) && chown root:root -- "$temp" && chmod "$mode" -- "$temp" && mv -fT -- "$temp" "$dst"; then return 0; fi
    rm -f -- "$temp"
    darban_error "Could not put $dst in place."
    return 1
}
darban_place_copy() {
    # darban_place_copy <file> <target>: a copy of the file as it is, mode and owner kept, takes the target's place by
    # one rename, as in darban_place_file. For Restore previous version, whose files are already stamped.
    local temp
    temp=$(mktemp -- "${2%/*}/.${2##*/}.XXXXXXXX") || { darban_error "Could not make a temp file beside $2."; return 1; }
    if cp -a -- "$1" "$temp" && mv -fT -- "$temp" "$2"; then return 0; fi
    rm -f -- "$temp"
    darban_error "Could not put $2 in place."
    return 1
}
darban_place_tree() {
    # darban_place_tree <folder> <target folder> [name to leave]: every file of the folder, in its folders, by
    # darban_place_copy; a file of that name at the top of the folder is left out.
    local rel
    while IFS= read -r -d '' rel; do
        # find names a folder before the folders in it.
        [[ -d $2/$rel ]] || mkdir -m 700 -- "$2/$rel" || return 1
    done < <(find "$1" -mindepth 1 -type d -printf '%P\0')
    while IFS= read -r -d '' rel; do
        if [[ -n ${3-} && $rel == "$3" ]]; then continue; fi
        darban_place_copy "$1/$rel" "$2/$rel" || return 1
    done < <(find "$1" -mindepth 1 ! -type d -printf '%P\0' | sort -z)
}
valid_port() { [[ $1 =~ ^[0-9]{1,5}$ ]] && (( 10#$1 >= 1024 && 10#$1 <= 65535 )); }
darban_port_busy() {
    # darban_port_busy <udp|tcp> <port>: something listens on that port of that protocol, on any address.
    local flags=-lun
    if [[ $1 == tcp ]]; then flags=-ltn; fi
    [[ -n $(ss -H "$flags" "sport = :$2" 2>/dev/null) ]]
}
darban_free_port() {
    # darban_free_port <udp|tcp> [port to avoid]...: a random free port of that protocol from 1024 to 1999, so the
    # server does not stand out on 1194, the usual OpenVPN port. Never 1194, never a port to avoid (the link port,
    # the other OpenVPN port). Without shuf, or with a crowded range, the first free one.
    local proto=$1 port tries
    shift
    for (( tries = 0; tries < 50; tries++ )); do
        port=$(shuf -n 1 -i 1024-1999 2>/dev/null) || port=''
        [[ $port =~ ^[0-9]+$ ]] || break
        if darban_port_usable "$proto" "$port" "$@"; then printf '%s\n' "$port"; return 0; fi
    done
    for (( port = 1024; port <= 1999; port++ )); do
        if darban_port_usable "$proto" "$port" "$@"; then printf '%s\n' "$port"; return 0; fi
    done
    printf '%s\n' 1999
}
darban_port_usable() {
    # darban_port_usable <udp|tcp> <port> [port to avoid]...: the choice of darban_free_port for one port.
    local proto=$1 port=$2 avoid
    shift 2
    (( port != 1194 )) || return 1
    for avoid in "$@"; do [[ $avoid != "$port" ]] || return 1; done
    ! darban_port_busy "$proto" "$port"
}
valid_domain() {
    local d=$1 label
    [[ ${#d} -le 253 && $d == *.* && $d != .* && $d != *. && $d != *..* && $d =~ ^[A-Za-z0-9.-]+$ ]] || return 1
    local -a labels
    IFS=. read -r -a labels <<<"$d"
    for label in "${labels[@]}"; do
        [[ ${#label} -le 63 && $label =~ ^[A-Za-z0-9]([A-Za-z0-9-]*[A-Za-z0-9])?$ ]] || return 1
    done
}
valid_ipv4() {
    local octet
    local -a octets
    [[ $1 =~ ^[0-9]{1,3}(\.[0-9]{1,3}){3}$ ]] || return 1
    IFS=. read -r -a octets <<<"$1"
    for octet in "${octets[@]}"; do (( 10#$octet <= 255 )) || return 1; done
}
valid_endpoint() { if [[ $1 =~ ^[0-9.]+$ ]]; then valid_ipv4 "$1"; else valid_domain "$1"; fi; }
ip_to_int() {
    local a b c d
    IFS=. read -r a b c d <<<"$1"
    printf '%d\n' $(( (10#$a << 24) | (10#$b << 16) | (10#$c << 8) | 10#$d ))
}
is_private_ip() { [[ $1 =~ ^(10\.|127\.|192\.168\.|172\.(1[6-9]|2[0-9]|3[01])\.|100\.(6[4-9]|[7-9][0-9]|1[01][0-9]|12[0-7])\.) ]]; }
valid_subnet() { valid_ipv4 "$1" && [[ $1 == *.0 ]] && is_private_ip "$1" && [[ $1 != 127.* && $1 != 100.* ]]; }

# ---------- the tool's own nftables table ----------
# The destinations VPN clients cannot reach through this server, one IPv4 range per line, written by the tool
# from Settings > Blocked destinations. No file: nothing is blocked.
DARBAN_BLOCKED=/etc/darban/blocked.v4
# darban_blocked_elements: the ranges of that file, for a set of nft. A line that is not a range is left out, so
# nothing but a range ever reaches the rules.
darban_blocked_elements() {
    [[ -r $DARBAN_BLOCKED ]] || return 0
    awk '/^([0-9]{1,3}\.){3}[0-9]{1,3}\/[0-9]{1,2}$/ {s = s (s == "" ? "" : ", ") $0} END {print s}' "$DARBAN_BLOCKED"
}
# While this file exists, Settings > DNS on this server makes clients use it: DNS to any other server is sent to this
# one, and DNS over TLS is refused. Its content does not matter.
DARBAN_DNS_REDIRECT=/etc/darban/dns-redirect
# darban_nat_rules NET IFACE: NAT for the VPN, clients kept apart, the blocked destinations, and DNS kept on this server
# when asked. Loaded with nft -f in one transaction. The blocked ranges are in the file itself, so they load at boot and
# follow a new VPN network.
darban_nat_rules() {
    local blocked mss gateway=${1%.0}.1
    blocked=$(darban_blocked_elements)
    mss=$(darban_mss)
    cat <<EOF
table ip darban
delete table ip darban
table ip darban {
    set blocked {
        type ipv4_addr; flags interval;
EOF
    if [[ -n $blocked ]]; then printf '        elements = { %s }\n' "$blocked"; fi
    printf '    }\n'
    if [[ -e $DARBAN_DNS_REDIRECT ]]; then
        cat <<EOF
    # DNS a client sends to another server goes to the DNS of this server, so its blocked names hold.
    chain prerouting {
        type nat hook prerouting priority dstnat;
        ip saddr $1/24 ip daddr != $gateway udp dport 53 dnat to $gateway
        ip saddr $1/24 ip daddr != $gateway tcp dport 53 dnat to $gateway
    }
EOF
    fi
    cat <<EOF
    chain postrouting {
        type nat hook postrouting priority srcnat;
        ip saddr $1/24 oifname "$2" masquerade
    }
    # Clients cannot reach each other, or the cloud provider's metadata service, through this server.
    chain forward {
        type filter hook forward priority filter; policy accept;
        ip saddr $1/24 ip daddr $1/24 drop
        ip saddr $1/24 ip daddr 169.254.0.0/16 drop
        # A blocked destination never sees this server's address. It is refused at once, so an app does not wait.
        ip saddr $1/24 ip daddr @blocked ip protocol tcp reject with tcp reset
        ip saddr $1/24 ip daddr @blocked reject with icmp type admin-prohibited
EOF
    if [[ -e $DARBAN_DNS_REDIRECT ]]; then
        printf '        # DNS over TLS would pass DNS around this server.\n        ip saddr %s/24 tcp dport 853 reject with tcp reset\n' "$1"
    fi
    cat <<EOF
        # TCP segments must fit in one tunnel packet. A larger one is split, and many mobile and home networks
        # drop the pieces: then most websites never open, while apps that send small packets still work.
        ip saddr $1/24 tcp flags syn tcp option maxseg size > $mss tcp option maxseg size set $mss
        ip daddr $1/24 tcp flags syn tcp option maxseg size > $mss tcp option maxseg size set $mss
    }
    # The same for connections to this server itself through the VPN, such as a temporary link opened on a
    # device that is already connected: those never pass the forward chain.
    chain input {
        type filter hook input priority filter; policy accept;
        ip saddr $1/24 tcp flags syn tcp option maxseg size > $mss tcp option maxseg size set $mss
    }
    chain output {
        type filter hook output priority filter; policy accept;
        ip daddr $1/24 tcp flags syn tcp option maxseg size > $mss tcp option maxseg size set $mss
    }
}
EOF
}
# The largest TCP segment through the VPN: TCP_MSS in the tool's config file, which Settings > Advanced sets, else the
# default. With the headers of TCP, IP and the tunnel, a segment of 1330 makes a packet of about 1430 bytes, which fits
# the paths of most mobile and home networks. The range is that of a TCP segment over IPv4: 536 at least, 1460 at most.
DARBAN_CONFIG=/etc/darban/config
DARBAN_MSS_DEFAULT=1330
DARBAN_MSS_MIN=536
DARBAN_MSS_MAX=1460
# A value being applied, before it is saved; set only by the tool itself, never read from the environment.
DARBAN_MSS=''
darban_valid_mss() { [[ $1 =~ ^[0-9]{1,4}$ ]] && (( 10#$1 >= DARBAN_MSS_MIN && 10#$1 <= DARBAN_MSS_MAX )); }
# darban_mss: the MSS the rules use, always a checked whole number. A value in the file that is not one is left out.
darban_mss() {
    local value=$DARBAN_MSS
    if [[ -z $value ]]; then
        value=$(awk -F= '$1=="TCP_MSS" {v=$2} END {print v}' "$DARBAN_CONFIG" 2>/dev/null) || value=''
    fi
    if darban_valid_mss "$value"; then printf '%d\n' "$((10#$value))"; else printf '%d\n' "$DARBAN_MSS_DEFAULT"; fi
}
# The VPN network of server.conf, as A.B.C.0, when it is a single /24.
darban_conf_net() {
    awk '$1=="server" && $3=="255.255.255.0" {print $2; exit}' "${1:-$DARBAN_SERVER_CONF}" 2>/dev/null
}
# The live rules, not the file: a flushed chain or a changed rule must not pass.
# nft's output is read whole before it is searched. Piped into grep -q, nft may still be writing when grep has
# found the line and left; nft then ends with SIGPIPE, and under pipefail a rule that is there reads as missing.
darban_live_nat_ok() {
    local rules
    rules=$(nft list chain ip darban postrouting 2>/dev/null) || return 1
    grep -F "ip saddr $1/24 oifname " <<<"$rules" | grep -F ' masquerade' >/dev/null
}
# The interface a NAT rule sends VPN traffic out through, from a file or from standard input.
darban_nat_iface() { awk '{for (i=1; i<NF; i++) if ($i=="oifname") {gsub(/"/, "", $(i+1)); print $(i+1); exit}}' "$@"; }
darban_default_iface() { ip -4 route show default 2>/dev/null | awk '{for (i=1; i<NF; i++) if ($i=="dev") {print $(i+1); exit}}'; }
darban_live_isolation_ok() {
    local rules
    rules=$(nft list chain ip darban forward 2>/dev/null) || return 1
    grep -Fq "ip saddr $1/24 ip daddr $1/24 drop" <<<"$rules" && grep -Fq "ip saddr $1/24 ip daddr 169.254.0.0/16 drop" <<<"$rules"
}
# darban_live_blocked_ok NET: the rules that refuse blocked destinations run, whatever the set holds. nft does not
# list a rule as it was written: "ip protocol tcp" before "reject with tcp reset" may be left out as implied, and the
# word "type" of an ICMP code too. So each rule is found by its parts.
darban_live_blocked_ok() {
    local rules
    rules=$(nft list chain ip darban forward 2>/dev/null) || return 1
    awk -v net="ip saddr $1/24 " '
        index($0, net) && index($0, " ip daddr @blocked ") && index($0, "reject with tcp reset") {tcp = 1}
        index($0, net) && index($0, " ip daddr @blocked ") && index($0, "reject with icmp") {icmp = 1}
        END {exit !(tcp && icmp)}' <<<"$rules"
}
# darban_live_dns_redirect_ok NET: DNS to another server is sent to this one, and DNS over TLS is refused.
darban_live_dns_redirect_ok() {
    local rules gateway=${1%.0}.1
    rules=$(nft list chain ip darban prerouting 2>/dev/null) || return 1
    awk -v net="ip saddr $1/24 " -v to="dnat to $gateway" '
        index($0, net) && index($0, "udp dport 53") && index($0, to) {udp = 1}
        index($0, net) && index($0, "tcp dport 53") && index($0, to) {tcp = 1}
        END {exit !(udp && tcp)}' <<<"$rules" || return 1
    rules=$(nft list chain ip darban forward 2>/dev/null) || return 1
    grep -F "ip saddr $1/24 tcp dport 853 reject" <<<"$rules" >/dev/null
}
# The number of ranges the live set holds. nft lists them between "elements = {" and "}", separated by commas,
# over one line or several, and a single address without its /32.
darban_live_blocked_count() {
    local listed
    listed=$(nft list set ip darban blocked 2>/dev/null) || return 1
    awk '/elements = \{/ {on = 1} on {s = s " " $0} on && /\}/ {on = 0}
        END {sub(/.*elements = \{/, "", s); sub(/\}.*/, "", s); print (s ~ /[0-9]/) ? split(s, parts, ",") : 0}' <<<"$listed"
}
# darban_live_blocked_has: the live set refuses the first, the middle and the last range of the file. nft joins ranges that
# touch, so the two numbers may differ; an address of each range is asked for instead.
darban_live_blocked_has() {
    local range
    while IFS= read -r range; do
        nft get element ip darban blocked "{ ${range%/*} }" >/dev/null 2>&1 || return 1
    done < <(darban_blocked_elements | awk -F ', ' 'NF {print $1; print $(int((NF + 1) / 2)); print $NF}' | sort -u)
}
darban_live_mss_ok() {
    # Both directions through the server, and both directions of connections to the server itself.
    local rules mss clamp
    mss=$(darban_mss)
    clamp="tcp flags syn tcp option maxseg size > $mss tcp option maxseg size set $mss"
    rules=$(nft list chain ip darban forward 2>/dev/null) || return 1
    grep -Fq "ip saddr $1/24 $clamp" <<<"$rules" && grep -Fq "ip daddr $1/24 $clamp" <<<"$rules" || return 1
    rules=$(nft list chain ip darban input 2>/dev/null) || return 1
    grep -Fq "ip saddr $1/24 $clamp" <<<"$rules" || return 1
    rules=$(nft list chain ip darban output 2>/dev/null) || return 1
    grep -Fq "ip daddr $1/24 $clamp" <<<"$rules"
}
subnet_conflict() {
    # Prints the first route overlapping this /24: clients could not reach it through the VPN.
    local start route addr bits other_size other_start
    start=$(ip_to_int "$1")
    while IFS= read -r route; do
        [[ $route =~ ^([0-9.]+)(/([0-9]+))?$ ]] || continue
        addr=${BASH_REMATCH[1]}
        bits=${BASH_REMATCH[3]:-32}
        other_size=$(( 1 << (32 - 10#$bits) ))
        other_start=$(( $(ip_to_int "$addr") & ~(other_size - 1) ))
        if (( start < other_start + other_size && other_start < start + 256 )); then
            printf '%s\n' "$route"
            return 0
        fi
    done < <(ip -4 route show | awk '$1!="default" {print $1}')
    return 1
}
valid_dns() {
    # Sets DNS_LIST from one or two IPv4 addresses, separated by spaces or commas.
    local item
    local -a items
    read -r -a items <<<"${1//,/ }"
    (( ${#items[@]} >= 1 && ${#items[@]} <= 2 )) || return 1
    for item in "${items[@]}"; do valid_ipv4 "$item" || return 1; done
    DNS_LIST=${items[*]}
}
darban_norm_serial() {
    local serial=${1^^}
    serial=${serial//:/}
    while [[ ${#serial} -gt 1 && $serial == 0* ]]; do serial=${serial:1}; done
    [[ $serial =~ ^[A-F0-9]+$ ]] || return 1
    printf '%s\n' "$serial"
}
darban_conf_single() {
    # Value of a directive that must appear exactly once. Exit 1 = absent, 2 = repeated/empty.
    awk -v k="$1" '$1==k {n++; v=$2} END {if(n==0) exit 1; if(n>1 || v=="") exit 2; print v}' "$DARBAN_SERVER_CONF"
}
darban_conf_path() {
    # openvpn-server@.service runs in the server directory, so relative paths resolve there.
    if [[ $1 == /* ]]; then printf '%s\n' "$1"; else printf '%s\n' "$DARBAN_SERVER_DIR/$1"; fi
}
darban_cert_facts() {
    # darban_cert_facts <file, or - for standard input> [option of darban-core cert info]...: what darban-core reads of
    # the first certificate of the file with crypto/x509, in one call. It fills DCF_ and fails, saying nothing, when
    # the file cannot be read or holds no certificate: never an answer that looks valid. DCF_NOT_BEFORE and
    # DCF_NOT_AFTER are epochs, DCF_START_DATE and DCF_END_DATE are YYYY-MM-DD in UTC, DCF_SERIAL is as
    # darban_norm_serial gives it, DCF_FINGERPRINT as openssl prints it, DCF_SERVERAUTH is yes when its extended key
    # usage names a TLS server, DCF_TLSSERVER yes when it may serve TLS at all, DCF_CNS is the number of its common
    # names, DCF_CN the first, DCF_ISSUER its issuer. What an option asks for fills DCF_CHECKEND (--end-within),
    # DCF_HOST (--host, --ip), DCF_KEY (--key), DCF_TRUST (--roots), DCF_CHAIN (--ca) and DCF_NAMES (--names).
    local out kind f1 f2 f3 f4 f5 f6 f7 f8 f9 f10
    DCF_NOT_BEFORE='' DCF_NOT_AFTER='' DCF_START_DATE='' DCF_END_DATE='' DCF_SERIAL='' DCF_FINGERPRINT='' DCF_SERVERAUTH=''
    DCF_TLSSERVER='' DCF_CNS='' DCF_CN='' DCF_ISSUER='' DCF_CHECKEND='' DCF_HOST='' DCF_KEY='' DCF_TRUST='' DCF_CHAIN='' DCF_NAMES=''
    [[ -x $DARBAN_CORE ]] || return 1
    out=$("$DARBAN_CORE" cert info --file "$1" "${@:2}" 2>/dev/null) || return 1
    while IFS=$'\t' read -r kind f1 f2 f3 f4 f5 f6 f7 f8 f9 f10; do
        case $kind in
            cert) DCF_NOT_BEFORE=$f1 DCF_NOT_AFTER=$f2 DCF_START_DATE=$f3 DCF_END_DATE=$f4 DCF_SERIAL=$f5 DCF_FINGERPRINT=$f6
                  DCF_SERVERAUTH=$f7 DCF_TLSSERVER=$f8 DCF_CNS=$f9 DCF_CN=$f10 ;;
            issuer) DCF_ISSUER=$f1 ;;
            checkend) DCF_CHECKEND=$f1 ;;
            host) DCF_HOST=$f1 ;;
            key) DCF_KEY=$f1 ;;
            trust) DCF_TRUST=$f1 ;;
            chain) DCF_CHAIN=$f1 ;;
            san) DCF_NAMES+="${DCF_NAMES:+, }$f2" ;;
        esac
    done <<<"$out"
    [[ -n $DCF_NOT_AFTER ]]
}
darban_server_cert_pem() {
    # The certificate OpenVPN actually serves: the 'cert' file, or an inline <cert> block. Its text as it is; whoever
    # reads it, darban-core cert, takes the first certificate of it.
    local path rc=0
    path=$(darban_conf_single cert) || rc=$?
    if (( rc == 0 )); then
        cat -- "$(darban_conf_path "$path")" 2>/dev/null
    elif (( rc == 1 )); then
        awk '/^[[:space:]]*<cert>/ {b=1; next} /^[[:space:]]*<\/cert>/ {b=0} b' "$DARBAN_SERVER_CONF"
    else
        return 1
    fi
}
darban_server_cert_facts() {
    # darban_cert_facts of the certificate OpenVPN serves. Run in the caller's shell, not in
    # a pipeline: the answer is in DCF_.
    darban_cert_facts - < <(darban_server_cert_pem)
}
darban_server_cert_end_epoch() { darban_server_cert_facts && printf '%s\n' "$DCF_NOT_AFTER"; }
darban_server_serial() {
    darban_server_cert_facts || return 1
    printf '%s\n' "$DCF_SERIAL"
}
darban_cert_key_state() {
    # darban_cert_key_state <certificate> <private key>: match, mismatch, or invalid, which is a key that needs a
    # password or that cannot be read. Fails when the certificate cannot be read. darban-core reads the keys of the
    # kinds Easy-RSA and certbot make; a kind it does not read, openssl is asked, as before.
    local cert_pub key_pub
    darban_cert_facts "$1" --key "$2" || return 1
    case $DCF_KEY in
        match|mismatch) printf '%s\n' "$DCF_KEY"; return 0 ;;
        encrypted) printf 'invalid\n'; return 0 ;;
    esac
    cert_pub=$(openssl x509 -in "$1" -noout -pubkey 2>/dev/null) || return 1
    key_pub=$(openssl pkey -in "$2" -passin pass: -pubout 2>/dev/null) || { printf 'invalid\n'; return 0; }
    if [[ -n $cert_pub && $cert_pub == "$key_pub" ]]; then printf 'match\n'; else printf 'mismatch\n'; fi
}
darban_preflight() { darban_preflight_files && darban_ca_key_check; }
darban_preflight_files() {
    # The commands, and the files of the CA and of OpenVPN, that every change needs.
    local cmd
    for cmd in openssl awk grep date mktemp flock install mv sort; do
        command -v "$cmd" >/dev/null || { darban_error "Missing dependency: $cmd"; return 1; }
    done
    [[ -x $DARBAN_EASYRSA && -s $DARBAN_PKI/ca.crt && -s $DARBAN_PKI/private/ca.key && -f $DARBAN_PKI/index.txt && -s $DARBAN_SERVER_CONF ]] || {
        darban_error 'Existing Easy-RSA CA or OpenVPN server configuration is missing.'; return 1;
    }
}
darban_ca_key_check() {
    # The timer cannot unlock a password-protected CA. This also verifies the key parses, and that the existing CA
    # private key really belongs to the existing CA certificate.
    local state
    state=$(darban_cert_key_state "$DARBAN_PKI/ca.crt" "$DARBAN_PKI/private/ca.key") || return 1
    case $state in
        match) ;;
        mismatch) darban_error 'CA private key and CA certificate do not match.'; return 1 ;;
        *) darban_error 'CA key is encrypted or invalid. Unattended CRL maintenance is not available.'; return 1 ;;
    esac
}
darban_crl_configured() {
    # Confirm the effective directive points to the one expected CRL file.
    awk -v target="$DARBAN_CRL" '
        $1=="crl-verify" {
            n++
            if ($2!=target || (NF>2 && $3 !~ /^#/)) bad=1
        }
        END {exit !(n==1 && !bad)}
    ' "$DARBAN_SERVER_CONF"
}
darban_crl_facts() {
    # darban_crl_facts <crl> [--ca <CA file>] [--serials]: what darban-core cert crl reads of a CRL, in one call. Of a
    # file with the CRLs of several CAs it reads the one the CA of --ca signed; the first when none did. Fails,
    # saying nothing, on a file that is no CRL. It fills DCR_LAST and DCR_NEXT (epochs; DCR_NEXT is - for a CRL that
    # names no next update), DCR_SIGNATURE (ok or bad against the CA file, none without one) and, with --serials,
    # DCR_SERIALS, one a line, as darban_norm_serial gives them.
    local out kind f1 f2 f3 nl=$'\n'
    DCR_LAST='' DCR_NEXT='' DCR_SIGNATURE='' DCR_SERIALS=''
    [[ -x $DARBAN_CORE ]] || return 1
    out=$("$DARBAN_CORE" cert crl --file "$1" "${@:2}" 2>/dev/null) || return 1
    while IFS=$'\t' read -r kind f1 f2 f3; do
        case $kind in
            crl) DCR_LAST=$f1 DCR_NEXT=$f2 DCR_SIGNATURE=$f3 ;;
            serial) DCR_SERIALS+="${DCR_SERIALS:+$nl}$f1" ;;
        esac
    done <<<"$out"
    [[ -n $DCR_LAST ]]
}
darban_crl_expiry_epoch() {
    darban_crl_facts "$1" --ca "$DARBAN_PKI/ca.crt" && [[ $DCR_NEXT =~ ^[0-9]+$ ]] && printf '%s\n' "$DCR_NEXT"
}
darban_index_expiry_epoch() {
    # OpenSSL CA index records use ASN.1 UTCTime or GeneralizedTime.
    local value=$1 year month day hour minute second
    if [[ $value =~ ^([0-9]{2})([0-9]{2})([0-9]{2})([0-9]{2})([0-9]{2})([0-9]{2})Z$ ]]; then
        year=${BASH_REMATCH[1]}
        if (( 10#$year < 50 )); then year="20$year"; else year="19$year"; fi
        month=${BASH_REMATCH[2]}; day=${BASH_REMATCH[3]}
        hour=${BASH_REMATCH[4]}; minute=${BASH_REMATCH[5]}; second=${BASH_REMATCH[6]}
    elif [[ $value =~ ^([0-9]{4})([0-9]{2})([0-9]{2})([0-9]{2})([0-9]{2})([0-9]{2})Z$ ]]; then
        year=${BASH_REMATCH[1]}; month=${BASH_REMATCH[2]}; day=${BASH_REMATCH[3]}
        hour=${BASH_REMATCH[4]}; minute=${BASH_REMATCH[5]}; second=${BASH_REMATCH[6]}
    else
        return 1
    fi
    date -u -d "$year-$month-$day $hour:$minute:$second UTC" +%s
}
darban_crl_serials() {
    darban_crl_facts "$1" --ca "$DARBAN_PKI/ca.crt" --serials || return 1
    [[ -z $DCR_SERIALS ]] || printf '%s\n' "$DCR_SERIALS"
}
darban_crl_has_serial() {
    # darban_crl_has_serial <crl> <serial>: false too when the CRL cannot be read.
    local sought nl=$'\n'
    sought=$(darban_norm_serial "$2") || return 1
    darban_crl_facts "$1" --ca "$DARBAN_PKI/ca.crt" --serials || return 1
    [[ $nl$DCR_SERIALS$nl == *"$nl$sought$nl"* ]]
}
darban_crl_signature_ok() {
    # Only a CRL really signed by this CA counts as evidence of what was revoked; its dates may have passed.
    [[ -s $1 ]] || return 1
    darban_crl_facts "$1" --ca "$DARBAN_PKI/ca.crt" && [[ $DCR_SIGNATURE == ok ]]
}
darban_index_rows() {
    # Prints state<TAB>expiry<TAB>serial for each CA record. Fails on an unreadable or malformed database;
    # callers must capture this with $(...) and check it: a process substitution would hide the failure.
    local index=$DARBAN_PKI/index.txt rc=0
    [[ -r $index ]] || { darban_error "CA database is missing or unreadable: $index"; return 1; }
    awk -F '\t' 'NF<6 || $1 !~ /^[VRES]$/ || $2=="" || $4 !~ /^[0-9A-Fa-f]+$/ {exit 3}
        {printf "%s\t%s\t%s\n", $1, $2, $4}' "$index" || rc=$?
    case $rc in
        0) ;;
        3) darban_error "CA database has a malformed record: $index"; return 1 ;;
        *) darban_error "Could not read the CA database: $index"; return 1 ;;
    esac
}
darban_crl_compared() {
    # darban_crl_compared <unknown|dropped> <crl> [options]: the serials of that comparison of darban-core (internal/caindex),
    # one a line. It reads each file once. Without its word that it compared them this fails, so what could not be compared
    # is never called the same.
    local view=$1 out kind value compared=0
    [[ -x $DARBAN_CORE ]] || return 1
    out=$("$DARBAN_CORE" index --pki "$DARBAN_PKI" --view "$view" --crl "$2" "${@:3}" --now "$(date -u +%s)") || return 1
    while IFS=$'\t' read -r kind value; do
        case $kind in
            compared) compared=1 ;;
            "$view") printf '%s\n' "$value" ;;
        esac
    done <<<"$out"
    (( compared ))
}
darban_crl_unknown_serials() {
    # Serials this CRL revokes although the CA database does not say so, unless the certificate has expired.
    # Any output means the database is older than the CRL, e.g. a restored index.txt.
    darban_crl_compared unknown "$1"
}
darban_crl_dropped_serials() {
    # Serials the published CRL revokes but the new CRL no longer does, unless the certificate has expired.
    # A published file this CA did not sign is no evidence, so it can never block a repair.
    darban_crl_compared dropped "$1" --published "$DARBAN_CRL"
}
darban_crl_others() {
    # The CRLs of the published file that are not of this tool's CA, as PEM: server.conf may trust another CA too, and
    # its CRL stays when this tool publishes its own. Nothing when there is none.
    local server options=()
    [[ -x $DARBAN_CORE ]] || return 1
    if server=$(darban_conf_single ca 2>/dev/null); then options=(--server "$(darban_conf_path "$server")"); fi
    "$DARBAN_CORE" cert crl-others --file "$DARBAN_CRL" --ca "$DARBAN_PKI/ca.crt" "${options[@]}"
}
darban_rollback_hint() {
    printf 'The CA database looks older than the published CRL (restored backup?). Restore the current %s. Only if un-revoking is really intended: darban-crl-maintain --renew --allow-crl-shrink\n' "$DARBAN_PKI/index.txt"
}
darban_verify_crl() {
    local file=$1 now exp start server_serial
    [[ -s $file ]] || { darban_error "CRL missing: $file"; return 1; }
    # Without darban-core nothing of the CRL can be read, so it is never called complete.
    [[ -x $DARBAN_CORE ]] || { darban_error "$DARBAN_CORE is missing, so the CRL cannot be compared with the CA database. Install the tool again."; return 1; }
    # One reading of the CRL: its signature, then its two dates.
    { darban_crl_facts "$file" --ca "$DARBAN_PKI/ca.crt" && [[ $DCR_SIGNATURE == ok ]]; } || { darban_error 'CRL signature verification failed.'; return 1; }
    [[ $DCR_NEXT =~ ^[0-9]+$ ]] || { darban_error 'Unreadable CRL nextUpdate.'; return 1; }
    exp=$DCR_NEXT start=$DCR_LAST
    now=$(date -u +%s)
    (( exp > now && start <= now + 300 && start < exp )) || {
        darban_error 'CRL is expired, not yet valid, or has an inconsistent validity window.'; return 1;
    }
    # A CRL cannot be called complete against a database that is unreadable, empty or from another CA: a real CA
    # database always holds the certificate this server is running with. Every revoked certificate that has not
    # expired must be on the CRL, and the CRL must revoke nothing the database calls valid. darban-core compares the
    # two in one reading of each (internal/caindex, CheckCRL), where loops here took minutes with thousands of
    # revoked clients; it names an unreadable index before the server certificate, with the words used here before.
    server_serial=$(darban_server_serial 2>/dev/null) || server_serial=''
    "$DARBAN_CORE" index --pki "$DARBAN_PKI" --view crl --crl "$file" --now "$now" --server-serial "$server_serial" >/dev/null
}
darban_publish_crl() {
    local file=$1 temp dropped others
    darban_verify_crl "$file" || return 1
    # The new CRL agrees with the database, so only the published CRL can reveal a database rollback.
    dropped=$(darban_crl_dropped_serials "$file") || { darban_error 'Could not compare the new CRL with the published CRL; not publishing.'; return 1; }
    if [[ -n $dropped ]]; then
        if (( DARBAN_ALLOW_CRL_SHRINK != 1 )); then
            darban_error "Refusing to publish: the new CRL would un-revoke serial(s) ${dropped//$'\n'/ }. $(darban_rollback_hint)"
            return 1
        fi
        printf 'WARNING: explicitly un-revoking serial(s): %s\n' "${dropped//$'\n'/ }" >&2 || true
        logger -t darban -p authpriv.warning -- "CRL shrink allowed by operator; un-revoked serial(s): ${dropped//$'\n'/ }" 2>/dev/null || true
    fi
    others=$(darban_crl_others) || { darban_error 'The CRLs of other CAs in the published file could not be read, so nothing is published.'; return 1; }
    temp=$(mktemp "$DARBAN_SERVER_DIR/.darban-crl.XXXXXXXX") || return 1
    darban_tmp_register "$temp"
    if ! install -o root -g root -m 644 "$file" "$temp" || ! { [[ -z $others ]] || printf '%s\n' "$others" >>"$temp"; } || ! mv -f -- "$temp" "$DARBAN_CRL"; then
        rm -f -- "$temp"
        darban_error 'Failed to publish CRL. Previously active CRL is unchanged if rename did not occur.'
        return 1
    fi
    darban_verify_crl "$DARBAN_CRL" || { darban_error 'Published CRL failed post-publication verification.'; return 1; }
}

# ---------- certbot from the Certbot project's snap ----------
# Seconds before the one more try; the tests set it to 0.
DARBAN_SNAP_RETRY_DELAY=${DARBAN_SNAP_RETRY_DELAY:-30}
darban_snap_has_certbot() { snap list certbot >/dev/null 2>&1; }
# snapd itself answers. The snap command can be there while snapd fails at every start, as on a server image
# that lists a snap whose files are gone: an install then waits out its whole time, twice, and says nothing.
darban_snapd_answers() {
    local out
    out=$(timeout 15 snap version 2>/dev/null) || return 1
    awk '$1 == "snapd" {seen = 1; if ($2 == "" || $2 == "unavailable") bad = 1} END {exit !(seen && !bad)}' <<<"$out"
}
darban_snap_certbot_busy() {
    # snapd is still working on certbot: it can go on after the command that asked for it gave up.
    snap changes 2>/dev/null | awk '$2 == "Doing" && /certbot/ {found = 1} END {exit !found}'
}
darban_snap_install_certbot() {
    # darban_snap_install_certbot <record file> [seconds]: the Certbot snap, recorded for removal only when this call put
    # it on the server, and only in a record file that exists. A snap that was already there is refreshed and
    # stays its owner's. After a failed install there is one more try, unless the snap arrived anyway; a change
    # still in progress is waited for instead of asked for again. With seconds, all of it within that time
    # (darban_snap_certbot_within).
    local record=$1 attempt rc
    if ! darban_snapd_answers; then
        printf 'snapd does not answer on this server, so certbot cannot come from the snap store. See: systemctl status snapd\n' >&2 || true
        return 1
    fi
    if [[ -n ${2:-} ]]; then darban_snap_certbot_within "$record" "$2"; return; fi
    if darban_snap_has_certbot; then
        timeout 300 snap refresh certbot >/dev/null 2>&1 || true
        return 0
    fi
    # Up to 2026-11-23, 302 CI jobs showed no case where this second try helped; it stays until the runs say.
    # The CI summary shows its lines since #150.
    for attempt in 1 2; do
        rc=0
        timeout 600 snap install --classic certbot >/dev/null 2>&1 || rc=$?
        (( rc == 0 )) && break
        if darban_snap_certbot_busy; then
            printf 'snap is still installing certbot; waiting for it.\n' >&2 || true
            timeout 300 snap watch --last=install >/dev/null 2>&1 || true
        fi
        darban_snap_has_certbot && break
        if (( attempt == 1 )); then
            printf 'Installing certbot from the snap store failed (exit %s); trying once more in %s seconds.\n' "$rc" "$DARBAN_SNAP_RETRY_DELAY" >&2 || true
            sleep "$DARBAN_SNAP_RETRY_DELAY"
        fi
    done
    darban_snap_has_certbot || return 1
    if [[ -n $record && -e $record ]]; then printf 'snap certbot\n' >>"$record"; fi
    return 0
}
# Seconds kept back from an install with a deadline for snapd to undo the change it aborts; the tests set less.
DARBAN_SNAP_UNDO=${DARBAN_SNAP_UNDO:-30}
darban_snap_change_status() { snap changes 2>/dev/null | awk -v id="$1" '$1 == id {print $2; exit}'; }
darban_snap_certbot_within() {
    # darban_snap_certbot_within <record file> <seconds>: darban_snap_install_certbot for a job with a deadline. Stopping
    # the snap command does not stop snapd, so the change is asked for without waiting (--no-wait) and watched until
    # DARBAN_SNAP_UNDO seconds before the end. One that is not done by then is aborted in snapd, which undoes it, and is
    # waited for that long; DARBAN_SNAP_LATE is then 1. A change on certbot already in progress is watched instead of a
    # new one. Only a change of this call that ended Done, with certbot there, is recorded as this tool's: one that is
    # undone, or still going at the end, is not, so a half-installed certbot is never counted as this tool's.
    local record=$1 end id='' mine=0 status='' watch
    end=$(( SECONDS + $2 ))
    DARBAN_SNAP_LATE=0
    if darban_snap_has_certbot; then
        # A certbot there that is too old: a refresh, which stays its owner's. Nothing to refresh gives no change.
        id=$(timeout 30 snap refresh --no-wait certbot 2>/dev/null) || id=''
        [[ $id =~ ^[0-9]+$ ]] || return 0
    else
        id=$(snap changes 2>/dev/null | awk '$2 == "Doing" && /certbot/ {print $1; exit}') || id=''
        if [[ -z $id ]]; then
            id=$(timeout 30 snap install --no-wait --classic certbot 2>/dev/null) || id=''
            mine=1
        fi
        [[ $id =~ ^[0-9]+$ ]] || return 1
    fi
    watch=$(( end - SECONDS - DARBAN_SNAP_UNDO ))
    if (( watch > 0 )); then timeout -k 5 "$watch" snap watch "$id" >/dev/null 2>&1 || true; fi
    status=$(darban_snap_change_status "$id")
    case $status in
        Done|Undone|Error|Hold) ;;
        *)
            DARBAN_SNAP_LATE=1
            printf 'The snap store took too long; the install of certbot was aborted.\n' >&2 || true
            timeout 15 snap abort "$id" >/dev/null 2>&1 || true
            watch=$(( end - SECONDS ))
            if (( watch < 1 )); then watch=1; fi
            timeout -k 5 "$watch" snap watch "$id" >/dev/null 2>&1 || true
            status=$(darban_snap_change_status "$id") ;;
    esac
    [[ $status == Done ]] && darban_snap_has_certbot || return 1
    if (( mine )) && [[ -n $record && -e $record ]]; then printf 'snap certbot\n' >>"$record"; fi
    return 0
}

# ---------- this tool's deploy hook in certbot's renewal file ----------
# The hook certbot runs after it renews the links' certificate. The old one, up to v1.0.0-rc.10, restarted the
# link service and so ended a download in progress.
DARBAN_RENEW_HOOK_OLD='systemctl try-restart darban-links.service'
darban_renew_hook() {
    # darban_renew_hook <present|absent> <renewal file> <hook> [older hook]...: certbot's renewal file names this
    # tool's hook, or names none of this tool's. Only a "renew_hook" line whose value is exactly one of the hooks
    # given is changed or removed, so a hook someone else set stays, and present then adds nothing. Other keys,
    # comments and Windows line ends stay as they are. The change is written beside the file, checked there, and
    # renamed over it, with the old file kept as <file>.darban-backup. Returns 1 when that fails, with the file as
    # it was; 0 when the file is missing or already right.
    local mode=$1 conf=$2 hook=$3 temp ours rc=0
    shift 3
    [[ -e $conf ]] || return 0
    [[ -f $conf && ! -L $conf ]] || return 1
    ours=$(printf '%s\n' "$hook" "$@")
    temp=$(mktemp "$conf.XXXXXX") || return 1
    DARBAN_OURS=$ours awk -v mode="$mode" -v hook="$hook" '
        BEGIN { n = split(ENVIRON["DARBAN_OURS"], list, "\n"); for (i = 1; i <= n; i++) if (list[i] != "") mine[list[i]] = 1 }
        {
            cr = ""; line = $0
            if (sub(/\r$/, "", line)) cr = "\r"
            if (line ~ /^[ \t]*renew_hook[ \t]*=/) {
                v = line; sub(/^[ \t]*renew_hook[ \t]*=[ \t]*/, "", v); sub(/[ \t]+$/, "", v)
                if (v in mine) {
                    if (mode == "present" && !done) { print "renew_hook = " hook cr; done = 1 }
                    next
                }
                other = 1
            }
            print $0
        }
        END { if (mode == "present" && !done && !other) exit 3 }
    ' "$conf" >"$temp" || rc=$?
    if (( rc == 3 )); then
        # present, and the file names no hook yet: it goes right under [renewalparams], or in a new one.
        rc=0
        awk -v hook="$hook" '
            { line = $0; cr = ""; if (sub(/\r$/, "", line)) cr = "\r"; print $0
              if (!added && line ~ /^[ \t]*\[renewalparams\][ \t]*$/) { print "renew_hook = " hook cr; added = 1 } }
            END { if (!added) { print "[renewalparams]"; print "renew_hook = " hook } }
        ' "$conf" >"$temp" || rc=$?
    fi
    if (( rc != 0 )); then rm -f -- "$temp"; return 1; fi
    # Checked before it replaces anything.
    if [[ $mode == present ]]; then
        grep -Eq '^[[:space:]]*renew_hook[[:space:]]*=' "$temp" || { rm -f -- "$temp"; return 1; }
    elif DARBAN_OURS=$ours awk '
        BEGIN { n = split(ENVIRON["DARBAN_OURS"], list, "\n"); for (i = 1; i <= n; i++) if (list[i] != "") mine[list[i]] = 1 }
        { line = $0; sub(/\r$/, "", line) }
        line ~ /^[ \t]*renew_hook[ \t]*=/ { sub(/^[ \t]*renew_hook[ \t]*=[ \t]*/, "", line); sub(/[ \t]+$/, "", line); if (line in mine) found = 1 }
        END { exit !found }' "$temp"; then
        rm -f -- "$temp"
        return 1
    fi
    if cmp -s -- "$temp" "$conf"; then rm -f -- "$temp"; return 0; fi
    if ! cp -p -- "$conf" "$conf.darban-backup" || ! chmod --reference="$conf" -- "$temp" || ! mv -f -- "$temp" "$conf"; then
        rm -f -- "$temp"
        return 1
    fi
}
