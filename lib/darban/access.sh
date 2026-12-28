#!/usr/bin/env bash
# The ways in of programs (#134, docs/design/program-access.md): darban programs access off|local|remote. "local" is the
# socket of the machine interface, for a program on this server that runs as an account of the group darban-api. "remote"
# adds the SSH account darban-api, whose keys each run darban-core api --connect and nothing else. "off" is the state
# after an install: nothing is open until the owner opens it (H7).
# The state is what is on the system, the socket enabled and the account there, and no record besides that could
# disagree with it. Root's only, on the server: no verb of the interface reaches it.
# A part of bin/darban, which sources it after lib/darban/paths.sh and lib/darban/config.sh.

access_keys_file() { printf '%s/.ssh/authorized_keys\n' "$DARBAN_API_HOME"; }
access_socket_on() { systemctl is-enabled --quiet darban-api.socket 2>/dev/null; }
access_state() {
    # access_state: off, local or remote, from the system. An account left without the socket is "off": it lets nothing
    # in, and access_leftover says so.
    if ! access_socket_on; then printf 'off\n'
    elif darban_api_account_ours; then printf 'remote\n'
    else printf 'local\n'; fi
}
access_leftover() { ! access_socket_on && darban_api_account_ours; }
access_keys_sync() {
    # access_keys_sync: authorized_keys of darban-api written again from programs.json, the one function a restore of the
    # programs calls too. 1 when the access is not remote, or the file could not be written.
    "$DARBAN_CORE" programs ssh-sync --identity "$IDENTITY_FILE" --keys "$(access_keys_file)"
}
access_foreign() {
    # access_foreign: 0, with the reason said, when a unit, a group or an account of the name darban-api is there that this
    # tool did not make. Nothing of it is taken over.
    local unit
    for unit in $DARBAN_API_UNITS; do
        if ! darban_api_unit_ours "$UNIT_DIR/$unit"; then
            fail "$UNIT_DIR/$unit was not installed by this tool. It is left as it is, and nothing was changed. Remove it, or ask whoever made it."
            return 0
        fi
    done
    if getent group "$DARBAN_API_NAME" >/dev/null 2>&1 && ! darban_api_group_ours; then
        fail "A group $DARBAN_API_NAME is on this server that this tool did not make. It is left as it is, and nothing was changed. Remove it first, or ask whoever made it."
        return 0
    fi
    if getent passwd "$DARBAN_API_NAME" >/dev/null 2>&1 && ! darban_api_account_ours; then
        fail "An account $DARBAN_API_NAME is on this server that this tool did not make. It is left as it is, and nothing was changed. Remove it first, or ask whoever made it."
        return 0
    fi
    return 1
}
access_group_make() {
    # access_group_make: the group darban-api, made once and marked with its GID. It stays when the access is closed, so
    # the accounts of programs that the owner put in it stay in it. ACCESS_MADE_GROUP=1 when it was made here.
    local gid
    ACCESS_MADE_GROUP=0
    if darban_api_group_ours; then return 0; fi
    groupadd --system -- "$DARBAN_API_NAME" >/dev/null 2>&1 || { fail "The group $DARBAN_API_NAME could not be made."; return 1; }
    ACCESS_MADE_GROUP=1
    gid=$(getent group "$DARBAN_API_NAME" 2>/dev/null | cut -d: -f3) || gid=''
    if [[ ! $gid =~ ^[0-9]+$ ]] || ! mkdir -p -- "${DARBAN_API_MARK%/*}" \
        || ! (umask 077; printf '%s\n' "$gid" >"$DARBAN_API_MARK"); then
        groupdel -- "$DARBAN_API_NAME" >/dev/null 2>&1 || true
        ACCESS_MADE_GROUP=0
        fail "The group $DARBAN_API_NAME could not be marked as this tool's, so it was removed again."
        return 1
    fi
}
access_group_undo() {
    if (( ${ACCESS_MADE_GROUP:-0} )); then groupdel -- "$DARBAN_API_NAME" >/dev/null 2>&1 && rm -f -- "$DARBAN_API_MARK"; fi
}
access_account_make() {
    # access_account_make: the SSH account darban-api, of the group darban-api, with root's home and nothing it can write.
    # Its password is "*": no password opens it, yet sshd does not take it for locked, as it does "!". Its shell is
    # /bin/sh, since sshd runs the forced command through it: nologin would run nothing. Then its key file, written from
    # programs.json. ACCESS_MADE_ACCOUNT=1 when the account was made here.
    ACCESS_MADE_ACCOUNT=0
    if ! darban_api_account_ours; then
        useradd --system --gid "$DARBAN_API_NAME" --home-dir "$DARBAN_API_HOME" --no-create-home --shell /bin/sh \
            --comment "$DARBAN_API_GECOS" -- "$DARBAN_API_NAME" >/dev/null 2>&1 || { fail "The account $DARBAN_API_NAME could not be made."; return 1; }
        ACCESS_MADE_ACCOUNT=1
    fi
    usermod -p '*' -- "$DARBAN_API_NAME" >/dev/null 2>&1 || { fail "The password of $DARBAN_API_NAME could not be made impossible."; return 1; }
    install -d -o root -g root -m 755 "$DARBAN_API_HOME" && install -d -o root -g "$DARBAN_API_NAME" -m 750 "$DARBAN_API_HOME/.ssh" \
        || { fail "The home of $DARBAN_API_NAME, $DARBAN_API_HOME, could not be made."; return 1; }
    access_keys_sync >/dev/null || { fail "The SSH keys of the programs could not be written to $(access_keys_file)."; return 1; }
}
act_programs_access() {
    # act_programs_access <off|local|remote>: opens or closes the ways in of programs. Record: access <off|local|remote>,
    # the state after it. "off" ends the connections that wait: the socket stops and the account goes, with its sessions;
    # a request under way, and every job, which runs in a unit of its own, go on.
    # 1: nothing was changed, and the reason is said.
    # ACT_CONFLICT: a unit, a group or an account darban-api is there that this tool did not make; nothing was changed.
    # ACT_UNAVAILABLE: the units of the socket are not installed; nothing was changed.
    # ACT_PARTIAL: it stopped half way and could not undo what it did. Record: partial access <state> <what is left>.
    local want=$1 before rc=0 enabled=0
    case $want in off|local|remote) ;; *) warn 'The access is off, local or remote.'; return "$ACT_INVALID" ;; esac
    ca_lock || return 1
    if access_foreign; then return "$ACT_CONFLICT"; fi
    if [[ $want != off && ( ! -f $UNIT_DIR/darban-api.socket || ! -f $UNIT_DIR/darban-api@.service ) ]]; then
        fail "The units of the socket are not installed in $UNIT_DIR. Install this version again: sudo darban update."
        return "$ACT_UNAVAILABLE"
    fi
    before=$(access_state)
    case $want in
        off)
            if access_socket_on && ! systemctl disable --now darban-api.socket >/dev/null 2>&1; then
                fail 'The socket darban-api.socket could not be stopped. Nothing was changed.'
                return 1
            fi
            if ! darban_api_account_remove; then
                record partial access "$(access_state)" 'the socket is closed, so no program can connect, but the SSH account darban-api is still there, and its keys still sign in: run the same command again'
                return "$ACT_PARTIAL"
            fi
            rm -f -- "$DARBAN_API_SOCKET" ;;
        local|remote)
            access_group_make || return 1
            if ! access_socket_on; then
                if ! systemctl enable --now darban-api.socket >/dev/null 2>&1; then
                    systemctl disable --now darban-api.socket >/dev/null 2>&1 || true
                    access_group_undo
                    fail 'The socket darban-api.socket could not be started. Nothing was changed. See: journalctl -u darban-api.socket'
                    return 1
                fi
                enabled=1
            fi
            if [[ $want == local ]]; then
                if ! darban_api_account_remove; then
                    if (( enabled )); then systemctl disable --now darban-api.socket >/dev/null 2>&1 || true; fi
                    fail "The SSH account $DARBAN_API_NAME could not be removed. Access stays $(access_state)."
                    return 1
                fi
            elif ! access_account_make; then
                # What this run made goes again, so the access stays as it was.
                if (( ACCESS_MADE_ACCOUNT )) && ! darban_api_account_remove; then rc=1; fi
                if (( enabled )) && ! systemctl disable --now darban-api.socket >/dev/null 2>&1; then rc=1; fi
                if (( enabled )); then access_group_undo; fi
                if (( rc )); then
                    record partial access "$(access_state)" "opening it over SSH stopped half way, and what it had done could not be undone: access is $(access_state) now"
                    return "$ACT_PARTIAL"
                fi
                info "Access stays $(access_state)."
                return 1
            fi ;;
    esac
    record access "$(access_state)"
    audit "programs access: $before -> $(access_state)"
}
act_programs_access_show() {
    # act_programs_access_show: the access as it is now. Record: access <off|local|remote>. Changes nothing.
    record access "$(access_state)"
    if access_leftover; then
        warn "The SSH account $DARBAN_API_NAME is still there, and its keys still sign in, but the socket is closed, so no program can connect. To remove it $S_ARROW sudo darban programs access off"
    fi
}
access_text() {
    # access_text <off|local|remote>: what the access lets in, for a person.
    case $1 in
        off) ok 'Access for programs is off: no program can connect. To open it: sudo darban programs access local, or remote.' ;;
        local) ok "Access for programs is local: a program on this server connects to $DARBAN_API_SOCKET, as an account in the group $DARBAN_API_NAME." ;;
        remote) ok "Access for programs is remote: as local, and a program on another server connects over SSH as $DARBAN_API_NAME, with an SSH key given to it: sudo darban programs ssh-add." ;;
    esac
}

# ---------- diagnostics ----------
access_sshd_words() {
    # access_sshd_words <keyword> <output of sshd -T>: the values of a keyword, one a line.
    awk -v k="$1" '$1 == k {for (i = 2; i <= NF; i++) print $i}' <<<"$2"
}
access_sshd_matches() {
    # access_sshd_matches <name> <pattern>...: 0 when one pattern of sshd's, without its part after @, takes the name.
    local name=$1 p
    shift
    for p; do
        p=${p%%@*}
        # shellcheck disable=SC2053 # the pattern is sshd's, a glob
        if [[ $name == $p ]]; then return 0; fi
    done
    return 1
}
access_sshd_config() {
    # access_sshd_config: sshd -T for darban-api. sshd refuses to say anything without its privilege separation folder,
    # which the unit of ssh makes only when it starts: with ssh.socket, as on Ubuntu 24.04, that is at the first
    # connection. The folder is made as that unit makes it, empty, root's and 0755.
    local out
    if out=$(sshd -T -C "user=$DARBAN_API_NAME,host=localhost,addr=127.0.0.1" 2>&1); then printf '%s\n' "$out"; return 0; fi
    if [[ $out == *'privilege separation directory'* ]] && install -d -m 0755 /run/sshd 2>/dev/null; then
        sshd -T -C "user=$DARBAN_API_NAME,host=localhost,addr=127.0.0.1" 2>&1
        return
    fi
    printf '%s\n' "$out"
    return 1
}
access_sshd_allows() {
    # access_sshd_allows: 0 when sshd, as configured now, would let darban-api sign in with a key of authorized_keys. Says
    # each reason it would not, as a bad check, and each other source of keys sshd has for the account, as a warning.
    local config value found=0 bad=0
    local -a list=()
    if ! config=$(access_sshd_config 2>&1); then
        check bad "sshd cannot say how it is configured (${config%%$'\n'*}), so a program on another server may not get in $S_ARROW sudo sshd -t"
        return 1
    fi
    value=$(access_sshd_words pubkeyauthentication "$config")
    if [[ $value != yes ]]; then
        check bad "sshd does not take keys (PubkeyAuthentication ${value:-unknown}), so no program gets in over SSH $S_ARROW PubkeyAuthentication yes in /etc/ssh/sshd_config"
        bad=1
    fi
    mapfile -t list < <(access_sshd_words allowusers "$config")
    if (( ${#list[@]} )) && ! access_sshd_matches "$DARBAN_API_NAME" "${list[@]}"; then
        check bad "sshd lets in only the accounts of AllowUsers, and $DARBAN_API_NAME is not one $S_ARROW add it to AllowUsers in /etc/ssh/sshd_config"
        bad=1
    fi
    mapfile -t list < <(access_sshd_words denyusers "$config")
    if (( ${#list[@]} )) && access_sshd_matches "$DARBAN_API_NAME" "${list[@]}"; then
        check bad "sshd refuses $DARBAN_API_NAME by DenyUsers $S_ARROW take it out of DenyUsers in /etc/ssh/sshd_config"
        bad=1
    fi
    mapfile -t list < <(access_sshd_words allowgroups "$config")
    if (( ${#list[@]} )) && ! access_sshd_matches "$DARBAN_API_NAME" "${list[@]}"; then
        check bad "sshd lets in only the groups of AllowGroups, and $DARBAN_API_NAME is not one $S_ARROW add it to AllowGroups in /etc/ssh/sshd_config"
        bad=1
    fi
    mapfile -t list < <(access_sshd_words denygroups "$config")
    if (( ${#list[@]} )) && access_sshd_matches "$DARBAN_API_NAME" "${list[@]}"; then
        check bad "sshd refuses the group $DARBAN_API_NAME by DenyGroups $S_ARROW take it out of DenyGroups in /etc/ssh/sshd_config"
        bad=1
    fi
    mapfile -t list < <(access_sshd_words authorizedkeysfile "$config")
    for value in "${list[@]}"; do
        case $value in .ssh/authorized_keys|%h/.ssh/authorized_keys|"$(access_keys_file)") found=1 ;; esac
    done
    if (( ! found )); then
        check bad "sshd reads keys from ${list[*]:-nowhere}, not from $(access_keys_file) $S_ARROW AuthorizedKeysFile .ssh/authorized_keys in /etc/ssh/sshd_config"
        bad=1
    fi
    access_sshd_others "$config"
    return "$bad"
}
access_sshd_others() {
    # access_sshd_others <output of sshd -T>: warns of each source other than authorized_keys from which sshd takes a key for
    # darban-api. The programs do not give those keys, so the limits on each line of authorized_keys are not on them.
    # sshd_config is the owner's: it is read, and never changed. A key file that is not there gives no key, as
    # .ssh/authorized_keys2, which sshd has by default.
    local value ours
    local where="under Match User $DARBAN_API_NAME in /etc/ssh/sshd_config"
    local -a list=()
    mapfile -t list < <(access_sshd_words authorizedkeyscommand "$1")
    value=${list[0]:-none}
    if [[ $value != none ]]; then
        check warn "sshd also asks $value for keys of $DARBAN_API_NAME, and the limits of a program's key are not on those $S_ARROW AuthorizedKeysCommand none, $where"
    fi
    mapfile -t list < <(access_sshd_words trustedusercakeys "$1")
    value=${list[0]:-none}
    if [[ $value != none ]]; then
        check warn "sshd also takes certificates of the CA in $value for $DARBAN_API_NAME, and the limits of a program's key are not on those $S_ARROW TrustedUserCAKeys none, $where"
    fi
    ours=$(access_keys_file)
    mapfile -t list < <(access_sshd_words authorizedkeysfile "$1")
    for value in "${list[@]}"; do
        value=${value//%h/"$DARBAN_API_HOME"} value=${value//%u/"$DARBAN_API_NAME"}
        if [[ $value == *%U* ]]; then value=${value//%U/"$(id -u -- "$DARBAN_API_NAME" 2>/dev/null || true)"}; fi
        [[ $value == /* ]] || value=$DARBAN_API_HOME/$value
        if [[ $value != "$ours" && -e $value ]]; then
            check warn "sshd also reads keys of $DARBAN_API_NAME from $value, and the limits of a program's key are not on those $S_ARROW AuthorizedKeysFile .ssh/authorized_keys, $where"
        fi
    done
}
access_health() {
    # The Diagnostics group "Programs": only while the access is open. Closed, one line says so.
    local state mode
    state=$(access_state)
    if [[ $state == off ]]; then
        if access_leftover; then
            check warn "The SSH account $DARBAN_API_NAME is still there, though access for programs is off $S_ARROW sudo darban programs access off"
        else
            check info 'Access for programs is off: no program can connect'
        fi
        return 0
    fi
    if ! systemctl is-active --quiet darban-api.socket 2>/dev/null; then
        check bad "Access for programs is $state, but darban-api.socket is not listening, so no program gets in $S_ARROW sudo systemctl restart darban-api.socket"
    elif [[ ! -S $DARBAN_API_SOCKET ]]; then
        check bad "Access for programs is $state, but $DARBAN_API_SOCKET is not there, so no program gets in $S_ARROW sudo systemctl restart darban-api.socket"
    else
        mode=$(stat -c '%U %G %a' -- "$DARBAN_API_SOCKET" 2>/dev/null) || mode=''
        if [[ $mode != "root $DARBAN_API_NAME 660" ]]; then
            check bad "$DARBAN_API_SOCKET is ${mode:-unreadable}, not root $DARBAN_API_NAME 660 $S_ARROW sudo systemctl restart darban-api.socket"
        else
            check ok "Programs connect to $DARBAN_API_SOCKET (access $state)"
        fi
    fi
    if ! darban_api_group_ours; then
        check bad "The group $DARBAN_API_NAME is gone, so no program of this server gets in $S_ARROW sudo darban programs access $state"
    fi
    [[ $state == remote ]] || return 0
    if ! "$DARBAN_CORE" programs ssh-check --identity "$IDENTITY_FILE" --keys "$(access_keys_file)" >/dev/null 2>&1; then
        check bad "$(access_keys_file) is not what the programs give: a key may sign in that should not, or one may be missing $S_ARROW sudo darban programs access remote"
    fi
    if ! command -v sshd >/dev/null 2>&1; then
        check bad "Access for programs is remote, but sshd is not installed, so no program on another server gets in $S_ARROW sudo apt install openssh-server"
    elif access_sshd_allows; then
        check ok "sshd lets $DARBAN_API_NAME in with the keys of the programs"
    fi
}
