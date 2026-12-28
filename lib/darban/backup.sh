#!/usr/bin/env bash
# Backups of the CA, for bin/darban, which sources it after lib/darban/paths.sh.

# ---------- backup and restore of the CA ----------
# A backup is one tar of a closed list of files (darban-core backup), encrypted with age for the owner's public key: this
# server can make one at any time and can never read one back. Beside it, a manifest says what it holds, readable
# without the key. Only the owner's computer opens it; "darban restore" then takes the opened tar.
valid_age_key() { [[ $1 =~ ^age1[0-9a-z]{58}$ ]]; }
backup_recipient() {
    local value
    value=$(awk -F= '$1=="BACKUP_RECIPIENT" {v=$2} END {print v}' "$BACKUP_CONF" 2>/dev/null) || value=''
    valid_age_key "$value" || return 1
    printf '%s\n' "$value"
}
backup_key_label() {
    # backup_key_label <key>: the short fingerprint a public key is shown and kept by: SHA256: and 12 digits.
    "$DARBAN_CORE" backup fingerprint --key "$1" 2>/dev/null
}
backup_key_fact() {
    # backup_key_fact <CHANGED|BY|REPLACED>: what backup.conf says of its key: when it became the key (seconds), who set
    # it (root, or person:ID), and the fingerprint of the key it replaced. Nothing for what is not there, as in a file
    # written before this was kept, or has another form.
    local value
    value=$(awk -F= -v name="BACKUP_KEY_$1" '$1==name {v=$2} END {print v}' "$BACKUP_CONF" 2>/dev/null) || value=''
    case $1 in
        CHANGED) [[ $value =~ ^[1-9][0-9]{0,11}$ ]] || value='' ;;
        BY) [[ $value =~ ^(root|person:[0-9a-f]{32})$ ]] || value='' ;;
        REPLACED) [[ $value =~ ^SHA256:[0-9a-f]{12}$ ]] || value='' ;;
        *) value='' ;;
    esac
    printf '%s' "$value"
}
backup_set_recipient() {
    # backup_set_recipient <key> <who> <now> [fingerprint of the key it replaces]: backup.conf, whole or not at all.
    local temp
    install -d -m 711 "$CONFIG_DIR" || return 1
    temp=$(mktemp "$CONFIG_DIR/.backup.XXXXXXXX") || return 1
    darban_tmp_register "$temp"
    {
        printf 'BACKUP_RECIPIENT=%s\nBACKUP_KEY_CHANGED=%s\nBACKUP_KEY_BY=%s\n' "$1" "$3" "$2"
        if [[ -n ${4:-} ]]; then printf 'BACKUP_KEY_REPLACED=%s\n' "$4"; fi
    } >"$temp" && chmod 600 "$temp" && sync -- "$temp" && mv -f -- "$temp" "$BACKUP_CONF" || return 1
    sync -- "$CONFIG_DIR" 2>/dev/null || true
}
act_backup_set_key() {
    # act_backup_set_key <key> <root|person:ID>: the public key the next backups are locked with, under the CA lock. The
    # key that is set already stays as it is, with the time it was set. Record: backup_key <fingerprint> <changed>, 0 when
    # the time was not written down. ACT_INVALID: it is not a public key of age. 1: nothing was changed.
    local key=$1 who=$2 name old='' now
    if ! valid_age_key "$key"; then fail 'This is not a public key of age: age1 and 58 more letters and digits.'; return "$ACT_INVALID"; fi
    name=$(backup_key_label "$key") && [[ -n $name ]] || { fail 'Could not read the key.'; return 1; }
    ca_lock || return 1
    old=$(backup_recipient) || old=''
    if [[ $old == "$key" ]]; then
        ca_unlock
        now=$(backup_key_fact CHANGED)
        record backup_key "$name" "${now:-0}"
        return 0
    fi
    if [[ -n $old ]]; then old=$(backup_key_label "$old") || old=''; fi
    now=$(date -u +%s)
    if ! backup_set_recipient "$key" "$who" "$now" "$old"; then ca_unlock; fail 'Could not save the key.'; return 1; fi
    ca_unlock
    audit "backup key set: ${key:0:12}"
    record backup_key "$name" "$now"
}
ca_fingerprint_label() {
    # The SHA-256 fingerprint of a CA certificate, as openssl prints it. A restore asks for it.
    cert_fingerprint "${1:-$DARBAN_PKI/ca.crt}" 2>/dev/null
}
fingerprint_hex() {
    # fingerprint_hex <fingerprint in any case, with or without colons>: 64 lowercase hex digits, or 1.
    local value=${1//:/}
    value=${value,,}
    [[ $value =~ ^[0-9a-f]{64}$ ]] || return 1
    printf '%s\n' "$value"
}
backup_host() { local host; host=$(hostname -s 2>/dev/null) || host=''; host=${host//[!A-Za-z0-9.-]/}; printf '%s' "${host:-server}"; }
backup_latest_value() {
    # backup_latest_value <field>: one value from the manifest of the newest backup. That is the manifest beside the
    # archive "latest" names: a stop between the two renames below leaves latest.manifest.json one backup behind.
    local archive manifest
    archive=$(readlink "$PKI_BACKUP_DIR/latest.tar.age" 2>/dev/null) || return 1
    [[ $archive == darban-pki-*.tar.age ]] || return 1
    manifest=$PKI_BACKUP_DIR/${archive%.tar.age}.manifest.json
    # Only a backup that is there and whole: a manifest left beside an archive deleted by hand describes nothing, and
    # neither does one whose archive no longer has the bytes it recorded, after a fault of the disk or a change by
    # hand. That is not proof the archive opens, which needs the private key, only that it is the one made.
    [[ -f $PKI_BACKUP_DIR/$archive && -f $manifest ]] || return 1
    "$DARBAN_CORE" backup value --manifest "$manifest" --archive "$PKI_BACKUP_DIR/$archive" --field "$1" 2>/dev/null
}
backup_make() {
    # backup_make <auto|now> <reason>: one backup, locked with the backup key, under the CA lock the caller holds, so
    # the index, the serial, the CRL and the certificates are of one moment. An automatic one is skipped when nothing
    # changed since the newest and that one is locked with the key of now. Sets BACKUP_MADE to the archive, empty when
    # skipped; BACKUP_WHY when it fails.
    # A backup locked with a passphrase is backup_make_passphrase: age asks for it on the terminal. Before it is
    # locked, a drill restores its tar into a temporary folder (backup_drill); a drill that fails does not stop the
    # backup, backup_place says so.
    local mode=$1 reason=$2 recipient tmp
    BACKUP_MADE='' BACKUP_WHY='' BACKUP_DRILL='' BACKUP_DRILL_WHY=''
    recipient=$(backup_recipient) || { BACKUP_WHY='no backup key is set'; return 1; }
    backup_pack "$mode" tmp || return 1
    [[ -n $tmp ]] || return 0
    backup_drill "$tmp"
    if ! age -r "$recipient" -o "$tmp/archive.tar.age" "$tmp/archive.tar" </dev/null; then
        rm -rf -- "$tmp"; BACKUP_WHY='age did not encrypt it'; return 1
    fi
    backup_place "$tmp" recipient "$reason" "$recipient"
}
backup_make_passphrase() {
    # backup_make_passphrase <reason>: backup_make now, locked with a passphrase that age asks for on the terminal.
    local reason=$1 tmp
    BACKUP_MADE='' BACKUP_WHY='' BACKUP_DRILL='' BACKUP_DRILL_WHY=''
    backup_pack now tmp || return 1
    backup_drill "$tmp"
    if ! age -p -o "$tmp/archive.tar.age" "$tmp/archive.tar" </dev/tty; then rm -rf -- "$tmp"; BACKUP_WHY='age did not encrypt it'; return 1; fi
    backup_place "$tmp" passphrase "$reason"
}
backup_drill() {
    # backup_drill <folder of backup_pack>: the restore drill on the tar, before age locks it: the server has no key to
    # open a locked archive, so this is the one moment it can be read. It writes only in a folder of its own, which it
    # removes. Sets BACKUP_DRILL to ok or failed, and BACKUP_DRILL_WHY, on one line, when it failed.
    BACKUP_DRILL=ok BACKUP_DRILL_WHY=''
    if ! restore_drill "$1/archive.tar" '' "$1"; then
        BACKUP_DRILL=failed
        BACKUP_DRILL_WHY=${RESTORE_WHY//[$'\n\r']/ }
        BACKUP_DRILL_WHY=${BACKUP_DRILL_WHY%.}
    fi
}
backup_pack() {
    # backup_pack <auto|now> <variable>: the archive of a backup, not yet locked, as archive.tar in a new folder of
    # the backups, whose path goes into the variable; empty when an automatic one finds nothing changed. Sets
    # BACKUP_WHY when it fails.
    local mode=$1 dir facts content key
    printf -v "$2" '%s' ''
    command -v age >/dev/null || { BACKUP_WHY='age is not installed'; return 1; }
    { install -d -o root -g root -m 700 "$PKI_BACKUP_DIR" 2>/dev/null || install -d -m 700 "$PKI_BACKUP_DIR"; } && chmod 700 "$PKI_BACKUP_DIR" || { BACKUP_WHY="$PKI_BACKUP_DIR cannot be made"; return 1; }
    dir=$(mktemp -d "$PKI_BACKUP_DIR/.new.XXXXXXXX") || { BACKUP_WHY='no room for a new backup'; return 1; }
    # The manifests of the backups here give the next sequence number, by which the newest are kept. Pack removes the
    # .new.* folders a stopped backup left, checks the archive as a restore would, and refuses one that would not restore.
    if ! facts=$("$DARBAN_CORE" backup pack --out "$dir/archive.tar" --inner "$dir/inner.json" --pki "$DARBAN_PKI" \
        --server "$DARBAN_SERVER_DIR" --config "$CONFIG_DIR" --ledger "$LEDGER_DIR" --host "$(backup_host)" --version "$DARBAN_VERSION" \
        --server-id "$SERVER_ID_FILE" --backups "$PKI_BACKUP_DIR" --identity "$IDENTITY_FILE" \
        --programs "$(programs_file)" --users "$USERS_DIR" --usage "$USAGE_DIR" 2>&1); then
        rm -rf -- "$dir"; BACKUP_WHY=${facts##*REFUSED: }; return 1
    fi
    content=$(sed -n 's/^content=//p' <<<"$facts")
    # The newest must also be locked with the key of now: after a change of the key, one with the old key is no backup
    # the owner of the new one can open.
    if [[ $mode == auto && -n $content && $content == "$(backup_latest_value content)" ]] \
        && key=$(backup_recipient) && key=$(backup_key_label "$key") && [[ -n $key && $key == "$(backup_latest_value recipient)" ]]; then
        rm -rf -- "$dir"
        return 0
    fi
    printf -v "$2" '%s' "$dir"
}
backup_place() {
    # backup_place <folder of backup_pack> <recipient|passphrase> <reason> [key]: the locked archive and its manifest put
    # in place, "latest" moved to them, and the oldest pruned. The key is the public one it is locked with: its manifest
    # names it by its fingerprint.
    local tmp=$1 encryption=$2 reason=$3 name stamp link
    rm -f -- "$tmp/archive.tar"
    if ! sync -- "$tmp/archive.tar.age"; then rm -rf -- "$tmp"; BACKUP_WHY='the archive could not be written to the disk'; return 1; fi
    stamp=$(date -u +%Y%m%dT%H%M%SZ)
    name=darban-pki-$(backup_host)-$stamp
    while [[ -e $PKI_BACKUP_DIR/$name.tar.age ]]; do name=darban-pki-$(backup_host)-$stamp-$RANDOM; done
    if ! mv -- "$tmp/archive.tar.age" "$PKI_BACKUP_DIR/$name.tar.age"; then rm -rf -- "$tmp"; BACKUP_WHY='the archive could not be put in place'; return 1; fi
    if ! "$DARBAN_CORE" backup outer --inner "$tmp/inner.json" --archive "$PKI_BACKUP_DIR/$name.tar.age" --encryption "$encryption" \
        ${4:+--recipient "$4"} >"$tmp/manifest.json" \
        || ! chmod 600 "$tmp/manifest.json" || ! sync -- "$tmp/manifest.json" || ! mv -- "$tmp/manifest.json" "$PKI_BACKUP_DIR/$name.manifest.json"; then
        rm -rf -- "$tmp"; rm -f -- "$PKI_BACKUP_DIR/$name.tar.age"; BACKUP_WHY='its manifest could not be written'; return 1
    fi
    rm -rf -- "$tmp"
    # Both new names are on the disk before "latest" names them; when they cannot be, the backup is not kept.
    if ! sync -- "$PKI_BACKUP_DIR"; then
        rm -f -- "$PKI_BACKUP_DIR/$name.tar.age" "$PKI_BACKUP_DIR/$name.manifest.json"
        BACKUP_WHY="$PKI_BACKUP_DIR could not be written to the disk"; return 1
    fi
    # The names "latest" change in one step each.
    for link in tar.age manifest.json; do
        ln -sfn -- "$name.$link" "$PKI_BACKUP_DIR/.latest.$link" && mv -T -f -- "$PKI_BACKUP_DIR/.latest.$link" "$PKI_BACKUP_DIR/latest.$link"
    done
    BACKUP_MADE=$PKI_BACKUP_DIR/$name.tar.age
    audit "CA backup made: $name.tar.age ($reason)"
    if [[ ${BACKUP_DRILL:-} == failed ]]; then
        # A doubtful backup is better than none: it is kept, and nothing older is pruned, so a good one is never pushed
        # out by it. The mark stays until a drill passes.
        printf '%s %s\n' "$(date -u +%s)" "$BACKUP_DRILL_WHY" >"$PKI_BACKUP_DIR/.drill-failed" 2>/dev/null || true
        audit "CA backup drill failed: $name.tar.age: $BACKUP_DRILL_WHY"
        warn "The restore drill of the new backup failed: $BACKUP_DRILL_WHY. The backup is kept, and the older ones are not deleted. See: sudo darban status"
    else
        rm -f -- "$PKI_BACKUP_DIR/.drill-failed"
        backup_prune "$name.tar.age"
    fi
}
backup_prune() {
    # backup_prune <the archive just made>: only after a new backup worked. The newest PKI_BACKUPS_KEPT stay, by the
    # sequence number of their manifests, so a clock set back never makes the newest look the oldest (F-M09); and
    # always the one just made and the one "latest" names. A prune that fails never fails the backup.
    "$DARBAN_CORE" backup prune --dir "$PKI_BACKUP_DIR" --keep "$PKI_BACKUPS_KEPT" --made "$1" >/dev/null 2>&1 || true
}
backup_hooks_run() {
    # backup_hooks_run <archive> <manifest>: each program in backup-hooks/ gets the two paths and nothing else: no
    # secret, no environment, BACKUP_HOOK_SECONDS at most. Only root's own files with mode 700, in root's folder with mode
    # 700. A hook that fails never fails the backup; Diagnostics name it.
    local hook failed=''
    # While a restore is unfinished it owns the CA; nothing is sent anywhere meanwhile.
    [[ ! -e $DARBAN_RESTORE_JOURNAL ]] || return 0
    [[ -d $BACKUP_HOOKS && ! -L $BACKUP_HOOKS && -O $BACKUP_HOOKS && $(stat -c %a "$BACKUP_HOOKS" 2>/dev/null) == 700 ]] || return 0
    for hook in "$BACKUP_HOOKS"/*; do
        # Checked before each one: a hook already running finishes, but none starts once a restore has begun.
        [[ ! -e $DARBAN_RESTORE_JOURNAL ]] || break
        [[ -f $hook && ! -L $hook && -O $hook && $(stat -c %a "$hook" 2>/dev/null) == 700 ]] || continue
        # A hook that ignores the end of its time is killed ten seconds later.
        if timeout -k 10 "$BACKUP_HOOK_SECONDS" env -i PATH="$BACKUP_HOOK_PATH" "$hook" "$1" "$2" </dev/null >/dev/null 2>&1; then
            audit "backup hook ran: ${hook##*/}"
        else
            failed+="${failed:+, }${hook##*/}"
        fi
    done
    if [[ -n $failed ]]; then
        printf '%s %s\n' "$(date -u +%s)" "$failed" >"$PKI_BACKUP_DIR/.hooks-failed" 2>/dev/null || true
        audit "backup hook failed: $failed"
    else
        rm -f -- "$PKI_BACKUP_DIR/.hooks-failed"
    fi
}
backup_hooks_start() {
    # The hooks of the backup just made, apart from this process and without the CA lock it may hold.
    [[ -n $BACKUP_MADE && -d $BACKUP_HOOKS ]] || return 0
    ( exec 9>&-; backup_hooks_run "$BACKUP_MADE" "${BACKUP_MADE%.tar.age}.manifest.json" ) </dev/null >/dev/null 2>&1 &
}
backup_auto() {
    # backup_auto <reason>: after a change to the CA, under its lock, and daily. Only with a key set, and only when
    # something changed. Never fails what came before it.
    backup_recipient >/dev/null && command -v age >/dev/null || return 0
    if backup_make auto "$1"; then
        rm -f -- "$PKI_BACKUP_DIR/.failed"
        return 0
    fi
    warn "The automatic backup of the CA failed: $BACKUP_WHY. See: sudo darban status"
    printf '%s %s\n' "$(date -u +%s)" "$BACKUP_WHY" >"$PKI_BACKUP_DIR/.failed" 2>/dev/null || true
    audit "CA backup failed: $BACKUP_WHY"
    return 0
}
backup_command() {
    # darban backup-auto <reason> (darban-backup.service, after the daily CRL check): the hooks run here, in the
    # foreground, since systemd ends what a finished job leaves running.
    darban_lock 60 || return 1
    CA_LOCKED=1
    backup_auto "$1"
    ca_unlock
    if [[ -n $BACKUP_MADE ]]; then backup_hooks_run "$BACKUP_MADE" "${BACKUP_MADE%.tar.age}.manifest.json"; fi
}
backup_ask_key() {
    info 'On your own computer, make a key once: age-keygen -o darban-backup.key. It prints a public key starting with age1. Keep that file safe: only it opens the backups.'
    prompt_valid 'Your age public key, starting with age1 (Esc = cancel): ' valid_age_key \
        'Paste the public key age-keygen printed: age1 and 58 more letters and digits.' || return 1
    act_backup_set_key "$REPLY" root || return 1
    ok 'Saved. Backups are also made after each change to the CA, and daily when something changed.'
}
scr_backup_now() {
    # Maintenance 4.
    local recipient secret=''
    info 'A backup holds the CA and its private key, every client certificate, the blocklist and the server settings, encrypted with age.'
    if ! command -v age >/dev/null; then
        confirm_choice 'The small age package encrypts the backup. Install it?' 'No, not now' 'Install age' normal || { cancelled; return 0; }
        act_install_age
    fi
    if recipient=$(backup_recipient); then
        kv Key "${recipient:0:12}${S_ELL}${recipient: -6}"
        choose_one 'Back up now?' 'Back up with this key' 'Use another key' || { cancelled; return 0; }
        if (( CHOSEN == 2 )); then backup_ask_key || { cancelled; return 0; }; fi
    else
        CHOSEN=1
        if (( UI_TTY )); then
            choose_one 'How is the backup locked?' 'With your age public key; automatic backups too' 'With a passphrase, for this backup only' || { cancelled; return 0; }
        fi
        if (( CHOSEN == 1 )); then backup_ask_key || { cancelled; return 0; }; else secret=passphrase; fi
    fi
    if [[ $secret == passphrase ]]; then
        # age asks for the passphrase on the terminal, so this backup is made by the screen.
        ca_lock || return 1
        backup_make_passphrase 'Backup now' || { ca_unlock; fail "No backup was made: $BACKUP_WHY."; return 1; }
        ca_unlock
        backup_hooks_start
    else
        act_backup_now
    fi
    backup_report "$BACKUP_MADE"
}
act_install_age() {
    # act_install_age: the age package, which encrypts the backups. Record: installed age. 1: it is not installed.
    apt-get -o DPkg::Lock::Timeout=120 -qq update >/dev/null || true
    apt-get -o DPkg::Lock::Timeout=120 -y -q --no-install-recommends install age >/dev/null || true
    command -v age >/dev/null || { fail 'Could not install age. Install it yourself: sudo apt install age'; return 1; }
    if [[ -e $CONFIG_DIR/.server-setup-started ]]; then printf 'package age\n' >>"$CONFIG_DIR/.server-setup-started" || true; fi
    record installed age
}
act_backup_now() {
    # act_backup_now: a backup of the CA, locked with the backup key, under the CA lock; then its hooks. Record:
    # backup <archive>. 1: no backup was made.
    ca_lock || return 1
    if ! backup_make now 'Backup now'; then ca_unlock; fail "No backup was made: $BACKUP_WHY."; return 1; fi
    ca_unlock
    backup_hooks_start
    record backup "$BACKUP_MADE"
}
backup_report() {
    # backup_report <archive>: where the backup is, its CA fingerprint, and how to copy and restore it. What the owner
    # copies comes first, each value alone on its line and from its first column, so that selecting it takes nothing else.
    local file=$1 manifest home name=${1##*/} print
    manifest=${file%.tar.age}.manifest.json
    ok "Backup made: $file"
    if [[ ${BACKUP_DRILL:-} == ok ]]; then
        ok 'Restore drill passed: a restore of this backup, tried in a temporary folder before it was locked, would not stumble.'
    elif [[ ${BACKUP_DRILL:-} == failed ]]; then
        warn "Restore drill failed: $BACKUP_DRILL_WHY. The backup is kept, and the older ones are not deleted. Do not rely on it alone."
    fi
    print=$(ca_fingerprint_label) || print=''
    say
    say "${C_BOLD}File name:${C_RESET}"
    say "$C_BOLD$C_VALUE$name$C_RESET"
    say "${C_BOLD}CA fingerprint:${C_RESET}"
    say "$C_BOLD$C_VALUE${print:-not readable}$C_RESET"
    say
    info 'Write the fingerprint down: a restore asks for it, or for a profile from one of your devices.'
    kv Manifest "$manifest"
    info 'This copy is on this server. To recover from a lost server you need a copy elsewhere and your private key.'
    # Encrypted, so another SSH user may get a copy it can read.
    if [[ $DOWNLOAD_SSH_USER != root ]] && home=$(ssh_user_home); then
        if install -o "$DOWNLOAD_SSH_USER" -m 600 "$file" "$home/${file##*/}"; then file=$home/${file##*/}; fi
    fi
    if [[ -n $DOWNLOAD_SSH_HOST ]]; then
        say
        say '  Copy it to your computer:'
        printf '%s%s%s\n' "$C_CMD" "scp -P $DOWNLOAD_SSH_PORT $DOWNLOAD_SSH_USER@$DOWNLOAD_SSH_HOST:$file ./" "$C_RESET" || true
    fi
    say
    say '  To restore, first open the backup on your computer:'
    cmd "age -d -i darban-backup.key $name > darban-pki.tar"; say
    say
    say '  Then, on the server:'
    cmd "sudo darban restore darban-pki.tar --ca-fingerprint ${print:-<the CA fingerprint>}"; say
}
backup_key_health() {
    # Who set the backup key, and when: the next backups open only with the private key that goes with it, so a change
    # nobody here made is worth a warning, for a week. Nothing for a key set before this was written down.
    local key changed by when old
    key=$(backup_recipient) && changed=$(backup_key_fact CHANGED) && [[ -n $changed ]] || return 0
    key=$(backup_key_label "$key") && when=$(date -u -d "@$changed" '+%Y-%m-%d %H:%M UTC' 2>/dev/null) || return 0
    by=$(backup_key_fact BY)
    old=$(backup_key_fact REPLACED)
    if [[ -n $old ]] && (( $(date -u +%s) - changed < 604800 )); then
        check warn "The backup key was changed on $when by ${by:-root}, from $old to $key: new backups open only with its private key $S_ARROW if you did not do this, Maintenance $S_CRUMB 4"
    else
        check info "The backup key is $key, set on $when by ${by:-root}"
    fi
}
backup_health() {
    # The Diagnostics group "Backup of the CA".
    local value created when extras
    if [[ -f $DARBAN_RESTORE_JOURNAL ]] && restore_committed; then
        check warn "A restore is done, and OpenVPN runs with the restored CA, but its cleanup is unfinished $S_ARROW sudo darban restore --resume"
    elif [[ -f $DARBAN_RESTORE_JOURNAL && $(journal_value state) == undoing ]]; then
        check bad "A rollback of a restore is unfinished $S_ARROW sudo darban restore --rollback"
    elif [[ -f $DARBAN_RESTORE_JOURNAL && $(journal_value state) == starting ]]; then
        check bad "A restore is unfinished: OpenVPN may be running with the restored files, and is not enabled at boot $S_ARROW sudo darban restore --resume (or --rollback)"
    elif [[ -f $DARBAN_RESTORE_JOURNAL ]]; then
        check bad "A restore is unfinished, so OpenVPN stays off $S_ARROW sudo darban restore --resume (or --rollback)"
    fi
    if [[ -f $RESTORE_WARN ]]; then
        read -r when <"$RESTORE_WARN" || when='?'
        check warn "The CA was restored from a backup of $(safe_text "$when"): revocations and certificates issued after it cannot be known. Revoke, and issue again, any client you are not sure of $S_ARROW sudo darban restore --acknowledge"
    fi
    pre_restore_health
    if extras=$(restore_extras_present | head -n 20 | tr '
' ' ') && [[ -n $extras ]]; then
        check warn "Records in $LEDGER_DIR are not in the backup that was restored, and were left: $(safe_text "$extras") $S_ARROW delete them if they are not needed"
    fi
    if [[ -s $DARBAN_PKI/ca.crt ]]; then check info "CA fingerprint $(ca_fingerprint_label); a restore asks for it"; fi
    if ! backup_recipient >/dev/null; then
        check info "No backup key is set, so the CA is not backed up by itself $S_ARROW Maintenance $S_CRUMB 4"
    elif ! command -v age >/dev/null; then
        check warn "A backup key is set, but age is not installed, so no backup is made $S_ARROW sudo apt install age"
    fi
    backup_key_health
    if created=$(backup_latest_value created) && [[ -n $created ]]; then
        check ok "Newest backup of the CA: $created, in $PKI_BACKUP_DIR"
        check info 'This copy is on this server. To recover from a lost server you need a copy elsewhere and your private key.'
    elif [[ -L $PKI_BACKUP_DIR/latest.tar.age ]]; then
        # "latest" names a backup that is not there, or not whole: the next automatic one makes a new one.
        check warn "The newest backup of the CA is missing or damaged in $PKI_BACKUP_DIR $S_ARROW Maintenance $S_CRUMB 4"
    elif backup_recipient >/dev/null; then
        check warn "No backup of the CA has been made yet $S_ARROW Maintenance $S_CRUMB 4"
    fi
    # C.16.3: the daily backup is started by the daily CRL check, and only when that check succeeds.
    if backup_recipient >/dev/null; then check info 'The daily backup runs after the daily blocklist (CRL) check, and only when that check succeeds'; fi
    if [[ -f $PKI_BACKUP_DIR/.failed ]]; then
        read -r _ value <"$PKI_BACKUP_DIR/.failed" || value=''
        check warn "The last automatic backup failed: $(safe_text "${value:-unknown}") $S_ARROW Maintenance $S_CRUMB 4"
    fi
    if [[ -f $PKI_BACKUP_DIR/.drill-failed ]]; then
        read -r _ value <"$PKI_BACKUP_DIR/.drill-failed" || value=''
        check warn "The restore drill of the newest backup failed: $(safe_text "${value:-unknown}"). It is kept, and the older backups are not deleted until a drill passes $S_ARROW Maintenance $S_CRUMB 4"
    fi
    if [[ -f $PKI_BACKUP_DIR/.hooks-failed ]]; then
        read -r _ value <"$PKI_BACKUP_DIR/.hooks-failed" || value=''
        check warn "A backup hook failed: $(safe_text "${value:-unknown}") $S_ARROW sudo journalctl -t darban"
    fi
}
