#!/usr/bin/env bash
# Restores of the CA, for bin/darban, which sources it after lib/darban/backup.sh.

# A restore takes the opened tar of a backup. Nothing changes until every check has passed, and the checks that
# decide are made again under the CA lock. Then the CA folder and the server folder are each swapped by two renames,
# with a journal, while OpenVPN is proven off now and at boot. Its states only move forward: staged, swapping,
# swapped, starting, committed, cleanup (C.16.9). Before committed it can be undone; from committed on it is done,
# and what is left is a cleanup, each step of it once. Any later run of this tool, or of the installer, finishes
# a restore that stopped half way.
journal_value() { awk -F= -v k="$1" '$1==k {v=substr($0, length(k) + 2)} END {print v}' "$DARBAN_RESTORE_JOURNAL" 2>/dev/null; }
journal_write() {
    # journal_write <key=value>...: the journal with these values set, written and synced with its folder.
    local temp line pair
    install -d -m 700 "${DARBAN_RESTORE_JOURNAL%/*}" || return 1
    temp=$(mktemp "${DARBAN_RESTORE_JOURNAL%/*}/.journal.XXXXXXXX") || return 1
    {
        if [[ -f $DARBAN_RESTORE_JOURNAL ]]; then
            while IFS= read -r line; do
                for pair; do if [[ ${pair%%=*} == "${line%%=*}" ]]; then continue 2; fi; done
                printf '%s\n' "$line"
            done <"$DARBAN_RESTORE_JOURNAL"
        fi
        printf '%s\n' "$@"
    } >"$temp" || { rm -f -- "$temp"; return 1; }
    sync -- "$temp" 2>/dev/null || sync
    mv -f -- "$temp" "$DARBAN_RESTORE_JOURNAL" || { rm -f -- "$temp"; return 1; }
    sync -- "${DARBAN_RESTORE_JOURNAL%/*}" 2>/dev/null || sync
}
journal_stage_ok() {
    # The stage of a restore is the folder mktemp made beside the journal, and a rollback or cleanup deletes it. A
    # journal naming any other path is not one this tool wrote, so nothing in it is acted on.
    local stage dir=${DARBAN_RESTORE_JOURNAL%/*}/.restore-stage.
    stage=$(journal_value stage)
    [[ -z $stage ]] || { [[ $stage == "$dir"* ]] && [[ ${stage#"$dir"} =~ ^[A-Za-z0-9]{8}$ ]]; }
}
journal_state_rank() { case $1 in staged) echo 1 ;; swapping) echo 2 ;; swapped) echo 3 ;; starting) echo 4 ;; committed) echo 5 ;; cleanup) echo 6 ;; *) echo 0 ;; esac; }
restore_committed() { (( $(journal_state_rank "$(journal_value state)") >= 5 )); }
restore_replaces_stores() {
    # restore_replaces_stores: true while a restore, or its rollback, may still replace the managers and the programs, so a
    # change of them would be lost. darban-core refuses it by the same rule, under the lock of the file
    # (identity.Store.Settled); this is for asking nothing first.
    [[ -e $DARBAN_RESTORE_JOURNAL ]] && ! restore_committed
}
restore_change_refused() {
    # restore_change_refused: says that a change of the managers or the programs was refused then, and what ends it.
    local how=''
    if [[ -f $DARBAN_RESTORE_JOURNAL ]]; then how=$(server_problem); fi
    fail "Nothing was changed: the restore replaces the managers and the programs until it is finished or undone, so the change would be lost. ${how:-Try again.}"
}
restore_failpoint() {
    # For the tests only: DARBAN_TEST_RESTORE_FAIL=<step> makes that step fail, as a full disk would.
    if [[ ${DARBAN_TEST_RESTORE_FAIL:-} == "$1" ]]; then RESTORE_WHY="step $1 failed, as the test asked"; return 1; fi
}
restore_point() {
    # For the tests only: DARBAN_TEST_RESTORE_STOP=after:<step> stops right after that step, as a crash or a power
    # cut would; DARBAN_TEST_RESTORE_WAIT=<step> waits there, holding what it holds, until the test deletes the file
    # DARBAN_TEST_RESTORE_WAIT_FILE.
    local i
    if [[ ${DARBAN_TEST_RESTORE_STOP:-} == "after:$1" ]]; then printf 'Stopped after %s, as the test asked.\n' "$1" >&2; exit 99; fi
    if [[ ${DARBAN_TEST_RESTORE_WAIT:-} == "$1" && -n ${DARBAN_TEST_RESTORE_WAIT_FILE:-} ]]; then
        : >"$DARBAN_TEST_RESTORE_WAIT_FILE"
        for (( i = 0; i < 600; i++ )); do [[ -e $DARBAN_TEST_RESTORE_WAIT_FILE ]] || return 0; sleep 0.1; done
    fi
}
restore_tree_live() { case $1 in pki) printf '%s' "$DARBAN_PKI" ;; server) printf '%s' "$DARBAN_SERVER_DIR" ;; esac; }
restore_rename() {
    # restore_rename <from> <to>: one rename of a restore, made durable before the next.
    mv -T -- "$1" "$2" || return 1
    sync -- "${2%/*}" 2>/dev/null || sync
    RESTORE_RENAMES=$(( RESTORE_RENAMES + 1 ))
    # For the tests only: stop here as a crash or a power cut would.
    if [[ ${DARBAN_TEST_RESTORE_STOP:-} == "$RESTORE_RENAMES" ]]; then printf 'Stopped after rename %s, as the test asked.\n' "$RESTORE_RENAMES" >&2; exit 99; fi
}
restore_swap_tree() {
    # restore_swap_tree <pki|server> <id>: what the folder, its staged copy and its previous copy show decides the
    # step, so this works the same the first time and after a stop at any point.
    local live stage pre state
    live=$(restore_tree_live "$1"); stage=$live.restore-$2; pre=$live.pre-restore
    if [[ -e $live/.restore-$2 ]]; then state=new; elif [[ -e $live ]]; then state=old; else state=none; fi
    state+=:$([[ -e $stage ]] && echo yes || echo no):$([[ -e $pre ]] && echo yes || echo no)
    case $state in
        old:yes:no) restore_rename "$live" "$pre" && restore_rename "$stage" "$live" ;;
        none:yes:no|none:yes:yes) restore_rename "$stage" "$live" ;;
        new:no:yes|new:no:no) return 0 ;;
        *) RESTORE_WHY="$live is in a state a restore cannot go on from (folder $state, staged and previous copy). Look at $live, $stage and $pre, then: sudo darban restore --rollback"; return 1 ;;
    esac
}
restore_openvpn_off() {
    # OpenVPN off now and at the next boot, proven and not only asked for: no rename is made without it.
    systemctl disable --now "$DARBAN_UNIT" >/dev/null 2>&1 || true
    if systemctl is-active --quiet "$DARBAN_UNIT" 2>/dev/null; then RESTORE_WHY='OpenVPN did not stop'; return 1; fi
    if [[ $(systemctl is-enabled "$DARBAN_UNIT" 2>/dev/null) == enabled ]]; then RESTORE_WHY='OpenVPN would start again at boot: it is still enabled'; return 1; fi
}
restore_nat() {
    # The NAT file, written again from server.conf as the installer does, and loaded. Returns 1, and says so, when
    # the rules are not in place.
    local net iface file=$CONFIG_DIR/nat.nft
    [[ -f $file || -e $UNIT_DIR/darban-nat.service ]] || return 0
    net=$(darban_conf_net)
    iface=$(darban_nat_iface "$file" 2>/dev/null) || iface=''
    if [[ -z $iface ]] || ! ip link show dev "$iface" >/dev/null 2>&1; then iface=$(darban_default_iface); fi
    if ! valid_ipv4 "${net:-}" || [[ ! $iface =~ ^[A-Za-z0-9_.@-]+$ ]]; then
        warn 'NAT was not written again: server.conf has no single /24 network, or no outgoing interface was found.'; return 1
    fi
    if ! { darban_nat_rules "$net" "$iface" >"$file.new" && chmod 600 "$file.new" && nft -c -f "$file.new" 2>/dev/null && mv -f -- "$file.new" "$file"; }; then
        rm -f -- "$file.new"; warn 'NAT could not be written again; see: sudo darban status'; return 1
    fi
    nft -f "$file" 2>/dev/null || { warn 'The NAT rules did not load; see: sudo darban status'; return 1; }
}
restore_index_unique() {
    # True when no serial appears twice in these rows: an index that says two things of one certificate is not read.
    awk -F '\t' '{v=toupper($3); gsub(/:/, "", v); sub(/^0+/, "", v); if (seen[v]++) bad=1} END {exit bad}' <<<"$1"
}
restore_history() {
    # restore_history <checked files>: what this CA issued and revoked, against what the backup knows (C.16.1).
    # Sets RESTORE_SAME_CA (yes|no), RESTORE_HISTORY (known|unknown), RESTORE_UNDONE, the differences the backup does not
    # know, and RESTORE_REVOKED, what is revoked in it and not here. Returns 1 when the backup's own index cannot be read.
    local files=$1 want out kind value name
    local -a more=()
    RESTORE_SAME_CA=no RESTORE_HISTORY=unknown RESTORE_UNDONE='' RESTORE_REVOKED=''
    want=$(ca_fingerprint_label "$files/pki/ca.crt")
    [[ -n $want ]] || return 1
    # The same CA, from what this server has: its CA, the CA its server uses, or a CRL that CA signed.
    if [[ -s $DARBAN_PKI/ca.crt && $(ca_fingerprint_label "$DARBAN_PKI/ca.crt") == "$want" ]]; then RESTORE_SAME_CA=yes; more+=(--same-ca); fi
    if [[ -s $DARBAN_SERVER_DIR/ca.crt && $(ca_fingerprint_label "$DARBAN_SERVER_DIR/ca.crt") == "$want" ]]; then RESTORE_SAME_CA=yes; fi
    if ( DARBAN_PKI=$files/pki; darban_crl_signature_ok "$DARBAN_CRL" ); then RESTORE_SAME_CA=yes; more+=(--crl "$DARBAN_CRL"); fi
    [[ $RESTORE_SAME_CA == yes ]] || return 0
    # The live index of this CA, read whole: every certificate it issued, and each revocation. Then its live CRL, which
    # holds revocations even when the index is gone. darban-core compares them (internal/caindex, History).
    out=$("$DARBAN_CORE" index --pki "$files/pki" --view history --live "$DARBAN_PKI" "${more[@]}" 2>/dev/null) || return 1
    while IFS=$'\t' read -r kind value name; do
        case $kind in
            history) RESTORE_HISTORY=$value ;;
            undone) RESTORE_UNDONE+="${RESTORE_UNDONE:+, }${name:-unknown name} (serial $value)" ;;
            revoked) RESTORE_REVOKED+="${RESTORE_REVOKED:+, }$name (serial $value)" ;;
        esac
    done <<<"$out"
}
restore_stage_trees() {
    # restore_stage_trees <checked files> <id> <rebuilt server.conf>: the new CA folder and server folder, beside the
    # ones they replace, so each swap is a rename on one file system. Built, never copied, where the contract says so:
    # the server folder gets the CA and the CRL of the CA folder, and server.conf from the template. Under the CA lock.
    local files=$1 id=$2 spki=$DARBAN_PKI.restore-$2 ssrv=$DARBAN_SERVER_DIR.restore-$2 dir cnf log dropped
    rm -rf -- "$spki" "$ssrv"
    install -d -m 700 "$spki" || return 1
    cp -a -- "$files/pki/." "$spki/" || return 1
    for dir in issued private reqs certs_by_serial revoked revoked/certs_by_serial revoked/private_by_serial revoked/reqs_by_serial renewed renewed/certs_by_serial renewed/private_by_serial renewed/reqs_by_serial; do
        install -d -m 700 "$spki/$dir" || return 1
    done
    find "$spki" -type f -exec chmod 600 {} + || return 1
    # Easy-RSA's own settings come from this server's Easy-RSA, not from the archive.
    cnf=${DARBAN_EASYRSA%/*}/openssl-easyrsa.cnf
    if [[ ! -e $spki/openssl-easyrsa.cnf && -f $cnf ]]; then install -m 600 "$cnf" "$spki/openssl-easyrsa.cnf" || return 1; fi
    if (( RESTORE_NEW_CRL )); then
        log=$(env EASYRSA_PKI="$spki" EASYRSA_BATCH=1 "$DARBAN_EASYRSA" gen-crl </dev/null 2>&1) || { RESTORE_WHY="a new CRL could not be made with the restored CA: ${log##*$'\n'}"; return 1; }
    fi
    install -d -m 755 "$ssrv" || return 1
    install -m 644 "$spki/ca.crt" "$ssrv/ca.crt" && install -m 644 "$files/server/server.crt" "$ssrv/server.crt" \
        && install -m 600 "$files/server/server.key" "$ssrv/server.key" && install -m 600 "$files/server/tls-crypt.key" "$ssrv/tls-crypt.key" \
        && install -m 644 "$spki/crl.pem" "$ssrv/crl.pem" && install -m 644 "$3" "$ssrv/server.conf" || return 1
    # C.16.6, in place of a publication: the CRL checked as the restored server will use it, and never smaller than
    # the CRL this CA has published here.
    ( DARBAN_PKI=$spki DARBAN_SERVER_DIR=$ssrv DARBAN_SERVER_CONF=$ssrv/server.conf; darban_verify_crl "$ssrv/crl.pem" ) >/dev/null 2>&1 \
        || { RESTORE_WHY='the CRL does not cover the revocations of the backup, and no new one could be made'; return 1; }
    dropped=$( DARBAN_PKI=$spki; darban_crl_dropped_serials "$ssrv/crl.pem" 2>/dev/null ) || { RESTORE_WHY='the CRL of the backup could not be compared with the one published here'; return 1; }
    [[ -z $dropped ]] || { RESTORE_WHY="the CRL of the backup leaves out serial(s) this server's CRL revokes: ${dropped//$'\n'/ }"; return 1; }
    : >"$spki/.restore-$id" && : >"$ssrv/.restore-$id" || return 1
    sync 2>/dev/null || true
}
restore_kept_path() {
    # restore_kept_path <config|domain|endpoints|identity|programs>: where that file of the backup's darban folder lives on this
    # server.
    case $1 in
        identity) printf '%s' "$IDENTITY_FILE" ;;
        programs) printf '%s' "$(programs_file)" ;;
        *) printf '%s' "$CONFIG_DIR/$1" ;;
    esac
}
restore_locked() {
    # restore_locked <lock file> <command...>: runs it holding the lock a store of darban-core takes around each of its
    # writes, so a write running meanwhile never puts back what a restore replaced, nor a restore drops one half done.
    local lock=$1 fd rc=0
    shift
    install -d -m 700 "${lock%/*}" || return 1
    exec {fd}>>"$lock" || return 1
    chmod 600 "$lock" 2>/dev/null || true
    if ! flock "$fd"; then exec {fd}>&-; return 1; fi
    "$@" || rc=$?
    exec {fd}>&-
    return "$rc"
}
# The identity directory's lock (internal/identity), and the users' (internal/users).
restore_identity_locked() { restore_locked "$IDENTITY_FILE.lock" "$@"; }
# The lock of the programs (internal/programs), which a change of a program and authorized_keys take too.
restore_programs_locked() { restore_locked "$(programs_file).lock" "$@"; }
restore_programs_keys() {
    # #134: authorized_keys of darban-api written again from the programs a restore put in place, or put back, while the
    # access is remote: no SSH key of a program that is not there any more, or is disabled, signs in. Off or local, there
    # is no such file.
    [[ $(access_state) == remote ]] || return 0
    access_keys_sync >/dev/null 2>&1
}
restore_end_sessions() {
    # B4-04: the sessions of persons (internal/auth) are never in a backup. An identity directory a restore puts in place,
    # or puts back, ends them all, under their own lock, so no session outlives a change of its person.
    local sessions=${IDENTITY_FILE%/*}/sessions.json
    restore_locked "$sessions.lock" rm -f -- "$sessions"
}
restore_users_locked() { restore_locked "$USERS_DIR.lock" "$@"; }
restore_user_file() { [[ $1 =~ ^([0-9a-f]{32}\.json|plans\.json)$ ]]; }
restore_put_users() {
    # restore_put_users <the backup's users folder>: the users and the plans, as the records of the clients: one this
    # server has stays, and one only the backup has comes back. Then the index of the profiles goes, so it is made again
    # from them, and the users are made what the restored CA says (restore_users_follow). Under the users' lock. What a user of
    # the backup has used comes back with them; a user this server has keeps their count. RESTORE_NO_USAGE is 1 when users came
    # back from a backup that knows nothing of what they used.
    local file name usage=${1%/*}/usage users usages
    local -a put=()
    local -A noted=() counted=()
    RESTORE_NO_USAGE=0
    # Every name this restore adds goes to the journal in one write, before the first copy: a rollback then removes each of
    # them, copied or not, and none of them was here before. One noted already is the restore's own: written again on
    # every try, since a stop may have left it half written.
    users=$(journal_value added_users) usages=$(journal_value added_usage)
    for name in $users; do noted[$name]=1; done
    for name in $usages; do counted[$name]=1; done
    for file in "$1"/*; do
        [[ -f $file ]] || continue
        name=${file##*/}
        restore_user_file "$name" || continue
        if [[ ! -v noted[$name] ]]; then
            [[ ! -e $USERS_DIR/$name ]] || continue
            users+="${users:+ }$name"
        fi
        put+=("$name")
        # Usage that is here for a user who was not is what stayed of one who was deleted: that of the backup takes its place.
        [[ $name != plans.json && -f $usage/$name && ! -v counted[$name] ]] || continue
        counted[$name]=1 usages+="${usages:+ }$name"
    done
    if (( ${#put[@]} )); then journal_write "added_users=$users" "added_usage=$usages" || return 1; fi
    restore_point users-noted
    for name in "${put[@]}"; do
        install -d -m 700 "$USERS_DIR" && install -m 600 "$1/$name" "$USERS_DIR/$name" && sync -- "$USERS_DIR/$name" 2>/dev/null \
            || { RESTORE_WHY="the user $name could not be put back in $USERS_DIR"; return 1; }
        [[ $name != plans.json ]] || continue
        if [[ ! -d $usage ]]; then RESTORE_NO_USAGE=1; continue; fi
        [[ -f $usage/$name && -v counted[$name] ]] || continue
        install -d -m 700 "$USAGE_DIR" && install -m 600 "$usage/$name" "$USAGE_DIR/$name" && sync -- "$USAGE_DIR/$name" 2>/dev/null \
            || { RESTORE_WHY="what the user ${name%.json} has used could not be put back in $USAGE_DIR"; return 1; }
    done
    rm -f -- "$USERS_DIR/profiles.index"
}
restore_put_records() {
    # restore_put_records <the backup's records folder>: when each client was seen. A record this server has stays; one only
    # the backup has comes back (C.16.8). The names go to the journal in one write first, as in restore_put_users.
    local file name records
    local -a put=()
    local -A noted=()
    records=$(journal_value added_ledger)
    for name in $records; do noted[$name]=1; done
    for file in "$1"/*; do
        [[ -f $file ]] || continue
        name=${file##*/}
        valid_existing_name "$name" || continue
        if [[ ! -v noted[$name] ]]; then
            [[ ! -e $LEDGER_DIR/$name ]] || continue
            records+="${records:+ }$name"
        fi
        put+=("$name")
    done
    (( ${#put[@]} )) || return 0
    journal_write "added_ledger=$records" || return 1
    restore_point ledger-noted
    for name in "${put[@]}"; do
        install -D -m 600 "$1/$name" "$LEDGER_DIR/$name" 2>/dev/null && sync -- "$LEDGER_DIR/$name" 2>/dev/null \
            || { RESTORE_WHY="the record of when $name was seen could not be put back in $LEDGER_DIR"; return 1; }
    done
}
restore_users_clash() {
    # restore_users_clash <the backup's files folder>: a profile that a user of the backup holds and another user of
    # this server holds too would leave two users with one profile, and a restore does not pick which keeps it. Said
    # before anything changes. Sets RESTORE_WHY; true when there is no such profile.
    # RESTORE_CLASHES is every such profile.
    local out kind profile here there rc=0
    RESTORE_CLASHES=''
    [[ -d $1/users ]] || return 0
    out=$(users_core merge-check --backup "$1/users" 2>&1) || rc=$?
    if (( rc )); then
        RESTORE_WHY="the users of this server and of the backup cannot be compared: ${out#ERROR: }"
        return 1
    fi
    while IFS=$'\t' read -r kind profile here there; do
        [[ $kind == clash ]] || continue
        RESTORE_CLASHES+="${RESTORE_CLASHES:+ }$profile"
        (( ${#RESTORE_CLASHES} == ${#profile} )) || continue
        RESTORE_WHY="the profile $(safe_text "$profile") is held by the user $(safe_text "$here") on this server and by the user $(safe_text "$there") in the backup. Both would hold it after the restore, and the restore does not choose which one keeps it. Remove the profile from one of the two users, or restore this backup on a server whose users do not hold it."
    done <<<"$out"
    [[ -z $RESTORE_CLASHES ]]
}
restore_put_file() {
    # restore_put_file <file of the stage> <path>: the file in place, whole, by a rename.
    install -D -m 600 "$1" "${2%/*}/.${2##*/}.restore" && mv -f -- "${2%/*}/.${2##*/}.restore" "$2"
}
restore_keep_and_put() {
    # restore_keep_and_put <config|domain|endpoints|identity|programs> <file of the stage> <path>: the file the server has is
    # kept as <path>.pre-restore, once, with a line in the journal, and that of the backup takes its place. For a file with a
    # lock all of it runs under one hold of it, so what is kept is what was replaced.
    if [[ -z $(journal_value "saved_$1") ]]; then
        if [[ -e $3 ]]; then
            cp -a -- "$3" "$3.pre-restore" && journal_write "saved_$1=copy" || return 1
            restore_point "kept-before-$1"
        else
            journal_write "saved_$1=absent" || return 1
        fi
    fi
    restore_put_file "$2" "$3"
}
restore_put_back() {
    # restore_put_back <config|domain|endpoints|identity|programs> <path>: the file as it was before the restore, as its journal says.
    case $(journal_value "saved_$1") in
        copy) if [[ -e $2.pre-restore ]]; then mv -f -- "$2.pre-restore" "$2" 2>/dev/null || true; fi ;;
        absent) rm -f -- "$2" 2>/dev/null || true ;;
    esac
}
restore_commit() {
    # From both swaps to OpenVPN running with them, under the CA lock. Each step can run again; none of them runs once
    # the restore is committed. What it changes besides the two folders is in the journal, so a rollback undoes it.
    local stage file live
    stage=$(journal_value stage)
    # Forward only: a resume from "starting" does not write an earlier state.
    if (( $(journal_state_rank "$(journal_value state)") < 3 )); then journal_write state=swapped || return 1; fi
    restore_point swapped
    # The settings, the address, the endpoints, the identity directory and the programs of the backup replace this server's. A backup
    # without one leaves this server's as it is: one made before the programs were in backups leaves them (#134).
    for file in config domain endpoints identity programs; do
        [[ -f $stage/files/darban/$file ]] || continue
        live=$(restore_kept_path "$file")
        if [[ $file == identity ]]; then
            restore_identity_locked restore_keep_and_put "$file" "$stage/files/darban/$file" "$live" && restore_end_sessions || return 1
        elif [[ $file == programs ]]; then
            # In the same step as the identity: the sessions opened through a console end, as those of persons do, and
            # the SSH keys are those of the programs restored.
            restore_programs_locked restore_keep_and_put "$file" "$stage/files/darban/$file" "$live" && restore_end_sessions || return 1
            restore_programs_keys || { RESTORE_WHY="the SSH keys of the restored programs could not be written to $(access_keys_file)"; return 1; }
        else
            restore_keep_and_put "$file" "$stage/files/darban/$file" "$live" || return 1
        fi
    done
    restore_put_records "$stage/files/clients" || return 1
    restore_extras_note "$stage/files/clients" || true
    restore_users_locked restore_put_users "$stage/files/users" || return 1
    # The users of the backup who are suspended, whose time is up by now, or whose volume is used up, are refused from the first moment: the list is
    # made from the users now here, before OpenVPN starts.
    # The list of the server folder this replaced says what was refused of a user whose file cannot be read.
    denied_sync "$DARBAN_SERVER_DIR.pre-restore/darban-denied" || { RESTORE_WHY='the list of the connections OpenVPN refuses could not be written'; return 1; }
    # DNS on this server as it runs now is kept before it is built from the backup: a rollback puts it back, so
    # Unbound answers again on the gateway the old server.conf gives clients. Kept once; a resume finds it kept.
    if [[ -z $(journal_value saved_dns) ]]; then
        dns_restore_take "$stage" || { RESTORE_WHY='the DNS files of this server could not be kept for a rollback'; return 1; }
        journal_write saved_dns=yes "unbound_state=$(dns_unit_state unbound.service)" \
            "resolvconf_state=$(dns_unit_state unbound-resolvconf.service)" || return 1
    fi
    # C.16.7: DNS never fails a restore, but a failure is said, not hidden.
    dns_restore_check || warn "DNS for clients could not be set up from the backup: server.conf could not be written. Settings > DNS on this server sets it again."
    restore_failpoint dns || return 1
    if ! restore_nat; then journal_write nat=failed || return 1; fi
    # Connection events, when this server can have them: the lines go into the new server.conf while OpenVPN is off.
    if ! events_lines_on && ! events_blocker >/dev/null; then
        engine_event_lines >>"$DARBAN_SERVER_CONF" || return 1
    fi
    events_queue_follow || warn 'The event queue could not be given to the user OpenVPN runs as; see Diagnostics.'
    chmod 644 "$DARBAN_CRL" 2>/dev/null || true
    if [[ -n $(server_files_problem) ]]; then RESTORE_WHY="the restored server cannot run: $(server_files_problem)"; return 1; fi
    darban_verify_crl "$DARBAN_CRL" >/dev/null 2>&1 || { RESTORE_WHY='the restored CRL does not pass its checks'; return 1; }
    restore_failpoint commit || return 1
    journal_write state=starting || return 1
    # C.16.7: the check here is the service, its port, the CRL and Diagnostics; a real client is proven in CI.
    # Started, not enabled: a crash before the commit leaves OpenVPN off after a reboot. The cleanup enables it.
    systemctl start "$DARBAN_UNIT" >/dev/null 2>&1 || true
    restore_point started
    if ! wait_for_listeners; then RESTORE_WHY='OpenVPN did not come back with the restored files'; return 1; fi
    journal_write state=committed || return 1
    restore_point committed
}
restore_extras_note() {
    # restore_extras_note <the backup's records folder>: the records in the clients folder that the backup does not have
    # are named in a file, for the summary and for Diagnostics. Nothing is deleted. The list is written through a
    # temp file; a failed read of the folder never leaves an empty or half list.
    local from=$1 file name temp list=''
    for file in "$LEDGER_DIR"/*; do
        [[ -f $file ]] || continue
        name=${file##*/}
        valid_existing_name "$name" || continue
        [[ -e $from/$name ]] || list+=$name$'\n'
    done
    if [[ -z $list ]]; then rm -f -- "$RESTORE_EXTRAS"; return 0; fi
    temp=$(mktemp "$RESTORE_EXTRAS.XXXXXX") || return 1
    printf '%s' "$list" >"$temp" && sync -- "$temp" 2>/dev/null
    mv -f -- "$temp" "$RESTORE_EXTRAS" || { rm -f -- "$temp"; return 1; }
}
restore_extras_present() {
    # The names of the list that are still in the clients folder, one a line; the file is removed when none is left.
    local name found=0
    [[ -f $RESTORE_EXTRAS ]] || return 1
    while IFS= read -r name; do
        valid_existing_name "$name" || continue
        if [[ -e $LEDGER_DIR/$name ]]; then printf '%s\n' "$name"; found=1; fi
    done <"$RESTORE_EXTRAS"
    (( found )) && return 0
    rm -f -- "$RESTORE_EXTRAS"
    return 1
}
restore_cleanup() {
    # After the commit: what the restore replaced goes to where it is kept, each step once, so a stop at any point
    # resumes without losing or overwriting anything. It never undoes the restore.
    local id stage dest tree live file
    id=$(journal_value id); stage=$(journal_value stage)
    dest=$PKI_BACKUP_DIR/pre-restore-$id
    journal_write state=cleanup || return 1
    # Enabled at boot only now, when the restore is done, and only when it was before.
    if [[ $(journal_value unit_enabled) == yes && $(journal_value enabled) != yes ]]; then
        restore_failpoint enable || return 1
        systemctl enable "$DARBAN_UNIT" >/dev/null 2>&1 || true
        [[ $(systemctl is-enabled "$DARBAN_UNIT" 2>/dev/null) == enabled ]] || { RESTORE_WHY='OpenVPN runs, but could not be enabled at boot'; return 1; }
        journal_write enabled=yes || return 1
        restore_point enabled
    fi
    install -d -m 700 "$PKI_BACKUP_DIR" "$dest" || { RESTORE_WHY="$dest could not be made"; return 1; }
    for tree in pki server; do
        live=$(restore_tree_live "$tree")
        if [[ $(journal_value "kept_$tree") != yes ]]; then
            restore_failpoint "keep-$tree" || return 1
            # Copied whole under a temporary name, then renamed, and only then is the original removed: a stop at
            # any point leaves one complete copy at least.
            if [[ -e $live.pre-restore && ! -e $dest/$tree ]]; then
                rm -rf -- "${dest:?}/.$tree.copy"
                { cp -a -- "$live.pre-restore" "$dest/.$tree.copy" && sync && mv -T -- "$dest/.$tree.copy" "$dest/$tree"; } \
                    || { RESTORE_WHY="$live.pre-restore could not be kept in $dest"; return 1; }
                sync -- "$dest" 2>/dev/null || sync
            fi
            journal_write "kept_$tree=yes" || return 1
            restore_point "kept-$tree"
        fi
        if [[ -e $dest/$tree ]]; then rm -rf -- "$live.pre-restore"; fi
        rm -f -- "$live/.restore-$id"
    done
    for file in config domain endpoints identity programs; do
        [[ $(journal_value "kept_$file") != yes ]] || continue
        live=$(restore_kept_path "$file")
        if [[ $(journal_value "saved_$file") == copy && -e $live.pre-restore ]]; then
            install -d -m 700 "$dest/darban" && mv -f -- "$live.pre-restore" "$dest/darban/$file" || { RESTORE_WHY="the previous $file could not be kept"; return 1; }
        fi
        journal_write "kept_$file=yes" || return 1
        restore_point "kept-$file"
    done
    # The time it is kept from (C.16.5).
    if [[ ! -e $dest/.restored ]]; then date -u +%s >"$dest/.restored" || return 1; restore_point restored; fi
    if [[ $(journal_value unverified) == yes ]]; then printf '%s\n' "$(journal_value created)" >"$RESTORE_WARN" || return 1; fi
    RESTORE_NAT_FAILED=$([[ $(journal_value nat) == failed ]] && echo 1 || echo 0)
    # A port-share line is never restored: what turning it on set up on this server goes too, or the link service
    # would start at boot behind a port nothing shares.
    port_share_leftovers_clear || true
    audit "CA restored from the backup of $(journal_value created)"
    rm -rf -- "$stage"
    restore_point cleaned
    rm -f -- "$DARBAN_RESTORE_JOURNAL"
    sync 2>/dev/null || true
    RESTORE_KEPT=$dest
}
restore_users_follow() {
    # The users as the restored CA has them, once the restore is done, under the CA lock. Its server's certificate is another
    # than the one read when this began.
    USERS_FOLLOWED=''
    SERVER_SERIAL=$(darban_server_serial 2>/dev/null) || SERVER_SERIAL=''
    if ! users_migrate; then warn 'The users were not compared with the restored CA. The five-minute check does it; if sudo darban status names a file that cannot be read, repair that first.'; fi
}
restore_done_message() {
    # The end of a restore, the same from scr_restore_from and from resume.
    local until extras
    until=$(date -u -d "@$(( $(cat "$RESTORE_KEPT/.restored" 2>/dev/null || date -u +%s) + PRE_RESTORE_KEEP_DAYS * 86400 ))" +%Y-%m-%d 2>/dev/null) || until=''
    info "What this replaced is kept in $RESTORE_KEPT until ${until:-$PRE_RESTORE_KEEP_DAYS days from now}, then deleted."
    extras=$(restore_extras_present | head -n 20 | tr '\n' ' ') || extras=''
    users_followed_say
    if (( ${RESTORE_NO_USAGE:-0} )); then info 'The backup does not say how much its users have used, so the usage of those it brought back starts at 0.'; fi
    if [[ -n $extras ]]; then info "These records are in $LEDGER_DIR and not in the backup. They were left as they are: $(safe_text "$extras")"; fi
    if (( RESTORE_NAT_FAILED )); then
        urgent 'The NAT rules are not loaded, so clients may connect without reaching the internet. Run the installer again, or see: sudo darban status'
        return 1
    fi
}
restore_unit_as_before() {
    # OpenVPN as it was before the restore, and checked: active and enabled at boot as the journal recorded.
    local active enabled
    active=$(journal_value unit_active); enabled=$(journal_value unit_enabled)
    if [[ $enabled == yes ]]; then
        systemctl enable --now "$DARBAN_UNIT" >/dev/null 2>&1 || true
    elif [[ $active == yes ]]; then
        systemctl start "$DARBAN_UNIT" >/dev/null 2>&1 || true
    fi
    if [[ $enabled == yes ]] && [[ $(systemctl is-enabled "$DARBAN_UNIT" 2>/dev/null) != enabled ]]; then return 1; fi
    if [[ $enabled == yes || $active == yes ]] && ! systemctl is-active --quiet "$DARBAN_UNIT" 2>/dev/null; then return 1; fi
}
restore_state() {
    # restore_state: what may end the unfinished restore: open (it can be finished or undone), committed (only finished)
    # or undoing (only undone).
    if [[ $(journal_value state) == undoing ]]; then printf 'undoing'; elif restore_committed; then printf 'committed'; else printf 'open'; fi
}
restore_epoch() {
    # restore_epoch <when a backup was made, as its manifest says>: seconds since the epoch, or 0 when it does not say.
    local epoch=0
    if [[ $1 =~ ^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9:]{8}Z$ ]]; then epoch=$(date -u -d "$1" +%s 2>/dev/null) || epoch=0; fi
    printf '%s' "$epoch"
}
act_restore_rollback() {
    # act_restore_rollback [the restore it is asked for]: without one, the restore that is unfinished now; with one, as the
    # machine interface asks, no other: ACT_NOT_FOUND or ACT_CONFLICT, and nothing is changed.
    # darban restore --rollback: before the commit, the folders as they were, every other change undone, and OpenVPN
    # as it was; "undone" only once each of them is checked. What could not be undone keeps the journal, in the state
    # "undoing", so nothing finishes the restore forward any more and the next rollback goes on. After the commit,
    # nothing to undo. Everything is decided from the journal read under the lock.
    local id tree live stage pre file name from failed='' began=${1:-} other=1 sessions_left=0
    if [[ ! -f $DARBAN_RESTORE_JOURNAL ]]; then
        info 'No restore is unfinished.'
        if [[ -n $began ]]; then return "$ACT_NOT_FOUND"; fi
        return 0
    fi
    if [[ -n $began ]]; then other=$ACT_CONFLICT; else began=$(journal_value id); fi
    DARBAN_RESTORE_OWNER=1
    ca_lock || return 1
    # Read again under the lock: another run may have finished, or undone, the restore while this one waited, and
    # another restore may have begun since. Only the restore this was asked for is undone.
    if [[ ! -f $DARBAN_RESTORE_JOURNAL ]]; then
        ca_unlock; fail 'Not undone: the restore was finished, or undone, while this waited. Nothing was changed.'; return "$other"
    fi
    if [[ $(journal_value id) != "$began" ]]; then
        ca_unlock; fail "Not undone: another restore, of the backup of $(journal_value created), began while this waited. Nothing was changed; run this again to undo that one."; return "$other"
    fi
    if restore_committed; then
        ca_unlock
        fail "The restore of the backup of $(journal_value created) was completed: OpenVPN runs with the restored CA, so it is not undone. Only its cleanup is left: sudo darban restore --resume"
        return 1
    fi
    id=$(journal_value id)
    [[ $id =~ ^[0-9a-zA-Z]+$ ]] && journal_stage_ok || { ca_unlock; urgent "The restore journal $DARBAN_RESTORE_JOURNAL cannot be read. Look at it by hand."; return 1; }
    critical_begin
    from=$(journal_value undo_from)
    if [[ -z $from ]]; then
        from=$(journal_value state)
        journal_write "undo_from=${from:-unknown}" state=undoing || { critical_end; return 1; }
    fi
    # Before the swaps began nothing was moved, so OpenVPN need not be off to undo what was prepared.
    if [[ $from != staged ]] && ! restore_openvpn_off; then
        critical_end; urgent "Not undone, and this rollback moved nothing: $RESTORE_WHY. To try again: sudo darban restore --rollback"; return 1
    fi
    for tree in server pki; do
        live=$(restore_tree_live "$tree"); stage=$live.restore-$id; pre=$live.pre-restore
        if [[ -e $live/.restore-$id ]]; then
            if [[ -e $stage ]]; then urgent "Both $live and $stage are copies of the backup. Look at them, and at $pre, by hand."; critical_end; return "$ACT_PARTIAL"; fi
            mv -T -- "$live" "$stage" || { critical_end; urgent "Not undone: $live could not be moved back. To try again: sudo darban restore --rollback"; return "$ACT_PARTIAL"; }
        fi
        restore_point "undo-moved-$tree"
        if [[ ! -e $live && -e $pre ]]; then mv -T -- "$pre" "$live" || { critical_end; urgent "Not undone: $pre could not be moved back. To try again: sudo darban restore --rollback"; return "$ACT_PARTIAL"; }; fi
        rm -rf -- "$stage"
        sync -- "${live%/*}" 2>/dev/null || sync
        restore_point "undo-$tree"
    done
    # Checked, not assumed: no folder of the backup is left in place, and nothing is left aside.
    for tree in server pki; do
        live=$(restore_tree_live "$tree")
        if [[ -e $live/.restore-$id || -e $live.pre-restore || -e $live.restore-$id ]]; then
            critical_end; urgent "The restore could not be undone: look at $live, $live.pre-restore and $live.restore-$id. The journal stays."; return "$ACT_PARTIAL"
        fi
    done
    for file in config domain endpoints identity programs; do
        live=$(restore_kept_path "$file")
        if [[ $file == identity ]]; then
            restore_identity_locked restore_put_back "$file" "$live" || true
            restore_end_sessions || sessions_left=1
        elif [[ $file == programs ]]; then
            # The programs as they were, the sessions through a console ended, and their SSH keys written again.
            [[ -n $(journal_value saved_programs) ]] || continue
            restore_programs_locked restore_put_back "$file" "$live" || true
            restore_end_sessions || sessions_left=1
            restore_programs_keys || failed+="${failed:+, }the SSH keys of the programs in $(access_keys_file)"
        else
            restore_put_back "$file" "$live"
        fi
        case $(journal_value "saved_$file") in
            copy) if [[ -e $live.pre-restore || ! -e $live ]]; then failed+="${failed:+, }$live"; fi ;;
            absent) if [[ -e $live ]]; then failed+="${failed:+, }$live"; fi ;;
        esac
    done
    for name in $(journal_value added_ledger); do
        valid_existing_name "$name" || continue
        rm -f -- "$LEDGER_DIR/$name" 2>/dev/null || true
        if [[ -e $LEDGER_DIR/$name ]]; then failed+="${failed:+, }$LEDGER_DIR/$name"; fi
    done
    for name in $(journal_value added_users); do
        restore_user_file "$name" || continue
        restore_users_locked rm -f -- "$USERS_DIR/$name" "$USERS_DIR/profiles.index" 2>/dev/null || true
        if [[ -e $USERS_DIR/$name ]]; then failed+="${failed:+, }$USERS_DIR/$name"; fi
    done
    for name in $(journal_value added_usage); do
        [[ $name =~ ^[0-9a-f]{32}\.json$ ]] || continue
        rm -f -- "$USAGE_DIR/$name" 2>/dev/null || true
        if [[ -e $USAGE_DIR/$name ]]; then failed+="${failed:+, }$USAGE_DIR/$name"; fi
    done
    # DNS on this server as it ran before the restore, before NAT, which reads the flag that sends DNS here.
    if [[ $(journal_value saved_dns) == yes ]] \
        && ! dns_restore_back "$(journal_value stage)" "$(journal_value unbound_state)" "$(journal_value resolvconf_state)"; then
        failed+="${failed:+, }DNS on this server, which is not as it was before the restore: ${DNS_RB_WHY:-its files, the zone of blocked names and the flag that sends DNS here were not put back.}"
    fi
    if ! restore_nat; then failed+="${failed:+, }the NAT rules"; fi
    if ! restore_unit_as_before; then failed+="${failed:+, }OpenVPN as it was (active $(journal_value unit_active), enabled at boot $(journal_value unit_enabled))"; fi
    if [[ -n $failed ]]; then
        critical_end
        ca_unlock
        audit "CA restore rollback unfinished: $failed"
        urgent "The CA, the clients and the server files are as they were before the restore, but this could not be put back: $failed. The journal stays; fix that, then: sudo darban restore --rollback"
        return "$ACT_PARTIAL"
    fi
    rm -rf -- "$(journal_value stage)"
    rm -f -- "$DARBAN_RESTORE_JOURNAL"
    critical_end
    ca_unlock
    audit 'CA restore rolled back'
    # No reason to leave the rollback open: each session is checked against the managers and programs that are back.
    if (( sessions_left )); then warn "The sessions of the managers could not be ended, so whoever was signed in before may still be. To end them $S_ARROW sudo rm -f ${IDENTITY_FILE%/*}/sessions.json"; fi
    ok 'The restore was undone: the CA, the clients, the server files, the settings and OpenVPN are as they were before it.'
}
act_restore_resume() {
    # act_restore_resume [the restore it is asked for]: as act_restore_rollback takes it.
    # darban restore --resume, and every run of this tool or of the installer while a restore is unfinished: it is
    # finished forward. Before the commit the swaps go on; after it, only the cleanup is left. Everything is decided
    # from the journal read under the lock.
    local id tree began=${1:-} other=1 gone=0
    if [[ ! -f $DARBAN_RESTORE_JOURNAL ]]; then
        info 'No restore is unfinished.'
        if [[ -n $began ]]; then return "$ACT_NOT_FOUND"; fi
        return 0
    fi
    if [[ -n $began ]]; then other=$ACT_CONFLICT gone=$ACT_CONFLICT; else began=$(journal_value id); fi
    DARBAN_RESTORE_OWNER=1
    ca_lock || return 1
    # Read again under the lock: another run may have finished, or undone, the restore while this one waited, and
    # another restore may have begun since. Only the restore this was asked for is finished.
    if [[ ! -f $DARBAN_RESTORE_JOURNAL ]]; then ca_unlock; info 'The restore was finished, or undone, while this waited. Nothing was changed.'; return "$gone"; fi
    if [[ $(journal_value id) != "$began" ]]; then
        ca_unlock; fail "Not finished: another restore, of the backup of $(journal_value created), began while this waited. Nothing was changed; run this again to finish that one."; return "$other"
    fi
    id=$(journal_value id)
    [[ $id =~ ^[0-9a-zA-Z]+$ ]] && journal_stage_ok || { ca_unlock; urgent "The restore journal $DARBAN_RESTORE_JOURNAL cannot be read. Look at it by hand."; return 1; }
    if [[ $(journal_value state) == undoing ]]; then
        ca_unlock
        urgent 'A rollback of this restore is unfinished, so it is not finished forward. Finish the rollback: sudo darban restore --rollback'
        return 1
    fi
    info "A restore of the backup of $(journal_value created) is unfinished; it is finished now."
    critical_begin
    if ! restore_committed; then
        restore_openvpn_off || { critical_end; urgent "The restore cannot go on: $RESTORE_WHY. Nothing was moved."; return 1; }
        for tree in pki server; do
            restore_swap_tree "$tree" "$id" || { critical_end; urgent "The restore cannot go on: $RESTORE_WHY"; return "$ACT_PARTIAL"; }
        done
        if ! restore_commit; then
            critical_end
            urgent "The restore is not finished: $RESTORE_WHY. OpenVPN stays off. To go back: sudo darban restore --rollback"
            return "$ACT_PARTIAL"
        fi
    fi
    if ! restore_cleanup; then
        critical_end
        warn "The restore is done and OpenVPN runs with the restored CA, but its cleanup is unfinished: $RESTORE_WHY. To finish it: sudo darban restore --resume"
        return "$ACT_PARTIAL"
    fi
    critical_end
    restore_users_follow
    ca_unlock
    ok 'The restore is finished.'
    restore_done_message || return "$ACT_PARTIAL"
}
act_restore_acknowledge() {
    [[ -f $RESTORE_WARN ]] || { info 'There is nothing to acknowledge.'; return 0; }
    rm -f -- "$RESTORE_WARN"
    audit 'restore acknowledged: revocations and certificates issued after the backup were checked by the owner'
    ok 'Acknowledged. Diagnostics no longer warn about what was revoked or issued after the backup.'
}
pre_restore_prune() {
    # C.16.5: what a finished restore replaced is deleted PRE_RESTORE_KEEP_DAYS after it. Never while a restore is
    # unfinished, never one without its time, or with a time in the future, and never anything but such a folder.
    local dir when now found
    [[ ! -e $DARBAN_RESTORE_JOURNAL ]] || return 0
    now=$(date -u +%s)
    for dir in "$PKI_BACKUP_DIR"/pre-restore-*; do
        [[ -d $dir && ! -L $dir && -f $dir/.restored && ! -L $dir/.restored ]] || continue
        [[ -d $dir/pki || -d $dir/server ]] || continue
        # Only what a restore keeps there, and no link anywhere in it.
        # A find that fails cannot say so, so the folder stays.
        found=$(find "$dir" -mindepth 1 -maxdepth 1 ! -name pki ! -name server ! -name darban ! -name .restored -print -quit 2>/dev/null) || continue
        [[ -z $found ]] || continue
        found=$(find "$dir" -type l -print -quit 2>/dev/null) || continue
        [[ -z $found ]] || continue
        read -r when <"$dir/.restored" || continue
        [[ $when =~ ^[0-9]{1,12}$ ]] || continue
        if (( when > now || now - when < PRE_RESTORE_KEEP_DAYS * 86400 )); then continue; fi
        if rm -rf -- "$dir"; then audit "the CA a restore replaced was deleted, $PRE_RESTORE_KEEP_DAYS days after the restore: ${dir##*/}"; fi
    done
}
pre_restore_health() {
    # The Diagnostics lines for what restores replaced: when each goes, and anything kept for another reason.
    local dir when now left
    now=$(date -u +%s)
    for dir in "$PKI_BACKUP_DIR"/pre-restore-*; do
        [[ -d $dir && ! -L $dir ]] || continue
        if [[ ! -f $dir/.restored ]] || ! read -r when <"$dir/.restored" || [[ ! $when =~ ^[0-9]{1,12}$ ]]; then
            check warn "$dir holds the CA a restore replaced, and is kept: its restore did not finish its cleanup $S_ARROW sudo darban restore --resume"
            continue
        fi
        if (( when > now )); then check warn "$dir has a restore time in the future, so it is kept; check the clock"; continue; fi
        left=$(( (when + PRE_RESTORE_KEEP_DAYS * 86400 - now + 86399) / 86400 ))
        if (( left <= PRE_RESTORE_WARN_DAYS )); then
            check warn "$dir, the CA a restore replaced, is deleted in $left day(s). To keep it, copy it elsewhere now"
        else
            check info "$dir holds the CA a restore replaced, unencrypted and readable by root only; it is deleted in $left days"
        fi
    done
}
restore_openvpn_user() {
    # The user OpenVPN runs as after a restore: this server's, never the backup's. nobody where server.conf names it, as on
    # a server from before OpenVPN had a user of its own; everywhere else that user.
    if [[ $(darban_conf_single user 2>/dev/null) == nobody && $(darban_conf_single group 2>/dev/null) == nogroup ]]; then
        echo nobody
    else
        printf '%s\n' "$DARBAN_OPENVPN_NAME"
    fi
}
restore_preflight() {
    # restore_preflight <the backup's files folder> <server.conf out> <conf notes out>: every check of a backup that
    # depends on the backup alone, the restore's and the drill's (restore_drill) the same one. The CA key belongs to its
    # CA, the server certificate to that CA and its key, the index is whole and names no certificate twice, the CRL is
    # of this CA, and the settings are ones this tool restores. Sets RESTORE_WHY when it refuses, and RESTORE_NEW_CRL
    # and RESTORE_CRL_STATE for what a restore would do about the CRL. Writes only the two files it is given. 1: refused.
    local files=$1 conf=$2 notes=$3 now next rows user why
    RESTORE_WHY='' RESTORE_NEW_CRL=0 RESTORE_CRL_STATE=''
    if [[ $(darban_cert_key_state "$files/pki/ca.crt" "$files/pki/private/ca.key" 2>/dev/null) != match ]]; then
        RESTORE_WHY='the CA private key in the backup does not belong to its CA certificate.'; return 1
    fi
    if ! darban_cert_facts "$files/server/server.crt" --ca "$files/pki/ca.crt" || [[ $DCF_CHAIN != yes ]] \
        || [[ $(darban_cert_key_state "$files/server/server.crt" "$files/server/server.key" 2>/dev/null) != match ]]; then
        RESTORE_WHY='the server certificate in the backup is not valid from its CA, or does not match its key.'; return 1
    fi
    rows=$( DARBAN_PKI=$files/pki; darban_index_rows 2>/dev/null ) || { RESTORE_WHY='the CA index in the backup cannot be read.'; return 1; }
    # An index that names one certificate twice says two things of it; such a backup is not restored.
    restore_index_unique "$rows" || { RESTORE_WHY='the CA index in the backup names a certificate twice.'; return 1; }
    # The CRL of the backup: missing, unreadable, signed by another CA, or expired; each is said apart.
    now=$(date -u +%s)
    if [[ ! -s $files/pki/crl.pem ]]; then
        RESTORE_CRL_STATE='The backup has no CRL; a new one is made with the restored CA.'; RESTORE_NEW_CRL=1
    elif ! darban_crl_facts "$files/pki/crl.pem"; then
        RESTORE_CRL_STATE='The CRL in the backup cannot be read; a new one is made with the restored CA.'; RESTORE_NEW_CRL=1
    elif ! ( DARBAN_PKI=$files/pki; darban_crl_signature_ok "$files/pki/crl.pem" ); then
        RESTORE_WHY='the CRL in the backup is not signed by its CA.'; return 1
    else
        next=$(darban_crl_expiry_epoch "$files/pki/crl.pem" 2>/dev/null) || next=0
        if (( next <= now )); then RESTORE_CRL_STATE='The CRL in the backup has expired; a new one is made with the restored CA.'; RESTORE_NEW_CRL=1; fi
        if ! ( DARBAN_PKI=$files/pki DARBAN_SERVER_DIR=$files/server DARBAN_SERVER_CONF=$files/server/server.conf; darban_verify_crl "$files/pki/crl.pem" ) >/dev/null 2>&1; then
            RESTORE_CRL_STATE=${RESTORE_CRL_STATE:-'The CRL in the backup does not list every revocation of its index; a new one is made.'}; RESTORE_NEW_CRL=1
        fi
    fi
    user=$(restore_openvpn_user)
    if [[ $user == "$DARBAN_OPENVPN_NAME" ]] && why=$(darban_openvpn_foreign 2>&1); then RESTORE_WHY=${why#ERROR: }; return 1; fi
    # The archive as a whole first: a server.conf with a line this tool does not restore refuses it.
    if ! "$DARBAN_CORE" backup conf --conf "$files/server/server.conf" --server-dir "$DARBAN_SERVER_DIR" --user "$user" >"$conf" 2>"$notes"; then
        RESTORE_WHY=$(sed -n 's/^REFUSED: //p' "$notes"); return 1
    fi
}
restore_anchor() {
    # restore_anchor <fingerprint> <profile> <yes|no>: the SHA-256 of the CA a backup must hold, from outside the
    # backup, in RESTORE_ANCHOR: the fingerprint as given, or the one in the <ca> block of a profile. With "no" the
    # anchor may be left out, and RESTORE_ANCHOR is then empty. 1: a profile cannot be read; 2: wrong usage.
    local want=$1 from=$2 need=$3
    RESTORE_ANCHOR=''
    if [[ -n $from ]]; then
        [[ -f $from ]] || { fail "$from is not a file."; return 1; }
        want=$(awk '/^<ca>\r?$/ {f=1; next} /^<\/ca>\r?$/ {f=0} f' "$from" | cert_fingerprint - 2>/dev/null) || want=''
        [[ -n $want ]] || { fail "$from has no <ca> block this tool can read."; return 1; }
    fi
    if [[ -z $want && $need == no ]]; then return 0; fi
    if ! want=$(fingerprint_hex "$want"); then
        fail 'Say which CA the backup must hold, from outside the backup: --ca-fingerprint <the SHA-256 fingerprint the backup message and Diagnostics showed>, or --ca-from <a profile from one of your devices>.'
        return 2
    fi
    RESTORE_ANCHOR=$want
}
restore_backup_users_agree() {
    # restore_backup_users_agree <the backup's files folder>: the users of the backup among themselves, the part of
    # restore_users_clash that needs no live server: no profile held by two of them. Sets RESTORE_WHY; true when none is.
    local out kind profile here there empty rc=0
    [[ -d $1/users ]] || return 0
    empty=$(mktemp -d "$1/.no-users.XXXXXXXX") || { RESTORE_WHY='no room to compare the users of the backup'; return 1; }
    out=$("$DARBAN_CORE" users merge-check --backup "$1/users" --dir "$empty" --identity "$1/darban/identity" 2>&1) || rc=$?
    rmdir -- "$empty" 2>/dev/null || true
    if (( rc )); then RESTORE_WHY="the users of the backup cannot be read: ${out#ERROR: }"; return 1; fi
    while IFS=$'\t' read -r kind profile here there; do
        [[ $kind == clash ]] || continue
        RESTORE_WHY="the profile $(safe_text "$profile") is held by two users of the backup, $(safe_text "$here") and $(safe_text "$there")."
        return 1
    done <<<"$out"
    return 0
}
restore_drill() {
    # restore_drill <opened tar> <CA fingerprint it must hold, or empty> <folder to work in> [look]: a restore of the tar into
    # a temporary folder of its own (mode 700, in the given one) up to the point where it would change the server:
    # the archive read as a restore reads it, the same checks of restore_preflight, and the users among themselves.
    # Nothing else is written, and the folder holds the CA key in the clear, so it is removed on every path and
    # registered for the exit trap, which a signal runs. What a restore compares with this server is not looked at,
    # except by the function look, which gets the checked files before they are removed, and fails the drill with its status.
    # Sets DRILL_* to what it read and RESTORE_WHY when it fails. 0: it would restore; 1: it would not.
    local tar=$1 want=${2:-} work rc=0
    DRILL_CREATED='' DRILL_HOST='' DRILL_VERSION='' DRILL_VALID='' DRILL_REVOKED='' DRILL_CA='' DRILL_CRL='' DRILL_USERS=0 DRILL_PERSONS=0
    DRILL_PROGRAMS=0
    work=$(mktemp -d "$3/.drill.XXXXXXXX") || { RESTORE_WHY='there is no room for the drill'; return 1; }
    darban_tmp_register_dir "$work"
    if chmod 700 "$work" && mkdir -m 700 "$work/files"; then
        restore_drill_in "$tar" "$want" "$work" "${4:-}" || rc=$?
    else
        RESTORE_WHY='there is no room for the drill'; rc=1
    fi
    rm -rf -- "$work"
    return "$rc"
}
restore_drill_in() {
    local tar=$1 want=$2 work=$3 files=$3/files facts got
    facts=$("$DARBAN_CORE" backup check --scratch --archive "$tar" --stage "$files" 2>&1) || { RESTORE_WHY=${facts##*REFUSED: }; return 1; }
    got=$(sed -n 's/^ca_fingerprint=//p' <<<"$facts")
    DRILL_CREATED=$(sed -n 's/^created=//p' <<<"$facts"); DRILL_HOST=$(sed -n 's/^host=//p' <<<"$facts")
    DRILL_VERSION=$(sed -n 's/^version=//p' <<<"$facts"); DRILL_VALID=$(sed -n 's/^valid=//p' <<<"$facts")
    DRILL_REVOKED=$(sed -n 's/^revoked=//p' <<<"$facts"); DRILL_CA=$got
    DRILL_USERS=$(sed -n 's/^users=//p' <<<"$facts"); DRILL_PERSONS=$(sed -n 's/^persons=//p' <<<"$facts")
    DRILL_PROGRAMS=$(sed -n 's/^programs=//p' <<<"$facts")
    if [[ -n $want && $got != "$want" ]]; then
        RESTORE_WHY='the CA in the backup is not the CA you named. A backup of another CA, or one changed by someone, is never restored.'; return 1
    fi
    restore_preflight "$files" "$work/server.conf" "$work/conf.notes" || return 1
    DRILL_CRL=$RESTORE_CRL_STATE
    restore_backup_users_agree "$files" || return 1
    if [[ -n $4 ]]; then "$4" "$files"; fi
}
restore_upload_file() {
    # restore_upload_file <restore>: the whole upload of the machine interface with this ID; fails when it is not there.
    [[ $1 =~ ^[0-9a-f]{32}$ && -f $RESTORE_UPLOADS/$1.tar && ! -L $RESTORE_UPLOADS/$1.tar ]] || return 1
    printf '%s' "$RESTORE_UPLOADS/$1.tar"
}
restore_preview_look() {
    # restore_preview_look <checked files>: what a restore compares with this server, for act_restore_preview: sets
    # PREVIEW_CA, and PREVIEW_WORD when the backup would be refused for it. A clash is no refusal here: it is shown.
    PREVIEW_CA=$(ca_fingerprint_label "$1/pki/ca.crt") || PREVIEW_CA=''
    restore_history "$1" || { RESTORE_WHY='the CA index in the backup cannot be read.'; return 1; }
    if [[ -n $RESTORE_UNDONE ]]; then
        PREVIEW_WORD=older_than_ca
        RESTORE_WHY='this backup is older than the CA in use here: certificates were issued or revoked after it.'
        return 1
    fi
    if ! restore_users_clash "$1" && [[ -z $RESTORE_CLASHES ]]; then PREVIEW_WORD=users_unread; return 1; fi
}
act_restore_preview() {
    # act_restore_preview <restore> <CA fingerprint, 64 hex digits>: what a restore of this upload would put back, by the
    # checks of a restore, in a temporary folder that is removed. Nothing on this server is written or taken: no journal,
    # no lock. Records: restore_preview, and clash for each profile that stops it. When it would be refused, a why record
    # with one word, and ACT_NOT_FOUND (upload_gone), ACT_UNAVAILABLE (not_set_up: not a server of this tool's setup;
    # users_unread: its users cannot be compared), ACT_CONFLICT (older_than_ca) or ACT_INVALID (other_ca: not the CA that was
    # named; bad_backup: its files do not pass).
    local file base clash unverified=no
    PREVIEW_CA='' PREVIEW_WORD='' RESTORE_CLASHES=''
    if ! file=$(restore_upload_file "$1"); then
        fail 'No upload is here with this ID.'; record why upload_gone; return "$ACT_NOT_FOUND"
    fi
    if [[ $(head -n 1 "$DARBAN_SERVER_CONF" 2>/dev/null) != '# Created by Darban OVPN server-setup.' ]]; then
        fail "This server was not set up by this tool's setup."; record why not_set_up; return "$ACT_UNAVAILABLE"
    fi
    base=${DARBAN_RESTORE_JOURNAL%/*}
    install -d -m 700 "$base" || { fail "$base cannot be made."; return 1; }
    if ! restore_drill "$file" "$2" "$base" restore_preview_look; then
        fail "This backup would not be restored: $RESTORE_WHY"
        case $PREVIEW_WORD in
            older_than_ca) record why "$PREVIEW_WORD"; return "$ACT_CONFLICT" ;;
            users_unread) record why "$PREVIEW_WORD"; return "$ACT_UNAVAILABLE" ;;
        esac
        if [[ -n $DRILL_CA && $DRILL_CA != "$2" ]]; then record why other_ca; else record why bad_backup; fi
        return "$ACT_INVALID"
    fi
    if [[ $RESTORE_HISTORY == unknown ]]; then unverified=yes; fi
    record restore_preview "$(restore_epoch "$DRILL_CREATED")" "$DRILL_VERSION" "$PREVIEW_CA" "$DRILL_VALID" "$DRILL_USERS" "$DRILL_PERSONS" "$unverified" "${DRILL_PROGRAMS:-0}"
    for clash in $RESTORE_CLASHES; do record clash "$clash"; done
}
restore_sweep() {
    # restore_sweep: what a restore that was killed left, for darban sweep. Uploads past their time, as internal/api/uploads.go
    # counts it. Then the folders of a drill or of a restore that nobody finishes, which hold a CA key in the clear: a drill's
    # after an hour; the stage of a restore after a day, since it may wait that long for an answer on a terminal, and
    # only under the CA lock, while no restore is unfinished (its journal names its stage) and no job of one is live.
    local base=${DARBAN_RESTORE_JOURNAL%/*} jobs
    local -a stale=("$base" -maxdepth 1 -type d -name '.restore-stage.????????' -user "$(id -u)" -mmin +1440)
    if [[ -d $RESTORE_UPLOADS ]]; then
        find "$RESTORE_UPLOADS" -maxdepth 1 -type f '(' -name '*.part' -mmin +15 -o -name '*.tar' -mmin +60 ')' -delete 2>/dev/null || true
    fi
    [[ -d $base ]] || return 0
    find "$base" -maxdepth 1 -type d -name '.drill.????????' -user "$(id -u)" -mmin +60 -exec rm -rf -- {} + 2>/dev/null || true
    [[ -n $(find "${stale[@]}" -print -quit 2>/dev/null) ]] || return 0
    events_lock || return 0
    if [[ ! -e $DARBAN_RESTORE_JOURNAL ]] && jobs=$(job_core list 2>/dev/null) \
        && ! awk -F '\t' '$2 ~ /^restore\./ && ($3 == "queued" || $3 == "running") {live=1} END {exit !live}' <<<"$jobs"; then
        find "${stale[@]}" -exec rm -rf -- {} + 2>/dev/null || true
    fi
    ca_unlock
}
restore_check_command() {
    # restore_check_command <opened tar> <fingerprint> <profile>: darban restore --check. 0: the backup would restore;
    # 1: it would not; 2: wrong usage. Nothing on this server is written or taken: no journal, no lock.
    local file=$1 base
    restore_anchor "$2" "$3" no || return $?
    base=${DARBAN_RESTORE_JOURNAL%/*}
    install -d -m 700 "$base" || { fail "$base cannot be made."; return 1; }
    # A drill that was killed leaves its folder, with the CA key in the clear, and nothing else removes it. One of root's
    # own, more than an hour old, so that a drill running at the same time is not touched.
    find "$base" -maxdepth 1 -type d -name '.drill.????????' -user "$(id -u)" -mmin +60 -exec rm -rf -- {} + 2>/dev/null || true
    if ! restore_drill "$file" "$RESTORE_ANCHOR" "$base"; then
        fail "This backup would not restore: $RESTORE_WHY"
        info 'Nothing on this server was changed.'
        return 1
    fi
    ok "This backup would restore."
    kv Backup "${DRILL_CREATED:-unknown time}"
    kv Server "${DRILL_HOST:-unknown}"
    kv Version "${DRILL_VERSION:-unknown}"
    kv 'CA fingerprint' "$DRILL_CA"
    kv Clients "$DRILL_VALID valid $S_SEP $DRILL_REVOKED revoked"
    kv Programs "${DRILL_PROGRAMS:-0}"
    info 'Checked: every file of the archive and its checksum; the CA key belongs to its CA; the server certificate is of that CA and matches its key; the CA index is whole and names no certificate twice; the CRL is signed by the CA; server.conf holds only lines a restore writes; no profile is held by two users.'
    if [[ -n $RESTORE_ANCHOR ]]; then info 'The CA is the one you named.'; else info 'No CA was named, so the CA was not compared with one from outside the backup: add --ca-fingerprint or --ca-from.'; fi
    if [[ -n $DRILL_CRL ]]; then info "$DRILL_CRL"; fi
    info 'Not looked at here: whether this server knows clients issued after the backup, or has users that clash. A restore checks both.'
    info 'Nothing on this server was changed.'
}
restore_refuse() {
    # restore_refuse <why>: a restore stops before anything changed; its staging folder, $stage of the caller, goes.
    rm -rf -- "$stage"; fail "Not restored: $1"; info 'Nothing on this server was changed.'; return 1
}
scr_restore_from() {
    # darban restore <tar> --ca-fingerprint <sha256> | --ca-from <profile.ovpn>; with --check, the drill of restore_drill
    # alone, which changes nothing and takes the anchor as an option.
    # --confirmed and --accept-unverified are a job's (darban job start restore.run, lib/darban/jobs.sh): it asks nobody,
    # so the one who started it has said yes to the restore, and to an unverified one with --accept-unverified. The
    # checks, the journal and the steps are these. Nothing else takes them.
    local file='' want='' from='' check=0 stage id facts got created host version valid revoked crl_state='' unverified=no confirmed=0 accepted=0
    local line tree history restored_host mine programs
    local -a stale=()
    while (( $# )); do
        case $1 in
            --ca-fingerprint) want=${2:-}; shift 2 || shift ;;
            --ca-from) from=${2:-}; shift 2 || shift ;;
            --check) check=1; shift ;;
            --confirmed|--accept-unverified)
                if [[ -z ${DARBAN_JOB_ID:-} ]]; then fail "$1 is for a job: sudo darban job start restore.run"; return 2; fi
                if [[ $1 == --confirmed ]]; then confirmed=1; else accepted=1; fi
                shift ;;
            -*) fail "Unknown option: $1"; return 2 ;;
            *) file=$1; shift ;;
        esac
    done
    if [[ -z $file ]]; then
        fail 'Name the opened backup: sudo darban restore darban-pki.tar --ca-fingerprint <SHA-256>'
        info "Open it on your computer first: age -d -i darban-backup.key <backup>.tar.age > darban-pki.tar"
        return 2
    fi
    [[ -f $file && ! -L $file ]] || { fail "$file is not a file."; return 1; }
    if (( check )); then
        (( ! confirmed && ! accepted )) || { fail '--check takes no other option than --ca-fingerprint and --ca-from.'; return 2; }
        restore_check_command "$file" "$want" "$from"
        return
    fi
    job_step 1 4
    [[ ! -e $DARBAN_RESTORE_JOURNAL ]] || { fail 'A restore is unfinished. Finish it: sudo darban restore --resume, or undo it: sudo darban restore --rollback'; return 1; }
    # The CA the backup must hold comes from outside the backup: a profile on a device, or the fingerprint noted.
    restore_anchor "$want" "$from" yes || return $?
    want=$RESTORE_ANCHOR
    if [[ $(head -n 1 "$DARBAN_SERVER_CONF" 2>/dev/null) != '# Created by Darban OVPN server-setup.' ]]; then
        fail "This server was not set up by this tool's setup. Set it up first; a restore then replaces its new CA, clients and server files."
        return 1
    fi
    install -d -m 700 "${DARBAN_RESTORE_JOURNAL%/*}" || return 1
    stage=$(mktemp -d "${DARBAN_RESTORE_JOURNAL%/*}/.restore-stage.XXXXXXXX") || return 1
    mkdir -m 700 "$stage/files" || return 1
    facts=$("$DARBAN_CORE" backup check --archive "$file" --stage "$stage/files" 2>&1) || { restore_refuse "${facts##*REFUSED: }"; return 1; }
    got=$(sed -n 's/^ca_fingerprint=//p' <<<"$facts")
    created=$(sed -n 's/^created=//p' <<<"$facts"); host=$(sed -n 's/^host=//p' <<<"$facts"); version=$(sed -n 's/^version=//p' <<<"$facts")
    valid=$(sed -n 's/^valid=//p' <<<"$facts"); revoked=$(sed -n 's/^revoked=//p' <<<"$facts")
    programs=$(sed -n 's/^programs=//p' <<<"$facts")
    [[ $got == "$want" ]] || { restore_refuse 'the CA in the backup is not the CA you named. A backup of another CA, or one changed by someone, is never restored.'; return 1; }
    local files=$stage/files
    restore_preflight "$files" "$stage/server.conf" "$stage/conf.notes" || { restore_refuse "$RESTORE_WHY"; return 1; }
    crl_state=$RESTORE_CRL_STATE
    # C.16.1: on this CA, a backup that does not know a certificate issued, or a revocation made, after it is never
    # restored. Checked now, to say so before asking, and again under the lock, which decides.
    restore_history "$files" || { restore_refuse 'the CA index in the backup cannot be read.'; return 1; }
    if [[ -n $RESTORE_UNDONE ]]; then
        restore_refuse "this backup is older than the CA in use here: it does not know $(safe_text "$RESTORE_UNDONE"), issued or revoked after it. Restoring it would leave them out of this tool's control. Use a newer backup, or keep the CA in use."
        return 1
    fi
    restore_users_clash "$files" || { restore_refuse "$RESTORE_WHY"; return 1; }
    if [[ $RESTORE_HISTORY == unknown ]]; then unverified=yes; fi
    history=$RESTORE_SAME_CA:$RESTORE_HISTORY
    # What would happen, before anything does.
    say
    kv Backup "${created:-unknown time}"
    kv Server "${host:-unknown}"
    kv Version "${version:-unknown}"
    kv 'CA fingerprint' "$(ca_fingerprint_label "$files/pki/ca.crt")"
    kv Clients "$valid valid $S_SEP $revoked revoked"
    if [[ -f $files/darban/programs ]]; then
        kv Programs "${programs:-?}"
        info 'The programs of the backup replace those of this server, with the hashes of their keys and their SSH keys: each connects with the key it had then. One that got a new key, or was disabled or removed, after the backup works again as it did then. Everyone signed in through a console is signed out. Look at the programs after the restore: sudo darban programs list'
        if [[ $(access_state) == off ]]; then info 'Access for programs is off on this server, and a restore leaves it so: no program connects until you open it with sudo darban programs access local, or remote.'; fi
    else
        info 'The backup holds no programs: those of this server stay as they are.'
    fi
    if [[ -f $files/darban/identity ]]; then
        info 'The persons of the backup, who sign in through a console, replace those of this server, with the passwords and the two-step sign-in they had then. One who got a new password, or was disabled or removed, after the backup signs in again as before. Look at them after the restore: sudo darban persons list'
    fi
    restored_host=$(head -n 1 "$files/darban/domain" 2>/dev/null || true)
    if valid_domain "$restored_host"; then kv Address "$restored_host"; fi
    if [[ -n $crl_state ]]; then info "$crl_state"; fi
    if [[ -n $RESTORE_REVOKED ]]; then info "The backup has these revoked, and they stay revoked: $(safe_text "$RESTORE_REVOKED")."; fi
    while IFS= read -r line; do [[ -z $line ]] || info "${line#NOTE: }"; done <"$stage/conf.notes"
    info 'server.conf is written again from the template of this tool, with its listeners (UDP, TCP or both), network, routing, DNS, ciphers, keepalive and log detail.'
    if [[ -e $DARBAN_PKI ]]; then info "The CA, clients and server files of this server are replaced. What they are now is kept in $PKI_BACKUP_DIR for $PRE_RESTORE_KEEP_DAYS days, then deleted."; fi
    info 'OpenVPN stays off from the first change until the end, even across a reboot.'
    if valid_domain "$restored_host" && mine=$(address_elsewhere "$restored_host"); then
        warn "The backup's server address, $restored_host, is not this server, which is $mine. Profiles made with it connect to the server it came from. After the restore, set this server's address in Settings $S_CRUMB 1, then share each client again."
    fi
    mapfile -t stale < <(share_rows 2>/dev/null | awk -F '\t' '$1!="orphan" {print $3}' | sort -u)
    if (( ${#stale[@]} )); then info "Links and files kept on this server hold profiles of the CA in use now; after the restore, share those clients again: $(safe_text "${stale[*]}")."; fi
    say
    if [[ $unverified == yes ]]; then
        warn "Revocations and certificates issued after ${created:-the backup} cannot be known."
        if [[ $RESTORE_SAME_CA == yes ]]; then
            info "This server's CA is the one in the backup, but its index cannot be read, so certificates issued after the backup cannot be known; the revocations its CRL lists were checked."
        else
            info 'This server has no CA index or blocklist of the same CA, so a client revoked, or a certificate issued, after the backup cannot be known.'
        fi
        info 'Such a certificate would connect after the restore, and this tool could not list or revoke it. After the restore, revoke, and issue again, any client you are not sure of. Diagnostics warn until you acknowledge it.'
        if (( confirmed )); then
            if (( ! accepted )); then
                restore_refuse 'this restore cannot know what was revoked or issued after the backup, and the job was not told to accept that: start it again with --accept-unverified.'
                return 1
            fi
        else
            say
            say '  To restore anyway, type the server name of the backup:'
            say
            say "  $C_BOLD${host:-server}$C_RESET"
            say
            if ! ask 'Server name (Esc = cancel): ' || [[ $REPLY != "${host:-server}" ]]; then
                rm -rf -- "$stage"; cancelled; return 0
            fi
        fi
    elif (( confirmed )); then
        :
    elif ! confirm_choice "Restore the backup of ${created:-unknown time}?" 'No, keep this server as it is' 'Restore it' caution restore; then
        rm -rf -- "$stage"; cancelled; return 0
    fi
    act_restore_apply "$stage" "${created:-}" "$unverified" "$history"
}
restore_stopped() {
    # restore_stopped: the status of a restore that stopped: ACT_PARTIAL while its journal is there, so something was
    # changed and is not yet finished or undone; 1 when nothing is left of it.
    if [[ -e $DARBAN_RESTORE_JOURNAL ]]; then return "$ACT_PARTIAL"; fi
    return 1
}
act_restore_apply() {
    # act_restore_apply <staging folder> <when the backup was made> <unverified yes|no> <what this server knew of
    # its CA when asked>: the staged and checked backup becomes this server's CA, clients and server files, under the
    # CA lock and a journal that a stop half way is finished or undone from. Record: restored <when>. 1: nothing on
    # this server was changed, or what changed was undone. ACT_PARTIAL: it stopped half way and left its journal, or it
    # is done but its cleanup or its NAT rules are not.
    # ACT_CONFLICT: a change of settings waits for its confirmation, and nothing was changed.
    local stage=$1 created=$2 unverified=$3 history=$4 files=$1/files id tree
    # The lock refuses while a journal is there: another restore may have started while the question was open.
    ca_lock || { rm -rf -- "$stage"; info 'Nothing on this server was changed.'; return 1; }
    # A change of settings that waits for its confirmation would put its own server.conf back over the restored one.
    if ! change_held; then ca_unlock; rm -rf -- "$stage"; info 'Nothing on this server was changed.'; return "$ACT_CONFLICT"; fi
    DARBAN_RESTORE_OWNER=1
    restore_point locked
    # Under the lock, again: another session may have revoked or issued while the question was open.
    if ! restore_history "$files" || [[ -n $RESTORE_UNDONE ]]; then
        ca_unlock
        restore_refuse "this server changed while the question was open: the backup does not know ${RESTORE_UNDONE:-the CA index of this server}."
        return 1
    fi
    # The users too, as they are now: another session may have given a user a profile while the question was open.
    if ! restore_users_clash "$files"; then ca_unlock; restore_refuse "$RESTORE_WHY"; return 1; fi
    if [[ $RESTORE_SAME_CA:$RESTORE_HISTORY != "$history" ]]; then ca_unlock; restore_refuse 'what this server knows of its CA changed while the question was open. Run the restore again.'; return 1; fi
    if [[ -e $DARBAN_PKI.pre-restore || -e $DARBAN_SERVER_DIR.pre-restore ]]; then
        ca_unlock; rm -rf -- "$stage"; fail "An earlier restore left $DARBAN_PKI.pre-restore or $DARBAN_SERVER_DIR.pre-restore. Move it away first."; return 1
    fi
    # The user the new server.conf names is there before it is, and stays if the restore is undone.
    if grep -qx "user $DARBAN_OPENVPN_NAME" "$stage/server.conf" && ! darban_openvpn_account_make; then
        ca_unlock; rm -rf -- "$stage"; fail 'Not restored: the user of OpenVPN could not be made.'; info 'Nothing on this server was changed.'; return 1
    fi
    id=$(date -u +%Y%m%d%H%M%S)$RANDOM
    if ! restore_stage_trees "$files" "$id" "$stage/server.conf"; then
        rm -rf -- "$stage" "$DARBAN_PKI.restore-$id" "$DARBAN_SERVER_DIR.restore-$id"
        ca_unlock
        fail "Not restored: ${RESTORE_WHY:-the new folders could not be made}."; info 'Nothing on this server was changed.'; return 1
    fi
    job_step 2 4
    critical_begin
    journal_write "id=$id" "created=${created:-unknown}" "stage=$stage" "unverified=$unverified" \
        "unit_enabled=$([[ $(systemctl is-enabled "$DARBAN_UNIT" 2>/dev/null) == enabled ]] && echo yes || echo no)" \
        "unit_active=$(systemctl is-active --quiet "$DARBAN_UNIT" 2>/dev/null && echo yes || echo no)" state=staged || { critical_end; restore_stopped; return; }
    # From here on, no boot starts OpenVPN until the restore is done or undone; no rename is made before that is so.
    if ! restore_openvpn_off; then
        critical_end
        urgent "Not restored: $RESTORE_WHY. No folder was moved."
        act_restore_rollback || true
        restore_stopped
        return
    fi
    journal_write state=swapping || { critical_end; restore_stopped; return; }
    for tree in pki server; do
        restore_swap_tree "$tree" "$id" || { critical_end; urgent "The restore stopped: $RESTORE_WHY"; return "$ACT_PARTIAL"; }
    done
    job_step 3 4
    if ! restore_commit; then
        urgent "The restore did not finish: $RESTORE_WHY. Undoing it:"
        critical_end
        act_restore_rollback || true
        restore_stopped
        return
    fi
    job_step 4 4
    if ! restore_cleanup; then
        critical_end
        ca_unlock
        warn "Restored the backup of ${created:-unknown time}, and OpenVPN runs with the restored CA, but the cleanup is unfinished: $RESTORE_WHY. To finish it: sudo darban restore --resume"
        return "$ACT_PARTIAL"
    fi
    critical_end
    restore_users_follow
    ca_unlock
    record restored "${created:-unknown}"
    ok "Restored the backup of ${created:-unknown time}. OpenVPN runs with the restored CA."
    local rc=0
    restore_done_message || rc=$ACT_PARTIAL
    if [[ $unverified == yes ]]; then warn 'Revoke, and issue again, any client you are not sure of, then: sudo darban restore --acknowledge'; fi
    return "$rc"
}
scr_restore() {
    # darban restore ...: the one command of a restore; it has no menu item, since it needs the opened backup.
    case ${1:-} in
        --resume) act_restore_resume ;;
        --rollback) act_restore_rollback ;;
        --acknowledge) act_restore_acknowledge ;;
        *) scr_restore_from "$@" ;;
    esac
}
