#!/usr/bin/env bash
# Easy-RSA, the CRL and revoking a client.
# A part of bin/darban, which sources it after lib/darban/paths.sh and lib/darban/config.sh.

run_easyrsa() {
    # Easy-RSA's own notices (e.g. "now run gen-crl") contradict the automated flow and bury the
    # result, so its output is kept out of sight and shown only when it fails.
    local log rc=0
    log=$(mktemp "${TMPDIR:-/tmp}/darban-easyrsa.XXXXXXXX") || return 1
    darban_tmp_register "$log"
    env EASYRSA_PKI="$DARBAN_PKI" EASYRSA_BATCH=1 "$DARBAN_EASYRSA" "$@" </dev/null >"$log" 2>&1 || rc=$?
    if (( rc != 0 )); then
        fail "Easy-RSA '$1' failed (status $rc). Its output:"
        sed 's/^/    /' "$log" >&2 || true
    fi
    rm -f -- "$log"
    return "$rc"
}
disconnect_revoked() {
    # disconnect_revoked <name>: ends the open session of a revoked client; when only a restart of OpenVPN can,
    # asks for one.
    local name=$1 rc=0
    act_session_end "$name" || rc=$?
    if (( rc == ACT_PARTIAL )); then restart_for_revoked "$name"; fi
}
act_session_end() {
    # act_session_end <name>: ends the open session of a revoked client, and only that one. 0: ended, none open, or
    # nothing to end; ACT_PARTIAL: one may still be open, and only a restart of OpenVPN ends it now.
    local name=$1 rc=0
    # One restart already ended every session, including those of the other names being repaired.
    if (( SESSIONS_RESTARTED )); then return 0; fi
    if ! valid_existing_name "$name"; then info "Cannot address $(safe_text "$name") through the management interface."; return 0; fi
    if ! systemctl is-active --quiet "$DARBAN_UNIT"; then warn "OpenVPN service is not active; review its status (Maintenance $S_CRUMB 1)."; return 0; fi
    info "Disconnecting any active session of $name${S_ELL}"
    engine_end_session "$name" || rc=$?
    case $rc in
        0) ok "Active session of $name disconnected (other users were not affected)."; audit "session disconnected: $name"; return 0 ;;
        3) ok "$name has no active VPN session."; return 0 ;;
        1) warn 'The management interface did not confirm the disconnect.' ;;
        *) info "Single-client disconnect is unavailable. To enable it, add this to server.conf: management /run/openvpn-server/darban.sock unix" ;;
    esac
    return "$ACT_PARTIAL"
}
restart_for_revoked() {
    # restart_for_revoked <name>: a session of a revoked client may still be open; asks whether to restart OpenVPN,
    # which ends every session.
    local name=$1
    say
    info "$name cannot start new connections. A session already open may last until it renegotiates (up to 1 hour)."
    if confirm_choice 'Restart OpenVPN now to end it? This drops ALL connected VPN users for a few seconds.' 'No, do not restart' 'Restart OpenVPN' caution; then
        info "Restarting OpenVPN${S_ELL}"
        if systemctl restart "$DARBAN_UNIT" && systemctl is-active --quiet "$DARBAN_UNIT"; then
            ok 'OpenVPN restarted.'
            SESSIONS_RESTARTED=1
            audit "OpenVPN restarted to drop revoked client: $name"
        else
            urgent 'OpenVPN restart FAILED. The CRL is published; check: journalctl -u openvpn-server@server'
        fi
    else
        info 'Not restarted.'
    fi
}
generate_and_publish_crl() {
    # generate_and_publish_crl [serial that must be listed]. On failure the previous CRL stays active.
    local must_list=${1:-}
    info "Generating and verifying a new CRL${S_ELL}"
    run_easyrsa gen-crl || { urgent 'CRL generation failed; the previous CRL stays active.'; return 1; }
    darban_verify_crl "$DARBAN_PKI/crl.pem" || { urgent 'The new CRL is invalid or incomplete; it was not published.'; return 1; }
    if [[ -n $must_list ]] && ! darban_crl_has_serial "$DARBAN_PKI/crl.pem" "$must_list"; then
        urgent 'The new CRL omits this client; it was not published.'; return 1
    fi
    darban_publish_crl "$DARBAN_PKI/crl.pem" || { urgent 'The CRL was not published; the previous CRL stays active.'; return 1; }
    ok 'New CRL published to OpenVPN and verified.'
    backup_auto 'CRL published'
}
revoke_in_ca() {
    # revoke_in_ca <name> <serial>: marks the certificate revoked in the CA, and asks its index whether it is. 1: it is not.
    # OpenVPN still accepts it until a CRL that lists it is published, which is the caller's.
    local name=$1 client_serial=$2
    info "Revoking the certificate${S_ELL}"
    run_easyrsa revoke "$name" || { fail 'Easy-RSA revoke failed. Review the CA index before any retry.'; return 1; }
    [[ $(index_state_of_serial "$client_serial") == R ]] || {
        urgent 'The CA index did not mark the certificate revoked. Manual investigation required.'; return 1;
    }
    ok 'Marked revoked in the CA index.'
    audit "client revoked in the CA: $name (serial $client_serial)"
}
revoke_and_publish() {
    # revoke_and_publish <name> <serial>: 1 when the CA did not revoke it; ACT_PARTIAL when the CA did, but no CRL that
    # lists it was published, so OpenVPN can still accept it (B4-05): never "not revoked".
    local name=$1 client_serial=$2
    revoke_in_ca "$name" "$client_serial" || return 1
    # Its profile stays listed, as revoked: before the CRL, whose backup then holds the user as the CA has it. When it
    # cannot be written now, the five-minute check, the menu when it opens, and the repair below do it.
    { users_core profile-revoke --profile "$name" || users_migrate; } >/dev/null 2>&1 || true
    generate_and_publish_crl "$client_serial" || {
        urgent "$name is revoked in the CA, but OpenVPN can still accept it. Do NOT assume it is blocked."
        info "After fixing the cause, finish this revocation: Maintenance $S_CRUMB 2, or: sudo darban repair-crl"
        audit "CRL not published after revoking: $name"
        return "$ACT_PARTIAL"
    }
}
revoke_all_and_publish() {
    # revoke_all_and_publish <0|1> [<name> <serial>]...: revokes the certificates one after another in the CA, then publishes
    # one CRL that lists them all, instead of one for each. With 1 it publishes one also when it revokes none, for those
    # revoked before that the published CRL does not list. A stop in between leaves what one revocation that stops does: the CA
    # and the CRL show what is missing, Diagnostics say it, and the repair, or the same command again, publishes it. After
    # REVOKE_SECONDS it publishes what it has and leaves the rest. Sets REVOKED_NOW to the names revoked, and
    # REVOKE_UNPUBLISHED to 1 when the CRL was not published. 1: nothing was revoked and nothing published; ACT_PARTIAL:
    # some are not revoked, or the CRL was not published.
    local publish=$1 until=$((SECONDS + REVOKE_SECONDS)) failed=0 last='' name
    shift
    REVOKED_NOW=() REVOKE_UNPUBLISHED=0
    while (( $# )); do
        if (( ${#REVOKED_NOW[@]} )) && { (( SECONDS >= until )) || darban_failpoint revoke_time; }; then
            warn "It takes too long to revoke all of them at once: $(( $# / 2 )) are left. The CRL is published for the others now."
            failed=1
            break
        fi
        if ! revoke_in_ca "$1" "$2"; then
            failed=1
            # Easy-RSA may fail after it changed the index: then the certificate is revoked, and the CRL must list it.
            if [[ $(index_state_of_serial "$2") == R ]]; then REVOKED_NOW+=("$1") last=$2; fi
            break
        fi
        REVOKED_NOW+=("$1") last=$2
        shift 2
    done
    if (( ${#REVOKED_NOW[@]} == 0 && ! publish )); then return "$failed"; fi
    # As after one revocation: the profiles are recorded as revoked before the CRL, whose backup then has them so.
    if (( ${#REVOKED_NOW[@]} )); then
        users_migrate >/dev/null 2>&1 || for name in "${REVOKED_NOW[@]}"; do
            users_core profile-revoke --profile "$name" >/dev/null 2>&1 || true
        done
    fi
    if ! generate_and_publish_crl "$last"; then
        REVOKE_UNPUBLISHED=1
        urgent 'Certificates are revoked in the CA, but OpenVPN can still accept them. Do NOT assume they are blocked.'
        audit "CRL not published after revoking: ${REVOKED_NOW[*]:-certificates revoked before}"
        return "$ACT_PARTIAL"
    fi
    if (( failed )); then return "$ACT_PARTIAL"; fi
}
scr_repair_crl() {
    # Maintenance 2 and darban repair-crl: the repair, then for each revoked client a session of which may still be
    # open, the question of restarting OpenVPN.
    local data rc=0 line
    local -a lines=()
    capture_records data act_repair_crl || rc=$?
    if (( rc != 0 && rc != ACT_PARTIAL )); then return "$rc"; fi
    [[ $data != repair$'\t'none* ]] || return 0
    # Read into an array first: the prompts in disconnect_revoked must read the terminal, not this list.
    mapfile -t lines <<<"$data"
    for line in "${lines[@]}"; do
        if [[ $line == target$'\t'* ]]; then disconnect_revoked "${line#target$'\t'}"; fi
    done
    say
    if (( rc == ACT_PARTIAL )); then
        fail 'Some links or files could not be deleted; see above. Run the repair again: Maintenance '"$S_CRUMB"' 2, or: sudo darban repair-crl'
        return 1
    fi
    if [[ $data == repair$'\t'crl* ]]; then ok 'The CRL is repaired.'; else ok 'The unfinished revocation is complete.'; fi
}
users_repair() {
    # users_repair: the users as the CA has them, under the CA lock, and what changed. A store not made yet is the menu's.
    [[ -d $USERS_DIR ]] || return 0
    if users_migrate; then users_followed_say; else warn 'The users could not be compared with the CA: see sudo darban status. None of them was changed.'; fi
}
act_repair_crl() {
    # act_repair_crl: finishes whatever an interrupted revocation left: the index and published files show what is
    # missing, so there is no separate state to get out of step with them. The users are made what the CA says too. Records: repair none|crl|revocation,
    # then target <name> for each revoked client whose session this did not end yet. ACT_PARTIAL: some links or
    # files could not be deleted; 1: nothing was repaired.
    local pending leftovers rows name publish=0 rc=0 cleanup=0
    local -a targets=()
    darban_crl_configured || { warn "server.conf lacks a single 'crl-verify $DARBAN_CRL'; OpenVPN would ignore a CRL. Fix the server first."; return 1; }
    ca_lock || return 1
    pending=$(revocation_pending_names) || { fail 'Could not read the CA index.'; return 1; }
    rows=$(share_rows) || { fail 'Could not read the links and files on the server.'; return 1; }
    leftovers=$(share_names revoked "$rows")
    if ! darban_verify_crl "$DARBAN_CRL"; then publish=1; fi
    if [[ -n $pending ]]; then publish=1; fi
    if (( ! publish )) && [[ -z $leftovers ]]; then
        # A link record without its profile holds no secret; it goes without a word.
        finish_revoked_shares || true
        users_repair
        record repair none
        ok 'The CRL is healthy and no revocation is unfinished. Nothing to repair.'
        return 0
    fi
    if (( publish )); then
        critical_begin
        generate_and_publish_crl || rc=$?
        critical_end
        if (( rc != 0 )); then
            fail 'Repair failed; see the reason above. Nothing else was changed.'
            audit 'CRL repair failed'
            return 1
        fi
        audit 'CRL repaired and republished'
    fi
    # By certificate, not by name: a link or file of a name issued again belongs to the new certificate and stays.
    finish_revoked_shares || cleanup=1
    users_repair
    ca_unlock
    if (( publish )); then record repair crl; else record repair revocation; fi
    # A name with a valid certificate again is left alone: its session belongs to the new certificate.
    mapfile -t targets < <(printf '%s\n' "$pending" "$leftovers" | awk 'NF' | sort -u)
    for name in "${targets[@]}"; do
        if [[ $(client_index_status "$name") == V ]] && ! grep -qFx -- "$name" <<<"$pending"; then continue; fi
        record target "$name"
    done
    if (( cleanup )); then
        audit 'revocation cleanup unfinished after repair'
        return "$ACT_PARTIAL"
    fi
}
