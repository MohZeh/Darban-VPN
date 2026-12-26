#!/usr/bin/env bash
# Validation, the action runner and dates.
# A part of bin/darban, which sources it after lib/darban/paths.sh and lib/darban/config.sh.

# ---------- validation ----------
# A name of digits only could be confused with a number in a list.
valid_name() { [[ $1 =~ ^[A-Za-z0-9][A-Za-z0-9_-]{0,63}$ && $1 != server && ! $1 =~ ^[0-9]+$ ]]; }
# Names of certificates that already exist: wider than valid_name (new clients stay strict), yet still
# safe as a file name and as one word of an Easy-RSA argument or a management-interface command.
# config_valid <setting> <value>: the value is allowed by the one schema of the settings (darban-core config check,
# internal/settings), which the machine interface reads too, so the menu and the interface refuse the same values.
# An empty value is never one a person typed: it is refused here, whatever the schema says of an empty setting.
config_valid() { [[ -n $2 ]] && "$DARBAN_CORE" config check --key "$1" --value "$2" >/dev/null 2>&1; }
valid_link_port() { config_valid link_port "$1"; }
valid_client_days() { config_valid client_days "$1"; }
# A link holds a private key and stays in chat histories, so it lasts three days at most.
valid_link_hours() { config_valid link_hours "$1"; }
link_hours() { printf '%s' "${LINK_HOURS:-24}"; }
hours_label() { if (( $1 == 1 )); then printf '1 hour'; else printf '%s hours' "$1"; fi; }
valid_user_ending_days() { config_valid user_ending_days "$1"; }
user_ending_days() { printf '%s' "${USER_ENDING_DAYS:-3}"; }
valid_user_volume_percent() { config_valid user_volume_percent "$1"; }
user_volume_percent() { printf '%s' "${USER_VOLUME_PERCENT:-90}"; }
valid_renew_remaining() { config_valid renew_remaining "$1"; }
renew_remaining() { printf '%s' "${RENEW_REMAINING:-fresh}"; }
renew_remaining_label() { if [[ $1 == add ]]; then printf 'adds what is left'; else printf 'starts fresh'; fi; }
days_label() { if (( $1 == 1 )); then printf '1 day'; else printf '%s days' "$1"; fi; }
valid_existing_name() { [[ $1 =~ ^[A-Za-z0-9][A-Za-z0-9._@+-]{0,127}$ && $1 != server ]]; }

# ---------- action runner ----------
# Interrupts are ignored while CA/CRL or server.conf changes are half-applied; children inherit this.
# Nested sections are counted, so an inner one cannot let Ctrl+C in before the outer one is done.
critical_begin() { CRITICAL_DEPTH=$((CRITICAL_DEPTH + 1)); trap '' INT TERM HUP; }
critical_end() {
    if (( CRITICAL_DEPTH > 0 )); then CRITICAL_DEPTH=$((CRITICAL_DEPTH - 1)); fi
    if (( CRITICAL_DEPTH == 0 )); then trap 'exit 130' INT TERM HUP; fi
}
record() {
    # record <kind> [field]...: one result of an act_ function, on fd 3, in the form darban-core writes its records
    # (internal/records): tab-separated, on one line. An empty field is written "-", since a field is never empty; a
    # tab or a line break in one is refused. darban-core json turns them into JSON. docs/design/actions-and-screens.md.
    local field line=$1
    shift
    for field in "$@"; do
        if [[ $field == *$'\t'* || $field == *$'\n'* ]]; then darban_error "A $line record cannot hold a tab or a line break."; return 1; fi
        line+=$'\t'${field:--}
    done
    printf '%s\n' "$line" >&3
}
capture_records() {
    # capture_records <variable> <act_ function> [argument]...: runs the action in this shell, its records into the
    # variable, one a line, what it sets still set and its messages on the terminal. Returns what the action returned;
    # inside it, as in any function whose status is tested, errexit does not stop at a failure.
    local act_var=$1 act_file act_rc=0
    shift
    act_file=$(mktemp) || return 1
    darban_tmp_register "$act_file"
    "$@" 3>"$act_file" || act_rc=$?
    printf -v "$act_var" '%s' "$(<"$act_file")"
    rm -f -- "$act_file"
    return "$act_rc"
}
darban_failpoint() {
    # For the tests only: DARBAN_TEST_FAIL=<step> makes that step fail once, as a full disk or a refused rule would.
    # Several steps can be named, separated by commas: each one fails once.
    local list=",${DARBAN_TEST_FAIL:-},"
    [[ $list == *",$1,"* ]] || return 1
    list=${list/,$1,/,}
    list=${list#,}
    list=${list%,}
    if [[ -n $list ]]; then DARBAN_TEST_FAIL=$list; else unset DARBAN_TEST_FAIL; fi
    return 0
}
ca_lock() {
    # Held only while something changes, never while waiting for an answer, so a person thinking does not
    # hold up the daily CRL renewal. Whatever was checked before asking must be checked again after this. The settings
    # are: the file is read again here, with this process's own changes kept on top (config_reread).
    # The lock is refused too when the tool was updated, or put back, since this process started: its files are the
    # ones it sourced, and an open menu must not run old code on a server the new version has changed (N30-08).
    # An update job (lib/darban/jobs.sh) replaces the files of its own process. It takes no lock after that: how it ended
    # is written by darban-core, so this check cannot refuse it (docs/design/jobs.md).
    if (( CA_LOCKED )); then return 0; fi
    darban_lock || return 1
    if darban_generation_stale "$SBIN_DIR/darban" "${DARBAN_GEN-}"; then
        flock -u 9 2>/dev/null || true
        exec 9>&-
        fail 'Darban was updated. Quit and run it again.'
        return 1
    fi
    CA_LOCKED=1
    config_reread
}
ca_unlock() {
    if (( CA_LOCKED )); then flock -u 9 2>/dev/null || true; exec 9>&-; CA_LOCKED=0; fi
}
run_action() {
    # errexit is ignored inside any function called from if/||/&&, so each action runs in its
    # own subshell with errexit really on, temp-file cleanup and Ctrl+C = cancel. The status lands in ACTION_RC.
    local rc=0
    set +e
    ACTION_RUNNING=1
    (
        set -e
        trap 'ui_restore; darban_tmp_cleanup' EXIT
        # The records of the actions go nowhere unless a screen asks for them.
        exec 3>/dev/null
        critical_end
        "$@"
    )
    rc=$?
    set -e
    # An act_ function that did not finish stops its screen with its own code; the menu and the commands report it
    # as 1, as before there were act_ functions, after the message the action printed. The commands of darban user and
    # darban profile (lib/darban/cli.sh) read what it was in ACTION_RAW_RC.
    ACTION_RAW_RC=$rc
    if (( rc >= ACT_INVALID && rc <= ACT_REFERENCE )); then rc=1; fi
    ACTION_RUNNING=0
    DARBAN_INT=0
    ACTION_RC=$rc
    # A setting the action saved lives only in the file: read it again, so the menu shows it and the next
    # action uses it.
    load_config
    case $rc in
        0|1|"$RC_NO_PAUSE") ;;
        130) say; info 'Cancelled.' ;;
        # The reader went away, as "darban status | head" does: the output stops there, like any command's, and
        # the status says so (141, SIGPIPE) instead of a pass or a fail it could not finish.
        141) ;;
        "$RC_IDLE"|"$RC_QUIT") exit 0 ;;
        *) warn "Operation aborted unexpectedly (status $rc); see messages above." ;;
    esac
}
menu_action() {
    # menu_action <title> <function>: clean screen, run, then let the user read the result.
    local title=$1
    shift
    clear_screen
    section "$title"
    run_action "$@"
    if (( ACTION_RC != RC_NO_PAUSE )); then say; pause; fi
}

# ---------- dates ----------
cert_end_epoch() { darban_cert_facts "$1" && printf '%s\n' "$DCF_NOT_AFTER"; }
days_until() { printf '%d\n' $(( ($1 - $(date -u +%s)) / 86400 )); }
describe_expiry() {
    # "2029-02-05 (820 days)" / "2026-10-01 (EXPIRED)"
    local epoch=$1 days
    days=$(days_until "$epoch")
    if (( epoch <= $(date -u +%s) )); then
        printf '%s (%sEXPIRED%s)\n' "$(date -u -d "@$epoch" +%Y-%m-%d)" "$C_RED" "$C_RESET"
    elif (( days <= EXPIRY_WARN_DAYS )); then
        printf '%s (%s%d days%s)\n' "$(date -u -d "@$epoch" +%Y-%m-%d)" "$C_YELLOW" "$days" "$C_RESET"
    else
        printf '%s (%d days)\n' "$(date -u -d "@$epoch" +%Y-%m-%d)" "$days"
    fi
}
