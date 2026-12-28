#!/usr/bin/env bash
# darban persons: root's own commands on the identity directory, over SSH. The directory and its rules are the
# core's (darban-core persons, internal/identity); this asks root, and hands a password to the core on standard input,
# never on a command line.

persons_usage() {
    cat <<'EOF'
Usage: darban persons COMMAND
  list                      the persons who manage the server, with their IDs and roles
  add-owner                 add an owner, with a password you type
  add-owner --setup-code    add an owner, with a one-time code for the first sign-in instead of a password
  reset-password ID         give a person a new password; their sessions end
  reset-2fa ID              remove a person's two-step sign-in (TOTP); their sessions end
EOF
}
persons_core() {
    # persons_core <command> [options]: darban-core persons on the identity directory, its records on standard
    # output. What it refuses is said as it says it, and the call fails. It fails too when a change is saved and what comes
    # after it went wrong, and says that; its records are then printed all the same.
    local out rc=0 said
    out=$("$DARBAN_CORE" persons "$@" --file "$IDENTITY_FILE" 2>&1) || rc=$?
    case $rc in
        0) printf '%s\n' "$out" ;;
        3) fail "The identity directory $IDENTITY_FILE cannot be read, so nothing was changed. Look at it by hand, or restore it from a backup. ${out#ERROR: }" ;;
        4)
            out=${out#REFUSED: }
            case $out in
                not_found*) fail 'No person has this ID. sudo darban persons list shows them.' ;;
                unavailable:*) restore_change_refused ;;
                weak_password:*) fail "This password is refused: ${out#weak_password: }. Nothing was changed." ;;
                invalid:*) fail "${out#invalid: }. Nothing was changed." ;;
                *) fail "$out" ;;
            esac ;;
        *)
            said=$(grep -m1 '^ERROR: ' <<<"$out") || said=$out
            said=${said#ERROR: }
            if [[ $said == 'the change is saved'* ]]; then
                awk -F '\t' '$1 == "person" || $1 == "setup"' <<<"$out"
                said="T${said#t}. Look at it: sudo darban persons list"
            fi
            fail "$said" ;;
    esac
    return "$rc"
}
persons_ask() {
    # persons_ask <prompt> [hidden]: REPLY as it was typed. 1: cancelled. The end of a pipe is an empty answer, as before.
    if ! ask_line "$@" && (( UI_TTY )); then cancelled; return 1; fi
}
persons_read_password() {
    # persons_read_password <variable>: a password typed twice, never shown.
    local first second
    persons_ask 'Password (at least 10 characters, not shown; Esc = cancel): ' hidden || return 1
    first=$REPLY
    persons_ask 'The same password again: ' hidden || return 1
    second=$REPLY
    REPLY=''
    if [[ $first != "$second" ]]; then fail 'The two passwords differ. Nothing was changed.'; return 1; fi
    printf -v "$1" '%s' "$first"
}
persons_id_ok() {
    if [[ ${1:-} =~ ^[0-9a-f]{32}$ ]]; then return 0; fi
    fail 'Give the ID of the person, as sudo darban persons list shows it.'
    return 1
}
persons_command() {
    # persons_command <command> [options]: darban persons.
    local sub=${1:-} out name password id code expires role state rc=0
    if (( $# )); then shift; fi
    # The list goes on while a restore is unfinished. A change is refused, as over the machine interface.
    if [[ $sub == add-owner || $sub == reset-password || $sub == reset-2fa ]] && restore_replaces_stores; then
        restore_change_refused
        return 1
    fi
    case $sub:$# in
        list:0)
            out=$(persons_core list) || return 1
            if [[ -z $out ]]; then
                say 'No person yet. Add the first owner: sudo darban persons add-owner'
                return 0
            fi
            printf '%-32s  %-8s  %-8s  %s\n' ID ROLE STATE NAME
            while IFS=$'\t' read -r _ id role state name; do
                printf '%-32s  %-8s  %-8s  %s\n' "$id" "$role" "$state" "$name"
            done <<<"$out" ;;
        add-owner:0|add-owner:1)
            if (( $# )) && [[ $1 != --setup-code ]]; then persons_usage >&2; return 1; fi
            persons_ask 'Name of the owner, shown wherever the persons are listed (Esc = cancel): ' || return 1
            name=$REPLY
            if (( $# )); then
                out=$(persons_core add-owner --server-id "$SERVER_ID_FILE" --name "$name" --setup-code) || rc=1
                id=$(awk -F '\t' '$1 == "person" {print $2}' <<<"$out")
                # Added all the same when it has an ID: the code is shown, or it would be lost.
                [[ -n $id ]] || return 1
                code=$(awk -F '\t' '$1 == "setup" {print $2}' <<<"$out")
                expires=$(awk -F '\t' '$1 == "setup" {print $3}' <<<"$out")
                ok "Owner \"$name\" added, with the ID $id, and no password yet."
                say "One-time code for the first sign-in: $code"
                say "The program they sign in with asks for it, and then for a new password. The code works once, until $(date -d "@$expires" '+%Y-%m-%d %H:%M %Z')."
                info 'The code is shown only now: the server keeps its SHA-256, not the code.'
            else
                persons_read_password password || return 1
                out=$(printf '%s\n' "$password" | persons_core add-owner --server-id "$SERVER_ID_FILE" --name "$name" --password-stdin) || rc=1
                id=$(awk -F '\t' '$1 == "person" {print $2}' <<<"$out")
                [[ -n $id ]] || return 1
                ok "Owner \"$name\" added, with the ID $id. They sign in with this password."
            fi
            return "$rc" ;;
        reset-password:1)
            id=$1
            persons_id_ok "$id" || return 1
            persons_read_password password || return 1
            printf '%s\n' "$password" | persons_core reset-password --id "$id" --password-stdin >/dev/null || return 1
            ok "The password of $id is changed, and their sessions ended." ;;
        reset-2fa:1)
            id=$1
            persons_id_ok "$id" || return 1
            persons_core reset-2fa --id "$id" >/dev/null || return 1
            ok "Two-step sign-in (TOTP) of $id is removed, and their sessions ended. They can set it up again once they sign in." ;;
        *)
            persons_usage >&2
            return 1 ;;
    esac
}
