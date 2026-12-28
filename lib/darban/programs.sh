#!/usr/bin/env bash
# The programs that use the machine interface (#134, docs/design/program-access.md), for root on the server: darban
# programs list, show, add, set-access, new-key, disable, enable, remove and the SSH keys, and the Programs screen. Each
# is an act_ function over darban-core programs, which decides everything about a program: these only read what it
# printed, write it as records and say it.
# The key of a program is shown once and goes nowhere else. It is never a record on fd 3, which capture_records keeps in a
# temporary file, nor in an audit line, a message of a log, a journal or a file: darban-core prints it into a command
# substitution, a pipe, and it stays in PROGRAM_KEY in memory. The act_ that makes one prints it on the terminal, with
# where to put it, unless PROGRAM_KEY_SHOW is 0: then darban programs --json hands it to darban-core cli result through
# a pipe (cli_report). No request of the machine interface reaches any of this: root's only, on the server.
# A part of bin/darban, which sources it after lib/darban/paths.sh and lib/darban/config.sh.

programs_file() { printf '%s/programs.json\n' "${IDENTITY_FILE%/*}"; }
programs_core() { "$DARBAN_CORE" programs "$@" --identity "$IDENTITY_FILE" --keys "$(access_keys_file)"; }
programs_lines() {
    # programs_lines <output of darban-core> <kind>: the lines of that kind, without the kind, one a line. Read through a
    # pipe, never a file, since the output may hold a key.
    local line
    while IFS= read -r line; do
        if [[ $line == "$2"$'\t'* ]]; then printf '%s\n' "${line#*$'\t'}"; fi
    done < <(printf '%s\n' "$1")
}
programs_said() {
    # programs_said <output of darban-core> <its status>: why it refused or failed, in a sentence; the act_ status for it.
    # ACT_NOT_FOUND: no such program, or no such SSH key; ACT_INVALID: a refusal of the rules; ACT_UNAVAILABLE: a restore is
    # unfinished, with a record why; 1: the store could not be read or written.
    local said
    said=$(printf '%s\n' "$1" | grep -m1 -E '^(REFUSED|ERROR): ') || said=${1%%$'\n'*}
    case $said in
        'REFUSED: not_found'*) warn 'No such program, or no such SSH key: it may have been removed. sudo darban programs list shows them.'; return "$ACT_NOT_FOUND" ;;
        'REFUSED: invalid: '*) warn "Not changed: $(safe_text "${said#REFUSED: invalid: }")."; return "$ACT_INVALID" ;;
        'REFUSED: unavailable: '*) restore_change_refused; record why restore_unfinished; return "$ACT_UNAVAILABLE" ;;
        'REFUSED: '*) warn "Not changed: $(safe_text "${said#REFUSED: }")."; return "$ACT_INVALID" ;;
        'ERROR: damaged: '*) fail "The programs cannot be read, and are left as they were: $(safe_text "${said#ERROR: damaged: }")"; return 1 ;;
        *) fail "The programs could not be read or changed: $(safe_text "${said#ERROR: }")"; return 1 ;;
    esac
}
programs_saved_but() {
    # programs_saved_but <output of darban-core>: 0 when it said that the change is saved and something after it was not
    # done: the sessions opened through a console were not ended, or authorized_keys was not written again.
    [[ $'\n'$1 == *$'\n''ERROR: the change is saved'* ]]
}
programs_active() {
    # programs_active <program ID> <kind>: how many active users a service has, as its cap counts them; "-" for a console,
    # and when it cannot be told.
    local out
    if [[ $2 != service ]] || ! out=$(users_core active --program "$1" 2>/dev/null) || [[ $out != active$'\t'* ]]; then
        printf -- '-\n'
        return 0
    fi
    printf '%s\n' "${out#active$'\t'}"
}
programs_record() {
    # programs_record <fields of a line "program" of darban-core>: the record program, with its active users.
    local id kind state scopes reach most created name
    IFS=$'\t' read -r id kind state scopes reach most created name <<<"$1"
    record program "$id" "$kind" "$state" "$scopes" "$reach" "$most" "$created" "$name" "$(programs_active "$id" "$kind")"
}
programs_find() {
    # programs_find <ID or name>: sets PROGRAM_ID and PROGRAM_FIELDS, the fields of its line, and PROGRAM_KIND and
    # PROGRAM_NAME. A name is that of one program in any letter case: names are one program's each. Says why not, and
    # returns ACT_NOT_FOUND or 1.
    local ref=$1 out rc=0 line id name
    PROGRAM_ID='' PROGRAM_FIELDS='' PROGRAM_KIND='' PROGRAM_NAME=''
    out=$(programs_core list 2>&1) || rc=$?
    if (( rc )); then programs_said "$out" "$rc" || return; fi
    while IFS= read -r line; do
        [[ $line == program$'\t'* ]] || continue
        line=${line#program$'\t'}
        id=${line%%$'\t'*}
        name=${line##*$'\t'}
        if [[ $id == "$ref" || ${name,,} == "${ref,,}" ]]; then
            PROGRAM_ID=$id PROGRAM_FIELDS=$line
            break
        fi
    done < <(printf '%s\n' "$out")
    if [[ -z $PROGRAM_ID ]]; then
        warn "No program is called \"$(safe_text "$ref")\" or has that ID. sudo darban programs list shows them."
        return "$ACT_NOT_FOUND"
    fi
    IFS=$'\t' read -r _ PROGRAM_KIND _ <<<"$PROGRAM_FIELDS"
    PROGRAM_NAME=${PROGRAM_FIELDS##*$'\t'}
}
programs_error() {
    # programs_error <output of darban-core>: what its line "ERROR: " says, read through a pipe.
    printf '%s\n' "$1" | grep -m1 '^ERROR: ' | cut -c8- || true
}
programs_ssh_record() {
    # programs_ssh_record <fields of a line "ssh" of darban-core>: the record ssh_key.
    local -a f=()
    IFS=$'\t' read -r -a f <<<"$1"
    record ssh_key "${f[@]}"
}
program_key_show() {
    # program_key_show <name> <key>: the key on the terminal, once, with where it goes; nothing when PROGRAM_KEY_SHOW is 0.
    if [[ ${PROGRAM_KEY_SHOW:-1} == 0 ]]; then return 0; fi
    say
    ok "The key of $(safe_text "$1"), shown this once:"
    printf '\n    %s%s%s\n\n' "$C_SECRET" "$2" "$C_RESET" || true
    info 'Copy it now into the settings of the program, and keep it secret as a password: this server keeps only a hash of it and cannot show it again.'
    info "Lost or leaked, it is replaced: sudo darban programs new-key \"$(safe_text "$1")\" --yes"
}
programs_keep_key() {
    # programs_keep_key <output of darban-core> <program ID> <name>: the key in PROGRAM_KEY, in memory, and on the terminal.
    PROGRAM_KEY=$(programs_lines "$1" key)
    PROGRAM_KEY_ID=$2
    if [[ -n $PROGRAM_KEY ]]; then program_key_show "$3" "$PROGRAM_KEY"; fi
}

# ---------- what each command does ----------
act_programs_list() {
    # act_programs_list: a record program for each program. Changes nothing.
    local out rc=0 line
    out=$(programs_core list 2>&1) || rc=$?
    if (( rc )); then programs_said "$out" "$rc" || return; fi
    while IFS= read -r line; do programs_record "$line"; done < <(programs_lines "$out" program)
}
act_program_show() {
    # act_program_show <program ID>: its record program, then a record ssh_key for each of its SSH keys.
    local out rc=0 line
    out=$(programs_core get --id "$1" 2>&1) || rc=$?
    if (( rc )); then programs_said "$out" "$rc" || return; fi
    programs_record "$(programs_lines "$out" program)"
    out=$(programs_core ssh-list --id "$1" 2>&1) || rc=$?
    if (( rc )); then programs_said "$out" "$rc" || return; fi
    while IFS= read -r line; do
        if [[ -n $line ]]; then programs_ssh_record "$line"; fi
    done < <(programs_lines "$out" ssh)
}
act_program_add() {
    # act_program_add <name> <service|console> <scopes, as read,manage> <reach own|all, or ""> <max users, or "">: makes a
    # program. Record: program. Its key is shown once (programs_keep_key), and is in no record.
    local out rc=0 fields id
    local -a opts=(--name "$1" --kind "$2" --scopes "$3")
    if [[ -n $4 ]]; then opts+=(--reach "$4"); fi
    if [[ -n $5 ]]; then opts+=(--max-users "$5"); fi
    out=$(programs_core add "${opts[@]}" 2>&1) || rc=$?
    fields=$(programs_lines "$out" program)
    if [[ -z $fields ]]; then programs_said "$out" "$rc" || return; fi
    id=${fields%%$'\t'*}
    programs_record "$fields"
    audit "programs add: $id ($(safe_text "$1"), $2, scopes $3${4:+, reach $4}${5:+, at most $5 users})"
    programs_keep_key "$out" "$id" "$1"
    if (( rc )); then
        record partial program "$id" "it is made, but: $(programs_error "$out")"
        return "$ACT_PARTIAL"
    fi
}
act_program_set_access() {
    # act_program_set_access <program ID> <scopes> <reach, or ""> <max users, "" or 0 for no cap>: all of it anew. Record:
    # program.
    local out rc=0 fields
    local -a opts=(--id "$1" --scopes "$2")
    if [[ -n $3 ]]; then opts+=(--reach "$3"); fi
    if [[ -n $4 ]]; then opts+=(--max-users "$4"); fi
    out=$(programs_core set-access "${opts[@]}" 2>&1) || rc=$?
    fields=$(programs_lines "$out" program)
    if [[ -z $fields ]]; then programs_said "$out" "$rc" || return; fi
    programs_record "$fields"
    audit "programs set-access: $1 (scopes $2${3:+, reach $3}, at most ${4:-0} users, 0 is no cap)"
    if (( rc )); then
        record partial program "$1" "it is changed, but: $(programs_error "$out")"
        return "$ACT_PARTIAL"
    fi
}
act_program_new_key() {
    # act_program_new_key <program ID>: a new key; the old one is refused at once, and the sessions opened through a console
    # with it end. Record: program; the key is shown once. ACT_PARTIAL: the key is new, and the sessions could not be ended.
    local out rc=0 fields name
    out=$(programs_core new-key --id "$1" 2>&1) || rc=$?
    fields=$(programs_lines "$out" program)
    if [[ -z $fields ]]; then programs_said "$out" "$rc" || return; fi
    programs_record "$fields"
    audit "programs new-key: $1"
    name=${fields##*$'\t'}
    programs_keep_key "$out" "$1" "$name"
    if (( rc )); then
        record partial program "$1" "the key is new, but: $(programs_error "$out")"
        return "$ACT_PARTIAL"
    fi
}
act_program_state() {
    # act_program_state <program ID> <disable|enable>: its key and its SSH keys are refused, or taken again. Disabling a
    # console ends the sessions opened through it. Record: program. ACT_PARTIAL as darban-core says.
    local out rc=0 fields
    case $2 in disable|enable) ;; *) warn 'A program is disabled or enabled.'; return "$ACT_INVALID" ;; esac
    out=$(programs_core "$2" --id "$1" 2>&1) || rc=$?
    fields=$(programs_lines "$out" program)
    if [[ -z $fields ]]; then programs_said "$out" "$rc" || return; fi
    programs_record "$fields"
    audit "programs $2: $1"
    if (( rc )); then
        record partial program "$1" "it is ${2}d, but: $(programs_error "$out")"
        return "$ACT_PARTIAL"
    fi
}
act_program_remove() {
    # act_program_remove <program ID>: the program goes, with its key and its SSH keys; a console's sessions end. Its users
    # stay, as the server's own. Record: program_removed. ACT_PARTIAL: it is removed, and the sessions could not be ended or
    # authorized_keys written again.
    local out rc=0
    out=$(programs_core remove --id "$1" 2>&1) || rc=$?
    if (( rc )) && ! programs_saved_but "$out"; then programs_said "$out" "$rc" || return; fi
    record program_removed "$1"
    audit "programs remove: $1"
    if (( rc )); then
        record partial program "$1" "it is removed, but: $(programs_error "$out")"
        return "$ACT_PARTIAL"
    fi
}
act_program_ssh_add() {
    # act_program_ssh_add <program ID> <the line of a .pub file>: the program connects over SSH with that key, while the
    # access is remote. Record: ssh_key.
    local out rc=0 fields
    out=$(printf '%s\n' "$2" | programs_core ssh-add --id "$1" 2>&1) || rc=$?
    fields=$(programs_lines "$out" ssh)
    if [[ -z $fields ]]; then programs_said "$out" "$rc" || return; fi
    programs_ssh_record "$fields"
    audit "programs ssh-add: $1 $(cut -f4 <<<"$fields")"
    if (( rc )); then
        record partial ssh "$1" "the key is given, but: $(programs_error "$out")"
        return "$ACT_PARTIAL"
    fi
}
act_program_ssh_list() {
    # act_program_ssh_list [program ID]: a record ssh_key for each SSH key, of every program or of one.
    local out rc=0 line
    out=$(programs_core ssh-list ${1:+--id "$1"} 2>&1) || rc=$?
    if (( rc )); then programs_said "$out" "$rc" || return; fi
    while IFS= read -r line; do
        if [[ -n $line ]]; then programs_ssh_record "$line"; fi
    done < <(programs_lines "$out" ssh)
}
act_program_ssh_remove() {
    # act_program_ssh_remove <program ID> <fingerprint, SHA256:...>: that key signs in no more. Record: ssh_key_removed.
    local out rc=0
    out=$(programs_core ssh-remove --id "$1" --fingerprint "$2" 2>&1) || rc=$?
    if (( rc )) && ! programs_saved_but "$out"; then programs_said "$out" "$rc" || return; fi
    record ssh_key_removed "$1" "$2"
    audit "programs ssh-remove: $1 $2"
    if (( rc )); then
        record partial ssh "$1" "the key is taken away, but: $(programs_error "$out")"
        return "$ACT_PARTIAL"
    fi
}

# ---------- words ----------
programs_count() {
    # programs_count: how many programs there are, or "?" when the store cannot be read.
    local out
    out=$(programs_core list 2>/dev/null) || { printf '?\n'; return 0; }
    programs_lines "$out" program | grep -c . || true
}
programs_count_label() {
    case $1 in
        '?') printf 'programs unreadable' ;;
        1) printf '1 program' ;;
        *) printf '%s programs' "$1" ;;
    esac
}
program_users_label() {
    # program_users_label <active users> <max users>: "12 of 500 users", "12 users, no cap", or "" when not told.
    if [[ $1 == - ]]; then
        if [[ $2 != - ]]; then printf 'at most %s users' "$2"; fi
        return 0
    fi
    if [[ $2 == - ]]; then printf '%s users, no cap' "$1"; else printf '%s of %s users' "$1" "$2"; fi
}
cli_program_text() {
    # cli_program_text <fields of a record program>: the program for a person, in two lines.
    local id name
    id=${1%%$'\t'*}
    IFS=$'\t' read -r _ _ _ _ _ _ _ name _ <<<"$1"
    ok "$(safe_text "$name") ($id)"
    say "    $(program_summary "$1")"
}
program_summary() {
    # program_summary <fields of a record program, without its kind>: one line of what it is and may do.
    local id kind state scopes reach most created name active text
    IFS=$'\t' read -r id kind state scopes reach most created name active <<<"$1"
    text="$kind $S_SEP $state $S_SEP scopes $scopes"
    if [[ $kind == service ]]; then text+=" $S_SEP reach $reach $S_SEP $(program_users_label "$active" "$most")"; fi
    printf '%s' "$text"
}
