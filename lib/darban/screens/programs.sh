#!/usr/bin/env bash
# The Programs screen, in Settings (#134): the programs that manage this server through its machine interface, their
# access, and each program. Every change is an act_ function of lib/darban/programs.sh or lib/darban/access.sh; a screen
# only asks, with a safe answer on Enter, and says what each choice does.
# A part of bin/darban, which sources it after lib/darban/paths.sh and lib/darban/config.sh.

programs_summary() {
    # programs_summary: the line of Settings, as "access: off | 2 programs".
    printf 'access: %s %s %s' "$(access_state)" "$S_SEP" "$(programs_count_label "$(programs_count)")"
}
program_scopes_help() {
    info 'Scopes, what the program may do:'
    bullet 'read: see users, their profiles and the state of the server'
    bullet 'manage: make users, change them and their profiles'
    bullet 'settings: change the settings of the server, such as DNS and blocked destinations'
    bullet 'network: change the address, ports and protocol of the server'
    bullet 'admin: manage persons, programs and backups; a console needs it only for the owner'
}
draw_programs() {
    # draw_programs <records of act_programs_list>: the list, numbered from 3. Sets PROGRAMS_IDS, in that order.
    local data=$1 line fields id name now n=3
    now=$(access_state)
    PROGRAMS_IDS=()
    clear_screen
    title_bar "Settings $S_CRUMB Programs"
    printf ' %sOther programs, such as a bot or a web console, manage this server through its machine interface, each with a key of its own and only what you allow it.%s\n' "$C_DIM" "$C_RESET" || true
    menu_item 1 "$(printf '%-24s %s' 'Access for programs' "$now")"
    menu_item 2 'Add a program'
    menu_group PROGRAMS
    while IFS= read -r line; do
        [[ $line == program$'\t'* ]] || continue
        fields=${line#program$'\t'}
        id=${fields%%$'\t'*}
        IFS=$'\t' read -r _ _ _ _ _ _ _ name _ <<<"$fields"
        menu_item "$n" "$(printf '%-24s %s' "$(safe_text "${name:0:24}")" "$(program_summary "$fields")")"
        PROGRAMS_IDS+=("$id")
        n=$((n + 1))
    done <<<"$data"
    if (( ${#PROGRAMS_IDS[@]} == 0 )); then printf '   %sNone yet: 2 adds one.%s\n' "$C_DIM" "$C_RESET" || true; fi
    menu_item 0 'Back'
    hr
    if [[ $now == off ]]; then
        printf ' %sAccess is off: no program can connect until it is opened (1).%s\n' "$C_DIM" "$C_RESET" || true
    fi
}
programs_menu() {
    local redraw=1 data last
    PROGRAMS_IDS=()
    while :; do
        if (( redraw )); then
            data=''
            capture_records data act_programs_list || data=''
            draw_programs "$data" || true
        fi
        redraw=1
        last=$(( ${#PROGRAMS_IDS[@]} + 2 ))
        ask "Choose [0-$last, Esc = back]: " || return 0
        case $REPLY in
            1) menu_action 'Access for programs' scr_programs_access ;;
            2) menu_action 'Add a program' scr_program_add ;;
            0|'') return 0 ;;
            *)
                if [[ $REPLY =~ ^[0-9]{1,3}$ ]] && (( 10#$REPLY >= 3 && 10#$REPLY <= last )); then
                    program_menu "${PROGRAMS_IDS[10#$REPLY - 3]}"
                else
                    warn "Unknown option \"$REPLY\". Enter a number from 0 to $last."; redraw=0
                fi ;;
        esac
    done
}
programs_open_access() {
    # programs_open_access <what is asked>: the three states, each in a line, and the one chosen set. Enter keeps it.
    local now
    now=$(access_state)
    info 'Off: no program can connect. A new server starts so.'
    info "Local: a program on this server connects to $DARBAN_API_SOCKET, as an account in the group $DARBAN_API_NAME."
    info "Remote: as local, and a program on another server connects over SSH as $DARBAN_API_NAME, with an SSH key you give it."
    say
    choose_one "$1" "Keep it as it is ($now)" 'Off: no program can connect' 'Local: programs on this server' \
        'Remote: also programs on other servers, over SSH' || { cancelled; return 0; }
    case $CHOSEN in
        2) act_programs_access off || return ;;
        3) act_programs_access local || return ;;
        4) act_programs_access remote || return ;;
        *) info 'Nothing changed.'; return 0 ;;
    esac
    access_text "$(access_state)"
}
scr_programs_access() {
    kv Now "$(access_state)"
    say
    programs_open_access 'Who may connect?'
}
scr_program_add() {
    # A short wizard: the name, then Enter for the safe defaults, or each of them.
    local name kind=service scopes=read,manage reach=own most=''
    info 'A program gets a name and what it may do. Its key is shown once, at the end.'
    say
    if ! ask 'Name of the program, such as Shop or Bot (Esc = cancel): ' || [[ -z $REPLY ]]; then cancelled; return 0; fi
    name=$REPLY
    say
    info 'The safe defaults: a service, which acts for itself; reach own, only the users it makes; scopes read and manage, to see and manage those users; and no cap on how many.'
    choose_one 'Make it with the safe defaults?' 'Yes, with the safe defaults' 'Change the kind, scopes, reach or cap' || { cancelled; return 0; }
    if (( CHOSEN == 2 )); then
        say
        choose_one 'What kind of program?' 'Service: acts for itself, such as a bot or a shop' \
            'Console: managers sign in through it, each with their own password' || { cancelled; return 0; }
        if (( CHOSEN == 2 )); then kind=console reach=''; fi
        say
        program_scopes_help
        ask "Scopes, separated by commas (Enter = $scopes, Esc = cancel): " || { cancelled; return 0; }
        if [[ -n $REPLY ]]; then scopes=${REPLY// /}; fi
        if [[ $kind == service ]]; then
            say
            choose_one 'Which users may it reach?' 'Own: only the users it makes' 'All: every user of this server' || { cancelled; return 0; }
            if (( CHOSEN == 2 )); then reach=all; fi
            ask 'The most active users it may have (Enter = no cap, Esc = cancel): ' || { cancelled; return 0; }
            most=$REPLY
        fi
    fi
    act_program_add "$name" "$kind" "$scopes" "$reach" "$most" || return
    if [[ $(access_state) == off ]]; then
        say
        warn "Access for programs is off, so $(safe_text "$name") cannot connect until it is opened."
        programs_open_access 'Open it now?'
    fi
}
draw_program() {
    # draw_program <records of act_program_show>: what the program is and may do, and what can be done to it.
    local data=$1 line fields id kind state scopes reach most created name active keys=0
    fields=$(grep -m1 $'^program\t' <<<"$data" | cut -f2-) || fields=''
    IFS=$'\t' read -r id kind state scopes reach most created name active <<<"$fields"
    clear_screen
    title_bar "Settings $S_CRUMB Programs $S_CRUMB $(safe_text "$name")"
    kv ID "$id"
    kv Kind "$kind"
    kv State "$state"
    kv Scopes "$scopes"
    if [[ $kind == service ]]; then
        kv Reach "$reach"
        kv Users "$(program_users_label "$active" "$most")"
    fi
    kv Made "$(date -u -d "@$created" '+%Y-%m-%d' 2>/dev/null || printf '%s' "$created")"
    while IFS=$'\t' read -r line _ _ _ _ _; do
        [[ $line == ssh_key ]] || continue
        keys=$((keys + 1))
    done <<<"$data"
    kv 'SSH keys' "$keys"
    while IFS=$'\t' read -r line _ type bits fingerprint _; do
        if [[ $line == ssh_key ]]; then printf '     %s (%s %s)\n' "$fingerprint" "$type" "$bits" || true; fi
    done <<<"$data"
    hr
    if [[ $kind == service ]]; then menu_item 1 'Scopes, reach and cap'; else menu_item 1 'Scopes'; fi
    if [[ $state == active ]]; then menu_item 2 'Disable'; else menu_item 2 'Enable'; fi
    menu_item 3 'Add an SSH key'
    menu_item 4 'Remove an SSH key'
    menu_item 5 'New key (the old one stops working)' danger
    menu_item 6 'Remove this program' danger
    menu_item 0 'Back'
}
program_menu() {
    local id=$1 redraw=1 data
    while :; do
        if (( redraw )); then
            data=''
            # A program removed here, or meanwhile, is no more: back to the list.
            capture_records data act_program_show "$id" 2>/dev/null || return 0
            draw_program "$data" || true
        fi
        redraw=1
        ask 'Choose [0-6, Esc = back]: ' || return 0
        case $REPLY in
            1) menu_action 'Scopes, reach and cap' scr_program_access "$id" ;;
            2) menu_action 'Disable or enable' scr_program_state "$id" ;;
            3) menu_action 'Add an SSH key' scr_program_ssh_add "$id" ;;
            4) menu_action 'Remove an SSH key' scr_program_ssh_remove "$id" ;;
            5) menu_action 'New key' scr_program_new_key "$id" ;;
            6) menu_action 'Remove this program' scr_program_remove "$id" ;;
            0|'') return 0 ;;
            *) warn "Unknown option \"$REPLY\". Enter a number from 0 to 6."; redraw=0 ;;
        esac
    done
}
program_fields() {
    # program_fields <ID>: PROGRAM_* of the program as it is now (programs_find), and P_SCOPES, P_REACH and P_MOST.
    programs_find "$1" || return
    IFS=$'\t' read -r _ _ _ P_SCOPES P_REACH P_MOST _ <<<"$PROGRAM_FIELDS"
    if [[ $P_REACH == - ]]; then P_REACH=''; fi
    if [[ $P_MOST == - ]]; then P_MOST=''; fi
}
scr_program_access() {
    local scopes reach most
    program_fields "$1" || return
    scopes=$P_SCOPES reach=$P_REACH most=$P_MOST
    program_scopes_help
    say
    ask "Scopes, separated by commas (Enter = keep $scopes, Esc = cancel): " || { cancelled; return 0; }
    if [[ -n $REPLY ]]; then scopes=${REPLY// /}; fi
    if [[ $PROGRAM_KIND == service ]]; then
        say
        choose_one 'Which users may it reach?' "Keep it as it is ($reach)" 'Own: only the users it makes' 'All: every user of this server' || { cancelled; return 0; }
        case $CHOSEN in 2) reach=own ;; 3) reach=all ;; esac
        ask "The most active users it may have (Enter = keep ${most:-no cap}, 0 = no cap, Esc = cancel): " || { cancelled; return 0; }
        if [[ -n $REPLY ]]; then most=$REPLY; fi
        info 'A lower cap cuts nobody off: the program makes no new user until it is below it.'
    fi
    act_program_set_access "$1" "$scopes" "$reach" "$most" || return
    if [[ $PROGRAM_KIND != service ]]; then ok "$(safe_text "$PROGRAM_NAME") may now: scopes $scopes."; return 0; fi
    if [[ -z $most || $most =~ ^0+$ ]]; then most='no cap'; else most="at most $most active users"; fi
    ok "$(safe_text "$PROGRAM_NAME") may now: scopes $scopes, reach $reach, $most."
}
scr_program_state() {
    local state
    program_fields "$1" || return
    IFS=$'\t' read -r _ _ state _ <<<"$PROGRAM_FIELDS"
    if [[ $state == active ]]; then
        info 'Its key and its SSH keys are refused at once, until it is enabled again. Its users stay and go on connecting.'
        if [[ $PROGRAM_KIND == console ]]; then info 'Everyone signed in through it is signed out.'; fi
        say
        confirm_choice "Disable $(safe_text "$PROGRAM_NAME")?" 'No, keep it working' "Disable $(safe_text "$PROGRAM_NAME")" caution || { cancelled; return 0; }
        act_program_state "$1" disable || return
        ok "$(safe_text "$PROGRAM_NAME") is disabled."
    else
        act_program_state "$1" enable || return
        ok "$(safe_text "$PROGRAM_NAME") is enabled: its key works again. Sessions through a console that ended stay ended."
    fi
}
scr_program_ssh_add() {
    program_fields "$1" || return
    info 'A program on another server connects over SSH with a key of its own. On that server, make one:'
    say "    ssh-keygen -t ed25519 -N '' -f ~/.ssh/darban"
    info 'Then paste here the one line of ~/.ssh/darban.pub. Never the file without .pub: that is its private key.'
    say
    if ! ask 'The line of the .pub file (Esc = cancel): ' || [[ -z $REPLY ]]; then cancelled; return 0; fi
    act_program_ssh_add "$1" "$REPLY" || return
    ok "$(safe_text "$PROGRAM_NAME") can connect with it: ssh darban-api@$(domain || true)"
    if [[ $(access_state) != remote ]]; then
        info "It is used once access is remote: Settings $S_CRUMB 9 $S_CRUMB 1."
    fi
}
scr_program_ssh_remove() {
    local data line kind program type bits fingerprint
    local -a prints=() labels=()
    program_fields "$1" || return
    capture_records data act_program_ssh_list "$1" || return
    while IFS=$'\t' read -r kind program type bits fingerprint _; do
        if [[ $kind == ssh_key ]]; then prints+=("$fingerprint"); labels+=("$fingerprint ($type $bits)"); fi
    done <<<"$data"
    if (( ${#prints[@]} == 0 )); then info "$(safe_text "$PROGRAM_NAME") has no SSH key."; return 0; fi
    choose_one 'Which key signs in no more?' 'None: keep every key' "${labels[@]}" || { cancelled; return 0; }
    if (( CHOSEN == 1 )); then info 'Nothing changed.'; return 0; fi
    line=${prints[CHOSEN - 2]}
    act_program_ssh_remove "$1" "$line" || return
    ok "That key signs in no more."
}
scr_program_new_key() {
    program_fields "$1" || return
    info "The old key stops working at once: $(safe_text "$PROGRAM_NAME") cannot connect until it has the new one."
    if [[ $PROGRAM_KIND == console ]]; then info 'Everyone signed in through it is signed out.'; fi
    info 'Do this when the key leaked or was lost.'
    say
    confirm_choice "Give $(safe_text "$PROGRAM_NAME") a new key?" 'No, keep the old key' 'Make a new key' danger || { cancelled; return 0; }
    act_program_new_key "$1"
}
scr_program_remove() {
    local active
    program_fields "$1" || return
    active=$(programs_active "$1" "$PROGRAM_KIND")
    info "$(safe_text "$PROGRAM_NAME"), its key and its SSH keys go for good. It cannot be brought back: only a new program can be made."
    if [[ $PROGRAM_KIND == service ]]; then
        if [[ $active == - ]]; then active=''; fi
        info "Its users${active:+ ($active active)} stay and go on connecting, as the server's own."
    else
        info 'Everyone signed in through it is signed out.'
    fi
    say
    confirm_choice "Remove $(safe_text "$PROGRAM_NAME") for good?" 'No, keep it' "Remove $(safe_text "$PROGRAM_NAME")" danger || { cancelled; return 0; }
    act_program_remove "$1" || return
    ok "$(safe_text "$PROGRAM_NAME") is removed."
}
