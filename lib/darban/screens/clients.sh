#!/usr/bin/env bash
# The screens of the clients: the list, creating, revoking and sharing a client, links and files, and who is
# connected. Each asks, then calls the act_ functions of lib/darban/clients.sh.
# A part of bin/darban, which sources it after lib/darban/paths.sh and lib/darban/config.sh.

scr_list() {
    # The client table, darban list and menu 2. darban-core lays it out in one call (act_client_table); here the rows
    # are put in the order of this locale, by rank and name, as before, and the reasons a valid certificate cannot be
    # revoked are worded. When setup left the CA key for later, darban list checks it first, from the same call.
    local data kind value cakey=unknown hidden=0 empty=0 head='' tail='' rows text out problem cn code serial reason pending=''
    { data=$(act_client_table 3>&1 1>&4); } 4>&1 || {
        value=$?
        if (( SERVER_CHECK_LATER )); then scr_check_later unknown; fi
        return "$value"
    }
    while IFS=$'\t' read -r kind value; do
        case $kind in
            cakey) cakey=$value ;;
            hidden) hidden=$value ;;
            empty) empty=1 ;;
            head) head=$value ;;
            tail) tail=$value ;;
            *) break ;;
        esac
    done <<<"$data"
    if (( SERVER_CHECK_LATER )); then scr_check_later "$cakey"; fi
    LIST_HIDDEN=$hidden
    if (( empty )); then info 'No clients yet. Create one with menu 1.'; return 0; fi
    # The rank, then the name, then the whole row, as sort compared them before: darban-core writes each row as it
    # gave it, with its line after it.
    rows=$(sed -n 's/^row\t//p' <<<"$data" | sort -t $'\t' -k1,1n -k2,2 | cut -f8-)
    text=$head
    if [[ -n $rows ]]; then text+=$rows'\n'; fi
    printf -v out '%b' "$text$tail"
    # By name, as the names were sorted before.
    if [[ $data == *$'\n'block$'\t'* ]]; then
        while IFS=$'\t' read -r cn code serial; do
            reason=$(revoke_reason_text "$code" "$cn" "$serial")
            if [[ -n $reason ]]; then out+=$'\n'"  $C_YELLOW$S_WARN$C_RESET $(safe_text "$cn") cannot be revoked here: $reason"; fi
        done < <(sed -n 's/^block\t//p' <<<"$data" | sort -t $'\t' -k1,1)
    fi
    if [[ $data == *$'\n'pending$'\t'* ]]; then pending=$(sed -n 's/^pending\t//p' <<<"$data" | join_lines) || pending=''; fi
    if [[ -n $pending ]]; then out+=$'\n'"  $C_RED$S_WARN$C_RESET Revoked but NOT blocked yet: $(safe_text "$pending") $S_ARROW Maintenance $S_CRUMB 2"; fi
    out+=$'\n'
    emit "$out"
}
scr_check_later() {
    # scr_check_later <ok|unknown>: the checks setup left to darban list, from the CA key on, with darban-core's word
    # on the key. A problem is said as bin/darban says one, and ends the command.
    local problem
    problem=$(server_files_problem "$SERVER_SERIAL" "$1")
    if [[ -n $problem ]]; then
        fail "$problem"
        info 'Details: sudo darban status'
        exit 1
    fi
    SERVER_CHECK_LATER=0
}
scr_certificates() {
    # The client table, from the users' screen: each certificate, and when its device was last seen. The revoked
    # ones are offered after it.
    scr_list
    (( UI_TTY && LIST_HIDDEN > 0 )) || return 0
    say
    confirm_choice 'Show revoked clients too?' 'No, back to the users' "Show $LIST_HIDDEN revoked" normal || return 0
    clear_screen
    section 'Clients, including revoked'
    LIST_ALL=1
    scr_list
    LIST_ALL=0
}
scr_create_client() {
    # scr_create_client [suggested name]: with a suggestion, Enter takes it; without one, Enter cancels.
    local suggested=${1:-} name similar reused=0 id rows valid in_use used
    local hint='Use 1-64 characters, in any language, not only digits, not starting or ending with a space.'
    profile_preconditions || return 1
    info 'A name for this person or device, such as ali-phone, in any language.'
    if [[ -n $suggested ]]; then info "Press Enter to use $suggested, or type a name and press Enter."; fi
    say
    while :; do
        if [[ -n $suggested ]]; then
            ask "Client name [$suggested] (Esc = cancel): " || { cancelled; return 0; }
            REPLY=${REPLY:-$suggested}
            if ! valid_client_name "$REPLY"; then warn "$hint"; continue; fi
        else
            prompt_valid 'New client name (Esc = cancel): ' valid_client_name "$hint" || return 0
        fi
        name=$REPLY
        reused=0
        # One read of the records and the PKI says all this name meets (client_name_check).
        rows=$(client_name_check "$name") || rows=''
        read -r _ valid in_use used _ <<<"${rows%%$'\n'*}"
        if [[ -z ${used:-} ]]; then fail 'The names of the clients could not be read. Nothing was created.'; return 1; fi
        if [[ $valid != valid ]]; then warn "$hint"; continue; fi
        # A new client gets an ID of its own, so only a client with a valid certificate keeps a name from another.
        if [[ $in_use == in-use ]]; then
            warn "\"$name\" cannot be used: it still has a valid certificate."
            continue
        fi
        if [[ $used == used ]]; then
            info "\"$name\" was revoked before. Its old .ovpn files stay blocked; only the new file will connect."
            reused=1
        fi
        break
    done
    similar=$(awk -F '\t' '$1 == "similar" {print $2}' <<<"$rows" | join_lines)
    if [[ -n $similar ]]; then
        warn "Existing name(s) differing only in letter case: $similar"
        confirm_choice "Create \"$name\" anyway?" 'No, do not create it' "Create $name" caution || { cancelled; return 0; }
    fi
    act_client_create "$name" "$reused"
    id=$CREATED_ID
    say
    if (( ! UI_TTY )); then
        # A script has nobody to answer the sharing questions.
        download_box "$OUT_DIR/$id.ovpn" "Client \"$name\" created and verified"
        no_pause
    fi
    ok "Client \"$name\" created and verified"
    say
    share_client "$id"
    if ! { (( SHARED )) && wait_for_connection "$id"; }; then pause; fi
    no_pause
}
scr_revoke_client() {
    # scr_revoke_client [ID]: the client chosen from the list, or the one given, a profile of the users' screen.
    local name label client_serial db_serial pending data rc=0
    pending=$(revocation_pending_names | join_lines) || pending=''
    if [[ -n $pending ]]; then
        urgent "Revoked but NOT blocked yet: $(safe_text "$pending"). Finish this first: Maintenance $S_CRUMB 2, or: sudo darban repair-crl"
        say
    fi
    if [[ -n ${1:-} ]]; then
        name=$1
    else
        pick_client 'Revoke which client?' can_revoke revoke_block_reason || return 0
        name=$PICKED
    fi
    label=$(client_label "$name")
    # Everything that must hold, before the question; the action asks it again under the lock.
    revoke_preconditions "$name" || return 1
    client_serial=$REVOKE_SERIAL db_serial=$REVOKE_DB_SERIAL
    say
    printf '%sRevoking %s is PERMANENT:%s\n' "$C_BOLD" "$label" "$C_RESET"
    bullet 'every copy of its .ovpn profile stops working for new connections'
    bullet 'this certificate can never be restored; only a new one can be issued later'
    bullet 'the server-side copy is deleted; copies on devices cannot be deleted remotely'
    say
    confirm_choice "Revoke $label permanently?" 'No, keep this client' "Revoke $label" danger "$label" || { cancelled; return 0; }
    capture_records data act_client_revoke "$name" "$client_serial" "$db_serial" || rc=$?
    if (( rc != 0 && rc != ACT_PARTIAL )); then return "$rc"; fi
    # Revoked in the CA, without a CRL: the action has said so, urgently, and how to finish it.
    if [[ $'\n'$data == *$'\n'partial$'\t'crl$'\t'* ]]; then return 1; fi
    if [[ $'\n'$data$'\n' == *$'\n'open_session$'\t'* ]]; then restart_for_revoked "$name"; fi
    say
    if (( rc == ACT_PARTIAL )); then
        warn "$label is revoked; link cleanup unfinished. Finish it: Maintenance $S_CRUMB 2, or: sudo darban repair-crl"
        return 1
    fi
    ok "$label is revoked."
}
scr_share_protocol() {
    # scr_share_protocol: sets PICKED_PROTOCOL to auto, udp or tcp. Asked only when the server listens on both, once;
    # Enter is automatic: all the endpoints, UDP first, as every profile before. Fails when cancelled.
    PICKED_PROTOCOL=auto
    [[ $(server_mode 2>/dev/null) == both ]] || return 0
    say
    choose_one 'Which protocol should this profile use?' \
        'Automatic: UDP first, TCP when UDP is blocked' \
        'UDP only' \
        'TCP only' || { cancelled; return 1; }
    case $CHOSEN in 2) PICKED_PROTOCOL=udp ;; 3) PICKED_PROTOCOL=tcp ;; esac
}
scr_share_profile() {
    profile_preconditions || return 1
    pick_client 'Share which client?' can_reexport export_block_reason || return 0
    scr_share_protocol || return 0
    act_profile_write "$PICKED" 'profile rebuilt' "$PICKED_PROTOCOL" || return 1
    clear_screen
    share_client "$PICKED" "$PICKED_PROTOCOL"
    if (( SHARED )) && wait_for_connection "$PICKED"; then no_pause; fi
}
scr_links_and_files() {
    # Menu 6: the links still open and the profile files kept on the server. Choosing a row shows what can be
    # done with it; nothing is removed by its number alone.
    local data kind name ref expires state label now left i any_read=0
    local -a kinds=() refs=() names=() details=()
    # A file made before this version gets its record, and one whose time is up goes, as the five-minute check
    # would do: the list then shows only what is still there.
    act_files_sweep
    now=$(date -u +%s)
    capture_records data act_shares_list "$now"
    while IFS=$'\t' read -r kind name ref expires state; do
        case $kind in
            link)
                if [[ $state =~ ^[1-9][0-9]*$ ]]; then state='downloaded'; else state='not downloaded yet'; fi
                if [[ $name == - ]]; then name=''; fi
                left=$(time_left "$expires" "$now")
                kinds+=(link) refs+=("$ref") names+=("$name") details+=("$left left $S_SEP $state") ;;
            file)
                if [[ $expires != - ]]; then
                    left="$(time_left "$expires" "$now") left"
                    case $state in read) label='file read' ;; unread) label='not read yet' ;; *) label='' ;; esac
                    if [[ $label == "file read" ]]; then any_read=1; fi
                    kinds+=(file) refs+=("$ref") names+=("$name") details+=("$left${label:+ $S_SEP $label}")
                else
                    kinds+=(file) refs+=("$ref") names+=("$name") details+=("$ref")
                fi ;;
        esac
    done <<<"$data"
    info 'A link works until its time is up, or until the client connects.'
    info 'A file on the server goes the same way. At its time it is deleted within seconds as a rule, and by the next five-minute check at the latest.'
    if (( any_read )); then info 'file read: the file was read after it was made; Darban cannot tell by whom.'; fi
    say
    if (( ${#kinds[@]} == 0 )); then info 'No open links and no files on the server. Share a profile from menu 5.'; return 0; fi
    # Each by the name of its client, as the list of clients shows it.
    local -A CLIENT_LABELS=()
    client_labels_load || true
    for i in "${!kinds[@]}"; do
        if [[ ${kinds[i]} == link ]] && { (( i == 0 )); }; then menu_group 'OPEN LINKS'; fi
        if [[ ${kinds[i]} == file ]] && { (( i == 0 )) || [[ ${kinds[i - 1]} == link ]]; }; then menu_group 'FILES ON THE SERVER'; fi
        printf '  %s%3d%s  %-20s %s\n' "$C_KEY" $((i + 1)) "$C_RESET" "$(safe_text "${CLIENT_LABELS[${names[i]}]-${names[i]}}")" "${details[i]}"
    done
    say
    while :; do
        if ! ask 'Choose one to see what you can do (Esc = back): ' || [[ -z $REPLY ]]; then return 0; fi
        if [[ $REPLY =~ ^[0-9]+$ ]] && (( 10#$REPLY >= 1 && 10#$REPLY <= ${#kinds[@]} )); then break; fi
        warn "\"$REPLY\" is not in the list above."
    done
    i=$(( 10#$REPLY - 1 ))
    say
    if [[ ${kinds[i]} == link ]]; then link_actions "${refs[i]}" "${names[i]}"; else file_actions "${names[i]}"; fi
}
link_actions() {
    # link_actions <meta> <name>: show the link again, or cancel it.
    local meta=$1 name=$2 saved=${1##*/} url='' locked='' rc=0
    saved=$LINK_URL_DIR/${saved%.meta}.url
    if [[ -s $saved ]]; then { IFS= read -r url; IFS= read -r locked; } <"$saved" || true; fi
    if [[ -n $url ]]; then
        choose_one "The link for $name" 'Show the link again and copy it' 'Cancel the link' 'Back' || return 0
    else
        info 'This link was made by an earlier version, which did not keep it, so it cannot be shown again.'
        choose_one "The link for $name" 'Cancel the link' 'Back' || return 0
        CHOSEN=$(( CHOSEN + 1 ))
    fi
    case $CHOSEN in
        1)
            say
            if [[ $locked == password=yes ]]; then
                info 'The profile is locked with a password, which is not kept. Send it the way you noted it.'
            fi
            hr
            present_link "$url" '' "$(link_note)" ;;
        2)
            act_link_cancel "$meta" "$name" || rc=$?
            if (( rc == ACT_NOT_FOUND )); then return 0; fi
            return "$rc" ;;
    esac
}
file_actions() {
    # file_actions <name>: show the download commands again, or delete the file.
    local name=$1
    choose_one "The file for $name" 'Show the download commands and copy one' 'Delete the file' 'Back' || return 0
    case $CHOSEN in
        1) say; share_by_download "$name" ;;
        2) scr_file_delete "$name" ;;
    esac
}
scr_file_delete() {
    # scr_file_delete <name>: the .ovpn file kept on the server, and the copy made for the SSH user.
    local name=$1 path home_copy=''
    path=$OUT_DIR/$name.ovpn
    if share_record_read "$path"; then home_copy=$(home_copy_of_share "$SR_ID") || home_copy=''; fi
    info 'The certificate stays valid, and the profile can be shared again later.'
    info 'Copies already downloaded to devices are not affected.'
    if [[ -n $home_copy ]]; then info "The copy made for ${HC_USER:-$DOWNLOAD_SSH_USER} is deleted too: $home_copy"; fi
    confirm_choice "Delete $path?" 'No, keep it' 'Delete the file' danger || { cancelled; return 0; }
    act_file_delete "$name"
}
scr_connected() {
    local data rc=0 kind name address since epoch received sent transport protocol out line
    local -A CLIENT_LABELS=()
    { data=$(act_sessions 3>&1 1>&4); } 4>&1 || rc=$?
    if (( rc == ACT_UNAVAILABLE )); then
        info "Not available: this needs $(engine_sessions_need)."
        return 0
    fi
    if (( rc != 0 )); then fail 'The OpenVPN management interface did not answer.'; return 1; fi
    if [[ -z $data ]]; then info 'No client is connected right now.'; return 0; fi
    # Each by its name, as the list of clients shows it.
    client_labels_load || true
    # Built first and written at once, like the client list: a reader that stops early, such as grep -q, then
    # finds everything already in the pipe, and the tool does not end on a closed pipe halfway through.
    printf -v out '  %s%-20s %-15s %-8s %-13s %s%s\n' "$C_BOLD" CLIENT ADDRESS PROTOCOL 'CONNECTED FOR' 'TRAFFIC (down / up)' "$C_RESET"
    while IFS=$'\t' read -r kind name address since epoch received sent transport; do
        if [[ $address == - ]]; then address=''; fi
        case $transport in udp) protocol=UDP ;; tcp) protocol=TCP ;; *) protocol='?' ;; esac
        printf -v line '  %-20s %-15s %-8s %-13s %s\n' "$(safe_text "${CLIENT_LABELS[$name]-$name}")" "$(safe_text "$address")" "$protocol" \
            "$(duration_since "$epoch")" "$(human_bytes "$sent") / $(human_bytes "$received")"
        out+=$line
    done <<<"$data"
    printf '%s' "$out" || true
    # The note is for a person; a script reads the table alone.
    if (( UI_TTY )); then info 'Traffic is for this session only, as the server counts it: down is what the client received.'; fi
}
