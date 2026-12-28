#!/usr/bin/env bash
# The screens of the users and their profiles, menu 2: a user is a person, each of whose profiles is one device with a
# certificate of its own. They read and change the users through darban-core users (internal/users), and issue and
# revoke certificates as menus 1 and 4 do.
# A part of bin/darban, which sources it after lib/darban/paths.sh and lib/darban/config.sh.

scr_users() {
    # Menu 2: the users, a page at a time. A number opens one; any other text searches by a name, part of one, a
    # user's ID or a profile's; > and < turn the pages.
    local search='' page=1 pages=1 total=0 data kind id state count name n row status='' time='' ends='' volume='' left=''
    local -a ids=() find=()
    users_ready || true
    info 'A user is a person. Each of its profiles is one device, with a certificate of its own.'
    while :; do
        find=()
        if [[ -n $search ]]; then find=(--search "$search"); fi
        if ! data=$(users_core list --page "$page" --per-page 20 "${find[@]}" 2>&1); then
            users_say_refusal "$data"
            return 1
        fi
        ids=()
        n=0
        row=''
        say
        # The line of a user is shown once the next one is read: a line "time" after it says where the user's days stand, and
        # a line "usage" what is left of the volume. The line "end" is ours, for the last user.
        while IFS=$'\t' read -r kind id state count name; do
            if [[ $kind == time ]]; then time=$state ends=$count; continue; fi
            if [[ $kind == usage ]]; then
                volume=${name%%$'\t'*}
                if [[ $volume != used_up ]]; then left=", $(user_left_text "$count" "$volume")"; fi
                continue
            fi
            if [[ -n $row ]]; then say "$row$(user_state_text "$status" "$time" "$ends" "$volume")$left"; row=''; fi
            case $kind in
                user)
                    if (( n == 0 )); then printf '  %s     %-28s %-9s %s%s\n' "$C_BOLD" USER PROFILES STATE "$C_RESET" || true; fi
                    n=$((n + 1))
                    ids+=("$id")
                    status=$state time='' ends='' volume='' left=''
                    printf -v row '  %s%3d%s  %-28s %-9s ' "$C_KEY" "$n" "$C_RESET" "$(safe_text "$name")" "$count" ;;
                page) pages=$state total=$count ;;
                damaged) warn "The record of the user $id cannot be read. It is left as it was." ;;
            esac
        done <<<"$data"$'\nend'
        if (( n == 0 )); then
            if [[ -n $search ]]; then
                warn "No user matches \"$(safe_text "$search")\"."
                search='' page=1
                continue
            fi
            info 'No users yet. Create a client with menu 1: it becomes a user with one profile.'
            return 0
        fi
        say
        if (( pages > 1 )); then info "Page $page of $pages, $total users. Type > for the next page, < for the one before."; fi
        if [[ -n $search ]]; then info "Users matching \"$(safe_text "$search")\". Enter shows them all again."; fi
        info 'Type c to see the certificates, and when each device was last seen.'
        # Back to the menu at once: the list was read already.
        if ! ask 'Number, or a name or ID to search (Esc = back): '; then no_pause; fi
        if [[ -z $REPLY ]]; then
            if [[ -z $search ]]; then no_pause; fi
            search='' page=1
        elif [[ $REPLY == [cC] ]]; then
            clear_screen
            section 'Clients'
            scr_certificates || true
            pause
            clear_screen
            section 'Users and profiles'
        elif [[ $REPLY == '>' ]]; then
            if (( page < pages )); then page=$((page + 1)); fi
        elif [[ $REPLY == '<' ]]; then
            if (( page > 1 )); then page=$((page - 1)); fi
        elif [[ $REPLY =~ ^[0-9]+$ ]] && (( 10#$REPLY >= 1 && 10#$REPLY <= n )); then
            scr_user "${ids[10#$REPLY - 1]}" || true
            clear_screen
            section 'Users and profiles'
        else
            search=$REPLY page=1
        fi
    done
}
users_limit_text() {
    # users_limit_text <volume> <reset> <duration> <start> <started, 0 for not yet> <carried over> [1 when renewed]: the limits
    # of a user, as one line. What a renewal carried over is not in the volume, and counts in this period only.
    local volume=$1 reset=$2 duration=$3 start=$4 started=$5 carried=${6:-0} renewed=${7:-0} text
    if [[ $volume == 0 ]]; then text='no volume limit'; else text="$(human_bytes "$volume")"; fi
    if [[ $volume != 0 && $reset == 30d ]]; then text+=' every 30 days'; fi
    if [[ $carried != 0 ]]; then
        text+=" + $(human_bytes "$carried") left from before"
        if [[ $reset == 30d ]]; then text+=' (this period only)'; fi
    fi
    if [[ $duration == 0 ]]; then text+=" $S_SEP no time limit"; else text+=" $S_SEP $duration days"; fi
    if [[ $duration != 0 && $started != 0 ]]; then
        text+=" from $(date -u -d "@$started" +%Y-%m-%d 2>/dev/null || printf '%s' "$started")"
    elif [[ $start == first && $duration != 0 ]]; then
        # A renewed user may have connected before, and that connection does not begin the new days.
        if [[ $renewed == 1 ]]; then text+=' from the next connection'; else text+=' from the first connection'; fi
    fi
    printf '%s\n' "$text"
}
user_state_text() {
    # user_state_text <active|suspended> <waiting|running|ended, or '' without days> <when they end> <open|used_up|unread>: the
    # state of a user in words. A limit that stops the user is said first, and in red: "active" would say that they connect.
    local time='' why=''
    if [[ -n $2 ]]; then time=$(user_time_text "$2" "$3"); fi
    if [[ $4 == used_up ]]; then why='volume used up'; fi
    if [[ $2 == ended ]]; then why+="${why:+, }$time"
    elif [[ -n $why && -n $time ]]; then why+=" (time $time)"; fi
    if [[ -z $why ]]; then printf '%s\n' "$1${time:+, $time}"; return; fi
    if [[ $1 == active ]]; then why="stopped: $why"; else why="$1, $why"; fi
    printf '%s\n' "$C_BOLD$C_DANGER$why$C_RESET"
}
user_left_text() {
    # user_left_text <bytes left, "-" without a limit> <open|used_up|unread>: what is left of a user's volume, in a few words.
    case $2 in
        used_up) printf 'volume used up\n' ;;
        unread) printf 'usage not readable\n' ;;
        *) if [[ $1 == - ]]; then printf 'no volume limit\n'; else printf '%s left\n' "$(human_bytes "$1")"; fi ;;
    esac
}
scr_user() {
    # scr_user <ID>: one user, its profiles, and what can be done with them.
    local user=$1 data kind id state plan volume reset duration start started version name uname='' limits status='' rc days=0 time='' ends='' left='' ca unlisted used='' bytes=0 carried renewed
    local -a terms=()
    local -a profiles=() pnames=() pstates=()
    while :; do
        if ! data=$(users_core get --id "$user" 2>&1); then
            users_say_refusal "$data"
            return 1
        fi
        profiles=() pnames=() pstates=() time='' ends='' left='' used='' carried=0 renewed=0
        while IFS=$'\t' read -r kind id state plan volume reset duration start started version name; do
            if [[ $kind == user ]]; then
                uname=$name days=$duration status=$state bytes=$volume
                terms=("$volume" "$reset" "$duration" "$start" "$started")
            elif [[ $kind == time ]]; then
                time=$state ends=$plan
            elif [[ $kind == renewal ]]; then
                # renewal USER TIME fresh|add DAYS BYTES NOW
                carried=$duration renewed=1
            elif [[ $kind == usage ]]; then
                # usage USER USED LEFT STATE RESETS
                left=$volume
                if [[ $volume == unread ]]; then used='not readable: sudo darban status says what to do'
                else
                    used="$(human_bytes "$state") used"
                    if [[ $plan != - ]]; then used+=", $(user_left_text "$plan" "$volume")"; fi
                    if [[ $reset =~ ^[0-9]+$ ]]; then used+=" $S_SEP starts again $(utc_minute "$reset")"; fi
                fi
            fi
        done <<<"$data"
        limits=$(users_limit_text "${terms[@]}" "$carried" "$renewed")
        # A profile's line: profile ID STATUS CA_ID NAME.
        while IFS=$'\t' read -r kind id state _ name; do
            if [[ $kind == profile ]]; then profiles+=("$id") pstates+=("$state") pnames+=("$name"); fi
        done <<<"$data"
        # What the CA says of the active ones counts: one it has revoked, and one it does not have.
        unlisted=0
        ca=$(users_core ca-check --id "$user" --pki "$DARBAN_PKI" --server-serial "$SERVER_SERIAL" 2>/dev/null) || ca=''
        for id in "${!profiles[@]}"; do
            case $'\n'$ca$'\n' in
                *$'\nrevoked\t'"${profiles[id]}"$'\t'*) pstates[id]=revoked ;;
                *$'\nunlisted\t'"${profiles[id]}"$'\t'*) pstates[id]=unlisted unlisted=1 ;;
            esac
        done
        clear_screen
        section "User: $(safe_text "$uname")"
        kv State "$(user_state_text "$status" "$time" "$ends" "$left")"
        kv Limits "$limits"
        kv Usage "$used"
        kv ID "$user"
        say
        if (( ${#profiles[@]} == 0 )); then
            info 'No profiles. Add one for each device.'
        else
            printf '  %s     %-20s %-9s %s%s\n' "$C_BOLD" PROFILE STATE 'CERTIFICATE (ID)' "$C_RESET" || true
            for id in "${!profiles[@]}"; do
                printf '  %s%3d%s  %-20s %-9s %s\n' "$C_KEY" $((id + 1)) "$C_RESET" "$(safe_text "${pnames[id]}")" "${pstates[id]}" "${profiles[id]}" || true
            done
        fi
        if (( unlisted )); then
            say
            info 'unlisted: the CA does not have this certificate, as after a restore of another CA. It stays here until you remove it (6).'
        fi
        say
        info 'Each profile is one device: a second device with the same profile disconnects the first.'
        say
        choose_one "What do you want to do with $(safe_text "$uname")?" \
            'Back to the users' \
            'Add a profile (one more device)' \
            'Rename the user' \
            'Rename a profile' \
            'Revoke a profile (permanent)' \
            'Remove a profile (revoke it and hide it)' \
            'Change the days (how long the user may connect)' \
            'Change the volume (how much the user may download and upload)' \
            'Renew the user (new days and a new volume)' \
            'Delete the user (permanent)' || return 0
        say
        rc=0
        case $CHOSEN in
            1) return 0 ;;
            2) scr_profile_add "$user" "$uname" || rc=$? ;;
            3) scr_user_rename "$user" "$uname" || rc=$? ;;
            4) pick_profile 'Rename which profile?' any || continue
               scr_profile_rename "$user" "$PICKED_PROFILE" || rc=$? ;;
            5) pick_profile 'Revoke which profile?' active || continue
               scr_revoke_client "$PICKED_PROFILE" || rc=$? ;;
            6) pick_profile 'Remove which profile?' any || continue
               scr_profile_remove "$user" "$PICKED_PROFILE" "$PICKED_STATE" || rc=$? ;;
            7) scr_user_days "$user" "$uname" "$days" || rc=$? ;;
            8) scr_user_volume "$user" "$uname" "$bytes" || rc=$? ;;
            9) scr_user_renew "$user" "$uname" || rc=$? ;;
            10) scr_user_delete "$user" "$uname" "${#profiles[@]}" || rc=$? ;;
        esac
        if (( rc == ACT_NOT_FOUND )); then pause; return 0; fi
        pause
    done
}
pick_profile() {
    # pick_profile <question> <active|any>: one of the profiles scr_user listed, by its number or its name; sets
    # PICKED_PROFILE to its ID and PICKED_STATE to its state. Returns 1 when there is none, or when cancelled.
    local question=$1 which=$2 i
    local -a offered=()
    for i in "${!profiles[@]}"; do
        if [[ $which == any || ${pstates[i]} == active ]]; then offered+=("$i"); fi
    done
    if (( ${#offered[@]} == 0 )); then
        if [[ $which == active ]]; then info 'No active profile.'; else info 'No profiles.'; fi
        pause
        return 1
    fi
    say "$question"
    while :; do
        if ! ask 'Number or name of the profile (Esc = cancel): ' || [[ -z $REPLY ]]; then cancelled; pause; return 1; fi
        for i in "${offered[@]}"; do
            if [[ ${pnames[i],,} == "${REPLY,,}" || ${profiles[i]} == "$REPLY" ]] \
                || { [[ $REPLY =~ ^[0-9]+$ ]] && (( 10#$REPLY == i + 1 )); }; then
                PICKED_PROFILE=${profiles[i]} PICKED_STATE=${pstates[i]}
                return 0
            fi
        done
        if [[ $which == active ]]; then warn "\"$(safe_text "$REPLY")\" is not an active profile in the list above."; else warn "\"$(safe_text "$REPLY")\" is not in the list above."; fi
    done
}
scr_profile_add() {
    # scr_profile_add <user> <user's name>: a new certificate, the profile of one more device, then shared as a new
    # client is. Its name is asked first and checked before anything is issued.
    local user=$1 uname=$2 name data client rows valid in_use used reused=0
    profile_preconditions || return 1
    if ! ask 'Name of the new profile, such as tablet (Enter = the next of P1, P2..., Esc = cancel): '; then cancelled; return 0; fi
    if ! data=$(users_core profile-name --id "$user" --name "$REPLY" 2>&1); then
        users_say_refusal "$data"
        return 1
    fi
    name=${data#name$'\t'}
    # The client's name, as menus 4, 5 and 6 show it: the user's and the profile's, 64 characters at most.
    client=$(profile_client_name "$uname" "$name")
    rows=$(client_name_check "$client") || rows=''
    read -r _ valid in_use used _ <<<"${rows%%$'\n'*}"
    if [[ ${valid:-} != valid || ${in_use:-} == in-use ]]; then
        warn "A client is already called \"$(safe_text "$client")\", or it cannot be a client's name. Choose another name for the profile."
        return 1
    fi
    if [[ ${used:-} == used ]]; then reused=1; fi
    act_client_create "$client" "$reused" "$user" "$name" || return
    say
    ok "Profile \"$(safe_text "$name")\" of $(safe_text "$uname") created and verified"
    if (( ! UI_TTY )); then
        download_box "$OUT_DIR/$CREATED_ID.ovpn" "Profile \"$name\" created"
        return 0
    fi
    say
    SHARED=0
    share_client "$CREATED_ID" || true
    if (( SHARED )); then wait_for_connection "$CREATED_ID" || true; fi
}
scr_user_rename() {
    # scr_user_rename <user> <name>: a new name, in any language; the certificates do not change.
    local user=$1 uname=$2
    info "The certificates of $(safe_text "$uname") do not change, and its devices stay connected."
    if ! ask 'New name of the user (Esc = cancel): ' || [[ -z $REPLY ]]; then cancelled; return 0; fi
    act_users_change rename --id "$user" --name "$REPLY" || return
    ok "Renamed to \"$(safe_text "$REPLY")\"."
}
scr_user_days() {
    # scr_user_days <user> <name> <days now, 0 for no limit>: how long the user may connect. Days added count on from where
    # the user is; a number sets the days from the start the user has; f counts them anew from the next connection.
    local user=$1 uname=$2 now=$3 rc=0
    if (( now )); then info "$(safe_text "$uname") has $now days."; else info "$(safe_text "$uname") has no time limit."; fi
    info 'When the days end, OpenVPN refuses every profile of the user within five minutes. Nothing is revoked: with more'
    info 'days the same profiles connect again.'
    say
    info '+30 adds 30 days. 30 makes it 30 days in all. 0 is no time limit. f counts the days anew, from the next connection.'
    if ! ask 'Days (Esc = cancel): ' || [[ -z $REPLY ]]; then cancelled; return 0; fi
    if [[ $REPLY =~ ^\+[0-9]{1,5}$ ]] && (( 10#${REPLY#+} >= 1 )); then
        act_user_days add-days "$user" --days "$((10#${REPLY#+}))" || rc=$?
    elif [[ $REPLY =~ ^[0-9]{1,5}$ ]] && (( 10#$REPLY <= 36500 )); then
        act_user_days set-duration "$user" --days "$((10#$REPLY))" || rc=$?
    elif [[ $REPLY == [fF] ]]; then
        if (( now == 0 )); then warn 'Set the days first: a user with no time limit has none to count.'; return 0; fi
        act_user_days set-start "$user" --start first || rc=$?
    else
        warn "\"$(safe_text "$REPLY")\" is not a number of days: +30, 30, 0 or f. Nothing was changed."
        return 0
    fi
    if (( rc == ACT_PARTIAL )); then warn 'The days are changed, but not all of it is done: see above.'; fi
    return "$rc"
}
scr_user_volume() {
    # scr_user_volume <user> <name> <bytes now, 0 for no limit>: how much all the user's devices may download and upload together.
    # Gigabytes added raise the limit; a number sets it; r and n say whether the count starts again every 30 days.
    local user=$1 uname=$2 now=$3 rc=0
    if [[ $now == 0 ]]; then info "$(safe_text "$uname") has no volume limit."; else info "$(safe_text "$uname") has $(human_bytes "$now")."; fi
    info 'It is what all devices of the user download and upload together. When it is used up, OpenVPN refuses every profile of'
    info 'the user within five minutes. Nothing is revoked: with more volume the same profiles connect again.'
    say
    info '+10 adds 10 GB. 50 makes it 50 GB in all. 0 is no volume limit. r starts the count again every 30 days, n never does.'
    if ! ask 'Volume (Esc = cancel): ' || [[ -z $REPLY ]]; then cancelled; return 0; fi
    if [[ $REPLY =~ ^\+[0-9]{1,6}$ ]] && (( 10#${REPLY#+} >= 1 )); then
        act_user_volume add-volume "$user" --bytes "$((10#${REPLY#+} * 1000000000))" || rc=$?
    elif [[ $REPLY =~ ^[0-9]{1,6}$ ]]; then
        act_user_volume set-volume "$user" --bytes "$((10#$REPLY * 1000000000))" || rc=$?
    elif [[ $REPLY == [rR] ]]; then
        act_user_volume set-reset "$user" --reset 30d || rc=$?
    elif [[ $REPLY == [nN] ]]; then
        act_user_volume set-reset "$user" --reset never || rc=$?
    else
        warn "\"$(safe_text "$REPLY")\" is not a number of gigabytes: +10, 50, 0, r or n. Nothing was changed."
        return 0
    fi
    if (( rc == ACT_PARTIAL )); then warn 'The volume is changed, but not all of it is done: see above.'; fi
    return "$rc"
}
renew_number() {
    # renew_number <question> <most> <what Enter means>: sets REPLY to a whole number, or to the last argument. 1: cancelled.
    while :; do
        if ! ask "$1"; then cancelled; return 1; fi
        if [[ -z $REPLY ]]; then REPLY=$3; RENEW_KEPT=1; return 0; fi
        if [[ $REPLY =~ ^[0-9]{1,6}$ ]] && (( 10#$REPLY <= $2 )); then REPLY=$((10#$REPLY)); RENEW_KEPT=0; return 0; fi
        warn "Enter a whole number from 0 to $2."
    done
}
scr_user_renew() {
    # scr_user_renew <user> <name>: new days and a new volume, from a base plan or as typed. Enter at each question takes the
    # plan of the user, or what they have now, then the server's way for what is left (Settings, 12), then Yes. What a renewal
    # carried over before is not offered again as days of the user, or they would grow each time.
    local user=$1 uname=$2 data kind a b c d e name own=- volume=0 reset=never days=0 total=0 time='' ends=0 left_bytes=0 left_days=0
    local now new_days=0 new_volume=0 new_reset way=fresh other lost add_days=0 add_bytes=0 text more=0 i RENEW_KEPT=0 rc=0
    local -a ids=() pdays=() pvolumes=() presets=() labels=() options=()
    data=$(users_core get --id "$user" 2>&1) || { users_say_refusal "$data"; return "$(users_refusal_rc "$data")"; }
    while IFS=$'\t' read -r kind _ a b c d e _; do
        case $kind in
            user) own=$b volume=$c reset=$d days=$e total=$e ;;
            time) time=$a ends=$b ;;
            usage) if [[ $b =~ ^[0-9]+$ ]]; then left_bytes=$b; fi ;;
            renewal) days=$((days - c)); if (( days < 1 )); then days=$total; fi ;;
        esac
    done <<<"$data"
    info "$(safe_text "$uname") gets new days and a new volume, and the count of the volume starts again. The profiles stay as"
    info 'they are: the same files connect.'
    say
    # The plan of the user first, or else what they have now, so Enter is the same again.
    while IFS=$'\t' read -r _ a b c d e _ _ name; do
        if [[ $b != base ]]; then continue; fi
        if [[ $a == "$own" ]]; then
            ids=("$a" "${ids[@]}") pvolumes=("$c" "${pvolumes[@]}") pdays=("$d" "${pdays[@]}") presets=("$e" "${presets[@]}")
            labels=("$name" "${labels[@]}")
        else ids+=("$a") pvolumes+=("$c") pdays+=("$d") presets+=("$e") labels+=("$name"); fi
    done < <(users_core plan-list 2>/dev/null)
    if (( ${#ids[@]} == 0 )) || [[ ${ids[0]} != "$own" ]]; then
        ids=(- "${ids[@]}") pvolumes=("$volume" "${pvolumes[@]}") pdays=("$days" "${pdays[@]}") presets=("$reset" "${presets[@]}")
        labels=('The same as now' "${labels[@]}")
    fi
    for i in "${!ids[@]}"; do
        if (( i == 8 )); then more=$(( ${#ids[@]} - 8 )); break; fi
        options+=("$(safe_text "${labels[i]}") ($(limits_text "${pdays[i]}" "${pvolumes[i]}" "${presets[i]}"))")
    done
    options+=('Other days or another volume')
    if (( more )); then info "$more more plan(s) are not listed. With the ID of one: sudo darban user renew $user --plan ID"; fi
    choose_one 'Renew with what?' "${options[@]}" || { cancelled; return 0; }
    say
    if (( CHOSEN == ${#options[@]} )); then
        text='no time limit'; if (( days )); then text=$(days_label "$days"); fi
        renew_number "Days, 0 for no time limit (Enter = $text, Esc = cancel): " 36500 "$days" || return 0
        new_days=$REPLY
        text='no volume limit'; if [[ $volume != 0 ]]; then text=$(human_bytes "$volume"); fi
        renew_number "Volume in GB, 0 for no volume limit (Enter = $text, Esc = cancel): " 999999 "$volume" || return 0
        if (( RENEW_KEPT )); then new_volume=$REPLY; else new_volume=$((REPLY * 1000000000)); fi
        new_reset=$reset
        options=(--days "$new_days" --bytes "$new_volume")
        say
    else
        i=$((CHOSEN - 1))
        new_days=${pdays[i]} new_volume=${pvolumes[i]} new_reset=${presets[i]}
        if [[ ${ids[i]} == - ]]; then options=(--days "$new_days" --bytes "$new_volume"); else options=(--plan "${ids[i]}"); fi
    fi
    # What is left and could be added, as darban-core works it out when it renews.
    now=$(date -u +%s)
    if [[ $time != ended ]]; then
        if (( new_days )); then
            case $time in
                waiting) left_days=$total ;;
                running) left_days=$(( (ends - now + 86399) / 86400 )); if (( left_days > total )); then left_days=$total; fi ;;
            esac
        fi
        if [[ $new_volume == 0 ]]; then left_bytes=0; fi
    else left_bytes=0; fi
    if (( left_days > 0 || left_bytes > 0 )); then
        way=$(renew_remaining)
        lost='Start fresh: what is left is lost'
        other='Add what is left to the new days and volume'
        if [[ $way == add ]]; then name=$lost lost=$other other=$name; fi
        choose_one "Left now: $(left_text "$left_days" "$left_bytes"). What becomes of it?" "$lost" "$other" || { cancelled; return 0; }
        if (( CHOSEN == 2 )); then if [[ $way == add ]]; then way=fresh; else way=add; fi; fi
        if [[ $way == add ]]; then add_days=$left_days add_bytes=$left_bytes; fi
        options+=(--remaining "$way")
        say
    fi
    kv New "$(limits_text "$((new_days + add_days))" "$new_volume" "$new_reset")$(if (( add_bytes )); then printf ' + %s left from before' "$(human_bytes "$add_bytes")"; if [[ $new_reset == 30d ]]; then printf ' (first 30 days only)'; fi; fi)"
    if [[ $way == fresh ]] && (( left_days > 0 || left_bytes > 0 )); then info "Lost: $(left_text "$left_days" "$left_bytes")."; fi
    confirm_choice "Renew $(safe_text "$uname") now?" 'No, change nothing' 'Yes, renew' normal '' 2 || { cancelled; return 0; }
    act_user_renew "$user" "${options[@]}" || rc=$?
    if (( rc == ACT_PARTIAL )); then warn 'The user is renewed, but not all of it is done: see above.'; fi
    return "$rc"
}
scr_profile_rename() {
    # scr_profile_rename <user> <profile>: a new name for one of its profiles; its certificate does not change.
    local user=$1 profile=$2
    if ! ask 'New name of the profile (Esc = cancel): ' || [[ -z $REPLY ]]; then cancelled; return 0; fi
    act_users_change profile-rename --id "$user" --profile "$profile" --name "$REPLY" || return
    ok "The profile is now \"$(safe_text "$REPLY")\"."
}
scr_user_delete() {
    # scr_user_delete <user> <name> <listed profiles>: deletes the user, after one question. ACT_NOT_FOUND once the user is gone,
    # so the screen of the user goes back to the list.
    local user=$1 uname count=$3 data rc=0
    uname=$(safe_text "$2")
    printf '%sDeleting %s is PERMANENT and cannot be undone:%s\n' "$C_BOLD" "$uname" "$C_RESET"
    if (( count )); then bullet "every profile of the user ($count) is revoked, and never connects again"; fi
    bullet 'their open connections end, and their links and the files on this server are deleted'
    bullet 'their name, days, volume and usage are deleted, and the user is in no list any more'
    bullet 'copies of a profile on devices cannot be deleted remotely, but no longer connect'
    say
    info 'To block the user only for a while, suspend them instead: sudo darban user suspend ID'
    say
    confirm_choice "Delete $uname permanently?" 'No, keep this user' "Delete $uname" danger || { cancelled; return 0; }
    capture_records data act_user_delete "$user" || rc=$?
    if [[ $'\n'$data == *$'\n'open_session$'\t'* ]]; then restart_for_revoked "$uname"; fi
    say
    case $rc in
        0) ok "$uname is deleted."; return "$ACT_NOT_FOUND" ;;
        "$ACT_PARTIAL") warn "$uname is not deleted yet, and is still listed. What is left is said above. To finish it, choose Delete the user again." ;;
    esac
    return "$rc"
}
scr_profile_remove() {
    # scr_profile_remove <user> <profile> <state>: an active profile is revoked first, as menu 4 does; then it is
    # hidden from every list. Its record stays, so no other user ever takes its certificate. One the CA does not have is
    # hidden, and refused at connect.
    local user=$1 profile=$2 state=$3
    if [[ $state == active ]]; then
        info 'Removing a profile revokes its certificate first, then hides it from the lists.'
        scr_revoke_client "$profile" || return
        if [[ $(client_index_status "$profile") == V ]]; then return 0; fi
    elif [[ $state == unlisted ]]; then
        info 'The CA does not have this certificate, so it cannot be revoked. Once the profile is removed, it cannot connect either.'
        confirm_choice 'Remove this profile from the lists?' 'No, keep it listed' 'Remove it from the lists' caution || { cancelled; return 0; }
        act_profile_unlisted_remove "$user" "$profile" || return
        ok 'The profile is removed from the lists.'
        return 0
    else
        confirm_choice 'Hide this revoked profile from the lists?' 'No, keep it listed' 'Remove it from the lists' caution || { cancelled; return 0; }
    fi
    act_users_change profile-remove --id "$user" --profile "$profile" || return
    ok 'The profile is removed from the lists.'
}
