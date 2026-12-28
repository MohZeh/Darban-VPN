#!/usr/bin/env bash
# Blocked names, on DNS on this server.
# A part of bin/darban, which sources it after lib/darban/paths.sh and lib/darban/config.sh.

# ---------- blocked names, on DNS on this server ----------
# Unbound answers "no such name" for each blocked name and all under it, from a zone of response policy. The lists
# come from the same source as the lists of countries; Iranian sites abroad are the names of Iran's list whose every
# address lies outside Iran's ranges, found by asking the upstream DNS once a week. The owner's own names are blocked
# too, and the names the owner allows pass even inside a blocked one.
names_in_use() { [[ -n $NAME_LISTS || -n $NAMES_BLOCK || -n $NAMES_ALLOW ]]; }
name_list_title() {
    case $1 in abroad) printf 'Iranian sites hosted abroad' ;; ads) printf 'Ads and trackers' ;; malware) printf 'Malware and phishing' ;; esac
}
name_list_short() { case $1 in abroad) printf 'Iranian sites abroad' ;; ads) printf ads ;; malware) printf malware ;; esac; }
name_lists_label() {
    local list out=''
    for list in $1; do out+="${out:+, }$(name_list_short "$list")"; done
    printf '%s' "${out:-none}"
}
names_count_label() {
    local words
    read -ra words <<<"$1"
    if (( ${#words[@]} == 1 )); then printf '1 name'; else printf '%d names' "${#words[@]}"; fi
}
name_list_file() { printf '%s/names-%s.txt' "$GEO_DIR" "$1"; }
name_list_value() { [[ -f $GEO_DIR/names-$1.info ]] || return 0; awk -v k="$2" '$1==k {print $2}' "$GEO_DIR/names-$1.info" 2>/dev/null || true; }
name_lists_date() {
    local list date oldest=''
    [[ -n $NAME_LISTS ]] || { printf 'no list chosen'; return 0; }
    for list in $NAME_LISTS; do
        date=$(name_list_value "$list" date)
        if [[ -z $date ]]; then printf '%s not downloaded' "$(name_list_short "$list")"; return 0; fi
        if [[ -z $oldest || $date < $oldest ]]; then oldest=$date; fi
    done
    printf '%s' "$oldest"
}
names_fetch() {
    # names_fetch <list>: a new copy of one list in place, or the last one kept. Iranian sites abroad needs the
    # ranges of Iran, and asks the upstream DNS for every name of Iran's list: a few minutes.
    local list=$1 out rc=0 count info server
    install -d -m 700 "$GEO_DIR" || return 1
    case $list in
        ads) out=$("$DARBAN_CORE" geo names --source "$GEO_SOURCE" --file category-ads-all.txt --out "$(name_list_file ads)" 2>&1) || rc=$? ;;
        malware) out=$("$DARBAN_CORE" geo names --source "$GEO_SOURCE" --file malware.txt --file phishing.txt --file cryptominers.txt \
            --out "$(name_list_file malware)" 2>&1) || rc=$? ;;
        abroad)
            if [[ ! -s $(country_list ir) ]] && ! country_fetch ir; then NAMES_WHY="the ranges of Iran: $GEO_WHY"; return 1; fi
            read -r server _ <<<"$(dns_upstream)"
            out=$("$DARBAN_CORE" geo abroad --source "$GEO_SOURCE" --file ir.txt --ranges "$(country_list ir)" --server "$server" \
                --port "$NAMES_DNS_PORT" --out "$(name_list_file abroad)" 2>&1) || rc=$? ;;
        *) return 1 ;;
    esac
    if (( rc != 0 )); then
        NAMES_WHY=$(tail -n 1 <<<"$out")
        NAMES_WHY=$(safe_text "${NAMES_WHY:-the download failed}")
        return 1
    fi
    count=$(sed -n 's/^names=\([0-9]*\)$/\1/p' <<<"$out")
    info=$(mktemp "$GEO_DIR/.names.XXXXXXXX") || return 1
    darban_tmp_register "$info"
    printf 'date %s\nnames %s\n' "$(date -u +%Y-%m-%d)" "${count:-0}" >"$info" && chmod 600 "$info" && mv -f -- "$info" "$GEO_DIR/names-$list.info"
}
names_zone_write() {
    # The zone from the lists on and the owner's names, replaced in one step; gone when there is nothing to block.
    local list lists=()
    config_checked || { NAMES_WHY=$CONFIG_WHY; return 1; }
    if ! names_in_use; then rm -f -- "$UNBOUND_RPZ"; return 0; fi
    for list in $NAME_LISTS; do
        [[ -s $(name_list_file "$list") ]] || { NAMES_WHY="the list $(name_list_title "$list") is not on this server"; return 1; }
        lists+=(--list "$(name_list_file "$list")")
    done
    install -d -m 755 "${UNBOUND_RPZ%/*}" || return 1
    "$DARBAN_CORE" geo rpz "${lists[@]}" --block "$NAMES_BLOCK" --allow "$NAMES_ALLOW" --out "$UNBOUND_RPZ" >/dev/null \
        || { NAMES_WHY='the zone of blocked names could not be written'; return 1; }
}
names_commit() {
    # names_commit <lists> <block> <allow>: the zone and Unbound from these settings, then the settings saved. When
    # Unbound does not take them, everything stays as it was. A value passed as this process holds it is taken as the
    # file holds it under the lock, as in blocked_commit: the daily update passes all three as it read them.
    local new_lists=$1 new_block=$2 new_allow=$3 own_lists=1 own_block=1 own_allow=1 back old_lists old_block old_allow zone_old had_zone=0
    if [[ $new_lists == "$NAME_LISTS" ]]; then own_lists=0; fi
    if [[ $new_block == "$NAMES_BLOCK" ]]; then own_block=0; fi
    if [[ $new_allow == "$NAMES_ALLOW" ]]; then own_allow=0; fi
    ca_lock || return 1
    change_held || return
    old_lists=$NAME_LISTS old_block=$NAMES_BLOCK old_allow=$NAMES_ALLOW
    if (( own_lists )); then NAME_LISTS=$new_lists; fi
    if (( own_block )); then NAMES_BLOCK=$new_block; fi
    if (( own_allow )); then NAMES_ALLOW=$new_allow; fi
    if [[ $DNS_SERVER == yes ]]; then
        zone_old=$(mktemp) || return 1
        darban_tmp_register "$zone_old"
        if [[ -f $UNBOUND_RPZ ]]; then cp -a -- "$UNBOUND_RPZ" "$zone_old" && had_zone=1; fi
        if ! names_zone_write || ! unbound_apply; then
            NAME_LISTS=$old_lists NAMES_BLOCK=$old_block NAMES_ALLOW=$old_allow
            if darban_failpoint names_back_zone; then
                false
            elif (( had_zone )); then
                cp -a -- "$zone_old" "$UNBOUND_RPZ"
            else
                rm -f -- "$UNBOUND_RPZ"
            fi || {
                fail "The blocked names were not changed: ${NAMES_WHY:-$DNS_WHY}. The previous zone could not be put back either. Check: sudo darban status"
                return 1
            }
            fail "The blocked names were not changed: ${NAMES_WHY:-$DNS_WHY}."
            return 1
        fi
    fi
    if ! save_config; then
        NAME_LISTS=$old_lists NAMES_BLOCK=$old_block NAMES_ALLOW=$old_allow
        if [[ $DNS_SERVER == yes ]]; then
            # The zone and Unbound go back with the settings, so the file and what answers agree.
            back=''
            if darban_failpoint names_back_zone; then false; elif (( had_zone )); then cp -a -- "$zone_old" "$UNBOUND_RPZ"; else rm -f -- "$UNBOUND_RPZ"; fi || back='the previous zone'
            if darban_failpoint names_back_unbound || ! unbound_apply; then back+="${back:+ and }Unbound with it${DNS_WHY:+ ($DNS_WHY)}"; fi
            if [[ -n $back ]]; then
                fail "The setting could not be saved, and these did not come back: $back. Check: sudo darban status"
            else
                fail 'The setting could not be saved, so the previous blocked names were put back.'
            fi
        else
            fail 'The setting could not be saved.'
        fi
        return 1
    fi
}
names_effect() {
    # How the change reaches clients: at once, or when DNS on this server is turned on.
    if [[ $DNS_SERVER == yes ]]; then printf 'Applied at once; only Unbound restarted.'; else printf 'It applies when DNS on this server is turned on (item 1).'; fi
}
valid_name_list_tokens() { local token; [[ -n $1 ]] || return 1; for token in $1; do [[ $token =~ ^[1-3]$ ]] || return 1; done; }
scr_set_name_lists() {
    local lists=(abroad ads malware) i mark list new token kept=()
    info "Names Unbound answers \"no such name\" for, with every name under them. Clients reach none of these sites through this server, and they never see its address."
    say
    for i in 0 1 2; do
        list=${lists[i]}
        mark='[ ]'
        if [[ " $NAME_LISTS " == *" $list "* ]]; then mark='[x]'; fi
        say "  $C_KEY$((i + 1))$C_RESET  $mark $(printf '%-28s' "$(name_list_title "$list")") $(name_list_value "$list" names)"
    done
    say
    bullet 'Iranian sites hosted abroad: about one Iranian site in five; the server asks for every name of Iran once a week, which takes a few minutes'
    bullet 'the lists come from github.com/Chocolate4U/Iran-v2ray-rules and are updated every day; about 92,000 names of ads, 17,000 of malware'
    say
    prompt_valid 'Numbers to turn on or off, such as 1 3 (Esc = cancel): ' valid_name_list_tokens 'Enter numbers from 1 to 3, separated by spaces.' || return 0
    new=" $NAME_LISTS "
    for token in $REPLY; do
        list=${lists[token - 1]}
        if [[ $new == *" $list "* ]]; then new=${new/ $list / }; else new+="$list "; fi
    done
    # Always in the same order.
    for list in "${lists[@]}"; do [[ $new == *" $list "* ]] && kept+=("$list"); done
    new="${kept[*]}"
    if [[ $new == "$NAME_LISTS" ]]; then info 'Same as now; nothing changed.'; return 0; fi
    kv Now "$(name_lists_label "$NAME_LISTS")"
    kv New "$(name_lists_label "$new")"
    say
    confirm_choice 'Apply this change?' 'No, keep them as they are' 'Apply' caution || { cancelled; return 0; }
    act_set_name_lists "$new"
}
act_set_name_lists() {
    # act_set_name_lists <abroad, ads and malware, any of them, separated by spaces>: the lists of names Unbound
    # blocks, each made first; one that cannot be made and was never there is left out. Record: setting name_lists
    # <lists or none>. ACT_INVALID: another name; ACT_CONFLICT: a change of settings waits; 1: nothing was changed.
    local list new kept=()
    for list in $1; do case $list in abroad|ads|malware) ;; *) warn 'Choose abroad, ads or malware.'; return "$ACT_INVALID" ;; esac; done
    # Before a list is downloaded; names_commit asks again under the lock.
    change_held || return
    for list in $1; do
        if [[ " $NAME_LISTS " == *" $list "* && -s $(name_list_file "$list") ]]; then kept+=("$list"); continue; fi
        info "Downloading the list $(name_list_title "$list")${S_ELL}"
        if names_fetch "$list"; then
            kept+=("$list")
        elif [[ -s $(name_list_file "$list") ]]; then
            warn "A new list $(name_list_title "$list") could not be made: $NAMES_WHY. The one from $(name_list_value "$list" date) is used."
            kept+=("$list")
        else
            warn "The list $(name_list_title "$list") could not be made: $NAMES_WHY. It is left out."
        fi
    done
    new="${kept[*]}"
    if [[ $new == "$NAME_LISTS" ]]; then fail 'Nothing was changed.'; return 1; fi
    names_commit "$new" "$NAMES_BLOCK" "$NAMES_ALLOW" || return
    if [[ -n $NAME_LISTS ]]; then
        systemctl enable --now darban-geo.timer >/dev/null 2>&1 || warn 'The daily update of the lists did not start. See: systemctl status darban-geo.timer'
    elif [[ -z $BLOCK_COUNTRIES ]]; then
        systemctl disable --now darban-geo.timer >/dev/null 2>&1 || true
    fi
    record setting name_lists "${NAME_LISTS:-none}"
    audit "blocked names: lists $(name_lists_label "$NAME_LISTS")"
    ok "Saved: name lists $(name_lists_label "$NAME_LISTS"). $(names_effect)"
}
valid_own_name_choice() {
    if [[ $1 =~ ^[0-9]{1,3}$ ]]; then (( 10#$1 >= 1 && 10#$1 <= OWN_COUNT )); return; fi
    "$DARBAN_CORE" geo name "$1" >/dev/null 2>&1
}
set_own_names() {
    # set_own_names <block|allow>: the owner's own names of one kind: a name typed is added, a number removes one.
    local kind=$1 current words i
    if [[ $kind == block ]]; then current=$NAMES_BLOCK; else current=$NAMES_ALLOW; fi
    read -ra words <<<"$current"
    if [[ $kind == block ]]; then
        info 'A name to block, such as example.com: it and every name under it answer "no such name".'
    else
        info 'A name that always passes, with every name under it, even when a list blocks it: for a site a list blocks by mistake.'
    fi
    for i in "${!words[@]}"; do say "  $C_KEY$((i + 1))$C_RESET  ${words[i]}"; done
    say
    OWN_COUNT=${#words[@]}
    prompt_valid "A name to add$( (( OWN_COUNT )) && printf ', or the number of one to remove') (Esc = cancel): " valid_own_name_choice \
        'Enter a name such as example.com, or a number from the list.' || return 0
    if [[ $REPLY =~ ^[0-9]{1,3}$ ]]; then
        act_own_name "$kind" remove "${words[10#$REPLY - 1]}"
    else
        act_own_name "$kind" add "$REPLY"
    fi
}
act_own_name() {
    # act_own_name <block|allow> <add|remove> <name>: one of the owner's own names blocked or allowed, or no more,
    # applied at once. Record: name <block|allow> <add|remove> <name>. ACT_INVALID: not a name; ACT_CONFLICT:
    # NAMES_OWN_MAX of that kind already; ACT_NOT_FOUND: a name to remove that is not there.
    local kind=$1 how=$2 entry current words word kept=() block=$NAMES_BLOCK allow=$NAMES_ALLOW
    case $kind in block) current=$NAMES_BLOCK ;; allow) current=$NAMES_ALLOW ;; *) warn 'Choose block or allow.'; return "$ACT_INVALID" ;; esac
    read -ra words <<<"$current"
    case $how in
        remove)
            entry=$3
            [[ " $current " == *" $entry "* ]] || { info "$entry is not there; nothing changed."; return "$ACT_NOT_FOUND"; }
            for word in "${words[@]}"; do [[ $word == "$entry" ]] || kept+=("$word"); done
            current="${kept[*]}" ;;
        add)
            entry=$("$DARBAN_CORE" geo name "$3") || { warn 'Enter a name such as example.com.'; return "$ACT_INVALID"; }
            if [[ " $current " == *" $entry "* ]]; then info "$entry is there already; nothing changed."; return 0; fi
            if (( ${#words[@]} >= NAMES_OWN_MAX )); then fail "At most $NAMES_OWN_MAX names of each kind. Remove one first."; return "$ACT_CONFLICT"; fi
            current="${current:+$current }$entry" ;;
        *) warn 'Choose add or remove.'; return "$ACT_INVALID" ;;
    esac
    if [[ $kind == block ]]; then block=$current; else allow=$current; fi
    names_commit "$NAME_LISTS" "$block" "$allow" || return
    record name "$kind" "$how" "$entry"
    audit "blocked names: $kind list $current"
    if [[ $how == remove ]]; then ok "Removed: $entry. $(names_effect)"; return 0; fi
    if [[ $kind == block ]]; then ok "Blocked: $entry. $(names_effect)"; else ok "Allowed: $entry. $(names_effect)"; fi
}
scr_set_names_block() { set_own_names block; }
scr_set_names_allow() { set_own_names allow; }
act_update_name_lists() {
    # act_update_name_lists [daily]: a new copy of each list on. The daily job makes Iranian sites abroad again only
    # once a week, since it asks the upstream DNS for every name of Iran. 1: no list was updated, and the last copies
    # stay in use. ACT_PARTIAL: some were and some were not. ACT_CONFLICT: a change of settings waits.
    local list failed=0 updated=0 date age summary='' number=0 total=0
    change_held || return
    if [[ -z $NAME_LISTS ]]; then info 'No name list is on. Item 6 turns them on.'; return 0; fi
    for list in $NAME_LISTS; do total=$((total + 1)); done
    for list in $NAME_LISTS; do
        number=$((number + 1))
        job_step "$number" "$total"
        if [[ ${1:-} == daily && $list == abroad ]]; then
            date=$(name_list_value abroad date)
            age=$(( ($(date -u +%s) - $(date -u -d "${date:-1970-01-01}" +%s 2>/dev/null || echo 0)) / 86400 ))
            if (( age < 7 )); then continue; fi
        fi
        info "Downloading the list $(name_list_title "$list")${S_ELL}"
        if ! names_fetch "$list"; then
            failed=1
            fail "The list $(name_list_title "$list") was not updated: $NAMES_WHY. The one from $(name_list_value "$list" date) stays in use."
            audit "blocked names: the list $(name_list_title "$list") was not updated: $NAMES_WHY"
            record partial list "$list" 'it was not updated'
        else
            updated=$((updated + 1))
        fi
    done
    names_commit "$NAME_LISTS" "$NAMES_BLOCK" "$NAMES_ALLOW" || return
    if (( failed )); then
        (( updated )) || return 1
        fail "Not every list was updated: $updated of $total was, and the others stay as they were."
        return "$ACT_PARTIAL"
    fi
    for list in $NAME_LISTS; do summary+="${summary:+, }$(name_list_short "$list") $(name_list_value "$list" names) names"; done
    ok "The name lists are up to date: $summary."
}
geo_daily() {
    # What darban-geo.timer runs each day: the lists of countries, then the name lists. Both save the settings, which a
    # change that waits for its confirmation holds, as does one that began to wait during a download: they are left
    # for the next run, and that is not a failure.
    local countries=0 names=0
    if change_waiting; then geo_daily_later; return 0; fi
    if [[ -n $BLOCK_COUNTRIES || -n $BLOCK_EXTRA || -z $NAME_LISTS ]]; then act_update_lists || countries=$?; fi
    if (( countries == ACT_CONFLICT )); then geo_daily_later; return 0; fi
    if [[ -n $NAME_LISTS ]]; then act_update_name_lists daily || names=$?; fi
    if (( names == ACT_CONFLICT )); then geo_daily_later; names=0; fi
    (( countries == 0 && names == 0 ))
}
geo_daily_later() {
    info 'The lists are not updated now: a change of settings waits for its confirmation. The next daily run updates them.'
}
names_health() {
    # Unbound has the zone of blocked names, and the lists are renewed.
    local zone list date age oldest='' name=''
    names_in_use || return 0
    zone=$(grep -c ' CNAME \.$' "$UNBOUND_RPZ" 2>/dev/null) || zone=0
    if [[ ! -s $UNBOUND_RPZ ]] || ! grep -q '^rpz:' "$UNBOUND_CONF" 2>/dev/null; then
        check bad "Names should be blocked, but Unbound has no zone of them $S_ARROW sudo darban, then Settings > DNS on this server > 9"
        return 0
    fi
    check ok "DNS on this server blocks $(( zone / 2 )) names ($(name_lists_label "$NAME_LISTS"), and $(names_count_label "$NAMES_BLOCK") of your own)"
    for list in $NAME_LISTS; do
        date=$(name_list_value "$list" date)
        if [[ -z $oldest || ${date:-0000} < $oldest ]]; then oldest=${date:-0000}; name=$(name_list_title "$list"); fi
    done
    [[ -n $oldest ]] || return 0
    [[ $oldest != 0000 ]] || oldest=1970-01-01
    age=$(( ($(date -u +%s) - $(date -u -d "$oldest" +%s 2>/dev/null || echo 0)) / 86400 ))
    if (( age > 14 )); then
        check warn "The list $name is $age days old: its update fails $S_ARROW sudo systemctl status darban-geo.service"
    fi
}
