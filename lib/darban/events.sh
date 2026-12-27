#!/usr/bin/env bash
# Connection events: the queue, the worker, the client ledger and the sweep.
# A part of bin/darban, which sources it after lib/darban/paths.sh and lib/darban/config.sh.

# ---------- connection events ----------
# OpenVPN runs $EVENT_SCRIPT, as its own user, when a client connects and when a session ends. The script leaves one
# line in new/ of $EVENT_DIR, a tmpfs of its own. "darban events", which the queue's path unit starts as root, moves
# each entry to work/ under a name of its own, checks it there, where the script's user cannot reach it, applies it
# and deletes it. A malformed entry goes to bad/ with its reason; one that cannot be applied now stays for a later
# run. darban-core queue reads and changes the queue (internal/queue). "darban sweep", every five minutes, takes what is left, ends expired links, and ends the links of a client
# that is connected although no event said so. Both record the first connection of a user whose days wait for it, and count what
# the sessions moved: the event has the last numbers of one that ended, and the five-minute check asks for those of the open ones.
# The check refuses and disconnects a user whose time is up or whose volume is used up. A connection may end with the identity of the share its profile
# came from, when the profile carries one. The lines of server.conf that run the script, and the user it runs as,
# are the engine's: lib/darban/engine.sh.
events_units_installed() { [[ -e $UNIT_DIR/darban-events.path ]]; }
events_mounted() {
    # The queue is a tmpfs, and the folders inside it are ready: a path alone, on /run itself, is not enough.
    [[ $(findmnt -n -o FSTYPE "$EVENT_DIR" 2>/dev/null) == tmpfs && -e $EVENT_DIR/.mounted ]]
}
events_setup() {
    # darban events-setup (darban-events-setup.service): the folders of the queue inside its tmpfs, then the mark
    # the script waits for. Nothing is made on /run itself.
    local user group
    if [[ $(findmnt -n -o FSTYPE "$EVENT_DIR" 2>/dev/null) != tmpfs ]]; then darban_error "$EVENT_DIR is not a tmpfs mount; nothing was made."; return 1; fi
    if ! user=$(events_user) || ! group=$(events_group); then darban_error 'server.conf names a user or group this tool cannot use.'; return 1; fi
    rm -f -- "$EVENT_DIR/.mounted"
    install -d -o "$user" -g "$group" -m 700 "$EVENT_DIR/tmp" "$EVENT_DIR/new" || return 1
    install -d -o root -g root -m 700 "$EVENT_DIR/work" "$EVENT_DIR/bad" || return 1
    chmod 755 "$EVENT_DIR" || return 1
    : >"$EVENT_DIR/.mounted"
}
events_queue_ours() {
    # The folder the script writes in belongs to the user server.conf names: an entry of another owner is set aside.
    local user group
    user=$(events_user) && group=$(events_group) || return 1
    darban_link_is "$EVENT_DIR/new" "$user:$group" 700
}
events_queue_follow() {
    # After server.conf may have got another user: the queue is given to that user.
    if ! events_mounted || events_queue_ours; then return 0; fi
    systemctl restart darban-events-setup.service >/dev/null 2>&1
}
uptime_cs() {
    # Hundredths of a second since boot, as the event script reads them.
    local up
    read -r up _ </proc/uptime || return 1
    up=${up/./}
    up=${up#"${up%%[!0]*}"}
    printf '%s\n' "${up:-0}"
}
# The name of this run: its claimed entries are named after it, so no two runs ever pick the same name.
event_run_id() { local cs; cs=$(uptime_cs) || cs=0; printf '%s-%s\n' "$$" "$cs"; }
# The record of when each client was seen, $LEDGER_DIR/<ID>, is read and written by darban-core ledger only: a record
# that cannot be read stops what wanted it, and is left as it was (H6).
ledger_value() {
    # ledger_value <ID> <field>: one value from the record of a client, as when it was seen, the CA that issued it
    # (ca_id) or its name; 1 when it has none, or the record cannot be read.
    local row i
    local -a values=() keys=(first_seen last_seen last_connect last_address session_end session_received session_sent
        session_seconds session_start ca_id name)
    row=$("$DARBAN_CORE" ledger client get --dir "$LEDGER_DIR" --id "$1" 2>/dev/null) || return 1
    # By tabs: a name may hold spaces.
    IFS=$'\t' read -r -a values <<<"$row"
    [[ ${values[0]:-} == client ]] || return 1
    for i in "${!keys[@]}"; do
        if [[ ${keys[i]} == "$2" && ${values[i + 1]:--} != - ]]; then printf '%s\n' "${values[i + 1]}"; return 0; fi
    done
    return 1
}
ledger_client_set() {
    # ledger_client_set <ID> [--ca-id ID] [--name NAME]: the CA and the name in the record of a client, under the CA
    # lock. A record that cannot be read is left, and this fails.
    "$DARBAN_CORE" ledger client set --dir "$LEDGER_DIR" --id "$@"
}
ledger_apply() {
    # ledger_apply <events>: the events, one a line as events_take has them, applied to the records in one call, under the
    # CA lock. Each value of a record moves one way only, so an event applied twice, or two in another order, end the same.
    # Sets LEDGER_WHY[N] to '' when the Nth was applied, or to why it was not.
    local out kind n result why
    out=$(printf '%s' "$1" | "$DARBAN_CORE" ledger events --dir "$LEDGER_DIR" 2>/dev/null) || return 1
    while IFS=$'\t' read -r kind n result why; do
        [[ $kind == event && $n =~ ^[0-9]+$ ]] || continue
        if [[ $result == ok ]]; then LEDGER_WHY[n]=''; else LEDGER_WHY[n]=${why:-the client record could not be written}; fi
    done <<<"$out"
}
link_meta() {
    # link_meta <meta>: the fields of a link record this tool uses, read in one pass.
    local key value
    LM_NAME='' LM_EXPIRES='' LM_CREATED='' LM_BOOT='' LM_CS='' LM_US='' LM_SHARE=''
    [[ -f $1 && ! -L $1 ]] || return 1
    while IFS='=' read -r key value; do
        case $key in
            name) LM_NAME=$value ;; expires) LM_EXPIRES=$value ;; created) LM_CREATED=$value ;;
            created_boot) LM_BOOT=$value ;; created_cs) LM_CS=$value ;; created_us) LM_US=$value ;;
            share_id) LM_SHARE=$value ;;
        esac
    done <"$1" || return 1
    [[ -n $LM_NAME ]]
}
link_made_before() {
    # link_made_before <meta> <cn> <boot> <cs> <serial> [share]: true when a connection of <cn> at that moment ends
    # the link. A link records the boot and the hundredth of a second it was made at, a clock NTP cannot move. Made
    # in an earlier boot, it is older than any event in the queue, which is a tmpfs. Made at the very same hundredth,
    # it stays. Without that record, made before an update, only its time ends it. A link whose certificate this tool
    # cannot identify is never ended by an event: it stays until its time is up or it is deleted in menu 6, and the
    # diagnostics name it. The serial OpenVPN gives, and the share the profile names, when there are any, only
    # narrow this: a link holding another certificate of the same name, or another share, stays.
    local share
    link_meta "$1" || return 1
    [[ $LM_NAME == "$2" ]] || return 1
    [[ $LM_BOOT =~ ^[0-9a-f-]{36}$ && $LM_CS =~ ^[0-9]{1,12}$ ]] || return 1
    if [[ $LM_BOOT == "$3" ]] && (( 10#$4 <= 10#$LM_CS )); then return 1; fi
    share=$(share_serial "${1%.meta}.ovpn" "$2") || return 1
    if [[ $5 != - && $(darban_norm_serial "$5" 2>/dev/null) != "$share" ]]; then return 1; fi
    if [[ ${6:--} != - && $6 != "$LM_SHARE" ]]; then return 1; fi
    return 0
}
events_end_links() {
    # events_end_links <cn> <boot> <cs> <serial> <share>: ends each open link of the client made before this
    # connection. Without one, the lock of the link files is not needed at all.
    local meta
    local -a found=()
    [[ -d $LINK_DIR ]] || return 0
    for meta in "$LINK_DIR"/*.meta; do
        [[ -e $meta ]] || continue
        if link_made_before "$meta" "$@"; then found+=("$meta"); fi
    done
    (( ${#found[@]} > 0 )) || return 0
    links_locked events_drop_links "$@" "${found[@]}"
}
events_drop_links() {
    local cn=$1 boot=$2 cs=$3 serial=$4 share=$5 meta
    shift 5
    for meta; do
        # Read again under the lock: the link may have ended, or changed, since.
        link_made_before "$meta" "$cn" "$boot" "$cs" "$serial" "$share" || continue
        link_drop "$meta" || return 1
        audit "temporary link ended: $cn connected"
    done
}
kept_made_before() {
    # kept_made_before <cn> <boot> <cs> <serial> <share>: true when a connection of <cn> at that moment deletes its
    # kept file, by the same rules as a link. A file whose record is missing or no longer describes it, or names no
    # certificate, stays until the five-minute check gives it a record, or its time is up.
    share_record_read "$OUT_DIR/$1.ovpn" || return 1
    [[ $SR_BOOT =~ ^[0-9a-f-]{36}$ && $SR_CS =~ ^[0-9]{1,12}$ && -n $SR_SERIAL ]] || return 1
    if [[ $SR_BOOT == "$2" ]] && (( 10#$3 <= 10#$SR_CS )); then return 1; fi
    if [[ $4 != - && $(darban_norm_serial "$4" 2>/dev/null) != "$SR_SERIAL" ]]; then return 1; fi
    if [[ $5 != - && $5 != "$SR_ID" ]]; then return 1; fi
    return 0
}
events_end_kept() {
    # events_end_kept <cn> <boot> <cs> <serial> <share>: deletes the kept file of the client made before this
    # connection, under the CA lock the worker holds.
    valid_existing_name "$1" || return 0
    kept_made_before "$@" || return 0
    kept_file_drop "$1" "$1 connected" || return 1
    EXPIRE_DIRTY=1
}
event_apply() {
    # event_apply <kind> <cn> <boot> <cs> <us> <ip> <serial> <rx> <tx> <seconds> <start> <share> <address>: the links and the
    # kept file a connection ends, once its record of when the client was seen is written (ledger_apply); else EVENT_WHY
    # and 1. Applied first and deleted after, so a crash in between applies it again, which changes nothing more.
    [[ $1 == connect ]] || return 0
    if ! events_end_links "$2" "$3" "$4" "$7" "${12}" 2>/dev/null; then EVENT_WHY='the link files were busy'; return 1; fi
    if ! events_end_kept "$2" "$3" "$4" "$7" "${12}" 2>/dev/null; then EVENT_WHY='the kept file could not be deleted'; return 1; fi
}
eventlog_add() {
    # eventlog_add <kind> [profile] [detail]: one event for events.since (internal/eventlog), after what it tells has
    # happened. It never stops that. The connections go there together (darban-core queue finish).
    [[ -x $DARBAN_CORE ]] || return 0
    "$DARBAN_CORE" eventlog append --dir "$EVENTLOG_DIR" --kind "$1" ${2:+--profile "$2"} --users "$USERS_DIR" ${3:+--detail "$3"} >/dev/null 2>&1 || true
}
events_lock() {
    # events_lock [<seconds>]: the CA lock, without a word when it is not given within that time, 30 seconds by default; 0
    # does not wait. Every writer of the client records and the links takes it first. Never held while waiting
    # for anything else, so the menu waits for it a few seconds at most.
    if (( CA_LOCKED )); then return 0; fi
    darban_lock "${1:-30}" 2>/dev/null || return 1
    CA_LOCKED=1
}
events_shared() {
    # Fills SHARED of events_take with the name of each client that has an open link or a file kept on the server. One made
    # after this look is newer than the events in hand, so none of them would end it.
    local meta name
    for meta in "$LINK_DIR"/*.meta; do
        if [[ -e $meta ]] && link_meta "$meta"; then SHARED[$LM_NAME]=1; fi
    done
    for name in "${!SR_LIST[@]}"; do SHARED[$name]=1; done
}
events_take() {
    # One turn: takes what new/ and work/ hold and applies it, the oldest first by the clock inside each event. An event that
    # is not due yet waits. Each entry is read once, before the CA lock: its checks, its order and what is applied all come from
    # that one copy, so a change to the file afterwards, through a descriptor its writer kept open, changes nothing.
    # This run stops at EVENT_MAX entries or its deadline; what is left waits for the next run. 1 when the queue
    # cannot be read: nothing was lost.
    local out kind name look fields seen='' input='' said='' moved='' why n ended=0 busy=0 SR_LISTED=0
    local -a names=() entries=() event=() counted=() uncounted=() LEDGER_WHY=() USAGE_LATER=()
    local -A SR_LIST=() SHARED=()
    out=$("$DARBAN_CORE" queue take --dir "$EVENT_DIR" --run "$EVENT_RUN" --claim "$(( EVENT_MAX - EVENT_TAKEN ))" --limit "$(( EVENT_MAX - EVENT_DONE ))") || return 1
    while IFS=$'\t' read -r kind name look fields; do
        case $kind in
            taken) EVENT_TAKEN=$(( EVENT_TAKEN + name )) ;;
            rejected) audit "connection events set aside as malformed: $name; the last: $look" ;;
            left) EVENT_LEFT=1 ;;
            event)
                names+=("$name") entries+=("$fields") input+=$fields$'\n'
                # Each event is looked at for the first connection of a user once, when it is first read. One that waits
                # after that is not: the owner may have set the start anew meanwhile.
                # shellcheck disable=SC2206 # no field has a space or a glob character
                event=($fields)
                if [[ ${event[0]} == connect && $look == first ]]; then seen+="${event[1]} ${event[3]} ${event[4]} ${event[12]:--}"$'\n'; fi
                if [[ ${event[0]} == disconnect ]]; then
                    counted+=("${#names[@]}") moved+="ended ${event[1]} ${event[10]} ${event[7]} ${event[8]} ${event[12]:--}"$'\n'
                fi ;;
        esac
    done <<<"$out"
    (( ${#names[@]} > 0 )) || return 0
    if [[ -n $seen ]]; then users_connected "${seen%$'\n'}"; fi
    # What the sessions moved, before anything else of their ends: an event whose usage could not be written waits. One that is
    # applied again after that counts nothing more. Who connects next must find the counters there.
    if [[ -n $moved ]]; then moved+=$(usage_rest); else usage_meter_on || true; fi
    usage_count "${moved%$'\n'}" || true
    for (( n = 0; n < ${#counted[@]}; n++ )); do
        why=${USAGE_LATER[0]:-${USAGE_LATER[n + 1]:-}}
        if [[ -n $why ]]; then uncounted[counted[n]]="its usage: $why"; fi
    done
    # The records of when each client was seen first, all in one call, under the lock. Then the links and kept files the
    # connections end, for a client that has one, in turns of at most 50 under the lock. The kept files' records are
    # read once for the turn: one that changed since is read again (share_record_read).
    if events_lock; then
        ledger_apply "$input" || true
        share_records_load || true
        events_shared
    else
        busy=1
    fi
    for (( n = 1; n <= ${#names[@]}; n++ )); do
        if (( SECONDS >= EVENT_DEADLINE )); then EVENT_LEFT=1; break; fi
        EVENT_DONE=$(( EVENT_DONE + 1 )) name=${names[n - 1]} why=''
        # shellcheck disable=SC2206 # as above
        event=(${entries[n - 1]})
        if (( busy )); then why='the CA lock was busy'
        elif [[ -n ${uncounted[n]:-} ]]; then why=${uncounted[n]}
        elif [[ -z ${LEDGER_WHY[n]+set} ]]; then why='the client record could not be written'
        elif [[ -n ${LEDGER_WHY[n]} ]]; then why=${LEDGER_WHY[n]}
        elif [[ ${event[0]} == connect ]] && { (( ! SR_LISTED )) || [[ -n ${SHARED[${event[1]}]:-} ]]; }; then
            if (( ended > 0 && ended % 50 == 0 )); then
                ca_unlock
                if ! events_lock; then busy=1 why='the CA lock was busy'; fi
            fi
            ended=$(( ended + 1 ))
            if (( ! busy )) && ! event_apply "${event[@]}"; then why=$EVENT_WHY; fi
        fi
        if [[ -n $why ]]; then said+="later"$'\t'"$name"$'\t'"$why"$'\n'; else said+="done"$'\t'"$name"$'\t'"${event[0]}"$'\t'"${event[1]}"$'\n'; fi
    done
    ca_unlock
    # The log of events.since, and then the queue. An entry this does not reach is applied again by the next run.
    if [[ -n $said ]]; then
        printf '%s' "$said" | "$DARBAN_CORE" queue finish --dir "$EVENT_DIR" --log "$EVENTLOG_DIR" --users "$USERS_DIR" >/dev/null 2>&1 || true
    fi
}
users_connected() {
    # users_connected <lines>: the connections OpenVPN accepted, "<name> <cs> <us> <address in the tunnel>" each, as their events have them, the
    # oldest first; or "<name>" alone for a client that is connected now. The first connection of each user whose days wait
    # for it is recorded, once (darban-core users connected, under the users' lock): when the days began. Nobody else is
    # written. What cannot be recorded now is not tried again from the event: the five-minute check sees a client that is
    # still connected, and for one that is not the next connection counts.
    # The connections of a user with a volume limit join those the watcher watches, on a server where a session can be ended.
    local up out kind user at
    local -a watch=()
    [[ -d $USERS_DIR ]] || return 0
    up=$(uptime_cs) || return 0
    if engine_sessions_available; then watch=(--watch "$WATCH_DIR"); fi
    out=$(users_core connected --uptime "$up" "${watch[@]}" 2>/dev/null <<<"$1") || true
    while IFS=$'\t' read -r kind user at; do
        case $kind in
            started) audit "user's days began: $user, first connection at $(utc_minute "$at")" ;;
            watched) watch_counters yes || true ;;
        esac
    done <<<"$out"
}
events_worker_lock() {
    # events_worker_lock <seconds>: waits that long for another worker to finish, 0 for not at all; 1 if it did not.
    # The braces end 2>/dev/null with this line: on exec itself it would silence every later message of the process.
    { exec 7>>"$EVENT_DIR/$EVENT_WORKER_LOCK"; } 2>/dev/null || return 1
    if (( $1 > 0 )); then flock -w "$1" 7 2>/dev/null && return 0; else flock -n 7 2>/dev/null && return 0; fi
    exec 7>&-
    return 1
}
events_worker_unlock() { flock -u 7 2>/dev/null || true; exec 7>&-; }
# darban events: the worker, waiting for one already running.
events_worker() {
    if events_run "$EVENT_WORKER_WAIT"; then return 0; fi
    # The path unit starts this again at once while new/ holds something.
    sleep 5
    return 1
}
events_run() {
    # darban events (darban-events.service, started by the path unit while new/ holds something): takes what
    # OpenVPN left and applies it, until new/ is empty, or it has taken or applied EVENT_MAX entries, or
    # EVENT_SECONDS have passed. What is left then is not lost: entries still in new/ start it again by themselves,
    # and for those it took but did not apply, it leaves its mark in new/, which does the same.
    # events_run [seconds]: how long to wait for a worker already running, none by default. darban events waits:
    # returning at once, the path unit would start it again and again while new/ holds something. The sweep does
    # not: the worker that holds the lock takes what is waiting, and the sweep goes on with its own work. 1 when the queue
    # cannot be read.
    local before rc=0
    events_mounted || return 0
    events_worker_lock "${1:-0}" || return 0
    EVENT_RUN=$(event_run_id) EVENT_TAKEN=0 EVENT_DONE=0 EVENT_LEFT=0 EXPIRE_DIRTY=0
    EVENT_DEADLINE=$(( SECONDS + EVENT_SECONDS ))
    while :; do
        before=$EVENT_TAKEN
        events_take || { rc=1; break; }
        (( ! EVENT_LEFT && EVENT_TAKEN > before && EVENT_TAKEN < EVENT_MAX && SECONDS < EVENT_DEADLINE )) || break
    done
    if (( EVENT_LEFT )); then : >"$EVENT_DIR/new/$EVENT_RERUN" 2>/dev/null || true; fi
    # A kept file went: the timer now waits for the next one.
    if (( EXPIRE_DIRTY )) && events_lock; then expire_schedule || true; ca_unlock; fi
    EXPIRE_DIRTY=0
    events_worker_unlock
    return "$rc"
}
sweep_links() {
    # Expired links, and the files of a link whose record is gone for a minute, as the link service removes them
    # while it runs. Without it running, nothing else would; the address of a link is only ever removed by this tool.
    local meta file now
    now=$(date -u +%s)
    for meta in "$LINK_DIR"/*.meta; do
        [[ -e $meta ]] || continue
        if link_meta "$meta" && [[ $LM_EXPIRES =~ ^[0-9]+$ ]] && (( LM_EXPIRES > now )); then continue; fi
        link_drop "$meta" || return 1
        audit "temporary link ended: its time was up${LM_NAME:+: $LM_NAME}"
    done
    for file in "$LINK_DIR"/*.ovpn "$LINK_DIR"/*.tmp "$LINK_URL_DIR"/*; do
        meta=${file##*/}
        [[ -e $file && ! -e $LINK_DIR/${meta%.*}.meta ]] || continue
        if [[ -n $(find "$file" -maxdepth 0 -mmin +1 2>/dev/null) ]]; then rm -f -- "$file"; fi
    done
}
sweep_files() {
    # The files kept on the server, under the CA lock. One made before this version, or rewritten by something that
    # does not know records, gets a record now, and with it the whole time of Settings, once, in the journal. One
    # whose time is up goes, with the copy made for the SSH user. A record without its file goes. Only <name>.ovpn,
    # a regular file, of a name the CA knows: anything else there is someone else's.
    local file record name now serial remote listed=0 SR_LISTED=0
    local -A known=() SR_LIST=()
    now=$(date -u +%s)
    share_records_load || true
    for file in "$OUT_DIR"/*.ovpn; do
        [[ -f $file && ! -L $file ]] || continue
        if (( ! listed )); then
            while IFS=$'\t' read -r name _; do if [[ -n $name ]]; then known[$name]=1; fi; done < <(client_index_rows 2>/dev/null)
            listed=1
        fi
        name=${file##*/}; name=${name%.ovpn}
        valid_existing_name "$name" && [[ -n ${known[$name]:-} ]] || continue
        if ! share_record_read "$file"; then
            # A record that cannot be read is left as it is: the diagnostics name it.
            (( ! SR_DAMAGED )) || continue
            serial=$(share_serial "$file" "$name") || serial=''
            remote=$(grep -m1 '^remote ' "$file" 2>/dev/null) || remote=''
            share_record_write "$name" "$(openssl rand -hex 8)" "$serial" "$remote" || continue
            audit "profile kept on the server from before: $file, deleted in $(hours_label "$(link_hours)") or when $name connects"
            continue
        fi
        (( SR_EXPIRES <= now )) || continue
        kept_file_drop "$name" 'its time was up' || return 1
    done
    for record in "$OUT_DIR"/*.share; do
        [[ -f $record && ! -e ${record%.share}.ovpn ]] || continue
        rm -f -- "$record"
    done
    find "$OUT_DIR" -maxdepth 1 \( -name '.share.*' -o -name '.*.share.*' \) -mmin +10 -delete 2>/dev/null || true
    home_copy_sweep
    HC_DONE='' HC_KEPT=
}
connected_after() {
    # connected_after <rows of connected_rows> <name> <boot> <cs> <us>: true when <name> is connected now in a
    # session that began after a share made at that moment. The wall clock is trusted only when it has not jumped
    # since the share was made: its gap to the time since boot is the same within 2 seconds.
    local boot up now offset made since
    read -r boot </proc/sys/kernel/random/boot_id || return 1
    [[ $3 == "$boot" && $4 =~ ^[0-9]{1,12}$ && $5 =~ ^[0-9]{16}$ ]] || return 1
    up=$(uptime_cs) || return 1
    now=${EPOCHREALTIME//[!0-9]/}
    offset=$(( 10#$now / 10000 - 10#$up ))
    made=$(( 10#$5 / 10000 - 10#$4 - offset ))
    (( made >= -200 && made <= 200 )) || return 1
    since=$(awk -F '\t' -v n="$2" '$1==n && $4 ~ /^[0-9]+$/ && $4 > s {s=$4} END {print s + 0}' <<<"$1")
    (( since * 1000000 > 10#$5 ))
}
sweep_connected_links() {
    # sweep_connected_links <rows of connected_rows>: a client connected now ends the links made before its session
    # began, when no event did, because it was lost or events are off.
    local rows=$1 meta
    [[ -n $rows ]] || return 0
    for meta in "$LINK_DIR"/*.meta; do
        [[ -e $meta ]] || continue
        link_meta "$meta" || continue
        connected_after "$rows" "$LM_NAME" "$LM_BOOT" "$LM_CS" "$LM_US" || continue
        # A link with a certificate this tool cannot identify stays, as with an event.
        share_serial "${meta%.meta}.ovpn" "$LM_NAME" >/dev/null || continue
        link_drop "$meta" || return 1
        audit "temporary link ended: $LM_NAME connected (seen by the five-minute check, with no event)"
    done
}
sweep_connected_files() {
    # sweep_connected_files <rows of connected_rows>: the same for the files kept on the server, under the CA lock.
    local rows=$1 file name SR_LISTED=0
    local -A SR_LIST=()
    [[ -n $rows ]] || return 0
    share_records_load || true
    for file in "$OUT_DIR"/*.ovpn; do
        name=${file##*/}; name=${name%.ovpn}
        valid_existing_name "$name" && share_record_read "$file" && [[ -n $SR_SERIAL ]] || continue
        connected_after "$rows" "$name" "$SR_BOOT" "$SR_CS" "$SR_US" || continue
        kept_file_drop "$name" "$name connected (seen by the five-minute check, with no event)" || return 1
    done
}
profile_refused() {
    # profile_refused <name>: true only when the users say, for sure, that the profile may not be handed out now (H4).
    local out
    [[ -d $USERS_DIR ]] || return 1
    out=$(users_core servable --profile "$1" 2>&1) && return 1
    [[ $out == 'REFUSED: not_servable: '* || $out == 'REFUSED: user_expired: '* || $out == 'REFUSED: volume_used_up: '* ]]
}
sweep_unservable() {
    # The links and the files kept on the server of a profile whose user is suspended, past their time or past their
    # volume, or that is no longer active (H4), under the CA lock. The link service never reads the users, so this is what ends them.
    local meta file name
    for meta in "$LINK_DIR"/*.meta; do
        [[ -e $meta ]] || continue
        link_meta "$meta" && [[ -n $LM_NAME ]] || continue
        profile_refused "$LM_NAME" || continue
        links_locked link_drop "$meta" || return 1
        audit "temporary link ended: its user may not have it now: $LM_NAME"
    done
    for file in "$OUT_DIR"/*.ovpn; do
        [[ -e $file ]] || continue
        name=${file##*/}; name=${name%.ovpn}
        valid_existing_name "$name" && profile_refused "$name" || continue
        kept_file_drop "$name" 'its user may not have it now' || return 1
    done
}
limits_connected() {
    # limits_connected <denied|over|full|waiting> <what darban-core users denied said> <rows of engine_sessions>: the profiles of that
    # kind that are connected, one a line.
    awk -F '\t' -v k="$1" 'NR == FNR {if ($1 == k) want[$2] = 1; next} ($1 in want) && !said[$1]++ {print $1}' <(printf '%s\n' "$2") <(printf '%s\n' "$3")
}
sweep_users() {
    # The users as the CA has them (users_migrate), so that a server only programs manage does not wait for its menu. One
    # question without a lock while the CA is as it was. While something else holds the lock, or the CA cannot be read, the next
    # check does it, without a word; while a restore is unfinished, its end does.
    local seen
    [[ -d $USERS_DIR && ! -e $DARBAN_RESTORE_JOURNAL ]] || return 0
    # This command runs without the checks that read the serial (setup, lib/darban/config.sh).
    if [[ -z $SERVER_SERIAL ]]; then SERVER_SERIAL=$(darban_server_serial 2>/dev/null) || SERVER_SERIAL=''; fi
    seen=$(users_ca_seen) || return 0
    [[ $seen == changed ]] || return 0
    events_lock 0 || return 0
    # Asked again under the lock: a restore may have begun since.
    if [[ ! -e $DARBAN_RESTORE_JOURNAL ]]; then users_migrate || true; fi
    ca_unlock
}
sweep_limits() {
    # The limits of the users (G21), also on a server with no link and no file. What each open session moved is counted. A user
    # whose days wait for the first connection and who is connected has it recorded now, when no event did it; a user whose time is
    # up or whose volume is used up since the last check is refused from now on. The open session of every profile that must be refused ends, also that of a suspended user
    # whose session could not be ended when they were suspended. The list of the connections OpenVPN refuses is made again
    # when it is not what the users say: a lost file never lets a suspended user in for long. One read of the
    # users and no CA lock when nothing is to be done. Fills rows, asked and answered of sweep: OpenVPN is asked once. An answer also
    # says whom the watcher watches until the next check.
    local out name ended moved at
    local -a USAGE_LATER=()
    [[ -d $USERS_DIR ]] || return 0
    at=$(uptime_cs) || at=0
    sweep_ask
    moved=$(usage_open <<<"$rows")
    # Usage that cannot be written now is in OpenVPN's next answer too. The counters after the answer: what they say then is the mark
    # from which the rest of a session is counted when it ends.
    usage_count "$(printf '%s\n' "$moved"; usage_meter "$answered")" || true
    if [[ $answered == all ]]; then
        out=$(users_denied_watch "$at" "$moved" 2>/dev/null) || return 0
        if [[ $'\n'$out == *$'\nwatched\t'* ]]; then watch_counters yes || true; else watch_counters no; fi
    else
        # What the watcher has stays: it is as old as the last answer.
        out=$(users_denied 2>/dev/null) || return 0
    fi
    if [[ -n $rows ]]; then
        name=$(limits_connected waiting "$out" "$rows") || name=''
        if [[ -n $name ]]; then users_connected "$name"; fi
        name=$(limits_connected denied "$out" "$rows") || name=''
    fi
    ended=$(cat -- "$USERS_ENDED" 2>/dev/null) || ended=''
    # shellcheck disable=SC2046 # a profile's ID has no space or glob character
    if [[ -z ${name:-} && $(users_over "$out") == "$ended" ]] && engine_deny_is $(sed -n 's/^denied\t//p' <<<"$out"); then return 0; fi
    events_lock || return 0
    # Read again under the lock: the days may have changed since, or a user may have been resumed, whose session then stays.
    # The list goes first, so whoever is disconnected cannot come back. A session that cannot be ended is tried again at each
    # check without a word: only one that ended is in the audit log.
    denied_sync || warn "The list of the connections OpenVPN refuses could not be written: $DARBAN_DENIED. The next check tries again."
    users_ended_note
    if [[ -n $rows ]]; then
        while IFS= read -r name; do
            if [[ -n $name ]]; then act_session_end "$name" >/dev/null 2>&1 || true; fi
        done < <(limits_connected denied "$LIMITS_NOW" "$rows")
    fi
    ca_unlock
}
sweep_ask() {
    # Who is connected, into rows of sweep, asked once and before any lock is taken: the management interface may be slow,
    # and nothing waits on it. answered is all, or some when it did not answer (usage_rest).
    if (( asked )); then return 0; fi
    asked=1
    if engine_sessions_available; then
        rows=$(MGMT_TIMEOUT=3 engine_sessions 2>/dev/null) || { rows=''; answered=some; }
    fi
}
sweep_usage() {
    # What stays of the usage of a user who was deleted, the bytes of the last hours without a name, goes once it is older than
    # 24 hours. darban-core goes by the users' folder, so it never touches the usage of a user who is there, or whose record
    # is damaged; while a restore puts users back, it waits.
    [[ -d $USERS_DIR && ! -e $DARBAN_RESTORE_JOURNAL ]] || return 0
    users_core forget-usage >/dev/null 2>&1 || true
}
sweep_queue() {
    # What the script left half way, malformed entries older than a week, and more than the newest 100 of them.
    local file
    local -a kept=()
    [[ -d $EVENT_DIR/tmp && -d $EVENT_DIR/bad ]] || return 0
    find "$EVENT_DIR/tmp" -mindepth 1 -maxdepth 1 -mmin +10 -exec rm -rf -- {} + 2>/dev/null || true
    find "$EVENT_DIR/bad" -mindepth 1 -maxdepth 1 -mtime +7 -exec rm -rf -- {} + 2>/dev/null || true
    mapfile -t kept < <(find "$EVENT_DIR/bad" -mindepth 1 -maxdepth 1 ! -name '*.why' -printf '%T@\t%p\n' 2>/dev/null | sort -rn | cut -f2-)
    for file in "${kept[@]:100}"; do rm -rf -- "$file" "$file.why" 2>/dev/null || true; done
}
sweep() {
    # darban sweep (darban-sweep.timer: a minute after boot, then every five minutes; darban-expire.timer: when the
    # next kept file is due). Quick when there is nothing to do.
    local rows='' asked=0 answered=all files=0 unit
    # The watcher of the queue, failed for example under a burst of starts, is started again, and so are those of the volumes.
    if events_units_installed; then
        if systemctl is-failed --quiet darban-events.path 2>/dev/null; then
            systemctl reset-failed darban-events.path 2>/dev/null || true
            if systemctl start darban-events.path 2>/dev/null; then audit 'connection events: the queue watcher had failed, and was started again'; fi
        fi
        for unit in darban-watch.path darban-sweep.path; do
            if systemctl is-failed --quiet "$unit" 2>/dev/null; then
                systemctl reset-failed "$unit" "${unit%.path}.service" 2>/dev/null || true
                if systemctl start "$unit" 2>/dev/null; then audit "volume limits: $unit had failed, and was started again"; fi
            fi
        done
    fi
    events_run || true
    # First, so that the list of the refused connections is made from the users as the CA has them.
    sweep_users
    sweep_limits
    if compgen -G "$OUT_DIR/*.ovpn" >/dev/null || compgen -G "$OUT_DIR/*.share" >/dev/null || compgen -G "$OUT_DIR/.homecopy.*" >/dev/null; then files=1; fi
    if [[ -d $LINK_DIR ]] || (( files )); then
        sweep_ask
        if events_lock; then
            if [[ -d $LINK_DIR ]]; then
                links_locked sweep_links 2>/dev/null || true
                links_locked sweep_connected_links "$rows" 2>/dev/null || true
            fi
            if (( files )); then
                sweep_files 2>/dev/null || true
                sweep_connected_files "$rows" 2>/dev/null || true
                expire_schedule || true
            fi
            sweep_unservable 2>/dev/null || true
            ca_unlock
        fi
    fi
    # A renewal of the link certificate that was put off, when the change of settings it waited for ended without it.
    if [[ -e $LINK_REFRESH_DUE ]] && ! change_waiting && ca_lock 2>/dev/null; then link_refresh_finish || true; ca_unlock; fi
    sweep_link_cert
    # What finished restores replaced, once its time is over.
    if compgen -G "$PKI_BACKUP_DIR/pre-restore-*" >/dev/null && ca_lock 2>/dev/null; then pre_restore_prune || true; ca_unlock; fi
    restore_sweep
    sweep_usage
    sweep_queue
}
sweep_link_cert() {
    # A certificate taken from another tool, or from the owner's files, has no hook that says when it is renewed there. While
    # a link is open it is looked at here, so an open link does not end with the old one. One that is half written, or
    # cannot serve links, is left for the next check, without a word. While a change of settings waits, so is a good one.
    local cert='' key=''
    compgen -G "$LINK_DIR/*.meta" >/dev/null && [[ $(link_cert_source) == copied && -r $LINK_CERT_SOURCE ]] || return 0
    { IFS= read -r cert; IFS= read -r key; } <"$LINK_CERT_SOURCE" || return 0
    [[ -s $cert && -s $key ]] || return 0
    if cmp -s -- "$cert" "$LINK_CERT" && cmp -s -- "$key" "$LINK_KEY"; then return 0; fi
    if change_waiting || [[ $(cert_state "$cert" "$key" "$(domain)") != good ]]; then return 0; fi
    ca_lock 2>/dev/null || return 0
    # Asked again under the lock: a change may have begun to wait.
    if ! change_waiting; then reload_links_locked || true; fi
    ca_unlock
}
events_turn_on() { printf '%s\n' "sudo bash -c 'curl -fsSL https://github.com/$DARBAN_REPO/releases/download/v$DARBAN_VERSION/get.sh | bash -s -- --version v$DARBAN_VERSION'"; }
events_off_fix() {
    # What follows "is not refused" while the connection events are off: the command of Diagnostics, or why they cannot be on.
    local reason
    if reason=$(events_blocker); then printf ', and they cannot be turned on here: %s' "$reason"
    else printf '. To turn them on: %s, then run the same command again' "$(events_turn_on)"; fi
}
users_ca_health() {
    # Where the users are not what the CA says: nothing is changed here.
    local out kind id how name missing=0 revoked=0 foreign='' unsure=''
    local -a valid=()
    [[ -n $SERVER_SERIAL ]] || return 0
    out=$(users_core ca-check --pki "$DARBAN_PKI" --server-serial "$SERVER_SERIAL" 2>/dev/null) || return 0
    while IFS=$'\t' read -r kind id _ how; do
        case $kind in
            missing) missing=$((missing + 1)) ;;
            revoked) revoked=$((revoked + 1)) ;;
            valid) valid+=("$id") ;;
            unlisted)
                name=$(client_label "$id") || name=$id
                if [[ $how == foreign ]]; then foreign+="$name"$'\n'; else unsure+="$name"$'\n'; fi ;;
        esac
    done <<<"$out"
    if (( missing || revoked )); then
        check warn "The users are behind the CA: $missing valid certificate(s) without a user, and $revoked revoked profile(s) still listed as active. To put it right $S_ARROW sudo darban repair-crl"
    fi
    if (( ${#valid[@]} )); then
        check bad "${#valid[@]} profile(s) were revoked or removed here, but the CA has their certificates as valid, so they may connect: $(users_labels "${valid[@]}"). To revoke them again $S_ARROW menu 4, or sudo darban profile revoke ID --yes"
    fi
    if [[ -n $foreign ]]; then check warn "Profiles from another CA, which no longer connect: $(safe_text "$(printf '%s' "$foreign" | join_lines)"). To remove them from the lists $S_ARROW menu 2"; fi
    if [[ -n $unsure ]]; then check warn "Profiles the CA does not have, which may still connect: $(safe_text "$(printf '%s' "$unsure" | join_lines)"). Removing one makes OpenVPN refuse it $S_ARROW menu 2"; fi
}
watch_ready() {
    # What makes a volume limit act between two checks is on: the two path units, and where the kernel's counters are loaded only
    # for the watcher, those too.
    systemctl is-active --quiet darban-watch.path 2>/dev/null && systemctl is-active --quiet darban-sweep.path 2>/dev/null || return 1
    [[ ! -e $WATCH_DIR/users.json ]] || ! engine_moves_itself || nft list table ip darban_volume >/dev/null 2>&1
}
volume_health() {
    # volume_health <what darban-core users denied said> <rows of engine_sessions>: what stands in the way of the volume limits;
    # nothing when no user has one.
    local metered id names reason name how=''
    metered=$(sed -n 's/^metered\t//p' <<<"$1")
    [[ $metered =~ ^[0-9]+$ ]] || return 0
    while IFS= read -r id; do
        if [[ -n $id ]]; then check bad "What a user has used cannot be read: $USAGE_DIR/$id.json. Their volume limit does not act, and nothing more is counted for them. The other users are not affected $S_ARROW put the file back from a backup, or delete it: the count of this user then starts at 0"; fi
    done < <(sed -n 's/^unread\t//p' <<<"$1")
    if ! engine_deny_ready; then
        if reason=$(events_blocker); then reason=", since $reason"; else reason='' how=". To turn them on $S_ARROW $(events_turn_on)"; fi
        check warn "$metered user(s) have a volume limit, and OpenVPN does not refuse them once it is used up: connection events are off$reason. The five-minute check counts, and ends such a connection$how"
    fi
    if engine_kernel_moves && ! nft list table ip darban_volume >/dev/null 2>&1; then
        check warn "$metered user(s) have a volume limit, and the kernel's counters of this tool are not loaded, so what a connection moves in its last minutes may not be counted. The next five-minute check loads them; if this stays $S_ARROW sudo systemctl start darban-sweep.service, then sudo nft list table ip darban_volume"
    fi
    if ! watch_ready; then
        check warn "$metered user(s) have a volume limit, and nothing watches it between two five-minute checks, so a user can pass it by what their devices move in that time $S_ARROW sudo systemctl enable --now darban-watch.path darban-sweep.path, then sudo systemctl start darban-sweep.service"
    fi
    if ! engine_sessions_available; then
        check warn "$metered user(s) have a volume limit, and what an open connection moves is counted only when it ends: counting before needs $(engine_sessions_need) $S_ARROW sudo systemctl restart $DARBAN_UNIT"
    elif [[ $'\n'$1 == *$'\nfull\t'* && -n $2 ]]; then
        names=$(limits_connected full "$1" "$2" | while IFS= read -r name; do client_label "$name"; done | join_lines) || names=''
        if [[ -n $names ]]; then
            check warn "Connected although their volume is used up: $(safe_text "$names"). The next five-minute check ends it; if it stays $S_ARROW sudo systemctl restart $DARBAN_UNIT"
        fi
    fi
}
users_ahead_health() {
    # users_ahead_health <what darban-core users denied said>: the users whose days began at a time still to come, which nobody
    # chose. Nothing is put right here: only a person knows when the days began.
    local count names='' started name shown=0
    count=$(grep -c $'^ahead\t' <<<"$1") || return 0
    while IFS=$'\t' read -r _ _ started name; do
        if (( shown == 5 )); then names+=", and $((count - shown)) more"; break; fi
        names+="${names:+, }$name (from $(date -u -d "@$started" '+%Y-%m-%d %H:%M UTC'))"
        shown=$((shown + 1))
    done < <(grep $'^ahead\t' <<<"$1")
    check warn "$count user(s) have days that begin at a time still to come, which nobody set: $(safe_text "$names"). The clock of this server was likely ahead when it was recorded, so their days end too late. See with timedatectl that the clock is right now. Then set the day (UTC) their days really began, or first, for all their days to count from their next connection $S_ARROW sudo darban user set-start USER first|DATE"
}
limits_health() {
    # The users: a file that cannot be read, where they are not what the CA says, who is connected and should not be, and
    # what stands in the way of their volume and time limits; nothing of these when no user has one.
    local out limited reason rows='' names name id
    [[ -d $USERS_DIR ]] || return 0
    out=$(users_denied 2>/dev/null) || return 0
    while IFS= read -r id; do
        if [[ -n $id ]]; then check warn "The file of a user cannot be read: $USERS_DIR/$id.json. It is left as it was, and OpenVPN refuses what it refused of its profiles until then. The other users are not affected $S_ARROW put the file back from a backup"; fi
    done < <(sed -n 's/^damaged\t//p' <<<"$out")
    users_ca_health
    if [[ $'\n'$out == *$'\ndenied\t'* ]] && engine_sessions_available; then rows=$(engine_sessions 2>/dev/null) || rows=''; fi
    if [[ -n $rows ]]; then
        # Those whose time is up, or whose volume is used up, have a line of their own below.
        names=$(limits_connected denied "$(awk -F '\t' 'NR == FNR {if ($1 == "over" || $1 == "full") over[$2] = 1; next} $1 == "denied" && !($2 in over)' <(printf '%s\n' "$out") <(printf '%s\n' "$out"))" "$rows" \
            | while IFS= read -r name; do client_label "$name"; done | join_lines) || names=''
        if [[ -n $names ]]; then
            check warn "Connected although their connection is refused: $(safe_text "$names"). The next five-minute check ends it; if it stays $S_ARROW sudo systemctl restart $DARBAN_UNIT"
        fi
    fi
    volume_health "$out" "$rows"
    users_ahead_health "$out"
    limited=$(sed -n 's/^limited\t//p' <<<"$out")
    [[ $limited =~ ^[0-9]+$ ]] || return 0
    if ! engine_deny_ready; then
        if reason=$(events_blocker); then
            check warn "$limited user(s) have a time limit, and OpenVPN does not refuse their connections after its end: connection events are off, since $reason. The five-minute check ends such a connection"
        else
            check warn "$limited user(s) have a time limit, and OpenVPN does not refuse their connections after its end: connection events are off. The five-minute check ends such a connection. To turn them on $S_ARROW $(events_turn_on)"
        fi
    fi
    if ! engine_sessions_available; then
        check warn "$limited user(s) have a time limit, and a connection that is open at its end lasts until OpenVPN restarts: ending one needs $(engine_sessions_need) $S_ARROW sudo systemctl restart $DARBAN_UNIT"
    elif [[ $'\n'$out == *$'\nover\t'* && -n $rows ]]; then
        names=$(limits_connected over "$out" "$rows" | while IFS= read -r name; do client_label "$name"; done | join_lines) || names=''
        if [[ -n $names ]]; then
            check warn "Connected although their time is up: $(safe_text "$names"). The next five-minute check ends it; if it stays $S_ARROW sudo systemctl restart $DARBAN_UNIT"
        fi
    fi
}
events_health() {
    # The Diagnostics group "Connection events": what can be seen of the way from OpenVPN to this tool. A lost event
    # of a short connection cannot be seen; that link then lasts until it expires.
    local user value limit tasks count reason rows name since connect now late='' before=$((HEALTH_BAD + HEALTH_WARN)) reinstall
    reinstall=$(events_turn_on)
    if ! events_lines_on; then
        if events_units_installed; then
            if reason=$(events_blocker); then
                check info "Connection events are off: $reason. A link ends when it expires, or when the five-minute check sees the connection"
            else
                check info "Connection events are off. A link ends when it expires, or when the five-minute check sees the connection. To turn them on $S_ARROW $reinstall"
            fi
        fi
        return 0
    fi
    value=$(darban_conf_single script-security 2>/dev/null) || value=''
    if [[ $value != 2 && $value != 3 ]]; then
        check bad "server.conf runs $EVENT_SCRIPT at each connection, but script-security is ${value:-not set}, so OpenVPN refuses every connection $S_ARROW $reinstall"
    fi
    user=$(events_user) || user=$(safe_text "$(darban_conf_single user 2>/dev/null)")
    if [[ ! -f $EVENT_SCRIPT ]] || ! runuser -u "$user" -- test -x "$EVENT_SCRIPT" 2>/dev/null; then
        check bad "server.conf runs $EVENT_SCRIPT as $user at each connection, but $user cannot run it, so connections may be refused $S_ARROW $reinstall"
    fi
    if ! events_units_installed; then
        check info 'Connection events are not processed: their systemd units are not installed. A link ends when it expires'
        return 0
    fi
    if ! events_mounted; then
        check bad "The event queue $EVENT_DIR is not mounted, so connections are not seen $S_ARROW sudo systemctl restart darban-events-setup.service"
    else
        if ! systemctl is-active --quiet darban-events.path 2>/dev/null; then
            check bad "The queue watcher darban-events.path is not running, so connections are not seen $S_ARROW sudo systemctl restart darban-events.path"
        fi
        if ! events_queue_ours; then
            check bad "The event queue $EVENT_DIR/new is not a folder of $user, the user OpenVPN runs as, so connections are not seen $S_ARROW sudo systemctl restart darban-events-setup.service"
        fi
        count=$(find "$EVENT_DIR/new" "$EVENT_DIR/work" -mindepth 1 -maxdepth 1 ! -name '*.next' -mmin +10 2>/dev/null | wc -l) || count=0
        if (( count > 0 )); then
            reason=$(cat "$EVENT_DIR"/work/*.next 2>/dev/null | awk '{$1=""; $2=""; sub(/^ +/, ""); r=$0} END {print r}') || reason=''
            check bad "$count connection event(s) waited more than 10 minutes${reason:+ (the last failure: $reason)} $S_ARROW sudo journalctl -u darban-events.service -n 30"
        fi
        if read -r value count < <(df --output=avail,iavail "$EVENT_DIR" 2>/dev/null | tail -n 1) && [[ $value =~ ^[0-9]+$ && $count =~ ^[0-9]+$ ]] && (( value < 64 || count < 16 )); then
            check bad "The event queue $EVENT_DIR is full, so new connections are not seen $S_ARROW sudo journalctl -u darban-events.service -n 30"
        fi
        count=$(find "$EVENT_DIR/bad" -mindepth 1 -maxdepth 1 ! -name '*.why' 2>/dev/null | wc -l) || count=0
        if (( count > 0 )); then check warn "$count malformed connection event(s) were set aside in $EVENT_DIR/bad $S_ARROW sudo journalctl -t darban"; fi
    fi
    if [[ $(sysctl -n fs.protected_hardlinks 2>/dev/null) != 1 ]]; then
        check warn "The kernel lets a user link files it does not own, so a malformed connection event could point at one; such entries are set aside $S_ARROW sudo sysctl -w fs.protected_hardlinks=1"
    fi
    if ! systemctl is-active --quiet darban-sweep.timer 2>/dev/null; then
        check bad "The five-minute check darban-sweep.timer is not active, so an expired link can stay $S_ARROW sudo systemctl enable --now darban-sweep.timer"
    fi
    limit=$(systemctl show -p LimitNPROC --value "$DARBAN_UNIT" 2>/dev/null) || limit=''
    tasks=$(systemctl show -p TasksMax --value "$DARBAN_UNIT" 2>/dev/null) || tasks=''
    count=$(pgrep -c -u "$user" 2>/dev/null) || count=${count:-0}
    if [[ $limit =~ ^[0-9]+$ ]] && (( limit <= 64 )); then
        check bad "OpenVPN's service lets $user run only $limit processes (LimitNPROC), and $user runs $count now, so the script may fail and refuse connections $S_ARROW remove that limit from $DARBAN_UNIT"
    else
        check info "Process limits of OpenVPN: LimitNPROC ${limit:-unknown}, TasksMax ${tasks:-unknown}; $user runs $count process(es)"
    fi
    # A session the server lists for over a minute, with no connect event since it began.
    if engine_sessions_available && rows=$(engine_sessions 2>/dev/null) && [[ -n $rows ]]; then
        now=$(date -u +%s)
        while IFS=$'\t' read -r name _ _ since _; do
            [[ $since =~ ^[0-9]+$ ]] && (( now - since > 60 )) || continue
            connect=$(ledger_value "$name" last_connect) || connect=0
            if (( 10#$connect / 1000000 + 5 < since )); then late+="$name"$'\n'; fi
        done <<<"$rows"
        late=$(printf '%s' "$late" | join_lines)
        if [[ -n $late ]]; then
            check warn "Connected, but no connection event was seen: $(safe_text "$late"). Their open links end at the next five-minute check"
        fi
    fi
    if (( HEALTH_BAD + HEALTH_WARN == before )); then check ok 'Connection events are seen: a link ends at the first connection'; fi
}
eventlog_health() {
    # The log of events.since: a damaged line stops both its readers and its writer, and nothing else says so. Nothing is
    # changed here; the repair is the owner's, and keeps the damaged file.
    local why rc=0
    [[ -d $EVENTLOG_DIR ]] || return 0
    why=$("$DARBAN_CORE" eventlog check --dir "$EVENTLOG_DIR" 2>&1 >/dev/null) || rc=$?
    (( rc == 1 )) || return 0
    check warn "The log of events cannot be read, so new events are not written and programs do not get them: $(safe_text "${why#ERROR: }"). To repair it, keeping the damaged file beside it $S_ARROW sudo $DARBAN_CORE eventlog repair --dir $EVENTLOG_DIR"
}
ledger_health() {
    # Records that cannot be read: each stops what wants it, and is left as it is, so only the owner can end it. A
    # client's record only says when it was seen: a warning. A kept file's holds a key past its time: a problem. Says
    # nothing when there is none.
    local clients shares
    clients=$("$DARBAN_CORE" ledger client check --dir "$LEDGER_DIR" 2>/dev/null | awk -F '\t' '$1 == "damaged" {print $2}' | join_lines) || clients=''
    shares=$(share_record_damaged | join_lines) || shares=''
    if [[ -n $clients ]]; then
        check warn "The record of when these clients were seen cannot be read, so their connections are not recorded: $(safe_text "$clients") $S_ARROW delete each from $LEDGER_DIR, and it starts again"
    fi
    if [[ -n $shares ]]; then
        check bad "The record of these profiles kept on the server cannot be read, so they are not deleted on time: $(safe_text "$shares") $S_ARROW delete each <name>.share from $OUT_DIR, and the five-minute check makes it again"
    fi
}
last_seen_label() {
    # last_seen_label <variable> <name> <online list> <events on> <last_seen from the client's record, or -> <now>:
    # sets the variable to now, "12 min ago", "3 h ago", "5 d ago", never, or - when this server does not record it.
    # No subshell, so the list could call it for each of a thousand clients. darban-core lays out the list now
    # (lastSeen, internal/caindex/table.go); the test of its table compares it with the list this laid out.
    local seconds
    if [[ $3 == *$'\n'"$2"$'\n'* ]]; then printf -v "$1" 'now'; return 0; fi
    if [[ ! $5 =~ ^[0-9]{16}$ ]]; then
        if (( $4 )); then printf -v "$1" 'never'; else printf -v "$1" -- '-'; fi
        return 0
    fi
    seconds=$(( $6 - 10#$5 / 1000000 ))
    (( seconds >= 0 )) || seconds=0
    if (( seconds < 3600 )); then printf -v "$1" '%d min ago' $(( seconds < 60 ? 1 : seconds / 60 ))
    elif (( seconds < 86400 )); then printf -v "$1" '%d h ago' $(( seconds / 3600 ))
    else printf -v "$1" '%d d ago' $(( seconds / 86400 )); fi
}
