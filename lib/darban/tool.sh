#!/usr/bin/env bash
# The tool itself: updates, the way back, about, and removing it.
# A part of bin/darban, which sources it after lib/darban/paths.sh and lib/darban/config.sh.

valid_version() { [[ $1 =~ ^[0-9]+\.[0-9]+\.[0-9]+(-(alpha|beta|rc)\.[0-9]+)?$ ]]; }
version_is_newer() {
    # version_is_newer A B: true when A is newer. sort -V alone would put 1.0.0-rc.1 after 1.0.0.
    local a=$1 b=$2 base_a=${1%%-*} base_b=${2%%-*}
    [[ $a != "$b" ]] || return 1
    if [[ $base_a != "$base_b" ]]; then
        [[ $(printf '%s\n%s\n' "$base_a" "$base_b" | sort -V | tail -n 1) == "$base_a" ]]
        return
    fi
    # The same base: a final release is newer than any pre-release of it.
    if [[ $a == "$base_a" ]]; then return 0; fi
    if [[ $b == "$base_b" ]]; then return 1; fi
    [[ $(printf '%s\n%s\n' "$a" "$b" | sort -V | tail -n 1) == "$a" ]]
}
release_fetch() {
    # release_fetch <url> <header file>: the body, or curl's code. The headers tell why GitHub refused.
    curl -fsSL --proto '=https' --proto-redir '=https' --tlsv1.2 --max-time 20 -D "$2" "$1"
}
latest_release_version() {
    # latest_release_version [header file]: a final version is offered only final versions. A test version
    # follows test versions too, so a release candidate can be updated to the next one, and then to the final one.
    local headers=${1:-/dev/null}
    if [[ $DARBAN_VERSION == *-* ]]; then newest_release_version "$headers"; return; fi
    release_fetch "$DARBAN_URL/releases/latest/download/VERSION" "$headers"
}
newest_release_version() {
    # The highest version among the published releases, test versions included. GitHub lists no drafts here.
    local list tag newest=''
    list=$(release_fetch "https://api.github.com/repos/$DARBAN_REPO/releases?per_page=20" "${1:-/dev/null}") || return
    while IFS= read -r tag; do
        tag=${tag#v}
        valid_version "$tag" || continue
        if [[ -z $newest ]] || version_is_newer "$tag" "$newest"; then newest=$tag; fi
    done < <(grep -o '"tag_name": *"v[^"]*"' <<<"$list" | sed 's/^.*"\(v[^"]*\)"$/\1/')
    [[ -n $newest ]] || return 22
    printf '%s\n' "$newest"
}
github_wait() {
    # github_wait <header file>: the seconds GitHub asked to wait, when it refused because of its limit. That
    # limit counts every program on this server's address that has no token, the VPN clients' traffic included.
    [[ -s $1 ]] || return 0
    tr -d '\r' <"$1" | awk -v now="$(date -u +%s)" '
        /^HTTP\// { status = $2; after = ""; reset = ""; left = "" }
        tolower($1) == "retry-after:" { after = $2 }
        tolower($1) == "x-ratelimit-reset:" { reset = $2 }
        tolower($1) == "x-ratelimit-remaining:" { left = $2 }
        END {
            if (status != 429 && !(status == 403 && (after != "" || left == "0"))) exit
            if (after ~ /^[0-9]+$/) print after + 0
            else if (reset ~ /^[0-9]+$/ && reset + 0 > now + 0) print reset - now
            else print 60
        }'
}
update_record_success() {
    [[ $UPDATE_CHECK == yes ]] || return 0
    local temp
    temp=$(mktemp "$UPDATE_CACHE.XXXXXX") || return 1
    if printf '%s\n' "$1" >"$temp" && mv -f -- "$temp" "$UPDATE_CACHE"; then rm -f -- "$UPDATE_FAILED"; return 0; fi
    rm -f -- "$temp"
    return 1
}
update_record_failure() {
    # update_record_failure <seconds until the next try> <reason>: the version known before stays.
    [[ $UPDATE_CHECK == yes ]] || return 0
    printf '%s %s\n' "$(( $(date -u +%s) + $1 ))" "$2" >"$UPDATE_FAILED" 2>/dev/null || true
}
check_release() {
    # Asks GitHub for the newest release and remembers the answer. RELEASE_STATE is new, current, none (no
    # release for this channel yet), limited (GitHub asked to wait RELEASE_WAIT seconds), offline, or bad.
    local headers rc=0
    RELEASE_LATEST='' RELEASE_WAIT=0 RELEASE_STATE=offline
    headers=$(mktemp) || return 1
    # curl's own error line would read like a failure, and the caller says what it means.
    RELEASE_LATEST=$(latest_release_version "$headers" 2>/dev/null) || rc=$?
    RELEASE_WAIT=$(github_wait "$headers")
    rm -f -- "$headers"
    if [[ -n $RELEASE_WAIT ]]; then
        RELEASE_STATE=limited
        update_record_failure "$(( RELEASE_WAIT > UPDATE_RETRY ? RELEASE_WAIT : UPDATE_RETRY ))" limited
        return 1
    fi
    RELEASE_WAIT=0
    # curl reports an HTTP error as 22: GitHub answered, and no release for this channel is there.
    if (( rc == 22 )); then RELEASE_STATE=none; update_record_success "$DARBAN_VERSION"; return 0; fi
    if (( rc != 0 )); then update_record_failure "$UPDATE_RETRY" offline; return 1; fi
    if ! valid_version "$RELEASE_LATEST"; then RELEASE_STATE=bad; update_record_failure "$UPDATE_RETRY" bad; return 1; fi
    update_record_success "$RELEASE_LATEST"
    if version_is_newer "$RELEASE_LATEST" "$DARBAN_VERSION"; then RELEASE_STATE=new; else RELEASE_STATE=current; fi
}
update_check_due() {
    local now next='' reason='' checked
    now=$(date -u +%s)
    if [[ -s $UPDATE_FAILED ]]; then
        read -r next reason <"$UPDATE_FAILED" || true
        # A damaged record, or one written while the clock was wrong, never stops the checks for long.
        if [[ $next =~ ^[0-9]+$ ]] && (( now < next && next - now <= 2 * UPDATE_EVERY )); then return 1; fi
        return 0
    fi
    checked=$(stat -c %Y -- "$UPDATE_CACHE" 2>/dev/null) || return 0
    (( now - checked >= UPDATE_EVERY || checked > now ))
}
update_check_alone() {
    # update_check_alone <function>: runs it in this shell, which must end with it, unless another check runs now.
    if ! mkdir -- "$UPDATE_LOCK" 2>/dev/null; then
        # A lock left by a check that was killed is old: a running check takes about 20 seconds at most.
        [[ -n $(find "$UPDATE_LOCK" -maxdepth 0 -mmin +2 2>/dev/null) ]] || return 0
        touch -- "$UPDATE_LOCK" || return 0
    fi
    trap 'rmdir -- "$UPDATE_LOCK" 2>/dev/null' EXIT
    "$1"
}
start_update_check() {
    # In the background, when the menu starts and the last check is older than an hour, or a failed one is
    # due again. One check at a time, even with two menus open.
    UPDATE_PID=''
    [[ $UPDATE_CHECK == yes ]] || return 0
    command -v curl >/dev/null || return 0
    update_check_due || return 0
    ( update_check_alone check_release ) >/dev/null 2>&1 </dev/null &
    UPDATE_PID=$!
    disown
}
wait_for_update_check() {
    # The first screen waits up to two seconds, so a release found now is shown at once. Without internet, it
    # waits only when a failed check is due again.
    local tries=20
    [[ -n ${UPDATE_PID:-} ]] || return 0
    while (( tries-- > 0 )) && kill -0 "$UPDATE_PID" 2>/dev/null; do sleep 0.1; done
}
update_check_running() { [[ -n ${UPDATE_PID:-} ]] && kill -0 "$UPDATE_PID" 2>/dev/null; }
available_update() {
    # Prints a newer version known from the last check that worked; nothing otherwise.
    local cached=''
    [[ $UPDATE_CHECK == yes && -s $UPDATE_CACHE ]] || return 0
    IFS= read -r cached <"$UPDATE_CACHE" || true
    if valid_version "$cached" && version_is_newer "$cached" "$DARBAN_VERSION"; then printf '%s\n' "$cached"; fi
}
update_summary() {
    # One of four: the notice is off, a new version, up to date, or not known (never checked, or the last
    # check failed).
    local e checked next='' reason=''
    if [[ $UPDATE_CHECK != yes ]]; then printf 'notice off\n'; return; fi
    if e=$(available_update) && [[ -n $e ]]; then printf 'v%s is available\n' "$e"; return; fi
    if [[ -s $UPDATE_FAILED ]]; then
        read -r next reason <"$UPDATE_FAILED" || true
        case $reason in
            limited) e='GitHub asked this server to wait' ;;
            bad) e='the release did not state a version' ;;
            *) e='GitHub could not be reached' ;;
        esac
        if [[ $next =~ ^[0-9]+$ ]]; then e+=", next try $(date -u -d "@$next" '+%H:%M UTC')"; fi
        if [[ -s $UPDATE_CACHE ]] && checked=$(stat -c %Y -- "$UPDATE_CACHE" 2>/dev/null); then
            e+="; up to date on $(date -u -d "@$checked" '+%Y-%m-%d')"
        fi
        printf 'not checked: %s\n' "$e"
        return
    fi
    if [[ -s $UPDATE_CACHE ]] && checked=$(stat -c %Y -- "$UPDATE_CACHE" 2>/dev/null); then
        printf 'up to date, checked %s\n' "$(date -u -d "@$checked" '+%Y-%m-%d %H:%M UTC')"
        return
    fi
    printf 'not checked yet\n'
}
data_format_raised() {
    # data_format_raised <data format of a release>: it is newer than this server's, so an update to it has no way back.
    local have
    have=$(darban_data_format)
    if (( have < DARBAN_DATA_FORMAT )); then have=$DARBAN_DATA_FORMAT; fi
    (( 10#$1 > have ))
}
update_raises_data_format() {
    # update_raises_data_format <version>: the release says it keeps the data in a newer format than this server's. A
    # release without that file, or one that cannot be read, says nothing, and so does this.
    local format
    format=$(curl -fsSL --proto '=https' --proto-redir '=https' --tlsv1.2 --max-time 20 "$DARBAN_URL/releases/download/v$1/DATA-FORMAT" 2>/dev/null | head -c 8 | tr -d '[:space:]') || return 1
    [[ $format =~ ^[0-9]{1,3}$ ]] || return 1
    data_format_raised "$format"
}
update_detail() {
    # update_detail <version>: what is kept of that release, in UPDATE_FORMAT and UPDATE_PUBLISHED; 1 when nothing is.
    local version=''
    UPDATE_FORMAT='' UPDATE_PUBLISHED=''
    if [[ -s $UPDATE_DETAILS ]]; then read -r version UPDATE_FORMAT UPDATE_PUBLISHED <"$UPDATE_DETAILS" || true; fi
    [[ $version == "$1" && $UPDATE_FORMAT =~ ^[0-9]{1,3}$ && $UPDATE_PUBLISHED =~ ^[0-9]{1,12}$ ]]
}
update_fetch_detail() {
    # update_fetch_detail <version>: asks the release for its data format, and keeps it with the time that file was
    # published. A release without the file names no format. 1: GitHub did not answer, which is recorded as a failed check.
    local headers format rc=0 wait stamp published=0 temp
    headers=$(mktemp) || return 1
    format=$(release_fetch "$DARBAN_URL/releases/download/v$1/DATA-FORMAT" "$headers" 2>/dev/null | head -c 8 | tr -d '[:space:]') || rc=$?
    wait=$(github_wait "$headers")
    stamp=$(tr -d '\r' <"$headers" | awk '/^HTTP\// {at = ""} tolower($1) == "last-modified:" {sub(/^[^ ]* */, ""); at = $0} END {print at}')
    rm -f -- "$headers"
    if [[ -n $wait ]]; then update_record_failure "$(( wait > UPDATE_RETRY ? wait : UPDATE_RETRY ))" limited; return 1; fi
    if (( rc != 0 && rc != 22 )); then update_record_failure "$UPDATE_RETRY" offline; return 1; fi
    if (( rc != 0 )) || [[ ! $format =~ ^[0-9]{1,3}$ ]]; then format=0; fi
    if (( rc == 0 )) && [[ $stamp =~ ^[A-Z][a-z]{2},\ [0-9]{2}\ [A-Z][a-z]{2}\ [0-9]{4}\ [0-9:]{8}\ GMT$ ]]; then
        published=$(date -u -d "$stamp" +%s 2>/dev/null) || published=0
    fi
    temp=$(mktemp "$UPDATE_DETAILS.XXXXXX") || return 1
    if printf '%s %s %s\n' "$1" "$((10#$format))" "$published" >"$temp" && mv -f -- "$temp" "$UPDATE_DETAILS"; then return 0; fi
    rm -f -- "$temp"
    return 1
}
update_renew() {
    # The check of the menu when it is due, and what is kept of the release it found. A check that failed is not
    # repeated before its time, and neither is the second part.
    local latest
    if update_check_due; then check_release || true; fi
    latest=$(available_update)
    if [[ -n $latest && ! -s $UPDATE_FAILED ]] && ! update_detail "$latest"; then update_fetch_detail "$latest" || true; fi
}
update_known() {
    # update_known: what the last check found, without asking anybody: UPDATE_STATE is new, with the version in
    # UPDATE_OFFERED and the rest in UPDATE_FORMAT and UPDATE_PUBLISHED, current, off (this server does not look for
    # releases), unknown (it never looked), or why the last check failed: limited, offline or bad. UPDATE_CHECKED is when
    # a check last worked, 0 for never. A release of which only the version is known is not offered yet.
    local reason='' kept=''
    UPDATE_STATE=off UPDATE_OFFERED='' UPDATE_CHECKED=0
    [[ $UPDATE_CHECK == yes ]] || return 0
    if [[ -s $UPDATE_CACHE ]]; then IFS= read -r kept <"$UPDATE_CACHE" || true; fi
    # A damaged answer is none, and never "up to date".
    if valid_version "$kept"; then UPDATE_CHECKED=$(stat -c %Y -- "$UPDATE_CACHE" 2>/dev/null) || UPDATE_CHECKED=0; fi
    UPDATE_OFFERED=$(available_update)
    if [[ -n $UPDATE_OFFERED ]] && update_detail "$UPDATE_OFFERED"; then UPDATE_STATE=new; return 0; fi
    if [[ -s $UPDATE_FAILED ]]; then
        read -r _ reason <"$UPDATE_FAILED" || true
        case $reason in limited|bad) UPDATE_STATE=$reason ;; *) UPDATE_STATE=offline ;; esac
    elif [[ -n $UPDATE_OFFERED || $UPDATE_CHECKED == 0 ]]; then
        UPDATE_STATE=unknown
    else
        UPDATE_STATE=current
    fi
    UPDATE_OFFERED=''
}
act_update_versions() {
    # act_update_versions: the versions this server can go to, for the machine interface and darban update list. GitHub is
    # asked only when a check is due, as when the menu starts, and never while one runs. Nothing is installed or taken:
    # no lock. Records: versions <state> <when the last check worked> <version installed>; release <version> <when> <yes|no:
    # no way back from it>; previous <version> <yes|no: it can be put back>.
    local newest raises=no possible=yes
    if [[ $UPDATE_CHECK == yes ]] && command -v curl >/dev/null; then
        ( update_check_alone update_renew ) >/dev/null 2>&1 </dev/null || true
    fi
    update_known
    record versions "$UPDATE_STATE" "$UPDATE_CHECKED" "$DARBAN_VERSION"
    if [[ $UPDATE_STATE == new ]]; then
        if data_format_raised "$UPDATE_FORMAT"; then raises=yes; fi
        record release "$UPDATE_OFFERED" "$UPDATE_PUBLISHED" "$raises"
    fi
    newest=$(previous_stored_version)
    if [[ -n $newest ]]; then
        stored_reads_data "$newest" || possible=no
        record previous "$(stored_version "$newest")" "$possible"
    fi
}
show_release_notes() {
    # Escape sequences are removed: this text comes from the network and goes straight to a root terminal.
    local notes
    notes=$(curl -fsSL --proto '=https' --proto-redir '=https' --tlsv1.2 --max-time 20 "$DARBAN_URL/releases/download/v$1/RELEASE-NOTES.txt" 2>/dev/null | LC_ALL=C tr -d '\000-\010\013-\037\177') || notes=''
    say
    if [[ -n $notes ]]; then
        printf '%sWhat is new in v%s:%s\n' "$C_BOLD" "$1" "$C_RESET" || true
        printf '%s\n' "$notes" | head -n 25
    else
        info "Release notes: $DARBAN_URL/releases/tag/v$1"
    fi
}
scr_update_tool() {
    local latest
    command -v curl >/dev/null || { fail 'curl is required to check for updates.'; return 1; }
    kv Installed "v$DARBAN_VERSION"
    info "Checking the latest release of $DARBAN_REPO${S_ELL}"
    # The answer is kept, so the menu's notice says the same as this check.
    check_release || true
    case $RELEASE_STATE in
        none)
            ok "v$DARBAN_VERSION is up to date. No stable release is published yet."
            info "Releases: $DARBAN_URL/releases"
            return 0 ;;
        limited)
            fail "GitHub asks this server to wait $(( (RELEASE_WAIT + 59) / 60 )) minutes before the next check. Its limit counts every program on this server's address, the VPN clients' traffic included."
            return 1 ;;
        offline) fail 'Could not reach GitHub. Check the internet connection of this server.'; return 1 ;;
        bad) fail 'The release does not state a valid version.'; return 1 ;;
    esac
    latest=$RELEASE_LATEST
    kv Latest "v$latest"
    if ! version_is_newer "$latest" "$DARBAN_VERSION"; then
        ok 'This is the latest version.'
        return 0
    fi
    show_release_notes "$latest"
    say
    # A release that keeps the data in a newer format than this server has cannot be undone by Restore previous version.
    if update_raises_data_format "$latest"; then
        warn "This update changes how the server keeps its data. After it, going back to v$DARBAN_VERSION will not be possible: that version cannot read the new data, and Restore previous version will refuse."
        say
    fi
    if events_lines_on || events_blocker >/dev/null; then
        info 'Only this tool is replaced. OpenVPN is not restarted, and clients, the PKI and the CRL stay as they are.'
    else
        info 'Only this tool is replaced, and OpenVPN restarts once to turn on connection events: connected users drop for a few seconds and reconnect by themselves. Clients, the PKI and the CRL stay as they are.'
    fi
    say
    confirm_choice "Install v$latest now?" 'No, keep this version' "Install v$latest" caution "$latest" || { cancelled; return 0; }
    act_update_install "$latest"
    say
    ok "Updated to v$latest. Start it again: $(cmd sudo darban)"
    exit "$RC_QUIT"
}
update_files_mark() {
    # update_files_mark: what the files an install replaces first and last hold now.
    cksum -- "$DARBAN_CORE" "$DARBAN_LIB/common.sh" "$SBIN_DIR/darban" 2>/dev/null || true
}
act_update_install() {
    # act_update_install <version>: that release of this tool, installed by its get.sh. Record: updated <version>.
    # ACT_INVALID: not a version; 1: the update failed and replaced nothing, so the tool that runs is the old one: start
    # it again. ACT_PARTIAL: it failed after it had replaced files of this tool.
    local before
    valid_version "$1" || { warn "$1 is not a version."; return "$ACT_INVALID"; }
    before=$(update_files_mark)
    if ! bash "$DARBAN_LIB/get.sh" --version "v$1"; then
        audit "update to v$1 failed"
        if [[ $(update_files_mark) != "$before" ]]; then
            fail "The update to v$1 stopped after it had replaced files of this tool. See the messages above, and run it again."
            return "$ACT_PARTIAL"
        fi
        fail 'The update failed. See the messages above.'
        return 1
    fi
    record updated "$1"
    audit "updated: v$DARBAN_VERSION -> v$1"
}
previous_stored_version() {
    # previous_stored_version: the folder of the version the latest update replaced, by the order the installs gave
    # their copies and not by their names, which come from the clock. Prints nothing when none is stored.
    local dir newest=''
    if [[ -d $BACKUP_ROOT ]]; then
        while IFS= read -r dir; do
            if [[ -f $dir/sbin/darban ]]; then newest=$dir; fi
        done < <(darban_backups_ordered "$BACKUP_ROOT")
    fi
    if [[ -n $newest ]]; then printf '%s\n' "$newest"; fi
}
stored_version() {
    # stored_version <folder of a stored version>: its number, or unknown.
    local version
    version=$(awk -F= '$1=="DARBAN_VERSION" {print $2; exit}' "$1/sbin/darban" 2>/dev/null) || version=''
    if ! valid_version "$version"; then version=unknown; fi
    printf '%s\n' "$version"
}
stored_reads_data() {
    # stored_reads_data <folder of a stored version>: that version can read the data this server keeps now.
    (( $(darban_stored_data_format "$1/lib/common.sh") >= $(darban_data_format) ))
}
restore_format_refused() {
    # restore_format_refused <folder of the stored version> <its version>: when that version reads an older data format
    # than this server's, says why and returns 0. Otherwise 1 and no word (B4-01).
    if stored_reads_data "$1"; then return 1; fi
    fail "Going back to v${2:-unknown} is not possible. It cannot read the data this server keeps now, so going back would lose the names of clients, and the users and their profiles."
    info 'Nothing was changed. To use that version anyway, restore a backup of this server made while it was installed, then install that version.'
    return 0
}
scr_restore_previous() {
    # The copies are ordered by the number each install gave its own, so the last one is what the latest update replaced.
    local newest version without_events=0 rc=0
    newest=$(previous_stored_version)
    if [[ -z $newest ]]; then info 'No previous version is stored on this server.'; return 0; fi
    version=$(awk -F= '$1=="DARBAN_VERSION" {print $2; exit}' "$newest/sbin/darban")
    kv Installed "v$DARBAN_VERSION"
    kv Previous "v${version:-unknown}"
    say
    # Said before it asks: the action checks again under the lock.
    if restore_format_refused "$newest" "$version"; then return "$ACT_UNAVAILABLE"; fi
    change_held_version || return "$ACT_CONFLICT"
    info 'Only this tool is replaced. OpenVPN is not restarted, and clients, the PKI and the CRL stay as they are.'
    # A version without connection events: their units go first, by this version, which knows them.
    if [[ ! -e $newest/units/darban-api.socket ]] && [[ $(access_state) != off ]]; then
        info "v${version:-unknown} has no socket for programs: access for programs is closed, and no program can connect."
    fi
    if events_units_installed && [[ ! -e $newest/units/darban-events.path ]]; then
        without_events=1
        info "v${version:-unknown} does not use connection events: a link then ends when it expires, or when its link service sees the connection."
        if events_lines_on; then
            info "These stay, so connections keep working: $EVENT_SCRIPT, and its lines in server.conf. To remove them $S_ARROW $(event_lines_removal)"
        fi
    fi
    say
    confirm_choice "Go back to v${version:-unknown}?" 'No, keep this version' 'Restore the previous version' caution restore || { cancelled; return 0; }
    act_restore_previous "$newest" "$version" "$without_events" || rc=$?
    case $rc in
        0) ok "Restored v${version:-unknown}. Start it again: $(cmd sudo darban)" ;;
        # The files are back and the program that ran is the old one: it ends here, saying what is left.
        "$ACT_PARTIAL") warn "v${version:-unknown} is back, but the link service did not start again. Start it again: $(cmd sudo darban)" ;;
        *) return "$rc" ;;
    esac
    exit "$RC_QUIT"
}
act_restore_previous() {
    # act_restore_previous <folder of the stored version> <its version> <1 when it has no connection events, else 0>:
    # the version the latest update replaced, put back, under the CA lock. Record: restored_version <version>.
    # 1: nothing was changed, or the restore did not finish and the files are still in the folder.
    # ACT_UNAVAILABLE: that version cannot read this server's data format (B4-01); nothing was changed.
    # ACT_CONFLICT: a change of settings waits for its confirmation (lib/darban/change.sh); nothing was changed.
    # ACT_PARTIAL: it is back, but the link service that ran did not come back, and the folder is kept for it.
    # PREVIOUS_STOPPED is 1 when it returns 1 and did not finish: files may have been replaced.
    # Records: restored_version <version>, or partial links <version> <what failed>.
    local newest=$1 version=$2 without_events=$3 core_new='' links_back=1 links_ran=0 unit
    PREVIOUS_STOPPED=0
    [[ -f $newest/sbin/darban ]] || { warn "$newest holds no version of this tool."; return "$ACT_NOT_FOUND"; }
    ca_lock || return 1
    # Judged by the format of the data, and not by the version number, again under the lock: an update may have raised
    # it since the screen looked.
    if restore_format_refused "$newest" "$version"; then return "$ACT_UNAVAILABLE"; fi
    # Under the lock too: a change is applied under it.
    change_held_version || return "$ACT_CONFLICT"
    # Its darban-core, when it has one, runs once from a copy beside the installed one before anything changes: one
    # that does not run here leaves this version whole. A version without one leaves this one's, which it never runs.
    if [[ -e $newest/lib/darban-core ]]; then
        core_new=$(darban_core_stage "$newest/lib/darban-core" "$DARBAN_CORE" "$version") || { fail 'Nothing was changed.'; return 1; }
        darban_tmp_register "$core_new"
    fi
    critical_begin
    # The timer for the next kept file first: the version restored sets its own, if it knows one.
    systemctl stop darban-expire.timer >/dev/null 2>&1 || true
    if (( without_events )); then darban_events_units_remove "$UNIT_DIR"; audit 'connection events turned off for an older version'; fi
    # A version without the socket of programs: no socket stays that would run a core that does not know it. Its ways in
    # close, and the group stays, with its members.
    if [[ ! -e $newest/units/darban-api.socket ]] && [[ -e $UNIT_DIR/darban-api.socket ]]; then
        darban_api_remove "$UNIT_DIR" keep-group || true
        audit 'access for programs closed for an older version'
    fi
    # A version without the daily backup gets no unit that would call a command it does not have.
    if [[ ! -e $newest/units/darban-backup.service ]]; then rm -f -- "$UNIT_DIR/darban-backup.service"; fi
    # The same for the daily list of blocked destinations. The ranges stay in force in NAT, as they are now.
    if [[ ! -e $newest/units/darban-geo.service ]]; then
        systemctl disable --now darban-geo.timer >/dev/null 2>&1 || true
        rm -f -- "$UNIT_DIR/darban-geo.timer" "$UNIT_DIR/darban-geo.service"
    fi
    # And for the watcher of the volumes, whose darban-core that version does not have: its counters go too, where they were its alone.
    if [[ ! -e $newest/units/darban-watch.path ]]; then
        for unit in darban-watch.path darban-sweep.path darban-watch.service; do
            systemctl disable --now "$unit" >/dev/null 2>&1 || true
            rm -f -- "$UNIT_DIR/$unit"
        done
        watch_counters no
        rm -rf -- "$WATCH_DIR"
    fi
    # And for the rollback at boot of a change of settings, which calls "darban settings".
    if [[ ! -e $newest/units/darban-settings-boot.service ]]; then
        systemctl disable darban-settings-boot.service >/dev/null 2>&1 || true
        rm -f -- "$UNIT_DIR/darban-settings-boot.service"
    fi
    # The library, with the modules of the manager, before the manager that sources them. Each file by one rename, as
    # an update puts them, never a copy over a file a running script reads: a run that starts meanwhile and meets two
    # versions waits for the manager of the one restored (#164). darban-core by one rename too, the copy that ran.
    darban_place_tree "$newest/lib" "$DARBAN_LIB" darban-core && darban_core_place "$core_new" "$DARBAN_CORE" && darban_place_tree "$newest/sbin" "$SBIN_DIR" && cp -a -- "$newest/units/." "$UNIT_DIR/" || {
        critical_end
        urgent "The restore did not finish. The files are in $newest."
        PREVIOUS_STOPPED=1
        return 1
    }
    systemctl daemon-reload
    # The watcher of the volumes goes on as the version restored, when it runs.
    systemctl try-restart darban-watch.service >/dev/null 2>&1 || true
    # A link service that runs goes on with the program of the version restored, which serves the same link files. It
    # must be running again afterwards: a restart that failed, or one whose service stopped at once, is a result of its
    # own, and the stored copy stays (N30-09).
    if systemctl is-active --quiet darban-links.service 2>/dev/null; then links_ran=1; fi
    # A version whose link service runs as root, without the right to read what is not root's, gets the link files as it
    # keeps them, and this one's user and group go: an uninstall of that version would not know them.
    if [[ -e $UNIT_DIR/darban-links.service ]] && ! grep -qx "User=$DARBAN_LINK_NAME" "$UNIT_DIR/darban-links.service"; then
        if (( links_ran )); then systemctl stop darban-links.service >/dev/null 2>&1 || true; fi
        darban_link_files_back || warn "The link files could not all be given back to root, so some open links may stop working. Make them again (menu 5)."
        if darban_link_account_remove; then audit "the link service runs as root again on an older version; the account $DARBAN_LINK_NAME was removed"
        else warn "The account or the group $DARBAN_LINK_NAME could not be removed. See: getent passwd $DARBAN_LINK_NAME; getent group $DARBAN_LINK_NAME"; fi
    fi
    if (( links_ran )); then
        if ! systemctl restart darban-links.service >/dev/null 2>&1; then
            links_back=0
        else
            sleep "${DARBAN_LINKS_SETTLE:-1}"
            systemctl is-active --quiet darban-links.service 2>/dev/null || links_back=0
        fi
    fi
    if (( ! links_back )); then
        critical_end
        audit "restored previous version: v$DARBAN_VERSION -> v${version:-unknown}, the link service did not start again"
        urgent "The link service did not start again on v${version:-unknown}. Links that are open stop working until it runs. See: journalctl -u darban-links.service. The stored copy is kept in $newest."
        record partial links "${version:-unknown}" 'the previous version is back, but the link service did not start again'
        return "$ACT_PARTIAL"
    fi
    rm -rf -- "$newest"
    critical_end
    record restored_version "${version:-unknown}"
    audit "restored previous version: v$DARBAN_VERSION -> v${version:-unknown}"
}
act_update_rollback() {
    # act_update_rollback: Restore previous version without its screen, for a job (lib/darban/jobs.sh): the version the
    # latest update replaced, with the checks and the results of act_restore_previous. ACT_NOT_FOUND: none is stored.
    # ACT_UNAVAILABLE also while a restore is unfinished, whose journal an older version may not know. ACT_PARTIAL also
    # when it stopped after it began to replace files.
    local newest version without_events=0 rc=0
    if [[ -f $DARBAN_RESTORE_JOURNAL ]]; then
        fail 'A restore is unfinished, and an older version may not know how to finish it. Finish it or undo it first. Nothing was changed.'
        return "$ACT_UNAVAILABLE"
    fi
    newest=$(previous_stored_version)
    if [[ -z $newest ]]; then fail 'No previous version is stored on this server. Nothing was changed.'; return "$ACT_NOT_FOUND"; fi
    version=$(stored_version "$newest")
    if events_units_installed && [[ ! -e $newest/units/darban-events.path ]]; then without_events=1; fi
    act_restore_previous "$newest" "$version" "$without_events" || rc=$?
    if (( rc == 1 && PREVIOUS_STOPPED )); then
        record partial version "$version" 'going back stopped after it had begun to replace the files of this tool'
        return "$ACT_PARTIAL"
    fi
    return "$rc"
}
act_toggle_update_notice() {
    # act_toggle_update_notice: whether the menu looks for a new release when it starts, turned the other way.
    # Record: setting update_check <yes|no>.
    if [[ $UPDATE_CHECK == yes ]]; then UPDATE_CHECK=no; else UPDATE_CHECK=yes; fi
    save_setting 'Could not save the setting.' || return
    record setting update_check "$UPDATE_CHECK"
    if [[ $UPDATE_CHECK == yes ]]; then
        ok 'The menu now looks for a new release when it starts, at most once an hour. Nothing is installed without your confirmation.'
    else
        rm -f -- "$UPDATE_CACHE" "$UPDATE_FAILED" "$UPDATE_DETAILS"
        ok 'The menu no longer looks for new releases. "Check for updates" still works.'
    fi
}
about_text() {
    say "Darban OVPN v$DARBAN_VERSION"
    say 'OpenVPN server manager for Ubuntu 24.04 and 26.04'
    say
    say "  GitHub   $DARBAN_URL"
    say "  Email    $DARBAN_EMAIL"
    say '  License  MIT'
    say
    say 'Not affiliated with OpenVPN Inc.'
}
uninstall_tool() {
    local expiry=''
    # The timer and the boot unit run this tool: without it, a change that waits would stay for good, unconfirmed.
    change_held_version 'uninstalling the tool' || return 1
    if expiry=$(darban_crl_expiry_epoch "$DARBAN_CRL" 2>/dev/null); then expiry=$(date -u -d "@$expiry" +%Y-%m-%d); else expiry=unknown; fi
    printf '%sThis removes the tool, its menu and its daily CRL renewal.%s\n' "$C_BOLD" "$C_RESET"
    bullet 'OpenVPN, connected users, the PKI, the CRL and server.conf are not touched'
    bullet "$OUT_DIR and $CONFIG_DIR are kept"
    warn "Nothing will renew the CRL after this. It expires on $expiry; renew it yourself before then, or OpenVPN may refuse clients."
    say
    confirm_choice 'Uninstall Darban OVPN?' 'No, keep it' 'Uninstall' danger uninstall || { cancelled; return 0; }
    ca_lock || return 1
    # Again under the lock, since an apply takes it.
    change_held_version 'uninstalling the tool' || return 1
    audit 'tool uninstalled'
    bash "$DARBAN_LIB/uninstall.sh" --yes || { fail 'The uninstall did not finish. See the messages above.'; return 1; }
    exit "$RC_QUIT"
}
remove_everything() {
    local status
    local -a options=()
    if [[ ! -e $CONFIG_DIR/.server-setup-started ]]; then
        fail 'OpenVPN on this server was not set up by this tool, so it will not be removed. "Uninstall this tool only" is available.'
        return 1
    fi
    printf '%sThis permanently removes the tool, OpenVPN, the CA, every client certificate and every .ovpn file.%s\n' "$C_BOLD" "$C_RESET"
    bullet 'all VPN users are disconnected now'
    bullet 'every .ovpn file stops working for good, even if OpenVPN is installed again later'
    bullet 'a session reaching this server through this VPN ends too; use direct SSH'
    bullet 'the users and their limits, the managers, and the programs with their keys are deleted'
    if compgen -G "$PKI_BACKUP_DIR/pre-restore-*" >/dev/null; then
        bullet "the copy of the CA that a restore replaced, which is not encrypted, is deleted from $PKI_BACKUP_DIR; the encrypted backups there stay"
    fi
    bullet 'packages are removed only if the setup added them and nothing else needs them'
    say
    info 'This tool does not restore the file in /root: it is only for you to look things up in. To bring this same server back later, leave this screen and use Back up the CA now first.'
    # Option 1 is the safe default, so anything but an explicit "No backup" keeps one.
    if confirm_choice 'Keep a backup of the CA, configuration, users and profiles first?' 'Yes, keep a backup in /root' 'No backup' danger; then
        info 'No backup will be made.'
    else
        options+=(--backup)
    fi
    say
    # Let's Encrypt gives 5 certificates a week for one address, and deleting one does not give it back.
    if [[ -d $LE_DIR/live/$CERT_NAME ]]; then
        info "Let's Encrypt gives at most 5 certificates a week for the same address. A kept certificate is used again by a new install here, without a new request."
        if confirm_choice "Keep the Let's Encrypt certificate of the links?" 'Yes, keep it' 'Delete it' danger; then
            info 'The certificate will be deleted.'
        else
            options+=(--keep-certificate)
        fi
        say
    fi
    status=$(bash "$DARBAN_LIB/remove-server.sh" --kernel-status) || status=none
    case $status in
        running) info 'The Virtual HWE kernel stays: the system is running it now.' ;;
        removable)
            if confirm_choice 'Also remove the Virtual HWE kernel the setup installed?' 'No, keep it' 'Remove the kernel' danger; then
                options+=(--kernel)
            fi ;;
    esac
    say
    confirm_choice 'Remove everything now? This cannot be undone.' 'No, keep everything' 'Remove everything' danger remove-everything || { cancelled; return 0; }
    ca_lock || return 1
    audit 'removing the tool, OpenVPN, the CA and all profiles'
    bash "$DARBAN_LIB/remove-server.sh" --yes "${options[@]}" || { fail 'The removal did not finish. See the messages above.'; return 1; }
    exit "$RC_QUIT"
}
