#!/usr/bin/env bash
# The certificate the links use: Certbot, the pairs it is kept in, and one already on this server.
# A part of bin/darban, which sources it after lib/darban/paths.sh and lib/darban/config.sh.

link_cert_usable() {
    # link_cert_usable <host> [seconds]: valid that much longer, by default an hour longer than a link lasts,
    # and for the address clients will open.
    local host=$1 seconds=${2:-$(( ($(link_hours) + 1) * 3600 ))}
    local -a where
    [[ -s $LINK_CERT && -s $LINK_KEY ]] || return 1
    cert_host_option "$host" where
    # A key and a certificate that do not belong together, whatever left them so, are replaced like any
    # unusable pair, instead of stopping every link until the certificate is changed by hand.
    darban_cert_facts "$LINK_CERT" --end-within "$seconds" "${where[@]}" --key "$LINK_KEY" || return 1
    [[ $DCF_CHECKEND == ok && $DCF_KEY == match ]] || return 1
    # While a change of settings waits the certificate stays as it is, also when the change is a new address: the owner
    # needs a link to try the change, and the browser warns of it as it does of a self-signed one.
    [[ $DCF_HOST == yes ]] || change_waiting
}
link_cert_source() {
    # Where the links' certificate came from: letsencrypt (this tool's, by certbot), acme.sh (this tool's, by acme.sh),
    # copied (from another tool or a file), self-signed, or none.
    local kind
    if [[ ! -s $LINK_CERT ]]; then printf 'none\n'; return; fi
    if kind=$(link_pair_kind); then printf '%s\n' "$kind"; return; fi
    # A pair from before v1.0.0, until its first change.
    if [[ -s $LINK_CERT_SOURCE ]]; then printf 'copied\n'
    elif [[ -L $LINK_CERT ]]; then printf 'letsencrypt\n'
    else printf 'self-signed\n'
    fi
}
link_cert_problem() {
    # link_cert_problem [host]: why a browser would warn about the links' certificate now, or nothing when it
    # would not. Whatever the certificate came from: the same check for the menu, the note and the password.
    local host=${1:-$(domain)}
    if [[ ! -s $LINK_CERT || ! -s $LINK_KEY ]]; then printf 'there is none yet\n'; return; fi
    local -a where
    cert_host_option "$host" where
    # One reading of the certificate answers all four questions.
    if ! darban_cert_facts "$LINK_CERT" --end-within 0 "${where[@]}" --key "$LINK_KEY" --roots "$SYSTEM_CA_FILE" || [[ $DCF_CHECKEND != ok ]]; then
        printf 'it ended on %s\n' "$DCF_END_DATE"; return
    fi
    if [[ $DCF_HOST != yes ]]; then printf 'it is not for %s\n' "$host"; return; fi
    if [[ $DCF_KEY != match ]] && ! cert_key_matches "$LINK_CERT" "$LINK_KEY"; then printf 'its key does not belong to it\n'; return; fi
    if [[ $DCF_TRUST != yes ]]; then printf 'browsers do not trust who issued it\n'; fi
}
link_cert_is_trusted() { [[ -z $(link_cert_problem "${1:-}") ]]; }
have_snap() { command -v snap >/dev/null; }
version_at_least() { [[ $(printf '%s\n%s\n' "$2" "$1" | sort -V | head -n 1) == "$2" ]]; }
find_certbot() {
    # find_certbot <minimum version>: prints a certbot that is new enough, if there is one.
    local candidate version
    for candidate in /snap/bin/certbot "$(command -v certbot 2>/dev/null || true)"; do
        [[ -n $candidate && -x $candidate ]] || continue
        version=$("$candidate" --version 2>/dev/null | awk '{print $2; exit}') || continue
        if [[ $version =~ ^[0-9]+(\.[0-9]+)*$ ]] && version_at_least "$version" "$1"; then printf '%s\n' "$candidate"; return 0; fi
    done
    return 1
}
record_added() {
    # What the server setup's record lists is what Remove everything takes away again.
    local marker=$CONFIG_DIR/.server-setup-started
    if [[ -e $marker ]]; then printf '%s\n' "$1" >>"$marker" || true; fi
}
install_certbot() {
    # install_certbot <minimum version>: Ubuntu's own package when it is new enough; otherwise the Certbot
    # project's snap. A server without snap gets Ubuntu's package only, and acme.sh when that is not enough
    # (cert_client). How long each part took goes to the journal (journalctl -t darban), so a slow one shows
    # where the time went. Under the deadline of le_cert_get (cert_limited), apt downloads the packages first, under
    # the deadline, since stopping a download leaves apt as it was; dpkg, which unpacks and sets them up, is never
    # stopped, since that leaves apt broken: it starts only while CERT_INSTALL_NEED seconds are left, and apt's wait for
    # its lock ends that early too. The snap is installed without waiting and aborted in snapd when it is late
    # (darban_snap_install_certbot). LCG_WHY is time_out when the time ran out.
    local need=$1 start rc=0 err=''
    start=$SECONDS
    cert_limited apt-get -o DPkg::Lock::Timeout="$(cert_apt_wait 0)" -qq update >/dev/null || rc=$?
    audit "certbot install, apt update: $((SECONDS - start)) s, exit $rc"
    rc=0
    start=$SECONDS
    if [[ $need == 0 ]] || ! have_snap; then
        info "Installing certbot from Ubuntu${S_ELL}"
        if (( LCG_DEADLINE )); then
            # What apt says is kept apart: a job shows its own words, and apt's tell only whether its lock was free.
            err=$(mktemp) || return 1
            darban_tmp_register "$err"
            cert_limited apt-get -o DPkg::Lock::Timeout="$(cert_apt_wait 0)" -y -q --no-install-recommends --download-only install certbot >/dev/null 2>"$err" || rc=$?
            if (( rc == 0 && $(cert_left) < CERT_INSTALL_NEED )); then
                info "certbot was downloaded, but too little time is left to install it safely; the next try installs it."
                rc=124
            fi
            if (( rc == 0 )); then
                apt-get -o DPkg::Lock::Timeout="$(cert_apt_wait "$CERT_INSTALL_NEED")" -y -q --no-install-recommends --no-download install certbot >/dev/null 2>"$err" || rc=$?
            fi
            # The download, or the wait for another apt or dpkg to end, took the time the install needed.
            if (( rc != 0 )) && { (( $(cert_left) <= CERT_INSTALL_NEED )) || grep -q 'Could not get lock' "$err"; }; then LCG_WHY=time_out; fi
            rm -f -- "$err"
        else
            apt-get -o DPkg::Lock::Timeout=120 -y -q --no-install-recommends install certbot >/dev/null || rc=$?
        fi
        audit "certbot from apt: $((SECONDS - start)) s, exit $rc"
        (( rc == 0 )) || return 1
        record_added 'package certbot'
    else
        info "Installing certbot from the Certbot project (snap)${S_ELL}"
        # Recorded for removal only when this install put it here; one that was there is only refreshed.
        if (( LCG_DEADLINE )); then
            DARBAN_SNAP_LATE=0
            darban_snap_install_certbot "$CONFIG_DIR/.server-setup-started" "$(cert_left)" || rc=$?
            if (( rc != 0 && DARBAN_SNAP_LATE )); then LCG_WHY=time_out; fi
        else
            darban_snap_install_certbot "$CONFIG_DIR/.server-setup-started" || rc=$?
        fi
        audit "certbot from the snap store: $((SECONDS - start)) s, exit $rc"
        (( rc == 0 )) || return 1
    fi
}
get_trusted_cert() {
    # get_trusted_cert <host> [asked]: Let's Encrypt for a hostname or a public IP address. It needs TCP 80
    # from the internet for a moment. "asked" means the person already chose it, so there is no question.
    if [[ ${2:-} != asked ]]; then trusted_cert_question "$1" || return 1; fi
    get_trusted_cert_now "$1"
}
trusted_cert_renewing() {
    # trusted_cert_renewing <host> <client>: whether the certificate of an earlier request is there to renew:
    # certbot or acme.sh then tells Let's Encrypt which one it replaces (ARI), and such a renewal can be exempt
    # from the weekly limit.
    if [[ $2 == acme.sh ]]; then
        acme_cert_known "$ACME_DATA" "$1"
    else
        [[ -s $LE_DIR/renewal/$CERT_NAME.conf ]] && cert_covers "$LE_DIR/live/$CERT_NAME/fullchain.pem" "$1"
    fi
}
trusted_cert_question() {
    # trusted_cert_question <host>: whether to get a Let's Encrypt certificate, or renew the one of an earlier
    # request. Fails when not, and for a private address, which Let's Encrypt cannot check.
    local host=$1
    if host_is_ip "$host"; then is_private_ip "$host" && return 1; fi
    say
    info "A trusted certificate means no browser warning for the person opening the link. It needs TCP port 80 open for a moment, and yes accepts the Let's Encrypt subscriber agreement."

    if trusted_cert_renewing "$host" "$(cert_client "$host")"; then
        choose_one 'Renew the Let'"'"'s Encrypt certificate this server got earlier?' 'Yes, renew it' 'No, use a self-signed certificate (browser warning)' || return 1
    else
        choose_one 'Get a free Let'"'"'s Encrypt certificate?' 'Yes, get a certificate' 'No, use a self-signed certificate (browser warning)' || return 1
    fi
    (( CHOSEN == 1 ))
}
get_trusted_cert_now() {
    # get_trusted_cert_now <host>: get_trusted_cert once the person chose it: nothing is asked. It gets the certificate,
    # then the links take it.
    le_cert_get "$1" || return
    le_cert_use "$1"
}

# ---------- getting this tool's Let's Encrypt certificate, apart from using it ----------
# Getting it (le_cert_get) runs certbot or acme.sh and ends with the files in their own folder: certbot's live folder,
# or acme.sh's folder for the links. It makes, switches and serves no pair of the links, starts or reloads no service,
# and takes no CA lock, so a change of settings that waits never blocks it, nor it the change. Using it (le_cert_use)
# puts it in use. The menu does both, one after the other; the job cert.get (act_cert_get) only gets it, and
# link_cert=letsencrypt then takes it. A renewal reaches links that use it through certbot's hook or acme.sh's reload
# command, darban reload-links, whoever asked for it.
# The job has one deadline for everything, CERT_GET_LIMIT seconds (config.sh): what runs on the network runs under what is
# left of it (cert_limited); dpkg and snapd, which must not be stopped half way, are handled in install_certbot.
cert_left() {
    # The seconds left before the deadline, or a large number when there is none.
    if (( LCG_DEADLINE )); then printf '%s\n' "$(( LCG_DEADLINE - SECONDS ))"; else printf '999999\n'; fi
}
cert_time_up() { (( LCG_DEADLINE && SECONDS >= LCG_DEADLINE )); }
cert_limited() {
    # cert_limited <command> [argument]...: the command under what is left of the deadline, or as it is without one. timeout
    # stops its whole process group, so a helper it started (certbot's or acme.sh's listener on TCP 80) goes with it, and
    # TCP 80 is free again. 124 when no time is left, or it was stopped.
    local left
    if (( ! LCG_DEADLINE )); then "$@"; return; fi
    left=$(( LCG_DEADLINE - SECONDS ))
    (( left > 0 )) || return 124
    timeout -k 5 "$left" "$@"
}
cert_apt_wait() {
    # cert_apt_wait <seconds kept back>: how long apt may wait for its lock: 120 seconds, and under a deadline no longer
    # than it leaves after those seconds.
    local left
    if (( ! LCG_DEADLINE )); then printf '120\n'; return; fi
    left=$(( LCG_DEADLINE - SECONDS - $1 ))
    if (( left > 120 )); then left=120; fi
    if (( left < 0 )); then left=0; fi
    printf '%s\n' "$left"
}
le_cert_present() {
    # le_cert_present <host>: the Let's Encrypt certificate this tool got, certbot's or acme.sh's, serves host for as long as
    # a link lasts and is not due for renewal: more than a third of its life is left, as certbot and acme.sh count it. Sets
    # LCG_CLIENT and LCG_FILE.
    local now
    link_cert_choice "$1" letsencrypt || return 1
    darban_cert_facts "$LCC_CERT" || return 1
    now=$(date -u +%s)
    [[ $DCF_NOT_BEFORE =~ ^[0-9]+$ && $DCF_NOT_AFTER =~ ^[0-9]+$ ]] || return 1
    (( (DCF_NOT_AFTER - now) * 3 > DCF_NOT_AFTER - DCF_NOT_BEFORE )) || return 1
    if [[ $LCC_KIND == acme.sh ]]; then LCG_CLIENT=acme.sh; else LCG_CLIENT=certbot; fi
    LCG_FILE=$LCC_CERT
}
le_cert_get() {
    # le_cert_get <host> [limit in seconds]: this tool's Let's Encrypt certificate for host, got, or renewed when it is due,
    # in its own folder; nothing of the links changes. Then LCG_OUTCOME is new, renewed or present (one that is here and not
    # due: nothing is asked of Let's Encrypt), LCG_COUNTED yes when it is one of the 5 a week as this server counts them
    # (issue_budget), and LCG_CLIENT and LCG_FILE say which. On a failure LCG_WHY says why in one word: no_address,
    # port_80_taken, client_install, unreachable (Let's Encrypt could not reach this server: its firewall, or the address),
    # rate_limited (with LCG_RETRY, the time Let's Encrypt gave), time_out or not_kept; ACT_PARTIAL when it was issued but
    # not kept. The job's steps: 1 the client is made ready, 2 Let's Encrypt is asked, 3 it is ready. A step that is not
    # needed passes at once, so there are always three.
    local host=$1 limit=${2:-0} need=0 certbot='' renewing=0 client rc=0
    local -a target
    LCG_OUTCOME='' LCG_CLIENT='' LCG_FILE='' LCG_COUNTED=no LCG_WHY='' LCG_RETRY='' LCG_DEADLINE=0
    if (( limit > 0 )); then LCG_DEADLINE=$(( SECONDS + limit )); fi
    job_step 1 3
    if [[ -z $host ]] || ! valid_endpoint "$host" || { host_is_ip "$host" && is_private_ip "$host"; }; then LCG_WHY=no_address; return 1; fi
    if le_cert_present "$host"; then
        LCG_OUTCOME=present
        job_step 2 3
        job_step 3 3
        return 0
    fi
    if host_is_ip "$host"; then
        need=$CERTBOT_IP_MIN
        target=(--preferred-profile shortlived --ip-address "$host")
    else
        target=(-d "$host")
    fi
    client=$(cert_client "$host")
    if trusted_cert_renewing "$host" "$client"; then renewing=1; fi
    if [[ $need != 0 && $client == acme.sh ]]; then
        info "For an IP address it lasts six days, and a new one is requested when a link needs it. This server has no snap for certbot $CERTBOT_IP_MIN or newer, so acme.sh $ACME_VERSION gets it."
    elif [[ $need != 0 ]]; then
        info "For an IP address it lasts six days, and a new one is requested when a link needs it. It needs certbot $CERTBOT_IP_MIN or newer, from the Certbot project."
    fi
    if tcp_port_taken 80; then warn "TCP port 80 is used by $(safe_text "$(tcp_port_program 80)"), so $client cannot answer on it."; LCG_WHY=port_80_taken; return 1; fi
    if [[ $client == certbot ]] && ! certbot=$(find_certbot "$need"); then
        if install_certbot "$need" && certbot=$(find_certbot "$need"); then
            :
        elif [[ $LCG_WHY == time_out ]] || cert_time_up; then
            warn 'The time ran out before certbot was installed.'
            LCG_WHY=time_out
            return 1
        elif have_snap; then
            warn 'Could not install certbot.'
            LCG_WHY=client_install
            return 1
        else
            info "certbot could not be installed on this server, and it has no snap. acme.sh gets the certificate instead."
            client=acme.sh
            acme_cert_known "$ACME_DATA" "$host" && renewing=1
        fi
    fi
    if [[ $client == acme.sh ]] && ! acme_install; then
        if cert_time_up; then LCG_WHY=time_out; else LCG_WHY=client_install; fi
        return 1
    fi
    job_step 2 3
    if [[ $client == acme.sh ]]; then le_cert_by_acme "$host" "$renewing" || rc=$?; else le_cert_by_certbot "$host" "$certbot" "$renewing" "${target[@]}" || rc=$?; fi
    (( rc == 0 )) || return "$rc"
    job_step 3 3
}
le_cert_by_certbot() {
    # le_cert_by_certbot <host> <certbot> <renewing 0|1> <target>...: le_cert_get's request by certbot.
    local host=$1 certbot=$2 renewing=$3 live=$LE_DIR/live/$CERT_NAME/fullchain.pem before after out used next rc=0
    shift 3
    before=$(cert_fingerprint "$live")
    out=$(mktemp) || { LCG_WHY=not_kept; return 1; }
    darban_tmp_register "$out"
    if (( renewing )); then
        set_link_renew_hook present || true
        # Nothing is done when it is not due yet.
        info "Renewing the certificate for $host${S_ELL}"
        cert_limited "$certbot" renew --non-interactive --cert-name "$CERT_NAME" --no-random-sleep-on-renew >"$out" 2>&1 || rc=$?
    else
        # This server's record is only an estimate: Let's Encrypt keeps the count, and refuses with its own time
        # when the week is used up. A refused request changes nothing here, so it is asked anyway.
        read -r used next <<<"$(issue_budget "$host")"
        if (( next > 0 )); then
            warn "This server recorded $used new certificates for $host in the last 7 days. Let's Encrypt gives 5 a week for the same address, one more every 34 hours, so it may refuse until about $(date -u -d "@$next" '+%Y-%m-%d %H:%M UTC'). Asking anyway."
        fi
        info "Requesting a certificate for $host${S_ELL}"
        cert_limited "$certbot" certonly --standalone --non-interactive --agree-tos --register-unsafely-without-email --cert-name "$CERT_NAME" \
            "$@" --deploy-hook "$SBIN_DIR/darban reload-links" >"$out" 2>&1 || rc=$?
    fi
    if (( rc != 0 )); then
        le_cert_failed "$out" certbot
        rm -f -- "$out"
        return 1
    fi
    rm -f -- "$out"
    LCG_CLIENT=certbot LCG_FILE=$live
    after=$(cert_fingerprint "$live")
    if [[ -z $after ]]; then
        warn "certbot ended well, but this tool's certificate is not in its folder."
        LCG_WHY=not_kept
        return 1
    fi
    # Recorded once it is there, as the staging test's is, so Remove everything deletes it with its renewal file also
    # when the links never took it. acme.sh's is in its folder, which the record of acme_install covers.
    record_added "certbot_cert $CERT_NAME"
    le_cert_outcome "$host" "$renewing" "$before" "$after"
}
le_cert_by_acme() {
    # le_cert_by_acme <host> <renewing 0|1>: le_cert_get's request by acme.sh, recorded in the weekly count like certbot's.
    local host=$1 renewing=$2 before after out rc=0
    before=$(cert_fingerprint "$ACME_LINKS_DIR/fullchain.pem")
    out=$(mktemp) || { LCG_WHY=not_kept; return 1; }
    darban_tmp_register "$out"
    if (( renewing )); then
        info "Renewing the certificate for $host with acme.sh${S_ELL}"
    else
        local used next
        read -r used next <<<"$(issue_budget "$host")"
        if (( next > 0 )); then
            warn "This server recorded $used new certificates for $host in the last 7 days. Let's Encrypt gives 5 a week for the same address, one more every 34 hours, so it may refuse until about $(date -u -d "@$next" '+%Y-%m-%d %H:%M UTC'). Asking anyway."
        fi
        info "Requesting a certificate for $host with acme.sh${S_ELL}"
    fi
    acme_issue "$ACME_DATA" "$host" "$ACME_LINKS_DIR" letsencrypt "$out" "$(acme_reload_command)" || rc=$?
    if (( rc == 3 )); then
        # acme.sh keeps what it got: the next try puts it in its folder without a new request.
        rm -f -- "$out"
        warn "Let's Encrypt issued the certificate, but acme.sh could not put it in its folder. The next try takes it without a new request."
        LCG_WHY=not_kept LCG_CLIENT=acme.sh
        if (( ! renewing )); then LCG_COUNTED=yes; log_link_cert_issue "$host" new; fi
        return "$ACT_PARTIAL"
    fi
    if (( rc != 0 )); then
        le_cert_failed "$out" acme.sh "$ACME_DATA/acme.sh.log"
        rm -f -- "$out"
        return 1
    fi
    rm -f -- "$out"
    acme_timer_install || warn "The renewal timer of acme.sh could not be set; a link renews the certificate when it needs it."
    LCG_CLIENT=acme.sh LCG_FILE=$ACME_LINKS_DIR/fullchain.pem
    after=$(cert_fingerprint "$LCG_FILE")
    le_cert_outcome "$host" "$renewing" "$before" "$after"
}
le_cert_outcome() {
    # le_cert_outcome <host> <renewing 0|1> <fingerprint before> <after>: new, renewed, or present when the client did
    # nothing because it was not due: no new one, and none counted.
    if [[ -n $4 && $4 != "$3" ]]; then
        if (( $2 )); then
            LCG_OUTCOME=renewed
            log_link_cert_issue "$1" renew
        else
            LCG_OUTCOME=new LCG_COUNTED=yes
            log_link_cert_issue "$1" new
        fi
    else
        LCG_OUTCOME=present
    fi
}
le_cert_failed() {
    # le_cert_failed <output> <certbot|acme.sh> [log]: why the request failed, said once, and LCG_WHY: time_out when the
    # deadline stopped it, rate_limited when Let's Encrypt refused for the weekly limit, unreachable otherwise.
    if cert_time_up; then
        warn "The time ran out while $2 asked Let's Encrypt; it was stopped, and TCP port 80 is free again."
        LCG_WHY=time_out
        return 0
    fi
    explain_certbot_failure "$@"
    if [[ -n $LCG_RETRY ]] || grep -qiE 'too many certificates|rateLimited' "$1"; then LCG_WHY=rate_limited; else LCG_WHY=unreachable; fi
}
le_cert_use() {
    # le_cert_use <host>: the links take what le_cert_get got, and say so. A renewal later reaches them through certbot's
    # hook or acme.sh's reload command.
    local host=$1 end
    end=$(cert_end_date "$LCG_FILE")
    if [[ $LCG_CLIENT == acme.sh ]]; then
        case $LCG_OUTCOME in
            renewed) use_acme_cert "Renewed with acme.sh: the certificate for $host is valid until $end." ;;
            new) use_acme_cert "New certificate from Let's Encrypt for $host, by acme.sh, valid until $end." ;;
            *) use_acme_cert "Not due for renewal yet: the certificate for $host stays valid until $end. Nothing was issued." ;;
        esac
    else
        case $LCG_OUTCOME in
            renewed) use_own_cert "Renewed: the certificate for $host is valid until $end." ;;
            new) use_own_cert "New certificate from Let's Encrypt for $host, valid until $end." ;;
            *) use_own_cert "Not due for renewal yet: the certificate for $host stays valid until $end. Nothing was issued." ;;
        esac
    fi
}
cert_fingerprint() { darban_cert_facts "$1" && printf '%s\n' "$DCF_FINGERPRINT"; }
explain_certbot_failure() {
    # explain_certbot_failure <output> <certbot|acme.sh> [log]: the weekly limit is named with the time Let's Encrypt
    # gave, which LCG_RETRY keeps. The log is certbot's own by default; a job does not name it, since what a job says
    # names no file. What certbot or acme.sh said is never shown as it is.
    local retry client=${2:-certbot} log=${3:-/var/log/letsencrypt/letsencrypt.log}
    LCG_RETRY=''
    if grep -qiE 'too many certificates|rateLimited' "$1"; then
        retry=$(grep -oiE 'retry after [0-9]{4}-[0-9]{2}-[0-9]{2}[ T][0-9:]+( UTC)?' "$1" | head -n 1 | cut -c13-)
        LCG_RETRY=$retry
        warn "Let's Encrypt gives at most 5 new certificates a week for the same address, and they are used up${retry:+. The next one can be issued after $retry}."
    else
        warn "$client could not get a certificate. Check that the address points here and TCP 80 is open in the provider firewall."
        if [[ -z ${DARBAN_JOB_ID:-} ]]; then info "Details: $(cmd tail -n 20 "$log")"; fi
    fi
}

# ---------- which program gets the certificate: certbot, or acme.sh on a server without snap ----------
apt_candidate_version() {
    # apt_candidate_version <package>: the version apt would install, as numbers only (2.9.0 of 2.9.0-1ubuntu1), or
    # nothing. A reader that stopped at the Candidate line would kill apt-cache with SIGPIPE under pipefail.
    local version
    version=$(apt-cache policy "$1" 2>/dev/null | awk '$1 == "Candidate:" && !seen { print $2; seen = 1 }') || version=''
    version=${version#*:}
    if [[ $version =~ ^([0-9]+(\.[0-9]+)*) ]]; then printf '%s\n' "${BASH_REMATCH[1]}"; fi
}
cert_client() {
    # cert_client <host>: the program that gets this tool's Let's Encrypt certificate for host. certbot as before,
    # from snap or Ubuntu's package; acme.sh only on a server without snap where certbot cannot do it: an IP address
    # needs certbot 5.3 or newer, and Ubuntu's package may be older or missing. A certificate acme.sh already got
    # here goes on renewing with it.
    local host=$1 need=0 candidate
    host_is_ip "$host" && need=$CERTBOT_IP_MIN
    if acme_cert_known "$ACME_DATA" "$host"; then printf 'acme.sh\n'; return 0; fi
    if have_snap || find_certbot "$need" >/dev/null; then printf 'certbot\n'; return 0; fi
    candidate=$(apt_candidate_version certbot)
    if [[ -n $candidate ]] && version_at_least "$candidate" "$need"; then printf 'certbot\n'; return 0; fi
    printf 'acme.sh\n'
}

# ---------- acme.sh: a fixed version, checked, in a folder of this tool ----------
# The pinned acme.sh runs from $ACME_PROGRAM_DIR with its account, settings and certificates in a folder given to it
# each time, never in root's home or crontab. These functions take the folder, the address and where the result goes,
# so another certificate of this tool can use them too.
acme_cert_known() {
    # acme_cert_known <data dir> <host>: acme.sh got a certificate for host there, so it can renew it.
    [[ -x $ACME_BIN && -s $1/${2}_ecc/$2.conf ]]
}
acme_run() {
    # acme_run <data dir> <acme.sh arguments>...: the pinned acme.sh with that folder, and its log in it.
    local data=$1
    shift
    "$ACME_BIN" --home "$ACME_PROGRAM_DIR" --config-home "$data" --log "$data/acme.sh.log" --no-color "$@"
}
acme_run_limited() {
    # acme_run_limited <data dir> <acme.sh arguments>...: acme_run under what is left of le_cert_get's deadline.
    local data=$1
    shift
    cert_limited "$ACME_BIN" --home "$ACME_PROGRAM_DIR" --config-home "$data" --log "$data/acme.sh.log" --no-color "$@"
}
acme_install_undo() {
    # acme_install_undo <download folder> <1 when this install created $ACME_HOME>: a failed install leaves nothing,
    # not even an empty folder that Remove everything would not know of.
    rm -rf -- "$1"
    if [[ $2 == 1 ]]; then rmdir -- "$ACME_HOME" 2>/dev/null || true; fi
    return 1
}
acme_install() {
    # The pinned acme.sh, its one file at the commit of its release on GitHub. It is put in place only when it has the
    # SHA-256 written in config.sh, and recorded for Remove everything once it is there. Nothing is run before the
    # check.
    local temp sum created=0
    [[ -x $ACME_BIN ]] && return 0
    [[ -d $ACME_HOME ]] || created=1
    install -d -m 700 "$ACME_HOME" || { warn "Could not create $ACME_HOME for acme.sh."; return 1; }
    temp=$(mktemp -d "$ACME_HOME/.download.XXXXXXXX") || { acme_install_undo '' "$created"; return 1; }
    info "Downloading acme.sh $ACME_VERSION from GitHub${S_ELL}"
    if ! cert_limited curl -fsSL --proto '=https' --proto-redir '=https' --max-time 120 --retry 2 -o "$temp/acme.sh" "$ACME_URL" 2>/dev/null; then
        warn "Could not download acme.sh $ACME_VERSION from $ACME_URL."
        acme_install_undo "$temp" "$created"
        return 1
    fi
    sum=$(sha256sum "$temp/acme.sh" 2>/dev/null | awk '{print $1}')
    if [[ $sum != "$ACME_SHA256" ]]; then
        warn "The acme.sh download does not have the SHA-256 this tool knows for version $ACME_VERSION, so it was not installed and nothing of it ran."
        # The file at that commit never changes, so the download was cut short or altered on the way.
        info "The download was cut short or changed on the way. Try again later. If it fails again, update Darban (Setup ${S_CRUMB} Check for updates), or install snap so certbot from the Certbot project can be used."
        audit "acme.sh $ACME_VERSION refused: SHA-256 ${sum:-unknown}, expected $ACME_SHA256"
        acme_install_undo "$temp" "$created"
        return 1
    fi
    chmod 700 "$temp/acme.sh"
    rm -rf -- "$ACME_PROGRAM_DIR"
    if ! install -d -m 700 "$ACME_PROGRAM_DIR" || ! mv -f -- "$temp/acme.sh" "$ACME_BIN"; then
        rm -rf -- "$ACME_PROGRAM_DIR"
        acme_install_undo "$temp" "$created"
        return 1
    fi
    rm -rf -- "$temp"
    record_added "acme_sh $ACME_HOME"
    audit "acme.sh $ACME_VERSION installed in $ACME_PROGRAM_DIR"
    ok "acme.sh $ACME_VERSION is installed in $ACME_PROGRAM_DIR, checked by its SHA-256."
}
acme_issue() {
    # acme_issue <data dir> <host> <install dir> <server> <output file> [reload command]: a new certificate for host
    # on TCP 80, or a renewal when acme.sh already has one there (ARI, so it can be exempt from the weekly limit). Then
    # fullchain.pem and privkey.pem go to install dir, where acme.sh writes them again at each renewal and runs the
    # reload command after. An IP address gets the six-day profile that Let's Encrypt requires for it.
    # Returns 0 also when nothing was due; 3 when it was got, and could not be put in install dir. Only the request runs
    # under le_cert_get's deadline: what acme.sh got is put in its folder whatever the time.
    local data=$1 host=$2 dir=$3 server=$4 out=$5 reload=${6:-} rc=0
    local -a common=(--server "${DARBAN_TEST_ACME_SERVER:-$server}") put=()
    if [[ -n ${DARBAN_TEST_ACME_CA:-} ]]; then common+=(--ca-bundle "$DARBAN_TEST_ACME_CA"); fi
    install -d -m 700 "$data" "$dir" || return 1
    if acme_cert_known "$data" "$host"; then
        acme_run_limited "$data" --renew -d "$host" --ecc "${common[@]}" >>"$out" 2>&1 || rc=$?
    else
        local -a profile=()
        if host_is_ip "$host"; then profile=(--cert-profile shortlived --days -3); fi
        acme_run_limited "$data" --issue --standalone --httpport 80 -d "$host" --keylength ec-256 "${profile[@]}" "${common[@]}" >>"$out" 2>&1 || rc=$?
    fi
    # 2: acme.sh skipped it, because it is not due yet.
    (( rc == 0 || rc == 2 )) || return 1
    put=(--install-cert -d "$host" --ecc --fullchain-file "$dir/fullchain.pem" --key-file "$dir/privkey.pem")
    if [[ -n $reload ]]; then put+=(--reloadcmd "$reload"); fi
    acme_run "$data" "${put[@]}" >>"$out" 2>&1 || return 3
    [[ -s $dir/fullchain.pem && -s $dir/privkey.pem ]] || return 3
}
acme_timer_install() {
    # acme.sh renews from a timer of this tool, twice a day as it asks, and only what is due. Remove everything takes
    # it with the folder; an uninstall of the tool alone leaves it, as it leaves certbot, and the reload command then
    # does nothing.
    local service=$UNIT_DIR/$ACME_UNIT.service timer=$UNIT_DIR/$ACME_UNIT.timer
    install -d -m 755 "$UNIT_DIR" || return 1
    printf '[Unit]\nDescription=Darban OVPN: acme.sh renews the link certificate when it is due\nAfter=network-online.target\nWants=network-online.target\n\n[Service]\nType=oneshot\nNoNewPrivileges=true\nPrivateTmp=true\nExecStart=%s --cron --home %s --config-home %s --log %s/acme.sh.log --no-color\n' \
        "$ACME_BIN" "$ACME_PROGRAM_DIR" "$ACME_DATA" "$ACME_DATA" >"$service.new" \
        && printf '[Unit]\nDescription=Darban OVPN: acme.sh renewal of the link certificate, twice a day\n\n[Timer]\nOnCalendar=*-*-* 00/12:00:00\nRandomizedDelaySec=1h\nPersistent=true\n\n[Install]\nWantedBy=timers.target\n' >"$timer.new" \
        && mv -f -- "$service.new" "$service" && mv -f -- "$timer.new" "$timer" || { rm -f -- "$service.new" "$timer.new"; return 1; }
    systemctl daemon-reload >/dev/null 2>&1 || true
    systemctl enable --now "$ACME_UNIT.timer" >/dev/null 2>&1
}
acme_reload_command() { printf 'test ! -x %s/darban || %s/darban reload-links\n' "$SBIN_DIR" "$SBIN_DIR"; }
use_acme_cert() {
    # use_acme_cert <message>: the links take a copy of what acme.sh got; a renewal reaches them through its reload
    # command, darban reload-links.
    if with_link_lock link_pair_install acme.sh "$ACME_LINKS_DIR/fullchain.pem" "$ACME_LINKS_DIR/privkey.pem"; then
        ok "$1"
        return 0
    fi
    warn 'The certificate could not be put in place; the current one stays.'
    return 1
}

# ---------- a test with Let's Encrypt's staging server ----------
# It shows that TCP 80, the address and the way to a certificate work here, without one of the 5 a week. The test
# certificate has a name and a folder of its own. It never becomes the links' certificate, never counts in the record
# of the weekly limit, and never writes, renews or replaces the links' certificate, its renewal file or its hooks.
staging_cert_files() {
    # staging_cert_files <client>: where the test certificate is kept, "<fullchain> <folder>".
    if [[ $1 == acme.sh ]]; then
        printf '%s %s\n' "$ACME_STAGING_DATA/certificate/fullchain.pem" "$ACME_STAGING_DATA"
    else
        printf '%s %s\n' "$LE_DIR/live/$STAGING_CERT_NAME/fullchain.pem" "$LE_DIR/live/$STAGING_CERT_NAME"
    fi
}
staging_cert_delete() {
    # staging_cert_delete <client> [certbot]: the test certificate goes; the links' certificate stays as it is.
    if [[ $1 == acme.sh ]]; then
        rm -rf -- "${ACME_STAGING_DATA:?}"/*_ecc "$ACME_STAGING_DATA/certificate"
    elif [[ -n ${2:-} && -e $LE_DIR/renewal/$STAGING_CERT_NAME.conf ]]; then
        "$2" delete --non-interactive --cert-name "$STAGING_CERT_NAME" >/dev/null 2>&1
    fi
}
test_staging_cert() {
    # test_staging_cert <host>: one request to the staging server, which no browser trusts. The result is shown with
    # where it is kept, and deleting it is offered.
    local host=$1 client need=0 certbot='' out rc=0 file folder
    local -a target
    if host_is_ip "$host"; then
        is_private_ip "$host" && { info "Let's Encrypt cannot check a private address."; return 1; }
        need=$CERTBOT_IP_MIN
        target=(--preferred-profile shortlived --ip-address "$host")
    else
        target=(-d "$host")
    fi
    info "This asks Let's Encrypt's staging server for a test certificate for $host. Browsers do not trust it, it does not count in the 5 a week, and the links keep their certificate. It needs TCP port 80 open for a moment."
    client=$(cert_client "$host")
    if tcp_port_taken 80; then warn "TCP port 80 is used by $(safe_text "$(tcp_port_program 80)"), so $client cannot answer on it."; return 1; fi
    if [[ $client == certbot ]] && ! certbot=$(find_certbot "$need"); then
        if install_certbot "$need" && certbot=$(find_certbot "$need"); then
            :
        elif have_snap; then
            warn 'Could not install certbot.'
            return 1
        else
            client=acme.sh
        fi
    fi
    out=$(mktemp) || return 1
    info "Asking the staging server with $client${S_ELL}"
    # A test from before goes first, so the result is always this one.
    staging_cert_delete "$client" "$certbot" || true
    if [[ $client == acme.sh ]]; then
        acme_install || { rm -f -- "$out"; return 1; }
        acme_issue "$ACME_STAGING_DATA" "$host" "$ACME_STAGING_DATA/certificate" letsencrypt_test "$out" || rc=$?
    else
        # No deploy hook, and no renewal by certbot's timer: nothing of it reaches the links.
        "$certbot" certonly --standalone --test-cert --no-autorenew --non-interactive --agree-tos --register-unsafely-without-email \
            --cert-name "$STAGING_CERT_NAME" "${target[@]}" >"$out" 2>&1 || rc=$?
        record_added "staging_cert $STAGING_CERT_NAME"
    fi
    read -r file folder <<<"$(staging_cert_files "$client")"
    if (( rc != 0 )) || [[ ! -s $file ]]; then
        if [[ $client == acme.sh ]]; then
            explain_certbot_failure "$out" acme.sh "$ACME_STAGING_DATA/acme.sh.log"
        else
            explain_certbot_failure "$out" certbot
        fi
        rm -f -- "$out"
        info "The test failed, so a real request would fail the same way. The links' certificate did not change."
        return 1
    fi
    rm -f -- "$out"
    ok "The staging server issued a test certificate for $host with $client, valid until $(cert_end_date "$file"). A real request should work too."
    kv Kept "$folder"
    darban_cert_facts "$file" || DCF_ISSUER=''
    kv Issuer "$(safe_text "$DCF_ISSUER")"
    info "The links' certificate did not change, and the record of the weekly limit counts nothing for this test."
    if choose_one 'Delete the test certificate? Nothing uses it.' 'Yes, delete it' 'No, keep it' && (( CHOSEN == 1 )); then
        if staging_cert_delete "$client" "$certbot"; then ok 'The test certificate was deleted.'; else warn "Could not delete the test certificate in $folder."; fi
    else
        info "Kept in $folder. Remove everything deletes it."
    fi
}
log_link_cert_issue() {
    # log_link_cert_issue <host> <new|renew>: one line per certificate Let's Encrypt issued for the links that this
    # tool asked for, "<time> <address> <kind>". The first two fields are what v1.0.0-rc.8 reads. Renewals by
    # certbot's own timer do not pass through here.
    install -d -m 700 "${LINK_CERT_LOG%/*}" 2>/dev/null || return 0
    printf '%s %s %s\n' "$(date -u +%s)" "$1" "$2" >>"$LINK_CERT_LOG" 2>/dev/null || return 0
    chmod 600 "$LINK_CERT_LOG" 2>/dev/null || true
    audit "link certificate from Let's Encrypt for $1 ($2)"
}
issue_counts() {
    # issue_counts <host>: "<new> <renewals> <unknown>" recorded in the last 7 days. A line written before the kind
    # was recorded is unknown.
    [[ -s $LINK_CERT_LOG ]] || { printf '0 0 0\n'; return; }
    awk -v host="$1" -v now="$(date -u +%s)" '
        $2 == host && $1 ~ /^[0-9]+$/ && now - $1 < 604800 { if ($3 == "new") n++; else if ($3 == "renew") r++; else u++ }
        END { print n + 0, r + 0, u + 0 }' "$LINK_CERT_LOG"
}
issue_budget() {
    # issue_budget <host>: "<new in the last 7 days> <epoch when another one should be allowed, or 0>", an
    # estimate from this server's own record. Let's Encrypt counts 5 a week for one address and gives one back
    # every 34 hours. Renewals are left out: certbot asks for them as such, and they can be exempt. A line of
    # unknown kind counts, as before.
    [[ -s $LINK_CERT_LOG ]] || { printf '0 0\n'; return; }
    awk -v host="$1" -v now="$(date -u +%s)" '
        $2 == host && $1 ~ /^[0-9]+$/ && $3 != "renew" {
            if (seen == 0) tokens = 5; else { tokens += ($1 - last) / 122400; if (tokens > 5) tokens = 5 }
            tokens -= 1; last = $1; seen++
            if (now - $1 < 604800) week++
        }
        END {
            if (seen == 0) { print 0, 0; exit }
            tokens += (now - last) / 122400; if (tokens > 5) tokens = 5
            print week + 0, (tokens >= 1 ? 0 : int(now + (1 - tokens) * 122400 + 1))
        }' "$LINK_CERT_LOG"
}
own_cert_usable() {
    # own_cert_usable <host>: the certificate this tool got earlier, kept through a removal, still serves host.
    local dir=$LE_DIR/live/$CERT_NAME
    [[ -s $dir/fullchain.pem && -s $dir/privkey.pem ]] || return 1
    [[ -z $(cert_problem "$dir/fullchain.pem" "$dir/privkey.pem" "$1" "$(link_lifetime_seconds)") ]]
}
link_lifetime_seconds() { printf '%s\n' "$(( ($(link_hours) + 1) * 3600 ))"; }
own_cert_renewable() {
    # This tool's certificate for host can be renewed: certbot knows it, and it names host, or acme.sh got it.
    { [[ -s $LE_DIR/renewal/$CERT_NAME.conf ]] && cert_covers "$LE_DIR/live/$CERT_NAME/fullchain.pem" "$1"; } \
        || acme_cert_known "$ACME_DATA" "$1"
}
acme_cert_usable() {
    # acme_cert_usable <host>: the certificate acme.sh got for the links still serves host as long as a link lasts.
    acme_cert_known "$ACME_DATA" "$1" \
        && [[ -z $(cert_problem "$ACME_LINKS_DIR/fullchain.pem" "$ACME_LINKS_DIR/privkey.pem" "$1" "$(link_lifetime_seconds)") ]]
}
explain_kept_cert() {
    # A Let's Encrypt certificate this tool got before, kept through a removal, that cannot serve host: why, so
    # nobody wonders why a certificate is asked for again.
    local host=$1 dir=$LE_DIR/live/$CERT_NAME names problem
    [[ -s $dir/fullchain.pem ]] || return 0
    if ! cert_covers "$dir/fullchain.pem" "$host"; then
        darban_cert_facts "$dir/fullchain.pem" --names && names=$DCF_NAMES || names=''
        info "The Let's Encrypt certificate kept on this server is for ${names:-another address}, not $host, so a new one is needed."
        return 0
    fi
    problem=$(cert_problem "$dir/fullchain.pem" "$dir/privkey.pem" "$host" "$(link_lifetime_seconds)")
    [[ -n $problem ]] || return 0
    if [[ -s $LE_DIR/renewal/$CERT_NAME.conf ]]; then
        info "The Let's Encrypt certificate kept on this server for $host cannot be used as it is: $problem It can be renewed instead of asked for anew."
    else
        info "The Let's Encrypt certificate kept on this server for $host cannot be used: $problem"
    fi
}
use_own_cert() {
    # use_own_cert [message]: the links take a copy of the certificate this tool got, and say so. The copy is a
    # snapshot: a renewal by certbot reaches the links through its hook, darban reload-links.
    # Recorded only once it exists, so a removal never deletes a certificate this tool did not get.
    record_added "certbot_cert $CERT_NAME"
    # A certificate kept through an uninstall has no hook of this tool any more: it gets it back here.
    set_link_renew_hook present || true
    if with_link_lock link_pair_install letsencrypt "$LE_DIR/live/$CERT_NAME/fullchain.pem" "$LE_DIR/live/$CERT_NAME/privkey.pem"; then
        if [[ -n ${1:-} ]]; then
            ok "$1"
        else
            ok "Links use the Let's Encrypt certificate this server got earlier, valid until $(cert_end_date "$LINK_CERT"). Nothing was requested."
        fi
        return 0
    fi
    warn 'The certificate could not be put in place; the current one stays.'
    return 1
}
make_self_signed_cert() {
    # Made in a folder of its own and then put in use, so a failure keeps the old pair.
    with_link_lock link_pair_self_signed "$1" && return 0
    fail 'Could not create a certificate for the link.'
    return 1
}

# ---------- the certificate pair the links use ----------
# Each certificate is kept with its key in a folder of its own, link-cert/pairs/<id>, with a file that says where it
# came from. link-cert/current points at the pair in use and is changed by one rename, and link-cert.pem,
# link-key.pem and link-cert.source point through it. So a reader never gets the certificate of one pair with the
# key of another, and the pair used before a change is still whole and can be put back.
# A change takes the CA lock. A session marks the pairs it still needs in hold.<pid>, so another session cleaning
# up never deletes them.
link_pairs_dir() {
    # The folders of the pairs: the link service, in the group darban-link, passes through them to the pair in use.
    install -d -o root -g "$DARBAN_LINK_NAME" -m 750 "$LINK_PAIRS" "$LINK_PAIRS/pairs"
}
link_pair_grant() {
    # link_pair_grant <id>: the link service reads this certificate and its key, and nothing else beside them.
    local dir=$LINK_PAIRS/pairs/$1
    link_pairs_dir && chgrp -- "$DARBAN_LINK_NAME" "$dir" "$dir/fullchain.pem" "$dir/privkey.pem" \
        && chmod 640 -- "$dir/fullchain.pem" "$dir/privkey.pem" && chmod 750 -- "$dir"
}
link_pair_layout() {
    [[ $(readlink "$LINK_CERT" 2>/dev/null) == link-cert/current/fullchain.pem \
        && $(readlink "$LINK_KEY" 2>/dev/null) == link-cert/current/privkey.pem ]]
}
link_pair_current() {
    local target
    target=$(readlink "$LINK_PAIRS/current" 2>/dev/null) || return 1
    target=${target##*/}
    [[ -n $target && -d $LINK_PAIRS/pairs/$target ]] || return 1
    printf '%s\n' "$target"
}
link_pair_kind() {
    # letsencrypt, acme.sh, copied or self-signed: what the pair in use says of itself.
    local id kind=''
    link_pair_layout && id=$(link_pair_current) || return 1
    [[ -r $LINK_PAIRS/pairs/$id/kind ]] && IFS= read -r kind <"$LINK_PAIRS/pairs/$id/kind"
    [[ -n $kind ]] || return 1
    printf '%s\n' "$kind"
}
with_link_lock() {
    # with_link_lock <command>...: runs it holding the CA lock, which every change of the pair takes. A lock the
    # caller already holds stays held.
    local had=$CA_LOCKED rc=0
    ca_lock || return 1
    "$@" || rc=$?
    (( had )) || ca_unlock
    return "$rc"
}
link_pair_hold() {
    # link_pair_hold <id>...: this session needs these pairs until link_pair_settle.
    link_pairs_dir || return 1
    printf '%s\n' "$@" >>"$LINK_PAIRS/hold.$$"
}
link_pair_waits() {
    # link_pair_waits <id>: a change of settings that waits needs this pair: the one it put in use, or the one its
    # rollback puts back.
    [[ $(change_pair_get old) == "$1" || $(change_pair_get new) == "$1" ]]
}
link_pair_settle() {
    # The end of a change: this session needs no pair any more, and every pair nobody uses, holds or waits for goes.
    local current file pid id dir
    local -A keep=()
    rm -f -- "$LINK_PAIRS/hold.$$"
    [[ -d $LINK_PAIRS/pairs ]] || return 0
    if current=$(link_pair_current); then keep[$current]=1; fi
    for file in "$LINK_PAIRS"/hold.*; do
        [[ -e $file ]] || continue
        pid=${file##*.}
        if [[ $pid =~ ^[0-9]+$ ]] && kill -0 "$pid" 2>/dev/null; then
            while IFS= read -r id; do [[ -n $id ]] && keep[$id]=1; done <"$file"
        else
            rm -f -- "$file"
        fi
    done
    for dir in "$LINK_PAIRS"/pairs/*; do
        [[ -d $dir ]] || continue
        id=${dir##*/}
        if [[ -v keep[$id] ]] || link_pair_waits "$id"; then continue; fi
        rm -rf -- "$dir"
    done
}
link_pair_name() {
    # link_pair_name <path> <target>: one rename makes path point at target, once.
    [[ $(readlink "$1" 2>/dev/null) == "$2" ]] && return 0
    rm -f -- "$1.new"
    ln -s "$2" "$1.new" && mv -fT -- "$1.new" "$1" || { rm -f -- "$1.new"; return 1; }
}
link_pair_switch() {
    # link_pair_switch <id>: one rename puts the pair in use. The names the link service opens point through it.
    local temp=$LINK_PAIRS/.current.new
    link_pair_grant "$1" || return 1
    # The last moment a pair from before this version still says where the owner's own files are.
    link_own_fill || true
    rm -f -- "$temp"
    ln -s "pairs/$1" "$temp" && mv -fT -- "$temp" "$LINK_PAIRS/current" || { rm -f -- "$temp"; return 1; }
    link_pair_name "$LINK_KEY" link-cert/current/privkey.pem \
        && link_pair_name "$LINK_CERT" link-cert/current/fullchain.pem \
        && link_pair_name "$LINK_CERT_SOURCE" link-cert/current/origin
}
link_pair_none() {
    # No pair is in use, as before the links had their first certificate.
    rm -f -- "$LINK_CERT" "$LINK_KEY" "$LINK_CERT_SOURCE" "$LINK_PAIRS/current"
}
link_pair_discard() {
    # link_pair_discard <dir>: a pair that failed goes, unless it was already put in use, or a waiting change needs it.
    if [[ $(link_pair_current 2>/dev/null) == "${1##*/}" ]] || link_pair_waits "${1##*/}"; then return 0; fi
    rm -rf -- "$1"
}
link_pair_new() {
    # An empty folder for a pair, which nothing uses until link_pair_switch.
    link_pairs_dir || return 1
    mktemp -d "$LINK_PAIRS/pairs/XXXXXXXX"
}
link_pair_copy() {
    # link_pair_copy <dir> <kind> <cert> <key> [host] [origin cert] [origin key] [tool|own]: a copy of the pair in its
    # folder, checked there as a pair, and for host when one is given. Nothing uses it yet. A renewal elsewhere between
    # the two copies gives a pair that does not match, which is refused.
    local dir=$1 kind=$2 cert=$3 key=$4 host=${5:-}
    cp -L -- "$cert" "$dir/fullchain.pem" && cp -L -- "$key" "$dir/privkey.pem" \
        && chmod 600 "$dir/fullchain.pem" "$dir/privkey.pem" \
        && cert_key_matches "$dir/fullchain.pem" "$dir/privkey.pem" \
        && { [[ -z $host ]] || [[ $(cert_state "$dir/fullchain.pem" "$dir/privkey.pem" "$host") == good ]]; } \
        && printf '%s\n' "$kind" >"$dir/kind" \
        && { [[ -z ${6:-} ]] || printf '%s\n%s\n' "$6" "$7" >"$dir/origin"; } \
        && { [[ -z ${8:-} ]] || printf '%s\n' "$8" >"$dir/choice"; }
}
link_pair_install() {
    # link_pair_install <kind> <cert> <key> [host] [origin cert] [origin key] [tool|own]: link_pair_copy in a new folder,
    # then put in use. On failure the pair in use is unchanged. ACT_CONFLICT: a change of settings waits.
    local dir
    change_held || return
    link_pair_migrate
    dir=$(link_pair_new) || return 1
    if link_pair_copy "$dir" "$@" && link_pair_hold "${dir##*/}" && link_pair_switch "${dir##*/}"; then return 0; fi
    link_pair_discard "$dir"
    return 1
}
link_pair_migrate() {
    # A pair from before v1.0.0, two files or two links into /etc/letsencrypt, gets a folder of its own once. One
    # that cannot be read as a pair is left for the next install to replace.
    local kind origin_cert='' origin_key='' dir
    rm -f -- "$CONFIG_DIR/.link-cert.prev" "$CONFIG_DIR/.link-key.prev" "$CONFIG_DIR/.link-cert.source.prev"
    link_pair_layout && return 0
    [[ -s $LINK_CERT && -s $LINK_KEY ]] || return 0
    if [[ -s $LINK_CERT_SOURCE ]]; then
        kind=copied
        { IFS= read -r origin_cert; IFS= read -r origin_key; } <"$LINK_CERT_SOURCE" || true
    elif [[ -L $LINK_CERT ]]; then
        kind=letsencrypt
    else
        kind=self-signed
    fi
    dir=$(link_pair_new) || return 0
    if cp -L -- "$LINK_CERT" "$dir/fullchain.pem" && cp -L -- "$LINK_KEY" "$dir/privkey.pem" \
        && chmod 600 "$dir/fullchain.pem" "$dir/privkey.pem" \
        && cert_key_matches "$dir/fullchain.pem" "$dir/privkey.pem" \
        && printf '%s\n' "$kind" >"$dir/kind" \
        && { [[ -z $origin_cert ]] || printf '%s\n%s\n' "$origin_cert" "$origin_key" >"$dir/origin"; } \
        && link_pair_hold "${dir##*/}" && link_pair_switch "${dir##*/}"; then
        return 0
    fi
    link_pair_discard "$dir"
    return 0
}
link_pair_make() {
    # link_pair_make <dir> <host>: a self-signed pair for host in its folder. Nothing uses it yet.
    local dir=$1 host=$2 san
    if host_is_ip "$host"; then san=IP:$host; else san=DNS:$host; fi
    openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes -keyout "$dir/privkey.pem" -out "$dir/fullchain.pem" \
        -days 90 -subj "/CN=$host" -addext "subjectAltName=$san" >/dev/null 2>&1 \
        && chmod 600 "$dir/privkey.pem" "$dir/fullchain.pem" \
        && printf 'self-signed\n' >"$dir/kind"
}
link_pair_self_signed() {
    # link_pair_self_signed <host>: made in a folder of its own and then put in use. ACT_CONFLICT: a change waits.
    local dir
    change_held || return
    link_pair_migrate
    dir=$(link_pair_new) || return 1
    if link_pair_make "$dir" "$1" && link_pair_hold "${dir##*/}" && link_pair_switch "${dir##*/}"; then return 0; fi
    link_pair_discard "$dir"
    return 1
}

# ---------- the owner's own certificate files ----------
# LINK_OWN_FILE holds the paths of the certificate and the key the owner gave once in the menu, over SSH, a line each. It
# stays when the links use another certificate, so link_cert=own brings this one back, from the files as they are then.
# The interface never takes a path and never shows one, so no person can make root open a file of their choice.
link_cert_choice_now() {
    # The source of the links' certificate as the setting link_cert names it: letsencrypt (certbot or acme.sh), tool, own
    # or self; nothing when there is none. A copy says in its folder which of tool and own it is; one from before that
    # was the owner's own files when it came from outside the folders of other tools.
    local choice='' origin='' root
    case $(link_cert_source) in
        letsencrypt|acme.sh) printf 'letsencrypt\n' ;;
        self-signed) printf 'self\n' ;;
        copied)
            if link_pair_layout && [[ -r $LINK_PAIRS/current/choice ]]; then IFS= read -r choice <"$LINK_PAIRS/current/choice" || true; fi
            if [[ $choice != tool && $choice != own ]]; then
                choice=own
                IFS= read -r origin 2>/dev/null <"$LINK_CERT_SOURCE" || true
                for root in $CERT_SEARCH_DIRS; do if [[ $origin == "$root"/* ]]; then choice=tool; fi; done
            fi
            printf '%s\n' "$choice" ;;
    esac
}
link_own_source() {
    # The two paths, a line each; 1: none were ever given. Before LINK_OWN_FILE is there, the pair in use may have them.
    local file=$LINK_OWN_FILE cert='' key=''
    if [[ ! -e $file ]]; then
        [[ $(link_cert_choice_now) == own ]] || return 1
        file=$LINK_CERT_SOURCE
    fi
    { IFS= read -r cert; IFS= read -r key; } 2>/dev/null <"$file" || true
    if ! valid_abs_path "$cert" || ! valid_abs_path "$key"; then return 1; fi
    printf '%s\n%s\n' "$cert" "$key"
}
link_own_write() {
    # link_own_write <two lines>: remembered, whole, by one rename.
    local temp
    link_pairs_dir || return 1
    temp=$(mktemp "$LINK_PAIRS/.own.XXXXXXXX") || return 1
    if chmod 600 "$temp" && printf '%s\n' "$1" >"$temp" && sync && mv -f -- "$temp" "$LINK_OWN_FILE"; then return 0; fi
    rm -f -- "$temp"
    return 1
}
link_own_fill() {
    # Once, for a server whose owner gave the files before this version: the pair in use names them, and goes soon.
    local paths
    [[ ! -e $LINK_OWN_FILE ]] || return 0
    paths=$(link_own_source) || return 0
    link_own_write "$paths"
}

# ---------- a certificate that is already on this server ----------
cert_host_option() {
    # cert_host_option <host> <array>: the option of darban-core cert info that asks whether a certificate names this
    # hostname (--host) or IP address (--ip), put in the caller's array.
    local -n option=$2
    if host_is_ip "$1"; then option=(--ip "$1"); else option=(--host "$1"); fi
}
cert_covers() {
    # cert_covers <cert> <host>: the certificate names this hostname or IP address.
    local -a where
    cert_host_option "$2" where
    darban_cert_facts "$1" "${where[@]}" && [[ $DCF_HOST == yes ]]
}
cert_key_matches() { [[ $(darban_cert_key_state "$1" "$2" 2>/dev/null) == match ]]; }
cert_publicly_trusted() {
    # The first certificate in the file, checked against the system's trusted authorities with the rest of
    # the file as its chain: what a browser would accept from this file.
    darban_cert_facts "$1" --roots "$SYSTEM_CA_FILE" && [[ $DCF_TRUST == yes ]]
}
cert_is_cloudflare_origin() { darban_cert_facts "$1" && [[ ${DCF_ISSUER,,} == *'cloudflare origin'* ]]; }
cert_end_date() { darban_cert_facts "$1" && printf '%s\n' "$DCF_END_DATE"; }
cert_start_date() { darban_cert_facts "$1" && printf '%s\n' "$DCF_START_DATE"; }
existing_cert_pairs() {
    # Certificate and key pairs where other programs keep them: certbot, acme.sh, and others such as 3x-ui.
    local root dir name
    for root in $CERT_SEARCH_DIRS; do
        for dir in "$root"/*/; do
            [[ -d $dir ]] || continue
            dir=${dir%/}
            name=${dir##*/}
            [[ $name == "$CERT_NAME" ]] && continue
            if [[ -s $dir/fullchain.pem && -s $dir/privkey.pem ]]; then
                printf '%s\t%s\n' "$dir/fullchain.pem" "$dir/privkey.pem"
            elif [[ -s $dir/fullchain.cer && -s $dir/${name%_ecc}.key ]]; then
                printf '%s\t%s\n' "$dir/fullchain.cer" "$dir/${name%_ecc}.key"
            fi
        done
    done
}
cert_state() {
    # cert_state <cert> <key> <host> [seconds]: good when this pair can serve links, or in one word why it cannot. It must
    # stay valid that many seconds longer, a day and an hour by default.
    if [[ ! -s $1 ]]; then printf 'no_certificate\n'; return; fi
    if [[ ! -s $2 ]]; then printf 'no_key\n'; return; fi
    local -a where
    cert_host_option "$3" where
    # One reading of the certificate answers every question below; the trust of its issuer is the last, and is asked
    # whatever came before, which costs no more than the reading.
    if ! darban_cert_facts "$1" --end-within "${4:-90000}" "${where[@]}" --key "$2" --roots "$SYSTEM_CA_FILE"; then printf 'unreadable\n'; return; fi
    if [[ $DCF_HOST != yes ]]; then printf 'wrong_address\n'; return; fi
    if [[ $DCF_KEY != match ]] && ! cert_key_matches "$1" "$2"; then printf 'key_mismatch\n'; return; fi
    if [[ $DCF_CHECKEND != ok ]]; then printf 'ended\n'; return; fi
    if [[ ${DCF_ISSUER,,} == *'cloudflare origin'* ]]; then printf 'cloudflare\n'; return; fi
    if [[ $DCF_TLSSERVER != yes ]]; then printf 'not_server\n'; return; fi
    if [[ $DCF_TRUST != yes ]]; then printf 'not_trusted\n'; return; fi
    printf 'good\n'
}
cert_problem() {
    # cert_problem <cert> <key> <host> [seconds]: what cert_state says, as a sentence for the person at the terminal, who
    # sees which file it is; nothing when the pair can serve links.
    case $(cert_state "$@") in
        good) ;;
        no_certificate) printf 'There is no certificate file at %s.\n' "$1" ;;
        no_key) printf 'There is no key file at %s.\n' "$2" ;;
        wrong_address) printf 'The certificate in %s is not for %s.\n' "$1" "$3" ;;
        key_mismatch) printf 'The key in %s does not belong to that certificate.\n' "$2" ;;
        ended)
            if [[ -z ${4:-} ]]; then
                printf 'The certificate in %s ends within a day.\n' "$1"
            else
                printf 'The certificate in %s ends in less than %s hours, sooner than a link may last.\n' "$1" "$(( $4 / 3600 ))"
            fi ;;
        cloudflare) printf '%s\n' "The certificate in $1 is a Cloudflare Origin certificate. Browsers trust it only through Cloudflare's proxy, and the VPN address cannot go through that proxy, because OpenVPN uses UDP. The browser would still warn." ;;
        not_server) printf 'The certificate in %s is not made for a server, only to identify a client, so browsers would refuse it.\n' "$1" ;;
        not_trusted) printf 'Browsers would not trust the certificate in %s: it is self-signed, or its file lacks the intermediate certificates.\n' "$1" ;;
        *) printf '%s is not a PEM certificate.\n' "$1" ;;
    esac
}
find_existing_cert() {
    # Prints "cert<TAB>key<TAB>end date" of the trusted pair for this host that lasts longest.
    local host=$1 cert key end best='' best_end=''
    while IFS=$'\t' read -r cert key; do
        [[ -n $cert ]] || continue
        [[ -z $(cert_problem "$cert" "$key" "$host") ]] || continue
        end=$(cert_end_date "$cert") || continue
        if [[ -z $best || $end > $best_end ]]; then best="$cert"$'\t'"$key"$'\t'"$end"; best_end=$end; fi
    done < <(existing_cert_pairs)
    [[ -n $best ]] && printf '%s\n' "$best"
}
explain_untrusted_certs() {
    # A certificate for this host that cannot be used is named, so nobody wonders why it was passed over.
    local host=$1 cert key problem
    while IFS=$'\t' read -r cert key; do
        [[ -n $cert ]] && cert_covers "$cert" "$host" || continue
        problem=$(cert_problem "$cert" "$key" "$host")
        if [[ -n $problem ]]; then info "$problem"; fi
    done < <(existing_cert_pairs)
}
link_cert_choice() {
    # link_cert_choice <host> <letsencrypt|tool|own|self>: what link_cert would take from that source now, without asking
    # the network. 0: LCC_KIND, LCC_CERT and LCC_KEY say which pair (no files for self, which is made then). 1: LCC_REASON
    # says why not: no_address, none_here, not_set, missing, unreadable, ended, key_mismatch, wrong_address or
    # not_trusted. It changes nothing and takes no lock.
    local host=$1 cert='' key='' state=none_here other life
    LCC_KIND='' LCC_CERT='' LCC_KEY='' LCC_REASON=''
    if [[ -z $host ]] || ! valid_endpoint "$host"; then LCC_REASON=no_address; return 1; fi
    case $2 in
        self) LCC_KIND=self-signed; return 0 ;;
        letsencrypt)
            # What this tool got: certbot's first, then acme.sh's, each good for as long as a link may last.
            life=$(link_lifetime_seconds)
            LCC_KIND=letsencrypt cert=$LE_DIR/live/$CERT_NAME/fullchain.pem key=$LE_DIR/live/$CERT_NAME/privkey.pem
            if [[ -s $cert ]]; then state=$(cert_state "$cert" "$key" "$host" "$life"); fi
            if [[ $state != good ]] && acme_cert_known "$ACME_DATA" "$host"; then
                other=$(cert_state "$ACME_LINKS_DIR/fullchain.pem" "$ACME_LINKS_DIR/privkey.pem" "$host" "$life")
                if [[ $other == good || $state == none_here ]]; then
                    LCC_KIND=acme.sh cert=$ACME_LINKS_DIR/fullchain.pem key=$ACME_LINKS_DIR/privkey.pem state=$other
                fi
            fi ;;
        tool)
            LCC_KIND=copied
            if other=$(find_existing_cert "$host"); then
                IFS=$'\t' read -r cert key _ <<<"$other"
                state=good
            else
                # One that is for this address and cannot be used says more than that there is none.
                while IFS=$'\t' read -r cert key; do
                    if [[ -n $cert ]] && cert_covers "$cert" "$host"; then state=$(cert_state "$cert" "$key" "$host"); break; fi
                done < <(existing_cert_pairs)
            fi ;;
        own)
            LCC_KIND=copied
            if ! other=$(link_own_source); then LCC_REASON=not_set; return 1; fi
            { IFS= read -r cert; IFS= read -r key; } <<<"$other"
            state=$(cert_state "$cert" "$key" "$host") ;;
    esac
    LCC_CERT=$cert LCC_KEY=$key
    case $state in
        good) return 0 ;;
        no_certificate|no_key) LCC_REASON=missing ;;
        cloudflare|not_server) LCC_REASON=not_trusted ;;
        *) LCC_REASON=$state ;;
    esac
    return 1
}
link_cert_why() {
    # link_cert_why <letsencrypt|tool|own|self> <reason of link_cert_choice>: the reason as a sentence. It names no file:
    # it goes to the interface as well, and Details in the menu shows the paths.
    local what
    case $1 in
        letsencrypt) what="The Let's Encrypt certificate this tool got" ;;
        tool) what='The certificate another tool got' ;;
        *) what='Your own certificate' ;;
    esac
    case $1:$2 in
        *:no_address) printf 'Set the server address first.\n' ;;
        letsencrypt:none_here) printf "This tool has no Let's Encrypt certificate for this address yet. Get it first from the menu: Settings %s 5, or with the job cert.get.\\n" "$S_CRUMB" ;;
        letsencrypt:ended) printf "The Let's Encrypt certificate this tool got ends sooner than a link may last. Renew it first from the menu: Settings %s 5, or with the job cert.get.\\n" "$S_CRUMB" ;;
        tool:none_here) printf 'No other tool on this server has a certificate for this address.\n' ;;
        own:not_set) printf 'Your own certificate files were never given. Give them once over SSH, from the menu: Settings %s 5.\n' "$S_CRUMB" ;;
        *:missing) printf '%s cannot be used: its certificate file or its key file is not there any more.\n' "$what" ;;
        *:ended) printf '%s cannot be used: it has ended, or ends within a day.\n' "$what" ;;
        *:key_mismatch) printf '%s cannot be used: its key does not belong to it.\n' "$what" ;;
        *:wrong_address) printf '%s cannot be used: it is not for the server address.\n' "$what" ;;
        *:not_trusted) printf '%s cannot be used: browsers would not trust it for a web page.\n' "$what" ;;
        *) printf '%s cannot be used: it cannot be read.\n' "$what" ;;
    esac
}
copy_cert_pair() {
    # copy_cert_pair <cert> <key> <host> <tool|own>: both files are copied into a folder of their own and checked there as a
    # pair, then put in use. A failure leaves the current pair as it was.
    with_link_lock link_pair_install copied "$1" "$2" "$3" "$1" "$2" "$4"
}
use_existing_cert() {
    # use_existing_cert <cert> <key> <tool|own>
    # A copy, not a link: the link service cannot read /root. Each new link copies it again after a renewal.
    local cert=$1 key=$2 host
    host=$(domain)
    copy_cert_pair "$cert" "$key" "$host" "$3" || { fail "Could not take the certificate from $(safe_text "$cert"); the current one stays."; return 1; }
    # The journal holds no path of a key: Details in the menu shows it.
    if [[ $3 == own ]]; then audit "link certificate taken from the owner's own files"; else audit 'link certificate taken from another tool on this server'; fi
    ok "Links use the trusted certificate from $(safe_text "$cert"). When it is renewed there, the next link takes the new one."
}
refresh_link_pair() {
    # refresh_link_pair <host>: the links hold a copy, so a renewal where it came from is copied again: certbot's for
    # this tool's own certificate, another tool's for one taken from it. Returns 1 when the renewed pair could not
    # be taken, and the current one stays. While a change of settings waits nothing is copied: it is marked, and the end
    # of the change takes it (link_refresh_finish).
    local host=$1 cert='' key='' label rc=0
    case $(link_cert_source) in
        letsencrypt)
            # A link into /etc/letsencrypt from before v1.0.0 follows the renewal by itself, until its first change.
            link_pair_layout || return 0
            cert=$LE_DIR/live/$CERT_NAME/fullchain.pem key=$LE_DIR/live/$CERT_NAME/privkey.pem label="Let's Encrypt" ;;
        acme.sh) cert=$ACME_LINKS_DIR/fullchain.pem key=$ACME_LINKS_DIR/privkey.pem label="acme.sh's folder" ;;
        copied)
            [[ -r $LINK_CERT_SOURCE ]] && { IFS= read -r cert; IFS= read -r key; } <"$LINK_CERT_SOURCE"
            # No path: the end of a change runs this too, and what it says may reach the interface.
            label='the folder it was copied from' ;;
        *) return 0 ;;
    esac
    [[ -n $cert && -n $key && -s $cert && -s $key ]] || return 0
    if cmp -s -- "$cert" "$LINK_CERT" && cmp -s -- "$key" "$LINK_KEY"; then return 0; fi
    if change_waiting; then link_refresh_defer; return; fi
    if [[ $(link_cert_source) == letsencrypt || $(link_cert_source) == acme.sh ]]; then
        with_link_lock link_pair_install "$(link_cert_source)" "$cert" "$key" || rc=$?
    else
        [[ $(cert_state "$cert" "$key" "$host") == good ]] || return 1
        copy_cert_pair "$cert" "$key" "$host" "$(link_cert_choice_now)" || rc=$?
    fi
    # A change that began to wait while this waited for the lock.
    if (( rc == ACT_CONFLICT )); then link_refresh_defer; return; fi
    (( rc == 0 )) || return 1
    info "The link certificate was renewed in $label; links use the new one."
}
offer_trusted_cert() {
    # A trusted certificate already on this server comes first, then Let's Encrypt. Returns 1 when neither.
    local host=$1 found cert key end
    # The one this tool got before, kept through a removal: taken back without a question or a new request.
    if own_cert_usable "$host"; then use_own_cert; return; fi
    if acme_cert_usable "$host"; then
        use_acme_cert "Links use the Let's Encrypt certificate acme.sh got earlier, valid until $(cert_end_date "$ACME_LINKS_DIR/fullchain.pem"). Nothing was requested."
        return
    fi
    if own_cert_renewable "$host"; then
        info "The Let's Encrypt certificate kept on this server for $host ends sooner than a link may last. Renewing it${S_ELL}"
        get_trusted_cert "$host" asked
        return
    fi
    explain_kept_cert "$host"
    if found=$(find_existing_cert "$host"); then
        IFS=$'\t' read -r cert key end <<<"$found"
        say
        info "This server already has a trusted certificate for $host, in $(safe_text "$cert"), valid until $end."
        choose_one 'Which certificate should links use?' 'The one already on this server' "A new one from Let's Encrypt" 'A self-signed one (browser warning)' || return 1
        case $CHOSEN in
            1) use_existing_cert "$cert" "$key" tool; return ;;
            2) get_trusted_cert "$host" asked; return ;;
            *) return 1 ;;
        esac
    fi
    explain_untrusted_certs "$host"
    get_trusted_cert "$host"
}
set_link_renew_hook() {
    # set_link_renew_hook <present|absent>: certbot's renewal file of this tool's own certificate names this tool's
    # deploy hook, or does not. A hook someone else set there stays. An older hook, the one that restarted the link
    # service and so ended a download in progress, is moved to the reload.
    local conf=$LE_DIR/renewal/$CERT_NAME.conf
    [[ -e $conf ]] || return 0
    darban_renew_hook "$1" "$conf" "$SBIN_DIR/darban reload-links" "$DARBAN_RENEW_HOOK_OLD" && return 0
    warn "Could not change certbot's renewal file $conf, so it stays as it was. It should say: renew_hook = $SBIN_DIR/darban reload-links"
    return 1
}
link_refresh_defer() {
    # A renewal that cannot be taken now, because a change of settings waits or another operation holds the lock, leaves
    # this mark, on disk, so it is never lost: certbot runs its hook once. The end of the change takes it, and the
    # five-minute check (darban sweep) tries as long as the mark is there.
    if ! { link_pairs_dir && printf '%s\n' "$EPOCHREALTIME" >"$LINK_REFRESH_DUE" && sync; }; then
        warn 'The renewed link certificate could not be marked for later. Once no change waits: sudo darban reload-links'
        return 1
    fi
    info 'The link certificate was renewed; links take it later, once nothing else changes the settings.'
}
link_refresh_finish() {
    # Under the CA lock, once a change of settings ended, and from the five-minute check: the renewal that was put off.
    if [[ ! -e $LINK_REFRESH_DUE ]] || change_waiting; then return 0; fi
    reload_links_locked || true
    [[ -e $LINK_REFRESH_DUE ]] || return 0
    warn 'The renewed link certificate is not in use yet. The five-minute check tries again.'
    return 1
}
reload_links_now() {
    # certbot's deploy hook, and acme.sh's reload command: the renewed certificate is copied for the links, and reaches
    # open links without ending a download in progress. While a change of settings waits it is put off instead, which is
    # no failure: certbot would report one.
    local rc=0
    if ! ca_lock || change_waiting; then
        link_refresh_defer || rc=1
    else
        reload_links_locked || rc=1
    fi
    ca_unlock
    return "$rc"
}
reload_links_locked() {
    # Under the CA lock, with no change waiting. 1: the link service did not take the renewed pair. The mark of a renewal
    # that was put off goes only when the pair was taken. A link service from before v1.0.0-rc.9 would end on a reload,
    # so it is restarted.
    local before='' rc=0 taken=yes due='' now=''
    IFS= read -r due 2>/dev/null <"$LINK_REFRESH_DUE" || true
    link_pair_migrate || true
    before=$(link_pair_current) || before=''
    if [[ -n $before ]]; then link_pair_hold "$before" || true; fi
    refresh_link_pair "$(domain)" || taken=no
    if systemctl is-active --quiet darban-links.service 2>/dev/null; then
        if [[ $(link_pair_current 2>/dev/null) != "$before" ]]; then
            put_link_cert_in_service "$before" || rc=1
        elif [[ $(link_cert_source) != letsencrypt && $(link_cert_source) != acme.sh ]]; then
            # The links use another certificate: a renewal of this tool's, which the job cert.get may have got, is nothing
            # to them, and the service is left as it is.
            :
        elif link_service_reloadable; then
            systemctl reload darban-links.service || rc=1
        else
            link_service_restart || rc=1
        fi
    fi
    link_pair_settle || true
    # One put off since this began has a mark of its own, which stays.
    if (( rc == 0 )) && [[ $taken == yes && -e $LINK_REFRESH_DUE ]]; then
        IFS= read -r now 2>/dev/null <"$LINK_REFRESH_DUE" || true
        if [[ $now == "$due" ]]; then rm -f -- "$LINK_REFRESH_DUE"; fi
    fi
    return "$rc"
}
ensure_link_cert() {
    # A usable certificate for a new link. The pairs this replaced go once it is done. While a change of settings waits
    # the pair in use stays, whatever it is, and only has to open a link: the owner needs one to try the change.
    local rc=0
    if change_waiting; then
        refresh_link_pair "$1" || true
        if link_cert_usable "$1" 0; then return 0; fi
        fail 'The link page has no certificate it can use now, and none is taken while a change of settings waits for its confirmation. See it: sudo darban settings pending'
        return 1
    fi
    set_link_renew_hook present || true
    with_link_lock link_pair_migrate || true
    choose_link_cert "$1" || rc=$?
    with_link_lock link_pair_settle || true
    return "$rc"
}
choose_link_cert() {
    local host=$1 ends
    refresh_link_pair "$host" || true
    if link_cert_usable "$host"; then
        # A self-signed certificate is no reason to stop offering a trusted one: the question returns with each
        # link, and No keeps the current certificate.
        link_cert_is_trusted "$host" || offer_trusted_cert "$host" || true
        return 0
    fi
    if offer_trusted_cert "$host"; then return 0; fi
    # A trusted certificate that still works is kept, so open links do not change to a self-signed one.
    if link_cert_is_trusted "$host" && link_cert_usable "$host" 0; then
        ends=$(cert_end_date "$LINK_CERT") || ends=''
        warn "The current trusted certificate stays. It ends ${ends:-soon}; a link that lasts longer stops opening then."
        return 0
    fi
    make_self_signed_cert "$host"
}
link_cert_source_label() {
    case $(link_cert_source) in
        letsencrypt) printf "Let's Encrypt\n" ;;
        acme.sh) printf "Let's Encrypt by acme.sh\n" ;;
        copied) printf 'from %s\n' "$(head -n 1 "$LINK_CERT_SOURCE")" ;;
        self-signed) printf 'self-signed\n' ;;
        *) printf 'none\n' ;;
    esac
}
link_cert_summary() {
    # The Settings line: whether browsers trust it now, then where it came from. Trust comes from the certificate
    # itself, never from its kind of file.
    local problem end days
    [[ -s $LINK_CERT ]] || { printf 'none yet\n'; return; }
    problem=$(link_cert_problem)
    if [[ -z $problem ]]; then
        end=$(darban_cert_facts "$LINK_CERT" && printf '%s\n' "$DCF_NOT_AFTER") || end=''
        days=$(( ( ${end:-$(date -u +%s)} - $(date -u +%s) ) / 86400 ))
        printf 'trusted, %s, %s days left\n' "$(link_cert_source_label)" "$days"
    elif [[ $(link_cert_source) == self-signed ]]; then
        printf 'self-signed, browser warning\n'
    else
        printf 'browser warning: %s\n' "$problem"
    fi
}
certbot_timer_active() { systemctl is-active --quiet snap.certbot.renew.timer 2>/dev/null || systemctl is-active --quiet certbot.timer 2>/dev/null; }
acme_timer_active() { systemctl is-active --quiet "$ACME_UNIT.timer" 2>/dev/null; }
link_cert_client() {
    # Which program got the links' certificate, for Details and Diagnostics; 1 when no program of this tool did.
    case $(link_cert_source) in
        letsencrypt)
            if [[ -x /snap/bin/certbot ]]; then printf 'certbot, the Certbot snap\n'
            elif command -v certbot >/dev/null 2>&1; then printf "certbot, Ubuntu's package\n"
            else printf 'certbot, which is no longer on this server\n'
            fi ;;
        acme.sh) printf 'acme.sh %s, installed by this tool in %s\n' "$ACME_VERSION" "$ACME_HOME" ;;
        *) return 1 ;;
    esac
}
link_cert_renewal_text() {
    # How this tool's Let's Encrypt certificate is renewed, in one sentence; 1 for any other certificate.
    case $(link_cert_source) in
        letsencrypt)
            if certbot_timer_active; then printf "certbot's timer is active; a link also renews it when needed\n"
            else printf 'no certbot timer is active; a link renews it when needed\n'
            fi ;;
        acme.sh)
            if acme_timer_active; then printf '%s.timer runs acme.sh twice a day; a link also renews it when needed\n' "$ACME_UNIT"
            else printf '%s.timer is not active; a link renews it when needed\n' "$ACME_UNIT"
            fi ;;
        *) return 1 ;;
    esac
}
show_link_cert_details() {
    local host=$1 new renewed unknown client renewal own
    kv Current "$(safe_text "$(link_cert_summary)")"
    if [[ -s $LINK_CERT ]]; then
        kv Valid "from $(cert_start_date "$LINK_CERT") until $(cert_end_date "$LINK_CERT")"
        case $(link_cert_source) in
            letsencrypt) kv Source "Let's Encrypt, in $LE_DIR/live/$CERT_NAME" ;;
            acme.sh) kv Source "Let's Encrypt, in $ACME_LINKS_DIR" ;;
            copied) kv Source "a copy of $(safe_text "$(head -n 1 "$LINK_CERT_SOURCE")")" ;;
            *) kv Source 'made on this server' ;;
        esac
        kv SHA-256 "$(cert_fingerprint "$LINK_CERT")"
    fi
    # Also while the links use another one: link_cert=own takes these files again.
    if own=$(link_own_source); then kv 'Own files' "$(safe_text "${own%%$'\n'*}"), $(safe_text "${own#*$'\n'}")"; fi
    if client=$(link_cert_client); then kv Client "$client"; fi
    if renewal=$(link_cert_renewal_text); then kv Renewal "$renewal"; fi
    if ! { host_is_ip "$host" && is_private_ip "$host"; }; then
        read -r new renewed unknown <<<"$(issue_counts "$host")"
        kv Recorded "$new new, $renewed renewed$( (( unknown > 0 )) && printf ', %s of unknown kind' "$unknown") in the last 7 days, by this tool for $host"
        info "Let's Encrypt keeps the real count: 5 new certificates a week for one address, one more every 34 hours. Renewals by certbot's own timer are not recorded here."
    fi
    info 'The browser shows the same SHA-256 value in the certificate details of the link page.'
}
link_cert_renewal_line() {
    # One line for the main screen: how the certificate stays valid, only for this tool's Let's Encrypt one.
    case $(link_cert_source) in
        letsencrypt) if certbot_timer_active; then printf 'automatic\n'; else printf 'when a link needs it\n'; fi ;;
        acme.sh) if acme_timer_active; then printf 'automatic, by acme.sh\n'; else printf 'when a link needs it\n'; fi ;;
        *) return 1 ;;
    esac
}
scr_change_link_cert() {
    # Two lines of state and four choices; everything else is one level down.
    local host renewal
    local -a labels=() actions=()
    host=$(domain)
    [[ -n $host ]] && valid_endpoint "$host" || { warn "Set the server address first: Settings $S_CRUMB 1."; return 1; }
    kv Current "$(safe_text "$(link_cert_summary)")"
    if renewal=$(link_cert_renewal_line); then kv Renewal "$renewal"; fi
    say
    labels+=('Keep it'); actions+=(keep)
    # Let's Encrypt cannot check a private address, so it is not offered there.
    if ! { host_is_ip "$host" && is_private_ip "$host"; }; then
        if own_cert_renewable "$host"; then labels+=('Renew now'); else labels+=('Get a trusted one'); fi
        actions+=(letsencrypt)
    fi
    labels+=('Use another certificate' 'Details'); actions+=(another details)
    # A test that changes nothing comes after the four choices, so their numbers stay.
    if ! { host_is_ip "$host" && is_private_ip "$host"; }; then
        labels+=("Test Let's Encrypt with its staging server"); actions+=(staging)
    fi
    choose_one 'What do you want to do?' "${labels[@]}" || { cancelled; return 0; }
    case ${actions[CHOSEN - 1]} in
        keep) info 'The current certificate stays.' ;;
        letsencrypt) act_link_cert_set "$host" letsencrypt ;;
        another) choose_another_cert "$host" ;;
        details) show_link_cert_details "$host" ;;
        staging) test_staging_cert "$host" ;;
    esac
}
choose_another_cert() {
    local host=$1
    choose_one 'Which certificate should links use?' \
        'One another tool got (certbot, 3x-ui, acme.sh)' \
        'My own certificate files (fullchain and key)' \
        'A self-signed one (browser warning)' \
        'Back' || { cancelled; return 0; }
    local cert key guess
    case $CHOSEN in
        1) act_link_cert_set "$host" tool ;;
        2)
            info 'Two files: the certificate with its chain (fullchain), and its private key. They are copied, so the originals stay where they are.'
            prompt_valid 'Certificate file (Enter = cancel): ' valid_abs_path 'Enter a full path that starts with /.' || return 0
            cert=$REPLY
            guess=''
            if [[ -s ${cert%/*}/privkey.pem ]]; then guess=${cert%/*}/privkey.pem; elif [[ -s ${cert%.*}.key ]]; then guess=${cert%.*}.key; fi
            if [[ -n $guess ]]; then
                ask "Key file [$guess]: " || { cancelled; return 0; }
                key=${REPLY:-$guess}
            else
                prompt_valid 'Key file (Enter = cancel): ' valid_abs_path 'Enter a full path that starts with /.' || return 0
                key=$REPLY
            fi
            act_link_cert_set "$host" files "$cert" "$key" ;;
        3)
            info 'A self-signed certificate needs nothing from outside, but the browser warns about every link, and the person has to choose to continue.'
            confirm_choice 'Switch the links to a self-signed certificate?' 'No, keep the current one' 'Switch to self-signed' caution || { info 'The current certificate stays.'; return 0; }
            act_link_cert_set "$host" self ;;
        *) info 'The current certificate stays.' ;;
    esac
}
link_cert_set_begin() {
    # Under the lock, before anything is asked of the network.
    change_held || return
    link_pair_migrate || true
}
link_cert_set_end() {
    # link_cert_set_end <pair before the change>: under the lock, the running service takes the new pair. A change of
    # settings that began to wait since then put a pair of its own in service, with this one to go back to.
    local rc=0
    if ! change_waiting && [[ $(link_pair_current 2>/dev/null) != "$1" ]]; then put_link_cert_in_service "$1" || rc=1; fi
    link_pair_settle || true
    return "$rc"
}
act_link_cert_set() {
    # act_link_cert_set <host> <letsencrypt|tool|files|self> [certificate file] [key file]: the certificate of the
    # link page, then the running service takes it. Files the links took are remembered for link_cert=own. Record:
    # setting link_cert <choice>. 0: changed and served, or nothing changed; ACT_CONFLICT: a change of settings waits;
    # 1: the change failed, or the service did not take it and the previous pair was put back.
    local host=$1 before='' rc=0
    with_link_lock link_cert_set_begin || return
    before=$(link_pair_current) || before=''
    if [[ -n $before ]]; then link_pair_hold "$before" || { fail 'Could not keep the current certificate; nothing changed.'; return 1; }; fi
    link_cert_apply "$host" "$2" "${3:-}" "${4:-}" || rc=$?
    with_link_lock link_cert_set_end "$before" || rc=1
    if (( rc == 0 )) && [[ $2 == files ]]; then
        with_link_lock link_own_write "$3"$'\n'"$4" || warn 'Links use these files, but where they are could not be remembered, so no other program can choose them later.'
    fi
    if (( rc == 0 )); then record setting link_cert "$2"; fi
    return "$rc"
}
link_cert_apply() {
    # link_cert_apply <host> <letsencrypt|tool|files|self> [certificate file] [key file]: the change itself.
    local host=$1 cert=${3:-} key=${4:-} problem found end
    case $2 in
        letsencrypt)
            # What it costs is said once it is chosen, not on the list.
            if own_cert_renewable "$host"; then
                info "$(cert_client "$host") renews this tool's certificate only when it is due, and tells Let's Encrypt which one it replaces."
            else
                info "This asks Let's Encrypt for a new certificate for $host: one of the 5 it gives a week for one address."
            fi
            # A refusal is a failure: the current certificate stays, and nothing is recorded as set.
            if ! get_trusted_cert_now "$host"; then
                warn "The current certificate stays$([[ -s $LINK_CERT ]] && printf ', valid until %s' "$(cert_end_date "$LINK_CERT")")."
                return 1
            fi ;;
        tool)
            info "Looking where certbot, acme.sh and other programs such as 3x-ui keep certificates for $host${S_ELL}"
            if found=$(find_existing_cert "$host"); then
                IFS=$'\t' read -r cert key end <<<"$found"
                info "Found: $(safe_text "$cert"), valid until $end."
                use_existing_cert "$cert" "$key" tool
            else
                info "No trusted certificate for $host was found there. Nothing changed."
                explain_untrusted_certs "$host"
            fi ;;
        files)
            problem=$(cert_problem "$cert" "$key" "$host")
            if [[ -n $problem ]]; then warn "$problem Nothing changed."; return 1; fi
            use_existing_cert "$cert" "$key" own ;;
        self)
            # A Let's Encrypt certificate this tool got stays in /etc/letsencrypt, so it can be taken back later.
            make_self_signed_cert "$host" && ok "Links use a self-signed certificate for $host, valid until $(cert_end_date "$LINK_CERT")." ;;
    esac
}
act_cert_get() {
    # act_cert_get: the job cert.get. This tool's Let's Encrypt certificate for the server address, got, or renewed when it
    # is due, and kept in its own folder, within CERT_GET_LIMIT seconds in all; the links keep theirs, and
    # link_cert=letsencrypt puts it in use. One that is here and not due ends it at once, with nothing asked. It takes no
    # CA lock: it writes no file of the settings, of the links or of a change that waits, and certbot's hook puts a renewal
    # off with its mark while one waits (link_refresh_defer). The address is read once, at the start: the certificate is
    # for that one, which the end says, and a plan checks it against the address of that moment (link_cert_choice).
    # Facts of the job (job_fact): address, and outcome, valid_until and counted, or reason and retry_after.
    # Record: certificate <address> <new|renewed|present> <valid until, epoch> <counted: yes|no>.
    local host rc=0 end now
    host=$(domain)
    if [[ -n $host ]] && valid_endpoint "$host"; then job_fact address "$host"; fi
    le_cert_get "$host" "$CERT_GET_LIMIT" || rc=$?
    if (( rc != 0 )); then cert_get_failed "$host"; return; fi
    darban_cert_facts "$LCG_FILE" || { fail 'The certificate got cannot be read.'; return "$ACT_UNAVAILABLE"; }
    end=$DCF_END_DATE
    job_fact outcome "$LCG_OUTCOME"
    job_fact valid_until "$DCF_NOT_AFTER"
    job_fact counted "$LCG_COUNTED"
    record certificate "$host" "$LCG_OUTCOME" "$DCF_NOT_AFTER" "$LCG_COUNTED"
    case $LCG_OUTCOME in
        new) ok "New certificate from Let's Encrypt for $host, valid until $end: one of the 5 a week for this address." ;;
        renewed) ok "Renewed: the certificate for $host is valid until $end. A renewal is not counted in the 5 a week." ;;
        *) ok "This tool's certificate for $host is valid until $end and not due for renewal: nothing was asked of Let's Encrypt." ;;
    esac
    case $(link_cert_source) in
        letsencrypt|acme.sh) info 'The links use this certificate, and take each renewal by themselves.' ;;
        *) info 'The links keep the certificate they use: choose this one with link_cert=letsencrypt.' ;;
    esac
    now=$(domain)
    if [[ $now != "$host" ]]; then warn "The server address changed while this ran: this certificate is for $host, not for the address now."; fi
    return 0
}
cert_get_failed() {
    # cert_get_failed <address>: the end of a cert.get that failed, from LCG_WHY: its fact, its last line, which the job
    # keeps as its error, and its code. The line names no file and no key.
    local host=$1 retry_epoch=''
    job_fact reason "${LCG_WHY:-unreachable}"
    case $LCG_WHY in
        no_address)
            fail "Let's Encrypt cannot give a certificate for ${host:-no address}: set the server address first, to a public one."
            return "$ACT_UNAVAILABLE" ;;
        port_80_taken)
            fail 'TCP port 80 is used by another program on this server, so Let'"'"'s Encrypt cannot check it. Nothing was asked.'
            return "$ACT_CONFLICT" ;;
        client_install)
            fail "The program that asks Let's Encrypt could not be installed, so nothing was asked."
            return "$ACT_UNAVAILABLE" ;;
        rate_limited)
            if [[ -n $LCG_RETRY ]] && retry_epoch=$(date -u -d "$LCG_RETRY" +%s 2>/dev/null); then job_fact retry_after "$retry_epoch"; fi
            fail "Let's Encrypt's 5 new certificates a week for $host are used up${LCG_RETRY:+; the next one can be issued after $LCG_RETRY}."
            return "$ACT_UNAVAILABLE" ;;
        time_out)
            fail "The $CERT_GET_LIMIT seconds for getting the certificate ran out. Nothing of it keeps running, and TCP port 80 is free."
            return "$ACT_UNAVAILABLE" ;;
        not_kept)
            fail "Let's Encrypt issued the certificate, but it could not be kept in its folder; the next start keeps it without a new request."
            if [[ $LCG_CLIENT == acme.sh ]]; then return "$ACT_PARTIAL"; fi
            return "$ACT_UNAVAILABLE" ;;
        *)
            fail "Let's Encrypt could not reach this server: check that the address points here and that TCP port 80 is open in the provider's firewall."
            return "$ACT_UNAVAILABLE" ;;
    esac
}
valid_abs_path() { [[ $1 == /* && $1 != *$'\n'* ]]; }
