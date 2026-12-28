#!/usr/bin/env bash
# The clients: the CA index, profiles and downloads, the list, and creating a client.
# A part of bin/darban, which sources it after lib/darban/paths.sh and lib/darban/config.sh.

# ---------- CA index ----------
core_index() {
    # core_index <view> [options]: what darban-core reads from the CA index, its certificates and the CRL, as
    # tab-separated records (cmd/darban-core). It fails, and says why, on an index it cannot read whole.
    [[ -x $DARBAN_CORE ]] || { darban_error "$DARBAN_CORE is missing. Install this version again: sudo bash -c 'curl -fsSL $DARBAN_URL/releases/download/v$DARBAN_VERSION/get.sh | bash -s -- --version v$DARBAN_VERSION'"; return 1; }
    "$DARBAN_CORE" index --pki "$DARBAN_PKI" --view "$@"
}
client_index_rows() {
    # Never parse tab-separated CA records with shell read: empty fields cause shifts.
    awk -F '\t' 'NF>=6 && $6 ~ /\/CN=/ {
        cn=$6; sub(/^.*\/CN=/,"",cn); sub(/\/.*/,"",cn);
        printf "%s\t%s\t%s\t%s\n",cn,$1,$2,$4
    }' "$DARBAN_PKI/index.txt"
}
client_effective_rows() {
    # One row per name, sorted: the single valid record of a reissued name, otherwise its newest record.
    client_index_rows | awk -F '\t' '
        !($1 in seen) {seen[$1]=1; order[++n]=$1}
        $2=="V" {valid[$1]=1; row[$1]=$0}
        $2!="V" && !($1 in valid) {row[$1]=$0}
        END {for (i=1; i<=n; i++) print row[order[i]]}' | sort -t $'\t' -k1,1
}
client_index_lookup() {
    # "state<TAB>serial" for a name. Revoked and expired history of a reissued name does not make it
    # ambiguous: only more than one VALID record does, and then the output is just "AMBIGUOUS".
    DARBAN_TARGET=$1 awk -F '\t' '
        NF>=6 && $6 ~ /\/CN=/ {
            cn=$6; sub(/^.*\/CN=/,"",cn); sub(/\/.*/,"",cn)
            if (cn==ENVIRON["DARBAN_TARGET"]) {
                n++; state=$1; serial=$4
                if ($1=="V") {valid++; valid_serial=$4}
            }
        }
        END {
            if (valid>1) print "AMBIGUOUS"
            else if (valid==1) printf "V\t%s\n", valid_serial
            else if (n>0) printf "%s\t%s\n", state, serial
        }' "$DARBAN_PKI/index.txt"
}
client_index_status() { local row; row=$(client_index_lookup "$1"); printf '%s\n' "${row%%$'\t'*}"; }
client_index_serial() { local row; row=$(client_index_lookup "$1"); [[ $row != *$'\t'* ]] || printf '%s\n' "${row#*$'\t'}"; }
client_cert_ends() {
    # client_cert_ends <profile>: the epoch at which its valid certificate ends. Fails when it has none.
    local row
    row=$(client_index_rows | DARBAN_TARGET=$1 awk -F '\t' '$1 == ENVIRON["DARBAN_TARGET"] && $2 == "V" {end = $3} END {print end}') || return 1
    [[ -n $row ]] && darban_index_expiry_epoch "$row"
}
index_state_of_serial() {
    # State of one exact certificate, which a reissued name's status cannot tell: the first record with that serial.
    # Fails when the index cannot be read or does not have it.
    local data kind place state
    data=$(core_index serials -- "$1") || return 1
    IFS=$'\t' read -r kind place state <<<"$data"
    [[ $kind == serial && -n $state ]] || return 1
    printf '%s\n' "$state"
}
is_server_serial() { [[ $(darban_norm_serial "$1" 2>/dev/null) == "$SERVER_SERIAL" ]]; }
safe_text() { printf '%s' "${1//[^[:print:]]/?}"; }
join_lines() { sort -u | awk '{s = s (s == "" ? "" : ", ") $0} END {print s}'; }
client_cert_safe() {
    # The server's own certificate (whatever its CN) and any server-capable certificate
    # must never be exported into a client profile or revoked from this menu.
    local crt=$DARBAN_PKI/issued/$1.crt
    darban_cert_facts "$crt" || return 1
    ! is_server_serial "$DCF_SERIAL" && [[ $DCF_SERVERAUTH == no ]]
}
revoke_block_reason() {
    # Why a certificate the CA still counts as valid cannot be revoked here. Empty when it can be,
    # and for names with no valid certificate, where the question does not arise.
    local name=$1 state serial crt=$DARBAN_PKI/issued/$1.crt
    state=$(client_index_status "$name")
    case $state in
        V) ;;
        AMBIGUOUS) revoke_reason_text ambiguous; return 0 ;;
        *) return 0 ;;
    esac
    if ! valid_existing_name "$name"; then revoke_reason_text name; return 0; fi
    serial=$(client_index_serial "$name")
    if [[ ! -s $crt ]]; then revoke_reason_text missing "$name" "$serial"; return 0; fi
    if ! darban_cert_facts "$crt"; then revoke_reason_text unreadable "$name"; return 0; fi
    if [[ $DCF_SERIAL != "$(darban_norm_serial "$serial")" ]]; then
        revoke_reason_text mismatch "$name" "$serial"; return 0
    fi
    # The same two questions as client_cert_safe, from the same reading of the certificate.
    if is_server_serial "$DCF_SERIAL" || [[ $DCF_SERVERAUTH != no ]]; then revoke_reason_text server; fi
}
revoke_reason_text() {
    # revoke_reason_text <reason> [name] [serial]: the words for a reason of revoke_block_reason. darban-core gives
    # the list the same reasons by these names.
    case $1 in
        ambiguous) printf 'several valid certificates share this name; this tool will not guess which one to revoke\n' ;;
        name) printf 'this tool cannot manage this name safely\n' ;;
        missing) printf 'pki/issued/%s.crt is missing; restore it from pki/certs_by_serial/%s.pem\n' "$2" "$3" ;;
        unreadable) printf 'pki/issued/%s.crt is unreadable\n' "$2" ;;
        mismatch) printf 'pki/issued/%s.crt is not the certificate the CA lists as valid (serial %s)\n' "$2" "$3" ;;
        server) printf 'this certificate can act as a server, so this menu will not touch it\n' ;;
    esac
}
export_block_reason() {
    # Why a valid certificate cannot be put into a profile; empty when it can be.
    local name=$1 reason key=$DARBAN_PKI/private/$1.key crt=$DARBAN_PKI/issued/$1.crt
    local -a with_key=()
    reason=$(revoke_block_reason "$name")
    if [[ -n $reason ]]; then printf '%s\n' "$reason"; return 0; fi
    [[ $(client_index_status "$name") == V ]] || return 0
    # One reading of the certificate: its end, and whether the key is its own.
    if [[ -s $key ]]; then with_key=(--key "$key"); fi
    if ! darban_cert_facts "$crt" --end-within 0 "${with_key[@]}" || [[ $DCF_CHECKEND != ok ]]; then printf 'the certificate has expired\n'; return 0; fi
    if [[ ! -s $key ]]; then printf 'its private key pki/private/%s.key is missing\n' "$name"; return 0; fi
    if [[ $DCF_KEY != match && $(darban_cert_key_state "$crt" "$key" 2>/dev/null) != match ]]; then printf 'its private key does not match the certificate\n'; fi
}
client_valid() { [[ $(client_index_status "$1") == V && -z $(export_block_reason "$1") ]]; }
# A client's ID is the common name of its certificate, and names its files and its record. A client made before
# v2.0 has its name as its ID. A new one gets a random ID (darban-core ledger client new-id), and its name, in any
# language, lives only in its record, so it can change without a new certificate. Everything that asks for a client
# takes either: its ID, or its name.
# A name of digits only would be read as a number of a list. This first check needs no darban-core: no control
# character, no space at either end, not over 256 bytes. darban-core checks it whole, 64 characters at most in any
# locale (client name-check, client new).
valid_client_name() {
    [[ -n $1 && ! $1 =~ ^[0-9]+$ && ! $1 =~ [[:cntrl:]] && $1 != [[:space:]]* && $1 != *[[:space:]] && ${#1} -le 256 ]]
}
client_label() {
    # client_label <ID>: how a person calls the client: the name in its record, or its ID.
    local name
    if [[ -n $MADE_ID && $1 == "$MADE_ID" ]]; then printf '%s\n' "$MADE_NAME"; return 0; fi
    if name=$(ledger_value "$1" name); then printf '%s\n' "$name"; else printf '%s\n' "$1"; fi
}
client_labels_load() {
    # client_labels_load: the name of every client with one in its record, into the caller's CLIENT_LABELS, by ID,
    # in one call: local -A CLIENT_LABELS=().
    local out kind id name
    out=$("$DARBAN_CORE" ledger client names --dir "$LEDGER_DIR" 2>/dev/null) || return 1
    while IFS=$'\t' read -r kind id name; do
        if [[ $kind == name && -n $id ]]; then CLIENT_LABELS[$id]=$name; fi
    done <<<"$out"
}
client_name_check() {
    # client_name_check <name>: what a new client's name meets, in one read of the records and the PKI:
    # "name valid|invalid in-use|free used|new", then "similar NAME" for each valid client whose name differs only
    # in letter case (darban-core ledger client name-check).
    "$DARBAN_CORE" ledger client name-check --dir "$LEDGER_DIR" --pki "$DARBAN_PKI" --out "$OUT_DIR" --name "$1" 2>/dev/null
}
client_offered_name() {
    # client_offered_name <ID>: the name, with .ovpn, its profile is offered to its user under: its name in Latin
    # letters, digits, - and _, or its ID for a client made before v2.0 (darban-core ledger client offer).
    local offered
    if [[ -n $MADE_ID && $1 == "$MADE_ID" ]]; then printf '%s.ovpn\n' "$MADE_OFFERED"; return 0; fi
    offered=$("$DARBAN_CORE" ledger client offer --dir "$LEDGER_DIR" --pki "$DARBAN_PKI" --id "$1" 2>/dev/null) || offered=$1
    printf '%s.ovpn\n' "$offered"
}
revocation_pending_names() {
    # Revoked, unexpired clients the active CRL does not list: revoked in the CA, not yet blocked by OpenVPN. Only a
    # CRL this CA signed counts as evidence; without one, every such client is pending. An unreadable date counts as
    # not expired. darban-core reads the index and the CRL once.
    local data kind name
    local -a crl=()
    if darban_crl_signature_ok "$DARBAN_CRL"; then crl=(--crl "$DARBAN_CRL"); fi
    data=$(core_index pending --now "$(date -u +%s)" "${crl[@]}") || return 1
    while IFS=$'\t' read -r kind name; do
        if [[ $kind == pending ]]; then printf '%s\n' "$name"; fi
    done <<<"$data"
}
client_stats() {
    # Prints: valid revoked expired expiring-soon. An index darban-core cannot read counts nothing; it says why.
    local data kind valid=0 revoked=0 expired=0 soon=0
    if data=$(core_index stats --now "$(date -u +%s)" --server-serial "$SERVER_SERIAL" --warn-days "$EXPIRY_WARN_DAYS"); then
        IFS=$'\t' read -r kind valid revoked expired soon <<<"$data"
    fi
    printf '%d %d %d %d\n' "$valid" "$revoked" "$expired" "$soon"
}
profile_path() {
    local name=$1
    [[ -s $OUT_DIR/$name.ovpn ]] || return 1
    printf '%s\n' "$OUT_DIR/$name.ovpn"
}
# Predicates deciding which clients each picker offers.
can_reexport() { client_valid "$1"; }
show_blocked() {
    # show_blocked "<name>: <reason>"...: certificates this action cannot use, and why.
    local line
    (( $# > 0 )) || return 0
    say
    say 'Valid, but not available for this action:'
    for line in "$@"; do bullet "$line"; done
}
can_revoke() { [[ $(client_index_status "$1") == V && -z $(revoke_block_reason "$1") ]]; }
pick_client() {
    # pick_client <question> <predicate> [reason-function]: numbered list of matching clients, by name; sets PICKED
    # to the ID of the one chosen by its number, its name or its ID. Returns 1 when cancelled or when nothing matches.
    # Clients the reason function explains are listed apart, so a valid certificate never just vanishes.
    local question=$1 predicate=$2 explain=${3:-} cn status expiry serial e i extra reason
    local -a names=() labels=() notes=() blocked=()
    local -A CLIENT_LABELS=()
    client_labels_load || true
    while IFS=$'\t' read -r cn status expiry serial; do
        if is_server_serial "$serial"; then continue; fi
        if ! "$predicate" "$cn"; then
            reason=''
            if [[ -n $explain ]]; then reason=$("$explain" "$cn") || reason=''; fi
            if [[ -n $reason ]]; then blocked+=("$(safe_text "${CLIENT_LABELS[$cn]-$cn}"): $reason"); fi
            continue
        fi
        e=$(darban_index_expiry_epoch "$expiry" 2>/dev/null || echo 0)
        extra=''
        if (( e > 0 )); then extra="expires $(describe_expiry "$e")"; fi
        if profile_path "$cn" >/dev/null; then extra+=" $S_SEP profile on server"; fi
        names+=("$cn"); labels+=("${CLIENT_LABELS[$cn]-$cn}"); notes+=("$extra")
    done < <(client_effective_rows)
    if (( ${#names[@]} == 0 )); then
        info 'No clients are available for this action.'
        show_blocked "${blocked[@]}"
        return 1
    fi
    say "$question"
    for i in "${!names[@]}"; do
        printf '  %s%3d%s  %-24s %s%s%s\n' "$C_KEY" $((i + 1)) "$C_RESET" "${labels[i]}" "$C_HINT" "${notes[i]}" "$C_RESET"
    done
    show_blocked "${blocked[@]}"
    say
    while :; do
        if ! ask 'Number or name (Esc = cancel): ' || [[ -z $REPLY ]]; then cancelled; return 1; fi
        # The exact name or ID first: an older client may be called just "2".
        for i in "${!names[@]}"; do
            if [[ ${labels[i]} == "$REPLY" || ${names[i]} == "$REPLY" ]]; then PICKED=${names[i]}; return 0; fi
        done
        if [[ $REPLY =~ ^[0-9]+$ ]] && (( 10#$REPLY >= 1 && 10#$REPLY <= ${#names[@]} )); then
            PICKED=${names[10#$REPLY - 1]}; return 0
        fi
        warn "\"$REPLY\" is not in the list above. Enter its number or exact name."
    done
}

# ---------- profiles and downloads ----------
endpoint_list() {
    # endpoint_list <host>: the endpoints of the server, one row a line, "ORDER KIND ADDRESS PORT udp|tcp", by order.
    # KIND is direct, the server itself, or relay, a host that passes connections on to it, whose public port may
    # differ from the server's. From $ENDPOINTS_FILE when it is there; without it, one direct row for each listener
    # of server.conf, at <host>, UDP first. A row that is malformed, or a second row of the same order, fails the
    # whole list, and nothing is printed.
    local rows='' line order kind address port proto listeners seen=' ' count=0
    if [[ -e $ENDPOINTS_FILE ]]; then
        while IFS= read -r line || [[ -n $line ]]; do
            if [[ -z $line || $line == '#'* ]]; then continue; fi
            [[ $line =~ $ENDPOINT_ROW_RE ]] || return 1
            read -r order kind address port proto <<<"$line"
            valid_endpoint "$address" && (( 10#$port >= 1 && 10#$port <= 65535 )) || return 1
            [[ $seen != *" $((10#$order)) "* ]] || return 1
            seen+="$((10#$order)) "
            count=$((count + 1))
            rows+="$((10#$order)) $kind $address $((10#$port)) $proto"$'\n'
        done <"$ENDPOINTS_FILE" || return 1
        (( count >= 1 && count <= ENDPOINT_MAX )) || return 1
        sort -s -n -k1,1 <<<"${rows%$'\n'}"
        return
    fi
    listeners=$(server_listeners) || return 1
    while read -r proto port; do
        count=$((count + 1))
        printf '%s direct %s %s %s\n' "$count" "$1" "$port" "$proto"
    done <<<"$listeners"
}
server_endpoints() {
    # server_endpoints <host> [udp|tcp]: where a new profile points, one "HOST PORT udp|tcp" a line, in the order a
    # client tries them. The only place the remotes of a profile come from: the endpoint list. With a protocol, only
    # the endpoints that use it, in the same order; without one, all of them.
    local rows order kind address port proto only=${2:-}
    rows=$(endpoint_list "$1") || return 1
    while read -r order kind address port proto; do
        if [[ -n $only && $proto != "$only" ]]; then continue; fi
        printf '%s %s %s\n' "$address" "$port" "$proto"
    done <<<"$rows"
}
endpoints_current() {
    # endpoints_current <endpoints of a profile> <endpoints of the server now> [udp|tcp]: the profile points where the
    # server listens: at all of it, or, for a profile shared for UDP only or TCP only (the protocol its record
    # names), at all of what that protocol of it gives.
    local expected=$2
    if [[ ${3:-} == udp || ${3:-} == tcp ]]; then expected=$(awk -v p="$3" '$3 == p' <<<"$2"); fi
    [[ $1 == "$expected" ]]
}
endpoints_record() {
    # endpoints_record <endpoints>: the "remote" field of a share record, "remote HOST PORT udp|tcp" joined by ";".
    awk 'NF == 3 {printf "%sremote %s %s %s", (n++ ? ";" : ""), $1, $2, $3} END {print ""}' <<<"$1"
}
record_endpoints() {
    # record_endpoints <remote field>: the endpoints of a record. A record from before TCP has "remote HOST PORT",
    # which is UDP.
    awk -v RS=';' '{sub(/\n$/, "")} $1 == "remote" && (NF == 3 || NF == 4) {
            p = (NF == 4 ? $4 : "udp"); sub(/4$/, "", p); sub(/-client$/, "", p)
            if (p == "udp" || p == "tcp") print $2, $3 + 0, p }' <<<"$1"
}
endpoints_label() {
    # endpoints_label <endpoints>: "host:1543/UDP", or "host:1543/UDP + 443/TCP".
    awk '{printf "%s%s%s/%s", (NR > 1 ? " + " : ""), ($1 != h ? $1 ":" : ""), $2, toupper($3); h = $1} END {print ""}' <<<"$1"
}
profile_inputs() {
    # profile_inputs <name> <auto|udp|tcp> <variable> <variable>: what a profile of <name> is made of, after every
    # check of whether one may be made: the server's endpoints for it into the first variable, its ciphers into the
    # second. Says why not.
    local client=$1 want=${2:-auto} host found list
    # A name with a line break or a control character never reaches the file, nor its name.
    engine_profile_name "$client" || return 1
    client_valid "$client" || { warn 'The client certificate/key is missing, expired, server-capable or does not match.'; return 1; }
    profile_preconditions || return 1
    host=$(domain)
    case $want in auto) want='' ;; udp|tcp) ;; *) warn "Unknown protocol for a profile: $want"; return 1 ;; esac
    found=$(server_endpoints "$host" "$want") || return 1
    if [[ -n $want && -z $found ]]; then warn "The server has no ${want^^} endpoint, so there is no profile for it."; return 1; fi
    list=$(server_data_ciphers) || return 1
    printf -v "$3" '%s' "$found"
    printf -v "$4" '%s' "$list"
}
profile_text() {
    # profile_text <file> <name> <endpoints> <ciphers> <share or "">: the profile in <file>, as engine_profile_write,
    # under the name the OpenVPN app shows for it, which is the one the file is offered under (client_offered_name).
    local rc=0
    PROFILE_FRIENDLY=$(client_offered_name "$2")
    PROFILE_FRIENDLY=${PROFILE_FRIENDLY%.ovpn}
    engine_profile_write "$@" || rc=1
    PROFILE_FRIENDLY=''
    return "$rc"
}
write_profile() {
    # write_profile <name> [replace] [auto|udp|tcp]: under the CA lock. The file is a new share, kept on the server
    # until its time is up or the client connects, and its record says so. udp or tcp: only the endpoints of that
    # protocol; auto, or nothing: all of them, as always.
    local name=$1 replace=${2:-no} only=${3:-auto} endpoints='' ciphers='' outfile tmp share serial uv='' old=''
    profile_inputs "$name" "$only" endpoints ciphers || return 1
    if [[ $only == auto ]]; then only=''; fi
    outfile="$OUT_DIR/$name.ovpn"
    if [[ -e $outfile && $replace != yes ]]; then warn "Profile exists and will not be replaced: $outfile"; return 1; fi
    share=$(openssl rand -hex 8) || return 1
    serial=$(darban_cert_facts "$DARBAN_PKI/issued/$name.crt" && printf '%s\n' "$DCF_SERIAL") || serial=''
    if [[ $SHARE_ID_IN_PROFILE == yes ]]; then uv=$share; fi
    # Every value is checked before any file is made, so a refused one leaves nothing behind.
    engine_profile_check "$name" "$endpoints" "$ciphers" "$uv" || return 1
    tmp=$(mktemp "$OUT_DIR/.profile.XXXXXXXX") || return 1
    darban_tmp_register "$tmp"
    if ! profile_text "$tmp" "$name" "$endpoints" "$ciphers" "$uv"; then
        rm -f -- "$tmp"; warn 'Could not assemble profile.'; return 1
    fi
    chmod 600 "$tmp" || return 1
    if share_record_read "$outfile"; then old=$SR_ID; fi
    if (( SR_DAMAGED )); then
        rm -f -- "$tmp"
        warn "The record of $outfile cannot be read, so it was left as it is, and nothing was written. Delete $OUT_DIR/$name.share, then try again."
        return 1
    fi
    # The old record goes first: for a moment the file has none, which can only make it last longer.
    rm -f -- "$OUT_DIR/$name.share"
    if ! mv -f -- "$tmp" "$outfile"; then rm -f -- "$tmp"; return 1; fi
    # A file written again is a new share: the copy of the one before ends with it.
    home_copy_end_share "$old" 'shared again' || true
    home_copy_report
    share_record_write "$name" "$share" "$serial" "$(endpoints_record "$endpoints")" '' "$only" || { warn "Could not record when $outfile is deleted; the five-minute check gives it $(hours_label "$(link_hours)")."; return 0; }
    expire_schedule || warn "The timer that deletes $outfile on time could not be set; the five-minute check deletes it once its time is up."
}
security_note() {
    printf '%s%s This file contains a private key; do not share or publish it.%s\n' "$C_YELLOW" "$S_WARN" "$C_RESET" || true
}
download_box() {
    # download_box <file> <title> [windows|unix|sftp]. Commands are printed uncolored, unindented and one
    # per line, so copying them from the terminal never picks up escape codes or frame characters.
    local file=$1 title=$2 only=${3:-all} name filename current_remote='' shared_for='' expected cert_exp fetch=${DOWNLOAD_FILE:-$1}
    filename=${file##*/}
    name=${filename%.ovpn}
    ok "$title"
    hr
    # From the record of the file, never from the file itself: a read is what "file read" shows. Without a record,
    # where it points is not known.
    if share_record_read "$file"; then current_remote=$(record_endpoints "$SR_REMOTE"); shared_for=$SR_PROTOCOL; fi
    kv File "$fetch"
    if [[ -n $current_remote ]]; then
        kv Server "$(endpoints_label "$current_remote")"
    else
        kv Server unknown
    fi
    if cert_exp=$(cert_end_epoch "$DARBAN_PKI/issued/$name.crt"); then kv 'Valid to' "$(describe_expiry "$cert_exp")"; fi
    # Every remote is compared, in order: a file that lacks the TCP remote of a server with both is old too.
    expected=$(server_endpoints "$(domain)" 2>/dev/null) || expected=''
    if [[ -n $current_remote ]] && ! endpoints_current "$current_remote" "$expected" "$shared_for"; then
        warn "This file points to $(endpoints_label "$current_remote") but the server is now $(if [[ -n $expected ]]; then endpoints_label "$expected"; else printf 'in a form this tool cannot read'; fi). Share it again (menu 5) first."
    fi
    say
    if [[ -z $DOWNLOAD_SSH_HOST ]]; then
        warn "Download commands unavailable: set DOWNLOAD_SSH_HOST (and DOWNLOAD_SSH_PORT/USER) in $CONFIG_FILE."
    else
        if [[ $only == all || $only == windows ]]; then
            say '  Windows (PowerShell):'
            printf '%s%s%s\n' "$C_CMD" "$(download_command windows "$file")" "$C_RESET" || true
            say
        fi
        if [[ $only == all || $only == unix ]]; then
            say '  macOS / Linux:'
            printf '%s%s%s\n' "$C_CMD" "$(download_command unix "$file")" "$C_RESET" || true
            say
        fi
        if [[ $only == all || $only == sftp ]]; then
            say '  WinSCP / FileZilla (SFTP):'
            printf '%s%s%s\n' "$C_LINK" "$(download_command sftp "$file")" "$C_RESET" || true
            say
        fi
    fi
    security_note
    hr
}
download_command() {
    # download_command <windows|unix|sftp> <file>: the plain text of one way to fetch the file, for the box
    # and for the clipboard alike. The file on the server is named by the client's ID; the copy on the computer gets
    # the name it is offered under (client_offered_name).
    local fetch=${DOWNLOAD_FILE:-$2} target=$DOWNLOAD_SSH_USER@$DOWNLOAD_SSH_HOST id offered
    id=${2##*/}; id=${id%.ovpn}
    offered=$(client_offered_name "$id")
    case $1 in
        windows) printf 'scp -P %s %s:%s "$env:USERPROFILE\\Downloads\\%s"' "$DOWNLOAD_SSH_PORT" "$target" "$fetch" "$offered" ;;
        unix) printf 'scp -P %s %s:%s ~/Downloads/%s' "$DOWNLOAD_SSH_PORT" "$target" "$fetch" "$offered" ;;
        sftp) printf 'sftp://%s:%s%s' "$target" "$DOWNLOAD_SSH_PORT" "$fetch" ;;
    esac
}
client_index_options() {
    # client_index_options: fills CLIENT_INDEX_OPTIONS with what darban-core index needs besides its view to read the
    # clients: who is connected now, when each was last seen, the records of revoked clients not blocked yet, and the
    # profiles kept on the server. The table of darban list and its JSON are both made from it, in one call each.
    local now
    CLIENT_INDEX_OPTIONS=()
    printf -v now '%(%s)T' -1
    # Who is connected now, when the server can say: darban-core asks in the same call, one look, not one per client.
    if engine_sessions_available; then
        engine_sessions_option
        CLIENT_INDEX_OPTIONS+=("${ENGINE_SESSIONS_OPTION[@]}")
    fi
    # When each was last seen, from its connection events; never means not since they were turned on.
    if events_lines_on; then CLIENT_INDEX_OPTIONS+=(--events); fi
    # The revoked clients not blocked yet come in the same call, as revocation_pending_names gives them: only a CRL
    # this CA signed counts, and one darban-core cannot read gives none.
    CLIENT_INDEX_OPTIONS+=(--now "$now" --server-serial "$SERVER_SERIAL" --ledger "$LEDGER_DIR" --pending --profiles "$OUT_DIR"
        --warn-days "$EXPIRY_WARN_DAYS")
    if darban_crl_signature_ok "$DARBAN_CRL"; then CLIENT_INDEX_OPTIONS+=(--crl "$DARBAN_CRL"); fi
    if (( LIST_ALL )); then CLIENT_INDEX_OPTIONS+=(--all); fi
}
act_client_table() {
    # act_client_table: the table of darban list, laid out by darban-core in one call (index --view table) from
    # the index, the certificates, the records of when each client was seen and the profiles kept on the server,
    # with who is connected now: its records on fd 3. When setup left the CA key for later, the first record says
    # whether darban-core found it is the CA's key, "cakey ok", or openssl must tell, "cakey unknown".
    local key probe=$'\xc3\xa9'
    local -a options=()
    client_index_options
    options=("${CLIENT_INDEX_OPTIONS[@]}")
    # A name is counted as Bash counts it here: in bytes when the locale is not UTF-8.
    if (( ${#probe} != 1 )); then options+=(--bytes); fi
    for key in C_BOLD C_RESET C_GREEN C_DIM C_RED C_YELLOW S_SEP S_ELL S_OK S_DOT; do options+=(--style "$key=${!key}"); done
    if (( SERVER_CHECK_LATER )); then options+=(--ca-key "$DARBAN_PKI/private/ca.key" --ca-cert "$DARBAN_PKI/ca.crt"); fi
    core_index table "${options[@]}" >&3
}
act_client_json() {
    # act_client_json: darban list --json, one JSON document made by darban-core (index --view json, internal/clijson)
    # from the same options as the table, on fd 3. Nothing is laid out here, and nothing is parsed.
    client_index_options
    core_index json "${CLIENT_INDEX_OPTIONS[@]}" >&3
}
act_expiring() {
    # act_expiring <days> <1 for JSON, else 0>: what ends within <days> days: the valid certificates, and the users
    # whose time limit has started and ends then or has ended, as text or as one JSON document, on fd 3
    # (darban-core index --view expiring).
    local days=$1 json=$2 now
    local -a options=()
    printf -v now '%(%s)T' -1
    options=(--now "$now" --server-serial "$SERVER_SERIAL" --ledger "$LEDGER_DIR" --warn-days "$EXPIRY_WARN_DAYS" --days "$days"
        --users "$USERS_DIR" --identity "$IDENTITY_FILE")
    if (( json )); then options+=(--json); fi
    core_index expiring "${options[@]}" >&3
}
# A CA's ID, ca_id, is the SHA-256 of its certificate (darban-core ca). Every client record says which CA issued its
# certificate; there is one today, so the CRL and revocation have one too.
ca_id_tool() { "$DARBAN_CORE" ca id --file "$DARBAN_PKI/ca.crt" 2>/dev/null; }
# The users and their profiles (internal/users): a client of the menu is a user with one profile, its certificate.
# Only darban-core users reads and writes them. The CA is what counts and the users follow it (users_migrate): the menu
# compares the two when it opens, and so do the five-minute check, the repair of the CRL and the end of a restore. The store needs it at once
# while its index of the profiles is not there: before it was ever made, and after a restore.
users_core() { "$DARBAN_CORE" users "$@" --dir "$USERS_DIR" --identity "$IDENTITY_FILE"; }
users_migrate() {
    # users_migrate: makes the users what the CA says, under the CA lock: a client with a valid certificate that no user
    # holds becomes a user with one profile, and a profile the CA has revoked is recorded as revoked. Nothing changes in the
    # CA, nor for a certificate, its file or its record. Safe to run again. Quiet: what it cannot do now, a later run
    # does, and when the CA or a user cannot be read nothing changes. USERS_FOLLOWED is what darban-core said of it.
    local out held=$CA_LOCKED rc=0 made revoked
    USERS_FOLLOWED=''
    [[ -n $SERVER_SERIAL ]] || return 1
    ca_lock || return 1
    out=$(users_core migrate --pki "$DARBAN_PKI" --ledger "$LEDGER_DIR" --server-serial "$SERVER_SERIAL" 2>/dev/null) || rc=1
    if (( ! held )); then ca_unlock; fi
    if (( rc )); then return 1; fi
    USERS_FOLLOWED=$out
    if [[ $out == made* ]]; then return 0; fi
    made=$(users_followed_count adopted) revoked=$(users_followed_count revoked)
    if (( made || revoked )); then audit "users follow the CA: $made user(s) made for certificates without one, $revoked profile(s) recorded as revoked"; fi
}
users_followed_count() {
    # users_followed_count <kind> [foreign|unsure] [users]: how many lines of that kind USERS_FOLLOWED has, or how many users
    # they name.
    awk -F '\t' -v k="$1" -v how="${2:-}" -v who="${3:-}" '
        $1 == k && (how == "" || $4 == how) {n++; if (!seen[$3]++) users++}
        END {print (who == "" ? n : users) + 0}' <<<"$USERS_FOLLOWED"
}
users_labels() {
    # users_labels <profile>...: their names, for a line of text: the first 20, and how many more.
    local id names
    names=$(for id in "${@:1:20}"; do client_label "$id" || printf '%s\n' "$id"; done | join_lines)
    if (( $# > 20 )); then names+=", and $(($# - 20)) more"; fi
    safe_text "$names"
}
users_followed_say() {
    # users_followed_say: what the last users_migrate changed, the profiles the CA does not have, and the revoked ones it has as
    # valid, for a person.
    local n
    local -a valid=()
    n=$(users_followed_count adopted)
    if (( n )); then ok "$n certificate(s) had no user: each has one now."; fi
    n=$(users_followed_count revoked)
    if (( n )); then ok "$n profile(s) are recorded as revoked now, as the CA has them."; fi
    n=$(users_followed_count unlisted foreign)
    if (( n )); then
        warn "$n profile(s) of $(users_followed_count unlisted foreign users) user(s) are from another CA, and no longer connect. They are kept in the lists. To remove one: menu 2, or sudo darban profile remove ID --yes"
    fi
    n=$(users_followed_count unlisted unsure)
    if (( n )); then
        warn "$n profile(s) of $(users_followed_count unlisted unsure users) user(s) are not in the CA's database, and may still connect. They are kept in the lists. Removing one also makes OpenVPN refuse it: menu 2, or sudo darban profile remove ID --yes"
    fi
    mapfile -t valid < <(awk -F '\t' '$1 == "valid" {print $2}' <<<"$USERS_FOLLOWED")
    if (( ${#valid[@]} )); then
        urgent "${#valid[@]} profile(s) were revoked or removed here, but the CA has their certificates as valid, so they may connect: $(users_labels "${valid[@]}"). Nothing was revoked now. To revoke them again: menu 4, or sudo darban profile revoke ID --yes"
    fi
}
users_ca_seen() {
    # users_ca_seen: "same" while the CA's database is the one the users were last put right by, else "changed". It takes no
    # lock and reads no user's file. Fails when the database cannot be read.
    [[ -n $SERVER_SERIAL ]] || return 1
    users_core ca-seen --pki "$DARBAN_PKI" --server-serial "$SERVER_SERIAL" 2>/dev/null
}
users_follow_ca() {
    # users_follow_ca: users_migrate when the menu opens. While the CA's database is the one the users were last put right
    # by, no user's file is read, so a big server opens its menu as fast as a small one. While something else holds the CA
    # lock, the menu opens at once and the five-minute check does it. The store that is not ready yet is made now, however
    # long the lock takes: the menu needs it.
    local rc=0
    users_ready || return 1
    if [[ $(users_ca_seen) == same ]]; then return 0; fi
    events_lock 0 || return 0
    users_migrate || rc=1
    ca_unlock
    return "$rc"
}
profile_ca_state() {
    # profile_ca_state <user> <profile>: what the CA says of an active profile of the user: active, revoked, foreign (its
    # database does not have it, and it is another CA's) or unsure (it does not have it, and it may still connect). Fails when
    # it cannot be read.
    local out
    [[ -n $SERVER_SERIAL ]] || return 1
    out=$(users_core ca-check --id "$1" --pki "$DARBAN_PKI" --server-serial "$SERVER_SERIAL" 2>/dev/null) || return 1
    awk -F '\t' -v p="$2" '$2 == p {s = $1 == "unlisted" ? $4 : $1} END {print s == "" ? "active" : s}' <<<"$out"
}
users_ready() { [[ -e $USERS_DIR/profiles.index ]] || users_migrate; }
profile_servable() {
    # profile_servable <name>: the profile may be handed out now (H4), by a link or as a file kept on the server: its user
    # is active, their time is not up and their volume is not used up, and the profile is active. Says why not. A store that cannot be read refuses
    # too. A certificate no user holds yet is the CA's to decide.
    # PROFILE_UNTIL is when its user's time is up, in seconds since 1970, or empty.
    local out
    PROFILE_UNTIL=''
    [[ -e $USERS_DIR/profiles.index || -d $USERS_DIR ]] || return 0
    if out=$(users_core servable --profile "$1" 2>&1); then
        PROFILE_UNTIL=$(awk -F '\t' '$1 == "until" && $2 ~ /^[0-9]+$/ {print $2; exit}' <<<"$out")
        return 0
    fi
    case $out in
        'REFUSED: not_servable: '*|'REFUSED: user_expired: '*|'REFUSED: volume_used_up: '*) warn "$(safe_text "$(client_label "$1")") is not handed out: $(safe_text "${out#*: *: }")." ;;
        *) warn "Could not read the state of the user of $(safe_text "$(client_label "$1")"), so it is not handed out: $(safe_text "$out")" ;;
    esac
    return 1
}
users_add_client() {
    # users_add_client <ID> <name> [<option of users create>...]: the new client, whose certificate is issued, a user with
    # that one profile, with the plan or the limits the options give. Sets USER_MADE to the user's ID. Without a store
    # ready, the migration makes it a user with the others, and with none of the options: so with options, or with
    # CREATE_USER_STRICT, which the commands of lib/darban/cli.sh set, a store not ready is a failure, never a user
    # made with other values than were asked for.
    local id=$1 name=$2 out line
    shift 2
    USER_MADE=''
    # DARBAN_TEST_FAIL=users_create makes the store refuse once, as a full disk would.
    if [[ -e $USERS_DIR/profiles.index ]] && ! darban_failpoint users_create; then
        if out=$(users_core create --name "$name" --profile "$id" --ledger "$LEDGER_DIR" "$@" 2>/dev/null); then
            line=${out%%$'\n'*}
            USER_MADE=${line#user$'\t'}
            return 0
        fi
    fi
    if (( $# || CREATE_USER_STRICT )); then return 1; fi
    users_migrate
}
users_say_refusal() {
    # users_say_refusal <what darban-core users said>: why it refused, or why it could not read or write, in a sentence.
    local said=${1%%$'\n'*}
    case $said in
        'REFUSED: not_found'*) warn 'Not changed: this user or profile is not there any more.' ;;
        'REFUSED: no_store'*) warn 'The users are not ready yet. Open the menu again.' ;;
        'REFUSED: in_use'*) warn 'Not changed: another user holds this profile.' ;;
        'REFUSED: user_limit_reached: '*) warn "Not changed: $(safe_text "${said#REFUSED: user_limit_reached: }")." ;;
        'REFUSED: conflict'*) warn 'Not changed: this user changed meanwhile.' ;;
        'REFUSED: user_expired: '*) warn "Not changed: $(safe_text "${said#REFUSED: user_expired: }")." ;;
        'REFUSED: volume_used_up: '*) warn "Not changed: $(safe_text "${said#REFUSED: volume_used_up: }")." ;;
        'REFUSED: reference_used: '*) warn 'Not changed: this reference was used before, by another request.' ;;
        'REFUSED: users_unread: '*) warn "Not changed: $(safe_text "${said#REFUSED: users_unread: }")." ;;
        'REFUSED: invalid: '*) warn "Not changed: $(safe_text "${said#REFUSED: invalid: }")." ;;
        'REFUSED: '*) warn "Not changed: $(safe_text "${said#REFUSED: }")." ;;
        'ERROR: damaged: '*) fail "A record of the users cannot be read, and is left as it was: $(safe_text "${said#ERROR: damaged: }")" ;;
        *) fail "The users could not be read or changed: $(safe_text "$said")" ;;
    esac
}
act_users_change() {
    # act_users_change <command of darban-core users> <option>...: a change of a user or of a profile, and why it was
    # refused. ACT_NOT_FOUND: the user or the profile is not there any more; ACT_LIMIT, ACT_REFERENCE, ACT_UNAVAILABLE as
    # users_refusal_rc; ACT_INVALID: another refusal of the rules, as a name with a line break; 1: the store could not be
    # read or written. Days or bytes whose reference was used for them before are not added again, and the record gives the
    # limit as it is. Sets CHANGED_VERSION to the version of the user after it.
    local out rc=0 verb=$1 user line what value profile='' given='' arg prev=''
    for arg in "$@"; do
        case ${prev:-} in --profile) profile=$arg ;; --days|--start|--bytes|--reset) given=$arg ;; esac
        prev=$arg
    done
    # DARBAN_TEST_FAIL=users_change makes the store refuse once, as a full disk would.
    if darban_failpoint users_change; then warn 'The users could not be changed.'; return 1; fi
    out=$(users_core "$@" 2>&1) || rc=$?
    if (( rc == 0 )); then
        # Records of what changed: user <ID> renamed, member <user> <profile> renamed|removed, limit <user> <what> <value>.
        IFS=$'\t' read -r _ user CHANGED_VERSION _ <<<"${out%%$'\n'*}"
        case $verb in
            rename) record user "$user" renamed ;;
            profile-rename) record member "$user" "$profile" renamed ;;
            profile-remove) record member "$user" "$profile" removed ;;
            suspend) record user "$user" suspended ;;
            resume) record user "$user" resumed ;;
            set-duration) record limit "$user" duration "$given" ;;
            set-start) record limit "$user" start "$given" ;;
            set-volume) record limit "$user" volume "$given" ;;
            set-reset) record limit "$user" reset "$given" ;;
            add-days|add-volume)
                line=$(sed -n 's/^limit\t//p' <<<"$out")
                IFS=$'\t' read -r what value <<<"$line"
                record limit "$user" "$what" "$value" ;;
            renew)
                while IFS=$'\t' read -r line what value; do
                    if [[ $line == limit ]]; then record limit "$user" "$what" "$value"; fi
                done <<<"$out"
                # renewal USER TIME fresh|add DAYS BYTES NOW
                IFS=$'\t' read -r _ _ what line value _ <<<"$(sed -n 's/^renewal\t//p' <<<"$out")"
                record renewal "$user" "$what" "$line" "$value" ;;
        esac
        return 0
    fi
    users_say_refusal "$out"
    return "$(users_refusal_rc "$out")"
}
users_denied() {
    # users_denied [the list as it was]: who OpenVPN must refuse now. The names refused already are given too: they stay for
    # a user whose file cannot be read.
    users_core denied --list "${1:-$DARBAN_DENIED}" --pki "$DARBAN_PKI"
}
users_denied_watch() {
    # users_denied_watch <when OpenVPN was asked, uptime_cs> <usage_open of its answer>: as users_denied, and the file of the watcher
    # is written from the answer: "watched <N>" says how many users it has.
    users_core denied --list "$DARBAN_DENIED" --pki "$DARBAN_PKI" --watch "$WATCH_DIR" --asked "$1" <<<"$2"
}
denied_sync() {
    # denied_sync [the list as it was, when it is not in its place]: the profiles of the users who are suspended, whose time is up, or whose volume is
    # used up, are the ones OpenVPN refuses at connect: the list is written from the users, whole, so a connection is never judged by a half-written one. Sets
    # LIMITS_NOW to what darban-core users denied says, and LIMITS_READ to 1; when it cannot be read they are "" and 0, which
    # is not the same as nobody. 1: it could not be read or written, and the list stays as it was.
    LIMITS_NOW='' LIMITS_READ=1
    if [[ ! -d $USERS_DIR ]]; then engine_deny_write; return; fi
    # DARBAN_TEST_FAIL=limits_read makes the read fail once.
    if darban_failpoint limits_read || ! LIMITS_NOW=$(users_denied "$@" 2>/dev/null); then LIMITS_NOW='' LIMITS_READ=0; return 1; fi
    darban_failpoint denied_sync && return 1
    # shellcheck disable=SC2046 # a profile's ID has no space or glob character
    engine_deny_write $(sed -n 's/^denied\t//p' <<<"$LIMITS_NOW")
}
user_shut_out() {
    # user_shut_out <user> <why, in words> <session|open_session> [what finishes it]: the open links and the open sessions of
    # every active profile of a user who may not connect any more end now, under the CA lock. The words begin each record
    # partial <what> <id> <detail> of a step that was not done. A session that only a restart of OpenVPN ends is partial
    # session <profile>, or the record open_session <profile>. Sets SHUT_LEFT to 1 when a step is partial, else to 0.
    local user=$1 said=$2 open=$3 later=${4:-} out kind id state name rc
    local -a active=()
    SHUT_LEFT=0
    if out=$(users_core get --id "$user" 2>/dev/null); then
        while IFS=$'\t' read -r kind id state _; do
            if [[ $kind == profile && $state == active ]]; then active+=("$id"); fi
        done <<<"$out"
    else
        record partial session "$user" "$said, but their profiles could not be read, so their links and sessions were not ended: ${later:-run the same command again}"
        SHUT_LEFT=1
    fi
    for name in "${active[@]}"; do
        if ! remove_links_for "$name"; then
            record partial links "$name" "$said, but some of its links are still open: ${later:-sudo darban repair-crl}"
            SHUT_LEFT=1
        fi
        rc=0
        act_session_end "$name" || rc=$?
        if (( rc != ACT_PARTIAL )); then continue; fi
        if [[ $open == open_session ]]; then record open_session "$name"; continue; fi
        record partial session "$name" "$said, but a connection of this profile could not be ended, and may last until OpenVPN restarts"
        SHUT_LEFT=1
    done
}
act_user_suspend() {
    # act_user_suspend <user> suspend|resume: suspends the user, or lets them connect again, under the CA lock, without
    # revoking anything. A suspended user's profiles are refused at connect, their open sessions end, and every open link
    # of their profiles is removed now, not at the next sweep (B5-06). A resume brings back connect for the profiles that
    # are not revoked, unless the user's time is up; it does not bring back a link. Records: user <ID> suspended|resumed,
    # open_session <name> when only
    # a restart of OpenVPN would end its session, and partial <what> <id> <detail> for each step that was not done.
    # ACT_NOT_FOUND: no such user; 1: nothing was changed; ACT_PARTIAL: the status changed, and a step after it did not.
    local user=$1 verb=$2 left=0
    ca_lock || return 1
    act_users_change "$verb" --id "$user" || return
    # The status is written: from here on nothing is "failed".
    if ! denied_sync; then
        record partial connect "$user" 'the user is marked, but the list of the connections OpenVPN refuses could not be written: run the same command again'
        left=1
    elif [[ $verb == suspend ]] && ! engine_deny_ready; then
        record partial connect "$user" "the user is suspended, but the connection events are not on in OpenVPN, so a new connection is not refused$(events_off_fix)"
        left=1
    fi
    if [[ $verb == suspend ]]; then
        user_shut_out "$user" 'the user is suspended' open_session
        if (( SHUT_LEFT )); then left=1; fi
        audit "user suspended: $user"
    else
        audit "user resumed: $user"
        if user_time_over "$user"; then warn "The time of this user is up, so they still cannot connect. Give more days: sudo darban user add-days $user DAYS"; fi
        if user_volume_over "$user"; then warn "The volume of this user is used up, so they still cannot connect. Give more: sudo darban user add-volume $user BYTES"; fi
    fi
    ca_unlock
    if (( left )); then return "$ACT_PARTIAL"; fi
    return 0
}
user_time_over() {
    # user_time_over <user>: the time of the user is up, as LIMITS_NOW has it.
    [[ $'\n'$LIMITS_NOW == *$'\nended\t'"$1"$'\t'* ]]
}
user_volume_over() {
    # user_volume_over <user>: the volume of the user is used up, as LIMITS_NOW has it.
    [[ $'\n'$LIMITS_NOW == *$'\nused_up\t'"$1"$'\t'* ]]
}
users_over() {
    # users_over <what darban-core users denied said>: a line for each user whose time is up, "<user> <when>", and for each whose
    # volume is used up, "<user> volume <the volume>", tab-separated.
    sed -n -e 's/^ended\t//p' -e 's/^used_up\t\([^\t]*\)\t/\1\tvolume\t/p' <<<"$1"
}
users_ended_note() {
    # users_ended_note: one line in the audit log for each user of LIMITS_NOW whose time ended, or whose volume was used up, since
    # the last look, and the list of them in $USERS_ENDED, under the CA lock. The same end is never said twice; a later end, after
    # more days or more volume, or in another period, is another one. A list that cannot be written says nothing, and the next look tries again. Users who
    # could not be read change nothing: their ends are not over.
    local now old='' line
    if (( ! LIMITS_READ )); then return 0; fi
    now=$(users_over "$LIMITS_NOW")
    if [[ -f $USERS_ENDED ]]; then old=$(cat -- "$USERS_ENDED" 2>/dev/null) || old=''; fi
    if [[ $now == "$old" ]]; then return 0; fi
    if ! (umask 077 && printf '%s\n' "$now" >"$USERS_ENDED.new") 2>/dev/null || ! mv -f -- "$USERS_ENDED.new" "$USERS_ENDED" 2>/dev/null; then
        rm -f -- "$USERS_ENDED.new" 2>/dev/null || true
        return 0
    fi
    while IFS= read -r line; do
        if [[ -z $line || $'\n'$old$'\n' == *$'\n'"$line"$'\n'* ]]; then continue; fi
        if [[ $line == *$'\tvolume\t'* ]]; then audit "user's volume used up: ${line%%$'\t'*}, all $(human_bytes "${line##*$'\t'}") of it"
        else audit "user's time ended: ${line%%$'\t'*}, at $(utc_minute "${line##*$'\t'}")"; fi
    done <<<"$now"
}
users_limits_act() {
    # users_limits_act <session|open_session> <user>...: what a change of the days of these users, of their start, of their
    # volume or of its reset means for who may connect, under the CA lock, once the change is written. It is the one place for
    # it, whatever the way the change came. The list OpenVPN refuses by is written again, so whoever has time and volume again
    # connects at once; whoever of them has not is refused, and their sessions and links end now, as for a suspension. Records: open_session, or partial
    # for each step that was not done; LIMITS_LEFT is " <user> ..." of the users with a partial. ACT_PARTIAL: there is one.
    local open=$1 id why
    shift
    LIMITS_LEFT=' '
    if ! denied_sync; then
        for id in "$@"; do
            record partial connect "$id" 'the limits are changed, but the list of the connections OpenVPN refuses could not be written, so who may connect has not changed yet: the five-minute check writes it'
            LIMITS_LEFT+="$id "
        done
    fi
    users_ended_note
    for id in "$@"; do
        if user_time_over "$id"; then why="the user's time is up"
        elif user_volume_over "$id"; then why="the user's volume is used up"
        else continue; fi
        if ! engine_deny_ready; then
            record partial connect "$id" "$why, but the connection events are not on in OpenVPN, so a new connection is not refused, and lasts until the five-minute check: sudo darban status says how to turn them on"
            LIMITS_LEFT+="$id "
        fi
        user_shut_out "$id" "$why" "$open" 'the five-minute check ends them'
        if (( SHUT_LEFT )); then LIMITS_LEFT+="$id "; fi
    done
    if [[ $LIMITS_LEFT != ' ' ]]; then return "$ACT_PARTIAL"; fi
}
utc_minute() { date -u -d "@$1" '+%Y-%m-%d %H:%M UTC' 2>/dev/null || printf '%s' "$1"; }
user_time_text() {
    # user_time_text <waiting|running|ended> <when they end>: the state of a user's days, in words that follow "active, ".
    # A renewed user may have connected before, and a new one has not, so what the days wait for is "a connection".
    case $1 in
        waiting) printf 'waits for a connection\n' ;;
        running) printf 'until %s\n' "$(utc_minute "$2")" ;;
        ended) printf 'time ended %s\n' "$(utc_minute "$2")" ;;
    esac
}
user_time_say() {
    # user_time_say <user>: after a change of the days: when they end now, or what they wait for. Record: limit <user> ends
    # <seconds since the epoch>, when they have an end.
    local out kind state ends='' time='' status=''
    out=$(users_core get --id "$1" 2>/dev/null) || return 0
    while IFS=$'\t' read -r kind _ state ends _; do
        case $kind in user) status=$state ;; time) time=$state; break ;; esac
    done <<<"$out"
    case $time in
        waiting) info 'The days count from the next connection the server accepts.' ;;
        running) record limit "$1" ends "$ends"; info "The time of this user ends at $(utc_minute "$ends")." ;;
        ended)
            record limit "$1" ends "$ends"
            warn "The time of this user ended at $(utc_minute "$ends"), so they cannot connect. Nothing is revoked: with more days, or a start at the next connection, the same profiles connect again." ;;
        *) info 'This user has no time limit.' ;;
    esac
    if [[ $status == suspended ]]; then info "The user is suspended, whatever their days: sudo darban user resume $1"; fi
    if [[ -n $time ]] && ! engine_deny_ready; then warn 'The connection events are off, so OpenVPN does not refuse a connection after the end: sudo darban status says how to turn them on.'; fi
}
act_user_days() {
    # act_user_days <set-duration|set-start|add-days> <user> <option of darban-core users>...: a change of the days of a user,
    # or of when they start, and what it means for who may connect (users_limits_act), all under the CA lock. Records: limit
    # <user> duration|start|ends <value>, open_session <name>, partial <what> <id> <detail>. ACT_PARTIAL: the days
    # changed, and a step after it did not; any other status of act_users_change, or 1 without the lock: nothing changed.
    local verb=$1 user=$2 rc=0 before
    shift 2
    ca_lock || return 1
    before=$(users_core get --id "$user" 2>/dev/null | awk -F '\t' '$1 == "user" {print $10}') || before=''
    act_users_change "$verb" --id "$user" "$@" || rc=$?
    if (( rc == 0 )); then
        # Days whose reference was used for them before are not added again: the version is the same, and nothing changed.
        if [[ $CHANGED_VERSION != "$before" ]]; then audit "days of user $user changed: $verb ${2:-}"; fi
        users_limits_act open_session "$user" || rc=$?
        user_time_say "$user"
    fi
    ca_unlock
    return "$rc"
}
usage_ask() {
    # What the open sessions moved so far, for usage_count, as OpenVPN says it now: "open <profile> <start> <received> <sent>", a
    # line each; nothing when it cannot be asked. Asked before any lock is taken, since OpenVPN may be slow to answer.
    if engine_sessions_available; then MGMT_TIMEOUT=3 engine_sessions 2>/dev/null | usage_open || true; fi
}
usage_open() { awk -F '\t' '$4 ~ /^[0-9]+$/ {print "open", $1, $4, $5, $6, ($8 == "" ? "-" : $8)}'; }
usage_table_load() {
    # The counters of the kernel for what each address in the tunnel sent and got, in a table of their own: loading nat.nft
    # deletes the other one. All begin at 0. They refuse nothing, and count nothing but the VPN.
    local dev=${VPN_DEVICE##*/}
    nft -f - >/dev/null 2>&1 <<EOF || return 1
    table ip darban_volume
    delete table ip darban_volume
    table ip darban_volume {
        set up { type ipv4_addr; size 1024; flags dynamic; counter; }
        set down { type ipv4_addr; size 1024; flags dynamic; counter; }
        chain sent { type filter hook prerouting priority filter; policy accept; iifname "$dev" update @up { ip saddr }; }
        chain got { type filter hook postrouting priority filter; policy accept; oifname "$dev" update @down { ip daddr }; }
    }
EOF
}
usage_meter_load() {
    # The counters for the rest of each session: an empty file says to darban-core that all begin at 0.
    [[ -e $EVENT_DIR/.mounted ]] || return 1
    usage_table_load || return 1
    if [[ ! -e $USAGE_METER ]]; then : >"$USAGE_METER"; fi
}
usage_meter_on() {
    # The counters are loaded, or are now. Only where the kernel moves the bytes: elsewhere OpenVPN's event has them all. A
    # connection asks this first, so they count from the first one after a start.
    [[ -e $USAGE_METER ]] || { engine_kernel_moves && usage_meter_load; }
}
usage_meter() {
    # usage_meter <all|some>: what the counters say now, a line for usage_count; nothing without them. all: every open session is
    # among the lines that go with it. A table somebody deleted is loaded again: what it held is lost.
    local out
    usage_meter_on || return 0
    if out=$(nft -j list table ip darban_volume 2>/dev/null) && [[ -n $out ]]; then printf 'meter %s %s\n' "$1" "${out//$'\n'/ }"
    elif engine_kernel_moves; then usage_meter_load || true; fi
}
watch_counters() {
    # watch_counters <yes|no>: somebody is watched now, or nobody. Where OpenVPN moves the bytes itself, the counters are loaded only
    # for the watcher: they are there while it has somebody, and nothing is counted by them. Elsewhere they are always there (usage_meter_on).
    engine_moves_itself || return 0
    if [[ $1 == yes ]]; then
        if [[ -e $WATCH_DIR/counters ]] && nft list table ip darban_volume >/dev/null 2>&1; then return 0; fi
        # What a server with DCO kept of counters that are no more.
        rm -f -- "$USAGE_METER"
        { usage_table_load && : >"$WATCH_DIR/counters"; } 2>/dev/null
    elif [[ -e $WATCH_DIR/counters ]]; then
        nft delete table ip darban_volume >/dev/null 2>&1 || true
        rm -f -- "$WATCH_DIR/counters"
    fi
}
watch_ask() {
    # The five-minute check at once, after a change of a volume while somebody is connected: it writes whom the watcher watches, and
    # with how much left. darban-sweep.path starts it. Without that, the next check does it.
    { install -d -m 700 "$WATCH_DIR" && : >"$WATCH_DIR/check-now"; } 2>/dev/null || true
}
usage_rest() {
    # What usage_count needs besides the ends of sessions to find what OpenVPN did not say of them: who is there now, then the
    # counters. A server that cannot say who is connected has counted nobody before the end, so nobody is as good as an answer.
    local rows how=some
    usage_meter_on || return 0
    if ! engine_sessions_available; then how=all
    elif rows=$(MGMT_TIMEOUT=3 engine_sessions 2>/dev/null); then how=all; usage_open <<<"$rows"; fi
    usage_meter "$how"
}
usage_count() {
    # usage_count <lines of usage_ask, or "ended <profile> <start> <received> <sent> <address in the tunnel>" for the end of a
    # session, and what usage_rest or usage_meter said>: adds to the usage of the users what is above what was counted of each
    # session (darban-core users count), so a line twice counts once.
    # USAGE_LATER[N] is why line N could not be counted now; line 0 stands for all of them. The end of a session that cannot be
    # true is never counted, and the audit log says how many there were.
    local out kind n why odd=0 last=''
    USAGE_LATER=()
    [[ -n $1 && -d $USERS_DIR ]] || return 0
    # DARBAN_TEST_FAIL=usage_count makes it fail once, as a full disk would.
    if darban_failpoint usage_count || ! out=$(users_core count --meter "$USAGE_METER" 2>/dev/null <<<"$1"); then USAGE_LATER[0]='the usage could not be written'; return 1; fi
    while IFS=$'\t' read -r kind n why; do
        case $kind in
            later) USAGE_LATER[n]=$why ;;
            odd) odd=$((odd + 1)) last="$(sed -n "${n}s/^[a-z]* \([^ ]*\) .*/\1/p" <<<"$1"): $why" ;;
        esac
    done <<<"$out"
    if (( odd )); then audit "connection events whose usage was not counted, since it cannot be true: $odd; the last: $last"; fi
}
user_volume_say() {
    # user_volume_say <user> <the volume before>: after a change of the volume or of its reset: what is used and left, and when the
    # count starts again.
    local out kind a b c d e state='' status='' volume=0 used='' left='' resets='' carried=0
    out=$(users_core get --id "$1" 2>/dev/null) || return 0
    while IFS=$'\t' read -r kind _ a b c d e _; do
        case $kind in
            user) status=$a volume=$c ;;
            usage) used=$a left=$b state=$c resets=$d ;;
            renewal) carried=$e ;;
        esac
    done <<<"$out"
    volume=$((volume + carried))
    if [[ $volume == 0 ]]; then info 'This user has no volume limit. Their usage is counted all the same.'; return 0; fi
    if [[ $2 == 0 ]]; then info 'The user had no volume limit before, so the count starts now.'; fi
    case $state in
        unread) warn "The usage of this user cannot be read, so the limit does not act: sudo darban status says what to do." ;;
        used_up) warn "The volume of this user is used up ($(human_bytes "$used") of $(human_bytes "$volume")), so they cannot connect. Nothing is revoked: with more volume, or when the count starts again, the same profiles connect again." ;;
        *) info "Used $(human_bytes "$used") of $(human_bytes "$volume"); $(human_bytes "$left") left." ;;
    esac
    if [[ $resets =~ ^[0-9]+$ ]]; then info "The count starts again at $(utc_minute "$resets")."; fi
    if [[ $status == suspended ]]; then info "The user is suspended, whatever their volume: sudo darban user resume $1"; fi
    if ! engine_deny_ready; then warn 'The connection events are off, so OpenVPN does not refuse a connection once the volume is used up: sudo darban status says how to turn them on.'; fi
}
act_user_volume() {
    # act_user_volume <set-volume|add-volume|set-reset> <user> <option of darban-core users>...: a change of the volume of a user, or
    # of its reset, and what it means for who may connect (users_limits_act), all under the CA lock. What the open sessions moved
    # until now is counted first, so it is on the right side of a count that starts anew. Records and status as act_user_days,
    # with limit <user> volume|reset <value>.
    local verb=$1 user=$2 rc=0 moved version='' volume=''
    shift 2
    moved=$(usage_ask)
    ca_lock || return 1
    usage_count "$moved" || true
    read -r version volume < <(users_core get --id "$user" 2>/dev/null | awk -F '\t' '$1 == "user" {print $10, $5}') || true
    act_users_change "$verb" --id "$user" "$@" || rc=$?
    if (( rc == 0 )); then
        if [[ $CHANGED_VERSION != "$version" ]]; then audit "volume of user $user changed: $verb ${2:-}"; fi
        users_limits_act open_session "$user" || rc=$?
        if [[ -n $moved ]]; then watch_ask; fi
        user_volume_say "$user" "$volume"
    fi
    ca_unlock
    return "$rc"
}
left_text() {
    # left_text <days> <bytes>: "5 days and 10.0 GB", without the one that is 0.
    local text=''
    if [[ $1 != 0 ]]; then text=$(days_label "$1"); fi
    if [[ $2 != 0 ]]; then text+="${text:+ and }$(human_bytes "$2")"; fi
    printf '%s' "$text"
}
limits_text() {
    # limits_text <days> <bytes> <reset>: "30 days, 50.0 GB every 30 days".
    local text
    if [[ $1 == 0 ]]; then text='no time limit'; else text=$(days_label "$1"); fi
    if [[ $2 == 0 ]]; then text+=', no volume limit'; else text+=", $(human_bytes "$2")"; fi
    if [[ $2 != 0 && $3 == 30d ]]; then text+=' every 30 days'; fi
    printf '%s' "$text"
}
user_renew_say() {
    # user_renew_say <user>: after a renewal: what the user has now, what was carried over, when the days end, and which
    # certificates end before them.
    local out kind a b c d e volume=0 reset=never days=0 way=fresh over=0 bytes=0 ends='' waits=0 id
    local -a active=()
    out=$(users_core get --id "$1" 2>/dev/null) || return 0
    while IFS=$'\t' read -r kind id a b c d e _; do
        case $kind in
            user) volume=$c reset=$d days=$e ;;
            time) if [[ $a == waiting ]]; then waits=1; else ends=$b; fi ;;
            renewal) way=$b over=$c bytes=$d ;;
            profile) if [[ $a == active ]]; then active+=("$id"); fi ;;
        esac
    done <<<"$out"
    ok "Renewed: $(limits_text "$days" "$volume" "$reset"). The count of the volume starts now."
    if [[ $over != 0 || $bytes != 0 ]]; then
        info "Carried over from before: $(left_text "$over" "$bytes")."
        if [[ $over != 0 ]]; then info 'The days are in the number above.'; fi
        if [[ $bytes != 0 ]]; then info "The volume comes on top of it, $(if [[ $reset == 30d ]]; then printf 'in the first 30 days only'; else printf 'until it is used'; fi)."; fi
    elif [[ $way == add ]]; then info 'Nothing was left to add.'
    else info 'It started fresh: nothing was carried over.'; fi
    user_time_say "$1"
    if (( waits )); then ends=$(( $(date -u +%s) + days * 86400 )); fi
    if [[ -z $ends ]]; then return 0; fi
    for id in "${active[@]}"; do
        a=$(client_cert_ends "$id") || continue
        if [[ $a =~ ^[0-9]+$ ]] && (( a < ends )); then
            warn "The certificate of $(safe_text "$(client_label "$id")") ends on $(date -u -d "@$a" +%Y-%m-%d), before the days of the user do. A renewal makes no new one: add a profile in time."
        fi
    done
}
act_user_renew() {
    # act_user_renew <user> <option of darban-core users renew>...: new days and a new volume for a user (#114), with the count of the
    # volume started again, and what it means for who may connect (users_limits_act), all under the CA lock. What the open sessions
    # moved until now is counted first, so it stays in the period before. The user is written once, which is the whole renewal.
    # With a reference that was used for it before nothing changes, but a step after it that was not done then is done now.
    # Records: limit <user> volume|duration|ends <value>, renewal <user> <fresh|add> <days> <bytes>, open_session, partial. Status as
    # act_user_days.
    local user=$1 rc=0 moved before=''
    shift
    moved=$(usage_ask)
    ca_lock || return 1
    usage_count "$moved" || true
    before=$(users_core get --id "$user" 2>/dev/null | awk -F '\t' '$1 == "user" {print $10}') || before=''
    act_users_change renew --id "$user" --default-remaining "$(renew_remaining)" "$@" || rc=$?
    if (( rc == 0 )); then
        if [[ $CHANGED_VERSION != "$before" ]]; then
            audit "user renewed: $user, $(users_core get --id "$user" 2>/dev/null | awk -F '\t' '
                $1 == "user" {days = $7; bytes = $5}
                $1 == "renewal" {printf "%s days and %s bytes (0 is no limit); what was left: %s, %s days and %s bytes carried over", days, bytes, $4, $5, $6}')"
        else
            info 'This reference was used for this renewal before: nothing is renewed again.'
        fi
        users_limits_act open_session "$user" || rc=$?
        if [[ -n $moved ]]; then watch_ask; fi
        user_renew_say "$user"
    fi
    ca_unlock
    return "$rc"
}
act_batch() {
    # act_batch <suspend|resume|add-days|add-volume> <the number to add, or ''> <user ID>...: one action on each user, under
    # one CA lock, and a result for each, in the order asked (record item <user> ok|partial|failed <reason or ->). A user
    # that fails does not stop the others. A suspension writes the list of refused connections once for the group, then
    # ends the sessions and removes the links of every user it suspended; a resume writes it once, and so do days or bytes added,
    # after which whoever has time and volume again may connect (users_limits_act). Whatever is not done
    # for a user is partial <what> <user> <detail>, and the status is ACT_PARTIAL as soon as one user is not ok.
    # 1: nothing was done (the lock).
    local verb=$1 number=$2 id out rc p behind=0 moved=''
    local -A status=() why=()
    local -a changed=()
    shift 2
    if [[ $verb == add-volume ]]; then moved=$(usage_ask); fi
    ca_lock || return 1
    usage_count "$moved" || true
    for id in "$@"; do
        rc=0
        case $verb in
            add-days) out=$(users_core add-days --id "$id" --days "$number" 2>&1) || rc=$? ;;
            add-volume) out=$(users_core add-volume --id "$id" --bytes "$number" 2>&1) || rc=$? ;;
            *) out=$(users_core "$verb" --id "$id" 2>&1) || rc=$? ;;
        esac
        if (( rc == 0 )); then
            status[$id]=ok why[$id]=-
            changed+=("$id")
            # One line for each user that was changed, so the owner can see who, as a single command writes it.
            case $verb in
                suspend) audit "user suspended: $id" ;;
                resume) audit "user resumed: $id" ;;
                add-days) audit "days added to user $id: $number" ;;
                add-volume) audit "bytes added to user $id: $number" ;;
            esac
            continue
        fi
        status[$id]=failed
        case $out in
            'REFUSED: not_found'*) why[$id]=not_found ;;
            REFUSED:*) why[$id]=invalid ;;
            *) why[$id]=internal ;;
        esac
        record partial user "$id" "not done: ${why[$id]}"
        behind=1
    done
    if [[ $verb == suspend || $verb == resume ]] && (( ${#changed[@]} )); then
        # Once for the group, and before any session is ended.
        p=''
        if ! denied_sync; then
            p='the list of the connections OpenVPN refuses could not be written: run the same command again'
        elif [[ $verb == suspend ]] && ! engine_deny_ready; then
            p="the connection events are not on in OpenVPN, so a new connection is not refused$(events_off_fix)"
        fi
        if [[ -n $p ]]; then
            for id in "${changed[@]}"; do
                status[$id]=partial
                record partial connect "$id" "$p"
            done
            behind=1
        fi
    fi
    if [[ $verb == suspend ]]; then
        for id in "${changed[@]}"; do
            user_shut_out "$id" 'the user is suspended' session
            if (( SHUT_LEFT )); then status[$id]=partial behind=1; fi
        done
    fi
    if [[ $verb == add-days || $verb == add-volume ]] && (( ${#changed[@]} )) && ! users_limits_act session "${changed[@]}"; then
        for id in $LIMITS_LEFT; do status[$id]=partial; done
        behind=1
    fi
    if [[ -n $moved ]]; then watch_ask; fi
    for id in "$@"; do record item "$id" "${status[$id]}" "${why[$id]:--}"; done
    ca_unlock
    if (( behind )); then return "$ACT_PARTIAL"; fi
    return 0
}
act_client_create() {
    # act_client_create <name> <1 when the name was used before, 0 when not, or auto> [<user> <profile name>]: makes the
    # record of a new client under a random ID, with its name and the CA that issues it, then the certificate and the
    # profile, under the CA lock. The client becomes a user with this one profile, or, given a user, one more profile
    # of that user, under the profile name profile-name gave. With auto the name is checked again under the lock and
    # whether it was used before is read there, not taken from the caller. CREATE_USER_OPTIONS (a plan or limits for
    # the new user) are checked before anything else, under the lock: with a reference (--reference) that made a user
    # before, nothing is issued, and the record is user <ID> again. With CREATE_USER_STRICT a user that could not be made, or a
    # profile that could not be added to its user, is a partial result, never a success. Sets CREATED_ID. Records:
    # client <ID> created|created-again, user <ID> created, member <user> <ID> added, and partial <what> <ID> <detail>.
    # ACT_INVALID: a name valid_client_name refuses, or a plan or a limit the store refuses; ACT_LIMIT, ACT_REFERENCE,
    # ACT_UNAVAILABLE as users_refusal_rc;
    # ACT_NOT_FOUND: no such plan; ACT_CONFLICT: another session gave a valid client
    # this name meanwhile; 1: no certificate was signed; ACT_PARTIAL: one was, but its issue did not finish, or its
    # user, or its profile, was not made.
    local name=$1 reused=$2 user=${3:-} profile=${4:-} rc=0 id offered row names valid in_use used out unfinished=0
    CREATED_ID=''
    valid_client_name "$name" || { warn "\"$(safe_text "$name")\" is not a name for a new client."; return "$ACT_INVALID"; }
    ca_lock || return 1
    # The reference, the plan and the limits of the new user, checked under the lock and before any certificate is issued,
    # so that a refused one leaves nothing behind. It comes before the check of the name: when the reference made a user
    # already, the name is in use, by that user's own certificate.
    if [[ -z $user ]] && (( ${#CREATE_USER_OPTIONS[@]} )); then
        out=$(users_core create-check --name "$name" "${CREATE_USER_OPTIONS[@]}" 2>&1) || {
            users_say_refusal "$out"
            return "$(users_refusal_rc "$out")"
        }
        if [[ $out == again$'\t'* ]]; then
            record user "${out#again$'\t'}" again
            ca_unlock
            return 0
        fi
    fi
    # What a profile needs, checked under the lock and before any certificate is issued: the menu asks it earlier, and
    # a command without the menu has no earlier.
    profile_preconditions || return 1
    if [[ $reused == auto ]]; then
        names=$(client_name_check "$name") || names=''
        read -r _ valid in_use used _ <<<"${names%%$'\n'*}"
        if [[ -z ${used:-} ]]; then fail 'The names of the clients could not be read. Nothing was created.'; return 1; fi
        if [[ $valid != valid ]]; then warn "\"$(safe_text "$name")\" is not a name for a new client."; return "$ACT_INVALID"; fi
        if [[ $in_use == in-use ]]; then warn "\"$(safe_text "$name")\" cannot be used: it still has a valid certificate."; return "$ACT_CONFLICT"; fi
        if [[ $used == used ]]; then reused=1; else reused=0; fi
    fi
    # One call: the name checked again under the lock, a free random ID, and the record (darban-core ledger client new).
    row=$("$DARBAN_CORE" ledger client new --dir "$LEDGER_DIR" --pki "$DARBAN_PKI" --name "$name" --ca "$DARBAN_PKI/ca.crt" 2>/dev/null) || rc=$?
    if (( rc == 4 )); then warn "\"$name\" was created by another session just now. Choose another name."; return "$ACT_CONFLICT"; fi
    if (( rc == 5 )); then warn "\"$(safe_text "$name")\" is not a name for a new client."; return "$ACT_INVALID"; fi
    if (( rc != 0 )) || [[ $row != new$'\t'* ]]; then fail 'No record could be made for the new client. Nothing was issued.'; return 1; fi
    IFS=$'\t' read -r _ id offered <<<"$row"
    MADE_ID=$id MADE_NAME=$name MADE_OFFERED=$offered
    info "Issuing a certificate and unencrypted private key for $name${S_ELL}"
    critical_begin
    engine_issue "$id" "$CLIENT_CERT_DAYS" || rc=$?
    critical_end
    if (( rc != 0 )); then
        # Signing is not the last step of an issue, so it can fail after the CA signed. A certificate the CA database
        # lists as valid for this client is partial, never failed: its record stays, and its user is not made. The next migration makes it a user; revoke it if it is not wanted.
        if [[ $(client_index_status "$id") == V ]]; then
            fail "The certificate of $(safe_text "$name") was signed, but its issue did not finish, so its user was not made. Revoke it from menu 4 if it is not wanted."
            record partial profile "$id" 'the certificate is signed, and its user was not made'
            CREATED_ID=$id
            audit "client signed, issue unfinished: $name ($id)"
            return "$ACT_PARTIAL"
        fi
        rm -f -- "$LEDGER_DIR/$id"
        MADE_ID=''
        fail 'Certificate issuance failed. Inspect the PKI state before trying again.'; return 1
    fi
    if [[ -n $user ]] && (( ADDON_DEFER )); then
        # A profile of an add-on: act_user_addon gives it to the user, with the rest of the add-on, in one write.
        audit "profile issued for an add-on: $name ($id) for user $user"
    elif [[ -n $user ]]; then
        # DARBAN_TEST_FAIL=profile_add makes the store refuse once, as a full disk would.
        if ! darban_failpoint profile_add && users_core profile-add --id "$user" --profile "$id" --ledger "$LEDGER_DIR" --name "$profile" ${PROFILE_CALLER:+--caller "$PROFILE_CALLER"} >/dev/null 2>&1; then
            record member "$user" "$id" added
            audit "profile added: $name ($id) to user $user"
        else
            warn "The certificate of $name is issued, but it could not be added to its user. It connects all the same, and the next five-minute check, or the menu when it opens, makes it a user of its own. Revoke it from menu 4 if it is not wanted."
            audit "certificate issued, but not added to user $user: $name ($id)"
            if (( CREATE_USER_STRICT )); then unfinished=1; record partial user "$id" 'the certificate is issued, but it was not added to its user'; fi
        fi
    else
        if users_add_client "$id" "$name" "${CREATE_USER_OPTIONS[@]}"; then
            if [[ -n $USER_MADE ]]; then record user "$USER_MADE" created; fi
        else
            warn "$name is not among the users yet: the next five-minute check, or the menu when it opens, adds it."
            if (( CREATE_USER_STRICT )); then unfinished=1; record partial user "$id" 'the certificate is issued, but its user was not made'; fi
        fi
        if (( reused )); then audit "client created again with a used name: $name ($id)"; else audit "client created: $name ($id)"; fi
    fi
    CREATED_ID=$id
    info "Building the .ovpn profile${S_ELL}"
    if ! write_profile "$id" no; then
        fail 'The certificate was issued but the .ovpn export failed. Use Share (menu 5) instead of creating it again.'
        record partial profile "$id" 'the certificate is issued, but its .ovpn file was not written'
        return "$ACT_PARTIAL"
    fi
    if (( reused )); then record client "$id" created-again; else record client "$id" created; fi
    # An add-on's profile: the CA lock stays held until the add-on is written (act_user_addon).
    if (( ADDON_DEFER )); then return 0; fi
    backup_auto "client created: $name ($id)"
    ca_unlock
    backup_hooks_start
    if (( unfinished )); then return "$ACT_PARTIAL"; fi
}
users_refusal_rc() {
    # users_refusal_rc <what darban-core users said>: the act_ status of a refusal of the store; 1 for anything else.
    # ACT_CONFLICT: the user is at another version than --if-version; ACT_LIMIT: the service has as many active users as it may; ACT_REFERENCE: the reference was used for another request;
    # ACT_UNAVAILABLE: a user's file cannot be read, and the answer needs every user.
    case $1 in
        'REFUSED: not_found'*) printf '%s\n' "$ACT_NOT_FOUND" ;;
        'REFUSED: conflict'*) printf '%s\n' "$ACT_CONFLICT" ;;
        'REFUSED: user_limit_reached'*) printf '%s\n' "$ACT_LIMIT" ;;
        'REFUSED: reference_used'*) printf '%s\n' "$ACT_REFERENCE" ;;
        'REFUSED: users_unread'*) printf '%s\n' "$ACT_UNAVAILABLE" ;;
        REFUSED:*) printf '%s\n' "$ACT_INVALID" ;;
        *) printf '1\n' ;;
    esac
}
act_user_addon() {
    # act_user_addon <user> <plan>: the add-on plan on a user (G23), under the CA lock from the first check to the last
    # write. Everything is checked first (darban-core users addon-check, for ADDON_CALLER when it is set). Each profile
    # the add-on gives is a new certificate, issued then; then darban-core users addon puts the add-on on the user in
    # one write: its volume and days on the user's as they are under the users' lock, and its profiles. Records:
    # client <ID> created, member <user> <ID> added, limit <user> volume|duration <value>, partial. With ADDON_REFERENCE,
    # an add-on it was used for before issues nothing and changes nothing: user <user> again. ACT_NOT_FOUND,
    # ACT_INVALID, ACT_CONFLICT, ACT_LIMIT, ACT_REFERENCE, ACT_UNAVAILABLE, 1: nothing was changed;
    # ACT_PARTIAL: certificates were issued, or one was signed, and the add-on was not put on the user; or it was, and a step
    # after it was not done (users_limits_act).
    local user=$1 plan=$2 out name uname='' kind state rows valid in_use used reused client rc=0 line what value moved
    local -a caller=() names=() ids=() core_args=()
    if [[ -n ${ADDON_CALLER:-} ]]; then caller=(--caller "$ADDON_CALLER"); fi
    if [[ -n ${ADDON_REFERENCE:-} ]]; then caller+=(--reference "$ADDON_REFERENCE"); fi
    moved=$(usage_ask)
    ca_lock || return 1
    usage_count "$moved" || true
    out=$(users_core addon-check --id "$user" --plan "$plan" "${caller[@]}" 2>&1) || {
        users_say_refusal "$out"
        return "$(users_refusal_rc "$out")"
    }
    if [[ $out == again$'\t'* ]]; then
        record user "$user" again
        ca_unlock
        return 0
    fi
    mapfile -t names < <(sed -n 's/^name\t//p' <<<"$out")
    if (( ${#names[@]} )); then
        profile_preconditions || return 1
        out=$(users_core get --id "$user" 2>&1) || { users_say_refusal "$out"; return "$(users_refusal_rc "$out")"; }
        while IFS=$'\t' read -r kind _ state _ _ _ _ _ _ _ name; do
            if [[ $kind == user ]]; then uname=$name; fi
        done <<<"$out"
        for name in "${names[@]}"; do
            client=$(profile_client_name "$uname" "$name")
            rows=$(client_name_check "$client") || rows=''
            read -r _ valid in_use used _ <<<"${rows%%$'\n'*}"
            if [[ ${valid:-} != valid || ${in_use:-} == in-use ]]; then
                warn "A client is already called \"$(safe_text "$client")\", or it cannot be a client's name. The add-on was not put on the user."
                rc=$ACT_CONFLICT
                break
            fi
            reused=0
            if [[ ${used:-} == used ]]; then reused=1; fi
            CREATED_ID=''
            ADDON_DEFER=1 act_client_create "$client" "$reused" "$user" "$name" || rc=$?
            if [[ -n $CREATED_ID ]]; then ids+=("$CREATED_ID"); fi
            if (( rc )); then break; fi
        done
        if (( rc )); then
            if (( ${#ids[@]} )); then
                warn "The add-on was not put on the user. Revoke its new certificates from menu 4 if they are not wanted."
                record partial addon "$user" "${#ids[@]} certificate(s) issued for the add-on, and it was not put on the user"
                return "$ACT_PARTIAL"
            fi
            return "$rc"
        fi
        core_args=(--certs "$(IFS=,; printf '%s' "${ids[*]}")" --names "$(IFS=,; printf '%s' "${names[*]}")" --ledger "$LEDGER_DIR")
    fi
    # DARBAN_TEST_FAIL=users_addon makes the store refuse once, as a full disk would.
    out=''
    if darban_failpoint users_addon || ! out=$(users_core addon --id "$user" --plan "$plan" "${caller[@]}" "${core_args[@]}" 2>&1); then
        if (( ${#ids[@]} )); then
            warn "The certificates of the add-on are issued, but the add-on could not be put on the user."
            record partial addon "$user" "${#ids[@]} certificate(s) issued for the add-on, and it was not put on the user"
            return "$ACT_PARTIAL"
        fi
        users_say_refusal "${out:-REFUSED: the users could not be changed}"
        return "$(users_refusal_rc "${out:-}")"
    fi
    while IFS=$'\t' read -r kind what value; do
        if [[ $kind == limit ]]; then record limit "$user" "$what" "$value"; fi
    done <<<"$out"
    for line in "${ids[@]}"; do record member "$user" "$line" added; done
    audit "add-on $plan put on user $user"
    # Its days or its bytes may let the user in again: they connect at once, not at the next check.
    users_limits_act open_session "$user" || rc=$?
    if [[ -n $moved ]]; then watch_ask; fi
    backup_auto "add-on put on user $user"
    ca_unlock
    backup_hooks_start
    return "$rc"
}
revoke_preconditions() {
    # revoke_preconditions <name>: all that must hold before a certificate is revoked: it is the one valid certificate of
    # a client that can be revoked here, not the server's, the CRL is configured and agrees with the CA database, and the
    # serial of its file is the one the database lists. Sets REVOKE_SERIAL to the serial of its file and REVOKE_DB_SERIAL
    # to the one the database lists. Says why not, and fails. The menu asks it before its question, and the action asks
    # it again under the lock, when no serials were given.
    revoke_client_ready "$1" && revoke_crl_ready && revoke_serials "$1"
}
revoke_client_ready() {
    # revoke_client_ready <name>: the part of revoke_preconditions about the certificate.
    local name=$1 label reason state
    REVOKE_SERIAL='' REVOKE_DB_SERIAL=''
    label=$(client_label "$name")
    if ! can_revoke "$name"; then
        reason=$(revoke_block_reason "$name") || reason=''
        warn "$(safe_text "$label") cannot be revoked here${reason:+: $reason}."
        return 1
    fi
    state=$(client_index_status "$name")
    [[ $state == V ]] || { warn "Client is not uniquely valid: ${state:-not found}"; return 1; }
    client_cert_safe "$name" || {
        warn 'Refused: this is the OpenVPN server certificate or a certificate usable for server authentication.'; return 1;
    }
}
revoke_crl_ready() {
    # revoke_crl_ready: the part of revoke_preconditions about the CRL: OpenVPN reads it, and the CA database is not older.
    local unknown
    darban_crl_configured || { warn "server.conf lacks a single 'crl-verify $DARBAN_CRL'; revocation would not be enforced. Fix the server first."; return 1; }
    # Publishing would be refused after the permanent step, so a rolled-back database stops it here.
    if darban_crl_signature_ok "$DARBAN_CRL"; then
        unknown=$(darban_crl_unknown_serials "$DARBAN_CRL") || { fail 'Could not compare the CA database with the published CRL. No changes made.'; return 1; }
        if [[ -n $unknown ]]; then fail "No changes made. $(darban_rollback_hint)"; return 1; fi
    fi
    # A broken CRL must not block an emergency revocation: a complete new CRL is generated and verified below.
    if ! darban_verify_crl "$DARBAN_CRL"; then
        warn 'The published CRL is currently unhealthy; this revocation will replace it with a freshly generated, fully verified CRL.'
    fi
}
revoke_serials() {
    # revoke_serials <name>: the part of revoke_preconditions about the serials, which it sets.
    local name=$1
    darban_cert_facts "$DARBAN_PKI/issued/$name.crt" || return 1
    REVOKE_SERIAL=$DCF_SERIAL
    REVOKE_DB_SERIAL=$(client_index_serial "$name")
    [[ $(darban_norm_serial "$REVOKE_SERIAL") == "$(darban_norm_serial "$REVOKE_DB_SERIAL")" ]] || {
        warn 'Client certificate serial does not match the CA index. No changes made.'; return 1;
    }
}
revoke_issuer_ok() {
    # revoke_issuer_ok <name>: revocation goes by the CA that issued the certificate: the CRL of this tool's CA can revoke only
    # what it issued. A record from before v2.0 names no CA: the one this tool has. Otherwise it says so, and fails.
    local issuer mine
    if issuer=$(ledger_value "$1" ca_id) && mine=$(ca_id_tool) && [[ $issuer != "$mine" ]]; then
        warn "$1 was issued by another CA ($issuer), not by this tool's ($mine), so its CRL cannot revoke it. Nothing was revoked."
        return 1
    fi
}
act_client_revoke() {
    # act_client_revoke <name> [<serial of its certificate file> <serial the CA index lists>]: revokes it, under the CA
    # lock, ends its links, files and session. Given the serials, as the menu does after a question, it checks that the
    # client still has them; without them, it reads them itself under the lock, after every precondition of
    # revoke_preconditions. Records: revoked <name> <serial>, and open_session <name> when only a restart of OpenVPN
    # would end its session now, and partial links <name> <detail> when it is revoked but its links are not all gone.
    # ACT_CONFLICT: the client changed since the serials were read, and nothing was revoked; 1: it was not revoked;
    # ACT_PARTIAL: it is revoked, but some of its links are still open, and the repair of Maintenance removes them; or
    # the CA revoked it and the CRL that lists it was not published, with the record partial crl <name> (B4-05): the
    # same repair finishes it. A program never reads that as "not revoked".
    local name=$1 client_serial=${2:-} db_serial=${3:-} path rc=0 links_left=0
    ca_lock || return 1
    if [[ -z $client_serial ]]; then
        revoke_preconditions "$name" || return 1
        client_serial=$REVOKE_SERIAL db_serial=$REVOKE_DB_SERIAL
    fi
    # Checked again under the lock: another session may have changed this client during the question.
    if [[ $(client_index_status "$name") != V || $(client_index_serial "$name") != "$db_serial" ]]; then
        warn "$name changed while this question was open. Nothing was revoked."
        return "$ACT_CONFLICT"
    fi
    revoke_issuer_ok "$name" || return 1
    say
    critical_begin
    engine_revoke "$name" "$client_serial" || rc=$?
    critical_end
    # The CA has revoked it either way, so its links go now. If the link service holds their files, everything
    # else still happens, and the repair removes the links later.
    remove_links_for "$name" || links_left=1
    if (( rc != 0 )); then
        if (( links_left )); then warn 'Its open links could not be removed either; the same repair removes them.'; fi
        if (( rc == ACT_PARTIAL )); then
            record partial crl "$name" 'it is revoked in the CA, but the CRL was not published, so OpenVPN can still accept it: sudo darban repair-crl'
            return "$ACT_PARTIAL"
        fi
        return 1
    fi
    record revoked "$name" "$(darban_norm_serial "$client_serial")"
    if path=$(profile_path "$name"); then
        if rm -f -- "$path" "${path%.ovpn}.share"; then ok "Server copy deleted: $path"; else warn 'Could not delete the server copy; the revocation still succeeded.'; fi
    fi
    # Found now, under the lock, by the record of each copy and by the certificate, and checked again just before
    # each deletion.
    home_copy_revoked "$name" "$(darban_norm_serial "$client_serial")" || warn "A copy for the SSH user could not be deleted; the revocation still succeeded."
    home_copy_report
    ca_unlock
    rc=0
    act_session_end "$name" || rc=$?
    if (( rc == ACT_PARTIAL )); then record open_session "$name"; fi
    if (( links_left )); then
        audit "revocation cleanup unfinished, links still open: $name"
        record partial links "$name" 'it is revoked, but some of its links are still open: sudo darban repair-crl'
        return "$ACT_PARTIAL"
    fi
}
user_delete_ask() {
    # user_delete_ask <delete-check|delete> <user> [option]...: darban-core users with what a deletion goes by.
    local verb=$1 user=$2 file
    local -a server=()
    shift 2
    if file=$(server_ca_file); then server=(--server-ca "$file"); fi
    users_core "$verb" --id "$user" --pki "$DARBAN_PKI" --server-serial "$SERVER_SERIAL" "${server[@]}" "$@"
}
user_delete_shares() {
    # user_delete_shares <profile>...: the open links, the kept files and the copies made for the SSH user of all these profiles
    # go, in one look at each folder, under the CA lock. 1: a link or a kept file is left.
    local name entry home serial rc=0
    local -A gone=()
    for name in "$@"; do gone[$name]=1; done
    if [[ -d $LINK_DIR ]]; then links_locked drop_links_among "$@" || rc=1; fi
    for name in "$@"; do
        if [[ -e $OUT_DIR/$name.ovpn || -e $OUT_DIR/$name.share ]]; then kept_file_drop "$name" 'its user is deleted' || rc=1; fi
    done
    while IFS= read -r entry; do
        home_copy_read "$entry" || continue
        if [[ -n $HC_NAME && -n ${gone[$HC_NAME]:-} ]]; then home_copy_drop "$entry" 'its user is deleted' "$HC_SERIAL" || warn "A copy for the SSH user could not be deleted: $HC_PATH"; fi
    done < <(home_copy_entries)
    # A copy without a record, as one of an older version, goes when it holds the certificate, as after a revocation.
    if home=$(ssh_user_home); then
        for name in "$@"; do
            [[ -e $home/$name.ovpn ]] && serial=$(client_index_serial "$name") && [[ -n $serial ]] || continue
            home_copy_revoked "$name" "$(darban_norm_serial "$serial")" || warn "A copy for the SSH user could not be deleted: $home/$name.ovpn"
        done
    fi
    home_copy_report
    return "$rc"
}
user_delete_sessions() {
    # user_delete_sessions <n> <profile>...: ends the open sessions of these profiles, of which the first n were blocked only
    # now. OpenVPN is asked once who is connected, so a user with hundreds of profiles does not take as many questions. When it
    # cannot say, one question tells why, and each of the first n may still have a session. Records: open_session <name> for
    # each that only a restart of OpenVPN would end.
    local n=$1 rows name rc
    shift
    if (( $# == 0 )); then return 0; fi
    if rows=$(engine_sessions 2>/dev/null); then
        while IFS= read -r name; do
            [[ -n $name ]] || continue
            rc=0
            act_session_end "$name" || rc=$?
            if (( rc == ACT_PARTIAL )); then record open_session "$name"; fi
        done < <(limits_connected gone "$(printf 'gone\t%s\n' "$@")" "$rows")
        return 0
    fi
    if (( n == 0 )); then return 0; fi
    rc=0
    act_session_end "$1" || rc=$?
    if (( rc == ACT_PARTIAL )); then
        for name in "${@:1:n}"; do record open_session "$name"; done
    fi
}
act_user_delete() {
    # act_user_delete <user> [--caller CALLER] [--if-version N]: deletes the user for good, under the CA lock. Everything that
    # may refuse is asked first, for every profile, the revoked and the removed ones too: a certificate that may still connect
    # and cannot be revoked here stops it before anything is changed. Then every valid certificate is revoked and one CRL is
    # published, the sessions, links and files go, and the record of the user goes last, once the CA says that none of the
    # certificates can connect (darban-core users delete). Whatever stops it after the first revocation, the user stays listed,
    # and the same command finishes it. Records: revoked <name> <serial>, user <ID> deleted, open_session <name> as
    # act_client_revoke, partial crl|links|profile <ID> <detail>, and partial user <ID> <detail> whenever the user is still
    # listed after something was revoked; why <word>:<profile> when a certificate stands in the way.
    # ACT_NOT_FOUND, ACT_CONFLICT (--if-version): as users_refusal_rc; ACT_UNAVAILABLE: a certificate stands in the way;
    # 1: nothing was changed; ACT_PARTIAL: not all of it was done.
    local user=$1 out said kind a b c uname='' rc=0 left=0 publish=0 pending name used count obstacle=''
    local -a profiles=() revoke=() pairs=() caller=() ended=() cut=()
    local -A serials=() waits=()
    shift
    if [[ ${1:-} == --caller ]]; then caller=("$1" "$2"); fi
    [[ -n $SERVER_SERIAL ]] || { fail "The server's certificate cannot be read, so nothing can be revoked. Nothing was changed."; return 1; }
    ca_lock || return 1
    if ! out=$(user_delete_ask delete-check "$user" "$@" 2>&1); then
        users_say_refusal "$out"
        if [[ $out == 'ERROR: damaged: '* ]]; then info 'A user whose record cannot be read cannot be deleted: nobody can tell which certificates are theirs. sudo darban status says what to do.'; fi
        return "$(users_refusal_rc "$out")"
    fi
    while IFS=$'\t' read -r kind a b c; do
        case $kind in
            user) uname=$b ;;
            profile) profiles+=("$a") ;;
            revoke) revoke+=("$a") ;;
            blocked)
                case $b in
                    lost) warn "The profile $(safe_text "$c") ($a) stands in the way: the CA does not have its certificate, so it cannot be revoked, and it may still connect." ;;
                    other_ca) warn "The profile $(safe_text "$c") ($a) stands in the way: its certificate is of another CA that server.conf trusts, so it may still connect, and only that CA can revoke it." ;;
                    *) warn "The profile $(safe_text "$c") ($a) stands in the way: this tool cannot revoke a certificate of that name." ;;
                esac
                obstacle=${obstacle:-$b:$a} ;;
        esac
    done <<<"$out"
    if [[ -n $obstacle ]]; then
        warn 'The user was not deleted, and nothing was changed. The user can be suspended, and the profile removed.'
        record why "$obstacle"
        return "$ACT_UNAVAILABLE"
    fi
    if (( ${#profiles[@]} )); then
        revoke_crl_ready || return 1
        pending=$(revocation_pending_names) || { fail 'Could not read the CA index. Nothing was changed.'; return 1; }
        while IFS= read -r name; do if [[ -n $name ]]; then waits[$name]=1; fi; done <<<"$pending"
        for name in "${profiles[@]}"; do if [[ -n ${waits[$name]:-} ]]; then publish=1; fi; done
        if ! darban_verify_crl "$DARBAN_CRL" >/dev/null 2>&1; then publish=1; fi
        for name in "${revoke[@]}"; do
            { revoke_client_ready "$name" && revoke_serials "$name" && revoke_issuer_ok "$name"; } || { warn 'The user was not deleted, and nothing was changed.'; return 1; }
            serials[$name]=$REVOKE_SERIAL
            pairs+=("$name" "$REVOKE_SERIAL")
        done
    fi
    # From here on a signal waits: what is begun is finished, or said.
    critical_begin
    REVOKED_NOW=() REVOKE_UNPUBLISHED=0
    if (( ${#pairs[@]} || publish )); then engine_revoke_all "$publish" "${pairs[@]}" || rc=$?; fi
    if (( rc != 0 && rc != ACT_PARTIAL )); then
        critical_end
        warn 'The user was not deleted, and nothing was changed.'
        return 1
    fi
    for name in "${REVOKED_NOW[@]}"; do
        record revoked "$name" "$(darban_norm_serial "${serials[$name]}")"
        unset "serials[$name]"
    done
    # What is left in serials is not revoked: it keeps its links and its session until the next try.
    for name in "${profiles[@]}"; do if [[ -z ${serials[$name]:-} ]]; then ended+=("$name"); fi; done
    if (( REVOKE_UNPUBLISHED )); then
        record partial crl "$user" 'certificates of the user are revoked in the CA, but the CRL was not published, so OpenVPN can still accept them: run the same command again, or: sudo darban repair-crl'
        left=1
    fi
    if (( ${#serials[@]} )); then
        for name in "${!serials[@]}"; do record partial profile "$name" 'it is not revoked yet: run the same command again'; done
        left=1
    fi
    if ! user_delete_shares "${ended[@]}"; then
        record partial links "$user" 'some links or files of the user could not be deleted: run the same command again'
        left=1
    fi
    # Blocked now: what was revoked now, and what was revoked before and waited for its CRL.
    for name in "${ended[@]}"; do
        if [[ -n ${waits[$name]:-} || " ${REVOKED_NOW[*]} " == *" $name "* ]]; then cut+=("$name"); fi
    done
    if (( ! REVOKE_UNPUBLISHED )); then user_delete_sessions "${#cut[@]}" "${cut[@]}" "${ended[@]}"; fi
    if (( ! left )) && { darban_failpoint user_delete || ! out=$(user_delete_ask delete "$user" "${caller[@]}" 2>&1); }; then
        # A user who is gone all the same is deleted: only what follows the removal of the record failed.
        said=$out
        out=$(users_core get --id "$user" 2>&1) || true
        if [[ $out == 'REFUSED: not_found'* ]]; then
            out=$'deleted\t'"$user"$'\t-\t'"${#profiles[@]}"$'\t'"$uname"
        else
            left=1
            if [[ $said == REFUSED:* || $said == ERROR:* ]]; then users_say_refusal "$said"; fi
        fi
    fi
    if (( left )); then
        audit "user not deleted yet, ${#REVOKED_NOW[@]} certificate(s) revoked now: $user"
        critical_end
        ca_unlock
        if (( ${#profiles[@]} == 0 )); then fail 'The user was not deleted, and nothing was changed.'; return 1; fi
        record partial user "$user" 'the user is still listed: run the same command again'
        return "$ACT_PARTIAL"
    fi
    IFS=$'\t' read -r _ _ used count uname <<<"$out"
    if [[ $used == - ]]; then used='not known'; else used="$used bytes"; fi
    audit "user deleted: $user ($uname), $count profile(s), used in this period: $used"
    record user "$user" deleted
    # What the users say of who is refused no longer has them; when it cannot be written now, the five-minute check does it.
    denied_sync || true
    users_ended_note
    # The backup made with the CRL still has the user.
    backup_auto "user deleted: $user"
    critical_end
    ca_unlock
}
act_profile_unlisted_remove() {
    # act_profile_unlisted_remove <user> <profile>: removes an active profile the CA's database does not have, which so
    # cannot be revoked, under the CA lock. Another CA's cannot connect. Any other may be a certificate of this CA that the
    # database lost, as in a restore of an older backup: once it is removed, the list of the refused connections holds it
    # (darban-core users denied), and its session and links end. So it is not removed while nothing would refuse it.
    # Records: member <user> <profile> removed, open_session <profile>, and partial connect|links <profile> <detail>.
    # ACT_CONFLICT: the CA has it after all; ACT_UNAVAILABLE: the connection events are off; ACT_PARTIAL: it is removed, and a
    # step after that was not done; 1: nothing was changed.
    local user=$1 profile=$2 state left=0 rc=0
    ca_lock || return 1
    state=$(profile_ca_state "$user" "$profile") || { fail 'The CA database or the user could not be read. Nothing was changed.'; return 1; }
    case $state in
        foreign) ;;
        unsure)
            if ! engine_deny_ready; then
                warn 'Not removed: the CA does not have this certificate, so it cannot be revoked, and the connection events are off, so OpenVPN would not refuse it. sudo darban status says how to turn them on.'
                return "$ACT_UNAVAILABLE"
            fi ;;
        *) warn 'Not removed: the CA has this certificate now. Try again.'; return "$ACT_CONFLICT" ;;
    esac
    act_users_change profile-remove --id "$user" --profile "$profile" || return
    audit "profile removed that the CA does not have: $profile of user $user"
    if ! denied_sync; then
        record partial connect "$profile" 'it is removed, but the list OpenVPN refuses by was not written: the five-minute check writes it'
        left=1
    fi
    if ! remove_links_for "$profile"; then
        record partial links "$profile" 'it is removed, but some of its links are still open: the five-minute check ends them'
        left=1
    fi
    if [[ -e $OUT_DIR/$profile.ovpn ]]; then kept_file_drop "$profile" 'its profile was removed' || true; fi
    if [[ $state == unsure ]]; then
        act_session_end "$profile" || rc=$?
        if (( rc == ACT_PARTIAL )); then record open_session "$profile"; fi
    fi
    ca_unlock
    if (( left )); then return "$ACT_PARTIAL"; fi
    return 0
}
act_profile_write() {
    # act_profile_write <name> [what the audit log says] [auto|udp|tcp] [copy]: builds the profile of a valid client
    # again, under the CA lock, as a new share, with all the endpoints of the server or those of one protocol. With
    # copy, the copy for the SSH user is made under the same lock, and the record names the file to download. Record:
    # profile <name> <path>. 1: it was not written; ACT_INVALID: its user may not have it now (H4).
    local file=$OUT_DIR/$1.ovpn
    ca_lock || return 1
    profile_servable "$1" || return "$ACT_INVALID"
    write_profile "$1" yes "${3:-auto}" || return 1
    if [[ ${4:-} == copy ]]; then
        prepare_download_copy "$file"
        if [[ -n $DOWNLOAD_FILE ]]; then file=$DOWNLOAD_FILE; fi
    fi
    ca_unlock
    record profile "$1" "$file"
    if [[ -n ${2:-} ]]; then audit "$2: $1"; fi
}
act_profile_file() {
    # act_profile_file <name> [auto|udp|tcp]: the whole profile of a client for the machine interface, under the CA lock.
    # It is no share: no link, no record, $OUT_DIR/<name>.ovpn is left as it is, and no file with the key stays (the
    # temporary ones are registered for removal). Record: profile_file <name> <the profile in base64>. ACT_INVALID: its
    # user may not have it now (H4). The content goes nowhere else: no message, log or argument holds it.
    local name=$1 endpoints='' ciphers='' tmp content
    ca_lock || return 1
    profile_servable "$name" || return "$ACT_INVALID"
    profile_inputs "$name" "${2:-auto}" endpoints ciphers || return 1
    engine_profile_check "$name" "$endpoints" "$ciphers" '' || return 1
    tmp=$(mktemp "$OUT_DIR/.profile.XXXXXXXX") || return 1
    darban_tmp_register "$tmp"
    if ! profile_text "$tmp" "$name" "$endpoints" "$ciphers" '' || ! content=$(base64 -w0 <"$tmp"); then
        rm -f -- "$tmp"; warn 'Could not assemble profile.'; return 1
    fi
    rm -f -- "$tmp"
    ca_unlock
    record profile_file "$name" "$content" || return 1
    audit "profile downloaded through the machine interface: $name"
}
profile_client_name() {
    # profile_client_name <user's name> <profile name>: the name of the client a profile is, as menus 4, 5 and 6 show it:
    # the user's and the profile's, 64 characters at most.
    local uname=$1 name=$2 keep client
    keep=$((63 - ${#name}))
    if (( keep > 0 )); then client="${uname:0:keep}" client="${client%"${client##*[![:space:]]}"} $name"; else client=$name; fi
    printf '%s\n' "$client"
}
act_profile_add() {
    # act_profile_add <user> [profile name]: one more profile for a user, a new certificate, under the CA lock. The user,
    # its name and its state, the profile's name and the client's name are all read here, under the lock, and checked
    # before anything is issued; then it is act_client_create. Sets CREATED_ID. Records as act_client_create's.
    # ACT_NOT_FOUND: no such user; ACT_INVALID: a name no profile can have, or a user that is not active; ACT_LIMIT: the
    # service PROFILE_CALLER has as many active users as it may, and this one would be one more; ACT_CONFLICT: a client has
    # that name; and what act_client_create returns.
    local user=$1 pname=${2:-} out kind id state name uname='' ustate='' client rows valid in_use used reused=0
    ca_lock || return 1
    profile_preconditions || return 1
    if ! out=$(users_core get --id "$user" 2>&1); then
        users_say_refusal "$out"
        case $out in 'REFUSED: not_found'*) return "$ACT_NOT_FOUND" ;; REFUSED:*) return "$ACT_INVALID" ;; esac
        return 1
    fi
    while IFS=$'\t' read -r kind id state _ _ _ _ _ _ _ name; do
        if [[ $kind == user ]]; then uname=$name ustate=$state; fi
    done <<<"$out"
    if [[ $ustate != active ]]; then
        warn "The user $(safe_text "$uname") is not active, so no profile was added."
        return "$ACT_INVALID"
    fi
    out=$(users_core profile-name --id "$user" --name "$pname" ${PROFILE_CALLER:+--caller "$PROFILE_CALLER"} 2>&1) || {
        users_say_refusal "$out"
        return "$(users_refusal_rc "$out")"
    }
    pname=${out#name$'\t'}
    client=$(profile_client_name "$uname" "$pname")
    rows=$(client_name_check "$client") || rows=''
    read -r _ valid in_use used _ <<<"${rows%%$'\n'*}"
    if [[ ${valid:-} != valid || ${in_use:-} == in-use ]]; then
        warn "A client is already called \"$(safe_text "$client")\", or it cannot be a client's name. Choose another name for the profile."
        return "$ACT_CONFLICT"
    fi
    if [[ ${used:-} == used ]]; then reused=1; fi
    act_client_create "$client" "$reused" "$user" "$pname"
}
act_file_delete() {
    # act_file_delete <name>: the profile kept on the server for <name>, and the copy made for the SSH user, under the
    # CA lock. Record: deleted <name> <path>.
    local name=$1 path=$OUT_DIR/$1.ovpn share=''
    ca_lock || return 1
    # Read again under the lock: the share may have changed while the question was open.
    if share_record_read "$path"; then share=$SR_ID; fi
    rm -f -- "$path" "$OUT_DIR/$name.share"
    record deleted "$name" "$path"
    audit "profile deleted from server: $path"
    ok "Deleted: $path"
    home_copy_end_share "$share" 'deleted in Links and files' || true
    home_copy_report
    expire_schedule || true
}
act_files_sweep() {
    # act_files_sweep: a file made before this version gets its record, and one whose time is up goes, as the
    # five-minute check would do. Nothing is said when the CA lock is held elsewhere.
    if ca_lock; then sweep_files 2>/dev/null || true; expire_schedule 2>/dev/null || true; ca_unlock; fi
}
act_shares_list() {
    # act_shares_list <now>: the links still open, and the profile files kept on the server, as records:
    #   link <name> <meta file> <expires> <downloads or ->, in the order of their files
    #   file <name> <path> <expires or -> <read|unread or ->, by name, the time and the read state from its record
    # A link whose time is up at <now> is removed here, under the CA lock, and not listed.
    local now=$1 meta name expires downloads cn serial path label SR_LISTED=0
    local -A SR_LIST=()
    share_records_load || true
    if [[ -d $LINK_DIR ]]; then
        for meta in "$LINK_DIR"/*.meta; do
            [[ -f $meta && ! -L $meta ]] || continue
            expires=$(awk -F= '$1=="expires" {print $2}' "$meta")
            if [[ ! $expires =~ ^[0-9]+$ ]] || (( expires <= now )); then
                if ca_lock; then links_locked link_drop "$meta" || true; ca_unlock; fi
                continue
            fi
            name=$(awk -F= '$1=="name" {print $2}' "$meta")
            downloads=$(awk -F= '$1=="downloads" {print $2}' "$meta")
            record link "$name" "$meta" "$expires" "$downloads"
        done
    fi
    while IFS=$'\t' read -r cn _ _ serial; do
        if is_server_serial "$serial"; then continue; fi
        path=$(profile_path "$cn") || continue
        if share_record_read "$path"; then
            label=$(kept_read_label "$cn")
            case $label in 'file read') label='read' ;; 'not read yet') label='unread' ;; *) label='' ;; esac
            record file "$cn" "$path" "$SR_EXPIRES" "$label"
        else
            record file "$cn" "$path" '' ''
        fi
    done < <(client_effective_rows)
}
act_link_cancel() {
    # act_link_cancel <meta file> <name>: ends the open link of <name>. Record: cancelled <name>. ACT_NOT_FOUND: it
    # had already ended, at its time or at its client's first connection.
    local meta=$1 name=$2
    # The CA lock first, then the lock of the link files, which a download holds while it claims the link: in
    # that order everywhere, so the cancel waits for a download in progress and never meets half of it.
    ca_lock || return 1
    # Checked again under the lock: the link may have ended meanwhile, at its client's first connection.
    if [[ ! -e $meta ]]; then ca_unlock; info "The link for \"$(safe_text "$name")\" has already ended."; return "$ACT_NOT_FOUND"; fi
    links_locked link_drop "$meta" || return 1
    ca_unlock
    record cancelled "$name"
    audit "temporary link cancelled: $name"
    ok "Link for \"$(safe_text "$name")\" cancelled."
}
act_sessions() {
    # act_sessions: the clients connected now, as the server counts them: session <name> <address> <connected since>
    # <since as epoch> <bytes received> <bytes sent> <udp|tcp>. ACT_UNAVAILABLE: this server cannot say; 1: it did
    # not answer.
    local rows name address since epoch received sent transport
    engine_sessions_available || return "$ACT_UNAVAILABLE"
    rows=$(engine_sessions) || return 1
    [[ -n $rows ]] || return 0
    while IFS=$'\t' read -r name address since epoch received sent transport; do
        record session "$name" "$address" "$since" "$epoch" "$received" "$sent" "$transport"
    done < <(cut -f 1-7 <<<"$rows")
}
