#!/usr/bin/env bash
# How long the everyday commands take on a server with many clients, for a disposable Ubuntu 24.04 or 26.04
# machine ONLY, such as a CI runner: it runs the real setup, then fills the real CA with fake clients. Run as root;
# it refuses without --i-know. It measures, and changes nothing in the tool: later changes are judged by its numbers.
#   scale-ci.sh --i-know <valid clients> <part> [folder for the results]
# The CA index then holds 10,000 rows: the server, the valid clients, and revoked clients for the rest, as a
# server that has revoked many clients keeps them in its index for the CRL. The times go to the CI summary, and
# as tab-separated lines to scale.tsv in the results folder. The measurements come in three parts, every one after
# the same setup and data:
#   commands  darban list and darban status
#   menu      opening the menu, and creating one client
#   crl       gen-crl and publishing the CRL, the connection events, and the client-connect script
# The part "all" does the setup and the data once and runs the three in this order, on the same server: commands
# (the list must count exactly the valid clients, and the menu adds one), crl (it changes no row of the index, the
# files it leaves are the same ones the setup made), and menu last (it creates clients and revokes some, so no other part sees them).
# Each part keeps its own summary table, rows and comparison. After the parts, a backup of the whole server is made
# and checked as a restore checks it, in the table of the last part.
set -Eeuo pipefail
# shellcheck source=tests/lib-ids.sh
. "$(dirname "${BASH_SOURCE[0]}")/lib-ids.sh"
[[ ${1:-} == --i-know && ${2:-} =~ ^[0-9]+$ && -n ${3:-} ]] || { echo 'This reconfigures the machine. Use only on a disposable one: scale-ci.sh --i-know <valid clients> commands|menu|crl|all [results folder]' >&2; exit 2; }
CLIENTS=$2
PART=$3
[[ $PART == commands || $PART == menu || $PART == crl || $PART == all ]] || { echo "No such part: $PART. The parts are commands, menu, crl and all." >&2; exit 2; }
# The parts to run, in the order they are shown; CUR is the one whose numbers are being recorded.
if [[ $PART == all ]]; then PARTS=(commands menu crl); else PARTS=("$PART"); fi
declare -A ROWS_BY=() NOTE_BY=() CMP_BY=() CMPNOTE_BY=() FAILED_BY=()
CUR=${PARTS[0]}
ALL_FAILED=''
WATCH_OVER=0
want() { [[ $PART == all || $PART == "$1" ]]; }
[[ $EUID == 0 ]] || { echo 'Run as root.' >&2; exit 2; }
ROWS=10000
# A server's VPN network is a /24: at most 253 clients are connected at once, so a restart brings back 253.
CONNECTED=253
(( CLIENTS >= CONNECTED && CLIENTS < ROWS )) || { echo "From $CONNECTED to $((ROWS - 2)) valid clients." >&2; exit 2; }
cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.."
RESULTS=${4:-$(mktemp -d)}
mkdir -p "$RESULTS"
WORK=$(mktemp -d)
# What OpenVPN's user reads, the list of fake connections, in a folder of its own: it cannot enter $WORK.
SHARED=$(mktemp -d)
chmod 755 "$SHARED"
PKI=/root/pki
EASYRSA=/usr/share/easy-rsa/easyrsa
UNIT=openvpn-server@server.service
EVENT_SCRIPT=/usr/local/libexec/darban-ovpn-event
EVENTS=/run/darban-events
LEDGER=/var/lib/darban/clients
EVENTLOG=/var/lib/darban/events/events.jsonl
CORE=/usr/local/lib/darban/darban-core
CRL=/etc/openvpn/server/crl.pem
# One command that takes longer than this is stopped, and its time is given as more than this.
LIMIT=1200
TSV=$RESULTS/scale.tsv
. /etc/os-release
printf 'key\twhat\tseconds\truns\n' >"$TSV"
NOTES=''

summary() {
    # One table per part: whatever was measured, also when a later step failed.
    local text='' p
    for p in "${PARTS[@]}"; do
        text+=$(printf '### Scale: Ubuntu %s, %s valid clients, %s\n\n%s\n\n| Measured | Seconds | Runs |\n|---|---:|---:|\n%s\n' \
            "$VERSION_ID" "$CLIENTS" "$p" "Part: $p. ${NOTES:-No data was made.}${NOTE_BY[$p]:-}" "${ROWS_BY[$p]:-| nothing measured | | |}")
        text+=$(printf '\n\n#### Against the base commit, in this job: %s\n\n%s\n\n| Compared | Base (s, best) | This change (s, best) | New/base | Runs each | Result |\n|---|---:|---:|---:|---:|---|\n%s\n' \
            "$p" "${CMPNOTE_BY[$p]:-${CMP_NOTE:-Nothing compared.}}" "${CMP_BY[$p]:-| nothing compared | | | | | |}")
        if [[ -n ${FAILED_BY[$p]:-} ]]; then text+=$(printf '\n\n**More than 10%% slower than the base: %s.**\n' "${FAILED_BY[$p]}"); fi
        text+=$'\n\n'
    done
    printf '%s\n' "$text"
    if [[ -n ${GITHUB_STEP_SUMMARY:-} ]]; then printf '%s\n\n' "$text" >>"$GITHUB_STEP_SUMMARY"; fi
}
dump() {
    journalctl -u "$UNIT" -n 30 --no-pager || true
    journalctl -u 'darban-events*' -n 30 --no-pager || true
    tail -n 40 /var/log/darban-setup.log 2>/dev/null || true
}
trap 'echo "FAILED at line $LINENO"; dump' ERR
trap 'summary; rm -rf -- "$WORK" "$SHARED"' EXIT

now_us() { printf '%s\n' "${EPOCHREALTIME//[!0-9]/}"; }
seconds() { printf '%d.%03d' $(( $1 / 1000000 )) $(( $1 / 1000 % 1000 )); }
median() { printf '%s\n' "$@" | sort -n | awk '{v[NR]=$1} END {print v[int((NR + 1) / 2)]}'; }
record() {
    # record <key> <what> <microseconds or text> <runs>
    local shown=$3
    if [[ $3 =~ ^[0-9]+$ ]]; then shown=$(seconds "$3"); fi
    printf '%s\t%s\t%s\t%s\n' "$1" "$2" "$shown" "$4" >>"$TSV"
    ROWS_BY[$CUR]+="| $2 | $shown | $4 |"$'\n'
    echo "TIME: $2: $shown s ($4 runs)"
}
measure() {
    # measure <key> <what> <most runs> <shell command>: the median of up to <most runs> runs. One that takes 20
    # seconds or more is not run again: it already shows what it costs. A command that fails stops the whole test.
    local key=$1 what=$2 most=$3 command=$4 run start took rc
    local -a runs=()
    for (( run = 1; run <= most; run++ )); do
        rc=0
        start=$(now_us)
        timeout "$LIMIT" bash -c "$command" >"$WORK/$key.$run.log" 2>&1 </dev/null || rc=$?
        took=$(( $(now_us) - start ))
        if (( rc == 124 )); then record "$key" "$what" "over $LIMIT" "$run"; return 0; fi
        if (( rc != 0 )); then echo "FAIL: $what exited with status $rc:"; tail -n 40 "$WORK/$key.$run.log"; return 1; fi
        runs+=("$took")
        (( took < 20000000 )) || break
    done
    record "$key" "$what" "$(median "${runs[@]}")" "${#runs[@]}"
}
profile() {
    # profile <key> <what> <trace file>: where the time of one traced run went, from its bash -x lines with
    # timestamps. Each line is charged the time until the next one, so a command that runs a program is charged
    # that program. Printed, and kept in the results folder; a trace that cannot be read fails nothing.
    local out=$RESULTS/$1.profile
    awk '
        match($0, /^\++ [0-9]+\.[0-9]+ [^ ]+ /) {
            head = substr($0, 1, RLENGTH); rest = substr($0, RLENGTH + 1); split(head, f, " ")
            t = f[2] + 0
            if (n++) { d = t - pt; byfn[pfn] += d; key = pfn " " pword; bycmd[key] += d; calls[key]++; if (d > top[pline]) top[pline] = d }
            else first = t
            pt = t; pfn = f[3]; split(rest, w, " "); pword = w[1]; pline = pfn " " substr(rest, 1, 110)
        }
        END {
            printf "traced lines %d, %.3f s from the first to the last\n", n, pt - first
            print "-- by function (time of its own lines)"
            for (k in byfn) if (byfn[k] >= 0.002) printf "%8.3f  %s\n", byfn[k], k | "sort -rn | head -n 25"
            close("sort -rn | head -n 25")
            print "-- by function and command (calls)"
            for (k in bycmd) if (bycmd[k] >= 0.002) printf "%8.3f  %6d  %s\n", bycmd[k], calls[k], k | "sort -rn | head -n 30"
            close("sort -rn | head -n 30")
            print "-- slowest single lines"
            for (k in top) if (top[k] >= 0.005) printf "%8.3f  %s\n", top[k], k | "sort -rn | head -n 20"
        }' "$3" >"$out" 2>&1 || true
    echo "PROFILE: $2"
    cat "$out"
}
queue_empty() {
    local entry
    for entry in "$EVENTS"/new/* "$EVENTS"/work/*; do [[ -e $entry ]] && return 1; done
    return 0
}
wait_queue_empty() {
    # wait_queue_empty <seconds>
    local end=$(( SECONDS + $1 ))
    until queue_empty; do
        (( SECONDS < end )) || { echo "FAIL: the event queue was not empty after $1 seconds."; ls -la "$EVENTS/new" "$EVENTS/work"; return 1; }
        sleep 0.05
    done
}
write_events() {
    # write_events <first client number>: one connection of each of $CONNECTED clients, written by the real
    # script as OpenVPN's user, as OpenVPN runs it when each client connects.
    runuser -u darban-openvpn -- env -i PATH=/usr/bin:/bin SCRIPT="$EVENT_SCRIPT" LIST="$SHARED/connections" FIRST="$1" COUNT="$CONNECTED" bash -c '
        file=$(mktemp)
        n=0
        while read -r name serial; do
            n=$(( n + 1 ))
            (( n >= FIRST )) || continue
            (( n < FIRST + COUNT )) || break
            script_type=client-connect common_name=$name trusted_ip=198.51.100.$(( n % 250 + 1 )) \
                tls_serial_hex_0=$serial IV_VER=2.6.12 IV_PLAT=linux "$SCRIPT" "$file"
        done <"$LIST"
        rm -f -- "$file"'
}
ledger_after() {
    # ledger_after <microseconds> <first client number>: every client of write_events has a connection recorded
    # at or after that moment.
    local name serial value n=0 missing=0
    while read -r name serial; do
        n=$(( n + 1 ))
        (( n >= $2 )) || continue
        (( n < $2 + CONNECTED )) || break
        value=$(awk -F= '$1=="last_connect" {print $2}' "$LEDGER/$name" 2>/dev/null) || value=''
        if [[ ! $value =~ ^[0-9]{16}$ ]] || (( 10#$value < $1 )); then missing=$(( missing + 1 )); fi
    done <"$SHARED/connections"
    (( missing == 0 )) || { echo "FAIL: $missing of $CONNECTED connections did not reach the client records."; return 1; }
}
menu_open() {
    # The menu in a real terminal: from starting darban until it asks "Choose [0-9]", then 0 to leave.
    local took
    took=$(SCREEN_LOG=$WORK/menu.screen python3 tests/time-to-text.py "$LIMIT" 'Choose [0-9]' '0\r' -- darban) || return 1
    printf '%s\n' "$took" >"$WORK/menu.seconds"
}

# ---------- the same commands with the manager of the base commit, in this job ----------
# Runners differ by up to about 40% between jobs, so a change is judged against its base on this runner, with this
# data: BASE_TREE holds bin/ and lib/ of the base commit (CI puts them there for a pull request). Its manager is
# staged beside the installed one, sourcing its own libraries and modules from $BASE_DIR; both use the same server,
# CA and settings. Each comparison runs the base and this change in turn, base first, and compares the best run of
# each. Only a change more than 10% slower than its base fails the job.
# Chance alone puts about 1 in 25 comparisons of creating a client over that limit after 3 runs each, since every run
# makes a key pair. So a comparison over the limit is not judged yet: it goes on in the same order, up to 12 runs
# each, and the best of all the runs decides. It stops early only at 5% or less, not at the first pass: a change that
# is really 10% to 15% slower dips under the limit by chance now and then, and must not pass for that alone.
BASE_DIR=$WORK/base
COMPARE_TSV=$RESULTS/compare.tsv
COMPARE=0
printf 'key\twhat\tbase seconds\tnew seconds\tnew/base\truns each\tresult\n' >"$COMPARE_TSV"
stage_base() {
    local module
    [[ -n ${BASE_TREE:-} && -f $BASE_TREE/bin/darban && -f $BASE_TREE/lib/common.sh ]] || return 1
    mkdir -p "$BASE_DIR/lib/modules"
    cp -- "$BASE_TREE/lib/common.sh" "$BASE_TREE/lib/ui.sh" "$BASE_DIR/lib/"
    if [[ -d $BASE_TREE/lib/darban ]]; then
        while IFS= read -r module; do
            mkdir -p "$BASE_DIR/lib/modules/$(dirname -- "$module")"
            cp -- "$BASE_TREE/lib/darban/$module" "$BASE_DIR/lib/modules/$module"
        done < <(cd "$BASE_TREE/lib/darban" && find . -name '*.sh' -printf '%P\n')
    fi
    sed "s#^source /usr/local/lib/darban/#source $BASE_DIR/lib/#" "$BASE_TREE/bin/darban" >"$BASE_DIR/darban"
    # Every file the base manager sources is there, so no comparison runs a manager that is missing a part.
    while read -r _ module; do
        [[ -f $module ]] || { echo "FAIL: the base manager sources $module, which is not staged."; return 2; }
    done < <(grep '^source ' "$BASE_DIR/darban")
}
ratio() {
    # ratio <new> <base>: new/base with three decimals.
    local permille=$(( ($1 * 1000 + $2 / 2) / $2 ))
    printf '%d.%03d' $(( permille / 1000 )) $(( permille % 1000 ))
}
compare() {
    # compare <key> <what> <prepare function or ''> <command of this change> <command of the base>: base, new, base,
    # new... up to 3 runs each, 2 when a run takes 20 seconds or more, 1 when it takes a minute. Over the limit after 3 runs each, up to 12 each;
    # a run of 20 seconds or more ends that too. @RUN@ in a command becomes the name of the run, such as base1, for a
    # name that must differ between runs.
    local key=$1 what=$2 prepare=$3 run side command start took rc most=3 best_new best_base shown result first=''
    local -a new_runs=() base_runs=()
    (( COMPARE )) || return 0
    for (( run = 1; run <= most; run++ )); do
        for side in base new; do
            if [[ -n $prepare ]]; then "$prepare" || { echo "FAIL: getting ready for $what ($side) failed."; return 1; }; fi
            if [[ $side == base ]]; then command=$5; else command=$4; fi
            command=${command//@RUN@/$side$run}
            rc=0
            start=$(now_us)
            timeout "$LIMIT" bash -c "$command" >"$WORK/compare-$key.$side.$run.log" 2>&1 </dev/null || rc=$?
            took=$(( $(now_us) - start ))
            if (( rc != 0 )); then
                echo "FAIL: $what ($side) exited with status $rc:"; tail -n 40 "$WORK/compare-$key.$side.$run.log"
                return 1
            fi
            if [[ $side == base ]]; then base_runs+=("$took"); else new_runs+=("$took"); fi
            if (( took >= 60000000 )); then most=1; elif (( took >= 20000000 && most > 2 )); then most=2; fi
        done
        best_base=$(printf '%s\n' "${base_runs[@]}" | sort -n | head -n 1)
        best_new=$(printf '%s\n' "${new_runs[@]}" | sort -n | head -n 1)
        shown=$(ratio "$best_new" "$best_base")
        if (( run == 3 && most == 3 && best_new * 100 > best_base * 110 )); then
            first=$shown
            most=12
            echo "COMPARE: $what: new/base $first after 3 runs each is over the limit: more runs, up to $most each."
        elif (( run > 3 && best_new * 100 <= best_base * 105 )); then
            break
        fi
    done
    result=pass
    if (( best_new * 100 > best_base * 110 )); then
        result='FAIL: more than 10% slower'
        FAILED_BY[$CUR]+="${FAILED_BY[$CUR]:+, }$what"
        ALL_FAILED+="${ALL_FAILED:+, }$what"
    fi
    if [[ -n $first ]]; then result+=" (needed more runs: $first after 3 each)"; fi
    printf '%s\t%s\t%s\t%s\t%s\t%s\t%s\n' "$key" "$what" "$(seconds "$best_base")" "$(seconds "$best_new")" "$shown" "${#new_runs[@]}" "$result" >>"$COMPARE_TSV"
    CMP_BY[$CUR]+="| $what | $(seconds "$best_base") | $(seconds "$best_new") | $shown | ${#new_runs[@]} | $result |"$'\n'
    echo "COMPARE: $what: base $(seconds "$best_base") s, new $(seconds "$best_new") s, new/base $shown, ${#new_runs[@]} runs each: $result"
    echo "  each run, in ms: base$(printf ' %d' "${base_runs[@]/%???/}"), new$(printf ' %d' "${new_runs[@]/%???/}")"
}
prepare_events() {
    # The worker of each run finds the same work: $CONNECTED events waiting, and nothing left from the run before.
    queue_empty || { echo 'FAIL: the run before left events in the queue.'; return 1; }
    write_events 1
}

# ---------- the real setup ----------
echo "Ubuntu $VERSION_ID, kernel $(uname -r): setup, then the $PART part"
start=$(now_us)
bash setup/server-setup.sh --yes --host 127.0.0.1 --port 1194
bash setup/install.sh
echo "Setup took $(seconds $(( $(now_us) - start ))) s"
darban status >/dev/null
systemctl is-active --quiet darban-events.path
# The update check reaches GitHub at most once an hour, in the background: off, so no number waits on the network.
sed -i '/^UPDATE_CHECK=/d' /etc/darban/config
printf 'UPDATE_CHECK=no\n' >>/etc/darban/config
staged=0
stage_base || staged=$?
case $staged in
    0) COMPARE=1
       CMP_NOTE="Base commit ${BASE_SHA:-unknown}: its manager is staged beside this change's, on this runner, with the same server, CA and data. Each command runs base, new, base, new, up to 3 runs each (2 when a run takes 20 s or more, 1 when it takes a minute), and the best run of each is compared. Over 1.100 after 3 runs each, it goes on up to 12 runs each, or until new/base is 1.050 or less, and the result says so. Only new/base over 1.100 in the end fails the job."
       for CUR in "${PARTS[@]}"; do
           CMPNOTE_BY[$CUR]=$CMP_NOTE
           if [[ $CUR == crl ]]; then CMPNOTE_BY[$CUR]+=" gen-crl and the client-connect script are not the manager (Easy-RSA, bin/darban-ovpn-event), so they are not compared."; fi
       done
       CUR=${PARTS[0]}
       echo "Comparing with the base commit ${BASE_SHA:-unknown}, staged in $BASE_DIR." ;;
    1) CMP_NOTE='No base commit was given (only a pull request has one): nothing compared.' ;;
    *) exit 1 ;;
esac

# ---------- nft_quota, which counting each client's traffic needs ----------
kernel=$(uname -r)
if modprobe nft_quota 2>/dev/null && grep -q '^nft_quota ' /proc/modules; then
    quota_form='a module, loaded'
elif grep -q '/nft_quota\.ko' "/lib/modules/$kernel/modules.builtin" 2>/dev/null; then
    quota_form='built into the kernel'
else
    echo "FAIL: kernel $kernel has no nft_quota."
    exit 1
fi
# The kernel takes a quota only with the module: a named one, one in a rule, and a rule that names one.
nft -f - <<'EOF'
table inet darban_scale_probe {
    quota probe { over 1 mbytes }
    chain probe {
        ip daddr 192.0.2.1 quota over 1 mbytes counter
        ip daddr 192.0.2.2 quota name "probe"
    }
}
EOF
nft list quota inet darban_scale_probe probe | grep 'over 1 mbytes' >/dev/null
nft delete table inet darban_scale_probe
# Each other kernel installed, such as the one the setup adds for the next boot, has it too.
others=''
for dir in /lib/modules/*/; do
    dir=${dir%/}
    other=${dir##*/}
    [[ $other != "$kernel" ]] || continue
    if ! modinfo -k "$other" nft_quota >/dev/null 2>&1 && ! grep -q '/nft_quota\.ko' "$dir/modules.builtin" 2>/dev/null; then
        echo "FAIL: the installed kernel $other has no nft_quota."
        exit 1
    fi
    others+=" $other"
done
quota_note="nft_quota works on kernel $kernel ($quota_form)"
if [[ -n $others ]]; then quota_note+=", and is in the installed kernel$others"; fi
echo "PASS: $quota_note."

# ---------- the fake clients ----------
# Real certificates and keys from the server's own CA, made with openssl directly: Easy-RSA would take many
# minutes for a thousand. Each is what Easy-RSA's build-client-full makes, in the same places, with its row in
# index.txt.
start=$(now_us)
cat >"$WORK/client.ext" <<'EOF'
basicConstraints = CA:FALSE
subjectKeyIdentifier = hash
authorityKeyIdentifier = keyid,issuer:always
extendedKeyUsage = clientAuth
keyUsage = digitalSignature
EOF
: >"$SHARED/connections"
for (( n = 1; n <= CLIENTS; n++ )); do
    printf -v name 'scale-%04d' "$n"
    printf -v serial 'C0%030X' "$n"
    openssl req -new -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -keyout "$PKI/private/$name.key" \
        -out "$PKI/reqs/$name.req" -subj "/CN=$name" 2>/dev/null
    openssl x509 -req -in "$PKI/reqs/$name.req" -CA "$PKI/ca.crt" -CAkey "$PKI/private/ca.key" -set_serial "0x$serial" \
        -days 825 -sha256 -extfile "$WORK/client.ext" -out "$PKI/issued/$name.crt" 2>/dev/null
    chmod 600 "$PKI/private/$name.key"
    end=$(openssl x509 -in "$PKI/issued/$name.crt" -noout -enddate)
    printf 'V\t%s\t\t%s\tunknown\t/CN=%s\n' "$(date -u -d "${end#notAfter=}" +%y%m%d%H%M%SZ)" "$serial" "$name" >>"$PKI/index.txt"
    # OpenVPN gives the serial in lower case, a colon between each two digits.
    colons=$(sed 's/../&:/g; s/:$//' <<<"${serial,,}")
    printf '%s %s\n' "$name" "$colons" >>"$SHARED/connections"
done
chmod 644 "$SHARED/connections"
# Revoked clients fill the index to its 10,000 rows. Their certificates have not expired, so the CRL lists each.
revoked=$(( ROWS - $(wc -l <"$PKI/index.txt") ))
awk -v count="$revoked" -v expires="$(date -u -d '+700 days' +%y%m%d%H%M%SZ)" -v revoked_at="$(date -u -d '-30 days' +%y%m%d%H%M%SZ)" \
    'BEGIN {for (n = 1; n <= count; n++) printf "R\t%s\t%s\tDE%030X\tunknown\t/CN=gone-%05d\n", expires, revoked_at, n, n}' >>"$PKI/index.txt"
[[ $(wc -l <"$PKI/index.txt") == "$ROWS" ]]
echo "Made $CLIENTS valid and $revoked revoked clients in $(seconds $(( $(now_us) - start ))) s."
NOTES="index.txt: $ROWS rows: $CLIENTS valid clients, $revoked revoked, and the server. Kernel $kernel. $quota_note. The update check is off, so no time waits on the network. A time is the median of up to 3 runs; a command that took 20 s or more ran once."

# ---------- the CRL ----------
# The revoked clients are blocked, as on a real server: a CRL that lists them all. The crl part publishes it the
# tool's own way, and times that. The other parts install the same file where the tool publishes it, with the same
# owner and mode, without the minutes its checks take: the diagnostics and the menu then find a CRL that agrees
# with the index.
GEN_CRL="env EASYRSA_PKI=$PKI EASYRSA_BATCH=1 $EASYRSA gen-crl"
PUBLISH_CRL="source /usr/local/lib/darban/common.sh && darban_publish_crl $PKI/crl.pem"
bash -c "$GEN_CRL" >/dev/null 2>&1
temp=$(mktemp "${CRL%/*}/.darban-crl.XXXXXXXX")
install -o root -g root -m 644 "$PKI/crl.pem" "$temp"
mv -f -- "$temp" "$CRL"

# ---------- connection events after a restart ----------
# OpenVPN restarts, and its 253 clients connect again: each connection leaves an event, and the path unit starts
# the worker that applies them. Measured from the first event written until the queue is empty and every client
# record has its connection. Every part does this, so the client records hold real connections; only the crl part
# records its times. The five-minute check also applies the queue, and when it runs beside the path unit's worker,
# one of them can find an event the other just applied and deleted, and set it aside as unreadable: it stays off
# meanwhile, so the numbers are those of the worker alone and bad/ stays empty.
systemctl stop darban-sweep.timer
for attempt in $(seq 1 60); do
    if ! systemctl is-active --quiet darban-sweep.service; then break; fi
    sleep 1
done
systemctl restart "$UNIT"
for attempt in $(seq 1 30); do
    if darban connected >/dev/null 2>&1; then break; fi
    sleep 1
done
darban connected >/dev/null
rm -f -- "$EVENTS"/bad/*
start=$(now_us)
write_events 1
events_written=$(( $(now_us) - start ))
wait_queue_empty 600
events_took=$(( $(now_us) - start ))
ledger_after "$start" 1
[[ -z $(ls -A "$EVENTS/bad") ]] || { cat "$EVENTS"/bad/*.why | sort | uniq -c; echo 'FAIL: connection events were set aside as malformed.'; exit 1; }

if [[ $PART != crl ]]; then systemctl start darban-sweep.timer; fi

# ---------- the list and the diagnostics ----------
if want commands; then
    CUR=commands
    measure list 'darban list' 3 'darban list'
    # The fake clients are what the tool sees: the list counts them, and the diagnostics, which fail on any problem, pass.
    grep "$CLIENTS valid" "$WORK/list.1.log" >/dev/null || { tail -n 5 "$WORK/list.1.log"; echo "FAIL: the list does not show $CLIENTS valid clients."; exit 1; }
    grep "$revoked revoked" "$WORK/list.1.log" >/dev/null || { tail -n 5 "$WORK/list.1.log"; echo "FAIL: the list does not show $revoked revoked clients."; exit 1; }
    # G2's goal: with darban-core, the list of 1000 clients and 10,000 index rows in less than 300 ms. Said in the
    # summary; like every time here, a slow one does not fail the job.
    if (( CLIENTS == 1000 )); then
        took=$(awk -F '\t' '$1 == "list" {print $3}' "$TSV")
        if [[ $took =~ ^[0-9]+\.[0-9]{3}$ ]] && (( 10#${took/./} < 300 )); then goal='met'; else goal='**not met**'; fi
        NOTE_BY[commands]+=" Goal of G2, darban list with 1000 clients in less than 0.300 s: $goal ($took s)."
        echo "GOAL: darban list with 1000 clients in less than 0.300 s: $goal ($took s)"
    fi
    # One more run of the list, traced with timestamps, to show where its time goes.
    start=$(now_us)
    bash -c 'PS4="+ \${EPOCHREALTIME} \${FUNCNAME[0]:-main} "; set -x; . /usr/local/sbin/darban list' >/dev/null 2>"$WORK/list.trace" </dev/null || true
    echo "PROFILE: one traced darban list took $(seconds $(( $(now_us) - start ))) s"
    profile list 'darban list, traced' "$WORK/list.trace"
    measure status 'darban status' 3 'darban status'
    echo "PASS: the list shows $CLIENTS valid and $revoked revoked clients, and the diagnostics pass."
    compare list 'darban list' '' 'darban list' "bash $BASE_DIR/darban list"
    compare status 'darban status' '' 'darban status' "bash $BASE_DIR/darban status"
    # G21: the five-minute check with a volume limit on every user, and the usage of the connected ones to write. The OpenVPN here
    # has no clients, so what it would say of them is counted by the command the check runs, right before it.
    # The users of these clients are made first, as the menu does it when it opens. A revoked client is a user too, without a limit here.
    serial=$(bash -c '. /usr/local/lib/darban/common.sh; darban_server_serial')
    "$CORE" users migrate --dir /var/lib/darban/users --identity /var/lib/darban/identity.json --pki /root/pki --ledger /var/lib/darban/clients \
        --server-serial "$serial" >"$WORK/migrate.log"
    darban sweep >/dev/null
    volumes() {
        # volumes <bytes>: the volume of every user with a working profile, in the store itself.
        python3 - /var/lib/darban/users "$1" <<'EOF'
import glob, json, os, sys
users = 0
for path in glob.glob(sys.argv[1] + "/*.json"):
    if len(os.path.basename(path)) != 37:
        continue
    user = json.load(open(path))
    if all(p["status"] != "active" for p in user["profiles"]):
        continue
    users += 1
    user["volume"] = int(sys.argv[2])
    with open(path, "w") as out:
        json.dump(user, out)
print("users:", users, "volume:", sys.argv[2])
EOF
    }
    volumes 1000000000000000 | tee "$WORK/volumes.log"
    grep "^users: $CLIENTS " "$WORK/volumes.log" >/dev/null || { tail -n 5 "$WORK/migrate.log"; echo "FAIL: the clients are not $CLIENTS users."; exit 1; }
    # The history: 24 hours and 30 days for the profile of each of these users, all full, so that the check below reads and writes files
    # as large as they get. A program asks for it over the socket, as the panel of an owner would.
    python3 - /var/lib/darban/users /var/lib/darban/usage <<'EOF' >"$WORK/history.log"
import glob, json, os, sys, time
now, users, size = int(time.time()), 0, 0
os.makedirs(sys.argv[2], mode=0o700, exist_ok=True)
for path in sorted(glob.glob(sys.argv[1] + "/*.json")):
    if len(os.path.basename(path)) != 37:
        continue
    user = json.load(open(path))
    profiles = [p["id"] for p in user["profiles"] if p["status"] == "active"]
    if not profiles:
        continue
    record = {"format": 1, "user": user["id"], "began": now - 30 * 86400, "limited": True, "hour": now // 3600 - 23, "day": now // 86400 - 29,
              "profiles": [{"id": p, "node": "local", "used": 30 << 35, "hours": [1 << 30] * 24, "days": [1 << 35] * 30} for p in profiles]}
    data = json.dumps(record, separators=(",", ":")) + "\n"
    with open(os.open(os.path.join(sys.argv[2], os.path.basename(path)), os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600), "w") as out:
        out.write(data)
    users, size, last = users + 1, max(size, len(data)), user["id"]
print("users:", users, "bytes of the largest file:", size)
print("user:", last)
EOF
    grep "^users: $CLIENTS " "$WORK/history.log" >/dev/null || { cat "$WORK/history.log"; echo "FAIL: the history is not of $CLIENTS users."; exit 1; }
    darban programs access local >/dev/null
    "$CORE" programs add --name 'Scale' --kind service --scopes read --reach all | awk -F '\t' '$1 == "key" {print $2}' >"$WORK/program.key"
    [[ -s $WORK/program.key ]] || { echo 'FAIL: no key for the program that asks for the history.'; exit 1; }
    cat >"$WORK/ask.py" <<'EOF'
# ask.py <file of the key> <verb> <params> <file for the answer>: one request of the machine interface.
import json, socket, sys
key, verb, params, path = open(sys.argv[1]).read().strip(), sys.argv[2], json.loads(sys.argv[3]), sys.argv[4]
c = socket.socket(socket.AF_UNIX)
c.settimeout(60)
c.connect("/run/darban/api.sock")
c.sendall(json.dumps({"program": {"key": key}, "verb": verb, "params": params}).encode())
c.shutdown(socket.SHUT_WR)
data = b"".join(iter(lambda: c.recv(65536), b""))
open(path, "wb").write(data)
if json.loads(data)["status"] != "ok":
    sys.exit(data.decode())
EOF
    history_user=$(awk '$1 == "user:" {print $2}' "$WORK/history.log")
    ask="python3 -I $WORK/ask.py $WORK/program.key"
    measure usage-server "usage.server, 24 hours of $CLIENTS users, as a program gets it" 3 "$ask usage.server '{}' $WORK/usage-server.json"
    measure usage-user 'usage.user, 30 days of one user, as a program gets it' 3 "$ask usage.user '{\"user\":\"$history_user\"}' $WORK/usage-user.json"
    measure attention "overview.attention with $CLIENTS limited users, as a program gets it" 3 "$ask overview.attention '{}' $WORK/attention.json"
    # An hour or a day may have begun since the files were made, so the last one may be empty.
    python3 -I - "$CLIENTS" "$WORK" <<'EOF' || { echo 'FAIL: the history is not what the files hold.'; exit 1; }
import json, sys
clients, work = int(sys.argv[1]), sys.argv[2]
read = lambda name: json.load(open(f"{work}/{name}.json"))["result"]
server, user, attention = read("usage-server"), read("usage-user"), read("attention")
full = [h for h in server["hours"] if h["bytes"] == clients << 30]
assert len(server["hours"]) == 24 and len(full) >= 23 and server["unread"] == 0, server
full = [d for d in user["days"] if [p["bytes"] for p in d["profiles"]] == [1 << 35]]
assert len(user["days"]) == 30 and len(full) >= 29 and user["used"] == 30 << 35, user
assert "user_volume" not in attention["unread"] and not [i for i in attention["items"] if i["kind"] == "user_volume"], attention
EOF
    NOTE_BY[commands]+=" The history: $(sed -n 's/^users: [0-9]* //p' "$WORK/history.log"), with 24 hours and 30 days."
    darban programs access off >/dev/null
    touch "$WORK/history.made"
    # The kernel's counters of as many addresses, in a table like the tool's own (usage_meter_load) with another name, so that the
    # sweep, which may have the real one loaded, finds nobody there. An empty file is a table that was just loaded.
    nft -f - <<EOF
table ip darban_scale_meter {
    set up { type ipv4_addr; size 1024; flags dynamic; counter; elements = { $(seq -f '10.8.0.%g counter packets 1000 bytes 1000000' -s ', ' 2 $((CONNECTED + 1))) } }
    set down { type ipv4_addr; size 1024; flags dynamic; counter; elements = { $(seq -f '10.8.0.%g counter packets 1000 bytes 1000000' -s ', ' 2 $((CONNECTED + 1))) } }
}
EOF
    : >"$WORK/meter.json"
    cat >"$WORK/count-and-sweep.sh" <<'EOF'
# count-and-sweep.sh <connections> <how many> <start of the sessions> <darban-core> <meter>: more bytes at each run, so each run
# writes. The counters are read and passed on as usage_meter does it.
set -o pipefail
moved=$(( $(date +%s%N) / 1000 - $3 * 1000000 ))
counters=$(nft -j list table ip darban_scale_meter) || exit 1
counters=${counters//darban_scale_meter/darban_volume}
{
    head -n "$2" "$1" | awk -v start="$3" -v moved="$moved" '{print "open", $1, start, 0, moved, "10.8.0." (NR + 1)}'
    printf 'meter all %s\n' "${counters//$'\n'/ }"
} | "$4" users count --dir /var/lib/darban/users --identity /var/lib/darban/identity.json --meter "$5" || exit 1
darban sweep
EOF
    session=$(date +%s)
    measure sweep "darban sweep with a volume limit on every user, after counting $CONNECTED sessions and the kernel's counters" 3 \
        "bash $WORK/count-and-sweep.sh $SHARED/connections $CONNECTED $session $CORE $WORK/meter.json"
    counted=$(find /var/lib/darban/usage -name '*.json' -newer "$WORK/history.made" | wc -l)
    [[ $counted == "$CONNECTED" ]] || { cat "$WORK/sweep.1.log"; echo "FAIL: the usage of $counted users was written, not of $CONNECTED."; exit 1; }
    marked=$(python3 -c 'import json, sys; print(sum(1 for m in json.load(open(sys.argv[1]))["marks"] if m.get("session")))' "$WORK/meter.json")
    [[ $marked == "$CONNECTED" ]] || { cat "$WORK/sweep.1.log"; echo "FAIL: the counters of $marked sessions were kept, not of $CONNECTED."; exit 1; }
    took=$(awk -F '\t' '$1 == "sweep" {print $3}' "$TSV")
    if [[ $took =~ ^[0-9]+\.[0-9]{3}$ ]] && (( 10#${took/./} < 1000 )); then goal='met'; else goal='**not met**'; fi
    NOTE_BY[commands]+=" Goal of G21, the five-minute check with $CLIENTS limited users and $CONNECTED connected in less than 1.000 s: $goal ($took s)."
    echo "GOAL: the five-minute check with $CLIENTS limited users and $CONNECTED connected in less than 1.000 s: $goal ($took s)"

    # The watcher between two checks. The check stays off meanwhile, since it would find nobody connected.
    systemctl stop darban-sweep.timer
    for attempt in $(seq 1 60); do
        if ! systemctl is-active --quiet darban-sweep.service; then break; fi
        sleep 1
    done
    watch_gone() {
        # watch_gone <when>: nobody is watched, so the watcher does not run; one that ran ends at its next reading.
        local attempt
        for attempt in $(seq 1 30); do if ! systemctl is-active --quiet darban-watch.service; then break; fi; sleep 0.5; done
        if [[ -e /run/darban-watch/users.json ]] || systemctl is-active --quiet darban-watch.service; then echo "FAIL: the watcher of the volumes runs $1."; exit 1; fi
    }
    # Every user has a limit, and nobody is connected.
    systemctl is-active --quiet darban-watch.path
    systemctl start darban-sweep.service
    watch_gone 'with no limited user connected'
    echo "PASS: with $CLIENTS limited users and none of them connected the watcher does not run."
    systemctl stop darban-sweep.path
    watch_table() {
        # watch_table <bytes>: the counters the watcher reads, with that many bytes each way for every address, as a new table.
        nft -f - <<EOF
table ip darban_volume
delete table ip darban_volume
table ip darban_volume {
    set up { type ipv4_addr; size 1024; flags dynamic; counter; elements = { $(seq -f "10.8.0.%g counter packets 1000 bytes $1" -s ', ' 2 $((CONNECTED + 1))) } }
    set down { type ipv4_addr; size 1024; flags dynamic; counter; elements = { $(seq -f "10.8.0.%g counter packets 1000 bytes $1" -s ', ' 2 $((CONNECTED + 1))) } }
}
EOF
    }
    cat >"$WORK/watched.sh" <<'EOF'
# watched.sh <connections> <how many> <start of the sessions> <darban-core> <uptime>: the file of the watcher, as a check writes it. Prints how
# many users it has.
set -o pipefail
head -n "$2" "$1" | awk -v start="$3" '{print "open", $1, start, 0, 1, "10.8.0." (NR + 1)}' \
    | "$4" users denied --dir /var/lib/darban/users --identity /var/lib/darban/identity.json --watch /run/darban-watch --asked "$5" \
    | awk -F '\t' '$1 == "watched" {print $2}'
EOF
    # The file says it is newer than it is, so that the check in the worst case, which finds nobody connected, leaves it.
    asked=$(awk '{printf "%d", $1 * 100 + 10000000}' /proc/uptime)
    watch_file() { asked=$((asked + 1)); bash "$WORK/watched.sh" "$SHARED/connections" "$CONNECTED" "$session" "$CORE" "$asked"; }
    # The processor time of the unit: the watcher and every nft it ran.
    watch_cpu() {
        local ns
        ns=$(systemctl show -p CPUUsageNSec --value darban-watch.service)
        [[ $ns =~ ^[0-9]+$ ]] || { echo "FAIL: no processor time of the watcher: $ns." >&2; exit 1; }
        echo $((ns / 1000))
    }

    # As usual: as many users to watch, and nobody near a limit. Two minutes have 12 readings.
    watch_table 1000000
    watched=$(watch_file)
    [[ $watched == "$CONNECTED" ]] || { echo "FAIL: ${watched:-no} users are watched, not $CONNECTED."; exit 1; }
    for attempt in $(seq 1 20); do if systemctl is-active --quiet darban-watch.service; then break; fi; sleep 0.5; done
    sleep 3
    start=$(now_us)
    before=$(watch_cpu)
    sleep 120
    usual=$(( $(watch_cpu) - before ))
    usual_took=$(( $(now_us) - start ))
    systemctl is-active --quiet darban-watch.service || { journalctl -u darban-watch.service -n 20 --no-pager; echo 'FAIL: the watcher does not run.'; exit 1; }
    (( usual > 0 )) || { echo 'FAIL: the watcher took no processor time.'; exit 1; }
    if [[ -e /run/darban-watch/check-now ]]; then echo 'FAIL: the watcher asked for a check of users who move nothing.'; exit 1; fi

    # The worst case: at every reading all of them are near their limits, so a check follows each. It counts them all, as measured above,
    # and writes the file again. 12 rounds.
    : >"$WORK/meter-last.json"
    : >"$WORK/checks.times"
    start=$(now_us)
    before=$(watch_cpu)
    for run in $(seq 1 12); do
        watch_table 450000000000000
        for attempt in $(seq 1 200); do if [[ -e /run/darban-watch/check-now ]]; then break; fi; sleep 0.1; done
        [[ -e /run/darban-watch/check-now ]] || { journalctl -u darban-watch.service -n 20 --no-pager; echo "FAIL: the watcher asked for no check in round $run, with every user near the limit."; exit 1; }
        rm -f /run/darban-watch/check-now
        asked=$((asked + 1))
        ( TIMEFORMAT='%U %S'; time { bash "$WORK/count-and-sweep.sh" "$SHARED/connections" "$CONNECTED" "$session" "$CORE" "$WORK/meter-last.json" \
            && bash "$WORK/watched.sh" "$SHARED/connections" "$CONNECTED" "$session" "$CORE" "$asked"; } >"$WORK/check.log" 2>&1 ) 2>>"$WORK/checks.times" \
            || { cat "$WORK/check.log"; echo 'FAIL: the check of the worst case failed.'; exit 1; }
        [[ $(tail -n 1 "$WORK/check.log") == "$CONNECTED" ]] || { cat "$WORK/check.log"; echo "FAIL: after a check not all $CONNECTED users are watched."; exit 1; }
    done
    worst=$(( $(watch_cpu) - before ))
    worst_took=$(( $(now_us) - start ))
    checks=$(awk '{t += $1 + $2} END {printf "%d", t * 1000000}' "$WORK/checks.times")
    memory=$(systemctl show -p MemoryPeak --value darban-watch.service)
    rm -f /run/darban-watch/users.json
    watch_gone 'after the last user left'
    nft delete table ip darban_volume
    rm -f /run/darban-watch/check-now
    systemctl start darban-sweep.path

    if (( usual * 100 < usual_took )); then goal='met'; else goal='**not met**' WATCH_OVER=1; fi
    note=$(awk -v users="$CONNECTED" -v u="$usual" -v ut="$usual_took" -v w="$worst" -v wt="$worst_took" -v c="$checks" -v memory="$memory" -v goal="$goal" 'BEGIN {
        printf "The watcher of the volumes with %d limited users connected, with every nft it runs. As usual, nobody near a limit: %.3f%% of one core, %.1f ms for each reading; goal, less than 1%%: %s.", users, u * 100 / ut, u * 10000 / ut, goal
        printf " Worst case, all near their limits and a check after every reading: the watcher %.3f%%, the checks %.1f%% (%d ms each), together %.1f%% of one core.", w * 100 / wt, c * 100 / wt, c / 12000, (w + c) * 100 / wt
        if (memory ~ /^[0-9]+$/) printf " Memory at the most: %.0f MB.", memory / 1e6
    }')
    NOTE_BY[commands]+=" $note"
    echo "MEASURED: $note"
    nft delete table ip darban_scale_meter
    systemctl start darban-sweep.timer
    volumes 0
fi

# ---------- the CRL part ----------
# The CRL is published the tool's own way, and timed. It changes no row of the index, and leaves a CRL that agrees
# with it, as the setup left; the events leave records of real connections, as the restart above did. The
# five-minute check stays off meanwhile, as above.
if want crl; then
    CUR=crl
    systemctl stop darban-sweep.timer
    for attempt in $(seq 1 60); do
        if ! systemctl is-active --quiet darban-sweep.service; then break; fi
        sleep 1
    done
    measure gen-crl "gen-crl (Easy-RSA, $revoked revoked)" 3 "$GEN_CRL"
    measure publish-crl 'publish the new CRL (verify and install it)' 3 "$PUBLISH_CRL"
    compare publish-crl 'publish the new CRL (verify and install it)' '' "$PUBLISH_CRL" "source $BASE_DIR/lib/common.sh && darban_publish_crl $PKI/crl.pem"
    # Two parts of a restore, each a function of the manager. The first decides whether a backup is older than the CA, with
    # the CA folder of this server as the backup's: a preview runs it once, a restore twice, the second time under the CA lock.
    # The second puts back the users of a backup and what they used, on folders of its own, while OpenVPN would be off.
    cat >"$WORK/manager-call.sh" <<'EOS'
# manager-call.sh <manager> <code>: the code, with every function of that manager.
source <(sed '$d' "$1")
set +eu
load_config
eval "$2"
EOS
    mkdir -p "$WORK/history/pki" "$WORK/put/files/users" "$WORK/put/files/usage"
    cp -- "$PKI/ca.crt" "$PKI/index.txt" "$WORK/history/pki/"
    for (( n = 1; n <= CLIENTS; n++ )); do
        printf -v name '%032x.json' "$n"
        printf '{}\n' | tee "$WORK/put/files/users/$name" >"$WORK/put/files/usage/$name"
    done
    prepare_put() { rm -rf -- "$WORK/put/live"; mkdir -m 700 "$WORK/put/live"; printf 'id=scale\n' >"$WORK/put/live/restore.journal"; }
    cat >"$WORK/history.code" <<EOS
restore_history $WORK/history && [[ \$RESTORE_SAME_CA == yes && \$RESTORE_HISTORY == known && -z \$RESTORE_UNDONE ]]
EOS
    cat >"$WORK/put.code" <<EOS
USERS_DIR=$WORK/put/live/users USAGE_DIR=$WORK/put/live/usage DARBAN_RESTORE_JOURNAL=$WORK/put/live/restore.journal
restore_put_users $WORK/put/files/users && [[ \$(ls \$USERS_DIR \$USAGE_DIR | grep -c json) == $(( 2 * CLIENTS )) ]]
EOS
    manager=$(command -v darban)
    history_what="a restore: compare a backup's $ROWS certificates with the CA here"
    measure restore-history "$history_what" 3 "bash $WORK/manager-call.sh $manager \"\$(<$WORK/history.code)\""
    compare restore-history "$history_what" '' "bash $WORK/manager-call.sh $manager \"\$(<$WORK/history.code)\"" \
        "bash $WORK/manager-call.sh $BASE_DIR/darban \"\$(<$WORK/history.code)\""
    put_what="a restore: put back $CLIENTS users and what they used"
    prepare_put
    measure restore-put-users "$put_what" 1 "bash $WORK/manager-call.sh $manager \"\$(<$WORK/put.code)\""
    compare restore-put-users "$put_what" prepare_put "bash $WORK/manager-call.sh $manager \"\$(<$WORK/put.code)\"" \
        "bash $WORK/manager-call.sh $BASE_DIR/darban \"\$(<$WORK/put.code)\""
    rm -rf -- "$WORK/history" "$WORK/put"
    record events-written "$CONNECTED connection events written by the client-connect script" "$events_written" 1
    record events-applied "$CONNECTED connection events after a restart, from the first written to all applied" "$events_took" 1
    # The worker alone, on 253 events already waiting in the queue: the path unit stays off meanwhile, as the
    # five-minute check still does.
    systemctl stop darban-events.path
    start=$(now_us)
    write_events 1
    measure events-worker "darban events applying $CONNECTED waiting events" 1 'darban events'
    queue_empty || { echo 'FAIL: darban events left events in the queue.'; exit 1; }
    ledger_after "$start" 1
    compare events-worker "darban events applying $CONNECTED waiting events" prepare_events 'darban events' "bash $BASE_DIR/darban events"
    queue_empty || { echo 'FAIL: darban events left events in the queue.'; exit 1; }
    # The goal of the queue in Go: the events of a restart in less than a second, so a client that connects meanwhile does not
    # wait. Then the same with a log of events near the size at which it turns, since each run reads it.
    took=$(awk -F '\t' '$1 == "events-worker" {print $3}' "$TSV")
    if [[ $took =~ ^[0-9]+\.[0-9]{3}$ ]] && (( 10#${took/./} < 1000 )); then goal='met'; else goal='**not met**'; fi
    NOTE_BY[crl]+=" Goal: $CONNECTED waiting events applied in less than 1.000 s: $goal ($took s)."
    echo "GOAL: $CONNECTED waiting events applied in less than 1.000 s: $goal ($took s)"
    cp -p -- "$EVENTLOG" "$WORK/events.jsonl"
    awk -v size=3600000 '{last = $0; bytes += length($0) + 1; print}
        END {
            match(last, /"seq":[0-9]+/); n = substr(last, RSTART + 6, RLENGTH - 6) + 0
            for (; bytes < size; bytes += length(last) + 1) {n++; sub(/"seq":[0-9]+/, "\"seq\":" n, last); print last}
        }' "$WORK/events.jsonl" >"$EVENTLOG"
    write_events 1
    measure events-worker-log "darban events applying $CONNECTED waiting events, with a log of $(( $(stat -c %s "$EVENTLOG") / 1000 )) KB" 1 'darban events'
    queue_empty || { echo 'FAIL: darban events left events in the queue.'; exit 1; }
    "$CORE" eventlog check --dir "${EVENTLOG%/*}"
    cp -p -- "$WORK/events.jsonl" "$EVENTLOG"
    systemctl start darban-events.path

    # One run of the client-connect script, as OpenVPN runs it, as its own user, timed inside that user's shell
    # so starting runuser does not count: the first run, and the average of 100 more.
    runuser -u darban-openvpn -- env -i PATH=/usr/bin:/bin SCRIPT="$EVENT_SCRIPT" LIST="$SHARED/connections" bash -c '
        read -r name serial <"$LIST"
        file=$(mktemp)
        run() { script_type=client-connect common_name=$name trusted_ip=198.51.100.7 tls_serial_hex_0=$serial IV_VER=2.6.12 IV_PLAT=linux "$SCRIPT" "$file"; }
        start=${EPOCHREALTIME/./}; run; first=$(( ${EPOCHREALTIME/./} - start ))
        start=${EPOCHREALTIME/./}; for (( n = 0; n < 100; n++ )); do run; done; rest=$(( (${EPOCHREALTIME/./} - start) / 100 ))
        rm -f -- "$file"
        printf "%s %s\n" "$first" "$rest"' >"$WORK/connect-script.txt"
    read -r first rest <"$WORK/connect-script.txt"
    record connect-script "one run of the client-connect script" "$first" 1
    record connect-script-mean "one run of the client-connect script, the average of 100" "$rest" 100
    wait_queue_empty 120
    systemctl start darban-sweep.timer
fi

# ---------- the menu, and one more client ----------
if want menu; then
    CUR=menu
    runs=()
    for run in 1 2 3; do
        menu_open || { echo 'FAIL: the menu did not open.'; tail -n 30 "$WORK/menu.screen"; exit 1; }
        us=$(awk '{printf "%d", $1 * 1000000}' "$WORK/menu.seconds")
        runs+=("$us")
        (( us < 20000000 )) || break
    done
    record menu "open the menu, until it asks \"Choose [0-9]\"" "$(median "${runs[@]}")" "${#runs[@]}"
    # One more opening, traced with timestamps, to show where its time goes. The trace goes to a file of its own:
    # the prompt is on standard error (read -p), which must stay on the terminal. At most 60 s: a trace only shows.
    python3 tests/time-to-text.py 60 'Choose [0-9]' '0\r' -- bash -c 'exec 9>"$0"; BASH_XTRACEFD=9; PS4="+ \${EPOCHREALTIME} \${FUNCNAME[0]:-main} "; set -x; . /usr/local/sbin/darban' "$WORK/menu.trace" >/dev/null || true
    profile menu 'opening the menu, traced' "$WORK/menu.trace"
    # From a script, as tests/vm-reboot.sh creates one: the menu opens, takes the name, and closes.
    measure create 'create one client, from opening the menu to leaving it' 1 "printf '1\\nscale-new\\n0\\n' | darban"
    # A new client has a random ID, and its name in its record (#110).
    new_id=$(cn_of scale-new)
    [[ -s /root/openvpn-clients/$new_id.ovpn ]] || { echo 'FAIL: the new client has no profile.'; exit 1; }
    # Read from the index itself: a darban list would take minutes and measure nothing.
    valid=$(awk -F '\t' -v id="/CN=$new_id" '$1 == "V" && $6 ~ /\/CN=scale-/ {n++} $1 == "V" && $6 == id {new++} END {printf "%d %d\n", n, new}' "$PKI/index.txt")
    [[ $valid == "$CLIENTS 1" ]] || { echo "FAIL: index.txt has valid clients of the setup and rows of scale-new: $valid, not $CLIENTS 1."; exit 1; }
    # The same, with the base: the time to the menu's question, then leaving it; and a client of its own name each run.
    compare menu 'open the menu until it asks "Choose [0-9]", then leave it' '' \
        "python3 tests/time-to-text.py $LIMIT 'Choose [0-9]' '0\r' -- darban" \
        "python3 tests/time-to-text.py $LIMIT 'Choose [0-9]' '0\r' -- bash $BASE_DIR/darban"
    # Each run starts with the same files kept on the server: every menu draw reads each kept profile against the
    # index, so a run that finds one more than the run before it, as each new run does after the base's, is slower for
    # that alone. The profiles of the runs before are put aside, and counted from there. The menu also reads every user
    # when the CA changed since it last did, as each run leaves it. The five-minute check does that first, or only the
    # first run, always the base's, would open its menu without it.
    mkdir -p "$WORK/kept-cmp"
    # The files of a run of the base are named scale-cmp-<run>; those of this change by a random ID, whose record
    # carries the name (#110).
    cmp_files() {
        local id
        find /root/openvpn-clients -maxdepth 1 -name 'scale-cmp-*'
        while IFS=$'\t' read -r _ id _; do
            find /root/openvpn-clients -maxdepth 1 -name "$id.*"
        done < <(/usr/local/lib/darban/darban-core ledger client names --dir /var/lib/darban/clients | awk -F '\t' '$3 ~ /^scale-cmp-/')
    }
    prepare_create() {
        cmp_files | sort -u | xargs -r mv -t "$WORK/kept-cmp" --
        darban sweep >/dev/null
    }
    compare create 'create one client, from opening the menu to leaving it' prepare_create \
        "printf '1\nscale-cmp-@RUN@\n0\n' | darban" "printf '1\nscale-cmp-@RUN@\n0\n' | bash $BASE_DIR/darban"
    if (( COMPARE )); then
        made=$( { cmp_files; find "$WORK/kept-cmp" -maxdepth 1; } | sort -u | grep -c '\.ovpn$' || true)
        (( made >= 4 )) || { echo "FAIL: the compared runs made $made profiles, not one each."; exit 1; }
    fi
    # A whole revocation, as the owner waits for it: the checks before it, Easy-RSA, a new CRL and its publication. Each run
    # revokes another client of the setup, the last one first.
    revoke_next=$CLIENTS
    prepare_revoke() {
        local id serial
        printf -v id 'scale-%04d' "$revoke_next"
        printf -v serial 'C0%030X' "$revoke_next"
        # The copy by serial that build-client-full leaves and the setup above did not make.
        mkdir -p "$PKI/certs_by_serial"
        cp -- "$PKI/issued/$id.crt" "$PKI/certs_by_serial/$serial.pem"
        printf '%s\n' "$id" >"$WORK/revoke.id"
        revoke_next=$(( revoke_next - 1 ))
        darban sweep >/dev/null
    }
    revoke_what="revoke one client, with about $revoked revoked before"
    prepare_revoke
    measure revoke "$revoke_what" 1 "darban profile revoke \"\$(<$WORK/revoke.id)\" --yes"
    compare revoke "$revoke_what" prepare_revoke "darban profile revoke \"\$(<$WORK/revoke.id)\" --yes" \
        "bash $BASE_DIR/darban profile revoke \"\$(<$WORK/revoke.id)\" --yes"
    left=$(awk -F '\t' '$1 == "V" && $6 ~ /^\/CN=scale-[0-9]+$/ {n++} END {print n + 0}' "$PKI/index.txt")
    [[ $left == "$revoke_next" ]] || { echo "FAIL: $left clients of the setup are still valid, not $revoke_next: a run did not revoke its client."; exit 1; }
    # A user with 100 profiles is deleted: 100 revocations and one CRL. The profiles are those of 100 users of the setup, put
    # together into the first of them.
    for (( n = revoke_next - 99; n <= revoke_next; n++ )); do
        printf -v id 'scale-%04d' "$n"
        printf -v serial 'C0%030X' "$n"
        cp -- "$PKI/issued/$id.crt" "$PKI/certs_by_serial/$serial.pem"
        printf '%s\n' "$id"
    done >"$WORK/delete.names"
    python3 - /var/lib/darban/users "$WORK/delete.names" <<'EOF' >"$WORK/delete.id"
import glob, json, os, sys
names = set(open(sys.argv[2]).read().split())
first, taken = None, 0
for path in sorted(glob.glob(sys.argv[1] + "/*.json")):
    if len(os.path.basename(path)) != 37:
        continue
    user = json.load(open(path))
    if not any(p["id"] in names for p in user["profiles"]):
        continue
    taken += len(user["profiles"])
    if first is None:
        first, whose = user, path
        continue
    first["profiles"] += user["profiles"]
    os.remove(path)
for n, p in enumerate(first["profiles"]):
    p["name"] = "P%d" % (n + 1)
with open(whose, "w") as out:
    json.dump(first, out)
os.remove(sys.argv[1] + "/profiles.index")
if taken != 100:
    sys.exit("the users of the setup have %d of the 100 profiles" % taken)
print(first["id"])
EOF
    darban sweep >/dev/null
    delete_id=$(<"$WORK/delete.id")
    measure delete-user "delete a user with 100 profiles, with about $revoked revoked before" 1 "darban user delete $delete_id --yes"
    left=$(awk -F '\t' '$1 == "V" && $6 ~ /^\/CN=scale-[0-9]+$/ {n++} END {print n + 0}' "$PKI/index.txt")
    [[ $left == "$(( revoke_next - 100 ))" ]] || { tail -n 20 "$WORK/delete-user.1.log"; echo "FAIL: $left clients of the setup are still valid, not $(( revoke_next - 100 )): the deletion did not revoke its 100."; exit 1; }
    [[ ! -e /var/lib/darban/users/$delete_id.json ]] || { echo 'FAIL: the user is not deleted.'; exit 1; }
fi

# ---------- a backup of all of it ----------
# darban-core backup pack, then check, as lib/darban/backup.sh and lib/darban/restore.sh run them, on this server's
# CA and files: the valid clients with their certificates, keys and requests, and a record of when each client was
# seen for every row of the index, as the ledger keeps one for a revoked client too. The backup must be made, and
# pass the check a restore runs. Each runs once; the most memory each took goes to the notes of the last part.
CUR=${PARTS[-1]}
[[ -x $CORE ]] || { echo "FAIL: $CORE is not installed."; exit 1; }
awk -F '\t' '$6 ~ /^\/CN=(scale|gone)-/ {sub(/^\/CN=/, "", $6); print $6}' "$PKI/index.txt" | while read -r name; do
    [[ -e $LEDGER/$name ]] && continue
    printf 'first_seen=1700000000000000\nlast_seen=1700003600000000\nlast_connect=1700000000000000\nlast_address=198.51.100.7\nsession_end=1700003600000000\nsession_received=123456789\nsession_sent=987654321\nsession_seconds=3600\nsession_start=1700000000000000\n' >"$LEDGER/$name"
    chmod 600 "$LEDGER/$name"
done
cat >"$WORK/peak.py" <<'EOF'
# peak.py <file> <command...>: runs the command, and writes the most memory it held, in KiB, to the file.
import resource, subprocess, sys
code = subprocess.call(sys.argv[2:])
with open(sys.argv[1], "w") as out:
    out.write("%d\n" % resource.getrusage(resource.RUSAGE_CHILDREN).ru_maxrss)
sys.exit(code)
EOF
store=$WORK/backups
mkdir -m 700 "$store" "$store/.new.scale" "$WORK/stage"
out=$store/.new.scale
measure backup-pack "darban-core backup pack, of the whole server" 1 \
    "python3 $WORK/peak.py $WORK/pack.kib $CORE backup pack --out $out/archive.tar --inner $out/inner.json --pki $PKI --server /etc/openvpn/server --config /etc/darban --ledger $LEDGER --host scale --version scale --server-id $store/server-id --backups $store"
measure backup-check "darban-core backup check, of that backup" 1 \
    "python3 $WORK/peak.py $WORK/check.kib $CORE backup check --archive $out/archive.tar --stage $WORK/stage"
measure restore-check "darban restore --check, the drill of that backup" 1 "darban restore --check $out/archive.tar"
counts=$(awk -F '\t' '$6 ~ /\/CN=/ && $1 == "V" {v++} $6 ~ /\/CN=/ && $1 == "R" {r++} END {printf "valid=%d revoked=%d", v, r}' "$PKI/index.txt")
got=$(grep -E '^(valid|revoked)=' "$WORK/backup-check.1.log" | paste -sd ' ')
[[ $got == "$counts" ]] || { cat "$WORK/backup-check.1.log"; echo "FAIL: the check of the backup counts $got, not $counts."; exit 1; }
members=$(tar -tf "$out/archive.tar" | wc -l)
archive_kib=$(( $(stat -c %s "$out/archive.tar") / 1024 ))
pack_kib=$(<"$WORK/pack.kib") check_kib=$(<"$WORK/check.kib")
echo "MEMORY: backup of $members members, $archive_kib KiB: pack took at most $pack_kib KiB, check $check_kib KiB."
NOTE_BY[$CUR]+=" The backup ($counts): $members members, $archive_kib KiB; the most memory darban-core held: $pack_kib KiB to pack it, $check_kib KiB to check it."
rm -rf -- "$store" "$WORK/stage"

if (( WATCH_OVER )); then echo 'FAIL: the watcher of the volumes takes 1% of a core or more with nobody near a limit.'; exit 1; fi
if [[ -n $ALL_FAILED ]]; then echo "FAIL: more than 10% slower than the base: $ALL_FAILED."; exit 1; fi
echo "PASS: every measurement of the ${PARTS[*]} part(s) ran."
