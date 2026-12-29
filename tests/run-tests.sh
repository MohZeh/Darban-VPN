#!/usr/bin/env bash
# shellcheck disable=SC2319  # "[[ ... ]]; rc_is ... "$?"" is how these tests read a condition's result.
# Regression tests for Darban VPN. Run: bash tests/run-tests.sh [name-filter]
# DARBAN_TEST_PART=<i>/<n> runs only part i of n. The parts take about the same time, by tests/test-times.tsv, where a
# test that is not in it counts as five seconds. CI runs them side by side, and together they are the whole suite:
# scripts/check-test-parts.py checks in Lint that each test is in exactly one.
# DARBAN_TEST_STAND_IN_ONLY=1 runs only the tests that do something else with the stand-in Easy-RSA than with the real
# one: those that read DARBAN_REAL_EASYRSA. DARBAN_TEST_LIST=1 prints the names of what would run, and runs nothing.
#
# Each test gets a fresh fake server (see fake-server.sh) and drives the real entry points: the
# manager's menu and commands, and the CRL maintainer. Only synthetic data under a temp directory.
#
# Limits: Easy-RSA, systemd, ss and flock are stand-ins, there is no real terminal and no real
# OpenVPN client. Passing here does not replace the acceptance test on a disposable Linux VM.
set -uo pipefail
# shellcheck source=tests/lib-ids.sh
. "$(dirname "${BASH_SOURCE[0]}")/lib-ids.sh"
HERE=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
REPO=$(cd "$HERE/.." && pwd)
FILTER=${1:-}
PART=${DARBAN_TEST_PART:-1/1}
if [[ ! $PART =~ ^([1-9][0-9]*)/([1-9][0-9]*)$ ]] || (( BASH_REMATCH[1] > BASH_REMATCH[2] )); then
    printf 'DARBAN_TEST_PART must be <i>/<n> with 1 <= i <= n, not: %s\n' "$PART" >&2; exit 2
fi
PART_NUMBER=${BASH_REMATCH[1]} PARTS=${BASH_REMATCH[2]}
export MSYS2_ARG_CONV_EXCL='*' LC_ALL=C.UTF-8 NO_COLOR=1
# The one more try of a failed snap install comes at once.
export DARBAN_SNAP_RETRY_DELAY=0
native() { if command -v cygpath >/dev/null; then cygpath -m "$1"; else printf '%s' "$1"; fi; }
posix() { if command -v cygpath >/dev/null; then cygpath -u "$1"; else printf '%s' "$1"; fi; }
WORK=$(native "$(mktemp -d "${TMPDIR:-/tmp}/darban-tests.XXXXXXXX")")
export BASE_PATH=$PATH
PASS=0; FAIL=0; FAILED=(); SKIPPED=()
CURRENT='' RUN_DONE=0
# A test that calls exit ends the whole run there. Its status may be 0, so the run must still fail unless it got to
# its summary: the tests after it did not run.
on_exit() {
    local rc=$?
    rm -rf "$WORK"
    if (( ! RUN_DONE )) && [[ -n $CURRENT ]]; then
        printf '\nThe run ended early, in %s: the tests after it did not run.\n' "$CURRENT" >&2
        exit 1
    fi
    exit "$rc"
}
trap on_exit EXIT

fresh() {
    E=$WORK/env
    bash "$HERE/fake-server.sh" "$(native "$REPO")" "$E" >/dev/null || { echo 'fake server build FAILED'; exit 2; }
    PATH="$(posix "$E/bin"):$BASE_PATH"
    SERVER_CONF=$E/server/server.conf; STUB_LOG=$E/stub.log; CRL=$E/server/crl.pem; PKI=$E/pki
    # A client made in a test has a random ID: cn_of (tests/lib-ids.sh) finds it by its name.
    CN_OF_CORE=$E/lib/darban-core CN_OF_LEDGER=$E/varlib/clients CN_OF_PKI=$PKI
    EASYRSA_PKI=$PKI EASYRSA_BATCH=1
    # Where the files of the setup outside the server's folders are, for every test that places the scripts of a removal.
    SETUP_ROOT=$E/setup-root
    # The management lock is under /run on a server; the tests keep it in their own folder.
    DARBAN_MGMT_LOCK=$E/mgmt.lock
    export PATH SERVER_CONF STUB_LOG E EASYRSA_PKI EASYRSA_BATCH DARBAN_MGMT_LOCK
    unset FAIL_GENCRL
}
result() { if (( $1 )); then PASS=$((PASS + 1)); else FAIL=$((FAIL + 1)); FAILED+=("$CURRENT: $2"); printf '  FAIL %s\n' "$2"; fi; }
ok_if() { local what=$1; shift; if "$@"; then result 1 "$what"; else result 0 "$what"; fi; }
has() { local what=$1 needle=$2 text=$3; if [[ $text == *"$needle"* ]]; then result 1 "$what"; else result 0 "$what (wanted: $needle)"; printf '%s\n' "$text" | scrub | sed 's/^/    | /' | tail -25; keep_output "$what" "$text"; fi; }
lacks() { local what=$1 needle=$2 text=$3; if [[ $text != *"$needle"* ]]; then result 1 "$what"; else result 0 "$what (unwanted: $needle)"; printf '%s\n' "$text" | scrub | sed 's/^/    | /' | tail -25; keep_output "$what" "$text"; fi; }
# Evidence of a failure, for CI to keep when DARBAN_TEST_EVIDENCE names a directory. The repository is public, so
# only what is listed here is kept, and never a key, a certificate or a profile: scrub drops every PEM block and
# every inline key or certificate of a profile.
# It also hides the key of each link, the line after "Password:" or "Suggested password:", where the tool shows a
# new password, and what a copy to the clipboard (OSC 52) holds. The log shows a failed check's last lines through
# it too: the log of a public repository is public as well.
scrub() { sed -E '/-----BEGIN /,/-----END /d; /<(key|cert|ca|tls-crypt|tls-crypt-v2|tls-auth|secret)>/,/<\/(key|cert|ca|tls-crypt|tls-crypt-v2|tls-auth|secret)>/d; s#/l/[0-9a-fA-F]{16,}#/l/<link key>#g; s#\x1b\]52;[a-z]*;[A-Za-z0-9+/=]*#<clipboard>#g; /[Pp]assword:[[:space:]]*$/{n;s/.*/<password>/}'; }
keep_output() {
    # keep_output <check> <text>: the whole output a failed check looked at, where the log shows its last lines.
    [[ -n ${DARBAN_TEST_EVIDENCE:-} ]] || return 0
    mkdir -p "$DARBAN_TEST_EVIDENCE/$CURRENT"
    printf '== %s\n%s\n\n' "$1" "$2" | scrub >>"$DARBAN_TEST_EVIDENCE/$CURRENT/outputs.txt"
}
keep_evidence() {
    # keep_evidence <test>: the logs of the test's fake server, its files by name only, and the TCP listeners and
    # Python processes of the moment.
    [[ -n ${DARBAN_TEST_EVIDENCE:-} ]] || return 0
    local dir=$DARBAN_TEST_EVIDENCE/$1 file
    mkdir -p "$dir"
    for file in "$E"/*.log; do [[ -f $file ]] && scrub <"$file" >"$dir/${file##*/}"; done
    ls -la "$E" "$E/cfg" >"$dir/files.txt" 2>&1
    ss -ltnp >"$dir/listeners.txt" 2>&1
    ps -eo pid,ppid,stat,lstart,args 2>/dev/null | grep -E '[p]ython3' >"$dir/processes.txt"
    return 0
}
rc_is() { local what=$1 want=$2 got=$3; if [[ $got == "$want" ]]; then result 1 "$what"; else result 0 "$what (rc $got, wanted $want)"; fi; }
rc_not0() { local what=$1 got=$2; if [[ $got != 0 ]]; then result 1 "$what"; else result 0 "$what (rc 0)"; fi; }
# skip_here <why>: this test cannot run here, said by name, so it is neither a failure nor a pass on nothing.
skip_here() { RUN_SKIP=1; SKIPPED+=("$CURRENT: $1"); printf '  SKIP %s\n' "$1"; }

# Commands get an empty stdin: an open one that never answers would hold a prompt until the idle timeout.
mgr() { bash "$E/manager.sh" "$@" 2>&1 </dev/null; }
menu() { printf "$1" | bash "$E/manager.sh" 2>&1; }
maintain() { bash "$E/crl-maintain" "$@" 2>&1; }
easyrsa() { bash "$E/bin/easyrsa" "$@"; }
publish_now() { easyrsa gen-crl && cp "$PKI/crl.pem" "$CRL"; }
crl_count() { openssl crl -in "$1" -noout -text | grep -c 'Serial Number'; }
serial_of() { openssl x509 -in "$1" -noout -serial | sed 's/^serial=//'; }
crl_lists() { openssl crl -in "$1" -noout -text | grep -q "Serial Number: $2"; }
state_row() { awk -F '\t' -v cn="/CN=$1" '$6==cn {print $1}' "$PKI/index.txt" | tr -d '\n'; }
revoke_menu() { menu "4\n$1\n$1\n0\n"; }
# Restores the index as a backup would, including the files the revocation moved away.
snapshot_index() { cp "$PKI/index.txt" "$E/index.before"; cp "$PKI/issued/alice.crt" "$E/alice.crt"; cp "$PKI/private/alice.key" "$E/alice.key"; }
restore_index() { cp "$E/index.before" "$PKI/index.txt"; cp "$E/alice.crt" "$PKI/issued/alice.crt"; cp "$E/alice.key" "$PKI/private/alice.key"; }
# Runs the library's CRL check by itself, for states the entry points refuse earlier.
lib_verify() { bash -c 'set -uo pipefail; source "$E/lib/common.sh"; darban_verify_crl "$E/server/crl.pem"' 2>&1; }

test_create_and_revoke_baseline() {
    local out rc serial
    out=$(menu '1\nbob\n0\n')
    has 'create prints the download box' 'created and verified' "$out"
    has 'create prints a scp command' 'scp -P 2222' "$out"
    ok_if 'profile written' test -s "$E/clients/$(cn_of bob).ovpn"
    has 'list shows the new client' 'bob' "$(mgr list)"
    lacks 'list hides the server certificate' 'server_abc123' "$(mgr list)"
    serial=$(serial_of "$PKI/issued/$(cn_of bob).crt")
    out=$(revoke_menu bob)
    has 'revoke reports success' 'bob is revoked.' "$out"
    ok_if 'CRL lists the revoked serial' crl_lists "$CRL" "$serial"
    ok_if 'server copy deleted' test ! -e "$E/clients/$(cn_of bob).ovpn"
    out=$(mgr status); rc=$?
    has 'status reports a healthy CRL' 'Published CRL valid and complete' "$out"
    lacks 'status has no unfinished revocation' 'NOT blocked' "$out"
    out=$(maintain --check); rc=$?
    rc_is 'maintainer check passes' 0 "$rc"
}

test_index_missing_empty_or_malformed_is_rejected() {
    local out rc
    out=$(maintain --check); rc=$?
    rc_is 'healthy baseline passes' 0 "$rc"

    mv "$PKI/index.txt" "$PKI/index.saved"
    out=$(lib_verify); rc=$?
    rc_not0 'missing index rejected (R-01)' "$rc"
    has 'missing index is named' 'CA database is missing' "$out"
    mkdir "$PKI/index.txt"
    out=$(lib_verify); rc=$?
    rc_not0 'unreadable index rejected: the read error is not swallowed (R-01)' "$rc"
    rmdir "$PKI/index.txt"

    : > "$PKI/index.txt"
    out=$(maintain --check); rc=$?
    rc_not0 'empty index rejected' "$rc"
    has 'empty index is explained' 'does not contain the server certificate' "$out"
    cp "$CRL" "$E/crl.keep"
    out=$(maintain --auto); rc=$?
    rc_not0 'timer run on an empty index fails' "$rc"
    ok_if 'timer run on an empty index leaves the CRL alone' cmp -s "$CRL" "$E/crl.keep"

    { cat "$PKI/index.saved"; printf 'garbage line\n'; } > "$PKI/index.txt"
    out=$(maintain --check); rc=$?
    rc_not0 'malformed record rejected' "$rc"
    has 'malformed record is named' 'malformed record' "$out"

    grep -v server_abc123 "$PKI/index.saved" > "$PKI/index.txt"
    out=$(maintain --check); rc=$?
    rc_not0 'index without the server certificate rejected' "$rc"
}

# darban_verify_crl of lib/common.sh on the CRL named: its errors, then its status.
crl_check() { bash -c 'set -uo pipefail; source "$E/lib/common.sh"; darban_verify_crl "$1"; echo "status $?"' _ "$1" 2>&1; }
crl_of() {
    # crl_of <file> [openssl ca options]: a CRL of this CA from its index as it is now, signed with its key.
    (cd "$PKI" && { [[ -s crlnumber ]] || echo 1000 > crlnumber; } && openssl ca -batch -config "$E/openssl.cnf" -gencrl -out "$1" "${@:2}" 2>/dev/null)
}

test_crl_check_names_each_problem() {
    # G2: darban_verify_crl compares the CRL with the CA index through darban-core, for the CRL renewal, the installer,
    # revoking, restore, the menu's header, Diagnostics and a new client alike. Each problem gets its own words, as
    # before, and only a complete CRL passes.
    local dir=$E/crl-cases out what want
    mkdir -p "$dir"
    easyrsa build-client-full bob nopass >/dev/null 2>&1
    easyrsa build-client-full carol nopass >/dev/null 2>&1
    easyrsa revoke bob >/dev/null 2>&1
    crl_of "$dir/good.pem"
    : > "$dir/empty.pem"
    openssl crl -in "$dir/good.pem" -badsig -out "$dir/bad-signature.pem" 2>/dev/null
    openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -keyout "$dir/other.key" -out "$dir/other.crt" -subj /CN=OtherCA -days 30 2>/dev/null
    crl_of "$dir/other-ca.pem" -keyfile "$dir/other.key" -cert "$dir/other.crt"
    crl_of "$dir/expired.pem" -crl_lastupdate 20200101000000Z -crl_nextupdate 20200201000000Z
    crl_of "$dir/not-yet-valid.pem" -crl_lastupdate 20991201000000Z -crl_nextupdate 20991231000000Z
    # A CRL from before carol's revocation: a revoked client it does not list.
    cp "$PKI/index.txt" "$dir/index.before-carol"
    easyrsa revoke carol >/dev/null 2>&1
    crl_of "$dir/complete.pem"
    # The CRL revokes the server's own certificate, which the index lists as valid.
    cp "$PKI/index.txt" "$dir/index.live"
    awk -F '\t' 'BEGIN {OFS="\t"} $6 ~ /\/CN=server_abc123$/ {$1="R"; $3="261101000000Z"} {print}' "$dir/index.live" > "$PKI/index.txt"
    crl_of "$dir/server-revoked.pem"
    cp "$dir/index.live" "$PKI/index.txt"
    local -a cases=(
        "a complete CRL|$dir/complete.pem||status 0"
        "a CRL that is missing|$dir/none.pem||ERROR: CRL missing: $dir/none.pem"
        "an empty CRL file|$dir/empty.pem||ERROR: CRL missing: $dir/empty.pem"
        "a CRL with a bad signature|$dir/bad-signature.pem||ERROR: CRL signature verification failed."
        "a CRL signed by another CA|$dir/other-ca.pem||ERROR: CRL signature verification failed."
        "an expired CRL|$dir/expired.pem||ERROR: CRL is expired, not yet valid, or has an inconsistent validity window."
        "a CRL not yet valid|$dir/not-yet-valid.pem||ERROR: CRL is expired, not yet valid, or has an inconsistent validity window."
        "a revoked client the CRL does not list|$dir/good.pem||ERROR: CRL is missing revoked CA serial: "
        "the server certificate on the CRL|$dir/server-revoked.pem||ERROR: CRL revokes serial(s) the CA database does not: "
        "a CRL revoking what the index calls valid|$dir/complete.pem|before-carol|looks older than the published CRL (restored backup?). Restore the current $PKI/index.txt."
        "a malformed record in the index|$dir/complete.pem|garbage|ERROR: CA database has a malformed record: $PKI/index.txt"
        "an index without the server certificate|$dir/complete.pem|no-server|ERROR: CA database does not contain the server certificate (serial "
        "an index that is missing|$dir/complete.pem|missing|ERROR: CA database is missing or unreadable: $PKI/index.txt"
    )
    local entry file index
    for entry in "${cases[@]}"; do
        IFS='|' read -r what file index want <<<"$entry"
        case $index in
            before-carol) cp "$dir/index.before-carol" "$PKI/index.txt" ;;
            garbage) { cat "$dir/index.live"; printf 'garbage line\n'; } > "$PKI/index.txt" ;;
            no-server) grep -v server_abc123 "$dir/index.live" > "$PKI/index.txt" ;;
            missing) rm -f "$PKI/index.txt" ;;
        esac
        out=$(crl_check "$file")
        has "$what: named" "$want" "$out"
        if [[ $want == 'status 0' ]]; then lacks "$what: passes" 'ERROR' "$out"; else has "$what: fails" 'status 1' "$out"; fi
        cp "$dir/index.live" "$PKI/index.txt"
    done
    # Without darban-core the CRL is never called complete.
    mv "$E/lib/darban-core" "$E/darban-core.away"
    out=$(crl_check "$dir/complete.pem")
    has 'no darban-core: the CRL fails' 'status 1' "$out"
    has 'and it says why' 'darban-core is missing, so the CRL cannot be compared with the CA database' "$out"
    mv "$E/darban-core.away" "$E/lib/darban-core"
}

# #141: faults planted in the CRL code (tests/mutation) that no test noticed, each now with a check of its own.
# lib_run <code> [arguments]: code with lib/common.sh; manager_run: the same with every function of the manager.
lib_run() { bash -c 'set -uo pipefail; source "$E/lib/common.sh"; eval "$1"' _ "$@" 2>&1; }
manager_run() { bash -c 'source <(sed "\$d" "$E/manager.sh"); set +eu; load_config; eval "$1"' _ "$@" 2>&1 3>/dev/null </dev/null; }

test_crl_verify_must_name_the_one_crl() {
    # Each other server.conf leaves OpenVPN with another CRL or none, so nothing may call the CRL healthy.
    local out what lines
    out=$(lib_run 'darban_crl_configured'); rc_is 'the server as it is' 0 "$?"
    cp "$SERVER_CONF" "$E/server.conf.keep"
    while IFS='|' read -r what lines; do
        { grep -v '^crl-verify' "$E/server.conf.keep"; printf "$lines"; } >"$SERVER_CONF"
        out=$(lib_run 'darban_crl_configured'); rc_is "$what is refused" 1 "$?"
    done <<CASES
no crl-verify|# none\n
another file|crl-verify $E/server/other.pem\n
the CRL twice|crl-verify $CRL\ncrl-verify $CRL\n
the CRL and another file|crl-verify $CRL\ncrl-verify $E/server/other.pem\n
a folder of serials|crl-verify $CRL dir\n
CASES
    { grep -v '^crl-verify' "$E/server.conf.keep"; printf 'crl-verify %s # the CRL\n' "$CRL"; } >"$SERVER_CONF"
    out=$(lib_run 'darban_crl_configured'); rc_is 'a comment after the file is none of it' 0 "$?"
    { grep -v '^crl-verify' "$E/server.conf.keep"; printf 'crl-verify %s dir\n' "$CRL"; } >"$SERVER_CONF"
    out=$(maintain --check); rc_is 'the daily check fails' 1 "$?"
    has 'and says why' 'Expected exactly one crl-verify' "$out"
    out=$(manager_run 'act_repair_crl'); rc_is 'the repair refuses' 1 "$?"
    has 'and says what OpenVPN would do' 'OpenVPN would ignore a CRL' "$out"
}

test_the_serials_of_a_crl_are_read_exactly() {
    local out alice bob dir=$E/serials
    mkdir -p "$dir"
    # Serials as long as those of Easy-RSA.
    echo 5A0B1C2D3E >"$PKI/serial"
    easyrsa build-client-full bob nopass >/dev/null 2>&1
    easyrsa build-client-full carol nopass >/dev/null 2>&1
    bob=$(serial_of "$PKI/issued/bob.crt"); alice=$(serial_of "$PKI/issued/alice.crt")
    easyrsa revoke bob >/dev/null 2>&1
    easyrsa revoke carol >/dev/null 2>&1
    crl_of "$dir/two.pem"
    out=$(lib_run 'darban_crl_has_serial "$2" "$3"' "$dir/two.pem" "$bob"); rc_is 'a serial on the CRL is found' 0 "$?"
    out=$(lib_run 'darban_crl_has_serial "$2" "$3"' "$dir/two.pem" "$alice"); rc_is 'one that is not there is not' 1 "$?"
    out=$(lib_run 'darban_crl_has_serial "$2" "$3"' "$dir/two.pem" "${bob:0:5}"); rc_is 'nor is the beginning of one that is' 1 "$?"
    echo garbage >"$dir/none.pem"
    out=$(lib_run 'darban_crl_has_serial "$2" "$3"' "$dir/none.pem" "$bob"); rc_is 'nor is one of a CRL that cannot be read' 1 "$?"
    out=$(lib_run 'darban_crl_facts "$2" --serials; darban_crl_facts "$2" --serials; printf "%s\n" "$DCR_SERIALS" | wc -l' "$dir/two.pem")
    rc_is 'a second reading holds nothing of the first' 2 "${out//[[:space:]]/}"
}

test_only_an_expired_certificate_may_leave_the_crl() {
    # The database with another end for a certificate that the CRL lists, in both comparisons.
    local out what end want code alice dir=$E/expired
    mkdir -p "$dir"
    alice=$(lib_run 'darban_norm_serial "$2"' "$(serial_of "$PKI/issued/alice.crt")")
    crl_of "$dir/without.pem"
    cp "$PKI/index.txt" "$dir/index.before"
    easyrsa revoke alice >/dev/null 2>&1
    crl_of "$CRL"
    while read -r end want what; do
        awk -F '\t' -v end="$end" 'BEGIN {OFS="\t"} $6=="/CN=alice" {if (end == "gone") next; $2=end} {print}' "$dir/index.before" >"$PKI/index.txt"
        if [[ $want == named ]]; then want=$alice; else want=''; fi
        for code in 'darban_crl_unknown_serials "$DARBAN_CRL"' 'darban_crl_dropped_serials "$2"'; do
            out=$(lib_run "$code" "$dir/without.pem"); rc_is "$what: ${code%% *} compares" 0 "$?"
            rc_is "$what: ${code%% *}" "$want" "$out"
        done
    done <<'CASES'
200101000000Z allowed one that has ended may
491231235959Z named one that has not may not
never named nor may one whose end cannot be read
gone named nor one the database does not know
CASES
}

# A darban-core that reads everything as the real one, but the serials of a CRL, to list or to compare them, only until
# $E/no-serials is there.
core_without_serials() {
    printf '#!/usr/bin/env bash\nif [[ " $* " == *" --"@(serials|published|view unknown)" "* && -e "%s" && " $* " == *" $(cat "%s") "* ]]; then exit 1; fi\nexec "%s" "$@"\n' "$E/no-serials" "$E/no-serials" "$E/lib/darban-core" >"$E/core-stub"
    chmod 755 "$E/core-stub"
}

test_a_comparison_of_crls_that_fails_is_never_an_agreement() {
    # What cannot be read is no proof that nothing was un-revoked: each comparison fails, and nothing is published.
    local out dir=$E/compare code
    mkdir -p "$dir"
    crl_of "$dir/new.pem"
    cp "$CRL" "$E/crl.keep"
    core_without_serials
    for code in darban_crl_unknown_serials darban_crl_dropped_serials; do
        out=$(lib_run "$code"' "$2"' "$dir/new.pem"); rc_is "$code: all is read" 0 "$?"
        mv "$PKI/index.txt" "$PKI/index.saved"
        out=$(lib_run "$code"' "$2"' "$dir/new.pem"); rc_not0 "$code: a database that is missing" "$?"
        mv "$PKI/index.saved" "$PKI/index.txt"
        printf '%s' "$dir/new.pem" >"$E/no-serials"
        out=$(lib_run 'DARBAN_CORE=$E/core-stub; '"$code"' "$2"' "$dir/new.pem"); rc_not0 "$code: a CRL whose serials cannot be read" "$?"
        rm -f "$E/no-serials"
        # An answer that does not say the two were compared, and no darban-core at all.
        printf '#!/usr/bin/env bash\nexit 0\n' >"$E/core-silent"; chmod 755 "$E/core-silent"
        out=$(lib_run 'DARBAN_CORE=$E/core-silent; '"$code"' "$2"' "$dir/new.pem"); rc_not0 "$code: an answer that says nothing" "$?"
        out=$(lib_run 'DARBAN_CORE=$E/none; '"$code"' "$2"' "$dir/new.pem"); rc_not0 "$code: without darban-core" "$?"
    done
    printf '%s' "$CRL" >"$E/no-serials"
    out=$(lib_run 'DARBAN_CORE=$E/core-stub; darban_crl_dropped_serials "$2"' "$dir/new.pem"); rc_not0 'the published CRL whose serials cannot be read' "$?"
    out=$(lib_run 'DARBAN_CORE=$E/core-stub; darban_publish_crl "$2"' "$dir/new.pem"); rc_is 'then nothing is published' 1 "$?"
    has 'and it says why' 'Could not compare the new CRL with the published CRL; not publishing.' "$out"
    ok_if 'the CRL stays as it was' cmp -s "$CRL" "$E/crl.keep"
}

test_the_dates_of_a_crl_are_judged_together() {
    # darban-core answers with dates no openssl would write, so that each part of the check stands alone.
    local out now=1800000000 last next want what
    cat >"$E/core-stub" <<'STUB'
#!/usr/bin/env bash
if [[ "$1 $2" == 'cert crl' ]]; then printf 'crl\t%s\t%s\tok\n' "$FAKE_LAST" "$FAKE_NEXT"; fi
STUB
    chmod 755 "$E/core-stub"
    while read -r last next want what; do
        out=$(FAKE_LAST=$last FAKE_NEXT=$next FAKE_NOW=$now lib_run 'DARBAN_CORE=$E/core-stub; date() { echo "$FAKE_NOW"; }; darban_verify_crl "$2"' "$CRL")
        rc_is "$what" "$want" "$?"
    done <<CASES
$((now - 10)) $((now + 10)) 0 a CRL that holds now is good
$((now + 300)) $((now + 900)) 0 one that begins within five minutes is good, for clocks that differ
$((now + 301)) $((now + 900)) 1 one that begins later is not
$((now - 10)) $now 1 one that ends now is not
$((now + 200)) $((now + 100)) 1 one that ends before it begins is not
CASES
}

test_publishing_a_crl_never_half_succeeds() {
    local out dir=$E/publish
    mkdir -p "$dir"
    easyrsa build-client-full bob nopass >/dev/null 2>&1
    crl_of "$dir/before.pem"
    easyrsa revoke bob >/dev/null 2>&1
    crl_of "$dir/after.pem"
    cp "$CRL" "$E/crl.keep"
    # The published CRL does not list bob either, so only the check of the new one can see it.
    out=$(lib_run 'darban_publish_crl "$2"' "$dir/before.pem"); rc_is 'a CRL without a revoked client is refused' 1 "$?"
    ok_if 'before anything is put in place' cmp -s "$CRL" "$E/crl.keep"
    # Published first, so that the CRL in place is healthy and only the rename can be at fault.
    out=$(lib_run 'darban_publish_crl "$2"' "$dir/after.pem"); rc_is 'a complete one is published' 0 "$?"
    ok_if 'as it is' cmp -s "$CRL" "$dir/after.pem"
    crl_of "$dir/later.pem"
    out=$(lib_run 'mv() { return 1; }; darban_publish_crl "$2"' "$dir/later.pem"); rc_is 'a rename that fails is a failure' 1 "$?"
    has 'and said' 'Failed to publish CRL' "$out"
    ok_if 'the CRL stays as it was' cmp -s "$CRL" "$dir/after.pem"
    out=$(lib_run 'mv() { echo broken >"${*: -1}"; }; darban_publish_crl "$2"' "$dir/later.pem"); rc_is 'a CRL that arrives broken is a failure' 1 "$?"
    has 'found by reading it again' 'Published CRL failed post-publication verification.' "$out"
}

# Another CA in $E/other-ca, whose CRL $E/other-ca/crl.pem revokes serial 0C, and which server.conf trusts beside this one.
other_ca_here() {
    local dir=$E/other-ca
    mkdir -p "$dir/issued" "$dir/private"
    openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -keyout "$dir/private/ca.key" -out "$dir/ca.crt" \
        -subj /CN=OldCA -days 3650 >/dev/null 2>&1
    printf 'R\t491231235959Z\t250101000000Z\t0C\tunknown\t/CN=old-client\n' >"$dir/index.txt"
    echo 1000 >"$dir/crlnumber"
    (cd "$dir" && openssl ca -batch -config "$E/openssl.cnf" -gencrl -out crl.pem 2>/dev/null)
    cat "$PKI/ca.crt" "$dir/ca.crt" >"$E/server/two-cas.crt"
    sed -i "s#^ca .*#ca $E/server/two-cas.crt#" "$SERVER_CONF"
}
crls_in() { grep -c -- '-----BEGIN X509 CRL-----' "$1"; }
other_crl_kept() {
    # The CRL of the other CA is in the published file, line by line as that CA made it, and OpenVPN's file has two.
    [[ $(crls_in "$CRL") == 2 && $(cat "$CRL") == *"$(cat "$E/other-ca/crl.pem")"* ]]
}

test_the_crls_of_other_cas_stay_when_one_is_published() {
    # server.conf may trust a second CA, whose CRL is in the same file. Each thing that publishes a CRL here keeps it.
    local out dir=$E/several serial order
    mkdir -p "$dir"
    other_ca_here
    crl_of "$dir/own.pem"
    cat "$dir/own.pem" "$E/other-ca/crl.pem" >"$dir/first.pem"
    cat "$E/other-ca/crl.pem" "$dir/own.pem" >"$dir/second.pem"
    for order in first second; do
        cp "$dir/$order.pem" "$CRL"
        out=$(lib_verify); rc_is "a file of two CRLs passes the check, this CA's $order" 0 "$?"
        out=$(lib_run 'darban_publish_crl "$2"' "$dir/own.pem"); rc_is 'a CRL is published' 0 "$?"
        ok_if 'and the one of the other CA stays' other_crl_kept
    done
    out=$(maintain --renew); rc_is 'a renewal' 0 "$?"
    ok_if 'keeps it' other_crl_kept
    menu '1\nbob\n0\n' >/dev/null
    serial=$(serial_of "$PKI/issued/$(cn_of bob).crt")
    cat "$E/other-ca/crl.pem" "$dir/own.pem" >"$CRL"
    out=$(revoke_menu bob)
    has 'a client is revoked' 'bob is revoked.' "$out"
    ok_if 'its serial is on the CRL of this CA' crl_lists "$CRL" "$serial"
    ok_if 'and the other CRL stays' other_crl_kept

    # What cannot be read is not left out unsaid.
    cp "$CRL" "$E/crl.keep"
    easyrsa gen-crl
    printf '#!/usr/bin/env bash\nif [[ $2 == crl-others ]]; then exit 1; fi\nexec "%s" "$@"\n' "$E/lib/darban-core" >"$E/core-stub"; chmod 755 "$E/core-stub"
    out=$(lib_run 'DARBAN_CORE=$E/core-stub; darban_publish_crl "$2"' "$PKI/crl.pem"); rc_is 'other CRLs that cannot be read stop it' 1 "$?"
    has 'and it says why' 'The CRLs of other CAs in the published file could not be read, so nothing is published.' "$out"
    ok_if 'the file stays as it was' cmp -s "$CRL" "$E/crl.keep"
    out=$(lib_run 'DARBAN_CORE=$E/none; darban_crl_others'); rc_not0 'nor is there an answer without darban-core' "$?"

    # A server that trusts this CA alone has no use for another CRL.
    sed -i "s#^ca .*#ca $PKI/ca.crt#" "$SERVER_CONF"
    out=$(lib_run 'darban_publish_crl "$2"' "$PKI/crl.pem"); rc_is 'with one CA' 0 "$?"
    ok_if 'the file is its CRL' cmp -s "$CRL" "$PKI/crl.pem"
}

test_diagnostics_name_a_ca_without_a_crl() {
    local out
    lacks 'a server with one CA has no such line' 'has no CRL of another CA' "$(mgr status)"
    other_ca_here
    out=$(mgr status)
    has 'a CA whose CRL is not in the file is named' 'has no CRL of another CA that server.conf trusts, OldCA (ID ' "$out"
    has 'with what to do' 'add the CRL of that CA to the end of the file' "$out"
    has 'and the CRL of this tool is judged by itself' 'Published CRL valid and complete' "$out"
    cat "$E/other-ca/crl.pem" >>"$CRL"
    out=$(mgr status)
    lacks 'with its CRL there is nothing to say' 'has no CRL of another CA' "$out"
    has 'and the CRL passes' 'Published CRL valid and complete' "$out"
}

# Publishes a CRL of 90 days, so that a new one always differs from it: the real Easy-RSA gives a CRL no number and
# signs with RSA, so two made in one second with the same end are the same bytes.
publish_90_days() { crl_of "$CRL" -crldays 90; cp "$CRL" "$E/crl.keep"; }

# From here Easy-RSA makes the CRL that is in this file, whatever the database says.
easyrsa_makes() {
    cp "$1" "$E/planned.pem"
    mv "$E/bin/easyrsa" "$E/bin/easyrsa.real"
    printf '#!/usr/bin/env bash\nif [[ $1 == gen-crl ]]; then cp "%s" "$EASYRSA_PKI/crl.pem"; else exec "%s" "$@"; fi\n' "$E/planned.pem" "$E/bin/easyrsa.real" >"$E/bin/easyrsa"
    chmod 755 "$E/bin/easyrsa"
}
easyrsa_again() { mv "$E/bin/easyrsa.real" "$E/bin/easyrsa"; }

test_the_daily_check_renews_60_days_ahead() {
    local out dir=$E/renew
    mkdir -p "$dir"
    publish_90_days
    out=$(maintain --check); rc_is 'a CRL with 90 days left passes' 0 "$?"
    lacks 'without a warning' 'WARNING' "$out"
    out=$(maintain --auto); rc_is 'the timer has nothing to do' 0 "$?"
    has 'and says so' 'renewal is not due' "$out"
    ok_if 'the CRL stays' cmp -s "$CRL" "$E/crl.keep"
    out=$(maintain --renew); rc_is 'by hand it renews all the same' 0 "$?"
    if cmp -s "$CRL" "$E/crl.keep"; then result 0 'with a new CRL'; else result 1 'with a new CRL'; fi

    crl_of "$dir/short.pem" -crldays 30
    cp "$dir/short.pem" "$CRL"
    out=$(maintain --check); rc_is 'a CRL with 30 days left is still good' 0 "$?"
    has 'and a renewal is due' 'WARNING: CRL expires within 60 days' "$out"
    out=$(FAIL_GENCRL=1 maintain --auto); rc_is 'a renewal that fails is a failure' 1 "$?"
    has 'and said' 'CRL generation failed. Existing published CRL was not replaced.' "$out"
    easyrsa_makes "$dir/short.pem"
    out=$(maintain --auto); rc_is 'so is one that makes another short CRL' 1 "$?"
    has 'which is not published' 'Generated CRL has less than 60 days validity; publication blocked.' "$out"
    easyrsa_again
    ok_if 'the CRL stays through both' cmp -s "$CRL" "$dir/short.pem"
    out=$(maintain --auto); rc_is 'the timer renews it' 0 "$?"
    has 'and publishes' 'CRL published safely' "$out"
    lacks 'nothing is due any more' 'WARNING' "$(maintain --check)"

    # Easy-RSA says it made one, and it lists no client that is revoked.
    crl_of "$dir/without-alice.pem"
    easyrsa revoke alice >/dev/null 2>&1
    easyrsa_makes "$dir/without-alice.pem"
    out=$(maintain --renew); rc_is 'a CRL without a revoked client is a failure' 1 "$?"
    has 'found before it is published' 'Generated CRL invalid/incomplete; publication blocked.' "$out"
}

test_a_revocation_says_at_which_step_it_stopped() {
    # generate_and_publish_crl and revoke_and_publish: a step that fails is named by that step, and what comes after it
    # does not run.
    local out partial dir=$E/steps
    mkdir -p "$dir"
    publish_90_days
    out=$(FAIL_GENCRL=1 manager_run 'generate_and_publish_crl'); rc_is 'a CRL that was not made' 1 "$?"
    has 'is named' 'CRL generation failed; the previous CRL stays active.' "$out"
    out=$(manager_run 'generate_and_publish_crl ABCDEF'); rc_is 'a CRL without the client just revoked' 1 "$?"
    has 'is named too' 'The new CRL omits this client; it was not published.' "$out"
    ok_if 'neither is published' cmp -s "$CRL" "$E/crl.keep"

    out=$(manager_run 'run_easyrsa() { return 1; }; generate_and_publish_crl() { echo "published $1"; }; revoke_and_publish alice 02'); rc_is 'Easy-RSA refuses the revocation' 1 "$?"
    has 'and that is said' 'Easy-RSA revoke failed.' "$out"
    lacks 'no CRL is made' 'published' "$out"
    out=$(manager_run 'run_easyrsa() { return 0; }; generate_and_publish_crl() { echo "published $1"; }; revoke_and_publish alice "$2"' "$(serial_of "$PKI/issued/alice.crt")"); rc_is 'Easy-RSA says done and the database does not' 1 "$?"
    has 'and that is said too' 'The CA index did not mark the certificate revoked.' "$out"
    lacks 'no CRL is made then either' 'published' "$out"
    out=$(manager_run 'run_easyrsa() { return 0; }; index_state_of_serial() { echo R; }; generate_and_publish_crl() { echo "published $1"; }; revoke_and_publish alice 02'); rc_is 'a revocation' 0 "$?"
    has 'asks for a CRL that lists the client' 'published 02' "$out"
    partial=$(manager_run 'echo "$ACT_PARTIAL"')
    out=$(manager_run 'run_easyrsa() { return 0; }; index_state_of_serial() { echo R; }; generate_and_publish_crl() { return 1; }; revoke_and_publish alice 02'); rc_is 'revoked in the CA only is done in part' "$partial" "$?"
    has 'and never called blocked' 'OpenVPN can still accept it' "$out"

    crl_of "$dir/without-alice.pem"
    easyrsa revoke alice >/dev/null 2>&1
    easyrsa_makes "$dir/without-alice.pem"
    out=$(manager_run 'generate_and_publish_crl'); rc_is 'a CRL that misses a revoked client' 1 "$?"
    has 'is found before it is published' 'The new CRL is invalid or incomplete; it was not published.' "$out"
}

test_the_repair_goes_by_the_crl_and_the_database() {
    local out partial expired=$E/expired.pem
    crl_of "$expired" -crl_lastupdate 20200101000000Z -crl_nextupdate 20200201000000Z
    # No client is revoked, so nothing is pending: only the check of the CRL can find it.
    cp "$expired" "$CRL"
    out=$(mgr repair-crl); rc_is 'an expired CRL is repaired' 0 "$?"
    has 'and that is said' 'The CRL is repaired.' "$out"
    out=$(maintain --check); rc_is 'it is healthy again' 0 "$?"

    publish_90_days
    out=$(manager_run 'revocation_pending_names() { return 1; }; act_repair_crl'); rc_is 'a database that cannot be read ends the repair' 1 "$?"
    has 'and that is said too' 'Could not read the CA index.' "$out"
    ok_if 'the CRL stays' cmp -s "$CRL" "$E/crl.keep"

    partial=$(manager_run 'echo "$ACT_PARTIAL"')
    cp "$expired" "$CRL"
    out=$(manager_run 'finish_revoked_shares() { return 1; }; act_repair_crl'); rc_is 'a link that could not be deleted leaves it done in part' "$partial" "$?"
    out=$(maintain --check); rc_is 'the CRL is repaired all the same' 0 "$?"
}

test_index_rollback_cannot_unrevoke() {
    local out rc serial
    snapshot_index
    serial=$(serial_of "$PKI/issued/alice.crt")
    out=$(revoke_menu alice)
    ok_if 'alice is on the CRL' crl_lists "$CRL" "$serial"
    cp "$CRL" "$E/crl.keep"
    restore_index

    out=$(maintain --check); rc=$?
    rc_not0 'check detects the rollback (C-01)' "$rc"
    has 'check explains the rollback' 'looks older than the published CRL' "$out"
    out=$(maintain --auto); rc=$?
    rc_not0 'timer run refuses (C-01)' "$rc"
    has 'timer run refuses to un-revoke' 'would un-revoke' "$out"
    ok_if 'CRL unchanged after the timer run' cmp -s "$CRL" "$E/crl.keep"
    out=$(maintain --renew); rc=$?
    rc_not0 'manual renew refuses without the flag' "$rc"
    ok_if 'CRL unchanged after renew' cmp -s "$CRL" "$E/crl.keep"
    has 'header shows the problem' 'problem' "$(menu '0\n')"
    out=$(mgr repair-crl); rc=$?
    rc_not0 'repair refuses too' "$rc"
    ok_if 'CRL unchanged after repair' cmp -s "$CRL" "$E/crl.keep"

    out=$(menu '1\nbob\n0\n')
    cp "$PKI/index.txt" "$E/index.mid"
    out=$(revoke_menu bob)
    has 'revoke stops before the permanent step' 'No changes made' "$out"
    ok_if 'revoke changed nothing in the index' cmp -s "$PKI/index.txt" "$E/index.mid"

    out=$(maintain --auto --allow-crl-shrink); rc_is 'override is not accepted on --auto' 2 "$?"
    out=$(DARBAN_ALLOW_CRL_SHRINK=1 maintain --renew); rc=$?
    rc_not0 'override cannot come from the environment' "$rc"
    ok_if 'CRL still unchanged' cmp -s "$CRL" "$E/crl.keep"
    out=$(maintain --renew --allow-crl-shrink); rc=$?
    rc_is 'explicit override publishes' 0 "$rc"
    has 'override names what it un-revokes' 'explicitly un-revoking' "$out"
    rc_is 'override leaves no revoked entries' 0 "$(crl_count "$CRL")"
    out=$(maintain --check); rc_is 'state is consistent after the override' 0 "$?"
}

test_expired_revoked_entry_may_leave_the_crl() {
    local out rc serial
    serial=$(serial_of "$PKI/issued/alice.crt")
    out=$(revoke_menu alice)
    ok_if 'alice is on the CRL' crl_lists "$CRL" "$serial"
    # The database now says this certificate has long expired and drops it from future CRLs.
    awk -F '\t' 'BEGIN {OFS="\t"} $6=="/CN=alice" {$1="E"; $2="200101000000Z"; $3=""} {print}' "$PKI/index.txt" > "$PKI/index.new"
    mv "$PKI/index.new" "$PKI/index.txt"
    out=$(maintain --check); rc=$?
    rc_is 'an expired certificate on the CRL is not a rollback' 0 "$rc"
    out=$(maintain --renew); rc=$?
    rc_is 'renew may omit an expired certificate' 0 "$rc"
    rc_is 'expired entry left the CRL' 0 "$(crl_count "$CRL")"
}

test_crl_bad_signature_is_rejected() {
    # OpenSSL 3.0 may print "verify failure" and exit 0: neither Diagnostics nor the maintainer may accept it.
    local out
    openssl crl -in "$CRL" -badsig -out "$E/bad-signature.pem"
    cp "$E/bad-signature.pem" "$CRL"
    out=$(lib_verify); rc_is 'a parseable CRL with a bad signature is rejected' 1 "$?"
    has 'the signature failure is named' 'CRL signature verification failed' "$out"
    out=$(maintain --check); rc_is 'the maintainer refuses it too' 1 "$?"
    out=$(mgr status); rc_is 'Diagnostics refuse it too' 1 "$?"
    has 'Diagnostics name the signature failure' 'CRL signature verification failed' "$out"
}

test_garbage_published_crl_never_blocks_repair() {
    local out rc
    echo garbage > "$CRL"
    out=$(maintain --check); rc=$?
    rc_not0 'garbage CRL detected' "$rc"
    out=$(revoke_menu alice)
    has 'emergency revoke still works' 'alice is revoked.' "$out"
    out=$(maintain --check); rc_is 'CRL healthy again' 0 "$?"
}

test_dotted_name_is_fully_managed() {
    local out serial
    easyrsa build-client-full john.doe nopass
    publish_now
    serial=$(serial_of "$PKI/issued/john.doe.crt")
    out=$(mgr list)
    has 'list shows the dotted name (C-02)' 'john.doe' "$out"
    has 'list counts it' '2 valid' "$out"
    has 'header agrees with the list' '2 valid' "$(menu '0\n')"
    out=$(menu '5\njohn.doe\n2\n0\n')
    has 're-export works' 'Profile for "john.doe" rebuilt' "$out"
    ok_if 'profile written' test -s "$E/clients/john.doe.ovpn"
    has 'download offers it' 'john.doe' "$(menu '5\n\n0\n')"
    out=$(revoke_menu john.doe)
    has 'revoke works' 'john.doe is revoked.' "$out"
    ok_if 'CRL lists it' crl_lists "$CRL" "$serial"
    out=$(menu "1\n$(printf 'x%.0s' $(seq 1 65))\n\n0\n")
    has 'a new name has its limits' 'Use 1-64 characters' "$out"
}

test_reissued_name_revokes_the_valid_certificate() {
    local out old_serial new_serial
    old_serial=$(serial_of "$PKI/issued/alice.crt")
    easyrsa revoke alice; publish_now
    easyrsa build-client-full alice nopass
    new_serial=$(serial_of "$PKI/issued/alice.crt")
    out=$(mgr list)
    has 'list shows the valid certificate (C-02)' 'VALID' "$out"
    lacks 'the default list leaves the history out' 'REVOKED' "$out"
    has 'list --all shows the revoked history' 'REVOKED' "$(mgr list --all)"
    out=$(menu '5\nalice\n2\n0\n')
    has 're-export works' 'Profile for "alice" rebuilt' "$out"
    grep -q "$(openssl x509 -in "$PKI/issued/alice.crt" -outform PEM | sed -n 2p)" "$E/clients/alice.ovpn"
    rc_is 'the profile holds the new certificate' 0 "$?"
    out=$(revoke_menu alice)
    has 'revoke works' 'alice is revoked.' "$out"
    ok_if 'CRL lists the new serial' crl_lists "$CRL" "$new_serial"
    ok_if 'CRL keeps the old serial' crl_lists "$CRL" "$old_serial"
    rc_is 'both records are revoked' RR "$(state_row alice)"
    out=$(menu '4\n0\n')
    has 'nothing left to revoke' 'No clients are available' "$out"
}

test_stale_certificate_file_is_refused_with_a_reason() {
    local out
    cp "$PKI/issued/alice.crt" "$E/old.crt"
    easyrsa revoke alice; publish_now
    easyrsa build-client-full alice nopass
    # The file on disk is the OLD, revoked certificate, while the index lists a new valid one.
    cp "$E/old.crt" "$PKI/issued/alice.crt"
    out=$(menu '4\n0\n')
    has 'revoke explains (C-02)' 'is not the certificate the CA lists as valid' "$out"
    out=$(menu '5\n0\n')
    has 're-export explains' 'is not the certificate the CA lists as valid' "$out"
    ok_if 'no profile built from the revoked certificate' test ! -e "$E/clients/alice.ovpn"
    has 'list explains' 'cannot be revoked here' "$(mgr list)"
}

test_blocked_valid_certificates_are_visible() {
    local out
    # This builds states the real Easy-RSA refuses to create: a repeated name and a name with a space.
    if [[ -n ${DARBAN_REAL_EASYRSA:-} ]]; then skip_here 'the real Easy-RSA refuses to build a repeated name or a name with a space'; return 0; fi
    easyrsa build-client-full bob nopass
    rm "$PKI/issued/bob.crt"
    easyrsa build-client-full carol nopass
    easyrsa build-client-full carol nopass
    bash -c 'cd "$EASYRSA_PKI"
        openssl req -new -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -keyout private/x.key -out x.csr -subj "/CN=has space" 2>/dev/null
        openssl ca -batch -config openssl.cnf -extensions client -in x.csr -out x.crt -notext -days 825 2>/dev/null
        rm -f x.csr x.crt issued/[0-9A-F]*.pem'
    # A second server-capable certificate that is not the one OpenVPN runs with.
    easyrsa build-server-full spare nopass
    out=$(mgr list)
    has 'missing file: listed (C-02)' 'bob' "$out"
    has 'missing file: explained' 'bob cannot be revoked here: pki/issued/bob.crt is missing' "$out"
    has 'duplicate valid: explained' 'carol cannot be revoked here: several valid' "$out"
    has 'unsupported name: listed' 'has space' "$out"
    has 'unsupported name: explained' 'has space cannot be revoked here' "$out"
    has 'server-capable: explained' 'spare cannot be revoked here: this certificate can act as a server' "$out"
    has 'list count matches every valid record' '6 valid' "$out"
    has 'header count matches the list' '6 valid' "$(menu '0\n')"
    out=$(menu '4\n\n0\n')
    has 'picker still offers alice' 'alice' "$out"
    has 'picker gives the reasons apart' 'Valid, but not available for this action:' "$out"
    has 'picker explains bob' 'bob: pki/issued/bob.crt is missing' "$out"
    out=$(menu '4\nbob\n\n0\n')
    has 'a blocked name cannot be picked' 'is not in the list above' "$out"
}

test_failed_crl_after_revoke_can_be_finished() {
    local out rc serial
    menu '5\nalice\n2\n0\n' >/dev/null
    ok_if 'export exists' test -s "$E/clients/alice.ovpn"
    serial=$(serial_of "$PKI/issued/alice.crt")
    out=$(printf '4\nalice\nalice\n0\n' | FAIL_GENCRL=1 bash "$E/manager.sh" 2>&1)
    has 'the failure is urgent (R-03)' 'OpenVPN can still accept it' "$out"
    has 'the next step is named' 'sudo darban repair-crl' "$out"
    lacks 'no false success' 'alice is revoked.' "$out"
    rc_is 'the CA already marked it' R "$(state_row alice)"

    out=$(menu '0\n')
    has 'header names the client after a restart' 'NOT blocked yet: alice' "$out"
    has 'list names the client' 'NOT blocked yet: alice' "$(mgr list)"
    has 'status names the client' 'NOT blocked yet: alice' "$(mgr status)"
    has 'revoke menu points to the repair' 'Finish this first' "$(menu '4\n0\n')"

    out=$(FAIL_GENCRL=1 mgr repair-crl); rc=$?
    rc_not0 'a failed repair reports failure' "$rc"
    has 'still pending after the failed repair' 'NOT blocked yet: alice' "$(menu '0\n')"
    ok_if 'export kept until the repair succeeds' test -s "$E/clients/alice.ovpn"

    : > "$STUB_LOG"
    out=$(mgr repair-crl); rc=$?
    rc_is 'repair succeeds' 0 "$rc"
    has 'repair reports success' 'The CRL is repaired.' "$out"
    ok_if 'CRL now lists the client' crl_lists "$CRL" "$serial"
    ok_if 'server copy deleted' test ! -e "$E/clients/alice.ovpn"
    has 'the session step runs' 'cannot start new connections' "$out"
    grep -q 'CRL repaired' "$STUB_LOG"; rc_is 'repair is audited' 0 "$?"
    out=$(menu '0\n')
    lacks 'alert gone' 'NOT blocked' "$out"
    has 'header healthy' 'valid' "$out"
    has 'a second repair has nothing to do' 'Nothing to repair' "$(mgr repair-crl)"
}

test_repair_runs_from_the_settings_menu() {
    local out
    printf '4\nalice\nalice\n0\n' | FAIL_GENCRL=1 bash "$E/manager.sh" >/dev/null 2>&1
    out=$(menu '8\n2\n\n0\n')
    has 'menu item exists' 'Fix the blocklist (CRL), or finish a revocation' "$out"
    has 'menu item repairs' 'The CRL is repaired.' "$out"
}

test_timer_repair_leaves_a_visible_unfinished_revocation() {
    local out rc
    menu '5\nalice\n2\n0\n' >/dev/null
    printf '4\nalice\nalice\n0\n' | FAIL_GENCRL=1 bash "$E/manager.sh" >/dev/null 2>&1
    out=$(maintain --auto); rc=$?
    rc_is 'timer repairs the CRL' 0 "$rc"
    ok_if 'export is still there' test -s "$E/clients/alice.ovpn"
    out=$(menu '0\n')
    lacks 'nothing is pending any more' 'NOT blocked' "$out"
    has 'the leftover is flagged' 'profile still on server: alice' "$out"
    out=$(mgr repair-crl); rc=$?
    rc_is 'repair finishes it' 0 "$rc"
    ok_if 'server copy deleted' test ! -e "$E/clients/alice.ovpn"
    has 'the session step runs' 'cannot start new connections' "$out"
    has 'completion is reported' 'unfinished revocation is complete' "$out"
}

test_restart_from_settings() {
    local out
    : > "$STUB_LOG"
    out=$(menu '8\n3\n1\n0\n0\n')
    has 'menu item exists' '3  Restart OpenVPN' "$out"
    has 'it warns about all users' 'drops ALL connected VPN users' "$out"
    has 'option 1 cancels' 'Cancelled; nothing changed' "$out"
    if grep -q 'systemctl restart' "$STUB_LOG"; then result 0 'option 1 does not restart'; else result 1 'option 1 does not restart'; fi

    out=$(menu '8\n3\n2\n0\n0\n')
    has 'option 2 restarts and checks the port' 'listening on UDP 1194' "$out"
    grep -q 'systemctl restart' "$STUB_LOG"; rc_is 'the service was restarted' 0 "$?"
    grep -q 'OpenVPN restarted from the menu' "$STUB_LOG"; rc_is 'the restart is audited' 0 "$?"

    out=$(printf '8\n3\n2\n0\n0\n' | FAIL_RESTART=1 bash "$E/manager.sh" 2>&1)
    has 'a failed restart is urgent and names the log' 'journalctl -u openvpn-server@server.service' "$out"
    lacks 'a failed restart reports no success' 'listening on UDP' "$out"
    grep -q 'restart from the menu FAILED' "$STUB_LOG"; rc_is 'the failure is audited' 0 "$?"
}

test_revoked_name_can_be_issued_again() {
    local out old new id
    old=$(serial_of "$PKI/issued/alice.crt")
    revoke_menu alice >/dev/null

    out=$(menu '1\nalice\n0\n')
    has 'no question is asked: one line explains it' 'old .ovpn files stay blocked' "$out"
    lacks 'nothing to confirm' 'Choose [1-2' "$out"
    has 'the new certificate is issued' 'Client "alice" created and verified' "$out"
    id=$(cn_of alice)
    [[ $id =~ ^[23456789abcdefghjkmnpqrstuvwxyz]{16}$ ]]; rc_is 'under a random ID of its own (#110)' 0 "$?"
    ok_if 'a new profile is written' test -s "$E/clients/$id.ovpn"
    new=$(serial_of "$PKI/issued/$id.crt")
    [[ $new != "$old" ]]; rc_is 'the new certificate has its own serial' 0 "$?"
    rc_is 'the old certificate stays revoked' R "$(state_row alice)"
    rc_is 'the new one is valid' V "$(state_row "$id")"
    ok_if 'the CRL still lists the old serial' crl_lists "$CRL" "$old"
    if crl_lists "$CRL" "$new"; then result 0 'the CRL does not list the new serial'; else result 1 'the CRL does not list the new serial'; fi
    out=$(maintain --check); rc_is 'the CRL stays healthy' 0 "$?"
    grep -q "client created again with a used name: alice ($id)" "$STUB_LOG"; rc_is 'reuse is audited' 0 "$?"

    out=$(menu '1\nalice\n\n0\n')
    has 'a name with a valid certificate is refused' 'it still has a valid certificate' "$out"

    out=$(revoke_menu alice)
    has 'the new certificate can be revoked too, by its name' 'alice is revoked.' "$out"
    rc_is 'it is revoked' R "$(state_row "$id")"
    ok_if 'the CRL lists both serials' crl_lists "$CRL" "$new"
}

test_a_new_client_has_a_random_id_and_a_name_in_any_language() {
    # #110: a new client's ID, the common name of its certificate, is random, and names its files and record; its
    # name, in any language, is in its record only. The menus show the name and take the name or the ID. Its profile
    # is offered under its name in Latin letters, or darban- and the start of its ID when nothing is left.
    local out id latin
    out=$(menu '1\nعلی\n0\n')
    has 'a name in Persian is taken' 'Client "علی" created and verified' "$out"
    id=$(cn_of 'علی')
    [[ $id =~ ^[23456789abcdefghjkmnpqrstuvwxyz]{16}$ ]]; rc_is 'its ID is random, without look-alike letters' 0 "$?"
    rc_is 'it is the common name of the certificate' V "$(state_row "$id")"
    ok_if 'its files are named by the ID' test -s "$E/clients/$id.ovpn"
    has 'its record keeps the name' 'name=علی' "$(cat "$E/varlib/clients/$id")"
    has 'the list shows the name' 'علی' "$(mgr list)"
    has 'the download command saves it under darban- and the start of its ID' "Downloads/darban-${id:0:6}.ovpn" "$out"
    has 'and the OpenVPN app shows that name' "setenv FRIENDLY_NAME \"darban-${id:0:6}\"" "$(cat "$E/clients/$id.ovpn")"
    out=$(menu "5\n$id\n2\n0\n")
    has 'it can be picked by its ID' 'Kept on the server' "$out"
    out=$(menu '5\nعلی\n2\n0\n')
    has 'and by its name' 'Kept on the server' "$out"

    out=$(menu "1\nAli's phone\n0\n")
    latin=$(cn_of "Ali's phone")
    has 'a Latin name is offered with its letters' 'Downloads/Ali-s-phone.ovpn' "$out"
    has 'and the app shows it' 'setenv FRIENDLY_NAME "Ali-s-phone"' "$(cat "$E/clients/$latin.ovpn")"
    has 'a name in use is refused' 'it still has a valid certificate' "$(menu "1\nAli's phone\n\n0\n")"
}

test_a_new_client_never_takes_the_files_of_an_old_one() {
    # #110: a new client gets an ID of its own, so what an earlier certificate of its name left never stands in its
    # way, nor goes with it.
    local out id
    revoke_menu alice >/dev/null
    mkdir -p "$PKI/reqs"; : > "$PKI/reqs/alice.req"
    out=$(menu '1\nalice\n0\n')
    has 'the name is given again' 'Client "alice" created and verified' "$out"
    id=$(cn_of alice)
    [[ $id != alice ]]; rc_is 'under another ID' 0 "$?"
    ok_if 'the old request file stays as it was' test -e "$PKI/reqs/alice.req"
    rc_is 'the old certificate stays revoked' R "$(state_row alice)"
    rc_is 'the new one is valid' V "$(state_row "$id")"
}

test_settings_of_an_old_name_never_reach_a_new_client() {
    # #110: per-client server settings are kept by ID; a client made again under a used name has a new one.
    local out
    revoke_menu alice >/dev/null
    mkdir -p "$E/server/ccd"; echo 'ifconfig-push 10.8.0.50 255.255.255.0' > "$E/server/ccd/alice"
    echo 'client-config-dir ccd' >> "$SERVER_CONF"
    out=$(menu '1\nalice\n0\n')
    has 'the client is created' 'Client "alice" created and verified' "$out"
    ok_if 'and its ID has no settings' test ! -e "$E/server/ccd/$(cn_of alice)"
}

test_case_warning_only_for_valid_clients() {
    local out
    if [[ ! -e "$PKI/issued/ALICE.crt" ]]; then
        out=$(menu '1\nALICE\n1\n\n0\n')
        has 'warns about a valid client with the same letters' 'differing only in letter case: alice' "$out"
    fi
    revoke_menu alice >/dev/null
    out=$(menu '1\nAlice\n0\n')
    lacks 'a revoked client does not cause the warning' 'letter case' "$out"
    has 'the client is created' 'Client "Alice" created and verified' "$out"
}

test_list_hides_revoked_unless_asked() {
    local out rc
    menu '1\nbob\n0\n' >/dev/null
    revoke_menu bob >/dev/null
    out=$(mgr list)
    lacks 'default list hides the revoked client' 'REVOKED' "$out"
    has 'default list still shows active clients' 'alice' "$out"
    has 'the summary still counts it' '1 valid · 1 revoked' "$out"
    has 'it says how to see them' 'sudo darban list --all' "$out"
    out=$(mgr list --all)
    has 'list --all shows it' 'REVOKED' "$out"
    has 'list --all names it' 'bob' "$out"
    has 'the header still counts it' '1 revoked' "$(menu '0\n')"
    out=$(mgr status --all); rc=$?
    rc_is '--all is refused elsewhere' 2 "$rc"
    revoke_menu alice >/dev/null
    out=$(mgr list)
    has 'only revoked clients: says so' 'No active clients' "$out"
    has 'only revoked clients: still counts them' '2 revoked' "$out"
}

list_sample() {
    # list_sample <part> <now>: a part of tests/fixtures/list-clients.txt, with what depends on the date put in: the last
    # day of alice's certificate and of carol-soon's, and the days that are left of each at <now>.
    local text soon=$SAMPLE_SOON alice=$SAMPLE_ALICE left
    text=$(awk -v part="== $1" '/^== / {on = $0 == part; next} on' "$HERE/fixtures/list-clients.txt")
    printf -v left '%5d' "$(( (alice - $2) / 86400 ))"
    text=${text//@LEFT-ALICE@/$left}
    printf -v left '%5d' "$(( (soon - $2) / 86400 ))"
    text=${text//@LEFT-SOON@/$left}
    # 2035-12-31, the last day of the others.
    printf -v left '%5d' "$(( (2082672000 - $2) / 86400 ))"
    text=${text//@LEFT@/$left}
    text=${text//@DAY-ALICE@/$(date -u -d "@$alice" +%F)}
    printf '%s' "${text//@DAY-SOON@/$(date -u -d "@$soon" +%F)}"
}
same_as_sample() {
    # same_as_sample <what> <part> <exit status> [--all]: darban list prints that part of the sample, and nothing else.
    local what=$1 part=$2 status=$3 before after out want
    before=$(date -u +%s)
    out=$(mgr list ${4:+"$4"}); out+=" (status $?)"
    after=$(date -u +%s)
    want="$(list_sample "$part" "$before") (status $status)"
    # The days left drop by one at one moment of the day: when the command ran across it, either number is right.
    if [[ $out != "$want" ]]; then want="$(list_sample "$part" "$after") (status $status)"; fi
    if [[ $out == "$want" ]]; then result 1 "$what"; return; fi
    result 0 "$what"
    diff <(printf '%s\n' "$want") <(printf '%s\n' "$out") | cat -A | sed 's/^/    | /' | head -40
}

test_list_table_is_the_sample() {
    # The whole table of darban list, against a written sample: every column, sign and line, in a UTF-8 locale and in C.
    local soon day locale SAMPLE_SOON SAMPLE_ALICE
    SAMPLE_ALICE=$(date -u -d "$(openssl x509 -in "$PKI/issued/alice.crt" -noout -enddate | sed 's/^notAfter=//')" +%s)
    SAMPLE_SOON=$(( $(date -u +%s) + 10 * 86400 + 43200 ))
    soon=$(date -u -d "@$SAMPLE_SOON" +%y%m%d%H%M%SZ)
    day=$(( ($(date -u +%s) - 7200) * 1000000 ))
    # Every kind of row: valid, expiring soon, expired by date and by state, revoked, a name issued again after its
    # revocation, a name too long for the column, Persian letters with a zero-width non-joiner, a byte that is not
    # UTF-8, the escapes OpenSSL writes, a date that cannot be read, valid names with no certificate file, and two
    # valid records of one name.
    {
        printf 'V\t351231000000Z\t\tA1\tunknown\t/CN=bob\n'
        printf 'V\t%s\t\tA2\tunknown\t/CN=carol-soon\n' "$soon"
        printf 'V\t200101000000Z\t\tA3\tunknown\t/CN=old-expired\n'
        printf 'E\t200101000000Z\t\tA4\tunknown\t/CN=e-state\n'
        printf 'R\t351231000000Z\t261101000000Z\tA5\tunknown\t/CN=dave\n'
        printf 'R\t351231000000Z\t261101000000Z\tA6\tunknown\t/CN=erin\n'
        printf 'V\t351231000000Z\t\tA7\tunknown\t/CN=erin\n'
        printf 'V\t351231000000Z\t\tA8\tunknown\t/CN=a-very-long-client-name-that-does-not-fit-the-column\n'
        printf 'V\t351231000000Z\t\tA9\tunknown\t/CN=\331\204\333\214\331\204\342\200\214\330\247\n'
        printf 'V\t351231000000Z\t\tAA\tunknown\t/CN=raw\377byte\n'
        printf 'V\t351231000000Z\t\tAB\tunknown\t/CN=x\\xD8\\xB9y\n'
        printf 'V\tgarbage\t\tAC\tunknown\t/CN=bad-date\n'
        printf 'V\t351231000000Z\t\tAD\tunknown\t/CN=twice\n'
        printf 'V\t351231000000Z\t\tAE\tunknown\t/CN=twice\n'
    } >>"$PKI/index.txt"
    mkdir -p "$E/clients" "$E/varlib/clients"
    printf 'client\n' >"$E/clients/bob.ovpn"
    printf 'client\n' >"$E/clients/dave.ovpn"
    : >"$E/clients/carol-soon.ovpn"
    printf 'last_seen=%s\n' "$day" >"$E/varlib/clients/bob"
    for locale in C.UTF-8 C; do
        LC_ALL=$locale same_as_sample "darban list in $locale is the sample" "$locale" 0
        LC_ALL=$locale same_as_sample "darban list --all in $locale is the sample" "$locale --all" 0 --all
    done
    # The check of the CA key that darban-core makes first, and what comes after it: one reason, and status 1.
    cp "$PKI/private/ca.key" "$E/ca.key.good"
    openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-256 -out "$PKI/private/ca.key" 2>/dev/null
    same_as_sample 'a CA key of another CA stops darban list' 'another CA key' 1
    openssl pkey -in "$E/ca.key.good" -aes256 -passout pass:secret -out "$PKI/private/ca.key" 2>/dev/null
    same_as_sample 'an encrypted CA key stops darban list' 'encrypted CA key' 1
    cp "$E/ca.key.good" "$PKI/private/ca.key"
    rm -f "$E/server/tls-crypt.key"
    same_as_sample 'a good CA key, then a missing tls-crypt key, stops darban list' 'no tls-crypt key' 1
}

test_menu_groups_profile_files_together() {
    local out
    out=$(menu '0\n')
    has 'creating a client comes first' '1  Create client' "$out"
    has 'who is connected sits with clients' '3  Connected now' "$out"
    has 'revoke ends the clients group' '4  Revoke client' "$out"
    has 'sharing has its own group' 'SHARING' "$out"
    has 'sharing is in that group' '5  Share a profile' "$out"
    has 'links and files are one item, with what it does' '6  Links and files (show, cancel, delete)' "$out"
    out=$(menu '7\n0\n0\n')
    has 'settings holds the address' 'Server address' "$out"
    has 'settings groups what sharing needs' $'SHARING\n    3  Shares expire after' "$out"
    has 'the link port is there' '4  Link port' "$out"
    has 'advanced comes last' '6  Advanced' "$out"
    lacks 'settings no longer holds maintenance' 'Restart OpenVPN' "$out"
    out=$(menu '8\n1\n0\n0\n')
    has 'maintenance runs diagnostics' 'Revocation (CRL)' "$out"
    has 'maintenance says what it is for' 'fix what a revocation left unfinished' "$out"
    out=$(menu '0\n')
    has 'a healthy blocklist is one word on the server line' 'blocklist ✓' "$(grep -E '^  Server' <<<"$out")"
    lacks 'and has no line of its own' 'Blocklist' "$out"
    has 'the hints are one line' 'An empty answer or Ctrl+C cancels' "$out"
    has 'the notice reads on or off' 'Update notice            off' "$(menu '9\n0\n0\n')"
    lacks 'maintenance no longer lists who is connected' '4  Connected now' "$(menu '8\n0\n0\n')"
}

test_links_and_files() {
    # Menu 6: open links, then files on the server. A row opens what can be done with it; its number alone
    # removes nothing.
    local out url
    start_links_stub
    menu '1\nbob\n0\n' >/dev/null
    url=$(menu '5\nalice\n1\n1\n0\n' | grep -oE 'https://[^ ]+/l/[0-9a-f]{64}')
    out=$(menu '6\n\n0\n')
    has 'it says how long each one stays' 'A link works until its time is up, or until the client connects.' "$out"
    has 'links have their own group' $'OPEN LINKS\n    1  alice' "$out"
    has 'with the time left' '24 h left' "$out"
    has 'and whether it was downloaded' 'not downloaded yet' "$out"
    has 'files have theirs' $'FILES ON THE SERVER\n    2  bob' "$out"
    out=$(menu '6\n1\n\n0\n')
    has 'a row shows what can be done' 'Show the link again and copy it' "$out"
    ok_if 'and choosing Back removes nothing' test -n "$(find "$E/links" -name '*.meta')"
    out=$(menu '6\n1\n1\n0\n')
    has 'the link is shown again' $'Link:\n'"$url" "$out"
    out=$(menu '6\n2\n1\n0\n')
    has 'a file shows its download commands again' 'USERPROFILE' "$out"
    ok_if 'and stays' test -s "$E/clients/$(cn_of bob).ovpn"
    out=$(menu '6\n2\n2\n2\n0\n')
    has 'a file is deleted after asking' "Deleted: $E/clients/$(cn_of bob).ovpn" "$out"
    ok_if 'it is gone' test ! -e "$E/clients/$(cn_of bob).ovpn"
    has 'a link is cancelled' 'Link for "alice" cancelled.' "$(menu '6\n1\n2\n0\n')"
    ok_if 'with its saved address' test -z "$(find "$E/link-urls" -type f)"
    has 'then the list is empty' 'No open links and no files on the server' "$(menu '6\n0\n')"
    stop_links_stub
}

test_setup_menu_and_commands() {
    local out rc
    out=$(menu '0\n')
    has 'the main menu offers setup' '9  Setup (update, uninstall, remove all)' "$out"
    out=$(menu '9\n0\n0\n')
    has 'setup shows the installed version' "installed: v$(cat "$REPO/VERSION")" "$out"
    has 'help names the commands' 'uninstall  remove this tool' "$(bash "$E/manager.sh" help </dev/null 2>&1)"
    [[ $(bash "$E/manager.sh" version </dev/null 2>&1) == "$(cat "$REPO/VERSION")" ]]; rc_is 'VERSION matches the manager' 0 "$?"
}

pack_release() {
    # The fixture as a release: an archive for each architecture, one with both as v1.0 downloads it, and checksums. It
    # has a library when the fixture has one: without it, it is a release of v1.0, which names no data format.
    local name release_parts=(setup VERSION)
    if [[ -d $E/fixture/lib ]]; then release_parts+=(lib); fi
    for name in darban-ovpn.tar.gz darban-ovpn-amd64.tar.gz darban-ovpn-arm64.tar.gz; do
        tar -C "$E/fixture" -czf "$RELEASE/$name" "${release_parts[@]}"
    done
    (cd "$RELEASE" && sha256sum darban-ovpn.tar.gz darban-ovpn-amd64.tar.gz darban-ovpn-arm64.tar.gz > SHA256SUMS)
}
fake_release() {
    # A release directory served by a stand-in curl; its installer only leaves a marker.
    local fixture=$E/fixture
    RELEASE=$E/release; MARKER=$E/installed
    mkdir -p "$fixture/setup" "$fixture/lib" "$RELEASE"
    # It reads the data format of this version.
    grep '^DARBAN_DATA_FORMAT=' "$REPO/lib/common.sh" > "$fixture/lib/common.sh"
    printf '#!/usr/bin/env bash\necho "installer ran" > "$MARKER"\n' > "$fixture/setup/install.sh"
    echo 9.9.9 > "$fixture/VERSION"
    pack_release
    echo 9.9.9 > "$RELEASE/VERSION"
    # A file the release does not have is an HTTP error, as from GitHub: curl's 22.
    cat > "$E/bin/curl" <<'STUB'
#!/usr/bin/env bash
out=''; url=''; hdr=''
while (( $# )); do case $1 in -o) out=$2; shift 2 ;; --proto|--proto-redir|--tlsv1.2|--retry|--max-time) if [[ $1 == --tlsv1.2 ]]; then shift; else shift 2; fi ;; -D) hdr=$2; shift 2 ;; -*) shift ;; *) url=$1; shift ;; esac; done
echo "curl $url" >> "$STUB_LOG"
if [[ -n ${hdr:-} && -n ${FAKE_HEADERS:-} ]]; then printf '%b' "$FAKE_HEADERS" > "$hdr"; fi
if [[ -n ${CURL_FAIL:-} ]]; then exit "${CURL_RC:-22}"; fi
[[ -e $RELEASE/${url##*/} ]] || exit 22
if [[ -n $out ]]; then cp "$RELEASE/${url##*/}" "$out"; else cat "$RELEASE/${url##*/}"; fi
STUB
    # The architecture of the server: FAKE_ARCH, amd64 when unset.
    cat > "$E/bin/dpkg" <<'STUB'
#!/usr/bin/env bash
if [[ ${1:-} == --print-architecture ]]; then echo "${FAKE_ARCH:-amd64}"; exit 0; fi
exec /usr/bin/dpkg "$@"
STUB
    chmod +x "$E/bin/curl" "$E/bin/dpkg"
    # The test user is not root; everything else in get.sh runs unchanged.
    sed -e 's/^\( *\)\[\[ \$EUID == 0 \]\] .*/\1:/' -e "s#^SERVER_CONF=.*#SERVER_CONF=$SERVER_CONF#" \
        -e "s#^TOOL=.*#TOOL=$E/fake-tool#" -e "s#^SETUP_RECORD=.*#SETUP_RECORD=$E/cfg/.server-setup-started#" \
        -e "s#^DATA_FORMAT_FILE=.*#DATA_FORMAT_FILE=$E/varlib/data-format#" -e "s#^LIBRARY=.*#LIBRARY=$E/lib/common.sh#" \
        -e "s#^INSTALL_RECORD=.*#INSTALL_RECORD=$E/install-record#" "$REPO/setup/get.sh" > "$E/get.sh"
    export RELEASE MARKER
}

test_get_sh_verifies_before_installing() {
    local out rc
    fake_release
    out=$(bash "$E/get.sh" 2>&1 </dev/null); rc=$?
    rc_is 'a good release installs' 0 "$rc"
    ok_if 'the installer ran' test -s "$MARKER"
    grep -q 'releases/latest/download/darban-ovpn-amd64.tar.gz' "$STUB_LOG"; rc_is 'default is the latest release' 0 "$?"
    if grep -q 'darban-ovpn.tar.gz' "$STUB_LOG"; then result 0 'only the archive of this architecture is downloaded'; else result 1 'only the archive of this architecture is downloaded'; fi

    rm -f "$MARKER"; : > "$STUB_LOG"
    out=$(bash "$E/get.sh" --version v1.2.3 2>&1 </dev/null)
    grep -q 'releases/download/v1.2.3/' "$STUB_LOG"; rc_is 'a version can be pinned' 0 "$?"
    : > "$STUB_LOG"
    out=$(bash "$E/get.sh" --version v1.2.3-rc.1 2>&1 </dev/null)
    grep -q 'releases/download/v1.2.3-rc.1/' "$STUB_LOG"; rc_is 'a pre-release can be pinned' 0 "$?"
    out=$(bash "$E/get.sh" --version 'v1;reboot' 2>&1 </dev/null); rc=$?
    rc_not0 'a malformed version is refused' "$rc"

    rm -f "$MARKER"
    echo tampered >> "$RELEASE/darban-ovpn-amd64.tar.gz"
    out=$(bash "$E/get.sh" 2>&1 </dev/null); rc=$?
    rc_not0 'a changed archive is refused' "$rc"
    has 'it says why' 'Checksum mismatch' "$out"
    ok_if 'the installer did not run' test ! -e "$MARKER"

    : > "$RELEASE/SHA256SUMS"
    out=$(bash "$E/get.sh" 2>&1 </dev/null); rc=$?
    rc_not0 'a release without a checksum is refused' "$rc"
    ok_if 'the installer did not run' test ! -e "$MARKER"

    fake_release
    CURL_FAIL=1 out=$(CURL_FAIL=1 bash "$E/get.sh" 2>&1 </dev/null); rc=$?
    rc_not0 'a failed download is reported' "$rc"
    ok_if 'the installer did not run' test ! -e "$MARKER"
}

test_get_sh_picks_the_archive_of_this_architecture() {
    # G2: darban-core is built for amd64 and arm64, so get.sh downloads the archive of this server's architecture,
    # and refuses any other before downloading anything.
    local out rc
    fake_release
    : > "$STUB_LOG"
    out=$(FAKE_ARCH=arm64 bash "$E/get.sh" 2>&1 </dev/null); rc=$?
    rc_is 'an arm64 server installs' 0 "$rc"
    grep -q 'releases/latest/download/darban-ovpn-arm64.tar.gz' "$STUB_LOG"; rc_is 'with the arm64 archive' 0 "$?"
    rm -f "$MARKER"; : > "$STUB_LOG"
    out=$(FAKE_ARCH=i386 bash "$E/get.sh" 2>&1 </dev/null); rc=$?
    rc_not0 'another architecture is refused' "$rc"
    has 'it says why' 'runs on amd64 and arm64 servers; this one is i386. Nothing was downloaded.' "$out"
    ok_if 'nothing was downloaded' test ! -s "$STUB_LOG"
    ok_if 'the installer did not run' test ! -e "$MARKER"
    # A release before v2.0 has one archive for every architecture, and going back to it still works.
    rm -f "$RELEASE/darban-ovpn-amd64.tar.gz" "$RELEASE/darban-ovpn-arm64.tar.gz"
    (cd "$RELEASE" && sha256sum darban-ovpn.tar.gz > SHA256SUMS)
    out=$(bash "$E/get.sh" --version v1.0.1 2>&1 </dev/null); rc=$?
    rc_is 'an older release installs' 0 "$rc"
    grep -q 'releases/download/v1.0.1/darban-ovpn.tar.gz' "$STUB_LOG"; rc_is 'from its one archive' 0 "$?"
    ok_if 'the installer ran' test -s "$MARKER"
}

test_get_sh_sets_up_a_server_only_when_there_is_none() {
    local out rc
    fake_release
    printf '#!/usr/bin/env bash\necho "server setup ran" >> "$MARKER.setup"\n' > "$E/fixture/setup/server-setup.sh"
    pack_release
    # The test has no terminal, so the fallback to the real terminal is replaced by the test's stdin.
    sed -i 's#</dev/tty#</dev/null#' "$E/get.sh"

    out=$(bash "$E/get.sh" 2>&1 </dev/null); rc=$?
    rc_is 'an existing server installs' 0 "$rc"
    ok_if 'an existing server skips the server setup' test ! -e "$MARKER.setup"
    ok_if 'the installer ran' test -s "$MARKER"

    rm -f "$MARKER"; mv "$SERVER_CONF" "$E/conf.keep"
    out=$(bash "$E/get.sh" 2>&1 </dev/null); rc=$?
    rc_is 'a cancelled server setup ends cleanly' 0 "$rc"
    ok_if 'a blank server runs the server setup' test -s "$MARKER.setup"
    ok_if 'no server: the installer does not run' test ! -e "$MARKER"
    mv "$E/conf.keep" "$SERVER_CONF"
}

test_update_from_the_menu() {
    local out
    fake_release
    # The installed copy of get.sh, as setup/install.sh places it.
    cp "$E/get.sh" "$E/lib/get.sh"
    # A final version, which is offered only final versions.
    set_installed_version 1.0.0
    out=$(menu '9\n2\n1\n0\n0\n')
    has 'the new version is offered' 'Install v9.9.9' "$out"
    has 'option 1 keeps this version' 'Cancelled; nothing changed' "$out"
    ok_if 'nothing was installed' test ! -e "$MARKER"

    set_installed_version "$(cat "$REPO/VERSION")"
    # A final version reads the VERSION of the latest release, a test version the list of all releases.
    echo "$(cat "$REPO/VERSION")" > "$RELEASE/VERSION"
    release_list "$(cat "$REPO/VERSION")"
    out=$(menu '9\n2\n0\n0\n')
    has 'same version: nothing to do' 'This is the latest version' "$out"
    set_installed_version 1.0.0
    echo 0.0.1 > "$RELEASE/VERSION"
    out=$(menu '9\n2\n0\n0\n')
    has 'an older release is never offered' 'This is the latest version' "$out"
    echo 'not a version' > "$RELEASE/VERSION"
    out=$(menu '9\n2\n0\n0\n')
    has 'a bad version file is refused' 'does not state a valid version' "$out"
    out=$(CURL_FAIL=1 CURL_RC=6 bash "$E/manager.sh" update </dev/null 2>&1)
    has 'no network is reported' 'Could not reach GitHub' "$out"
    out=$(CURL_FAIL=1 bash "$E/manager.sh" update </dev/null 2>&1)
    has 'no stable release is reported as that' 'No stable release is published yet' "$out"

    echo 9.9.9 > "$RELEASE/VERSION"
    out=$(bash "$E/manager.sh" update 2>&1 <<<'9.9.9')
    has 'confirming installs the release' 'Updated to v9.9.9' "$out"
    ok_if 'the installer ran' test -s "$MARKER"
}

test_uninstall_removes_only_the_tool() {
    local out rc lib=$E/fake-lib sbin=$E/fake-sbin units=$E/fake-units before
    mkdir -p "$lib" "$sbin" "$units"
    : > "$lib/common.sh"; : > "$sbin/darban"; : > "$sbin/darban-crl-maintain"
    : > "$units/darban-crl.timer"; : > "$units/darban-crl.service"
    : > "$units/openvpn-server@.service"
    sed -e "s#^LIB=.*#LIB=$lib#" -e "s#^SBIN=.*#SBIN=$sbin#" -e "s#^UNITS=.*#UNITS=$units#" \
        -e 's/^\[\[ \$EUID == 0 \]\] .*/:/' "$REPO/setup/uninstall.sh" > "$E/lib/uninstall.sh"
    uninstall_state_paths
    before=$(cat "$PKI/index.txt" "$CRL" "$SERVER_CONF" | sha256sum)

    out=$(bash "$E/lib/uninstall.sh" 2>&1 </dev/null); rc=$?
    rc_is 'the script alone needs --yes' 2 "$rc"
    ok_if 'nothing removed without --yes' test -e "$sbin/darban"

    out=$(menu '9\n5\n1\n0\n0\n')
    has 'the CRL consequence is stated' 'Nothing will renew the CRL' "$out"
    has 'option 1 keeps the tool' 'Cancelled; nothing changed' "$out"
    ok_if 'nothing removed on No' test -e "$sbin/darban"

    out=$(bash "$E/manager.sh" uninstall 2>&1 <<<'uninstall')
    has 'confirming removes the tool' 'was removed' "$out"
    ok_if 'the tool is gone' test ! -e "$sbin/darban"
    ok_if 'the library is gone' test ! -e "$lib"
    ok_if 'the timer is gone' test ! -e "$units/darban-crl.timer"
    ok_if 'other units stay' test -e "$units/openvpn-server@.service"
    [[ $before == "$(cat "$PKI/index.txt" "$CRL" "$SERVER_CONF" | sha256sum)" ]]; rc_is 'PKI, CRL and server.conf are untouched' 0 "$?"
}

prepare_blank_server() {
    # A fresh Ubuntu stand-in, 24.04 unless a test changes it: no server.conf, no PKI, and stubs for what the setup calls.
    # Easy-RSA is the same stand-in as elsewhere, restored from a template PKI at init-pki.
    local conf_dir=$SETUP_ROOT
    mv "$PKI" "$E/pki-template"
    rm -f "$SERVER_CONF" "$CRL" "$E/server/server.crt" "$E/server/tls-crypt.key" "$E/cfg/domain" "$E/cfg/config"
    mkdir -p "$conf_dir/keyrings" "$conf_dir/sources" "$conf_dir/sysctl" "$conf_dir/modules" "$conf_dir/units" "$E/setup"
    printf 'ID=ubuntu\nVERSION_ID="24.04"\n' > "$conf_dir/os-release"
    cat > "$E/bin/easyrsa-setup" <<STUB
#!/usr/bin/env bash
case \$1 in
  init-pki) cp -r "$E/pki-template" "$PKI"; rm -f "$PKI/issued/alice.crt" ;;
  build-ca) ;;
  *) exec bash "$E/bin/easyrsa" "\$@" ;;
esac
STUB
    cat > "$E/bin/apt-get" <<'STUB'
#!/usr/bin/env bash
echo "apt-get $*" >> "$STUB_LOG"
# FAIL_APT_REMOVE: a real "remove" fails, as when dpkg is broken.
if [[ -n ${FAIL_APT_REMOVE:-} && " $* " != *" -s "* && " $* " == *" remove "* ]]; then exit 100; fi
if [[ " $* " == *" -s "* ]]; then
    case " $* " in
      *" purge "*) on=0; for a; do if (( on )); then echo "Remv $a"; fi; [[ $a == purge ]] && on=1; done; if [[ -n ${REMV_EXTRA:-} ]]; then echo "Remv $REMV_EXTRA"; fi ;;
      *" remove "*) on=0; for a; do if (( on )); then echo "Remv $a"; fi; [[ $a == remove ]] && on=1; done; if [[ -n ${REMV_EXTRA_REMOVE:-} ]]; then echo "Remv $REMV_EXTRA_REMOVE"; fi ;;
      *" autoremove "*) for a in ${AUTOREMOVE:-}; do echo "Remv $a"; done ;;
      *" install openvpn "*) for a in openvpn easy-rsa nftables liblzo2-2; do echo "Inst $a"; done; if [[ -n ${APT_UPGRADE:-} ]]; then echo "Inst dep-$APT_UPGRADE [1.0] (2.0 Ubuntu [amd64])"; fi ;;
      *" install certbot "*) echo 'Inst certbot'; echo 'Inst python3-certbot' ;;
      *) printf '%s\n' ${APT_PLAN:-Inst linux-image-virtual-hwe-24.04 Inst linux-modules-7.0.0-42-generic} | awk 'NR%2==1 {a=$0; next} {print a, $0}'; if [[ -n ${APT_UPGRADE:-} ]]; then echo "Inst $APT_UPGRADE [1.0] (2.0 Ubuntu [amd64])"; fi ;;
    esac
fi
exit 0
STUB
    cat > "$E/bin/dpkg-query" <<'STUB'
#!/usr/bin/env bash
name=${!#}
if [[ -n ${KERNEL_PRESENT:-} && $name == linux-image-virtual-hwe-24.04 ]]; then printf 'install ok installed'; exit 0; fi
for p in ${INSTALLED_PKGS:-}; do if [[ $p == "$name" ]]; then printf 'install ok installed'; exit 0; fi; done
exit 1
STUB
    printf '#!/usr/bin/env bash\necho amd64\n' > "$E/bin/dpkg"
    # certbot for links: Ubuntu's is older than 5.3, so an IP address takes the snap.
    printf '#!/usr/bin/env bash\necho "apt-cache $*" >> "$STUB_LOG"\nif [[ $1 == policy ]]; then echo "  Candidate: ${FAKE_CERTBOT_CANDIDATE:-2.9.0-1}"; fi\n' > "$E/bin/apt-cache"
    fake_snap
    cat > "$E/bin/openvpn" <<'STUB'
#!/usr/bin/env bash
if [[ $1 == --version ]]; then echo "OpenVPN ${FAKE_OPENVPN_VERSION:-2.7.8} x86_64-pc-linux-gnu"; exit 0; fi
if [[ $1 == --genkey ]]; then printf '#\n# 2048 bit OpenVPN static key\n#\n-----BEGIN OpenVPN Static key V1-----\n%s\n-----END OpenVPN Static key V1-----\n' 0123456789abcdef0123456789abcdef > "$3"; exit 0; fi
STUB
    cat > "$E/bin/curl" <<'STUB'
#!/usr/bin/env bash
if [[ " $* " == *ipify* || " $* " == *ifconfig.me* ]]; then if [[ -n ${FAKE_PUBLIC_IP:-} ]]; then echo "$FAKE_PUBLIC_IP"; exit 0; fi; exit 6; fi
while (( $# )); do if [[ $1 == -o ]]; then echo '-----BEGIN PGP PUBLIC KEY BLOCK-----' > "$2"; fi; shift; done
STUB
    cat > "$E/bin/ip" <<'STUB'
#!/usr/bin/env bash
case " $* " in
  *" route get "*) echo "1.1.1.1 via 192.0.2.1 dev eth0 src ${FAKE_LOCAL_IP:-203.0.113.50} uid 0" ;;
  *" route show default "*) echo 'default via 192.0.2.1 dev eth0 proto dhcp' ;;
  *" route show "*) printf 'default via 192.0.2.1 dev eth0\n192.0.2.0/24 dev eth0\n172.20.0.0/16 dev docker0\n'; if [[ -n ${FAKE_ROUTE:-} ]]; then echo "$FAKE_ROUTE dev tun7"; fi ;;
esac
STUB
    for stub in nft modprobe; do printf '#!/usr/bin/env bash\necho "%s $*" >> "$STUB_LOG"\n' "$stub" > "$E/bin/$stub"; done
    printf '#!/usr/bin/env bash\necho "sysctl $*" >> "$STUB_LOG"\nif [[ ${1:-} == -n ]]; then echo "${FORWARD_BEFORE:-0}"; fi\n' > "$E/bin/sysctl"
    printf '#!/usr/bin/env bash\nif [[ -n ${FAKE_OVPN:-} ]]; then exit 0; fi\nexit 1\n' > "$E/bin/modinfo"
    printf '#!/usr/bin/env bash\nif [[ -n ${FAKE_CONTAINER:-} ]]; then exit 0; fi\nexit 1\n' > "$E/bin/systemd-detect-virt"
    printf '#!/usr/bin/env bash\nif [[ ${1:-} == -r ]]; then echo "${KERNEL_RUN:-6.8.0-50-generic}"; else exec /usr/bin/uname "$@"; fi\n' > "$E/bin/uname"
    chmod +x "$E/bin/"*
    sed -e 's/^\[\[ \$EUID == 0 \]\] .*/:/' -e 's/^    \[\[ \$EUID == 0 \]\] .*/    :/' \
        -e "s#^OS_RELEASE=.*#OS_RELEASE=$conf_dir/os-release#" -e "s#^PKI=.*#PKI=$PKI#" \
        -e "s#^EASYRSA_BIN=.*#EASYRSA_BIN=$E/bin/easyrsa-setup#" -e "s#^SERVER_DIR=.*#SERVER_DIR=$E/server#" \
        -e "s#^CONFIG_DIR=.*#CONFIG_DIR=$E/cfg#" -e "s#^APT_KEY=.*#APT_KEY=$conf_dir/keyrings/key.asc#" \
        -e "s#^APT_LIST=.*#APT_LIST=$conf_dir/sources/openvpn.list#" -e "s#^SYSCTL_FILE=.*#SYSCTL_FILE=$conf_dir/sysctl/darban.conf#" \
        -e "s#^MODULES_FILE=.*#MODULES_FILE=$conf_dir/modules/darban.conf#" -e "s#^NAT_UNIT=.*#NAT_UNIT=$conf_dir/units/nat.service#" \
        -e "s#^TOOL=.*#TOOL=$E/fake-sbin/darban#" -e "s#^TOOL_LIB=.*#TOOL_LIB=$conf_dir/lib#" -e "s#^SETUP_LOG=.*#SETUP_LOG=$E/setup.log#" \
        -e "s#^TUN_DEV=.*#TUN_DEV=\${FAKE_TUN:-/dev/null}#" "$REPO/setup/server-setup.sh" > "$E/setup/server-setup.sh"
    cp "$REPO/setup/remove-server.sh" "$REPO/setup/uninstall.sh" "$E/setup/"
}
setup_run() { bash "$E/setup/server-setup.sh" "$@" 2>&1 </dev/null; }

test_server_setup_builds_a_server_the_manager_accepts() {
    local out rc
    prepare_blank_server
    out=$(setup_run --host VPN.Example.COM --port 21194 --subnet 10.9.0.0 --dns '9.9.9.9 149.112.112.112' --yes); rc=$?
    rc_is 'setup finishes' 0 "$rc"
    has 'it names the kernel it will install' 'linux-image-virtual-hwe-24.04' "$out"
    has 'the plan warns nothing is hidden' 'adds the OpenVPN project apt repository' "$out"
    grep -q 'build.openvpn.net/debian/openvpn/stable noble main' "$SETUP_ROOT/sources/openvpn.list"; rc_is 'the stable OpenVPN channel is used' 0 "$?"
    grep -q -- '-y -q --no-install-recommends install openvpn easy-rsa nftables linux-image-virtual-hwe-24.04' "$STUB_LOG"; rc_is 'recommended packages are not installed' 0 "$?"
    if grep -q 'linux-headers\|linux-firmware\|linux-modules-extra' "$STUB_LOG"; then result 0 'no headers, firmware or extra modules are requested'; else result 1 'no headers, firmware or extra modules are requested'; fi
    grep -q 'masquerade' "$E/cfg/nat.nft"; rc_is 'NAT rule written' 0 "$?"
    grep -q 'oifname "eth0"' "$E/cfg/nat.nft"; rc_is 'NAT uses the default interface' 0 "$?"
    grep -q 'ip_forward=1' "$SETUP_ROOT/sysctl/darban.conf"; rc_is 'forwarding enabled' 0 "$?"
    if grep -Eq '^(compress|comp-lzo|fragment|tls-auth)' "$SERVER_CONF"; then result 0 'nothing in server.conf disables DCO'; else result 1 'nothing in server.conf disables DCO'; fi

    out=$(bash -c 'set -uo pipefail; source "$E/lib/common.sh"; darban_preflight && darban_crl_configured && darban_verify_crl "$DARBAN_CRL" && darban_server_serial >/dev/null' 2>&1); rc=$?
    rc_is 'the checks the installer runs accept this server' 0 "$rc"
    out=$(maintain --check); rc_is 'the CRL maintainer accepts it' 0 "$?"
    out=$(menu '1\nfirst\n0\n')
    has 'the manager creates a client on it' 'Client "first" created and verified' "$out"
    lacks 'the server certificate is not listed' 'darban-server' "$(mgr list)"
    has 'the profile uses the chosen address and port' 'remote vpn.example.com 21194' "$(cat "$E/clients/$(cn_of first).ovpn")"
    grep -q '^server 10.9.0.0 255.255.255.0' "$SERVER_CONF"; rc_is 'the chosen network is used' 0 "$?"
    grep -qx 'user darban-openvpn' "$SERVER_CONF" && grep -qx 'group darban-openvpn' "$SERVER_CONF" && grep -q '^darban-openvpn:' "$E/passwd"
    rc_is 'OpenVPN gets a user of its own' 0 "$?"
    grep -q 'dhcp-option DNS 9.9.9.9' "$SERVER_CONF"; rc_is 'the first DNS server is pushed' 0 "$?"
    grep -q 'dhcp-option DNS 149.112.112.112' "$SERVER_CONF"; rc_is 'the second DNS server is pushed' 0 "$?"
    grep -q 'redirect-gateway' "$SERVER_CONF"; rc_is 'full tunnel is the default' 0 "$?"
    grep -q '10.9.0.0/24' "$E/cfg/nat.nft"; rc_is 'NAT uses the chosen network' 0 "$?"
    grep -q 'DOWNLOAD_SSH_HOST=203.0.113.50' "$E/cfg/config"; rc_is 'downloads use the public IP' 0 "$?"
    has 'status sees the unix-socket management' 'Management interface' "$(mgr status)"

    out=$(setup_run --port 21194 --yes); rc=$?
    rc_not0 'a second run is refused' "$rc"
    has 'it says nothing changed' 'Nothing was changed' "$out"
}

test_server_setup_does_not_claim_upgraded_packages() {
    # A package apt only upgrades was already installed: a later removal must not purge it.
    local out rc
    prepare_blank_server
    out=$(APT_UPGRADE=bpftool setup_run --port 21194 --yes); rc=$?
    rc_is 'setup finishes' 0 "$rc"
    lacks 'an upgraded package is not shown as new' 'bpftool' "$out"
    if grep -q 'bpftool' "$E/cfg/.server-setup-started"; then result 0 'upgraded packages are not recorded for removal'; else result 1 'upgraded packages are not recorded for removal'; fi
    grep -q '^kernel linux-image-virtual-hwe-24.04$' "$E/cfg/.server-setup-started"; rc_is 'new kernel packages are still recorded' 0 "$?"
    grep -q '^dep liblzo2-2$' "$E/cfg/.server-setup-started"; rc_is 'new dependencies are still recorded' 0 "$?"
}

test_server_setup_follows_the_ubuntu_version() {
    local out rc
    prepare_blank_server
    printf 'ID=ubuntu\nVERSION_ID="26.04"\n' > "$SETUP_ROOT/os-release"
    out=$(APT_PLAN='Inst linux-image-virtual-hwe-26.04 Inst linux-modules-7.0.0-42-generic' setup_run --port 21194 --yes); rc=$?
    rc_is 'setup finishes on Ubuntu 26.04' 0 "$rc"
    has 'it names the 26.04 kernel' 'linux-image-virtual-hwe-26.04' "$out"
    grep -q 'build.openvpn.net/debian/openvpn/stable resolute main' "$SETUP_ROOT/sources/openvpn.list"; rc_is 'the 26.04 OpenVPN repository is used' 0 "$?"
    grep -q -- 'nftables linux-image-virtual-hwe-26.04' "$STUB_LOG"; rc_is 'the 26.04 kernel is installed' 0 "$?"
    if grep -q 'hwe-24.04' "$STUB_LOG"; then result 0 'the 24.04 kernel is not requested'; else result 1 'the 24.04 kernel is not requested'; fi
    if grep -q 'noble' "$SETUP_ROOT/sources/openvpn.list"; then result 0 'the 24.04 repository is not used'; else result 1 'the 24.04 repository is not used'; fi
}

test_server_setup_refuses_or_changes_nothing() {
    local out rc
    prepare_blank_server
    printf 'ID=ubuntu\nVERSION_ID="22.04"\n' > "$SETUP_ROOT/os-release"
    out=$(setup_run --port 21194 --yes); rc=$?
    rc_not0 'another Ubuntu version is refused' "$rc"
    has 'it names the supported versions' 'Ubuntu 24.04 and 26.04 only' "$out"
    printf 'ID=ubuntu\nVERSION_ID="24.04"\n' > "$SETUP_ROOT/os-release"

    echo 'darban-openvpn:x:1000:1000::/home/x:/bin/bash' > "$E/passwd"
    : > "$STUB_LOG"
    out=$(setup_run --port 21194 --yes); rc=$?
    rc_not0 'an account of that name that is not ours stops the setup' "$rc"
    has 'it says what to do' 'sudo userdel darban-openvpn' "$out"
    has 'and that nothing changed' 'Nothing was changed.' "$out"
    ! grep -q 'apt-get' "$STUB_LOG"; rc_is 'before any package' 0 "$?"
    ok_if 'and before any file' test ! -e "$E/cfg/.server-setup-started" -a ! -e "$SERVER_CONF"
    : > "$E/passwd"

    out=$(setup_run --port 80 --yes); rc=$?
    rc_not0 'a bad port is refused' "$rc"

    : > "$STUB_LOG"
    out=$(printf '\n21194\n3\n' | bash "$E/setup/server-setup.sh" 2>&1); rc=$?
    has 'Enter accepts the detected public IP' 'Address   203.0.113.50' "$out"
    rc_is 'answering No ends cleanly' 0 "$rc"
    has 'it says nothing changed' 'Cancelled; nothing was changed' "$out"
    ok_if 'no server.conf after No' test ! -e "$SERVER_CONF"
    ok_if 'no PKI after No' test ! -e "$PKI"
    if grep -q ' install openvpn' "$STUB_LOG"; then result 0 'nothing installed after No'; else result 1 'nothing installed after No'; fi

    out=$(APT_PLAN='Inst linux-image-virtual-hwe-24.04 Inst linux-firmware' setup_run --port 21194 --yes); rc=$?
    rc_not0 'a plan with firmware stops the setup' "$rc"
    has 'it says why' 'firmware or graphics' "$out"
    ok_if 'nothing was configured' test ! -e "$SERVER_CONF"

    out=$(FAKE_OPENVPN_VERSION=2.6.19 setup_run --port 21194 --yes); rc=$?
    rc_not0 'an old OpenVPN stops the setup' "$rc"
    has 'it names the version' 'but got 2.6.19' "$out"
    ok_if 'no server.conf with an old OpenVPN' test ! -e "$SERVER_CONF"
}

test_server_setup_questions() {
    local out rc
    prepare_blank_server
    out=$(setup_run --host 'bad_name!' --port 21194 --yes); rc=$?
    rc_not0 'a bad address is refused' "$rc"
    out=$(setup_run --host 999.1.1.1 --port 21194 --yes); rc=$?
    rc_not0 'an impossible IP is refused' "$rc"
    out=$(setup_run --subnet 8.8.8.0 --port 21194 --yes); rc=$?
    rc_not0 'a public network is refused' "$rc"
    out=$(setup_run --subnet 10.8.0.5 --port 21194 --yes); rc=$?
    rc_not0 'a network not ending in .0 is refused' "$rc"
    out=$(setup_run --subnet 172.20.5.0 --port 21194 --yes); rc=$?
    rc_not0 'an overlapping network is refused' "$rc"
    has 'it names the route' 'overlaps the existing route 172.20.0.0/16' "$out"
    out=$(setup_run --dns '1.1.1.1 8.8.8.8 9.9.9.9' --port 21194 --yes); rc=$?
    rc_not0 'three DNS servers are refused' "$rc"
    out=$(setup_run --dns 'not-an-ip' --port 21194 --yes); rc=$?
    rc_not0 'a bad DNS server is refused' "$rc"
    out=$(FAKE_TUN=/nonexistent setup_run --port 21194 --yes); rc=$?
    rc_not0 'a missing TUN device is refused' "$rc"
    has 'it says what to do' 'does not offer a TUN device' "$out"
    ok_if 'nothing was configured by the refusals' test ! -e "$SERVER_CONF"

    out=$(printf 'bad_name!\n10.0.0.5\n80\n21194\n2\n3\n' | bash "$E/setup/server-setup.sh" 2>&1); rc=$?
    rc_is 'wrong answers are asked again' 0 "$rc"
    has 'a private address gets a warning' 'private address' "$out"
    has 'the plan shows the address' '10.0.0.5' "$out"
    has 'the network is not asked: the default is shown' '10.8.0.0/24' "$out"
    has 'it says where to change the defaults' 'Settings' "$out"
    has 'the plan shows the default DNS' '1.1.1.1 9.9.9.9' "$out"

    out=$(setup_run --host 203.0.113.9 --port 21194 --split-tunnel --yes); rc=$?
    rc_is 'split tunnel finishes' 0 "$rc"
    if grep -q 'redirect-gateway\|dhcp-option' "$SERVER_CONF"; then result 0 'split tunnel pushes no route or DNS'; else result 1 'split tunnel pushes no route or DNS'; fi
    grep -qx '203.0.113.9' "$E/cfg/domain"; rc_is 'an IP address is saved as the client address' 0 "$?"
    lacks 'split tunnel has no DNS line' 'DNS  ' "$out"
}

test_server_setup_in_a_container_installs_no_kernel() {
    local out rc
    prepare_blank_server
    : > "$STUB_LOG"
    out=$(FAKE_CONTAINER=1 setup_run --port 21194 --yes); rc=$?
    rc_is 'setup finishes in a container' 0 "$rc"
    has 'it explains the host kernel' 'uses the host kernel' "$out"
    if grep -q 'linux-image' "$STUB_LOG"; then result 0 'no kernel is planned or installed'; else result 1 'no kernel is planned or installed'; fi
    has 'it does not ask for a reboot' 'this is a container' "$out"
}

test_server_setup_ufw_rules_are_asked_and_removed() {
    local out rc
    prepare_blank_server
    cat > "$E/bin/ufw" <<'STUB'
#!/usr/bin/env bash
echo "ufw $*" >> "$STUB_LOG"
if [[ ${1:-} == status ]]; then echo 'Status: active'; fi
STUB
    chmod +x "$E/bin/ufw"
    : > "$STUB_LOG"
    out=$(setup_run --port 21194 --yes); rc=$?
    rc_is 'setup finishes with ufw active' 0 "$rc"
    if grep -q 'ufw allow' "$STUB_LOG"; then result 0 '--yes alone leaves ufw alone'; else result 1 '--yes alone leaves ufw alone'; fi
    has 'it prints the commands' 'ufw allow 21194/udp' "$out"

    fresh
    prepare_blank_server
    cat > "$E/bin/ufw" <<'STUB'
#!/usr/bin/env bash
echo "ufw $*" >> "$STUB_LOG"
if [[ ${1:-} == status ]]; then echo 'Status: active'; cat "$STUB_LOG.rules" 2>/dev/null; fi
STUB
    chmod +x "$E/bin/ufw"
    : > "$STUB_LOG"
    out=$(setup_run --port 21194 --open-ufw --yes); rc=$?
    rc_is 'setup with --open-ufw finishes' 0 "$rc"
    grep -q 'ufw allow 21194/udp comment Darban-OVPN' "$STUB_LOG"; rc_is 'the port rule is added, with the tag' 0 "$?"
    grep -q 'ufw route allow in on tun0 out on eth0 comment Darban-OVPN' "$STUB_LOG"; rc_is 'the forwarding rule is added, with the tag' 0 "$?"
    install_removal_scripts
    # The owner replaced both rules with rules of their own: they carry another comment, and stay.
    printf '21194/udp  ALLOW  Anywhere  # mine
Anywhere on eth0  ALLOW FWD  Anywhere on tun0  # mine
' > "$STUB_LOG.rules"
    : > "$STUB_LOG"
    out=$(bash "$E/lib/remove-server.sh" --yes 2>&1 </dev/null); rc=$?
    rc_is 'removal finishes' 0 "$rc"
    ! grep -q 'ufw delete allow 21194/udp\|ufw route delete' "$STUB_LOG"; rc_is "the owner's ufw rules are not removed" 0 "$?"
}
test_remove_everything_deletes_the_ufw_rules_it_tagged() {
    prepare_blank_server
    cat > "$E/bin/ufw" <<'STUB'
#!/usr/bin/env bash
echo "ufw $*" >> "$STUB_LOG"
if [[ ${1:-} == status ]]; then echo 'Status: active'; cat "$STUB_LOG.rules" 2>/dev/null; fi
STUB
    chmod +x "$E/bin/ufw"
    : > "$STUB_LOG"
    setup_run --port 21194 --open-ufw --yes >/dev/null
    install_removal_scripts
    printf '21194/udp  ALLOW  Anywhere  # Darban-OVPN
Anywhere on eth0  ALLOW FWD  Anywhere on tun0  # Darban-OVPN
' > "$STUB_LOG.rules"
    : > "$STUB_LOG"
    bash "$E/lib/remove-server.sh" --yes >/dev/null 2>&1 </dev/null; rc_is 'removal finishes' 0 "$?"
    grep -q 'ufw delete allow 21194/udp' "$STUB_LOG"; rc_is 'the port rule it added is removed' 0 "$?"
    grep -q 'ufw route delete allow in on tun0 out on eth0' "$STUB_LOG"; rc_is 'the forwarding rule it added is removed' 0 "$?"
}
test_t2_setup_checks_its_protocol_options() {
    # T2 (#117): bad --proto and --tcp-port values are refused with a clear message before anything is changed.
    local out rc
    prepare_blank_server
    out=$(setup_run --proto sctp --yes); rc=$?
    rc_not0 'an unknown protocol is refused' "$rc"
    has 'it names the choices' '--proto must be udp, tcp or both: sctp' "$out"
    out=$(setup_run --tcp-port 4443 --yes); rc=$?
    rc_not0 'a TCP port without a protocol is refused' "$rc"
    has 'it says which protocol needs it' '--tcp-port needs --proto tcp or --proto both.' "$out"
    out=$(setup_run --proto udp --tcp-port 4443 --yes); rc=$?
    rc_not0 'a TCP port with UDP only is refused' "$rc"
    has 'it says so too' '--tcp-port needs --proto tcp or --proto both.' "$out"
    out=$(setup_run --proto both --port 21194 --tcp-port 80 --yes); rc=$?
    rc_not0 'TCP port 80 is refused' "$rc"
    has 'it names the range' 'The TCP port must be a number from 1024 to 65535, or 443: 80' "$out"
    out=$(setup_run --proto both --port 21194 --tcp-port web --yes); rc=$?
    rc_not0 'a TCP port that is not a number is refused' "$rc"
    out=$(setup_run --proto tcp --port 21194 --tcp-port 4443 --yes); rc=$?
    rc_not0 'a UDP port with TCP only is refused' "$rc"
    has 'it points to --tcp-port' 'With --proto tcp, give the TCP port with --tcp-port.' "$out"
    out=$(FAKE_BUSY_TCP=21443 setup_run --proto both --port 21194 --tcp-port 21443 --yes); rc=$?
    rc_not0 'a TCP port another program holds is refused' "$rc"
    has 'it names the port' 'TCP 21443 is already in use.' "$out"
    ok_if 'nothing was configured by the refusals' test ! -e "$SERVER_CONF"
    ok_if 'and no setup record was made' test ! -e "$E/cfg/.server-setup-started"
    out=$(FAKE_OPENVPN_VERSION=2.7.4 setup_run --proto both --port 21194 --tcp-port 21443 --yes); rc=$?
    rc_not0 'both with OpenVPN 2.7.4 stops the setup' "$rc"
    has 'it names the version needed' 'UDP and TCP together need OpenVPN 2.7.5 or newer' "$out$(cat "$E/setup.log" 2>/dev/null)"
    ok_if 'and writes no server.conf' test ! -e "$SERVER_CONF"
}
test_t2_setup_writes_each_protocol() {
    local out rc tcp
    prepare_blank_server
    out=$(setup_run --host vpn.example.com --port 21194 --yes); rc=$?
    rc_is 'UDP, the default, finishes' 0 "$rc"
    has 'it says where it listens' 'OpenVPN is running on UDP 21194' "$out"
    grep -qx 'port 21194' "$SERVER_CONF" && grep -qx 'proto udp4' "$SERVER_CONF"; rc_is 'the UDP server.conf has one port and proto' 0 "$?"
    [[ $(sed -n '/^keepalive/,+2p' "$SERVER_CONF") == $'keepalive 10 60\nexplicit-exit-notify 1\npersist-key' ]]
    rc_is 'and explicit-exit-notify where it always was' 0 "$?"

    fresh
    prepare_blank_server
    out=$(setup_run --host vpn.example.com --proto tcp --tcp-port 443 --yes); rc=$?
    rc_is 'TCP only finishes' 0 "$rc"
    has 'it says where it listens' 'OpenVPN is running on TCP 443' "$out"
    has 'the plan shows the TCP port' '443/TCP' "$out"
    grep -qx 'port 443' "$SERVER_CONF" && grep -qx 'proto tcp4-server' "$SERVER_CONF"; rc_is 'the TCP server.conf has one port and proto tcp4-server' 0 "$?"
    if grep -q '^explicit-exit-notify' "$SERVER_CONF"; then result 0 'TCP only has no explicit-exit-notify'; else result 1 'TCP only has no explicit-exit-notify'; fi
    [[ $(in_manager listeners_label) == 'TCP 443' ]]; rc_is 'the manager reads it as TCP 443' 0 "$?"
    menu '1\ntcpclient\n0\n' >/dev/null
    grep -qx 'proto tcp4' "$E/clients/$(cn_of tcpclient).ovpn" && grep -qx 'remote vpn.example.com 443' "$E/clients/$(cn_of tcpclient).ovpn"
    rc_is 'a profile of it has the TCP remote only' 0 "$?"

    fresh
    prepare_blank_server
    out=$(setup_run --host vpn.example.com --proto both --port 21194 --tcp-port 21443 --yes); rc=$?
    rc_is 'both finishes' 0 "$rc"
    has 'it says where it listens' 'OpenVPN is running on UDP 21194 and TCP 21443' "$out"
    has 'the plan shows both ports' '21194/UDP + 21443/TCP' "$out"
    grep -qx 'local \* 21194 udp' "$SERVER_CONF" && grep -qx 'local \* 21443 tcp' "$SERVER_CONF"; rc_is 'the server.conf of both has two local lines' 0 "$?"
    if grep -q -e '^port ' -e '^proto ' "$SERVER_CONF"; then result 0 'and no port or proto line'; else result 1 'and no port or proto line'; fi
    grep -qx 'explicit-exit-notify 1' "$SERVER_CONF"; rc_is 'and explicit-exit-notify stays with the UDP listener' 0 "$?"
    [[ $(in_manager server_mode) == both ]]; rc_is 'the manager reads it as both' 0 "$?"
    menu '1\nbothclient\n0\n' >/dev/null
    grep -qx 'remote vpn.example.com 21194 udp4' "$E/clients/$(cn_of bothclient).ovpn" && grep -qx 'remote vpn.example.com 21443 tcp4' "$E/clients/$(cn_of bothclient).ovpn"
    rc_is 'a profile of it has both remotes' 0 "$?"

    fresh
    prepare_blank_server
    out=$(setup_run --host vpn.example.com --proto BOTH --port 21194 --yes); rc=$?
    rc_is 'both, without --tcp-port, finishes; the protocol is not case sensitive' 0 "$rc"
    tcp=$(awk '$1 == "local" && $4 == "tcp" {print $3}' "$SERVER_CONF")
    [[ $tcp =~ ^[0-9]+$ ]] && (( tcp >= 1024 && tcp <= 1999 && tcp != 21194 && tcp != 1194 ))
    rc_is 'its TCP port is a random free one from 1024 to 1999, not the UDP port nor 1194' 0 "$?"
}
test_t2_setup_asks_nothing_new() {
    local out
    prepare_blank_server
    out=$(printf '\n21194\n3\n' | bash "$E/setup/server-setup.sh" --proto both 2>&1)
    has 'with both, the UDP port is the one asked' 'VPN port (UDP)' "$out"
    lacks 'and no TCP question comes with it' 'VPN port (TCP)' "$out"
    has 'the TCP port is in the plan' '/TCP' "$out"
    has 'answering No ends cleanly' 'Cancelled; nothing was changed' "$out"
    out=$(printf '\n21194\n3\n' | bash "$E/setup/server-setup.sh" 2>&1)
    has 'UDP, the default, asks the question of before' 'VPN port (UDP)' "$out"
    lacks 'and says nothing of TCP' '/TCP' "$out"
    out=$(printf '\n21443\n3\n' | bash "$E/setup/server-setup.sh" --proto tcp 2>&1)
    has 'with TCP only, the one port question is about TCP' 'VPN port (TCP)' "$out"
    has 'and 443 is allowed' 'or 443 where only web ports are open' "$out"
    lacks 'and UDP is not asked' 'VPN port (UDP)' "$out"
    ok_if 'no server.conf after No' test ! -e "$SERVER_CONF"
}
test_t2_setup_cloudflare_note_does_not_say_udp() {
    local out
    prepare_blank_server
    out=$(setup_run --host vpn.example.com --port 21194 --yes)
    has 'the note says the record must not be proxied' 'Cloudflare must be DNS only' "$out"
    has 'and that VPN traffic is not web traffic' 'VPN traffic is not web traffic' "$out"
}
t2_ufw_stub() {
    # A ufw that is active, and lists the rules the test puts in $STUB_LOG.rules.
    cat > "$E/bin/ufw" <<'STUB'
#!/usr/bin/env bash
echo "ufw $*" >> "$STUB_LOG"
if [[ ${1:-} == status ]]; then echo 'Status: active'; cat "$STUB_LOG.rules" 2>/dev/null; fi
STUB
    chmod +x "$E/bin/ufw"
    : > "$STUB_LOG"
}
test_t2_setup_opens_the_tcp_port_in_ufw() {
    local out rc
    prepare_blank_server
    t2_ufw_stub
    out=$(setup_run --proto both --port 21194 --tcp-port 21443 --yes); rc=$?
    rc_is 'both with ufw active finishes' 0 "$rc"
    has 'without --open-ufw it prints both port commands' 'ufw allow 21194/udp, ufw allow 21443/tcp, and: ufw route allow in on tun0 out on eth0' "$out"
    if grep -q 'ufw allow' "$STUB_LOG"; then result 0 '--yes alone leaves ufw alone'; else result 1 '--yes alone leaves ufw alone'; fi

    fresh
    prepare_blank_server
    t2_ufw_stub
    out=$(setup_run --proto both --port 21194 --tcp-port 21443 --open-ufw --yes); rc=$?
    rc_is 'both with --open-ufw finishes' 0 "$rc"
    grep -q 'ufw allow 21194/udp comment Darban-OVPN' "$STUB_LOG"; rc_is 'the UDP rule is added, with the tag' 0 "$?"
    grep -q 'ufw allow 21443/tcp comment Darban-OVPN' "$STUB_LOG"; rc_is 'the TCP rule is added, with the tag' 0 "$?"
    grep -q 'ufw route allow in on tun0 out on eth0 comment Darban-OVPN' "$STUB_LOG"; rc_is 'and the forwarding rule' 0 "$?"
    grep -qx 'ufw_tcp_port 21443 tagged' "$E/cfg/.server-setup-started"; rc_is 'the TCP rule is in the setup record' 0 "$?"
    grep -qx 'ufw_port 21194 tagged' "$E/cfg/.server-setup-started"; rc_is 'and so is the UDP rule' 0 "$?"

    fresh
    prepare_blank_server
    t2_ufw_stub
    out=$(setup_run --proto tcp --tcp-port 21443 --open-ufw --yes); rc=$?
    rc_is 'TCP only with --open-ufw finishes' 0 "$rc"
    grep -q 'ufw allow 21443/tcp comment Darban-OVPN' "$STUB_LOG"; rc_is 'the TCP rule is added' 0 "$?"
    if grep -q 'ufw allow .*/udp' "$STUB_LOG"; then result 0 'and no UDP rule'; else result 1 'and no UDP rule'; fi
    if grep -q '^ufw_port ' "$E/cfg/.server-setup-started"; then result 0 'and no UDP rule in the record'; else result 1 'and no UDP rule in the record'; fi
}
test_t2_removal_deletes_only_the_tcp_rule_it_added() {
    prepare_blank_server
    t2_ufw_stub
    setup_run --proto both --port 21194 --tcp-port 21443 --open-ufw --yes >/dev/null
    install_removal_scripts
    # The UDP rule is the owner's now (another comment); the TCP rule and the forwarding rule are still the setup's.
    printf '21194/udp  ALLOW  Anywhere  # mine\n21443/tcp  ALLOW  Anywhere  # Darban-OVPN\nAnywhere on eth0  ALLOW FWD  Anywhere on tun0  # Darban-OVPN\n' > "$STUB_LOG.rules"
    : > "$STUB_LOG"
    bash "$E/lib/remove-server.sh" --yes >/dev/null 2>&1 </dev/null; rc_is 'removal finishes' 0 "$?"
    grep -q 'ufw delete allow 21443/tcp' "$STUB_LOG"; rc_is 'the TCP rule it added is removed' 0 "$?"
    if grep -q 'ufw delete allow 21194/udp' "$STUB_LOG"; then result 0 "the owner's UDP rule stays"; else result 1 "the owner's UDP rule stays"; fi
    grep -q 'ufw route delete allow in on tun0 out on eth0' "$STUB_LOG"; rc_is 'the forwarding rule it added is removed' 0 "$?"

    fresh
    prepare_blank_server
    t2_ufw_stub
    setup_run --proto both --port 21194 --tcp-port 21443 --open-ufw --yes >/dev/null
    install_removal_scripts
    # The owner replaced the TCP rule with one of their own: it stays.
    printf '21194/udp  ALLOW  Anywhere  # Darban-OVPN\n21443/tcp  ALLOW  Anywhere  # mine\n' > "$STUB_LOG.rules"
    : > "$STUB_LOG"
    bash "$E/lib/remove-server.sh" --yes >/dev/null 2>&1 </dev/null; rc_is 'a second removal finishes' 0 "$?"
    if grep -q 'ufw delete allow 21443/tcp' "$STUB_LOG"; then result 0 "the owner's TCP rule stays"; else result 1 "the owner's TCP rule stays"; fi
    grep -q 'ufw delete allow 21194/udp' "$STUB_LOG"; rc_is 'the UDP rule it added is removed' 0 "$?"
}
t2_share_choice() {
    # t2_share_choice <answer to the protocol question>: menu 5 for alice, keeping the file on the server.
    menu "5\nalice\n$1\n2\n0\n"
}
test_t2_share_asks_the_protocol_only_with_both() {
    local out
    with_listeners 'port 1194' 'proto udp4'
    out=$(menu '5\nalice\n2\n0\n')
    lacks 'UDP only: no protocol question' 'Which protocol should this profile use?' "$out"
    has 'UDP only: the menu reads as before' 'How will alice get this profile?' "$out"
    with_listeners 'port 443' 'proto tcp4-server'
    out=$(menu '5\nalice\n2\n0\n')
    lacks 'TCP only: no protocol question' 'Which protocol should this profile use?' "$out"
    with_listeners 'local * 1194 udp' 'local * 443 tcp'
    out=$(menu '5\nalice\n\n2\n0\n')
    has 'both: it asks once' 'Which protocol should this profile use?' "$out"
    has 'with automatic first' 'Automatic: UDP first, TCP when UDP is blocked' "$out"
    has 'and UDP only' 'UDP only' "$out"
    has 'and TCP only' 'TCP only' "$out"
    has 'and then how the profile travels' 'How will alice get this profile?' "$out"
    [[ $(grep -c 'Which protocol should this profile use?' <<<"$out") == 1 ]]; rc_is 'and only once' 0 "$?"
    lacks 'a profile shared for one protocol is not called out of date' 'Share it again (menu 5) first' "$out"
}
test_t2_share_profiles_have_the_endpoints_of_the_choice() {
    local out
    with_listeners 'local * 1543 udp' 'local * 443 tcp'
    t2_share_choice '' >/dev/null
    same_profile 'automatic (Enter): the profile of before, byte for byte' profile-both.txt alice
    with_listeners 'local * 1194 udp' 'local * 443 tcp'
    out=$(t2_share_choice 2)
    same_profile 'UDP only: the one remote, as a server with UDP only gives' profile-udp.txt alice
    grep -qx 'protocol=udp' "$E/clients/alice.share"; rc_is 'its record says it was shared for UDP only' 0 "$?"
    lacks 'and the download box does not call it old' 'This file points to' "$out"
    t2_share_choice 3 >/dev/null
    same_profile 'TCP only: the one remote, as a server with TCP only gives' profile-tcp.txt alice
    t2_share_choice 1 >/dev/null
    grep -qx 'remote vpn.example.com 1194 udp4' "$E/clients/alice.ovpn" && grep -qx 'remote vpn.example.com 443 tcp4' "$E/clients/alice.ovpn"
    rc_is 'automatic again gives both remotes' 0 "$?"
    in_manager profile_allowed "$E/clients/alice.ovpn" >/dev/null; rc_is 'every profile still goes through the writer that allows known lines only' 0 "$?"
    if grep -q '^proto ' "$E/clients/alice.ovpn"; then result 0 'a profile with two remotes has no proto line'; else result 1 'a profile with two remotes has no proto line'; fi
}
test_t2_share_choice_filters_the_endpoint_list() {
    local out
    printf '1 direct vpn.example.com 1194 udp\n2 relay relay.example.net 8443 tcp\n3 relay relay2.example.net 9443 tcp\n' >"$E/cfg/endpoints"
    out=$(in_manager server_endpoints vpn.example.com)
    [[ $out == $'vpn.example.com 1194 udp\nrelay.example.net 8443 tcp\nrelay2.example.net 9443 tcp' ]]; rc_is 'without a protocol: every endpoint, in order' 0 "$?"
    out=$(in_manager server_endpoints vpn.example.com udp)
    [[ $out == 'vpn.example.com 1194 udp' ]]; rc_is 'udp: the UDP endpoint' 0 "$?"
    out=$(in_manager server_endpoints vpn.example.com tcp)
    [[ $out == $'relay.example.net 8443 tcp\nrelay2.example.net 9443 tcp' ]]; rc_is 'tcp: the TCP endpoints, in order' 0 "$?"
    with_listeners 'local * 1194 udp' 'local * 443 tcp'
    in_manager write_profile alice yes tcp >/dev/null; rc_is 'a TCP profile is written from the filtered list' 0 "$?"
    grep -qx 'remote relay.example.net 8443 tcp4' "$E/clients/alice.ovpn" && grep -qx 'remote relay2.example.net 9443 tcp4' "$E/clients/alice.ovpn"
    rc_is 'with the relay remotes only' 0 "$?"
    printf '1 direct vpn.example.com 1194 udp\n' >"$E/cfg/endpoints"
    out=$(in_manager write_profile alice yes tcp); rc_is 'a protocol the list has no endpoint for refuses' 1 "$?"
    has 'and says so' 'The server has no TCP endpoint' "$out"
    out=$(in_manager write_profile alice yes sctp); rc_is 'an unknown protocol refuses' 1 "$?"
    has 'and says so too' 'Unknown protocol for a profile: sctp' "$out"
}
test_t2_a_profile_for_one_protocol_matches_the_server() {
    # The file of a profile shared for UDP only or TCP only still points where the server listens, when its record
    # says which protocol it was shared for; without that, every remote is compared.
    local both=$'h.example 1194 udp\nh.example 443 tcp'
    in_manager endpoints_current "$both" "$both"; rc_is 'the same endpoints match' 0 "$?"
    in_manager endpoints_current 'h.example 1194 udp' "$both" udp; rc_is 'the UDP endpoints alone match a UDP only share' 0 "$?"
    in_manager endpoints_current 'h.example 443 tcp' "$both" tcp; rc_is 'the TCP endpoints alone match a TCP only share' 0 "$?"
    in_manager endpoints_current 'h.example 1194 udp' "$both"; rc_is 'the UDP endpoints alone, with no protocol in the record, are old' 1 "$?"
    in_manager endpoints_current 'h.example 443 tcp' "$both" udp; rc_is 'a TCP profile recorded as UDP only does not match' 1 "$?"
    in_manager endpoints_current 'h.example 1195 udp' "$both" udp; rc_is 'a UDP port that changed does not match' 1 "$?"
    in_manager endpoints_current 'h.example 443 tcp' 'h.example 1194 udp' tcp; rc_is 'a protocol the server lost does not match' 1 "$?"
    in_manager endpoints_current "$both" 'h.example 1194 udp'; rc_is 'a profile with both, on a server with UDP only, does not match' 1 "$?"
}
test_server_setup_keeps_an_apt_source_the_owner_changed() {
    local out
    prepare_blank_server
    setup_run --port 21194 --yes >/dev/null
    grep -q '^apt_hash ' "$E/cfg/.server-setup-started"; rc_is 'the hash of what it wrote is recorded' 0 "$?"
    echo '# the owner changed this' >> "$SETUP_ROOT/sources/openvpn.list"
    # As if the first run had stopped before its last step: the record has no end, and the tool is not installed.
    sed -i '/^setup_complete$/d' "$E/cfg/.server-setup-started"; rm -f "$E/fake-sbin/darban"
    out=$(KERNEL_PRESENT=1 setup_run --port 21194 --yes)
    has 'a changed source file is noticed' 'was changed after the setup wrote it' "$out$(cat "$E/setup.log" 2>/dev/null)"
    has 'and kept' '# the owner changed this' "$(cat "$SETUP_ROOT/sources/openvpn.list")"
}
test_two_setups_at_once_are_refused() {
    local out rc
    prepare_blank_server
    : > "$STUB_LOG"
    out=$(FLOCK_FAIL='-n 8' setup_run --port 21194 --yes); rc=$?
    rc_not0 'a second setup does not run' "$rc"
    has 'it says why' 'Another setup is running' "$out"
    ok_if 'and it changed nothing' test ! -e "$SETUP_ROOT/sources/openvpn.list"
}

test_server_certificate_expiry_is_in_the_header() {
    local out
    out=$(menu '0\n')
    lacks 'a long-lived server certificate gives no alert' 'Server certificate expires' "$out"
    sed -i 's/^EXPIRY_WARN_DAYS=.*/EXPIRY_WARN_DAYS=5000/' "$E/lib/modules/paths.sh"
    out=$(menu '0\n')
    has 'a certificate near expiry gives an alert' 'Server certificate expires' "$out"
}

test_port_change_reports_a_failed_rollback_truthfully() {
    local out
    cat > "$E/bin/systemctl" <<'STUB'
#!/usr/bin/env bash
echo "systemctl $*" >> "$STUB_LOG"
q=0; for a; do [[ $a == --quiet ]] && q=1; done
case " $* " in
  *" restart "*) exit 1 ;;
  *" is-failed "*) ((q)) || echo active; exit 1 ;;
  *" is-active "*) ((q)) || echo active; exit 0 ;;
esac
exit 0
STUB
    # Settings > 2 > 4: a new UDP port, confirmed; every restart fails, so the rollback cannot bring it back.
    out=$(menu '7\n2\n4\n21194\n2\n0\n0\n')
    has 'it says the rollback did not finish' 'The rollback did not finish' "$out"
}

test_server_setup_keeps_an_existing_setup_safe() {
    local out rc
    prepare_blank_server
    mkdir -p "$PKI"
    out=$(setup_run --port 21194 --yes); rc=$?
    rc_not0 'a PKI it did not create is refused' "$rc"
    has 'it names the PKI' 'this setup did not create it' "$out"
    rm -rf "$PKI"

    : > "$STUB_LOG"
    out=$(KERNEL_PRESENT=1 setup_run --port 21194 --yes); rc=$?
    rc_is 'an installed kernel is fine' 0 "$rc"
    has 'it says so' 'is already installed' "$out"
    grep -q 'install openvpn easy-rsa nftables$' "$STUB_LOG"; rc_is 'the kernel is not installed again' 0 "$?"
}

uninstall_state_paths() {
    # What uninstall.sh keeps or cleans outside the tool itself, in this fake server.
    sed -i -e "s#^PENDING_CHANGE=.*#PENDING_CHANGE=$E/varlib/settings/pending#" -e "s#^STATE_DIR=.*#STATE_DIR=$E/varlib#" \
        -e "s#^PKI_BACKUPS=.*#PKI_BACKUPS=$E/pki-backups#" -e "s#^OUT_DIR=.*#OUT_DIR=$E/clients#" \
        -e "s#^ACME_HOME=.*#ACME_HOME=$E/acme-home#" -e "s#^RESTORE_UPLOADS=.*#RESTORE_UPLOADS=$E/run/darban-restore#" "$E/lib/uninstall.sh"
}
install_removal_scripts() {
    # The scripts as install.sh places them, with every path pointing into this fake server.
    local root=$SETUP_ROOT
    mkdir -p "$E/fake-sbin" "$E/fake-units" "$E/backups" "$E/tool-backups" "$E/fake-lib"
    : > "$E/fake-sbin/darban"; : > "$E/fake-units/darban-crl.timer"; : > "$E/tool-backups/old"
    sed -e 's/^\[\[ \$EUID == 0 \]\] .*/:/' \
        -e "s#^PKI=.*#PKI=$PKI#" -e "s#^SERVER_DIR=.*#SERVER_DIR=$E/server#" -e "s#^OUT_DIR=.*#OUT_DIR=$E/clients#" \
        -e "s#^CONFIG_DIR=.*#CONFIG_DIR=$E/cfg#" -e "s#^APT_KEY=.*#APT_KEY=$root/keyrings/key.asc#" \
        -e "s#^APT_LIST=.*#APT_LIST=$root/sources/openvpn.list#" -e "s#^SYSCTL_FILE=.*#SYSCTL_FILE=$root/sysctl/darban.conf#" \
        -e "s#^MODULES_FILE=.*#MODULES_FILE=$root/modules/darban.conf#" -e "s#^NAT_UNIT=.*#NAT_UNIT=$root/units/nat.service#" \
        -e "s#^BACKUP_DIR=.*#BACKUP_DIR=$E/backups#" -e "s#^TOOL_BACKUPS=.*#TOOL_BACKUPS=$E/tool-backups#" \
        -e "s#^SETUP_LOG=.*#SETUP_LOG=$E/setup.log#" -e "s#^LOCK_FILE=.*#LOCK_FILE=$E/run/lock#" \
        -e "s#^CERT_LOG=.*#CERT_LOG=$E/varlib/link-certificates.log#" -e "s#^EVENT_SCRIPT=.*#EVENT_SCRIPT=$E/libexec/darban-ovpn-event#" \
        -e "s#^STATE_DIR=.*#STATE_DIR=$E/varlib#" -e "s#^PKI_BACKUPS=.*#PKI_BACKUPS=$E/pki-backups#" \
        -e "s#^RESTORE_UPLOADS=.*#RESTORE_UPLOADS=$E/run/darban-restore#" \
        "$REPO/setup/remove-server.sh" > "$E/lib/remove-server.sh"
    sed -e "s#^LIB=.*#LIB=$E/fake-lib#" -e "s#^SBIN=.*#SBIN=$E/fake-sbin#" -e "s#^UNITS=.*#UNITS=$E/fake-units#" \
        -e "s#^CONFIG_DIR=.*#CONFIG_DIR=$E/cfg#" -e "s#^LE_DIR=.*#LE_DIR=$E/le#" -e "s#^RENEW_HOOK=.*#RENEW_HOOK='$E/sbin/darban reload-links'#" \
        -e "s#^EVENT_SCRIPT=.*#EVENT_SCRIPT=$E/libexec/darban-ovpn-event#" \
        -e 's/^\[\[ \$EUID == 0 \]\] .*/:/' "$REPO/setup/uninstall.sh" > "$E/lib/uninstall.sh"
    uninstall_state_paths
}
built_server() {
    prepare_blank_server
    # nftables was already on this server, so the setup must not count it as its own.
    INSTALLED_PKGS=nftables setup_run --port 21194 --yes >/dev/null
    install_removal_scripts
    menu '1\nfirst\n0\n' >/dev/null
}

test_remove_everything_removes_only_what_setup_added() {
    local out rc log first_id
    built_server
    # Read the ID before removal takes the client record too.
    first_id=$(cn_of first)
    ok_if 'the first client has a profile before removal' test -s "$E/clients/$first_id.ovpn"
    ok_if 'the first client has a record before removal' test -s "$E/varlib/clients/$first_id"
    # Connection events: their script, their units and the client records go too.
    : > "$E/fake-units/darban-events.path"
    : > "$STUB_LOG"
    echo 'other tool data' > "$E/unrelated"

    out=$(printf '1\n1\n1\n' | bash "$E/manager.sh" remove-all 2>&1); rc=$?
    has 'it states the consequence' 'stops working for good' "$out"
    has 'answering No keeps everything' 'Cancelled; nothing changed' "$out"
    ok_if 'the CA stays after No' test -s "$PKI/ca.crt"
    ok_if 'no backup is made before the last answer' test -z "$(ls "$E/backups")"

    out=$(printf '1\n1\nremove-everything\n' | bash "$E/manager.sh" remove-all 2>&1); rc=$?
    rc_is 'full removal finishes' 0 "$rc"
    log=$(cat "$STUB_LOG")
    has 'the setup packages are purged' '-y -q purge easy-rsa openvpn' "$log"
    lacks 'a package that was already there stays' 'purge easy-rsa nftables' "$log"
    ok_if 'a package that was already there stays (any order)' test -z "$(grep -E -- ' purge .*nftables' <<<"$log")"
    if grep -q 'autoremove$' <<<"$(grep -v -- ' -s ' <<<"$log")"; then result 0 'real autoremove is never run'; else result 1 'real autoremove is never run'; fi
    lacks 'the kernel stays unless asked' 'purge linux-' "$log"
    for path in "$PKI" "$E/server" "$E/clients" "$E/cfg" "$SETUP_ROOT/sources/openvpn.list" "$SETUP_ROOT/keyrings/key.asc" "$SETUP_ROOT/sysctl/darban.conf" "$SETUP_ROOT/modules/darban.conf" "$SETUP_ROOT/units/nat.service" "$E/fake-sbin/darban" "$E/fake-units/darban-crl.timer" "$E/tool-backups" "$E/libexec/darban-ovpn-event" "$E/varlib" "$E/fake-units/darban-events.path"; do
        ok_if "gone: ${path##*/}" test ! -e "$path"
    done
    ! grep -q '^darban-openvpn:' "$E/passwd" "$E/group"; rc_is 'gone: the user of OpenVPN, with its group' 0 "$?"
    ok_if 'unrelated files stay' test -s "$E/unrelated"
    has 'forwarding goes back to what it was' 'net.ipv4.ip_forward=0' "$log"
    local backup listing
    backup=$(ls "$E"/backups/darban-backup-*.tar.gz)
    ok_if 'a backup exists' test -s "$backup"
    # Read the whole list first: grep -q stops early, and with pipefail that can fail tar with SIGPIPE.
    listing=$(tar -tzPf "$backup")
    has 'the backup holds the CA key' 'pki/private/ca.key' "$listing"
    has 'the backup holds the profiles' "clients/$first_id.ovpn" "$listing"
    has 'and the users' "$E/varlib/users/" "$listing"
    has 'and the names of the clients' 'first' "$(tar -xzPOf "$backup" "$E/varlib/clients/$first_id")"
}

test_remove_everything_deletes_what_the_tool_kept() {
    # A change of settings that waits, a restore or a drill that stopped, an opened backup, and what a restore replaced
    # all go; the encrypted backups stay. What writes there is stopped first.
    local out rc listing
    built_server
    mkdir -p "$E/varlib/.drill.abcdefgh" "$E/varlib/.restore-stage.abcdefgh" "$E/run/darban-restore" \
        "$E/pki-backups/pre-restore-old/pki/private" "$E/pki-backups/.new.abcdefgh"
    echo key | tee "$E/varlib/.drill.abcdefgh/ca.key" "$E/varlib/.restore-stage.abcdefgh/ca.key" "$E/run/darban-restore/up.tar" \
        "$E/pki-backups/pre-restore-old/pki/private/ca.key" "$E/pki-backups/.new.abcdefgh/archive.tar" "$E/pki-backups/one.tar.age" >/dev/null
    out=$(printf '1\n1\n1\n' | bash "$E/manager.sh" remove-all 2>&1)
    has 'the screen says the users go' 'the users and their limits' "$out"
    has 'and the copy of the CA that is not encrypted' 'the copy of the CA that a restore replaced' "$out"
    ok_if 'No keeps it' test -s "$E/pki-backups/pre-restore-old/pki/private/ca.key"
    mkdir -p "$E/varlib/settings/pending"; echo waits > "$E/varlib/settings/pending/plan"
    : > "$STUB_LOG"
    out=$(bash "$E/lib/remove-server.sh" --yes --backup 2>&1 </dev/null); rc=$?
    rc_is 'the removal finishes' 0 "$rc"
    ok_if 'nothing the tool kept is left' test ! -e "$E/varlib"
    ok_if 'nor the opened backup' test ! -e "$E/run/darban-restore"
    ok_if 'nor what the restore replaced, or a backup that stopped' test ! -e "$E/pki-backups/pre-restore-old" -a ! -e "$E/pki-backups/.new.abcdefgh"
    ok_if 'the encrypted backup stays' test -s "$E/pki-backups/one.tar.age"
    has 'it says the copy went' 'Deleted too: the copy of the CA that a restore had replaced' "$out"
    has 'and that the encrypted ones stay' 'Kept: the encrypted backups of the CA' "$out"
    for unit in 'darban-settings-rollback-\*.timer' darban-api.socket 'darban-job-\*.service' darban-sweep.timer darban-links.service; do
        grep -q "^systemctl stop $unit" "$STUB_LOG"; rc_is "stopped: $unit" 0 "$?"
    done
    listing=$(tar -tzPf "$(ls "$E"/backups/darban-backup-*.tar.gz)")
    has 'the backup holds the change that waits' 'settings/pending/plan' "$listing"
    lacks 'and no folder of a drill' '.drill.' "$listing"
    lacks 'or of a restore' '.restore-stage.' "$listing"
}

test_remove_everything_removes_nothing_without_its_backup() {
    # The backup is tried again when a file changed while it was read. When it cannot be made, nothing is removed.
    local out rc
    built_server
    cat > "$E/bin/tar" <<STUB
#!/usr/bin/env bash
if [[ " \$* " == *' -czPf '* ]]; then
    echo try >> "$E/tar-tries"
    if (( \$(wc -l < "$E/tar-tries") <= \${TAR_FAILS:-0} )); then exit 1; fi
fi
exec /usr/bin/tar "\$@"
STUB
    chmod +x "$E/bin/tar"
    : > "$STUB_LOG"
    out=$(TAR_FAILS=99 bash "$E/lib/remove-server.sh" --yes --backup 2>&1 </dev/null); rc=$?
    rc_not0 'a backup that cannot be made stops the removal' "$rc"
    has 'it says so' 'The backup failed, so nothing was removed' "$out"
    ok_if 'the CA and the users stay' test -s "$PKI/ca.crt" -a -d "$E/varlib/users"
    ok_if 'no part of a backup is left' test -z "$(ls "$E/backups")"
    if grep -q 'systemctl stop\|purge' "$STUB_LOG"; then result 0 'and nothing was stopped'; else result 1 'and nothing was stopped'; fi
    rm -f "$E/tar-tries"
    TAR_FAILS=1 bash "$E/lib/remove-server.sh" --yes --backup >/dev/null 2>&1 </dev/null; rc_is 'one that works the second time is enough' 0 "$?"
    ok_if 'the backup is there' test -n "$(ls "$E/backups")"
    ok_if 'and the rest is gone' test ! -e "$E/varlib" -a ! -e "$PKI"
}

test_remove_everything_refuses_an_unfinished_restore() {
    # Run by itself, the script does what the menu does. A link in the place of the data folder is not followed either.
    local out rc
    built_server
    echo 'state=starting' > "$E/varlib/restore.journal"
    out=$(bash "$E/lib/remove-server.sh" --yes --backup 2>&1 </dev/null); rc=$?
    rc_not0 'it refuses' "$rc"
    has 'and says how to finish the restore' 'sudo darban restore --resume' "$out"
    ok_if 'nothing is removed' test -s "$PKI/ca.crt" -a -s "$E/varlib/restore.journal" -a -d "$E/varlib/users"
    ok_if 'and no backup is made' test -z "$(ls "$E/backups")"
    rm -f "$E/varlib/restore.journal"
    mv "$E/varlib" "$E/elsewhere"; ln -s "$E/elsewhere" "$E/varlib"
    out=$(bash "$E/lib/remove-server.sh" --yes 2>&1 </dev/null); rc=$?
    rc_not0 'a link in place of the folder is refused' "$rc"
    has 'it is named' "$E/varlib is a link" "$out"
    ok_if 'and what is behind it stays' test -d "$E/elsewhere/users" -a -s "$PKI/ca.crt"
}

test_remove_everything_deletes_only_its_own_home_copies() {
    # A copy in the home of an SSH user goes only while it is the file this tool made; a changed one and a link stay.
    local out rc one two three
    built_server
    menu '1\nsecond\n0\n' >/dev/null
    menu '1\nthird\n0\n' >/dev/null
    two_homes
    ssh_user ali
    keep_file first >/dev/null; keep_file second >/dev/null; keep_file third >/dev/null
    one=$E/home/ali/$(cn_of first).ovpn two=$E/home/ali/$(cn_of second).ovpn three=$E/home/ali/$(cn_of third).ovpn
    ok_if 'ali has three copies' test -s "$one" -a -s "$two" -a -s "$three"
    echo '# my note' >> "$two"
    echo mine > "$E/mine"; rm -f "$three"; ln -s "$E/mine" "$three"
    out=$(bash "$E/lib/remove-server.sh" --yes 2>&1 </dev/null); rc=$?
    rc_is 'the removal finishes' 0 "$rc"
    ok_if 'the copy this tool made goes' test ! -e "$one"
    ok_if 'the changed one stays' test -s "$two"
    ok_if 'and so does a link, with its file' test -L "$three" -a -s "$E/mine"
    has 'the changed one is named' "$two" "$out"
    lacks 'the deleted one is not' "$one" "$out"
    ok_if 'the records are gone' test ! -e "$E/clients"
}

test_uninstall_says_what_stays_and_what_the_vpn_needs() {
    # Removing only the tool keeps the data, and says which of it the VPN needs and which holds a key in the clear.
    local out copy
    built_server
    two_homes
    ssh_user ali
    keep_file first >/dev/null
    copy=$E/home/ali/$(cn_of first).ovpn
    mkdir -p "$E/varlib/.drill.abcdefgh" "$E/varlib/.restore-stage.abcdefgh" "$E/run/darban-restore" "$E/pki-backups/pre-restore-old" "$E/acme-home"
    : > "$E/run/darban-restore/up.tar"
    echo 'state=starting' > "$E/varlib/restore.journal"
    out=$(bash "$E/lib/uninstall.sh" --yes 2>&1 </dev/null); rc_is 'uninstall succeeds' 0 "$?"
    ok_if 'an unfinished restore keeps its folder' test -d "$E/varlib/.restore-stage.abcdefgh"
    has 'and the text says how to finish it' 'A restore is unfinished' "$out"

    install_removal_scripts
    rm -f "$E/varlib/restore.journal"
    out=$(bash "$E/lib/uninstall.sh" --yes 2>&1 </dev/null); rc_is 'uninstall succeeds again' 0 "$?"
    ok_if 'without one, the temporary folders go' test ! -e "$E/varlib/.restore-stage.abcdefgh" -a ! -e "$E/varlib/.drill.abcdefgh" -a ! -e "$E/run/darban-restore"
    ok_if 'the users, the settings and the copies stay' test -d "$E/varlib/users" -a -s "$E/cfg/nat.nft" -a -s "$copy" -a -d "$E/pki-backups/pre-restore-old"
    has 'the VPN needs its settings folder' 'Do not delete it while the VPN is in use' "$out"
    has 'which is named' "$E/cfg   (the rules that give clients internet" "$out"
    has 'the users are named' "$E/varlib   (the users and their limits" "$out"
    has 'the CA that is not encrypted is named' "$E/pki-backups/pre-restore-old   (the CA a restore replaced, NOT encrypted" "$out"
    has 'the copy in the home is named' "$copy   (a copy of a profile" "$out"
    has 'and the timer of acme.sh' 'sudo systemctl disable --now darban-acme.timer' "$out"
    lacks 'nothing is said of an unfinished restore' 'A restore is unfinished' "$out"
}

test_remove_everything_keeps_the_link_certificate() {
    # Let's Encrypt gives 5 a week for one address: the link certificate stays for the next install, unless
    # the admin deletes it.
    local out
    built_server
    mkdir -p "$E/le/live/darban-ovpn-links" "$E/varlib"
    echo cert > "$E/le/live/darban-ovpn-links/fullchain.pem"
    echo '1 vpn.example.com' > "$E/varlib/link-certificates.log"
    echo 'certbot_cert darban-ovpn-links' >> "$E/cfg/.server-setup-started"
    printf '#!/usr/bin/env bash\necho "certbot $*" >> "$STUB_LOG"\n' > "$E/bin/certbot"; chmod +x "$E/bin/certbot"
    : > "$STUB_LOG"
    out=$(printf '2\n1\n1\nremove-everything\n' | bash "$E/manager.sh" remove-all 2>&1)
    has 'it asks, and keeping is the default' "Keep the Let's Encrypt certificate of the links?" "$out"
    has 'it says the certificate stays' "Kept the Let's Encrypt certificate darban-ovpn-links" "$out"
    has 'and how to delete it' 'To delete it: sudo rm -rf /etc/letsencrypt/live/darban-ovpn-links' "$out"
    if grep -q 'certbot delete' "$STUB_LOG"; then result 0 'certbot does not delete it'; else result 1 'certbot does not delete it'; fi
    ok_if 'the record of issues stays' test -s "$E/varlib/link-certificates.log"
    [[ $(ls -A "$E/varlib") == link-certificates.log ]]; rc_is 'and nothing else of the tool' 0 "$?"
}

test_a_kept_certificate_survives_certbot_from_apt() {
    # A purge of Ubuntu's certbot deletes /etc/letsencrypt (seen on a test server): with the certificate kept,
    # certbot's packages are removed instead, and the rest is purged as usual.
    local out
    built_server
    mkdir -p "$E/le/live/darban-ovpn-links" "$E/varlib"
    echo cert > "$E/le/live/darban-ovpn-links/fullchain.pem"
    printf 'certbot_cert darban-ovpn-links\npackage certbot\ndep python3-certbot\ndep python3-acme\n' >> "$E/cfg/.server-setup-started"
    printf '#!/usr/bin/env bash\necho "certbot $*" >> "$STUB_LOG"\n' > "$E/bin/certbot"; chmod +x "$E/bin/certbot"
    : > "$STUB_LOG"
    out=$(printf '2\n1\n1\nremove-everything\n' | AUTOREMOVE='python3-certbot python3-acme' bash "$E/manager.sh" remove-all 2>&1)
    has 'the certificate is kept' "Kept the Let's Encrypt certificate darban-ovpn-links" "$out"
    grep -q -- '-y -q remove certbot$' "$STUB_LOG"; rc_is 'certbot is removed, not purged' 0 "$?"
    grep -q -- '-y -q remove python3-certbot$' "$STUB_LOG"; rc_is 'and so is its library' 0 "$?"
    if grep -Eq -- '-y -q purge .*\b(certbot|python3-certbot)\b' "$STUB_LOG"; then result 0 'neither is purged'; else result 1 'neither is purged'; fi
    grep -q -- '-y -q purge python3-acme$' "$STUB_LOG"; rc_is 'other dependencies are purged as usual' 0 "$?"

}

test_remove_everything_can_delete_the_link_certificate() {
    local out
    built_server
    mkdir -p "$E/le/live/darban-ovpn-links" "$E/varlib"
    echo cert > "$E/le/live/darban-ovpn-links/fullchain.pem"
    echo '1 vpn.example.com' > "$E/varlib/link-certificates.log"
    printf 'certbot_cert darban-ovpn-links\npackage certbot\n' >> "$E/cfg/.server-setup-started"
    printf '#!/usr/bin/env bash\necho "certbot $*" >> "$STUB_LOG"\n' > "$E/bin/certbot"; chmod +x "$E/bin/certbot"
    : > "$STUB_LOG"
    out=$(printf '2\n2\n1\nremove-everything\n' | bash "$E/manager.sh" remove-all 2>&1)
    grep -Eq -- '-y -q purge .*\bcertbot\b' "$STUB_LOG"; rc_is 'with the certificate deleted, certbot is purged as before' 0 "$?"
    has 'deleting is a choice' 'The certificate will be deleted.' "$out"
    grep -q 'certbot delete --non-interactive --cert-name darban-ovpn-links' "$STUB_LOG"; rc_is 'certbot deletes it' 0 "$?"
    ok_if 'with the record of issues' test ! -e "$E/varlib/link-certificates.log"
}

test_remove_everything_backup_choice() {
    local out rc
    built_server
    out=$(printf '2\n1\nremove-everything\n' | bash "$E/manager.sh" remove-all 2>&1); rc=$?
    rc_is 'removal without a backup finishes' 0 "$rc"
    has 'option 2 skips the backup' 'No backup will be made' "$out"
    has 'it says the tool does not restore that file' 'does not restore the file in /root' "$out"
    has 'and what brings this server back' 'use Back up the CA now first' "$out"
    ok_if 'no backup file exists' test -z "$(ls "$E/backups")"
}

test_remove_everything_refuses_a_server_it_did_not_set_up() {
    local out rc
    prepare_blank_server
    INSTALLED_PKGS=nftables setup_run --port 21194 --yes >/dev/null
    install_removal_scripts
    rm -f "$E/cfg/.server-setup-started"
    : > "$STUB_LOG"
    out=$(bash "$E/manager.sh" remove-all 2>&1 </dev/null); rc=$?
    rc_not0 'the menu action refuses' "$rc"
    has 'it explains' 'was not set up by this tool' "$out"
    out=$(bash "$E/lib/remove-server.sh" --yes 2>&1 </dev/null); rc=$?
    rc_not0 'the script refuses by itself' "$rc"
    ok_if 'the CA stays' test -s "$PKI/ca.crt"
    ok_if 'server.conf stays' test -s "$SERVER_CONF"
    if grep -q 'purge' "$STUB_LOG"; then result 0 'nothing is purged'; else result 1 'nothing is purged'; fi

    out=$(bash "$E/lib/remove-server.sh" 2>&1 </dev/null); rc=$?
    rc_is 'without --yes it only explains' 2 "$rc"
}

test_remove_everything_never_takes_other_packages() {
    local out rc log
    built_server
    : > "$STUB_LOG"
    out=$(REMV_EXTRA=some-other-tool AUTOREMOVE='liblzo2-2 foreign-orphan' bash "$E/lib/remove-server.sh" --yes 2>&1 </dev/null); rc=$?
    rc_is 'removal finishes' 0 "$rc"
    log=$(grep -v -- ' -s ' "$STUB_LOG")
    lacks 'nothing is purged if another package would go too' 'purge' "$log"
    has 'it reports what was kept' 'would also remove: some-other-tool' "$out"
    ok_if 'the server files are still removed' test ! -e "$E/server"

    fresh
    built_server
    : > "$STUB_LOG"
    out=$(AUTOREMOVE='liblzo2-2 foreign-orphan' bash "$E/lib/remove-server.sh" --yes 2>&1 </dev/null)
    log=$(grep -v -- ' -s ' "$STUB_LOG")
    has 'a dependency of the setup is cleaned up' 'purge liblzo2-2' "$log"
    lacks 'another program orphan stays' 'foreign-orphan' "$log"
}

test_remove_everything_kernel_rules() {
    local out rc log
    prepare_blank_server
    export APT_PLAN='Inst linux-image-virtual-hwe-24.04 Inst linux-image-7.0.0-42-generic'
    INSTALLED_PKGS=nftables setup_run --port 21194 --yes >/dev/null
    install_removal_scripts
    [[ $(KERNEL_RUN=7.0.0-42-generic bash "$E/lib/remove-server.sh" --kernel-status) == running ]]; rc_is 'the running kernel is reported' 0 "$?"
    [[ $(KERNEL_RUN=6.8.0-50-generic bash "$E/lib/remove-server.sh" --kernel-status) == removable ]]; rc_is 'another kernel is removable' 0 "$?"

    : > "$STUB_LOG"
    out=$(KERNEL_RUN=7.0.0-42-generic bash "$E/lib/remove-server.sh" --yes --kernel 2>&1 </dev/null); rc=$?
    rc_not0 'removing the running kernel is refused' "$rc"
    ok_if 'nothing else was removed either' test -s "$PKI/ca.crt"

    out=$(printf '1\n1\nremove-everything\n' | KERNEL_RUN=7.0.0-42-generic bash "$E/manager.sh" remove-all 2>&1)
    has 'the menu says the kernel stays' 'the system is running it now' "$out"
    log=$(grep -v -- ' -s ' "$STUB_LOG")
    lacks 'the running kernel is not purged' 'linux-image' "$log"

    fresh
    prepare_blank_server
    INSTALLED_PKGS=nftables setup_run --port 21194 --yes >/dev/null
    install_removal_scripts
    : > "$STUB_LOG"
    out=$(printf '1\n2\nremove-everything\n' | KERNEL_RUN=6.8.0-50-generic bash "$E/manager.sh" remove-all 2>&1); rc=$?
    rc_is 'removal with the kernel finishes' 0 "$rc"
    log=$(grep -v -- ' -s ' "$STUB_LOG")
    has 'the chosen kernel is purged' 'purge linux-image-7.0.0-42-generic linux-image-virtual-hwe-24.04' "$log"
    unset APT_PLAN
}

test_install_picks_a_free_network_by_itself() {
    local out rc
    prepare_blank_server
    out=$(FAKE_ROUTE=10.8.0.0/24 setup_run --port 21194 --yes); rc=$?
    rc_is 'setup finishes' 0 "$rc"
    grep -q '^server 10.9.0.0 255.255.255.0' "$SERVER_CONF"; rc_is 'a taken default moves to the next free network' 0 "$?"
}

conf_has() { grep -q -- "$1" "$SERVER_CONF"; }
fail_restart_when() {
    # systemctl stand-in: restart fails only while server.conf holds this text, so a rollback can succeed.
    cat > "$E/bin/systemctl" <<STUB
#!/usr/bin/env bash
echo "systemctl \$*" >> "\$STUB_LOG"
q=0; for a; do [[ \$a == --quiet ]] && q=1; done
case " \$* " in
  *" restart "*) if grep -q -- '$1' "\$SERVER_CONF"; then exit 1; fi ;;
  *" is-failed "*) ((q)) || echo active; exit 1 ;;
  *" is-active "*) ((q)) || echo active; exit 0 ;;
  *" is-enabled "*) echo enabled; exit 0 ;;
esac
exit 0
STUB
}

test_advanced_settings_are_applied_and_rolled_back() {
    local out before
    built_server
    out=$(menu '7\n6\n0\n0\n0\n')
    has 'settings offers Advanced' '6  Advanced' "$out"
    has 'it shows the routing' 'full tunnel' "$out"
    has 'it shows the DNS' '1.1.1.1 9.9.9.9' "$out"
    has 'it shows the network' '10.8.0.0/24' "$out"
    has 'it shows the ciphers' 'AES-256-GCM' "$out"

    : > "$STUB_LOG"
    out=$(menu '7\n6\n2\n94.140.14.14 8.8.4.4\n1\n0\n0\n0\n')
    has 'option 1 changes nothing' 'Cancelled; nothing changed' "$out"
    if conf_has 'DNS 94.140.14.14'; then result 0 'the DNS stays after No'; else result 1 'the DNS stays after No'; fi
    if grep -q 'systemctl restart' "$STUB_LOG"; then result 0 'no restart after No'; else result 1 'no restart after No'; fi
    out=$(menu '7\n6\n2\nnot-an-ip\n\n0\n0\n0\n')
    has 'a bad DNS is asked again' 'or one or two IPv4 addresses' "$out"

    out=$(menu '7\n6\n2\n94.140.14.14 8.8.4.4\n2\n0\n0\n0\n')
    has 'the DNS change is confirmed' 'Applied: DNS 94.140.14.14 8.8.4.4' "$out"
    conf_has 'dhcp-option DNS 94.140.14.14'; rc_is 'the new DNS is in server.conf' 0 "$?"
    if conf_has 'dhcp-option DNS 1.1.1.1'; then result 0 'the old DNS is gone'; else result 1 'the old DNS is gone'; fi
    grep -q 'systemctl restart' "$STUB_LOG"; rc_is 'OpenVPN was restarted' 0 "$?"
    grep -q 'server.conf changed: DNS' "$STUB_LOG"; rc_is 'the change is audited' 0 "$?"

    out=$(menu '7\n6\n1\n2\n0\n0\n0\n')
    has 'split tunnel is applied' 'Applied: split tunnel' "$out"
    if conf_has 'redirect-gateway'; then result 0 'split: no redirect'; else result 1 'split: no redirect'; fi
    if conf_has 'dhcp-option DNS'; then result 0 'split: no DNS push'; else result 1 'split: no DNS push'; fi
    out=$(menu '7\n6\n2\n0\n0\n0\n')
    has 'split: DNS is explained, not asked' 'keep their own DNS' "$out"
    out=$(menu '7\n6\n1\n2\n0\n0\n0\n')
    has 'full tunnel is applied' 'Applied: full tunnel' "$out"
    conf_has 'redirect-gateway'; rc_is 'full: redirect is back' 0 "$?"
    conf_has 'dhcp-option DNS 1.1.1.1'; rc_is 'full: default DNS is back' 0 "$?"

    out=$(menu '7\n6\n3\n8.8.8.0\n\n0\n0\n0\n')
    has 'a public network is asked again' 'Enter a private network' "$out"
    out=$(menu '7\n6\n3\n172.20.5.0\n0\n0\n0\n')
    has 'an overlapping network is refused' 'overlaps the existing route 172.20.0.0/16' "$out"
    out=$(menu '7\n6\n3\n10.50.0.0\n2\n0\n0\n0\n')
    has 'the network change is confirmed' 'Applied: VPN network 10.50.0.0/24' "$out"
    conf_has '^server 10.50.0.0 255.255.255.0'; rc_is 'server.conf has the new network' 0 "$?"
    grep -q 'ip saddr 10.50.0.0/24' "$E/cfg/nat.nft"; rc_is 'NAT follows the new network' 0 "$?"
    # The network changes between the screen and the action: nothing is changed, and nothing is taken from the screen.
    cp "$SERVER_CONF" "$E/conf.before"
    cp "$E/cfg/nat.nft" "$E/nat.before"
    out=$(FLOCK_HOOK="sed -i 's/^server 10.50.0.0/server 10.60.0.0/' '$SERVER_CONF'" menu '7
6
3
10.70.0.0
2
0
0
0
')
    has 'a network changed meanwhile is refused' 'another session changed it. Nothing was changed' "$out"
    conf_has '^server 10.60.0.0 255.255.255.0'; rc_is 'server.conf is the one the other session left' 0 "$?"
    cmp -s "$E/cfg/nat.nft" "$E/nat.before"; rc_is 'and NAT is untouched' 0 "$?"
    sed -i 's/^server 10.60.0.0/server 10.50.0.0/' "$SERVER_CONF"

    out=$(menu '7\n6\n4\nBF-CBC\n\n0\n0\n0\n')
    has 'a non-AEAD cipher is refused' 'or only AES-256-GCM, AES-128-GCM and CHACHA20-POLY1305' "$out"
    out=$(menu '7\n6\n4\nAES-256-GCM\n2\n0\n0\n0\n')
    has 'the ciphers change' 'Applied: data ciphers AES-256-GCM' "$out"
    conf_has '^data-ciphers AES-256-GCM$'; rc_is 'one data-ciphers line remains' 0 "$?"
    out=$(menu '7\n6\n5\n10 5\n\n0\n0\n0\n')
    has 'a too short timeout is refused' 'at least twice the first' "$out"
    out=$(menu '7\n6\n5\n15 90\n2\n0\n0\n0\n')
    conf_has '^keepalive 15 90$'; rc_is 'keepalive changes' 0 "$?"
    out=$(menu '7\n6\n6\n4\n2\n0\n0\n0\n')
    conf_has '^verb 4$'; rc_is 'log detail changes' 0 "$?"

    # Common values come as a numbered list; a number picks one, and a value can still be typed.
    out=$(menu '7\n6\n2\n3\n2\n0\n0\n0\n')
    has 'the DNS list names what each does' 'Quad9, blocks known malicious sites (9.9.9.9 149.112.112.112)' "$out"
    has "the DNS list says Google shares part of the server's address" \
        "Google, tells each site's DNS part of this server's address (8.8.8.8 8.8.4.4)" "$out"
    has 'a number picks a DNS' 'Applied: DNS 9.9.9.9 149.112.112.112' "$out"
    out=$(menu '7\n6\n5\n3\n2\n0\n0\n0\n')
    conf_has '^keepalive 5 30$'; rc_is 'a number picks a keepalive' 0 "$?"
    out=$(menu '7\n6\n4\n2\n2\n0\n0\n0\n')
    conf_has '^data-ciphers CHACHA20-POLY1305:AES-256-GCM:AES-128-GCM$'; rc_is 'a number picks ciphers' 0 "$?"
    out=$(menu '7\n6\n3\n\n0\n0\n0\n')
    has 'the network question suggests a free one' 'A free one on this server: 10.8.0.0' "$out"
    out=$(menu '7\n6\n0\n0\n')
    has 'Advanced says what it holds' 'The defaults suit most servers' "$out"
    has 'items that restart OpenVPN are marked' 'DNS for clients *' "$out"
    has 'and the mark is explained' '* restarts OpenVPN' "$out"
    out=$(menu '7\n0\n0\n')
    has 'Settings says what it holds' 'What clients connect to, and how profiles are shared' "$out"
    has 'the protocol is marked as a restart' 'OpenVPN protocol *' "$out"

    before=$(cat "$SERVER_CONF")
    cp "$E/cfg/nat.nft" "$E/nat.before"
    fail_restart_when 'keepalive 20 120'
    out=$(menu '7\n6\n5\n20 120\n2\n0\n0\n0\n')
    has 'a service that does not come back is rolled back' 'Rolled back' "$out"
    has 'it says nothing changed' 'Nothing was changed' "$out"
    [[ $before == "$(cat "$SERVER_CONF")" ]]; rc_is 'server.conf is exactly as before' 0 "$?"
    fail_restart_when '^server 10.60.0.0'
    out=$(menu '7\n6\n3\n10.60.0.0\n2\n0\n0\n0\n')
    [[ $before == "$(cat "$SERVER_CONF")" ]]; rc_is 'a failed network change restores server.conf' 0 "$?"
    cmp -s "$E/cfg/nat.nft" "$E/nat.before"; rc_is 'a failed network change restores NAT' 0 "$?"
}

geo_source() {
    # geo_source <count> [country] [first byte]: a list of a country, Iran unless named, with <count> public /24 ranges
    # that do not touch, in 37.0.0.0/8 unless another first byte is given, where the tool downloads it, with a comment,
    # an IPv6 range and a private one, which are left out. Iran also gets one of its five CDN lists.
    local i cc=${2:-ir} first=${3:-37}
    mkdir -p "$E/geo-src/text"
    {
        printf '# a comment\n2001:db8::/32\n10.0.0.0/8\n'
        for (( i = 0; i < $1; i++ )); do printf '%d.%d.%d.0/24\n' "$first" $(( i / 125 + 1 )) $(( (i % 125) * 2 )); done
    } > "$E/geo-src/text/$cc.txt"
    if [[ $cc == ir ]]; then printf '185.143.232.0/22\n' > "$E/geo-src/text/arvancloud.txt"; fi
}

test_blocked_destinations_are_applied_and_kept() {
    local out nat=$E/cfg/nat.nft
    built_server
    geo_source 600
    out=$(menu '7\n0\n0\n')
    has 'Settings offers blocked destinations' "$(printf '%-24s %s' 'Blocked destinations' none)" "$out"

    out=$(menu '7\n7\n1\n1\n1\n0\n0\n0\n')
    has 'the list offers Iran' 'Iran' "$out"
    has 'option 1 keeps the countries as they are' 'Cancelled; nothing changed' "$out"
    if grep -q '^BLOCK_COUNTRIES=' "$E/cfg/config"; then result 0 'nothing is saved after No'; else result 1 'nothing is saved after No'; fi
    : > "$STUB_LOG"
    out=$(menu '7\n7\n1\n1\n2\n0\n0\n0\n')
    # 600 ranges of Iran and one of a CDN; the comment, the IPv6 range and the private range are left out.
    has 'Iran is blocked' 'Saved: blocked countries Iran. Applied at once.' "$out"
    has 'its size is said' 'Iran: 601 ranges' "$out"
    grep -q '^BLOCK_COUNTRIES=ir$' "$E/cfg/config"; rc_is 'the setting is saved' 0 "$?"
    grep -q '37\.1\.0\.0/24' "$nat"; rc_is 'NAT holds the ranges of Iran' 0 "$?"
    grep -q '185\.143\.232\.0/22' "$nat"; rc_is 'NAT holds the ranges of the CDN' 0 "$?"
    if grep -q '10\.0\.0\.0/8' "$nat"; then result 0 'a private range is left out'; else result 1 'a private range is left out'; fi
    grep -Fq 'ip saddr 10.8.0.0/24 ip daddr @blocked ip protocol tcp reject with tcp reset' "$nat"; rc_is 'TCP to them is refused at once' 0 "$?"
    grep -q 'nft -f' "$STUB_LOG"; rc_is 'the rules are loaded' 0 "$?"
    grep -q 'systemctl enable --now darban-geo.timer' "$STUB_LOG"; rc_is 'the daily update starts' 0 "$?"
    if grep -q 'systemctl restart' "$STUB_LOG"; then result 0 'nothing restarts'; else result 1 'nothing restarts'; fi
    out=$(menu '7\n7\n0\n0\n0\n')
    has 'the menu shows the country' "$(printf '%-24s %s' Countries Iran)" "$out"
    has 'and the lists' "$(printf '%-24s %s' 'Update the lists' "$(date -u +%Y-%m-%d)")" "$out"

    # A broken list replaces neither the good one nor the rules, in the menu or in the daily job.
    geo_source 20
    cp "$nat" "$E/nat.before"
    out=$(menu '7\n7\n5\n0\n0\n0\n')
    has 'a list that shrank by more than half is refused' 'less than half of the 601 of the last one' "$out"
    has 'the last list stays' 'stays in use' "$out"
    cmp -s "$nat" "$E/nat.before"; rc_is 'NAT is unchanged after a refused list' 0 "$?"
    out=$(mgr geo-update); rc_not0 'the daily job fails on a refused list' "$?"
    cmp -s "$nat" "$E/nat.before"; rc_is 'NAT is unchanged after the daily job' 0 "$?"
    rm -rf "$E/geo-src"
    out=$(mgr geo-update); rc_not0 'the daily job fails without the network' "$?"
    has 'it says the last list stays' 'stays in use' "$out"
    geo_source 600
    out=$(mgr geo-update); rc_is 'the daily job updates the list' 0 "$?"
    has 'it says so' 'The lists are up to date: Iran 601 ranges' "$out"

    # A second country by its code, and one there is no list for.
    geo_source 300 af 46
    out=$(menu '7\n7\n1\naf\n2\n0\n0\n0\n')
    has 'a country is added by its code' 'Saved: blocked countries Iran, Afghanistan. Applied at once.' "$out"
    grep -q '^BLOCK_COUNTRIES=ir af$' "$E/cfg/config"; rc_is 'both are saved' 0 "$?"
    out=$(menu '7\n7\n1\nzz\n2\n0\n0\n0\n')
    has 'a country without a list is left out' 'It is left out' "$out"
    has 'and nothing changes' 'Nothing was changed' "$out"
    out=$(menu '7\n7\n1\nfoo\n\n0\n0\n0\n')
    has 'a word that is no code is asked again' 'Enter numbers from the list, or two-letter country codes' "$out"
    out=$(menu '7\n7\n1\n2\n2\n0\n0\n0\n')
    has 'a number turns a country off' 'Saved: blocked countries Iran. Applied at once.' "$out"

    # The owner's own addresses.
    out=$(menu '7\n7\n3\n10.1.2.3\n\n0\n0\n0\n')
    has 'a private address is asked again' 'Enter a public IPv4 address' "$out"
    out=$(menu '7\n7\n3\n1.2.3.4\n0\n0\n0\n')
    has 'an address is blocked' 'Blocked: 1.2.3.4/32' "$out"
    out=$(menu '7\n7\n3\n1.2.3.4\n0\n0\n0\n')
    has 'the same address is not added twice' 'already blocked' "$out"
    out=$(menu '7\n7\n3\n9.9.9.7/24\n0\n0\n0\n')
    has 'a range is written as its network' 'Blocked: 9.9.9.0/24' "$out"
    grep -q '^BLOCK_EXTRA=1.2.3.4/32 9.9.9.0/24$' "$E/cfg/config"; rc_is 'both addresses are saved' 0 "$?"
    grep -q '1\.2\.3\.4/32' "$nat"; rc_is 'NAT holds an address of your own' 0 "$?"
    has 'Settings shows both kinds' 'Iran, and 2 addresses of your own' "$(menu '7\n0\n0\n')"
    out=$(menu '7\n7\n4\n1\n0\n0\n0\n')
    has 'an address is unblocked' 'Unblocked: 1.2.3.4/32' "$out"
    if grep -q '1\.2\.3\.4/32' "$nat"; then result 0 'NAT no longer holds it'; else result 1 'NAT no longer holds it'; fi

    # No country: the timer stops, and the owner's own range stays blocked.
    : > "$STUB_LOG"
    out=$(menu '7\n7\n1\n1\n2\n0\n0\n0\n')
    has 'no country is blocked' 'Saved: no country is blocked now.' "$out"
    if grep -q '37\.1\.0\.0/24' "$nat"; then result 0 'NAT no longer holds Iran'; else result 1 'NAT no longer holds Iran'; fi
    grep -q '9\.9\.9\.0/24' "$nat"; rc_is 'the own range stays' 0 "$?"
    grep -q 'systemctl disable --now darban-geo.timer' "$STUB_LOG"; rc_is 'the daily update stops' 0 "$?"
    out=$(mgr geo-update); rc_is 'without a country, the job only loads your own addresses again' 0 "$?"
    has 'it says so' 'Your own addresses are loaded again' "$out"

    # A new VPN network keeps the blocked ranges, and the rules follow it.
    out=$(menu '7\n6\n3\n10.50.0.0\n2\n0\n0\n0\n')
    has 'the network change is confirmed' 'Applied: VPN network 10.50.0.0/24' "$out"
    grep -Fq 'ip saddr 10.50.0.0/24 ip daddr @blocked' "$nat"; rc_is 'the rules follow the new network' 0 "$?"
    grep -q '9\.9\.9\.0/24' "$nat"; rc_is 'the blocked range stays after a network change' 0 "$?"

    # A line in the file that is not a range never reaches nft.
    printf '9.9.9.0/24\n1.1.1.1/32 }; flush ruleset; {\n' > "$E/cfg/blocked.v4"
    out=$(bash -c 'source "$E/lib/common.sh"; darban_nat_rules 10.8.0.0 eth0')
    lacks 'a line that is not a range is left out' 'flush ruleset' "$out"
    has 'a range is kept' 'elements = { 9.9.9.0/24 }' "$out"

    # In a split tunnel nothing passes this server, so nothing is asked.
    out=$(menu '7\n6\n1\n2\n0\n0\n0\n')
    has 'split tunnel is applied' 'Applied: split tunnel' "$out"
    out=$(menu '7\n7\n3\n0\n0\n0\n')
    has 'a split tunnel is explained' 'In a split tunnel' "$out"
}

test_blocked_destinations_read_the_settings_of_iran_alone() {
    # The names from before other countries came are read, and the next save writes the new ones; the list of Iran
    # moves into the folder of the lists.
    local out
    built_server
    geo_source 600
    menu '7\n7\n1\n1\n2\n0\n0\n0\n' >/dev/null
    mkdir -p "$E/old" && mv "$E/cfg/geo/ir.v4" "$E/cfg/iran.v4" && mv "$E/cfg/geo/ir.info" "$E/cfg/iran.v4.info"
    sed -i 's/^BLOCK_COUNTRIES=ir$/BLOCK_IRAN=yes/' "$E/cfg/config"
    printf 'IRAN_DIRECT=no-android\n' >> "$E/cfg/config"
    out=$(menu '7\n0\n0\n')
    has 'Iran is still blocked, outside the VPN' "Iran"', outside the VPN' "$out"
    lacks 'and nothing is called unknown' 'Unknown setting' "$out"
    out=$(menu '7\n7\n0\n0\n0\n')
    ok_if 'the list moved into its folder' test -s "$E/cfg/geo/ir.v4"
    ok_if 'and its date too' test -s "$E/cfg/geo/ir.info"
    out=$(menu '7\n7\n3\n1.2.3.4\n0\n0\n0\n')
    grep -q '^BLOCK_COUNTRIES=ir$' "$E/cfg/config"; rc_is 'a save writes the new name' 0 "$?"
    grep -q '^COUNTRY_DIRECT=no-android$' "$E/cfg/config"; rc_is 'of both settings' 0 "$?"
    if grep -q '^BLOCK_IRAN=\|^IRAN_DIRECT=' "$E/cfg/config"; then result 0 'and drops the old ones'; else result 1 'and drops the old ones'; fi
}

test_country_sites_go_outside_the_vpn() {
    local out info routes=$E/server/darban-direct.routes small=$E/server/darban-direct-small.routes file=$E/client.conf
    built_server
    geo_source 600
    out=$(menu '7\n7\n2\n2\n0\n0\n0\n')
    has 'countries come first' 'Choose the countries first (item 1)' "$out"
    if grep -q '^COUNTRY_DIRECT=' "$E/cfg/config"; then result 0 'nothing is saved then'; else result 1 'nothing is saved then'; fi
    menu '7\n7\n1\n1\n2\n0\n0\n0\n' >/dev/null
    out=$(menu '7\n7\n2\n2\n0\n0\n0\n')
    has 'connection events are needed' 'Connection events are off' "$out"
    ok_if 'no routes without them' test ! -e "$routes"

    events_here
    out=$(menu '7\n7\n2\n2\n0\n0\n0\n')
    has 'it is on' 'Saved: their sites outside the VPN. Clients get it when they next connect.' "$out"
    grep -q '^COUNTRY_DIRECT=yes$' "$E/cfg/config"; rc_is 'the setting is saved' 0 "$?"
    rc_is 'the routes file starts with its mark' '# darban-direct 1 android=yes' "$(head -n 1 "$routes")"
    grep -qx 'push "route 37.1.0.0 255.255.255.0 net_gateway"' "$routes"; rc_is 'a range of Iran is a route outside the tunnel' 0 "$?"
    rc_is 'every range of the list is a route' 601 "$(grep -c '^push "route ' "$routes")"
    rc_is 'and in the small file too, as they fit' 601 "$(grep -c '^push "route ' "$small")"
    rc_is 'OpenVPN user can read it' 644 "$(stat -c %a "$routes")"
    rc_is 'and the small one' 644 "$(stat -c %a "$small")"
    : > "$file"; connect_into "$file" IV_VER=2.6.12
    rc_is 'a client that connects gets them all' 601 "$(grep -c '^push "route ' "$file")"
    has 'Settings shows it' "Iran"', outside the VPN' "$(menu '7\n0\n0\n')"
    has 'the menu shows it' "$(printf '%-24s %s' 'Their sites' 'outside the VPN')" "$(menu '7\n7\n0\n0\n0\n')"

    out=$(menu '7\n7\n2\n3\n0\n0\n0\n')
    has 'Android can be left out' 'Saved: their sites outside the VPN, not for Android' "$out"
    rc_is 'the file says so' '# darban-direct 1 android=no' "$(head -n 1 "$routes")"
    out=$(menu '7\n7\n2\n3\n0\n0\n0\n')
    has 'the same choice changes nothing' 'Same as now; nothing changed' "$out"
    # Routes that cannot be built leave all three files as they were; routes that cannot be put in place are all removed.
    info=$E/cfg/geo/direct.info
    cp "$routes" "$E/routes.before"; cp "$small" "$E/small.before"; cp "$info" "$E/info.before"
    out=$(DARBAN_TEST_FAIL=direct_write_build menu '7
7
2
2
0
0
0
')
    has 'routes that cannot be built keep the previous ones' 'the previous routes stay as they were' "$out"
    cmp -s "$routes" "$E/routes.before"; rc_is 'the big routes file is byte-identical' 0 "$?"
    cmp -s "$small" "$E/small.before"; rc_is 'and the small one' 0 "$?"
    cmp -s "$info" "$E/info.before"; rc_is 'and the info file' 0 "$?"
    out=$(DARBAN_TEST_FAIL=direct_write_rename menu '7
7
2
3
0
0
0
')
    has 'routes that cannot be put in place are all removed' 'are built again the next time' "$out"
    ok_if 'the big routes file is gone' test ! -e "$routes"
    ok_if 'the small one is gone' test ! -e "$small"
    ok_if 'the info file is gone' test ! -e "$info"
    out=$(menu '7
7
2
2
0
0
0
')
    ok_if 'the next run builds them again' test -e "$routes"
    menu '7
7
2
3
0
0
0
' >/dev/null
    out=$(menu '7\n7\n2\n7\n\n0\n0\n0\n')
    has 'another answer is asked again' 'Enter 1, 2 or 3.' "$out"

    # A longer list: the small file keeps the largest ranges that fit 256 KiB, for older apps.
    geo_source 2000
    out=$(menu '7\n7\n5\n0\n0\n0\n')
    has 'the list is updated' 'The lists are up to date: Iran 2001 ranges' "$out"
    rc_is 'the routes follow it' 2001 "$(grep -c '^push "route ' "$routes")"
    local fit
    fit=$(grep -c '^push "route ' "$small")
    ok_if 'the small file holds fewer, as many as fit' test "$fit" -gt 1000 -a "$fit" -lt 2001
    grep -qx 'push "route 185.143.232.0 255.255.252.0 net_gateway"' "$small"; rc_is 'the largest range comes first' 0 "$?"
    : > "$file"; connect_into "$file" IV_VER=3.10.6 IV_PLAT=win
    rc_is 'an older OpenVPN 3 gets the small file' "$fit" "$(grep -c '^push "route ' "$file")"

    # A country too large for the limit of new apps: the largest ranges go, the rest stays blocked, and it is said.
    geo_source 4500 ru 46
    out=$(menu '7\n7\n1\nru\n2\n0\n0\n0\n')
    has 'a large country is added' 'Saved: blocked countries Iran, Russia' "$out"
    has 'what does not fit is said' 'Russia: the largest' "$out"
    has 'and that the rest stays blocked' 'the rest stays blocked' "$out"
    menu '7\n7\n1\nru\n2\n0\n0\n0\n' >/dev/null

    out=$(menu '7\n7\n2\n1\n0\n0\n0\n')
    has 'it can be turned off' 'Saved: their sites are blocked.' "$out"
    ok_if 'the routes are gone' test ! -e "$routes"
    ok_if 'and the small ones' test ! -e "$small"
    menu '7\n7\n2\n2\n0\n0\n0\n' >/dev/null
    out=$(menu '7\n7\n1\n1\n2\n0\n0\n0\n')
    has 'turning the last country off says it takes this along' 'turns off too' "$out"
    ok_if 'the routes go with the countries' test ! -e "$routes"
    if grep -q '^COUNTRY_DIRECT=' "$E/cfg/config"; then result 0 'and the setting too'; else result 1 'and the setting too'; fi
}

unbound_here() {
    # unbound_here [refuse]: Unbound as if installed, with dns-root-data: its config check passes, or refuses with
    # "refuse".
    printf '#!/usr/bin/env bash\necho "unbound-checkconf $*" >> "$STUB_LOG"\n%s\n' "$( [[ ${1:-} == refuse ]] && printf 'exit 1' || printf 'exit 0')" > "$E/bin/unbound-checkconf"
    chmod +x "$E/bin/unbound-checkconf"
    printf '. IN DS 20326 8 2 E06D44B80B8F1D39A95C0B0D7C65D08458E880409BBC683457104237C7F8EC8D\n' > "$E/dns-root.key"
}

test_dns_on_this_server() {
    local out step conf=$E/unbound/darban.conf nat=$E/cfg/nat.nft
    built_server
    unbound_here
    out=$(menu '7\n0\n0\n')
    has 'Settings offers DNS on this server' "$(printf '%-24s %s' 'DNS on this server' off)" "$out"

    out=$(menu '7\n8\n1\n1\n0\n0\n0\n')
    has 'option 1 keeps it off' 'Cancelled; nothing changed' "$out"
    : > "$STUB_LOG"
    out=$(menu '7\n8\n1\n2\n0\n0\n0\n')
    has 'it is on' 'DNS on this server is on: clients ask 10.8.0.1, which asks 1.1.1.1 9.9.9.9.' "$out"
    if grep -q 'apt-get.* install unbound' "$STUB_LOG"; then result 0 'Unbound already here is not installed again'; else result 1 'Unbound already here is not installed again'; fi
    grep -qx '    interface: 10.8.0.1' "$conf"; rc_is 'Unbound answers on the VPN address' 0 "$?"
    grep -qx '    access-control: 10.8.0.0/24 allow' "$conf"; rc_is 'only to VPN clients' 0 "$?"
    grep -qx '    forward-addr: 1.1.1.1' "$conf"; rc_is 'and asks the upstream DNS' 0 "$?"
    grep -qx '    module-config: "validator iterator"' "$conf"; rc_is 'DNSSEC is checked' 0 "$?"
    grep -q 'use-application-dns.net' "$conf"; rc_is 'Firefox is told to keep its own DNS off' 0 "$?"
    grep -qx 'Restart=always' "$E/units/unbound.service.d/darban.conf"; rc_is 'Unbound starts again by itself' 0 "$?"
    cmp -s "$E/dns-root.key" "$E/varlib/unbound/root.key"; rc_is 'the root key of DNSSEC comes from dns-root-data' 0 "$?"
    rc_is 'clients are told to ask this server' 'push "dhcp-option DNS 10.8.0.1"' "$(grep 'dhcp-option DNS' "$SERVER_CONF")"
    grep -q 'systemctl restart unbound.service' "$STUB_LOG"; rc_is 'Unbound starts with it' 0 "$?"
    grep -q 'systemctl restart openvpn-server@server' "$STUB_LOG"; rc_is 'OpenVPN restarts once' 0 "$?"
    grep -q '^DNS_SERVER=yes$' "$E/cfg/config"; rc_is 'the setting is saved' 0 "$?"
    ok_if 'clients must use it' test -e "$E/cfg/dns-redirect"
    grep -Fq 'ip saddr 10.8.0.0/24 ip daddr != 10.8.0.1 udp dport 53 dnat to 10.8.0.1' "$nat"; rc_is 'their DNS to other servers comes here' 0 "$?"
    grep -Fq 'ip saddr 10.8.0.0/24 tcp dport 853 reject with tcp reset' "$nat"; rc_is 'DNS over TLS from clients is refused' 0 "$?"
    has 'Settings shows it' 'on, asks 1.1.1.1 9.9.9.9' "$(menu '7\n0\n0\n')"

    # The upstream DNS, from this menu or from Advanced: only Unbound restarts.
    : > "$STUB_LOG"
    out=$(menu '7\n8\n2\n3\n0\n0\n0\n')
    has 'a new upstream DNS' 'Applied: this server asks 9.9.9.9 149.112.112.112. Nothing restarted but Unbound.' "$out"
    grep -qx '    forward-addr: 149.112.112.112' "$conf"; rc_is 'Unbound asks it' 0 "$?"
    if grep -q 'systemctl restart openvpn' "$STUB_LOG"; then result 0 'OpenVPN does not restart for it'; else result 1 'OpenVPN does not restart for it'; fi
    rc_is 'clients still ask this server' 'push "dhcp-option DNS 10.8.0.1"' "$(grep 'dhcp-option DNS' "$SERVER_CONF")"
    out=$(menu '7\n6\n2\n1\n0\n0\n0\n')
    has 'Advanced says where clients ask' 'DNS on this server is on (Settings > 8)' "$out"
    has 'and sets the upstream DNS' 'Applied: this server asks 1.1.1.1 1.0.0.1' "$out"

    # DNS over TLS: with a DNS of the list, and not with an address whose certificate cannot be checked.
    out=$(menu '7\n8\n3\n2\n0\n0\n0\n')
    has 'DNS over TLS is on' 'Applied: DNS over TLS on' "$out"
    grep -qx '    forward-tls-upstream: yes' "$conf"; rc_is 'Unbound asks over TLS' 0 "$?"
    grep -qx '    forward-addr: 1.1.1.1@853#cloudflare-dns.com' "$conf"; rc_is 'and checks the name of the certificate' 0 "$?"
    out=$(menu '7\n8\n2\n203.0.114.53\n0\n0\n0\n')
    has 'TLS turns off for an address it cannot check' 'TLS cannot be checked with 203.0.114.53' "$out"
    if grep -q 'forward-tls-upstream' "$conf"; then result 0 'TLS is gone from the file'; else result 1 'TLS is gone from the file'; fi
    out=$(menu '7\n8\n3\n2\n0\n0\n0\n')
    has 'and is not turned on again for it' 'Choose one of the four DNS of the list first' "$out"
    menu '7\n8\n2\n1\n0\n0\n0\n' >/dev/null

    # Clients must use it, and DNSSEC.
    out=$(menu '7\n8\n4\n2\n0\n0\n0\n')
    has 'clients may use another DNS' 'Applied: clients use it off' "$out"
    ok_if 'the flag is gone' test ! -e "$E/cfg/dns-redirect"
    if grep -q 'dnat to' "$nat"; then result 0 'and the rule that sent DNS here'; else result 1 'and the rule that sent DNS here'; fi
    if grep -q 'use-application-dns.net' "$conf"; then result 0 'Firefox is no longer told'; else result 1 'Firefox is no longer told'; fi
    menu '7\n8\n4\n2\n0\n0\n0\n' >/dev/null
    out=$(menu '7\n8\n5\n2\n0\n0\n0\n')
    has 'DNSSEC is off' 'Applied: the DNSSEC check off' "$out"
    grep -qx '    module-config: "iterator"' "$conf"; rc_is 'Unbound no longer checks it' 0 "$?"
    cp "$conf" "$E/unbound.before"
    unbound_here refuse
    out=$(menu '7\n8\n5\n2\n0\n0\n0\n')
    has 'a file Unbound refuses changes nothing' 'unbound-checkconf refused the new file' "$out"
    cmp -s "$conf" "$E/unbound.before"; rc_is 'the file that ran stays' 0 "$?"
    grep -q '^DNS_DNSSEC=no$' "$E/cfg/config"; rc_is 'and so does the setting' 0 "$?"
    unbound_here

    # A new VPN network: clients ask the new address, Unbound answers there, and DNS is sent there.
    out=$(menu '7\n6\n3\n10.50.0.0\n2\n0\n0\n0\n')
    has 'the network change is confirmed' 'Applied: VPN network 10.50.0.0/24' "$out"
    rc_is 'clients ask the new address' 'push "dhcp-option DNS 10.50.0.1"' "$(grep 'dhcp-option DNS' "$SERVER_CONF")"
    grep -qx '    interface: 10.50.0.1' "$conf"; rc_is 'Unbound answers there' 0 "$?"
    grep -Fq 'udp dport 53 dnat to 10.50.0.1' "$nat"; rc_is 'and DNS is sent there' 0 "$?"
    out=$(menu '7\n6\n1\n0\n0\n0\n')
    has 'a split tunnel waits for it to be off' 'Turn DNS on this server off first' "$out"

    # Off: clients ask the upstream DNS again, and the tool's files go.
    : > "$STUB_LOG"
    out=$(menu '7\n8\n1\n2\n0\n0\n0\n')
    has 'it is off' 'DNS on this server is off. Clients ask 1.1.1.1 1.0.0.1 again.' "$out"
    rc_is 'clients are told the upstream DNS' "$(printf 'push "dhcp-option DNS 1.1.1.1"\npush "dhcp-option DNS 1.0.0.1"')" "$(grep 'dhcp-option DNS' "$SERVER_CONF")"
    ok_if 'the file of Unbound is gone' test ! -e "$conf"
    ok_if 'and its drop-in' test ! -e "$E/units/unbound.service.d/darban.conf"
    ok_if 'and the flag' test ! -e "$E/cfg/dns-redirect"
    if grep -q '^DNS_SERVER=' "$E/cfg/config"; then result 0 'the setting is off'; else result 1 'the setting is off'; fi

    # Without Unbound it is installed first; when it does not start, clients keep their DNS.
    rm -f "$E/bin/unbound-checkconf"
    : > "$STUB_LOG"
    out=$(menu '7\n8\n1\n2\n0\n0\n0\n')
    grep -q 'apt-get.* install unbound' "$STUB_LOG"; rc_is 'Unbound is installed' 0 "$?"
    has 'one that does not start changes nothing else' 'Nothing else was changed' "$out"
    rc_is 'clients keep their DNS' "$(printf 'push "dhcp-option DNS 1.1.1.1"\npush "dhcp-option DNS 1.0.0.1"')" "$(grep 'dhcp-option DNS' "$SERVER_CONF")"
}

test_dns_change_is_taken_back_when_a_step_fails() {
    # M24-02: Unbound changed, then the rules or the save failed: Unbound, the rules and the settings go back together,
    # and the message never says that nothing was changed.
    local out conf=$E/unbound/darban.conf nat=$E/cfg/nat.nft
    built_server
    unbound_here
    # server.conf with the DNS clients are told cannot be written: Unbound does not stay on alone.
    cp "$SERVER_CONF" "$E/server.before"
    out=$(DARBAN_TEST_FAIL=dns_push menu '7\n8\n1\n2\n0\n0\n0\n')
    has 'a server.conf that is not written is said' 'server.conf could not be written' "$out"
    ok_if "Unbound's file is gone again" test ! -e "$conf"
    cmp -s "$SERVER_CONF" "$E/server.before"; rc_is 'clients are told what they were' 0 "$?"
    if grep -q '^DNS_SERVER=yes$' "$E/cfg/config"; then result 0 'and the setting stays off'; else result 1 'and the setting stays off'; fi
    menu '7
8
1
2
0
0
0
' >/dev/null
    grep -q '^DNS_SERVER=yes$' "$E/cfg/config"; rc_is 'DNS on this server is on' 0 "$?"
    cp "$conf" "$E/conf.before"
    cp "$nat" "$E/nat.before"
    out=$(DARBAN_TEST_FAIL=save_config menu '7
8
5
2
0
0
0
')
    has 'a setting that is not saved is said' 'The setting could not be saved, so Unbound and the rules were put back as they were.' "$out"
    cmp -s "$conf" "$E/conf.before"; rc_is "Unbound's file is the one that ran" 0 "$?"
    cmp -s "$nat" "$E/nat.before"; rc_is 'and so are the rules' 0 "$?"
    # A step that does not come back is said, and "put back" is not.
    for step in dns_back_conf dns_back_rpz dns_back_restart dns_back_redirect; do
        out=$(DARBAN_TEST_FAIL=save_config,$step menu '7
8
5
2
0
0
0
')
        has "a rollback that fails is said ($step)" 'did not come back' "$out"
        lacks "and it is not called put back ($step)" 'put back as they were' "$out"
        cp "$E/conf.before" "$conf"; cp "$E/nat.before" "$nat"
    done
    if grep -q '^DNS_DNSSEC=no$' "$E/cfg/config"; then result 0 'the setting is not in the file'; else result 1 'the setting is not in the file'; fi
    out=$(DARBAN_TEST_FAIL=dns_redirect menu '7
8
5
2
0
0
0
')
    has 'rules that do not load are said' 'The rules that send DNS here did not load, so Unbound and the rules were put back as they were.' "$out"
    lacks 'and it is not said that nothing was changed' 'Nothing was changed' "$out"
    cmp -s "$conf" "$E/conf.before"; rc_is "Unbound's file is the one that ran after it too" 0 "$?"
    cmp -s "$nat" "$E/nat.before"; rc_is 'and the rules' 0 "$?"
    ok_if 'the flag that sends DNS here stays' test -e "$E/cfg/dns-redirect"
    # Turned on and not saved: it is off again, and clients ask the upstream DNS.
    menu '7
8
1
2
0
0
0
' >/dev/null
    out=$(DARBAN_TEST_FAIL=save_config menu '7
8
1
2
0
0
0
')
    has 'a turn-on that is not saved is taken back' 'The setting could not be saved, so DNS on this server was turned off again.' "$out"
    ok_if "Unbound's file is gone" test ! -e "$conf"
    ok_if 'and the flag' test ! -e "$E/cfg/dns-redirect"
    rc_is 'clients ask the upstream DNS' "$(printf 'push "dhcp-option DNS 1.1.1.1"
push "dhcp-option DNS 9.9.9.9"')" "$(grep 'dhcp-option DNS' "$SERVER_CONF")"
}

test_restore_builds_dns_from_the_restored_settings() {
    # M24-03: a restore with DNS on builds Unbound's file from the restored settings, though a file is already here,
    # for another VPN network.
    local out fp conf=$E/unbound/darban.conf
    template_server
    unbound_here
    sed -i '/dhcp-option DNS/d' "$SERVER_CONF"
    printf 'push "dhcp-option DNS 10.8.0.1"
' >> "$SERVER_CONF"
    printf 'DNS_SERVER=yes
DNS_UPSTREAM=9.9.9.9
' >> "$E/cfg/config"
    backup_key_set
    menu '1
bob
0
' >/dev/null
    (cd "$E" && opened_backup "$E/backup.tar")
    fp=$(ca_fp)
    mkdir -p "$E/unbound"
    printf 'server:
    interface: 10.50.0.1
' > "$conf"
    out=$(printf '2
' | bash "$E/manager.sh" restore "$E/backup.tar" --ca-fingerprint "$fp" 2>&1); rc_is 'the restore succeeds' 0 "$?"
    grep -qx '    interface: 10.8.0.1' "$conf"; rc_is "Unbound's file answers on the restored network" 0 "$?"
    grep -qx '    forward-addr: 9.9.9.9' "$conf"; rc_is 'and asks the restored upstream DNS' 0 "$?"
    lacks 'no fallback is needed' 'does not run it' "$out"
    # Unbound that does not accept the file: the old fallback, with a warning, and the restore still succeeds.
    unbound_here refuse
    out=$(printf '2
' | bash "$E/manager.sh" restore "$E/backup.tar" --ca-fingerprint "$fp" 2>&1); rc_is 'a restore where Unbound refuses succeeds too' 0 "$?"
    has 'it warns' 'does not run it: clients ask' "$out"
    rc_is 'clients are told the upstream DNS' 'push "dhcp-option DNS 9.9.9.9"' "$(grep 'dhcp-option DNS' "$SERVER_CONF")"
}

test_restore_rollback_puts_dns_back() {
    # N30-02: a restore that fails after DNS is built from the backup, before the CRL is checked, is rolled back:
    # Unbound's file, the zone of blocked names and the flag that sends DNS here are as they ran, so Unbound answers
    # on the gateway the old server.conf gives clients.
    local out fp conf=$E/unbound/darban.conf zone=$E/unbound-zone/darban.rpz flag=$E/cfg/dns-redirect
    template_server
    unbound_here
    sed -i '/dhcp-option DNS/d' "$SERVER_CONF"
    printf 'push "dhcp-option DNS 10.8.0.1"\n' >> "$SERVER_CONF"
    printf 'DNS_SERVER=yes\nDNS_UPSTREAM=9.9.9.9\nNAMES_BLOCK=x.example\n' >> "$E/cfg/config"
    backup_key_set
    menu '1\nbob\n0\n' >/dev/null
    (cd "$E" && opened_backup "$E/backup.tar")
    fp=$(ca_fp)
    # This server now runs another VPN network, with its own DNS on it.
    sed -i 's/^server 10\.8\.0\.0 /server 10.50.0.0 /; s/dhcp-option DNS 10\.8\.0\.1/dhcp-option DNS 10.50.0.1/' "$SERVER_CONF"
    sed -i 's/^NAMES_BLOCK=.*/NAMES_BLOCK=old.example/' "$E/cfg/config"
    mkdir -p "$E/unbound" "$E/unbound-zone"
    printf 'server:\n    interface: 10.50.0.1\n' > "$conf"
    printf 'old.example CNAME .\n' > "$zone"
    : > "$flag"
    cp "$conf" "$E/conf.before"; cp "$zone" "$E/zone.before"; cp "$SERVER_CONF" "$E/server.conf.before"
    out=$(printf '2\n' | DARBAN_TEST_RESTORE_FAIL=dns bash "$E/manager.sh" restore "$E/backup.tar" --ca-fingerprint "$fp" 2>&1); rc_is 'a restore that fails after its DNS step' 1 "$?"
    has 'is undone' 'The restore was undone' "$out"
    ok_if 'no journal is left' test ! -e "$E/varlib/restore.journal"
    cmp -s "$SERVER_CONF" "$E/server.conf.before"; rc_is 'server.conf gives clients the old gateway' 0 "$?"
    cmp -s "$conf" "$E/conf.before"; rc_is "Unbound's file is as it ran" 0 "$?"
    grep -qx '    interface: 10.50.0.1' "$conf"; rc_is 'so Unbound answers on the old gateway' 0 "$?"
    cmp -s "$zone" "$E/zone.before"; rc_is 'the zone of blocked names is as it was' 0 "$?"
    ok_if 'the flag that sends DNS here is back' test -e "$flag"
    # Unbound that refuses the backup's file: the fallback takes the flag away and tells clients the upstream DNS;
    # the rollback puts both back.
    unbound_here refuse
    out=$(printf '2\n' | DARBAN_TEST_RESTORE_FAIL=dns bash "$E/manager.sh" restore "$E/backup.tar" --ca-fingerprint "$fp" 2>&1); rc_is 'a fallback restore that fails' 1 "$?"
    has 'took the fallback' 'does not run it: clients ask' "$out"
    has 'and is undone' 'The restore was undone' "$out"
    cmp -s "$SERVER_CONF" "$E/server.conf.before"; rc_is 'clients are told the old gateway again' 0 "$?"
    ok_if 'the flag is back' test -e "$flag"
    cmp -s "$conf" "$E/conf.before"; rc_is "and Unbound's file" 0 "$?"
}

test_restore_dns_rollback_names_each_failing_service_step() {
    # B4-07: the rollback of a restore puts Unbound back as it ran; a service step that fails is a failure that names
    # the step, never a warning, and never "as it was".
    local out step want state rstate
    mkdir -p "$E/stage"
    unbound_here
    action_harness 'rc=0; dns_restore_back "$E/stage" "$DNS_WAS" "${DNS_RS:-no no}" || rc=$?' 'echo "status $rc [$DNS_RB_WHY]"' > "$E/harness.sh"
    out=$(DNS_WAS='yes yes' bash "$E/harness.sh" 2>&1 </dev/null)
    has 'every step worked: status 0, nothing named' 'status 0 []' "$out"
    for step in enable disable stop restart active resolvconf; do
        state='yes yes'; rstate='no no'
        case $step in
            enable) want='Unbound could not be enabled at boot again.' ;;
            disable) want='Unbound could not be disabled at boot again.'; state='yes no' ;;
            stop) want='Unbound could not be stopped again.'; state='no yes' ;;
            restart) want='Unbound did not start again with its previous file; see: journalctl -u unbound.' ;;
            active) want='Unbound is not running, as it did before the restore.' ;;
            resolvconf) want='unbound-resolvconf could not be enabled again.'; rstate='yes yes' ;;
        esac
        out=$(DARBAN_TEST_FAIL=dns_rb_$step DNS_WAS=$state DNS_RS=$rstate bash "$E/harness.sh" 2>&1 </dev/null)
        has "$step fails: status 1" 'status 1 [' "$out"
        has "$step is named" "$want" "$out"
        lacks "$step does not say as they were" 'as they were' "$out"
    done
    # A restart that really fails, with no failpoint.
    out=$(FAIL_RESTART=1 DNS_WAS='yes yes' bash "$E/harness.sh" 2>&1 </dev/null)
    has 'a restart that fails is a failure' 'status 1 [Unbound did not start again' "$out"
}

test_restore_rollback_with_unbound_failing_is_partial_and_keeps_the_journal() {
    # B4-07: Unbound that does not start again leaves the rollback unfinished: the journal stays, the DNS part is
    # named, and the next rollback tries the step again.
    local out fp
    template_server
    unbound_here
    sed -i '/dhcp-option DNS/d' "$SERVER_CONF"
    printf 'push "dhcp-option DNS 10.8.0.1"\n' >> "$SERVER_CONF"
    printf 'DNS_SERVER=yes\nDNS_UPSTREAM=9.9.9.9\nNAMES_BLOCK=x.example\n' >> "$E/cfg/config"
    backup_key_set
    menu '1\nbob\n0\n' >/dev/null
    (cd "$E" && opened_backup "$E/backup.tar")
    fp=$(ca_fp)
    mkdir -p "$E/unbound" "$E/unbound-zone"
    printf 'server:\n    interface: 10.8.0.1\n' > "$E/unbound/darban.conf"
    out=$(printf '2\n' | DARBAN_TEST_RESTORE_FAIL=dns DARBAN_TEST_FAIL=dns_rb_restart bash "$E/manager.sh" restore "$E/backup.tar" --ca-fingerprint "$fp" 2>&1); rc_is 'a restore whose rollback cannot restart Unbound' 1 "$?"
    has 'the DNS part is named' 'DNS on this server, which is not as it was before the restore: Unbound did not start again with its previous file' "$out"
    lacks 'it does not say the restore was undone' 'The restore was undone' "$out"
    ok_if 'the journal stays' test -e "$E/varlib/restore.journal"
    out=$(mgr restore --rollback); rc_is 'the next rollback finishes it' 0 "$?"
    has 'and says it was undone' 'The restore was undone' "$out"
    ok_if 'the journal is gone' test ! -e "$E/varlib/restore.journal"
}

test_restore_refuses_a_profile_two_users_would_hold() {
    # B4-03: a backup of another server, whose user holds a profile a user here holds too, is refused before anything
    # changes; the two users are named.
    local out fp before
    template_server
    backup_key_set
    menu '1\nbob\n0\n' >/dev/null
    (cd "$E" && opened_backup "$E/backup.tar")
    fp=$(ca_fp)
    # This server's users are made again, as another server's would be: the same client, held by another user.
    rm -rf "$E/varlib/users"
    menu '0\n' >/dev/null
    before=$(find "$E/varlib/users" -type f | sort | xargs sha256sum)
    out=$(printf '2\n' | bash "$E/manager.sh" restore "$E/backup.tar" --ca-fingerprint "$fp" 2>&1); rc_is 'the restore is refused' 1 "$?"
    has 'it names the profile' 'Not restored: the profile ' "$out"
    has 'and both users' ' is held by the user ' "$out"
    has 'the one in the backup' ' in the backup. Both would hold it after the restore' "$out"
    has 'nothing changed' 'Nothing on this server was changed.' "$out"
    ok_if 'no journal' test ! -e "$E/varlib/restore.journal"
    [[ $(find "$E/varlib/users" -type f | sort | xargs sha256sum) == "$before" ]]; rc_is 'the users are as they were' 0 "$?"
}

name_sources() {
    # The name lists where the tool downloads them: ads (with a keyword line DNS cannot use), the three of malware,
    # and Iran's list, whose names a stand-in DNS answers.
    mkdir -p "$E/geo-src"
    printf 'domain:ads.example\ndomain:tracker.example\nkeyword:adserver\n' > "$E/geo-src/category-ads-all.txt"
    printf 'domain:bad.example\n' > "$E/geo-src/malware.txt"
    printf 'domain:phish.example\n' > "$E/geo-src/phishing.txt"
    printf 'domain:mine.example\n' > "$E/geo-src/cryptominers.txt"
    printf 'domain:home.ir\ndomain:away.ir\ndomain:gone.ir\n' > "$E/geo-src/ir.txt"
    # home.ir is in the ranges of Iran, away.ir outside them, gone.ir does not exist.
    cat > "$E/dns-stand-in.py" <<'PY'
import socket, struct, sys
answers = {'home.ir': '37.1.0.5', 'away.ir': '46.1.0.5'}
sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
sock.bind(('127.0.0.1', int(sys.argv[1])))
while True:
    data, peer = sock.recvfrom(512)
    ident = struct.unpack('>H', data[:2])[0]
    at, labels = 12, []
    while data[at]:
        labels.append(data[at + 1:at + 1 + data[at]].decode())
        at += data[at] + 1
    question = data[12:at + 5]
    name = '.'.join(labels)
    if name in answers:
        head = struct.pack('>HHIH', 1, 1, 60, 4)
        record = b'\xc0\x0c' + head + socket.inet_aton(answers[name])
        sock.sendto(struct.pack('>HHHHHH', ident, 0x8180, 1, 1, 0, 0) + question + record, peer)
    else:
        sock.sendto(struct.pack('>HHHHHH', ident, 0x8183, 1, 0, 0, 0) + question, peer)
PY
}

test_dns_blocks_names() {
    local out step zone=$E/unbound-zone/darban.rpz conf=$E/unbound/darban.conf responder
    built_server
    unbound_here
    geo_source 600
    name_sources
    python3 -I "$E/dns-stand-in.py" 15353 &
    responder=$!
    menu '7\n8\n2\n127.0.0.1\n0\n0\n0\n' >/dev/null

    # Chosen while DNS on this server is off: saved, and used once it is on.
    out=$(menu '7\n8\n6\n2\n2\n0\n0\n0\n')
    has 'a list is saved for later' 'Saved: name lists ads. It applies when DNS on this server is turned on (item 1).' "$out"
    rc_is 'the ads list holds its names, without the keyword' "$(printf 'ads.example\ntracker.example')" "$(cat "$E/cfg/geo/names-ads.txt")"
    ok_if 'no zone while it is off' test ! -e "$zone"
    menu '7\n8\n1\n2\n0\n0\n0\n' >/dev/null
    grep -qx 'ads.example CNAME .' "$zone"; rc_is 'turned on, Unbound blocks the name' 0 "$?"
    grep -qx '\*.ads.example CNAME .' "$zone"; rc_is 'and every name under it' 0 "$?"
    grep -qx 'rpz:' "$conf"; rc_is "Unbound's file reads the zone" 0 "$?"
    grep -qx '    module-config: "respip validator iterator"' "$conf"; rc_is 'with the module that applies it' 0 "$?"

    # Iranian sites abroad and malware.
    out=$(menu '7\n8\n6\n1 3\n2\n0\n0\n0\n')
    has 'two more lists' 'Saved: name lists Iranian sites abroad, ads, malware. Applied at once; only Unbound restarted.' "$out"
    rc_is 'only the Iranian name hosted abroad is in its list' 'away.ir' "$(cat "$E/cfg/geo/names-abroad.txt")"
    grep -qx 'away.ir CNAME .' "$zone"; rc_is 'and it is blocked' 0 "$?"
    if grep -q 'home.ir' "$zone"; then result 0 'an Iranian site in Iran is not blocked'; else result 1 'an Iranian site in Iran is not blocked'; fi
    for name in bad.example phish.example mine.example; do grep -qx "$name CNAME ." "$zone"; rc_is "malware: $name" 0 "$?"; done
    has 'the menu shows the lists' "$(printf '%-24s %s' 'Name lists' 'Iranian sites abroad, ads, malware')" "$(menu '7\n8\n0\n0\n0\n')"

    # The owner's own names.
    out=$(menu '7\n8\n7\nBlocked.Example\n0\n0\n0\n')
    has 'a name is blocked' 'Blocked: blocked.example.' "$out"
    grep -qx 'blocked.example CNAME .' "$zone"; rc_is 'in lower case' 0 "$?"
    out=$(menu '7\n8\n7\nnot a name\n\n0\n0\n0\n')
    has 'something that is no name is asked again' 'Enter a name such as example.com' "$out"
    out=$(menu '7\n8\n8\nads.example\n0\n0\n0\n')
    has 'a name is allowed' 'Allowed: ads.example.' "$out"
    grep -qx 'ads.example CNAME rpz-passthru.' "$zone"; rc_is 'an allowed name passes' 0 "$?"
    if grep -qx 'ads.example CNAME .' "$zone"; then result 0 'and is no longer blocked'; else result 1 'and is no longer blocked'; fi
    menu '7\n8\n8\nok.bad.example\n0\n0\n0\n' >/dev/null
    grep -qx 'ok.bad.example CNAME rpz-passthru.' "$zone"; rc_is 'a name inside a blocked one passes' 0 "$?"
    grep -qx 'bad.example CNAME .' "$zone"; rc_is 'while the one around it stays blocked' 0 "$?"
    out=$(menu '7\n8\n7\n1\n0\n0\n0\n')
    has 'a number removes a name' 'Removed: blocked.example.' "$out"

    # A zone Unbound refuses changes nothing.
    cp "$zone" "$E/zone.before"
    unbound_here refuse
    out=$(menu '7\n8\n7\nnew.example\n0\n0\n0\n')
    has 'a refused change is said' 'The blocked names were not changed' "$out"
    cmp -s "$zone" "$E/zone.before"; rc_is 'the zone that ran stays' 0 "$?"
    if grep -q 'new.example' "$E/cfg/config"; then result 0 'and the setting too'; else result 1 'and the setting too'; fi
    unbound_here

    # A setting that cannot be saved puts the zone and Unbound's file back.
    cp "$zone" "$E/zone.before"
    cp "$conf" "$E/conf.before"
    out=$(DARBAN_TEST_FAIL=save_config menu '7
8
7
saved.example
0
0
0
')
    has 'a name that is not saved says the previous ones were put back' 'The setting could not be saved, so the previous blocked names were put back.' "$out"
    for step in names_back_zone names_back_unbound; do
        out=$(DARBAN_TEST_FAIL=save_config,$step menu '7
8
7
saved2.example
0
0
0
')
        has "a names rollback that fails is said ($step)" 'did not come back' "$out"
        lacks "and it is not called put back ($step)" 'previous blocked names were put back' "$out"
        cp "$E/zone.before" "$zone"; cp "$E/conf.before" "$conf"
    done
    cmp -s "$zone" "$E/zone.before"; rc_is 'the zone is the one that ran' 0 "$?"
    cmp -s "$conf" "$E/conf.before"; rc_is "and so is Unbound's file" 0 "$?"
    if grep -q 'saved.example' "$E/cfg/config" "$zone"; then result 0 'the name is in neither the settings nor the zone'; else result 1 'the name is in neither the settings nor the zone'; fi

    # The update, from the menu and each day; the list abroad is made again only once a week.
    out=$(menu '7\n8\n9\n0\n0\n0\n')
    has 'the lists are updated' 'The name lists are up to date' "$out"
    : > "$STUB_LOG"
    printf 'domain:away.ir\ndomain:home.ir\n' > "$E/geo-src/ir.txt"
    printf 'date 2026-01-01\nnames 1\n' > "$E/cfg/geo/names-abroad.info"
    out=$(mgr geo-update); rc_is 'the daily job updates the name lists' 0 "$?"
    has 'it says so' 'The name lists are up to date' "$out"
    grep -q "$(date -u +%Y-%m-%d)" "$E/cfg/geo/names-abroad.info"; rc_is 'an old list abroad is made again' 0 "$?"

    # Off: the zone goes.
    menu '7\n8\n1\n2\n0\n0\n0\n' >/dev/null
    ok_if 'the zone goes with DNS on this server' test ! -e "$zone"
    kill "$responder" 2>/dev/null; wait "$responder" 2>/dev/null
}

test_advanced_network_needs_nat_from_this_tool() {
    local out
    echo 'server 10.8.0.0 255.255.255.0' >> "$SERVER_CONF"
    out=$(menu '7\n6\n3\n0\n0\n0\n')
    has 'an existing server keeps its own NAT' 'was not set up by this tool' "$out"
    sed -i '/^server /d' "$SERVER_CONF"
    out=$(menu '7\n6\n3\n0\n0\n0\n')
    has 'another layout is refused' 'another layout' "$out"
}

test_advanced_download_access_and_client_lifetime() {
    local out end days
    echo '# my note' >> "$E/cfg/config"
    out=$(menu '7\n6\n8\nsrv.example.com\n2200\n\n0\n0\n0\n')
    has 'download access is saved' 'Saved: root@srv.example.com:2200' "$out"
    grep -q '^DOWNLOAD_SSH_HOST=srv.example.com$' "$E/cfg/config"; rc_is 'the host is in the file' 0 "$?"
    grep -q '^DOWNLOAD_SSH_PORT=2200$' "$E/cfg/config"; rc_is 'the port is in the file' 0 "$?"
    grep -q '^# my note$' "$E/cfg/config"; rc_is 'other lines stay' 0 "$?"
    out=$(menu '7\n6\n8\nbad_host!\n\n99999\n\nBAD USER\n\n0\n0\n0\n')
    has 'a bad host is asked again' 'Enter a hostname or an IPv4 address' "$out"
    has 'a bad port is asked again' 'from 1 to 65535' "$out"
    has 'a bad user is asked again' 'valid Linux user name' "$out"
    out=$(menu '7\n6\n7\n5000\n0\n0\n0\n')
    has 'a bad lifetime is refused' 'Nothing changed' "$out"
    out=$(menu '7\n6\n7\n100\n0\n0\n0\n')
    has 'the lifetime is saved' 'Saved: new clients last 100 days. It applies to clients created from now on.' "$out"
    out=$(menu '1\nshortlived\n0\n')
    has 'a client is created' 'Client "shortlived" created' "$out"
    end=$(openssl x509 -in "$PKI/issued/$(cn_of shortlived).crt" -noout -enddate | sed 's/notAfter=//')
    days=$(( ($(date -u -d "$end" +%s) - $(date -u +%s)) / 86400 ))
    (( days >= 98 && days <= 100 )); rc_is "the new client lasts 100 days (got $days)" 0 "$?"
    out=$(menu '7\n6\n7\n0\n0\n0\n0\n')
    has 'the default can be restored' 'Easy-RSA default' "$out"
    if grep -q CLIENT_CERT_DAYS "$E/cfg/config"; then result 0 'the setting is removed'; else result 1 'the setting is removed'; fi
    has 'status still works' 'Revocation (CRL)' "$(mgr status)"
}

start_links_stub() {
    # systemctl stand-in that really runs the link server, so the tests fetch real HTTPS.
    LINKS_PIDFILE=$E/links.pid
    mv "$E/bin/systemctl" "$E/bin/systemctl.real"
    cat > "$E/bin/systemctl" <<STUB
#!/usr/bin/env bash
if [[ " \$* " == *" restart darban-links.service "* ]]; then
    echo "systemctl \$*" >> "\$STUB_LOG"
    if [[ -s "$LINKS_PIDFILE" ]]; then
        old=\$(cat "$LINKS_PIDFILE")
        kill "\$old" 2>/dev/null
        for (( try = 0; try < 50; try++ )); do kill -0 "\$old" 2>/dev/null || break; sleep 0.1; done
    fi
    source "$E/cfg/links.env"
    "$E/lib/darban-core" linkd --dir "$E/links" --cert "$E/cfg/link-cert.pem" --key "$E/cfg/link-key.pem" --host "\$LINK_HOST" --port "\$LINK_PORT" --interval 0.2 --idle-exit 1 >>"$E/links.log" 2>&1 </dev/null &
    echo \$! > "$LINKS_PIDFILE"
    exit 0
fi
# The service's state and its reload, as systemd would give them. FAKE_RELOAD_FAIL: the signal never arrives.
if [[ " \$* " == *" reload darban-links.service "* ]]; then
    echo "systemctl \$*" >> "\$STUB_LOG"
    [[ -n \${FAKE_RELOAD_FAIL:-} ]] && exit 0
    kill -HUP "\$(cat "$LINKS_PIDFILE")"; exit
fi
if [[ " \$* " == *" is-active "*darban-links.service* ]]; then [[ -s "$LINKS_PIDFILE" ]] && kill -0 "\$(cat "$LINKS_PIDFILE")" 2>/dev/null; exit; fi
if [[ " \$* " == *" show "*darban-links.service* ]]; then cat "$LINKS_PIDFILE" 2>/dev/null; exit 0; fi
exec bash "$E/bin/systemctl.real" "\$@"
STUB
    chmod +x "$E/bin/systemctl"
    # A local address needs no certificate question, and a high port needs no privileges.
    LINK_TEST_PORT=$(( 20000 + RANDOM % 20000 ))
    echo 127.0.0.1 > "$E/cfg/domain"
    printf 'LINK_PORT=%s\n' "$LINK_TEST_PORT" >> "$E/cfg/config"
}
stop_links_stub() {
    # Stops the link server of this test, and waits until it is gone: a server still ending holds its port.
    local pid try
    [[ -s ${LINKS_PIDFILE:-/nonexistent} ]] || return 0
    pid=$(cat "$LINKS_PIDFILE")
    kill "$pid" 2>/dev/null || return 0
    for (( try = 0; try < 50; try++ )); do kill -0 "$pid" 2>/dev/null || return 0; sleep 0.1; done
    result 0 "the link server $pid stopped within 5 seconds"
}
web() { /usr/bin/curl -ks --max-time 10 "$@"; }
new_link() { menu "5\n${1:-alice}\n1\n1\n0\n" | grep -oE 'https://[^ ]+/l/[0-9a-f]{64}'; }

test_one_address_cannot_hold_every_connection() {
    # Slow clients from one address keep a thread each. The link service takes only 8 at a time from one address,
    # so a person elsewhere still opens the link. The acceptance test checks the same under the unit's task limit.
    local url out
    start_links_stub
    url=$(new_link)
    out=$(python3 "$REPO/tests/slow-clients.py" "$url" 20 6); rc_is 'the link still opens from another address' 0 "$?"
    has 'one address holds 8 connections, no more' 'held 8 slow connections; the page opened: yes' "$out"
    out=$(web "$url"); has 'once they are gone, that address opens it again' 'Download profile' "$out"
    stop_links_stub
}

test_a_new_link_does_not_cut_a_download() {
    # A new link does not restart a link service that stays: a restart would cut a request in progress. A request
    # for the first link waits half sent while the second is made, and must then get its page whole. The profile
    # is small enough to sit in the kernel's buffer before a restart, so a slow download would prove nothing.
    local a b pid held try out
    start_links_stub
    a=$(new_link alice)
    pid=$(cat "$LINKS_PIDFILE")
    ok_if 'the service says it serves, and what it runs' grep -qx "$pid" "$E/links/.serving"
    python3 "$REPO/tests/held-request.py" "$a" "$E/go" >"$E/held.out" 2>&1 &
    held=$!
    for (( try = 0; try < 100; try++ )); do [[ -e $E/go.ready ]] && break; sleep 0.1; done
    b=$(new_link alice)
    : > "$E/go"
    wait "$held"; rc_is 'the request in progress gets its answer' 0 "$?"
    has 'and its whole page' 'Download profile' "$(cat "$E/held.out")"
    [[ $(cat "$LINKS_PIDFILE") == "$pid" ]] && kill -0 "$pid"; rc_is 'the service was not restarted' 0 "$?"
    [[ $(link_code "$b") == 200 ]]; rc_is 'and it serves the new link' 0 "$?"

    # It runs a source that is no longer the one installed, as after an update: the next link starts the new one.
    sed -i '2s/.*/0000000000000000000000000000000000000000000000000000000000000000/' "$E/links/.serving"
    b=$(new_link alice)
    [[ $(cat "$LINKS_PIDFILE") != "$pid" ]]; rc_is 'a service that runs another source is restarted' 0 "$?"
    [[ $(link_code "$b") == 200 ]]; rc_is 'and the link opens' 0 "$?"

    # One that has begun to end has taken .serving back: the next link starts it again, and the link opens.
    pid=$(cat "$LINKS_PIDFILE")
    rm -f "$E/links/.serving"
    b=$(new_link alice)
    [[ $(cat "$LINKS_PIDFILE") != "$pid" ]]; rc_is 'a service that is ending is started again' 0 "$?"
    [[ $(link_code "$b") == 200 ]]; rc_is 'and that link opens too' 0 "$?"

    # A service that ends by itself, with no link left, takes .serving back first.
    pid=$(cat "$LINKS_PIDFILE")
    rm -f "$E"/links/*.meta
    for (( try = 0; try < 50; try++ )); do kill -0 "$pid" 2>/dev/null || break; sleep 0.1; done
    kill -0 "$pid" 2>/dev/null; rc_is 'with no link left, the service ends' 1 "$?"
    ok_if 'and no longer says it serves' test ! -e "$E/links/.serving"
    out=$(new_link alice)
    [[ $(link_code "$out") == 200 ]]; rc_is 'the next link starts it again' 0 "$?"
    stop_links_stub
}

test_temporary_link_end_to_end() {
    local url base out head code
    start_links_stub
    out=$(menu '5\nalice\n1\n1\n0\n')
    has 'the link is shown' "https://127.0.0.1:$LINK_TEST_PORT/l/" "$out"
    has 'it says how long it works' 'Valid     24 hours' "$out"
    has 'without a management interface it says a connection cannot end it' 'the link cannot see a connection' "$out"
    has 'it warns about the firewall' "TCP $LINK_TEST_PORT must be open" "$out"
    has 'it warns about the browser warning' 'no trusted certificate' "$out"
    has 'the note limits going past the warning to this link' 'Never do this for other sites' "$out"
    lacks 'no Persian reaches the terminal, which would show it backwards' 'مرورگر' "$out"
    url=$(grep -oE 'https://[^ ]+/l/[0-9a-f]{64}' <<<"$out")
    base=${url%/l/*}
    ok_if 'no copy stays in the download folder' test ! -e "$E/clients/alice.ovpn"
    if find "$E/links" -type f | grep -q "${url##*/}"; then result 0 'the token itself is not stored'; else result 1 'the token itself is not stored'; fi

    for code in 1 2 3; do out=$(web "$url"); done
    has 'opening shows the download' "/l/${url##*/}/file" "$out"
    lacks 'opening does not reveal the profile' 'BEGIN' "$out"
    lacks 'there is no button that opens the app directly' 'openvpn://' "$out"
    head=$(web -D - -o /dev/null "$url")
    has 'responses are not cached' 'no-store' "$head"
    has 'responses keep the address private' 'no-referrer' "$head"

    has 'active links shows it not downloaded' 'not downloaded' "$(menu '6\n\n0\n')"
    has 'and the time left in hours and minutes' '24 h left' "$(menu '6\n\n0\n')"
    head=$(web -D - -o "$E/got.ovpn" "$url/file")
    has 'the file type is what OpenVPN clients expect' 'application/x-openvpn-profile' "$head"
    has 'it downloads under the client name' 'alice.ovpn' "$head"
    grep -q '<key>' "$E/got.ovpn"; rc_is 'the real profile arrives' 0 "$?"
    grep -qx 'setenv FRIENDLY_NAME "alice"' "$E/got.ovpn"; rc_is 'the profile carries the client name for the app' 0 "$?"
    out=$(menu '6\n\n0\n')
    lacks 'active links shows it downloaded' 'not downloaded' "$out"
    has 'and still lists it' 'alice' "$out"
    web -o /dev/null "$url/file"; web -o /dev/null "$url/file"
    [[ $(web -o /dev/null -w '%{http_code}' "$url/file") == 200 ]]; rc_is 'the file can be downloaded again until the first connection' 0 "$?"
    [[ $(web -o /dev/null -w '%{http_code}' "$url") == 200 ]]; rc_is 'and the page opened again' 0 "$?"
    [[ $(web -o /dev/null -w '%{http_code}' -X POST "$url") == 410 ]]; rc_is 'nothing is posted to a link' 0 "$?"

    [[ $(web -o /dev/null -w '%{http_code}' "$base/l/$(printf 'a%.0s' {1..64})") == 410 ]]; rc_is 'an unknown link looks the same as a used one' 0 "$?"
    [[ $(web -o /dev/null -w '%{http_code}' "$base/c/${url##*/}") == 410 ]]; rc_is 'the old second address gives nothing' 0 "$?"
    [[ $(web -o /dev/null -w '%{http_code}' "$base/etc/passwd") == 410 ]]; rc_is 'other paths give nothing' 0 "$?"
    if grep -Eq '[0-9a-f]{64}' "$E/links.log"; then result 0 'no token reaches the log'; else result 1 'no token reaches the log'; fi
    grep -q 'profile downloaded: alice' "$E/links.log"; rc_is 'each download is logged' 0 "$?"
    grep -q 'temporary link created: alice' "$STUB_LOG"; rc_is 'creating the link is audited' 0 "$?"
    stop_links_stub
}

link_mgmt_server() {
    # A management interface that really listens, for the link service: each connection gets $E/mgmt-status.
    cat > "$E/mgmt-server.py" <<'PY'
import os, socket, sys
path, reply = sys.argv[1], sys.argv[2]
if os.path.exists(path):
    os.unlink(path)
server = socket.socket(socket.AF_UNIX)
server.bind(path)
server.listen(4)
while True:
    conn, _ = server.accept()
    with conn:
        conn.settimeout(2)
        try:
            conn.recv(1024)
            with open(reply, 'rb') as handle:
                conn.sendall(b'>INFO:OpenVPN Management Interface\r\n' + handle.read())
            conn.recv(1024)
        except OSError:
            pass
PY
    printf 'TITLE\tOpenVPN\nEND\n' > "$E/mgmt-status"
    python3 -I "$E/mgmt-server.py" "$E/linkmgmt.sock" "$E/mgmt-status" >/dev/null 2>&1 </dev/null &
    MGMT_PID=$!
    sed -i '/^management /d' "$SERVER_CONF"
    printf 'management %s unix\n' "$E/linkmgmt.sock" >> "$SERVER_CONF"
}

test_link_ends_at_the_first_connection() {
    # Without connection events: the five-minute check asks the management interface. The link service never does.
    local url meta created after out
    link_mgmt_server
    start_links_stub
    out=$(menu '5\nalice\n1\n1\n0\n')
    has 'with a management interface it says a connection ends it' 'works 24 hours, or until alice connects' "$out"
    has 'and so does the validity line' 'or until a connection with this profile is seen' "$out"
    url=$(grep -oE 'https://[^ ]+/l/[0-9a-f]{64}' <<<"$out")
    meta=$(ls "$E"/links/*.meta)
    created=$(awk -F= '$1=="created" {print $2}' "$meta")
    # The link compares a connection with the microsecond it was made at, and the status gives whole seconds: this is
    # the first whole second after it. "created" may be a second behind, when the clock ticked between the two.
    after=$(( $(awk -F= '$1=="created_us" {print $2}' "$meta") / 1000000 + 1 ))
    printf 'TITLE\tOpenVPN\nCLIENT_LIST\talice\t198.51.100.7:1\t10.8.0.2\t\t1\t1\tthen\t%s\tUNDEF\t0\t0\tAES-256-GCM\nCLIENT_LIST\tbob\t198.51.100.8:1\t10.8.0.3\t\t1\t1\tnow\t%s\tUNDEF\t1\t1\tAES-256-GCM\nEND\n' \
        "$(( created - 100 ))" "$(( created + 5 ))" > "$E/mgmt-status"
    mgr sweep >/dev/null
    [[ $(web -o /dev/null -w '%{http_code}' "$url") == 200 ]]; rc_is 'a session from before the link, or another client, does not end it' 0 "$?"
    printf 'TITLE\tOpenVPN\nCLIENT_LIST\talice\t198.51.100.7:1\t10.8.0.2\t\t1\t1\tnow\t%s\tUNDEF\t0\t0\tAES-256-GCM\nEND\n' "$after" > "$E/mgmt-status"
    sleep 1
    [[ $(web -o /dev/null -w '%{http_code}' "$url") == 200 ]]; rc_is 'the link service itself looks at no connection' 0 "$?"
    mgr sweep >/dev/null
    [[ $(web -o /dev/null -w '%{http_code}' "$url/file") != 200 ]]; rc_is 'the five-minute check ends the link of a client that connected' 0 "$?"
    ok_if 'and leaves no copy of the profile' test -z "$(find "$E/links" -name '*.ovpn')"
    ok_if 'nor its address' test -z "$(find "$E/link-urls" -type f)"
    grep -q 'temporary link ended: alice connected (seen by the five-minute check' "$STUB_LOG"; rc_is 'the end is logged' 0 "$?"
    stop_links_stub
    kill "$MGMT_PID" 2>/dev/null
}

test_temporary_link_expiry_cancel_and_revoke() {
    local url meta out
    start_links_stub
    url=$(new_link alice)
    meta=$(ls "$E"/links/*.meta)
    sed -i 's/^expires=.*/expires=1000/' "$meta"
    [[ $(web -o /dev/null -w '%{http_code}' "$url") == 410 ]]; rc_is 'an expired link is refused' 0 "$?"
    [[ $(web -o /dev/null -w '%{http_code}' "$url/file") == 410 ]]; rc_is 'and gives no file' 0 "$?"
    has 'active links drops an expired link' 'No open links and no files on the server' "$(menu '6\n0\n')"

    url=$(new_link alice)
    out=$(menu '6\n1\n2\n0\n')
    has 'a link can be cancelled' 'cancelled' "$out"
    [[ $(web -o /dev/null -w '%{http_code}' "$url") == 410 ]]; rc_is 'a cancelled link is refused' 0 "$?"
    ok_if 'a cancelled link leaves no copy' test -z "$(find "$E/links" -name '*.ovpn')"

    url=$(new_link alice)
    revoke_menu alice >/dev/null
    [[ $(web -o /dev/null -w '%{http_code}' "$url") == 410 ]]; rc_is 'revoking a client ends its links' 0 "$?"
    ok_if 'revoking leaves no copy' test -z "$(find "$E/links" -name '*.ovpn')"
    stop_links_stub
}

test_link_removal_waits_for_the_link_service() {
    # A download and a removal take turns on the link files, so the record of a removed link never comes back.
    local url key started took code
    start_links_stub
    url=$(new_link alice)
    key=$(printf '%s' "${url##*/}" | sha256sum | awk '{print $1}')
    rm -f "$E/held"
    # darban holds the lock and removes the link while a download is waiting for it. The real flock: the
    # stand-in in $E/bin does not lock.
    ( /usr/bin/flock 8; touch "$E/held"; sleep 2; rm -f -- "$E/links/$key.meta" "$E/links/$key.ovpn" ) 8>"$E/links/.lock" &
    for started in 1 2 3 4 5 6 7 8 9 10; do [[ -e $E/held ]] && break; sleep 0.1; done
    started=$(date +%s%N)
    code=$(link_code "$url/file")
    took=$(( ($(date +%s%N) - started) / 1000000 ))
    wait
    (( took >= 1000 )); rc_is "the download waits for the removal (${took} ms)" 0 "$?"
    rc_is 'and then finds no link' 410 "$code"
    ok_if 'and does not write its record back' test ! -e "$E/links/$key.meta"
    stop_links_stub
}

test_link_certificate_heals_and_survives_failures() {
    # A key and a certificate that do not match are replaced at the next link; a failed replacement keeps the pair.
    local before
    start_links_stub
    openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes -keyout "$E/other.key" -out "$E/other.pem" \
        -days 30 -subj /CN=127.0.0.1 -addext subjectAltName=IP:127.0.0.1 >/dev/null 2>&1
    menu '5\nalice\n1\n1\n0\n' >/dev/null
    menu '6\n1\n2\n0\n' >/dev/null
    cp "$E/other.key" "$E/cfg/link-key.pem"
    has 'a pair that does not match is replaced, and the link is made' '/l/' "$(menu '5\nalice\n1\n1\n0\n')"
    openssl x509 -in "$E/cfg/link-cert.pem" -noout -pubkey > "$E/pub.cert"
    openssl pkey -in "$E/cfg/link-key.pem" -pubout > "$E/pub.key"
    cmp -s "$E/pub.cert" "$E/pub.key"; rc_is 'the new pair matches' 0 "$?"
    menu '6\n1\n2\n0\n' >/dev/null

    # The pair is unusable again, and making a new one fails: the files stay as they were.
    cp "$E/other.key" "$E/cfg/link-key.pem"
    before=$(cat "$E/cfg/link-cert.pem" "$E/cfg/link-key.pem" | sha256sum)
    printf '#!/usr/bin/env bash\nif [[ " $* " == *" req "* ]]; then exit 1; fi\nexec /usr/bin/openssl "$@"\n' > "$E/bin/openssl"
    chmod +x "$E/bin/openssl"
    has 'a failed new certificate says so' 'Could not create a certificate for the link.' "$(menu '5\nalice\n1\n1\n0\n')"
    [[ $(cat "$E/cfg/link-cert.pem" "$E/cfg/link-key.pem" | sha256sum) == "$before" ]]; rc_is 'and leaves the files as they were' 0 "$?"
    ok_if 'with nothing left over' test -z "$(find "$E/cfg" -name '.link-*.new')"
    [[ $(find "$E/cfg/link-cert/pairs" -mindepth 1 -maxdepth 1 | wc -l) == 1 ]]; rc_is 'and no half-made pair' 0 "$?"
    rm -f "$E/bin/openssl"
    stop_links_stub
}

test_link_lifetime_setting() {
    # The time a link works is a setting, in whole hours from 1 to 72, and sharing no longer asks for it.
    local out expires now
    start_links_stub
    has 'Settings shows the default' 'Shares expire after      24 hours' "$(menu '7\n0\n0\n')"
    out=$(menu '7\n3\n73\nabc\n\n0\n0\n')
    has 'more than three days is refused' 'from 1 to 72' "$out"
    if grep -q '^LINK_HOURS=' "$E/cfg/config"; then result 0 'nothing is saved then'; else result 1 'nothing is saved then'; fi
    out=$(menu '7\n3\n6\n0\n0\n')
    has 'a lifetime is saved' 'Saved: shares expire after 6 hours.' "$out"
    grep -q '^LINK_HOURS=6$' "$E/cfg/config"; rc_is 'it is in the file' 0 "$?"
    out=$(menu '5\nalice\n1\n1\n0\n')
    has 'the link takes the setting' 'Valid     6 hours' "$out"
    now=$(date -u +%s)
    expires=$(sed -n 's/^expires=//p' "$E"/links/*.meta | head -n 1)
    (( expires > now + 6 * 3600 - 120 && expires <= now + 6 * 3600 )); rc_is 'and expires after 6 hours' 0 "$?"
    menu '6\n1\n2\n0\n' >/dev/null
    printf 'LINK_HOURS=100\n' >> "$E/cfg/config"
    has 'a bad value in the file falls back to 24 hours' 'Invalid LINK_HOURS' "$(menu '7\n0\n0\n')"
    stop_links_stub
}

test_user_ending_days_setting() {
    # From how many days before their end a user needs attention is a setting, in whole days from 1 to 30.
    local out rc
    has 'Settings shows the default' '10  Users ending soon        3 days before the end' "$(menu '7\n0\n0\n')"
    out=$(menu '7\n10\n31\n0\nabc\n\n0\n0\n')
    has 'a number out of range is refused' 'Enter a whole number of days from 1 to 30.' "$out"
    has 'Enter keeps what it was' 'Cancelled; nothing changed.' "$out"
    if grep -q '^USER_ENDING_DAYS=' "$E/cfg/config"; then result 0 'nothing is saved then'; else result 1 'nothing is saved then'; fi
    out=$(menu '7\n10\n07\n0\n0\n')
    has 'a number is saved' 'Saved: a user needs attention from 7 days before the end.' "$out"
    has 'and Settings shows it at once' 'Users ending soon        7 days before the end' "$out"
    grep -qx 'USER_ENDING_DAYS=7' "$E/cfg/config"; rc_is 'it is in the file' 0 "$?"
    menu '7\n3\n6\n0\n0\n' >/dev/null
    [[ $(grep -c '^USER_ENDING_DAYS=7$' "$E/cfg/config") == 1 ]]; rc_is 'another setting keeps it, once' 0 "$?"
    out=$(mgr settings set user_ending_days=1 --json); rc=$?
    rc_is 'darban settings set changes it' 0 "$rc"
    has 'and records it' '"name":"user_ending_days","value":"1"' "$out"
    has 'one day is said as one' 'Users ending soon        1 day before the end' "$(menu '7\n0\n0\n')"
    out=$(mgr settings set user_ending_days=1)
    has 'the value it has already changes nothing' 'user_ending_days is 1 already; nothing changed.' "$out"
    out=$(mgr settings set user_ending_days=31 --json); rc=$?
    rc_is 'a value out of range fails' 1 "$rc"
    has 'as invalid' '"reason":"invalid"' "$out"
    out=$(mgr settings set user_ending_days= --json); rc=$?
    rc_is 'an empty value is the default' 0 "$rc"
    has 'which is 3' '"name":"user_ending_days","value":"3"' "$out"
    sed -i '/^USER_ENDING_DAYS=/d' "$E/cfg/config"
    printf 'USER_ENDING_DAYS=100\n' >> "$E/cfg/config"
    out=$(menu '7\n0\n0\n')
    has 'a bad value in the file is said' 'Invalid USER_ENDING_DAYS' "$out"
    has 'and the default is used' 'Users ending soon        3 days before the end' "$out"
}

test_renew_remaining_setting() {
    # What a renewal does with the days and the volume that are left, when it does not say itself.
    local out rc
    has 'Settings shows the default' '12  Renewal before the end   starts fresh' "$(menu '7\n0\n0\n')"
    out=$(menu '7\n12\n\n0\n0\n')
    has 'the screen explains both ways' 'give 35 days and 60 GB' "$out"
    if grep -q '^RENEW_REMAINING=' "$E/cfg/config"; then result 0 'Enter saves nothing'; else result 1 'Enter saves nothing'; fi
    out=$(menu '7\n12\n2\n0\n0\n')
    has 'the other way is saved' 'Saved: a renewal adds what is left' "$out"
    has 'and Settings shows it at once' 'Renewal before the end   adds what is left' "$out"
    grep -qx 'RENEW_REMAINING=add' "$E/cfg/config"; rc_is 'it is in the file' 0 "$?"
    menu '7\n10\n6\n0\n0\n' >/dev/null
    [[ $(grep -c '^RENEW_REMAINING=add$' "$E/cfg/config") == 1 ]]; rc_is 'another setting keeps it, once' 0 "$?"
    out=$(mgr settings set renew_remaining=add)
    has 'the value it has already changes nothing' 'renew_remaining is add already; nothing changed.' "$out"
    out=$(mgr settings set renew_remaining= --json); rc=$?
    rc_is 'an empty value is the default' 0 "$rc"
    has 'which is fresh' '"name":"renew_remaining","value":"fresh"' "$out"
    out=$(mgr settings set renew_remaining=lost --json); rc=$?
    rc_is 'another word fails' 1 "$rc"
    has 'as invalid' '"reason":"invalid"' "$out"
    sed -i '/^RENEW_REMAINING=/d' "$E/cfg/config"
    printf 'RENEW_REMAINING=lost\n' >> "$E/cfg/config"
    out=$(menu '7\n0\n0\n')
    has 'a bad value in the file is said' 'Invalid RENEW_REMAINING' "$out"
    has 'and the default is used' 'Renewal before the end   starts fresh' "$out"
}
test_user_volume_percent_setting() {
    # From what part of their volume a user needs attention is a setting, in whole percent from 50 to 99.
    local out rc
    has 'Settings shows the default' '11  Users near their volume  from 90% used' "$(menu '7\n0\n0\n')"
    out=$(menu '7\n11\n100\n49\nabc\n\n0\n0\n')
    has 'a number out of range is refused' 'Enter a whole number of percent from 50 to 99.' "$out"
    has 'Enter keeps what it was' 'Cancelled; nothing changed.' "$out"
    if grep -q '^USER_VOLUME_PERCENT=' "$E/cfg/config"; then result 0 'nothing is saved then'; else result 1 'nothing is saved then'; fi
    out=$(menu '7\n11\n80\n0\n0\n')
    has 'a number is saved' 'Saved: a user needs attention from 80% of the volume.' "$out"
    has 'and Settings shows it at once' 'Users near their volume  from 80% used' "$out"
    grep -qx 'USER_VOLUME_PERCENT=80' "$E/cfg/config"; rc_is 'it is in the file' 0 "$?"
    menu '7\n10\n6\n0\n0\n' >/dev/null
    [[ $(grep -c '^USER_VOLUME_PERCENT=80$' "$E/cfg/config") == 1 ]]; rc_is 'another setting keeps it, once' 0 "$?"
    out=$(mgr settings set user_volume_percent=95 --json); rc=$?
    rc_is 'darban settings set changes it' 0 "$rc"
    has 'and records it' '"name":"user_volume_percent","value":"95"' "$out"
    out=$(mgr settings set user_volume_percent=95)
    has 'the value it has already changes nothing' 'user_volume_percent is 95 already; nothing changed.' "$out"
    out=$(mgr settings set user_volume_percent=100 --json); rc=$?
    rc_is 'a value out of range fails' 1 "$rc"
    has 'as invalid' '"reason":"invalid"' "$out"
    out=$(mgr settings set user_volume_percent= --json); rc=$?
    rc_is 'an empty value is the default' 0 "$rc"
    has 'which is 90' '"name":"user_volume_percent","value":"90"' "$out"
    sed -i '/^USER_VOLUME_PERCENT=/d' "$E/cfg/config"
    printf 'USER_VOLUME_PERCENT=100\n' >> "$E/cfg/config"
    out=$(menu '7\n0\n0\n')
    has 'a bad value in the file is said' 'Invalid USER_VOLUME_PERCENT' "$out"
    has 'and the default is used' 'Users near their volume  from 90% used' "$out"
}

test_link_page_language_follows_the_preference_order() {
    local h url
    start_links_stub
    url=$(new_link alice)
    for h in 'fa' 'fa-IR' 'fa-IR,fa;q=0.9,en;q=0.8'; do
        web -H "Accept-Language: $h" "$url" | grep 'dir="rtl"' >/dev/null; rc_is "Persian for: $h" 0 "$?"
    done
    for h in 'en-US,fa;q=0.9' 'fa;q=0' 'fa;q=0,de' 'de-DE' '' 'fa;q=abc' ';;;'; do
        if [[ -n $h ]]; then web -H "Accept-Language: $h" "$url"; else web "$url"; fi | grep 'dir="ltr"' >/dev/null
        rc_is "English for: ${h:-no header}" 0 "$?"
    done
    stop_links_stub
}

test_link_server_ends_when_idle() {
    local url pid second attempt
    start_links_stub
    url=$(new_link alice)
    pid=$(cat "$LINKS_PIDFILE")
    kill -0 "$pid"; rc_is 'the server runs while a link exists' 0 "$?"
    sleep 2
    kill -0 "$pid"; rc_is 'it stays up while the link is waiting' 0 "$?"
    menu '6\n1\n2\n0\n' >/dev/null
    for attempt in 1 2 3 4 5 6 7 8 9 10; do kill -0 "$pid" 2>/dev/null || break; sleep 0.5; done
    if kill -0 "$pid" 2>/dev/null; then result 0 'it ends when no link is left'; else result 1 'it ends when no link is left'; fi
    stop_links_stub
}

test_share_questions() {
    local out
    out=$(menu '5\nalice\n2\n0\n')
    has 'the question has two options' '  2  Keep it on the server: download it with scp or sftp' "$out"
    has 'keeping it says where the file is' 'Kept on the server' "$out"
    ok_if 'the file is on the server' test -s "$E/clients/alice.ovpn"
    has 'with the Windows command' 'USERPROFILE' "$out"
    # shellcheck disable=SC2088  # The literal text the tool prints.
    has 'the macOS and Linux command' '~/Downloads/' "$out"
    has 'and the sftp address' 'sftp://root@' "$out"
    out=$(menu '1\nbob\n0\n')
    has 'a script still gets every command' 'USERPROFILE' "$out"
    has 'a script gets every command, sftp too' 'sftp://' "$out"
}

test_share_password() {
    local out password profile
    lacks 'keeping the file on the server asks no password' 'Lock the private key' "$(menu '5\nalice\n2\n0\n')"
    start_links_stub
    out=$(menu '5\nalice\n1\n2\n0\n')
    stop_links_stub
    has 'the password is shown once' 'shown only now' "$out"
    password=$(grep -A1 '^Password:$' <<<"$out" | tail -n 1)
    [[ $password =~ ^[a-km-np-z2-9]{9}$ ]]; rc_is 'the password is nine characters in one piece, without look-alike characters' 0 "$?"
    # The link holds its own copy of the profile.
    profile=$(find "$E/links" -name '*.ovpn' | head -n 1)
    grep -q 'ENCRYPTED PRIVATE KEY' "$profile"; rc_is 'the key in the profile is locked' 0 "$?"
    if grep -q 'BEGIN PRIVATE KEY' "$profile"; then result 0 'no open key in the profile'; else result 1 'no open key in the profile'; fi
    sed -n '/<key>/,/<\/key>/p' "$profile" | sed '1d;$d' > "$E/locked.key"
    openssl pkey -in "$E/locked.key" -passin "pass:$password" -noout 2>/dev/null; rc_is 'the password opens it' 0 "$?"
    openssl asn1parse -in "$E/locked.key" 2>/dev/null | grep -q 'INTEGER *:0927C0'; rc_is 'guessing it is slowed by 600000 rounds' 0 "$?"
    openssl pkey -in "$E/locked.key" -passin pass:wrong -noout 2>/dev/null; rc_not0 'a wrong password does not' "$?"
    grep -q 'BEGIN PRIVATE KEY' "$PKI/private/alice.key"; rc_is 'the key in the PKI stays usable' 0 "$?"
    if grep -rq "$password" "$E/stub.log"; then result 0 'the password is not logged'; else result 1 'the password is not logged'; fi
}

test_first_link_takes_an_uncommon_port() {
    # Without a saved port, the first free one of 9347, 9563 and 9741, never one another program usually takes.
    local out pid
    start_links_stub
    sed -i '/^LINK_PORT=/d' "$E/cfg/config"
    python3 -c 'import socket, sys, time
s = socket.socket(); s.bind(("127.0.0.1", 9347)); s.listen(); time.sleep(60)' &
    pid=$!
    sleep 0.5
    out=$(menu '5\nalice\n1\n1\n0\n')
    has 'a busy first choice is passed over for the next one' 'https://127.0.0.1:9563/l/' "$out"
    grep -qx 'LINK_PORT=9563' "$E/cfg/config"; rc_is 'and it is remembered' 0 "$?"
    kill "$pid" 2>/dev/null
    stop_links_stub
}

test_link_port_taken_by_another_program() {
    local port out pid
    port=$(( 40000 + RANDOM % 20000 ))
    python3 -c 'import socket, sys, time
s = socket.socket(); s.bind(("127.0.0.1", int(sys.argv[1]))); s.listen(); time.sleep(60)' "$port" &
    pid=$!
    sleep 0.5
    echo 127.0.0.1 > "$E/cfg/domain"
    printf 'LINK_PORT=%s\n' "$port" >> "$E/cfg/config"
    out=$(menu '5\nalice\n1\n1\n0\n')
    has 'a link port another program took is named' "TCP $port, the port for links, is now used by python3" "$out"
    lacks 'and no link is made' '/l/' "$out"
    out=$(menu "7\n4\n$port\n0\n0\n0\n")
    has 'the setting refuses a port in use, and names the program' "TCP $port is already used by python3" "$out"
    kill "$pid" 2>/dev/null
}

test_failure_evidence_holds_no_key_certificate_or_profile() {
    # The evidence CI keeps of a failed test is public: only listed files, and no PEM block or inline profile key.
    local kept=$WORK/evidence-check DARBAN_TEST_EVIDENCE found clip text printed
    DARBAN_TEST_EVIDENCE=$kept
    printf 'step one\n-----BEGIN PRIVATE KEY-----\nSECRETKEYDATA\n-----END PRIVATE KEY-----\nstep two\n' >"$E/links.log"
    printf 'client\n<key>\nSECRETINLINE\n</key>\n<tls-crypt>\nSECRETTLS\n</tls-crypt>\nremote vpn.example.com\n' >"$E/profile.log"
    keep_output 'a check' "$(printf 'before\n<cert>\nSECRETCERT\n</cert>\nafter')"
    # R29-T05: the key of a link, and a new password the tool shows once on the line after "Password:".
    keep_output 'a link' "$(printf 'Link: https://vpn.example.com:9563/l/%s\nPassword:\nSECRETPASSWORD words\nNote: send it apart\n' "$(printf 'ab%.0s' $(seq 1 32))")"
    # R30-N03: the password the tool suggests, and a copy to the clipboard, which holds the password in base64.
    clip=$(printf 'Link:\nSECRETCLIPBOARD\n' | base64 -w0)
    text=$(printf 'Suggested password:\nSECRETSUGGESTED\nPress Enter to use it.\n\e]52;c;%s\a\nCopied.\n' "$clip")
    keep_output 'a suggestion' "$text"
    # The log is public too: what a failed check prints there goes through the same scrub. In a subshell, so this
    # failure on purpose counts for nothing.
    printed=$(has 'a check that fails on purpose' 'not in the text' "$text"$'\n'"-----BEGIN PRIVATE KEY-----"$'\n'"SECRETPRINTED"$'\n'"-----END PRIVATE KEY-----")
    [[ $printed != *SECRET* && $printed != *"$clip"* ]]; rc_is 'what a failed check prints in the log holds no secret' 0 "$?"
    has 'and it still says why it failed' 'wanted: not in the text' "$printed"
    has 'and what the screen said around the password' 'Press Enter to use it.' "$printed"
    keep_evidence "$CURRENT"
    found=$(grep -rl 'SECRET' "$kept" 2>/dev/null)
    [[ -z $found ]]; rc_is 'no key, certificate, inline profile secret or new password is kept' 0 "$?"
    found=$(grep -rlE '/l/[0-9a-f]{64}' "$kept" 2>/dev/null)
    [[ -z $found ]]; rc_is 'and no link key' 0 "$?"
    found=$(grep -rlF "$clip" "$kept" 2>/dev/null)
    [[ -z $found ]]; rc_is 'nor what a copy to the clipboard held' 0 "$?"
    grep -q 'Press Enter to use it.' "$kept/$CURRENT/outputs.txt"; rc_is 'the line after a suggested password stays' 0 "$?"
    grep -q 'Link: https://vpn.example.com:9563/l/<link key>' "$kept/$CURRENT/outputs.txt"; rc_is 'the link is still named, without its key' 0 "$?"
    grep -q 'Note: send it apart' "$kept/$CURRENT/outputs.txt"; rc_is 'and the line after the password stays' 0 "$?"
    grep -q 'step two' "$kept/$CURRENT/links.log"; rc_is 'the rest of a log is kept' 0 "$?"
    grep -q 'remote vpn.example.com' "$kept/$CURRENT/profile.log"; rc_is 'and the rest of a profile-like text' 0 "$?"
    grep -q 'after' "$kept/$CURRENT/outputs.txt"; rc_is 'the whole output of a failed check is kept' 0 "$?"
    ok_if 'files are named, not copied' test -s "$kept/$CURRENT/files.txt"
    found=$(find "$kept" -type f ! -name '*.log' ! -name outputs.txt ! -name files.txt ! -name listeners.txt ! -name processes.txt)
    [[ -z $found ]]; rc_is 'nothing but the listed files' 0 "$?"
    [[ ! -e $kept/$CURRENT/pki && ! -e $kept/$CURRENT/cfg ]]; rc_is 'no PKI or settings folder is copied' 0 "$?"
}

test_link_port_held_by_no_visible_program_for_a_moment() {
    # F2: the link service that ends after its idle time shows its socket for a moment after its process is
    # gone. That is no other program: a share made then waits for it, and a socket that stays is still refused.
    # The same for a process still listed with the socket while it ends: a zombie, or one already gone, has no
    # command line.
    local port out gone
    start_links_stub
    port=$(( 40000 + RANDOM % 20000 ))
    printf 'LINK_PORT=%s\n' "$port" >> "$E/cfg/config"
    mv "$E/bin/ss" "$E/bin/ss.real"
    # FAKE_SS_HELD: how many more TCP questions see a listener on the port, held by no process, or by the process
    # FAKE_SS_PID when it is set.
    cat > "$E/bin/ss" <<STUB
#!/usr/bin/env bash
for arg in "\$@"; do
    if [[ \$arg =~ ^-[A-Za-z]*t && -n \${FAKE_SS_HELD:-} ]]; then
        left=\$(cat "$E/ss-held" 2>/dev/null || echo "\$FAKE_SS_HELD")
        if (( left > 0 )); then
            echo \$(( left - 1 )) > "$E/ss-held"
            echo "LISTEN 0 5 127.0.0.1:$port 0.0.0.0:*\${FAKE_SS_PID:+ users:((\"python3\",pid=\$FAKE_SS_PID,fd=3))}"
            exit 0
        fi
    fi
done
exec bash "$E/bin/ss.real" "\$@"
STUB
    chmod +x "$E/bin/ss"
    out=$(FAKE_SS_HELD=3 menu '5\nalice\n1\n1\n0\n')
    lacks 'a socket that goes within a second is not called another program' 'is now used by' "$out"
    has 'and the link is made' "/l/" "$out"
    rm -f "$E/ss-held"
    ( exit 0 ) & gone=$!
    wait "$gone"
    ok_if 'the stand-in for an ending process has no command line' test ! -s "/proc/$gone/cmdline"
    out=$(FAKE_SS_HELD=3 FAKE_SS_PID=$gone menu '5\nalice\n1\n1\n0\n')
    lacks 'nor is a process that ends with the socket' 'is now used by' "$out"
    has 'and the link is made then too' "/l/" "$out"
    rm -f "$E/ss-held"
    stop_links_stub
    out=$(FAKE_SS_HELD=1000 menu '5\nalice\n1\n1\n0\n')
    has 'a socket that stays is still refused' "TCP $port, the port for links, is now used by another program" "$out"
    lacks 'and no link is made' '/l/' "$out"
    mv "$E/bin/ss.real" "$E/bin/ss"
}

test_share_qr_code_in_a_real_terminal() {
    # The QR code is one option of the copy question; once drawn, the question comes back without it.
    local script=$E/script out rc
    start_links_stub
    printf '#!/usr/bin/env bash\necho "qrencode $*" >> "$STUB_LOG"; echo QRCODE-DRAWN\n' > "$E/bin/qrencode"
    chmod +x "$E/bin/qrencode"
    cat > "$script" <<'EOF'
Choose [0-9, Esc = exit] => {Share a profile}\r
Number or name => alice\r
Enter: Temporary link => \r
Enter: No password => \r
Enter: Copy link and note => {Show a QR code}\r
QRCODE-DRAWN
Enter: Copy link and note => {Do not copy}\r
Press Enter to return => \r
Choose [0-9, Esc = exit] => {Exit}\r
EOF
    out=$(NO_COLOR=1 python3 "$HERE/pty-drive.py" --timeout 30 "$script" -- bash "$E/manager.sh" 2>&1); rc=$?
    rc_is 'the QR code comes from the copy question' 0 "$rc"
    has 'it is offered there' '2  Show a QR code' "$out"
    has 'the QR code is drawn' 'QRCODE-DRAWN' "$out"
    grep -q 'qrencode -t ANSIUTF8 https://127.0.0.1' "$STUB_LOG"; rc_is 'the QR holds the link' 0 "$?"
    lacks 'and is not offered again' 'Show a QR code' "${out#*QRCODE-DRAWN}"
    lacks 'Do not copy copies nothing' 'Copied to your clipboard' "$out"
    if (( rc != 0 )); then printf '%s\n' "$out" | scrub | tail -n 25 | cut -c1-150 | sed 's/^/    | /'; fi
    stop_links_stub
}

test_link_port_setting() {
    local out
    out=$(menu '7\n4\nabc\n\n0\n0\n0\n')
    has 'a bad link port is asked again' 'from 1 to 65535' "$out"
    out=$(menu '7\n4\n30123\n0\n0\n0\n')
    has 'the link port is saved' 'Saved: TCP 30123' "$out"
    grep -q '^LINK_PORT=30123$' "$E/cfg/config"; rc_is 'it is in the file' 0 "$?"
}

test_link_certificate_for_a_hostname() {
    local out before
    start_links_stub
    echo vpn.example.com > "$E/cfg/domain"
    out=$(menu '5\nalice\n1\n2\n1\n0\n')
    has 'a hostname offers a trusted certificate' "Let's Encrypt" "$out"
    has 'declining falls back to a self-signed certificate' 'no trusted certificate' "$out"
    has 'the link uses the hostname' "https://vpn.example.com:$LINK_TEST_PORT/l/" "$out"
    openssl x509 -in "$E/cfg/link-cert.pem" -noout -checkhost vpn.example.com | grep -q 'does match'; rc_is 'the certificate fits the hostname' 0 "$?"
    menu '6\n1\n2\n0\n' >/dev/null
    before=$(sha256sum < "$E/cfg/link-cert.pem")
    out=$(menu '5\nalice\n1\n2\n1\n0\n')
    has 'a self-signed certificate is offered a trusted one again' "Let's Encrypt" "$out"
    [[ $(sha256sum < "$E/cfg/link-cert.pem") == "$before" ]]; rc_is 'declining keeps the current self-signed certificate' 0 "$?"
    has 'and the link is made' "https://vpn.example.com:$LINK_TEST_PORT/l/" "$out"
    menu '6\n1\n2\n0\n' >/dev/null

    # A link to a self-signed certificate is no trusted certificate: the menu, the note and the password say so.
    mkdir -p "$E/le"
    openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes -keyout "$E/le/privkey.pem" -out "$E/le/fullchain.pem" \
        -days 30 -subj /CN=vpn.example.com -addext subjectAltName=DNS:vpn.example.com >/dev/null 2>&1
    mv "$E/cfg/link-cert.pem" "$E/cfg/link-cert.self"; mv "$E/cfg/link-key.pem" "$E/cfg/link-key.self"
    ln -s "$E/le/fullchain.pem" "$E/cfg/link-cert.pem"; ln -s "$E/le/privkey.pem" "$E/cfg/link-key.pem"
    has 'Settings does not call it trusted' 'browser warning: browsers do not trust who issued it' "$(menu '7\n0\n0\n')"
    out=$(menu '5\nalice\n1\n2\n1\n0\n')
    has 'a trusted one is offered again' "Let's Encrypt" "$out"
    has 'and the person is told about the warning' 'Your browser will warn' "$out"
    menu '6\n1\n2\n0\n' >/dev/null

    # A trusted certificate valid for weeks is not asked about again.
    rm -f "$E/cfg/link-cert.pem" "$E/cfg/link-key.pem"
    make_test_ca vpn.example.com "$E/le" fullchain.pem privkey.pem
    ln -s "$E/le/fullchain.pem" "$E/cfg/link-cert.pem"; ln -s "$E/le/privkey.pem" "$E/cfg/link-key.pem"
    # 29 or 30: within the second the certificate was made, a whole 30 days are left.
    grep -Eq "Link certificate +trusted, Let's Encrypt, (29|30) days left$" <<<"$(menu '7\n0\n0\n')"; rc_is 'Settings calls it trusted, with the days left' 0 "$?"
    out=$(menu '5\nalice\n1\n1\n0\n')
    lacks 'a usable trusted certificate is not asked about again' "Let's Encrypt" "$out"
    has 'and the link is made with it' "https://vpn.example.com:$LINK_TEST_PORT/l/" "$out"
    # This failed once on CI with no cause in the last lines: keep all of it, and the state of the certificates.
    if [[ $out != *"https://vpn.example.com:$LINK_TEST_PORT/l/"* ]]; then
        printf '%s\n' "$out" | scrub | sed 's/^/    > /'
        ls -l "$E/cfg/" "$E/le/" 2>&1 | sed 's/^/    > /'
        openssl x509 -in "$E/cfg/link-cert.pem" -noout -subject -issuer -dates 2>&1 | sed 's/^/    > /'
    fi
    menu '6\n1\n2\n0\n' >/dev/null
    rm -f "$E/cfg/link-cert.pem" "$E/cfg/link-key.pem"
    mv "$E/cfg/link-cert.self" "$E/cfg/link-cert.pem"; mv "$E/cfg/link-key.self" "$E/cfg/link-key.pem"

    rm -f "$E/cfg/link-cert.pem" "$E/cfg/link-key.pem"
    printf '#!/usr/bin/env bash\nif [[ $1 == --version ]]; then echo "certbot 2.9.0"; exit 0; fi\necho "certbot $*" >> "$STUB_LOG"; exit 1\n' > "$E/bin/certbot"
    chmod +x "$E/bin/certbot"
    out=$(menu '5\nalice\n1\n1\n1\n0\n')
    has 'a failed request explains itself' 'certbot could not get a certificate' "$out"
    has 'and still gives a working link' "https://vpn.example.com:$LINK_TEST_PORT/l/" "$out"
    grep -q 'certbot certonly --standalone' "$STUB_LOG"; rc_is 'certbot was asked' 0 "$?"
    menu '6\n1\n2\n0\n' >/dev/null

    # A trusted certificate with less than a day left, and a renewal that fails: the one that still works stays.
    make_test_ca vpn.example.com "$E/le" fullchain.pem privkey.pem 1
    rm -f "$E/cfg/link-cert.pem" "$E/cfg/link-key.pem"
    ln -s "$E/le/fullchain.pem" "$E/cfg/link-cert.pem"; ln -s "$E/le/privkey.pem" "$E/cfg/link-key.pem"
    out=$(menu '5\nalice\n1\n1\n1\n0\n')
    has 'a trusted certificate that still works stays' 'The current trusted certificate stays' "$out"
    menu '6\n1\n2\n0\n' >/dev/null
    out=$(menu '5\nalice\n1\n1\n1\n0\n')
    has 'a link does not outlive the certificate' 'The link certificate ends sooner than 24 hours, so this link works for at most 23 hours.' "$out"
    has 'and a shorter one is made' "https://vpn.example.com:$LINK_TEST_PORT/l/" "$out"
    has 'for the whole hours left' 'Valid     23 hours' "$out"
    ok_if 'it is not replaced by a self-signed one' test -L "$E/cfg/link-cert.pem"
    has 'and the link is made' "https://vpn.example.com:$LINK_TEST_PORT/l/" "$out"
    stop_links_stub
}

test_about_and_contact_are_shown() {
    local out
    has 'the main menu shows the project' 'github.com/MohZeh/Darban-VPN' "$(menu '0\n')"
    has 'the main menu shows the email' 'zehtabex@gmail.com' "$(menu '0\n')"
    out=$(bash "$E/manager.sh" about 2>&1 </dev/null)
    has 'about shows the address' 'https://github.com/MohZeh/Darban-VPN' "$out"
    has 'about shows the email' 'zehtabex@gmail.com' "$out"
    has 'about shows the license' 'MIT' "$out"
    has 'about states independence' 'Not affiliated with OpenVPN Inc.' "$out"
    has 'help shows the contact' 'zehtabex@gmail.com' "$(bash "$E/manager.sh" help 2>&1 </dev/null)"
    has 'the Setup menu has About' 'Not affiliated' "$(menu '9\n1\n0\n0\n')"
    [[ $(bash "$E/manager.sh" version 2>&1 </dev/null) =~ ^[0-9]+\.[0-9]+\.[0-9]+(-[a-z]+\.[0-9]+)?$ ]]; rc_is 'version stays machine-readable' 0 "$?"
}

set_installed_version() { sed -i "s/^DARBAN_VERSION=.*/DARBAN_VERSION=$1/" "$E/manager.sh"; }
# A test version reads the list of all releases; release_list <tag> stands for it with one release.
release_list() { printf '[{"tag_name": "v%s", "prerelease": true}]\n' "$1" > "$RELEASE/releases?per_page=20"; }
test_update_knows_pre_releases() {
    local out
    fake_release
    cp "$E/get.sh" "$E/lib/get.sh"
    printf 'Fixed things.\n\033[31mno escape\n' > "$RELEASE/RELEASE-NOTES.txt"
    set_installed_version 1.0.0-beta.1
    release_list 1.0.0
    out=$(menu '9\n2\n1\n0\n0\n')
    has 'the final release is newer than its beta' 'Install v1.0.0' "$out"
    has 'its notes are shown' 'Fixed things.' "$out"
    if [[ $out == *$'\033'* ]]; then result 0 'escape codes in notes are removed'; else result 1 'escape codes in notes are removed'; fi
    release_list 1.0.0-rc.1
    has 'an rc is newer than a beta' 'Install v1.0.0-rc.1' "$(menu '9\n2\n1\n0\n0\n')"
    release_list 1.0.0-alpha.1
    has 'an alpha is older than a beta' 'This is the latest version' "$(menu '9\n2\n0\n0\n')"
    set_installed_version 1.0.0
    echo 1.0.0-rc.9 > "$RELEASE/VERSION"
    has 'an rc is older than the final release' 'This is the latest version' "$(menu '9\n2\n0\n0\n')"
    echo 1.0.1 > "$RELEASE/VERSION"
    has 'a higher version is newer' 'Install v1.0.1' "$(menu '9\n2\n1\n0\n0\n')"
    echo 1.10.0 > "$RELEASE/VERSION"
    set_installed_version 1.9.0
    has 'numbers compare as numbers' 'Install v1.10.0' "$(menu '9\n2\n1\n0\n0\n')"
}

test_a_test_version_is_offered_the_next_test_version() {
    # A release candidate follows the newest release, test versions included; a final version does not.
    local out list
    fake_release
    cp "$E/get.sh" "$E/lib/get.sh"
    list="$RELEASE/releases?per_page=20"
    printf '[\n  {\n    "tag_name": "v1.0.0-rc.4",\n    "prerelease": true\n  },\n  {\n    "tag_name": "v1.0.0-rc.10",\n    "prerelease": true\n  },\n  {\n    "tag_name": "v1.0.0-rc.9",\n    "prerelease": true\n  }\n]\n' > "$list"
    set_installed_version 1.0.0-rc.4
    out=$(menu '9\n2\n1\n0\n0\n')
    has 'the highest test version is offered' 'Install v1.0.0-rc.10' "$out"
    grep -q 'api.github.com/repos/MohZeh/Darban-VPN/releases?per_page=20' "$STUB_LOG"; rc_is 'from the list of all releases' 0 "$?"
    printf '[{"tag_name": "v1.0.0", "prerelease": false}, {"tag_name": "v1.0.0-rc.10", "prerelease": true}]\n' > "$list"
    has 'then the final version' 'Install v1.0.0' "$(menu '9\n2\n1\n0\n0\n')"
    printf '[{"tag_name": "v1.0.0-rc.4", "prerelease": true}]\n' > "$list"
    has 'the same test version: nothing to do' 'This is the latest version' "$(menu '9\n2\n0\n0\n')"
    printf '[{"tag_name": "v9; rm -rf", "prerelease": true}]\n' > "$list"
    has 'a tag that is not a version is ignored' 'No stable release is published yet' "$(menu '9\n2\n0\n0\n')"
    set_installed_version 1.0.0
    echo 1.0.0 > "$RELEASE/VERSION"
    printf '[{"tag_name": "v1.0.1-rc.1", "prerelease": true}]\n' > "$list"
    has 'a final version is not offered a test version' 'This is the latest version' "$(menu '9\n2\n0\n0\n')"
}

test_settings_apply_in_the_same_session() {
    # Each action runs apart from the menu: a setting it saves must reach the menu and the next action at once.
    local out
    start_links_stub
    out=$(menu '7\n3\n5\n0\n5\nalice\n1\n1\n0\n')
    has 'Settings shows the new lifetime at once' 'Shares expire after      5 hours' "$out"
    has 'and the next link takes it' 'Valid     5 hours' "$out"
    menu '6\n1\n2\n0\n' >/dev/null
    out=$(menu '7\n6\n7\n30\n0\n0\n0\n')
    has 'Advanced shows a new client lifetime at once' 'New client lifetime      30' "$out"
    out=$(menu '7\n6\n7\n0\n0\n0\n0\n')
    has 'a setting returned to its default shows the default' 'New client lifetime      Easy-RSA default' "${out##*Days a new client}"
    grep -Eq 'Link port +[0-9]+$' <<<"$(menu '7\n0\n0\n')"; rc_is 'Settings shows the link port by number, before any link' 0 "$?"
    stop_links_stub
}

test_update_notice_in_the_header() {
    local out calls next reason cache=$E/cfg/.latest-version failed=$E/cfg/.update-check-failed
    fake_release
    set_installed_version 1.0.0
    lacks 'nothing is checked when it is off' 'Update available' "$(menu '0\n')"
    ok_if 'no check was made' test ! -e "$cache"

    out=$(menu '9\n0\n0\n')
    has 'Setup shows the notice setting' 'Update notice' "$out"
    has 'and says beside Check for updates that it is off' 'notice off' "$out"
    menu '9\n3\n0\n0\n' >/dev/null
    if grep -q '^UPDATE_CHECK=no' "$E/cfg/config"; then result 0 'the setting can be turned on'; else result 1 'the setting can be turned on'; fi
    grep -Eq 'Update available: v9\.9\.9 .{1,3} Setup .{1,3} 2$' <<<"$(menu '0\n')"; rc_is 'the first screen after a start already announces it' 0 "$?"
    ok_if 'the version was stored' test -s "$cache"
    ok_if 'nothing was installed by the notice' test ! -e "$MARKER"
    has 'Setup names the new version' 'v9.9.9 is available' "$(menu '9\n0\n0\n')"
    calls=$(grep -c 'releases/latest/download/VERSION' "$STUB_LOG")
    menu '0\n' >/dev/null
    [[ $(grep -c 'releases/latest/download/VERSION' "$STUB_LOG") == "$calls" ]]; rc_is 'it checks at most once an hour' 0 "$?"
    touch -d '2 hours ago' "$cache"
    menu '0\n' >/dev/null
    (( $(grep -c 'releases/latest/download/VERSION' "$STUB_LOG") > calls )); rc_is 'and again once the hour is over' 0 "$?"

    echo 'bad; version' > "$cache"
    lacks 'a damaged stored version is ignored' 'Update available' "$(menu '0\n')"
    echo 0.0.1 > "$cache"
    lacks 'an older version is not announced' 'Update available' "$(menu '0\n')"
    echo 1.0.0 > "$RELEASE/VERSION"
    rm -f "$cache"
    has 'the same version is shown as up to date' 'up to date, checked' "$(menu '9\n0\n0\n')"
    echo 9.9.9 > "$RELEASE/VERSION"

    # A failed check keeps what was known before, and is tried again minutes later, not the next day.
    echo 9.9.9 > "$cache"; touch -d '2 hours ago' "$cache"
    out=$(CURL_FAIL=1 CURL_RC=6 bash "$E/manager.sh" </dev/null 2>&1)
    has 'a failed check keeps the version known before' 'Update available: v9.9.9' "$out"
    ok_if 'the failure is recorded apart' test -s "$failed"
    calls=$(grep -c 'releases/latest/download/VERSION' "$STUB_LOG")
    CURL_FAIL=1 CURL_RC=6 bash "$E/manager.sh" </dev/null >/dev/null 2>&1
    [[ $(grep -c 'releases/latest/download/VERSION' "$STUB_LOG") == "$calls" ]]; rc_is 'a failed check is not repeated at once' 0 "$?"
    has 'Setup still names the version known before' 'v9.9.9 is available' "$(menu '9\n0\n0\n')"
    rm -f "$cache"
    has 'and without one, says the last check failed' 'not checked: GitHub could not be reached' "$(menu '9\n0\n0\n')"
    # First no internet, then internet: the next start after the wait shows the new version.
    printf '%s offline\n' "$(( $(date -u +%s) - 1 ))" > "$failed"
    has 'once a failed check is due again, the next start shows the release' 'Update available: v9.9.9' "$(menu '0\n')"
    ok_if 'and the failure record is gone' test ! -e "$failed"

    # GitHub's own limit: its time is kept, and the manual check says why.
    rm -f "$cache" "$failed"
    out=$(CURL_FAIL=1 FAKE_HEADERS="HTTP/2 403\r\nx-ratelimit-remaining: 0\r\nx-ratelimit-reset: $(( $(date -u +%s) + 3000 ))\r\n" bash "$E/manager.sh" update </dev/null 2>&1)
    has 'a refusal for the limit is named' 'GitHub asks this server to wait 50 minutes' "$out"
    read -r next reason < "$failed"
    [[ $reason == limited ]] && (( next >= $(date -u +%s) + 2900 )); rc_is 'and its time is kept for the next try' 0 "$?"
    has 'Setup says why the state is not known' 'GitHub asked this server to wait' "$(menu '9\n0\n0\n')"
    out=$(CURL_FAIL=1 FAKE_HEADERS="HTTP/2 429\r\nretry-after: 120\r\n" bash "$E/manager.sh" update </dev/null 2>&1)
    has 'a 429 with Retry-After is a refusal too' 'wait 2 minutes' "$out"
    out=$(CURL_FAIL=1 FAKE_HEADERS="HTTP/2 404\r\n" bash "$E/manager.sh" update </dev/null 2>&1)
    has 'a 404 is not taken for the limit' 'No stable release is published yet' "$out"

    # The manual check stores its answer, so the header says the same.
    rm -f "$cache" "$failed"
    bash "$E/manager.sh" update <<<'' >/dev/null 2>&1
    [[ $(cat "$cache" 2>/dev/null) == 9.9.9 ]]; rc_is 'Check for updates stores what it found' 0 "$?"

    menu '9\n3\n0\n0\n' >/dev/null
    grep -q '^UPDATE_CHECK=no' "$E/cfg/config"; rc_is 'the setting can be turned off' 0 "$?"
    ok_if 'and what was stored is removed' test ! -e "$cache" -a ! -e "$failed"
}

test_restore_previous_version() {
    local out backup=$E/backups-tool/20260101T000000
    mkdir -p "$E/sbin" "$E/units"
    has 'nothing stored is said plainly' 'No previous version is stored' "$(menu '9\n4\n0\n0\n')"
    mkdir -p "$backup/sbin" "$backup/lib" "$backup/units"
    printf '#!/usr/bin/env bash\nDARBAN_VERSION=0.9.0\n' > "$backup/sbin/darban"
    echo 'old lib' > "$backup/lib/old-marker"
    echo 'old unit' > "$backup/units/darban-crl.timer"
    out=$(menu '9\n4\n1\n0\n0\n')
    has 'it names the version' 'Go back to v0.9.0?' "$out"
    has 'option 1 keeps this version' 'Cancelled; nothing changed' "$out"
    ok_if 'nothing is restored on No' test ! -e "$E/sbin/darban"
    out=$(menu '9\n4\n2\n')
    has 'it restores' 'Restored v0.9.0' "$out"
    ok_if 'the program is back' test -s "$E/sbin/darban"
    ok_if 'the library is back' test -s "$E/lib/old-marker"
    ok_if 'the units are back' test -s "$E/units/darban-crl.timer"
    ok_if 'that backup is used up' test ! -e "$backup"
    ok_if 'the CA was not touched' test -s "$PKI/ca.crt"
    grep -q 'restored previous version' "$STUB_LOG"; rc_is 'the restore is audited' 0 "$?"
}

test_restore_previous_runs_its_darban_core_first() {
    # G2: the darban-core of the version restored runs once, from a copy beside the installed one, before anything is
    # replaced. One that does not run here, or that is another version, leaves this version whole.
    local out backup=$E/backups-tool/20260101T000000 before kind
    mkdir -p "$E/sbin" "$E/units" "$backup/sbin" "$backup/lib" "$backup/units"
    printf '#!/usr/bin/env bash\nDARBAN_VERSION=0.9.0\n' > "$backup/sbin/darban"
    echo 'old lib' > "$backup/lib/old-marker"
    before=$(sha256sum < "$E/lib/darban-core")
    for kind in fails truncated other-version; do
        case $kind in
            fails) printf '#!/bin/sh\nexit 1\n' > "$backup/lib/darban-core" ;;
            truncated) head -c 4096 "$E/lib/darban-core" > "$backup/lib/darban-core" ;;
            other-version) printf '#!/bin/sh\necho 0.8.0\n' > "$backup/lib/darban-core" ;;
        esac
        chmod 700 "$backup/lib/darban-core"
        out=$(menu '9\n4\n2\n0\n0\n')
        if [[ $kind == other-version ]]; then
            has "$kind: it says why" 'The new darban-core is version 0.8.0, not 0.9.0. The installed one stays; nothing was replaced.' "$out"
        else
            has "$kind: it says why" 'The new darban-core does not run on this server' "$out"
        fi
        lacks "$kind: it restores nothing" 'Restored v0.9.0' "$out"
        rc_is "$kind: the installed darban-core stays" "$before" "$(sha256sum < "$E/lib/darban-core")"
        ok_if "$kind: and nothing else is restored" test ! -e "$E/lib/old-marker" -a ! -e "$E/sbin/darban" -a -d "$backup"
        ok_if "$kind: no copy is left beside it" test -z "$(find "$E/lib" -maxdepth 1 -name '.darban-core.*')"
    done
    printf '#!/bin/sh\necho 0.9.0\n' > "$backup/lib/darban-core"
    chmod 700 "$backup/lib/darban-core"
    cp "$backup/lib/darban-core" "$E/core.wanted"
    out=$(menu '9\n4\n2\n')
    has 'one that runs is restored' 'Restored v0.9.0' "$out"
    ok_if 'it took the place of the installed one' cmp -s "$E/core.wanted" "$E/lib/darban-core"
    ok_if 'with the rest of the library' test -s "$E/lib/old-marker"
    ok_if 'no copy is left beside it' test -z "$(find "$E/lib" -maxdepth 1 -name '.darban-core.*')"
}

# A stored version of the tool, as setup/install.sh keeps it. <format>: a number puts that DARBAN_DATA_FORMAT in its
# lib/common.sh, as a version that knows data formats; "none" gives a lib/common.sh without it, as every v1.0.x; empty
# gives none at all. <sequence>: the number its install gave it; empty, as a copy stored before there was one.
stored_copy() {
    # stored_copy <folder name> <version> [format] [sequence]
    local dir=$E/backups-tool/$1
    mkdir -p "$dir/sbin" "$dir/lib" "$dir/units"
    printf '#!/usr/bin/env bash\nDARBAN_VERSION=%s\n' "$2" > "$dir/sbin/darban"
    echo 'old lib' > "$dir/lib/old-marker"
    case ${3:-} in
        '') ;;
        none) printf '# the library of a version that knows no data format\nDARBAN_LIB=/usr/local/lib/darban\n' > "$dir/lib/common.sh" ;;
        *) printf 'DARBAN_DATA_FORMAT=%s\n' "$3" > "$dir/lib/common.sh" ;;
    esac
    if [[ -n ${4:-} ]]; then echo "$4" > "$dir/sequence"; fi
}
# The manager without its last line, then what a test appends: its own process, as the menu is, for one action.
action_harness() {
    # action_harness <lines to run after setup>...
    sed '$d' "$E/manager.sh"
    printf '%s\n' 'ui_init' 'setup' "$@"
}

test_restore_previous_refuses_a_version_that_reads_older_data() {
    # B4-01: Restore previous version brings back the old writer, which wipes the names of clients and knows no users.
    # The data format of the server decides, not the version number.
    local out kind
    mkdir -p "$E/sbin" "$E/units" "$E/varlib"
    echo 2 > "$E/varlib/data-format"
    for kind in none 1 absent; do
        case $kind in
            none) stored_copy 20260101T000000 1.0.1 none ;;
            1) stored_copy 20260101T000000 1.0.1 1 ;;
            absent) stored_copy 20260101T000000 1.0.1 ;;
        esac
        out=$(menu '9\n4\n0\n0\n')
        has "$kind: it says that going back is not possible" 'Going back to v1.0.1 is not possible.' "$out"
        has "$kind: it says what would be lost" 'would lose the names of clients, and the users and their profiles' "$out"
        has "$kind: it says what to do instead" 'restore a backup of this server made while it was installed' "$out"
        has "$kind: and that nothing changed" 'Nothing was changed.' "$out"
        lacks "$kind: it does not ask to confirm" 'Go back to v1.0.1?' "$out"
        ok_if "$kind: nothing is restored" test ! -e "$E/sbin/darban" -a ! -e "$E/lib/old-marker" -a -d "$E/backups-tool/20260101T000000"
        rm -rf "$E/backups-tool"
    done
    # The action checks again under the lock, whatever the screen did: status 44, ACT_UNAVAILABLE, and nothing changed.
    stored_copy 20260101T000000 1.0.1 none
    action_harness 'rc=0; act_restore_previous "$E/backups-tool/20260101T000000" 1.0.1 0 || rc=$?' 'echo "status $rc"' > "$E/harness.sh"
    out=$(bash "$E/harness.sh" 2>&1 </dev/null)
    has 'the action refuses by itself with its own status' 'status 44' "$out"
    ok_if 'and restores nothing' test ! -e "$E/sbin/darban" -a ! -e "$E/lib/old-marker" -a -d "$E/backups-tool/20260101T000000"
    # A server whose data a version of format 1 still reads: no marker, as every v1.0.x server.
    rm -f "$E/varlib/data-format"
    out=$(menu '9\n4\n2\n')
    has 'with no marker, the same copy is restored' 'Restored v1.0.1' "$out"
}

test_restore_previous_is_allowed_when_the_formats_match() {
    local out
    mkdir -p "$E/sbin" "$E/units" "$E/varlib"
    echo 2 > "$E/varlib/data-format"
    stored_copy 20260101T000000 1.1.0 2
    out=$(menu '9\n4\n1\n0\n0\n')
    has 'a copy that reads the format of the server is offered' 'Go back to v1.1.0?' "$out"
    lacks 'and not refused' 'is not possible' "$out"
    stored_copy 20260101T000000 1.2.0 3
    out=$(menu '9\n4\n2\n')
    has 'one that reads a newer format is restored' 'Restored v1.2.0' "$out"
    ok_if 'with its files' test -s "$E/sbin/darban"
    ok_if 'and its copy is used up' test ! -e "$E/backups-tool/20260101T000000"
}

test_data_format_helpers() {
    local out
    mkdir -p "$E/varlib"
    out=$(bash -c 'source "$E/lib/common.sh"; darban_data_format')
    [[ $out == 1 ]]; rc_is 'a server with no marker is of format 1' 0 "$?"
    out=$(bash -c 'source "$E/lib/common.sh"; darban_data_format_mark && darban_data_format')
    [[ $out == "$(awk -F= '$1=="DARBAN_DATA_FORMAT" {print $2; exit}' "$REPO/lib/common.sh")" ]]; rc_is 'an install writes the format of this version' 0 "$?"
    [[ $(stat -c %a "$E/varlib/data-format") == 600 ]]; rc_is 'in a file only root reads' 0 "$?"
    echo 9 > "$E/varlib/data-format"
    out=$(bash -c 'source "$E/lib/common.sh"; darban_data_format_mark; darban_data_format')
    [[ $out == 9 ]]; rc_is 'a higher format is never lowered' 0 "$?"
    echo 'junk' > "$E/varlib/data-format"
    out=$(bash -c 'source "$E/lib/common.sh"; darban_data_format')
    [[ $out == "$(awk -F= '$1=="DARBAN_DATA_FORMAT" {print $2; exit}' "$REPO/lib/common.sh")" ]]; rc_is 'a marker that is no number is taken as this version' 0 "$?"
    printf 'DARBAN_DATA_FORMAT=7\n' > "$E/stored-common.sh"
    [[ $(bash -c 'source "$E/lib/common.sh"; darban_stored_data_format "$E/stored-common.sh"') == 7 ]]; rc_is 'a stored library names its format' 0 "$?"
    printf 'DARBAN_DATA_FORMAT=abc\n' > "$E/stored-common.sh"
    [[ $(bash -c 'source "$E/lib/common.sh"; darban_stored_data_format "$E/stored-common.sh"') == 1 ]]; rc_is 'a format that is no number is format 1' 0 "$?"
    [[ $(bash -c 'source "$E/lib/common.sh"; darban_stored_data_format "$E/no-such-file"') == 1 ]]; rc_is 'a library that is not there is format 1' 0 "$?"
}

test_restore_previous_goes_by_the_stored_order_not_the_clock() {
    # N30-09: the choice of "previous" was the last name, and the names come from the clock, which may have moved back.
    local out
    mkdir -p "$E/sbin" "$E/units"
    # The newest install has the older name: the clock was set back before it.
    stored_copy 20260301T000000 0.7.0 '' 1
    stored_copy 20260101T000000 0.8.0 '' 2
    out=$(menu '9\n4\n1\n0\n0\n')
    has 'the copy with the highest number is the previous version' 'Previous  v0.8.0' "$out"
    # Copies stored before the number was written come first, by name, and every numbered one after them.
    rm -rf "$E/backups-tool"
    stored_copy 20260301T000000 0.6.0
    stored_copy 20260401T000000 0.7.0
    stored_copy 20260101T000000 0.8.0 '' 1
    out=$(menu '9\n4\n1\n0\n0\n')
    has 'a numbered copy follows the ones without a number' 'Previous  v0.8.0' "$out"
    rm -rf "$E/backups-tool/20260101T000000"
    out=$(menu '9\n4\n1\n0\n0\n')
    has 'copies without a number go by name' 'Previous  v0.7.0' "$out"
}

links_service_stub() {
    # A link service that runs: is-active says so while $E/links-up is there. FAKE_LINKS_RESTART: refuse = the restart
    # fails; die = it says it started and the service is gone at once.
    mv "$E/bin/systemctl" "$E/bin/systemctl.real"
    cat > "$E/bin/systemctl" <<STUB
#!/usr/bin/env bash
case " \$* " in
    *" is-active "*darban-links.service*) echo "systemctl \$*" >> "\$STUB_LOG"; [[ -e "$E/links-up" ]]; exit ;;
    *" restart darban-links.service "*)
        echo "systemctl \$*" >> "\$STUB_LOG"
        case \${FAKE_LINKS_RESTART:-} in
            refuse) rm -f "$E/links-up"; exit 1 ;;
            die) rm -f "$E/links-up"; exit 0 ;;
        esac
        exit 0 ;;
esac
exec bash "$E/bin/systemctl.real" "\$@"
STUB
    chmod +x "$E/bin/systemctl"
    : > "$E/links-up"
}

test_restore_previous_checks_that_the_link_service_came_back() {
    # N30-09: a restart that failed was ignored, the stored copy deleted and success recorded.
    local out kind records
    export DARBAN_LINKS_SETTLE=0
    mkdir -p "$E/sbin" "$E/units"
    links_service_stub
    for kind in refuse die; do
        stored_copy 20260101T000000 0.9.0
        out=$(FAKE_LINKS_RESTART=$kind menu '9\n4\n2\n')
        has "$kind: it says the link service did not start again" 'the link service did not start again' "$out"
        has "$kind: and that the version is back" 'v0.9.0 is back' "$out"
        lacks "$kind: it does not say it restored" 'Restored v0.9.0' "$out"
        ok_if "$kind: the files are back" test -s "$E/sbin/darban" -a -s "$E/lib/old-marker"
        ok_if "$kind: and the stored copy is kept" test -d "$E/backups-tool/20260101T000000"
        grep -q 'link service did not start again' "$STUB_LOG"; rc_is "$kind: the audit says so" 0 "$?"
        rm -rf "$E/sbin/darban" "$E/lib/old-marker" "$E/backups-tool"
        : > "$E/links-up"
    done
    # The action's own result: status 43 and a record of kind partial, with what failed.
    stored_copy 20260101T000000 0.9.0
    action_harness 'rc=0; act_restore_previous "$E/backups-tool/20260101T000000" 0.9.0 0 3>"$E/records" || rc=$?' 'echo "status $rc"' > "$E/harness.sh"
    out=$(FAKE_LINKS_RESTART=refuse bash "$E/harness.sh" 2>&1 </dev/null)
    has 'the action is partial, ACT_PARTIAL' 'status 43' "$out"
    records=$(<"$E/records")
    has 'with a record of kind partial that names the links' $'partial\tlinks\t0.9.0\t' "$records"
    lacks 'and no record of a restored version' 'restored_version' "$records"
    ok_if 'the stored copy is still there' test -d "$E/backups-tool/20260101T000000"
    # With the service back, the copy is used up and the restore is recorded.
    rm -rf "$E/sbin/darban" "$E/lib/old-marker"
    : > "$E/links-up"
    out=$(menu '9\n4\n2\n')
    has 'a link service that came back: restored' 'Restored v0.9.0' "$out"
    ok_if 'and the copy is used up' test ! -e "$E/backups-tool/20260101T000000"
    grep -q 'systemctl restart darban-links.service' "$STUB_LOG"; rc_is 'the link service was restarted' 0 "$?"
    unset DARBAN_LINKS_SETTLE
}

test_a_menu_open_before_an_update_does_not_take_the_lock() {
    # N30-08: one_generation works when the process starts only. ca_lock compares the generation of the installed
    # manager with the one this process started with.
    local out
    mkdir -p "$E/sbin" "$E/units"
    printf "DARBAN_GEN='g2:0'\n" > "$E/sbin/darban"
    action_harness "DARBAN_GEN='g1:0'" 'rc=0; ca_lock || rc=$?' 'echo "ca_lock $rc locked $CA_LOCKED"' \
        'echo "free $( (flock -n 8 && echo yes || echo no) 8>>"$DARBAN_LOCK")"' > "$E/harness.sh"
    out=$(bash "$E/harness.sh" 2>&1 </dev/null)
    has 'an update since the process started: the lock is refused' 'ca_lock 1 locked 0' "$out"
    has 'with a short message' 'Darban was updated. Quit and run it again.' "$out"
    has 'and the lock is not kept' 'free yes' "$out"
    printf "DARBAN_GEN='g1:0'\n" > "$E/sbin/darban"
    out=$(bash "$E/harness.sh" 2>&1 </dev/null)
    has 'the same generation: the lock is taken' 'ca_lock 0 locked 1' "$out"
    action_harness 'rc=0; ca_lock || rc=$?' 'echo "ca_lock $rc locked $CA_LOCKED"' > "$E/harness.sh"
    printf "DARBAN_GEN='g2:0'\n" > "$E/sbin/darban"
    out=$(bash "$E/harness.sh" 2>&1 </dev/null)
    has 'a checkout, which has no generation: the lock is taken' 'ca_lock 0 locked 1' "$out"
    # An action that changes things stops at the lock: nothing is restored by a menu older than the files.
    stored_copy 20260101T000000 0.9.0
    action_harness "DARBAN_GEN='g1:0'" 'rc=0; act_restore_previous "$E/backups-tool/20260101T000000" 0.9.0 0 || rc=$?' 'echo "status $rc"' > "$E/harness.sh"
    out=$(bash "$E/harness.sh" 2>&1 </dev/null)
    has 'the action stops with 1' 'status 1' "$out"
    ok_if 'and restores nothing' test ! -e "$E/lib/old-marker" -a -d "$E/backups-tool/20260101T000000"
}

test_update_warns_before_a_release_that_raises_the_data_format() {
    local out before format
    # The format this version keeps: a release of the same format says nothing, one of the next format warns.
    format=$(bash -c 'source "$E/lib/common.sh"; printf %s "$DARBAN_DATA_FORMAT"')
    fake_release
    cp "$E/get.sh" "$E/lib/get.sh"
    mkdir -p "$E/varlib"
    set_installed_version 1.0.0
    echo 2 > "$E/varlib/data-format"
    echo "$((format + 1))" > "$RELEASE/DATA-FORMAT"
    out=$(menu '9\n2\n1\n0\n0\n')
    has 'a release with a newer data format says so' 'This update changes how the server keeps its data.' "$out"
    has 'and that going back will not be possible' 'going back to v1.0.0 will not be possible' "$out"
    has 'and why' 'that version cannot read the new data' "$out"
    before=${out%%going back to v1.0.0 will not be possible*}
    [[ $before != *'Install v9.9.9 now?'* ]]; rc_is 'it comes before the question' 0 "$?"
    has 'the question is still asked' 'Install v9.9.9 now?' "$out"
    echo "$format" > "$RELEASE/DATA-FORMAT"
    out=$(menu '9\n2\n1\n0\n0\n')
    lacks 'a release of the same format says nothing' 'will not be possible' "$out"
    echo 'not a number' > "$RELEASE/DATA-FORMAT"
    out=$(menu '9\n2\n1\n0\n0\n')
    lacks 'a file that is no number says nothing' 'will not be possible' "$out"
    rm -f "$RELEASE/DATA-FORMAT"
    out=$(menu '9\n2\n1\n0\n0\n')
    lacks 'a release without the file says nothing' 'will not be possible' "$out"
    has 'and is still offered' 'Install v9.9.9 now?' "$out"
}

tool_version() { printf '#!/usr/bin/env bash\necho %s\n' "$1" > "$E/fake-tool"; chmod +x "$E/fake-tool"; }

test_get_sh_knows_install_from_update() {
    local out rc
    fake_release
    out=$(bash "$E/get.sh" 2>&1 </dev/null)
    has 'nothing installed: it installs' 'Installing Darban VPN v9.9.9' "$out"
    ok_if 'the installer ran' test -s "$MARKER"

    tool_version 1.0.0; rm -f "$MARKER"
    out=$(bash "$E/get.sh" 2>&1 </dev/null)
    has 'an older version: it updates' 'Updating Darban VPN from v1.0.0 to v9.9.9' "$out"
    ok_if 'the update ran' test -s "$MARKER"

    tool_version 9.9.9-rc.1; rm -f "$MARKER"
    out=$(bash "$E/get.sh" 2>&1 </dev/null)
    has 'a pre-release of it: it updates' 'from v9.9.9-rc.1 to v9.9.9' "$out"

    tool_version 9.9.9; rm -f "$MARKER"
    out=$(bash "$E/get.sh" 2>&1 </dev/null); rc=$?
    has 'an install that never finished is repaired' 'Repairing the installation of Darban VPN v9.9.9' "$out"
    ok_if 'the repair ran the installer' test -s "$MARKER"
    rm -f "$MARKER"; echo 9.9.9 > "$E/install-record"
    out=$(bash "$E/get.sh" 2>&1 </dev/null); rc=$?
    rc_is 'the same version is not an error' 0 "$rc"
    has 'the same version: nothing to do' 'already up to date' "$out"
    ok_if 'nothing was installed' test ! -e "$MARKER"
    out=$(bash "$E/get.sh" --version v9.9.9 2>&1 </dev/null)
    has 'asked by name, it installs again' 'again' "$out"
    ok_if 'it did install' test -s "$MARKER"

    tool_version 10.0.0; rm -f "$MARKER"
    out=$(bash "$E/get.sh" 2>&1 </dev/null); rc=$?
    rc_is 'a newer installed version is not an error' 0 "$rc"
    has 'it never goes back by itself' 'is newer than v9.9.9' "$out"
    ok_if 'nothing was installed' test ! -e "$MARKER"
    out=$(bash "$E/get.sh" --version v9.9.9 2>&1 </dev/null)
    has 'going back needs the version named' 'Going back from Darban VPN v10.0.0 to v9.9.9' "$out"
    ok_if 'it did go back' test -s "$MARKER"
}

test_get_sh_refuses_a_version_that_cannot_read_the_data() {
    # The data of a server outlives the tool, and its format never goes down: a version that reads less is not installed.
    local out rc format mark=$E/varlib/data-format before
    fake_release
    # Read before the server setup, which would run on this blank server.
    printf '#!/usr/bin/env bash\necho "server setup ran" >> "$MARKER.setup"\n' > "$E/fixture/setup/server-setup.sh"
    pack_release
    mkdir -p "$E/varlib"
    format=$(awk -F= '$1 == "DARBAN_DATA_FORMAT" {print $2; exit}' "$REPO/lib/common.sh")
    tool_files() { (cd "$E" && find varlib lib cfg server backups-tool -type f -exec sha256sum {} + 2>/dev/null | sort); }

    tool_version 10.0.0; echo "$((format + 1))" > "$mark"
    before=$(tool_files)
    out=$(bash "$E/get.sh" --version v9.9.9 2>&1 </dev/null); rc=$?
    rc_is 'going back to a version that cannot read the data is refused' 1 "$rc"
    has 'it says why' 'v9.9.9 cannot read the data of this server' "$out"
    has 'with both formats' "(data format $((format + 1)); v9.9.9 reads up to $format)" "$out"
    has 'that nothing was changed' 'Nothing was changed.' "$out"
    has 'and what to do' 'Install the version this server had, or a newer one.' "$out"
    lacks 'and never that it goes back' 'Going back from' "$out"
    ok_if 'the installer did not run' test ! -e "$MARKER"
    [[ $(tool_files) == "$before" ]]; rc_is 'no file changed' 0 "$?"
    out=$(bash "$E/get.sh" 2>&1 </dev/null); rc=$?
    rc_is 'without a version named, nothing to do is no error' 0 "$rc"
    has 'it says so' 'v10.0.0 is newer than v9.9.9. Nothing was changed.' "$out"
    lacks 'and offers no way back that would be refused' 'To go back' "$out"

    # Only the data is left, after "Uninstall this tool only", and no server either.
    rm -f "$E/fake-tool"; mv "$E/lib/common.sh" "$E/library.keep"; mv "$SERVER_CONF" "$E/conf.keep"
    out=$(bash "$E/get.sh" --yes 2>&1 </dev/null); rc=$?
    rc_is 'data without the tool is judged too' 1 "$rc"
    has 'for the same reason' 'v9.9.9 cannot read the data of this server' "$out"
    ok_if 'before the server setup' test ! -e "$MARKER.setup"
    ok_if 'and the installer' test ! -e "$MARKER"
    mv "$E/conf.keep" "$SERVER_CONF"
    echo "$format" > "$mark"
    out=$(bash "$E/get.sh" 2>&1 </dev/null); rc_is 'data this version reads takes it again' 0 "$?"
    ok_if 'the installer ran' test -s "$MARKER"

    # A damaged marker, with no version installed to answer for it.
    rm -f "$MARKER"
    for before in junk '' 0 1234; do
        printf '%s\n' "$before" > "$mark"
        out=$(bash "$E/get.sh" 2>&1 </dev/null); rc_is "a marker \"$before\" with no version installed is refused" 1 "$?"
        has 'with the reason' "$mark is damaged, so it is not known whether v9.9.9 can read the data" "$out"
        has 'and the way on' 'remove that file and run the same command again' "$out"
        ok_if 'the installer did not run' test ! -e "$MARKER"
    done
    rm -f "$mark"
    out=$(bash "$E/get.sh" 2>&1 </dev/null); rc_is 'that way works' 0 "$?"
    ok_if 'the installer ran' test -s "$MARKER"

    # With a version installed, that one answers: the same version again, a repair and an update go on.
    mv "$E/library.keep" "$E/lib/common.sh"
    echo junk > "$mark"
    tool_version 9.9.9; rm -f "$MARKER"
    out=$(bash "$E/get.sh" --version v9.9.9 2>&1 </dev/null); rc_is 'a damaged marker does not stop the same version' 0 "$?"
    ok_if 'the installer ran' test -s "$MARKER"
    rm -f "$MARKER"
    out=$(bash "$E/get.sh" 2>&1 </dev/null); rc_is 'nor a repair' 0 "$?"
    has 'which says so' 'Repairing the installation' "$out"
    ok_if 'the installer ran again' test -s "$MARKER"
    tool_version 1.0.0; rm -f "$MARKER"
    out=$(bash "$E/get.sh" 2>&1 </dev/null); rc_is 'nor an update' 0 "$?"
    ok_if 'the update ran' test -s "$MARKER"
    # But an older version does not answer for itself.
    sed -i "s/^DARBAN_DATA_FORMAT=.*/DARBAN_DATA_FORMAT=$((format + 1))/" "$E/lib/common.sh"
    tool_version 10.0.0; rm -f "$MARKER"
    out=$(bash "$E/get.sh" --version v9.9.9 2>&1 </dev/null); rc_is 'an older version with a damaged marker is refused' 1 "$?"
    has 'by what the installed version reads' "(data format $((format + 1)); v9.9.9 reads up to $format)" "$out"
    ok_if 'the installer did not run' test ! -e "$MARKER"

    # A release of v1.0 names no format and reads the first one only.
    rm -r "$E/fixture/lib"; pack_release
    echo 2 > "$mark"
    out=$(bash "$E/get.sh" --version v9.9.9 2>&1 </dev/null); rc_is 'a release that names no format is refused over newer data' 1 "$?"
    has 'as one that reads format 1' '(data format 2; v9.9.9 reads up to 1)' "$out"
    ok_if 'the installer did not run' test ! -e "$MARKER"
}

test_the_install_judges_the_data_as_get_sh_does() {
    # setup/install.sh asks darban_data_refusal of lib/common.sh, and get.sh, which runs alone, its own copy of the rule.
    local mark=$E/varlib/data-format format installed value own alone
    mkdir -p "$E/varlib"
    format=$(awk -F= '$1 == "DARBAN_DATA_FORMAT" {print $2; exit}' "$REPO/lib/common.sh")
    # The library of the new version, with the one installed now beside it, as on a server.
    cp "$E/lib/common.sh" "$E/new-common.sh"
    sed -e "s#^DATA_FORMAT_FILE=.*#DATA_FORMAT_FILE=$mark#" -e "s#^LIBRARY=.*#LIBRARY=$E/lib/common.sh#" -e '$d' "$REPO/setup/get.sh" > "$E/get-functions.sh"
    for installed in none 1 "$format" "$((format + 1))"; do
        rm -f "$E/lib/common.sh"
        if [[ $installed != none ]]; then printf 'DARBAN_DATA_FORMAT=%s\n' "$installed" > "$E/lib/common.sh"; fi
        for value in none 1 "$format" "0$format" "$((format + 1))" 0 '' junk; do
            rm -f "$mark"
            if [[ $value != none ]]; then printf '%s\n' "$value" > "$mark"; fi
            own=$(bash -c 'set -Eeuo pipefail; source "$E/new-common.sh"; darban_data_refusal 1.1.0') || own="failed: $own"
            alone=$(bash -c 'source "$E/get-functions.sh"; data_refusal 1.1.0 "$E/new-common.sh"') || alone="failed: $alone"
            [[ $own == "$alone" ]]; rc_is "both say the same of marker \"$value\" with format $installed installed" 0 "$?"
            case $value:$installed in
                "$((format + 1)):"*|0:"$((format + 1))"|:"$((format + 1))"|junk:"$((format + 1))") has 'refused as newer' 'cannot read the data of this server' "$own" ;;
                0:none|:none|junk:none|0:1|:1|junk:1) has 'refused as not known' 'is damaged' "$own" ;;
                *) [[ -z $own ]]; rc_is 'and it may be installed' 0 "$?" ;;
            esac
        done
    done
    echo junk > "$mark"
    bash -c 'source "$E/new-common.sh"; darban_data_format_mark'
    [[ $(cat "$mark") == "$format" ]]; rc_is 'an install writes a damaged marker again' 0 "$?"
}

test_get_sh_survives_a_partial_download() {
    local out rc
    fake_release
    : > "$STUB_LOG"
    head -n -1 "$E/get.sh" > "$E/cut.sh"
    out=$(bash "$E/cut.sh" 2>&1 </dev/null)
    ok_if 'without the last line nothing runs' test ! -e "$MARKER"
    if grep -q '^curl' "$STUB_LOG"; then result 0 'without the last line nothing is downloaded'; else result 1 'without the last line nothing is downloaded'; fi
    # A few lines into main, so the cut always lands inside a function.
    head -n "$(( $(grep -n '^main() {' "$E/get.sh" | cut -d: -f1) + 5 ))" "$E/get.sh" > "$E/cut.sh"
    out=$(bash "$E/cut.sh" 2>&1 </dev/null); rc=$?
    rc_not0 'cut inside a function is an error' "$rc"
    ok_if 'cut inside a function nothing runs' test ! -e "$MARKER"
    if grep -q '^curl' "$STUB_LOG"; then result 0 'cut inside a function nothing is downloaded'; else result 1 'cut inside a function nothing is downloaded'; fi
}

test_get_sh_knows_when_sudo_keeps_the_keys() {
    local P=$E/proc out REPO_SAVED=$REPO REPO RELEASE_TAG
    local -a given_args
    fake_proc() { # fake_proc PID PPID TTY COMM [FD0]
        mkdir -p "$P/$1/fd"
        printf '%s (%s) S %s %s %s %s 0 0\n' "$1" "$4" "$2" "$1" "$1" "$3" > "$P/$1/stat"
        printf '%s\n' "$4" > "$P/$1/comm"
        if [[ -n ${5:-} ]]; then ln -sfn "$5" "$P/$1/fd/0"; fi
    }
    eval "$(sed -n -e '/^keys_cannot_reach_setup() {/,/^}/p' -e '/^right_command() {/,/^}/p' "$REPO_SAVED/setup/get.sh")"
    # A login shell on the user's terminal (34816).
    fake_proc 200 1 34816 bash /dev/pts/0
    # "curl ... | sudo bash" with use_pty: sudo reads the pipe, and the command has a terminal of its own (34817).
    fake_proc 298 200 34816 sudo 'pipe:[11]'
    fake_proc 299 298 34817 sudo /dev/pts/1
    fake_proc 300 299 34817 bash 'pipe:[12]'
    ok_if 'the pipe into sudo with a terminal of its own is caught' keys_cannot_reach_setup "$P" 300
    # The same without use_pty: one terminal, and the keys arrive.
    fake_proc 310 298 34816 bash 'pipe:[12]'
    ok_if 'without use_pty it goes on' eval '! keys_cannot_reach_setup "$P" 310'
    # "sudo bash -c 'curl ... | bash'": sudo reads the terminal.
    fake_proc 398 200 34816 sudo /dev/pts/0
    fake_proc 399 398 34818 sudo /dev/pts/2
    fake_proc 400 399 34818 bash 'pipe:[13]'
    ok_if 'the documented form goes on' eval '! keys_cannot_reach_setup "$P" 400'
    # The documented form started from a script that itself runs under a sudo fed by a pipe: only the nearest
    # sudo counts.
    fake_proc 196 1 0 sudo 'pipe:[9]'
    fake_proc 197 196 0 bash 'pipe:[9]'
    fake_proc 201 197 34816 bash /dev/pts/0
    fake_proc 498 201 34816 sudo /dev/pts/0
    fake_proc 499 498 34819 sudo /dev/pts/3
    fake_proc 500 499 34819 bash 'pipe:[14]'
    ok_if 'only the nearest sudo counts' eval '! keys_cannot_reach_setup "$P" 500'
    # As root without sudo: "curl ... | bash".
    fake_proc 600 200 34816 bash 'pipe:[15]'
    ok_if 'no sudo: it goes on' eval '! keys_cannot_reach_setup "$P" 600'
    # sudo-rs names itself sudo too; a name with spaces and brackets does not confuse the reading.
    fake_proc 700 1 34816 'tmux: server (1)' /dev/pts/0
    fake_proc 701 700 34816 sudo 'pipe:[16]'
    fake_proc 702 701 34820 sudo /dev/pts/4
    fake_proc 703 702 34820 bash 'pipe:[17]'
    ok_if 'a parent with an odd name is read correctly' keys_cannot_reach_setup "$P" 703

    REPO=MohZeh/Darban-VPN RELEASE_TAG=v1.2.3 given_args=()
    out=$(right_command)
    has 'the message names this release and the form that works' \
        "sudo bash -c 'curl -fsSL https://github.com/MohZeh/Darban-VPN/releases/download/v1.2.3/get.sh | bash'" "$out"
    RELEASE_TAG='' given_args=(--port 1195 --open-ufw)
    out=$(right_command)
    has 'the options given are kept' \
        "sudo bash -c 'curl -fsSL https://github.com/MohZeh/Darban-VPN/releases/latest/download/get.sh | bash -s -- --port 1195 --open-ufw'" "$out"
    given_args=(--dns '1.1.1.1 8.8.8.8')
    out=$(right_command)
    has 'options that need quotes become a placeholder' '| bash -s -- OPTIONS' "$out"
}

test_get_sh_from_a_pipe() {
    local out rc
    fake_release
    printf '#!/usr/bin/env bash\necho "$*" >> "$MARKER.setup"\n' > "$E/fixture/setup/server-setup.sh"
    pack_release
    rm "$SERVER_CONF"
    out=$(cat "$E/get.sh" | setsid -w bash 2>&1); rc=$?
    rc_not0 'no terminal and no answers is an error' "$rc"
    has 'it says what to do' 'There is no terminal' "$out"
    ok_if 'no setup ran' test ! -e "$MARKER.setup"
    out=$(cat "$E/get.sh" | setsid -w bash -s -- --yes --host vpn.example.com --port 1194 2>&1); rc=$?
    rc_is 'answers need no terminal' 0 "$rc"
    grep -qx -- '--yes --host vpn.example.com --port 1194' "$MARKER.setup"; rc_is 'the answers reach the setup' 0 "$?"
    out=$(bash "$E/get.sh" --nonsense 2>&1 </dev/null); rc=$?
    rc_not0 'an unknown option is refused' "$rc"
    has 'it shows the usage' 'Usage: get.sh' "$out"
}

test_get_sh_explains_a_failed_download() {
    local out
    fake_release
    out=$(CURL_FAIL=1 bash "$E/get.sh" 2>&1 </dev/null)
    has 'no stable release' 'No stable release is published yet' "$out"
    out=$(CURL_FAIL=1 bash "$E/get.sh" --version v1.2.3 2>&1 </dev/null)
    has 'an unknown version' 'Release v1.2.3 was not found' "$out"
    out=$(CURL_FAIL=1 CURL_RC=6 bash "$E/get.sh" 2>&1 </dev/null)
    has 'no network' 'internet connection' "$out"
}

test_release_assets_know_their_version() {
    local out=$WORK/release-assets version
    version=$(cat "$REPO/VERSION")
    bash "$REPO/scripts/build-release.sh" "$out" >/dev/null 2>&1; rc_is 'the assets build' 0 "$?"
    grep -qx "RELEASE_TAG=v$version" "$out/get.sh"; rc_is 'the published script names its release' 0 "$?"
    ok_if 'the source script stays unnamed' grep -qx "RELEASE_TAG=''" "$REPO/setup/get.sh"
    bash -n "$out/get.sh"; rc_is 'the published script is valid' 0 "$?"
    if tar -tzf "$out/darban-ovpn.tar.gz" | grep -q '^tests/'; then result 0 'tests are not published'; else result 1 'tests are not published'; fi
    tar -tzf "$out/darban-ovpn.tar.gz" | grep -qx 'VERSION'; rc_is 'the archive states its version' 0 "$?"
    # Listed whole first: grep -q stops reading at its match, and tar then fails on the closed pipe.
    local listed
    listed=$(tar -tzf "$out/darban-ovpn.tar.gz")
    grep -qx 'systemd/darban-geo.timer' <<<"$listed"; rc_is 'the archive has their daily update' 0 "$?"
    grep -qx 'systemd/darban-settings-boot.service' <<<"$listed"; rc_is 'the archive has the rollback at boot of a change of settings' 0 "$?"
    local module
    for module in "$REPO"/lib/darban/*.sh "$REPO"/lib/darban/screens/*.sh; do
        module=${module#"$REPO"/}
        grep -qx "$module" <<<"$listed"; rc_is "the archive has the module $module" 0 "$?"
    done
    (cd "$out" && sha256sum --quiet -c SHA256SUMS >/dev/null); rc_is 'the checksums match' 0 "$?"
    # G2: darban-core for both architectures in the archive v1.0 downloads, and the one of each in its own.
    grep -qx 'bin/darban-core-amd64' <<<"$listed" && grep -qx 'bin/darban-core-arm64' <<<"$listed"; rc_is 'the archive for v1.0 has darban-core for both' 0 "$?"
    local arch other own
    for arch in amd64 arm64; do
        other=arm64; [[ $arch == amd64 ]] || other=amd64
        own=$(tar -tzf "$out/darban-ovpn-$arch.tar.gz")
        grep -qx "bin/darban-core-$arch" <<<"$own" && ! grep -qx "bin/darban-core-$other" <<<"$own" && grep -qx 'setup/install.sh' <<<"$own"
        rc_is "the $arch archive has its darban-core only" 0 "$?"
        grep -q "  darban-ovpn-$arch.tar.gz\$" "$out/SHA256SUMS"; rc_is "the $arch archive has a checksum" 0 "$?"
    done

    # Q12: every file carries the commit time, and a second build of the commit, from a copy whose files have
    # another time, gives the same bytes.
    local copy=$WORK/release-copy when times
    when=$(git -C "$REPO" log -1 --format=%ct HEAD)
    times=$(TZ=UTC tar --full-time -tvzf "$out/darban-ovpn.tar.gz" | awk '{print $4, $5}' | sort -u)
    rc_is 'every file carries the commit time' "$(TZ=UTC date -d "@$when" '+%Y-%m-%d %H:%M:%S')" "$times"
    mkdir -p "$copy" && git -C "$REPO" archive HEAD | tar -x -C "$copy"; rc_is 'a copy of the commit' 0 "$?"
    find "$copy" -type f -exec touch -d '2001-02-03 04:05:06' {} +
    # The suite runs on the commit's own tree: only an uncommitted change could make the two builds differ.
    if [[ -z $(git -C "$REPO" status --porcelain -- VERSION bin lib setup systemd scripts README.md README.fa.md CHANGELOG.md LICENSE go.mod cmd internal api) ]]; then
        SOURCE_DATE_EPOCH=$when bash "$copy/scripts/build-release.sh" "$WORK/release-again" >/dev/null 2>&1
        rc_is 'the second build' 0 "$?"
        rc_is 'two builds of one commit, one checksum' "$(sha256sum <"$out/SHA256SUMS")" "$(sha256sum <"$WORK/release-again/SHA256SUMS")"
    fi
    # Without git or SOURCE_DATE_EPOCH, there is no time to give the files, and nothing is built.
    out=$(env -u SOURCE_DATE_EPOCH bash "$copy/scripts/build-release.sh" "$WORK/release-nogit" 2>&1); rc_not0 'no commit time, no build' "$?"
    has 'it says what is missing' 'No commit time' "$out"
}

test_an_update_places_the_modules_before_the_manager() {
    # G1a: bin/darban sources its modules, so an install or a way back that stops half way must never leave a
    # manager whose modules are not there yet: the modules go first, the manager last.
    local modules manager
    modules=$(grep -n '^for module in lib/darban/\*\.sh lib/darban/screens/\*\.sh; do$' "$REPO/setup/install.sh" | cut -d: -f1)
    manager=$(grep -n '^darban_place_file 700 bin/darban /usr/local/sbin/darban entry "$GEN"$' "$REPO/setup/install.sh" | cut -d: -f1)
    [[ -n $modules && -n $manager ]] && (( modules < manager )); rc_is 'install.sh places the modules before the manager' 0 "$?"
    grep -qF -- 'darban_place_tree "$newest/lib" "$DARBAN_LIB" darban-core && darban_core_place "$core_new" "$DARBAN_CORE" && darban_place_tree "$newest/sbin" "$SBIN_DIR"' "$REPO/lib/darban/tool.sh"
    rc_is 'the previous version gets its library before its manager' 0 "$?"
}

test_each_run_loads_one_install() {
    # N4 (#164): install.sh puts each file in place by one rename, and stamps bin/darban and every file it sources with
    # the generation of the install. A run that met files of two installs runs nothing of them, waits, and starts
    # again; once the files are whole, it runs.
    local dir=$WORK/one-install out rc count module version file
    rm -rf "$dir"; mkdir -p "$dir/lib/modules/screens"
    count=$(grep -c '^source /usr/local/lib/darban/' "$REPO/bin/darban")
    printf 'x=1\n' >"$dir/plain.sh"; printf 'x=1' >"$dir/no-newline.sh"
    # As install.sh places them, without the chown to root this runner cannot do.
    place_one() { bash -c 'set -Eeuo pipefail; source "$1/lib/common.sh"; chown() { :; }; shift; darban_place_file "$@"' _ "$REPO" "$@"; }
    place_one 600 "$REPO/lib/common.sh" "$dir/lib/common.sh" sourced G1
    place_one 600 "$REPO/lib/ui.sh" "$dir/lib/ui.sh" sourced G1
    for module in "$REPO"/lib/darban/*.sh "$REPO"/lib/darban/screens/*.sh; do
        place_one 600 "$module" "$dir/lib/modules/${module#"$REPO"/lib/darban/}" sourced G1
    done
    place_one 700 "$REPO/bin/darban" "$dir/darban" entry G1
    place_one 755 "$REPO/bin/darban-ovpn-event" "$dir/event"
    place_one 600 "$dir/plain.sh" "$dir/plain-g1.sh" sourced G1
    place_one 600 "$dir/plain.sh" "$dir/plain-g0.sh" sourced G0
    place_one 600 "$dir/no-newline.sh" "$dir/no-newline-g1.sh" sourced G1
    cmp -s "$REPO/bin/darban-ovpn-event" "$dir/event"; rc_is 'a file nothing sources is placed as it is' 0 "$?"
    rc_is 'with the mode given' 755 "$(stat -c %a "$dir/event")"
    ok_if 'no temp file is left beside it' test -z "$(find "$dir" -maxdepth 1 -name '.*')"
    cmp -s "$REPO/lib/ui.sh" <(sed '$d' "$dir/lib/ui.sh"); rc_is 'a sourced file is placed whole, with one line more' 0 "$?"
    rc_is 'a file without a last newline gets its mark on a line of its own' 2 "$(wc -l <"$dir/no-newline-g1.sh")"
    grep -qx "DARBAN_GEN='G1:$count'" "$dir/darban"; rc_is 'the manager gets the generation and how many files it sources' 0 "$?"
    cmp -s <(grep -vx "DARBAN_GEN='G1:$count'" "$dir/darban") <(grep -vx "DARBAN_GEN=''" "$REPO/bin/darban"); rc_is 'and nothing else of it changes' 0 "$?"
    out=$(bash -c 'set -Eeuo pipefail; DARBAN_GEN=G1:3; DARBAN_GEN_SEEN=0; source "$1/plain-g1.sh"; source "$1/no-newline-g1.sh"; source "$1/plain-g0.sh"; source "$1/plain.sh"; echo "seen $DARBAN_GEN_SEEN"' _ "$dir" 2>&1)
    rc_is 'a file counts only for a manager of its own generation' 'seen 2' "$out"
    bash -c 'set -Eeuo pipefail; source "$1/plain-g1.sh"; [[ -z ${DARBAN_GEN_SEEN+set} ]]' _ "$dir"; rc_is 'and outside a manager its mark does nothing' 0 "$?"
    # The manager, sourcing these files instead of the installed ones, and starting itself again from here.
    sed -i -e "s#^source /usr/local/lib/darban/#source $dir/lib/#" -e "s#exec /usr/local/sbin/darban #exec $dir/darban #" "$dir/darban"
    version=$(sed -n 's/^DARBAN_VERSION=//p' "$REPO/bin/darban")
    out=$(env -u DARBAN_GEN_WAIT bash "$dir/darban" version 2>&1); rc=$?
    rc_is 'files of one install run' 0 "$rc"
    rc_is 'and say their version' "$version" "$out"
    # A file of another install, one of an install from before generations, and one of another install that fails
    # while it is sourced: the run gives up only after its last wait, and runs nothing.
    printf 'x=$NOT_SET_IN_THIS_INSTALL\n' >"$dir/fails.sh"
    for kind in other unstamped failing; do
        case $kind in
            other) place_one 600 "$REPO/lib/darban/screens/maintenance.sh" "$dir/lib/modules/screens/maintenance.sh" sourced G0 ;;
            unstamped) place_one 600 "$REPO/lib/darban/screens/maintenance.sh" "$dir/lib/modules/screens/maintenance.sh" ;;
            failing) place_one 600 "$dir/fails.sh" "$dir/lib/modules/screens/main.sh" sourced G0 ;;
        esac
        out=$(DARBAN_GEN_WAIT=119 bash "$dir/darban" version 2>&1); rc=$?
        rc_not0 "$kind: the run gives up after its last wait" "$rc"
        has "$kind: it says why" 'The files of Darban VPN come from two installs' "$out"
        lacks "$kind: and ran nothing of them" "$version" "$out"
    done
    place_one 600 "$REPO/lib/darban/screens/main.sh" "$dir/lib/modules/screens/main.sh" sourced G1
    # A run that meets a mix waits, and runs once the update has put the last file in place.
    bash "$dir/darban" version >"$dir/run.out" 2>&1 &
    sleep 1.5
    place_one 600 "$REPO/lib/darban/screens/maintenance.sh" "$dir/lib/modules/screens/maintenance.sh" sourced G1
    wait "$!"; rc=$?
    out=$(cat "$dir/run.out")
    rc_is 'a run that waited then runs' 0 "$rc"
    has 'it said it waits for the update' 'Darban VPN is being updated; this command starts again in a moment.' "$out"
    has 'and ran the version that is whole' "$version" "$out"
    # darban-crl-maintain the same: it sources lib/common.sh only.
    place_one 700 "$REPO/bin/darban-crl-maintain" "$dir/crl" entry G1
    grep -qx "DARBAN_GEN='G1:1'" "$dir/crl"; rc_is 'darban-crl-maintain gets the generation, for its one file' 0 "$?"
    # Each checks right after the last file it sources, before anything else runs.
    for file in bin/darban bin/darban-crl-maintain; do
        rc_is "$file checks right after its last source" 'trap - EXIT|one_generation' \
            "$(awk 'NR == FNR { if (/^source \/usr\/local\/lib\/darban\//) last = FNR; next }
                FNR > last && NF && !/^#/ {printf "%s%s", sep, $0; sep="|"; if (++n == 2) exit}' "$REPO/$file" "$REPO/$file")"
        rc_is "$file is checked when a source fails too" 'trap one_generation EXIT' "$(grep -B 1 -m 1 '^source /usr/local/lib/darban/' "$REPO/$file" | head -n 1)"
    done
}

test_server_setup_continues_after_a_failure() {
    local out rc record
    prepare_blank_server
    record=$E/cfg/.server-setup-started
    out=$(printf '\n\n3\n' | bash "$E/setup/server-setup.sh" 2>&1)
    lacks 'a cancelled setup offers nothing to undo' 'To undo everything' "$out"
    ok_if 'a cancelled setup changes nothing' test ! -e "$record"

    out=$(FAIL_RESTART=1 setup_run --port 21194 --yes); rc=$?
    rc_not0 'a failed start is reported' "$rc"
    has 'it says how to try again' 'run the same command' "$out"
    has 'it says how to undo it' "$SETUP_ROOT/lib/remove-server.sh --yes" "$out"
    ok_if 'the way back is already installed' test -s "$SETUP_ROOT/lib/remove-server.sh"
    ok_if 'with what removes the user of OpenVPN' test -s "$SETUP_ROOT/lib/common.sh"
    if grep -qx setup_complete "$record"; then result 0 'it is not recorded as finished'; else result 1 'it is not recorded as finished'; fi

    out=$(setup_run --yes); rc=$?
    rc_is 'running it again finishes' 0 "$rc"
    has 'it says it continues' 'continues from where it stopped' "$out"
    grep -q '^port 21194$' "$E/server/server.conf"; rc_is 'the earlier port stays' 0 "$?"
    [[ $(grep -c '^darban-openvpn:' "$E/passwd") == 1 ]]; rc_is 'the user of OpenVPN is made once' 0 "$?"
    grep -qx setup_complete "$record"; rc_is 'now it is recorded as finished' 0 "$?"

    out=$(setup_run --port 21194 --yes); rc=$?
    rc_not0 'a finished server is refused' "$rc"
    has 'it says why' 'already exists' "$out"
}

test_server_setup_failure_can_be_undone() {
    local out rc
    prepare_blank_server
    FAIL_RESTART=1 setup_run --port 21194 --yes >/dev/null
    install_removal_scripts
    out=$(bash "$E/lib/remove-server.sh" --yes 2>&1 </dev/null); rc=$?
    rc_is 'the undo finishes' 0 "$rc"
    ok_if 'the configuration is gone' test ! -e "$E/server/server.conf"
    ok_if 'the record is gone' test ! -e "$E/cfg"
    ok_if 'the CA is gone' test ! -e "$PKI"
}

test_server_setup_survives_a_lost_connection() {
    local pid rc attempt
    prepare_blank_server
    sed -i '1a if [[ " $* " == *" -y -q "* ]]; then sleep 2; fi' "$E/bin/apt-get"
    bash "$E/setup/server-setup.sh" --port 21194 --yes >/dev/null 2>&1 </dev/null &
    pid=$!
    for attempt in $(seq 1 100); do
        if grep -q -- ' -y -q ' "$STUB_LOG" 2>/dev/null; then break; fi
        sleep 0.1
    done
    kill -HUP "$pid" 2>/dev/null
    wait "$pid"; rc=$?
    rc_is 'a hangup does not stop the setup' 0 "$rc"
    grep -qx setup_complete "$E/cfg/.server-setup-started"; rc_is 'the setup finished' 0 "$?"
}

test_server_setup_installs_a_kernel_only_when_needed() {
    local out rc
    prepare_blank_server
    : > "$STUB_LOG"
    out=$(FAKE_OVPN=1 setup_run --port 21194 --yes); rc=$?
    rc_is 'setup finishes' 0 "$rc"
    has 'it says why no kernel is installed' 'already has the ovpn module' "$out"
    if grep -q 'linux-image' "$STUB_LOG"; then result 0 'no kernel is planned or installed'; else result 1 'no kernel is planned or installed'; fi
    if grep -q '^kernel ' "$E/cfg/.server-setup-started"; then result 0 'no kernel is recorded'; else result 1 'no kernel is recorded'; fi
    lacks 'no reboot is asked for' 'Reboot' "$(FAKE_OVPN=1 mgr welcome)"

    prepare_blank_server_again
    out=$(FAKE_OVPN=1 setup_run --port 21194 --install-kernel --yes); rc=$?
    rc_is 'asking for the kernel works' 0 "$rc"
    grep -q 'nftables linux-image-virtual-hwe-24.04' "$STUB_LOG"; rc_is 'the kernel is installed when asked' 0 "$?"
}
prepare_blank_server_again() {
    rm -rf "$PKI" "$E/cfg" "$E/server/server.conf"
    mkdir -p "$E/cfg"
    : > "$STUB_LOG"
}

test_broken_server_can_still_be_diagnosed_and_removed() {
    local out rc
    fake_release
    cp "$E/get.sh" "$E/lib/get.sh"
    mv "$PKI/ca.crt" "$E/ca.keep"

    out=$(mgr status); rc=$?
    rc_is 'diagnostics report the problem by status' 1 "$rc"
    has 'diagnostics name the problem' 'CA or OpenVPN server configuration is missing' "$out"
    has 'diagnostics go on to the rest' 'Listening on UDP' "$out"
    out=$(mgr list); rc=$?
    rc_is 'a command that needs the CA refuses' 1 "$rc"
    has 'it says where to look' 'sudo darban status' "$out"
    out=$(menu '0\n')
    has 'the menu says what is wrong' 'cannot be managed right now' "$out"
    has 'the menu offers removal' 'Remove everything' "$out"
    lacks 'the menu hides what cannot work' 'Create client' "$out"
    out=$(menu '1\n\n0\n')
    has 'the menu offers diagnostics' 'Listening on UDP' "$out"
    release_list 9.9.9
    out=$(bash "$E/manager.sh" update 2>&1 <<<'9.9.9')
    has 'an update still works' 'Updated to v9.9.9' "$out"
    has 'removing the tool is still offered' 'This removes the tool' "$(mgr uninstall)"
    has 'removing everything still answers' 'was not set up by this tool' "$(mgr remove-all)"
    mv "$E/ca.keep" "$PKI/ca.crt"

    openssl pkey -in "$PKI/private/ca.key" -aes256 -passout pass:x -out "$E/ca.enc" 2>/dev/null
    cp "$PKI/private/ca.key" "$E/ca.plain"; cp "$E/ca.enc" "$PKI/private/ca.key"
    out=$(mgr status); rc=$?
    rc_is 'a password-protected CA is reported by status' 1 "$rc"
    has 'it is named' 'CA key is encrypted' "$out"
    cp "$E/ca.plain" "$PKI/private/ca.key"

    mv "$SERVER_CONF" "$E/conf.keep"
    out=$(mgr status); rc=$?
    rc_is 'a missing server.conf is reported by status' 1 "$rc"
    lacks 'without raw errors' 'No such file' "$out"
    mv "$E/conf.keep" "$SERVER_CONF"
    mgr status >/dev/null; rc_is 'a repaired server is healthy again' 0 "$?"
}

test_status_exit_code_follows_the_checklist() {
    local out rc
    out=$(mgr status); rc=$?
    rc_is 'healthy means 0' 0 "$rc"
    if (( rc != 0 )); then printf '%s\n' "$out" | grep -F '✗' | cut -c1-150 | sed 's/^/    | /'; fi
    rm "$CRL"
    out=$(mgr status); rc=$?
    rc_is 'a problem means 1' 1 "$rc"
    has 'and the checklist shows it' "The CRL file $CRL is missing" "$out"
}

test_management_is_only_reported_when_it_works() {
    local out
    sed -i '/^management /d' "$SERVER_CONF"
    printf 'management /run/test.sock unix\n' >> "$SERVER_CONF"
    has 'a local socket line is available' 'single-client disconnect available' "$(mgr status)"
    sed -i '/^management /d' "$SERVER_CONF"
    printf 'management 127.0.0.1 7505\n' >> "$SERVER_CONF"
    has 'TCP on localhost is available' 'single-client disconnect available' "$(mgr status)"
    sed -i '/^management /d' "$SERVER_CONF"
    printf 'management 192.0.2.5 7505\n' >> "$SERVER_CONF"
    has 'TCP on another address is not' 'Management interface: not configured' "$(mgr status)"
    sed -i '/^management /d' "$SERVER_CONF"
    printf 'management /run/a.sock unix\nmanagement /run/b.sock unix\n' >> "$SERVER_CONF"
    has 'two management lines are not' 'Management interface: not configured' "$(mgr status)"
}

test_disconnect_advice_is_not_an_open_port() {
    local out
    sed -i '/^management /d' "$SERVER_CONF"
    out=$(printf '4\nalice\nalice\n1\n\n0\n' | bash "$E/manager.sh" 2>&1)
    has 'it advises a local socket' 'darban.sock unix' "$out"
    lacks 'it does not advise a TCP port' '7505' "$out"
}

test_lock_is_held_only_for_changes() {
    local out
    # The first menu makes the users follow the CA, under the lock. While the CA stays as it is, a later one takes none.
    menu '0\n' >/dev/null
    : > "$STUB_LOG"
    out=$(printf '4\nalice\n1\n\n0\n' | bash "$E/manager.sh" 2>&1)
    has 'the revoke was cancelled' 'Cancelled' "$out"
    if grep -q '^flock' "$STUB_LOG"; then result 0 'no lock while waiting for an answer'; else result 1 'no lock while waiting for an answer'; fi
    : > "$STUB_LOG"
    out=$(printf '1\n\n\n0\n' | bash "$E/manager.sh" 2>&1)
    if grep -q '^flock' "$STUB_LOG"; then result 0 'a cancelled create takes no lock'; else result 1 'a cancelled create takes no lock'; fi
    : > "$STUB_LOG"
    out=$(printf '4\nalice\nalice\n1\n\n0\n' | bash "$E/manager.sh" 2>&1)
    has 'a confirmed revoke finishes' 'alice is revoked' "$out"
    grep -q '^flock -n' "$STUB_LOG"; rc_is 'the change takes the lock' 0 "$?"
    grep -q '^flock -u' "$STUB_LOG"; rc_is 'and gives it back before asking about the session' 0 "$?"
}

test_changes_made_during_a_question_are_noticed() {
    local out
    # The menu is opened once before each: the users then follow the CA, so the first lock is the one after the question.
    menu '0\n' >/dev/null
    out=$(printf '4\nalice\nalice\n\n0\n' | FLOCK_HOOK='easyrsa revoke alice' bash "$E/manager.sh" 2>&1)
    has 'a client revoked meanwhile is not revoked again' 'changed while this question was open' "$out"
    menu '0\n' >/dev/null
    out=$(printf '1\nbob\n\n0\n' | FLOCK_HOOK='easyrsa build-client-full bob nopass' bash "$E/manager.sh" 2>&1)
    has 'a name taken meanwhile is refused' 'created by another session' "$out"
}

test_a_number_is_never_mistaken_for_a_name() {
    local out
    out=$(printf '1\n123\n\n\n0\n' | bash "$E/manager.sh" 2>&1)
    has 'a name of digits only is refused' 'only digits' "$out"
    ok_if 'no such client was made' test ! -e "$PKI/issued/123.crt"
    easyrsa build-client-full 2 nopass >/dev/null 2>&1
    out=$(printf '4\n2\n1\n\n0\n' | bash "$E/manager.sh" 2>&1)
    has 'the exact name wins over the list number' 'Revoke 2 permanently' "$out"
    out=$(printf '4\n1\n1\n\n0\n' | bash "$E/manager.sh" 2>&1)
    has 'other numbers still pick from the list' 'Revoke 2 permanently' "$out"
}

test_address_setting_accepts_a_real_address_only() {
    local out
    out=$(printf '7\n1\n300.1.1.1\n\n\n0\n0\n' | bash "$E/manager.sh" 2>&1)
    has 'an impossible IP is refused' 'Enter a hostname' "$out"
    out=$(printf '7\n1\n203.0.113.9\n2\n\n0\n0\n' | bash "$E/manager.sh" 2>&1)
    grep -qx '203.0.113.9' "$E/cfg/domain"; rc_is 'a real IP is saved' 0 "$?"
}

test_remove_everything_keeps_files_it_did_not_create() {
    local out rc
    built_server
    printf 'someone else\n' > "$E/server/other.conf"
    out=$(bash "$E/lib/remove-server.sh" --yes 2>&1 </dev/null); rc=$?
    rc_is 'the removal finishes' 0 "$rc"
    ok_if 'the other file stays' test -s "$E/server/other.conf"
    ok_if 'its own configuration is gone' test ! -e "$E/server/server.conf"
    has 'it says what stayed' 'this setup did not create them' "$out"
}

test_setup_needs_only_enter() {
    local out rc port
    prepare_blank_server
    out=$(printf '\n\n\n' | bash "$E/setup/server-setup.sh" 2>&1); rc=$?
    rc_is 'Enter at every question installs' 0 "$rc"
    has 'each question says what Enter does' 'Press Enter to use 203.0.113.50' "$out"
    has 'and how to answer otherwise' 'Or type another IP or hostname, then press Enter' "$out"
    has 'the port question too' 'A free port was picked at random' "$out"
    grep -qx '203.0.113.50' "$E/cfg/domain"; rc_is 'the detected address is used' 0 "$?"
    port=$(awk '$1=="port" {print $2}' "$E/server/server.conf")
    [[ $port =~ ^[0-9]+$ ]] && (( port >= 1024 && port <= 1999 && port != 1194 )); rc_is 'a random port from 1024 to 1999 is used, not 1194' 0 "$?"
    grep -qx setup_complete "$E/cfg/.server-setup-started"; rc_is 'the setup finished' 0 "$?"
}

test_setup_screen_is_quiet() {
    local out rc
    prepare_blank_server
    sed -i '1a echo NOISE-FROM-APT' "$E/bin/apt-get"
    out=$(printf '\n\n\n' | bash "$E/setup/server-setup.sh" 2>&1); rc=$?
    rc_is 'setup finishes' 0 "$rc"
    has 'the steps are numbered' '[5/6] Starting OpenVPN' "$out"
    has 'and certbot has a step of its own, the last' '[6/6] Installing certbot for trusted links' "$out"
    lacks 'apt output stays off the screen' 'NOISE-FROM-APT' "$out"
    lacks 'the plan stays off the screen' 'adds the OpenVPN project' "$out"
    grep -q NOISE-FROM-APT "$E/setup.log"; rc_is 'apt output is in the log' 0 "$?"
    # The log says how long each slow part took, so a slow install shows where the time went.
    grep -q '^== apt update: started at [0-9:]* UTC$' "$E/setup.log"; rc_is 'the log says when apt update started' 0 "$?"
    grep -Eq '^== apt update: [0-9]+ s, exit 0$' "$E/setup.log"; rc_is 'and how long it took' 0 "$?"
    grep -Eq '^== apt install: [0-9]+ s, exit 0$' "$E/setup.log"; rc_is 'the package install is timed too' 0 "$?"
    lacks 'the times stay off the screen' '== apt' "$out"
    # The update before the question is timed too, and written once the log exists.
    grep -Eq '^== apt update while checking this server: [0-9]+ s, exit 0$' "$E/setup.log"; rc_is 'the check before the question is timed' 0 "$?"

    prepare_blank_server_again
    sed -i '1a echo LAST-WORDS-OF-APT' "$E/bin/systemctl"
    out=$(FAIL_RESTART=1 setup_run --port 21194 --yes); rc=$?
    rc_not0 'a failure is reported' "$rc"
    has 'it shows the end of the log' 'LAST-WORDS-OF-APT' "$out"
    has 'and what failed' 'OpenVPN did not start' "$out"
    has 'and names the log' 'setup.log' "$out"

    prepare_blank_server_again
    out=$(printf '\n\n2\n3\n' | bash "$E/setup/server-setup.sh" 2>&1)
    has 'details are one choice away' 'adds the OpenVPN project' "$out"
    has 'cancel changes nothing' 'nothing was changed' "$out"
}

test_setup_finds_the_address_behind_nat() {
    local out
    prepare_blank_server
    out=$(printf '\n\n3\n' | FAKE_LOCAL_IP=10.0.0.4 FAKE_PUBLIC_IP=198.51.100.7 bash "$E/setup/server-setup.sh" 2>&1)
    has 'the public address is the default' 'Press Enter to use 198.51.100.7' "$out"
    lacks 'without a warning about a private address' 'private address' "$out"
    out=$(printf '\n203.0.113.9\n\n3\n' | FAKE_LOCAL_IP=10.0.0.4 bash "$E/setup/server-setup.sh" 2>&1)
    has 'without an answer it says so' 'could not be detected' "$out"
    has 'and gives an example' 'Example: 203.0.113.10 or vpn.example.com' "$out"
    has 'Enter alone asks again' 'Enter a hostname such as' "$out"
    out=$(printf '\n\n3\n' | FAKE_LOCAL_IP=10.0.0.4 FAKE_PUBLIC_IP=10.9.9.9 bash "$E/setup/server-setup.sh" 2>&1)
    has 'a private answer is not trusted' 'could not be detected' "$out"
    out=$(FAKE_LOCAL_IP=10.0.0.4 FAKE_PUBLIC_IP=198.51.100.7 setup_run --port 21194 --yes)
    grep -qx '198.51.100.7' "$E/cfg/domain"; rc_is 'the unattended setup uses it too' 0 "$?"
}

test_setup_suggests_a_free_port() {
    local out
    prepare_blank_server
    printf '#!/usr/bin/env bash\nlast=${*: -1}; want=${last##*:}; for p in ${BUSY_PORTS:-}; do if [[ $p == "$want" ]]; then echo "UNCONN 0 0 0.0.0.0:$want 0.0.0.0:*"; fi; done\n' > "$E/bin/ss"
    # shuf gives the ports of $E/shuf-seq one by one, so the random choice can be tested.
    printf '#!/usr/bin/env bash\nIFS= read -r p < "%s" || exit 1; sed -i 1d "%s"; echo "$p"\n' "$E/shuf-seq" "$E/shuf-seq" > "$E/bin/shuf"
    chmod +x "$E/bin/ss" "$E/bin/shuf"
    export BUSY_PORTS='1500 1700'
    printf '1194\n1500\n1600\n' > "$E/shuf-seq"
    out=$(printf '\n1700\n70000\n\n3\n' | bash "$E/setup/server-setup.sh" 2>&1)
    has 'the suggestion says why it is not 1194' 'A free port was picked at random' "$out"
    has 'Enter takes a free random port, never 1194' 'Press Enter to use 1600' "$out"
    has 'a busy answer gets a suggestion' 'Port 1700 is already in use. Suggested: 1600' "$out"
    has 'an impossible answer gets one too' 'Enter a number from 1024 to 65535. Suggested: 1600' "$out"
    has 'the summary shows the choice' '1600/UDP' "$out"
    printf '1500\n1601\n' > "$E/shuf-seq"
    out=$(setup_run --yes)
    grep -q '^port 1601$' "$E/server/server.conf"; rc_is 'the unattended setup takes a free random port' 0 "$?"
    prepare_blank_server_again
    : > "$E/shuf-seq"
    export BUSY_PORTS='1024'
    out=$(setup_run --yes)
    grep -q '^port 1025$' "$E/server/server.conf"; rc_is 'without shuf, the first free port of the range' 0 "$?"
    unset BUSY_PORTS
    rm -f "$E/bin/shuf"
}

test_setup_firewall_question() {
    local out port
    prepare_blank_server
    out=$(printf '\n\n3\n' | bash "$E/setup/server-setup.sh" 2>&1)
    lacks 'no ufw: no question' 'ufw is active' "$out"
    printf '#!/usr/bin/env bash\necho "ufw $*" >> "$STUB_LOG"\nif [[ ${1:-} == status ]]; then echo "Status: inactive"; fi\n' > "$E/bin/ufw"; chmod +x "$E/bin/ufw"
    out=$(printf '\n\n3\n' | bash "$E/setup/server-setup.sh" 2>&1)
    lacks 'ufw off: no question' 'ufw is active' "$out"
    printf '#!/usr/bin/env bash\necho "ufw $*" >> "$STUB_LOG"\nif [[ ${1:-} == status ]]; then echo "Status: active"; fi\n' > "$E/bin/ufw"
    : > "$STUB_LOG"
    out=$(printf '\n\n\n\n' | bash "$E/setup/server-setup.sh" 2>&1)
    has 'ufw on: it explains' 'ufw is active here' "$out"
    port=$(awk '$1=="port" {print $2}' "$E/server/server.conf")
    grep -q "ufw allow $port/udp" "$STUB_LOG"; rc_is 'Enter adds the rule for the chosen port' 0 "$?"
    grep -q 'ufw route allow in on tun0 out on eth0' "$STUB_LOG"; rc_is 'Enter adds the forwarding rule' 0 "$?"
}

test_diagnostics_see_ufw_turned_on_later() {
    local out
    local port
    port=$(awk '$1=="port" {print $2}' "$SERVER_CONF")
    printf '#!/usr/bin/env bash\necho "Status: active"\n' > "$E/bin/ufw"; chmod +x "$E/bin/ufw"
    out=$(mgr status)
    has 'a missing port rule is reported' "sudo ufw allow $port/udp" "$out"
    printf '#!/usr/bin/env bash\necho "Status: active"\necho "%s/udp ALLOW Anywhere"\n' "$port" > "$E/bin/ufw"
    out=$(mgr status)
    has 'a missing forwarding rule is reported' 'sudo ufw route allow in on tun0' "$out"
    printf '#!/usr/bin/env bash\necho "Status: active"\necho "%s/udp ALLOW Anywhere"\necho "Anywhere on eth0 ALLOW FWD Anywhere on tun0"\n' "$port" > "$E/bin/ufw"
    has 'both rules are fine' 'ufw allows the VPN' "$(mgr status)"
    printf '#!/usr/bin/env bash\necho "Status: active"\necho "%s/udp DENY Anywhere"\necho "Anywhere on eth0 ALLOW FWD Anywhere on tun0"\n' "$port" > "$E/bin/ufw"
    has 'a DENY rule for the port is not an ALLOW' "sudo ufw allow $port/udp" "$(mgr status)"
    printf '#!/usr/bin/env bash\necho "Status: active"\necho "%s/udp ALLOW Anywhere"\necho "Anywhere DENY IN Anywhere on tun0"\n' "$port" > "$E/bin/ufw"
    has 'tun0 in another rule is not the forwarding rule' 'sudo ufw route allow in on tun0' "$(mgr status)"
    printf '#!/usr/bin/env bash\necho "Status: inactive"\n' > "$E/bin/ufw"
    lacks 'ufw off is not mentioned' 'ufw' "$(mgr status)"
}

test_diagnostics_check_the_live_network_rules() {
    # A stand-in for nft that answers from files: what the kernel runs, not what nat.nft says.
    local out
    printf 'server 10.8.0.0 255.255.255.0\n' >> "$SERVER_CONF"
    cat > "$E/bin/nft" <<'STUB'
#!/usr/bin/env bash
case "$*" in
    'list table ip darban') [[ -e $E/live-post ]] ;;
    'list chain ip darban postrouting') cat "$E/live-post" 2>/dev/null ;;
    'list chain ip darban forward') cat "$E/live-forward" 2>/dev/null ;;
    'list chain ip darban input') cat "$E/live-input" 2>/dev/null ;;
    'list chain ip darban output') cat "$E/live-output" 2>/dev/null ;;
    *) exit 0 ;;
esac
STUB
    chmod +x "$E/bin/nft"
    source "$REPO/lib/common.sh"
    darban_nat_rules 10.8.0.0 eth0 > "$E/cfg/nat.nft"
    printf '\t\tip saddr 10.8.0.0/24 tcp flags syn tcp option maxseg size > 1330 tcp option maxseg size set 1330\n' > "$E/live-input"
    printf '\t\tip daddr 10.8.0.0/24 tcp flags syn tcp option maxseg size > 1330 tcp option maxseg size set 1330\n' > "$E/live-output"
    printf '\t\tip saddr 10.8.0.0/24 oifname "eth0" masquerade\n' > "$E/live-post"
    printf '\t\tip saddr 10.8.0.0/24 ip daddr 10.8.0.0/24 drop\n\t\tip saddr 10.8.0.0/24 ip daddr 169.254.0.0/16 drop\n\t\tip saddr 10.8.0.0/24 tcp flags syn tcp option maxseg size > 1330 tcp option maxseg size set 1330\n\t\tip daddr 10.8.0.0/24 tcp flags syn tcp option maxseg size > 1330 tcp option maxseg size set 1330\n' > "$E/live-forward"
    # The interfaces this server has, and the one of its default route.
    cat > "$E/bin/ip" <<'STUB'
#!/usr/bin/env bash
case "$*" in
    '-4 route show default') echo "default via 192.0.2.1 dev ${FAKE_ROUTE_IFACE:-eth0} proto dhcp" ;;
    'link show dev '*) [[ " ${FAKE_IFACES:-eth0} " == *" $4 "* ]] ;;
esac
STUB
    chmod +x "$E/bin/ip"
    out=$(mgr status)
    has 'both live rules pass' 'VPN clients are kept apart' "$out"
    has 'the TCP size rule passes' 'TCP MSS for VPN traffic is limited to 1330 in both directions' "$out"
    # client-to-client: OpenVPN passes traffic between clients itself, past these rules, though they are there.
    printf 'client-to-client\n' >> "$SERVER_CONF"
    out=$(mgr status)
    has 'client-to-client in server.conf is reported' 'server.conf has client-to-client' "$out"
    lacks 'and the rules alone do not pass' 'VPN clients are kept apart' "$out"
    sed -i '/^client-to-client$/d' "$SERVER_CONF"
    has 'without it, they pass again' 'VPN clients are kept apart' "$(mgr status)"
    : > "$E/live-input"
    has 'a missing rule for connections to the server itself is reported' 'The TCP MSS rule for VPN traffic is missing or different' "$(mgr status)"
    printf '\t\tip saddr 10.8.0.0/24 tcp flags syn tcp option maxseg size > 1330 tcp option maxseg size set 1330\n' > "$E/live-input"
    sed -i '/maxseg/d' "$E/live-forward"
    out=$(mgr status)
    has 'a missing TCP size rule is reported, with the installer as the fix' 'The TCP MSS rule for VPN traffic is missing or different' "$out"
    has 'and the installer is named' '--version v' "$out"
    lacks 'and it is not called fine' 'TCP MSS for VPN traffic is limited to 1330 in both directions' "$out"
    has 'the live NAT passes' 'NAT for the VPN network 10.8.0.0/24 present' "$out"
    # Diagnostics compare with the MSS set in Settings > Advanced, not with the default.
    printf '\t\tip saddr 10.8.0.0/24 ip daddr 10.8.0.0/24 drop\n\t\tip saddr 10.8.0.0/24 ip daddr 169.254.0.0/16 drop\n\t\tip saddr 10.8.0.0/24 tcp flags syn tcp option maxseg size > 1330 tcp option maxseg size set 1330\n\t\tip daddr 10.8.0.0/24 tcp flags syn tcp option maxseg size > 1330 tcp option maxseg size set 1330\n' > "$E/live-forward"
    has 'the default MSS passes again' 'TCP MSS for VPN traffic is limited to 1330 in both directions' "$(mgr status)"
    printf 'TCP_MSS=1400\n' >> "$E/cfg/config"
    out=$(mgr status)
    has 'rules with another MSS than the one set are reported' 'missing or different from the configured 1400' "$out"
    lacks 'and the default is not called fine' 'TCP MSS for VPN traffic is limited to 1330' "$out"
    sed -i 's/1330/1400/g' "$E/live-input" "$E/live-output" "$E/live-forward"
    has 'Diagnostics report the MSS set' 'TCP MSS for VPN traffic is limited to 1400 in both directions' "$(mgr status)"
    sed -i '/^TCP_MSS=/d' "$E/cfg/config"
    sed -i 's/1400/1330/g' "$E/live-input" "$E/live-output" "$E/live-forward"
    printf '		ip saddr 10.8.0.0/24 oifname "eth0" accept
' > "$E/live-post"
    has 'a rule without masquerade does not pass' 'NAT does not match the VPN network 10.8.0.0/24' "$(mgr status)"
    printf '		ip saddr 10.8.0.0/24 oifname "eth0" masquerade
' > "$E/live-post"
    out=$(FAKE_IFACES=ens3 FAKE_ROUTE_IFACE=ens3 mgr status)
    has 'an interface that is gone is reported' 'out through eth0, which this server no longer has' "$out"
    lacks 'and NAT is not called present' 'NAT for the VPN network 10.8.0.0/24 present' "$out"
    has 'the installer is the fix' '--version v' "$out"
    out=$(FAKE_IFACES='eth0 ens3' FAKE_ROUTE_IFACE=ens3 mgr status)
    has 'another default route is a warning' 'but the default route uses ens3' "$out"
    has 'with the exact change' 's/oifname "eth0"/oifname "ens3"/' "$out"
    : > "$E/live-forward"
    out=$(mgr status)
    lacks 'an empty chain does not pass' 'VPN clients are kept apart' "$out"
    has 'an empty chain is reported, with the reload that fixes it' 'sudo systemctl restart darban-nat.service' "$out"
    printf '\t\tip saddr 10.8.0.0/24 ip daddr 10.8.0.0/24 drop\n' > "$E/live-forward"
    lacks 'one missing rule does not pass' 'VPN clients are kept apart' "$(mgr status)"
    printf '\t\tip saddr 10.9.0.0/24 ip daddr 10.9.0.0/24 drop\n\t\tip saddr 10.9.0.0/24 ip daddr 169.254.0.0/16 drop\n' > "$E/live-forward"
    printf '\t\tip saddr 10.9.0.0/24 oifname "eth0" masquerade\n' > "$E/live-post"
    out=$(mgr status)
    lacks 'rules for another network do not pass' 'VPN clients are kept apart' "$out"
    has 'NAT for another network is reported' 'NAT does not match the VPN network 10.8.0.0/24' "$out"
    has 'and what it costs, true for a split tunnel too' 'cannot reach the internet through the VPN' "$out"
    darban_nat_rules 10.9.0.0 eth0 > "$E/cfg/nat.nft"
    has 'a file for another network needs the installer' '--version v' "$(mgr status)"
    rm -f "$E/live-post" "$E/live-forward"
    has 'rules that are not loaded are reported' 'The NAT rules of this tool are not loaded' "$(mgr status)"
}

test_diagnostics_check_blocked_destinations() {
    # The live rules and the live set, from a stand-in for nft that answers from files.
    local out rules
    printf 'server 10.8.0.0 255.255.255.0\n' >> "$SERVER_CONF"
    cat > "$E/bin/nft" <<'STUB'
#!/usr/bin/env bash
case "$*" in
    'list table ip darban') exit 0 ;;
    'list chain ip darban forward') cat "$E/live-forward" 2>/dev/null ;;
    'list set ip darban blocked') cat "$E/live-set" 2>/dev/null ;;
    'get element ip darban blocked '*) set -- $*; grep -qF -- " ${7}" "$E/live-set" ;;
    *) exit 0 ;;
esac
STUB
    chmod +x "$E/bin/nft"
    rules='\t\tip saddr 10.8.0.0/24 ip daddr @blocked ip protocol tcp reject with tcp reset\n\t\tip saddr 10.8.0.0/24 ip daddr @blocked reject with icmp admin-prohibited\n'
    out=$(mgr status)
    lacks 'nothing is said while nothing is blocked' 'Blocked destinations' "$out"
    printf 'BLOCK_EXTRA=9.9.9.0/24 1.2.3.4/32\n' >> "$E/cfg/config"
    printf '1.2.3.4/32\n9.9.9.0/24\n' > "$E/cfg/blocked.v4"
    printf "$rules" > "$E/live-forward"
    printf 'table ip darban {\n\tset blocked {\n\t\ttype ipv4_addr\n\t\tflags interval\n\t\telements = { 1.2.3.4,\n\t\t\t     9.9.9.0/24 }\n\t}\n}\n' > "$E/live-set"
    out=$(mgr status)
    has 'the rules and the list are seen' 'Blocked destinations are refused: 2 ranges (2 addresses of your own)' "$out"
    # B4-13: as many ranges, but not those of the file.
    sed -i 's/9\.9\.9\.0/8.8.8.0/' "$E/live-set"
    out=$(mgr status)
    has 'a live list that is another one is named' 'the loaded list is not the one of this server' "$out"
    lacks 'and is not called right' 'Blocked destinations are refused' "$out"
    printf 'table ip darban {\n\tset blocked {\n\t\ttype ipv4_addr\n\t\tflags interval\n\t}\n}\n' > "$E/live-set"
    has 'an empty live list is named' 'the loaded list is empty' "$(mgr status)"
    : > "$E/live-forward"
    has 'missing rules are named' 'their rules are not loaded' "$(mgr status)"
    # A restore brings the settings, not the lists.
    printf "$rules" > "$E/live-forward"
    rm -f "$E/cfg/blocked.v4"
    has 'settings without a list are named' 'but no list of them is loaded' "$(mgr status)"
    # A list of a country that its daily update no longer renews.
    printf 'BLOCK_COUNTRIES=ir af\n' >> "$E/cfg/config"
    mkdir -p "$E/cfg/geo"
    printf 'date %s\nranges 2100\n' "$(date -u +%Y-%m-%d)" > "$E/cfg/geo/ir.info"
    printf 'date 2026-01-01\nranges 243\n' > "$E/cfg/geo/af.info"
    printf '37.1.0.0/24\n' > "$E/cfg/geo/ir.v4"; printf '37.2.0.0/24\n' > "$E/cfg/geo/af.v4"
    has 'the oldest list is named' 'The list of Afghanistan is' "$(mgr status)"
    # A list that missed two refreshes in a row is named: over 7 days for a country, which is renewed each day.
    lacks 'a list made today is not named' 'The list of Iran is' "$(mgr status)"
    printf 'date %s\nranges 243\n' "$(date -u -d '7 days ago' +%Y-%m-%d)" > "$E/cfg/geo/af.info"
    lacks 'a country list of 7 days is not named' 'days old: its daily update fails' "$(mgr status)"
    printf 'date %s\nranges 243\n' "$(date -u -d '8 days ago' +%Y-%m-%d)" > "$E/cfg/geo/af.info"
    has 'a country list of 8 days is named' 'The list of Afghanistan is 8 days old: its daily update fails' "$(mgr status)"
    # Their sites outside the VPN: the routes, and the script that gives them.
    printf 'COUNTRY_DIRECT=yes\n' >> "$E/cfg/config"
    has 'missing routes are named' 'but the routes are not on this server' "$(mgr status)"
    printf '# darban-direct 1 android=yes\npush "route 37.1.0.0 255.255.255.0 net_gateway"\npush "route 37.2.0.0 255.255.255.0 net_gateway"\n' > "$E/server/darban-direct.routes"
    has 'a missing small file is named too' 'but the routes are not on this server' "$(mgr status)"
    cp "$E/server/darban-direct.routes" "$E/server/darban-direct-small.routes"
    has 'routes without connection events are named' 'but connection events are off' "$(mgr status)"
    events_here
    has 'routes that reach clients are seen' 'Their sites go outside the VPN: 2 routes' "$(mgr status)"
}

test_diagnostics_check_dns_on_this_server() {
    local out
    printf 'server 10.8.0.0 255.255.255.0\npush "dhcp-option DNS 10.8.0.1"\n' >> "$SERVER_CONF"
    cat > "$E/bin/nft" <<'STUB'
#!/usr/bin/env bash
case "$*" in
    'list table ip darban') exit 0 ;;
    'list chain ip darban prerouting') cat "$E/live-pre" 2>/dev/null ;;
    'list chain ip darban forward') cat "$E/live-forward" 2>/dev/null ;;
    *) exit 0 ;;
esac
STUB
    chmod +x "$E/bin/nft"
    lacks 'nothing is said while it is off' 'DNS on this server' "$(mgr status)"
    printf 'DNS_SERVER=yes\n' >> "$E/cfg/config"
    has 'a missing file is named' "Unbound's file does not set 10.8.0.1 as its address" "$(mgr status)"
    mkdir -p "$E/unbound"
    printf 'server:\n    interface: 10.8.0.1\n' > "$E/unbound/darban.conf"
    out=$(mgr status)
    has 'a running Unbound is seen' 'DNS on this server runs on 10.8.0.1 and asks 1.1.1.1 9.9.9.9' "$out"
    has 'rules that do not send DNS here are named' 'Clients can still use another DNS' "$out"
    printf '\t\tip saddr 10.8.0.0/24 ip daddr != 10.8.0.1 udp dport 53 dnat to 10.8.0.1\n\t\tip saddr 10.8.0.0/24 ip daddr != 10.8.0.1 tcp dport 53 dnat to 10.8.0.1\n' > "$E/live-pre"
    printf '\t\tip saddr 10.8.0.0/24 tcp dport 853 reject with tcp reset\n' > "$E/live-forward"
    lacks 'rules that send DNS here pass' 'Clients can still use another DNS' "$(mgr status)"
    has 'a stopped Unbound is named' 'DNS on this server does not run' "$(FAKE_FAILED=unbound.service mgr status)"
    sed -i 's/dhcp-option DNS 10.8.0.1/dhcp-option DNS 1.1.1.1/' "$SERVER_CONF"
    has 'clients told another DNS are named' 'but clients are told to ask 1.1.1.1' "$(mgr status)"
    # Blocked names: the zone, and Unbound's file that reads it.
    printf 'NAMES_BLOCK=x.example\n' >> "$E/cfg/config"
    has 'blocked names without a zone are named' 'Unbound has no zone of them' "$(mgr status)"
    mkdir -p "$E/unbound-zone"
    printf 'x.example CNAME .\n*.x.example CNAME .\n' > "$E/unbound-zone/darban.rpz"
    printf 'rpz:\n' >> "$E/unbound/darban.conf"
    has 'a zone in use is seen' 'DNS on this server blocks 1 names' "$(mgr status)"
    # The name lists are renewed too: one over 14 days old is named, a fresher one is not.
    printf 'NAME_LISTS=ads\n' >> "$E/cfg/config"
    mkdir -p "$E/cfg/geo"
    printf 'date %s\nnames 3\n' "$(date -u +%Y-%m-%d)" > "$E/cfg/geo/names-ads.info"
    lacks 'a name list made today is not named' 'days old: its update fails' "$(mgr status)"
    printf 'date %s\nnames 3\n' "$(date -u -d '14 days ago' +%Y-%m-%d)" > "$E/cfg/geo/names-ads.info"
    lacks 'a name list of 14 days is not named' 'days old: its update fails' "$(mgr status)"
    printf 'date %s\nnames 3\n' "$(date -u -d '15 days ago' +%Y-%m-%d)" > "$E/cfg/geo/names-ads.info"
    has 'a name list of 15 days is named' 'The list Ads and trackers is 15 days old: its update fails' "$(mgr status)"
}

test_live_rule_checks_read_all_of_nft() {
    # An nft that still writes after the line being looked for, as nftables 1.1 on Ubuntu 26.04 can: a reader
    # that leaves at the first match ends it with SIGPIPE, and under pipefail, as in the installer, a rule that
    # is there must still pass.
    cat > "$E/bin/nft" <<'STUB'
#!/usr/bin/env bash
clamp='tcp flags syn tcp option maxseg size > 1330 tcp option maxseg size set 1330'
case "$*" in
    'list chain ip darban postrouting') printf '\t\tip saddr 10.8.0.0/24 oifname "eth0" masquerade\n' ;;
    'list chain ip darban forward') printf '\t\tip saddr 10.8.0.0/24 ip daddr 10.8.0.0/24 drop\n\t\tip saddr 10.8.0.0/24 ip daddr 169.254.0.0/16 drop\n\t\tip saddr 10.8.0.0/24 %s\n\t\tip daddr 10.8.0.0/24 %s\n' "$clamp" "$clamp" ;;
    'list chain ip darban input') printf '\t\tip saddr 10.8.0.0/24 %s\n' "$clamp" ;;
    'list chain ip darban output') printf '\t\tip daddr 10.8.0.0/24 %s\n' "$clamp" ;;
    *) exit 0 ;;
esac
sleep 0.3
printf '\t}\n}\n'
STUB
    chmod +x "$E/bin/nft"
    source "$REPO/lib/common.sh"
    ( set -o pipefail; darban_live_nat_ok 10.8.0.0 ); rc_is 'NAT that is there passes while nft is still writing' 0 "$?"
    ( set -o pipefail; darban_live_isolation_ok 10.8.0.0 ); rc_is 'so do the rules that keep clients apart' 0 "$?"
    ( set -o pipefail; darban_live_mss_ok 10.8.0.0 ); rc_is 'and the TCP size rules, to and from the server too' 0 "$?"
    ( set -o pipefail; darban_live_nat_ok 10.9.0.0 ); rc_is 'NAT for another network still fails' 1 "$?"
    ( set -o pipefail; darban_live_mss_ok 10.9.0.0 ); rc_is 'and so do TCP size rules for another network' 1 "$?"
}

test_advanced_menu_prints_only_itself() {
    # An unquoted 'download=not set' ran the set builtin, which printed every shell variable.
    local out
    out=$(menu '7\n6\n0\n0\n0\n')
    has 'the Advanced menu opens' 'Download access' "$out"
    lacks 'and prints no shell variables' 'BASH_VERSION=' "$out"
}

test_tcp_mss_is_set_in_advanced() {
    # The TCP MSS of the NAT rules: 1330 by default, another number from Settings > Advanced, kept where the installer
    # and a restore write NAT again, and nothing but a checked whole number reaches the file or the rules.
    local out clamp
    built_server
    clamp='tcp flags syn tcp option maxseg size > 1330 tcp option maxseg size set 1330'
    [[ $(grep -c -F "$clamp" "$E/cfg/nat.nft") == 4 ]]; rc_is 'a fresh install limits TCP MSS to 1330 in all four rules' 0 "$?"
    out=$(menu '7\n6\n0\n0\n0\n')
    has 'Advanced shows the TCP MSS' 'TCP MSS                  1330, the default' "$out"
    has 'and offers it as item 9' '9  TCP MSS' "$out"

    cp "$E/cfg/nat.nft" "$E/nat.before"
    : > "$STUB_LOG"
    out=$(menu '7\n6\n9\n2000\n500\nabc\n1400; rm -rf /\n\n0\n0\n0\n')
    has 'it says what the MSS does' 'many mobile and home networks drop split packets' "$out"
    has 'a value out of range is refused' 'Enter a whole number from 536 to 1460, or 0 for the default.' "$out"
    if grep -q '^TCP_MSS=' "$E/cfg/config"; then result 0 'a refused value is not saved'; else result 1 'a refused value is not saved'; fi
    cmp -s "$E/cfg/nat.nft" "$E/nat.before"; rc_is 'and NAT is unchanged' 0 "$?"
    if grep -q '^nft -f' "$STUB_LOG"; then result 0 'and no rules are loaded'; else result 1 'and no rules are loaded'; fi

    out=$(menu '7\n6\n9\n1400\n0\n0\n0\n')
    has 'a value in range is saved' 'Saved: TCP MSS 1400. It applies at once, to new TCP connections.' "$out"
    grep -qx 'TCP_MSS=1400' "$E/cfg/config"; rc_is 'the config file holds the number' 0 "$?"
    [[ $(grep -c -F 'tcp flags syn tcp option maxseg size > 1400 tcp option maxseg size set 1400' "$E/cfg/nat.nft") == 4 ]]
    rc_is 'all four rules use it' 0 "$?"
    grep -q "^nft -f $E/cfg/nat.nft" "$STUB_LOG"; rc_is 'the rules are loaded at once' 0 "$?"
    if grep -q 'systemctl restart' "$STUB_LOG"; then result 0 'OpenVPN does not restart'; else result 1 'OpenVPN does not restart'; fi
    grep -q 'TCP MSS changed: 1400' "$STUB_LOG"; rc_is 'the change is audited' 0 "$?"
    has 'Advanced shows the new value at once' 'TCP MSS                  1400' "$(menu '7\n6\n0\n0\n0\n')"
    # The installer, an update and a restore write NAT again with darban_nat_rules: a number set here stays.
    out=$(bash -c 'source "$E/lib/common.sh"; darban_nat_rules 10.8.0.0 eth0')
    has 'NAT written again keeps the number set' 'maxseg size > 1400 tcp option maxseg size set 1400' "$out"
    has 'Same as the current value changes nothing' 'Same as the current TCP MSS; nothing changed.' "$(menu '7\n6\n9\n1400\n0\n0\n0\n')"

    # nft refuses to load the new rules: the rules, the file and the setting stay as they were.
    cp "$E/cfg/nat.nft" "$E/nat.before"
    printf '#!/usr/bin/env bash\necho "nft $*" >> "$STUB_LOG"\nif [[ $1 == -f && ! -e $E/nft-loads ]]; then exit 1; fi\n' > "$E/bin/nft"
    chmod +x "$E/bin/nft"
    out=$(menu '7\n6\n9\n1280\n0\n0\n0\n')
    has 'rules that do not load change nothing' 'The new rules did not load. Nothing was changed.' "$out"
    grep -qx 'TCP_MSS=1400' "$E/cfg/config"; rc_is 'the setting stays' 0 "$?"
    cmp -s "$E/cfg/nat.nft" "$E/nat.before"; rc_is 'and so does NAT' 0 "$?"
    : > "$E/nft-loads"

    out=$(menu '7\n6\n9\n0\n0\n0\n0\n')
    has '0 goes back to the default' 'Saved: TCP MSS 1330, the default.' "$out"
    if grep -q '^TCP_MSS=' "$E/cfg/config"; then result 0 'the default leaves no line in the file'; else result 1 'the default leaves no line in the file'; fi
    [[ $(grep -c -F "$clamp" "$E/cfg/nat.nft") == 4 ]]; rc_is 'and the rules use 1330 again' 0 "$?"

    # A number put in the file by hand that is not a valid MSS never reaches the rules.
    printf 'TCP_MSS=1400 tcp option maxseg size set 9000\n' >> "$E/cfg/config"
    out=$(bash -c 'source "$E/lib/common.sh"; darban_nat_rules 10.8.0.0 eth0')
    has 'an invalid value falls back to the default' 'maxseg size > 1330 tcp option maxseg size set 1330' "$out"
    lacks 'and none of it reaches the rules' '9000' "$out"
    has 'Diagnostics name the invalid value' 'Invalid TCP_MSS' "$(mgr status)"
    sed -i '/^TCP_MSS=/d' "$E/cfg/config"
    printf 'TCP_MSS=99999\n' >> "$E/cfg/config"
    has 'so does a number out of range' 'maxseg size > 1330 tcp option maxseg size set 1330' "$(bash -c 'source "$E/lib/common.sh"; darban_nat_rules 10.8.0.0 eth0')"
}

test_next_steps_after_a_new_setup() {
    local out rc
    prepare_blank_server
    setup_run --port 21194 --yes >/dev/null
    out=$(mgr welcome); rc=$?
    rc_is 'it works without a terminal' 0 "$rc"
    has 'it says the server is ready' 'Your VPN server is ready' "$out"
    has 'it names the firewall step' 'Open UDP 21194 in your server provider' "$out"
    has 'a new kernel needs a reboot' 'Reboot once when convenient' "$out"
    has 'it says what comes next' 'sudo darban' "$out"
    lacks 'with the module there is no reboot' 'Reboot' "$(FAKE_OVPN=1 mgr welcome)"
}

mgmt_stub() {
    # A management interface that really listens and answers with the file $E/mgmt-reply, as OpenVPN does: a banner,
    # then the reply to the one command, one connection at a time. In the file, @id:NAME@ is the ID of the client
    # called NAME, found when it answers: a client made in the test has a random ID (#110). @asked@ is the name that
    # came after "kill " in the command it was sent (empty for any other command), so that a reply to a kill can name the
    # client asked about, as OpenVPN does: ERROR: common name '@asked@' not found. It ends by itself when its socket is
    # gone or replaced.
    cat > "$E/mgmt-stub.py" <<'PY'
import os, re, socket, subprocess, sys
path, reply, core, ledger = sys.argv[1:5]
if os.path.exists(path):
    os.unlink(path)
server = socket.socket(socket.AF_UNIX)
server.bind(path)
server.listen(8)
server.settimeout(1)
inode = os.stat(path).st_ino
def client_id(match):
    name = match.group(1)
    out = subprocess.run([core, 'ledger', 'client', 'find', '--dir', ledger, '--name', name], capture_output=True, text=True).stdout
    for line in out.splitlines():
        fields = line.split('\t')
        if fields[0] == 'id' and len(fields) > 1:
            return fields[1]
    return name
while True:
    try:
        if os.stat(path).st_ino != inode:
            break
    except OSError:
        break
    try:
        conn, _ = server.accept()
    except socket.timeout:
        continue
    except OSError:
        break
    with conn:
        conn.settimeout(3)
        try:
            conn.sendall(b">INFO:OpenVPN Management Interface Version 5 -- type 'help' for more info\r\n")
            first = conn.recv(1024)
            if first.startswith(b'quit'):
                continue
            asked = first[5:].decode(errors='replace').strip() if first.startswith(b'kill ') else ''
            with open(reply) as handle:
                text = re.sub(r'@id:([^@]+)@', client_id, handle.read()).replace('@asked@', asked)
            conn.sendall(text.replace('\n', '\r\n').encode())
            conn.recv(1024)
        except OSError:
            pass
PY
    printf 'TITLE\tOpenVPN\nEND\n' > "$E/mgmt-reply"
    sed -i '/^management /d' "$SERVER_CONF"
    printf 'management %s unix\n' "$E/mgmt.sock" >> "$SERVER_CONF"
    python3 -I "$E/mgmt-stub.py" "$E/mgmt.sock" "$E/mgmt-reply" "$E/lib/darban-core" "$E/varlib/clients" >/dev/null 2>&1 </dev/null &
    for _ in {1..50}; do [[ -S $E/mgmt.sock ]] && break; sleep 0.1; done
}

test_connected_clients() {
    local out
    mgmt_stub
    has 'nobody connected is said plainly' 'No client is connected right now' "$(mgr connected)"
    lacks 'and the header counts nothing' 'connected' "$(menu '0\n' | grep -E '^  Clients')"
    # OpenVPN 2.7 writes the real address with the socket's protocol first (udp4:, tcp4-server:); older ones do not.
    printf 'TITLE\tOpenVPN\nHEADER\tCLIENT_LIST\tCommon Name\nCLIENT_LIST\talice\tudp4:198.51.100.7:51234\t10.8.0.2\t\t10\t20\t2026-11-07 10:00:00\t%s\tUNDEF\t0\t0\tAES-256-GCM\nCLIENT_LIST\tbob\ttcp4-server:198.51.100.8:45642\t10.8.0.3\t\t2500\t1500000\t2026-11-07 10:00:00\t%s\tUNDEF\t1\t1\tAES-256-GCM\nCLIENT_LIST\tcarol\t198.51.100.9:1194\t10.8.0.4\t\t1\t1\t2026-11-07 10:00:00\t%s\tUNDEF\t2\t2\tAES-256-GCM\nCLIENT_LIST\tUNDEF\t198.51.100.9:4\t\t\t0\t0\t2026-11-07 10:01:00\nEND\n' \
        "$(( $(date -u +%s) - 3720 ))" "$(( $(date -u +%s) - 90000 ))" "$(( $(date -u +%s) - 300 ))" > "$E/mgmt-reply"
    out=$(mgr connected)
    has 'a connected client is listed' 'alice' "$out"
    has 'the table names the protocol' 'PROTOCOL' "$out"
    has 'with how long it is connected' 'CONNECTED FOR' "$out"
    lacks 'an address has no protocol prefix' 'udp4:' "$out"
    lacks 'nor the TCP one' 'tcp4-server:' "$out"
    has 'a UDP session: address without the port, protocol, duration and traffic, down first' \
        "$(printf '  %-20s %-15s %-8s %-13s %s' alice 198.51.100.7 UDP '1 h 2 min' '20 B / 10 B')" "$out"
    has 'a TCP session the same' \
        "$(printf '  %-20s %-15s %-8s %-13s %s' bob 198.51.100.8 TCP '1 d 1 h' '1.5 MB / 2.5 KB')" "$out"
    has 'an address without a prefix keeps working, with the protocol unknown' \
        "$(printf '  %-20s %-15s %-8s %-13s %s' carol 198.51.100.9 '?' '5 min' '1 B / 1 B')" "$out"
    has 'the client list marks it connected' 'connected' "$(mgr list | grep -E '^  alice ')"
    lacks 'a half-open session is not counted' 'UNDEF' "$out"
    has 'the header counts the three, not the half-open one' '3 connected' "$(menu '0\n')"
    has 'the menu offers it' 'Connected now' "$(menu '3\n\n0\n0\n')"
    sed -i '/^management /d' "$SERVER_CONF"
    has 'without the interface it says so' 'Not available' "$(mgr connected)"
}

test_pty_drive_reads_what_arrived_together() {
    # Two texts in one read are both found, in order; a step never matches text from before the one it follows.
    local script=$E/script out rc
    # A line without " => " only waits.
    printf 'first\nsecond\n' > "$script"
    python3 "$HERE/pty-drive.py" --timeout 5 "$script" -- bash -c 'printf "first\nsecond\n"; sleep 1' >/dev/null 2>&1; rc=$?
    rc_is 'a text that came in the same read as the step before is found' 0 "$rc"
    printf 'second\nfirst\n' > "$script"
    python3 "$HERE/pty-drive.py" --timeout 3 "$script" -- bash -c 'printf "first\nsecond\n"; sleep 4' >/dev/null 2>&1; rc=$?
    rc_is 'and a text from before the step it follows is not' 3 "$rc"
    printf 'ready => x\\r\nready => y\\r\ndone\n' > "$script"
    out=$(python3 "$HERE/pty-drive.py" --timeout 5 "$script" -- bash -c 'echo ready; read -r a; echo ready; read -r b; echo "done $a$b"' 2>&1); rc=$?
    rc_is 'after keys, a step waits for what they caused' 0 "$rc"
    has 'each answer went to its own question' 'done xy' "$out"
}

test_pty_drive_answers_an_option_by_its_label() {
    # E6 and B02: {Label} is the number the screen shows for that option, wherever the list puts it.
    local script=$E/script out rc menu
    menu='printf "    1  First thing\n    2  Exit\n ❯ 3  Share a profile \nChoose: "; read -r a; echo "chose $a"'
    printf 'Choose: => {Share a profile}\\r\nchose\n' > "$script"
    out=$(python3 "$HERE/pty-drive.py" --timeout 5 "$script" -- bash -c "$menu" 2>&1); rc=$?
    rc_is 'a label is answered' 0 "$rc"
    has 'with the number the screen shows for it' 'chose 3' "$out"
    printf 'Choose: => {Exit}\\r\nchose\n' > "$script"
    out=$(python3 "$HERE/pty-drive.py" --timeout 5 "$script" -- bash -c "$menu" 2>&1)
    has 'a plain option line counts too' 'chose 2' "$out"
    printf 'Choose: => {Remove everything}\\r\n' > "$script"
    out=$(python3 "$HERE/pty-drive.py" --timeout 5 "$script" -- bash -c "$menu" 2>&1); rc=$?
    rc_is 'a label the screen does not show fails the script' 3 "$rc"
    has 'and says which' 'no option on the screen starts with: Remove everything' "$out"
    # R29-T04: two options that start alike. The one whose text is the label wins; a shorter label that fits both is
    # refused, never answered with one of them.
    menu='printf "    1  Copy link and note\n    2  Copy link\n    3  Do not copy\nChoose: "; read -r a; echo "chose $a"'
    printf 'Choose: => {Copy link}\\r\nchose\n' > "$script"
    out=$(python3 "$HERE/pty-drive.py" --timeout 5 "$script" -- bash -c "$menu" 2>&1); rc=$?
    rc_is 'the option whose text is the label is answered' 0 "$rc"
    has 'even when another starts with it' 'chose 2' "$out"
    printf 'Choose: => {Copy li}\\r\nchose\n' > "$script"
    out=$(python3 "$HERE/pty-drive.py" --timeout 5 "$script" -- bash -c "$menu" 2>&1); rc=$?
    rc_is 'a label that fits two options fails the script' 3 "$rc"
    has 'and says so' 'more than one option on the screen starts with: Copy li' "$out"
    lacks 'and answers nothing' 'chose' "$out"
}

test_first_client_in_a_real_terminal() {
    # From the end of the setup to a link and a confirmed connection: Enter at every step.
    local script=$E/script out rc
    start_links_stub
    mgmt_stub
    # The form of OpenVPN 2.7: the wait shows the address without the protocol in front.
    printf 'TITLE\tOpenVPN\nCLIENT_LIST\t@id:client1@\tudp4:198.51.100.7:1\t10.8.0.2\t\t1\t1\t2026-11-07 10:00:00\nEND\n' > "$E/mgmt-reply"
    cat > "$script" <<'EOF'
Enter: Create a client => \r
Client name [client1] => \r
Enter: Temporary link => \r
Enter: No password => \r
Enter: Copy link and note => \r
client1 is connected from 198.51.100.7 => \r
Choose [0-9, Esc = exit] => {Exit}\r
EOF
    out=$(NO_COLOR=1 python3 "$HERE/pty-drive.py" --timeout 30 "$script" -- bash "$E/manager.sh" welcome 2>&1); rc=$?
    rc_is 'the whole path takes only Enter' 0 "$rc"
    has 'it ends with a link' "/l/" "$out"
    has 'and a note for the person receiving it' $'\nNote:\nYour browser will warn' "${out//$'\r'/}"
    has 'Enter copies the link and the note' 'Copied to your clipboard, if your terminal allows it.' "$out"
    has 'which says what a password would do' 'A password on the key protects the profile' "$out"
    lacks 'Enter makes no password' 'shown only now' "$out"
    if grep -q 'ENCRYPTED PRIVATE KEY' "$E/clients/$(cn_of client1).ovpn"; then result 0 'the key stays open without a password'; else result 1 'the key stays open without a password'; fi
    if (( rc != 0 )); then printf '%s\n' "$out" | scrub | tail -n 25 | cut -c1-150 | sed 's/^/    | /'; fi
    ok_if 'the client exists' test -s "$PKI/issued/$(cn_of client1).crt"
    has 'it says what the connection shows' "your provider's firewall let the VPN through" "$out"
    has 'and how to check the internet' 'open a website on that device' "$out"
}

test_first_client_on_a_public_ip_in_a_real_terminal() {
    # On a public IP the certificate question comes before the password one, as the guide says; Enter is No.
    local script=$E/script out rc
    start_links_stub
    mgmt_stub
    echo 203.0.113.9 > "$E/cfg/domain"
    printf '#!/usr/bin/env bash\nif [[ $1 == --version ]]; then echo "certbot 5.9.0"; exit 0; fi\necho "certbot $*" >> "$STUB_LOG"; exit 0\n' > "$E/bin/certbot"
    chmod +x "$E/bin/certbot"
    printf 'TITLE\tOpenVPN\nCLIENT_LIST\t@id:client1@\t198.51.100.7:1\t10.8.0.2\t\t1\t1\t2026-11-07 10:00:00\nEND\n' > "$E/mgmt-reply"
    cat > "$script" <<'EOF'
Enter: Create a client => \r
Client name [client1] => \r
Enter: Temporary link => \r
Enter: Yes, get a certificate => {No, use a self-signed certificate}\r
Enter: No password => \r
Enter: Copy link and note => \r
client1 is connected from 198.51.100.7 => \r
Choose [0-9, Esc = exit] => {Exit}\r
EOF
    out=$(NO_COLOR=1 python3 "$HERE/pty-drive.py" --timeout 30 "$script" -- bash "$E/manager.sh" welcome 2>&1); rc=$?
    rc_is 'a public IP also takes only Enter' 0 "$rc"
    has 'it offers a trusted certificate first' "Get a free Let's Encrypt certificate?" "$out"
    has 'and Enter would take it' 'Enter: Yes, get a certificate' "$out"
    has 'it ends with a link on that IP' 'https://203.0.113.9:' "$out"
    if grep -q '^certbot certonly' "$STUB_LOG" 2>/dev/null; then result 0 'choosing No gets no certificate'; else result 1 'choosing No gets no certificate'; fi
    if (( rc != 0 )); then printf '%s\n' "$out" | scrub | tail -n 25 | cut -c1-150 | sed 's/^/    | /'; fi
}

test_own_password_in_a_real_terminal() {
    # A password of your own: a word or a short phrase of at least 9 characters, in letters every keyboard types.
    local script=$E/script out rc
    start_links_stub
    cat > "$script" <<'EOF'
Choose [0-9, Esc = exit] => {Share a profile}\r
Number or name => alice\r
Enter: Temporary link => \r
Enter: No password => {Yes, make a password}\r
Password (Enter = the suggested one, Esc = back) => short\r
Use at least 9 characters => سلام دنیای خوب\r
Use only English letters => blue sky 42\r
Enter: Copy link, password and note => {Copy without the password}\r
Press Enter to return => \r
Choose [0-9, Esc = exit] => {Exit}\r
EOF
    out=$(NO_COLOR=1 python3 "$HERE/pty-drive.py" --timeout 30 "$script" -- bash "$E/manager.sh" 2>&1); rc=$?
    rc_is 'a password of your own' 0 "$rc"
    out=${out//$'\r'/}
    has 'it is taken, and says so' 'Your password is used.' "$out"
    has 'it goes into the block' $'Password:\nblue sky 42\n' "$out"
    if (( rc != 0 )); then printf '%s\n' "$out" | scrub | tail -n 25 | cut -c1-150 | sed 's/^/    | /'; fi
    stop_links_stub
}

test_keep_on_server_copies_each_command_in_a_real_terminal() {
    # Keeping the file is for the admin: no password, and each command can be copied on its own.
    local script=$E/script out rc copied
    cat > "$script" <<'EOF'
Choose [0-9, Esc = exit] => {Share a profile}\r
Number or name => alice\r
Enter: Temporary link => {Keep it on the server}\r
Enter: Windows => {macOS or Linux}\r
Enter: Copy the command => \r
Press Enter to return => \r
Choose [0-9, Esc = exit] => {Exit}\r
EOF
    out=$(NO_COLOR=1 python3 "$HERE/pty-drive.py" --timeout 30 "$script" -- bash "$E/manager.sh" 2>&1); rc=$?
    rc_is 'keeping the file in a real terminal' 0 "$rc"
    lacks 'no password is asked' 'Lock the private key' "$out"
    has 'it asks which computer downloads it' 'Which computer will download it?' "$out"
    lacks 'and shows only that command' 'USERPROFILE' "$out"
    copied=$(grep -o $'\e]52;c;[A-Za-z0-9+/=]*' <<<"$out" | tail -n 1 | sed 's/^.*;//' | base64 -d 2>/dev/null)
    [[ $copied == 'scp -P '*' ~/Downloads/alice.ovpn' ]]; rc_is 'macOS or Linux gets its command, and Enter copies it' 0 "$?"
    has 'it says what to select if copying is not allowed' 'Select the command with the mouse instead.' "$out"
    if (( rc != 0 )); then printf '%s\n' "$out" | scrub | tail -n 25 | cut -c1-150 | sed 's/^/    | /'; fi
}

test_link_block_and_copy_in_a_real_terminal() {
    # Link, password and note in one block, in the order the copy key copies them; the second option leaves
    # the password out, for sending it another way.
    local script=$E/script out rc copied link password
    start_links_stub
    mgmt_stub
    printf 'TITLE\tOpenVPN\nCLIENT_LIST\t@id:client1@\t198.51.100.7:1\t10.8.0.2\t\t1\t1\t2026-11-07 10:00:00\nEND\n' > "$E/mgmt-reply"
    cat > "$script" <<'EOF'
Enter: Create a client => \r
Client name [client1] => \r
Enter: Temporary link => \r
Enter: No password => {Yes, make a password}\r
Password (Enter = the suggested one, Esc = back) => \r
Enter: Copy link, password and note => {Copy without the password}\r
client1 is connected from 198.51.100.7 => \r
Choose [0-9, Esc = exit] => {Exit}\r
EOF
    out=$(NO_COLOR=1 python3 "$HERE/pty-drive.py" --timeout 30 "$script" -- bash "$E/manager.sh" welcome 2>&1); rc=$?
    rc_is 'a link with a password' 0 "$rc"
    out=${out//$'\r'/}
    link=$(grep -A1 '^Link:$' <<<"$out" | tail -n 1)
    password=$(grep -A1 '^Password:$' <<<"$out" | tail -n 1)
    has 'the suggestion stands on its own line' "Suggested password:"$'\n'"$password"$'\n' "$out"
    has 'Enter takes it, and says so' 'The suggested password is used.' "$out"
    [[ $link == https://*/l/* ]]; rc_is 'the link is on the line under Link:' 0 "$?"
    [[ $password =~ ^[a-km-np-z2-9]{9}$ ]]; rc_is 'the password is on the line under Password:' 0 "$?"
    has 'the three come in one block, in this order' "Link:"$'\n'"$link"$'\n'"Password:"$'\n'"$password"$'\n'"Note:"$'\n' "$out"
    has 'the first option says what it copies' 'Copy link, password and note' "$out"
    copied=$(grep -o $'\e]52;c;[A-Za-z0-9+/=]*' <<<"$out" | tail -n 1 | sed 's/^.*;//' | base64 -d 2>/dev/null)
    has 'the second option copies the link' "Link:"$'\n'"$link" "$copied"
    lacks 'without the password' "$password" "$copied"
    has 'and the note says it comes separately' 'Its password comes to you separately.' "$copied"
    if (( rc != 0 )); then printf '%s\n' "$out" | scrub | tail -n 25 | cut -c1-150 | sed 's/^/    | /'; fi
}

release_smoke_keys() { awk '/new\.keys" <<.EOF.$/ {on=1; next} on && /^EOF$/ {exit} on' "$REPO/tests/release-smoke.sh"; }

test_release_smoke_knows_the_setup_prompts() {
    # tests/release-smoke.sh runs only against a published release, so a prompt this code changed is caught here.
    local out rc
    release_smoke_keys | sed '/^Enter: Create a client/,$d' > "$E/script"
    ok_if 'the smoke test has answers for the setup' test -s "$E/script"
    prepare_blank_server
    out=$(NO_COLOR=1 python3 "$HERE/pty-drive.py" --timeout 30 "$E/script" -- bash "$E/setup/server-setup.sh" 2>&1); rc=$?
    rc_is 'its answers set up a server' 0 "$rc"
    if (( rc != 0 )); then printf '%s\n' "$out" | scrub | tail -n 25 | cut -c1-150 | sed 's/^/    | /'; fi
}

test_release_smoke_knows_the_first_menu() {
    local out rc text
    release_smoke_keys | sed -n '/^Enter: Create a client/,$p' > "$E/script"
    ok_if 'the smoke test has answers for the first client and the menu' test -s "$E/script"
    out=$(NO_COLOR=1 python3 "$HERE/pty-drive.py" --timeout 30 "$E/script" -- bash "$E/manager.sh" welcome 2>&1); rc=$?
    rc_is 'its answers leave the menu' 0 "$rc"
    if (( rc != 0 )); then printf '%s\n' "$out" | scrub | tail -n 25 | cut -c1-150 | sed 's/^/    | /'; fi
    # What it waits for from get.sh, for the update and for running it again.
    for text in 'Updating Darban VPN from' 'is already up to date'; do
        grep -qF "$text" "$REPO/tests/release-smoke.sh" && grep -qF "$text" "$REPO/setup/get.sh"; rc_is "get.sh says: $text" 0 "$?"
    done
}

test_setup_in_a_real_terminal() {
    local script=$E/script out rc
    prepare_blank_server
    cat > "$script" <<'EOF'
Server address [203.0.113.50] (Esc = cancel):  => \r
VPN port [ => 1194\r
Enter: Install now => \r
[5/6] Starting OpenVPN
[6/6] Installing certbot for trusted links
OpenVPN is running on UDP 1194
EOF
    out=$(NO_COLOR=1 python3 "$HERE/pty-drive.py" --timeout 30 "$script" -- bash "$E/setup/server-setup.sh" 2>&1); rc=$?
    rc_is 'the real terminal path takes only Enter' 0 "$rc"
    if (( rc != 0 )); then printf '%s\n' "$out" | scrub | tail -n 25 | cut -c1-150 | sed 's/^/    | /'; fi
    grep -qx setup_complete "$E/cfg/.server-setup-started"; rc_is 'the setup finished' 0 "$?"
    has 'the address step names a trusted certificate, not a domain, as what avoids the warning' 'the tool can get a trusted certificate' "$out"
    has 'the last check says nothing is installed yet' 'Nothing is installed yet' "$out"
}

test_download_uses_a_copy_the_user_can_read() {
    local out home=$E/home/ali
    mkdir -p "$home"
    printf '#!/usr/bin/env bash\nif [[ ${1:-} == passwd ]]; then echo "ali:x:1000:1000::%s:/bin/bash"; exit 0; fi\nexec /usr/bin/getent "$@"\n' "$home" > "$E/bin/getent"; chmod +x "$E/bin/getent"
    sed -i 's/^DOWNLOAD_SSH_USER=.*/DOWNLOAD_SSH_USER=ali/' "$E/cfg/config"
    out=$(printf '5\nalice\n2\n\n0\n' | bash "$E/manager.sh" 2>&1)
    has 'the command fetches the copy' "ali@" "$out"
    has 'from the user home' "$home/alice.ovpn" "$out"
    ok_if 'the copy exists' test -s "$home/alice.ovpn"
    out=$(menu '6\n1\n2\n2\n0\n')
    has 'deleting the server copy names the user copy' "The copy made for ali is deleted too" "$out"
    ok_if 'and deletes it' test ! -e "$home/alice.ovpn"
    # A file of the same name that is not this client's profile stays.
    echo 'not a profile' > "$home/alice.ovpn"
    menu '5\nalice\n2\n\n0\n' >/dev/null
    echo 'not a profile' > "$home/alice.ovpn"
    menu '6\n1\n2\n2\n0\n' >/dev/null
    grep -q 'not a profile' "$home/alice.ovpn"; rc_is 'a file that is not the profile stays' 0 "$?"
    menu '1\nbob\n0\n' >/dev/null
    printf '5\nbob\n2\n\n0\n' | bash "$E/manager.sh" >/dev/null 2>&1
    ok_if 'bob has a user copy' test -s "$home/$(cn_of bob).ovpn"
    revoke_menu bob >/dev/null
    ok_if 'revoking deletes the user copy' test ! -e "$home/$(cn_of bob).ovpn"
}

test_link_page_guides_the_person_receiving_it() {
    local url base out
    start_links_stub
    url=$(menu '5\nalice\n1\n1\n0\n' | grep -oE 'https://[^ ]+/l/[0-9a-f]{64}')
    base=${url%/l/*}
    out=$(web -A 'Mozilla/5.0 (Linux; Android 14)' -H 'Accept-Language: fa-IR,fa;q=0.9,en-US;q=0.8' "$url")
    has 'Android gets the store link' 'play.google.com/store/apps/details?id=net.openvpn.openvpn' "$out"
    has 'a Persian device gets the steps in Persian' 'برنامهٔ OpenVPN Connect را نصب کنید' "$out"
    has 'from right to left' 'dir="rtl"' "$out"
    lacks 'and not in English as well' 'Install the OpenVPN Connect app' "$out"
    # The certificate here is self-signed, which the app refuses.
    lacks 'no button that opens the app, without a trusted certificate' 'openvpn://' "$out"
    has 'the download is there' 'دانلود پروفایل' "$out"
    out=$(web -A 'Mozilla/5.0 (iPhone; CPU iPhone OS 18_0)' -H 'Accept-Language: de-DE,de;q=0.9,fa;q=0.5' "$url")
    has 'iPhone gets the App Store link' 'apps.apple.com/app/openvpn-connect' "$out"
    has 'another language first gets English' 'Install the OpenVPN Connect app' "$out"
    lacks 'and no Persian' 'برنامهٔ OpenVPN Connect را نصب کنید' "$out"
    out=$(web -A 'Mozilla/5.0 (Windows NT 10.0)' "$url")
    has 'a computer gets the download page' 'openvpn.net/client/' "$out"
    has 'no language means English' 'Press <b>Download profile</b>' "$out"
    out=$(web -H 'Accept-Language: fa' "$base/l/$(printf 'b%.0s' {1..64})")
    has 'a link that no longer works says so in Persian too' 'این لینک دیگر کار نمی‌کند' "$out"
    stop_links_stub
}

test_first_client_suggests_a_name() {
    local out
    out=$(printf 'bad name!\n\n' | bash "$E/manager.sh" welcome 2>&1)
    has 'without a terminal it only shows the next steps' 'sudo darban' "$out"
    ok_if 'and creates nothing' test ! -e "$PKI/issued/$(cn_of client1).crt"
}

test_link_certificate_for_a_public_ip() {
    local out
    start_links_stub
    echo 203.0.113.9 > "$E/cfg/domain"
    : > "$E/cfg/.server-setup-started"
    printf '#!/usr/bin/env bash\nif [[ $1 == --version ]]; then echo "certbot 5.9.0"; exit 0; fi\necho "certbot $*" >> "$STUB_LOG"; exit 1\n' > "$E/bin/certbot"
    chmod +x "$E/bin/certbot"
    out=$(menu '5\nalice\n1\n1\n1\n0\n')
    has 'a public IP is offered a trusted certificate' 'For an IP address it lasts six days' "$out"
    grep -q -- '--preferred-profile shortlived --ip-address 203.0.113.9' "$STUB_LOG"; rc_is 'certbot asks for a six-day IP certificate' 0 "$?"
    grep -q -- '--cert-name darban-ovpn-links' "$STUB_LOG"; rc_is 'under a name of its own' 0 "$?"
    if grep -q '^certbot_cert' "$E/cfg/.server-setup-started"; then result 0 'a failed request is not recorded'; else result 1 'a failed request is not recorded'; fi
    has 'it still gives a working link' "https://203.0.113.9:$LINK_TEST_PORT/l/" "$out"
    has 'and says what a password would protect' 'A password on the key protects the profile' "$out"
    menu '6\n1\n2\n0\n' >/dev/null
    rm -f "$E/cfg/link-cert.pem" "$E/cfg/link-key.pem"
    # This certbot puts a certificate in its folder, as the real one does: one that ended well with none is not recorded.
    make_test_ca 203.0.113.9 "$E/le-ip" fullchain.pem privkey.pem 6
    printf '#!/usr/bin/env bash\nif [[ $1 == --version ]]; then echo "certbot 5.9.0"; exit 0; fi\necho "certbot $*" >> "$STUB_LOG"; mkdir -p "%s"; cp "%s"/*.pem "%s"/; exit 0\n' \
        "$E/le/live/darban-ovpn-links" "$E/le-ip" "$E/le/live/darban-ovpn-links" > "$E/bin/certbot"
    menu '5\nalice\n1\n1\n1\n0\n' >/dev/null
    grep -qx 'certbot_cert darban-ovpn-links' "$E/cfg/.server-setup-started"; rc_is 'a certificate it got is recorded' 0 "$?"
    rm -rf "$E/le/live/darban-ovpn-links"
    echo 10.0.0.9 > "$E/cfg/domain"
    rm -f "$E/cfg/link-cert.pem" "$E/cfg/link-key.pem"
    lacks 'a private IP is not offered one' "Let's Encrypt" "$(menu '5\nalice\n1\n1\n0\n')"
    stop_links_stub
}

make_test_ca() {
    # A certificate authority of its own, trusted as the system's, and a certificate from it for $1 in $2/$3,
    # valid for $5 days (30 by default).
    local host=$1 dir=$2 leaf=$3 key=$4 days=${5:-30} kind=DNS
    if [[ $host =~ ^[0-9.]+$ ]]; then kind=IP; fi
    if [[ ! -s $E/test-ca.pem ]]; then
        openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes -keyout "$E/test-ca.key" -out "$E/test-ca.pem" \
            -days 60 -subj /CN=Darban-Test-Root >/dev/null 2>&1
        cp "$E/test-ca.pem" "$E/system-ca.pem"
    fi
    mkdir -p "$dir"
    openssl req -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes -keyout "$dir/$key" -out "$E/leaf.csr" -subj "/CN=$host" >/dev/null 2>&1
    printf 'subjectAltName=%s:%s\n' "$kind" "$host" > "$E/leaf.ext"
    openssl x509 -req -in "$E/leaf.csr" -CA "$E/test-ca.pem" -CAkey "$E/test-ca.key" -CAcreateserial -days "$days" \
        -extfile "$E/leaf.ext" -out "$dir/$leaf" >/dev/null 2>&1
}

served_fp() {
    timeout 5 openssl s_client -connect "127.0.0.1:$LINK_TEST_PORT" -servername vpn.example.com </dev/null 2>/dev/null \
        | openssl x509 -noout -fingerprint -sha256 2>/dev/null | sed 's/^.*=//'
}
file_fp() { openssl x509 -in "$E/cfg/link-cert.pem" -noout -fingerprint -sha256 | sed 's/^.*=//'; }
test_a_certificate_change_reaches_open_links() {
    # Settings changes the certificate while a link is open: the running service takes it at once, without a
    # restart, and one it does not take is undone.
    local out pid old
    start_links_stub
    echo vpn.example.com > "$E/cfg/domain"
    menu '5\nalice\n1\n2\n1\n0\n' >/dev/null
    sleep 0.5
    pid=$(cat "$LINKS_PIDFILE")
    [[ $(served_fp) == "$(file_fp)" ]]; rc_is 'the open link serves the self-signed certificate' 0 "$?"
    ok_if 'the service says it can reload' test -s "$E/links/.reloadable"

    make_test_ca vpn.example.com "$E/panel-cert/vpn.example.com" fullchain.pem privkey.pem
    out=$(menu '7\n5\n3\n1\n0\n0\n')
    has 'the change reaches the open link' 'Open links use it now; no download was interrupted.' "$out"
    [[ $(served_fp) == "$(file_fp)" ]]; rc_is 'the port answers with the new certificate' 0 "$?"
    [[ $(cat "$LINKS_PIDFILE") == "$pid" ]] && kill -0 "$pid"; rc_is 'by a reload, not a restart' 0 "$?"
    grep -q 'certificate reloaded' "$E/links.log"; rc_is 'the service logs the reload' 0 "$?"

    # A reload that does not arrive: the previous pair is put back, and the port still answers with it.
    old=$(file_fp)
    make_test_ca vpn.example.com "$E/panel-cert/vpn.example.com" fullchain.pem privkey.pem 40
    out=$(printf '7\n5\n3\n1\n0\n0\n' | FAKE_RELOAD_FAIL=1 bash "$E/manager.sh" 2>&1)
    has 'a change the service did not take is said' 'did not take the new certificate, so the previous one was put back' "$out"
    lacks 'and not called done' 'Open links use it now' "$out"
    [[ $(file_fp) == "$old" && $(served_fp) == "$old" ]]; rc_is 'the file and the port agree on the previous one' 0 "$?"
    ok_if 'no copy is left behind' test ! -e "$E/cfg/.link-cert.prev"
    [[ $(find "$E/cfg/link-cert/pairs" -mindepth 1 -maxdepth 1 | wc -l) == 1 ]]; rc_is 'and only the pair in use is kept' 0 "$?"

    # A service from before this version would end on SIGHUP: it is not sent one.
    rm -f "$E/links/.reloadable"
    : > "$STUB_LOG"
    out=$(menu '7\n5\n3\n1\n0\n0\n')
    has 'an older service is named' 'still runs the version from before the last update' "$out"
    if grep -q 'reload darban-links' "$STUB_LOG"; then result 0 'and gets no reload'; else result 1 'and gets no reload'; fi
    kill -0 "$pid"; rc_is 'and keeps running' 0 "$?"

    # No link open, no service: the next link uses the certificate.
    stop_links_stub; sleep 0.3
    make_test_ca vpn.example.com "$E/panel-cert/vpn.example.com" fullchain.pem privkey.pem 50
    has 'without a running service it says when it applies' 'the next link uses this certificate' "$(menu '7\n5\n3\n1\n0\n0\n')"
}

test_link_certificate_screen() {
    # Two lines of state and four choices; Enter changes nothing; the rest is one level down.
    local out before
    echo vpn.example.com > "$E/cfg/domain"
    make_test_ca vpn.example.com "$E/le-own" fullchain.pem privkey.pem
    cp "$E/le-own/fullchain.pem" "$E/cfg/link-cert.pem"; cp "$E/le-own/privkey.pem" "$E/cfg/link-key.pem"
    before=$(sha256sum < "$E/cfg/link-cert.pem")
    out=$(menu '7\n5\n\n0\n0\n')
    has 'the question says what it is for' 'What do you want to do?' "$out"
    has 'Enter keeps the certificate' 'The current certificate stays.' "$out"
    [[ $(sha256sum < "$E/cfg/link-cert.pem") == "$before" ]]; rc_is 'and nothing changed' 0 "$?"
    has 'a certificate from elsewhere offers a trusted one' 'Get a trusted one' "$out"
    has 'other certificates are one choice' 'Use another certificate' "$out"
    lacks 'the count waits for Details' 'Recorded' "$out"
    lacks 'and so does the fingerprint' 'SHA-256' "$out"

    out=$(menu '7\n5\n4\n0\n0\n')
    has 'Details show the fingerprint' "$(file_fp)" "$out"
    has 'and the dates' 'Valid     from ' "$out"
    has 'and the count' 'Recorded' "$out"

    out=$(menu '7\n5\n3\n\n0\n0\n')
    has 'the second level names other tools' 'One another tool got (certbot, 3x-ui, acme.sh)' "$out"
    has 'and says there are two files' 'My own certificate files (fullchain and key)' "$out"
    out=$(menu '7\n5\n3\n4\n0\n0\n')
    has 'Back changes nothing' 'The current certificate stays.' "$out"
    out=$(menu '7\n5\n3\n3\n1\n0\n0\n')
    has 'switching to self-signed asks first' 'Switch the links to a self-signed certificate?' "$out"
    [[ $(sha256sum < "$E/cfg/link-cert.pem") == "$before" ]]; rc_is 'and No keeps the certificate' 0 "$?"
    out=$(menu '7\n5\n3\n3\n2\n0\n0\n')
    has 'Yes switches' 'Links use a self-signed certificate for vpn.example.com' "$out"
    has 'and Settings says so' 'self-signed, browser warning' "$(menu '7\n0\n0\n')"

    # This tool's own certificate: Renew now, with its renewal line; a private address has no Let's Encrypt row.
    mkdir -p "$E/le/live/darban-ovpn-links" "$E/le/renewal"
    cp "$E/le-own/"*.pem "$E/le/live/darban-ovpn-links/"
    echo 'authenticator = standalone' > "$E/le/renewal/darban-ovpn-links.conf"
    rm -f "$E/cfg/link-cert.pem" "$E/cfg/link-key.pem"
    ln -s "$E/le/live/darban-ovpn-links/fullchain.pem" "$E/cfg/link-cert.pem"; ln -s "$E/le/live/darban-ovpn-links/privkey.pem" "$E/cfg/link-key.pem"
    out=$(menu '7\n5\n\n0\n0\n')
    has 'its own certificate is offered a renewal' 'Renew now' "$out"
    has 'with how it stays valid' 'Renewal' "$out"
    echo 10.0.0.9 > "$E/cfg/domain"
    out=$(menu '7\n5\n\n0\n0\n')
    lacks 'a private address has no Let'"'"'s Encrypt row' 'Renew now' "$out"
    lacks 'nor a request' 'Get a trusted one' "$out"
}

test_certbot_hook_reloads_the_link_service() {
    # After a renewal, certbot's hook reloads the link service, so a download in progress finishes. An older hook
    # that restarted it is moved to the reload.
    local conf=$E/le/renewal/darban-ovpn-links.conf
    start_links_stub
    echo vpn.example.com > "$E/cfg/domain"
    make_test_ca vpn.example.com "$E/le/live/darban-ovpn-links" fullchain.pem privkey.pem
    mkdir -p "$E/le/renewal"
    printf 'authenticator = standalone\nrenew_hook = systemctl try-restart darban-links.service\n' > "$conf"
    menu '5\nalice\n1\n1\n0\n' >/dev/null
    grep -qx "renew_hook = $E/sbin/darban reload-links" "$conf"; rc_is 'an old hook is moved to the reload' 0 "$?"
    if grep -q 'try-restart' "$conf"; then result 0 'the restart is gone'; else result 1 'the restart is gone'; fi
    printf 'authenticator = standalone\nrenew_hook = /usr/local/bin/my-own-hook\n' > "$conf"
    menu '6\n1\n2\n0\n' >/dev/null
    menu '5\nalice\n1\n1\n0\n' >/dev/null
    grep -qx 'renew_hook = /usr/local/bin/my-own-hook' "$conf"; rc_is 'a hook someone else set stays' 0 "$?"

    # The hook itself: a reload for a service that can take one, nothing when no link is open.
    : > "$STUB_LOG"
    bash "$E/manager.sh" reload-links </dev/null >/dev/null 2>&1; rc_is 'reload-links succeeds' 0 "$?"
    grep -q 'reload darban-links.service' "$STUB_LOG"; rc_is 'and reloads the running service' 0 "$?"
    menu '6\n1\n2\n0\n' >/dev/null
    stop_links_stub; sleep 0.3
    : > "$STUB_LOG"
    bash "$E/manager.sh" reload-links </dev/null >/dev/null 2>&1; rc_is 'with no service running it does nothing, and succeeds' 0 "$?"
    if grep -Eq 'systemctl (reload|restart) darban-links' "$STUB_LOG"; then result 0 'no reload or restart'; else result 1 'no reload or restart'; fi
}

test_a_kept_link_certificate_is_used_again() {
    # A certificate this tool got before a removal is taken back without a question or a new request.
    local out
    start_links_stub
    echo vpn.example.com > "$E/cfg/domain"
    : > "$E/cfg/.server-setup-started"
    make_test_ca vpn.example.com "$E/le/live/darban-ovpn-links" fullchain.pem privkey.pem
    printf '#!/usr/bin/env bash\nif [[ $1 == --version ]]; then echo "certbot 5.9.0"; exit 0; fi\necho "certbot $*" >> "$STUB_LOG"; exit 0\n' > "$E/bin/certbot"
    chmod +x "$E/bin/certbot"
    out=$(menu '5\nalice\n1\n1\n0\n')
    has 'the kept certificate is used' "Links use the Let's Encrypt certificate this server got earlier" "$out"
    lacks 'without the question' "Get a free Let's Encrypt certificate?" "$out"
    if grep -q '^certbot' "$STUB_LOG" 2>/dev/null; then result 0 'and without asking Let'"'"'s Encrypt'; else result 1 'and without asking Let'"'"'s Encrypt'; fi
    cmp -s "$E/cfg/link-cert.pem" "$E/le/live/darban-ovpn-links/fullchain.pem"; rc_is 'the links use a copy of it' 0 "$?"
    [[ $(cat "$E/cfg/link-cert/current/kind") == letsencrypt ]]; rc_is 'which says where it came from' 0 "$?"
    grep -qx 'certbot_cert darban-ovpn-links' "$E/cfg/.server-setup-started"; rc_is 'it is recorded again, for a later removal' 0 "$?"
    has 'the link is made' "https://vpn.example.com:$LINK_TEST_PORT/l/" "$out"
    menu '6\n1\n2\n0\n' >/dev/null

    # A kept certificate for another address is named, so nobody wonders why a new one is asked for.
    echo other.example.com > "$E/cfg/domain"
    rm -f "$E/cfg/link-cert.pem" "$E/cfg/link-key.pem"
    has 'a kept certificate for another address says so' 'is for vpn.example.com, not other.example.com' "$(menu '5\nalice\n1\n2\n1\n0\n')"

    # Without certbot's renewal file, one that ends before a link says so, in hours.
    echo vpn.example.com > "$E/cfg/domain"
    rm -f "$E/cfg/link-cert.pem" "$E/cfg/link-key.pem"
    make_test_ca vpn.example.com "$E/le/live/darban-ovpn-links" fullchain.pem privkey.pem 1
    has 'a kept certificate that ends too soon names the link' 'ends in less than 25 hours, sooner than a link may last' "$(menu '5\nalice\n1\n2\n1\n0\n')"
    stop_links_stub
}

test_link_certificate_renews_and_counts_the_weekly_limit() {
    local out next
    start_links_stub
    echo vpn.example.com > "$E/cfg/domain"
    : > "$E/cfg/.server-setup-started"
    # A certificate of an earlier request that ends within a day: it is renewed, not requested anew.
    make_test_ca vpn.example.com "$E/le/live/darban-ovpn-links" fullchain.pem privkey.pem 1
    mkdir -p "$E/le/renewal"; echo 'authenticator = standalone' > "$E/le/renewal/darban-ovpn-links.conf"
    printf '#!/usr/bin/env bash\nif [[ $1 == --version ]]; then echo "certbot 5.9.0"; exit 0; fi\necho "certbot $*" >> "$STUB_LOG"; exit 0\n' > "$E/bin/certbot"
    chmod +x "$E/bin/certbot"
    out=$(menu '5\nalice\n1\n1\n0\n')
    grep -q 'certbot renew --non-interactive --cert-name darban-ovpn-links' "$STUB_LOG"; rc_is 'an existing certificate is renewed' 0 "$?"
    if grep -q 'certbot certonly' "$STUB_LOG"; then result 0 'and not requested anew'; else result 1 'and not requested anew'; fi
    has 'a kept certificate that ends too soon is renewed' 'ends sooner than a link may last. Renewing it' "$out"
    lacks 'without a question' "Renew the Let's Encrypt certificate this server got earlier?" "$out"
    has 'a renewal that changed nothing says so' 'Not due for renewal yet' "$out"
    ok_if 'and nothing is recorded' test ! -s "$E/varlib/link-certificates.log"
    menu '6\n1\n2\n0\n' >/dev/null

    # A renewal that brings a new certificate is named, and recorded as a renewal.
    rm -f "$E/cfg/link-cert.pem" "$E/cfg/link-key.pem"
    make_test_ca vpn.example.com "$E/renewed" fullchain.pem privkey.pem
    printf '#!/usr/bin/env bash\nif [[ $1 == --version ]]; then echo "certbot 5.9.0"; exit 0; fi\necho "certbot $*" >> "$STUB_LOG"\ncp "%s"/*.pem "%s"/\n' \
        "$E/renewed" "$E/le/live/darban-ovpn-links" > "$E/bin/certbot"
    out=$(menu '5\nalice\n1\n1\n0\n')
    has 'a real renewal is named' 'Renewed: the certificate for vpn.example.com is valid until' "$out"
    grep -q ' vpn.example.com renew$' "$E/varlib/link-certificates.log"; rc_is 'and recorded as a renewal' 0 "$?"
    has 'Settings counts it apart' '0 new, 1 renewed' "$(menu '7\n5\n4\n0\n0\n')"
    menu '6\n1\n2\n0\n' >/dev/null
    : > "$E/varlib/link-certificates.log"

    # A new request: certbot writes a new certificate, and the tool records it.
    rm -rf "$E/le/live/darban-ovpn-links" "$E/le/renewal" "$E/cfg/link-cert.pem" "$E/cfg/link-key.pem"
    make_test_ca vpn.example.com "$E/new-le" fullchain.pem privkey.pem
    printf '#!/usr/bin/env bash\nif [[ $1 == --version ]]; then echo "certbot 5.9.0"; exit 0; fi\necho "certbot $*" >> "$STUB_LOG"\nmkdir -p "%s"; cp "%s"/*.pem "%s"/\n' \
        "$E/le/live/darban-ovpn-links" "$E/new-le" "$E/le/live/darban-ovpn-links" > "$E/bin/certbot"
    out=$(menu '5\nalice\n1\n1\n1\n0\n')
    has 'a new certificate is named' "New certificate from Let's Encrypt for vpn.example.com, valid until" "$out"
    grep -q -- "--deploy-hook $E/sbin/darban reload-links" "$STUB_LOG"; rc_is 'certbot is told to reload the link service, not restart it' 0 "$?"
    grep -q ' vpn.example.com new$' "$E/varlib/link-certificates.log"; rc_is 'and recorded as new' 0 "$?"
    out=$(menu '7\n5\n4\n0\n0\n')
    has 'Settings counts it' '1 new, 0 renewed in the last 7 days, by this tool for vpn.example.com' "$out"
    has 'and says who keeps the real count' "Let's Encrypt keeps the real count" "$out"
    has 'with the dates of the certificate' 'Valid     from ' "$out"
    # v1.0.0-rc.8 reads the first two fields; a line with the kind still counts there.
    [[ $(awk -v host=vpn.example.com '$2 == host && $1 ~ /^[0-9]+$/' "$E/varlib/link-certificates.log" | wc -l) == 1 ]]; rc_is 'the record still reads in v1.0.0-rc.8' 0 "$?"
    menu '6\n1\n2\n0\n' >/dev/null

    # Five this week by this server's record: only a warning, since Let's Encrypt keeps the count.
    rm -rf "$E/le/live/darban-ovpn-links" "$E/cfg/link-cert.pem" "$E/cfg/link-key.pem"
    for next in 1 2 3 4; do echo "$(( $(date -u +%s) - next * 600 )) vpn.example.com" >> "$E/varlib/link-certificates.log"; done
    : > "$STUB_LOG"
    out=$(menu '5\nalice\n1\n1\n1\n0\n')
    has 'the weekly limit is named' 'This server recorded 5 new certificates for vpn.example.com in the last 7 days' "$out"
    has 'with the time it may refuse until' 'so it may refuse until about' "$out"
    grep -q 'certbot certonly' "$STUB_LOG"; rc_is 'the request is still sent' 0 "$?"
    has 'Settings shows old lines as unknown' '2 new, 0 renewed, 4 of unknown kind' "$(menu '7\n5\n4\n0\n0\n')"
    has 'the link is made' "https://vpn.example.com:$LINK_TEST_PORT/l/" "$out"
    menu '6\n1\n2\n0\n' >/dev/null

    # Let's Encrypt refusing for the limit: its time is shown.
    rm -rf "$E/le/live/darban-ovpn-links" "$E/cfg/link-cert.pem" "$E/cfg/link-key.pem"
    : > "$E/varlib/link-certificates.log"
    printf '#!/usr/bin/env bash\nif [[ $1 == --version ]]; then echo "certbot 5.9.0"; exit 0; fi\necho "An unexpected error occurred: too many certificates (5) already issued for this exact set of identifiers in the last 168h0m0s, retry after 2026-11-12 04:12:00 UTC"; exit 1\n' > "$E/bin/certbot"
    has 'a refusal for the limit gives its time' 'The next one can be issued after 2026-11-12 04:12:00 UTC' "$(menu '5\nalice\n1\n1\n1\n0\n')"
    stop_links_stub
}

test_link_uses_a_certificate_already_on_the_server() {
    local out before
    start_links_stub
    echo vpn.example.com > "$E/cfg/domain"
    make_test_ca vpn.example.com "$E/panel-cert/vpn.example.com" fullchain.pem privkey.pem
    out=$(menu '5\nalice\n1\n1\n1\n0\n')
    has 'a trusted certificate already here is offered first' 'This server already has a trusted certificate for vpn.example.com' "$out"
    has 'and the link is made with it' "https://vpn.example.com:$LINK_TEST_PORT/l/" "$out"
    cmp -s "$E/cfg/link-cert.pem" "$E/panel-cert/vpn.example.com/fullchain.pem"; rc_is 'the link service gets a copy it can read' 0 "$?"
    ok_if 'and a link certificate is no longer self-signed' test -s "$E/cfg/link-cert.source"
    lacks 'no browser warning note' 'The note tells the person' "$out"
    lacks 'and no note in the block' $'\nNote:\n' "$out"
    has 'Settings names where it came from' 'trusted' "$(menu '7\n0\n0\n')"
    menu '6\n1\n2\n0\n' >/dev/null

    # Renewed where it lives: the next link takes the new one, without a question.
    make_test_ca vpn.example.com "$E/panel-cert/vpn.example.com" fullchain.pem privkey.pem
    out=$(menu '5\nalice\n1\n1\n0\n')
    has 'a renewal there reaches the links' 'links use the new one' "$out"
    cmp -s "$E/cfg/link-cert.pem" "$E/panel-cert/vpn.example.com/fullchain.pem"; rc_is 'the new one is copied' 0 "$?"
    menu '6\n1\n2\n0\n' >/dev/null

    # A renewal seen half way, a new certificate but still the old key, is refused, and the pair in use stays.
    before=$(sha256sum < "$E/cfg/link-cert.pem")
    make_test_ca vpn.example.com "$E/half" fullchain.pem privkey.pem
    cp "$E/half/fullchain.pem" "$E/panel-cert/vpn.example.com/fullchain.pem"
    out=$(menu '5\nalice\n1\n1\n0\n')
    lacks 'a certificate without its new key is not taken' 'links use the new one' "$out"
    [[ $(sha256sum < "$E/cfg/link-cert.pem") == "$before" ]]; rc_is 'and the pair in use stays as it was' 0 "$?"
    cert_key_pair_ok() { [[ $(openssl x509 -in "$E/cfg/link-cert.pem" -noout -pubkey) == "$(openssl pkey -in "$E/cfg/link-key.pem" -pubout)" ]]; }
    cert_key_pair_ok; rc_is 'its certificate and key still belong together' 0 "$?"
    menu '6\n1\n2\n0\n' >/dev/null
    cp "$E/half/privkey.pem" "$E/panel-cert/vpn.example.com/privkey.pem"

    # A file chosen by hand: a key that does not belong is refused.
    make_test_ca vpn.example.com "$E/other" cert.pem cert.key
    out=$(menu "7\n5\n3\n2\n$E/other/cert.pem\n$E/panel-cert/vpn.example.com/privkey.pem\n0\n0\n")
    has 'a key from another certificate is refused' 'does not belong to that certificate' "$out"
    out=$(menu "7\n5\n3\n2\n$E/other/cert.pem\n\n0\n0\n")
    has 'the key next to it is suggested and used' 'Links use the trusted certificate from' "$out"
    cmp -s "$E/cfg/link-cert.pem" "$E/other/cert.pem"; rc_is 'the chosen file is used' 0 "$?"
    stop_links_stub
}

test_a_renewal_elsewhere_reaches_an_open_link() {
    # A certificate taken from another tool is renewed there without a word to this one. The five-minute
    # check gives it to the open links, and never one that is half written.
    local out old new from=$E/panel-cert/vpn.example.com
    start_links_stub
    echo vpn.example.com > "$E/cfg/domain"
    make_test_ca vpn.example.com "$from" fullchain.pem privkey.pem
    menu '5\nalice\n1\n1\n1\n0\n' >/dev/null
    sleep 0.5
    old=$(file_fp)
    [[ -n $old && $(served_fp) == "$old" ]]; rc_is 'an open link serves the copy' 0 "$?"
    make_test_ca vpn.example.com "$from" fullchain.pem privkey.pem 40
    mgr sweep >/dev/null
    new=$(file_fp)
    [[ $new != "$old" ]] && cmp -s "$E/cfg/link-cert.pem" "$from/fullchain.pem"; rc_is 'the check copies the renewed one' 0 "$?"
    [[ $(served_fp) == "$new" ]]; rc_is 'and the open link serves it' 0 "$?"
    # Seen half way: the certificate without its key, then a file cut short.
    make_test_ca vpn.example.com "$E/half" fullchain.pem privkey.pem 50
    cp "$E/half/fullchain.pem" "$from/fullchain.pem"
    out=$(mgr sweep)
    [[ $(file_fp) == "$new" && $(served_fp) == "$new" ]] && pair_matches; rc_is 'one without its new key is not taken' 0 "$?"
    lacks 'and nothing is said of it every five minutes' 'certificate' "$out"
    cp "$E/half/privkey.pem" "$from/privkey.pem"
    head -c 200 "$E/half/fullchain.pem" > "$from/fullchain.pem"
    mgr sweep >/dev/null
    [[ $(file_fp) == "$new" ]] && pair_matches; rc_is 'nor one that cannot be read' 0 "$?"
    # A change of settings that waits is not disturbed.
    cp "$E/half/fullchain.pem" "$from/fullchain.pem"
    mkdir -p "$E/varlib/settings/pending"
    mgr sweep >/dev/null
    [[ $(file_fp) == "$new" ]]; rc_is 'nor any while a change waits' 0 "$?"
    rm -rf "$E/varlib/settings/pending"
    # Without an open link nothing is copied: the next link takes it.
    menu '6\n1\n2\n0\n' >/dev/null
    new=$(file_fp)
    make_test_ca vpn.example.com "$from" fullchain.pem privkey.pem 45
    mgr sweep >/dev/null
    [[ $(file_fp) == "$new" ]]; rc_is 'with no link open the check leaves it' 0 "$?"
    stop_links_stub
}

test_link_names_a_cloudflare_origin_certificate() {
    local out
    start_links_stub
    echo other.example.com > "$E/cfg/domain"
    mkdir -p "$E/acme/other.example.com_ecc"
    openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes -keyout "$E/acme/other.example.com_ecc/other.example.com.key" \
        -out "$E/acme/other.example.com_ecc/fullchain.cer" -days 300 \
        -subj '/O=CloudFlare, Inc./OU=CloudFlare Origin SSL Certificate Authority/CN=CloudFlare Origin Certificate' \
        -addext subjectAltName=DNS:other.example.com >/dev/null 2>&1
    out=$(menu '5\nalice\n1\n2\n1\n0\n')
    has 'a Cloudflare Origin certificate is named' 'is a Cloudflare Origin certificate' "$out"
    has 'with the reason it is not used' 'it passes only web traffic and OpenVPN is not that, over TCP either' "$out"
    has "and Let's Encrypt is offered instead" "Get a free Let's Encrypt certificate?" "$out"
    if [[ -s $E/cfg/link-cert.source ]]; then result 0 'it is not used'; else result 1 'it is not used'; fi
    stop_links_stub
}

test_setup_installs_certbot_for_links() {
    local out rc started asked
    prepare_blank_server
    : > "$STUB_LOG"
    setup_run --host vpn.example.com --port 21194 --yes >/dev/null
    grep -q -- '-y -q --no-install-recommends install certbot' "$STUB_LOG"; rc_is 'a hostname gets Ubuntu certbot during setup' 0 "$?"
    grep -Eq '^== certbot from apt: [0-9]+ s, exit 0$' "$E/setup.log"; rc_is 'the log says how long certbot from apt took' 0 "$?"
    grep -qx 'package certbot' "$E/cfg/.server-setup-started"; rc_is 'and it is recorded for removal' 0 "$?"
    prepare_blank_server_again
    : > "$STUB_LOG"
    # Like the real apt-cache, it goes on writing after the Candidate line. A reader that stops there kills it
    # with SIGPIPE, and under pipefail the whole setup stopped right after "OpenVPN ... installed".
    printf '#!/usr/bin/env bash\necho "apt-cache $*" >> "$STUB_LOG"\nprintf "certbot:\\n  Installed: (none)\\n  Candidate: 2.9.0-1\\n"\nsleep 0.3\nfor i in $(seq 300); do echo "     2.9.0-1 500 http://archive.ubuntu.com/ubuntu noble/universe amd64 Packages"; done\n' > "$E/bin/apt-cache"
    out=$(setup_run --host 203.0.113.9 --port 21194 --yes); rc=$?
    rc_is 'a public IP finishes the setup' 0 "$rc"
    grep -qx setup_complete "$E/cfg/.server-setup-started"; rc_is 'and records it as complete' 0 "$?"
    grep -q 'snap install --classic certbot' "$STUB_LOG"; rc_is 'a public IP gets the Certbot snap, new enough for it' 0 "$?"
    grep -qx 'snap certbot' "$E/cfg/.server-setup-started"; rc_is 'also recorded' 0 "$?"
    grep -Eq '^== certbot from the snap store: [0-9]+ s, exit 0$' "$E/setup.log"; rc_is 'the log says how long the snap took' 0 "$?"
    started=$(grep -n '^systemctl restart openvpn-server@server.service' "$STUB_LOG" | head -n 1 | cut -d: -f1)
    asked=$(grep -n '^snap install' "$STUB_LOG" | head -n 1 | cut -d: -f1)
    [[ -n $started && -n $asked ]] && (( started < asked )); rc_is 'OpenVPN is started before the snap store is asked' 0 "$?"
    lacks 'and the screen does not' '== certbot' "$out"
    prepare_blank_server_again
    : > "$E/setup.log"
    # The snap from the run above is gone, so this install really fails.
    rm -f -- "$E/snapd/certbot"
    out=$(FAKE_SNAP_RC=1 setup_run --host 203.0.113.9 --port 21194 --yes); rc=$?
    rc_is 'a failed certbot install is no failure of the setup' 0 "$rc"
    has 'the screen says it was not installed' '[6/6] Installing certbot for trusted links: not installed now' "$out"
    has 'and that OpenVPN runs' 'OpenVPN is running on UDP 21194' "$out"
    lacks 'and offers nothing to undo' 'To undo everything' "$out"
    if grep -qx 'snap certbot' "$E/cfg/.server-setup-started"; then result 0 'a certbot that did not come is not recorded'; else result 1 'a certbot that did not come is not recorded'; fi
    grep -qx setup_complete "$E/cfg/.server-setup-started"; rc_is 'a failed certbot install does not stop the setup' 0 "$?"
    grep -Eq '^== certbot from the snap store: [0-9]+ s, exit 1$' "$E/setup.log"; rc_is 'the log shows the failed snap and its time' 0 "$?"
    prepare_blank_server_again
    : > "$STUB_LOG"
    out=$(setup_run --host 192.168.1.10 --port 21194 --yes)
    if grep -q 'certbot' "$STUB_LOG"; then result 0 'a private address gets no certbot'; else result 1 'a private address gets no certbot'; fi
    has 'and has five steps' '[5/5] Starting OpenVPN' "$out"
    lacks 'none of them for certbot' 'certbot' "$out"
    prepare_blank_server_again
    out=$(INSTALLED_PKGS=certbot setup_run --host vpn.example.com --port 21194 --yes)
    has 'a certbot already there needs no step either' '[5/5] Starting OpenVPN' "$out"
    lacks 'and the plan does not say it is installed' 'certbot' "$out"
}

setup_interrupted() {
    # setup_interrupted <text>: a setup on a public address that gets Ctrl+C once its log holds this text. 1: stopped.
    : > "$E/setup.log"
    timeout 60 python3 - "$E/setup/server-setup.sh" "$E/setup.log" "$1" 2>&1 <<'PY'
import os, signal, subprocess, sys, time
# Its own process group, as in a terminal, and SIGINT at its default even when the tests run in the background.
setup = subprocess.Popen(['bash', sys.argv[1], '--host', '203.0.113.9', '--port', '21194', '--yes'], stdin=subprocess.DEVNULL,
                         start_new_session=True, preexec_fn=lambda: signal.signal(signal.SIGINT, signal.SIG_DFL))
while setup.poll() is None and sys.argv[3] not in open(sys.argv[2]).read():
    time.sleep(0.1)
time.sleep(0.5)
if setup.poll() is None:
    os.killpg(setup.pid, signal.SIGINT)
sys.exit(1 if setup.wait() else 0)
PY
}
test_setup_stopped_half_way_says_how_to_go_on() {
    # Ctrl+C while the packages are installed, before OpenVPN runs.
    local out rc
    prepare_blank_server
    sed -i '1a if [[ " $* " == *" -y -q "* ]]; then sleep 20; fi' "$E/bin/apt-get"
    out=$(setup_interrupted '== apt install: started'); rc=$?
    rc_is 'the setup was stopped' 1 "$rc"
    has 'it says the setup did not finish' 'The setup did not finish' "$out"
    has 'how to go on' 'run the same command' "$out"
    has 'and how to undo it' "$SETUP_ROOT/lib/remove-server.sh --yes" "$out"
    lacks 'and not that OpenVPN runs' 'OpenVPN is set up and running' "$out"
    if grep -qx setup_complete "$E/cfg/.server-setup-started"; then result 0 'it is not recorded as finished'; else result 1 'it is not recorded as finished'; fi
}
test_setup_stopped_at_certbot_is_a_finished_one() {
    # Ctrl+C between the two tries of the snap store: OpenVPN runs, so nothing is to be continued or undone.
    local out rc
    prepare_blank_server
    out=$(FAKE_SNAP_RC=1 DARBAN_SNAP_RETRY_DELAY=20 setup_interrupted 'trying once more'); rc=$?
    rc_is 'the setup was stopped' 1 "$rc"
    has 'it says OpenVPN runs' 'OpenVPN is set up and running' "$out"
    lacks 'and not that the setup did not finish' 'The setup did not finish' "$out"
    lacks 'nor how to undo it' 'To undo everything' "$out"
    grep -qx setup_complete "$E/cfg/.server-setup-started"; rc_is 'it is recorded as finished' 0 "$?"
    ok_if 'and its server stays' test -s "$E/server/server.conf"
}

fake_snap() {
    # A snapd that remembers what it installed. FAKE_SNAP_RC fails every install; FAKE_SNAP_ONCE fails the first
    # one only; FAKE_SNAP_LATE fails the command but the snap arrives anyway; FAKE_SNAP_DOING shows a change in
    # progress, which a watch finishes. FAKE_SNAPD_DOWN is a snapd that does not answer.
    # An install with --no-wait gives change 8 at once, which "snap watch 8" finishes; FAKE_SNAP_SLOW: it never does,
    # and only "snap abort 8" ends it, undone, with no certbot.
    mkdir -p "$E/snapd"
    printf '#!/usr/bin/env bash\ndir=%q\n' "$E/snapd" > "$E/bin/snap"
    cat >> "$E/bin/snap" <<'STUB'
echo "snap $*" >> "$STUB_LOG"
case $1 in
    version) if [[ -n ${FAKE_SNAPD_DOWN:-} ]]; then printf 'snap    2.70\nsnapd   unavailable\nseries  -\n'; else printf 'snap    2.70\nsnapd   2.70\nseries  16\n'; fi ;;
    list) [[ -e $dir/$2 ]] ;;
    install)
        name=${!#}
        if [[ " $* " == *" --no-wait "* ]]; then echo Doing > "$dir/.change-8"; echo 8; exit 0; fi
        if [[ -n ${FAKE_SNAP_LATE:-} ]]; then touch "$dir/$name"; exit 1; fi
        if [[ -n ${FAKE_SNAP_ONCE:-} && ! -e $dir/.failed-once ]]; then touch "$dir/.failed-once"; exit 1; fi
        if [[ ${FAKE_SNAP_RC:-0} != 0 ]]; then exit "$FAKE_SNAP_RC"; fi
        touch "$dir/$name" ;;
    changes)
        if [[ -n ${FAKE_SNAP_DOING:-} ]]; then printf 'ID  Status  Spawn  Ready  Summary\n7   Doing   today  -      Install "certbot" snap\n'; fi
        if [[ -e $dir/.change-8 ]]; then printf 'ID  Status  Spawn  Ready  Summary\n8   %s   today  -      Install "certbot" snap\n' "$(cat "$dir/.change-8")"; fi ;;
    watch)
        if [[ $2 == 8 ]]; then
            case $(cat "$dir/.change-8") in
                Doing) if [[ -n ${FAKE_SNAP_SLOW:-} ]]; then sleep 37; exit 1; fi; touch "$dir/certbot"; echo Done > "$dir/.change-8" ;;
                Abort) echo Undone > "$dir/.change-8" ;;
            esac
            exit 0
        fi
        if [[ -n ${FAKE_SNAP_DOING:-} ]]; then touch "$dir/certbot"; fi ;;
    abort) if [[ $2 == 8 && $(cat "$dir/.change-8") == Doing ]]; then echo Abort > "$dir/.change-8"; fi ;;
    remove) rm -f "$dir/$2" ;;
    *) exit 0 ;;
esac
STUB
    chmod +x "$E/bin/snap"
}

snap_try() { : > "$STUB_LOG"; (source "$REPO/lib/common.sh"; darban_snap_install_certbot "$E/record") >/dev/null 2>&1; }
snap_installs() { grep -c '^snap install' "$STUB_LOG"; }
test_certbot_snap_is_owned_only_when_installed_here() {
    local record=$E/record rc out
    fake_snap
    : > "$record"
    snap_try; rc_is 'a missing snap is installed' 0 "$?"
    grep -qx 'snap certbot' "$record"; rc_is 'and recorded for removal' 0 "$?"
    : > "$record"
    snap_try; rc=$?
    rc_is 'a snap already there is fine' 0 "$rc"
    [[ $(snap_installs) == 0 ]] && grep -q '^snap refresh certbot' "$STUB_LOG"; rc_is 'it is refreshed, not installed again' 0 "$?"
    if grep -q 'snap certbot' "$record"; then result 0 'and never recorded as ours'; else result 1 'and never recorded as ours'; fi
    rm -f "$E/snapd/certbot"
    FAKE_SNAP_ONCE=1 snap_try; rc_is 'one failure is tried once more' 0 "$?"
    [[ $(snap_installs) == 2 ]] && grep -qx 'snap certbot' "$record"; rc_is 'twice, then recorded' 0 "$?"
    rm -f "$E/snapd/certbot"; : > "$record"
    FAKE_SNAP_LATE=1 snap_try; rc_is 'an install that finished after the command gave up counts' 0 "$?"
    [[ $(snap_installs) == 1 ]] && grep -qx 'snap certbot' "$record"; rc_is 'no second install, and it is recorded' 0 "$?"
    rm -f "$E/snapd/certbot"; : > "$record"
    FAKE_SNAP_RC=1 FAKE_SNAP_DOING=1 snap_try; rc_is 'a change in progress is waited for' 0 "$?"
    [[ $(snap_installs) == 1 ]] && grep -q '^snap watch' "$STUB_LOG" && grep -qx 'snap certbot' "$record"; rc_is 'not asked for again, and recorded' 0 "$?"
    rm -f "$E/snapd/certbot"; : > "$record"
    FAKE_SNAP_RC=1 snap_try; rc_is 'a snap that never comes is a failure' 1 "$?"
    [[ $(snap_installs) == 2 && ! -s $record ]]; rc_is 'after two tries, with nothing recorded' 0 "$?"
    rm -f "$record"
    snap_try; rc_is 'without a record file it still installs' 0 "$?"
    ok_if 'and writes no record' test ! -e "$record"
    # A snapd that does not answer: no install that waits out its time, and a reason.
    rm -f "$E/snapd/certbot"; : > "$record"
    : > "$STUB_LOG"
    out=$( (source "$REPO/lib/common.sh"; FAKE_SNAPD_DOWN=1 darban_snap_install_certbot "$record") 2>&1 ); rc=$?
    rc_is 'a snapd that does not answer is a failure at once' 1 "$rc"
    [[ $(snap_installs) == 0 && ! -s $record ]]; rc_is 'with no install tried and nothing recorded' 0 "$?"
    has 'and it says why' 'snapd does not answer on this server' "$out"
}

test_old_certbot_is_not_used_for_an_ip() {
    local out
    start_links_stub
    echo 203.0.113.9 > "$E/cfg/domain"
    printf '#!/usr/bin/env bash\nif [[ $1 == --version ]]; then echo "certbot 4.0.0"; exit 0; fi\necho "certbot $*" >> "$STUB_LOG"; exit 0\n' > "$E/bin/certbot"
    fake_snap
    chmod +x "$E/bin/certbot"
    out=$(printf '5\nalice\n1\n1\n1\n0\n' | FAKE_SNAP_RC=1 bash "$E/manager.sh" 2>&1)
    if grep -q '^certbot certonly' "$STUB_LOG"; then result 0 'certbot 4.0 is never asked for an IP'; else result 1 'certbot 4.0 is never asked for an IP'; fi
    grep -q 'snap install --classic certbot' "$STUB_LOG"; rc_is 'the Certbot snap is tried instead' 0 "$?"
    grep -Eq 'certbot from the snap store: [0-9]+ s, exit 1$' "$STUB_LOG"; rc_is 'the journal says how long the failed snap took' 0 "$?"
    lacks 'and the screen does not' 's, exit 1' "$out"
    has 'a failed install falls back to a working link' "https://203.0.113.9:$LINK_TEST_PORT/l/" "$out"
    menu '6\n1\n2\n0\n' >/dev/null
    # Without snap there is no way to a new enough certbot: acme.sh is the way, and a download whose SHA-256 is not
    # the one written in the tool is refused before anything of it runs.
    rm -f "$E/cfg/link-cert.pem" "$E/cfg/link-key.pem"
    sed -i 's/^have_snap() {.*/have_snap() { false; }/' "$E/lib/modules/certs.sh"
    fake_apt_cache 2.9.0-1ubuntu1
    fake_curl_download 'not the acme.sh release'
    : > "$STUB_LOG"
    out=$(menu '5
alice
1
1
1
0
')
    has 'without snap it says why acme.sh gets it' 'This server has no snap for certbot 5.3 or newer, so acme.sh 3.1.6 gets it.' "$out"
    grep -q 'curl .*https://raw.githubusercontent.com/acmesh-official/acme.sh/807da6498377ee5e0cf43a78091f46f12dc59a89/acme.sh' "$STUB_LOG"; rc_is 'acme.sh is its one file at the commit of the 3.1.6 tag' 0 "$?"
    has 'a wrong SHA-256 is refused' 'does not have the SHA-256 this tool knows for version 3.1.6' "$out"
    ok_if 'and nothing of it is installed' test ! -e "$E/acme-home/acme.sh-3.1.6"
    has 'and it says what to do' 'If it fails again, update Darban' "$out"
    ok_if 'no folder is left that Remove everything would not know of' test ! -e "$E/acme-home"
    if grep -q '^acme_sh' "$E/cfg/.server-setup-started" 2>/dev/null; then result 0 'nor recorded'; else result 1 'nor recorded'; fi
    if grep -q 'pip\|venv\|get.acme.sh' "$STUB_LOG"; then result 0 'nothing comes from the Python Package Index or get.acme.sh'; else result 1 'nothing comes from the Python Package Index or get.acme.sh'; fi
    has 'the link still works' "https://203.0.113.9:$LINK_TEST_PORT/l/" "$out"
    stop_links_stub
}

# ---------- certificate options: the staging test, and acme.sh on a server without snap ----------
fake_apt_cache() {
    # fake_apt_cache <candidate|none>: what apt would install of certbot.
    printf '#!/usr/bin/env bash\necho "apt-cache $*" >> "$STUB_LOG"\nprintf "certbot:\\n  Installed: (none)\\n  Candidate: %s\\n"\n' "${1/none/(none)}" > "$E/bin/apt-cache"
    chmod +x "$E/bin/apt-cache"
}
fake_curl_download() {
    # fake_curl_download <content>: a download writes this text where -o says, whatever was asked.
    printf '#!/usr/bin/env bash\necho "curl $*" >> "$STUB_LOG"\nwhile (( $# )); do if [[ $1 == -o ]]; then printf "%%s\\n" %q > "$2"; shift; fi; shift; done\n' "$1" > "$E/bin/curl"
    chmod +x "$E/bin/curl"
}
pair_for() {
    # pair_for <host> <dir>: a certificate and key for a hostname or an IP address in dir, as fullchain.pem and
    # privkey.pem.
    local san=DNS:$1
    [[ $1 =~ ^[0-9.]+$ ]] && san=IP:$1
    mkdir -p "$2"
    openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes -keyout "$2/privkey.pem" -out "$2/fullchain.pem" \
        -days 30 -subj "/CN=$1" -addext "subjectAltName=$san" >/dev/null 2>&1
}
fake_staging_certbot() {
    # A certbot 2.9 that, asked with --test-cert, puts a test pair under the name it is given, and deletes a name.
    pair_for vpn.example.com "$E/staging-src"
    printf '#!/usr/bin/env bash\nE=%q\n' "$E" > "$E/bin/certbot"
    cat >> "$E/bin/certbot" <<'STUB'
if [[ $1 == --version ]]; then echo "certbot 2.9.0"; exit 0; fi
echo "certbot $*" >> "$STUB_LOG"
name='' args=" $* "
while (( $# )); do if [[ $1 == --cert-name ]]; then name=$2; fi; shift; done
case $args in
    *" delete "*) rm -rf "$E/le/live/$name" "$E/le/renewal/$name.conf" ;;
    *" certonly "*)
        [[ -n ${FAKE_CERTBOT_FAIL:-} ]] && exit 1
        mkdir -p "$E/le/live/$name" "$E/le/renewal"
        cp "$E/staging-src/"*.pem "$E/le/live/$name/"
        printf '[renewalparams]\nauthenticator = standalone\n' > "$E/le/renewal/$name.conf" ;;
esac
exit 0
STUB
    chmod +x "$E/bin/certbot"
}
fake_acme_sh() {
    # The pinned acme.sh as if this tool had installed it: it records what it is asked, "issues" the pair of
    # $E/acme-src for the address it is given, writes it where --install-cert says, and skips a renewal that is not
    # due (exit 2), as acme.sh does.
    local bin=$E/acme-home/acme.sh-3.1.6/acme.sh
    mkdir -p "${bin%/*}"
    printf '#!/usr/bin/env bash\nE=%q\n' "$E" > "$bin"
    cat >> "$bin" <<'STUB'
echo "acme.sh $*" >> "$STUB_LOG"
home='' host='' full='' key='' cmd=''
while (( $# )); do
    case $1 in
        --config-home) home=$2; shift ;;
        -d) host=$2; shift ;;
        --fullchain-file) full=$2; shift ;;
        --key-file) key=$2; shift ;;
        --issue|--renew|--install-cert|--cron) cmd=$1 ;;
    esac
    shift
done
case $cmd in
    --issue)
        [[ -n ${FAKE_ACME_FAIL:-} ]] && { echo 'Verify error: Invalid response from http://x/.well-known' ; exit 1; }
        mkdir -p "$home/${host}_ecc"; cp "$E/acme-src/fullchain.pem" "$home/${host}_ecc/fullchain.cer"
        cp "$E/acme-src/privkey.pem" "$home/${host}_ecc/$host.key"; echo "Le_Domain='$host'" > "$home/${host}_ecc/$host.conf" ;;
    --renew) exit 2 ;;
    --install-cert) cp "$home/${host}_ecc/fullchain.cer" "$full"; cp "$home/${host}_ecc/$host.key" "$key" ;;
esac
exit 0
STUB
    chmod +x "$bin"
}
lib_call() {
    # lib_call <function> <argument>...: one function of the manager, with all its modules, in this fake server.
    sed '$ s/^main "\$@"$/:/' "$E/manager.sh" > "$E/manager-lib.sh"
    bash -c 'source "$1"; shift; "$@"' _ "$E/manager-lib.sh" "$@" 2>/dev/null
}
state_sum() {
    # state_sum <file or folder>...: one value for what they hold, and for the pair the links use now, whatever its
    # files are named.
    { find "$@" -type f -print0 2>/dev/null | sort -z | xargs -0 -r sha256sum; cat "$E/cfg/link-cert.pem" "$E/cfg/link-key.pem"; } | sha256sum
}

test_the_certificate_client_is_certbot_with_snap_and_acme_without() {
    rm -f "$E/bin/certbot"
    fake_snap
    fake_apt_cache 2.9.0-1ubuntu1
    [[ $(lib_call cert_client 203.0.113.9) == certbot ]]; rc_is 'with snap an IP address gets certbot, as before' 0 "$?"
    [[ $(lib_call cert_client vpn.example.com) == certbot ]]; rc_is 'and so does a hostname' 0 "$?"
    sed -i 's/^have_snap() {.*/have_snap() { false; }/' "$E/lib/modules/certs.sh"
    [[ $(lib_call cert_client vpn.example.com) == certbot ]]; rc_is "without snap a hostname gets Ubuntu's certbot" 0 "$?"
    [[ $(lib_call cert_client 203.0.113.9) == acme.sh ]]; rc_is "without snap, and Ubuntu's certbot older than 5.3, an IP address gets acme.sh" 0 "$?"
    fake_apt_cache 1:5.4.0-1
    [[ $(lib_call cert_client 203.0.113.9) == certbot ]]; rc_is "an Ubuntu certbot of 5.3 or newer is used for an IP address" 0 "$?"
    fake_apt_cache none
    [[ $(lib_call cert_client vpn.example.com) == acme.sh ]]; rc_is "with no certbot to install, a hostname gets acme.sh" 0 "$?"
    printf '#!/usr/bin/env bash\necho "certbot 5.9.0"\n' > "$E/bin/certbot"; chmod +x "$E/bin/certbot"
    [[ $(lib_call cert_client 203.0.113.9) == certbot ]]; rc_is 'a certbot already new enough is used' 0 "$?"
    fake_acme_sh
    mkdir -p "$E/acme-home/data/203.0.113.9_ecc"; echo "Le_Domain='203.0.113.9'" > "$E/acme-home/data/203.0.113.9_ecc/203.0.113.9.conf"
    [[ $(lib_call cert_client 203.0.113.9) == acme.sh ]]; rc_is 'a certificate acme.sh got here goes on renewing with it' 0 "$?"
}

test_acme_sh_gets_the_link_certificate_without_snap() {
    local out kind
    echo 203.0.113.9 > "$E/cfg/domain"
    : > "$E/cfg/.server-setup-started"
    rm -f "$E/bin/certbot"
    sed -i 's/^have_snap() {.*/have_snap() { false; }/' "$E/lib/modules/certs.sh"
    fake_apt_cache 2.9.0-1ubuntu1
    fake_acme_sh
    pair_for 203.0.113.9 "$E/acme-src"
    : > "$STUB_LOG"
    out=$(menu '7\n5\n2\n0\n0\n')
    has 'acme.sh is named' 'so acme.sh 3.1.6 gets it' "$out"
    has 'and the certificate is in use' 'New certificate from Let'"'"'s Encrypt for 203.0.113.9, by acme.sh' "$out"
    grep -q -- "--home $E/acme-home/acme.sh-3.1.6 --config-home $E/acme-home/data .*--issue --standalone --httpport 80 -d 203.0.113.9 --keylength ec-256 --cert-profile shortlived --days -3 --server letsencrypt" "$STUB_LOG"
    rc_is 'it asks Let'"'"'s Encrypt on TCP 80 for a six-day IP certificate, in its own folder' 0 "$?"
    grep -qF -- "--reloadcmd test ! -x $E/sbin/darban || $E/sbin/darban reload-links" "$STUB_LOG"; rc_is 'a renewal reaches the links through its reload command' 0 "$?"
    kind=$(cat "$E/cfg/link-cert/current/kind" 2>/dev/null)
    [[ $kind == acme.sh ]]; rc_is 'the links know acme.sh got it' 0 "$?"
    cmp -s "$E/cfg/link-cert.pem" "$E/acme-home/links/fullchain.pem"; rc_is 'and use its certificate' 0 "$?"
    ok_if 'its timer is set, not a line in a crontab' test -s "$E/units/darban-acme.timer"
    grep -qx 'NoNewPrivileges=true' "$E/units/darban-acme.service"; rc_is 'its service gains no privileges' 0 "$?"
    # Only the one file acme.sh is installed: nothing may ask for its DNS, deploy or notify scripts.
    if grep -qE -- '--dns|--deploy-hook|--notify|--set-notify|--upgrade|--install( |$)' "$STUB_LOG" "$E/units/darban-acme.service"; then result 0 'no DNS, deploy or notify script of acme.sh is used'; else result 1 'no DNS, deploy or notify script of acme.sh is used'; fi
    grep -q "ExecStart=$E/acme-home/acme.sh-3.1.6/acme.sh --cron --home $E/acme-home/acme.sh-3.1.6 --config-home $E/acme-home/data" "$E/units/darban-acme.service"; rc_is 'and it renews only what acme.sh got for the links' 0 "$?"
    grep -q ' 203.0.113.9 new$' "$E/varlib/link-certificates.log"; rc_is 'the new certificate counts in the weekly record' 0 "$?"
    out=$(menu '7\n5\n4\n0\n0\n')
    has 'Details name the client' 'acme.sh 3.1.6, installed by this tool in' "$out"
    has 'and how it renews' 'darban-acme.timer' "$out"
    has 'Diagnostics name it too' "Link certificate from Let's Encrypt by acme.sh 3.1.6" "$(mgr status)"
    # A renewal that is not due issues nothing, and counts nothing.
    : > "$STUB_LOG"
    out=$(menu '7\n5\n2\n0\n0\n')
    grep -q -- '--renew -d 203.0.113.9 --ecc' "$STUB_LOG"; rc_is 'the next request is a renewal' 0 "$?"
    has 'and says nothing was issued' 'Nothing was issued.' "$out"
    [[ $(grep -c ' 203.0.113.9 ' "$E/varlib/link-certificates.log") == 1 ]]; rc_is 'and nothing more was counted' 0 "$?"
    # A renewal by the timer reaches the links: darban reload-links copies the new pair.
    pair_for 203.0.113.9 "$E/acme-renewed"
    cp "$E/acme-renewed/"*.pem "$E/acme-home/links/"
    mgr reload-links >/dev/null
    cmp -s "$E/cfg/link-cert.pem" "$E/acme-home/links/fullchain.pem"; rc_is "acme.sh's renewal reaches the links" 0 "$?"
}

test_staging_never_touches_the_real_certificate() {
    # The staging test with certbot: the links' certificate, its renewal file and hook, the pair in use and the record
    # of the weekly limit stay byte for byte.
    local out before
    echo vpn.example.com > "$E/cfg/domain"
    : > "$E/cfg/.server-setup-started"
    fake_staging_certbot
    pair_for vpn.example.com "$E/le/live/darban-ovpn-links"
    mkdir -p "$E/le/renewal" "$E/varlib"
    printf '[renewalparams]\nauthenticator = standalone\nrenew_hook = %s/darban reload-links\n' "$E/sbin" > "$E/le/renewal/darban-ovpn-links.conf"
    printf '%s vpn.example.com new\n' "$(date -u +%s)" > "$E/varlib/link-certificates.log"
    cp "$E/le/live/darban-ovpn-links/fullchain.pem" "$E/cfg/link-cert.pem"; cp "$E/le/live/darban-ovpn-links/privkey.pem" "$E/cfg/link-key.pem"
    before=$(state_sum "$E/le/live/darban-ovpn-links" "$E/le/renewal/darban-ovpn-links.conf" "$E/varlib/link-certificates.log")
    : > "$STUB_LOG"
    out=$(menu '7\n5\n5\n2\n0\n0\n')
    has 'the menu offers the test' "Test Let's Encrypt with its staging server" "$out"
    has 'it says what the test is' 'it does not count in the 5 a week' "$out"
    has 'and what it found' 'The staging server issued a test certificate for vpn.example.com with certbot' "$out"
    has 'and where it is kept' "$E/le/live/darban-ovpn-links-staging" "$out"
    grep -q -- 'certonly --standalone --test-cert --no-autorenew .*--cert-name darban-ovpn-links-staging -d vpn.example.com' "$STUB_LOG"; rc_is 'certbot asks the staging server, under a name of its own' 0 "$?"
    if grep 'certonly' "$STUB_LOG" | grep -q -- '--deploy-hook\|--cert-name darban-ovpn-links \| renew '; then result 0 'with no hook, and never as the real one'; else result 1 'with no hook, and never as the real one'; fi
    [[ $(state_sum "$E/le/live/darban-ovpn-links" "$E/le/renewal/darban-ovpn-links.conf" "$E/varlib/link-certificates.log") == "$before" ]]
    rc_is 'the real certificate, its renewal file, the links and the record are untouched' 0 "$?"
    grep -qx 'staging_cert darban-ovpn-links-staging' "$E/cfg/.server-setup-started"; rc_is 'the test certificate is recorded for removal, on a line of its own' 0 "$?"
    if grep -q '^certbot_cert' "$E/cfg/.server-setup-started"; then result 0 'and never as the links'"'"' certificate'; else result 1 'and never as the links'"'"' certificate'; fi
    ok_if 'No keeps it' test -s "$E/le/live/darban-ovpn-links-staging/fullchain.pem"
    # Again, and Enter deletes it: only the test certificate goes.
    out=$(menu '7\n5\n5\n\n0\n0\n')
    has 'deleting is said' 'The test certificate was deleted.' "$out"
    ok_if 'the test certificate is gone' test ! -e "$E/le/live/darban-ovpn-links-staging" -a ! -e "$E/le/renewal/darban-ovpn-links-staging.conf"
    [[ $(state_sum "$E/le/live/darban-ovpn-links" "$E/le/renewal/darban-ovpn-links.conf" "$E/varlib/link-certificates.log") == "$before" ]]
    rc_is 'and the real one is still untouched' 0 "$?"
    # A failed test says so, and changes nothing.
    out=$(FAKE_CERTBOT_FAIL=1 menu '7\n5\n5\n0\n0\n')
    has 'a failed test says what it means' 'The test failed, so a real request would fail the same way.' "$out"
    [[ $(state_sum "$E/le/live/darban-ovpn-links" "$E/le/renewal/darban-ovpn-links.conf" "$E/varlib/link-certificates.log") == "$before" ]]
    rc_is 'and changes nothing either' 0 "$?"
    echo 10.0.0.9 > "$E/cfg/domain"
    lacks 'a private address has no test' 'staging server' "$(menu '7\n5\n\n0\n0\n')"
}

test_staging_with_acme_sh_stays_apart_from_the_real_certificate() {
    local out before
    echo 203.0.113.9 > "$E/cfg/domain"
    : > "$E/cfg/.server-setup-started"
    rm -f "$E/bin/certbot"
    sed -i 's/^have_snap() {.*/have_snap() { false; }/' "$E/lib/modules/certs.sh"
    fake_apt_cache 2.9.0-1ubuntu1
    fake_acme_sh
    pair_for 203.0.113.9 "$E/acme-src"
    menu '7\n5\n2\n0\n0\n' >/dev/null
    before=$(state_sum "$E/acme-home/data" "$E/acme-home/links" "$E/varlib/link-certificates.log" "$E/units")
    ok_if 'acme.sh got the real certificate first' test -s "$E/acme-home/links/fullchain.pem"
    : > "$STUB_LOG"
    out=$(menu '7\n5\n5\n2\n0\n0\n')
    has 'the test is done with acme.sh' 'The staging server issued a test certificate for 203.0.113.9 with acme.sh' "$out"
    grep -q -- "--config-home $E/acme-home/staging .*--issue .*--server letsencrypt_test" "$STUB_LOG"; rc_is 'in a folder of its own, against the staging server' 0 "$?"
    if grep -q -- '--reloadcmd' "$STUB_LOG"; then result 0 'with no reload command'; else result 1 'with no reload command'; fi
    if grep -q -- "--config-home $E/acme-home/data " "$STUB_LOG"; then result 0 'and the real folder is not used'; else result 1 'and the real folder is not used'; fi
    [[ $(state_sum "$E/acme-home/data" "$E/acme-home/links" "$E/varlib/link-certificates.log" "$E/units") == "$before" ]]
    rc_is 'the real certificate, the links, the record and the timer are untouched' 0 "$?"
    ok_if 'No keeps it' test -s "$E/acme-home/staging/certificate/fullchain.pem"
    menu '7\n5\n5\n1\n0\n0\n' >/dev/null
    ok_if 'Yes deletes it' test ! -e "$E/acme-home/staging/certificate" -a ! -e "$E/acme-home/staging/203.0.113.9_ecc"
    [[ $(state_sum "$E/acme-home/data" "$E/acme-home/links" "$E/varlib/link-certificates.log" "$E/units") == "$before" ]]
    rc_is 'and the real one stays' 0 "$?"
}

test_remove_everything_removes_acme_sh_only_when_recorded() {
    local out
    built_server
    sed -i -e "s#^ACME_HOME=.*#ACME_HOME=$E/acme-home#" -e "s#^ACME_UNITS=.*#ACME_UNITS=$E/fake-units#" "$E/lib/remove-server.sh"
    fake_acme_sh
    mkdir -p "$E/acme-home/data" "$E/acme-home/links"; echo cert > "$E/acme-home/links/fullchain.pem"
    : > "$E/fake-units/darban-acme.timer"; : > "$E/fake-units/darban-acme.service"
    # Recorded for another folder: nothing there is touched.
    echo "acme_sh $E/elsewhere" >> "$E/cfg/.server-setup-started"
    printf '#!/usr/bin/env bash\necho "certbot $*" >> "$STUB_LOG"\n' > "$E/bin/certbot"; chmod +x "$E/bin/certbot"
    echo 'staging_cert darban-ovpn-links-staging' >> "$E/cfg/.server-setup-started"
    : > "$STUB_LOG"
    out=$(printf '1\n1\nremove-everything\n' | bash "$E/manager.sh" remove-all 2>&1)
    ok_if 'acme.sh it did not record stays' test -x "$E/acme-home/acme.sh-3.1.6/acme.sh" -a -s "$E/acme-home/links/fullchain.pem"
    ok_if 'and so does its timer' test -e "$E/fake-units/darban-acme.timer"
    grep -q 'certbot delete --non-interactive --cert-name darban-ovpn-links-staging' "$STUB_LOG"; rc_is 'the test certificate from staging is deleted' 0 "$?"
    lacks 'nothing is said about acme.sh' 'Removed acme.sh' "$out"

    built_server
    sed -i -e "s#^ACME_HOME=.*#ACME_HOME=$E/acme-home#" -e "s#^ACME_UNITS=.*#ACME_UNITS=$E/fake-units#" "$E/lib/remove-server.sh"
    fake_acme_sh
    mkdir -p "$E/acme-home/data" "$E/acme-home/staging"
    : > "$E/fake-units/darban-acme.timer"; : > "$E/fake-units/darban-acme.service"; : > "$E/fake-units/other.timer"
    echo "acme_sh $E/acme-home" >> "$E/cfg/.server-setup-started"
    : > "$STUB_LOG"
    out=$(printf '1\n1\nremove-everything\n' | bash "$E/manager.sh" remove-all 2>&1)
    has 'acme.sh it installed is removed' 'Removed acme.sh, which this setup installed' "$out"
    ok_if 'with its folder' test ! -e "$E/acme-home"
    ok_if 'and its timer' test ! -e "$E/fake-units/darban-acme.timer" -a ! -e "$E/fake-units/darban-acme.service"
    grep -q 'systemctl disable --now darban-acme.timer' "$STUB_LOG"; rc_is 'which is stopped first' 0 "$?"
    ok_if 'another unit stays' test -e "$E/fake-units/other.timer"
}

test_vpn_network_change_is_all_or_nothing() {
    local out before
    echo 'server 10.8.0.0 255.255.255.0' >> "$SERVER_CONF"
    printf 'table ip darban {\n    chain postrouting {\n        ip saddr 10.8.0.0/24 oifname "eth0" masquerade\n    }\n    chain forward {\n        ip saddr 10.8.0.0/24 ip daddr 10.8.0.0/24 drop\n    }\n}\n' > "$E/cfg/nat.nft"
    printf '#!/usr/bin/env bash\necho "nft $*" >> "$STUB_LOG"\nif [[ -n ${FAIL_NFT:-} ]]; then exit 1; fi\n' > "$E/bin/nft"; chmod +x "$E/bin/nft"
    before=$(cat "$E/cfg/nat.nft" "$SERVER_CONF" | sha256sum)

    : > "$STUB_LOG"
    chmod 555 "$E/server"
    out=$(menu '7\n6\n3\n10.77.0.0\n2\n0\n0\n0\n')
    chmod 755 "$E/server"
    if grep -q '^nft -f' "$STUB_LOG"; then result 0 'a server.conf that cannot be prepared leaves NAT alone'; else result 1 'a server.conf that cannot be prepared leaves NAT alone'; fi
    [[ $before == "$(cat "$E/cfg/nat.nft" "$SERVER_CONF" | sha256sum)" ]]; rc_is 'and both files unchanged' 0 "$?"

    out=$(FAIL_NFT=1 menu '7\n6\n3\n10.77.0.0\n2\n0\n0\n0\n')
    has 'a refused NAT rule changes nothing' 'Nothing was changed' "$out"
    [[ $before == "$(cat "$E/cfg/nat.nft" "$SERVER_CONF" | sha256sum)" ]]; rc_is 'both files unchanged after a refused rule' 0 "$?"

    out=$(FAIL_RESTART=1 menu '7\n6\n3\n10.77.0.0\n2\n0\n0\n0\n')
    grep -q '10.8.0.0/24' "$E/cfg/nat.nft"; rc_is 'a failed restart puts NAT back' 0 "$?"

    out=$(menu '7\n6\n3\n10.77.0.0\n2\n0\n0\n0\n')
    grep -q '^server 10.77.0.0 255.255.255.0' "$SERVER_CONF"; rc_is 'a good change is applied' 0 "$?"
    [[ $(grep -o '10.77.0.0/24' "$E/cfg/nat.nft" | wc -l) == 3 ]]; rc_is 'every rule follows the new network' 0 "$?"
}

test_setup_keeps_clients_apart() {
    prepare_blank_server
    setup_run --port 21194 --yes >/dev/null
    grep -q 'ip saddr 10.8.0.0/24 ip daddr 10.8.0.0/24 drop' "$E/cfg/nat.nft"; rc_is 'clients cannot reach each other' 0 "$?"
    grep -q 'ip saddr 10.8.0.0/24 ip daddr 169.254.0.0/16 drop' "$E/cfg/nat.nft"; rc_is 'or the cloud metadata service' 0 "$?"
    grep -q 'ip saddr 10.8.0.0/24 tcp flags syn tcp option maxseg size > 1330 tcp option maxseg size set 1330' "$E/cfg/nat.nft"; rc_is 'TCP from clients fits in one tunnel packet' 0 "$?"
    grep -q 'ip daddr 10.8.0.0/24 tcp flags syn tcp option maxseg size > 1330 tcp option maxseg size set 1330' "$E/cfg/nat.nft"; rc_is 'and TCP to them' 0 "$?"
    sed -n '/chain input/,/}/p' "$E/cfg/nat.nft" | grep -q 'ip saddr 10.8.0.0/24 tcp flags syn'; rc_is 'and TCP from clients to the server itself' 0 "$?"
    sed -n '/chain output/,/}/p' "$E/cfg/nat.nft" | grep -q 'ip daddr 10.8.0.0/24 tcp flags syn'; rc_is 'and from the server itself to clients' 0 "$?"
}

test_setup_removal_leaves_what_was_there() {
    local out rc
    prepare_blank_server
    mkdir -p "$E/clients"; echo mine > "$E/clients/notes.txt"
    echo 'deb http://example.invalid/old stable main' > "$SETUP_ROOT/sources/openvpn.list"
    cat > "$E/bin/ufw" <<'STUB'
#!/usr/bin/env bash
echo "ufw $*" >> "$STUB_LOG"
if [[ ${1:-} == status ]]; then echo 'Status: active'; echo '21194/udp                  ALLOW       Anywhere'; cat "$STUB_LOG.rules" 2>/dev/null; fi
STUB
    chmod +x "$E/bin/ufw"
    sed -i "s#^OUT_DIR=.*#OUT_DIR=$E/clients#" "$E/setup/server-setup.sh"
    : > "$STUB_LOG"
    setup_run --port 21194 --open-ufw --yes >/dev/null
    if grep -q 'ufw allow 21194/udp' "$STUB_LOG"; then result 0 'an existing ufw rule is not added again'; else result 1 'an existing ufw rule is not added again'; fi
    grep -q 'ufw route allow in on tun0' "$STUB_LOG"; rc_is 'the missing rule is added' 0 "$?"
    echo 'Anywhere on eth0            ALLOW FWD   Anywhere on tun0           # Darban-OVPN' > "$STUB_LOG.rules"
    grep -qx out_dir_existed "$E/cfg/.server-setup-started"; rc_is 'a folder that held files is recorded' 0 "$?"
    install_removal_scripts
    menu '1\nfirst\n0\n' >/dev/null
    echo later > "$E/clients/later.txt"
    : > "$STUB_LOG"
    out=$(bash "$E/lib/remove-server.sh" --yes 2>&1 </dev/null); rc=$?
    rc_is 'the removal finishes' 0 "$rc"
    if grep -q 'ufw delete allow 21194/udp' "$STUB_LOG"; then result 0 'the ufw rule that was there stays'; else result 1 'the ufw rule that was there stays'; fi
    grep -q 'ufw route delete allow in on tun0' "$STUB_LOG"; rc_is 'the rule it added goes' 0 "$?"
    ok_if 'other files in the profile folder stay' test -s "$E/clients/notes.txt"
    ok_if 'and so does one put there after the setup' test -s "$E/clients/later.txt"
    has 'the removal says what it kept' "$E/clients" "$out"
    ok_if 'its own profiles go' test ! -e "$E/clients/$(cn_of first).ovpn"
    grep -q 'example.invalid/old' "$SETUP_ROOT/sources/openvpn.list"; rc_is 'the repository file that was there comes back' 0 "$?"
    grep -q '^flock -w 60 9' "$STUB_LOG"; rc_is 'the removal takes the CA lock' 0 "$?"
}

test_link_store_removes_files_left_by_a_crash() {
    # The running service removes a profile that has had no record for a while, as a crash between the two would
    # leave it.
    start_links_stub
    new_link alice >/dev/null
    echo key > "$E/links/aaaa.ovpn"; touch -d '2 minutes ago' "$E/links/aaaa.ovpn"
    echo key > "$E/links/bbbb.ovpn"
    sleep 1
    ok_if 'an old profile with no record is removed' test ! -e "$E/links/aaaa.ovpn"
    ok_if 'one being written right now stays' test -e "$E/links/bbbb.ovpn"
    rm -f "$E/links/bbbb.ovpn"
    stop_links_stub
}

test_version_order_is_the_same_everywhere() {
    local pair a b x y
    eval "$(sed -n '/^version_is_newer() {/,/^}/p' "$REPO/setup/get.sh" | sed 's/^version_is_newer()/newer_get()/')"
    eval "$(sed -n '/^version_is_newer() {/,/^}/p' "$REPO/lib/darban/tool.sh" | sed 's/^version_is_newer()/newer_tool()/')"
    for pair in '1.0.0 0.9.9' '1.0.0 1.0.0-rc.1' '1.0.0-rc.2 1.0.0-rc.1' '1.0.0-rc.1 1.0.0-beta.9' '1.0.10 1.0.9' '2.0.0 10.0.0' '1.0.0 1.0.0'; do
        read -r a b <<<"$pair"
        newer_get "$a" "$b"; x=$?; newer_tool "$a" "$b"; y=$?
        rc_is "get.sh and darban agree on $a > $b" "$x" "$y"
    done
    # From v1.0.1, whose own copy of this is the same, to version 2 and its candidates.
    for pair in '2.0.0-rc.1 1.0.1 0' '2.0.0 1.0.1 0' '2.0.0 2.0.0-rc.1 0' '1.0.1 2.0.0-rc.1 1' '1.0.1 2.0.0 1'; do
        read -r a b x <<<"$pair"
        newer_get "$a" "$b"; rc_is "get.sh: is $a newer than $b" "$x" "$?"
        newer_tool "$a" "$b"; rc_is "darban: is $a newer than $b" "$x" "$?"
    done
}

test_the_release_is_tested_from_the_last_stable_and_the_last_candidate() {
    # scripts/update-from.sh: a pre-release comes before the release it is for, and one older than the last stable is left out.
    local all='v1.0.1 false\nv1.0.0 false\nv1.0.0-rc.10 true\nv1.0.0-rc.9 true\nv1.0.0-beta.1 true\n'
    from() { local tag=$1; shift; printf "$@" | bash "$REPO/scripts/update-from.sh" "$tag"; }
    is_from() { if [[ $3 == "$2" ]]; then result 1 "$1"; else result 0 "$1 (wanted: $2, got: $3)"; fi; }
    is_from 'the first candidate' '["v1.0.1"]' "$(from v1.1.0-rc.1 "$all")"
    is_from 'the second' '["v1.0.1","v1.1.0-rc.1"]' "$(from v1.1.0-rc.2 "v1.1.0-rc.1 true\n$all")"
    is_from 'the release after its candidates' '["v1.0.1","v1.1.0-rc.10"]' "$(from v1.1.0 "v1.1.0-rc.9 true\nv1.1.0-rc.10 true\n$all")"
    is_from 'with itself in the list' '["v1.0.1","v1.1.0-rc.1"]' "$(from v1.1.0 "v1.1.0 true\nv1.1.0-rc.1 true\n$all")"
    is_from 'a fix after the release' '["v1.1.0"]' "$(from v1.1.1 "v1.1.0 false\nv1.1.0-rc.1 true\n$all")"
    is_from 'a fix of an older one' '["v1.0.1"]' "$(from v1.0.2 "v1.1.0 false\nv1.1.0-rc.1 true\n$all")"
    is_from 'a release that never became stable' '["v1.0.1","v1.1.0"]' "$(from v1.1.1 "v1.1.0 true\nv1.1.0-rc.1 true\n$all")"
    is_from 'the first candidate of version 2' '["v1.0.1"]' "$(from v2.0.0-rc.1 "$all")"
    is_from 'version 2 after its candidates' '["v1.0.1","v2.0.0-rc.2"]' "$(from v2.0.0 "v2.0.0-rc.1 true\nv2.0.0-rc.2 true\n$all")"
    is_from 'v1.10.0 is after v1.9.0' '["v1.10.0"]' "$(from v1.11.0 'v1.9.0 false\nv1.10.0 false\n')"
    is_from 'candidates only' '["v1.0.0-rc.2"]' "$(from v1.0.0 'v1.0.0-rc.1 true\nv1.0.0-rc.2 true\n')"
    is_from 'none at all' '[""]' "$(from v1.0.0 '\n')"
}
test_ci_scope_skips_only_documentation() {
    local dir=$WORK/scope base docs code
    scope() { (cd "$dir" && env -u GITHUB_REF GITHUB_REF=refs/heads/main "$@" bash "$REPO/scripts/ci-scope.sh"); }
    mkdir -p "$dir/docs" && git -C "$dir" init -q
    git -C "$dir" config user.email t@example.com; git -C "$dir" config user.name t
    printf 'a\n' >"$dir/README.md"; printf 'a\n' >"$dir/run.sh"
    git -C "$dir" add . && git -C "$dir" commit -qm base
    base=$(git -C "$dir" rev-parse HEAD)
    printf 'b\n' >>"$dir/README.md"; printf 'b\n' >"$dir/docs/guide.md"
    git -C "$dir" add . && git -C "$dir" commit -qm docs
    docs=$(git -C "$dir" rev-parse HEAD)
    has 'a documentation change skips the tests' 'code=false' "$(scope EVENT=push BEFORE="$base")"
    has 'a pull request is compared with its base' 'code=false' "$(scope EVENT=pull_request BASE="$base")"
    printf 'c\n' >>"$dir/run.sh"
    git -C "$dir" add . && git -C "$dir" commit -qm code
    code=$(git -C "$dir" rev-parse HEAD)
    has 'a code change runs the tests' 'code=true' "$(scope EVENT=push BEFORE="$docs")"
    has 'mixed changes run the tests' 'code=true' "$(scope EVENT=push BEFORE="$base")"
    has 'nothing to compare runs the tests' 'code=true' "$(scope EVENT=push BEFORE=0000000000000000000000000000000000000000)"
    has 'an unknown commit runs the tests' 'code=true' "$(scope EVENT=push BEFORE=1111111111111111111111111111111111111111)"
    has 'no changes at all runs the tests' 'code=true' "$(scope EVENT=push BEFORE="$code")"
    has 'a tag always runs the tests' 'code=true' "$(scope EVENT=push GITHUB_REF=refs/tags/v1.0.0 BEFORE="$base")"
    has 'the weekly run always runs the tests' 'code=true' "$(scope EVENT=schedule)"
    has 'a manual run always runs the tests' 'code=true' "$(scope EVENT=workflow_dispatch)"
}
test_ci_scope_runs_the_mutation_testing_for_the_crl_code_only() {
    # #141: of the large Bash files only the functions count that the list of the mutations names.
    local dir=$WORK/mutation-scope before
    scope() { (cd "$dir" && env GITHUB_REF=refs/heads/main "$@" bash "$REPO/scripts/ci-scope.sh"); }
    step() { git -C "$dir" add . && git -C "$dir" commit -qm "$1"; }
    since() { before=$(git -C "$dir" rev-parse HEAD^); scope EVENT=pull_request BASE="$before"; }
    mkdir -p "$dir/tests/mutation" "$dir/lib" "$dir/internal/certcheck" && git -C "$dir" init -q
    git -C "$dir" config user.email t@example.com; git -C "$dir" config user.name t
    printf '# a comment\nlib/common.sh\tcheck_crl\ta\tb\ttest_crl test_two\twhat\n' >"$dir/tests/mutation/bash.tsv"
    printf 'other() {\n    one\n}\ncheck_crl() {\n    a\n}\n' >"$dir/lib/common.sh"
    printf 'test_crl() { one; }\ntest_two() {\n    one\n}\ntest_three() {\n    one\n}\n' >"$dir/tests/run-tests.sh"
    step base
    printf 'x\n' >"$dir/lib/ui.sh"; step 'another file'
    has 'another file does not need it' 'mutation=false' "$(since)"
    sed -i '2s/one/two/' "$dir/lib/common.sh"; step 'another function'
    has 'nor does another function of the same file' 'mutation=false' "$(since)"
    sed -i '5s/a/c/' "$dir/lib/common.sh"; step 'the function'
    has 'the code under test does' 'mutation=true' "$(since)"
    sed -i '6s/one/two/' "$dir/tests/run-tests.sh"; step 'another test'
    has 'another test does not' 'mutation=false' "$(since)"
    sed -i '1s/one/two/' "$dir/tests/run-tests.sh"; step 'a test on one line'
    has 'a test of it does' 'mutation=true' "$(since)"
    sed -i '3s/one/two/' "$dir/tests/run-tests.sh"; step 'a test'
    has 'so does its other test' 'mutation=true' "$(since)"
    sed -i '/^check_crl/s/check/verify/' "$dir/lib/common.sh"; step 'renamed'
    has 'a function that is not there any more does' 'mutation=true' "$(since)"
    printf 'x\n' >"$dir/internal/certcheck/crl.go"; step 'Go'
    has 'the Go code of it does' 'mutation=true' "$(since)"
    printf '# more\n' >>"$dir/tests/mutation/bash.tsv"; step 'the runner'
    has 'the runner does' 'mutation=true' "$(since)"
    has 'the weekly run does' 'mutation=true' "$(scope EVENT=schedule)"
    has 'nothing to compare does' 'mutation=true' "$(scope EVENT=push BEFORE=0000000000000000000000000000000000000000)"
}

test_ci_skips_only_what_its_pull_request_tested() {
    local dir=$WORK/tested origin=$WORK/tested-origin.git script=$REPO/scripts/ci-already-tested.sh base pr squash other
    # REPO inside is the GitHub name the script asks the API about, not this checkout.
    tested() { (cd "$dir" && PATH="$dir/stub:$PATH" REPO=o/r REMOTE="$origin" env "$@" bash "$script" 2>&1); }
    mkdir -p "$dir/stub" && git -C "$dir" init -q && git init -q --bare "$origin"
    git -C "$dir" config user.email t@example.com; git -C "$dir" config user.name t
    printf 'a\n' >"$dir/run.sh"; git -C "$dir" add run.sh && git -C "$dir" commit -qm base
    base=$(git -C "$dir" rev-parse HEAD)
    printf 'b\n' >>"$dir/run.sh"; git -C "$dir" commit -qam change
    pr=$(git -C "$dir" rev-parse HEAD)
    git -C "$dir" push -q "$origin" "$pr:refs/pull/7/head"
    # A squash merge: a new commit on main with exactly the files of the pull request's last commit.
    squash=$(git -C "$dir" commit-tree "$pr^{tree}" -p "$base" -m 'change (#7)')
    printf 'c\n' >>"$dir/run.sh"; git -C "$dir" commit -qam more
    other=$(git -C "$dir" commit-tree "HEAD^{tree}" -p "$base" -m 'other (#7)')
    # gh answers from the environment: the merged pull request, its last commit, and its green runs.
    cat >"$dir/stub/gh" <<'STUB'
#!/usr/bin/env bash
[[ -n ${GH_FAIL:-} ]] && exit 1
case $2 in
    */commits/*/pulls) printf '%s\n' ${PRS-7} ;;
    */pulls/*) echo "$HEAD_SHA" ;;
    # Only the check named "CI result" counts: a draft or partial run is another name, so it answers 0.
    */check-runs\?*) [[ $2 == *check_name=CI%20result* ]] && echo "${RUNS:-1}" || echo 0 ;;
esac
STUB
    chmod +x "$dir/stub/gh"
    has 'the exact files its pull request tested green skip the slow tests' 'tested=true' "$(tested SHA="$squash" HEAD_SHA="$pr")"
    has 'and it says which pull request' 'Pull request #7 already tested' "$(tested SHA="$squash" HEAD_SHA="$pr")"
    has 'other files run them' 'tested=false' "$(tested SHA="$other" HEAD_SHA="$pr")"
    has 'no green run of the pull request runs them' 'tested=false' "$(tested SHA="$squash" HEAD_SHA="$pr" RUNS=0)"
    has 'a pull request whose last commit is not the one GitHub names runs them' 'tested=false' "$(tested SHA="$squash" HEAD_SHA="$base")"
    has 'a push without a pull request runs them' 'tested=false' "$(tested SHA="$squash" HEAD_SHA="$pr" PRS='')"
    has 'an API that does not answer runs them' 'tested=false' "$(tested SHA="$squash" HEAD_SHA="$pr" GH_FAIL=1)"
}

test_repo_checks_find_problems() {
    local dir=$WORK/checks out rc
    check() { (cd "$dir" && git add -A . && python3 "$REPO/scripts/check-repo.py" 2>&1); }
    mkdir -p "$dir/docs/en" "$dir/docs/fa" "$dir/setup" "$dir/bin" && git -C "$dir" init -q
    printf '# Title\n\n## Quick start\n\n[guide](docs/en/usage.md) [top](#quick-start)\n\nsudo darban status\n' >"$dir/README.md"
    printf '# Usage\n' >"$dir/docs/en/usage.md"; printf '# Usage\n' >"$dir/docs/fa/usage.md"
    printf '#!/bin/sh\n' >"$dir/setup/a.sh"; chmod +x "$dir/setup/a.sh"
    printf 'Commands:\n  status  print\nOptions:\n' >"$dir/bin/darban"; chmod +x "$dir/bin/darban"
    out=$(check); rc=$?
    rc_is 'a healthy repository passes' 0 "$rc"

    printf '[x](docs/missing.md)\n' >>"$dir/README.md"
    out=$(check); rc_not0 'a broken link fails' "$?"; has 'it names the broken link' 'broken link: docs/missing.md' "$out"
    sed -i '$d' "$dir/README.md"; printf '[x](#nowhere)\n' >>"$dir/README.md"
    out=$(check); rc_not0 'a missing heading fails' "$?"; has 'it names the heading' 'no such heading: #nowhere' "$out"
    printf '<a id="nowhere"></a>
' >>"$dir/README.md"
    out=$(check); rc_is 'an explicit anchor counts' 0 "$?"
    sed -i '$d' "$dir/README.md"
    sed -i '$d' "$dir/README.md"; printf '```\n[x](docs/missing.md)\n```\n' >>"$dir/README.md"
    out=$(check); rc_is 'a link inside a code block is ignored' 0 "$?"
    printf 'sudo darban nosuch\n' >>"$dir/README.md"
    out=$(check); rc_not0 'an unknown command fails' "$?"; has 'it names the command' 'unknown command: sudo darban nosuch' "$out"
    sed -i '$d' "$dir/README.md"
    printf '# New\n' >"$dir/docs/en/new.md"
    out=$(check); rc_not0 'a guide in one language fails' "$?"; has 'it names the guide' 'new.md exists in only one language' "$out"
    rm "$dir/docs/en/new.md"
    chmod -x "$dir/setup/a.sh"
    out=$(check); rc_not0 'a script without the executable bit fails' "$?"; has 'it names the script' 'setup/a.sh: must be executable' "$out"
    chmod +x "$dir/setup/a.sh"
    printf 'a\r\nb\r\n' >"$dir/docs/en/usage.md"
    out=$(check); rc_not0 'CRLF line endings fail' "$?"; has 'it names the file' 'usage.md: has CRLF' "$out"
    printf '# Usage\n' >"$dir/docs/en/usage.md"

    # The checks that came from this suite: claims the guides must not make, and the Setup numbers they give.
    printf 'Only a hash of the link stays.\n' >>"$dir/docs/fa/usage.md"
    out=$(check); rc_not0 'a claim the tool does not make fails' "$?"; has 'it names the line' 'docs/fa/usage.md:2: a claim' "$out"
    printf '# Usage\n' >"$dir/docs/fa/usage.md"
    printf 'draw_setup() {\n    menu_item 1 %s\n    menu_item 2 %s\n}\nsetup_menu() {\n' "'Install'" "'Check for updates'" >>"$dir/bin/darban"
    printf '# Usage\n\nPress `3`, **Check for updates**.\n' >"$dir/docs/en/usage.md"
    out=$(check); rc_not0 'a wrong Setup number in a guide fails' "$?"; has 'it names the item' '`3` Check for updates is 2 in the Setup menu' "$out"
    printf '# Usage\n\nPress `2`, **Check for updates**.\n' >"$dir/docs/en/usage.md"
    printf '# Usage\n\nPress `2`, **Check for updates**.\n' >"$dir/docs/fa/usage.md"
    out=$(check); rc_is 'the right Setup number passes' 0 "$?"

    # Both languages name the same commands, paths and versions, and show the same code blocks.
    printf '\nRun `sudo darban status` or read `/etc/darban/config`.\n' >>"$dir/docs/en/usage.md"
    printf '\nRun `sudo darban status`. Use `apt`.\n' >>"$dir/docs/fa/usage.md"
    out=$(check); rc_not0 'a path in one language only fails' "$?"; has 'it names the path' 'docs/fa/usage.md: does not name `/etc/darban/config`' "$out"
    lacks 'a plain word in code is no fact to share' '`apt`' "$out"
    cp "$dir/docs/en/usage.md" "$dir/docs/fa/usage.md"
    out=$(check); rc_is 'the same commands and paths pass' 0 "$?"
    printf '\n```\nsudo darban status\n```\n' >>"$dir/docs/en/usage.md"
    printf '\n```\nsudo darban status --verbose\n```\n' >>"$dir/docs/fa/usage.md"
    out=$(check); rc_not0 'a code block that differs fails' "$?"; has 'it names the block' 'code block 1 differs' "$out"
    cp "$dir/docs/en/usage.md" "$dir/docs/fa/usage.md"

    # A function that hands back a value in a global loses it in a subshell. A prefix such as X=1 cmd, and a local,
    # are no value handed back.
    printf 'pick() {\n    PICKED=$1\n}\nshow() {\n    local NAME=x\n}\nv=$(DARBAN_T=1 awk 1)\nw=$(show)\n' >>"$dir/setup/a.sh"
    out=$(check); rc_is 'a prefix or a local in a subshell passes' 0 "$?"
    printf 'x=$(pick y)\n' >>"$dir/setup/a.sh"
    out=$(check); rc_not0 'a function that sets a global, in $( ), fails' "$?"; has 'it names the call' 'setup/a.sh:10: pick sets PICKED' "$out"
    sed -i '$d' "$dir/setup/a.sh"; printf 'pick z | cat\n' >>"$dir/setup/a.sh"
    out=$(check); rc_not0 'and on the left of a pipe' "$?"; has 'it names that call' 'setup/a.sh:10: pick sets PICKED' "$out"
}

# ---------- PR 1: revocation cleanup by certificate, and Remove everything that reports every failure ----------
plant_link() {
    # plant_link <name> [profile]: a link record as the tool writes one, without the link service. Prints its key.
    local key
    key=$(openssl rand -hex 32)
    mkdir -p "$E/links"
    printf 'name=%s\nexpires=%s\ncreated=%s\ndownloads=0\n' "$1" "$(( $(date -u +%s) + 3600 ))" "$(date -u +%s)" > "$E/links/$key.meta"
    if [[ -n ${2:-} ]]; then cp "$2" "$E/links/$key.ovpn"; fi
    printf '%s\n' "$key"
}
with_cert() {
    # with_cert <profile> <pem file>: the profile with its <cert> block replaced by the file.
    awk -v c="$2" 'BEGIN {while ((getline l < c) > 0) cert = cert l "\n"} /^<\/cert>$/ {skip = 0} !skip {print} /^<cert>$/ {printf "%s", cert; skip = 1}' "$1"
}
ca_before_links() {
    # The CA lock (fd 9) is asked for before the lock of the link files (fd 8).
    awk '/^flock (-n|-w [0-9]+) 9$/ && !ca {ca = NR} /^flock -w 10 8$/ && !ln {ln = NR} END {exit !(ca && ln && ca < ln)}' "$STUB_LOG"
}

test_revocation_finishes_even_when_the_link_service_holds_the_links() {
    local out rc key key2
    menu '5\nalice\n2\n0\n' >/dev/null
    cp "$E/clients/alice.ovpn" "$E/alice-1.ovpn"
    key=$(plant_link alice "$E/alice-1.ovpn")
    : > "$STUB_LOG"
    out=$(printf '4\nalice\nalice\n0\n' | FLOCK_FAIL='-w 10 8' bash "$E/manager.sh" 2>&1)
    has 'the CA revokes it' 'Marked revoked in the CA index' "$out"
    has 'the CRL is published all the same' 'New CRL published to OpenVPN and verified' "$out"
    has 'it says the link cleanup is unfinished' 'alice is revoked; link cleanup unfinished' "$out"
    has 'and names the next step' 'sudo darban repair-crl' "$out"
    lacks 'it does not say "try again"' 'try again' "$out"
    lacks 'no plain success' 'alice is revoked.' "$out"
    ok_if 'the server copy is deleted all the same' test ! -e "$E/clients/alice.ovpn"
    has 'the session step runs all the same' 'cannot start new connections' "$out"
    ok_if 'the link is still there' test -e "$E/links/$key.ovpn"
    ca_before_links; rc_is 'revoke takes the CA lock before the link lock' 0 "$?"
    grep -q 'revocation cleanup unfinished, links still open: alice' "$STUB_LOG"; rc_is 'it is audited' 0 "$?"

    out=$(mgr status)
    has 'the diagnostics name it' 'Revocation unfinished, link or profile still on server: alice' "$out"
    has 'the menu header names it' 'link or profile still on server: alice' "$(menu '0\n')"

    : > "$STUB_LOG"
    out=$(mgr repair-crl); rc=$?
    rc_is 'the repair finishes' 0 "$rc"
    has 'it ends the link' 'Open link of alice ended.' "$out"
    ok_if 'the link is gone, with all its files' test -z "$(find "$E/links" -name "$key.*")"
    ca_before_links; rc_is 'the repair takes the CA lock before the link lock' 0 "$?"
    lacks 'the diagnostics are clear' 'link or profile still on server' "$(mgr status)"
    has 'a second repair has nothing to do' 'Nothing to repair' "$(mgr repair-crl)"

    # The name again: a link of the new certificate stays, a link of the old one goes.
    out=$(menu '1\nalice\n0\n')
    has 'the name can be used again' 'Client "alice" created and verified' "$out"
    key2=$(plant_link "$(cn_of alice)" "$E/clients/$(cn_of alice).ovpn")
    key=$(plant_link alice "$E/alice-1.ovpn")
    out=$(mgr repair-crl); rc=$?
    rc_is 'the repair finishes again' 0 "$rc"
    ok_if 'the link of the revoked certificate goes' test ! -e "$E/links/$key.meta"
    ok_if 'the link of the new certificate stays' test -e "$E/links/$key2.ovpn"
    ok_if 'the file of the new certificate stays' test -s "$E/clients/$(cn_of alice).ovpn"
    lacks 'the session of the new certificate is not ended' "Disconnecting any active session of $(cn_of alice)" "$out"
    has 'and a second repair has nothing to do' 'Nothing to repair' "$(mgr repair-crl)"
    ok_if 'the new link is still there' test -e "$E/links/$key2.ovpn"
}

test_a_share_whose_certificate_is_unknown_is_kept() {
    local out rc dir=$E/other kdamaged kother kbob korphan krevoked kexpired
    menu '1\nbob\n0\n' >/dev/null
    menu '5\nalice\n2\n0\n' >/dev/null
    cp "$E/clients/alice.ovpn" "$E/alice-1.ovpn"
    revoke_menu alice >/dev/null
    # Left behind by an earlier version, or put there by hand. The records hold no serial, as in rc.10.
    mkdir -p "$dir"
    echo garbage > "$dir/garbage.pem"
    with_cert "$E/alice-1.ovpn" "$dir/garbage.pem" > "$dir/damaged.ovpn"
    openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -keyout "$dir/ca.key" -out "$dir/ca.crt" -subj /CN=OtherCA -days 30 2>/dev/null
    openssl req -new -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -keyout "$dir/alice.key" -out "$dir/alice.csr" -subj /CN=alice 2>/dev/null
    openssl x509 -req -in "$dir/alice.csr" -CA "$dir/ca.crt" -CAkey "$dir/ca.key" -CAcreateserial -out "$dir/alice.crt" -days 30 2>/dev/null
    with_cert "$E/alice-1.ovpn" "$dir/alice.crt" > "$dir/other-ca.ovpn"
    kdamaged=$(plant_link alice "$dir/damaged.ovpn")
    kother=$(plant_link alice "$dir/other-ca.ovpn")
    kbob=$(plant_link alice "$E/clients/$(cn_of bob).ovpn")
    korphan=$(plant_link alice)
    mkdir -p "$E/link-urls"; echo 'https://example.invalid/l/x' > "$E/link-urls/$korphan.url"
    krevoked=$(plant_link alice "$E/alice-1.ovpn")

    # A certificate of this CA that expired, then was revoked: it is still known by its serial.
    cat > "$dir/ca.cnf" <<CNF
[ca]
default_ca = d
[d]
dir = $PKI
database = $PKI/index.txt
new_certs_dir = $dir
certificate = $PKI/ca.crt
private_key = $PKI/private/ca.key
serial = $PKI/serial
default_md = sha256
policy = p
unique_subject = no
[p]
commonName = supplied
CNF
    openssl req -new -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -keyout "$dir/carol.key" -out "$dir/carol.csr" -subj /CN=carol 2>/dev/null
    openssl ca -batch -config "$dir/ca.cnf" -in "$dir/carol.csr" -out "$dir/carol.crt" -notext -startdate 20200101000000Z -enddate 20200201000000Z 2>/dev/null
    openssl ca -batch -config "$dir/ca.cnf" -revoke "$dir/carol.crt" 2>/dev/null
    with_cert "$E/alice-1.ovpn" "$dir/carol.crt" > "$dir/carol.ovpn"
    kexpired=$(plant_link carol "$dir/carol.ovpn")

    out=$(mgr status)
    has 'the diagnostics name the revoked one' 'link or profile still on server: alice' "$out"
    has 'and the unknown ones' 'Link or file with a certificate this tool cannot identify: alice' "$out"

    out=$(mgr repair-crl); rc=$?
    rc_is 'the repair finishes' 0 "$rc"
    ok_if 'a link of the revoked certificate goes' test ! -e "$E/links/$krevoked.meta"
    ok_if 'so does one whose certificate expired before it was revoked' test ! -e "$E/links/$kexpired.meta"
    ok_if 'a link record without its profile goes, with its address' test -z "$(find "$E/links" "$E/link-urls" -name "$korphan.*")"
    ok_if 'a damaged certificate stays' test -e "$E/links/$kdamaged.ovpn"
    ok_if 'one from another CA stays' test -e "$E/links/$kother.ovpn"
    ok_if 'one for another name stays' test -e "$E/links/$kbob.ovpn"
    has 'the repair names what it kept' 'holds a certificate this tool cannot identify, so it was kept' "$out"
    ok_if 'the valid client keeps its file' test -s "$E/clients/$(cn_of bob).ovpn"

    # Cancelled by hand from menu 6, one at a time: the first row is always a link while one is left.
    menu '6\n1\n1\n0\n' >/dev/null; menu '6\n1\n1\n0\n' >/dev/null; menu '6\n1\n1\n0\n' >/dev/null
    ok_if 'menu 6 removes them' test -z "$(find "$E/links" -name '*.meta')"
    lacks 'the diagnostics are clear' 'cannot identify' "$(mgr status)"
    out=$(menu '1\nalice\n0\n')
    has 'then the name can be used again' 'Client "alice" created and verified' "$out"
}

test_remove_everything_reports_a_failed_certbot_removal() {
    # With the certificate kept, certbot is removed rather than purged. Each failure of that must reach the summary.
    local out rc
    built_server
    printf 'package certbot\ndep python3-certbot\n' >> "$E/cfg/.server-setup-started"
    : > "$STUB_LOG"
    out=$(FAIL_APT_REMOVE=1 AUTOREMOVE='python3-certbot' bash "$E/lib/remove-server.sh" --yes --keep-certificate 2>&1 </dev/null); rc=$?
    rc_not0 'the removal reports the failure' "$rc"
    has 'it says steps failed' 'Some steps failed' "$out"
    has 'it names the failed removal of certbot' 'remove certbot' "$out"
    has 'and of its library' 'remove python3-certbot' "$out"
    ok_if 'the record of the setup stays, so it can run again' test -s "$E/cfg/.server-setup-started"

    built_server
    printf 'package certbot\n' >> "$E/cfg/.server-setup-started"
    out=$(REMV_EXTRA_REMOVE=some-other-tool bash "$E/lib/remove-server.sh" --yes --keep-certificate 2>&1 </dev/null); rc=$?
    rc_is 'a package kept for another program is no failure' 0 "$rc"
    has 'it says what was kept' 'Kept because other software depends on them' "$out"
    has 'and why' 'certbot (removing them would also remove: some-other-tool)' "$out"
}

# ---------- PR 2: the link certificate and its key change as one pair ----------
pair_count() { find "$E/cfg/link-cert/pairs" -mindepth 1 -maxdepth 1 -type d 2>/dev/null | wc -l; }
pair_matches() { [[ $(openssl x509 -in "$E/cfg/link-cert.pem" -noout -pubkey) == "$(openssl pkey -in "$E/cfg/link-key.pem" -pubout)" ]]; }
pair_layout() { [[ $(readlink "$E/cfg/link-cert.pem") == link-cert/current/fullchain.pem && $(readlink "$E/cfg/link-key.pem") == link-cert/current/privkey.pem ]]; }

test_a_failed_switch_keeps_the_pair_in_use() {
    # T3: the change fails at the one rename that would put the new pair in use.
    local out before
    echo vpn.example.com > "$E/cfg/domain"
    out=$(menu '7\n5\n3\n3\n2\n0\n0\n')
    has 'a first self-signed pair is made' 'Links use a self-signed certificate for vpn.example.com' "$out"
    pair_layout; rc_is 'the names point through the pair in use' 0 "$?"
    before=$(file_fp)
    printf '#!/usr/bin/env bash\nif [[ " $* " == *".current.new "* ]]; then exit 1; fi\nexec /usr/bin/mv "$@"\n' > "$E/bin/mv"; chmod +x "$E/bin/mv"
    out=$(menu '7\n5\n3\n3\n2\n0\n0\n')
    rm -f "$E/bin/mv"
    has 'the failure is said' 'Could not create a certificate for the link.' "$out"
    lacks 'and not called done' 'Links use a self-signed certificate' "$out"
    [[ $(file_fp) == "$before" ]]; rc_is 'the pair in use stays' 0 "$?"
    pair_matches; rc_is 'its certificate and key still belong together' 0 "$?"
    [[ $(pair_count) == 1 ]]; rc_is 'and the new pair is not left behind' 0 "$?"
    ok_if 'nor the link it was renamed from' test ! -e "$E/cfg/link-cert/.current.new"
}

test_a_pair_from_an_earlier_version_is_kept_whole() {
    # T4: the files of v1.0.0-rc.10 get a folder of their own once, and what an interrupted change left is cleaned.
    local before origin gone
    echo vpn.example.com > "$E/cfg/domain"
    make_test_ca vpn.example.com "$E/panel-cert/vpn.example.com" fullchain.pem privkey.pem
    cp "$E/panel-cert/vpn.example.com/fullchain.pem" "$E/cfg/link-cert.pem"; cp "$E/panel-cert/vpn.example.com/privkey.pem" "$E/cfg/link-key.pem"
    printf '%s\n%s\n' "$E/panel-cert/vpn.example.com/fullchain.pem" "$E/panel-cert/vpn.example.com/privkey.pem" > "$E/cfg/link-cert.source"
    echo old > "$E/cfg/.link-cert.prev"
    before=$(file_fp)
    bash "$E/manager.sh" reload-links </dev/null >/dev/null 2>&1; rc_is 'reload-links succeeds' 0 "$?"
    pair_layout; rc_is 'the old files get a folder of their own' 0 "$?"
    [[ $(file_fp) == "$before" ]]; rc_is 'with the same certificate' 0 "$?"
    pair_matches; rc_is 'and its key' 0 "$?"
    [[ $(cat "$E/cfg/link-cert/current/kind") == copied ]]; rc_is 'still known as taken from elsewhere' 0 "$?"
    origin=$(head -n 1 "$E/cfg/link-cert.source")
    [[ $origin == "$E/panel-cert/vpn.example.com/fullchain.pem" ]]; rc_is 'with where it came from' 0 "$?"
    ok_if 'the copy of the old way is gone' test ! -e "$E/cfg/.link-cert.prev"

    # Interrupted: a half-made pair and the mark of a session that is gone; then a rename that was not finished.
    mkdir -p "$E/cfg/link-cert/pairs/HALFMADE"; echo x > "$E/cfg/link-cert/pairs/HALFMADE/fullchain.pem"
    ( exit 0 ) & gone=$!; wait "$gone"
    echo HALFMADE > "$E/cfg/link-cert/hold.$gone"
    cp --remove-destination "$(readlink -f "$E/cfg/link-cert.pem")" "$E/cfg/link-cert.pem"
    bash "$E/manager.sh" reload-links </dev/null >/dev/null 2>&1; rc_is 'the next run succeeds' 0 "$?"
    ok_if 'the half-made pair is gone' test ! -e "$E/cfg/link-cert/pairs/HALFMADE"
    ok_if 'with the mark of the session that is gone' test ! -e "$E/cfg/link-cert/hold.$gone"
    pair_layout; rc_is 'the unfinished rename is finished' 0 "$?"
    [[ $(file_fp) == "$before" ]] && pair_matches; rc_is 'and the pair is the same, whole' 0 "$?"
    [[ $(cat "$E/cfg/link-cert/current/kind") == copied ]]; rc_is 'still taken from elsewhere' 0 "$?"
    [[ $(pair_count) == 1 ]]; rc_is 'one pair is left' 0 "$?"
}

test_two_sessions_change_the_link_certificate_at_once() {
    # T5: with the real lock, each change finishes, and the pair in use is always whole.
    local round a b
    echo vpn.example.com > "$E/cfg/domain"
    rm -f "$E/bin/flock"
    menu '7\n5\n3\n3\n2\n0\n0\n' >/dev/null
    for round in 1 2 3; do
        printf '7\n5\n3\n3\n2\n0\n0\n' | bash "$E/manager.sh" > "$E/session-a.out" 2>&1 &
        a=$!
        printf '7\n5\n3\n3\n2\n0\n0\n' | bash "$E/manager.sh" > "$E/session-b.out" 2>&1 &
        b=$!
        wait "$a" "$b"
        grep -q 'Links use a self-signed certificate' "$E/session-a.out"; rc_is "round $round: the first session finishes its change" 0 "$?"
        grep -q 'Links use a self-signed certificate' "$E/session-b.out"; rc_is "round $round: and so does the second" 0 "$?"
        pair_layout && pair_matches; rc_is "round $round: the pair in use is whole" 0 "$?"
        [[ $(pair_count) == 1 ]]; rc_is "round $round: only it is left" 0 "$?"
        ok_if "round $round: no session mark is left" test -z "$(find "$E/cfg/link-cert" -maxdepth 1 -name 'hold.*')"
    done
}

test_a_certificate_only_for_clients_is_refused() {
    # T8: a trusted CA, but the certificate may only identify a client.
    local out before
    echo vpn.example.com > "$E/cfg/domain"
    make_test_ca vpn.example.com "$E/good" fullchain.pem privkey.pem
    menu '7\n5\n3\n3\n2\n0\n0\n' >/dev/null
    before=$(file_fp)
    mkdir -p "$E/client-only"
    openssl req -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes -keyout "$E/client-only/cert.key" -out "$E/client-only/cert.csr" -subj /CN=vpn.example.com >/dev/null 2>&1
    printf 'subjectAltName=DNS:vpn.example.com\nextendedKeyUsage=clientAuth\n' > "$E/client-only/ext"
    openssl x509 -req -in "$E/client-only/cert.csr" -CA "$E/test-ca.pem" -CAkey "$E/test-ca.key" -CAcreateserial -days 30 \
        -extfile "$E/client-only/ext" -out "$E/client-only/cert.pem" >/dev/null 2>&1
    out=$(menu "7\n5\n3\n2\n$E/client-only/cert.pem\n\n0\n0\n")
    has 'it is refused with the reason' 'is not made for a server' "$out"
    has 'and nothing changes' 'Nothing changed' "$out"
    [[ $(file_fp) == "$before" ]]; rc_is 'the pair in use stays' 0 "$?"
    out=$(menu "7\n5\n3\n2\n$E/good/fullchain.pem\n\n0\n0\n")
    has 'a certificate for a server from the same CA is taken' 'Links use the trusted certificate from' "$out"
}

test_a_renewal_the_link_service_does_not_take_is_named() {
    # T17: this tool's Let's Encrypt pair is renewed; the service does not take it, so the one it serves is named.
    local out old new
    start_links_stub
    echo vpn.example.com > "$E/cfg/domain"
    : > "$E/cfg/.server-setup-started"
    make_test_ca vpn.example.com "$E/le/live/darban-ovpn-links" fullchain.pem privkey.pem
    menu '5\nalice\n1\n1\n0\n' >/dev/null
    sleep 0.5
    old=$(file_fp)
    [[ $(served_fp) == "$old" ]]; rc_is 'the open link serves the Let'"'"'s Encrypt copy' 0 "$?"
    make_test_ca vpn.example.com "$E/le/live/darban-ovpn-links" fullchain.pem privkey.pem 40
    out=$(FAKE_RELOAD_FAIL=1 bash "$E/manager.sh" reload-links </dev/null 2>&1); rc_not0 'a renewal the service did not take is a failure' "$?"
    has 'it is copied for the links' "renewed in Let's Encrypt" "$out"
    has 'the one put back is named, with its end' "so the previous one was put back, valid until $(cert_end_date_of "$E/cfg/link-cert.pem")" "$out"
    [[ $(file_fp) == "$old" && $(served_fp) == "$old" ]]; rc_is 'the file and the port agree on the previous one' 0 "$?"
    out=$(bash "$E/manager.sh" reload-links </dev/null 2>&1); rc_is 'the next run succeeds' 0 "$?"
    has 'and the open link takes the renewed one' 'Open links use it now' "$out"
    new=$(file_fp)
    [[ $new != "$old" && $(served_fp) == "$new" ]]; rc_is 'the port answers with the renewed one' 0 "$?"
    cmp -s "$E/cfg/link-cert.pem" "$E/le/live/darban-ovpn-links/fullchain.pem"; rc_is 'which is the one certbot renewed' 0 "$?"
    [[ $(pair_count) == 1 ]]; rc_is 'only the pair in use is kept' 0 "$?"
    stop_links_stub
}
cert_end_date_of() { date -u -d "$(openssl x509 -in "$1" -noout -enddate | cut -d= -f2)" +%Y-%m-%d; }

# X04 and T21, a pair changed while the link service reads it, is TestTheLinkServiceNeverReadsTwoPairs in
# internal/linkd: the read is inside darban-core.

# ---------- PR 3: this tool's hook in certbot's renewal file ----------
renew_hook() {
    # renew_hook <present|absent> <file> <hook> [older hook]...: the library's editor, run by itself.
    bash -c 'set -uo pipefail; source "$E/lib/common.sh"; darban_renew_hook "$@"' _ "$@"
}

test_the_renewal_file_is_changed_line_by_line() {
    # T11: only this tool's exact hook is added, moved or removed; everything else in the file stays as it was.
    local f=$E/renewal.conf hook='/opt/dar.ban/sbin/darban reload-links' old='systemctl try-restart darban-links.service' rc
    printf 'version = 2.9.0\r\ncert = /etc/letsencrypt/live/x/cert.pem\r\n\r\n[renewalparams]\r\nauthenticator = standalone\r\nrenew_hook = %s\r\npre_hook = %s\r\nrenew_hooks = %s\r\n' \
        "$hook" "$hook" "$hook" > "$f"
    renew_hook absent "$f" "$hook" "$old"; rc_is 'absent succeeds' 0 "$?"
    if grep -q '^renew_hook =' "$f"; then result 0 'this tool'"'"'s hook is removed'; else result 1 'this tool'"'"'s hook is removed'; fi
    grep -q "^pre_hook = $hook"$'\r'"\$" "$f"; rc_is 'another key with the same value stays' 0 "$?"
    grep -q "^renew_hooks = " "$f"; rc_is 'a key that only starts the same stays' 0 "$?"
    [[ $(grep -c $'\r$' "$f") == 7 ]]; rc_is 'Windows line ends stay on every line' 0 "$?"
    ok_if 'the file before is kept' test -s "$f.darban-backup"
    grep -q '^renew_hook' "$f.darban-backup"; rc_is 'and still names the hook' 0 "$?"
    cp "$f" "$E/after-absent"
    renew_hook absent "$f" "$hook" "$old"; rc_is 'a second absent succeeds' 0 "$?"
    cmp -s "$f" "$E/after-absent"; rc_is 'and changes nothing' 0 "$?"

    renew_hook present "$f" "$hook" "$old"; rc_is 'present succeeds' 0 "$?"
    [[ $(awk '/^\[renewalparams\]/ {getline; print; exit}' "$f") == "renew_hook = $hook"$'\r' ]]; rc_is 'it goes right under [renewalparams], with the same line end' 0 "$?"
    cp "$f" "$E/after-present"
    renew_hook present "$f" "$hook" "$old"; rc_is 'a second present succeeds' 0 "$?"
    cmp -s "$f" "$E/after-present"; rc_is 'and adds nothing' 0 "$?"

    # A dot in the path is not a pattern: a value that differs only there belongs to someone else.
    printf '[renewalparams]\nrenew_hook = /opt/darXban/sbin/darban reload-links\n' > "$f"
    renew_hook absent "$f" "$hook" "$old"
    grep -qx 'renew_hook = /opt/darXban/sbin/darban reload-links' "$f"; rc_is 'a hook that only looks like it stays' 0 "$?"
    renew_hook present "$f" "$hook" "$old"
    [[ $(grep -c '^renew_hook' "$f") == 1 ]] && grep -qx 'renew_hook = /opt/darXban/sbin/darban reload-links' "$f"; rc_is 'and present adds none beside it' 0 "$?"

    # The old hook that restarted the link service is moved to the reload.
    printf '[renewalparams]\nrenew_hook = %s\n' "$old" > "$f"
    renew_hook present "$f" "$hook" "$old"
    grep -qx "renew_hook = $hook" "$f" && ! grep -q 'try-restart' "$f"; rc_is 'the old hook becomes the reload' 0 "$?"
    printf 'version = 2.9.0\n' > "$f"
    renew_hook present "$f" "$hook" "$old"
    [[ $(tail -n 2 "$f") == "[renewalparams]"$'\n'"renew_hook = $hook" ]]; rc_is 'a file without the section gets one' 0 "$?"
    renew_hook absent "$E/no-such.conf" "$hook" "$old"; rc_is 'a missing file is no failure' 0 "$?"

    # A failed write is said, and leaves the file as it was.
    printf '[renewalparams]\nrenew_hook = %s\n' "$hook" > "$f"
    cp "$f" "$E/before-fail"
    printf '#!/usr/bin/env bash\nexit 1\n' > "$E/bin/mv"; chmod +x "$E/bin/mv"
    renew_hook absent "$f" "$hook" "$old"; rc=$?
    rm -f "$E/bin/mv"
    rc_not0 'a write that fails is a failure' "$rc"
    cmp -s "$f" "$E/before-fail"; rc_is 'and the file is as it was' 0 "$?"
    ok_if 'with nothing left beside it' test -z "$(find "$E" -maxdepth 1 -name 'renewal.conf.??????')"
}

test_uninstall_keeps_the_certificate_and_removes_only_this_hook() {
    # T15 and Q1: the links' Let's Encrypt certificate stays and certbot keeps renewing it; only this tool's hook
    # goes. A hook of another certificate stays. Using the certificate again puts the hook back.
    local out conf=$E/le/renewal/darban-ovpn-links.conf other=$E/le/renewal/other-site.conf
    built_server
    start_links_stub
    echo vpn.example.com > "$E/cfg/domain"
    make_test_ca vpn.example.com "$E/le/live/darban-ovpn-links" fullchain.pem privkey.pem
    mkdir -p "$E/le/renewal"
    printf '[renewalparams]\nauthenticator = standalone\n' > "$conf"
    printf '[renewalparams]\nauthenticator = standalone\nrenew_hook = /usr/local/bin/other-hook\n' > "$other"
    out=$(menu '5\nfirst\n1\n1\n0\n')
    has 'the kept certificate is used' "Links use the Let's Encrypt certificate this server got earlier" "$out"
    grep -qx "renew_hook = $E/sbin/darban reload-links" "$conf"; rc_is 'using it puts this tool'"'"'s hook in its renewal file' 0 "$?"
    menu '6\n1\n2\n0\n' >/dev/null
    cp "$other" "$E/other.before"

    out=$(bash "$E/lib/uninstall.sh" --yes 2>&1 </dev/null); rc_is 'uninstall succeeds' 0 "$?"
    if grep -q '^renew_hook' "$conf"; then result 0 'the hook line is gone, not only the program'; else result 1 'the hook line is gone, not only the program'; fi
    ok_if 'the certificate stays' test -s "$E/le/live/darban-ovpn-links/fullchain.pem"
    cmp -s "$other" "$E/other.before"; rc_is 'the hook of another certificate stays' 0 "$?"
    has 'the summary names the certificate' "$E/le/live/darban-ovpn-links" "$out"
    has 'says certbot still renews it' 'certbot still renews it' "$out"
    has 'and how to delete it' 'sudo certbot delete --cert-name darban-ovpn-links' "$out"
    lacks 'no failure is reported' 'could not remove' "$out"

    # Installed again: the next link that uses the certificate gives the hook back. The stand-in link service
    # is started once per test: a second start would make its systemctl call itself. The install makes the user of the
    # link service again, which the uninstall took.
    ok_if 'the uninstall took the user of the link service' test -e "$E/no-link-user" -a ! -e "$E/link-group"
    rm -f "$E/no-link-user"; echo 989 > "$E/link-group"
    out=$(menu '5\nfirst\n1\n1\n0\n')
    has 'a link is made again' '/l/' "$out"
    grep -qx "renew_hook = $E/sbin/darban reload-links" "$conf"; rc_is 'the hook comes back' 0 "$?"
    menu '6\n1\n2\n0\n' >/dev/null
    stop_links_stub

    # Remove everything, keeping the certificate: the same. What it says of the renewal depends on whether the setup
    # installed certbot, which Remove everything then takes away.
    local setup_certbot=0
    if grep -Eqx '(package|snap) certbot' "$E/cfg/.server-setup-started"; then setup_certbot=1; fi
    out=$(printf '2\n1\n1\nremove-everything\n' | bash "$E/manager.sh" remove-all 2>&1)
    has 'the certificate is kept' "Kept the Let's Encrypt certificate darban-ovpn-links" "$out"
    if (( setup_certbot )); then
        has 'and says nothing renews it once its certbot is gone' 'The certbot this setup installed is removed, so nothing renews it' "$out"
    else
        has 'and certbot still renews it' 'certbot still renews it' "$out"
    fi
    if grep -q '^renew_hook' "$conf"; then result 0 'the hook line is gone after Remove everything'; else result 1 'the hook line is gone after Remove everything'; fi
    cmp -s "$other" "$E/other.before"; rc_is 'and the other hook stays' 0 "$?"
}

# ---------- PR 4: Diagnostics say what is really wrong, and the docs claim only what is true ----------
own_openvpn_user() {
    # The account of OpenVPN, as the setup makes it.
    echo 'darban-openvpn:x:991:990:Darban OpenVPN:/nonexistent:/usr/sbin/nologin' >> "$E/passwd"
    echo 'darban-openvpn:x:990:' >> "$E/group"
}
test_diagnostics_say_which_user_openvpn_runs_as() {
    local out rc
    printf 'user nobody\ngroup nogroup\n' >> "$SERVER_CONF"
    out=$(mgr status); rc=$?
    has 'nobody is said' 'OpenVPN runs as nobody, a user other programs may run as too' "$out"
    has 'and what changes it' 'A new install gives it a user of its own' "$out"
    rc_is 'it is no problem' 0 "$rc"

    sed -i -e 's/^user nobody$/user darban-openvpn/' -e 's/^group nogroup$/group darban-openvpn/' "$SERVER_CONF"
    out=$(mgr status); rc=$?
    has 'an account that is missing is named' 'The account darban-openvpn, which server.conf runs OpenVPN as, is missing, so OpenVPN will not start again' "$out"
    has 'with the install command' 'get.sh | bash -s -- --version' "$out"
    rc_is 'as a problem' 1 "$rc"
    own_openvpn_user
    out=$(mgr status); rc=$?
    has 'its own user is right' 'OpenVPN runs as a user of its own, darban-openvpn' "$out"
    lacks 'and nothing is said of nobody' 'nobody, a user' "$out"
    rc_is 'and no problem' 0 "$rc"
    echo nobody > "$E/openvpn-runs-as"
    out=$(mgr status)
    has 'a process of another user is said' 'OpenVPN runs as nobody until it restarts, not as darban-openvpn' "$out"
    has 'with the restart' 'sudo systemctl restart openvpn-server@server.service' "$out"
    rm -f "$E/openvpn-runs-as"
    sed -i '/^darban-openvpn:/s#/usr/sbin/nologin#/bin/bash#' "$E/passwd"
    has 'an account that was changed is said' 'The account darban-openvpn, which OpenVPN runs as, was changed' "$(mgr status)"

    events_here
    lacks 'a queue of its user is right' 'is not a folder of' "$(mgr status)"
    mkdir -p "$E/link-wrong"; : > "$E/link-wrong/new"
    out=$(mgr status)
    has 'a queue of another user is named' "The event queue $E/events/new is not a folder of darban-openvpn, the user OpenVPN runs as" "$out"
    has 'with the fix' 'sudo systemctl restart darban-events-setup.service' "$out"
}
test_diagnostics_check_the_crl_as_openvpn_reads_it() {
    # N8 and T16: missing, unreadable for the user OpenVPN runs as, and close to its next update: each is named.
    local out rc
    echo 'user nobody' >> "$SERVER_CONF"
    out=$(mgr status); rc=$?
    has 'a healthy CRL is valid' 'Published CRL valid and complete' "$out"
    lacks 'and readable' 'cannot read the CRL' "$out"

    out=$(FAKE_RUNUSER_DENY=1 mgr status); rc=$?
    has 'a CRL nobody cannot read is named' 'OpenVPN runs as nobody and cannot read the CRL' "$out"
    has 'with what it means' 'every connection may be refused, or the last list it read stays in use' "$out"
    has 'and the fix' "sudo chmod 644 $CRL" "$out"
    rc_is 'it is a problem, not a warning' 1 "$rc"

    sed -i '/^user nobody$/d' "$SERVER_CONF"
    out=$(FAKE_RUNUSER_DENY=1 mgr status)
    lacks 'without a user, OpenVPN stays root and reads it' 'cannot read the CRL' "$out"

    # The user is the one server.conf names, with one of its own too, and the list of refused profiles is read as it.
    own_openvpn_user
    printf 'user darban-openvpn\n' >> "$SERVER_CONF"
    events_here
    printf '# darban-denied 1\n' > "$E/server/darban-denied"
    lacks 'a list it reads is no problem' 'cannot read' "$(mgr status)"
    out=$(FAKE_RUNUSER_DENY=1 mgr status)
    has 'a CRL its own user cannot read is named' 'OpenVPN runs as darban-openvpn and cannot read the CRL' "$out"
    has 'and so is the list of refused profiles' 'OpenVPN runs as darban-openvpn and cannot read the list of the profiles it refuses' "$out"
    has 'with the fix' "sudo chmod 644 $E/server/darban-denied" "$out"

    mv "$CRL" "$E/crl.away"
    out=$(mgr status); rc=$?
    has 'a missing CRL is named' "The CRL file $CRL is missing" "$out"
    has 'with what OpenVPN then does' 'OpenVPN does not start without it, and a running one keeps the last list it read' "$out"
    rc_is 'and it is a problem' 1 "$rc"
    lacks 'it is never called harmless' 'accept' "$(grep -i 'CRL' <<<"$out")"
    mv "$E/crl.away" "$CRL"

    # A CRL whose next update is due within a week.
    if [[ -n ${DARBAN_REAL_EASYRSA:-} ]]; then
        EASYRSA_CRL_DAYS=3 easyrsa gen-crl >/dev/null 2>&1
    else
        (cd "$PKI" && openssl ca -batch -config openssl.cnf -gencrl -crldays 3 -out crl.pem 2>/dev/null)
    fi
    cp "$PKI/crl.pem" "$CRL"
    out=$(mgr status)
    has 'a CRL close to its next update is a warning' 'but its next update is due' "$out"
    has 'with what happens then' 'Once it passes, every connection is refused' "$out"
}

test_status_cut_short_stops_quietly() {
    # N4, E7 and T10: a reader that goes away ends the output, with SIGPIPE's status, and no word of an abort.
    local rc
    # With SIGPIPE as a person's shell has it: a runner may start the tests with it ignored, which no shell can undo.
    { sleep 0.5; env --default-signal=PIPE bash "$E/manager.sh" status </dev/null; } 2>"$E/status.err" | true
    rc=${PIPESTATUS[0]}
    rc_is 'the status is SIGPIPE, neither a pass nor a fail' 141 "$rc"
    lacks 'nothing is called an abort' 'aborted unexpectedly' "$(cat "$E/status.err")"
    mgr status >/dev/null; rc=$?
    [[ $rc == 0 || $rc == 1 ]]; rc_is 'read to the end, it is still a pass or a fail' 0 "$?"
}

test_diagnostics_check_the_open_link_over_https() {
    # F09 and T9: while a link is open, the service's HTTPS answer is checked; with no link, nothing is wrong.
    local out rc
    out=$(mgr status)
    has 'no link, no service: said, and no problem' 'No link is open, so the link service is not running' "$out"
    lacks 'no false alarm' 'does not answer over HTTPS' "$out"
    start_links_stub
    menu '5\nalice\n1\n1\n0\n' >/dev/null
    sleep 0.5
    out=$(mgr status)
    has 'an open link is checked over HTTPS' 'The link service answers over HTTPS on TCP' "$out"
    # A key that does not belong to the certificate: the next link would not open.
    openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes -keyout "$E/other.key" -out "$E/other.pem" \
        -days 30 -subj /CN=127.0.0.1 >/dev/null 2>&1
    cp "$E/other.key" "$E/cfg/link-key.pem"
    out=$(mgr status); rc=$?
    has 'a pair that does not match is a problem' 'The link certificate and its key do not belong together' "$out"
    lacks 'and is not called fine' 'All checks passed' "$out"
    rc_is 'with the status of a problem' 1 "$rc"
    stop_links_stub
}

# ---------- connection events ----------
events_here() {
    # Connection events on in this fake server: the three lines in server.conf, the units, and the queue as
    # darban-events-setup.service makes it, owned by the user running the tests, here OpenVPN's user.
    mkdir -p "$E/events/tmp" "$E/events/new" "$E/events/work" "$E/events/bad" "$E/units"
    : > "$E/events/.mounted"
    : > "$E/units/darban-events.path"
    : > "$E/units/darban-watch.path"
    printf 'script-security 2\nclient-connect %s\nclient-disconnect %s\n' "$E/libexec/darban-ovpn-event" "$E/libexec/darban-ovpn-event" >> "$SERVER_CONF"
}
event() {
    # event <connect|disconnect> <name> [VAR=value]...: the real script, as OpenVPN runs it.
    local kind=$1 name=$2
    shift 2
    env -i PATH="$PATH" script_type="client-$kind" common_name="$name" trusted_ip=198.51.100.7 "$@" bash "$E/libexec/darban-ovpn-event"
}
this_boot() { local boot; read -r boot </proc/sys/kernel/random/boot_id; printf '%s' "$boot"; }
now_cs() { local up; read -r up _ </proc/uptime; up=${up/./}; printf '%s' "$((10#$up))"; }
raw_event() {
    # raw_event <file> <kind> <name> <cs> [serial] [us]: an event line as the script writes it, with chosen values.
    printf 'darban-event 1 %s %s %s %s %s 198.51.100.7 %s - - - -\n' "$2" "$3" "$(this_boot)" "$4" "${6:-${EPOCHREALTIME//[!0-9]/}}" "${5:--}" > "$E/events/new/$1"
}
queue_left() { find "$E/events/new" "$E/events/work" -mindepth 1 2>/dev/null; }
link_code() { web -o /dev/null -w '%{http_code}' "$1"; }

connect_into() {
    # connect_into <file> [VAR=value]...: the real script at a connection, with the file OpenVPN gives it as $1.
    local file=$1
    shift
    env -i PATH="$PATH" script_type=client-connect common_name=alice trusted_ip=198.51.100.7 "$@" bash "$E/libexec/darban-ovpn-event" "$file"
}
test_event_script_gives_the_routes_of_countries() {
    local file=$E/client.conf routes=$E/server/darban-direct.routes small=$E/server/darban-direct-small.routes version
    given() { : > "$file"; connect_into "$file" "$@"; }
    routes_given() { grep -c '^push "route ' "$file"; }
    printf '# darban-direct 1 android=yes\npush "route 2.176.0.0 255.240.0.0 net_gateway"\npush "dhcp-option DNS 198.51.100.66"\npush "route 5.160.0.0 255.255.0.0 net_gateway"\n' > "$routes"
    # No queue of connection events here: the routes do not need one.
    given IV_VER=2.6.12 IV_PLAT=win; rc_is 'OpenVPN 2: the script exits 0' 0 "$?"
    rc_is 'OpenVPN 2 gets both routes' 2 "$(routes_given)"
    if grep -q 'dhcp-option' "$file"; then result 0 'a line that is not a route is left out'; else result 1 'a line that is not a route is left out'; fi
    for version in 3.11.1 3.11.8 3.12.0 4; do
        given IV_VER=$version IV_PLAT=android
        if [[ $version == 4 ]]; then rc_is 'an unknown client gets none' 0 "$(routes_given)"; else rc_is "OpenVPN 3 $version gets them" 2 "$(routes_given)"; fi
    done
    for version in 3.11 3.11.0 3.10.6 3.7; do
        given IV_VER=$version
        rc_is "OpenVPN 3 $version, with the small limit and no small file, gets none" 0 "$(routes_given)"
    done
    printf '# darban-direct 1 android=yes\npush "route 2.176.0.0 255.240.0.0 net_gateway"\n' > "$small"
    given IV_VER=3.10.6; rc_is 'OpenVPN 3 3.10.6 gets the small file' 1 "$(routes_given)"
    given IV_VER=3.11.8; rc_is 'and 3.11.8 still the whole one' 2 "$(routes_given)"
    given; rc_is 'a client that says no version gets none' 0 "$(routes_given)"
    sed -i 's/android=yes/android=no/' "$routes"
    given IV_VER=3.11.8 IV_PLAT=android; rc_is 'without Android, an Android phone gets none' 0 "$(routes_given)"
    given IV_VER=3.11.3 IV_PLAT=win; rc_is 'and Windows still gets them' 2 "$(routes_given)"
    sed -i '1s/.*/# something else/' "$routes"
    given IV_VER=2.6.12; rc_is 'a file without its first line gives none' 0 "$(routes_given)"
    : > "$file"
    env -i PATH="$PATH" script_type=client-disconnect common_name=alice IV_VER=2.6.12 bash "$E/libexec/darban-ovpn-event" "$file"
    rc_is 'the end of a session: 0' 0 "$?"
    rc_is 'and it gives nothing' 0 "$(routes_given)"
    rm -f "$routes" "$small"
    given IV_VER=2.6.12; rc_is 'no routes file: 0' 0 "$?"
    connect_into "$E/no-such-folder/client.conf" IV_VER=2.6.12; rc_is 'a file it cannot write: 0' 0 "$?"
}

test_event_script_never_refuses_a_connection() {
    # E1, E1', E2, C.1 and C.13.2: the script OpenVPN runs exits 0 whatever happens, and writes one well-formed
    # line, only into a queue that is mounted and not full.
    local file line i
    event connect alice; rc_is 'no queue: it exits 0' 0 "$?"
    mkdir -p "$E/events/tmp" "$E/events/new"
    event connect alice; rc_is 'a queue without its mark: 0' 0 "$?"
    ok_if 'and nothing is written without the mark' test -z "$(find "$E/events" -mindepth 2)"
    : > "$E/events/.mounted"
    event connect 'bad name!'; rc_is 'a name OpenVPN should never give: 0' 0 "$?"
    env -i PATH="$PATH" script_type=up bash "$E/libexec/darban-ovpn-event"; rc_is 'another hook: 0' 0 "$?"
    ok_if 'and neither writes anything' test -z "$(find "$E/events" -mindepth 2)"
    event connect alice tls_serial_hex_0=0a:1B:2c; rc_is 'a connection: 0' 0 "$?"
    file=$(ls "$E/events/new")
    [[ $file =~ ^[0-9a-f-]{36}-[0-9]+-[0-9]+-[0-9]+$ ]]; rc_is 'its name is the boot, the time, the process and a random number' 0 "$?"
    line=$(cat "$E/events/new/$file")
    [[ $line =~ ^darban-event\ 1\ connect\ alice\ [0-9a-f-]{36}\ [0-9]+\ [0-9]{16}\ 198\.51\.100\.7\ 0a:1B:2c\ -\ -\ -\ -$ ]]
    rc_is 'its line holds the client, both clocks, the address and the serial' 0 "$?"
    ok_if 'and nothing is left half way' test -z "$(ls -A "$E/events/tmp")"
    rm -f "$E/events/new/"*
    event disconnect alice bytes_received=10 bytes_sent=20 time_duration=30 time_unix=1700000000 tls_serial_hex_0=zz
    line=$(cat "$E/events/new/"*)
    [[ $line == *' 198.51.100.7 - 10 20 30 1700000000' ]]; rc_is 'the end of a session holds its traffic, length and start; a bad serial is left out' 0 "$?"
    rm -f "$E/events/new/"*
    chmod 500 "$E/events/tmp"
    event connect alice; rc_is 'a folder it cannot write to: 0' 0 "$?"
    chmod 700 "$E/events/tmp"
    for i in $(seq 1 1000); do : > "$E/events/new/x$i"; done
    event connect alice; rc_is 'a full queue: 0' 0 "$?"
    [[ $(find "$E/events/new" -type f | wc -l) == 1000 ]]; rc_is 'and a full queue gets nothing more' 0 "$?"
}

test_event_worker_applies_and_sets_aside() {
    # T30, T36, T44, T58, C.12.2 and C.15.6: the worker takes each entry under a name of its own, applies a good event,
    # and sets aside with its reason anything that is not one. Nothing outside the queue is touched.
    local out target=$E/outside why pid
    events_here
    event connect alice
    event disconnect alice bytes_received=5 bytes_sent=6 time_duration=7 time_unix=1700000000
    echo keep > "$target"
    ln -s "$target" "$E/events/new/link"
    mkfifo "$E/events/new/fifo"
    raw_event hard connect bob 5; ln "$E/events/new/hard" "$E/events/hard-copy"
    head -c 600 /dev/zero | tr '\0' a > "$E/events/new/long"
    echo 'secret-content-123' > "$E/events/new/garbage"
    raw_event .hidden connect carol 5
    # An entry already in work/, from a run that stopped half way: it is applied, never overwritten.
    raw_event pending connect dave 5; mv "$E/events/new/pending" "$E/events/work/1-1"
    out=$(mgr events); rc_is 'the worker succeeds' 0 "$?"
    ok_if 'the queue is empty and nothing waits' test -z "$(queue_left)"
    has 'the client record has the connection' 'last_connect=' "$(cat "$E/varlib/clients/alice")"
    has 'and the end of the session' 'session_received=5' "$(cat "$E/varlib/clients/alice")"
    ok_if 'a hidden entry is applied too' test -s "$E/varlib/clients/carol"
    ok_if 'and the one that waited in work/' test -s "$E/varlib/clients/dave"
    ok_if 'a file with two hard links is not applied' test ! -e "$E/varlib/clients/bob"
    [[ $(cat "$target") == keep ]]; rc_is 'the target of a symbolic link is untouched' 0 "$?"
    [[ $(find "$E/events/bad" -name '*.why' | wc -l) == 5 ]]; rc_is 'five entries are set aside' 0 "$?"
    why=$(cat "$E"/events/bad/*.why)
    for reason in 'a symbolic link' 'not a regular file' 'more than one hard link' 'longer than 512 bytes' 'not an event line'; do
        has "the reason is kept: $reason" "$reason" "$why"
    done
    grep -q 'connection events set aside as malformed: 5' "$STUB_LOG"; rc_is 'they are counted in the journal' 0 "$?"
    lacks 'their content never reaches the journal' 'secret-content-123' "$(cat "$STUB_LOG")"
    raw_event old connect erin 5
    sed -i 's/ [0-9a-f-]\{36\} / 00000000-0000-0000-0000-000000000000 /' "$E/events/new/old"
    mgr events >/dev/null
    has 'an event of another boot is set aside' 'from another boot' "$(cat "$E"/events/bad/*.why)"

    # Two workers and the five-minute check at once, and a worker killed half way: every event is applied, once.
    for i in $(seq 1 40); do raw_event "e$i" connect "cc$i" $((100 + i)); done
    { mgr events & mgr sweep & mgr events & wait; } >/dev/null 2>&1
    [[ $(find "$E/varlib/clients" -name 'cc*' | wc -l) == 40 ]]; rc_is 'two workers and the check at once apply every event' 0 "$?"
    ok_if 'and leave nothing behind' test -z "$(queue_left)"
    for i in $(seq 1 200); do raw_event "k$i" connect "k$i" $((100 + i)); done
    setsid bash "$E/manager.sh" events >/dev/null 2>&1 </dev/null &
    pid=$!
    sleep 0.3
    kill -9 -- "-$pid" 2>/dev/null; wait "$pid" 2>/dev/null
    mgr events >/dev/null
    [[ $(find "$E/varlib/clients" -name 'k*' | wc -l) == 200 ]]; rc_is 'a worker killed half way: the next run applies the rest' 0 "$?"
    ok_if 'and nothing is left' test -z "$(queue_left)"
}

test_the_events_of_a_run_reach_the_log_together() {
    # The worker writes the events of a turn to the log of events.since in one go, the oldest first, each once, with the
    # user who holds the profile. An event that waits is not there yet, and a log that cannot be written holds none back.
    local log=$E/varlib/events/events.jsonl i got url meta
    events_here
    start_links_stub
    url=$(new_link alice)
    meta=$(ls "$E"/links/*.meta)
    raw_event z connect alice "$(link_cs "$meta")"
    raw_event a disconnect bob 9
    raw_event b connect bob 7
    FLOCK_FAIL='-w 10 8' mgr events >/dev/null
    got=$(sed -E 's/.*"kind":"([a-z]+)".*"profile":"([^"]+)".*/\1 \2/' "$log" | paste -sd, -)
    [[ $got == 'connected bob,disconnected bob' ]]; rc_is "what was applied is there, the oldest first (got $got)" 0 "$?"
    [[ $(link_code "$url") == 200 ]]; rc_is 'and the event that waits is not' 0 "$?"
    sed -i 's/^\([0-9]*\) [0-9]*/\1 0/' "$E"/events/work/*.next
    mgr events >/dev/null
    got=$(sed -E 's/.*"seq":([0-9]+).*"profile":"([^"]+)".*/\1 \2/' "$log" | paste -sd, -)
    [[ $got == '1 bob,2 bob,3 alice' ]]; rc_is "each has the next number, and is there once (got $got)" 0 "$?"
    [[ $(link_code "$url") == 410 ]]; rc_is 'the link ended with its event' 0 "$?"
    echo damage >> "$log"
    raw_event c connect carol 11
    mgr events >/dev/null; rc_is 'a log that cannot be written fails nothing' 0 "$?"
    ok_if 'the event is applied' test -s "$E/varlib/clients/carol"
    ok_if 'and leaves the queue' test -z "$(queue_left)"
    stop_links_stub
}

test_the_ca_file_of_server_conf_may_hold_several_cas() {
    # #110 and MZX-R-11: the file "ca" of server.conf names may hold several CA certificates. Diagnostics list each,
    # and pass while this tool's CA is one of them. A new client's record names the CA that issued it (ca_id), and a
    # revocation goes by it: this tool's CRL does not revoke what another CA issued.
    local out other=$E/other-ca id state
    openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -keyout "$other.key" -out "$other.crt" \
        -subj /CN=OldCA -days 30 >/dev/null 2>&1
    cat "$other.crt" "$PKI/ca.crt" > "$E/server/two-cas.crt"
    sed -i "s#^ca .*#ca $E/server/two-cas.crt#" "$SERVER_CONF"
    out=$(mgr status)
    has 'Diagnostics list the CA that is not this tool'"'"'s' 'OldCA, another CA' "$out"
    has 'and this tool'"'"'s, by its ID' "this tool's CA, ID " "$out"
    lacks 'a CA file of two certificates passes' 'cannot be used with this tool' "$out"
    sed -i "s#^ca .*#ca $other.crt#" "$SERVER_CONF"
    out=$(mgr status)
    has 'a CA file without this tool'"'"'s CA is a problem' "does not hold this tool's CA" "$out"
    sed -i "s#^ca .*#ca $PKI/ca.crt#" "$SERVER_CONF"

    menu '1\ndave\n0\n' >/dev/null
    id=$("$E/lib/darban-core" ca id --file "$PKI/ca.crt")
    has "a new client's record names the CA that issued it" "ca_id=$id" "$(cat "$E/varlib/clients/$(cn_of dave)")"
    has 'and its name' 'name=dave' "$(cat "$E/varlib/clients/$(cn_of dave)")"
    sed -i "s/^ca_id=.*/ca_id=$(printf 'f%.0s' $(seq 1 64))/" "$E/varlib/clients/$(cn_of dave)"
    out=$(revoke_menu dave)
    has 'a client another CA issued is not revoked by this one' 'was issued by another CA' "$out"
    state=$(state_row "$(cn_of dave)")
    [[ $state == V ]]; rc_is 'and it stays valid' 0 "$?"
}

test_a_record_that_cannot_be_read_is_left_as_it_was() {
    # H6 (#110): a record of when a client was seen, or of a file kept on the server, that cannot be read stops what
    # wanted it, and is left as it was: nothing empty or new is written in its place. Diagnostics name it. A client
    # with a random ID is recorded as one with a name.
    local before out
    events_here
    mkdir -p "$E/varlib/clients"
    printf 'first_seen=1700000000000001\nlast_se' > "$E/varlib/clients/alice"
    before=$(stat -c '%i:%Y:%s' "$E/varlib/clients/alice")
    raw_event a connect alice 5
    raw_event b connect K7m2Qx9TpR4vW8nZ 5
    mgr events >/dev/null
    [[ $(stat -c '%i:%Y:%s' "$E/varlib/clients/alice") == "$before" ]]; rc_is 'a client record that cannot be read is not written' 0 "$?"
    [[ $(cat "$E/varlib/clients/alice") == $'first_seen=1700000000000001\nlast_se' ]]; rc_is 'and is left as it was' 0 "$?"
    ok_if 'its event waits for a later run' test -n "$(queue_left)"
    has 'the event of a client with a random ID is recorded' 'last_connect=' "$(cat "$E/varlib/clients/K7m2Qx9TpR4vW8nZ")"
    menu '1\nbob\n0\n' >/dev/null
    printf 'share_id=0123\n' > "$E/clients/$(cn_of bob).share"
    mgr sweep >/dev/null
    [[ $(cat "$E/clients/$(cn_of bob).share") == 'share_id=0123' ]]; rc_is 'the check leaves a kept file record that cannot be read' 0 "$?"
    ok_if 'and the file it would describe' test -s "$E/clients/$(cn_of bob).ovpn"
    out=$(mgr status)
    has 'Diagnostics name the client record' 'so their connections are not recorded: alice' "$out"
    has 'and the record of the kept file' "so they are not deleted on time: $(cn_of bob)" "$out"
}

test_a_connection_event_ends_only_links_made_before_it() {
    # C.12.5, C.13.3, T29 and T47: a link records when it was made by a clock NTP cannot move. A connection after
    # that ends it; one at the same hundredth, one before it, or another client's leaves it. A link of an earlier
    # boot ends at any connection, and a link without that record waits for its time.
    local url meta cs out old plain
    events_here
    start_links_stub
    out=$(menu '5\nalice\n1\n1\n0\n')
    has 'with events on it says a connection ends it' 'or until alice connects' "$out"
    url=$(grep -oE 'https://[^ ]+/l/[0-9a-f]{64}' <<<"$out")
    meta=$(ls "$E"/links/*.meta)
    cs=$(sed -n 's/^created_cs=//p' "$meta")
    [[ $(sed -n 's/^created_boot=//p' "$meta") == "$(this_boot)" && $cs =~ ^[0-9]+$ ]]; rc_is 'the link records its boot and its hundredth of a second' 0 "$?"
    [[ $(link_code "$url/file") == 200 ]]; rc_is 'the link works' 0 "$?"
    has 'a download keeps the fields the link service does not know' "created_cs=$cs" "$(cat "$meta")"
    raw_event same connect alice "$cs"; raw_event before connect alice $((cs - 1)); raw_event other connect bob $((cs + 5))
    mgr events >/dev/null
    [[ $(link_code "$url") == 200 ]]; rc_is 'the same hundredth, before it, or another client: it stays' 0 "$?"
    raw_event after connect alice $((cs + 1))
    mgr events >/dev/null
    [[ $(link_code "$url") == 410 ]]; rc_is 'a connection after it ends it' 0 "$?"
    ok_if 'and leaves no copy of the profile' test -z "$(find "$E/links" -name '*.ovpn')"
    grep -q 'temporary link ended: alice connected' "$STUB_LOG"; rc_is 'the end is in the journal' 0 "$?"

    old=$(new_link alice)
    sed -i 's/^created_boot=.*/created_boot=00000000-0000-0000-0000-000000000000/' "$(ls -t "$E"/links/*.meta | head -n 1)"
    plain=$(new_link alice)
    sed -i '/^created_/d' "$(ls -t "$E"/links/*.meta | head -n 1)"
    raw_event later connect alice "$(now_cs)"
    mgr events >/dev/null
    [[ $(link_code "$old") == 410 ]]; rc_is 'a link of an earlier boot ends' 0 "$?"
    [[ $(link_code "$plain") == 200 ]]; rc_is 'a link made before the update waits for its time' 0 "$?"
    stop_links_stub
}

test_the_link_service_leaves_connections_to_the_events() {
    # C.7.3, #140: the link service never reads the management interface, so a session that is there ends nothing until
    # the events, or the five-minute check, see it.
    local url meta created
    link_mgmt_server
    events_here
    start_links_stub
    url=$(new_link alice)
    meta=$(ls "$E"/links/*.meta)
    created=$(sed -n 's/^created=//p' "$meta")
    printf 'TITLE\tOpenVPN\nCLIENT_LIST\talice\t198.51.100.7:1\t10.8.0.2\t\t1\t1\tnow\t%s\tUNDEF\t0\t0\tAES-256-GCM\nEND\n' "$(( created + 1 ))" > "$E/mgmt-status"
    sleep 1.5
    [[ $(link_code "$url") == 200 ]]; rc_is 'the link service did not end it' 0 "$?"
    stop_links_stub
    kill "$MGMT_PID" 2>/dev/null
}

test_the_serial_of_a_connection_only_narrows() {
    # C.15.4 and T69: a serial OpenVPN gives is compared as text, in one form. It keeps the link of another
    # certificate of the name, never ends one the rule keeps, and a malformed one ends nothing.
    local url meta cs serial lower
    events_here
    start_links_stub
    url=$(new_link alice)
    meta=$(ls "$E"/links/*.meta)
    cs=$(( $(sed -n 's/^created_cs=//p' "$meta") + 1 ))
    serial=$(openssl x509 -in "$PKI/issued/alice.crt" -noout -serial | sed 's/^serial=//')
    raw_event other connect alice "$cs" 7F:00:01
    mgr events >/dev/null
    [[ $(link_code "$url") == 200 ]]; rc_is 'the serial of another certificate keeps it' 0 "$?"
    raw_event bad connect alice "$cs" not-hex
    mgr events >/dev/null
    [[ $(link_code "$url") == 200 ]]; rc_is 'a malformed serial ends nothing' 0 "$?"
    has 'and is set aside' 'not an event line' "$(cat "$E"/events/bad/*.why)"
    # The same serial as OpenVPN writes it: lower case, with colons and a leading zero.
    lower=$(printf '0%s' "$serial" | tr 'A-F' 'a-f' | sed 's/../&:/g; s/:$//')
    raw_event same connect alice "$cs" "$lower"
    mgr events >/dev/null
    [[ $(link_code "$url") == 410 ]]; rc_is 'its own serial, in another form, ends it' 0 "$?"
    stop_links_stub
}

test_an_event_that_cannot_be_applied_now_waits() {
    # C.13.4, T35, T48 and T62: while the link files are held, a good event waits in work/ for its next try, however
    # often that fails, and is never called malformed. Once they are free, it ends the link.
    local url meta cs i out
    events_here
    start_links_stub
    url=$(new_link alice)
    meta=$(ls "$E"/links/*.meta)
    cs=$(( $(sed -n 's/^created_cs=//p' "$meta") + 1 ))
    raw_event go connect alice "$cs"
    for i in 1 2 3 4 5 6; do
        FLOCK_FAIL='-w 10 8' mgr events >/dev/null
        # Due again at once, as after its wait.
        sed -i 's/^\([0-9]*\) [0-9]*/\1 0/' "$E"/events/work/*.next
    done
    ok_if 'it waits in work/' test -n "$(find "$E/events/work" -name '*.next')"
    ok_if 'and is never set aside' test -z "$(ls -A "$E/events/bad")"
    has 'its tries are counted' '6 0 ' "$(cat "$E"/events/work/*.next)"
    has 'with the reason' 'the link files were busy' "$(cat "$E"/events/work/*.next)"
    ok_if 'the client record is written already' test -s "$E/varlib/clients/alice"
    [[ $(link_code "$url") == 200 ]]; rc_is 'the link is still open' 0 "$?"
    touch -d '-11 minutes' "$(find "$E/events/work" -type f ! -name '*.next')"
    out=$(mgr status)
    has 'an event waiting over 10 minutes is a problem, with why' 'waited more than 10 minutes (the last failure: the link files were busy)' "$out"
    mgr events >/dev/null
    [[ $(link_code "$url") == 410 ]]; rc_is 'once the files are free, the event ends the link' 0 "$?"
    ok_if 'and nothing waits any more' test -z "$(queue_left)"
    stop_links_stub
}

test_the_client_list_says_when_each_was_last_seen() {
    # E9, C.5 and C.15.1: LAST SEEN from the connection events, the same whatever their order or repeats; never
    # only once events are on.
    local row us
    has 'the list has the column' 'LAST SEEN' "$(mgr list)"
    row=$(mgr list | grep -E '^  alice ')
    lacks 'without events it claims nothing' 'never' "$row"
    events_here
    has 'with events on, a client not seen says so' 'never' "$(mgr list | grep -E '^  alice ')"
    us=${EPOCHREALTIME//[!0-9]/}
    printf 'darban-event 1 disconnect alice %s 9 %s 198.51.100.7 - 300 400 50 1700000100\n' "$(this_boot)" "$us" > "$E/events/new/b"
    mgr events >/dev/null
    printf 'darban-event 1 disconnect alice %s 8 %s 198.51.100.7 - 100 200 40 1700000000\n' "$(this_boot)" "$(( us - 5000000 ))" > "$E/events/new/a"
    printf 'darban-event 1 disconnect alice %s 9 %s 198.51.100.7 - 300 400 50 1700000100\n' "$(this_boot)" "$us" > "$E/events/new/b2"
    mgr events >/dev/null
    has 'an older session after a newer one changes nothing' 'session_received=300' "$(cat "$E/varlib/clients/alice")"
    has 'and the first time seen is the earliest' "first_seen=$(( us - 5000000 ))" "$(cat "$E/varlib/clients/alice")"
    has 'the end of a session says when it was seen' '1 min ago' "$(mgr list | grep -E '^  alice ')"
    mgmt_stub
    printf 'TITLE\tOpenVPN\nCLIENT_LIST\talice\t198.51.100.7:1\t10.8.0.2\t\t1\t1\tnow\t%s\tUNDEF\t0\t0\tAES-256-GCM\nEND\n' "$(date -u +%s)" > "$E/mgmt-reply"
    has 'a client connected now says so' ' now ' "$(mgr list | grep -E '^  alice ')"
}

test_the_link_service_keeps_fields_it_does_not_know() {
    # N17 and T42: a download writes the record back with the fields darban added; and darban knows when connection
    # events are on.
    local url key before out line missing=''
    start_links_stub
    url=$(new_link alice)
    key=$(printf '%s' "${url##*/}" | sha256sum | awk '{print $1}')
    printf 'later_one=42\nlater_two=1700000000000000\n' >> "$E/links/$key.meta"
    before=$(grep -v '^downloads=' "$E/links/$key.meta")
    rc_is 'the download works' 200 "$(link_code "$url/file")"
    out=$(cat "$E/links/$key.meta")
    has 'the download is counted' 'downloads=1' "$out"
    has 'and the fields it does not know stay' 'later_one=42' "$out"
    while IFS= read -r line; do grep -qxF -- "$line" <<<"$out" || missing+=" $line"; done <<<"$before"
    [[ -z $missing ]]; rc_is "all of them${missing:+, not:$missing}" 0 "$?"
    stop_links_stub
    rm -f "$E"/links/*.meta "$E"/links/*.ovpn "$E"/link-urls/*.url
    cp "$SERVER_CONF" "$E/conf.plain"
    events_here
    # P05: anything else than the two lines of this tool is no connection events.
    cp "$E/conf.plain" "$SERVER_CONF"; printf 'client-connect %s\n' "$E/libexec/darban-ovpn-event" >> "$SERVER_CONF"
    cp "$E/conf.plain" "$SERVER_CONF"; printf 'client-connect /other/darban-ovpn-event\nclient-disconnect /other/darban-ovpn-event\n' >> "$SERVER_CONF"
    cp "$E/conf.plain" "$SERVER_CONF"; events_here; printf 'client-connect %s\n' "$E/libexec/darban-ovpn-event" >> "$SERVER_CONF"
    has 'and darban says the same' 'LAST SEEN' "$(mgr list)"
    lacks 'darban does not call them on either' 'never' "$(mgr list | grep -E '^  alice ')"
}

test_the_five_minute_check() {
    # C.7, C.12.5 and C.15.5: the check ends expired links and the files a link left, ends the link of a client
    # connected with no event, but only while the clock has not jumped, starts a failed watcher again, and cleans
    # the queue.
    local key boot cs us since i name
    # Real profiles, so each link holds a certificate this tool can identify.
    for name in bob carol dave; do menu "1\n$name\n0\n" >/dev/null; done
    events_here
    mkdir -p "$E/links"
    boot=$(this_boot); cs=$(now_cs); us=${EPOCHREALTIME//[!0-9]/}
    printf 'name=alice\nexpires=1000\ncreated=1\ndownloads=0\n' > "$E/links/expired.meta"; : > "$E/links/expired.ovpn"
    : > "$E/links/left.ovpn"; touch -d '-2 minutes' "$E/links/left.ovpn"
    : > "$E/links/fresh.ovpn"
    mkdir -p "$E/link-urls"; : > "$E/link-urls/gone.url"; : > "$E/link-urls/later.url"; touch -d '-2 minutes' "$E/link-urls/gone.url" "$E/link-urls/later.url"
    # By the client's ID, as the tool writes a link (#110).
    link_record() {
        local id
        id=$(cn_of "$2")
        printf 'name=%s\nexpires=%s\ncreated=%s\ndownloads=0\ncreated_boot=%s\ncreated_cs=%s\ncreated_us=%s\n' "$id" "$(( $(date -u +%s) + 3600 ))" "$(( us / 1000000 ))" "$boot" "$cs" "$3" > "$E/links/$1.meta"
        cp "$E/clients/$id.ovpn" "$E/links/$1.ovpn"
    }
    link_record seen bob "$us"
    link_record jumped carol $(( us + 10000000 ))
    link_record later dave "$us"
    # The same client, with a profile whose certificate cannot be identified: it stays (C.12.4).
    link_record unknown bob "$us"; echo 'not a profile' > "$E/links/unknown.ovpn"
    mgmt_stub
    since=$(( us / 1000000 + 5 ))
    printf 'TITLE\tOpenVPN\nCLIENT_LIST\t%s\t198.51.100.7:1\t10.8.0.2\t\t1\t1\tnow\t%s\tUNDEF\t0\t0\tAES-256-GCM\nCLIENT_LIST\t%s\t198.51.100.8:1\t10.8.0.3\t\t1\t1\tnow\t%s\tUNDEF\t0\t0\tAES-256-GCM\nCLIENT_LIST\t%s\t198.51.100.9:1\t10.8.0.4\t\t1\t1\tnow\t%s\tUNDEF\t0\t0\tAES-256-GCM\nEND\n' \
        "$(cn_of bob)" "$since" "$(cn_of carol)" "$(( since + 20 ))" "$(cn_of dave)" "$(( us / 1000000 - 100 ))" > "$E/mgmt-reply"
    : > "$E/events/tmp/half"; touch -d '-11 minutes' "$E/events/tmp/half"
    : > "$E/events/bad/old"; touch -d '-8 days' "$E/events/bad/old"
    for i in $(seq 1 105); do : > "$E/events/bad/b$i"; done
    FAKE_FAILED=darban-events.path mgr sweep >/dev/null; rc_is 'the check succeeds' 0 "$?"
    ok_if 'an expired link is gone' test ! -e "$E/links/expired.meta"
    ok_if 'with its profile' test ! -e "$E/links/expired.ovpn"
    ok_if 'a profile left without its record for a while is gone' test ! -e "$E/links/left.ovpn"
    ok_if 'one just written stays' test -e "$E/links/fresh.ovpn"
    ok_if 'the address of a link that is gone goes' test ! -e "$E/link-urls/gone.url"
    ok_if 'and that of one that is there stays' test -e "$E/link-urls/later.url"
    ok_if 'a client connected after its link was made ends it' test ! -e "$E/links/seen.meta"
    ok_if 'but not while the clock has jumped since' test -e "$E/links/jumped.meta"
    ok_if 'nor with a session from before the link' test -e "$E/links/later.meta"
    ok_if 'nor a link whose certificate cannot be identified' test -e "$E/links/unknown.meta"
    grep -q 'seen by the five-minute check, with no event' "$STUB_LOG"; rc_is 'the end is in the journal' 0 "$?"
    grep -q 'systemctl reset-failed darban-events.path' "$STUB_LOG"; rc_is 'a failed watcher is reset' 0 "$?"
    grep -q 'systemctl start darban-events.path' "$STUB_LOG"; rc_is 'and started again' 0 "$?"
    ok_if 'what the script left half way is gone' test ! -e "$E/events/tmp/half"
    ok_if 'an entry set aside over a week ago is gone' test ! -e "$E/events/bad/old"
    [[ $(find "$E/events/bad" -mindepth 1 | wc -l) == 100 ]]; rc_is 'at most 100 stay set aside' 0 "$?"
}

link_lib() { bash -c 'set -uo pipefail; source "$E/lib/common.sh"; "$@"' link_lib "$@" 2>&1; }
test_the_user_of_openvpn_is_made_once_and_never_taken_over() {
    # A system user of its own, known by its own fields: one of that name that this tool did not make is left as it is.
    local out line
    out=$(link_lib darban_openvpn_account_make); rc_is 'it is made' 0 "$?"
    grep -qx 'darban-openvpn:x:991:990:Darban OpenVPN:/nonexistent:/usr/sbin/nologin' "$E/passwd"; rc_is 'with no home and no login shell' 0 "$?"
    grep -q 'useradd --system --user-group ' "$STUB_LOG"; rc_is 'as a system user with its own group' 0 "$?"
    link_lib darban_openvpn_account_ours; rc_is 'and is known again' 0 "$?"
    : > "$STUB_LOG"
    link_lib darban_openvpn_account_make >/dev/null; rc_is 'again: it is there' 0 "$?"
    ! grep -q 'useradd' "$STUB_LOG"; rc_is 'and nothing is made twice' 0 "$?"
    link_lib darban_openvpn_account_remove >/dev/null; rc_is 'it goes' 0 "$?"
    [[ ! -s $E/passwd && ! -s $E/group ]]; rc_is 'with its group' 0 "$?"
    link_lib darban_openvpn_account_remove >/dev/null; rc_is 'one that is not there is no failure' 0 "$?"
    out=$(FAKE_USERADD_FAILS=1 link_lib darban_openvpn_account_make); rc_not0 'a user that cannot be made fails' "$?"
    has 'and says so' 'The account darban-openvpn could not be made' "$out"

    echo 'darban-openvpn:x:500:alice' > "$E/group"
    out=$(link_lib darban_openvpn_account_make); rc_not0 'a group of someone else stops it' "$?"
    has 'it says what to do' 'sudo groupdel darban-openvpn' "$out"
    for line in '1500:500:Darban OpenVPN:/nonexistent:/usr/sbin/nologin' '500:100:Darban OpenVPN:/nonexistent:/usr/sbin/nologin' \
        '500:500::/nonexistent:/usr/sbin/nologin' '500:500:Darban OpenVPN:/home/x:/usr/sbin/nologin' '500:500:Darban OpenVPN:/nonexistent:/bin/bash'; do
        echo "darban-openvpn:x:$line" > "$E/passwd"
        out=$(link_lib darban_openvpn_account_make); rc_not0 "so does an account: $line" "$?"
        has 'it says what to do too' 'sudo userdel darban-openvpn' "$out"
        link_lib darban_openvpn_account_remove >/dev/null
        grep -qx "darban-openvpn:x:$line" "$E/passwd"; rc_is 'which stays' 0 "$?"
    done
    # One server.conf names already is the one OpenVPN runs as here, changed or not.
    printf 'user darban-openvpn\n' >> "$SERVER_CONF"
    link_lib darban_openvpn_account_make >/dev/null; rc_is 'the one server.conf names is used as it is' 0 "$?"
}
test_an_uninstall_keeps_the_user_openvpn_runs_as() {
    local out
    install_removal_scripts
    own_openvpn_user
    printf 'user darban-openvpn\ngroup darban-openvpn\n' >> "$SERVER_CONF"
    out=$(bash "$E/lib/uninstall.sh" --yes 2>&1 </dev/null); rc_is 'uninstall succeeds' 0 "$?"
    grep -q '^darban-openvpn:' "$E/passwd"; rc_is 'the user stays' 0 "$?"
    has 'and the summary says why' 'Kept, and OpenVPN does not start without it' "$out"
    # Without a server.conf that names it, nothing needs it.
    install_removal_scripts
    sed -i 's/ darban-openvpn$/ nobody/' "$SERVER_CONF"
    out=$(bash "$E/lib/uninstall.sh" --yes 2>&1 </dev/null); rc_is 'uninstall succeeds again' 0 "$?"
    ! grep -q '^darban-openvpn:' "$E/passwd" "$E/group"; rc_is 'one nothing names goes, with its group' 0 "$?"
    lacks 'and is not said to stay' 'OpenVPN does not start without it' "$out"
}
test_a_restore_keeps_the_user_of_this_server() {
    # Whichever user the backup names, server.conf gets the one this server runs OpenVPN as.
    local out fp
    backed_up_server
    fp=$(ca_fp)
    restore_it() { printf '2\n' | bash "$E/manager.sh" restore "$E/backup.tar" --ca-fingerprint "$fp" 2>&1; }
    out=$(restore_it); rc_is 'a server with nobody is restored' 0 "$?"
    grep -qx 'user nobody' "$SERVER_CONF" && grep -qx 'group nogroup' "$SERVER_CONF"; rc_is 'and keeps nobody' 0 "$?"
    ! grep -q 'useradd' "$STUB_LOG"; rc_is 'no account is made for it' 0 "$?"

    sed -i -e 's/^user nobody$/user darban-openvpn/' -e 's/^group nogroup$/group darban-openvpn/' "$SERVER_CONF"
    own_openvpn_user
    out=$(restore_it); rc_is 'one with its own user is restored from the same backup' 0 "$?"
    grep -qx 'user darban-openvpn' "$SERVER_CONF" && grep -qx 'group darban-openvpn' "$SERVER_CONF"; rc_is 'and keeps its own' 0 "$?"
    lacks 'without a word on it' 'user, differs' "$out"

    # Another user, set by hand: the template of this version is used, so its user is made first.
    sed -i -e 's/^user .*/user www-data/' -e 's/^group .*/group www-data/' "$SERVER_CONF"
    : > "$E/passwd"; echo 'darban-openvpn:x:500:alice' > "$E/group"
    out=$(restore_it); rc_is 'an account of someone else stops it' 1 "$?"
    has 'it says which' 'A group darban-openvpn is on this server that this tool did not make' "$out"
    grep -qx 'user www-data' "$SERVER_CONF"; rc_is 'and nothing changed' 0 "$?"
    : > "$E/group"
    out=$(FAKE_USERADD_FAILS=1 restore_it); rc_is 'so does one that cannot be made' 1 "$?"
    grep -qx 'user www-data' "$SERVER_CONF"; rc_is 'and nothing changed then either' 0 "$?"
    out=$(restore_it); rc_is 'then it is restored' 0 "$?"
    grep -qx 'user darban-openvpn' "$SERVER_CONF" && grep -q '^darban-openvpn:' "$E/passwd"; rc_is 'with a user of its own' 0 "$?"
}
test_the_user_of_the_link_service_is_made_once_and_never_taken_over() {
    # #140: a fixed system user and group, marked by the GID. One of the same name that this tool did not make stops the
    # install, is left as it is, and no uninstall removes it.
    local out
    : > "$E/no-link-user"; rm -f "$E/link-group"
    out=$(link_lib darban_link_account_make); rc_is 'it is made' 0 "$?"
    grep -qx 'darban-link:x:991:990:Darban link service:/nonexistent:/usr/sbin/nologin' "$E/passwd"; rc_is 'with no home and no login shell' 0 "$?"
    grep -q 'useradd --system --gid darban-link ' "$STUB_LOG"; rc_is 'as a system user' 0 "$?"
    [[ $(cat "$E/link-group") == 990 ]]; rc_is 'its group is marked by the GID' 0 "$?"
    : > "$STUB_LOG"
    link_lib darban_link_account_make >/dev/null; rc_is 'again: it is there' 0 "$?"
    ! grep -Eq 'useradd|groupadd' "$STUB_LOG"; rc_is 'and nothing is made twice' 0 "$?"
    link_lib darban_link_account_remove >/dev/null; rc_is 'it goes' 0 "$?"
    [[ ! -s $E/passwd && ! -s $E/group && ! -e $E/link-group ]]; rc_is 'with its group and its mark' 0 "$?"

    out=$(FAKE_USERADD_FAILS=1 link_lib darban_link_account_make); rc_not0 'a user that cannot be made' "$?"
    has 'it says so' 'The account darban-link could not be made' "$out"
    [[ ! -s $E/group && ! -e $E/link-group ]]; rc_is 'leaves no group behind' 0 "$?"

    echo 'darban-link:x:500:alice' > "$E/group"
    out=$(link_lib darban_link_account_make); rc_not0 'a group of someone else stops it' "$?"
    has 'it says what to do' 'sudo groupdel darban-link' "$out"
    link_lib darban_link_account_remove >/dev/null
    grep -qx 'darban-link:x:500:alice' "$E/group"; rc_is 'and is never removed' 0 "$?"
    echo 'darban-link:x:500:500::/home/darban-link:/bin/bash' > "$E/passwd"
    out=$(link_lib darban_link_account_make); rc_not0 'so does an account' "$?"
    has 'it says what to do too' 'sudo userdel darban-link' "$out"
    link_lib darban_link_account_remove >/dev/null
    grep -q '^darban-link:x:500:' "$E/passwd"; rc_is 'which stays as well' 0 "$?"
}

test_an_update_gives_the_links_to_the_user_of_the_link_service() {
    # #140: darban links-setup, which an install runs. A link made by the version before opens after it, its address moves
    # out of the folder the service reads, and the service that ran as root starts again as its user.
    local url key out
    export DARBAN_LINKS_SETTLE=0
    start_links_stub
    url=$(new_link alice)
    key=$(printf '%s' "${url##*/}" | sha256sum | awk '{print $1}')
    # As the version before kept them.
    mv "$E/link-urls/$key.url" "$E/links/$key.url"; rm -rf "$E/link-urls"
    chmod 600 "$E/links/$key".*; chmod 700 "$E/links" "$E/cfg" "$E/cfg/link-cert" "$E/cfg/link-cert/pairs"
    mkdir -p "$E/tmpfiles" "$E/run/darban-port-share"
    printf '# Darban OVPN\nd %s 2750 nobody root -\nd %s %s root root -\n' "$E/run/darban-port-share" "$E/links" 0700 > "$E/tmpfiles/darban-port-share.conf"
    : > "$STUB_LOG"
    out=$(mgr links-setup); rc_is 'it succeeds' 0 "$?"
    ok_if 'the address is in its own folder' test -s "$E/link-urls/$key.url" -a ! -e "$E/links/$key.url"
    [[ $(stat -c %a "$E/link-urls") == 700 && $(stat -c %a "$E/link-urls/$key.url") == 600 ]]; rc_is 'for root alone' 0 "$?"
    [[ $(stat -c %a "$E/links") == 2770 && $(stat -c %a "$E/links/$key.meta") == 640 && $(stat -c %a "$E/links/$key.ovpn") == 640 ]]
    rc_is 'the link files are the group'"'"'s' 0 "$?"
    [[ $(stat -c %a "$E/cfg") == 711 && $(stat -Lc %a "$E/cfg/link-cert/current") == 750 && $(stat -Lc %a "$E/cfg/link-key.pem") == 640 ]]
    rc_is 'and so is the key of the certificate' 0 "$?"
    grep -qx "d $E/run/darban-port-share 2750 nobody darban-link -" "$E/tmpfiles/darban-port-share.conf" \
        && grep -qx "d $E/links 2770 root darban-link -" "$E/tmpfiles/darban-port-share.conf"
    rc_is 'the rule of port-share names the group' 0 "$?"
    grep -q 'systemctl restart darban-links.service' "$STUB_LOG"; rc_is 'the service starts again' 0 "$?"
    wait_for '[[ $(link_code "$url/file") == 200 ]]'; rc_is 'and the link from before opens' 0 "$?"
    has 'menu 6 still shows its address' "$url" "$(menu '6\n1\n1\n0\n')"
    # The service replaces its own files whenever it likes. One that goes just when it is given to the group is no
    # failure; one that stays and cannot be given is. The stand-in for chgrp is that moment.
    cp "$E/bin/chgrp" "$E/chgrp.real"
    cat > "$E/bin/chgrp" <<STUB
#!/usr/bin/env bash
case "\${*: -1}" in */.serving.test) [[ -e "$E/chgrp-stays" ]] || rm -f "\${*: -1}"; exit 1 ;; esac
exec bash "$E/chgrp.real" "\$@"
STUB
    chmod +x "$E/bin/chgrp"
    echo 1 > "$E/links/.serving.test"; chmod 600 "$E/links/.serving.test"
    in_manager link_access_grant >/dev/null; rc_is 'a file the service took away meanwhile is no failure' 0 "$?"
    ok_if 'the stand-in took it' test ! -e "$E/links/.serving.test"
    echo 1 > "$E/links/.serving.test"; : > "$E/chgrp-stays"
    in_manager link_access_grant >/dev/null; rc_not0 'one that stays and cannot be given is' "$?"
    rm -f "$E/links/.serving.test" "$E/chgrp-stays"; mv "$E/chgrp.real" "$E/bin/chgrp"
    # Nothing touches the files once the new service starts, since it writes its own then.
    : > "$STUB_LOG"
    in_manager link_service_restart >/dev/null; rc_is 'the service starts again' 0 "$?"
    awk '/systemctl restart darban-links.service/ {r = NR} /^chgrp / {c = NR} END {exit !(r && c && c < r)}' "$STUB_LOG"; rc_is 'its files are given before it starts, never after' 0 "$?"
    # A symlink or a file that is not root's is never followed or kept as an address.
    echo secret > "$E/secret"; chmod 600 "$E/secret"
    ln -s "$E/secret" "$E/links/trap.meta"; ln -s "$E/secret" "$E/links/trap.url"
    mgr links-setup >/dev/null
    [[ $(stat -c %a "$E/secret") == 600 ]]; rc_is 'a symlink in the folder changes nothing elsewhere' 0 "$?"
    ok_if 'and is no address' test ! -e "$E/link-urls/trap.url" -a ! -L "$E/links/trap.url"
    rm -f "$E/links/trap.meta"
    : > "$E/no-link-user"
    out=$(mgr links-setup); rc_not0 'without the account it fails' "$?"
    has 'and says what makes it' 'Run the install command again' "$out"
    out=$(menu '5\nalice\n1\n1\n0\n')
    lacks 'and no link is made' '/l/' "$out"
    stop_links_stub
    unset DARBAN_LINKS_SETTLE
}

test_diagnostics_of_the_user_of_the_link_service() {
    # #140: the account, and the owner, the group and the mode of what the service reads and of what it must not.
    local out key
    start_links_stub
    key=$(printf '%s' "$(new_link alice)" | sed 's#.*/##' | tr -d '\n' | sha256sum | awk '{print $1}')
    has 'all right is one line' 'The link service has a user of its own, darban-link' "$(mgr status)"
    mkdir -p "$E/link-wrong"
    : > "$E/link-wrong/$key.url"
    out=$(mgr status); rc_is 'a wrong mode is a problem' 1 "$?"
    has 'it names the file and the fix' "$E/link-urls/$key.url is wrong" "$out"
    has 'with the command' 'sudo darban links-setup' "$out"
    : > "$E/link-wrong/$key.ovpn"; : > "$E/link-wrong/privkey.pem"
    has 'more of them are counted' '(and 2 more)' "$(mgr status)"
    rm -rf "$E/link-wrong"
    : > "$E/no-link-user"
    has 'a missing account is a problem' 'The account darban-link, which the link service runs as, is missing' "$(mgr status)"
    stop_links_stub
}

test_no_link_opens_for_a_user_who_may_not_have_it() {
    # H4: suspended and revoked, the open link ends at once; a user whose time is up has none, since no link outlives it.
    local url id user soon out meta
    template_server
    events_here
    start_links_stub
    mgr user create Kian --days 30 >/dev/null
    id=$(cn_of Kian); user=$(user_id Kian)
    # With no link left the service ends after a second, so closed is anything but the file.
    share_kian() { new_link Kian; }
    user_set() {
        python3 - "$E/varlib/users/$user.json" "$1" <<'PY'
import json, sys
u = json.load(open(sys.argv[1]))
u.update(json.loads(sys.argv[2]))
json.dump(u, open(sys.argv[1], "w"))
PY
    }
    url=$(share_kian)
    [[ $(link_code "$url/file") == 200 ]]; rc_is 'the link of an active user opens' 0 "$?"
    mgr user suspend "$user" >/dev/null
    [[ $(link_code "$url/file") != 200 ]]; rc_is 'suspended: it does not open any more' 0 "$?"
    [[ -z $(share_kian) ]]; rc_is 'and a new one is refused' 0 "$?"
    mgr user resume "$user" >/dev/null
    [[ $(link_code "$url/file") != 200 ]]; rc_is 'resumed: the old link stays closed' 0 "$?"

    # A day of 24 hours, of which 30 minutes are left.
    soon=$(( $(date -u +%s) + 1800 ))
    user_set "{\"duration\": 30, \"started\": $(( soon - 30 * 86400 ))}"
    url=$(share_kian)
    meta=$E/links/$(printf '%s' "${url##*/}" | sha256sum | awk '{print $1}').meta
    [[ $(link_code "$url") == 200 && $(sed -n 's/^expires=//p' "$meta") == "$soon" ]]; rc_is 'a link ends when the time of its user does' 0 "$?"
    user_set '{"started": 1000000000}'
    mgr sweep >/dev/null
    [[ $(link_code "$url/file") != 200 ]]; rc_is 'time up: the check ends a link made before the time was shortened' 0 "$?"
    [[ -z $(share_kian) ]]; rc_is 'and a new one is refused too' 0 "$?"

    user_set "{\"started\": $(date -u +%s)}"
    url=$(share_kian)
    [[ $(link_code "$url/file") == 200 ]]; rc_is 'with time again, a new link opens' 0 "$?"
    mgr profile revoke "$id" --yes >/dev/null
    [[ $(link_code "$url/file") != 200 ]]; rc_is 'revoked: it does not open any more' 0 "$?"
    ok_if 'nor is its address left' test ! -e "$E/link-urls/$(printf '%s' "${url##*/}" | sha256sum | awk '{print $1}').url"
    # The menu does not offer a revoked client: its name is refused, and Enter leaves without a link.
    out=$(menu '5\nKian\n\n0\n')
    has 'the menu refuses the name of a revoked client' '"Kian" is not in the list above' "$out"
    lacks 'and makes no link' '/l/' "$out"
    # Past the menu: the command, and the one function that makes links, refuse too, each with no link.
    out=$(mgr profile link "$id"); rc_not0 'the command makes no link for a revoked profile' "$?"
    lacks 'and shows no address' '/l/' "$out"
    out=$(in_manager act_link_make "$id" 3600); rc_not0 'nor does the function that makes links' "$?"
    has 'it says why' 'no longer has a valid certificate, so no link was made' "$out"
    ok_if 'no link and no address of any client is left' test -z "$(find "$E/links" "$E/link-urls" -type f \( -name '*.meta' -o -name '*.ovpn' -o -name '*.url' \))"
    # An answer after the name picks another client from the list, and the link made is that one's, never the revoked one's.
    url=$(share_kian)
    meta=$E/links/$(printf '%s' "${url##*/}" | sha256sum | awk '{print $1}').meta
    ok_if 'a number after the refused name makes a link of another client' test -s "$meta"
    ! grep -qFx "name=$id" "$E"/links/*.meta; rc_is 'and none is of the revoked client' 0 "$?"
    stop_links_stub
}

test_going_back_and_uninstalling_take_the_user_of_the_link_service_away() {
    # #140: an older version runs its link service as root, without the right to read another's files, so it gets its files
    # as it keeps them, and nothing it does not know is left behind.
    local out key lib=$E/fake-lib sbin=$E/fake-sbin
    export DARBAN_LINKS_SETTLE=0
    mkdir -p "$E/sbin" "$E/units" "$E/link-urls" "$E/cfg/link-cert/pairs/a"
    links_service_stub
    key=$(plant_link alice); echo 'https://example.invalid/l/x' > "$E/link-urls/$key.url"
    echo key > "$E/cfg/link-cert/pairs/a/privkey.pem"; chmod 640 "$E/cfg/link-cert/pairs/a/privkey.pem"
    cp "$REPO/systemd/darban-links.service" "$E/units/"
    stored_copy 20260101T000000 0.9.0
    printf '[Service]\nUser=root\n' > "$E/backups-tool/20260101T000000/units/darban-links.service"
    out=$(menu '9\n4\n2\n')
    has 'it goes back' 'Restored v0.9.0' "$out"
    ok_if 'the address is beside its link again' test -s "$E/links/$key.url" -a ! -e "$E/link-urls"
    [[ $(stat -c %a "$E/links") == 700 && $(stat -c %a "$E/links/$key.meta") == 600 ]]; rc_is 'and the files are root'"'"'s alone' 0 "$?"
    [[ $(stat -c %a "$E/cfg/link-cert/pairs/a/privkey.pem") == 600 && $(stat -c %a "$E/cfg") == 700 ]]; rc_is 'the key of the certificate too' 0 "$?"
    grep -q 'userdel -- darban-link' "$STUB_LOG"; rc_is 'the account goes' 0 "$?"
    ok_if 'with its mark' test ! -e "$E/link-group"
    awk '/systemctl stop darban-links.service/ {s = NR} /userdel -- darban-link/ {u = NR} /systemctl restart darban-links.service/ {r = NR} END {exit !(s && s < u && u < r)}' "$STUB_LOG"
    rc_is 'the service stops first and starts last' 0 "$?"

    # A version that has the account keeps it.
    fresh
    mkdir -p "$E/sbin" "$E/units"
    links_service_stub
    cp "$REPO/systemd/darban-links.service" "$E/units/"
    stored_copy 20260101T000000 0.9.0
    cp "$REPO/systemd/darban-links.service" "$E/backups-tool/20260101T000000/units/"
    has 'a version with the account is restored' 'Restored v0.9.0' "$(menu '9\n4\n2\n')"
    ! grep -q 'userdel' "$STUB_LOG"; rc_is 'and the account stays' 0 "$?"

    fresh
    mkdir -p "$lib" "$sbin" "$E/units" "$E/tmpfiles"; : > "$sbin/darban"
    printf 'd %s 2750 nobody darban-link -\n' "$E/run/darban-port-share" > "$E/tmpfiles/darban-port-share.conf"
    sed -e "s#^LIB=.*#LIB=$lib#" -e "s#^SBIN=.*#SBIN=$sbin#" -e "s#^UNITS=.*#UNITS=$E/units#" \
        -e 's/^\[\[ \$EUID == 0 \]\] .*/:/' "$REPO/setup/uninstall.sh" > "$E/lib/uninstall.sh"
    uninstall_state_paths
    out=$(bash "$E/lib/uninstall.sh" --yes 2>&1 </dev/null); rc_is 'uninstall succeeds' 0 "$?"
    lacks 'and complains of nothing' 'could not be removed' "$out"
    ok_if 'no account and no mark is left' test -e "$E/no-link-user" -a ! -e "$E/link-group"
    grep -qx "d $E/run/darban-port-share 2750 nobody root -" "$E/tmpfiles/darban-port-share.conf"
    rc_is 'port-share, which stays, names no group that is gone' 0 "$?"
    unset DARBAN_LINKS_SETTLE
}

test_diagnostics_of_connection_events() {
    # C.12.7, C.13.2, C.15.3, C.15.7, T39 and T49: what can be seen of the way from OpenVPN to this tool.
    local out
    : > "$E/units/darban-events.path" 2>/dev/null || { mkdir -p "$E/units"; : > "$E/units/darban-events.path"; }
    out=$(mgr status)
    has 'lines off: said, with why' "Connection events are off: server.conf was not made by this tool's setup" "$out"
    rm -f "$E/units/darban-events.path"
    events_here
    out=$(mgr status); rc_is 'healthy events pass' 0 "$?"
    has 'and say so' 'Connection events are seen: a link ends at the first connection' "$out"
    has 'the process limits are shown' 'Process limits of OpenVPN: LimitNPROC infinity, TasksMax 20' "$out"
    out=$(FAKE_NO_TMPFS=1 mgr status); rc_is 'a queue that is not mounted is a problem' 1 "$?"
    has 'named as such' "The event queue $E/events is not mounted" "$out"
    rm -f "$E/events/.mounted"
    has 'a mount without its folders ready is the same' 'is not mounted' "$(mgr status)"
    : > "$E/events/.mounted"
    has 'a failed watcher is a problem' 'darban-events.path is not running' "$(FAKE_FAILED=darban-events.path mgr status)"
    has 'a stopped check too' 'darban-sweep.timer is not active' "$(FAKE_FAILED=darban-sweep.timer mgr status)"
    has 'a small process limit is a problem' 'lets root run only 10 processes (LimitNPROC)' "$(FAKE_LIMITNPROC=10 mgr status)"
    # Connection tracking: a neutral line without the files, then the count, a warning at 80% and a failure at 95%.
    rm -rf "$E/conntrack"
    out=$(mgr status)
    has 'no conntrack files is a neutral line' 'Connection tracking table: not available' "$out"
    lacks 'and not a problem' 'Connection tracking table is' "$out"
    mkdir -p "$E/conntrack"; echo 65536 > "$E/conntrack/nf_conntrack_max"
    echo 1000 > "$E/conntrack/nf_conntrack_count"
    has 'a quiet table shows count, max and percent' 'Connection tracking table: 1000 of 65536 entries (1%)' "$(mgr status)"
    echo 52429 > "$E/conntrack/nf_conntrack_count"
    out=$(mgr status)
    has 'a table at 80% warns' 'Connection tracking table is 80% full (52429 of 65536): when it is full, new connections are dropped' "$out"
    echo 62260 > "$E/conntrack/nf_conntrack_count"
    out=$(mgr status); rc_is 'a table at 95% is a failure' 1 "$?"
    has 'without drops it says they are about to be' 'Connection tracking table is 95% full (62260 of 65536): new connections are about to be dropped' "$out"
    lacks 'and not that they are dropping now' 'since boot' "$out"
    lacks 'nor that users cannot open sites now' 'about to be dropped, so' "$out"
    has 'it says what will happen when they are' 'about to be dropped, and once they are, VPN users cannot open sites' "$out"
    printf 'entries searched found new invalid ignore delete delete_list insert insert_failed drop early_drop
00000010 0 0 0 0 0 0 0 0 0 00000000 0
00000010 0 0 0 0 0 0 0 0 0 0000000a 0
' > "$E/conntrack-stat"
    has 'with drops counted it says they are' 'Connection tracking table is 95% full (62260 of 65536): the kernel has dropped 10 new connections since boot' "$(mgr status)"
    has 'and that users could not open sites at those times, not that they cannot now' 'since boot, so VPN users could not open sites at those times' "$(mgr status)"
    printf 'entries drop searched
00000010 00000007 0
' > "$E/conntrack-stat"
    has 'the drop column is found by its name' 'dropped 7 new connections since boot' "$(mgr status)"
    printf 'no header here
1 2 3
' > "$E/conntrack-stat"
    has 'a file without the column counts as no drops' 'about to be dropped' "$(mgr status)"
    rm -f "$E/conntrack-stat"
    echo abc > "$E/conntrack/nf_conntrack_count"
    has 'an unreadable count is the neutral line, not a partial one' 'Connection tracking table: not available' "$(mgr status)"
    rm -rf "$E/conntrack"
    raw_event x connect alice 5; touch -d '-11 minutes' "$E/events/new/x"
    has 'an event waiting over 10 minutes is a problem' '1 connection event(s) waited more than 10 minutes' "$(mgr status)"
    rm -f "$E/events/new/x"
    : > "$E/events/bad/y"
    out=$(mgr status); rc_is 'an entry set aside is only a warning' 0 "$?"
    has 'named' '1 malformed connection event(s) were set aside' "$out"
    rm -f "$E/events/bad/y"
    chmod 644 "$E/libexec/darban-ovpn-event"
    out=$(mgr status); rc_is 'a script OpenVPN cannot run is a problem' 1 "$?"
    has 'named, with its effect' 'but root cannot run it, so connections may be refused' "$out"
    chmod 755 "$E/libexec/darban-ovpn-event"
    sed -i '/^script-security/d' "$SERVER_CONF"
    has 'the lines without script-security refuse every connection' 'but script-security is not set, so OpenVPN refuses every connection' "$(mgr status)"
    printf 'script-security 2\n' >> "$SERVER_CONF"
    # A session the server lists for over a minute, with no connect event.
    mgmt_stub
    printf 'TITLE\tOpenVPN\nCLIENT_LIST\talice\t198.51.100.7:1\t10.8.0.2\t\t1\t1\tthen\t%s\tUNDEF\t0\t0\tAES-256-GCM\nEND\n' "$(( $(date -u +%s) - 120 ))" > "$E/mgmt-reply"
    out=$(mgr status); rc_is 'a session with no event is a warning' 0 "$?"
    has 'it names the client' 'Connected, but no connection event was seen: alice' "$out"
    rm -f "$E/units/darban-events.path"
    has 'units removed on purpose are not called broken' 'Connection events are not processed' "$(mgr status)"
}

test_enable_events_writes_the_lines_only_when_safe() {
    # C.1, C.9, C.14.1, C.15.3, C.15.12, T26, T41 and T43: the lines go into server.conf with one restart only when
    # every check passes; anything in the way is named, and nothing changes.
    local out before
    mkdir -p "$E/events/tmp" "$E/events/new" "$E/events/work" "$E/events/bad" "$E/units"
    : > "$E/events/.mounted"; : > "$E/units/darban-events.path"
    out=$(mgr enable-events); rc_is 'a server.conf this tool did not make: no failure' 0 "$?"
    has 'it is named' "Connection events stay off: server.conf was not made by this tool's setup" "$out"
    sed -i '1i # Created by Darban OVPN server-setup.' "$SERVER_CONF"
    before=$(cat "$SERVER_CONF")
    printf 'client-connect /usr/local/bin/other-hook\n' >> "$SERVER_CONF"
    has 'another script stays the only one' 'already runs another client-connect or client-disconnect script' "$(mgr enable-events)"
    printf '%s\n' "$before" > "$SERVER_CONF"; printf 'script-security 1\n' >> "$SERVER_CONF"
    has 'script-security 1 allows no script' 'sets script-security 1, which lets OpenVPN run no script' "$(mgr enable-events)"
    printf '%s\n' "$before" > "$SERVER_CONF"
    has 'a small process limit is named' 'lets root run only 10 processes (LimitNPROC)' "$(FAKE_LIMITNPROC=10 mgr enable-events)"
    chmod 644 "$E/libexec/darban-ovpn-event"
    has 'a script that cannot run is named' "cannot run $E/libexec/darban-ovpn-event" "$(mgr enable-events)"
    chmod 755 "$E/libexec/darban-ovpn-event"
    has 'a queue that is not mounted is named' 'is not mounted' "$(FAKE_NO_TMPFS=1 mgr enable-events)"
    [[ $(cat "$SERVER_CONF") == "$before" ]]; rc_is 'none of these changed server.conf' 0 "$?"
    lacks 'or restarted OpenVPN' 'restart openvpn' "$(cat "$STUB_LOG")"

    out=$(FAIL_RESTART=1 mgr enable-events)
    has 'a restart that fails is rolled back' 'Connection events stay off' "$out"
    lacks 'and the lines are not left' 'client-connect' "$(cat "$SERVER_CONF")"
    : > "$STUB_LOG"
    out=$(mgr enable-events); rc_is 'all clear: it succeeds' 0 "$?"
    has 'it says the restart first' 'OpenVPN restarts once' "$out"
    has 'and that events are on' 'Connection events are on: a link now ends at the first connection the server sees' "$out"
    grep -qx 'script-security 2' "$SERVER_CONF"; rc_is 'script-security 2 is written' 0 "$?"
    grep -qx "client-connect $E/libexec/darban-ovpn-event" "$SERVER_CONF"; rc_is 'the connect line is written' 0 "$?"
    grep -qx "client-disconnect $E/libexec/darban-ovpn-event" "$SERVER_CONF"; rc_is 'the disconnect line is written' 0 "$?"
    [[ $(grep -c 'restart openvpn-server@server' "$STUB_LOG") == 1 ]]; rc_is 'with one restart' 0 "$?"
    grep -qx 'script-security 2' "$E/cfg/.event-lines"; rc_is 'what it added is recorded' 0 "$?"
    : > "$STUB_LOG"
    has 'again: nothing to do' 'Connection events are on.' "$(mgr enable-events)"
    lacks 'and no restart' 'restart' "$(cat "$STUB_LOG")"
    sed -i '1d' "$SERVER_CONF"
    sed -i '/^script-security/d' "$SERVER_CONF"; printf 'script-security 3\n' >> "$SERVER_CONF"
    has 'a higher script-security of the owner stays as it is' 'Connection events are on.' "$(mgr enable-events)"
}

test_uninstall_keeps_the_event_script_and_its_lines() {
    # Q2, C.9 and C.13.8: removing only the tool takes the units and the queue of connection events away, and
    # keeps the script and its lines, so OpenVPN needs no restart. The summary says how to remove them.
    local out units=$E/fake-units before
    install_removal_scripts
    events_here
    printf 'script-security 2\n' > "$E/cfg/.event-lines"
    for unit in darban-events.path darban-watch.path darban-watch.service darban-sweep.path darban-sweep.timer darban-events.service darban-sweep.service darban-expire.service darban-events-setup.service 'run-darban\x2devents.mount'; do : > "$units/$unit"; done
    before=$(cat "$SERVER_CONF")
    : > "$STUB_LOG"
    out=$(bash "$E/lib/uninstall.sh" --yes 2>&1 </dev/null); rc_is 'uninstall succeeds' 0 "$?"
    ok_if 'the units of connection events are gone' test -z "$(find "$units" -name 'darban-events*' -o -name 'darban-watch*' -o -name 'darban-sweep*' -o -name 'darban-expire*' -o -name 'run-darban*')"
    grep -q 'systemctl disable --now darban-events.path' "$STUB_LOG"; rc_is 'the watcher is stopped' 0 "$?"
    [[ $(grep -n 'systemctl' "$STUB_LOG" | head -n 1) == *'systemctl stop darban-expire.timer' ]]; rc_is 'the timer for kept files is stopped first' 0 "$?"
    ok_if 'the script stays' test -x "$E/libexec/darban-ovpn-event"
    [[ $(cat "$SERVER_CONF") == "$before" ]]; rc_is 'server.conf is untouched' 0 "$?"
    lacks 'OpenVPN is not restarted' 'restart openvpn' "$(cat "$STUB_LOG")"
    has 'the summary names the script' "$E/libexec/darban-ovpn-event" "$out"
    has 'and its lines' 'client-connect and client-disconnect, and script-security 2' "$out"
    has 'and how to remove them, in order' "sudo sed -i '\\#$E/libexec/darban-ovpn-event#d; /^script-security 2\$/d' $SERVER_CONF && sudo systemctl restart openvpn-server@server && sudo rm $E/libexec/darban-ovpn-event" "$out"
    event connect alice; rc_is 'the script still exits 0' 0 "$?"
}

test_restore_previous_turns_events_off_for_an_older_version() {
    # C.9, C.12.12 and C.13.8: going back to a version without connection events removes their units first, by
    # this version, and says what stays and how to remove it.
    local out backup=$E/backups-tool/20260101T000000
    mkdir -p "$E/sbin" "$backup/sbin" "$backup/lib" "$backup/units"
    printf '#!/usr/bin/env bash\nDARBAN_VERSION=1.0.0-rc.10\n' > "$backup/sbin/darban"
    echo 'old unit' > "$backup/units/darban-crl.timer"
    events_here
    for unit in darban-watch.path darban-watch.service darban-sweep.path darban-sweep.timer darban-events.service darban-sweep.service darban-expire.service darban-events-setup.service 'run-darban\x2devents.mount'; do : > "$E/units/$unit"; done
    out=$(menu '9\n4\n1\n0\n0\n')
    has 'it says the older version does not use them' 'v1.0.0-rc.10 does not use connection events' "$out"
    has 'and what stays' "These stay, so connections keep working: $E/libexec/darban-ovpn-event" "$out"
    ok_if 'nothing is removed on No' test -e "$E/units/darban-events.path"
    out=$(menu '9\n4\n2\n')
    has 'it restores' 'Restored v1.0.0-rc.10' "$out"
    ok_if 'the units of connection events are gone' test -z "$(find "$E/units" -name 'darban-events*' -o -name 'darban-watch*' -o -name 'darban-sweep*' -o -name 'darban-expire*' -o -name 'run-darban*')"
    ok_if 'the script stays' test -x "$E/libexec/darban-ovpn-event"
    grep -q 'client-connect' "$SERVER_CONF"; rc_is 'and its lines' 0 "$?"
}
test_the_event_script_leaves_the_address_to_a_version_that_reads_it() {
    # The script stays when an older version comes back, whose pattern takes no line that ends with the address in the tunnel.
    local kind
    events_here
    for kind in connect disconnect; do
        event "$kind" alice ifconfig_pool_remote_ip=10.8.0.2
        grep -q ' @10\.8\.0\.2$' "$E"/events/new/*; rc_is "$kind: the line has the address" 0 "$?"
        rm -f "$E"/events/new/*
        rm -f "$E/units/darban-watch.path"
        event "$kind" alice ifconfig_pool_remote_ip=10.8.0.2
        ok_if "$kind: an older version gets its line" test -n "$(queue_left)"
        lacks "$kind: without the address" '@' "$(cat "$E"/events/new/*)"
        rm -f "$E"/events/new/*
        : > "$E/units/darban-watch.path"
    done
}

# ---------- connection events: round 17 ----------
link_cs() { echo $(( $(sed -n 's/^created_cs=//p' "$1") + 1 )); }

test_an_event_is_read_once() {
    # C.13.1 and P03: its checks, its order and what is applied all come from one read. A change to the file after
    # it, as a writer that kept the file open could make, changes nothing.
    events_here
    raw_event a connect alice 5
    cat > "$E/mutate.sh" <<'SH'
for f in "$E"/events/work/*; do
    [[ $f == *.next ]] || sed -i 's/ alice / mallory /; s/ [0-9a-f-]\{36\} / 00000000-0000-0000-0000-000000000000 /' "$f"
done
SH
    # The stand-in flock runs the hook when the worker takes the CA lock: after it read and sorted, before it applies.
    FLOCK_HOOK="bash $E/mutate.sh" mgr events >/dev/null
    ok_if 'what was read is applied' test -s "$E/varlib/clients/alice"
    ok_if 'what the file says afterwards is not' test ! -e "$E/varlib/clients/mallory"
}

test_a_full_queue_is_worked_through_in_time() {
    # R18-14 and T70: 500 events already waiting in work/, the most one run takes, and five rounds of one client in
    # new/. The first look through work/ has no deadline of its own, so the first run is timed: it must end soon
    # after its deadline of EVENT_SECONDS, and the runs after it apply the rest, with none set aside.
    local i start took runs=0
    events_here
    for i in $(seq 1 500); do raw_event "s$i" connect "stress$i" $((100 + i)); mv "$E/events/new/s$i" "$E/events/work/old-$i"; done
    for i in 1 2 3 4 5; do
        raw_event "r$i-c" connect alice $((2000 + 2 * i))
        raw_event "r$i-d" disconnect alice $((2001 + 2 * i))
    done
    start=$SECONDS
    mgr events >/dev/null
    took=$(( SECONDS - start ))
    printf '  the first run took %s s\n' "$took"
    (( took <= 90 )); rc_is "the first run ends soon after its 60 s deadline (took ${took}s)" 0 "$?"
    while [[ -n $(queue_left) ]] && (( runs < 5 )); do mgr events >/dev/null; runs=$((runs + 1)); done
    ok_if 'the runs after it apply the rest' test -z "$(queue_left)"
    [[ $(find "$E/varlib/clients" -name 'stress*' | wc -l) == 500 ]]; rc_is 'every waiting event is applied' 0 "$?"
    ok_if 'the client of the five rounds is recorded' test -s "$E/varlib/clients/alice"
    ok_if 'none is set aside' test -z "$(ls -A "$E/events/bad")"
}

test_a_run_stops_at_its_limit_and_starts_again() {
    # C.15.5 and P04: a run applies at most its limit, also of what already waited in work/, and leaves its mark in
    # new/, so the path unit starts the next run, which applies the rest.
    local i
    events_here
    for i in $(seq 1 12); do raw_event "w$i" connect "bulk$i" $((100 + i)); mv "$E/events/new/w$i" "$E/events/work/old-$i"; done
    TEST_EVENT_MAX=5 mgr events >/dev/null
    [[ $(find "$E/varlib/clients" -name 'bulk*' | wc -l) == 5 ]]; rc_is 'one run applies no more than its limit' 0 "$?"
    ok_if 'and leaves its mark for the next run' test -e "$E/events/new/.darban-rerun"
    TEST_EVENT_MAX=5 mgr events >/dev/null
    TEST_EVENT_MAX=5 mgr events >/dev/null
    [[ $(find "$E/varlib/clients" -name 'bulk*' | wc -l) == 12 ]]; rc_is 'the next runs apply the rest' 0 "$?"
    ok_if 'the mark is gone once nothing is left' test ! -e "$E/events/new/.darban-rerun"
    ok_if 'and was never taken for an event' test -z "$(ls -A "$E/events/bad")"
}

test_a_claim_never_overwrites_an_entry() {
    # C.15.6, T44, T58 and P17: when the name a run would give is taken, the entry gets the next one; neither is lost.
    events_here
    raw_event first connect dave 5; mv "$E/events/new/first" "$E/events/work/fixed-1"
    raw_event second connect erin 6
    TEST_EVENT_RUN=fixed mgr events >/dev/null
    ok_if 'the entry already there is applied, not overwritten' test -s "$E/varlib/clients/dave"
    ok_if 'and the new one under the next name' test -s "$E/varlib/clients/erin"
    ok_if 'and nothing is left' test -z "$(queue_left)"
}

test_workers_take_turns_on_the_real_lock() {
    # C.6: with the real flock for the CA lock, two workers and the five-minute check at once apply every event.
    local i
    events_here
    mkdir -p "$E/realflock"; ln -s /usr/bin/flock "$E/realflock/flock"
    for i in $(seq 1 60); do raw_event "l$i" connect "lk$i" $((100 + i)); done
    ( PATH="$E/realflock:$PATH"; mgr events & mgr events & mgr sweep & wait ) >/dev/null 2>&1
    [[ $(find "$E/varlib/clients" -name 'lk*' | wc -l) == 60 ]]; rc_is 'every event is applied' 0 "$?"
    ok_if 'and nothing is left' test -z "$(queue_left)"
    ok_if 'and none waits for the lock' test -z "$(find "$E/events/work" -name '*.next')"
}

test_one_worker_at_a_time() {
    # While a worker holds the queue, another run reads none of it: an entry the worker took is neither set aside as
    # unreadable when that worker deletes it, nor applied twice. The sweep goes on without the queue; darban events
    # waits for the worker, then takes what is left.
    local waited=0
    events_here
    real_flock
    raw_event taken connect alice 5; mv "$E/events/new/taken" "$E/events/work/other-1"
    raw_event q1 connect queued1 11; raw_event q2 connect queued2 12; raw_event q3 connect queued3 13
    ( /usr/bin/flock 7; : > "$E/held"; while [[ -e $E/held ]]; do sleep 0.1; done ) 7>>"$E/events/.worker.lock" &
    while [[ ! -e $E/held ]] && (( waited < 100 )); do sleep 0.1; waited=$((waited + 1)); done
    : > "$STUB_LOG"
    env PATH="$E/realflock:$PATH" bash "$E/manager.sh" sweep </dev/null >/dev/null 2>&1
    ok_if 'the sweep leaves the entry the worker took' test -e "$E/events/work/other-1"
    ok_if 'and what waits in new/' test -e "$E/events/new/q1"
    ok_if 'and applies none of them' test -z "$(find "$E/varlib/clients" -name alice -o -name 'queued*' 2>/dev/null)"
    ok_if 'and sets none aside' test -z "$(ls -A "$E/events/bad")"
    grep -q 'set aside as malformed' "$STUB_LOG"; rc_is 'nor says so in the journal' 1 "$?"
    ( sleep 1; rm -f "$E/held" ) &
    env PATH="$E/realflock:$PATH" bash "$E/manager.sh" events </dev/null >/dev/null 2>&1
    wait
    ok_if 'darban events waits for the worker, then applies what is left' test -s "$E/varlib/clients/alice"
    [[ $(find "$E/varlib/clients" -name 'queued*' | wc -l) == 3 ]]; rc_is 'every entry of it' 0 "$?"
    ok_if 'and nothing is left' test -z "$(queue_left)"
    ok_if 'and none is set aside' test -z "$(ls -A "$E/events/bad")"
}

test_an_event_never_ends_a_link_it_cannot_identify() {
    # C.12.4 and P08: a link whose certificate this tool cannot identify is not ended by a connection; it stays until
    # its time is up or it is deleted in menu 6, and the diagnostics name it.
    local url meta ovpn
    events_here
    start_links_stub
    url=$(new_link alice)
    meta=$(ls "$E"/links/*.meta); ovpn=${meta%.meta}.ovpn
    awk '/^<cert>/ {print; print "MIIBbroken"; skip=1; next} /^<\/cert>/ {skip=0} !skip' "$ovpn" > "$E/broken.ovpn"
    cat "$E/broken.ovpn" > "$ovpn"
    raw_event go connect alice "$(link_cs "$meta")"
    mgr events >/dev/null
    [[ $(link_code "$url") == 200 ]]; rc_is 'the connection does not end it' 0 "$?"
    has 'the diagnostics name it' 'certificate this tool cannot identify: alice' "$(mgr status)"
    stop_links_stub
}

test_a_name_issued_again_starts_unseen() {
    # P09: LAST SEEN is of the certificate the name has now, so a name issued again has not been seen yet.
    events_here
    menu '1\nbob\n0\n' >/dev/null
    event connect "$(cn_of bob)"
    mgr events >/dev/null
    has 'a connection is seen' '1 min ago' "$(mgr list | grep -E '^  bob ')"
    revoke_menu bob >/dev/null
    menu '1\nbob\n0\n' >/dev/null
    has 'issued again, the name is not seen yet' 'never' "$(mgr list | grep -E '^  bob ')"
}

test_connection_serials_in_the_form_openvpn_gives_them() {
    # T69, C.15.4 and P16: the serials OpenVPN 2.7.9 gave in PR 0, as it writes them: 16 bytes, lower case, with
    # colons. The script keeps them as given, another certificate's serial keeps the link, and its own, in the same
    # form, ends it.
    local url meta s line own
    events_here
    start_links_stub
    url=$(new_link alice)
    meta=$(ls "$E"/links/*.meta)
    for s in 1c:d3:30:8b:d7:80:fa:18:19:46:39:7b:15:e8:3e:f8 77:ca:ad:24:66:a4:ec:65:31:04:76:60:01:6b:5b:a7 7e:4b:6c:9b:a2:27:47:ca:a6:4e:50:9a:cd:9f:39:0e; do
        rm -f "$E/events/new/"*
        event connect alice tls_serial_hex_0="$s"
        line=$(cat "$E/events/new/"*)
        [[ $line == *" 198.51.100.7 $s - - - -" ]]; rc_is "the script keeps $s as OpenVPN gives it" 0 "$?"
        mgr events >/dev/null
    done
    [[ $(link_code "$url") == 200 ]]; rc_is 'the serial of another certificate keeps the link' 0 "$?"
    own=$(openssl x509 -in "$PKI/issued/alice.crt" -noout -serial | sed 's/^serial=//' | tr 'A-F' 'a-f' | sed 's/../&:/g; s/:$//')
    event connect alice tls_serial_hex_0="$own"
    mgr events >/dev/null
    [[ $(link_code "$url") == 410 ]]; rc_is 'its own serial, in that form, ends it' 0 "$?"
    stop_links_stub
}

test_a_forged_event_reaches_no_further_than_its_client() {
    # P07, as the owner accepted it: a line another program of OpenVPN's user writes can end that client's link and
    # change its record; nothing else. A name that is not one goes nowhere.
    local a b bob_record
    events_here
    menu '1\nbob\n0\n' >/dev/null
    start_links_stub
    a=$(new_link alice)
    b=$(new_link bob)
    # A new client's record says which CA issued it; the event must leave it as it is.
    bob_record=$(cat "$E/varlib/clients/$(cn_of bob)")
    raw_event forged connect alice 999999999
    printf 'darban-event 1 connect ../../outside %s 5 %s 198.51.100.7 - - - - -\n' "$(this_boot)" "${EPOCHREALTIME//[!0-9]/}" > "$E/events/new/path"
    mgr events >/dev/null
    [[ $(link_code "$a") == 410 ]]; rc_is "the forged line ends that client's link" 0 "$?"
    [[ $(link_code "$b") == 200 ]]; rc_is "and no other client's" 0 "$?"
    [[ $(cat "$E/varlib/clients/$(cn_of bob)") == "$bob_record" ]]; rc_is 'it changes only that record' 0 "$?"
    has "a new client's record names the CA that issued it" "ca_id=$("$E/lib/darban-core" ca id --file "$PKI/ca.crt")" "$bob_record"
    ok_if 'a name that is a path is set aside' test -n "$(grep -l 'not an event line' "$E"/events/bad/*.why)"
    ok_if 'and writes nothing outside the record folder' test ! -e "$E/outside"
    stop_links_stub
}

# ---------- files kept on the server ----------
record_of() { sed -n "s/^$2=//p" "$E/clients/$1.share"; }
kept_cs() { echo $(( $(record_of "$1" created_cs) + 1 )); }
expire_unit() { mkdir -p "$E/units"; : > "$E/units/darban-expire.service"; }
share_event() {
    # share_event <file> <name> <cs> <share>: a connection as the script writes it when the profile names its share.
    printf 'darban-event 1 connect %s %s %s %s 198.51.100.7 - - - - - %s\n' "$2" "$(this_boot)" "$3" "${EPOCHREALTIME//[!0-9]/}" "$4" > "$E/events/new/$1"
}

test_a_kept_file_has_a_record_and_a_time() {
    # D3, C.10, C.12.13, C.13.5 and I14: a file kept on the server is a share like a link. Its record says when it
    # goes, which certificate it holds and where it points, so the tool never reads the file again.
    local out now expires
    expire_unit
    menu '1\nbob\n0\n' >/dev/null
    ok_if 'the file has a record beside it' test -s "$E/clients/$(cn_of bob).share"
    # Without a terminal, creating a client stops at its download box; sharing it again says when it goes.
    has 'keeping it says when it goes' 'It is deleted in 24 h, or when bob connects.' "$(menu '5\nbob\n2\n0\n')"
    now=$(date -u +%s); expires=$(record_of "$(cn_of bob)" expires)
    (( expires > now + 86400 - 120 && expires <= now + 86400 )); rc_is 'which expires after the hours of Settings' 0 "$?"
    [[ $(record_of "$(cn_of bob)" serial) == "$(serial_of "$PKI/issued/$(cn_of bob).crt" | sed 's/^0*//')" ]]; rc_is 'it names the certificate in the file' 0 "$?"
    has 'and where the file points' 'remote=remote vpn.example.com 1194' "$(cat "$E/clients/$(cn_of bob).share")"
    [[ $(record_of "$(cn_of bob)" share_id) =~ ^[0-9a-f]{16}$ ]]; rc_is 'and has an identity of its own' 0 "$?"
    grep -q -- "systemd-run --quiet --unit=darban-expire --on-calendar=@$expires --timer-property=AccuracySec=1s" "$STUB_LOG"
    rc_is 'one timer is set for its time' 0 "$?"
    lacks 'no profile names its share while the flag is off' 'UV_DARBAN_SHARE' "$(cat "$E/clients/$(cn_of bob).ovpn")"
    # A read of the file would move its access time: menu 6, its commands, Diagnostics and a name check leave it.
    touch -a -d '@1000000000' "$E/clients/$(cn_of bob).ovpn"
    out=$(menu '6\n\n0\n')
    has 'menu 6 shows the time a file has left' '24 h left' "$(grep -A2 'FILES ON THE SERVER' <<<"$out")"
    has 'and that it was not read yet' 'not read yet' "$out"
    has 'it says when a file goes' 'A file on the server goes the same way.' "$out"
    out=$(menu '6\n1\n1\n0\n')
    has 'the commands come again' 'USERPROFILE' "$out"
    has 'with the address from the record' 'vpn.example.com:1194/UDP' "$out"
    mgr status >/dev/null
    menu '1\nbob\n0\n' >/dev/null
    [[ $(stat -c %X "$E/clients/$(cn_of bob).ovpn") == 1000000000 ]]; rc_is 'and none of them read the file' 0 "$?"
    touch -a -d "@$(( $(date -u +%s) + 5 ))" "$E/clients/$(cn_of bob).ovpn"
    out=$(menu '6\n\n0\n')
    has 'a file read after it was made says so' 'file read' "$out"
    has 'with what that means' 'file read: the file was read after it was made; Darban cannot tell by whom.' "$out"
    out=$(FAKE_ATIME=noatime menu '6\n\n0\n')
    lacks 'without access times nothing is claimed' 'file read' "$out"
    lacks 'either way' 'not read yet' "$out"
    has 'Settings says what the time is for' 'A link or a file kept on the server is removed after this time' "$(menu '7\n3\n\n0\n0\n')"
}

test_a_connection_deletes_the_kept_file_made_before_it() {
    # E3, E4, T29, T38 and T61: a connection after the file was made deletes it, with its record; one at the same
    # hundredth, one before it, one holding another certificate, or another client's leaves it. The timer then
    # waits for the next file.
    local cs
    events_here; expire_unit
    menu '1\nbob\n0\n' >/dev/null
    menu '1\ncarol\n0\n' >/dev/null
    cs=$(record_of "$(cn_of bob)" created_cs)
    raw_event same connect "$(cn_of bob)" "$cs"
    raw_event before connect "$(cn_of bob)" $(( cs - 1 ))
    raw_event serial connect "$(cn_of bob)" $(( cs + 1 )) 0BADC0DE
    raw_event other connect dave $(( cs + 1 ))
    mgr events >/dev/null
    ok_if 'a connection at the same hundredth, before it, or with another certificate leaves it' test -s "$E/clients/$(cn_of bob).ovpn"
    : > "$STUB_LOG"
    raw_event after connect "$(cn_of bob)" $(( cs + 1 )) "$(serial_of "$PKI/issued/$(cn_of bob).crt")"
    mgr events >/dev/null
    ok_if 'a connection after it deletes the file' test ! -e "$E/clients/$(cn_of bob).ovpn"
    ok_if 'with its record' test ! -e "$E/clients/$(cn_of bob).share"
    ok_if "another client's file stays" test -s "$E/clients/$(cn_of carol).ovpn"
    grep -q "profile deleted from server: .*/$(cn_of bob).ovpn, $(cn_of bob) connected" "$STUB_LOG"; rc_is 'the journal says why' 0 "$?"
    grep -q "systemd-run .*--on-calendar=@$(record_of "$(cn_of carol)" expires) " "$STUB_LOG"; rc_is 'the timer now waits for the next file' 0 "$?"
    has 'and the client record has the connection' 'last_connect=' "$(cat "$E/varlib/clients/$(cn_of bob)")"
    # A file of an earlier boot is older than any event in the queue.
    sed -i 's/^created_boot=.*/created_boot=00000000-0000-0000-0000-000000000000/' "$E/clients/$(cn_of carol).share"
    raw_event boot connect "$(cn_of carol)" 5
    mgr events >/dev/null
    ok_if 'a file of an earlier boot goes at any connection' test ! -e "$E/clients/$(cn_of carol).ovpn"
}

test_the_share_a_profile_names_only_narrows() {
    # E7, C.11 and C.12.4 bullet 5: a connection that names another share leaves the file or link; one that names
    # this share, or none, ends it. The script passes the name on from a connection only, and it never reaches past
    # its own client.
    local id cs url meta
    events_here
    menu '1\nbob\n0\n' >/dev/null
    id=$(record_of "$(cn_of bob)" share_id); cs=$(kept_cs "$(cn_of bob)")
    share_event other "$(cn_of bob)" "$cs" 0123456789abcdef
    mgr events >/dev/null
    ok_if 'a connection naming another share leaves the file' test -s "$E/clients/$(cn_of bob).ovpn"
    share_event this "$(cn_of bob)" "$cs" "$id"
    mgr events >/dev/null
    ok_if 'one naming its own share deletes it' test ! -e "$E/clients/$(cn_of bob).ovpn"
    rm -f "$E/events/new/"*
    event connect alice UV_DARBAN_SHARE=0123456789abcdef
    [[ $(cat "$E/events/new/"*) == *' - - - - 0123456789abcdef' ]]; rc_is 'the script writes the share a connection names' 0 "$?"
    rm -f "$E/events/new/"*
    event connect alice 'UV_DARBAN_SHARE=../x'
    [[ $(cat "$E/events/new/"*) == *' - - - -' ]]; rc_is 'and leaves out one that is not a share' 0 "$?"
    rm -f "$E/events/new/"*
    event disconnect alice UV_DARBAN_SHARE=0123456789abcdef
    lacks 'the end of a session names none' '0123456789abcdef' "$(cat "$E/events/new/"*)"
    rm -f "$E/events/new/"*
    # With the flag, a profile names its share, and a link made from it keeps the name.
    echo 'SHARE_ID_IN_PROFILE=yes' >> "$E/cfg/config"
    menu '1\ncarol\n0\n' >/dev/null
    id=$(record_of "$(cn_of carol)" share_id)
    has 'with the flag a profile names its share' $'setenv UV_DARBAN_SHARE '"$id"$'\npush-peer-info' "$(cat "$E/clients/$(cn_of carol).ovpn")"
    start_links_stub
    url=$(new_link carol)
    meta=$(ls "$E"/links/*.meta)
    id=$(sed -n 's/^share_id=//p' "$meta")
    has 'the link holds the same name as its profile' "setenv UV_DARBAN_SHARE $id" "$(cat "${meta%.meta}.ovpn")"
    share_event other "$(cn_of carol)" "$(link_cs "$meta")" 0123456789abcdef
    share_event alien alice "$(link_cs "$meta")" "$id"
    mgr events >/dev/null
    [[ $(link_code "$url") == 200 ]]; rc_is "another share, or carol's share named by another client, leaves the link" 0 "$?"
    share_event this "$(cn_of carol)" "$(link_cs "$meta")" "$id"
    mgr events >/dev/null
    [[ $(link_code "$url") == 410 ]]; rc_is 'its own share ends it' 0 "$?"
    stop_links_stub
}

test_the_timer_for_kept_files() {
    # C.13.5, T50 and T63: the check deletes a file whose time is up; a timer left from a file shared again never
    # deletes the newer one, because the check reads every time from the records. A timer that cannot be set leaves
    # the file to the five-minute check, with a warning and a yellow line in Diagnostics.
    local out
    expire_unit
    menu '1\nbob\n0\n' >/dev/null
    sed -i "s/^expires=.*/expires=$(( $(date -u +%s) - 1 ))/" "$E/clients/$(cn_of bob).share"
    : > "$STUB_LOG"
    mgr sweep >/dev/null; rc_is 'the check succeeds' 0 "$?"
    ok_if 'a file whose time is up goes' test ! -e "$E/clients/$(cn_of bob).ovpn"
    ok_if 'with its record' test ! -e "$E/clients/$(cn_of bob).share"
    grep -q "profile deleted from server: .*/$(cn_of bob).ovpn, its time was up" "$STUB_LOG"; rc_is 'the journal says why' 0 "$?"
    menu '5\nbob\n2\n0\n' >/dev/null
    ok_if 'shared again, the file is back' test -s "$E/clients/$(cn_of bob).ovpn"
    mgr sweep >/dev/null
    ok_if 'and the check of the old timer leaves it' test -s "$E/clients/$(cn_of bob).ovpn"
    grep -q 'systemctl stop darban-expire.timer' "$STUB_LOG"; rc_is 'the old timer is stopped before a new one is set' 0 "$?"
    out=$(FAIL_SYSTEMD_RUN=1 menu '1\ncarol\n0\n')
    has 'a timer that cannot be set is said' 'the five-minute check deletes it once its time is up' "$out"
    ok_if 'and the file is still made' test -s "$E/clients/$(cn_of carol).share"
    out=$(FAKE_FAILED=darban-expire.timer mgr status)
    has 'Diagnostics then warn' 'The timer that deletes a kept file at its time is not set' "$out"
    lacks 'only then' 'The timer that deletes a kept file at its time is not set' "$(mgr status)"
}

test_a_file_from_before_gets_its_whole_time() {
    # L1, L7 and E6: a file kept by an earlier version has no record. The first check gives it one, with the whole
    # time of Settings, once in the journal. So does a file something else rewrote. A file of a name the CA does
    # not know, a symbolic link and any other file stay untouched, and a record without its file goes.
    local now expires
    menu '1\nbob\n0\n' >/dev/null
    rm -f "$E/clients/$(cn_of bob).share"
    echo keep > "$E/clients/stranger.ovpn"
    echo mine > "$E/outside"; ln -s "$E/outside" "$E/clients/carol.ovpn"
    echo orphan > "$E/clients/ghost.share"
    : > "$STUB_LOG"
    mgr sweep >/dev/null
    ok_if 'a file from before gets a record' test -s "$E/clients/$(cn_of bob).share"
    now=$(date -u +%s); expires=$(record_of "$(cn_of bob)" expires)
    (( expires > now + 86400 - 120 && expires <= now + 86400 )); rc_is 'with the whole time from now' 0 "$?"
    [[ -n $(record_of "$(cn_of bob)" serial) ]]; rc_is 'and the certificate it holds' 0 "$?"
    [[ $(grep -c 'profile kept on the server from before' "$STUB_LOG") == 1 ]]; rc_is 'said once in the journal' 0 "$?"
    mgr sweep >/dev/null
    [[ $(grep -c 'profile kept on the server from before' "$STUB_LOG") == 1 ]]; rc_is 'and not again' 0 "$?"
    ok_if 'a file of a name the CA does not know gets none' test ! -e "$E/clients/stranger.share"
    [[ $(cat "$E/clients/stranger.ovpn") == keep ]]; rc_is 'and is untouched' 0 "$?"
    ok_if 'a symbolic link gets none' test ! -e "$E/clients/carol.share"
    [[ $(cat "$E/outside") == mine ]]; rc_is 'and its target is untouched' 0 "$?"
    ok_if 'a record without its file goes' test ! -e "$E/clients/ghost.share"
    sed -i 's/^expires=.*/expires=1/' "$E/clients/$(cn_of bob).share"
    echo '# changed elsewhere' >> "$E/clients/$(cn_of bob).ovpn"
    mgr sweep >/dev/null
    ok_if 'a file rewritten by something else is not deleted by a record of the old one' test -s "$E/clients/$(cn_of bob).ovpn"
    (( $(record_of "$(cn_of bob)" expires) > now )); rc_is 'it gets its whole time again' 0 "$?"
}

test_a_thousand_kept_files() {
    # T50 and T63 at scale: a thousand files kept on the server, in one check, then all due at once.
    local i serial start took
    mkdir -p "$E/units"; : > "$E/units/darban-expire.service"
    start=$(( $(date -u +%s) + 7200 ))
    for i in $(seq 1 1000); do
        serial=$(printf '%X' $(( 70000 + i )))
        printf 'V\t351231235959Z\t\t%s\tunknown\t/CN=k%s\n' "$serial" "$i" >> "$PKI/index.txt"
        echo "profile $i" > "$E/clients/k$i.ovpn"
        printf 'share_id=%016x\nname=k%s\nserial=%s\ncreated=%s\nexpires=%s\nremote=remote vpn.example.com 1194\nfile=%s\n' \
            "$i" "$i" "$serial" "$(date -u +%s)" "$(( start + i ))" "$(stat -c '%i:%Y:%s' "$E/clients/k$i.ovpn")" > "$E/clients/k$i.share"
    done
    : > "$STUB_LOG"
    SECONDS=0
    mgr sweep >/dev/null; rc_is 'the check of a thousand files succeeds' 0 "$?"
    took=$SECONDS
    printf '    a thousand files not due: %s s\n' "$took"
    (( took < 60 )); rc_is 'within a minute' 0 "$?"
    [[ $(find "$E/clients" -name 'k*.ovpn' | wc -l) == 1000 ]]; rc_is 'and none of them goes before its time' 0 "$?"
    grep -q -- "--on-calendar=@$(( start + 1 )) " "$STUB_LOG"; rc_is 'the timer is set for the earliest' 0 "$?"
    sed -i 's/^expires=.*/expires=1/' "$E"/clients/k*.share
    SECONDS=0
    mgr sweep >/dev/null
    took=$SECONDS
    printf '    a thousand files due at once: %s s\n' "$took"
    [[ $(find "$E/clients" -name 'k*' | wc -l) == 0 ]]; rc_is 'a thousand files due at once all go' 0 "$?"
    (( took < 120 )); rc_is 'within two minutes' 0 "$?"
}

# ---------- backup and restore of the CA ----------
AGE_KEY=age1$(printf 'q%.0s' $(seq 1 58))
template_server() {
    # The server folder as this tool's setup writes it, so a backup holds what a real one holds.
    cp "$PKI/ca.crt" "$E/server/ca.crt"
    cp "$PKI/private/server_abc123.key" "$E/server/server.key"
    cat > "$SERVER_CONF" <<CONF
# Created by Darban OVPN server-setup.
port 1194
proto udp4
dev tun
topology subnet
server 10.8.0.0 255.255.255.0
ca ca.crt
cert server.crt
key server.key
tls-crypt tls-crypt.key
crl-verify $E/server/crl.pem
dh none
tls-version-min 1.2
data-ciphers AES-256-GCM:AES-128-GCM:CHACHA20-POLY1305
keepalive 10 60
explicit-exit-notify 1
persist-key
persist-tun
user nobody
group nogroup
management /run/openvpn-server/darban.sock unix
verb 3
push "redirect-gateway def1 bypass-dhcp"
push "dhcp-option DNS 1.1.1.1"
CONF
}
backup_key_set() { printf 'BACKUP_RECIPIENT=%s\n' "$AGE_KEY" > "$E/cfg/backup.conf"; }
backups() { find "$E/pki-backups" -maxdepth 1 -name 'darban-pki-*.tar.age' 2>/dev/null | wc -l; }
# users_format: the version of the users' files, from the constant a backup records.
users_format() { awk '$1 == "const" && $2 == "FormatVersion" {print $4; exit}' "$REPO/internal/users/users.go"; }
manifest_value() { python3 -c 'import json,sys; v=json.load(open(sys.argv[1]))[sys.argv[2]]; print(v if not isinstance(v, (list, dict)) else json.dumps(v))' "$E/pki-backups/latest.manifest.json" "$1"; }
ca_fp() { openssl x509 -in "$PKI/ca.crt" -noout -fingerprint -sha256 | sed 's/^[^=]*=//'; }
opened_backup() {
    # opened_backup <out.tar>: the newest backup, opened as the owner would, with the stand-in of age.
    age -d -i key.txt -o "$1" "$E/pki-backups/latest.tar.age"
}
restore_run() { bash "$E/manager.sh" restore "$@" 2>&1; }
# The systemctl stand-in remembers whether OpenVPN's unit was stopped or disabled.
unit_on() { [[ ! -e $E/unit-state/openvpn-server@server.service.stopped && ! -e $E/unit-state/openvpn-server@server.service.disabled ]]; }
unit_running() { [[ ! -e $E/unit-state/openvpn-server@server.service.stopped ]]; }
unit_enabled() { [[ ! -e $E/unit-state/openvpn-server@server.service.disabled ]]; }
craft() {
    # craft <good tar> <out tar> <case> [file]: a changed copy of an archive. With "keep-manifest" the checksums
    # stay as they were; otherwise manifest.json follows the change.
    python3 - "$@" <<'PY'
import hashlib, io, json, sys, tarfile
good, out, case = sys.argv[1:4]
extra = sys.argv[4] if len(sys.argv) > 4 else ''
src = tarfile.open(good)
members = [(m, src.extractfile(m).read() if m.isreg() else b'') for m in src.getmembers()]
manifest = json.loads(dict((m.name, d) for m, d in members)['manifest.json'])
def regular(name, data, mode=0o600):
    info = tarfile.TarInfo(name); info.size = len(data); info.mode = mode
    return info, data
result = [(m, d) for m, d in members if m.name != 'manifest.json']
keep = False
if case == 'extra':
    result.append(regular('pki/evil.sh', b'#!/bin/sh\n'))
elif case == 'symlink':
    info = tarfile.TarInfo('clients/link'); info.type = tarfile.SYMTYPE; info.linkname = '/etc/shadow'; result.append((info, b''))
elif case == 'hardlink':
    info = tarfile.TarInfo('clients/hard'); info.type = tarfile.LNKTYPE; info.linkname = 'pki/ca.crt'; result.append((info, b''))
elif case == 'duplicate':
    result.append(regular('darban/domain', b'evil.example.com\n'))
elif case == 'big':
    result.append(regular('clients/big', b'x' * (1024 * 1024 + 1)))
elif case == 'absolute':
    result.append(regular('/etc/cron.d/evil', b'* * * * * root sh\n'))
elif case == 'dotdot':
    result.append(regular('clients/../../evil', b'x\n'))
elif case == 'up':
    result = [(m, d + b'up /bin/sh\n') if m.name == 'server/server.conf' else (m, d) for m, d in result]
elif case == 'tamper':
    result = [(m, d + b'\n') if m.name == 'pki/serial' else (m, d) for m, d in result]
    keep = True
elif case == 'dupserial':
    result = [(m, d + d.splitlines(True)[-1]) if m.name == 'pki/index.txt' else (m, d) for m, d in result]
elif case == 'nocrl':
    result = [(m, d) for m, d in result if m.name != 'pki/crl.pem']
elif case == 'badcrl':
    result = [(m, b'not a crl\n') if m.name == 'pki/crl.pem' else (m, d) for m, d in result]
elif case == 'crl':
    data = open(extra, 'rb').read()
    result = [(m, data) if m.name == 'pki/crl.pem' else (m, d) for m, d in result]
elif case == 'cakey':
    data = open(extra, 'rb').read()
    result = [(m, data) if m.name == 'pki/private/ca.key' else (m, d) for m, d in result]
elif case == 'servercrt':
    data = open(extra, 'rb').read()
    result = [(m, data) if m.name == 'server/server.crt' else (m, d) for m, d in result]
elif case == 'notsetting':
    result = [(m, d + b'$(touch /tmp/darban-evil)\n') if m.name == 'darban/config' else (m, d) for m, d in result]
elif case == 'notcert':
    result = [(m, b'-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----\n') if m.name == 'pki/issued/alice.crt' else (m, d) for m, d in result]
elif case == 'notrecord':
    result.append(regular('clients/x', b'first_seen=1\n`reboot`\n'))
elif case == 'format3':
    result.append(regular('darban/credit', b'{"format":1,"agents":[],"costs":[],"entries":[]}\n'))
    manifest['stores']['credit'] = 1
if not keep:
    manifest['members'] = {m.name: {'sha256': hashlib.sha256(d).hexdigest(), 'size': len(d)} for m, d in result if m.isreg()}
with tarfile.open(out, 'w', format=tarfile.PAX_FORMAT) as tar:
    data = json.dumps(manifest).encode()
    if case != 'noschema':
        info = tarfile.TarInfo('manifest.json'); info.size = len(data); tar.addfile(info, io.BytesIO(data))
    for m, d in result:
        if m.isreg():
            m.size = len(d); tar.addfile(m, io.BytesIO(d))
        else:
            tar.addfile(m)
PY
}
backed_up_server() {
    # A server of this tool's template with a key, two clients and one backup, opened in $E/backup.tar.
    template_server
    backup_key_set
    menu '1\nbob\n0\n' >/dev/null
    menu '1\ncarol\n0\n' >/dev/null
    (cd "$E" && opened_backup "$E/backup.tar")
}

test_backup_now_makes_an_encrypted_archive_and_its_manifest() {
    # D5, C.8 and C.12.11: Backup now asks for the owner's public key once, then makes one archive of the closed
    # list, encrypted for that key, with a manifest beside it; it says where it is and that it is on this server.
    local out dir list
    template_server
    out=$(menu "8\n4\n$AGE_KEY\n0\n0\n")
    has 'it says what it holds' 'encrypted with age' "$out"
    has 'it says how to make a key' 'age-keygen -o darban-backup.key' "$out"
    has 'it makes one' 'Backup made:' "$out"
    has 'it shows the CA fingerprint' "$(ca_fp)" "$out"
    has 'and says the copy is on this server' 'This copy is on this server. To recover from a lost server you need a copy elsewhere and your private key.' "$out"
    out=${out//$'\r'/}
    has 'the name of the file and the fingerprint stand together, each alone on its line' \
        $'\nFile name:\n'"$(basename "$(readlink "$E/pki-backups/latest.tar.age")")"$'\nCA fingerprint:\n'"$(ca_fp)"$'\n' "$out"
    has 'the command that opens it is a line of its own' $'\nage -d -i darban-backup.key '"$(basename "$(readlink "$E/pki-backups/latest.tar.age")")"$' > darban-pki.tar\n' "$out"
    has 'and so is the one that restores it, whole' $'\nsudo darban restore darban-pki.tar --ca-fingerprint '"$(ca_fp)"$'\n' "$out"
    grep -q "^BACKUP_RECIPIENT=$AGE_KEY$" "$E/cfg/backup.conf"; rc_is 'the public key is kept' 0 "$?"
    grep -q -- "age -r $AGE_KEY -o " "$STUB_LOG"; rc_is 'the archive is encrypted for that key' 0 "$?"
    [[ $(backups) == 1 ]]; rc_is 'one backup is there' 0 "$?"
    dir=$E/pki-backups
    has 'the folder is readable by root only' 'folder 700' "folder $(stat -c %a "$dir")"
    has 'and so is the archive' 'archive 600' "archive $(stat -c %a "$(readlink -f "$dir/latest.tar.age")")"
    [[ $(manifest_value schema) == 1 && $(manifest_value encryption) == recipient ]]; rc_is 'the manifest has its schema and how it is locked' 0 "$?"
    [[ $(manifest_value ca_fingerprint) == "$(ca_fp | tr -d : | tr 'A-F' 'a-f')" ]]; rc_is 'and the CA fingerprint' 0 "$?"
    [[ $(manifest_value archive_sha256) == "$(sha256sum "$(readlink -f "$dir/latest.tar.age")" | cut -d' ' -f1)" ]]; rc_is 'and the checksum of the archive' 0 "$?"
    list=$(manifest_value paths)
    for path in pki/private/ca.key pki/index.txt pki/issued/alice.crt server/server.conf server/tls-crypt.key darban/config darban/domain; do
        has "it holds $path" "\"$path\"" "$list"
    done
    lacks 'never the NAT file' 'nat.nft' "$list"
    lacks 'nor the backup settings' 'backup.conf' "$list"
    (cd "$E" && opened_backup "$E/opened.tar")
    has 'the opened archive holds its manifest too' 'manifest.json' "$(tar -tf "$E/opened.tar")"
    has 'Diagnostics name the newest backup' 'Newest backup of the CA' "$(mgr status)"
}

test_backups_follow_changes_of_the_ca() {
    # D5: with a key set, a backup after each change to the CA and daily, never a copy of one that did not change,
    # the newest 14 kept. A failure never fails the change, and Diagnostics name it. Hooks get the two paths.
    local i out
    template_server
    menu '1\nbob\n0\n' >/dev/null
    [[ $(backups) == 0 ]]; rc_is 'without a key, nothing is made by itself' 0 "$?"
    has 'and Diagnostics say how to set one' 'No backup key is set' "$(mgr status)"
    backup_key_set
    menu '1\ncarol\n0\n' >/dev/null
    [[ $(backups) == 1 ]]; rc_is 'a new client makes a backup' 0 "$?"
    mgr backup-auto daily >/dev/null
    [[ $(backups) == 1 ]]; rc_is 'the daily one makes none when nothing changed' 0 "$?"
    revoke_menu carol >/dev/null
    [[ $(backups) == 2 ]]; rc_is 'a revocation makes one' 0 "$?"
    mkdir -p "$E/varlib/clients"
    for i in $(seq 1 15); do printf 'first_seen=%s\n' "$i" > "$E/varlib/clients/zz$i"; mgr backup-auto daily >/dev/null; done
    has 'the newest 14 are kept' 'kept 14' "kept $(backups): $(ls "$E/pki-backups")"
    ok_if 'and the latest is one of them' test -e "$(readlink -f "$E/pki-backups/latest.tar.age")"
    out=$(FAIL_AGE=1 menu '1\ndave\n0\n')
    has 'a failed backup is said' 'The automatic backup of the CA failed' "$out"
    ok_if 'and the client is still made' test -s "$E/clients/$(cn_of dave).ovpn"
    has 'Diagnostics then warn' 'The last automatic backup failed' "$(mgr status)"
    mkdir -m 700 "$E/cfg/backup-hooks"
    printf '#!/bin/sh\necho "$1 $2" > %s\n' "$E/hook-ran" > "$E/cfg/backup-hooks/deliver"; chmod 700 "$E/cfg/backup-hooks/deliver"
    printf '#!/bin/sh\ntouch %s\n' "$E/loose-ran" > "$E/cfg/backup-hooks/loose"; chmod 755 "$E/cfg/backup-hooks/loose"
    printf '#!/bin/sh\nexit 3\n' > "$E/cfg/backup-hooks/broken"; chmod 700 "$E/cfg/backup-hooks/broken"
    menu '1\nerin\n0\n' >/dev/null
    for i in $(seq 1 20); do [[ -s $E/hook-ran ]] && break; sleep 0.25; done
    has 'a hook gets the archive and its manifest' "$(readlink -f "$E/pki-backups/latest.tar.age") $(readlink -f "$E/pki-backups/latest.manifest.json")" "$(cat "$E/hook-ran" 2>/dev/null)"
    ok_if 'a hook others could change does not run' test ! -e "$E/loose-ran"
    for i in $(seq 1 20); do [[ -s $E/pki-backups/.hooks-failed ]] && break; sleep 0.25; done
    has 'a hook that fails is named in Diagnostics' 'A backup hook failed: broken' "$(mgr status)"
}

# The senders of backups (Maintenance 5): curl and rclone are stand-ins that keep what they were given, and answer as
# $E/send-mode says: ok, refuse (the service says no) or down (it cannot be reached). The hook's PATH, and so the
# sender's, starts with $E/send-bin: the one path constant a test changes (fake-server.sh), not an override.
SEND_TOKEN=123456789:AAHdqTcvCH1vGWJxfSeofSAs0K5PALDsaw
SEND_PASS='s3cret-Passw0rd-value'
send_fakes() {
    mkdir -p "$E/send-bin"
    : > "$E/send.log"; : > "$E/sender.log"; : > "$E/send-stdin"; printf 'ok\n' > "$E/send-mode"
    cat > "$E/send-bin/curl" <<STUB
#!/bin/bash
mode=\$(cat "$E/send-mode")
printf 'curl %s\n' "\$*" >> "$E/send.log"
cat >> "$E/send-stdin"
mail=\$(sed -n 's/^upload-file = "\(.*\)"\$/\1/p' "$E/send-stdin" | tail -n 1)
if [[ -f \$mail ]]; then cp -- "\$mail" "$E/send-mail"; fi
printf '\n---\n' >> "$E/send-stdin"
if [[ \$mode != down ]] && tail -n 3 "$E/send-stdin" | grep -q getUpdates; then
    printf '%s' '{"ok":true,"result":[{"update_id":1,"message":{"message_id":2,"chat":{"id":4242,"first_name":"Ann","type":"private"}}},{"update_id":2,"channel_post":{"chat":{"id":-1007,"title":"Backups","type":"channel"}}},{"update_id":3,"message":{"chat":{"id":5001,"title":"\\u0639\\u0644\\u06cc","type":"group"}}},{"update_id":4,"message":{"chat":{"id":5002,"title":"Fun \\ud83d\\ude00 \\ud83d","type":"group"}}},{"update_id":5,"message":{"chat":{"id":5003,"title":"Say \\"hi\\" {x}","type":"group"}}},{"update_id":6,"message":{"chat":{"id":5004,"title":"A\\u000aB\\u202eC\\n","type":"group"}}}]}'
    exit 0
fi
case \$mode in
    down) exit 6 ;;
    refuse) [[ \$* == *write-out* ]] && printf 401; exit 22 ;;
esac
[[ \$* == *write-out* ]] && printf 200
exit 0
STUB
    cat > "$E/send-bin/rclone" <<STUB
#!/bin/bash
mode=\$(cat "$E/send-mode")
printf 'rclone %s\n' "\$*" >> "$E/send.log"
[[ \$mode == ok ]] || exit 3
exit 0
STUB
    printf '#!/bin/bash\nprintf "logger %%s\\n" "$*" >> "%s"\n' "$E/sender.log" > "$E/send-bin/logger"
    chmod 755 "$E/send-bin/curl" "$E/send-bin/rclone" "$E/send-bin/logger"
}
send_conf() { printf '%s\n' "$@" > "$E/cfg/backup-send.conf"; chmod 600 "$E/cfg/backup-send.conf"; }
send_run() { env -i PATH="$E/send-bin:/usr/bin:/bin" bash "$E/libexec/darban-backup-send" "$@" 2>&1 </dev/null; }
send_all_files() { cat "$E/send.log" "$E/sender.log" "$E/send-stdin" 2>/dev/null; }
an_age_file() { printf 'age-encryption.org/v1\n-> X25519 abc\n\nbody\n' > "$1"; }

test_the_sender_sends_only_an_age_file_and_keeps_secrets_out_of_view() {
    local out f=$E/to-send.tar.age plain=$E/plain.tar.age
    send_fakes
    an_age_file "$f"; printf 'just text\n' > "$plain"
    send_conf 'TELEGRAM_ON=yes' "TELEGRAM_TOKEN=$SEND_TOKEN" 'TELEGRAM_CHAT=-1001234567890'
    out=$(send_run telegram "$f" "$E/m.json"); rc_is 'an age file goes to Telegram' 0 "$?"
    has 'curl was started' 'curl ' "$(cat "$E/send.log")"
    lacks 'the token is no argument of curl' "$SEND_TOKEN" "$(cat "$E/send.log")"
    has 'it came on the standard input, in the configuration' "api.telegram.org/bot$SEND_TOKEN/sendDocument" "$(cat "$E/send-stdin")"
    lacks 'the answer says nothing of the token' "$SEND_TOKEN" "$out"
    # The message: short lines, which reach curl as one line of its configuration, for Telegram's HTML.
    out=$(grep '^form-string = "caption=' "$E/send-stdin")
    has 'the message has a title' 'caption=🔐 <b>Darban backup</b>\n' "$out"
    has 'it names the server' "Server: <b>$(hostname -s | tr -cd 'A-Za-z0-9._-')</b>\\n" "$out"
    has 'it says when the backup was made, in UTC' "Made: $(date -u -d "@$(stat -c %Y "$f")" '+%Y-%m-%d %H:%M') UTC\\n" "$out"
    has 'and its size' "Size: $(stat -c %s "$f") B\\n" "$out"
    has 'its SHA-256 can be copied with a tap' "<code>$(sha256sum "$f" | cut -d' ' -f1)</code>" "$out"
    has 'and it says who can open it' 'Encrypted: only your private key opens it."' "$out"
    lacks 'no path is in it' "$E" "$out"
    ok_if 'it is within the 1024 characters of Telegram' test "${#out}" -lt 1024
    has 'Telegram is told that it is HTML' 'form-string = "parse_mode=HTML"' "$(cat "$E/send-stdin")"
    : > "$E/send.log"; : > "$E/send-stdin"
    out=$(send_run telegram "$plain"); rc_is 'a file that is not an age file is refused' 2 "$?"
    has 'and the refusal says so' 'does not begin as an age file' "$out"
    ok_if 'and curl was never started' test ! -s "$E/send.log"
    out=$(send_run telegram "$E/nothing.tar.age"); rc_is 'a file that is not there is refused' 2 "$?"
    printf 'refuse\n' > "$E/send-mode"
    out=$(send_run telegram "$f"); rc_is 'a service that says no is a failure' 1 "$?"
    has 'in our own words' 'Telegram did not take the backup (answer 401)' "$out"
    lacks 'without the token' "$SEND_TOKEN" "$(send_all_files | grep -v 'api.telegram.org')$out"
    printf 'down\n' > "$E/send-mode"
    out=$(send_run telegram "$f"); rc_is 'a service that cannot be reached is a failure' 1 "$?"
    printf 'ok\n' > "$E/send-mode"
    send_conf 'TELEGRAM_ON=no' "TELEGRAM_TOKEN=$SEND_TOKEN" 'TELEGRAM_CHAT=-1001234567890'
    : > "$E/send.log"
    send_run telegram "$f" >/dev/null; rc_is 'a sender that is off does nothing' 0 "$?"
    ok_if 'and starts nothing' test ! -s "$E/send.log"
    send_conf 'TELEGRAM_ON=yes' "TELEGRAM_TOKEN=$SEND_TOKEN" 'TELEGRAM_CHAT=-1001234567890'
    chmod 644 "$E/cfg/backup-send.conf"
    out=$(send_run telegram "$f"); rc_is 'settings others can read are a failure of the hook, with the reason' 2 "$?"
    has 'the reason is said, so that Diagnostics name the hook' "not root's alone with mode 600" "$out"
    ok_if 'and nothing is sent' test ! -s "$E/send.log"
    send_run --test telegram >/dev/null; rc_is 'a test says they are not usable' 2 "$?"
    rm -f "$E/cfg/backup-send.conf"
    send_run telegram "$f" >/dev/null; rc_is 'no settings at all is quiet: nothing was ever set up' 0 "$?"
    # A channel is named @name, which curl would take as a file to send in a form field.
    send_conf 'TELEGRAM_ON=yes' "TELEGRAM_TOKEN=$SEND_TOKEN" 'TELEGRAM_CHAT=@backupschannel'
    touch -d '2020-01-02 03:04:00 UTC' "$f"
    send_run telegram "$f" >/dev/null; rc_is 'a channel works' 0 "$?"
    has 'its name is text, not a file to send' 'form-string = "chat_id=@backupschannel"' "$(cat "$E/send-stdin")"
    lacks 'and not a form field of the other kind' 'form = "chat_id' "$(cat "$E/send-stdin")"
    has 'the message says when the file was made, not when it was sent' 'Made: 2020-01-02 03:04 UTC' "$(cat "$E/send-stdin")"
    an_age_file "$f"; truncate -s 51M "$f"
    out=$(send_run telegram "$f"); rc_is 'a file over the 50 MB of Telegram is refused' 2 "$?"
    has 'with its size and the way out' 'more than the 50 MB' "$out"
}

test_the_email_and_rclone_senders_send_what_they_should() {
    local out f=$E/to-send.tar.age
    send_fakes
    an_age_file "$f"
    send_conf 'EMAIL_ON=yes' 'EMAIL_HOST=smtp.example.com' 'EMAIL_PORT=587' 'EMAIL_USER=backups@example.com' \
        "EMAIL_PASS=$SEND_PASS" 'EMAIL_FROM=backups@example.com' 'EMAIL_TO=me@example.com'
    send_run email "$f" >/dev/null; rc_is 'an age file goes by email' 0 "$?"
    lacks 'the password is no argument' "$SEND_PASS" "$(cat "$E/send.log")"
    has 'it came on the standard input' "$SEND_PASS" "$(cat "$E/send-stdin")"
    has 'STARTTLS is required' 'ssl-reqd' "$(cat "$E/send-stdin")"
    lacks 'a certificate is never skipped' 'insecure' "$(cat "$E/send.log")$(cat "$E/send-stdin")"
    has 'the email says what it holds' "SHA-256 $(sha256sum "$f" | cut -d' ' -f1)" "$(cat "$E/send-mail")"
    if LC_ALL=C grep -q $'[^\t\r -~]' "$E/send-mail"; then result 0 'and is plain ASCII, as it says'; else result 1 'and is plain ASCII, as it says'; fi
    has 'the mail server is the one named' 'smtp://smtp.example.com:587' "$(cat "$E/send-stdin")"
    send_conf 'EMAIL_ON=yes' 'EMAIL_HOST=smtp.example.com' 'EMAIL_PORT=465' 'EMAIL_USER=u' "EMAIL_PASS=$SEND_PASS" 'EMAIL_FROM=a@example.com' 'EMAIL_TO=b@example.com'
    : > "$E/send-stdin"
    send_run email "$f" >/dev/null; rc_is 'and with TLS from the start' 0 "$?"
    has 'it uses smtps' 'smtps://smtp.example.com:465' "$(cat "$E/send-stdin")"
    an_age_file "$f"; truncate -s 19M "$f"
    out=$(send_run email "$f"); rc_is 'a file over 18 MB is refused by email, since base64 makes it a third bigger' 2 "$?"
    has 'with the way out' 'Use cloud storage (rclone) or Telegram' "$out"
    an_age_file "$f"
    send_conf 'EMAIL_ON=yes' 'EMAIL_HOST=smtp.example.com' 'EMAIL_PORT=587' 'EMAIL_USER=a:b' "EMAIL_PASS=$SEND_PASS" 'EMAIL_FROM=a@example.com' 'EMAIL_TO=b@example.com'
    send_run email "$f" >/dev/null; rc_is 'a user name with a colon is refused: curl would split it there' 2 "$?"
    send_conf 'EMAIL_ON=yes' 'EMAIL_HOST=smtp.example.com' 'EMAIL_PORT=465' 'EMAIL_TLS=tls' 'EMAIL_USER=u' "EMAIL_PASS=$SEND_PASS" 'EMAIL_FROM=a@example.com' 'EMAIL_TO=b@example.com'
    printf 'down\n' > "$E/send-mode"
    out=$(send_run email "$f"); rc_is 'a mail server that cannot be reached is a failure' 1 "$?"
    lacks 'and says nothing of the password' "$SEND_PASS" "$out$(cat "$E/send.log")"
    printf 'ok\n' > "$E/send-mode"
    send_conf 'RCLONE_ON=yes' 'RCLONE_REMOTE=drive:darban' "RCLONE_CONF=$E/rclone.conf"
    : > "$E/rclone.conf"; : > "$E/send.log"
    send_run rclone "$f" >/dev/null; rc_is 'an age file goes to cloud storage' 0 "$?"
    has 'with rclone copyto and the file of settings named' "--config $E/rclone.conf copyto" "$(cat "$E/send.log")"
    has 'to the remote and folder' 'drive:darban/to-send.tar.age' "$(cat "$E/send.log")"
    printf 'refuse\n' > "$E/send-mode"
    out=$(send_run rclone "$f"); rc_is 'a remote that says no is a failure' 1 "$?"
    has 'in our own words' 'rclone did not take the backup (exit 3)' "$out"
    printf 'ok\n' > "$E/send-mode"
    send_conf 'RCLONE_ON=yes' 'RCLONE_REMOTE=drive:darban --evil' "RCLONE_CONF=$E/rclone.conf"
    send_run rclone "$f" >/dev/null; rc_is 'a remote that is not a plain name is refused' 2 "$?"
    ok_if 'the settings of the real sender are one fixed file: no override to use' grep -q '^CONF=/etc/darban/backup-send.conf$' "$REPO/bin/darban-backup-send"
}

test_chat_names_are_opened_and_cleaned() {
    local out
    send_fakes
    out=$(printf '%s\n' "$SEND_TOKEN" | env -i PATH="$E/send-bin:/usr/bin:/bin" bash "$E/libexec/darban-backup-send" --chats 2>&1)
    has 'a name in Persian is opened from its \\u codes' $'5001\tعلی' "$out"
    has 'a pair of codes is one character, a lone half is a question mark' "5002"$'\t'"Fun $(printf '\xf0\x9f\x98\x80') ?" "$out"
    has 'a quote in a name does not end it, and a brace does not end the chat' $'5003\tSay "hi" {x}' "$out"
    has 'a new line, a control code and a change of direction are dropped' $'5004\tABC' "$out"
    has 'the id stays with the name' $'4242\tAnn' "$out"
    lacks 'no raw code is left' '\u0' "$out"
}

test_the_menu_sets_up_a_sender_and_turns_it_off() {
    local out i stub=$E/cfg/backup-hooks/darban-send-telegram
    template_server
    backup_key_set
    send_fakes
    out=$(menu '8\n0\n0\n')
    has 'Maintenance offers it' '5  Send backups elsewhere' "$out"
    has 'and its other items are as they were' '4  Back up the CA now (encrypted)' "$out"
    out=$(menu "8\n5\n1\n$SEND_TOKEN\n\n2\n\n0\n0\n0\n")
    has 'the chats the bot can write to are listed by name' 'Ann (4242)' "$out"
    has 'a channel too' 'Backups (-1007)' "$out"
    has 'a test file is sent first, and the sender is on' 'Telegram is on' "$out"
    has 'the chat that was chosen is kept' 'TELEGRAM_CHAT=4242' "$(cat "$E/cfg/backup-send.conf")"
    has 'Maintenance names the sender that is on' "5  $(printf '%-24s %s' 'Send backups elsewhere' Telegram)" "$(menu '8\n0\n0\n')"
    has 'the screen says on, beside the sender' "1  $(printf '%-24s %s' Telegram on)" "$(menu '8\n5\n0\n0\n0\n')"
    mkdir -p "$E/pki-backups"
    printf '1 darban-send-telegram\n' > "$E/pki-backups/.hooks-failed"
    has 'and when its last send failed' 'on, last send failed' "$(menu '8\n5\n0\n0\n0\n')"
    rm -f "$E/pki-backups/.hooks-failed"
    lacks 'the token is never shown' "$SEND_TOKEN" "$out"
    ok_if 'the stub is in the hooks folder' test -f "$stub"
    has 'it is root-only, mode 700' 'mode 700' "mode $(stat -c %a "$stub")"
    has 'and only starts the installed script' "exec $E/libexec/darban-backup-send telegram" "$(cat "$stub")"
    has 'the settings file is mode 600' 'mode 600' "mode $(stat -c %a "$E/cfg/backup-send.conf")"
    has 'it holds the token' "TELEGRAM_TOKEN=$SEND_TOKEN" "$(cat "$E/cfg/backup-send.conf")"
    lacks 'backup.conf never does' "$SEND_TOKEN" "$(cat "$E/cfg/backup.conf")"
    menu '1\nbob\n0\n' >/dev/null
    for i in $(seq 1 40); do [[ $(grep -c 'sendDocument' "$E/send-stdin") -ge 2 ]] && break; sleep 0.25; done
    [[ $(grep -c 'sendDocument' "$E/send-stdin") -ge 2 ]]; rc_is 'the next backup is sent by the hook, after the test' 0 "$?"
    lacks 'no argument or log line holds the token' "$SEND_TOKEN" "$(cat "$E/send.log" "$E/sender.log"; mgr status)"
    ok_if 'no hook failed' test ! -e "$E/pki-backups/.hooks-failed"
    out=$(menu "8\n5\n1\n2\n$SEND_TOKEN\n\n1\n\n0\n0\n0\n")
    has 'a sender that is on can have its settings changed' 'Telegram is on. The test file arrived' "$out"
    lacks 'and its own stub is not taken for a hook of the owner' 'is not ours' "$out"
    out=$(menu '8\n5\n1\n3\n2\n\n0\n0\n0\n')
    has 'turning it off says the secret is deleted' 'its settings, the secret too, are deleted' "$out"
    ok_if 'the stub is gone' test ! -e "$stub"
    lacks 'and the token with it' "$SEND_TOKEN" "$(cat "$E/cfg/backup-send.conf" 2>/dev/null)"
    printf '#!/bin/sh\necho mine\n' > "$stub"; chmod 700 "$stub"
    out=$(menu "8\n5\n1\n$SEND_TOKEN\n\n1\n\n0\n0\n0\n")
    has 'a hook of the owner under that name is refused' 'is not ours' "$out"
    has 'and left as it was' 'echo mine' "$(cat "$stub")"
    rm -f "$stub"
}

test_a_sender_that_fails_the_test_keeps_what_was_there() {
    local out old=111111111:AAHdqTcvCH1vGWJxfSeofSAs0K5PALDold stub=$E/cfg/backup-hooks/darban-send-telegram
    template_server
    backup_key_set
    send_fakes
    printf 'refuse\n' > "$E/send-mode"
    out=$(menu "8\n5\n1\n$SEND_TOKEN\n\n1\n2\n\n0\n0\n0\n")
    has 'the failure is said' 'Telegram did not take the backup' "$out"
    has 'with two ways on: again, or cancel' 'Enter the values again' "$out"
    has 'cancel changes nothing' 'Nothing was changed' "$out"
    ok_if 'no stub is made' test ! -e "$stub"
    ok_if 'and no setting is kept' test ! -s "$E/cfg/backup-send.conf"
    printf 'ok\n' > "$E/send-mode"
    menu "8\n5\n1\n$old\n\n1\n\n0\n0\n0\n" >/dev/null
    ok_if 'a sender that works is on, with its stub' test -f "$stub"
    has 'and its settings' "TELEGRAM_TOKEN=$old" "$(cat "$E/cfg/backup-send.conf")"
    printf 'refuse\n' > "$E/send-mode"
    menu "8\n5\n1\n2\n$SEND_TOKEN\n\n1\n2\n\n0\n0\n0\n" >/dev/null
    has 'a change that fails keeps the old settings' "TELEGRAM_TOKEN=$old" "$(cat "$E/cfg/backup-send.conf")"
    lacks 'and never writes the new token' "$SEND_TOKEN" "$(cat "$E/cfg/backup-send.conf")"
    has 'the sender is still on' 'TELEGRAM_ON=yes' "$(cat "$E/cfg/backup-send.conf")"
    ok_if 'with the stub it had' test -f "$stub"
    has 'with no backup key the screen says nothing is sent by itself' 'nothing is sent by itself' "$(rm -f "$E/cfg/backup.conf"; menu '8\n5\n0\n0\n0\n')"
}

test_backups_record_the_server_and_their_order() {
    # G11: each manifest names this server by an ID made once, and a sequence number one more than the last.
    local id
    template_server
    backup_key_set
    ok_if 'no server ID before the first backup' test ! -e "$E/varlib/server-id"
    menu '1\nbob\n0\n' >/dev/null
    id=$(cat "$E/varlib/server-id" 2>/dev/null)
    [[ $id =~ ^[0-9a-f]{32}$ ]]; rc_is 'the first backup makes the server ID' 0 "$?"
    has 'it is readable by root only' 'mode 600' "mode $(stat -c %a "$E/varlib/server-id")"
    [[ $(manifest_value server_id) == "$id" && $(manifest_value sequence) == 1 ]]; rc_is 'the manifest names it, with sequence 1' 0 "$?"
    [[ $(manifest_value stores) == "{\"identity\": 0, \"users\": $(users_format)}" ]]; rc_is 'and holds the users, and no identity directory yet' 0 "$?"
    menu '1\ncarol\n0\n' >/dev/null
    [[ $(cat "$E/varlib/server-id") == "$id" && $(manifest_value server_id) == "$id" ]]; rc_is 'the next backup keeps the ID' 0 "$?"
    [[ $(manifest_value sequence) == 2 ]]; rc_is 'and has the next sequence' 0 "$?"
    # H6: an ID that cannot be read is never replaced; no backup is made until it is fixed by hand.
    printf 'damaged\n' >"$E/varlib/server-id"
    has 'a damaged server ID fails the backup, and says why' 'does not hold a server ID' "$(menu '1\ndave\n0\n')"
    [[ $(cat "$E/varlib/server-id") == damaged ]]; rc_is 'and it is left as it was' 0 "$?"
}

users_of() { "$E/lib/darban-core" users "$@" --dir "$E/varlib/users" --identity "$E/varlib/identity.json" 2>&1; }
test_clients_become_users() {
    # G20: when the menu opens, each client becomes a user with one profile, and nothing changes for its certificate,
    # its key or its record. A client the menu makes is a user with its first profile; one it revokes stays listed,
    # as revoked. The users are in the backup.
    local before after id user
    template_server
    backup_key_set
    ok_if 'no users before the menu opens' test ! -e "$E/varlib/users"
    before=$(cat "$PKI/issued/alice.crt" "$PKI/private/alice.key" "$E/varlib/clients/alice" 2>/dev/null | sha256sum)
    menu '0\n' >/dev/null
    has 'alice is a user with one profile' $'\tactive\t1\talice' "$(users_of list --search alice)"
    after=$(cat "$PKI/issued/alice.crt" "$PKI/private/alice.key" "$E/varlib/clients/alice" 2>/dev/null | sha256sum)
    [[ $after == "$before" ]]; rc_is 'and her certificate, key and record are as they were' 0 "$?"
    lacks 'the server is no user' 'server_abc123' "$(users_of list --search server_abc123)"
    menu '1\nkian\n0\n' >/dev/null
    id=$(cn_of kian)
    user=$(users_of list --search "$id" | awk -F '\t' '$1 == "user" {print $2}')
    [[ $user =~ ^[0-9a-f]{32}$ ]]; rc_is 'a new client is a user' 0 "$?"
    has 'with its certificate as its first profile' $'profile\t'"$id"$'\tactive' "$(users_of get --id "$user")"
    [[ $(manifest_value stores) == "{\"identity\": 0, \"users\": $(users_format)}" ]]; rc_is 'the backup holds the users' 0 "$?"
    revoke_menu kian >/dev/null
    has 'a revoked profile stays listed, as revoked' $'profile\t'"$id"$'\trevoked' "$(users_of get --id "$user")"
    has 'a name with a line break is refused' 'REFUSED: invalid' "$(users_of rename --id "$user" --name $'x\nup /bin/sh')"
    has 'and nothing changed' $'\tkian\n' "$(users_of get --id "$user")"$'\n'
}

test_users_and_profiles_in_the_menu() {
    # G20: menu 2 lists the users. One opens with its profiles, and gets one more for a second device, a new name,
    # and its profiles renamed, revoked and removed. The certificates are one key away, as menu 2 showed them before.
    local out id user tablet
    menu '1\nkian\n0\n' >/dev/null
    id=$(cn_of kian)
    user=$(users_of list --search "$id" | awk -F '\t' '$1 == "user" {print $2}')
    out=$(menu '2\n\n0\n')
    has 'the main menu offers the users' 'Users and profiles' "$out"
    has 'menu 2 lists them' 'kian' "$out"
    has 'and says what a profile is' 'Each of its profiles is one device' "$out"
    has 'the certificates are one key away' 'LAST SEEN' "$(menu '2\nc\n\n0\n')"

    out=$(menu '2\nkian\n1\n2\ntablet\n1\n\n\n0\n')
    has 'a user opens with its profiles' 'P1' "$out"
    has 'and the guide line' 'a second device with the same profile disconnects the first' "$out"
    has 'a profile is added' 'Profile "tablet" of kian created and verified' "$out"
    tablet=$(cn_of 'kian tablet')
    [[ $tablet =~ ^[23456789abcdefghjkmnpqrstuvwxyz]{16}$ ]]; rc_is 'with a certificate of its own' 0 "$?"
    rc_is 'which is valid' V "$(state_row "$tablet")"
    has 'the user holds both' $'profile\t'"$tablet"$'\tactive\t' "$(users_of get --id "$user")"
    has 'by their names' $'\ttablet\n' "$(users_of get --id "$user")"$'\n'
    has 'a name another profile has is refused before anything is issued' 'another profile of the user has the name' \
        "$(menu '2\nkian\n1\n2\nTABLET\n1\n\n\n0\n')"
    [[ $(users_of get --id "$user" | grep -c '^profile') == 2 ]]; rc_is 'and adds nothing' 0 "$?"

    menu '2\nkian\n1\n3\nکیان\n1\n\n\n0\n' >/dev/null
    has 'the user is renamed, in any language' $'\tکیان\n' "$(users_of get --id "$user")"$'\n'
    rc_is 'and its certificates stay valid' V "$(state_row "$id")"
    menu '2\nکیان\n1\n4\ntablet\nphone\n1\n\n\n0\n' >/dev/null
    has 'a profile is renamed' $'\tphone\n' "$(users_of get --id "$user")"$'\n'

    out=$(menu '2\nکیان\n1\n5\nphone\n2\n1\n\n\n0\n')
    has 'a profile is revoked' 'is revoked.' "$out"
    rc_is 'its certificate with it' R "$(state_row "$tablet")"
    has 'and stays listed, as revoked' $'profile\t'"$tablet"$'\trevoked' "$(users_of get --id "$user")"
    rc_is 'the other profile is still valid' V "$(state_row "$id")"
    menu '2\nکیان\n1\n6\nphone\n2\n1\n\n\n0\n' >/dev/null
    lacks 'a removed profile is no longer listed' "$tablet" "$(users_of get --id "$user")"
    out=$(menu '2\nکیان\n1\n6\nP1\n2\n1\n\n\n0\n')
    has 'removing an active profile revokes it first' 'is revoked.' "$out"
    rc_is 'its certificate too' R "$(state_row "$id")"
    lacks 'and then it is no longer listed' $'\nprofile\t' $'\n'"$(users_of get --id "$user")"
    has 'the user stays' $'\tکیان\n' "$(users_of get --id "$user")"$'\n'
}

# The commands without the menu (G7, #111): stdout alone, as a program reads it, and a field of its JSON.
cli_stdout() { bash "$E/manager.sh" "$@" 2>/dev/null </dev/null; }
json_at() { python3 -c 'import json, sys
d = json.load(sys.stdin)
print(eval(sys.argv[1], {"d": d}))' "$1"; }
user_id() { users_of list --search "$1" --per-page 500 | awk -F '\t' -v n="$1" '$1 == "user" && $5 == n {print $2}'; }
test_an_addon_on_a_user() {
    # G23: darban user addon puts an add-on plan on a user: its bytes and days on the user's limits, and each profile it
    # gives a new certificate, given to the user in the same write. A user with no limit has nothing to add to, and
    # nothing is issued for a refused add-on.
    local out rc user free plan count
    template_server
    mgr user create Nima --volume 1000 --days 30 >/dev/null; rc_is 'a user with limits' 0 "$?"
    user=$(user_id Nima)
    plan=$(users_of plan-create --name 'One more' --kind addon --bytes 500 --days 7 --profiles 1 | awk -F '\t' 'NR == 1 {print $2}')
    [[ $plan =~ ^[0-9a-f]{32}$ ]]; rc_is 'an add-on plan' 0 "$?"
    out=$(cli_stdout user addon "$user" "$plan" --json); rc=$?
    rc_is 'the add-on is put on the user' 0 "$rc"
    [[ $(json_at 'd["status"]' <<<"$out") == ok ]]; rc_is 'the JSON says ok' 0 "$?"
    has 'with the profile it added' '"kind":"member"' "$out"
    out=$(users_of get --id "$user")
    has 'its bytes and days are added' $'\t1500\tnever\t37\t' "$out"
    [[ $(grep -c $'^profile\t' <<<"$out") == 2 ]]; rc_is 'and the user has one more profile' 0 "$?"
    mgr user create Free >/dev/null
    free=$(user_id Free)
    count=$(wc -l <"$PKI/index.txt")
    out=$(mgr user addon "$free" "$plan"); rc_is 'a user with no limit has nothing to add the add-on to' 1 "$?"
    [[ $(wc -l <"$PKI/index.txt") == "$count" ]]; rc_is 'and no certificate is issued for it' 0 "$?"
    out=$(mgr user addon "$user" ffffffffffffffffffffffffffffffff); rc_is 'a plan that is not there is refused' 1 "$?"
    out=$(mgr user addon "$user" "$plan" --bogus x); rc_is 'an unknown option is a usage error' 2 "$?"
}
test_suspend_and_resume_a_user() {
    # G10: darban user suspend refuses every active profile of the user at connect, ends their open links at once, and
    # revokes nothing; resume lets the profiles that are not revoked connect again, and brings no link back.
    local out rc id user second third plan count limits key denied=$E/server/darban-denied
    template_server
    events_here
    mgr user create Kian --volume 1000 --days 30 >/dev/null
    id=$(cn_of Kian)
    user=$(user_id Kian)
    mgr profile add "$user" Tablet >/dev/null
    mgr profile add "$user" Laptop >/dev/null
    second=$(users_of get --id "$user" | awk -F '\t' -v id="$id" '$1 == "profile" && $2 != id && $5 == "Tablet" {print $2}')
    third=$(users_of get --id "$user" | awk -F '\t' -v id="$id" '$1 == "profile" && $2 != id && $5 == "Laptop" {print $2}')
    mgr profile revoke "$third" --yes >/dev/null; rc_is 'a profile of the user is revoked first' 0 "$?"
    key=$(plant_link "$id")
    plant_link "$second" >/dev/null
    event connect "$id"; rc_is 'before the suspension a profile connects' 0 "$?"

    out=$(mgr user suspend "$user"); rc=$?
    rc_is 'a user is suspended' 0 "$rc"
    has 'and it says so' 'suspended' "$out"
    has 'the user is suspended in the store' 'suspended' "$(users_of get --id "$user")"
    rc_is 'a profile of the user is refused at connect' 1 "$(event connect "$id" >/dev/null; echo $?)"
    rc_is 'so is the other one that is active' 1 "$(event connect "$second" >/dev/null; echo $?)"
    event connect somebody; rc_is 'another name still connects' 0 "$?"
    grep -qx "$id" "$denied" && grep -qx "$second" "$denied"; rc_is 'the list names the active profiles' 0 "$?"
    if grep -qx "$third" "$denied"; then result 0 'and not the revoked one'; else result 1 'and not the revoked one'; fi
    ok_if 'its open link is removed at once' test ! -e "$E/links/$key.meta"
    [[ -z $(find "$E/links" -name '*.meta' 2>/dev/null) ]]; rc_is 'and every link of its profiles' 0 "$?"
    rc_is 'nothing is revoked: the certificate is valid' V "$(state_row "$id")"
    out=$(mgr user suspend "$user"); rc_is 'suspending again changes nothing' 0 "$?"

    out=$(mgr user resume "$user"); rc=$?
    rc_is 'the user is resumed' 0 "$rc"
    has 'and it says so' 'resumed' "$out"
    event connect "$id"; rc_is 'their profile connects again' 0 "$?"
    [[ -z $(sed 1d "$denied") ]]; rc_is 'the list is empty' 0 "$?"
    rc_is 'a revoked profile stays revoked' R "$(state_row "$third")"
    has 'and listed as revoked' $'profile\t'"$third"$'\trevoked' "$(users_of get --id "$user")"
    [[ -z $(find "$E/links" -name '*.meta' 2>/dev/null) ]]; rc_is 'and no link came back' 0 "$?"

    out=$(DARBAN_TEST_FAIL=denied_sync mgr user suspend "$user"); rc=$?
    rc_is 'a suspension whose connect list was not written is partial, exit 3' 3 "$rc"
    has 'its status is suspended all the same' 'suspended' "$(users_of get --id "$user")"
    out=$(cli_stdout user suspend "$user" --json); rc=$?
    [[ $(json_at 'd["status"]' <<<"$out") == ok ]]; rc_is 'the same command again finishes it, and says ok' 0 "$?"
    rc_is 'and the profile is refused' 1 "$(event connect "$id" >/dev/null; echo $?)"
    out=$(mgr user suspend ffffffffffffffffffffffffffffffff); rc_is 'a user that is not there is refused' 1 "$?"
    # With the connection events off nobody is refused: it says so, with the command Diagnostics give.
    cp "$SERVER_CONF" "$E/conf.events"
    sed -i '/^client-connect /d; /^client-disconnect /d' "$SERVER_CONF"
    for rc in "user suspend $user" "batch suspend $user"; do
        # shellcheck disable=SC2086 # the words of one command
        out=$(cli_stdout $rc --json); rc_is "darban ${rc%% "$user"*} with the events off is partial" 3 "$?"
        has 'and gives the command that turns them on' 'get.sh | bash -s -- --version v' "$out"
    done
    cp "$E/conf.events" "$SERVER_CONF"

    # A suspended user gets no new profile: neither by profile add, nor by an add-on that gives one. The add-on is refused
    # with its reason, no certificate is issued, and its volume and days are not put on the user.
    out=$(mgr profile add "$user" Watch); rc_is 'a profile is not added to a suspended user' 1 "$?"
    has 'and it says why' 'is not active' "$out"
    plan=$(users_of plan-create --name 'One more' --kind addon --bytes 500 --days 7 --profiles 1 | awk -F '\t' 'NR == 1 {print $2}')
    count=$(wc -l <"$PKI/index.txt")
    limits=$(users_of get --id "$user")
    out=$(mgr user addon "$user" "$plan"); rc_is 'an add-on that gives a profile is refused for a suspended user' 1 "$?"
    has 'and it says why' 'so no profile is added' "$out"
    [[ $(wc -l <"$PKI/index.txt") == "$count" ]]; rc_is 'no certificate is issued for it' 0 "$?"
    [[ $(users_of get --id "$user") == "$limits" ]]; rc_is 'and the user keeps their volume, days and profiles' 0 "$?"

    # A list that was lost, or is stale, is made again by the five-minute check; the same list is not written again.
    rm -f "$denied"
    mgr sweep >/dev/null 2>&1
    grep -qx "$id" "$denied"; rc_is 'the five-minute check makes the lost list again' 0 "$?"
    touch -d '2001-01-01' "$denied"
    mgr sweep >/dev/null 2>&1
    [[ $(stat -c %Y "$denied") == "$(date -d 2001-01-01 +%s)" ]]; rc_is 'and does not write the same list again' 0 "$?"
}
time_here() {
    # time_here <user's name> <option of darban user create>...: a server with connection events on, and a user whose ID is in
    # user and whose first profile is in id. started_of and time_of read the user; user_back puts the start that many days back.
    template_server
    events_here
    mgr user create "$@" >/dev/null
    id=$(cn_of "$1")
    user=$(user_id "$1")
}
started_of() { users_of get --id "$user" | awk -F '\t' '$1 == "user" {print $9}'; }
time_of() { users_of get --id "$user" | awk -F '\t' '$1 == "time" {print $3}'; }
user_back() { users_of set-start --id "$user" --start "$(( $(date -u +%s) - $1 * 86400 ))" >/dev/null; }
# The screen of $user in menu 2, found by the ID; then back to the users, all of them again, and out.
user_screen() { menu "2\n$user\n1\n1\n\n\n0\n"; }
connects() { event connect "$1" >/dev/null && echo yes || echo no; }
sessions_open() {
    # sessions_open <profile>...: the management interface says these are connected, and confirms the end of any session.
    local name
    { printf 'TITLE\tOpenVPN\n'
      for name in "$@"; do printf 'CLIENT_LIST\t%s\t198.51.100.7:1\t10.8.0.2\t\t1\t1\tnow\t%s\tUNDEF\t0\t0\tAES-256-GCM\n' "$name" "$(date -u +%s)"; done
      printf "SUCCESS: common name '@asked@' found, 1 client(s) killed\nEND\n"; } > "$E/mgmt-reply"
}
test_the_first_connection_begins_the_days() {
    # G21: the days of a user with the start "first" wait for the first accepted connection, which is recorded once: from
    # its event, or by the five-minute check when no event came. Nobody else is written.
    local out id user second began file free
    time_here Kian --days 30
    mgr profile add "$user" Tablet >/dev/null
    second=$(users_of get --id "$user" | awk -F '\t' '$1 == "profile" && $5 == "Tablet" {print $2}')
    file=$E/varlib/users/$user.json
    rc_is 'a new user has no start' 0 "$(started_of)"
    rc_is 'their days wait' waiting "$(time_of)"
    has 'the menu says so' 'active, waits for a connection' "$(menu '2\n\n0\n')"
    has 'and what the days of a new user count from' '30 days from the first connection' "$(user_screen)"
    event connect "$id"; event connect "$second"
    mgr events >/dev/null
    began=$(started_of)
    (( began > $(date -u +%s) - 60 && began <= $(date -u +%s) )); rc_is 'the first connection begins the days' 0 "$?"
    rc_is 'they run' running "$(time_of)"
    has 'the menu says until when' "active, until $(date -u -d "@$(( began + 30 * 86400 ))" '+%Y-%m-%d %H:%M UTC')" "$(menu '2\n\n0\n')"
    [[ $(grep -c "user's days began: $user" "$STUB_LOG") == 1 ]]; rc_is 'the audit log says it once' 0 "$?"
    touch -d '2001-01-01' "$file"
    event disconnect "$id"; event connect "$second"
    mgr events >/dev/null
    [[ $(stat -c %Y "$file") == "$(date -d 2001-01-01 +%s)" ]]; rc_is 'a second connection writes nothing' 0 "$?"

    # No event: the check asks OpenVPN who is connected. No link and no file is on this server.
    mgr user set-start "$user" first >/dev/null
    rc_is 'a start at the next connection waits again' waiting "$(time_of)"
    mgr sweep >/dev/null 2>&1
    rc_is 'the check records nobody who is not connected' waiting "$(time_of)"
    mgmt_stub
    sessions_open somebody "$second"
    rm -f "$E"/clients/*.ovpn "$E"/links/* 2>/dev/null
    mgr sweep >/dev/null 2>&1
    rc_is 'the check records a client that is connected' running "$(time_of)"

    # Without a duration nothing counts from a connection, so nothing is recorded; days given later wait for the next one.
    mgr user create Free >/dev/null
    free=$(user_id Free)
    event connect "$(cn_of Free)"
    mgr events >/dev/null
    user=$free
    rc_is 'a user with no duration has no start' 0 "$(started_of)"
    out=$(mgr user set-days Free 30); rc_is 'days are given to them' 0 "$?"
    has 'and the command says they wait' 'The days count from the next connection the server accepts' "$out"
}
test_diagnostics_name_days_that_begin_in_the_future() {
    # A clock that was ahead when a user connected for the first time leaves a start in the future. Diagnostics name it, with
    # the command that puts it right, and change nothing; a date someone set is no fault.
    local out id user start name said='have days that begin at a time still to come'
    time_here Kian --days 30
    lacks 'days that wait are no fault' "$said" "$(mgr status)"
    event connect "$id"; mgr events >/dev/null
    lacks 'nor is a user who connected' "$said" "$(mgr status)"
    start=$(( $(date -u +%s) + 40 * 86400 ))
    mgr user set-start "$user" "$(date -u -d "@$start" +%Y-%m-%d)" >/dev/null; rc_is 'a date in the future is taken' 0 "$?"
    lacks 'nor is a date someone set' "$said" "$(mgr status)"
    begins_at() { sed -i -E 's/("start": *)"[a-z]+"/\1"first"/; s/("started": *)[0-9]+/\1'"$start"'/' "$E/varlib/users/$1.json"; }
    begins_at "$user"
    out=$(mgr status)
    has 'a first connection in the future is named' "! 1 user(s) $said, which nobody set: Kian (from $(date -u -d "@$start" '+%Y-%m-%d %H:%M UTC'))." "$out"
    has 'with the command that puts it right' 'sudo darban user set-start USER first|DATE' "$out"
    rc_is 'nothing is changed' "$start" "$(started_of)"
    rc_is 'and they may connect' yes "$(connects "$id")"
    for name in B C D E F G; do
        mgr user create "$name" --days 30 >/dev/null
        event connect "$(cn_of "$name")"
    done
    mgr events >/dev/null
    for name in B C D E F G; do begins_at "$(user_id "$name")"; done
    out=$(mgr status)
    has 'several are one line' "7 user(s) $said" "$out"
    has 'with the first five and how many more' ' UTC), and 2 more. The clock' "$out"
    for name in Kian B C D E F G; do mgr user set-start "$name" first >/dev/null; done
    lacks 'once they are put right it is gone' "$said" "$(mgr status)"
    unset -f begins_at
}
test_a_user_whose_time_is_up_is_refused() {
    # G21: at the end of the days the five-minute check refuses the user's profiles at connect, ends their open sessions, and
    # revokes nothing; also on a server with no link and no file. It says it once in the audit log.
    local out id user second key denied=$E/server/darban-denied
    time_here Kian --days 30
    mgr profile add "$user" Tablet >/dev/null
    second=$(users_of get --id "$user" | awk -F '\t' '$1 == "profile" && $5 == "Tablet" {print $2}')
    mgmt_stub
    sessions_open "$id"
    user_back 29
    mgr sweep >/dev/null 2>&1
    rc_is 'with a day left a profile connects' yes "$(connects "$id")"
    if grep -q "session disconnected" "$STUB_LOG"; then result 0 'and no session is ended'; else result 1 'and no session is ended'; fi
    key=$(plant_link "$second")
    user_back 30
    out=$(mgr status); has 'status names a user who is connected after the end' 'Connected although their time is up' "$out"
    mgr sweep >/dev/null 2>&1
    rc_is 'at the end a profile is refused' no "$(connects "$id")"
    rc_is 'and the other one' no "$(connects "$second")"
    rc_is 'somebody else connects' yes "$(connects somebody)"
    grep -q "session disconnected: $id" "$STUB_LOG"; rc_is 'the open session is ended' 0 "$?"
    if grep -q "session disconnected: $second" "$STUB_LOG"; then result 0 'and only a session that is open'; else result 1 'and only a session that is open'; fi
    ok_if 'their link is gone in the same check' test ! -e "$E/links/$key.meta"
    rc_is 'nothing is revoked' V "$(state_row "$id")"
    has 'the menu says it' 'stopped: time ended ' "$(menu '2\n\n0\n')"
    has 'and so does the screen of the user, in the state' 'State     stopped: time ended ' "$(user_screen)"

    # A quiet server: nobody is connected, no link and no file. The same list is not written, and nothing is said again.
    sessions_open
    rm -rf "$E/links" "$E"/clients/*.ovpn
    touch -d '2001-01-01' "$denied" "$E/varlib/users-ended"
    mgr sweep >/dev/null 2>&1
    [[ $(stat -c %Y "$denied" "$E/varlib/users-ended" | sort -u) == "$(date -d 2001-01-01 +%s)" ]]; rc_is 'nothing is written when nothing changed' 0 "$?"
    [[ $(grep -c "user's time ended: $user" "$STUB_LOG") == 1 ]]; rc_is 'the audit log says the end once' 0 "$?"
    rm -f "$denied"
    mgr sweep >/dev/null 2>&1
    rc_is 'a lost list is made again' no "$(connects "$id")"
    # Users who could not be read are not "nobody": the end that was said is not forgotten, nor said again.
    rm -f "$denied"
    has 'a list that could not be written is said' 'refuses could not be written' "$(DARBAN_TEST_FAIL=limits_read mgr sweep)"
    has 'a failed read keeps the ends that were said' "$user" "$(cat "$E/varlib/users-ended")"
    mgr sweep >/dev/null 2>&1
    [[ $(grep -c "user's time ended: $user" "$STUB_LOG") == 1 ]]; rc_is 'and the next check does not say them again' 0 "$?"

    # Suspended and ended are two things.
    out=$(mgr user resume "$user"); has 'a resume says the time is up' 'The time of this user is up' "$out"
    rc_is 'and does not let them in' no "$(connects "$id")"
    mgr user suspend "$user" >/dev/null
    mgr user add-days "$user" 30 >/dev/null
    rc_is 'more days do not let a suspended user in' no "$(connects "$id")"
    mgr user resume "$user" >/dev/null
    rc_is 'with both, they connect' yes "$(connects "$id")"

    # With the events off, the script refuses nobody: darban status says so, with the way to turn them on.
    lacks 'with the events on, status has nothing to say' 'have a time limit' "$(mgr status)"
    sed -i '/^client-connect /d; /^client-disconnect /d' "$SERVER_CONF"
    has 'with the events off it does' '1 user(s) have a time limit, and OpenVPN does not refuse their connections after its end' "$(mgr status)"
}
test_a_change_of_the_days_acts_at_once() {
    # G21: each way to change the days of a user decides at once who may connect. What is not done after the change is partial.
    local out rc id user plan way
    time_here Kian --days 30
    mgmt_stub
    sessions_open "$id"
    plan=$(users_of plan-create --name Week --kind addon --bytes 0 --days 7 | awk -F '\t' 'NR == 1 {print $2}')
    for way in "user add-days $user 5" "user set-days $user 60" "user set-days $user 0" "user set-start $user first" \
        "user set-start $user $(date -u +%Y-%m-%d)" "batch add-days --days 5 $user" "user addon $user $plan"; do
        users_of set-duration --id "$user" --days 30 >/dev/null
        user_back 30
        mgr sweep >/dev/null 2>&1
        rc_is 'the time of the user is up' no "$(connects "$id")"
        # shellcheck disable=SC2086 # the words of one command
        out=$(mgr $way); rc_is "darban ${way%% "$user"*} succeeds" 0 "$?"
        rc_is 'and the same profile connects at once' yes "$(connects "$id")"
    done

    users_of set-duration --id "$user" --days 60 >/dev/null; user_back 30
    : > "$STUB_LOG"
    out=$(mgr user set-days "$user" 20); rc_is 'fewer days that end now' 0 "$?"
    has 'say it' 'The time of this user ended at' "$out"
    rc_is 'and refuse the user at once' no "$(connects "$id")"
    grep -q "session disconnected: $id" "$STUB_LOG"; rc_is 'and their session is ended' 0 "$?"
    [[ $(grep -c "user's time ended: $user" "$STUB_LOG") == 1 ]]; rc_is 'the audit log says the end' 0 "$?"
    out=$(cli_stdout user set-days "$user" 60 --json)
    [[ $(json_at '[r["fields"]["what"] for r in d["records"]]' <<<"$out") == "['duration', 'ends']" ]]; rc_is 'the JSON has the days and when they end' 0 "$?"

    # A step after the change that fails: the days are changed, and it is partial, not failed.
    out=$(DARBAN_TEST_FAIL=denied_sync mgr user set-days "$user" 10); rc_is 'a list that was not written is partial, exit 3' 3 "$?"
    has 'it says what does it now' 'the five-minute check writes it' "$out"
    has 'the days are changed' $'\tnever\t10\t' "$(users_of get --id "$user")"
    mgr sweep >/dev/null 2>&1
    rc_is 'and the check finishes it' no "$(connects "$id")"
    out=$(DARBAN_TEST_FAIL=denied_sync cli_stdout batch add-days "$user" --days 60 --json); rc_is 'so is a group' 3 "$?"
    [[ $(json_at '[r["fields"]["status"] for r in d["records"] if r["kind"] == "item"]' <<<"$out") == "['partial']" ]]; rc_is 'with partial for the user' 0 "$?"
    out=$(DARBAN_TEST_FAIL=denied_sync mgr user addon "$user" "$plan"); rc_is 'and an add-on' 3 "$?"
    printf "TITLE\tOpenVPN\nEND\n" > "$E/mgmt-reply"
    sed -i '/^management /d' "$SERVER_CONF"
    out=$(cli_stdout user set-days "$user" 1 --json); rc=$?
    rc_is 'a session that cannot be ended is said, and the change is done' 0 "$rc"
    has 'as a suspension says it' '"kind":"open_session"' "$(tr -d ' \n' <<<"$out")"

    # Refused, with nothing changed: a version that is not now, no days, no start.
    out=$(cli_stdout user set-days "$user" 5 --if-version 1 --json); rc_is 'a version that is not now' 1 "$?"
    [[ $(json_at 'd["reason"]' <<<"$out") == conflict ]]; rc_is 'is a conflict' 0 "$?"
    out=$(mgr user set-days "$user" 36501); rc_is 'too many days' 2 "$?"
    out=$(mgr user set-start "$user" 2027-02-31); rc_is 'a day that is not in the calendar' 2 "$?"
    out=$(mgr user set-days "$user"); rc_is 'no number' 2 "$?"
    has 'and the days are as they were' $'\tnever\t1\t' "$(users_of get --id "$user")"
    out=$(mgr profile add "$user" Watch); rc_is 'a user whose time is up gets no new profile' 1 "$?"
    has 'and it says why' "the user's time is up" "$out"

    # The menu: menu 2, the user, 7.
    out=$(menu '2\nKian\n1\n7\n+90\n1\n\n\n0\n')
    has 'the menu offers it' 'Change the days' "$out"
    has 'it adds days, and says when they end' 'The time of this user ends at' "$out"
    rc_is 'and the user connects' yes "$(connects "$id")"
    has 'f counts them anew' 'The days count from the next connection' "$(menu '2\nKian\n1\n7\nf\n1\n\n\n0\n')"
    has 'another word changes nothing' 'is not a number of days' "$(menu '2\nKian\n1\n7\nmany\n1\n\n\n0\n')"
    menu '2\nKian\n1\n7\n0\n1\n\n\n0\n' >/dev/null
    has '0 is no limit' $'\tnever\t0\t' "$(users_of get --id "$user")"
}
used_of() { users_of get --id "$user" | awk -F '\t' '$1 == "usage" {print $3, $5}'; }
sessions_moved() {
    # sessions_moved <profile> <start> <received> <sent>...: as sessions_open, with what each connected client moved so far.
    { printf 'TITLE\tOpenVPN\n'
      while (( $# )); do
          printf 'CLIENT_LIST\t%s\t198.51.100.7:1\t10.8.0.2\t\t%s\t%s\tnow\t%s\tUNDEF\t0\t0\tAES-256-GCM\n' "$1" "$3" "$4" "$2"
          shift 4
      done
      printf "SUCCESS: common name '@asked@' found, 1 client(s) killed\nEND\n"; } > "$E/mgmt-reply"
}
test_what_the_sessions_move_is_counted() {
    # G21: the usage of a user is what OpenVPN says of all their profiles: the open sessions at each five-minute check, and the last
    # numbers of a session with its event, once, however often either comes.
    local id user second began start=0 file
    time_here Kian --volume 100000
    mgr profile add "$user" Tablet >/dev/null
    second=$(users_of get --id "$user" | awk -F '\t' '$1 == "profile" && $5 == "Tablet" {print $2}')
    file=$E/varlib/usage/$user.json
    rc_is 'nothing is used at first' '0 open' "$(used_of)"
    mgmt_stub
    start=$(date -u +%s)
    sessions_moved "$id" "$start" 100 200 "$second" "$start" 0 200
    mgr sweep >/dev/null 2>&1
    rc_is 'the check counts both profiles, download and upload' '500 open' "$(used_of)"
    touch -d '2001-01-01' "$file"
    mgr sweep >/dev/null 2>&1
    rc_is 'the same numbers count once' '500 open' "$(used_of)"
    [[ $(stat -c %Y "$file") == "$(date -d 2001-01-01 +%s)" ]]; rc_is 'and nothing is written' 0 "$?"
    has 'the menu says what is left' ', 99.5 KB left' "$(menu '2\n\n0\n')"

    # The end of a session, twice; and one whose usage cannot be written now waits.
    event disconnect "$id" bytes_received=150 bytes_sent=300 time_duration=5 time_unix="$start"
    event disconnect "$id" bytes_received=150 bytes_sent=300 time_duration=5 time_unix="$start"
    DARBAN_TEST_FAIL=usage_count mgr events >/dev/null 2>&1
    rc_is 'a usage that cannot be written counts nothing' '500 open' "$(used_of)"
    ok_if 'and the events wait' test -n "$(queue_left)"
    # Their next try is due now, not after half a minute.
    sed -i 's/^\([0-9]*\) [0-9]*/\1 0/' "$E"/events/work/*.next
    mgr events >/dev/null 2>&1
    rc_is 'the next run counts the last numbers, once' '650 open' "$(used_of)"
    ok_if 'and the queue is empty' test -z "$(queue_left)"
    sessions_moved "$second" "$start" 0 200

    # What cannot be true, or does not say its start, holds nothing up and counts nothing.
    began=$(grep -c 'whose usage was not counted' "$STUB_LOG" || true)
    event disconnect "$id" bytes_received=1 bytes_sent=1 time_duration=5 time_unix="$(( start + 9000 ))"
    event disconnect "$id" bytes_received=1 bytes_sent=1 time_duration=5 time_unix=1700000000
    event disconnect "$id" bytes_received=999999999999999 bytes_sent=1 time_duration=5 time_unix="$start"
    event disconnect "$id" bytes_received=7 bytes_sent=7 time_duration=5
    mgr events >/dev/null 2>&1
    ok_if 'the queue is empty again' test -z "$(queue_left)"
    rc_is 'an event that cannot be true is not counted' '650 open' "$(used_of)"
    [[ $(grep -c 'whose usage was not counted' "$STUB_LOG") == $(( began + 1 )) ]]; rc_is 'and the audit log says so in one line' 0 "$?"

    # OpenVPN that cannot be asked stops nothing.
    sed -i '/^management /d' "$SERVER_CONF"
    mgr sweep >/dev/null 2>&1
    rc_is 'without its answer nothing is lost' '650 open' "$(used_of)"
    has 'and status says so' '1 user(s) have a volume limit, and what an open connection moves is counted only when it ends' "$(mgr status)"
}
nft_counts_stub() {
    # An nft that keeps the rules it was given, and says the bytes of 10.8.0.2 from a file.
    cat > "$E/bin/nft" <<'STUB'
#!/usr/bin/env bash
echo "nft $*" >> "$STUB_LOG"
case $* in
    '-f -')
        cat > "$E/nft-rules"
        echo $(( $(cat "$E/nft-handle" 2>/dev/null || echo 6) + 1 )) > "$E/nft-handle"
        echo 0 > "$E/nft-bytes" ;;
    '-j list table ip darban_volume')
        [[ -e $E/nft-rules ]] || exit 1
        printf '{"nftables": [{"metainfo": {"version": "1.0.9"}}, {"table": {"family": "ip", "name": "darban_volume", "handle": %s}}, ' "$(cat "$E/nft-handle")"
        printf '{"set": {"family": "ip", "name": "up", "elem": [{"elem": {"val": "10.8.0.2", "counter": {"packets": 9, "bytes": %s}}}]}}, ' "$(cat "$E/nft-bytes")"
        printf '{"set": {"family": "ip", "name": "down"}}]}\n' ;;
    'list table ip darban_volume') [[ -e $E/nft-rules ]] ;;
    'delete table ip darban_volume') rm -- "$E/nft-rules" ;;
    *) exit 1 ;;
esac
STUB
    chmod +x "$E/bin/nft"
}
test_the_rest_of_a_session_is_what_the_kernel_counted() {
    # G21: with DCO the event of a disconnect says what OpenVPN last heard of the kernel, so the rest comes from the kernel's own
    # counters.
    local id user start=0
    nft_counts_stub
    time_here Kian --volume 100000
    mgmt_stub
    start=$(date -u +%s)
    sessions_moved

    # Where OpenVPN moves the bytes itself, its event has them all, and nothing is loaded.
    mkdir -p "$E/net/tun0"
    : > "$E/net/tun0/tun_flags"
    event connect "$id"
    mgr events >/dev/null 2>&1
    mgr sweep >/dev/null 2>&1
    ok_if 'without DCO no counters are loaded' test ! -e "$E/nft-rules"
    rm -f "$E/net/tun0/tun_flags"

    event connect "$id"
    mgr events >/dev/null 2>&1
    ok_if 'the first connection loads the counters' test -s "$E/nft-rules" -a -e "$E/events/meter.json"
    has 'only for the device of the VPN' 'iifname "tun0" update @up { ip saddr }' "$(cat "$E/nft-rules")"
    echo 1000 > "$E/nft-bytes"
    sessions_moved "$id" "$start" 500 550
    mgr sweep >/dev/null 2>&1
    rc_is 'an open session is what OpenVPN says' '1050 open' "$(used_of)"
    ok_if 'in the file of the user' test -s "$E/varlib/usage/$user.json"
    echo 5000 > "$E/nft-bytes"
    sessions_moved
    event disconnect "$id" bytes_received=500 bytes_sent=550 time_duration=5 time_unix="$start" ifconfig_pool_remote_ip=10.8.0.2
    mgr events >/dev/null 2>&1
    rc_is 'its end has the rest, though the event does not say it' '5050 open' "$(used_of)"
    mgr sweep >/dev/null 2>&1
    rc_is 'and once' '5050 open' "$(used_of)"
    ok_if 'the queue is empty' test -z "$(queue_left)"

    # The event of the next session is lost: the check sees that it is over.
    echo 6000 > "$E/nft-bytes"
    sessions_moved "$id" "$(( start + 1 ))" 0 1000
    mgr sweep >/dev/null 2>&1
    echo 8000 > "$E/nft-bytes"
    sessions_moved
    mgr sweep >/dev/null 2>&1
    rc_is 'a lost event loses nothing' '8050 open' "$(used_of)"
    [[ $(grep -c '^nft -f -$' "$STUB_LOG") == 1 ]]; rc_is 'the counters were loaded once' 0 "$?"

    # Somebody deleted the table: status says so, and the next check loads it.
    rm -f "$E/nft-rules"
    has 'status names counters that are gone' "the kernel's counters of this tool are not loaded" "$(mgr status)"
    mgr sweep >/dev/null 2>&1
    ok_if 'the check loads them again' test -s "$E/nft-rules"
    lacks 'and status is content' "the kernel's counters of this tool are not loaded" "$(mgr status)"
    rc_is 'the usage stays' '8050 open' "$(used_of)"
}
test_a_connected_user_with_a_limit_is_watched() {
    # G21: between two five-minute checks a watcher looks after the users with a volume limit who are connected. The checks, the
    # connections and a change of a volume say who that is; without DCO the kernel's counters are there only for it.
    local id user start watch=$E/run/darban-watch
    watched() { python3 -c 'import json, sys
for u in json.load(open(sys.argv[1]))["users"]: print(u["left"], *[a["address"] for a in u["addresses"]])' "$watch/users.json" 2>/dev/null; }
    nft_counts_stub
    time_here Kian --volume 100000
    mgmt_stub
    start=$(date -u +%s)
    sessions_moved
    mkdir -p "$E/net/tun0"
    : > "$E/net/tun0/tun_flags"
    event connect somebody ifconfig_pool_remote_ip=10.8.0.9
    mgr events >/dev/null 2>&1
    ok_if 'somebody without a limit is not watched' test ! -e "$watch/users.json" -a ! -e "$E/nft-rules"
    event connect "$id" ifconfig_pool_remote_ip=10.8.0.2
    mgr events >/dev/null 2>&1
    rc_is 'a new connection is watched' '100000 10.8.0.2' "$(watched)"
    ok_if 'without DCO the counters are loaded for the watcher alone' test -s "$E/nft-rules" -a ! -e "$E/events/meter.json"
    sessions_moved "$id" "$start" 500 600
    mgr sweep >/dev/null 2>&1
    rc_is 'the check says what is left' '98900 10.8.0.2' "$(watched)"
    echo 90000 > "$E/nft-bytes"
    mgr sweep >/dev/null 2>&1
    rc_is 'and counts nothing by the counters' '1100 open' "$(used_of)"
    lacks 'status is content' 'nothing watches it' "$(mgr status)"
    has 'and names a watcher that is off' 'nothing watches it between two five-minute checks' "$(FAKE_FAILED=darban-watch.path mgr status)"
    rm -f "$E/nft-rules"
    has 'and counters that are gone' 'nothing watches it between two five-minute checks' "$(mgr status)"
    FAKE_FAILED=darban-sweep.path mgr sweep >/dev/null 2>&1
    ok_if 'the check loads them again' test -s "$E/nft-rules"
    grep -q 'systemctl start darban-sweep.path' "$STUB_LOG"; rc_is 'and starts a unit that failed' 0 "$?"

    # A change of the volume while somebody is connected asks for the check at once.
    rm -f "$watch/check-now"
    mgr user set-volume "$user" 50000 >/dev/null
    ok_if 'a change of the volume asks for the check' test -e "$watch/check-now"
    mgr sweep >/dev/null 2>&1
    rc_is 'which has the new limit' '48900 10.8.0.2' "$(watched)"

    # An answer that does not come leaves what is known; one without the user ends it.
    : > "$E/mgmt-reply"
    mgr sweep >/dev/null 2>&1
    rc_is 'without an answer nothing changes' '48900 10.8.0.2' "$(watched)"
    sessions_moved
    mgr sweep >/dev/null 2>&1
    ok_if 'a user who left is not watched' test ! -e "$watch/users.json"
    ok_if 'and the counters go' test ! -e "$E/nft-rules"
    rm -f "$watch/check-now"
    mgr user add-volume "$user" 1000 >/dev/null; rc_is 'a change while nobody is connected succeeds' 0 "$?"
    ok_if 'and asks for nothing' test ! -e "$watch/check-now"
}
test_a_user_whose_volume_is_used_up_is_refused() {
    # G21: once the profiles of a user have moved the volume together, the five-minute check refuses them all, ends their sessions and
    # links, and revokes nothing; a user with more volume connects again.
    local out id user second key start count
    time_here Kian --volume 1000
    mgr profile add "$user" Tablet >/dev/null
    second=$(users_of get --id "$user" | awk -F '\t' '$1 == "profile" && $5 == "Tablet" {print $2}')
    mgmt_stub
    start=$(date -u +%s)
    sessions_moved "$id" "$start" 0 600 "$second" "$start" 0 399
    key=$(plant_link "$second")
    mgr sweep >/dev/null 2>&1
    rc_is 'with a byte left a profile connects' yes "$(connects "$id")"
    if grep -q 'session disconnected' "$STUB_LOG"; then result 0 'and no session is ended'; else result 1 'and no session is ended'; fi
    sessions_moved "$id" "$start" 0 600 "$second" "$start" 1 399
    mgr sweep >/dev/null 2>&1
    rc_is 'with none left it is used up' '1000 used_up' "$(used_of)"
    rc_is 'a profile is refused' no "$(connects "$id")"
    rc_is 'and the other one' no "$(connects "$second")"
    rc_is 'somebody else connects' yes "$(connects somebody)"
    grep -q "session disconnected: $id" "$STUB_LOG" && grep -q "session disconnected: $second" "$STUB_LOG"; rc_is 'the open sessions of both are ended' 0 "$?"
    ok_if 'their link is gone' test ! -e "$E/links/$key.meta"
    rc_is 'nothing is revoked' V "$(state_row "$id")"
    has 'the menu says it' 'stopped: volume used up' "$(menu '2\n\n0\n')"
    has 'and so does the screen of the user, in the state' 'State     stopped: volume used up' "$(user_screen)"
    rc_is 'the state in the output for programs is as before' active "$(users_of get --id "$user" | awk -F '\t' '$1 == "user" {print $3}')"
    has 'and status names whoever is still connected' 'Connected although their volume is used up' "$(mgr status)"
    mgr sweep >/dev/null 2>&1
    [[ $(grep -c "user's volume used up: $user, all 1.0 KB of it" "$STUB_LOG") == 1 ]]; rc_is 'the audit log says it once' 0 "$?"

    # No new profile and no link, before a certificate is issued.
    count=$(wc -l <"$PKI/index.txt")
    out=$(mgr profile add "$user" Watch); rc_is 'they get no new profile' 1 "$?"
    has 'and it says why' 'volume is used up' "$out"
    [[ $(wc -l <"$PKI/index.txt") == "$count" ]]; rc_is 'and no certificate is issued' 0 "$?"

    # A suspension and the volume are two things.
    has 'a resume says the volume is used up' 'The volume of this user is used up' "$(mgr user resume "$user")"
    mgr user suspend "$user" >/dev/null
    mgr user add-volume "$user" 5000 >/dev/null
    rc_is 'more volume does not let a suspended user in' no "$(connects "$id")"
    mgr user resume "$user" >/dev/null
    rc_is 'with both, they connect' yes "$(connects "$id")"

    # The reset: 30 days after the start the count is 0 again, and the check lets them in.
    users_of set-volume --id "$user" --bytes 900 >/dev/null
    users_of set-start --id "$user" --start "$start" >/dev/null
    users_of set-reset --id "$user" --reset 30d >/dev/null
    mgr sweep >/dev/null 2>&1
    rc_is 'used up, with a reset' no "$(connects "$id")"
    python3 - "$E/varlib/usage/$user.json" <<'PY'
import json, sys
p = sys.argv[1]
r = json.load(open(p))
r["began"] -= 31 * 86400
r["resets"] -= 31 * 86400
json.dump(r, open(p, "w"))
PY
    mgr sweep >/dev/null 2>&1
    rc_is 'after the reset nothing is used' '0 open' "$(used_of)"
    rc_is 'and they connect' yes "$(connects "$id")"

    # A file that cannot be read: said with what to do, and nothing of it is guessed. Deleted, the count starts at 0.
    printf '{' > "$E/varlib/usage/$user.json"
    mgr sweep >/dev/null 2>&1; rc_is 'the check goes on' 0 "$?"
    has 'status names the file' "What a user has used cannot be read: $E/varlib/usage/$user.json" "$(mgr status)"
    has 'and says how to start at 0' 'delete it: the count of this user then starts at 0' "$(mgr status)"
    has 'the menu says it' 'usage not readable' "$(menu '2\n\n0\n')"
    rm -f "$E/varlib/usage/$user.json"
    rc_is 'without the file nothing is used' '0 open' "$(used_of)"

    lacks 'with the events on, status has nothing to say of them' 'have a volume limit' "$(mgr status)"
    sed -i '/^client-connect /d; /^client-disconnect /d' "$SERVER_CONF"
    has 'with the events off it does' '1 user(s) have a volume limit, and OpenVPN does not refuse them once it is used up' "$(mgr status)"
}
test_a_change_of_the_volume_acts_at_once() {
    # G21: each way to change the volume of a user decides at once who may connect, after what the open sessions moved is counted.
    local out rc id user plan way start
    time_here Kian --volume 900
    mgmt_stub
    start=$(date -u +%s)
    sessions_moved "$id" "$start" 500 500
    plan=$(users_of plan-create --name More --kind addon --bytes 500 --days 0 | awk -F '\t' 'NR == 1 {print $2}')
    for way in "user add-volume $user 5000" "user set-volume $user 9000" "batch add-volume --volume 5000 $user" "user addon $user $plan" "user set-volume $user 0"; do
        users_of set-volume --id "$user" --bytes 900 >/dev/null
        mgr sweep >/dev/null 2>&1
        rc_is 'the volume of the user is used up' '1000 used_up' "$(used_of)"
        rc_is 'and they are refused' no "$(connects "$id")"
        # shellcheck disable=SC2086 # the words of one command
        out=$(mgr $way); rc_is "darban ${way%% "$user"*} succeeds" 0 "$?"
        rc_is 'and the same profile connects at once' yes "$(connects "$id")"
    done
    has 'no limit is said' 'This user has no volume limit' "$out"

    # A first limit counts from now, with the session open.
    out=$(mgr user set-volume "$user" 700)
    has 'a first limit says that the count starts now' 'The user had no volume limit before, so the count starts now.' "$out"
    rc_is 'nothing is used' '0 open' "$(used_of)"
    sessions_moved "$id" "$start" 500 900
    : > "$STUB_LOG"
    out=$(mgr user set-volume "$user" 300); rc_is 'less than what is used by now' 0 "$?"
    has 'is said' 'The volume of this user is used up (400 B of 300 B)' "$out"
    rc_is 'and the user is refused at once' no "$(connects "$id")"
    grep -q "session disconnected: $id" "$STUB_LOG"; rc_is 'and their session is ended' 0 "$?"
    grep -q "volume of user $user changed: set-volume 300" "$STUB_LOG"; rc_is 'the audit log says the change' 0 "$?"
    has 'a reset says when the count starts again' 'The count starts again at' "$(mgr user set-reset "$user" 30d)"
    out=$(cli_stdout user set-volume "$user" 9000 --json)
    has 'the JSON has the volume' '"what":"volume"' "$(tr -d ' \n' <<<"$out")"

    # A step after the change that fails is partial, and the check finishes it.
    out=$(DARBAN_TEST_FAIL=denied_sync mgr user set-volume "$user" 300); rc_is 'a list that was not written is partial, exit 3' 3 "$?"
    has 'the volume is changed' $'\t300\t30d\t' "$(users_of get --id "$user")"
    mgr sweep >/dev/null 2>&1
    rc_is 'and the check finishes it' no "$(connects "$id")"

    # Refused, with nothing changed.
    out=$(cli_stdout user set-volume "$user" 5 --if-version 1 --json); rc_is 'a version that is not now' 1 "$?"
    [[ $(json_at 'd["reason"]' <<<"$out") == conflict ]]; rc_is 'is a conflict' 0 "$?"
    out=$(mgr user set-volume "$user" 5GB); rc_is 'a volume is a number of bytes' 2 "$?"
    out=$(mgr user set-volume "$user"); rc_is 'no number' 2 "$?"
    out=$(mgr user set-reset "$user" monthly); rc_is 'no such reset' 2 "$?"
    has 'and the volume is as it was' $'\t300\t30d\t' "$(users_of get --id "$user")"

    # The menu: menu 2, the user, 8.
    out=$(menu '2\nKian\n1\n8\n+10\n1\n\n\n0\n')
    has 'the menu offers it' 'Change the volume' "$out"
    has 'it adds gigabytes' $'\t10000000300\t30d\t' "$(users_of get --id "$user")"
    rc_is 'and the user connects' yes "$(connects "$id")"
    has 'the user shows what they used' 'starts again' "$out"
    menu '2\nKian\n1\n8\n50\n1\n\n\n0\n' >/dev/null
    has 'a number is the volume' $'\t50000000000\t30d\t' "$(users_of get --id "$user")"
    menu '2\nKian\n1\n8\nn\n1\n\n\n0\n' >/dev/null
    has 'n never starts the count again' $'\t50000000000\tnever\t' "$(users_of get --id "$user")"
    menu '2\nKian\n1\n8\nr\n1\n\n\n0\n' >/dev/null
    has 'r does, every 30 days' $'\t50000000000\t30d\t' "$(users_of get --id "$user")"
    has 'another word changes nothing' 'is not a number of gigabytes' "$(menu '2\nKian\n1\n8\nmuch\n1\n\n\n0\n')"
    menu '2\nKian\n1\n8\n0\n1\n\n\n0\n' >/dev/null
    has '0 is no limit' $'\t0\t30d\t' "$(users_of get --id "$user")"
}
renewal_of() { users_of get --id "$user" | awk -F '\t' '$1 == "renewal" {print $4, $5, $6, $7}'; }
limits_of() { users_of get --id "$user" | awk -F '\t' '$1 == "user" {print $4, $5, $6, $7}'; }
test_a_renewal_of_a_user() {
    # G10, #114: new days and a new volume, and the count starts again. Whoever was refused connects at once, with the same
    # profiles, what is left is lost or added, and with a reference it is done once.
    local out rc id user plan start again
    time_here Kian --days 30 --volume 1000
    mgmt_stub
    start=$(date -u +%s)
    sessions_moved "$id" "$start" 500 500
    mgr sweep >/dev/null 2>&1
    rc_is 'the volume of the user is used up' no "$(connects "$id")"
    plan=$(users_of plan-create --name Monthly --kind base --bytes 5000 --days 30 --profiles 1 --reset 30d --start created | awk -F '\t' 'NR == 1 {print $2}')
    # What the open session moved after the last check is of the period before.
    sessions_moved "$id" "$start" 500 700
    : > "$STUB_LOG"
    out=$(mgr user renew "$user" --plan "$plan" --reference r-1); rc_is 'a renewal from a plan succeeds' 0 "$?"
    has 'it says what the user has now' 'Renewed: 30 days, 5.0 KB every 30 days. The count of the volume starts now.' "$out"
    has 'and that nothing was carried over' 'It started fresh: nothing was carried over.' "$out"
    rc_is 'the limits are those of the plan' "$plan 5000 30d 30" "$(limits_of)"
    rc_is 'nothing is used' '0 open' "$(used_of)"
    rc_is 'the same profile connects at once' yes "$(connects "$id")"
    grep -q "user renewed: $user, 30 days and 5000 bytes (0 is no limit); what was left: fresh, 0 days and 0 bytes carried over" "$STUB_LOG"
    rc_is 'the audit log says the renewal' 0 "$?"
    lacks 'a certificate that lasts longer is not named' 'The certificate of' "$out"

    # The same request again, late, with the setting changed.
    mgr settings set renew_remaining=add >/dev/null
    again=$(users_of get --id "$user")
    : > "$STUB_LOG"
    out=$(mgr user renew "$user" --plan "$plan" --reference r-1); rc_is 'the same reference again succeeds' 0 "$?"
    has 'says so' 'nothing is renewed again' "$out"
    [[ $(users_of get --id "$user") == "$again" ]]; rc_is 'and changes nothing' 0 "$?"
    if grep -q 'user renewed' "$STUB_LOG"; then result 0 'nor is it in the audit log'; else result 1 'nor is it in the audit log'; fi
    out=$(cli_stdout user renew "$user" --plan "$plan" --days 5 --reference r-1 --json); rc_is 'another request with it fails' 1 "$?"
    rc_is 'as used' reference_used "$(json_at 'd["reason"]' <<<"$out")"

    # What is left is added, as the setting says now; the volume counts beside the new one.
    sessions_moved "$id" "$start" 500 1700
    out=$(cli_stdout user renew "$user" --volume 2000 --days 10 --json); rc_is 'a renewal by value succeeds' 0 "$?"
    rc_is 'the JSON says what was carried over' "['add', '30', '4000']" \
        "$(json_at '[[r["fields"][k] for k in ("remaining", "days", "volume")] for r in d["records"] if r["kind"] == "renewal"][0]' <<<"$out")"
    rc_is 'the days are added, the volume is not' '- 2000 30d 40' "$(limits_of)"
    rc_is 'it counts beside it' 'add 30 4000 4000' "$(renewal_of)"
    sessions_moved "$id" "$start" 500 6700
    mgr sweep >/dev/null 2>&1
    rc_is 'with 5000 of 2000 and 4000 used' '5000 open' "$(used_of)"
    rc_is 'the user connects' yes "$(connects "$id")"
    has 'the limits say it' 'Used 5.0 KB of 6.0 KB; 1.0 KB left.' "$(mgr user set-reset "$user" 30d)"
    sessions_moved "$id" "$start" 500 7700
    mgr sweep >/dev/null 2>&1
    rc_is 'and after 6000 they are refused' no "$(connects "$id")"
    out=$(mgr user renew "$user" --volume 2000 --days 10 --remaining fresh); rc_is 'a renewal can choose the other way' 0 "$?"
    rc_is 'then nothing is carried over' 'fresh 0 0 0' "$(renewal_of)"

    # Days that are over leave nothing, and the user is let in again.
    user_back 11
    mgr sweep >/dev/null 2>&1
    rc_is 'the days are over' no "$(connects "$id")"
    out=$(mgr user renew "$user" --volume 2000 --days 10 --start first --remaining add); rc_is 'the user is renewed' 0 "$?"
    has 'nothing is left of them' 'Nothing was left to add.' "$out"
    has 'the days of a renewed user wait for the next connection, not the first' '10 days from the next connection' "$(user_screen)"
    rc_is 'and connects at once' yes "$(connects "$id")"

    # A suspended user stays suspended; and a certificate that ends before the days is named.
    mgr user suspend "$user" >/dev/null
    out=$(mgr user renew "$user" --volume 0 --days 36500 --remaining fresh); rc_is 'a suspended user is renewed' 0 "$?"
    has 'and told how to resume' "sudo darban user resume $user" "$out"
    has 'a certificate that ends before the days is named' 'The certificate of Kian' "$out"
    has 'with what to do' 'before the days of the user do. A renewal makes no new one' "$out"
    rc_is 'they do not connect' no "$(connects "$id")"
    mgr user resume "$user" >/dev/null
    rc_is 'until they are resumed' yes "$(connects "$id")"

    # A list that was not written is partial, and the same request finishes it.
    users_of set-volume --id "$user" --bytes 1 >/dev/null
    sessions_moved "$id" "$start" 500 8700
    mgr sweep >/dev/null 2>&1
    rc_is 'used up again' no "$(connects "$id")"
    out=$(DARBAN_TEST_FAIL=denied_sync mgr user renew "$user" --volume 9000 --days 30 --remaining fresh --reference r-2); rc_is 'a list that was not written is partial, exit 3' 3 "$?"
    rc_is 'the user is renewed' '- 9000 30d' "$(limits_of | cut -d ' ' -f 1-3)"
    out=$(mgr user renew "$user" --volume 9000 --days 30 --remaining fresh --reference r-2); rc_is 'the same request again' 0 "$?"
    rc_is 'finishes it' yes "$(connects "$id")"

    # Refused, with nothing changed.
    again=$(users_of get --id "$user")
    for out in '' '--volume 5' '--days 5' '--volume 5 --days 5 --remaining keep' '--volume 5 --days 5 --name x' '--volume 5 --days 5 more'; do
        # shellcheck disable=SC2086 # the words of one command
        mgr user renew "$user" $out >/dev/null; rc_is "user renew $out" 2 "$?"
    done
    out=$(cli_stdout user renew "$user" --volume 5 --days 5 --if-version 1 --json); rc_is 'a version that is not now' 1 "$?"
    rc_is 'is a conflict' conflict "$(json_at 'd["reason"]' <<<"$out")"
    out=$(cli_stdout user renew "$user" --plan "${user//[0-9]/a}" --json); rc_is 'a plan that is not there' 1 "$?"
    rc_is 'is not found' not_found "$(json_at 'd["reason"]' <<<"$out")"
    [[ $(users_of get --id "$user") == "$again" ]]; rc_is 'and nothing changed' 0 "$?"
}
test_the_menu_renews_a_user() {
    # #114: menu 2, the user, 9. Enter at each question is the same again, the way of the setting, and Yes.
    local out id user plan
    time_here Kian --days 30 --volume 1000
    out=$(menu '2\nKian\n1\n9\n\n\n\n1\n\n\n0\n')
    has 'the menu offers it' 'Renew the user (new days and a new volume)' "$out"
    has 'the same as now is first' 'The same as now (30 days, 1.0 KB)' "$out"
    has 'what is left is asked about' 'Left now: 30 days and 1.0 KB. What becomes of it?' "$out"
    has 'what is lost is said' 'Lost: 30 days and 1.0 KB.' "$out"
    rc_is 'Enter starts fresh' 'fresh 0 0 0' "$(renewal_of)"
    rc_is 'with the same limits' '- 1000 never 30' "$(limits_of)"

    plan=$(users_of plan-create --name Monthly --kind base --bytes 5000000000 --days 60 --profiles 1 --reset 30d | awk -F '\t' 'NR == 1 {print $2}')
    out=$(menu '2\nKian\n1\n9\n2\n2\n\n1\n\n\n0\n')
    has 'a plan is offered' 'Monthly (60 days, 5.0 GB every 30 days)' "$out"
    has 'the summary has both' '90 days, 5.0 GB every 30 days + 1.0 KB left from before (first 30 days only)' "$out"
    rc_is 'what is left is added' 'add 30 1000 1000' "$(renewal_of)"
    rc_is 'the plan is the plan of the user' "$plan 5000000000 30d 90" "$(limits_of)"
    has 'the user shows it' '5.0 GB every 30 days + 1.0 KB left from before (this period only)' "$out"

    # Now the plan of the user is first. Other values: Enter keeps each, and carried days are not among them.
    users_of plan-remove --plan "$plan" >/dev/null
    menu '2\nKian\n1\n9\n2\n\n7\n\n\n1\n\n\n0\n' >/dev/null
    rc_is 'Enter keeps the days without those that were carried over, and a number is gigabytes' '- 7000000000 30d 60' "$(limits_of)"

    # No is no.
    out=$(menu '2\nKian\n1\n9\n1\n1\n1\n1\n\n\n0\n')
    has 'the summary can be refused' 'Cancelled; nothing changed.' "$out"
    rc_is 'and nothing changes' '- 7000000000 30d 60' "$(limits_of)"
}
test_a_restore_puts_back_what_a_user_used() {
    # G21: what a user of the backup has used comes back with them; a user this server has keeps their count; and a restore that is
    # undone leaves neither.
    local out fp kian late user start
    template_server
    events_here
    backup_key_set
    mgr user create Kian --volume 1000 >/dev/null
    mgr user create Late --volume 1000 >/dev/null
    kian=$(user_id Kian) late=$(user_id Late)
    start=$(date -u +%s)
    fp=$(ca_fp)
    gone() { rm -f "$E/varlib/users/$late.json" "$E/varlib/usage/$late.json" "$E/varlib/users/profiles.index"; }
    restored() { printf '2\n' | bash "$E/manager.sh" restore "$1" --ca-fingerprint "$fp" 2>&1; }
    # A backup that knows nothing of the usage, as one of an earlier version.
    (cd "$E" && opened_backup "$E/before.tar")
    printf 'open %s %s 0 5\n' "$(cn_of Late)" "$start" | users_of count >/dev/null
    gone
    out=$(restored "$E/before.tar"); rc_is 'a backup without usage is restored' 0 "$?"
    has 'and it says that the count starts at 0' 'so the usage of those it brought back starts at 0' "$out"
    user=$late
    rc_is 'as it does' '0 open' "$(used_of)"
    # A renewed user: the count that comes back is the one of their renewal, so it does not begin anew.
    mgr user renew "$late" --volume 1000 --days 30 >/dev/null

    start=$(date -u +%s)
    printf 'open %s %s 0 200\nopen %s %s 0 1000\n' "$(cn_of Kian)" "$start" "$(cn_of Late)" "$start" | users_of count >/dev/null
    # A change of the usage alone makes no automatic backup; a new client does.
    menu '1\nbob\n0\n' >/dev/null
    (cd "$E" && opened_backup "$E/backup.tar")
    printf 'open %s %s 0 300\n' "$(cn_of Kian)" "$start" | users_of count >/dev/null

    gone
    out=$(DARBAN_TEST_RESTORE_FAIL=commit restored "$E/backup.tar"); rc_is 'a restore that fails at the end' 1 "$?"
    has 'is undone' 'The restore was undone' "$out"
    ok_if 'and leaves neither the user nor what they used' test ! -e "$E/varlib/users/$late.json" -a ! -e "$E/varlib/usage/$late.json"
    # What stays for a day of a user who was deleted does not hold back what the backup says they used.
    printf 'what stayed' > "$E/varlib/usage/$late.json"
    out=$(restored "$E/backup.tar"); rc_is 'the restore succeeds' 0 "$?"
    user=$late
    rc_is 'a renewed user comes back with their renewal' 'fresh 0 0 0' "$(renewal_of)"
    rc_is 'the user comes back with what they used' '1000 used_up' "$(used_of)"
    rc_is 'and is refused from the first moment' no "$(connects "$(cn_of Late)")"
    user=$kian
    rc_is 'a user this server has keeps their count' '300 open' "$(used_of)"
    lacks 'and nothing is said of a count that starts at 0' 'starts at 0' "$out"
}
test_group_actions_on_users() {
    # G10: darban batch suspend|resume|add-days|add-volume, 1 to 50 users by ID, once each, under one lock, with a result for
    # each user in the order asked. A user that fails does not stop the others; the exit status is 3 when any is not done.
    local out rc a b c ghost=ffffffffffffffffffffffffffffffff ids i ida idb idc
    template_server
    events_here
    mgr user create Ann --volume 1000 --days 30 >/dev/null; mgr user create Ben --volume 1000 --days 30 >/dev/null
    mgr user create Cyd >/dev/null
    a=$(user_id Ann); b=$(user_id Ben); c=$(user_id Cyd)
    ida=$(cn_of Ann); idb=$(cn_of Ben); idc=$(cn_of Cyd)
    items() { json_at '[r["fields"]["user"][:4] + ":" + r["fields"]["status"] + ":" + r["fields"]["reason"] for r in d["records"] if r["kind"] == "item"]'; }

    out=$(cli_stdout batch suspend "$a" "$b" --json); rc=$?
    # Without a management interface a session that is open cannot be ended, or known to be absent: that is partial, for each
    # user, with what is left said (docs/en/usage.md); the suspension itself is done, and both are refused at connect.
    rc_is 'a group is suspended, and its sessions could not be ended: partial, exit 3' 3 "$rc"
    [[ $(json_at 'd["status"]' <<<"$out") == partial && $(items <<<"$out") == "['${a:0:4}:partial:-', '${b:0:4}:partial:-']" ]]; rc_is 'with a result for each user, partial' 0 "$?"
    has 'and the record that says what is left' '"what":"session"' "$out"
    rc_is 'the first is refused at connect all the same' 1 "$(event connect "$ida" >/dev/null; echo $?)"
    rc_is 'and the second' 1 "$(event connect "$idb" >/dev/null; echo $?)"
    rc_is 'and the third, who was not in it, connects' 0 "$(event connect "$idc" >/dev/null; echo $?)"
    has 'both are suspended in the store' 'suspended' "$(users_of get --id "$a")$(users_of get --id "$b")"
    rc_is 'a certificate of the group is not revoked' V "$(state_row "$ida")"

    grep -q "user suspended: $a" "$STUB_LOG" && grep -q "user suspended: $b" "$STUB_LOG"; rc_is 'the audit names each user that was suspended' 0 "$?"
    out=$(cli_stdout batch resume "$a" "$ghost" "$b" --json); rc=$?
    rc_is 'a group with a user that is not there is partial, exit 3' 3 "$rc"
    [[ $(json_at 'd["status"]' <<<"$out") == partial && $(items <<<"$out") == "['${a:0:4}:ok:-', 'ffff:failed:not_found', '${b:0:4}:ok:-']" ]]; rc_is 'each user has its own result, in the order asked' 0 "$?"
    rc_is 'the others are resumed all the same' 0 "$(event connect "$ida" >/dev/null; echo $?)"
    rc_is 'and the last one too' 0 "$(event connect "$idb" >/dev/null; echo $?)"
    grep -q "user resumed: $a" "$STUB_LOG"; rc_is 'the audit names a user that was resumed' 0 "$?"
    if grep -q "user resumed: $ghost" "$STUB_LOG"; then result 0 'and not the one that is not there'; else result 1 'and not the one that is not there'; fi

    # With a management interface that says no session is open, the same suspension is whole: ok for each user.
    mgmt_stub
    printf "ERROR: common name '@asked@' not found\n" > "$E/mgmt-reply"
    out=$(cli_stdout batch suspend "$a" "$b" --json); rc=$?
    rc_is 'a group is suspended, with nothing open to end' 0 "$rc"
    [[ $(json_at 'd["status"]' <<<"$out") == ok && $(items <<<"$out") == "['${a:0:4}:ok:-', '${b:0:4}:ok:-']" ]]; rc_is 'with a result for each user, ok' 0 "$?"
    rc_is 'and both are refused at connect' 2 "$(( $(event connect "$ida" >/dev/null; echo $?) + $(event connect "$idb" >/dev/null; echo $?) ))"
    cli_stdout batch resume "$a" "$b" >/dev/null

    out=$(cli_stdout batch add-days "$a" "$c" "$b" --days 7 --json); rc=$?
    rc_is 'days added to a group where one user has no time limit are partial' 3 "$rc"
    [[ $(items <<<"$out") == "['${a:0:4}:ok:-', '${c:0:4}:failed:invalid', '${b:0:4}:ok:-']" ]]; rc_is 'the one without a limit failed, as invalid' 0 "$?"
    has 'the first has the days' $'\tnever\t37\t' "$(users_of get --id "$a")"
    has 'and the last one too' $'\tnever\t37\t' "$(users_of get --id "$b")"
    grep -q "days added to user $a: 7" "$STUB_LOG"; rc_is 'the audit says whose days and how many' 0 "$?"
    if grep -q "days added to user $c" "$STUB_LOG"; then result 0 'and does not name the user that failed'; else result 1 'and does not name the user that failed'; fi
    out=$(cli_stdout batch add-volume "$a" "$b" --volume 500 --json); rc=$?
    rc_is 'volume is added to a group' 0 "$rc"
    has 'it is on the user' $'\t1500\tnever\t' "$(users_of get --id "$a")"

    # Refused before anything is changed: too many users, the same user twice, a bad ID, a missing value, an option of another command.
    ids=()
    for i in $(seq 1 51); do ids+=("$(printf '%032x' "$i")"); done
    out=$(mgr batch suspend "${ids[@]}"); rc_is '51 users are refused' 2 "$?"
    out=$(mgr batch suspend "$a" "$a"); rc_is 'a user twice is refused' 2 "$?"
    out=$(mgr batch suspend Ann); rc_is 'a name is not an ID' 2 "$?"
    out=$(mgr batch add-days "$a"); rc_is 'add-days without --days is refused' 2 "$?"
    out=$(mgr batch suspend "$a" --days 3); rc_is 'and --days with suspend' 2 "$?"
    lacks 'and nothing was suspended by them' 'suspended' "$(users_of get --id "$a")"
    ids=()
    for i in $(seq 1 50); do ids+=("$(printf '%032x' "$i")"); done
    out=$(cli_stdout batch resume "${ids[@]}" --json); rc=$?
    rc_is '50 users are allowed (here none is there, so each fails and the group is partial)' 3 "$rc"
    [[ $(json_at 'len([r for r in d["records"] if r["kind"] == "item"])' <<<"$out") == 50 ]]; rc_is 'with 50 results' 0 "$?"

    # A server that cannot be managed is said in the JSON, as for user and profile, and nothing runs.
    mv "$E/server/tls-crypt.key" "$E/tls.keep"
    out=$(cli_stdout batch suspend "$a" --json); rc=$?
    rc_is 'on a server with a problem nothing runs' 1 "$rc"
    [[ $(json_at 'd["status"] + " " + d["reason"]' <<<"$out") == 'failed unavailable' ]]; rc_is 'and the JSON says so' 0 "$?"
    mv "$E/tls.keep" "$E/server/tls-crypt.key"
    lacks 'and the user was not suspended' 'suspended' "$(users_of get --id "$a")"
}
test_a_restore_keeps_a_suspended_user_refused() {
    # G10: the list of the refused connections is not part of a backup, so a restore makes it from the users it puts back,
    # before OpenVPN starts.
    local out fp user id ended
    template_server
    events_here
    backup_key_set
    menu '1\nbob\n0\n' >/dev/null
    mgr user create Late --days 5 >/dev/null
    ended=$(cn_of Late)
    users_of set-start --id "$(user_id Late)" --start "$(( $(date -u +%s) - 6 * 86400 ))" >/dev/null
    id=$(cn_of bob)
    user=$(user_id bob)
    mgr user suspend "$user" >/dev/null; rc_is 'a user is suspended' 0 "$?"
    menu '1\ncarol\n0\n' >/dev/null
    (cd "$E" && opened_backup "$E/backup.tar")
    fp=$(ca_fp)
    rm -f "$E/server/darban-denied"
    out=$(printf '2\n' | bash "$E/manager.sh" restore "$E/backup.tar" --ca-fingerprint "$fp" 2>&1); rc_is 'the restore succeeds' 0 "$?"
    grep -qx "$id" "$E/server/darban-denied"; rc_is 'the suspended user is refused after it' 0 "$?"
    rc_is 'at connect' 1 "$(event connect "$id" >/dev/null; echo $?)"
    rc_is 'and so is one whose time is up' 1 "$(event connect "$ended" >/dev/null; echo $?)"
}
user_json() {
    # user_json <user> <Python on u, the user, and p, its profiles by ID>: the user's file, changed by hand: what a write
    # that failed, or another server, would have left.
    python3 - "$E/varlib/users/$1.json" "$2" <<'PY'
import json, sys
path, change = sys.argv[1:3]
u = json.load(open(path))
p = {x['id']: x for x in u['profiles']}
exec(change)
json.dump(u, open(path, 'w'))
PY
}
ca_forgets() {
    # ca_forgets <name>: the CA's database without the certificate, as another CA's, or an older one's, would be.
    grep -v "/CN=$1\$" "$PKI/index.txt" > "$E/index.new" && cat "$E/index.new" > "$PKI/index.txt"
}
test_the_users_follow_the_ca() {
    # The CA is what counts. A valid certificate without a user gets one when the menu opens, and by the repair; a profile
    # the CA has revoked is recorded as revoked, and removed without an error. A second time nothing is written.
    local out rc id user second third
    template_server
    mgr user create Kian >/dev/null
    user=$(user_id Kian)
    id=$(cn_of Kian)
    out=$(DARBAN_TEST_FAIL=users_create mgr user create Parto); rc_is 'a user that could not be made is partial' 3 "$?"
    rc_is 'its certificate is valid' V "$(state_row "$(cn_of Parto)")"
    [[ -z $(user_id Parto) ]]; rc_is 'and has no user' 0 "$?"
    has 'Diagnostics say it' '1 valid certificate(s) without a user' "$(mgr status)"
    menu '0\n' >/dev/null
    [[ -n $(user_id Parto) ]]; rc_is 'the menu makes it a user when it opens' 0 "$?"
    has 'the audit log says it' 'users follow the CA: 1 user(s) made' "$(cat "$STUB_LOG")"
    lacks 'and Diagnostics have nothing to say' 'The users are behind the CA' "$(mgr status)"
    ok_if 'the CA they follow is noted' test -s "$E/varlib/users/ca.seen"
    find "$E/varlib/users" -type f -exec touch -d '2001-01-01' {} +
    menu '0\n' >/dev/null
    [[ $(find "$E/varlib/users" -type f -printf '%Ts\n' | sort -u) == "$(date -d 2001-01-01 +%s)" ]]; rc_is 'a second time writes nothing' 0 "$?"

    # A profile that could not be added: the log says so, not that it was added.
    : > "$STUB_LOG"
    out=$(DARBAN_TEST_FAIL=profile_add mgr profile add Kian Tablet); rc_is 'a profile that could not be added is partial' 3 "$?"
    has 'the audit log says it was not added' 'certificate issued, but not added to user' "$(cat "$STUB_LOG")"
    lacks 'and never that it was' 'profile added:' "$(cat "$STUB_LOG")"
    mgr profile add Kian Watch >/dev/null
    has 'one that was added is said' 'profile added: Kian Watch' "$(cat "$STUB_LOG")"
    out=$(mgr repair-crl); rc_is 'the repair succeeds' 0 "$?"
    has 'and says what it did for the users' '1 certificate(s) had no user: each has one now.' "$out"
    [[ -n $(user_id 'Kian Tablet') ]]; rc_is 'the certificate has a user of its own' 0 "$?"

    # Revoked in the CA, and still active in the users: the write after the revocation failed.
    second=$(cn_of 'Kian Watch')
    mgr profile add Kian Laptop >/dev/null
    third=$(cn_of 'Kian Laptop')
    mgr profile revoke "$second" --yes >/dev/null
    mgr profile revoke "$third" --yes >/dev/null
    user_json "$user" "[(x.update(status='active'), x.pop('revoked')) for x in (p['$second'], p['$third'])]"
    has 'such a profile is listed as active' $'profile\t'"$second"$'\tactive' "$(users_of get --id "$user")"
    has 'Diagnostics say it' '2 revoked profile(s) still listed as active' "$(mgr status)"
    has 'the menu shows what the CA says' 'revoked' "$(menu '2\nKian\n1\n1\n\n\n0\n' | grep "$second")"
    out=$(mgr profile remove "$second" --yes); rc_is 'removing it succeeds' 0 "$?"
    lacks 'and it is no longer listed' "$second" "$(users_of get --id "$user")"
    user_json "$user" "p['$third'].update(status='active'); p['$third'].pop('revoked', None)"
    out=$(mgr repair-crl); rc_is 'the repair succeeds again' 0 "$?"
    has 'and records the revocation' '1 profile(s) are recorded as revoked now' "$out"
    has 'the profile is revoked in the users' $'profile\t'"$third"$'\trevoked' "$(users_of get --id "$user")"
    rc_is 'the first profile stays valid' V "$(state_row "$id")"
}
test_the_menu_does_not_wait_to_follow_the_ca() {
    # While something else holds the CA lock, the menu opens at once and without a word; the five-minute check does the rest.
    local out
    template_server
    mgr user create Kian >/dev/null
    out=$(DARBAN_TEST_FAIL=users_create mgr user create Parto)
    : > "$STUB_LOG"
    out=$(FLOCK_FAIL='-n 9|-w 0 9' menu '0\n')
    ok_if 'the lock was asked for' grep -qx 'flock -w 0 9' "$STUB_LOG"
    lacks 'the menu does not wait for it' 'flock -w 15 9' "$(cat "$STUB_LOG")"
    lacks 'it says nothing of it' 'Another Darban' "$out"
    [[ -z $(user_id Parto) ]]; rc_is 'the users are as they were' 0 "$?"
    mgr sweep >/dev/null 2>&1
    [[ -n $(user_id Parto) ]]; rc_is 'the next check puts them right' 0 "$?"
}
test_the_five_minute_check_follows_the_ca() {
    # A server only programs manage never opens its menu: the five-minute check puts its users right. A second check writes
    # nothing, a record that cannot be read adds no line at each check, and an unfinished restore is left alone.
    local out rc
    template_server
    mgr user create Kian >/dev/null
    out=$(DARBAN_TEST_FAIL=users_create mgr user create Parto)
    has 'it says when the user is made' 'the next five-minute check, or the menu when it opens, adds it' "$out"
    : > "$E/varlib/restore.journal"
    mgr sweep >/dev/null 2>&1
    [[ -z $(user_id Parto) ]]; rc_is 'nothing is done while a restore is unfinished' 0 "$?"
    rm -f "$E/varlib/restore.journal"
    : > "$STUB_LOG"
    mgr sweep >/dev/null 2>&1
    [[ -n $(user_id Parto) ]]; rc_is 'the check makes the user' 0 "$?"
    has 'the audit log says it' 'users follow the CA: 1 user(s) made' "$(cat "$STUB_LOG")"
    find "$E/varlib/users" -type f -exec touch -d '2001-01-01' {} +
    mgr sweep >/dev/null 2>&1
    [[ $(find "$E/varlib/users" -type f -printf '%Ts\n' | sort -u) == "$(date -d 2001-01-01 +%s)" ]]; rc_is 'a second check writes nothing' 0 "$?"
    out=$(DARBAN_TEST_FAIL=users_create mgr user create Mina)
    printf 'first_seen=not a time\n' > "$E/varlib/clients/$(cn_of Mina)"
    : > "$STUB_LOG"
    mgr sweep >/dev/null 2>&1; mgr sweep >/dev/null 2>&1
    lacks 'a damaged record adds no line' 'users follow the CA' "$(cat "$STUB_LOG")"
}
test_a_revoked_profile_the_ca_has_as_valid() {
    # After a restore of a backup from before a revocation, the users say revoked and the CA says valid. Nothing is revoked by
    # itself: Diagnostics and the restore name the profile and say how, and that way works.
    local out fp id user
    template_server
    backup_key_set
    mgr user create Kian >/dev/null
    id=$(cn_of Kian); user=$(user_id Kian)
    (cd "$E" && opened_backup "$E/backup.tar")
    fp=$(ca_fp)
    user_json "$user" "p['$id'].update(status='revoked', revoked=1)"
    has 'Diagnostics name it' '1 profile(s) were revoked or removed here, but the CA has their certificates as valid, so they may connect: Kian' "$(mgr status)"
    out=$(printf '2\n' | bash "$E/manager.sh" restore "$E/backup.tar" --ca-fingerprint "$fp" 2>&1); rc_is 'the restore succeeds' 0 "$?"
    has 'and names it too' 'so they may connect: Kian. Nothing was revoked now' "$out"
    rc_is 'nothing is revoked by itself' V "$(state_row "$id")"
    out=$(mgr profile revoke "$id" --yes); rc_is 'the command it gives revokes it' 0 "$?"
    rc_is 'in the CA' R "$(state_row "$id")"
    lacks 'and Diagnostics have nothing more to say' 'were revoked or removed here' "$(mgr status)"
}
test_a_profile_the_ca_does_not_have() {
    # After a restore of another CA some profiles are of certificates this CA does not have. They stay listed, apart, until
    # the owner removes them; one that may still connect is refused from then on.
    local out id user second third denied=$E/server/darban-denied file
    template_server
    events_here
    mgr user create Kian >/dev/null
    user=$(user_id Kian)
    id=$(cn_of Kian)
    mgr profile add Kian Tablet >/dev/null; second=$(cn_of 'Kian Tablet')
    mgr profile add Kian Watch >/dev/null; third=$(cn_of 'Kian Watch')
    user_json "$user" "p['$third']['openvpn']['ca_id'] = 'f' * 64"
    ca_forgets "$second"; ca_forgets "$third"
    file=$E/varlib/users/$user.json
    out=$(sha256sum <"$file")
    menu '0\n' >/dev/null
    [[ $(sha256sum <"$file") == "$out" ]]; rc_is 'nothing is removed by itself' 0 "$?"
    out=$(mgr status)
    has 'Diagnostics name the one of another CA' 'Profiles from another CA, which no longer connect: Kian Watch' "$out"
    has 'and the one that may still connect' 'Profiles the CA does not have, which may still connect: Kian Tablet' "$out"
    out=$(menu '2\nKian\n1\n1\n\n\n0\n')
    has 'the menu shows them apart' 'unlisted' "$(grep "$second" <<<"$out")"
    has 'and says what it means' 'the CA does not have this certificate' "$out"
    has 'the repair counts them' '1 profile(s) of 1 user(s) are from another CA, and no longer connect' "$(mgr repair-crl)"

    out=$(mgr profile remove "$third" --yes); rc_is 'the one of another CA is removed' 0 "$?"
    lacks 'from the lists' "$third" "$(users_of get --id "$user")"
    if grep -qx "$third" "$denied" 2>/dev/null; then result 0 'and needs no refusal'; else result 1 'and needs no refusal'; fi
    cp "$SERVER_CONF" "$E/conf.events"
    sed -i '/^client-connect /d; /^client-disconnect /d' "$SERVER_CONF"
    out=$(mgr profile remove "$second" --yes); rc_is 'the other is not removed while nothing would refuse it' 1 "$?"
    has 'and it says why' 'the connection events are off' "$out"
    has 'it stays listed' "$second" "$(users_of get --id "$user")"
    cat "$E/conf.events" > "$SERVER_CONF"
    rc_is 'before it is removed it connects' yes "$(connects "$second")"
    menu '2\nKian\n1\n6\nTablet\n2\n1\n\n\n0\n' >/dev/null
    lacks 'the menu removes it' "$second" "$(users_of get --id "$user")"
    rc_is 'and it is refused from then on' no "$(connects "$second")"
    mgr sweep >/dev/null 2>&1
    rc_is 'also after the five-minute check' no "$(connects "$second")"
    rc_is 'the first profile connects' yes "$(connects "$id")"
}
test_a_restore_says_which_profiles_are_of_another_ca() {
    # A user this server has and the backup does not stays after a restore. The restore says how many of their profiles no
    # longer connect, and puts the users right by the CA it brought.
    local out fp user lost
    template_server
    events_here
    backup_key_set
    menu '1\nbob\n0\n' >/dev/null
    mgr user create Kian >/dev/null
    (cd "$E" && opened_backup "$E/backup.tar")
    fp=$(ca_fp)
    user=$(printf 'ab%.0s' {1..16})
    lost=k3m9x2p7q4w8r5t6
    cp "$E/varlib/users/$(user_id Kian).json" "$E/varlib/users/$user.json"
    user_json "$user" "u['id'] = '$user'; u['name'] = 'Old'; u['profiles'][0]['id'] = '$lost'; u['profiles'][0]['openvpn']['ca_id'] = 'f' * 64"
    rm -f "$E/varlib/users/profiles.index"
    out=$(printf '2\n' | bash "$E/manager.sh" restore "$E/backup.tar" --ca-fingerprint "$fp" 2>&1); rc_is 'the restore succeeds' 0 "$?"
    has 'it says how many no longer connect' '1 profile(s) of 1 user(s) are from another CA, and no longer connect' "$out"
    has 'the user is kept' "$lost" "$(users_of get --id "$user")"
    ok_if 'the users are ready without the menu' test -s "$E/varlib/users/profiles.index" -a -s "$E/varlib/users/ca.seen"
}
deletable() {
    # deletable: a server with connection events and a management interface that answers, a user Kian with the profiles id and
    # second, both active, third, revoked, and fourth, removed, and a user Omid who stays, with the profile other.
    template_server
    events_here
    mgmt_stub
    sessions_open somebody
    mgr user create Kian --volume 1000 --days 30 >/dev/null
    mgr user create Omid >/dev/null
    user=$(user_id Kian) id=$(cn_of Kian) other=$(cn_of Omid)
    mgr profile add Kian Tablet >/dev/null; second=$(cn_of 'Kian Tablet')
    mgr profile add Kian Watch >/dev/null; third=$(cn_of 'Kian Watch')
    mgr profile add Kian Laptop >/dev/null; fourth=$(cn_of 'Kian Laptop')
    mgr profile revoke "$third" --yes >/dev/null
    mgr profile remove "$fourth" --yes >/dev/null
}
serial_in_index() { awk -F '\t' -v cn="/CN=$1" '$6 == cn {print $4}' "$PKI/index.txt"; }
test_delete_a_user() {
    # darban user delete: every certificate is revoked with one CRL, sessions, links and files go, and the record goes last.
    local out rc id user second third fourth other key file=$E/varlib/usage/ start
    backup_key_set
    deletable
    file+=$user.json
    out=$(mgr user delete "$user"); rc_is 'without --yes it is refused' 2 "$?"
    has 'and says so' 'user delete is permanent: nothing was changed. Say --yes to do it.' "$out"
    mgr user delete "$user" more --yes >/dev/null; rc_is 'and with another word' 2 "$?"
    mgr user delete "$user" --yes --days 5 >/dev/null; rc_is 'and with an option of another command' 2 "$?"
    out=$(cli_stdout user delete "$user" --yes --if-version 99 --json); rc_is 'another version is refused' 1 "$?"
    rc_is 'as a conflict' conflict "$(json_at 'd["reason"]' <<<"$out")"
    out=$(cli_stdout user delete ffffffffffffffffffffffffffffffff --yes --json); rc_is 'a user who is not there is refused' 1 "$?"
    rc_is 'as not found' not_found "$(json_at 'd["reason"]' <<<"$out")"
    rc_is 'and nothing was revoked' VV "$(state_row "$id")$(state_row "$second")"

    mgr profile share "$id" >/dev/null
    ok_if 'a file of a profile is kept on the server' test -s "$E/clients/$id.ovpn"
    key=$(plant_link "$second")
    plant_link "$other" >/dev/null
    start=$(date -u +%s)
    printf 'open %s %s 0 300\nopen %s %s 0 40\n' "$id" "$start" "$second" "$start" | users_of count >/dev/null
    sessions_open "$id" "$other"
    : > "$STUB_LOG"
    out=$(mgr user delete Kian --yes); rc=$?
    rc_is 'the user is deleted, by name' 0 "$rc"
    has 'and it says so' "User $user: deleted." "$out"
    rc_is 'every certificate is revoked in the CA' RRRR "$(state_row "$id")$(state_row "$second")$(state_row "$third")$(state_row "$fourth")"
    crl_lists "$CRL" "$(serial_in_index "$id")" && crl_lists "$CRL" "$(serial_in_index "$second")"; rc_is 'and the CRL OpenVPN reads lists them' 0 "$?"
    rc_is 'one CRL was published for all of them' 1 "$(grep -c 'New CRL published to OpenVPN and verified' <<<"$out")"
    grep -q "session disconnected: $id" "$STUB_LOG"; rc_is 'the open session ends' 0 "$?"
    if grep -q "session disconnected: \($second\|$other\)" "$STUB_LOG"; then result 0 'and no other'; else result 1 'and no other'; fi
    ok_if 'the link is gone' test ! -e "$E/links/$key.meta"
    ok_if 'and the kept file' test ! -e "$E/clients/$id.ovpn" -a ! -e "$E/clients/$id.share"
    rc_is 'the link of another user stays' 1 "$(find "$E/links" -name '*.meta' | wc -l)"
    grep -qF "user deleted: $user (Kian), 4 profile(s), used in this period: 340 bytes" "$STUB_LOG"; rc_is 'the audit log has who it was and what they used' 0 "$?"
    has 'the user is not there' 'REFUSED: not_found' "$(users_of get --id "$user")"
    [[ -z $(user_id Kian) ]]; rc_is 'nor in the list' 0 "$?"
    if grep -q "$user" "$E/varlib/users/profiles.index"; then result 0 'nor in the index of the profiles'; else result 1 'nor in the index of the profiles'; fi
    lacks 'the usage that stays names no profile' "$id" "$(cat "$file")"
    opened_backup "$E/after.tar" && tar -tf "$E/after.tar" >"$E/after.list"
    if grep -q "$user" "$E/after.list"; then result 0 'the newest backup is without the user'; else result 1 'the newest backup is without the user'; fi

    # What comes later brings nobody back, and is owed to nobody.
    event disconnect "$id" >/dev/null 2>&1
    mgr events >/dev/null 2>&1
    mgr sweep >/dev/null 2>&1; menu '0\n' >/dev/null
    [[ -z $(user_id Kian) && -z $(find "$E/events/new" "$E/events/work" -type f) ]]; rc_is 'after an event, the check and the menu nothing is back, and nothing waits' 0 "$?"
    ok_if 'what they moved today is still counted' test -s "$file"
    python3 - "$file" <<'PY'
import json, sys
r = json.load(open(sys.argv[1]))
r["hour"] -= 25
json.dump(r, open(sys.argv[1], "w"))
PY
    mgr sweep >/dev/null 2>&1
    ok_if 'a day later the check removes it' test ! -e "$file"
    rc_is 'the other user connects' yes "$(connects "$other")"
    out=$(mgr user delete "$user" --yes); rc_is 'the same command again finds no user' 1 "$?"
    has 'the names of the certificates stay in the CA' "$id" "$(cat "$PKI/index.txt")"

    # A user with no profile that works, and one with no session to ask about.
    out=$(cli_stdout user delete Omid --yes --json); rc_is 'the other user is deleted too' 0 "$?"
    has 'with the records of a revocation' '"kind":"revoked"' "$(tr -d ' \n' <<<"$out")"
    # alice is the client every test begins with.
    rc_is 'and only the client from before is left' alice "$(users_of list --per-page 500 | awk -F '\t' '$1 == "user" {print $5}')"
}
test_a_deletion_that_stops_is_finished_by_the_same_command() {
    # Whatever stops it after the first revocation, it is partial and never failed, the user stays listed, and the same command
    # finishes it.
    local out rc id user second third fourth other
    deletable
    parts() { json_at '" ".join(r["fields"]["what"] for r in d["records"] if r["kind"] == "partial")' <<<"$out"; }

    # The time is up after the first certificate: the CRL has the first, and the second still connects.
    out=$(DARBAN_TEST_FAIL=revoke_time cli_stdout user delete "$user" --yes --json); rc=$?
    rc_is 'a deletion that takes too long is partial' 3 "$rc"
    rc_is 'and says what is left' 'profile user' "$(parts)"
    rc_is 'one is revoked and one is not' RV "$(state_row "$id")$(state_row "$second")"
    crl_lists "$CRL" "$(serial_in_index "$id")"; rc_is 'the one that is revoked is blocked' 0 "$?"
    has 'the user is still listed' "$second" "$(users_of get --id "$user")"

    # The second is revoked in the CA, and no CRL lists it.
    out=$(FAIL_GENCRL=1 cli_stdout user delete "$user" --yes --json); rc=$?
    rc_is 'a CRL that was not published makes it partial' 3 "$rc"
    rc_is 'and says so' 'crl user' "$(parts)"
    rc_is 'the certificate is revoked in the CA' R "$(state_row "$second")"
    has 'the user is still listed' "$second" "$(users_of get --id "$user")"
    # Again without a CRL: nothing is left to revoke, and it is no success all the same.
    out=$(FAIL_GENCRL=1 cli_stdout user delete "$user" --yes --json); rc_is 'and again' 3 "$?"
    rc_is 'with the same said' 'crl user' "$(parts)"

    # The record cannot be removed.
    out=$(DARBAN_TEST_FAIL=user_delete cli_stdout user delete "$user" --yes --json); rc_is 'a record that stays makes it partial' 3 "$?"
    rc_is 'and only that is left' user "$(parts)"
    crl_lists "$CRL" "$(serial_in_index "$second")"; rc_is 'the CRL has the second now' 0 "$?"
    out=$(cli_stdout user delete "$user" --yes --json); rc_is 'the same command finishes it' 0 "$?"
    rc_is 'and says that it is done' "$user deleted" "$(json_at '" ".join(r["fields"]["id"] + " " + r["fields"]["event"] for r in d["records"] if r["kind"] == "user")' <<<"$out")"
    [[ -z $(user_id Kian) ]]; rc_is 'the user is gone' 0 "$?"

    # A session OpenVPN does not end: the user is deleted, and it is said.
    { printf 'TITLE\tOpenVPN\nCLIENT_LIST\t%s\t198.51.100.7:1\t10.8.0.2\t\t1\t1\tnow\t%s\tUNDEF\t0\t0\tAES-256-GCM\n' "$other" "$(date -u +%s)"
      printf 'END\nERROR: not now\n'; } > "$E/mgmt-reply"
    out=$(cli_stdout user delete Omid --yes --json); rc_is 'a user whose session stays open is deleted' 0 "$?"
    has 'and the session is said' '"kind":"open_session"' "$(tr -d ' \n' <<<"$out")"
}
test_what_stands_in_the_way_of_a_deletion() {
    # A certificate the CA lost cannot be revoked and may still connect: the deletion is refused before anything is changed. One of
    # another CA that server.conf does not trust cannot connect, and is no reason. A record that cannot be read is one.
    local out rc id user second third fourth other before
    deletable
    before=$(cat "$PKI/index.txt")
    ca_forgets "$second"
    out=$(cli_stdout user delete "$user" --yes --json); rc_is 'a lost certificate refuses it' 1 "$?"
    rc_is 'as unavailable' unavailable "$(json_at 'd["reason"]' <<<"$out")"
    rc_is 'and says which and why' "lost:$second" "$(json_at '[r["fields"]["word"] for r in d["records"] if r["kind"] == "why"][0]' <<<"$out")"
    out=$(mgr user delete "$user" --yes)
    has 'a person reads its name' "The profile Tablet ($second) stands in the way: the CA does not have its certificate" "$out"
    has 'and what can be done' 'The user can be suspended, and the profile removed.' "$out"
    rc_is 'nothing was revoked' V "$(state_row "$id")"
    # Also when the profile is a removed one, which no list shows.
    printf '%s\n' "$before" > "$PKI/index.txt"
    ca_forgets "$fourth"
    mgr user delete "$user" --yes >/dev/null; rc_is 'one of a removed profile refuses it too' 1 "$?"
    rc_is 'and nothing was revoked' V "$(state_row "$id")"

    printf '%s\n' "$before" > "$PKI/index.txt"
    ca_forgets "$second"
    user_json "$user" "p['$second']['openvpn'] = {'ca_id': 'f' * 64}"
    mgr user suspend "$user" >/dev/null; rc_is 'the user can still be suspended' 0 "$?"
    mgr user delete "$user" --yes >/dev/null; rc_is 'one of a CA the server does not trust is no reason' 0 "$?"
    [[ -z $(user_id Kian) ]]; rc_is 'and the user is gone' 0 "$?"

    user=$(user_id Omid)
    printf '{' > "$E/varlib/users/$user.json"
    out=$(mgr user delete "$user" --yes); rc_is 'a user whose record cannot be read is not deleted' 1 "$?"
    has 'and it says why' 'cannot be read' "$out"
    rc_is 'the certificate is not touched' V "$(state_row "$other")"
    [[ $(cat "$E/varlib/users/$user.json") == '{' ]]; rc_is 'nor the record' 0 "$?"
}
test_the_menu_deletes_a_user() {
    # Menu 2, the user, 10: one question, whose default is No, and then the list of users again.
    local out id user second third fourth other
    deletable
    out=$(menu '2\nKian\n1\n10\n\n\n\n\n0\n')
    has 'the menu offers it' 'Delete the user (permanent)' "$out"
    has 'it says that it is for good' 'Deleting Kian is PERMANENT and cannot be undone:' "$out"
    has 'and how many profiles go' 'every profile of the user (3) is revoked, and never connects again' "$out"
    has 'Enter keeps the user' 'Cancelled; nothing changed.' "$out"
    rc_is 'and revokes nothing' VV "$(state_row "$id")$(state_row "$second")"
    out=$(menu '2\nKian\n1\n10\n2\n\n0\n')
    has 'the user is deleted' 'Kian is deleted.' "$out"
    rc_is 'and their certificates are revoked' RR "$(state_row "$id")$(state_row "$second")"
    has 'the list of users is shown again' 'Omid' "${out##*Kian is deleted.}"
    [[ -z $(user_id Kian) && -n $(user_id Omid) ]]; rc_is 'only that user is gone' 0 "$?"
}
test_a_damaged_user_stays_refused() {
    # The file of one suspended user is damaged: who they are is not known, so what was refused stays refused, Diagnostics
    # name the file, and the other users are not held up.
    local bad good bad_id good_id denied=$E/server/darban-denied
    template_server
    events_here
    mgr user create Bad >/dev/null; bad=$(user_id Bad); bad_id=$(cn_of Bad)
    mgr user create Good >/dev/null; good=$(user_id Good); good_id=$(cn_of Good)
    mgr user suspend "$bad" >/dev/null
    mgr user suspend "$good" >/dev/null
    printf '{' > "$E/varlib/users/$bad.json"
    mgr sweep >/dev/null 2>&1
    rc_is 'the profile of the damaged file is still refused' no "$(connects "$bad_id")"
    rc_is 'and so is the other' no "$(connects "$good_id")"
    has 'Diagnostics name the file' "The file of a user cannot be read: $E/varlib/users/$bad.json" "$(mgr status)"
    mgr user resume "$good" >/dev/null; rc_is 'the other user is resumed' 0 "$?"
    rc_is 'and connects' yes "$(connects "$good_id")"
    rc_is 'the first is still refused' no "$(connects "$bad_id")"
    touch -d '2001-01-01' "$denied"
    mgr sweep >/dev/null 2>&1
    [[ $(stat -c %Y "$denied") == "$(date -d 2001-01-01 +%s)" ]]; rc_is 'the check does not write the same list again' 0 "$?"
    [[ $(cat "$E/varlib/users/$bad.json") == '{' ]]; rc_is 'and the damaged file is left as it was' 0 "$?"
}
test_a_session_left_open_by_a_suspension_ends_later() {
    # OpenVPN did not answer when the user was suspended: the five-minute check ends the session. It says so once, says
    # nothing while it cannot, and leaves the session of a user who was resumed.
    local out id user
    time_here Kian
    mgmt_stub
    { printf 'TITLE\tOpenVPN\nCLIENT_LIST\t%s\t198.51.100.7:1\t10.8.0.2\t\t1\t1\tnow\t%s\tUNDEF\t0\t0\tAES-256-GCM\n' "$id" "$(date -u +%s)"
      printf 'END\nERROR: not now\n'; } > "$E/mgmt-reply"
    out=$(cli_stdout user suspend "$user" --json); rc_is 'the user is suspended' 0 "$?"
    has 'and the session may still be open' '"kind":"open_session"' "$(tr -d ' \n' <<<"$out")"
    mgr sweep >/dev/null 2>&1
    mgr sweep >/dev/null 2>&1
    if grep -q "session disconnected" "$STUB_LOG"; then result 0 'nothing is said of a session that did not end'; else result 1 'nothing is said of a session that did not end'; fi
    sessions_open "$id" somebody
    has 'Diagnostics name who is connected' 'Connected although their connection is refused: Kian' "$(mgr status)"
    mgr sweep >/dev/null 2>&1
    [[ $(grep -c "session disconnected: $id" "$STUB_LOG") == 1 ]]; rc_is 'the next check ends it, and says it once' 0 "$?"
    if grep -q "session disconnected: somebody" "$STUB_LOG"; then result 0 'nobody else is disconnected'; else result 1 'nobody else is disconnected'; fi
    sessions_open somebody
    mgr sweep >/dev/null 2>&1
    [[ $(grep -c "session disconnected" "$STUB_LOG") == 1 ]]; rc_is 'and says nothing more once it has ended' 0 "$?"
    mgr user resume "$user" >/dev/null
    sessions_open "$id"
    mgr sweep >/dev/null 2>&1
    [[ $(grep -c "session disconnected" "$STUB_LOG") == 1 ]]; rc_is 'a user who was resumed keeps the session' 0 "$?"
}
test_a_certificate_signed_whose_issue_failed_is_partial() {
    # G23: signing is not the last step of an issue. A certificate the CA signed whose issue then failed is partial,
    # never failed: it is valid, its record stays, and no user is made for it.
    local out rc id
    template_server
    out=$(FAIL_AFTER_SIGN=1 bash "$E/manager.sh" user create Signed --json 2>/dev/null </dev/null); rc=$?
    rc_is 'a certificate signed whose issue failed is partial, exit 3' 3 "$rc"
    [[ $(json_at 'd["status"]' <<<"$out") == partial ]]; rc_is 'the JSON says partial' 0 "$?"
    has 'and says the certificate is signed and its user not made' 'the certificate is signed, and its user was not made' "$out"
    id=$(cn_of Signed)
    [[ $id != Signed ]]; rc_is 'its record stays' 0 "$?"
    rc_is 'its certificate is valid' V "$(state_row "$id")"
    [[ -z $(user_id Signed) ]]; rc_is 'and no user was made for it' 0 "$?"
    # An issue that failed before the CA signed is failed, and leaves no record.
    out=$(FAIL_BEFORE_SIGN=1 bash "$E/manager.sh" user create Unsigned --json 2>/dev/null </dev/null); rc=$?
    rc_is 'an issue that signed nothing is failed, exit 1' 1 "$rc"
    [[ $(cn_of Unsigned) == Unsigned ]]; rc_is 'and leaves no record' 0 "$?"
}
test_commands_without_the_menu() {
    # G7: darban user and darban profile do what menu 2 does, as the same actions, with no question. The exit status is
    # 0 when it is done, 1 when it failed, 2 for a mistake in the command, 3 when it is done in part (N30-13). A name
    # that two users have is never taken for one of them, and a name with a line break never reaches a file.
    local out rc id user lena omid tablet tab2 tab3 tab4 plan count files
    template_server
    out=$(mgr user create Kian); rc=$?
    rc_is 'user create makes a user' 0 "$rc"
    has 'and says what it made' 'created' "$out"
    id=$(cn_of Kian)
    rc_is 'its certificate is valid' V "$(state_row "$id")"
    ok_if 'its profile is kept on the server' test -s "$E/clients/$id.ovpn"
    user=$(user_id Kian)
    [[ $user =~ ^[0-9a-f]{32}$ ]]; rc_is 'it is a user with that profile' 0 "$?"
    has 'whose profile is its certificate' $'profile\t'"$id"$'\tactive' "$(users_of get --id "$user")"
    out=$(cli_stdout user create Sara --json); rc=$?
    rc_is 'with --json the exit status is the same' 0 "$rc"
    [[ $(json_at 'd["version"]' <<<"$out") == 1 && $(json_at 'd["status"]' <<<"$out") == ok && $(json_at 'd["command"]' <<<"$out") == 'user create' ]]; rc_is 'the result is one JSON document' 0 "$?"
    has 'with the records of what was made' '"kind":"client"' "$out"
    mgr user create Lena --volume 1000 --days 30 --reset 30d --start created >/dev/null; rc_is 'a user made with limits of its own' 0 "$?"
    lena=$(user_id Lena)
    has 'has them' $'\t1000\t30d\t30\tat\t' "$(users_of get --id "$lena")"
    plan=$(users_of plan-create --name Monthly --kind base --bytes 500 --days 30 | awk -F '\t' '{print $2}')
    mgr user create Omid --plan "$plan" >/dev/null; rc_is 'a user made from a plan' 0 "$?"
    omid=$(user_id Omid)
    has 'has its values' $'\t'"$plan"$'\t500\tnever\t30\tfirst\t' "$(users_of get --id "$omid")"

    # Refused before anything is issued.
    count=$(wc -l <"$PKI/index.txt")
    out=$(mgr user create Bad --plan ffffffffffffffffffffffffffffffff); rc_is 'a plan that is not there is refused' 1 "$?"
    out=$(mgr user create Bad --days 99999); rc_is 'so is a limit the store refuses' 1 "$?"
    out=$(mgr user create Kian); rc_is 'a name with a valid certificate is refused' 1 "$?"
    has 'and said' 'it still has a valid certificate' "$out"
    [[ $(wc -l <"$PKI/index.txt") == "$count" ]]; rc_is 'no certificate was issued for any of them' 0 "$?"

    # A name with a line break or a carriage return never reaches a file (G4/G20).
    files=$(find "$E/clients" -type f | wc -l)
    out=$(mgr user create $'x\nup /bin/sh'); rc_not0 'a name with a line break is refused' "$?"
    out=$(mgr user create $'x\r\nscript-security 2'); rc_not0 'so is one with a carriage return' "$?"
    out=$(mgr profile add Kian $'x\nup /bin/sh'); rc_not0 'a profile name with a line break is refused' "$?"
    out=$(mgr profile add Kian $'x\r\nscript-security 2'); rc_not0 'and one with a carriage return' "$?"
    out=$(mgr user rename Kian $'x\r\nscript-security 2'); rc_not0 'a user is not renamed to one' "$?"
    [[ $(find "$E/clients" -type f | wc -l) == "$files" && $(wc -l <"$PKI/index.txt") == "$count" ]]; rc_is 'no file is made, no certificate issued' 0 "$?"
    has 'and the user keeps its name' $'\tKian\n' "$(users_of get --id "$user")"$'\n'

    # By name, only when exactly one user has it.
    mgr user create Twin1 >/dev/null; mgr user create Twin2 >/dev/null
    users_of rename --id "$(user_id Twin2)" --name Twin1 >/dev/null
    out=$(mgr user rename Twin1 Other); rc_is 'a name two users have is refused' 1 "$?"
    has 'and said' 'More than one user is called' "$out"
    [[ $(user_id Twin1 | wc -l) == 2 ]]; rc_is 'both keep it' 0 "$?"
    out=$(mgr user rename Nobody Other); rc_is 'a name no user has is refused' 1 "$?"
    out=$(mgr user rename Kian Kian2); rc_is 'a name finds its user' 0 "$?"
    mgr user rename "$user" Kian >/dev/null; rc_is 'an ID finds it too' 0 "$?"

    # Days and volume are added to what the store holds under its lock.
    out=$(mgr user add-days Lena 5); rc_is 'days are added' 0 "$?"
    has 'and the sum is said' 'duration is now 35' "$out"
    mgr user add-volume Lena 500 >/dev/null
    has 'volume too' $'\t1500\t30d\t35\tat\t' "$(users_of get --id "$lena")"
    out=$(cli_stdout user add-days Lena 1 --json)
    [[ $(json_at 'd["records"][0]["fields"]["value"]' <<<"$out") == 36 ]]; rc_is 'the JSON has the new number of days' 0 "$?"
    out=$(mgr user add-days Kian 5); rc_is 'a user with no time limit has none to add to' 1 "$?"
    has 'and says so' 'no time limit' "$out"
    out=$(mgr user add-volume Lena 1152921504606846976); rc_is 'a sum above the largest volume is refused' 1 "$?"
    has 'nothing changed' $'\t1500\t30d\t36\tat\t' "$(users_of get --id "$lena")"

    # #134: with a reference a command acts once.
    for _ in 1 2; do
        out=$(mgr user add-days Lena 1 --reference r-1); rc_is 'days with a reference' 0 "$?"
        has 'are added once' 'duration is now 37' "$out"
    done
    [[ $(grep -c "days of user $lena changed: add-days 1\$" "$STUB_LOG") == 2 ]]; rc_is 'and the audit log says a change only when there is one' 0 "$?"
    out=$(cli_stdout user add-days Lena 2 --reference r-1 --json); rc_is 'other days with it are refused' 1 "$?"
    [[ $(json_at 'd["reason"]' <<<"$out") == reference_used ]]; rc_is 'by a reason of its own' 0 "$?"
    out=$(mgr user create Refd --days 5 --reference r-2); rc_is 'a user is made with a reference' 0 "$?"
    before=$(wc -l < "$PKI/index.txt")
    out=$(mgr user create Refd --days 5 --reference r-2); rc_is 'the same command again succeeds' 0 "$?"
    has 'and says so' 'done before with the same reference' "$out"
    out=$(mgr user create Refd --days 6 --reference r-2); rc_is 'another one is refused' 1 "$?"
    has 'for the reference' 'this reference was used before' "$out"
    [[ $(wc -l < "$PKI/index.txt") == "$before" && $(user_id Refd | wc -l) == 1 ]]; rc_is 'one user and one certificate' 0 "$?"

    # Profiles.
    out=$(mgr profile add Kian tablet); rc_is 'a profile is added' 0 "$?"
    tablet=$(cn_of 'Kian tablet')
    rc_is 'with a certificate of its own' V "$(state_row "$tablet")"
    has 'the user holds both' $'profile\t'"$tablet"$'\tactive' "$(users_of get --id "$user")"
    count=$(wc -l <"$PKI/index.txt")
    out=$(mgr profile add Kian TABLET); rc_is 'a name another profile of the user has is refused' 1 "$?"
    out=$(mgr profile add Nobody); rc_is 'a user that is not there is refused' 1 "$?"
    [[ $(wc -l <"$PKI/index.txt") == "$count" ]]; rc_is 'before any certificate is issued' 0 "$?"
    out=$(mgr profile rename tablet phone --user Kian); rc_is 'a profile is renamed, by its name in its user' 0 "$?"
    has 'it is called so' $'\tphone\n' "$(users_of get --id "$user")"$'\n'
    out=$(mgr profile rename phone tablet); rc_is 'a profile name needs the user' 1 "$?"
    out=$(mgr profile rename "$tablet" tablet); rc_is 'an ID does not' 0 "$?"
    out=$(mgr profile share "$tablet" --user Kian); rc_is 'a profile is shared' 0 "$?"
    # H4: a suspended user gets no profile by any route, and the five-minute check ends what they were given.
    python3 - "$E/varlib/users/$user.json" <<'PY'
import json, sys
p = sys.argv[1]
u = json.load(open(p))
u["status"] = "suspended"
json.dump(u, open(p, "w"))
PY
    out=$(mgr profile share "$tablet" --user Kian); rc_is 'a suspended user gets no profile' 1 "$?"
    has 'it says why' 'is not handed out: its user is suspended' "$out"
    mgr sweep >/dev/null
    ok_if 'the file kept for them is gone' test ! -e "$E/clients/$tablet.ovpn"
    python3 - "$E/varlib/users/$user.json" <<'PY'
import json, sys
p = sys.argv[1]
u = json.load(open(p))
u["status"] = "active"
json.dump(u, open(p, "w"))
PY
    out=$(mgr profile share "$tablet" --user Kian); rc_is 'active again, it is shared' 0 "$?"
    has 'it is kept on the server' "$E/clients/$tablet.ovpn" "$out"
    has 'with the commands that fetch it' 'scp -P 2222' "$out"
    out=$(mgr profile share "$tablet" --protocol tcp); rc_is 'a protocol the server does not listen on is refused' 1 "$?"

    # Permanent things need --yes.
    out=$(mgr profile revoke "$tablet"); rc_is 'revoking without --yes is a usage error' 2 "$?"
    has 'it says why' 'Say --yes' "$out"
    out=$(mgr profile remove "$tablet" --user Kian); rc_is 'so is removing' 2 "$?"
    rc_is 'nothing was revoked' V "$(state_row "$tablet")"
    out=$(mgr profile revoke "$tablet" --yes); rc_is 'a profile is revoked' 0 "$?"
    has 'and it says so' 'Revoked' "$out"
    rc_is 'its certificate with it' R "$(state_row "$tablet")"
    out=$(cli_stdout profile revoke "$tablet" --yes --json); rc=$?
    rc_is 'revoking it again fails' 1 "$rc"
    [[ $(json_at 'd["status"]' <<<"$out") == failed && $(json_at 'd["exit"]' <<<"$out") == 1 ]]; rc_is 'and the JSON says failed, with exit 1' 0 "$?"
    out=$(mgr profile remove "$tablet" --yes --user Kian); rc_is 'a revoked profile is removed' 0 "$?"
    lacks 'and no longer listed' "$tablet" "$(users_of get --id "$user")"

    # A half-done result is never exit 0 (N30-13).
    out=$(DARBAN_TEST_FAIL=users_create bash "$E/manager.sh" user create Parto --json 2>/dev/null </dev/null); rc=$?
    rc_is 'a user that could not be made is a partial result, exit 3' 3 "$rc"
    [[ $(json_at 'd["status"]' <<<"$out") == partial && $(json_at 'd["exit"]' <<<"$out") == 3 ]]; rc_is 'the JSON says partial' 0 "$?"
    has 'with a record of kind partial' '"kind":"partial"' "$out"
    rc_is 'its certificate is issued' V "$(state_row "$(cn_of Parto)")"
    mgr profile add Kian second >/dev/null
    tab2=$(cn_of 'Kian second')
    out=$(DARBAN_TEST_FAIL=users_change mgr profile remove "$tab2" --yes --user Kian); rc_is 'a profile revoked but not removed is partial too' 3 "$?"
    rc_is 'it is revoked' R "$(state_row "$tab2")"
    out=$(mgr profile remove "$tab2" --yes --user Kian); rc_is 'the same command finishes it' 0 "$?"
    lacks 'and it is no longer listed' "$tab2" "$(users_of get --id "$user")"
    out=$(mgr profile remove "$id" --yes); rc_is 'an active profile is revoked and removed, found by its ID alone' 0 "$?"
    rc_is 'its certificate is revoked' R "$(state_row "$id")"

    # B4-05: the CA revoked it and the CRL was not published. That is partial, never "not revoked".
    mgr profile add Kian third >/dev/null
    tab3=$(cn_of 'Kian third')
    out=$(FAIL_GENCRL=1 bash "$E/manager.sh" profile revoke "$tab3" --yes --json 2>/dev/null </dev/null); rc=$?
    rc_is 'a revoke without its CRL is partial, exit 3' 3 "$rc"
    [[ $(json_at 'd["status"]' <<<"$out") == partial ]]; rc_is 'the JSON says partial, never failed' 0 "$?"
    [[ $(json_at '[r["fields"]["what"] for r in d["records"] if r["kind"] == "partial"][0]' <<<"$out") == crl ]]; rc_is 'with the record partial crl' 0 "$?"
    rc_is 'the CA did revoke it' R "$(state_row "$tab3")"
    out=$(mgr repair-crl); rc_is 'the repair finishes it' 0 "$?"

    # B5-03: what cannot be undone is decided under the CA lock, not by what the command read before it waited. The
    # stand-in flock runs the hook when the command takes the lock: another session gets there first.
    mgr profile add Kian fourth >/dev/null
    tab4=$(cn_of 'Kian fourth')
    cat > "$E/race-revoked.sh" <<'SH'
awk -F '\t' -v OFS='\t' -v cn="/CN=$RACE_CN" '$6 == cn && $1 == "V" {$1 = "R"; $3 = "260101000000Z"} {print}' "$E/pki/index.txt" >"$E/index.new"
cat "$E/index.new" >"$E/pki/index.txt"
SH
    cat > "$E/race-suspended.sh" <<'SH'
python3 - "$E/varlib/users/$RACE_USER.json" <<'PY'
import json, sys
p = sys.argv[1]
u = json.load(open(p))
u["status"] = "suspended"
json.dump(u, open(p, "w"))
PY
SH
    cp "$PKI/index.txt" "$E/index.race"
    cp "$CRL" "$E/crl.race"
    out=$(RACE_CN=$tab4 FLOCK_HOOK="bash $E/race-revoked.sh" cli_stdout profile revoke "$tab4" --yes --json); rc=$?
    rc_is 'a profile revoked by another session meanwhile is not revoked again' 1 "$rc"
    [[ $(json_at 'd["status"]' <<<"$out") == failed ]]; rc_is 'the JSON says failed' 0 "$?"
    lacks 'with no record of a revocation' '"kind":"revoked"' "$out"
    ok_if 'and no new CRL is published' cmp -s "$CRL" "$E/crl.race"
    cp "$E/index.race" "$PKI/index.txt"
    cp "$E/varlib/users/$user.json" "$E/user.race"
    count=$(wc -l <"$PKI/index.txt")
    out=$(RACE_USER=$user FLOCK_HOOK="bash $E/race-suspended.sh" cli_stdout profile add "$user" --json); rc=$?
    rc_is 'a user suspended meanwhile gets no new profile' 1 "$rc"
    [[ $(json_at 'd["reason"]' <<<"$out") == invalid ]]; rc_is 'the JSON says why' 0 "$?"
    [[ $(wc -l <"$PKI/index.txt") == "$count" ]]; rc_is 'and no certificate is issued' 0 "$?"
    cp "$E/user.race" "$E/varlib/users/$user.json"

    # B5-12: this server has no management interface, so the session of a revoked client may stay open. The command says
    # so in a record and is done all the same; the machine interface makes it partial (internal/api).
    out=$(cli_stdout profile revoke "$tab4" --yes --json); rc=$?
    rc_is 'a revoke whose session may stay open is done' 0 "$rc"
    [[ $(json_at 'd["status"]' <<<"$out") == ok ]]; rc_is 'the JSON says ok' 0 "$?"
    has 'with the record open_session' '"kind":"open_session"' "$out"

    # B5-02: a server that cannot be managed is said in the document too, so that nobody takes it for a command that
    # stopped half way.
    mv "$E/server/tls-crypt.key" "$E/tls.keep"
    out=$(cli_stdout profile add Kian --json); rc=$?
    rc_is 'on a server with a problem nothing runs' 1 "$rc"
    [[ $(json_at 'd["status"] + " " + d["reason"]' <<<"$out") == 'failed unavailable' ]]; rc_is 'and the JSON says so' 0 "$?"
    mv "$E/tls.keep" "$E/server/tls-crypt.key"

    # The JSON of the lists.
    out=$(cli_stdout list --json); rc=$?
    rc_is 'list --json succeeds' 0 "$rc"
    [[ $(json_at 'd["version"]' <<<"$out") == 1 && $(json_at 'd["kind"]' <<<"$out") == list ]]; rc_is 'it is the list, version 1' 0 "$?"
    [[ $(json_at '[c["name"] for c in d["clients"] if c["id"] == "'"$(cn_of Lena)"'"][0]' <<<"$out") == Lena ]]; rc_is 'with the name of each client' 0 "$?"
    [[ $(json_at 'd["hidden"] >= 3' <<<"$out") == True ]]; rc_is 'revoked ones are counted, not listed' 0 "$?"
    out=$(cli_stdout list --all --json)
    [[ $(json_at '[c["state"] for c in d["clients"] if c["id"] == "'"$id"'"][0]' <<<"$out") == revoked ]]; rc_is 'with --all they are listed' 0 "$?"
    out=$(cli_stdout status --json)
    [[ $(json_at 'd["kind"]' <<<"$out") == status && $(json_at 'len(d["checks"]) == sum(d["counts"].values())' <<<"$out") == True ]]; rc_is 'status --json has each check once' 0 "$?"
    [[ $(json_at 'd["vpn_network"]["cidr"] + " " + str(d["vpn_network"]["pool_size"])' <<<"$out") == '10.8.0.0/24 253' ]]; rc_is 'and the VPN network, with its addresses' 0 "$?"
    [[ $(json_at 'd["vpn_network"]["free"] is None or d["vpn_network"]["free"] == 253 - d["vpn_network"]["connected"]' <<<"$out") == True ]]; rc_is 'and the free ones are what the connected leave' 0 "$?"
    [[ $(json_at '" ".join(e["engine"] for e in d["engines"]) + " " + str(d["link_service"] in ("idle", "running", "failing"))' <<<"$out") == 'openvpn True' ]]; rc_is 'and each engine, and the link service' 0 "$?"
    # One path to the management interface: Diagnostics warns when it is a TCP port instead of a unix socket.
    cp "$SERVER_CONF" "$E/server.conf.keep"
    sed -i '/^management /d' "$SERVER_CONF"
    printf 'management 127.0.0.1 7505\n' >> "$SERVER_CONF"
    has 'a TCP management interface is warned about' 'Management interface: a TCP port on localhost' "$(mgr status)"
    cp "$E/server.conf.keep" "$SERVER_CONF"
    lacks 'a unix socket is not' 'Management interface: a TCP port' "$(mgr status)"
    out=$(mgr expiring); rc_is 'expiring succeeds' 0 "$?"
    has 'and says when nothing is near' 'Nothing expires within 30 days.' "$out"
    out=$(mgr expiring --days 36500)
    has 'the certificates are listed' 'Certificates' "$out"
    has 'and the time limit of a user that has started' 'Users with a time limit' "$out"
    has 'by its name' 'Lena' "$out"
    out=$(cli_stdout expiring --days 36500 --json)
    [[ $(json_at 'd["days"]' <<<"$out") == 36500 && $(json_at 'len(d["users"]) >= 1' <<<"$out") == True ]]; rc_is 'the same as JSON' 0 "$?"

    # A mistake in the command is exit 2, before anything is read.
    for args in user 'user create' 'user rename Kian' 'user add-days Kian abc' 'user add-days Kian 0' 'user create A --digest x' 'user rename Kian A --reference r' 'user create A --bogus' 'user create A B' \
        'profile add' 'profile revoke x' 'profile share x --protocol ftp' 'profile rename a' 'expiring --days x' 'expiring now' 'backup' 'backup set-key' 'backup set-key age1x' 'backup set-key AGE-SECRET-KEY-1X' "backup set-key $AGE_KEY --caller sales" \
        "user create A --caller telegram:$(printf '%032d' 0)" 'user create A --caller program:shop' "user addon A B --caller service:shop" "backup set-key $AGE_KEY --caller program:$(printf '%032d' 0)" "user create A --owner $(printf '%032d' 0)" \
        "backup set-key $AGE_KEY --user x" 'crl' 'crl fix now' 'crl fix --yes --days 1' 'update list now' 'update list --days 1' 'update lists' '--json user create A'; do
        out=$(mgr $args); rc_is "usage: $args" 2 "$?"
    done
    has 'it shows how the commands are used' 'Usage: darban user create' "$(mgr user)"
    out=$(mgr user --help); rc_is 'help is not an error' 0 "$?"
}

downloaded() {
    # downloaded <document>: the profile in the JSON of profile download.
    python3 -c 'import base64, json, sys
r = [r for r in json.load(sys.stdin)["records"] if r["kind"] == "profile_file"][0]
sys.stdout.write(base64.b64decode(r["fields"]["content"]).decode())' <<<"$1"
}
kept_files() {
    # Every file kept for the profiles and the links, hidden ones too, with its content's sum.
    find "$E/clients" "$E/links" -type f -exec sha256sum {} + 2>/dev/null | sort -k2
}
test_a_profile_downloaded_for_the_interface() {
    # profile download returns the whole profile in its JSON, for UDP, TCP or both, and leaves nothing behind: no
    # share, no file, not in the audit; not after a failure or a signal either. A suspended user gets none (H4).
    local out rc id user profile key before how
    template_server
    mkdir -p "$E/tmp"
    export TMPDIR=$E/tmp
    mgr user create Kian >/dev/null; rc_is 'a user is made' 0 "$?"
    id=$(cn_of Kian)
    user=$(user_id Kian)
    before=$(kept_files)

    out=$(mgr profile download "$id"); rc_is 'without --json it is a usage error' 2 "$?"
    has 'it says why' 'needs --json' "$out"
    lacks 'and prints no key' 'PRIVATE KEY' "$out"

    out=$(cli_stdout profile download "$id" --json); rc=$?
    rc_is 'on a UDP server it is downloaded' 0 "$rc"
    [[ $(json_at 'd["status"]' <<<"$out") == ok ]]; rc_is 'the JSON says ok' 0 "$?"
    profile=$(downloaded "$out")
    has 'the whole profile, with its key' '</key>' "$profile"
    has 'and its end' '</tls-crypt' "$profile"
    has 'over UDP' 'proto udp4' "$profile"
    lacks 'with no share ID' 'UV_DARBAN_SHARE' "$profile"
    key=$(sed -n '/^<key>$/{n;n;p;q;}' <<<"$profile")
    [[ -n $key ]] || result 0 'the test has a line of the key to look for'
    [[ $before == "$(kept_files)" ]]; rc_is 'the kept file, its record and the links are as before' 0 "$?"
    ok_if 'no file with the key stays' test -z "$(grep -rlF -- "$key" "$E/tmp" "$E/clients" "$STUB_LOG" 2>/dev/null | grep -v "/$id.ovpn\$")"
    grep -q "profile downloaded through the machine interface: $id" "$STUB_LOG"; rc_is 'the audit names the profile' 0 "$?"
    out=$(cli_stdout profile download "$id" --protocol udp --user "$user" --json); rc_is 'udp is served' 0 "$?"
    out=$(cli_stdout profile download "$id" --protocol tcp --json); rc_is 'tcp is not, and is refused' 1 "$?"
    lacks 'with no file' 'profile_file' "$out"

    with_listeners 'port 443' 'proto tcp4-server'
    out=$(cli_stdout profile download "$id" --json); rc_is 'on a TCP server too' 0 "$?"
    has 'over TCP' 'proto tcp4' "$(downloaded "$out")"
    out=$(cli_stdout profile download "$id" --protocol udp --json); rc_is 'and udp is refused there' 1 "$?"

    with_listeners 'local * 1194 udp' 'local * 443 tcp'
    profile=$(downloaded "$(cli_stdout profile download "$id" --json)")
    has 'with both, auto has UDP' ' udp4' "$profile"
    has 'and TCP' ' tcp4' "$profile"
    profile=$(downloaded "$(cli_stdout profile download "$id" --protocol tcp --json)")
    has 'tcp only has TCP' 'proto tcp4' "$profile"
    lacks 'and no UDP' 'udp4' "$profile"
    profile=$(downloaded "$(cli_stdout profile download "$id" --protocol udp --json)")
    has 'udp only has UDP' 'proto udp4' "$profile"
    lacks 'and no TCP' 'tcp4' "$profile"
    [[ $before == "$(kept_files)" ]]; rc_is 'still nothing is kept' 0 "$?"

    # A failure and a signal after the temporary file holds the key.
    for how in 'exit 1' 'kill -TERM $PPID; sleep 1; exit 1'; do
        printf '#!/bin/sh\n%s\n' "$how" >"$E/bin/base64"
        chmod 755 "$E/bin/base64"
        out=$(cli_stdout profile download "$id" --json); rc_not0 "it does not succeed ($how)" "$?"
        lacks 'and gives no file' 'profile_file' "$out"
        rm -f "$E/bin/base64"
        [[ $before == "$(kept_files)" ]]; rc_is 'and leaves no file behind' 0 "$?"
        ok_if 'nor a temporary one with the key' test -z "$(grep -rlF -- "$key" "$E/tmp" 2>/dev/null)"
    done

    users_of suspend --id "$user" >/dev/null
    out=$(cli_stdout profile download "$id" --json); rc_is 'a suspended user gets no profile' 1 "$?"
    [[ $(json_at 'd["reason"]' <<<"$out") == invalid ]]; rc_is 'the JSON says why' 0 "$?"
    lacks 'and no file' 'profile_file' "$out"
    unset TMPDIR
}
test_persons_from_ssh_and_in_the_backup() {
    # G19a: root's own commands on the identity directory. An owner gets a password typed twice, or a one-time code
    # for the first sign-in instead; there is never a default one (H7). The core refuses a weak password. A damaged
    # directory stops every command and is left as it was (H6). The directory is in the backup, and a restore puts
    # it back, keeping the one it replaced.
    local out id code fp before
    template_server
    backup_key_set
    has 'without a person, the list says how to add the first owner' 'sudo darban persons add-owner' "$(mgr persons list)"
    ok_if 'and there is no directory' test ! -e "$E/varlib/identity.json"
    out=$(printf 'Ali\nviolet staple 4 river\nviolet staple 4 river\n' | bash "$E/manager.sh" persons add-owner 2>&1); rc_is 'root adds an owner with a password' 0 "$?"
    has 'it says so, with the ID' 'Owner "Ali" added, with the ID' "$out"
    id=$(sed -n 's/.*with the ID \([0-9a-f]\{32\}\)\..*/\1/p' <<<"$out")
    has 'the directory is readable by root only' 'mode 600' "mode $(stat -c %a "$E/varlib/identity.json")"
    lacks 'it never holds the password' 'violet staple' "$(cat "$E/varlib/identity.json")"
    has 'the list shows the owner' "$id  owner     active" "$(mgr persons list)"
    out=$(printf 'Bad\n1234567890\n1234567890\n' | bash "$E/manager.sh" persons add-owner 2>&1); rc_is 'a common password is refused' 1 "$?"
    has 'by the core, which says why' 'too common' "$out"
    out=$(printf 'Bad\nviolet staple 4 river\nviolet staple 4 rivers\n' | bash "$E/manager.sh" persons add-owner 2>&1); rc_is 'two passwords that differ are refused' 1 "$?"
    has 'and it says so' 'The two passwords differ' "$out"
    out=$(printf 'Sara\n' | bash "$E/manager.sh" persons add-owner --setup-code 2>&1); rc_is 'root adds an owner with a one-time code' 0 "$?"
    code=$(sed -n 's/^One-time code for the first sign-in: \([0-9a-f]\{40\}\)$/\1/p' <<<"$out")
    [[ -n $code ]]; rc_is 'the code is shown' 0 "$?"
    has 'with how long it works' 'The code works once, until 20' "$out"
    lacks 'and no page or address of any program' '/setup' "$out"
    lacks 'the directory keeps its hash, never the code' "$code" "$(cat "$E/varlib/identity.json")"
    out=$(mgr persons reset-2fa "$id"); rc_is 'root removes the TOTP of a person' 0 "$?"
    has 'and says their sessions end' 'and their sessions ended' "$out"
    out=$(printf 'amber kettle 7 meadow\namber kettle 7 meadow\n' | bash "$E/manager.sh" persons reset-password "$id" 2>&1); rc_is 'root gives a person a new password' 0 "$?"
    has 'and says so' "The password of $id is changed" "$out"
    out=$(mgr persons reset-2fa ffffffffffffffffffffffffffffffff); rc_is 'a person who is not there' 1 "$?"
    has 'is said' 'No person has this ID' "$out"
    out=$(mgr persons remove "$id"); rc_is 'no other command' 1 "$?"
    has 'shows how it is used' 'Usage: darban persons' "$out"

    menu '1\nbob\n0\n' >/dev/null
    [[ $(manifest_value stores) == "{\"identity\": 1, \"users\": $(users_format)}" ]]; rc_is 'the backup holds the identity directory' 0 "$?"
    (cd "$E" && opened_backup "$E/backup.tar")
    before=$(cat "$E/varlib/identity.json")
    printf 'Reza\n' | bash "$E/manager.sh" persons add-owner --setup-code >/dev/null 2>&1
    printf '{"version": 1, "sessions": []}\n' >"$E/varlib/sessions.json"
    fp=$(ca_fp)
    out=$(printf '2\n' | bash "$E/manager.sh" restore "$E/backup.tar" --ca-fingerprint "$fp" 2>&1); rc_is 'the restore succeeds' 0 "$?"
    has 'it said first that the persons are those of the backup' 'The persons of the backup, who sign in through a console, replace those of this server, with the passwords' "$out"
    has 'and how to look at them after' 'Look at them after the restore: sudo darban persons list' "$out"
    [[ $(cat "$E/varlib/identity.json") == "$before" ]]; rc_is 'and puts the identity directory of the backup back' 0 "$?"
    ok_if 'the one it replaced is kept' test -s "$(find "$E/pki-backups" -path '*pre-restore-*/darban/identity' | head -n1)"
    ok_if 'and every session ends (B4-04)' test ! -e "$E/varlib/sessions.json"

    # The sessions cannot be read: the new password is saved, and it says so, never that nothing was changed.
    printf '{\n' >"$E/varlib/sessions.json"
    before=$(cat "$E/varlib/identity.json")
    out=$(printf 'copper window 9 tide\ncopper window 9 tide\n' | bash "$E/manager.sh" persons reset-password "$id" 2>&1); rc_is 'sessions that do not end fail the command' 1 "$?"
    has 'it says that the change is saved' 'The change is saved, but the sessions of the person could not be ended' "$out"
    lacks 'and not that nothing was changed' 'nothing was changed' "$out"
    [[ $(cat "$E/varlib/identity.json") != "$before" ]]; rc_is 'the new password is there' 0 "$?"
    rm -f "$E/varlib/sessions.json"

    printf '{\n' >"$E/varlib/identity.json"
    out=$(mgr persons list); rc_is 'a damaged directory stops the command' 1 "$?"
    has 'and says so' 'cannot be read, so nothing was changed' "$out"
    out=$(printf 'Neda\nviolet staple 4 river\nviolet staple 4 river\n' | bash "$E/manager.sh" persons add-owner 2>&1); rc_is 'and every other' 1 "$?"
    [[ $(cat "$E/varlib/identity.json") == '{' ]]; rc_is 'it is left as it was' 0 "$?"
}

test_endpoints_in_the_backup_and_sessions_that_do_not_end() {
    # The list of the server's endpoints is in the backup; a restore puts it back, and its rollback the one it replaced.
    # Sessions that cannot be ended are said, and do not leave the rollback half done (B5-09).
    local out fp list=$E/cfg/endpoints
    template_server
    backup_key_set
    printf 'Sara\n' | bash "$E/manager.sh" persons add-owner --setup-code >/dev/null 2>&1
    printf '1 direct vpn.example.com 1194 udp\n2 relay relay.example.net 8443 tcp\n' > "$list"
    cp "$list" "$E/list.backup"
    menu '1\nbob\n0\n' >/dev/null
    (cd "$E" && opened_backup "$E/backup.tar")
    printf '1 direct now.example.com 1194 udp\n' > "$list"
    cp "$list" "$E/list.now"
    fp=$(ca_fp)
    mkdir -p "$E/varlib/sessions.json/held"
    out=$(printf '2\n' | bash "$E/manager.sh" restore "$E/backup.tar" --ca-fingerprint "$fp" 2>&1); rc_is 'a restore that cannot end the sessions fails' 1 "$?"
    has 'is undone' 'The restore was undone' "$out"
    has 'and says the sessions are left' 'The sessions of the managers could not be ended' "$out"
    ok_if 'no journal is left' test ! -e "$E/varlib/restore.journal"
    cmp -s "$list" "$E/list.now"; rc_is 'the endpoints are as they were' 0 "$?"
    rm -rf "$E/varlib/sessions.json"
    out=$(printf '2\n' | bash "$E/manager.sh" restore "$E/backup.tar" --ca-fingerprint "$fp" 2>&1); rc_is 'the restore succeeds' 0 "$?"
    cmp -s "$list" "$E/list.backup"; rc_is 'the endpoints of the backup are back' 0 "$?"
    ok_if 'and those it replaced are kept' test -s "$(find "$E/pki-backups" -path '*pre-restore-*/darban/endpoints' | head -n1)"
}

test_diagnostics_name_a_damaged_log_of_events() {
    # A damaged line stops every new event without a word. Diagnostics say so and change nothing; the repair keeps the file.
    local log=$E/varlib/events/events.jsonl core=$E/lib/darban-core
    "$core" eventlog append --dir "$E/varlib/events" --kind connected --profile alice
    lacks 'a good log is not named' 'The log of events' "$(mgr status)"
    printf 'half a line\n' >> "$log"
    cp "$log" "$E/log.before"
    has 'a damaged one is, with the way to repair it' "eventlog repair --dir $E/varlib/events" "$(mgr status)"
    cmp -s "$log" "$E/log.before"; rc_is 'and it is left as it was' 0 "$?"
    "$core" eventlog repair --dir "$E/varlib/events" >/dev/null; rc_is 'the repair succeeds' 0 "$?"
    cmp -s "$(find "$E/varlib/events" -name 'events.jsonl.damaged-*')" "$E/log.before"; rc_is 'the damaged file is kept' 0 "$?"
    "$core" eventlog append --dir "$E/varlib/events" --kind disconnected --profile alice; rc_is 'events are written again' 0 "$?"
    [[ $(wc -l < "$log") == 2 ]]; rc_is 'after the one that could be read' 0 "$?"
    lacks 'and Diagnostics are quiet' 'The log of events' "$(mgr status)"
}

test_backups_are_pruned_by_sequence_when_the_clock_goes_back() {
    # F-M09: with the clock set back, the backup just made has the oldest time of all. The newest 14 by sequence
    # stay, with the one just made and the one "latest" names; the one of the lowest sequence goes.
    local i first newest
    template_server
    backup_key_set
    mkdir -p "$E/varlib/clients"
    for i in $(seq 1 14); do printf 'first_seen=%s\n' "$i" > "$E/varlib/clients/zz$i"; mgr backup-auto daily >/dev/null; done
    [[ $(backups) == 14 ]]; rc_is '14 backups to start with' 0 "$?"
    first=$(grep -l '"sequence": 1,' "$E/pki-backups"/darban-pki-*.manifest.json)
    first=${first##*/}
    ok_if 'the first has sequence 1' test -n "$first"
    # The time each was made is now a year ahead of the clock.
    touch -d '+1 year' "$E/pki-backups"/darban-pki-*.tar.age
    printf 'first_seen=15\n' > "$E/varlib/clients/zz15"
    mgr backup-auto daily >/dev/null
    newest=$(readlink "$E/pki-backups/latest.tar.age")
    ok_if 'the backup just made is there' test -f "$E/pki-backups/$newest"
    [[ $(grep -c '"sequence": 15,' "$E/pki-backups/${newest%.tar.age}.manifest.json") == 1 ]]; rc_is 'with sequence 15' 0 "$?"
    [[ $(backups) == 14 ]]; rc_is '14 are kept' 0 "$?"
    ok_if 'the one of the lowest sequence was pruned' test ! -e "$E/pki-backups/${first%.manifest.json}.tar.age"
    ok_if 'with its manifest' test ! -e "$E/pki-backups/$first"
}

test_a_backup_of_the_python_version_restores() {
    # G11: a backup made by lib/backup.py, the Python tool before darban-core backup, as kept in tests/fixtures, restores.
    local out fp
    template_server
    menu '1\nbob\n0\n' >/dev/null
    menu '1\ncarol\n0\n' >/dev/null
    mkdir -p "$E/varlib/clients"
    printf 'first_seen=1\nlast_seen=2\n' > "$E/varlib/clients/bob"
    python3 "$HERE/fixtures/legacy-backup.py" pack --out "$E/python.tar" --inner "$E/python-inner.json" --pki "$PKI" --server "$E/server" \
        --config "$E/cfg" --ledger "$E/varlib/clients" --host old-server --version 1.0.0 >/dev/null
    rc_is 'the Python version makes a backup' 0 "$?"
    lacks 'its manifest has no server ID' 'server_id' "$(cat "$E/python-inner.json")"
    fp=$(ca_fp)
    printf 'evil.example.com\n' > "$E/cfg/domain"
    rm -f "$E/varlib/clients/bob"
    out=$(printf '2\n' | bash "$E/manager.sh" restore "$E/python.tar" --ca-fingerprint "$fp" 2>&1); rc_is 'this version restores it' 0 "$?"
    has 'it names the server of the backup' 'old-server' "$out"
    has 'and its version' '1.0.0' "$out"
    has 'it is done' 'Restored the backup of' "$out"
    [[ $(cat "$E/cfg/domain") == vpn.example.com ]]; rc_is 'the settings of the backup are back' 0 "$?"
    ok_if 'and the record of a client' test -s "$E/varlib/clients/bob"
}

test_a_restore_refuses_a_member_that_is_not_data() {
    # G11: every member is read as data of its kind: a setting that is a command, a certificate that is not one, a
    # record that is not one. Each refuses the whole archive before anything changes. So is a backup of data format 3,
    # which only builds between two releases made: it holds a store this version does not have (#227).
    local fp kind out snapshot
    backed_up_server
    fp=$(ca_fp)
    snapshot=$(cat "$PKI/index.txt" "$SERVER_CONF" "$E/cfg/config" "$E/varlib/users"/*.json)
    for kind in notsetting:'darban/config is not valid data' notcert:'pki/issued/alice.crt is not valid data' \
        notrecord:'is not valid data' extra:'not one a backup holds' format3:'member darban/credit is not one a backup holds'; do
        craft "$E/backup.tar" "$E/bad.tar" "${kind%%:*}"
        out=$(printf '2\n' | bash "$E/manager.sh" restore "$E/bad.tar" --ca-fingerprint "$fp" 2>&1); rc_is "${kind%%:*}: refused" 1 "$?"
        has "${kind%%:*}: with why" "${kind#*:}" "$out"
        has "${kind%%:*}: and that nothing changed" 'Nothing on this server was changed.' "$out"
        [[ $(cat "$PKI/index.txt" "$SERVER_CONF" "$E/cfg/config" "$E/varlib/users"/*.json) == "$snapshot" && ! -e $E/varlib/restore.journal ]]; rc_is "${kind%%:*}: nothing changed" 0 "$?"
    done
}

fake_addresses() {
    # fake_addresses <IPv4>...: what `ip -4 -o addr show scope global` lists on this stand-in server. Any other ip
    # command is the real one.
    local real address
    real=$(PATH=/usr/sbin:/usr/bin:/sbin:/bin command -v ip)
    {
        printf '#!/usr/bin/env bash\nif [[ "$*" == "-4 -o addr show scope global" ]]; then\n'
        for address; do printf '    echo "2: eth0    inet %s/24 brd 0.0.0.0 scope global eth0"\n' "$address"; done
        printf '    exit 0\nfi\nexec %q "$@"\n' "$real"
    } > "$E/bin/ip"
    chmod +x "$E/bin/ip"
}

test_restore_says_when_the_address_is_another_server() {
    # From the VPS round of v1.0.0: a backup restored on a new server brings the old server's address, so profiles
    # made after it connect to the old server. The restore says so before it asks, and Diagnostics until it changes.
    local out fp
    template_server
    echo 198.51.100.20 > "$E/cfg/domain"
    backup_key_set
    menu '1\nbob\n0\n' >/dev/null
    (cd "$E" && opened_backup "$E/backup.tar")
    fp=$(ca_fp)
    fake_addresses 203.0.113.50
    out=$(printf '2\n' | bash "$E/manager.sh" restore "$E/backup.tar" --ca-fingerprint "$fp" 2>&1); rc_is 'the restore succeeds' 0 "$?"
    has 'it shows the address of the backup' 'Address' "$out"
    has 'and says it is not this server, before it asks' "The backup's server address, 198.51.100.20, is not this server, which is 203.0.113.50." "$out"
    has 'and what to do' "set this server's address in Settings" "$out"
    has 'Diagnostics say so until it changes' 'is not this server, which is 203.0.113.50' "$(mgr status)"
    fake_addresses 198.51.100.20
    lacks 'an address of this server is fine' 'is not this server' "$(mgr status)"
    # Behind NAT the public address is on no interface here, so nothing can be told, and nothing is said.
    fake_addresses 10.0.0.5
    lacks 'behind NAT nothing is said' 'is not this server' "$(mgr status)"
}

test_restore_puts_the_ca_back() {
    # D5, C.8, C.12.10, C.13.6 and C.16.5: a restore puts the CA, the clients and the server files of the backup back,
    # with server.conf written again from the template. OpenVPN is off from the first rename to the end. What it
    # replaced is kept for 30 days, and the restored CA issues clients again. C.16.1: once a client was issued after
    # the backup, the backup is older than the CA in use, and it is refused without any change.
    local out fp before until
    backed_up_server
    fp=$(ca_fp)
    before=$(cat "$PKI/index.txt")
    echo 'custom 1' >> "$SERVER_CONF"
    : > "$STUB_LOG"
    out=$(printf '2\n' | bash "$E/manager.sh" restore "$E/backup.tar" --ca-fingerprint "$fp" 2>&1); rc_is 'the restore succeeds' 0 "$?"
    has 'it says what it restores' 'Clients' "$out"
    has 'and that OpenVPN stays off' 'OpenVPN stays off from the first change until the end' "$out"
    has 'it is done' 'Restored the backup of' "$out"
    until=$(date -u -d '+30 days' +%Y-%m-%d)
    has 'it says until when what it replaced is kept' "until $until, then deleted" "$out"
    [[ $(cat "$PKI/index.txt") == "$before" ]]; rc_is 'the CA index is the one of the backup' 0 "$?"
    lacks 'server.conf comes from the template' 'custom 1' "$(cat "$SERVER_CONF")"
    has 'with the routing of the backup' 'push "redirect-gateway def1 bypass-dhcp"' "$(cat "$SERVER_CONF")"
    ok_if 'no journal is left' test ! -e "$E/varlib/restore.journal"
    ok_if 'what it replaced is kept' test -n "$(find "$E/pki-backups" -maxdepth 2 -path '*pre-restore-*/pki' -type d)"
    ok_if 'with the time it is kept from' test -s "$(find "$E/pki-backups" -maxdepth 2 -path '*pre-restore-*/.restored' | head -n1)"
    [[ $(grep -n 'systemctl disable --now openvpn-server@server.service' "$STUB_LOG" | cut -d: -f1 | head -n1) -lt $(grep -n 'systemctl start openvpn-server@server.service' "$STUB_LOG" | cut -d: -f1 | tail -n1) ]]
    rc_is 'OpenVPN is turned off first and on at the end' 0 "$?"
    [[ $(grep -n 'systemctl start openvpn-server@server.service' "$STUB_LOG" | cut -d: -f1 | tail -n1) -lt $(grep -n 'systemctl enable openvpn-server@server.service' "$STUB_LOG" | cut -d: -f1 | tail -n1) ]]
    rc_is 'and enabled at boot only after the commit' 0 "$?"
    ok_if 'it runs, and is enabled at boot' unit_on
    out=$(bash "$E/manager.sh" restore "$E/backup.tar" 2>&1 </dev/null); rc_is 'without an anchor it refuses' 2 "$?"
    has 'and says what to give' '--ca-fingerprint' "$out"
    out=$(printf '2\n' | bash "$E/manager.sh" restore "$E/backup.tar" --ca-from "$E/clients/$(cn_of bob).ovpn" 2>&1); rc_is 'a profile from a device is an anchor too' 0 "$?"
    menu '1\nfrank\n0\n' >/dev/null
    ok_if 'the restored CA issues a client' test -s "$E/clients/$(cn_of frank).ovpn"
    maintain --check >/dev/null; rc_is 'and its CRL passes its checks' 0 "$?"
    before=$(cat "$PKI/index.txt" "$SERVER_CONF" "$CRL")
    : > "$STUB_LOG"
    out=$(printf '2\n' | bash "$E/manager.sh" restore "$E/backup.tar" --ca-fingerprint "$fp" 2>&1); rc_is 'a backup older than the CA in use is refused' 1 "$?"
    has 'it says so' 'this backup is older than the CA in use here' "$out"
    has 'and names the client issued since, with its serial' "$(cn_of frank) (serial " "$out"
    has 'and what to do' 'Use a newer backup, or keep the CA in use.' "$out"
    has 'and that nothing changed' 'Nothing on this server was changed.' "$out"
    [[ $(cat "$PKI/index.txt" "$SERVER_CONF" "$CRL") == "$before" && ! -e $E/varlib/restore.journal ]]; rc_is 'and nothing did' 0 "$?"
    lacks 'OpenVPN was not touched' 'systemctl disable' "$(cat "$STUB_LOG")"
}
test_a_restore_reports_a_record_the_backup_does_not_have() {
    local out fp
    backed_up_server
    fp=$(ca_fp)
    mkdir -p "$E/varlib/clients"
    echo 'first_seen=1' > "$E/varlib/clients/stranger"
    out=$(printf '2
' | bash "$E/manager.sh" restore "$E/backup.tar" --ca-fingerprint "$fp" 2>&1); rc_is 'the restore succeeds' 0 "$?"
    has 'the summary names the extra record' 'stranger' "$out"
    ok_if 'which is not deleted' test -e "$E/varlib/clients/stranger"
    has 'Diagnostics lists it' 'stranger' "$(mgr status)"
    rm -f "$E/varlib/clients/stranger"
    lacks 'and stops when it is gone' 'stranger' "$(mgr status)"
}

test_a_restore_refuses_before_changing_anything() {
    # T51, T64, C.13.6, C.14.5, C.15.10 and C.16.4: an archive with any member outside the closed list, a link, a
    # member twice, one too large, a path out of place, a server.conf with another directive, a member that does not
    # match its checksum, no manifest and so no schema, or another CA, is refused before anything changes.
    local fp kind out snapshot
    backed_up_server
    fp=$(ca_fp)
    snapshot=$(cat "$PKI/index.txt" "$SERVER_CONF")
    for kind in extra:'not one a backup holds' symlink:'not a regular file' hardlink:'not a regular file' duplicate:'appears twice' \
        big:'larger than' absolute:'not allowed' dotdot:'not allowed' up:'line 25, up' tamper:'does not match its checksum' \
        noschema:'has no manifest.json' dupserial:'names a certificate twice'; do
        craft "$E/backup.tar" "$E/bad.tar" "${kind%%:*}"
        : > "$STUB_LOG"
        out=$(printf '2\n' | bash "$E/manager.sh" restore "$E/bad.tar" --ca-fingerprint "$fp" 2>&1); rc_is "${kind%%:*}: refused" 1 "$?"
        has "${kind%%:*}: with why" "${kind#*:}" "$out"
        has "${kind%%:*}: and that nothing changed" 'Nothing on this server was changed.' "$out"
        [[ $(cat "$PKI/index.txt" "$SERVER_CONF") == "$snapshot" && ! -e $E/varlib/restore.journal ]]; rc_is "${kind%%:*}: nothing changed" 0 "$?"
        lacks "${kind%%:*}: OpenVPN was not touched" 'systemctl disable' "$(cat "$STUB_LOG")"
        ok_if "${kind%%:*}: nothing reached /etc" test ! -e /etc/cron.d/evil
    done
    out=$(printf '2\n' | bash "$E/manager.sh" restore "$E/backup.tar" --ca-fingerprint "$(printf '%064d' 0)" 2>&1); rc_is 'another CA: refused' 1 "$?"
    has 'it says so' 'not the CA you named' "$out"
}

test_a_restore_never_brings_back_a_revoked_client() {
    # I13, T22, T33, C.8, C.16.1 and C.16.2: a client this server revoked after the backup is never valid again. The
    # CA index names it, and the CRL of the same CA when the index cannot be read. Only when neither can tell, the
    # restore says what cannot be known, asks for the server name, and Diagnostics warn until the owner acknowledges.
    local fp out host snapshot
    backed_up_server
    fp=$(ca_fp)
    revoke_menu bob >/dev/null
    snapshot=$(cat "$PKI/index.txt" "$CRL" "$SERVER_CONF")
    out=$(printf '2\n' | bash "$E/manager.sh" restore "$E/backup.tar" --ca-fingerprint "$fp" 2>&1); rc_is 'refused' 1 "$?"
    has 'as a backup older than the CA in use' 'this backup is older than the CA in use here' "$out"
    has 'it names the client revoked since, with its serial' "$(cn_of bob) (serial " "$out"
    [[ $(cat "$PKI/index.txt" "$CRL" "$SERVER_CONF") == "$snapshot" && ! -e $E/varlib/restore.journal ]]; rc_is 'and nothing changed' 0 "$?"
    cp "$CRL" "$E/crl.saved"
    rm -f "$CRL"
    out=$(printf '2\n' | bash "$E/manager.sh" restore "$E/backup.tar" --ca-fingerprint "$fp" 2>&1); rc_is 'without a CRL the index still tells' 1 "$?"
    has 'and names it' "$(cn_of bob) (serial " "$out"
    cp "$E/crl.saved" "$CRL"
    tail -n 1 "$PKI/index.txt" >> "$PKI/index.txt"
    out=$(printf '2\n' | bash "$E/manager.sh" restore "$E/backup.tar" --ca-fingerprint "$fp" 2>&1); rc_is 'an index with a serial twice: the CRL still tells' 1 "$?"
    has 'and names it' "$(cn_of bob) (serial " "$out"
    lacks 'without asking for the server name' 'cannot be known' "$out"
    printf 'not a record\n' >> "$PKI/index.txt"
    rm -f "$CRL"
    host=$(hostname -s | tr -cd 'A-Za-z0-9.-'); host=${host:-server}
    out=$(printf 'wrong\n' | bash "$E/manager.sh" restore "$E/backup.tar" --ca-fingerprint "$fp" 2>&1)
    has 'with neither, it cannot know' 'Revocations and certificates issued after' "$out"
    has 'and says why' 'its index cannot be read' "$out"
    has 'the name to type is alone on its line' $'\n  '"$host"$'\n' "$out"
    ok_if 'a wrong name restores nothing' test ! -e "$E/varlib/restore-unverified"
    out=$(printf '%s\n' "$host" | bash "$E/manager.sh" restore "$E/backup.tar" --ca-fingerprint "$fp" 2>&1); rc_is 'the server name restores it' 0 "$?"
    ok_if 'and leaves the warning' test -s "$E/varlib/restore-unverified"
    has 'Diagnostics warn' 'revocations and certificates issued after it cannot be known' "$(mgr status)"
    has 'until it is acknowledged' 'Acknowledged.' "$(restore_run --acknowledge)"
    lacks 'then they do not' 'revocations and certificates issued after it cannot be known' "$(mgr status)"
}

test_a_restore_rejects_bad_crl_signatures() {
    # A parseable but unsigned CRL must neither be repaired silently inside the archive, nor count as evidence
    # of this server's revocations. Exercise both paths on OpenSSL 3.0 as well as newer versions in CI. C.16.2: with
    # a readable index of the same CA, a bad live CRL needs no unknowable path, and a revocation since is still refused.
    local fp out before
    backed_up_server
    fp=$(ca_fp)
    before=$(sha256sum "$CRL" "$PKI/index.txt" "$SERVER_CONF")
    openssl crl -in "$CRL" -badsig -out "$E/bad-signature.pem"
    craft "$E/backup.tar" "$E/bad-crl.tar" crl "$E/bad-signature.pem"
    : > "$STUB_LOG"
    out=$(printf '2\n' | bash "$E/manager.sh" restore "$E/bad-crl.tar" --ca-fingerprint "$fp" 2>&1)
    rc_is 'an archive with a bad CRL signature is refused' 1 "$?"
    has 'the archive signature failure is named' 'the CRL in the backup is not signed by its CA' "$out"
    [[ $(sha256sum "$CRL" "$PKI/index.txt" "$SERVER_CONF") == "$before" ]]; rc_is 'the live files stay unchanged' 0 "$?"
    ok_if 'no restore journal is created' test ! -e "$E/varlib/restore.journal"
    lacks 'OpenVPN is not touched' 'systemctl disable' "$(cat "$STUB_LOG")"
    cp "$E/bad-signature.pem" "$CRL"
    out=$(printf '2\n' | bash "$E/manager.sh" restore "$E/backup.tar" --ca-fingerprint "$fp" 2>&1)
    rc_is 'a bad live CRL with a readable index restores on the usual question' 0 "$?"
    lacks 'the index tells what happened since' 'cannot be known' "$out"
    has 'the restore finishes' 'Restored the backup of' "$out"
    ok_if 'and leaves no warning' test ! -e "$E/varlib/restore-unverified"
    revoke_menu bob >/dev/null
    openssl crl -in "$CRL" -badsig -out "$E/bad-again.pem"
    cp "$E/bad-again.pem" "$CRL"
    before=$(sha256sum "$CRL" "$PKI/index.txt" "$SERVER_CONF")
    out=$(printf '2\n' | bash "$E/manager.sh" restore "$E/backup.tar" --ca-fingerprint "$fp" 2>&1)
    rc_is 'a revocation since is refused, though the live CRL is bad' 1 "$?"
    has 'and named' "$(cn_of bob) (serial " "$out"
    [[ $(sha256sum "$CRL" "$PKI/index.txt" "$SERVER_CONF") == "$before" ]]; rc_is 'with nothing changed' 0 "$?"
}

test_a_restore_that_stops_finishes_or_goes_back() {
    # T65, C.12.10, C.13.7, C.15.8 and C.16.9: a restore stopped after any rename leaves OpenVPN off; Diagnostics say
    # so, the CRL timer leaves the CRL alone, and the next run of this tool finishes it. Before the commit, --rollback
    # puts back what was there, the settings and client records it added included. After the commit it is not
    # undone; a cleanup that stopped is finished, each step once, and keeps what the restore replaced whole.
    local fp step out id kept
    backed_up_server
    fp=$(ca_fp)
    # A client record only the backup has: the restore adds it, and a rollback takes it away again.
    mkdir -p "$E/varlib/clients"; printf 'first_seen=5\n' > "$E/varlib/clients/carol"
    mgr backup-auto test >/dev/null
    (cd "$E" && opened_backup "$E/backup.tar")
    rm -f "$E/varlib/clients/carol"
    for step in 1 2 3 4; do
        : > "$PKI/old-pki"; : > "$E/server/old-server"
        : > "$STUB_LOG"
        printf '2\n' | DARBAN_TEST_RESTORE_STOP=$step bash "$E/manager.sh" restore "$E/backup.tar" --ca-fingerprint "$fp" >/dev/null 2>&1; rc_is "stopped after rename $step" 99 "$?"
        ok_if "after rename $step a journal is left" test -s "$E/varlib/restore.journal"
        lacks "after rename $step OpenVPN is not started" 'systemctl start openvpn' "$(cat "$STUB_LOG")"
        has "after rename $step Diagnostics say so" 'A restore is unfinished' "$(mgr status)"
        out=$(maintain --check 2>&1); rc_is "after rename $step the CRL timer leaves it alone" 1 "$?"
        mgr list >/dev/null
        ok_if "after rename $step the next run finishes it" test ! -e "$E/varlib/restore.journal"
        ok_if "after rename $step the backup is in place" test ! -e "$PKI/old-pki" -a ! -e "$E/server/old-server"
        ok_if "after rename $step OpenVPN is on again, and enabled at boot" unit_on
    done
    # A step before the commit fails: everything the restore did is undone, and checked.
    rm -f "$E/varlib/clients/carol" "$E/cfg/domain"
    : > "$PKI/old-pki"; : > "$E/server/old-server"
    out=$(printf '2\n' | DARBAN_TEST_RESTORE_FAIL=commit bash "$E/manager.sh" restore "$E/backup.tar" --ca-fingerprint "$fp" 2>&1); rc_is 'a restore that fails before the commit' 1 "$?"
    has 'is undone' 'The restore was undone' "$out"
    ok_if 'the CA and the server files are as they were' test -e "$PKI/old-pki" -a -e "$E/server/old-server"
    ok_if 'a client record it added is taken away again' test ! -e "$E/varlib/clients/carol"
    ok_if 'and a setting that was not there before' test ! -e "$E/cfg/domain"
    ok_if 'and no journal is left' test ! -e "$E/varlib/restore.journal"
    echo vpn.example.com > "$E/cfg/domain"
    printf '2\n' | DARBAN_TEST_RESTORE_STOP=3 bash "$E/manager.sh" restore "$E/backup.tar" --ca-fingerprint "$fp" >/dev/null 2>&1
    has 'a stopped restore can be undone' 'The restore was undone' "$(restore_run --rollback)"
    ok_if 'and the CA is as it was' test -e "$PKI/old-pki" -a -e "$E/server/old-server" -a ! -e "$E/varlib/restore.journal"
    printf '2\n' | DARBAN_TEST_RESTORE_STOP=1 bash "$E/manager.sh" restore "$E/backup.tar" --ca-fingerprint "$fp" >/dev/null 2>&1
    id=$(sed -n 's/^id=//p' "$E/varlib/restore.journal")
    rm -rf "$PKI.restore-$id"
    : > "$STUB_LOG"
    out=$(restore_run --resume); rc_is 'a state no step explains stops' 1 "$?"
    has 'and says what to look at' 'cannot go on' "$out"
    lacks 'with OpenVPN still off' 'systemctl enable' "$(cat "$STUB_LOG")"
    has 'it can still be undone' 'The restore was undone' "$(restore_run --rollback)"
    ok_if 'back to what was there' test -e "$PKI/old-pki" -a -e "$E/server/old-server"
    # The cleanup after the commit fails, twice: the restore is done and stays done.
    : > "$STUB_LOG"
    out=$(printf '2\n' | DARBAN_TEST_RESTORE_FAIL=keep-server bash "$E/manager.sh" restore "$E/backup.tar" --ca-fingerprint "$fp" 2>&1); rc_is 'a cleanup that fails after the commit' 1 "$?"
    has 'says the restore is done and the cleanup is not' 'but the cleanup is unfinished' "$out"
    ok_if 'and OpenVPN runs, enabled at boot' unit_on
    has 'Diagnostics say only the cleanup is left' 'its cleanup is unfinished' "$(mgr status)"
    out=$(restore_run --rollback); rc_is 'after the commit it is not undone' 1 "$?"
    has 'and says so' 'so it is not undone' "$out"
    ok_if 'the restored CA stays' test ! -e "$PKI/old-pki"
    out=$(DARBAN_TEST_RESTORE_FAIL=keep-server restore_run --resume); rc_is 'a cleanup that fails again' 1 "$?"
    out=$(restore_run --resume); rc_is 'then finishes' 0 "$?"
    has 'and says so' 'The restore is finished.' "$out"
    kept=$(find "$E/pki-backups" -path '*pre-restore-*/server/old-server' | head -n1)
    ok_if 'what it replaced is kept whole' test -n "$kept" -a -e "${kept%/server/old-server}/pki/old-pki" -a -s "${kept%/server/old-server}/.restored"
    ok_if 'and nothing is left beside the live folders' test ! -e "$PKI.pre-restore" -a ! -e "$E/server.pre-restore" -a ! -e "$E/varlib/restore.journal"
}

test_a_restore_with_a_crl_missing_unreadable_or_expired() {
    # T14, C.8 bullet 5, C.14.4 and C.15.2: each is said apart, and a new CRL of the restored CA is in place before
    # OpenVPN starts.
    local fp kind out
    backed_up_server
    fp=$(ca_fp)
    # A CRL of this CA that has just expired, from a config of its own: the real Easy-RSA keeps no openssl.cnf.
    printf '[ca]\ndefault_ca = d\n[d]\ndatabase = %s/index.txt\ncertificate = %s/ca.crt\nprivate_key = %s/private/ca.key\ndefault_md = sha256\n' \
        "$PKI" "$PKI" "$PKI" > "$E/short-crl.cnf"
    openssl ca -batch -config "$E/short-crl.cnf" -gencrl -crlsec 1 -out "$E/short-crl.pem" 2>/dev/null
    ok_if 'an expired CRL of this CA is made for the test' test -s "$E/short-crl.pem"
    sleep 2
    for kind in nocrl:'The backup has no CRL' badcrl:'cannot be read' crl:'has expired'; do
        craft "$E/backup.tar" "$E/crl.tar" "${kind%%:*}" "$E/short-crl.pem"
        out=$(printf '2\n' | bash "$E/manager.sh" restore "$E/crl.tar" --ca-fingerprint "$fp" 2>&1); rc_is "${kind%%:*}: restored" 0 "$?"
        has "${kind%%:*}: said apart" "${kind#*:}" "$out"
        maintain --check >/dev/null; rc_is "${kind%%:*}: a new CRL is in place" 0 "$?"
        [[ $(stat -c %a "$CRL") == 644 ]]; rc_is "${kind%%:*}: readable by OpenVPN" 0 "$?"
    done
}

drill_tools() {
    # drill_tools: a key that is not the CA's, a server certificate of another CA for the server's own key, and a CRL
    # signed by another CA, in $E/drill, for the cases that a drill must refuse.
    local dir=$E/drill
    mkdir -p "$dir"
    openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-256 -out "$dir/wrong.key" 2>/dev/null
    openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -keyout "$dir/other.key" -out "$dir/other.crt" -subj /CN=OtherCA -days 30 2>/dev/null
    openssl req -new -key "$PKI/private/server_abc123.key" -subj /CN=server_abc123 2>/dev/null \
        | openssl x509 -req -CA "$dir/other.crt" -CAkey "$dir/other.key" -CAcreateserial -days 30 -out "$dir/server-other.crt" 2>/dev/null
    crl_of "$dir/other-ca.pem" -keyfile "$dir/other.key" -cert "$dir/other.crt"
}
server_tree() { find "$PKI" "$E/server" "$E/cfg" "$E/varlib" "$E/clients" -type f 2>/dev/null | sort | xargs sha256sum 2>/dev/null; }
drill_leftovers() { find "$E/pki-backups" "$E/varlib" -name '.drill.*' -o -name '.new.*' 2>/dev/null | wc -l; }

test_restore_check_tries_a_backup_and_changes_nothing() {
    # G29: darban restore --check runs the checks of a restore on an opened backup, in a temporary folder that is
    # gone afterwards, and changes nothing on the server: no journal, no file. 0 good, 1 bad, 2 wrong usage.
    local fp out before kind
    backed_up_server
    fp=$(ca_fp)
    drill_tools
    before=$(server_tree)
    : > "$STUB_LOG"
    out=$(restore_run --check "$E/backup.tar" --ca-fingerprint "$fp"); rc_is 'a good backup passes' 0 "$?"
    has 'it says so' 'This backup would restore.' "$out"
    has 'it says what it checked' 'Checked: every file of the archive' "$out"
    has 'and that the CA is the one named' 'The CA is the one you named.' "$out"
    has 'and that nothing changed' 'Nothing on this server was changed.' "$out"
    out=$(restore_run --check "$E/backup.tar"); rc_is 'without a CA named it passes too' 0 "$?"
    has 'and says the CA was not compared' 'No CA was named' "$out"
    out=$(restore_run --check "$E/backup.tar" --ca-from "$E/clients/$(cn_of bob).ovpn"); rc_is 'a profile from a device names the CA too' 0 "$?"
    out=$(restore_run --check "$E/backup.tar" --ca-fingerprint "$(printf '%064d' 0)"); rc_is 'another CA fails' 1 "$?"
    has 'with its reason' 'not the CA you named' "$out"
    out=$(restore_run --check --ca-fingerprint "$fp"); rc_is 'no file is wrong usage' 2 "$?"
    out=$(restore_run --check "$E/backup.tar" --ca-fingerprint nonsense); rc_is 'a fingerprint that is not one is wrong usage' 2 "$?"
    craft "$E/backup.tar" "$E/bad.tar" cakey "$E/drill/wrong.key"
    out=$(restore_run --check "$E/bad.tar"); rc_is 'a key that is not the CA key fails' 1 "$?"
    has 'with its reason' 'does not belong to its CA certificate' "$out"
    craft "$E/backup.tar" "$E/bad.tar" servercrt "$E/drill/server-other.crt"
    out=$(restore_run --check "$E/bad.tar"); rc_is 'a server certificate of another CA fails' 1 "$?"
    has 'with its reason' 'server certificate in the backup is not valid from its CA' "$out"
    craft "$E/backup.tar" "$E/bad.tar" crl "$E/drill/other-ca.pem"
    out=$(restore_run --check "$E/bad.tar"); rc_is 'a CRL not signed by its CA fails' 1 "$?"
    has 'with its reason' 'the CRL in the backup is not signed by its CA' "$out"
    craft "$E/backup.tar" "$E/bad.tar" dupserial
    out=$(restore_run --check "$E/bad.tar"); rc_is 'a certificate named twice fails' 1 "$?"
    has 'with its reason' 'names a certificate twice' "$out"
    craft "$E/backup.tar" "$E/bad.tar" tamper
    out=$(restore_run --check "$E/bad.tar"); rc_is 'a file that does not match its checksum fails' 1 "$?"
    [[ $(server_tree) == "$before" && ! -e $E/varlib/restore.journal ]]; rc_is 'nothing on the server changed, and no journal' 0 "$?"
    [[ $(drill_leftovers) == 0 ]]; rc_is 'the temporary folder is gone after each' 0 "$?"
    lacks 'OpenVPN was not touched' 'systemctl' "$(cat "$STUB_LOG")"
    out=$(restore_run --check "$E/backup.tar" --accept-unverified); rc_is 'an option of a job is wrong usage' 2 "$?"
    # A drill that was killed leaves its folder; the next --check removes an old one and not a new one.
    mkdir -m 700 "$E/varlib/.drill.OLDOLD01" "$E/varlib/.drill.NEWNEW01"
    touch -d '2 hours ago' "$E/varlib/.drill.OLDOLD01"
    out=$(restore_run --check "$E/backup.tar"); rc_is 'a check after a killed one passes' 0 "$?"
    ok_if 'an old leftover is removed' test ! -e "$E/varlib/.drill.OLDOLD01"
    ok_if 'a new one is left alone' test -d "$E/varlib/.drill.NEWNEW01"
    rm -rf "$E/varlib/.drill.NEWNEW01"
}

test_each_backup_is_tried_before_it_is_locked() {
    # G29: after the tar is packed and before age locks it, the drill runs the checks of a restore on it. A backup that
    # passed says so. One that did not is kept, said, audited and shown by Diagnostics; the older ones are not pruned
    # that time; a later good one clears the mark; and the temporary folder is gone either way.
    local out i good=$E/drill/ca.key.good
    template_server
    out=$(menu "8\n4\n$AGE_KEY\n0\n0\n")
    has 'a backup that passed says so' 'Restore drill passed' "$out"
    ok_if 'with no mark' test ! -e "$E/pki-backups/.drill-failed"
    [[ $(drill_leftovers) == 0 ]]; rc_is 'and no temporary folder' 0 "$?"
    drill_tools
    mkdir -p "$E/varlib/clients"
    for i in $(seq 1 14); do printf 'first_seen=%s\n' "$i" > "$E/varlib/clients/zz$i"; mgr backup-auto daily >/dev/null; done
    [[ $(backups) == 14 ]]; rc_is 'fourteen are kept' 0 "$?"
    : > "$STUB_LOG"
    cp "$PKI/private/ca.key" "$good"
    cp "$E/drill/wrong.key" "$PKI/private/ca.key"
    printf 'first_seen=bad\n' > "$E/varlib/clients/zzbad"
    out=$(mgr backup-auto daily)
    has 'a failed drill is said' 'The restore drill of the new backup failed' "$out"
    has 'with its reason' 'does not belong to its CA certificate' "$out"
    [[ $(backups) == 15 ]]; rc_is 'the backup is kept, and nothing is pruned' 0 "$?"
    ok_if 'the reason is kept' test -s "$E/pki-backups/.drill-failed"
    has 'Diagnostics name it' 'The restore drill of the newest backup failed' "$(mgr status)"
    has 'it is audited' 'CA backup drill failed' "$(cat "$STUB_LOG")"
    [[ $(drill_leftovers) == 0 ]]; rc_is 'the temporary folder is gone' 0 "$?"
    cp "$good" "$PKI/private/ca.key"
    printf 'first_seen=good\n' > "$E/varlib/clients/zzgood"
    out=$(mgr backup-auto daily)
    lacks 'a good drill is not a warning' 'The restore drill of the new backup failed' "$out"
    ok_if 'a later good drill clears the mark' test ! -e "$E/pki-backups/.drill-failed"
    [[ $(backups) == 14 ]]; rc_is 'and the oldest are pruned again' 0 "$?"
    # A duplicate in the CA index is found too.
    cp "$PKI/index.txt" "$E/drill/index.good"
    tail -n 1 "$E/drill/index.good" >> "$PKI/index.txt"
    printf 'first_seen=dup\n' > "$E/varlib/clients/zzdup"
    out=$(mgr backup-auto daily)
    has 'a certificate named twice fails the drill' 'names a certificate twice' "$out"
    ok_if 'and the backup is kept' test -s "$E/pki-backups/.drill-failed"
    cp "$E/drill/index.good" "$PKI/index.txt"
}

test_a_restore_checks_again_under_the_lock() {
    # C.16.1 and C.16.9: what was checked before the question is checked again under the CA lock. A client revoked in
    # another session while the question is open refuses the restore; a restore that waited while another one
    # stopped half way is refused. Neither changes anything.
    local fp out snapshot i
    backed_up_server
    fp=$(ca_fp)
    mkfifo "$E/answer"
    ( bash "$E/manager.sh" restore "$E/backup.tar" --ca-fingerprint "$fp" <"$E/answer" >"$E/race.out" 2>&1; echo "$?" > "$E/race.rc" ) &
    exec 7>"$E/answer"
    for i in $(seq 1 100); do grep -q 'Restore the backup of' "$E/race.out" 2>/dev/null && break; sleep 0.1; done
    revoke_menu bob >/dev/null
    snapshot=$(cat "$PKI/index.txt" "$SERVER_CONF")
    printf '2\n' >&7; exec 7>&-
    wait
    rc_is 'a revocation while the question was open refuses it' 1 "$(cat "$E/race.rc")"
    has 'it says what changed' 'this server changed while the question was open' "$(cat "$E/race.out")"
    has 'and names it' "$(cn_of bob) (serial " "$(cat "$E/race.out")"
    [[ $(cat "$PKI/index.txt" "$SERVER_CONF") == "$snapshot" && ! -e $E/varlib/restore.journal ]]; rc_is 'and nothing changed' 0 "$?"
    # The newest backup knows that revocation. One restore waits at its question while another stops half way.
    (cd "$E" && opened_backup "$E/backup2.tar")
    rm -f "$E/answer" "$E/race.rc"; mkfifo "$E/answer"
    ( bash "$E/manager.sh" restore "$E/backup2.tar" --ca-fingerprint "$fp" <"$E/answer" >"$E/race2.out" 2>&1; echo "$?" > "$E/race.rc" ) &
    exec 7>"$E/answer"
    for i in $(seq 1 100); do grep -q 'Restore the backup of' "$E/race2.out" 2>/dev/null && break; sleep 0.1; done
    printf '2\n' | DARBAN_TEST_RESTORE_STOP=2 bash "$E/manager.sh" restore "$E/backup2.tar" --ca-fingerprint "$fp" >/dev/null 2>&1; rc_is 'the other restore stops half way' 99 "$?"
    printf '2\n' >&7; exec 7>&-
    wait
    rc_is 'the one that waited is refused' 1 "$(cat "$E/race.rc")"
    has 'it says why' 'A restore is unfinished' "$(cat "$E/race2.out")"
    has 'and that it changed nothing' 'Nothing on this server was changed.' "$(cat "$E/race2.out")"
    has 'the first one is the one finished' 'The restore is finished.' "$(restore_run --resume)"
}

test_a_restore_moves_no_folder_while_openvpn_runs() {
    # C.16.9: OpenVPN off now and at boot is proven before the first rename. When it does not stop, nothing is moved,
    # and what was prepared is taken away.
    local fp out snapshot
    backed_up_server
    fp=$(ca_fp)
    snapshot=$(cat "$PKI/index.txt" "$SERVER_CONF" "$CRL")
    out=$(printf '2\n' | FAKE_STOP_FAILS=1 bash "$E/manager.sh" restore "$E/backup.tar" --ca-fingerprint "$fp" 2>&1); rc_is 'refused' 1 "$?"
    has 'it says OpenVPN did not stop' 'OpenVPN did not stop' "$out"
    has 'and that no folder was moved' 'No folder was moved' "$out"
    [[ $(cat "$PKI/index.txt" "$SERVER_CONF" "$CRL") == "$snapshot" ]]; rc_is 'nothing changed' 0 "$?"
    ok_if 'no journal and nothing prepared is left' test ! -e "$E/varlib/restore.journal" -a -z "$(compgen -G "$PKI.restore-*")" -a -z "$(compgen -G "$E/server.restore-*")"
    ok_if 'nothing was set aside' test ! -e "$PKI.pre-restore" -a ! -e "$E/server.pre-restore"
}

test_a_job_that_waited_for_a_killed_restore_changes_nothing() {
    # C.16.9: the CRL job and the daily backup check the journal once they hold the CA lock, so one that waited while
    # a restore was killed changes nothing.
    local fp out before count
    backed_up_server
    fp=$(ca_fp)
    printf '2\n' | DARBAN_TEST_RESTORE_STOP=2 bash "$E/manager.sh" restore "$E/backup.tar" --ca-fingerprint "$fp" >/dev/null 2>&1
    # As if the restore had not begun when the job started: its journal appears while the job waits for the lock.
    mv "$E/varlib/restore.journal" "$E/journal.saved"
    before=$(sha256sum "$CRL" "$PKI/crl.pem" 2>/dev/null)
    out=$(FLOCK_HOOK="cp '$E/journal.saved' '$E/varlib/restore.journal'" maintain --renew); rc_is 'the CRL job that waited is refused' 1 "$?"
    has 'it says why' 'A restore is unfinished, so nothing is changed' "$out"
    [[ $(sha256sum "$CRL" "$PKI/crl.pem" 2>/dev/null) == "$before" ]]; rc_is 'and the CRL is untouched' 0 "$?"
    rm -f "$E/varlib/restore.journal"
    count=$(backups)
    # Something changed, so the daily backup would make one.
    mkdir -p "$E/varlib/clients"; printf 'first_seen=9\n' > "$E/varlib/clients/zz-new"
    out=$(FLOCK_HOOK="cp '$E/journal.saved' '$E/varlib/restore.journal'" mgr backup-auto daily)
    [[ $(backups) == "$count" ]]; rc_is 'the daily backup that waited makes none' 0 "$?"
    mv "$E/journal.saved" "$E/varlib/restore.journal"
    has 'the restore is then finished' 'The restore is finished.' "$(restore_run --resume)"
}

test_a_backup_hook_that_ignores_its_time_is_killed() {
    # R18-10: a hook that ignores the end of its time is killed soon after, and named as failed.
    local start took
    template_server
    backup_key_set
    sed -i 's/^BACKUP_HOOK_SECONDS=.*/BACKUP_HOOK_SECONDS=1/' "$E/lib/modules/paths.sh"
    mkdir -m 700 "$E/cfg/backup-hooks"
    printf '#!/bin/bash\ntrap "" TERM\nsleep 60\n' > "$E/cfg/backup-hooks/stubborn"; chmod 700 "$E/cfg/backup-hooks/stubborn"
    start=$(date +%s)
    mgr backup-auto daily >/dev/null
    took=$(( $(date +%s) - start ))
    (( took < 40 )); rc_is "the hook is killed soon after its time (took ${took}s)" 0 "$?"
    has 'and named as failed' 'A backup hook failed: stubborn' "$(mgr status)"
}

test_a_restore_says_when_nat_did_not_come_back() {
    # R18-12: a restore whose NAT rules did not load says so, and does not end as if all were well.
    local fp out
    backed_up_server
    fp=$(ca_fp)
    printf 'table ip darban {\n    chain postrouting {\n        ip saddr 10.8.0.0/24 oifname "eth0" masquerade\n    }\n    chain forward {\n        ip saddr 10.8.0.0/24 ip daddr 10.8.0.0/24 drop\n    }\n}\n' > "$E/cfg/nat.nft"
    printf '#!/usr/bin/env bash\necho "nft $*" >> "$STUB_LOG"\nif [[ $1 == -f ]]; then exit 1; fi\n' > "$E/bin/nft"; chmod +x "$E/bin/nft"
    out=$(printf '2\n' | bash "$E/manager.sh" restore "$E/backup.tar" --ca-fingerprint "$fp" 2>&1); rc_is 'it ends with a failure' 1 "$?"
    has 'the CA is restored' 'Restored the backup of' "$out"
    has 'and it says NAT is not loaded' 'The NAT rules are not loaded' "$out"
    ok_if 'the restore itself is finished' test ! -e "$E/varlib/restore.journal"
}

test_what_a_restore_replaced_is_deleted_after_30_days() {
    # C.16.5: kept 30 days after its restore, with a warning in Diagnostics from 7 days before. Never deleted while a
    # restore is unfinished, without a readable time, with a time in the future, or with a link in it.
    local fp dir now
    backed_up_server
    fp=$(ca_fp)
    printf '2\n' | bash "$E/manager.sh" restore "$E/backup.tar" --ca-fingerprint "$fp" >/dev/null 2>&1
    dir=$(find "$E/pki-backups" -maxdepth 1 -name 'pre-restore-*' -type d | head -n1)
    ok_if 'what it replaced is kept' test -d "$dir/pki"
    has 'Diagnostics say when it goes' 'it is deleted in 30 days' "$(mgr status)"
    mgr sweep >/dev/null
    ok_if 'a sweep keeps it within its time' test -d "$dir"
    now=$(date -u +%s)
    echo $(( now - 25 * 86400 )) > "$dir/.restored"
    has 'Diagnostics warn 7 days before' 'is deleted in 5 day(s)' "$(mgr status)"
    echo $(( now + 86400 )) > "$dir/.restored"
    mgr sweep >/dev/null
    ok_if 'a time in the future keeps it' test -d "$dir"
    has 'and Diagnostics say why' 'a restore time in the future' "$(mgr status)"
    echo $(( now - 31 * 86400 )) > "$dir/.restored"
    ln -s /etc "$dir/pki/link"
    mgr sweep >/dev/null
    ok_if 'a link in it keeps it' test -d "$dir"
    rm -f "$dir/pki/link"
    rm -f "$dir/.restored"
    mgr sweep >/dev/null
    ok_if 'no time keeps it' test -d "$dir"
    has 'and Diagnostics say why' 'did not finish its cleanup' "$(mgr status)"
    echo $(( now - 31 * 86400 )) > "$dir/.restored"
    printf 'id=x\n' > "$E/varlib/restore.journal"
    mgr sweep >/dev/null
    ok_if 'an unfinished restore keeps it' test -d "$dir"
    rm -f "$E/varlib/restore.journal"
    mgr sweep >/dev/null
    ok_if 'after 30 days it is deleted' test ! -e "$dir"
}

# set_state <name> <V|E|R> [expiry]: the CA index row of /CN=<name> put in that state, as Easy-RSA writes it.
set_state() {
    awk -F'\t' -v OFS='\t' -v cn="/CN=$1" -v st="$2" -v ex="${3:-}" '$6 == cn {$1 = st; if (ex != "") $2 = ex; if (st != "R") $3 = ""} 1' \
        "$PKI/index.txt" >"$E/index.new" && cat "$E/index.new" >"$PKI/index.txt"
}

test_a_stop_between_the_two_latest_names_misleads_no_backup() {
    # R20-07: the names "latest" change one after the other, so a stop between the two leaves latest.manifest.json one
    # backup behind. The newest backup is the one latest.tar.age names, and the daily one compares with it.
    local first dir=$E/pki-backups
    template_server
    backup_key_set
    menu '1\ncarol\n0\n' >/dev/null
    first=$(readlink "$dir/latest.manifest.json")
    revoke_menu carol >/dev/null
    [[ $(backups) == 2 ]]; rc_is 'a new client and a revocation make two backups' 0 "$?"
    ln -sfn "$first" "$dir/latest.manifest.json"
    mgr backup-auto daily >/dev/null
    [[ $(backups) == 2 ]]; rc_is 'with the manifest name behind, the daily one still sees that nothing changed' 0 "$?"
    menu '1\ndave\n0\n' >/dev/null
    [[ $(readlink "$dir/latest.manifest.json") == "$(basename "$(readlink "$dir/latest.tar.age")" .tar.age).manifest.json" ]]
    rc_is 'the next backup names both again' 0 "$?"
}

test_a_backup_deleted_by_hand_is_not_taken_for_the_newest() {
    # R29-T02: "latest" names an archive deleted by hand, and its manifest is still there. That is no backup:
    # Diagnostics say the newest is missing, and the daily one makes a new one though nothing changed.
    local dir=$E/pki-backups archive out
    template_server
    backup_key_set
    menu '1\ncarol\n0\n' >/dev/null
    [[ $(backups) == 1 ]]; rc_is 'a backup is made' 0 "$?"
    archive=$(readlink "$dir/latest.tar.age")
    rm -f "$dir/$archive"
    ok_if 'its manifest is still there' test -s "$dir/${archive%.tar.age}.manifest.json"
    out=$(mgr status)
    lacks 'Diagnostics do not call it the newest backup' 'Newest backup of the CA' "$out"
    has 'they say it is missing' 'The newest backup of the CA is missing' "$out"
    mgr backup-auto daily >/dev/null
    [[ $(backups) == 1 && -f $dir/$(readlink "$dir/latest.tar.age") ]]; rc_is 'the daily one makes a new one, and latest names it' 0 "$?"
    has 'and Diagnostics name it' 'Newest backup of the CA' "$(mgr status)"
}

test_a_damaged_backup_is_not_taken_for_the_newest() {
    # R30-N01: the archive "latest" names is there, but its bytes are no longer those its manifest recorded, after a
    # fault of the disk or a change by hand. That is no backup either: Diagnostics do not call it the newest, and the
    # daily one makes a new one though nothing changed. The damaged one is not deleted, and a whole one is kept.
    local dir=$E/pki-backups archive before out
    template_server
    backup_key_set
    menu '1\ncarol\n0\n' >/dev/null
    [[ $(backups) == 1 ]]; rc_is 'a backup is made' 0 "$?"
    mgr backup-auto daily >/dev/null
    [[ $(backups) == 1 ]]; rc_is 'a whole one with nothing changed makes no other' 0 "$?"

    # One byte changed, the size the same.
    archive=$(readlink "$dir/latest.tar.age")
    python3 -c 'import sys; p = sys.argv[1]; b = bytearray(open(p, "rb").read()); b[len(b) // 2] ^= 0xff; open(p, "wb").write(b)' "$dir/$archive"
    out=$(mgr status)
    lacks 'Diagnostics do not call a changed one the newest backup' 'Newest backup of the CA' "$out"
    has 'they say it is missing or damaged' 'The newest backup of the CA is missing or damaged' "$out"
    mgr backup-auto daily >/dev/null
    [[ $(backups) == 2 && $(readlink "$dir/latest.tar.age") != "$archive" ]]; rc_is 'the daily one makes a new one, and latest names it' 0 "$?"
    ok_if 'the damaged one is not deleted' test -f "$dir/$archive"
    has 'and Diagnostics name the new one' 'Newest backup of the CA' "$(mgr status)"

    # Cut short.
    before=$(readlink "$dir/latest.tar.age")
    : >"$dir/$before"
    lacks 'nor an archive cut short' 'Newest backup of the CA' "$(mgr status)"
    mgr backup-auto daily >/dev/null
    [[ $(backups) == 3 && $(readlink "$dir/latest.tar.age") != "$before" ]]; rc_is 'and the daily one makes a new one again' 0 "$?"

    # A manifest that cannot be read.
    before=$(readlink "$dir/latest.tar.age")
    printf '{' >"$dir/${before%.tar.age}.manifest.json"
    lacks 'nor one whose manifest cannot be read' 'Newest backup of the CA' "$(mgr status)"
    mgr backup-auto daily >/dev/null
    [[ $(backups) == 4 && $(readlink "$dir/latest.tar.age") != "$before" ]]; rc_is 'and the daily one makes a new one for that too' 0 "$?"
    mgr backup-auto daily >/dev/null
    [[ $(backups) == 4 ]]; rc_is 'once whole again, nothing changed makes no other' 0 "$?"
}

test_a_restore_takes_a_backup_where_only_time_passed() {
    # C.16.1: valid in the backup and expired here is only time passing, so the restore goes on.
    local fp out
    backed_up_server
    fp=$(ca_fp)
    set_state "$(cn_of bob)" E 200101000000Z
    out=$(printf '2\n' | bash "$E/manager.sh" restore "$E/backup.tar" --ca-fingerprint "$fp" 2>&1); rc_is 'expired here, valid in the backup: restored' 0 "$?"
    lacks 'and not called older than the CA in use' 'older than the CA in use' "$out"
    has 'it is done' 'Restored the backup of' "$out"
}

test_a_restore_keeps_a_revocation_only_the_backup_has() {
    # C.16.1: revoked in the backup and valid here, the restore goes on, says so, and the client stays revoked.
    local fp out
    backed_up_server
    fp=$(ca_fp)
    revoke_menu bob >/dev/null
    (cd "$E" && opened_backup "$E/backup.tar")
    set_state "$(cn_of bob)" V
    out=$(printf '2\n' | bash "$E/manager.sh" restore "$E/backup.tar" --ca-fingerprint "$fp" 2>&1); rc_is 'revoked in the backup, valid here: restored' 0 "$?"
    has 'and it says the backup has it revoked' "The backup has these revoked, and they stay revoked: $(cn_of bob) (serial " "$out"
    [[ $(state_row "$(cn_of bob)") == R ]]; rc_is 'bob is revoked after the restore' 0 "$?"
}

test_a_restore_refuses_what_was_issued_after_it_in_any_state() {
    # C.16.1: a certificate issued after the backup is refused whatever its state here, valid, revoked or expired, and
    # a server certificate the same. A revocation stays one once its certificate has expired. Nothing changes.
    local fp out snapshot
    backed_up_server
    fp=$(ca_fp)
    menu '1\ndave\n0\n' >/dev/null
    revoke_menu dave >/dev/null
    menu '1\nerin\n0\n' >/dev/null
    set_state "$(cn_of erin)" E 200101000000Z
    easyrsa build-server-full server_new nopass >/dev/null 2>&1
    revoke_menu bob >/dev/null
    set_state "$(cn_of bob)" R 200101000000Z
    snapshot=$(cat "$PKI/index.txt" "$SERVER_CONF" "$CRL")
    : > "$STUB_LOG"
    out=$(printf '2\n' | bash "$E/manager.sh" restore "$E/backup.tar" --ca-fingerprint "$fp" 2>&1); rc_is 'refused' 1 "$?"
    has 'a client issued and revoked since is named' "$(cn_of dave) (serial " "$out"
    has 'one issued since that has expired' "$(cn_of erin) (serial " "$out"
    has 'a server certificate issued since' 'server_new (serial ' "$out"
    has 'and a revocation whose certificate has expired' "$(cn_of bob) (serial " "$out"
    [[ $(cat "$PKI/index.txt" "$SERVER_CONF" "$CRL") == "$snapshot" && ! -e $E/varlib/restore.journal ]]; rc_is 'and nothing changed' 0 "$?"
    lacks 'OpenVPN was not touched' 'systemctl disable' "$(cat "$STUB_LOG")"
}

test_what_several_restores_replaced_goes_each_by_its_own_time() {
    # Q-L2 and C.16.5: each restore keeps what it replaced, with its own time, and each goes on its own day. A clock
    # 40 days ahead is the same as a time 40 days back: only what is past 30 days by the clock goes, never a backup.
    local fp now count
    local -a dirs
    backed_up_server
    fp=$(ca_fp)
    printf '2\n' | bash "$E/manager.sh" restore "$E/backup.tar" --ca-fingerprint "$fp" >/dev/null 2>&1
    printf '2\n' | bash "$E/manager.sh" restore "$E/backup.tar" --ca-fingerprint "$fp" >/dev/null 2>&1
    mapfile -t dirs < <(find "$E/pki-backups" -maxdepth 1 -name 'pre-restore-*' -type d | sort)
    [[ ${#dirs[@]} == 2 ]]; rc_is 'two restores keep two folders' 0 "$?"
    count=$(backups)
    now=$(date -u +%s)
    echo $(( now - 31 * 86400 )) > "${dirs[0]}/.restored"
    echo $(( now - 86400 )) > "${dirs[1]}/.restored"
    mgr sweep >/dev/null
    ok_if 'the one past 30 days goes' test ! -e "${dirs[0]}"
    ok_if 'the other stays until its own day' test -d "${dirs[1]}"
    echo $(( now - 41 * 86400 )) > "${dirs[1]}/.restored"
    mgr sweep >/dev/null
    ok_if 'with the clock 40 days ahead it goes too' test ! -e "${dirs[1]}"
    [[ $(backups) == "$count" ]]; rc_is 'and no backup goes with them' 0 "$?"
}

test_a_restore_that_cannot_enable_openvpn_at_boot_is_finished_later() {
    # A2-gap-5: when systemd refuses to enable OpenVPN at boot after the commit, OpenVPN runs with the restored CA, the
    # cleanup is said to be unfinished, and --resume finishes it once systemd allows it.
    local fp out
    backed_up_server
    fp=$(ca_fp)
    out=$(printf '2\n' | FAKE_ENABLE_FAILS=1 bash "$E/manager.sh" restore "$E/backup.tar" --ca-fingerprint "$fp" 2>&1); rc_is 'the restore says it is not finished' 1 "$?"
    has 'and why' 'could not be enabled at boot' "$out"
    has 'and how to finish it' 'sudo darban restore --resume' "$out"
    ok_if 'OpenVPN runs with the restored CA' unit_running
    ok_if 'the journal stays' test -s "$E/varlib/restore.journal"
    has 'the resume finishes it' 'The restore is finished.' "$(restore_run --resume)"
    ok_if 'OpenVPN is then enabled at boot' unit_on
    ok_if 'and no journal is left' test ! -e "$E/varlib/restore.journal"
}

test_a_journal_that_cannot_be_read_stops_everything() {
    # Q26-T03: a restore journal that is not one this tool wrote is never acted on: --resume and --rollback refuse, a
    # change waits, and Diagnostics say so.
    local out snapshot kind
    backed_up_server
    snapshot=$(cat "$PKI/index.txt" "$SERVER_CONF")
    mkdir -p "$E/varlib"
    printf 'id=../../etc\nstate=swapped\n' > "$E/varlib/restore.journal"
    ok_if 'the journal is in place' test -s "$E/varlib/restore.journal"
    for kind in --resume --rollback; do
        out=$(restore_run "$kind"); rc_is "$kind refuses it" 1 "$?"
        has "$kind says to look at it" 'cannot be read. Look at it by hand.' "$out"
    done
    out=$(menu '1\nzed\n0\n')
    ok_if 'no client is made meanwhile' test ! -e "$E/clients/$(cn_of zed).ovpn"
    has 'a change says why' 'A restore is unfinished' "$out"
    [[ $(cat "$PKI/index.txt" "$SERVER_CONF") == "$snapshot" ]]; rc_is 'and nothing changed' 0 "$?"
    has 'Diagnostics name it' 'A restore is unfinished' "$(mgr status)"

    # A journal with a good id whose stage is not the folder a restore makes: neither way deletes that path.
    mkdir -p "$E/not-a-stage"; echo keep > "$E/not-a-stage/file"
    printf 'id=abc123
state=swapped
stage=%s
' "$E/not-a-stage" > "$E/varlib/restore.journal"
    for kind in --resume --rollback; do
        out=$(restore_run "$kind"); rc_is "$kind refuses a stage it did not make" 1 "$?"
        has "$kind says to look at that journal" 'cannot be read. Look at it by hand.' "$out"
        ok_if "$kind leaves that path alone" test -s "$E/not-a-stage/file"
    done
    # The same folder name, one level up from the journal, is not it either.
    mkdir -p "$E/.restore-stage.abcd1234"; echo keep > "$E/.restore-stage.abcd1234/file"
    printf 'id=abc123
state=swapped
stage=%s
' "$E/varlib/../.restore-stage.abcd1234" > "$E/varlib/restore.journal"
    out=$(restore_run --rollback); rc_is 'a path that only ends like a stage is refused' 1 "$?"
    ok_if 'and left alone' test -s "$E/.restore-stage.abcd1234/file"
}

test_a_restore_killed_from_outside_is_finished_by_resume() {
    # Q26-T03 and A2-gap-1: a real SIGKILL, not a stop the restore asked for. The lock goes with the process, the
    # journal stays, and --resume finishes the restore.
    local pattern="$E/manager.sh restore $E/backup.tar"
    backed_up_server
    real_flock
    paused_restore swapped "$E/killed.out"; rc_is 'the restore holds the lock half way' 0 "$?"
    pgrep -f "$pattern" >/dev/null; rc_is 'its processes are found' 0 "$?"
    # The manager runs each action in a subshell of its own, with the same command line: all of them go at once.
    pkill -9 -f "$pattern"
    wait_for '! pgrep -f "$pattern" >/dev/null'; rc_is 'and none is left' 0 "$?"
    rm -f "$E/paused"
    wait
    ok_if 'the journal stays' test -s "$E/varlib/restore.journal"
    has 'Diagnostics say a restore is unfinished' 'A restore is unfinished' "$(mgr status)"
    has 'the resume takes the lock and finishes it' 'The restore is finished.' "$(env PATH="$E/realflock:$PATH" bash "$E/manager.sh" restore --resume 2>&1)"
    ok_if 'OpenVPN runs, enabled at boot' unit_on
    ok_if 'and no journal is left' test ! -e "$E/varlib/restore.journal"
}

test_no_backup_hook_starts_once_a_restore_began() {
    # A-L8 and R24-A05: the journal is looked at before each hook, so once a restore has begun no further hook starts.
    template_server
    backup_key_set
    mkdir -m 700 "$E/cfg/backup-hooks"
    printf '#!/bin/sh\nprintf "id=abc\\nstate=starting\\n" > %s\n' "$E/varlib/restore.journal" > "$E/cfg/backup-hooks/a-first"
    printf '#!/bin/sh\ntouch %s\n' "$E/second-ran" > "$E/cfg/backup-hooks/b-second"
    chmod 700 "$E/cfg/backup-hooks/a-first" "$E/cfg/backup-hooks/b-second"
    mkdir -p "$E/varlib"
    menu '1\ncarol\n0\n' >/dev/null
    wait_for '[[ -e $E/varlib/restore.journal ]]'; rc_is 'the first hook ran' 0 "$?"
    sleep 1
    ok_if 'the second never starts' test ! -e "$E/second-ran"
    rm -f "$E/varlib/restore.journal"
}

real_flock() { mkdir -p "$E/realflock"; ln -sf /usr/bin/flock "$E/realflock/flock"; }
wait_for() { local i; for i in $(seq 1 150); do if eval "$1"; then return 0; fi; sleep 0.1; done; return 1; }
paused_restore() {
    # paused_restore <step> <out> [VAR=value]...: a restore, with the real lock, that waits at <step> holding what it
    # holds until $E/paused is deleted. Its status lands in <out>.rc.
    local step=$1 out=$2 fp
    shift 2
    fp=$(ca_fp)
    rm -f "$E/paused"
    ( printf '2\n' | env PATH="$E/realflock:$PATH" DARBAN_TEST_RESTORE_WAIT="$step" DARBAN_TEST_RESTORE_WAIT_FILE="$E/paused" "$@" \
        bash "$E/manager.sh" restore "$E/backup.tar" --ca-fingerprint "$fp" >"$out" 2>&1; echo "$?" >"$out.rc" ) &
    wait_for '[[ -e $E/paused ]]'
}

test_a_resume_or_rollback_that_waits_too_long_changes_nothing() {
    # A2-gap-4 and R29-T01, with the real lock: a --resume or --rollback that waits past the 15 seconds of the lock
    # gives up, says so, and changes nothing; the restore that held the lock then finishes.
    local kind journal start took out
    backed_up_server
    real_flock
    for kind in --resume --rollback; do
        paused_restore swapped "$E/first.out"; rc_is "$kind: a restore holds the lock half way" 0 "$?"
        journal=$(cat "$E/varlib/restore.journal")
        start=$SECONDS
        out=$(env PATH="$E/realflock:$PATH" bash "$E/manager.sh" restore "$kind" 2>&1); rc_is "$kind: it gives up" 1 "$?"
        took=$(( SECONDS - start ))
        (( took >= 14 && took <= 30 )); rc_is "$kind: after the 15 seconds of the lock (took ${took}s)" 0 "$?"
        has "$kind: and says why" 'still running' "$out"
        [[ $(cat "$E/varlib/restore.journal") == "$journal" ]]; rc_is "$kind: the journal is as it was" 0 "$?"
        lacks "$kind: nothing was undone" 'The restore was undone' "$out"
        rm -f "$E/paused"
        wait
        rc_is "$kind: the restore that held the lock finishes" 0 "$(cat "$E/first.out.rc")"
        ok_if "$kind: OpenVPN runs, enabled at boot" unit_on
        ok_if "$kind: no journal is left" test ! -e "$E/varlib/restore.journal"
    done
}

test_a_resume_or_rollback_that_waited_decides_under_the_lock() {
    # R24-A01 and C.16.9, with the real lock: --resume and --rollback decide from the journal they read once they hold
    # the CA lock. One that waited while another restore finished changes nothing and says so; a rollback that waited
    # never undoes a restore that was committed meanwhile.
    local kind
    backed_up_server
    real_flock
    for kind in --resume --rollback; do
        paused_restore swapped "$E/first.out"; rc_is "$kind: the first restore holds the lock half way" 0 "$?"
        ( env PATH="$E/realflock:$PATH" bash "$E/manager.sh" restore "$kind" >"$E/second.out" 2>&1; echo "$?" >"$E/second.out.rc" ) &
        wait_for 'grep -q "waiting up to" "$E/second.out" 2>/dev/null'; rc_is "$kind: the second one waits for the lock" 0 "$?"
        rm -f "$E/paused"
        wait
        rc_is "$kind: the first restore finishes" 0 "$(cat "$E/first.out.rc")"
        has "$kind: the one that waited says what happened meanwhile" 'while this waited' "$(cat "$E/second.out")"
        lacks "$kind: and undoes nothing" 'The restore was undone' "$(cat "$E/second.out")"
        ok_if "$kind: OpenVPN runs, enabled at boot" unit_on
        ok_if "$kind: no journal is left" test ! -e "$E/varlib/restore.journal"
    done
    # The first restore is committed, and then its cleanup fails.
    : > "$PKI/old-pki"
    paused_restore swapped "$E/first.out" DARBAN_TEST_RESTORE_FAIL=keep-pki
    ( env PATH="$E/realflock:$PATH" bash "$E/manager.sh" restore --rollback >"$E/second.out" 2>&1; echo "$?" >"$E/second.out.rc" ) &
    wait_for 'grep -q "waiting up to" "$E/second.out" 2>/dev/null'
    rm -f "$E/paused"
    wait
    rc_is 'the first restore is committed, with its cleanup unfinished' 1 "$(cat "$E/first.out.rc")"
    rc_is 'a rollback that waited is refused' 1 "$(cat "$E/second.out.rc")"
    has 'and says why' 'so it is not undone' "$(cat "$E/second.out")"
    ok_if 'the restored CA stays' test ! -e "$PKI/old-pki"
    ok_if 'and OpenVPN runs' unit_running
    has 'the cleanup is then finished' 'The restore is finished.' "$(restore_run --resume)"
}

test_a_restore_stopped_once_openvpn_started_is_off_after_a_reboot() {
    # R24-A03, C.15.8 and C.16.9: before the commit, OpenVPN is started but not enabled at boot, so a crash there
    # leaves it off after a reboot, and Diagnostics say it may be running. The journal never goes back a state; the
    # restore can be finished, twice from the same point, or undone.
    local fp out
    backed_up_server
    fp=$(ca_fp)
    printf '2\n' | DARBAN_TEST_RESTORE_STOP=after:started bash "$E/manager.sh" restore "$E/backup.tar" --ca-fingerprint "$fp" >/dev/null 2>&1
    rc_is 'stopped once OpenVPN was started' 99 "$?"
    ok_if 'OpenVPN is not enabled at boot' test -e "$E/unit-state/openvpn-server@server.service.disabled"
    has 'Diagnostics say it may be running' 'OpenVPN may be running with the restored files' "$(mgr status)"
    out=$(DARBAN_TEST_RESTORE_STOP=after:started restore_run --resume); rc_is 'a resume stopped at the same point' 99 "$?"
    grep -qx 'state=starting' "$E/varlib/restore.journal"; rc_is 'the journal stays at starting, never an earlier state' 0 "$?"
    out=$(restore_run --resume); rc_is 'the next resume finishes it' 0 "$?"
    has 'and says so' 'The restore is finished.' "$out"
    ok_if 'OpenVPN runs, enabled at boot' unit_on
    : > "$PKI/old-pki"
    printf '2\n' | DARBAN_TEST_RESTORE_STOP=after:started bash "$E/manager.sh" restore "$E/backup.tar" --ca-fingerprint "$fp" >/dev/null 2>&1
    has 'from the same point it can be undone' 'The restore was undone' "$(restore_run --rollback)"
    ok_if 'the CA is as it was' test -e "$PKI/old-pki"
    ok_if 'and OpenVPN runs, enabled at boot' unit_on
}

test_a_rollback_says_undone_only_once_it_is() {
    # R24-A02 and C.16.9: a rollback that cannot put OpenVPN or the NAT rules back says what is left, keeps the
    # journal, and no resume finishes the restore forward from there; the next rollback finishes it.
    local fp out
    backed_up_server
    fp=$(ca_fp)
    : > "$PKI/old-pki"
    out=$(printf '2\n' | DARBAN_TEST_RESTORE_FAIL=commit FAKE_START_FAILS=1 bash "$E/manager.sh" restore "$E/backup.tar" --ca-fingerprint "$fp" 2>&1)
    rc_is 'a restore whose rollback cannot start OpenVPN' 1 "$?"
    lacks 'is not called undone' 'The restore was undone' "$out"
    lacks 'nor said to be undone before it is' 'It is undone now' "$out"
    has 'it names what was not put back' 'OpenVPN as it was' "$out"
    ok_if 'the CA is back' test -e "$PKI/old-pki"
    ok_if 'the journal stays' test -s "$E/varlib/restore.journal"
    has 'Diagnostics say a rollback is unfinished' 'A rollback of a restore is unfinished' "$(mgr status)"
    out=$(restore_run --resume); rc_is 'a resume does not finish it forward' 1 "$?"
    has 'and says why' 'not finished forward' "$out"
    ok_if 'so the CA stays as it was' test -e "$PKI/old-pki"
    out=$(restore_run --rollback); rc_is 'the next rollback finishes' 0 "$?"
    has 'and says so' 'The restore was undone' "$out"
    ok_if 'OpenVPN runs, enabled at boot' unit_on
    ok_if 'and no journal is left' test ! -e "$E/varlib/restore.journal"
    # NAT rules that do not load again.
    printf 'table ip darban {\n    chain postrouting {\n        ip saddr 10.8.0.0/24 oifname "eth0" masquerade\n    }\n    chain forward {\n        ip saddr 10.8.0.0/24 ip daddr 10.8.0.0/24 drop\n    }\n}\n' > "$E/cfg/nat.nft"
    printf '#!/usr/bin/env bash\necho "nft $*" >> "$STUB_LOG"\nif [[ $1 == -f ]]; then exit 1; fi\n' > "$E/bin/nft"; chmod +x "$E/bin/nft"
    out=$(printf '2\n' | DARBAN_TEST_RESTORE_FAIL=commit bash "$E/manager.sh" restore "$E/backup.tar" --ca-fingerprint "$fp" 2>&1)
    has 'NAT rules that do not load again are named' 'the NAT rules' "$out"
    lacks 'and the rollback is not called done' 'The restore was undone' "$out"
    ok_if 'the journal stays' test -s "$E/varlib/restore.journal"
    printf '#!/usr/bin/env bash\necho "nft $*" >> "$STUB_LOG"\n' > "$E/bin/nft"
    has 'once NAT loads, the rollback finishes' 'The restore was undone' "$(restore_run --rollback)"
}

test_a_restore_that_cannot_put_a_client_record_back_is_undone() {
    # R24-A04 and C.16.8: a client record only the backup has comes back, or the restore is not done.
    local fp out before
    backed_up_server
    fp=$(ca_fp)
    # Only carol's record in the backup: the clients made above have records of their own, which name their CA.
    rm -f "$E"/varlib/clients/*
    mkdir -p "$E/varlib/clients"; printf 'first_seen=5\n' > "$E/varlib/clients/carol"
    mgr backup-auto test >/dev/null
    (cd "$E" && opened_backup "$E/backup.tar")
    rm -rf "$E/varlib/clients"; : > "$E/varlib/clients"
    : > "$PKI/old-pki"
    out=$(printf '2\n' | bash "$E/manager.sh" restore "$E/backup.tar" --ca-fingerprint "$fp" 2>&1); rc_is 'refused' 1 "$?"
    has 'it says which record' 'the record of when carol was seen could not be put back' "$out"
    has 'and the restore is undone' 'The restore was undone' "$out"
    ok_if 'the CA is as it was' test -e "$PKI/old-pki"
    ok_if 'and OpenVPN runs, enabled at boot' unit_on
    rm -f "$E/varlib/clients"
}

test_a_restore_stopped_after_its_commit_finishes_each_step_once() {
    # R24-A-gap-1, R21-01 and C.16.9: a restore stopped after each step of its cleanup is finished by the next resume,
    # and a second finds nothing; what it replaced is kept whole, the config it replaced too, and OpenVPN runs.
    local fp point id dest
    backed_up_server
    fp=$(ca_fp)
    for point in committed enabled kept-pki kept-server kept-config kept-domain restored cleaned; do
        printf '# before %s\n' "$point" >> "$E/cfg/config"
        printf '2\n' | DARBAN_TEST_RESTORE_STOP=after:$point bash "$E/manager.sh" restore "$E/backup.tar" --ca-fingerprint "$fp" >/dev/null 2>&1
        rc_is "$point: stopped there" 99 "$?"
        id=$(sed -n 's/^id=//p' "$E/varlib/restore.journal")
        has "$point: Diagnostics say only the cleanup is left" 'its cleanup is unfinished' "$(mgr status)"
        has "$point: the next resume finishes it" 'The restore is finished.' "$(restore_run --resume)"
        has "$point: a second finds nothing to do" 'No restore is unfinished.' "$(restore_run --resume)"
        dest=$E/pki-backups/pre-restore-$id
        ok_if "$point: what it replaced is kept whole" test -s "$dest/pki/index.txt" -a -s "$dest/server/server.conf" -a -s "$dest/.restored"
        grep -qx "# before $point" "$dest/darban/config"; rc_is "$point: the config it replaced is kept as it was" 0 "$?"
        lacks "$point: and the restored one is in place" "# before $point" "$(cat "$E/cfg/config")"
        ok_if "$point: OpenVPN runs, enabled at boot" unit_on
        ok_if "$point: nothing is left beside the live folders" test ! -e "$PKI.pre-restore" -a ! -e "$E/server.pre-restore"
    done
}

test_a_job_that_waited_on_the_real_lock_finds_the_journal() {
    # R24-A-gap-2 and C.16.9, with the real lock: the CRL job and the daily backup start before a restore makes its
    # journal, wait for the lock, and once the restore stops half way, as a crash would, change nothing.
    local fp count before
    backed_up_server
    fp=$(ca_fp)
    real_flock
    before=$(sha256sum "$CRL")
    paused_restore locked "$E/first.out" DARBAN_TEST_RESTORE_STOP=2
    ( env PATH="$E/realflock:$PATH" bash "$E/crl-maintain" --renew >"$E/job.out" 2>&1; echo "$?" >"$E/job.out.rc" ) &
    wait_for 'grep -q "waiting up to" "$E/job.out" 2>/dev/null'; rc_is 'the CRL job waits for the lock' 0 "$?"
    rm -f "$E/paused"
    wait
    rc_is 'the restore stops half way' 99 "$(cat "$E/first.out.rc")"
    rc_is 'the CRL job is refused' 1 "$(cat "$E/job.out.rc")"
    has 'and says why' 'A restore is unfinished, so nothing is changed' "$(cat "$E/job.out")"
    [[ $(sha256sum "$CRL") == "$before" ]]; rc_is 'and the CRL is untouched' 0 "$?"
    has 'the restore is then finished' 'The restore is finished.' "$(restore_run --resume)"
    mkdir -p "$E/varlib/clients"; printf 'first_seen=9\n' > "$E/varlib/clients/zz-new"
    count=$(backups)
    paused_restore locked "$E/first.out" DARBAN_TEST_RESTORE_STOP=2
    ( env PATH="$E/realflock:$PATH" bash "$E/manager.sh" backup-auto daily >"$E/job.out" 2>&1; echo "$?" >"$E/job.out.rc" ) &
    wait_for 'grep -q "waiting up to" "$E/job.out" 2>/dev/null'; rc_is 'the daily backup waits for the lock' 0 "$?"
    rm -f "$E/paused"
    wait
    [[ $(backups) == "$count" ]]; rc_is 'and makes none' 0 "$?"
    has 'it says why' 'A restore is unfinished, so nothing is changed' "$(cat "$E/job.out")"
    has 'the restore is then finished' 'The restore is finished.' "$(restore_run --resume)"
}

test_a_restore_known_by_the_server_ca_only_still_checks_the_crl() {
    # R24-A-gap-7 and C.16.1: when only the server's CA, or the CRL, shows the same CA, the CRL of that CA still names
    # a revocation since the backup; without it, the restore says what cannot be known.
    local fp out
    backed_up_server
    fp=$(ca_fp)
    revoke_menu bob >/dev/null
    openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes -keyout "$E/other-ca.key" -out "$PKI/ca.crt" \
        -days 30 -subj /CN=other >/dev/null 2>&1
    out=$(printf '2\n' | bash "$E/manager.sh" restore "$E/backup.tar" --ca-fingerprint "$fp" 2>&1); rc_is 'refused by the CRL of the same CA' 1 "$?"
    has 'and it names the client' "$(cn_of bob) (serial " "$out"
    rm -f "$CRL"
    out=$(printf 'wrong\n' | bash "$E/manager.sh" restore "$E/backup.tar" --ca-fingerprint "$fp" 2>&1)
    has 'without the CRL it cannot know' 'Revocations and certificates issued after' "$out"
    ok_if 'and a wrong name changes nothing' test ! -e "$E/varlib/restore.journal"
}

test_a_waiting_resume_or_rollback_acts_only_on_its_own_restore() {
    # R26-A01, with the real lock: a --resume or --rollback that waited does nothing when the restore it was asked
    # for is gone and another one began meanwhile, says so, and leaves that one as it is.
    local fp kind id snapshot
    backed_up_server
    fp=$(ca_fp)
    real_flock
    mkdir -p "$E/run"
    for kind in --rollback --resume; do
        printf '2\n' | DARBAN_TEST_RESTORE_STOP=2 bash "$E/manager.sh" restore "$E/backup.tar" --ca-fingerprint "$fp" >/dev/null 2>&1
        id=$(sed -n 's/^id=//p' "$E/varlib/restore.journal")
        rm -f "$E/held"
        ( /usr/bin/flock 9; : > "$E/held"; while [[ -e $E/held ]]; do sleep 0.1; done ) 9>>"$E/run/lock" &
        wait_for '[[ -e $E/held ]]'
        ( env PATH="$E/realflock:$PATH" bash "$E/manager.sh" restore "$kind" >"$E/second.out" 2>&1; echo "$?" >"$E/second.out.rc" ) &
        wait_for 'grep -q "waiting up to" "$E/second.out" 2>/dev/null'; rc_is "$kind: it waits for the lock" 0 "$?"
        # Meanwhile the restore it was asked for is gone, and another one began.
        cp "$E/varlib/restore.journal" "$E/journal.first"
        sed -i "s/^id=.*/id=${id}x/" "$E/varlib/restore.journal"
        snapshot=$(cat "$E/varlib/restore.journal")
        rm -f "$E/held"
        wait
        rc_is "$kind: it is refused" 1 "$(cat "$E/second.out.rc")"
        has "$kind: it says another restore began" 'another restore' "$(cat "$E/second.out")"
        [[ $(cat "$E/varlib/restore.journal") == "$snapshot" ]]; rc_is "$kind: and leaves that one as it is" 0 "$?"
        cp "$E/journal.first" "$E/varlib/restore.journal"
        has "$kind: the first restore is then undone" 'The restore was undone' "$(restore_run --rollback)"
    done
}

test_a_client_record_a_stopped_restore_left_half_written_is_written_whole() {
    # R26-A02 and C.16.8: a client record this restore adds is written whole on every try, so one left half written
    # by a stop is not taken as done.
    local fp
    backed_up_server
    fp=$(ca_fp)
    mkdir -p "$E/varlib/clients"; printf 'first_seen=5\nlast_connect=7\n' > "$E/varlib/clients/carol"
    mgr backup-auto test >/dev/null
    (cd "$E" && opened_backup "$E/backup.tar")
    rm -f "$E/varlib/clients/carol"
    printf '2\n' | DARBAN_TEST_RESTORE_STOP=after:ledger-noted bash "$E/manager.sh" restore "$E/backup.tar" --ca-fingerprint "$fp" >/dev/null 2>&1
    rc_is 'stopped once the record was noted' 99 "$?"
    # What a stop half way through writing it leaves.
    : > "$E/varlib/clients/carol"
    has 'the resume finishes the restore' 'The restore is finished.' "$(restore_run --resume)"
    grep -qx 'first_seen=5' "$E/varlib/clients/carol"; rc_is 'and the record is written whole' 0 "$?"
}

test_a_restore_stopped_once_its_names_are_noted_goes_back_whole() {
    # The names of the users, of what they used and of the client records are in the journal, each kind in one write, before
    # the first copy. Stopped there, or with some of them copied, a rollback leaves none of them, and a resume all.
    local fp late file files point how
    template_server
    events_here
    backup_key_set
    mgr user create Late --volume 1000 >/dev/null
    late=$(user_id Late)
    fp=$(ca_fp)
    mkdir -p "$E/varlib/clients"; printf 'first_seen=5\n' > "$E/varlib/clients/carol"; printf 'first_seen=6\n' > "$E/varlib/clients/dave"
    printf 'open %s %s 0 200\n' "$(cn_of Late)" "$(date -u +%s)" | users_of count >/dev/null
    mgr backup-auto test >/dev/null
    (cd "$E" && opened_backup "$E/backup.tar")
    files=("$E/varlib/clients/carol" "$E/varlib/clients/dave" "$E/varlib/users/$late.json" "$E/varlib/usage/$late.json")
    for file in "${files[@]}"; do ok_if "the server has ${file##*/varlib/}" test -s "$file"; done
    for how in rollback resume; do
        for point in ledger-noted users-noted; do
            rm -f "${files[@]}" "$E/varlib/users/profiles.index"
            printf '2\n' | DARBAN_TEST_RESTORE_STOP=after:$point bash "$E/manager.sh" restore "$E/backup.tar" --ca-fingerprint "$fp" >/dev/null 2>&1
            rc_is "$how, $point: stopped" 99 "$?"
            grep -Eq '^added_ledger=(.* )?carol dave( .*)?$' "$E/varlib/restore.journal"; rc_is "$how, $point: the records are noted together" 0 "$?"
            if [[ $point == users-noted ]]; then
                grep -q "^added_users=.*$late" "$E/varlib/restore.journal" && grep -q "^added_usage=.*$late" "$E/varlib/restore.journal"
                rc_is "$how, $point: and the user, with what they used" 0 "$?"
                ok_if "$how, $point: before the user is copied" test ! -e "${files[2]}" -a ! -e "${files[3]}"
                # What a stop half way through the first copy leaves.
                : > "${files[2]}"
            else
                ok_if "$how, $point: before a record is copied" test ! -e "${files[0]}" -a ! -e "${files[1]}"
                : > "${files[0]}"
            fi
            restore_run "--$how" >/dev/null; rc_is "$how, $point: it finishes" 0 "$?"
            ok_if "$how, $point: no journal is left" test ! -e "$E/varlib/restore.journal"
            for file in "${files[@]}"; do
                if [[ $how == rollback ]]; then ok_if "$how, $point: ${file##*/varlib/} is not here" test ! -e "$file"
                else ok_if "$how, $point: ${file##*/varlib/} is whole" test -s "$file"; fi
            done
        done
    done
}

test_a_rollback_stopped_half_way_is_finished_by_the_next() {
    # R26-A03 and C.16.9: a rollback stopped between its moves leaves the journal "undoing": nothing finishes the
    # restore forward from there, and the next rollback finishes, after being stopped again too.
    local fp out
    backed_up_server
    fp=$(ca_fp)
    : > "$PKI/old-pki"; : > "$E/server/old-server"
    printf '2\n' | DARBAN_TEST_RESTORE_STOP=after:started bash "$E/manager.sh" restore "$E/backup.tar" --ca-fingerprint "$fp" >/dev/null 2>&1
    rc_is 'a restore stopped once OpenVPN was started' 99 "$?"
    out=$(DARBAN_TEST_RESTORE_STOP=after:undo-moved-server restore_run --rollback); rc_is 'its rollback stops between two moves' 99 "$?"
    grep -qx 'state=undoing' "$E/varlib/restore.journal"; rc_is 'the journal says undoing' 0 "$?"
    has 'Diagnostics say a rollback is unfinished' 'A rollback of a restore is unfinished' "$(mgr status)"
    out=$(restore_run --resume); rc_is 'a resume does not finish it forward' 1 "$?"
    out=$(DARBAN_TEST_RESTORE_STOP=after:undo-pki restore_run --rollback); rc_is 'the next rollback stops later' 99 "$?"
    out=$(restore_run --rollback); rc_is 'and the one after finishes' 0 "$?"
    has 'it says so' 'The restore was undone' "$out"
    ok_if 'the CA and the server files are as they were' test -e "$PKI/old-pki" -a -e "$E/server/old-server"
    ok_if 'and OpenVPN runs, enabled at boot' unit_on
}

test_a_rollback_that_cannot_put_settings_or_records_back_keeps_its_journal() {
    # R26-A03 (A-L3): a rollback that cannot put the settings, or a client record, back names it, keeps the journal
    # and says nothing is undone; once that is fixed, the next rollback finishes.
    local fp out
    if (( EUID == 0 )); then result 1 'skipped: root writes into a folder whatever its mode'; return 0; fi
    backed_up_server
    fp=$(ca_fp)
    mkdir -p "$E/varlib/clients"; printf 'first_seen=5\n' > "$E/varlib/clients/carol"
    mgr backup-auto test >/dev/null
    (cd "$E" && opened_backup "$E/backup.tar")
    rm -f "$E/varlib/clients/carol"
    printf '2\n' | DARBAN_TEST_RESTORE_STOP=after:started bash "$E/manager.sh" restore "$E/backup.tar" --ca-fingerprint "$fp" >/dev/null 2>&1
    # The settings cannot be moved back, and the client record cannot be taken away.
    printf '#!/usr/bin/env bash\nif [[ " $* " == *"config.pre-restore "* ]]; then exit 1; fi\nexec /usr/bin/mv "$@"\n' > "$E/bin/mv"; chmod +x "$E/bin/mv"
    chmod 555 "$E/varlib/clients"
    out=$(restore_run --rollback); rc_is 'settings and a client record that cannot be put back' 1 "$?"
    rm -f "$E/bin/mv"
    chmod 755 "$E/varlib/clients"
    has 'the settings are named' "$E/cfg/config" "$out"
    has 'and the client record' "$E/varlib/clients/carol" "$out"
    lacks 'and nothing is called undone' 'The restore was undone' "$out"
    ok_if 'the journal stays' test -s "$E/varlib/restore.journal"
    out=$(restore_run --rollback); rc_is 'once both are fixed, the rollback finishes' 0 "$?"
    has 'and says so' 'The restore was undone' "$out"
    ok_if 'the record it added is gone' test ! -e "$E/varlib/clients/carol"
}

two_homes() {
    # Two SSH users with homes of their own, ali and bea; root has none here.
    mkdir -p "$E/home/ali" "$E/home/bea"
    cat > "$E/bin/getent" <<STUB
#!/usr/bin/env bash
if [[ \${1:-} == passwd ]]; then
    case \${2:-} in
        ali) echo "ali:x:1000:1000::$E/home/ali:/bin/bash" ;;
        bea) echo "bea:x:1001:1001::$E/home/bea:/bin/bash" ;;
        *) exit 2 ;;
    esac
    exit 0
fi
exec /usr/bin/getent "\$@"
STUB
    chmod +x "$E/bin/getent"
}
ssh_user() { sed -i "s/^DOWNLOAD_SSH_USER=.*/DOWNLOAD_SSH_USER=$1/" "$E/cfg/config"; }
keep_file() { printf '5\n%s\n2\n\n0\n' "$1" | bash "$E/manager.sh" 2>&1; }
copies() { find "$E/clients" -maxdepth 1 -name '.homecopy.*' | wc -l; }

test_each_copy_for_the_ssh_user_goes_with_its_share() {
    # R22-06 and C.16: every copy made for an SSH user is recorded until it goes, in any home and for any user, and
    # it ends with its share: when its time is up, when it is shared again, or when it becomes a link.
    two_homes
    ssh_user ali
    keep_file alice >/dev/null
    ok_if 'ali gets a copy' test -s "$E/home/ali/alice.ovpn"
    ssh_user bea
    menu '6\n1\n1\n0\n' >/dev/null
    ok_if 'with bea as the user now, bea gets a copy of the same share' test -s "$E/home/bea/alice.ovpn"
    ok_if 'and the copy of ali stays known' test -s "$E/home/ali/alice.ovpn"
    [[ $(copies) == 2 ]]; rc_is 'two copies are recorded' 0 "$?"
    ssh_user root
    sed -i 's/^expires=.*/expires=1/' "$E/clients/alice.share"
    mgr sweep >/dev/null
    ok_if 'when its time is up, both copies go, whoever the user is now' test ! -e "$E/home/ali/alice.ovpn" -a ! -e "$E/home/bea/alice.ovpn"
    [[ $(copies) == 0 ]]; rc_is 'and so do their records' 0 "$?"
    ssh_user ali
    keep_file alice >/dev/null
    ok_if 'a new share gets a new copy' test -s "$E/home/ali/alice.ovpn"
    ssh_user bea
    keep_file alice >/dev/null
    ok_if 'sharing again ends the copy of the share before' test ! -e "$E/home/ali/alice.ovpn"
    ok_if 'and the new share has its copy' test -s "$E/home/bea/alice.ovpn"
    start_links_stub
    menu '5\nalice\n1\n1\n0\n' >/dev/null
    stop_links_stub
    ok_if 'a share that becomes a link ends its copy' test ! -e "$E/home/bea/alice.ovpn"
    [[ $(copies) == 0 ]]; rc_is 'and its record' 0 "$?"
}

test_a_revocation_ends_every_copy_of_its_certificate() {
    # R18-03 and C.16: a revocation deletes every recorded copy of the certificate, in any home, and the file of that
    # name in the home of the user set now when it holds that certificate. At expiry, such a file of another user,
    # which this tool did not make, stays.
    two_homes
    ssh_user ali
    keep_file alice >/dev/null
    cp "$E/home/ali/alice.ovpn" "$E/home/bea/alice.ovpn"
    ssh_user bea
    sed -i 's/^expires=.*/expires=1/' "$E/clients/alice.share"
    mgr sweep >/dev/null
    ok_if 'at expiry the copy this tool made goes' test ! -e "$E/home/ali/alice.ovpn"
    ok_if 'and a file bea made with the same certificate stays' test -s "$E/home/bea/alice.ovpn"
    revoke_menu alice >/dev/null
    ok_if 'a revocation deletes it, since it holds the revoked certificate' test ! -e "$E/home/bea/alice.ovpn"
    menu '1\nbob\n0\n' >/dev/null
    ssh_user ali
    keep_file bob >/dev/null
    ok_if 'ali gets a copy of bob' test -s "$E/home/ali/$(cn_of bob).ovpn"
    ssh_user bea
    revoke_menu bob >/dev/null
    ok_if 'a revocation deletes the copy made for ali, with bea as the user now' test ! -e "$E/home/ali/$(cn_of bob).ovpn"
    [[ $(copies) == 0 ]]; rc_is 'and its record' 0 "$?"
}

test_a_copy_never_writes_over_or_deletes_what_is_not_its_own() {
    # R20-02, R22-07 and R22-08: a file already there, a link, a second name of another file, or a home that is a
    # link is never written over; a copy changed after it was made, even with its time of modification set back, or
    # replaced just before it is deleted, is kept and named.
    local out other copy mtime
    two_homes
    ssh_user ali
    echo 'mine' > "$E/home/ali/alice.ovpn"
    out=$(keep_file alice)
    has 'a file of the same name stays, and says so' 'is not a copy this tool made for this share, so it was left as it is' "$out"
    grep -qx mine "$E/home/ali/alice.ovpn"; rc_is 'and it is unchanged' 0 "$?"
    copy=$(compgen -G "$E/home/ali/alice-*.ovpn" | head -n1)
    ok_if 'the copy gets a name of its own' test -s "$copy"
    has 'and the command fetches it' "$copy" "$out"
    menu '6\n1\n2\n2\n0\n' >/dev/null
    ok_if 'deleting the share deletes that copy' test ! -e "$copy"
    grep -qx mine "$E/home/ali/alice.ovpn"; rc_is 'and not the file that was there' 0 "$?"
    rm -f "$E/home/ali/alice.ovpn"
    echo 'other' > "$E/other"
    ln -s "$E/other" "$E/home/ali/alice.ovpn"
    keep_file alice >/dev/null
    grep -qx other "$E/other"; rc_is 'a link of that name is not followed' 0 "$?"
    ok_if 'and stays a link' test -L "$E/home/ali/alice.ovpn"
    rm -f "$E/home/ali/alice.ovpn" "$E/home/ali"/alice-*.ovpn
    ln "$E/other" "$E/home/ali/alice.ovpn"
    keep_file alice >/dev/null
    grep -qx other "$E/other"; rc_is 'a second name of another file is not written over' 0 "$?"
    rm -f "$E/home/ali"/alice*.ovpn
    mv "$E/home/ali" "$E/home/ali-real"; ln -s "$E/home/ali-real" "$E/home/ali"
    out=$(keep_file alice)
    has 'a home that is a link gets no copy' 'has no home directory of its own here' "$out"
    ok_if 'and nothing is written where it points' test -z "$(compgen -G "$E/home/ali-real/alice*.ovpn")"
    rm -f "$E/home/ali"; mv "$E/home/ali-real" "$E/home/ali"
    # A copy changed in place, with its size kept and its time of modification set back.
    keep_file alice >/dev/null
    copy=$E/home/ali/alice.ovpn
    mtime=$(stat -c %Y "$copy")
    sleep 1.1
    printf '#' | dd of="$copy" bs=1 seek=0 conv=notrunc 2>/dev/null
    touch -m -d "@$mtime" "$copy"
    sed -i 's/^expires=.*/expires=1/' "$E/clients/alice.share"
    mgr sweep >/dev/null
    ok_if 'a copy changed after it was made stays' test -s "$copy"
    rm -f "$copy"
    # Replaced between the question and the deletion.
    keep_file alice >/dev/null
    out=$(DARBAN_TEST_HOME_COPY_HOOK='rm -f "$1"; echo foreign > "$1"' menu '6\n1\n2\n2\n0\n')
    grep -qx foreign "$copy"; rc_is 'a file put there just before the deletion stays' 0 "$?"
    has 'and is named' 'changed since this tool made it, so it was kept' "$out"
    rm -f "$copy"
    menu '1\nbob\n0\n' >/dev/null
    keep_file bob >/dev/null
    DARBAN_TEST_HOME_COPY_HOOK='rm -f "$1"; echo foreign > "$1"' revoke_menu bob >/dev/null
    grep -qx foreign "$E/home/ali/$(cn_of bob).ovpn"; rc_is 'at a revocation too, a file that is not the certificate stays' 0 "$?"
}

test_a_changed_copy_stays_known_until_it_is_gone() {
    # R24-B01 and R24-B03: a copy that changed after it was made is kept, and so is its record. Diagnostics name it;
    # a revocation with another SSH user set still deletes it when it holds the revoked certificate, and a file that
    # holds nothing of this CA stays, named, never blocking a revocation. Once it is deleted, it is forgotten.
    local copy out
    two_homes
    ssh_user ali
    keep_file alice >/dev/null
    copy=$E/home/ali/alice.ovpn
    echo '# my note' >> "$copy"
    sed -i 's/^expires=.*/expires=1/' "$E/clients/alice.share"
    mgr sweep >/dev/null
    ok_if 'at expiry the changed copy stays' test -s "$copy"
    [[ $(copies) == 1 ]]; rc_is 'and so does its record' 0 "$?"
    has 'Diagnostics name it' 'changed after it was made, so it was kept' "$(mgr status)"
    ssh_user bea
    revoke_menu alice >/dev/null
    ok_if 'a revocation, with bea as the user now, deletes it: it holds the revoked certificate' test ! -e "$copy"
    [[ $(copies) == 0 ]]; rc_is 'and its record goes' 0 "$?"
    lacks 'Diagnostics no longer name it' 'changed after it was made' "$(mgr status)"
    menu '1\nbob\n0\n' >/dev/null
    ssh_user ali
    keep_file bob >/dev/null
    echo 'not a profile any more' > "$E/home/ali/$(cn_of bob).ovpn"
    sed -i 's/^expires=.*/expires=1/' "$E/clients/$(cn_of bob).share"
    mgr sweep >/dev/null
    ssh_user bea
    out=$(revoke_menu bob)
    grep -qx 'not a profile any more' "$E/home/ali/$(cn_of bob).ovpn"; rc_is 'a file that holds nothing of this CA stays' 0 "$?"
    lacks 'and leaves no revocation unfinished' 'Revocation unfinished' "$(menu '0\n')"
    has 'it is still named' 'changed after it was made, so it was kept' "$(mgr status)"
    rm -f "$E/home/ali/$(cn_of bob).ovpn"
    mgr sweep >/dev/null
    [[ $(copies) == 0 ]]; rc_is 'once deleted, it is forgotten' 0 "$?"
}

test_a_kept_mark_cut_short_still_deletes_nothing_foreign() {
    # B2-gap-2: "kept=" is added to a record with >>, so a stop can leave it cut short. Such a record is read again
    # by what its copy is now: a copy still as this tool made it goes at its time, and one that changed stays, named.
    local copy entry
    two_homes
    ssh_user ali
    keep_file alice >/dev/null
    copy=$E/home/ali/alice.ovpn
    entry=$(compgen -G "$E/clients/.homecopy.*" | head -n1)
    printf 'kept=' >> "$entry"
    sed -i 's/^expires=.*/expires=1/' "$E/clients/alice.share"
    mgr sweep >/dev/null
    ok_if 'a copy as it was made goes at its time, though its record says kept= cut short' test ! -e "$copy"
    [[ $(copies) == 0 ]]; rc_is 'and its record goes' 0 "$?"
    keep_file alice >/dev/null
    entry=$(compgen -G "$E/clients/.homecopy.*" | head -n1)
    echo '# my note' >> "$copy"
    printf 'kept=' >> "$entry"
    sed -i 's/^expires=.*/expires=1/' "$E/clients/alice.share"
    mgr sweep >/dev/null
    ok_if 'a copy that changed stays' test -s "$copy"
    grep -qx '# my note' "$copy"; rc_is 'as its owner left it' 0 "$?"
    [[ $(copies) == 1 ]]; rc_is 'its record stays' 0 "$?"
    has 'and Diagnostics name it' 'changed after it was made, so it was kept' "$(mgr status)"
}

test_a_revocation_reads_no_other_kept_file() {
    # B-gap-2, B-gap-8 and Q-L3: a revocation reads only the files of the client it revokes, so "not read yet" stays
    # true for every other kept file. Where the file system keeps access times, a real read is then said as one.
    local file options
    expire_unit
    menu '1\nbob\n0\n' >/dev/null
    menu '1\ncarol\n0\n' >/dev/null
    file=$E/clients/$(cn_of bob).ovpn
    touch -a -d '@1000000000' "$file"
    revoke_menu carol >/dev/null
    [[ $(stat -c %X "$file") == 1000000000 ]]; rc_is 'revoking carol does not read the file kept for bob' 0 "$?"
    has 'so menu 6 still says it was not read' 'not read yet' "$(menu '6\n\n0\n')"
    options=$(/usr/bin/findmnt -n -o OPTIONS -T "$file" 2>/dev/null) || options=''
    if [[ ,$options, == *,noatime,* || -z $options ]]; then skip_here 'this file system keeps no access times'; return 0; fi
    # A read in the second the file was made is not seen, by design.
    sleep 1.1
    cat "$file" >/dev/null
    [[ $(stat -c %X "$file") != 1000000000 ]]; rc_is 'a real read moves the access time here' 0 "$?"
    has 'and menu 6 then says the file was read' 'file read' "$(menu '6\n\n0\n')"
}

test_a_revocation_deletes_a_kept_copy_by_the_certificate_it_holds_now() {
    # R26-B01: a kept copy is judged by the certificate it holds now, and by the client it was made for. A client
    # issued again under the same name has an ID of its own (#110), so the copy the SSH user replaced with its profile
    # is not its kept copy: revoking it leaves that file, which holds a revoked certificate now, and no revocation is
    # left unfinished.
    local copy
    two_homes
    ssh_user ali
    keep_file alice >/dev/null
    copy=$E/home/ali/alice.ovpn
    echo 'not a profile any more' > "$copy"
    sed -i 's/^expires=.*/expires=1/' "$E/clients/alice.share"
    mgr sweep >/dev/null
    [[ $(copies) == 1 ]]; rc_is 'the changed copy is kept, with its record' 0 "$?"
    revoke_menu alice >/dev/null
    grep -qx 'not a profile any more' "$copy"; rc_is 'revoking the certificate it no longer holds leaves it' 0 "$?"
    # alice is issued again under the same name, and ali puts that profile where the kept copy is.
    menu '1\nalice\n0\n' >/dev/null
    ok_if 'alice is issued again' test -s "$E/clients/$(cn_of alice).ovpn"
    cp "$E/clients/$(cn_of alice).ovpn" "$copy"
    ssh_user bea
    revoke_menu alice >/dev/null
    ok_if 'revoking the new client leaves a copy made for another one, with bea as the user now' test -e "$copy"
    lacks 'and leaves no revocation unfinished' 'Revocation unfinished' "$(menu '0\n')"
    [[ $(copies) == 1 ]]; rc_is 'the record of that copy stays while its file does' 0 "$?"
}

test_a_copy_that_could_not_be_written_leaves_nothing() {
    # R24-B02: a copy whose writing fails half way is removed, so nothing half written stays in that home, and the
    # next share makes it under its own name.
    local out
    two_homes
    ssh_user ali
    out=$(export DARBAN_TEST_COPY_FAIL=write; keep_file alice)
    has 'it says so' 'Could not make a copy for ali' "$out"
    ok_if 'and nothing half written stays' test -z "$(compgen -G "$E/home/ali/alice*.ovpn")"
    [[ $(copies) == 0 ]]; rc_is 'nor a record' 0 "$?"
    keep_file alice >/dev/null
    ok_if 'the next share makes the copy under its own name' test -s "$E/home/ali/alice.ovpn"
}

test_a_copy_recorded_by_the_version_before_is_adopted() {
    # R24-B-gap-5: a copy named in the record of its share, as the version before this one recorded it, is recorded
    # by the next check, and ends with its share.
    local copy
    two_homes
    keep_file alice >/dev/null
    copy=$E/home/ali/alice.ovpn
    cp "$E/clients/alice.ovpn" "$copy"
    printf 'home=%s\nhome_file=%s\n' "$copy" "$(stat -c '%i:%Y:%s' "$copy")" >> "$E/clients/alice.share"
    ssh_user ali
    mgr sweep >/dev/null
    [[ $(copies) == 1 ]]; rc_is 'the copy is recorded' 0 "$?"
    sed -i 's/^expires=.*/expires=1/' "$E/clients/alice.share"
    mgr sweep >/dev/null
    ok_if 'and ends with its share' test ! -e "$copy"
}

test_the_download_box_never_reads_a_file_without_a_record() {
    # R18-06: the download commands come from the record; without one, the kept file is not read, so its access
    # time still tells whether it was fetched.
    local before out
    keep_file alice >/dev/null
    rm -f "$E/clients/alice.share"
    touch -a -d '2000-01-01 00:00:00' "$E/clients/alice.ovpn"
    before=$(stat -c %X "$E/clients/alice.ovpn")
    sed '$ s/^main "\$@"$/:/' "$E/manager.sh" > "$E/manager-lib.sh"
    out=$(bash -c 'source "$1"; download_box "$2" Profile all' _ "$E/manager-lib.sh" "$E/clients/alice.ovpn" 2>&1)
    has 'the box is shown' 'Server' "$out"
    has 'where it points is not known without a record' 'unknown' "$out"
    [[ $(stat -c %X "$E/clients/alice.ovpn") == "$before" ]]; rc_is 'the file is not read' 0 "$?"
}

# ---------- T1: UDP only, TCP only, or both ----------
in_manager() {
    # in_manager <function> [argument]...: one function of the manager, with every module loaded and nothing started.
    bash -c 'source <(sed "\$d" "$E/manager.sh"); set +eu; "$@"' _ "$@" 2>&1
}
with_listeners() {
    # with_listeners <line>...: the fake server.conf with these listener lines in place of its own.
    local temp=$E/conf.listeners
    printf '%s\n' "$@" >"$temp"
    awk '$1!="port" && $1!="proto" && $1!="local" && $1!="explicit-exit-notify" && $1!="port-share"' "$SERVER_CONF" >>"$temp"
    mv -f "$temp" "$SERVER_CONF"
}
openvpn_says() {
    # openvpn_says <version>: the stand-in of openvpn --version.
    printf '#!/usr/bin/env bash\necho "OpenVPN %s x86_64-pc-linux-gnu [SSL (OpenSSL)] [DCO]"\n' "$1" >"$E/bin/openvpn"
    chmod +x "$E/bin/openvpn"
}
ports_in_order() {
    # ports_in_order <port>...: the random choices of shuf, one by one.
    printf '#!/usr/bin/env bash\nIFS= read -r p < "%s" || exit 1; sed -i 1d "%s"; echo "$p"\n' "$E/shuf-seq" "$E/shuf-seq" >"$E/bin/shuf"
    chmod +x "$E/bin/shuf"
    printf '%s\n' "$@" >"$E/shuf-seq"
}
refuses_listeners() {
    # refuses_listeners <what> <line>...: server_listeners fails on that shape, and prints nothing.
    local what=$1 out rc
    shift
    with_listeners "$@"
    out=$(in_manager server_listeners); rc=$?
    rc_is "refused: $what" 1 "$rc"
    [[ -z $out ]]; rc_is "and nothing is printed for it: $what" 0 "$?"
}

test_t1_server_listeners_forms() {
    local out
    [[ $(in_manager server_listeners) == 'udp 1194' ]]; rc_is 'port and proto udp4: UDP only' 0 "$?"
    [[ $(in_manager server_mode) == udp ]]; rc_is 'its mode is udp' 0 "$?"
    with_listeners 'port 443' 'proto tcp4-server'
    [[ $(in_manager server_listeners) == 'tcp 443' ]]; rc_is 'port and proto tcp4-server: TCP only' 0 "$?"
    with_listeners 'local * 443 tcp' 'local * 1543 udp'
    out=$(in_manager server_listeners)
    [[ $out == $'udp 1543\ntcp 443' ]]; rc_is 'two local lines: both, UDP first in any order' 0 "$?"
    [[ $(in_manager server_mode) == both ]]; rc_is 'its mode is both' 0 "$?"
    [[ $(in_manager listeners_label) == 'UDP 1543 + TCP 443' ]]; rc_is 'the label names both' 0 "$?"
    [[ $(in_manager endpoint_label vpn.example.com) == 'vpn.example.com:1543/UDP + 443/TCP' ]]; rc_is 'and the endpoint too' 0 "$?"
    has 'Settings shows the protocol' 'OpenVPN protocol *       UDP 1543 + TCP 443' "$(menu '7\n0\n0\n')"
    has 'the status line shows both' 'vpn.example.com:1543/UDP + 443/TCP' "$(menu '0\n')"

    refuses_listeners 'two port lines' 'port 1194' 'port 1195' 'proto udp4'
    refuses_listeners 'local with port' 'local * 1543 udp' 'local * 443 tcp' 'port 1194'
    refuses_listeners 'local with proto' 'local * 1543 udp' 'local * 443 tcp' 'proto udp4'
    refuses_listeners 'two UDP local lines' 'local * 1543 udp' 'local * 1544 udp'
    refuses_listeners 'one local line' 'local * 1543 udp'
    refuses_listeners 'a local address' 'local 0.0.0.0 1543 udp' 'local * 443 tcp'
    refuses_listeners 'an unknown protocol' 'port 1194' 'proto sctp'
    refuses_listeners 'proto udp without 4' 'port 1194' 'proto udp'
    refuses_listeners 'a port out of range' 'port 70000' 'proto udp4'
    refuses_listeners 'no proto' 'port 1194'
    has 'Diagnostics name a form this tool does not know' 'no listener form this tool knows' "$(mgr status)"
}

test_t1_profiles_of_each_mode() {
    local profile
    with_listeners 'port 1194' 'proto udp4'
    menu '1\nudpone\n0\n' >/dev/null
    profile=$(cat "$E/clients/$(cn_of udpone).ovpn")
    has 'UDP only: proto udp4 and one remote' $'proto udp4\nremote vpn.example.com 1194\n' "$profile"
    has 'a UDP remote has explicit-exit-notify' 'explicit-exit-notify 1' "$profile"
    lacks 'one remote needs no server-poll-timeout' 'server-poll-timeout' "$profile"
    has 'its record keeps the remote with its protocol' 'remote=remote vpn.example.com 1194 udp' "$(cat "$E/clients/$(cn_of udpone).share")"

    with_listeners 'port 443' 'proto tcp4-server'
    menu '1\ntcpone\n0\n' >/dev/null
    profile=$(cat "$E/clients/$(cn_of tcpone).ovpn")
    has 'TCP only: proto tcp4 and one remote' $'proto tcp4\nremote vpn.example.com 443\n' "$profile"
    lacks 'a TCP-only profile has no explicit-exit-notify' 'explicit-exit-notify' "$profile"
    lacks 'nor server-poll-timeout' 'server-poll-timeout' "$profile"
    has 'its record says TCP' 'remote=remote vpn.example.com 443 tcp' "$(cat "$E/clients/$(cn_of tcpone).share")"

    with_listeners 'local * 1543 udp' 'local * 443 tcp'
    menu '1\nbothone\n0\n' >/dev/null
    profile=$(cat "$E/clients/$(cn_of bothone).ovpn")
    has 'both: UDP first, then TCP, 5 seconds each' \
        $'remote vpn.example.com 1543 udp4\nremote vpn.example.com 443 tcp4\nserver-poll-timeout 5\nexplicit-exit-notify 1\n' "$profile"
    [[ $(grep -c '^proto ' "$E/clients/$(cn_of bothone).ovpn") == 0 ]]; rc_is 'both: no proto line of its own' 0 "$?"
    has 'the record keeps every remote' 'remote=remote vpn.example.com 1543 udp;remote vpn.example.com 443 tcp' "$(cat "$E/clients/$(cn_of bothone).share")"

    # Nothing but a checked endpoint reaches a profile: no newline, no carriage return, no other protocol.
    in_manager profile_transport $'vpn.example.com\r 1194 udp' >/dev/null; rc_is 'a carriage return is refused' 1 "$?"
    in_manager profile_transport $'vpn.example.com 1194 udp\nbad;host 1 tcp' >/dev/null; rc_is 'a bad host is refused' 1 "$?"
    in_manager profile_transport 'vpn.example.com 1194 sctp' >/dev/null; rc_is 'an unknown protocol is refused' 1 "$?"
}

test_t1_old_and_new_share_records() {
    local out
    [[ $(in_manager record_endpoints 'remote vpn.example.com 1194') == 'vpn.example.com 1194 udp' ]]
    rc_is 'a record from before TCP reads as UDP' 0 "$?"
    [[ $(in_manager record_endpoints 'remote h.example 1543 udp;remote h.example 443 tcp') == $'h.example 1543 udp\nh.example 443 tcp' ]]
    rc_is 'a new record gives every remote, in order' 0 "$?"
    [[ $(in_manager endpoints_label $'h.example 1543 udp\nh.example 443 tcp') == 'h.example:1543/UDP + 443/TCP' ]]
    rc_is 'the download box shows HOST:N/UDP + M/TCP' 0 "$?"
    menu '1\nbob\n0\n' >/dev/null
    has 'a profile of today points where the server is' 'vpn.example.com:1194/UDP' "$(menu '6\n1\n1\n0\n')"
    lacks 'and is not called old' 'This file points to' "$(menu '6\n1\n1\n0\n')"
    with_listeners 'local * 1194 udp' 'local * 443 tcp'
    out=$(menu '6\n1\n1\n0\n')
    has 'a UDP profile of a server with both now is old: every remote is compared' \
        'This file points to vpn.example.com:1194/UDP but the server is now vpn.example.com:1194/UDP + 443/TCP' "$out"
    sed -i 's/^remote=.*/remote=remote vpn.example.com 1194/' "$E/clients/$(cn_of bob).share"
    with_listeners 'port 1194' 'proto udp4'
    lacks 'an old record without a protocol matches a UDP server' 'This file points to' "$(menu '6\n1\n1\n0\n')"
}

test_t1_tcp_port_rule() {
    local out
    ports_in_order 1194 1500 1600 1700
    [[ $(in_manager darban_free_port tcp 1600 1500) == 1700 ]]
    rc_is 'never 1194, nor a port to avoid: the link port and the UDP port' 0 "$?"
    ports_in_order 1300 1301
    [[ $(FAKE_BUSY_TCP=1300 in_manager darban_free_port tcp) == 1301 ]]; rc_is 'never a port taken on TCP' 0 "$?"
    ports_in_order 1300
    [[ $(FAKE_BUSY_UDP=1300 in_manager darban_free_port tcp) == 1300 ]]; rc_is 'a port taken on UDP only is free on TCP' 0 "$?"
    : >"$E/shuf-seq"
    [[ $(FAKE_BUSY_TCP=1024 in_manager darban_free_port tcp 1025) == 1026 ]]; rc_is 'without shuf, the first usable one' 0 "$?"
    rm -f "$E/bin/shuf"
    out=$(in_manager darban_free_port tcp)
    (( out >= 1024 && out <= 1999 && out != 1194 )); rc_is 'the real random choice is from 1024 to 1999, never 1194' 0 "$?"

    [[ -z $(LINK_PORT='' in_manager tcp_port_problem 443) ]]; rc_is '443 is accepted' 0 "$?"
    [[ -z $(in_manager tcp_port_problem 4443) ]]; rc_is 'a free port is accepted' 0 "$?"
    [[ $(in_manager tcp_port_problem 1023) == range ]]; rc_is 'below 1024 and not 443 is refused' 0 "$?"
    [[ $(FAKE_BUSY_TCP=4443 in_manager tcp_port_problem 4443) == busy ]]; rc_is 'a taken port is refused' 0 "$?"
    printf 'LINK_PORT=9347\n' >>"$E/cfg/config"
    [[ $(bash -c 'source <(sed "\$d" "$E/manager.sh"); set +eu; load_config; tcp_port_problem 9347' 2>&1) == link ]]
    rc_is 'the link port is refused' 0 "$?"
}

test_t1_settings_protocol_screen() {
    local out before
    template_server
    before=$(cat "$SERVER_CONF")
    openvpn_says 2.7.9
    out=$(menu '7\n2\n\n0\n0\n')
    has 'the screen says TCP is for blocked UDP, not hiding' 'TCP is for networks that block UDP; it does not hide the VPN' "$out"
    has 'UDP only is recommended' '1  UDP only (recommended)' "$out"
    has 'both comes with its order' '3  Both: UDP first, TCP when UDP is blocked' "$out"
    has 'a port can be changed' '4  Change a port' "$out"
    lacks 'port sharing waits for TCP' 'Share the TCP port' "$out"
    has 'Enter cancels' 'Cancelled; nothing changed' "$out"

    # UDP only to TCP only: every profile stops working, so the default is No.
    ports_in_order 1700
    out=$(menu '7\n2\n2\n\n\n0\n0\n')
    has 'the suggestion is a random free port' 'Press Enter to use 1700' "$out"
    has '443 is named where only web ports are open' 'or 443 where only web ports are open' "$out"
    has 'it warns that every profile stops' 'Every profile shared before uses UDP and STOPS WORKING' "$out"
    has 'it names the port to open' 'Open TCP 1700 in your provider firewall BEFORE continuing' "$out"
    [[ $before == "$(cat "$SERVER_CONF")" ]]; rc_is 'Enter at the question keeps server.conf' 0 "$?"
    ports_in_order 1700
    out=$(menu '7\n2\n2\n\n2\n0\n0\n')
    has 'TCP only is applied' 'OpenVPN is listening on TCP 1700' "$out"
    conf_has '^port 1700$' && conf_has '^proto tcp4-server$'; rc_is 'server.conf has port and proto tcp4-server' 0 "$?"
    conf_has 'explicit-exit-notify'; rc_is 'TCP only has no explicit-exit-notify' 1 "$?"
    has 'Settings shows it' 'OpenVPN protocol *       TCP 1700' "$(menu '7\n0\n0\n')"
    has 'with TCP, port sharing is offered' 'Share the TCP port' "$(menu '7\n2\n\n0\n0\n')"

    # Back to UDP only on the port of before: the file is the template again, byte for byte.
    out=$(menu '7\n2\n1\n1194\n2\n0\n0\n')
    has 'TCP to UDP warns too' 'Every profile shared before uses TCP and STOPS WORKING' "$out"
    [[ $before == "$(cat "$SERVER_CONF")" ]]; rc_is 'UDP to TCP and back gives the same server.conf' 0 "$?"

    # UDP only to both: old profiles still work; a TCP port the same as the UDP one is accepted.
    out=$(menu '7\n2\n3\n1194\n2\n0\n0\n')
    has 'old profiles still connect' 'Profiles shared before still connect over UDP' "$out"
    has 'and sharing again gives the fallback' 'for the automatic fallback to TCP' "$out"
    conf_has '^local \* 1194 udp$' && conf_has '^local \* 1194 tcp$'; rc_is 'both is two local lines' 0 "$?"
    conf_has '^port \|^proto '; rc_is 'and no port or proto line' 1 "$?"
    conf_has '^explicit-exit-notify 1$'; rc_is 'both keeps explicit-exit-notify for UDP' 0 "$?"

    # Change a port asks which one with both; the link port and a taken port are refused, 443 is taken.
    printf 'LINK_PORT=9347\n' >>"$E/cfg/config"
    out=$(printf '7\n2\n4\n2\n9347\n5555\n443\n2\n0\n0\n' | FAKE_BUSY_TCP=5555 bash "$E/manager.sh" 2>&1)
    # A prompt shows only in a terminal; the two ports it chooses between show everywhere.
    has 'it asks which port: both are listed' '2  TCP 1194' "$out"
    has 'the link port is refused' 'TCP 9347 is the link port' "$out"
    has 'a taken port is refused with a suggestion' 'Port 5555 is already in use. Suggested:' "$out"
    has 'a TCP change warns about TCP-only profiles' 'Profiles that use TCP only stop working' "$out"
    conf_has '^local \* 443 tcp$'; rc_is '443 is applied' 0 "$?"
    has 'the link port setting refuses the OpenVPN TCP port' 'TCP 443 is the OpenVPN TCP port' "$(menu '7\n4\n443\n0\n0\n')"
    has 'Diagnostics check each listener with its protocol' 'Listening on TCP 443' "$(mgr status)"

    # Both to TCP only, and both with an OpenVPN that is too old.
    out=$(menu '7\n2\n2\n2\n0\n0\n')
    has 'both to TCP warns that automatic profiles connect later' 'Profiles with both connect about 5 seconds later' "$out"
    conf_has '^port 443$' && conf_has '^proto tcp4-server$'; rc_is 'TCP only keeps the TCP port' 0 "$?"
    openvpn_says 2.7.4
    out=$(menu '7\n2\n3\n0\n0\n')
    has 'both needs 2.7.5' 'Both needs OpenVPN 2.7.5 or newer; this server has 2.7.4' "$out"
    conf_has '^local '; rc_is 'and nothing changed' 1 "$?"
    with_listeners 'local * 1194 udp' 'local * 443 tcp'
    has 'Diagnostics say both needs 2.7.5' 'UDP and TCP together need OpenVPN 2.7.5 or newer' "$(mgr status)"
}

test_t1_rollback_when_a_listener_does_not_come() {
    local out before
    template_server
    openvpn_says 2.7.9
    before=$(cat "$SERVER_CONF")
    fail_restart_when 'tcp4-server'
    out=$(menu '7\n2\n2\n4443\n2\n0\n0\n')
    has 'a TCP port that does not come up is rolled back' 'Rolled back' "$out"
    has 'and says nothing changed' 'Nothing was changed' "$out"
    [[ $before == "$(cat "$SERVER_CONF")" ]]; rc_is 'server.conf is exactly as before' 0 "$?"
}

test_t1_restore_accepts_the_three_forms() {
    local out conf=$E/backup-conf rc
    template_server
    restored() { "$E/lib/darban-core" backup conf --conf "$conf" --server-dir "$E/server" --user nobody 2>&1; }
    cp "$SERVER_CONF" "$conf"
    out=$(restored)
    [[ $out == "$(cat "$SERVER_CONF")" ]]; rc_is 'a UDP server is written back byte for byte' 0 "$?"
    sed -i 's/^proto udp4$/proto tcp4-server/' "$conf"
    out=$(restored)
    has 'TCP only keeps proto tcp4-server' $'port 1194\nproto tcp4-server\n' "$out"
    lacks 'and has no explicit-exit-notify' 'explicit-exit-notify' "$out"
    sed -i -e 's/^port 1194$/local * 1194 udp/' -e 's/^proto tcp4-server$/local * 443 tcp/' "$conf"
    printf 'port-share 127.0.0.1 1500 /run/darban-port-share\n' >>"$conf"
    out=$(restored)
    has 'both is two local lines' $'local * 1194 udp\nlocal * 443 tcp\ndev tun' "$out"
    has 'both keeps explicit-exit-notify' 'explicit-exit-notify 1' "$out"
    lacks 'port-share is not restored' 'port-share 127' "$out"
    has 'and says so' 'port-share, is not restored' "$out"
    sed -i 's/^local \* 443 tcp$/local * 1195 udp/' "$conf"
    out=$(restored); rc=$?
    rc_is 'two UDP local lines refuse it' 2 "$rc"
    has 'and say which' 'names udp twice' "$out"
    cp "$SERVER_CONF" "$conf"; printf 'local * 443 tcp\n' >>"$conf"
    out=$(restored); rc=$?
    rc_is 'local with port refuses it' 2 "$rc"
    cp "$SERVER_CONF" "$conf"; printf 'local 0.0.0.0 443 tcp\n' >>"$conf"
    out=$(restored); rc=$?
    rc_is 'a local address refuses it' 2 "$rc"
    cp "$SERVER_CONF" "$conf"; sed -i 's/^proto udp4$/proto tcp6/' "$conf"
    out=$(restored); rc=$?
    rc_is 'an unknown proto refuses it' 2 "$rc"
}

test_t1_port_share_screen() {
    local out
    template_server
    openvpn_says 2.7.9
    with_listeners 'local * 1194 udp' 'local * 443 tcp'
    has 'port sharing is offered while TCP is on' '5  Share the TCP port' "$(menu '7\n2\n\n0\n0\n')"
    has 'it is off by default' 'off (link page on TCP 443)' "$(menu '7\n2\n\n0\n0\n')"
    conf_has '^port-share '; rc_is 'nothing shares the port by default' 1 "$?"
    printf 'port-share 10.0.0.1 80 /tmp\n' >>"$SERVER_CONF"
    has 'a port-share line of someone else is left alone' 'a port-share line this tool did not write' "$(menu '7\n2\n5\n0\n0\n')"
    [[ $(in_manager conf_port_share; echo "rc=$?") == *rc=2 ]]; rc_is 'and is told apart' 0 "$?"
    sed -i '/^port-share /d' "$SERVER_CONF"
    printf 'port-share 127.0.0.1 1500 %s\n' "$E/run/darban-port-share" >>"$SERVER_CONF"
    [[ $(in_manager conf_port_share) == 1500 ]]; rc_is "this tool's line gives the local port of the link page" 0 "$?"
    [[ $(in_manager link_public_port) == 443 ]]; rc_is 'links then use the OpenVPN TCP port' 0 "$?"
    [[ $(in_manager link_listen_port) == 1500 ]]; rc_is 'and the link page listens on its local port' 0 "$?"
    has 'the link port setting says so' 'Links use TCP 443, the port OpenVPN shares with the link page' "$(menu '7\n4\n0\n0\n')"
    # A port change keeps the line; UDP only drops it.
    out=$(menu '7\n2\n4\n2\n4443\n2\n0\n0\n')
    conf_has "^port-share 127.0.0.1 1500 $E/run/darban-port-share$"; rc_is 'a TCP port change keeps port-share' 0 "$?"
    out=$(menu '7\n2\n1\n2\n0\n0\n')
    has 'UDP only ends port sharing, and says so' 'Sharing the TCP port with the link page ends with TCP' "$out"
    conf_has '^port-share '; rc_is 'UDP only has no port-share line' 1 "$?"
}
port_share_leftovers_made() {
    # What turning port-share on sets up beside server.conf, without its line: as after a restore, or a hand edit.
    mkdir -p "$E/units/darban-links.service.d" "$E/run/darban-port-share"
    printf '[Service]\nRestart=on-failure\n' >"$E/units/darban-links.service.d/darban-port-share.conf"
    printf 'd %s 2750 nobody root -\n' "$E/run/darban-port-share" >"$E/tmpfiles/darban-port-share.conf"
}
port_share_leftovers_gone() {
    [[ ! -e $E/units/darban-links.service.d/darban-port-share.conf && ! -e $E/tmpfiles/darban-port-share.conf && ! -e $E/run/darban-port-share ]]
}

test_t1_port_share_leftovers_go() {
    local out fp
    template_server
    port_share_leftovers_made
    has 'Diagnostics warn about a link page set up for a port nothing shares' \
        'The link page is still set up to stay behind a shared TCP port, but server.conf shares none' "$(mgr status)"
    out=$(menu '7\n2\n\n0\n0\n')
    has 'Settings > 2 says it removes them' 'server.conf shares no TCP port, so the link page goes back' "$out"
    port_share_leftovers_gone; rc_is 'and removes the drop-in, the tmpfiles entry and the folder' 0 "$?"
    grep -q 'systemctl disable darban-links.service' "$STUB_LOG"; rc_is 'and the link service is no longer enabled' 0 "$?"
    lacks 'Diagnostics are quiet after that' 'still set up to stay behind a shared TCP port' "$(mgr status)"

    # A restore never brings the port-share line back, so what turning it on set up goes with the restore.
    backed_up_server
    fp=$(ca_fp)
    port_share_leftovers_made
    : >"$STUB_LOG"
    out=$(printf '2\n' | bash "$E/manager.sh" restore "$E/backup.tar" --ca-fingerprint "$fp" 2>&1); rc_is 'the restore succeeds' 0 "$?"
    has 'it is done' 'Restored the backup of' "$out"
    port_share_leftovers_gone; rc_is 'and leaves nothing of port-share behind' 0 "$?"
    grep -q 'systemctl disable darban-links.service' "$STUB_LOG"; rc_is 'and disables the always-on link service' 0 "$?"
}
test_t1_a_port_another_program_takes_rolls_back() {
    # Another program takes the new port as OpenVPN restarts: its socket is there, but it is not OpenVPN's, so the
    # change is rolled back, with UDP as with TCP. Diagnostics name that program.
    local out before
    template_server
    openvpn_says 2.7.9
    before=$(cat "$SERVER_CONF")
    out=$(printf '7\n2\n4\n1500\n2\n0\n0\n' | FAKE_TAKE_ON_RESTART=1500 bash "$E/manager.sh" 2>&1)
    has 'a UDP port another program took is rolled back' 'Rolled back' "$out"
    lacks 'and never called applied' 'OpenVPN is listening on UDP 1500' "$out"
    [[ $before == "$(cat "$SERVER_CONF")" ]]; rc_is 'server.conf is exactly as before' 0 "$?"
    out=$(printf '7\n2\n3\n4443\n2\n0\n0\n' | FAKE_TAKE_ON_RESTART=4443 bash "$E/manager.sh" 2>&1)
    has 'a TCP port another program took is rolled back' 'Rolled back' "$out"
    lacks 'and never called applied' 'OpenVPN is listening on UDP 1194 + TCP 4443' "$out"
    [[ $before == "$(cat "$SERVER_CONF")" ]]; rc_is 'and server.conf is as before' 0 "$?"
    with_listeners 'local * 1194 udp' 'local * 4443 tcp'
    out=$(mgr status)
    has 'Diagnostics name the program on an OpenVPN port' 'nginx holds TCP 4443, so OpenVPN cannot listen there' "$out"
    has 'and the other port is still OpenVPN' 'Listening on UDP 1194' "$out"
}

held_menu() {
    # held_menu <out> <keys> <prompt>: the menu, with the real lock, given <keys>, then left waiting at <prompt>, as a
    # person thinking would, while the test goes on. held_menu_finish <keys> answers it and waits for it to end. Its
    # status lands in <out>.rc. <prompt> is text the screen shows just before its question: read -p shows the question
    # itself only on a terminal.
    rm -f "$E/menu.in"; mkfifo "$E/menu.in"
    ( env PATH="$E/realflock:$PATH" bash "$E/manager.sh" <"$E/menu.in" >"$1" 2>&1; echo "$?" >"$1.rc" ) &
    exec 5>"$E/menu.in"
    printf "$2" >&5
    wait_for "grep -qF -- '$3' '$1' 2>/dev/null"
}
# Written from a subshell: a menu that has already ended would end the runner itself with SIGPIPE.
held_menu_finish() { ( printf "$1" >&5 ) 2>/dev/null; exec 5>&-; wait; }
locked_menu() { printf "$1" | env PATH="$E/realflock:$PATH" bash "$E/manager.sh" 2>&1; }

test_two_sessions_that_change_different_settings_keep_both() {
    # G3 and M24-01, with the real lock: a session that asks a question while another one saves a setting writes only
    # its own when it saves, onto the file read again under the lock, and the other one's change stays.
    real_flock
    held_menu "$E/first.out" '7\n3\n' 'Common values: 1, 6, 24'; rc_is 'the first session asks how long shares last' 0 "$?"
    has 'meanwhile a second session saves another setting' 'Saved: new clients last 100 days' "$(locked_menu '7\n6\n7\n100\n0\n0\n0\n')"
    held_menu_finish '6\n0\n0\n'
    rc_is 'the first session ends well' 0 "$(cat "$E/first.out.rc")"
    has 'and saves its answer' 'Saved: shares expire after 6 hours.' "$(cat "$E/first.out")"
    grep -q '^LINK_HOURS=6$' "$E/cfg/config"; rc_is 'its setting is in the file' 0 "$?"
    grep -q '^CLIENT_CERT_DAYS=100$' "$E/cfg/config"; rc_is 'and so is the one the second session saved meanwhile' 0 "$?"
    # The other way round: a second session changes the setting the first one saved before it.
    held_menu "$E/second.out" '7\n6\n7\n' 'How long a new client profile works.'; rc_is 'a session asks for the client lifetime' 0 "$?"
    has 'meanwhile another one saves how long shares last' 'Saved: shares expire after 12 hours.' "$(locked_menu '7\n3\n12\n0\n0\n')"
    held_menu_finish '200\n0\n0\n0\n'
    rc_is 'that session ends well' 0 "$(cat "$E/second.out.rc")"
    has 'and saves its answer' 'Saved: new clients last 200 days' "$(cat "$E/second.out")"
    grep -q '^CLIENT_CERT_DAYS=200$' "$E/cfg/config"; rc_is 'its setting is in the file' 0 "$?"
    grep -q '^LINK_HOURS=12$' "$E/cfg/config"; rc_is 'and the other change stays' 0 "$?"
    [[ $(grep -c '^LINK_HOURS=' "$E/cfg/config") == 1 && $(grep -c '^CLIENT_CERT_DAYS=' "$E/cfg/config") == 1 ]]
    rc_is 'each setting is in the file once' 0 "$?"
}

test_the_daily_lists_keep_a_change_made_during_their_download() {
    # G3 and M24-01, with the real lock: the job of darban-geo.timer reads the settings, then downloads without the
    # lock. An address blocked in the menu during the download stays blocked, in the settings and in NAT, once the job
    # has loaded the new lists.
    local nat=$E/cfg/nat.nft out
    built_server
    geo_source 600
    has 'Iran is blocked first' 'Saved: blocked countries Iran.' "$(menu '7\n7\n1\n1\n2\n0\n0\n0\n')"
    real_flock
    # The download waits on a pipe until the test writes the list into it.
    mv "$E/geo-src/text/ir.txt" "$E/ir.saved"
    mkfifo "$E/geo-src/text/ir.txt"
    ( env PATH="$E/realflock:$PATH" bash "$E/manager.sh" geo-update </dev/null >"$E/geo.out" 2>&1; echo "$?" >"$E/geo.out.rc" ) &
    wait_for 'grep -q "Downloading the list of Iran" "$E/geo.out" 2>/dev/null'; rc_is 'the daily job is downloading' 0 "$?"
    out=$(locked_menu '7\n7\n3\n1.2.3.4\n0\n0\n0\n')
    has 'meanwhile the menu blocks an address, without waiting for the job' 'Blocked: 1.2.3.4/32' "$out"
    timeout 20 sh -c 'cat "$1" > "$2"' _ "$E/ir.saved" "$E/geo-src/text/ir.txt"; rc_is 'the job reads the list' 0 "$?"
    wait
    rc_is 'the daily job ends well' 0 "$(cat "$E/geo.out.rc")"
    has 'and loads the new list' 'The lists are up to date: Iran 601 ranges' "$(cat "$E/geo.out")"
    grep -q '^BLOCK_EXTRA=1.2.3.4/32$' "$E/cfg/config"; rc_is 'the address the menu blocked is still saved' 0 "$?"
    grep -q '^BLOCK_COUNTRIES=ir$' "$E/cfg/config"; rc_is 'and so is the country' 0 "$?"
    grep -q '1\.2\.3\.4/32' "$nat"; rc_is 'NAT still refuses the address' 0 "$?"
    grep -q '37\.1\.0\.0/24' "$nat"; rc_is 'and the ranges of Iran' 0 "$?"
}

claim_held() {
    # claim_held <url>: a download of the link that stops half way through its claim, as a slow disk would: the
    # profile is a pipe, written only once $E/go exists. Returns once the link service has it open, which it does
    # holding the lock of the link files. The answer lands in $E/claim.code and $E/claim.data.
    local token=${1##*/} key
    key=$(printf '%s' "$token" | sha256sum | awk '{print $1}')
    mv "$E/links/$key.ovpn" "$E/profile.saved"
    mkfifo "$E/links/$key.ovpn"
    rm -f "$E/go" "$E/opened" "$E/claim.code" "$E/claim.data"
    ( : >"$E/opened"; while [[ ! -e $E/go ]]; do sleep 0.1; done; cat "$E/profile.saved" ) >"$E/links/$key.ovpn" &
    ( web -o "$E/claim.data" -w '%{http_code}' "$1/file" >"$E/claim.code" ) &
    wait_for '[[ -e $E/opened ]]' && return 0
    # The service never opened the profile: the writer is let go, so the test goes on instead of waiting for ever.
    : > "$E/go"; : <"$E/links/$key.ovpn"; wait
    return 1
}

test_a_claim_and_a_cancel_or_revocation_of_its_link_take_turns() {
    # G3 and CODE-03, with the real locks: a download that has begun to claim a link holds the link files, and a cancel
    # in menu 6, or a revocation, waits for it; its record then goes with the link and is never written back.
    local url kind keys
    start_links_stub
    real_flock
    for kind in cancel revoke; do
        url=$(new_link alice)
        [[ -n $url ]]; rc_is "$kind: a link is made" 0 "$?"
        claim_held "$url"; rc_is "$kind: a download claims it" 0 "$?"
        if [[ $kind == cancel ]]; then keys='6\n1\n2\n0\n'; else keys='4\nalice\nalice\n0\n'; fi
        # The status of the round before must not be taken for this one's.
        rm -f "$E/change.out" "$E/change.out.rc"
        ( locked_menu "$keys" >"$E/change.out"; echo "$?" >"$E/change.out.rc" ) &
        sleep 1.5
        if [[ -e $E/change.out.rc ]]; then
            result 0 "$kind: it waits for the download (it ended with $(cat "$E/change.out.rc"))"
            ls -la "$E/links" | sed 's/^/    | /'
            scrub <"$E/change.out" | sed 's/^/    | /' | tail -30
        else
            result 1 "$kind: it waits for the download"
        fi
        ok_if "$kind: and has not removed the link yet" test -n "$(find "$E/links" -name '*.meta')"
        : > "$E/go"
        wait
        rc_is "$kind: the download gets the profile" 200 "$(cat "$E/claim.code")"
        cmp -s "$E/claim.data" "$E/profile.saved"; rc_is "$kind: whole" 0 "$?"
        if [[ $kind == cancel ]]; then
            has 'the cancel then goes on' 'cancelled' "$(cat "$E/change.out")"
        else
            has 'the revocation then goes on' 'alice is revoked' "$(cat "$E/change.out")"
        fi
        ok_if "$kind: no record of the link is written back" test -z "$(find "$E/links" -name '*.meta')"
        ok_if "$kind: and no file of it is left" test -z "$(find "$E/links" "$E/link-urls" -name '*.ovpn' -o -name '*.url' -o -name '*.tmp')"
        [[ $(web -o /dev/null -w '%{http_code}' "$url") == 410 ]]; rc_is "$kind: the link is gone" 0 "$?"
    done
}

test_a_claim_whose_record_cannot_be_written_is_refused() {
    # CODE-03: a download whose record cannot be written gets an answer, the one of a link that is gone, instead of a
    # connection closed without one, and the record stays as it was.
    local url key before
    start_links_stub
    url=$(new_link alice)
    key=$(printf '%s' "${url##*/}" | sha256sum | awk '{print $1}')
    before=$(sha256sum < "$E/links/$key.meta")
    # A folder where the record's temp file goes: it cannot be written.
    mkdir "$E/links/$key.tmp"
    rc_is 'the download is refused as gone' 410 "$(link_code "$url/file")"
    grep -q 'link record not written, download refused: alice' "$E/links.log"; rc_is 'and the journal says why' 0 "$?"
    rc_is 'the record is unchanged' "$before" "$(sha256sum < "$E/links/$key.meta")"
    rmdir "$E/links/$key.tmp"
    stop_links_stub
}

# ---------- G4: one profile writer, the endpoint list and the engine boundary ----------
golden_profile() {
    # golden_profile <fixture> <ID> <name> [share]: the profile the tool wrote before the engine boundary, for this
    # fake server, from tests/fixtures: each placeholder line is what it stands for, @NAME@ the name the profile is
    # offered under, here the client's name, and @SHARE@ the share given. The certificate and key are the ID's.
    local line
    while IFS= read -r line; do
        case $line in
            @CA@) openssl x509 -in "$PKI/ca.crt" -outform PEM ;;
            @CERT@) openssl x509 -in "$PKI/issued/$2.crt" -outform PEM ;;
            @KEY@) cat -- "$PKI/private/$2.key" ;;
            @TLS@) cat -- "$E/server/tls-crypt.key" ;;
            *) line=${line//@NAME@/$3}; printf '%s\n' "${line//@SHARE@/${4:-}}" ;;
        esac
    done <"$HERE/fixtures/$1"
}
same_profile() {
    # same_profile <check> <fixture> <name> [share]: the profile of the client called <name> is the fixture, byte for
    # byte. Its file is named by its ID (#110).
    local id
    id=$(cn_of "$3")
    if cmp -s <(golden_profile "$2" "$id" "$3" "${4:-}") "$E/clients/$id.ovpn"; then result 1 "$1"; return; fi
    result 0 "$1"
    diff <(golden_profile "$2" "$id" "$3" "${4:-}" | scrub) <(scrub <"$E/clients/$id.ovpn") | head -20 | sed 's/^/    | /'
}
test_g4_profiles_are_as_before() {
    with_listeners 'port 1194' 'proto udp4'
    menu '1\nudpgold\n0\n' >/dev/null
    same_profile 'UDP only: the profile is the one of before, byte for byte' profile-udp.txt udpgold
    with_listeners 'port 443' 'proto tcp4-server'
    menu '1\ntcpgold\n0\n' >/dev/null
    same_profile 'TCP only: the profile is the one of before, byte for byte' profile-tcp.txt tcpgold
    with_listeners 'local * 1543 udp' 'local * 443 tcp'
    menu '1\nbothgold\n0\n' >/dev/null
    same_profile 'both: the profile is the one of before, byte for byte' profile-both.txt bothgold
    with_listeners 'port 1194' 'proto udp4'
    echo 'SHARE_ID_IN_PROFILE=yes' >> "$E/cfg/config"
    menu '1\nsharegold\n0\n' >/dev/null
    same_profile 'with the share in the profile: the one of before, byte for byte' profile-share.txt sharegold \
        "$(sed -n 's/^share_id=//p' "$E/clients/$(cn_of sharegold).share")"
    [[ ! -e $E/cfg/endpoints ]]; rc_is 'this server has no stored endpoint list' 0 "$?"
}
test_g4_profile_refuses_control_characters() {
    local value before out rc forged=$E/clients/forged.ovpn good=$'vpn.example.com 1194 udp' ciphers=AES-256-GCM
    with_listeners 'port 1194' 'proto udp4'
    menu '1\ng4user\n0\n' >/dev/null
    before=$(cksum <"$E/clients/$(cn_of g4user).ovpn")
    # A client or profile name with a line break, a carriage return or another control character: nothing is written.
    for value in $'x\nup /bin/sh' $'x\r\nscript-security 2' $'x\x01up' $'g4user\nup /bin/sh'; do
        out=$(in_manager write_profile "$value" yes); rc=$?
        rc_is "the name $(printf '%q' "$value") is refused" 1 "$rc"
        has 'and says why' 'The profile was not written' "$out"
    done
    # A name with a control character: g4user's own files have a random ID, which may begin with x.
    [[ -z $(find "$E/clients" -maxdepth 1 \( -name '*[[:cntrl:]]*' -o -name '.profile.*' \) -print) ]]
    rc_is 'no profile and no temporary file was left' 0 "$?"
    [[ $(cksum <"$E/clients/$(cn_of g4user).ovpn") == "$before" ]]; rc_is "g4user's profile is as it was" 0 "$?"
    out=$(in_manager write_profile 'مریم' yes)
    rc_is 'a Persian name never reaches a directive' 1 "$?"
    has 'it is not a client name' 'is not a client name' "$out"
    # Every other value that reaches the file: the endpoints, the ciphers and the share.
    for value in $'vpn.example.com 1194 udp\nup /bin/sh' $'vpn.example.com 1194 udp\r\nscript-security 2' $'vpn.example.com\x0b 1194 udp'; do
        in_manager engine_profile_write "$forged" g4user "$value" "$ciphers" >/dev/null; rc=$?
        rc_is "the endpoint $(printf '%q' "$value") is refused" 1 "$rc"
    done
    for value in $'AES-256-GCM\nup /bin/sh' $'AES-256-GCM\r\nscript-security 2' $'AES-256-GCM\x1b'; do
        in_manager engine_profile_write "$forged" g4user "$good" "$value" >/dev/null; rc=$?
        rc_is "the cipher list $(printf '%q' "$value") is refused" 1 "$rc"
    done
    for value in $'0123456789abcdef\nup /bin/sh' $'0123456789abcdef\r\nscript-security 2' $'0123456789abcde\x7f'; do
        in_manager engine_profile_write "$forged" g4user "$good" "$ciphers" "$value" >/dev/null; rc=$?
        rc_is "the share $(printf '%q' "$value") is refused" 1 "$rc"
    done
    [[ ! -e $forged ]]; rc_is 'and no file was written for any of them' 0 "$?"
    # The address of the server, and a stored endpoint list.
    printf 'vpn.example.com\r\nup /bin/sh\n' >"$E/cfg/domain"
    in_manager write_profile g4user yes >/dev/null; rc_is 'an address with a carriage return is refused' 1 "$?"
    echo vpn.example.com >"$E/cfg/domain"
    printf '1 direct vpn.example.com 1194 udp\r\n' >"$E/cfg/endpoints"
    in_manager write_profile g4user yes >/dev/null; rc_is 'an endpoint row with a carriage return is refused' 1 "$?"
    rm -f -- "$E/cfg/endpoints"
    [[ $(cksum <"$E/clients/$(cn_of g4user).ovpn") == "$before" ]]; rc_is "g4user's profile is still as it was" 0 "$?"
    [[ -z $(find "$E/clients" -maxdepth 1 -name '.profile.*' -print) ]]; rc_is 'no temporary file was left' 0 "$?"
    # The finished file holds allowed directives only.
    in_manager profile_allowed "$E/clients/$(cn_of g4user).ovpn" >/dev/null; rc_is 'a profile of the tool has allowed lines only' 0 "$?"
    sed '/^verb 3$/a up /bin/sh' "$E/clients/$(cn_of g4user).ovpn" >"$E/forged.ovpn"
    in_manager profile_allowed "$E/forged.ovpn" >/dev/null; rc_is 'an up directive is not allowed' 1 "$?"
    { cat -- "$E/clients/$(cn_of g4user).ovpn"; printf 'verb 3\r\n'; } >"$E/forged.ovpn"
    in_manager profile_allowed "$E/forged.ovpn" >/dev/null; rc_is 'nor a carriage return' 1 "$?"
    sed '/^<\/ca>$/i script-security 2' "$E/clients/$(cn_of g4user).ovpn" >"$E/forged.ovpn"
    in_manager profile_allowed "$E/forged.ovpn" >/dev/null; rc_is 'nor a directive inside a block' 1 "$?"
}
test_g4_endpoint_list() {
    local profile
    with_listeners 'port 1194' 'proto udp4'
    [[ $(in_manager endpoint_list vpn.example.com) == '1 direct vpn.example.com 1194 udp' ]]
    rc_is 'without a stored list: one direct row' 0 "$?"
    with_listeners 'local * 1543 udp' 'local * 443 tcp'
    [[ $(in_manager endpoint_list vpn.example.com) == $'1 direct vpn.example.com 1543 udp\n2 direct vpn.example.com 443 tcp' ]]
    rc_is 'both: a direct row for each listener, UDP first' 0 "$?"
    printf '%s\n' '# the relay first' '2 direct vpn.example.com 1543 udp' '1 relay relay.example.net 8443 tcp' >"$E/cfg/endpoints"
    [[ $(in_manager server_endpoints vpn.example.com) == $'relay.example.net 8443 tcp\nvpn.example.com 1543 udp' ]]
    rc_is 'a stored list goes by its order, and a relay keeps a port of its own' 0 "$?"
    menu '1\nrelayed\n0\n' >/dev/null
    profile=$(cat "$E/clients/$(cn_of relayed).ovpn")
    has 'the profile tries the relay first' $'remote relay.example.net 8443 tcp4\nremote vpn.example.com 1543 udp4\n' "$profile"
    has 'its record keeps both' 'remote=remote relay.example.net 8443 tcp;remote vpn.example.com 1543 udp' "$(cat "$E/clients/$(cn_of relayed).share")"
    printf '1 relay relay.example.net 8443 tcp\n1 direct vpn.example.com 1543 udp\n' >"$E/cfg/endpoints"
    in_manager endpoint_list vpn.example.com >/dev/null; rc_is 'two rows of one order are refused' 1 "$?"
    printf '1 bridge relay.example.net 8443 tcp\n' >"$E/cfg/endpoints"
    in_manager endpoint_list vpn.example.com >/dev/null; rc_is 'a kind other than direct or relay is refused' 1 "$?"
    printf '1 relay relay.example.net 70000 tcp\n' >"$E/cfg/endpoints"
    in_manager endpoint_list vpn.example.com >/dev/null; rc_is 'a port out of range is refused' 1 "$?"
    printf '# nothing\n' >"$E/cfg/endpoints"
    in_manager endpoint_list vpn.example.com >/dev/null; rc_is 'a stored list without a row is refused' 1 "$?"
}

# ---------- G15: long-running jobs ----------
job_core_t() { "$E/lib/darban-core" job "$1" --dir "$E/varlib/jobs" "${@:2}"; }
job_id_of() { sed -n 's/.*Started job \([0-9a-f]\{32\}\).*/\1/p' <<<"$1"; }
job_with() {
    # job_with <override> <ID> <kind>: runs a job's process in a manager where the action of the kind is the function
    # <override>, defined here: what the action says, as it would say it, and how it ends.
    bash -c 'source <(sed "\$d" "$E/manager.sh"); set +eu; load_config; eval "$1"; job_run "$2" "$3"' _ "$1" "$2" "$3" 2>&1 </dev/null
}
test_g15_a_job_starts_in_its_own_unit_and_its_state_outlives_its_caller() {
    local out id rc
    out=$(mgr job start geo.refresh); rc=$?
    rc_is 'a job is started' 0 "$rc"
    id=$(job_id_of "$out")
    [[ $id =~ ^[0-9a-f]{32}$ ]]; rc_is 'its ID is 32 hexadecimal digits' 0 "$?"
    has 'it is a transient unit of its own' "--unit=darban-job-$id" "$(cat "$STUB_LOG")"
    has 'the unit runs darban job run' "job run $id geo.refresh" "$(cat "$STUB_LOG")"
    has 'it waits to run' '"state":"queued"' "$(mgr job get "$id" --json)"
    out=$(bash "$E/manager.sh" job run "$id" geo.refresh 2>&1 </dev/null); rc=$?
    rc_is 'its process ends well' 0 "$rc"
    # Another process, after the first is gone.
    out=$(mgr job get "$id" --json); rc=$?
    rc_is 'it is read by another process' 0 "$rc"
    has 'as done' '"state":"done"' "$out"
    has 'of the kind it was started as' '"kind":"geo.refresh"' "$out"
    has 'with its last lines' 'No country is blocked' "$out"
    has 'step 1 of 1, and the percent known at the end' '"step":1,"steps":1,"percent":100' "$out"
    has 'the document says which it is' '"kind":"job"' "$out"
    [[ $(job_core_t get --id "$id" | awk -F '\t' '$1 == "actor" {print $2}') == "${SUDO_USER:-root}" ]]; rc_is 'the actor is the user that ran sudo, or root' 0 "$?"
    ok_if 'its file is private' test "$(stat -c %a "$E/varlib/jobs/$id.json")" = 600
    has 'the list has it' "$id" "$(mgr job list)"
    has 'and the list by state' "$id" "$(mgr job list --state "done")"
    lacks 'not under another state' "$id" "$(mgr job list --state failed)"
    out=$(bash "$E/manager.sh" job run "$id" geo.refresh 2>&1 </dev/null); rc_not0 'a job that ended is not run again' "$?"
}
test_g15_a_job_that_was_running_at_a_boot_is_interrupted_never_done() {
    local id out
    id=$(job_core_t new --kind backup.now --actor root --gen '' --steps 1)
    job_core_t begin --id "$id"
    # Nothing holds the run file of the job, as after a boot: its process is gone and never said how it ended.
    out=$(mgr job get "$id" --json)
    has 'it is interrupted' '"state":"interrupted"' "$out"
    lacks 'not done' '"state":"done"' "$out"
    has 'with the time it ended' '"ended":' "$out"
    has 'and the list says so' "$id" "$(mgr job list --state interrupted)"
    # Interrupted for good: a late word from nobody changes nothing, and the next job may start.
    job_core_t finish --id "$id" --text 'done after all'
    has 'it stays interrupted' '"state":"interrupted"' "$(mgr job get "$id" --json)"
    mgr job start geo.refresh >/dev/null; rc_is 'the next job starts' 0 "$?"
}
test_g15_a_second_job_gets_busy() {
    local out rc id
    out=$(mgr job start geo.refresh); rc_is 'the first job starts' 0 "$?"
    id=$(job_id_of "$out")
    out=$(mgr job start backup.now); rc=$?
    rc_is 'a second is refused' 1 "$rc"
    has 'as busy, in words' 'Another job is running' "$out"
    out=$(mgr job start dns.refresh --json); rc=$?
    rc_is 'with --json too' 1 "$rc"
    has 'the reason is busy' '"reason":"busy"' "$out"
    has 'the status failed' '"status":"failed"' "$out"
    [[ $(job_core_t list | wc -l) == 1 ]]; rc_is 'no second job was made' 0 "$?"
    bash "$E/manager.sh" job run "$id" geo.refresh >/dev/null 2>&1 </dev/null
    out=$(mgr job start dns.refresh --json); rc=$?
    rc_is 'when the first has ended, one starts' 0 "$rc"
    has 'its document is a result' '"command":"job start"' "$out"
    has 'with the record of the job' '"what":"dns.refresh"' "$out"
}
test_g15_a_job_never_shows_a_token_or_a_link_address() {
    local out id token
    token=$(printf 'ab%.0s' {1..32})
    id=$(job_id_of "$(mgr job start geo.refresh)")
    out=$(job_with 'act_update_lists() { info "Link: https://vpn.example.com:8443/'"$token"'"; say "token='"$token"'"; say "plain '"$token"' word"; say "http://203.0.113.7/x"; say "fine line"; }' "$id" geo.refresh)
    out=$(mgr job get "$id" --json)
    has 'the job is done' '"state":"done"' "$out"
    has 'a line that is fine is kept' 'fine line' "$out"
    has 'a link is said to be one' '[link]' "$out"
    lacks 'no token' "$token" "$out"
    lacks 'no address of a link' 'https://' "$out"
    lacks 'nor any other address' '203.0.113.7' "$out"
    out=$(mgr job get "$id")
    lacks 'nor in what a person reads' "$token" "$out"
}
test_g15_a_failed_job_says_why_with_a_code() {
    local id out
    id=$(job_id_of "$(mgr job start backup.now)")
    out=$(job_with 'act_backup_now() { fail "Nothing was made: the disk is full."; return "$ACT_UNAVAILABLE"; }' "$id" backup.now); rc_is 'its process fails' 1 "$?"
    out=$(mgr job get "$id" --json)
    has 'the job failed' '"state":"failed"' "$out"
    has 'with the code of api/v1' '"code":"unavailable"' "$out"
    has 'and its last line as the reason' 'the disk is full' "$out"
    mgr job start geo.refresh >/dev/null; rc_is 'the next job starts' 0 "$?"
}
test_g15_an_update_job_finishes_after_darban_core_is_replaced() {
    local id out rc gen_manager=$E/manager-gen.sh
    # A manager with a generation, as an install makes it, and the installed one with the same.
    mkdir -p "$E/sbin"
    printf "DARBAN_GEN='g1:0'\n" >"$E/sbin/darban"
    sed "s/^DARBAN_GEN=''\$/DARBAN_GEN='g1:0'/" "$E/manager.sh" >"$gen_manager"
    grep -q "^DARBAN_GEN='g1:0'" "$gen_manager"; rc_is 'the manager has a generation' 0 "$?"
    cp "$E/lib/darban-core" "$E/darban-core.orig"
    # The update replaces darban-core and the generation, each by one rename, as an install does.
    cat >"$E/lib/get.sh" <<GET
#!/usr/bin/env bash
printf '#!/usr/bin/env bash\necho "\$*" >>$E/core-calls\nexec $E/darban-core.orig "\$@"\n' >$E/lib/.darban-core.new
chmod 755 $E/lib/.darban-core.new
mv -f $E/lib/.darban-core.new $E/lib/darban-core
printf "DARBAN_GEN='g2:0'\n" >$E/sbin/.darban.new
mv -f $E/sbin/.darban.new $E/sbin/darban
GET
    out=$(bash "$gen_manager" job start update.run 9.9.9 2>&1 </dev/null); rc=$?
    rc_is 'the update job starts' 0 "$rc"
    id=$(job_id_of "$out")
    [[ $(job_core_t get --id "$id" --json | grep -o '"id"' | wc -l) == 1 ]]; rc_is 'it is one job' 0 "$?"
    out=$(bash "$gen_manager" job run "$id" update.run 9.9.9 2>&1 </dev/null); rc=$?
    rc_is 'its process ends well, though its files were replaced' 0 "$rc"
    lacks 'the generation check did not refuse it' 'Darban was updated' "$out"
    ok_if 'darban-core was replaced' grep -q 'darban-core.orig' "$E/lib/darban-core"
    ok_if 'the new darban-core wrote how the job ended' grep -q '^job finish ' "$E/core-calls"
    out=$(mgr job get "$id" --json)
    has 'the job is done' '"state":"done"' "$out"
    has 'with the version it installed' 'updated 9.9.9' "$out"
    # The check is there: a lock taken by a process of the old generation is refused.
    out=$(bash -c 'source <(sed "\$d" "$1"); set +eu; ca_lock' _ "$gen_manager" 2>&1 </dev/null); rc=$?
    rc_not0 'an old process cannot take the CA lock' "$rc"
    has 'and is told to start again' 'Darban was updated' "$out"
}
test_g15_a_restore_job_is_the_restore_with_its_journal() {
    local out id fp rc
    template_server
    backup_key_set
    menu '1\nbob\n0\n' >/dev/null
    (cd "$E" && opened_backup "$E/backup.tar")
    fp=$(ca_fp)
    out=$(mgr restore "$E/backup.tar" --ca-fingerprint "$fp" --confirmed); rc=$?
    rc_is 'the confirmation of a job is refused anywhere else' 2 "$rc"
    has 'and says what takes it' 'darban job start restore.run' "$out"
    mgr job start restore.run "$E/backup.tar" >/dev/null; rc_is 'a restore job needs the fingerprint' 2 "$?"
    mgr job start restore.run "$E/backup.tar" --ca-fingerprint abc >/dev/null; rc_is 'and a fingerprint' 2 "$?"
    mgr job start restore.run backup.tar --ca-fingerprint "$fp" >/dev/null; rc_is 'and a full path' 2 "$?"
    out=$(mgr job start restore.run "$E/backup.tar" --ca-fingerprint "$fp"); rc_is 'the job starts' 0 "$?"
    id=$(job_id_of "$out")
    has 'with four steps' '"steps":4' "$(mgr job get "$id" --json)"
    out=$(bash "$E/manager.sh" job run "$id" restore.run "$E/backup.tar" --ca-fingerprint "$fp" 2>&1 </dev/null); rc=$?
    rc_is 'the restore job ends well' 0 "$rc"
    out=$(mgr job get "$id" --json)
    has 'it is done' '"state":"done"' "$out"
    has 'at step 4 of 4' '"step":4,"steps":4' "$out"
    has 'with the restore of the backup as its result' 'restored ' "$out"
    ok_if 'no journal is left' test ! -e "$E/varlib/restore.journal"
    ok_if 'what the restore replaced is kept, as for any restore' test -n "$(find "$E/pki-backups" -maxdepth 1 -name 'pre-restore-*' | head -n 1)"
}
test_g15_a_job_keeps_who_asked_and_a_stale_generation_is_refused() {
    local out id rc
    mkdir -p "$E/sbin"
    printf "DARBAN_GEN='g2:0'\n" >"$E/sbin/darban"
    # The command line: the user that ran sudo, under the generation of its own process.
    id=$(job_id_of "$(SUDO_USER=alice mgr job start geo.refresh)")
    has 'a job of the command line is of the user that ran sudo' '"actor":"alice"' "$(mgr job get "$id" --json)"
    job_with 'logger() { echo "logger $*" >>"$STUB_LOG"; }; act_update_lists() { audit "the lists"; }' "$id" geo.refresh >/dev/null
    has 'the audit of its unit names them, though it has no SUDO_USER' 'by alice: the lists' "$(cat "$STUB_LOG")"
    id=$(job_id_of "$(env -u SUDO_USER bash "$E/manager.sh" job start geo.refresh 2>&1)")
    has 'and of root, run as root itself' '"actor":"root"' "$(env -u SUDO_USER bash "$E/manager.sh" job get "$id" --json)"
    job_with 'act_update_lists() { :; }' "$id" geo.refresh >/dev/null
    # The machine interface says who it accepted, and the install it accepted the request under.
    out=$(mgr job start --actor person:0b8e4f2a --gen g1:0 --json geo.refresh); rc=$?
    rc_is 'a request accepted before an update is refused' 1 "$rc"
    has 'as the other writers refuse it' 'Darban was updated' "$out"
    has 'with their reason' '"reason":"error"' "$out"
    lacks 'and no job is made' 'person:0b8e4f2a' "$(mgr job list --json)"
    out=$(mgr job start --actor person:0b8e4f2a --gen g2:0 geo.refresh); rc_is 'a fresh one is taken' 0 "$?"
    id=$(job_id_of "$out")
    has 'for the person' '"actor":"person:0b8e4f2a"' "$(mgr job get "$id" --json)"
    has 'and a person reads it' 'person:0b8e4f2a' "$(mgr job get "$id")"
    job_with 'act_update_lists() { :; }' "$id" geo.refresh >/dev/null
    id=$(job_id_of "$(mgr job start --actor program:5c1d2e3f --gen g2:0 geo.refresh)")
    has 'or for the program that asked for itself' '"actor":"program:5c1d2e3f"' "$(mgr job get "$id" --json)"
    for out in alice service:shop program: 'program:a b'; do
        mgr job start --actor "$out" geo.refresh >/dev/null; rc_is "an actor of another form is a mistake: $out" 2 "$?"
    done
    mgr job get "$id" --actor root >/dev/null; rc_is 'and only a start takes one' 2 "$?"
}
test_g15_a_job_that_did_part_of_its_work_is_partial() {
    local id out rc
    built_server
    geo_source 600
    geo_source 600 cn 45
    echo 'BLOCK_COUNTRIES=ir cn' >>"$E/cfg/config"
    mgr geo-update >/dev/null; rc_is 'both lists are there' 0 "$?"
    rm -f "$E/geo-src/text/cn.txt"
    id=$(job_id_of "$(mgr job start geo.refresh)")
    bash "$E/manager.sh" job run "$id" geo.refresh >/dev/null 2>&1 </dev/null; rc_is 'its process says part was done' 3 "$?"
    out=$(mgr job get "$id" --json)
    has 'one list of two: partial' '"state":"partial"' "$out"
    has 'it says what was not done' 'Not every list was updated: 1 of 2 was' "$out"
    has 'and names it' 'partial list cn it was not updated' "$out"
    lacks 'it has no code of a failure' '"code"' "$out"
    has 'a person reads it too' 'partial' "$(mgr job get "$id")"
    has 'and it is listed by its state' "$id" "$(mgr job list --state partial)"
    rm -f "$E/geo-src/text/ir.txt"
    id=$(job_id_of "$(mgr job start geo.refresh)")
    bash "$E/manager.sh" job run "$id" geo.refresh >/dev/null 2>&1 </dev/null
    has 'no list at all: failed, since nothing changed' '"state":"failed"' "$(mgr job get "$id" --json)"
    # acme.sh got the certificate and could not put it in its folder: it was issued, so this is not "failed".
    id=$(job_id_of "$(mgr job start cert.get)")
    job_with 'domain() { echo vpn.example.com; }; le_cert_get() { LCG_WHY=not_kept LCG_CLIENT=acme.sh; return "$ACT_PARTIAL"; }' "$id" cert.get >/dev/null
    out=$(mgr job get "$id" --json)
    has 'cert.get: partial' '"state":"partial"' "$out"
    has 'told apart by its fact' '"reason":"not_kept"' "$out"
    has 'and by its words' 'could not be kept in its folder' "$out"
    # An update that stops after it replaced a file of the tool.
    mkdir -p "$E/sbin"
    printf 'old\n' >"$E/sbin/darban"
    printf '#!/usr/bin/env bash\necho new >%q\nexit 1\n' "$E/sbin/darban" >"$E/lib/get.sh"
    id=$(job_id_of "$(mgr job start update.run 9.9.9)")
    bash "$E/manager.sh" job run "$id" update.run 9.9.9 >/dev/null 2>&1 </dev/null
    out=$(mgr job get "$id" --json)
    has 'update.run: partial' '"state":"partial"' "$out"
    has 'and says so' 'after it had replaced files of this tool' "$out"
    printf '#!/usr/bin/env bash\nexit 1\n' >"$E/lib/get.sh"
    id=$(job_id_of "$(mgr job start update.run 9.9.9)")
    bash "$E/manager.sh" job run "$id" update.run 9.9.9 >/dev/null 2>&1 </dev/null
    has 'one that replaced nothing failed' '"state":"failed"' "$(mgr job get "$id" --json)"
}
test_g15_a_restore_job_whose_cleanup_did_not_finish_is_partial() {
    local out id fp
    template_server
    backup_key_set
    menu '1\nbob\n0\n' >/dev/null
    (cd "$E" && opened_backup "$E/backup.tar")
    fp=$(ca_fp)
    id=$(job_id_of "$(mgr job start restore.run "$E/backup.tar" --ca-fingerprint "$fp")")
    env DARBAN_TEST_RESTORE_FAIL=keep-pki bash "$E/manager.sh" job run "$id" restore.run "$E/backup.tar" --ca-fingerprint "$fp" >/dev/null 2>&1 </dev/null
    out=$(mgr job get "$id" --json)
    has 'the restore is done and its cleanup is not: partial' '"state":"partial"' "$out"
    has 'it says what was not done' 'the cleanup is unfinished' "$out"
    ok_if 'the journal stays' test -e "$E/varlib/restore.journal"
}
test_g15_the_commands_of_a_job_are_checked_before_anything_is_made() {
    local out
    out=$(mgr job start nothing); rc_is 'a kind that is not one' 2 "$?"
    has 'is said' 'No such kind of job' "$out"
    mgr job start geo.refresh now >/dev/null; rc_is 'an argument a kind does not take' 2 "$?"
    mgr job start update.run 1.2 >/dev/null; rc_is 'a version that is not one' 2 "$?"
    mgr job start >/dev/null; rc_is 'no kind' 2 "$?"
    mgr job list --state sleeping >/dev/null; rc_is 'a state that is not one' 2 "$?"
    mgr job get ffffffffffffffffffffffffffffffff >/dev/null; rc_is 'a job that is not there' 1 "$?"
    out=$(mgr job get ffffffffffffffffffffffffffffffff --json); rc_is 'also as JSON' 1 "$?"
    has 'with the reason not_found' '"reason":"not_found"' "$out"
    mgr job get '../x' >/dev/null; rc_is 'an ID that is not an ID' 1 "$?"
    has 'no job is nothing' 'No job.' "$(mgr job list)"
    has 'and an empty list as JSON' '"jobs":[]' "$(mgr job list --json)"
    [[ ! -e $E/varlib/jobs/.start.lock ]] || [[ -z $(job_core_t list) ]]; rc_is 'nothing was made by those' 0 "$?"
    mgr job run ffffffffffffffffffffffffffffffff geo.refresh >/dev/null; rc_not0 'a job that was never made is not run' "$?"
    FAIL_SYSTEMD_RUN=1 mgr job start geo.refresh >/dev/null; rc_is 'a unit that cannot start fails the job at once' 1 "$?"
    has 'and it is failed, not left waiting' '"state":"failed"' "$(mgr job list --json)"
    mgr job start geo.refresh >/dev/null; rc_is 'so the next one is not busy' 0 "$?"
}

# ---------- G16: plan, apply, and confirm or roll back ----------
g16_plan() {
    # g16_plan <key=value>...: makes a plan and prints its ID. Without one, the log gets the exit status and what was said.
    local out rc=0 id
    out=$(mgr settings plan "$@") || rc=$?
    id=$(sed -n 's/.*Plan \([0-9a-f]\{32\}\), good for.*/\1/p' <<<"$out")
    if [[ -n $id ]]; then printf '%s\n' "$id"; return 0; fi
    printf '  NOTE settings plan %s gave no ID (rc %s):\n' "$*" "$rc" >&2
    printf '%s\n' "$out" | scrub | sed 's/^/    | /' >&2
    keep_output "settings plan $* (rc $rc)" "$out"
}
g16_outcomes_of() { awk -F '\t' -v p="$1" '$1 == p {print $2}' "$E/varlib/settings/outcomes" 2>/dev/null; }
g16_late() {
    # g16_late: the deadline of the waiting change has passed, as 120 seconds without a word would make it.
    sed -i "s/^deadline\t.*/deadline\t$(( $(date -u +%s) - 1 ))/" "$E/varlib/settings/pending/record"
}
g16_network() {
    # g16_network: a server.conf with a VPN network and the NAT file of this tool, and nft that records what it loads.
    echo 'server 10.8.0.0 255.255.255.0' >> "$SERVER_CONF"
    printf 'table ip darban {\n    chain postrouting {\n        ip saddr 10.8.0.0/24 oifname "eth0" masquerade\n    }\n}\n' > "$E/cfg/nat.nft"
    printf '#!/usr/bin/env bash\necho "nft $*" >> "$STUB_LOG"\nif [[ -n ${FAIL_NFT:-} ]]; then exit 1; fi\n' > "$E/bin/nft"; chmod +x "$E/bin/nft"
}
test_g16_a_change_not_confirmed_is_rolled_back_and_recorded() {
    local out rc id before after line_timer line_restart
    echo 'keepalive 10 60' >> "$SERVER_CONF"
    before=$(sha256sum <"$SERVER_CONF")
    out=$(mgr settings plan 'keepalive=20 120'); rc=$?
    rc_is 'a plan is made' 0 "$rc"
    has 'it says what changes, old and new' 'server.conf: keepalive, 10 60 to 20 120' "$out"
    id=$(g16_plan 'keepalive=20 120')
    [[ $id =~ ^[0-9a-f]{32}$ ]]; rc_is 'a plan has an ID of 32 hexadecimal digits' 0 "$?"
    out=$(mgr settings plan 'keepalive=20 120' --json)
    has 'and its JSON has the line' '"fields":{"field":"keepalive","new":"20 120","old":"10 60","where":"server.conf"}' "$out"
    has 'and an expiry' '"expires":"' "$out"
    [[ $before == "$(sha256sum <"$SERVER_CONF")" ]]; rc_is 'a plan changes nothing' 0 "$?"
    : > "$STUB_LOG"
    out=$(mgr settings apply "$id"); rc=$?
    rc_is 'the plan is applied' 0 "$rc"
    has 'with the deadline of its confirmation' "confirm within 120 seconds" "$out"
    grep -q '^keepalive 20 120$' "$SERVER_CONF"; rc_is 'the new value is in server.conf' 0 "$?"
    has 'a timer will roll it back' "--unit=darban-settings-rollback-$id" "$(cat "$STUB_LOG")"
    has 'at 120 seconds' '--on-active=120' "$(cat "$STUB_LOG")"
    # The record and the timer come before the first effect: the timer is armed before OpenVPN restarts.
    line_timer=$(grep -n 'systemd-run' "$STUB_LOG" | head -n 1 | cut -d: -f1)
    line_restart=$(grep -n 'systemctl restart openvpn-server@server.service' "$STUB_LOG" | head -n 1 | cut -d: -f1)
    [[ -n $line_timer && -n $line_restart ]] && (( line_timer < line_restart )); rc_is 'the timer is armed before OpenVPN restarts' 0 "$?"
    ok_if 'the change waits, on disk' test -s "$E/varlib/settings/pending/record"
    out=$(mgr settings pending --json)
    has 'pending says which change waits' "\"plan\":\"$id\"" "$(tr -d ' \n' <<<"$out")"
    has 'and the seconds left' '"left":' "$(tr -d ' \n' <<<"$out")"
    # No confirmation: the timer runs the rollback.
    : > "$STUB_LOG"
    out=$(mgr settings rollback "$id"); rc=$?
    rc_is 'the timer rolls it back' 0 "$rc"
    after=$(sha256sum <"$SERVER_CONF")
    [[ $before == "$after" ]]; rc_is 'the old settings are back' 0 "$?"
    has 'it says so' 'Rolled back' "$out"
    grep -q "settings change $id was not confirmed and was rolled back" "$STUB_LOG"; rc_is 'the rollback is recorded as an event' 0 "$?"
    [[ $(g16_outcomes_of "$id") == rolled_back ]]; rc_is 'and as its outcome' 0 "$?"
    ok_if 'nothing waits any more' test ! -e "$E/varlib/settings/pending"
    has 'pending says so' 'No change waits' "$(mgr settings pending)"
    has 'the timer is stopped' "systemctl --no-block stop darban-settings-rollback-$id.timer" "$(cat "$STUB_LOG")"
}
test_g16_a_confirmed_change_stays() {
    local out rc id
    id=$(g16_plan verb=4)
    mgr settings apply "$id" >/dev/null; rc_is 'the plan is applied' 0 "$?"
    : > "$STUB_LOG"
    out=$(mgr settings confirm "$id" --json); rc=$?
    rc_is 'it is confirmed' 0 "$rc"
    has 'as ok' '"status":"ok"' "$(tr -d ' \n' <<<"$out")"
    has 'with its record' '"kind":"confirmed"' "$(tr -d ' \n' <<<"$out")"
    has 'its timer is stopped' "systemctl --no-block stop darban-settings-rollback-$id.timer" "$(cat "$STUB_LOG")"
    [[ $(g16_outcomes_of "$id") == confirmed ]]; rc_is 'its outcome is confirmed' 0 "$?"
    # The timer fires all the same, as one stopped too late would: the change stays.
    out=$(mgr settings rollback "$id"); rc=$?
    rc_is 'a late timer does nothing' 0 "$rc"
    grep -q '^verb 4$' "$SERVER_CONF"; rc_is 'the change stays' 0 "$?"
    [[ $(g16_outcomes_of "$id") == confirmed ]]; rc_is 'and it has one outcome, confirmed' 0 "$?"
    has 'a second confirm says it is kept already' 'confirmed already' "$(mgr settings confirm "$id")"
}
test_g16_a_late_confirmation_gets_confirm_expired() {
    local out rc id before
    before=$(sha256sum <"$SERVER_CONF")
    id=$(g16_plan verb=5)
    mgr settings apply "$id" >/dev/null
    g16_late
    out=$(mgr settings confirm "$id" --json); rc=$?
    rc_is 'a confirm after the deadline fails' 1 "$rc"
    has 'as confirm_expired' '"reason":"confirm_expired"' "$(tr -d ' \n' <<<"$out")"
    [[ $before == "$(sha256sum <"$SERVER_CONF")" ]]; rc_is 'and the old settings are back' 0 "$?"
    [[ $(g16_outcomes_of "$id") == rolled_back ]]; rc_is 'its outcome is rolled back' 0 "$?"
    # After the timer rolled it back, a confirm is late too.
    id=$(g16_plan verb=5)
    mgr settings apply "$id" >/dev/null
    mgr settings rollback "$id" >/dev/null
    out=$(mgr settings confirm "$id" --json); rc=$?
    rc_is 'a confirm after the rollback fails' 1 "$rc"
    has 'as confirm_expired too' '"reason":"confirm_expired"' "$(tr -d ' \n' <<<"$out")"
    out=$(mgr settings confirm 0123456789abcdef0123456789abcdef --json); rc=$?
    rc_is 'a change that never was is not found' 1 "$rc"
    has 'as not_found' '"reason":"not_found"' "$(tr -d ' \n' <<<"$out")"
}
test_g16_a_change_pending_at_a_reboot_is_rolled_back_at_boot() {
    local out rc id before unit=$REPO/systemd/darban-settings-boot.service
    before=$(sha256sum <"$SERVER_CONF")
    id=$(g16_plan 'data_ciphers=AES-256-GCM')
    has 'a plan of ciphers says profiles are sent again' '"resend_profiles":"true"' "$(mgr settings plan 'data_ciphers=AES-128-GCM' --json | tr -d ' \n')"
    mgr settings apply "$id" >/dev/null
    # A reboot: the transient timer is gone, its deadline has not passed, and the boot unit runs.
    out=$(mgr settings rollback --boot); rc=$?
    rc_is 'the boot unit rolls it back' 0 "$rc"
    [[ $before == "$(sha256sum <"$SERVER_CONF")" ]]; rc_is 'the old settings are back after the boot' 0 "$?"
    [[ $(g16_outcomes_of "$id") == rolled_back ]]; rc_is 'its outcome is rolled back' 0 "$?"
    grep -q '^ExecStart=/usr/local/sbin/darban settings rollback --boot$' "$unit"; rc_is 'the unit runs the rollback at boot' 0 "$?"
    grep -q '^ConditionPathExists=/var/lib/darban/settings/pending$' "$unit"; rc_is 'only when a change waits' 0 "$?"
    grep -q '^WantedBy=multi-user.target$' "$unit"; rc_is 'at each boot' 0 "$?"
    grep -q 'systemctl enable darban-settings-boot.service' "$REPO/setup/install.sh"; rc_is 'the install enables it' 0 "$?"
    grep -q 'darban-settings-boot.service' "$REPO/setup/uninstall.sh"; rc_is 'and the removal takes it away' 0 "$?"
    # A rollback at boot that cannot finish arms the timer to try again.
    id=$(g16_plan 'data_ciphers=AES-256-GCM')
    mgr settings apply "$id" >/dev/null
    : > "$STUB_LOG"
    out=$(DARBAN_TEST_FAIL=change_put_server.conf mgr settings rollback --boot); rc=$?
    rc_is 'a boot rollback that cannot finish is partial' 3 "$rc"
    has 'and arms the timer again' "systemd-run --no-block --quiet --collect --unit=darban-settings-rollback-$id" "$(cat "$STUB_LOG")"
}
test_g16_the_boot_rollback_never_waits_for_openvpn() {
    local out rc id before unit=$REPO/systemd/darban-settings-boot.service
    g16_network
    before=$(cat "$E/cfg/nat.nft" "$SERVER_CONF" | sha256sum)
    id=$(g16_plan vpn_network=10.77.0.0)
    mgr settings apply "$id" >/dev/null; rc_is 'the change is applied' 0 "$?"
    # The reboot: OpenVPN's start waits for the boot unit, so it is not running yet.
    systemctl stop openvpn-server@server.service
    : > "$STUB_LOG"
    out=$(mgr settings rollback --boot); rc=$?
    rc_is 'the boot unit rolls it back' 0 "$rc"
    [[ $before == "$(cat "$E/cfg/nat.nft" "$SERVER_CONF" | sha256sum)" ]]; rc_is 'server.conf and NAT are as before' 0 "$?"
    grep -q "^nft -f $E/cfg/nat.nft" "$STUB_LOG"; rc_is 'the old NAT rules are loaded' 0 "$?"
    ! grep -Eq '^systemctl (restart|start|reload|try-restart|reload-or-restart) ' "$STUB_LOG"; rc_is 'nothing is restarted or started and waited for' 0 "$?"
    lacks 'OpenVPN, which starts after it, is not restarted' 'restart openvpn-server@server.service' "$(cat "$STUB_LOG")"
    [[ $(g16_outcomes_of "$id") == rolled_back ]]; rc_is 'its outcome is written' 0 "$?"
    ok_if 'and its record removed' test ! -e "$E/varlib/settings/pending"
    has 'it says OpenVPN starts with them' 'OpenVPN starts with them' "$out"
    # OpenVPN running already, as when root runs it by hand: its restart is only queued.
    id=$(g16_plan verb=4)
    systemctl start openvpn-server@server.service
    mgr settings apply "$id" >/dev/null
    : > "$STUB_LOG"
    mgr settings rollback --boot >/dev/null; rc_is 'with OpenVPN running it ends too' 0 "$?"
    grep -q '^systemctl --no-block restart openvpn-server@server.service' "$STUB_LOG"; rc_is 'its restart is only queued' 0 "$?"
    ! grep -Eq '^systemctl (restart|start) ' "$STUB_LOG"; rc_is 'and never waited for' 0 "$?"
    # The unit comes before what reads the files.
    grep -q '^Before=openvpn-server@server.service darban-nat.service unbound.service$' "$unit"; rc_is 'the unit is ordered before OpenVPN, NAT and Unbound' 0 "$?"
}
test_g16_a_confirm_racing_the_rollback_ends_once() {
    local out rc id
    # The rollback holds the lock first: the confirm, once it has the lock, finds the change rolled back.
    id=$(g16_plan verb=4)
    mgr settings apply "$id" >/dev/null
    out=$(FLOCK_HOOK="FLOCK_HOOK= bash $E/manager.sh settings rollback $id" mgr settings confirm "$id" --json); rc=$?
    rc_is 'a confirm that lost the race fails' 1 "$rc"
    has 'as confirm_expired' '"reason":"confirm_expired"' "$(tr -d ' \n' <<<"$out")"
    [[ $(g16_outcomes_of "$id") == rolled_back ]]; rc_is 'one outcome only: rolled back' 0 "$?"
    lacks 'never also confirmed' 'verb 4' "$(cat "$SERVER_CONF")"
    # The confirm holds the lock first: the rollback, once it has the lock, finds nothing to do.
    id=$(g16_plan verb=4)
    mgr settings apply "$id" >/dev/null
    out=$(FLOCK_HOOK="FLOCK_HOOK= bash $E/manager.sh settings confirm $id" mgr settings rollback "$id"); rc=$?
    rc_is 'a rollback that lost the race does nothing' 0 "$rc"
    [[ $(g16_outcomes_of "$id") == confirmed ]]; rc_is 'one outcome only: confirmed' 0 "$?"
    grep -q '^verb 4$' "$SERVER_CONF"; rc_is 'and the change stays' 0 "$?"
    # A crash after the outcome was written and before the record went: the boot finds it ended, and rolls nothing back.
    id=$(g16_plan verb=6)
    mgr settings apply "$id" >/dev/null
    printf '%s\tconfirmed\t1\n' "$id" >> "$E/varlib/settings/outcomes"
    out=$(mgr settings rollback --boot); rc=$?
    rc_is 'the boot after such a crash ends well' 0 "$rc"
    grep -q '^verb 6$' "$SERVER_CONF"; rc_is 'a confirmed change is never rolled back' 0 "$?"
    ok_if 'and its record is gone' test ! -e "$E/varlib/settings/pending"
    # Nothing in the tool confirms by itself: the confirm is called by nothing but the command a person runs.
    [[ $(grep -v '^[[:space:]]*#' "$REPO"/lib/darban/*.sh "$REPO/bin/darban" | grep -c 'act_settings_confirm') == 1 ]]; rc_is 'only the command confirms' 0 "$?"
    [[ $(grep -v '^[[:space:]]*#' "$REPO/lib/darban/change.sh" | grep -c 'change_outcome_write "$id" confirmed') == 1 ]]; rc_is 'and confirmed is written in one place' 0 "$?"
    ! grep -h '^ExecStart' "$REPO"/systemd/*.service | grep -q confirm; rc_is 'no unit confirms' 0 "$?"
}
test_g16_a_rollback_that_fails_keeps_the_record_and_is_partial() {
    local out rc id
    id=$(g16_plan verb=4)
    mgr settings apply "$id" >/dev/null
    out=$(FAIL_RESTART=1 mgr settings rollback "$id" --json); rc=$?
    rc_is 'a rollback whose restart fails is partial' 3 "$rc"
    has 'as partial' '"status":"partial"' "$(tr -d ' \n' <<<"$out")"
    has 'with a partial record' '"kind":"partial"' "$(tr -d ' \n' <<<"$out")"
    lacks 'never as rolled back' '"kind":"rolled_back"' "$(tr -d ' \n' <<<"$out")"
    out=$(FAIL_RESTART=1 mgr settings rollback "$id")
    lacks 'it never says the settings are back' 'Rolled back' "$out"
    has 'it says they are not' 'NOT all back' "$out"
    ok_if 'the change still waits' test -s "$E/varlib/settings/pending/record"
    [[ -z $(g16_outcomes_of "$id") ]]; rc_is 'with no outcome' 0 "$?"
    out=$(mgr settings rollback "$id"); rc=$?
    rc_is 'the next try finishes' 0 "$rc"
    lacks 'and puts the old value back' 'verb 4' "$(cat "$SERVER_CONF")"
    # An apply whose new files do not work is rolled back at once.
    id=$(g16_plan verb=3)
    out=$(DARBAN_TEST_FAIL=change_put_server.conf mgr settings apply "$id"); rc=$?
    rc_is 'an apply that does not work fails' 1 "$rc"
    has 'and says nothing was changed' 'Nothing was changed: the previous settings are back' "$out"
    [[ $(g16_outcomes_of "$id") == rolled_back ]]; rc_is 'it is rolled back' 0 "$?"
    # A timer that cannot be armed: the change is not made at all.
    id=$(g16_plan verb=3)
    : > "$STUB_LOG"
    out=$(FAIL_SYSTEMD_RUN=1 mgr settings apply "$id" --json); rc=$?
    rc_is 'without its timer a change is not applied' 1 "$rc"
    has 'as unavailable' '"reason":"unavailable"' "$(tr -d ' \n' <<<"$out")"
    lacks 'OpenVPN did not restart' 'systemctl restart openvpn' "$(cat "$STUB_LOG")"
    ok_if 'and nothing waits' test ! -e "$E/varlib/settings/pending"
}
test_g16_a_stale_plan_gets_plan_stale() {
    local out rc id
    id=$(g16_plan verb=5)
    echo '# a line another session wrote' >> "$SERVER_CONF"
    : > "$STUB_LOG"
    out=$(mgr settings apply "$id" --json); rc=$?
    rc_is 'a plan of files that changed is refused' 1 "$rc"
    has 'as plan_stale' '"reason":"plan_stale"' "$(tr -d ' \n' <<<"$out")"
    lacks 'and nothing is done' 'systemd-run' "$(cat "$STUB_LOG")"
    lacks 'nothing is written' 'verb 5' "$(cat "$SERVER_CONF")"
    # The settings file counts too: DNS on this server decides what a plan writes.
    id=$(g16_plan verb=5)
    echo 'UPDATE_CHECK=yes' >> "$E/cfg/config"
    out=$(mgr settings apply "$id" --json); rc=$?
    has 'a change of the settings makes it stale too' '"reason":"plan_stale"' "$(tr -d ' \n' <<<"$out")"
    # The same content written again, with a new time, is not a change.
    id=$(g16_plan verb=5)
    cp -p "$SERVER_CONF" "$E/conf.copy"; cp "$E/conf.copy" "$SERVER_CONF"; touch -d '1 minute' "$SERVER_CONF"
    mgr settings apply "$id" >/dev/null; rc_is 'the same content with a new time is not stale' 0 "$?"
    mgr settings confirm "$id" >/dev/null
    # A plan that is not there, or has expired.
    out=$(mgr settings apply 0123456789abcdef0123456789abcdef --json)
    has 'no such plan is not_found' '"reason":"not_found"' "$(tr -d ' \n' <<<"$out")"
    id=$(g16_plan verb=2)
    sed -i "s/^expires\t.*/expires\t1/" "$E/varlib/settings/plans/$id/plan"
    out=$(mgr settings apply "$id" --json)
    has 'an expired plan is not_found' '"reason":"not_found"' "$(tr -d ' \n' <<<"$out")"
    out=$(mgr settings plan verb=9 --json); rc=$?
    has 'a value out of range is invalid' '"reason":"invalid"' "$(tr -d ' \n' <<<"$out")"
    out=$(mgr settings plan colour=red); rc=$?
    rc_is 'an unknown key is a mistake in the command' 2 "$rc"
    out=$(FAKE_BUSY_UDP=21000 mgr settings plan port=21000 --json); rc=$?
    has 'a port another program holds is port_in_use' '"reason":"port_in_use"' "$(tr -d ' \n' <<<"$out")"
}
test_g16_a_new_vpn_network_moves_nat_and_comes_back_with_it() {
    local out id before
    g16_network
    before=$(cat "$E/cfg/nat.nft" "$SERVER_CONF" | sha256sum)
    out=$(mgr settings plan vpn_network=10.77.0.0 --json)
    has 'the plan has the NAT line' '"fields":{"field":"vpn_network","new":"10.77.0.0/24","old":"10.8.0.0/24","where":"nat"}' "$out"
    id=$(g16_plan vpn_network=10.77.0.0)
    mgr settings apply "$id" >/dev/null; rc_is 'it is applied' 0 "$?"
    grep -q '10.77.0.0/24' "$E/cfg/nat.nft"; rc_is 'NAT follows' 0 "$?"
    grep -q '^server 10.77.0.0 255.255.255.0' "$SERVER_CONF"; rc_is 'and server.conf' 0 "$?"
    : > "$STUB_LOG"
    mgr settings rollback "$id" >/dev/null; rc_is 'it is rolled back' 0 "$?"
    [[ $before == "$(cat "$E/cfg/nat.nft" "$SERVER_CONF" | sha256sum)" ]]; rc_is 'both files are as before' 0 "$?"
    grep -q "^nft -f $E/cfg/nat.nft" "$STUB_LOG"; rc_is 'and the old NAT rules are loaded' 0 "$?"
    # While a change waits, nothing else changes these files.
    id=$(g16_plan vpn_network=10.77.0.0)
    mgr settings apply "$id" >/dev/null
    out=$(menu '7\n6\n5\n2\n2\n0\n0\n0\n')
    has 'the menu does not change them' 'waits for its confirmation' "$out"
    out=$(mgr settings plan verb=4 --json)
    has 'nor a second plan' '"reason":"conflict"' "$(tr -d ' \n' <<<"$out")"
    out=$(mgr settings confirm "$id")
    has 'until it is confirmed' 'Confirmed' "$out"
}
test_g16_the_menu_shows_the_plan_before_it_asks() {
    local out
    g16_network
    out=$(menu '7\n6\n3\n10.77.0.0\n1\n0\n0\n0\n')
    has 'the menu shows what changes' 'What changes:' "$out"
    has 'in server.conf' 'server.conf: server, 10.8.0.0 255.255.255.0 to 10.77.0.0 255.255.255.0' "$out"
    has 'and in NAT' 'NAT: vpn_network, 10.8.0.0/24 to 10.77.0.0/24' "$out"
    [[ $(grep -n 'What changes:' <<<"$out" | head -n 1 | cut -d: -f1) -lt $(grep -n 'Move the VPN to' <<<"$out" | head -n 1 | cut -d: -f1) ]]
    rc_is 'before it asks' 0 "$?"
    grep -q '^server 10.8.0.0 255.255.255.0' "$SERVER_CONF"; rc_is 'and a No changes nothing' 0 "$?"
}
test_g16_restore_previous_version_waits_for_a_waiting_change() {
    # An older version may have no "darban settings": while a change waits, going back to it would leave that change
    # with nothing to roll it back. The screen and the action both refuse, and change nothing.
    local out backup=$E/backups-tool/20260101T000000
    mkdir -p "$E/sbin" "$E/units" "$backup/sbin" "$backup/lib" "$backup/units" "$E/varlib/settings/pending"
    printf '#!/usr/bin/env bash\nDARBAN_VERSION=0.9.0\n' > "$backup/sbin/darban"
    echo 'old lib' > "$backup/lib/old-marker"
    out=$(menu '9\n4\n0\n0\n')
    has 'the screen refuses' 'Confirm it, or let it roll back, before going back to an older version' "$out"
    has 'it says where to see it' 'sudo darban settings pending' "$out"
    lacks 'it never asks' 'Go back to v0.9.0?' "$out"
    # The action checks again under the lock, whatever the screen did: status 41, ACT_CONFLICT.
    action_harness 'rc=0; act_restore_previous "$E/backups-tool/20260101T000000" 0.9.0 0 || rc=$?' 'echo "status $rc"' > "$E/harness.sh"
    out=$(bash "$E/harness.sh" 2>&1 </dev/null)
    has 'the action refuses by itself with its own status' 'status 41' "$out"
    has 'and says nothing was changed' 'Nothing was changed.' "$out"
    ok_if 'the program is not replaced' test ! -e "$E/sbin/darban"
    ok_if 'the library is not replaced' test ! -e "$E/lib/old-marker"
    ok_if 'the stored version stays' test -s "$backup/sbin/darban"
    ok_if 'the waiting change stays' test -d "$E/varlib/settings/pending"
}
test_n30_03_vpn_network_edges() {
    local out rc
    g16_network
    # A route that appears while the change waits for the lock is seen: the clash is checked under the lock.
    cat > "$E/bin/ip" <<'STUB'
#!/usr/bin/env bash
case " $* " in
  *" route show "*) printf 'default via 192.0.2.1 dev eth0\n192.0.2.0/24 dev eth0\n'; if [[ -e ${STUB_LOG%/*}/route-added ]]; then echo '10.77.0.0/24 dev tun7'; fi ;;
esac
STUB
    chmod +x "$E/bin/ip"
    out=$(FLOCK_HOOK="touch $E/route-added" bash -c 'source <(sed "\$d" "$E/manager.sh"); set +eu; load_config; act_set_vpn_network 10.77.0.0 10.8.0.0 3>&1' 2>&1 </dev/null); rc=$?
    rc_is 'a clash found under the lock is a conflict' 41 "$rc"
    has 'it names the route' 'overlaps the existing route 10.77.0.0/24' "$out"
    grep -q '^server 10.8.0.0 255.255.255.0' "$SERVER_CONF"; rc_is 'and nothing changed' 0 "$?"
    rm -f "$E/route-added"
    # DNS on this server that cannot follow the network: done in part, never a plain success.
    echo 'DNS_SERVER=yes' >> "$E/cfg/config"
    out=$(bash -c 'source <(sed "\$d" "$E/manager.sh"); set +eu; load_config; act_set_vpn_network 10.77.0.0 10.8.0.0 3>&1' 2>&1 </dev/null); rc=$?
    rc_is 'Unbound that does not move makes it partial' 43 "$rc"
    has 'the network moved' $'setting\tvpn_network\t10.77.0.0/24' "$out"
    has 'and a partial record says DNS did not' $'partial\tdns\tvpn_network\tDNS on this server still answers on the old address' "$out"
}

# ---------- only a whole change is confirmed, and no setting is lost while one waits ----------
g16_files() { cat "$E/cfg/config" "$E/cfg/domain" "$E/cfg/nat.nft" "$SERVER_CONF" 2>/dev/null | sha256sum; }
test_g16_an_apply_killed_half_way_is_never_confirmed() {
    # B5-04: the process of an apply dies after its record, or between two of its files. A confirm in time keeps
    # nothing: it rolls the change back.
    local out rc id before where
    g16_network
    before=$(g16_files)
    for where in change_die_pending change_die_after_nat; do
        id=$(g16_plan vpn_network=10.77.0.0)
        out=$(DARBAN_TEST_FAIL=$where mgr settings apply "$id"); rc=$?
        rc_not0 "$where: the apply dies" "$rc"
        lacks "$where: it never says the change is applied" 'Applied.' "$out"
        ok_if "$where: the change waits" test -s "$E/varlib/settings/pending/record"
        ok_if "$where: without the mark of a whole change" test ! -e "$E/varlib/settings/pending/complete"
        if [[ $where == change_die_after_nat ]]; then
            grep -q '10\.77\.0\.0/24' "$E/cfg/nat.nft"; rc_is "$where: NAT is the new one" 0 "$?"
            grep -q '^server 10\.8\.0\.0 ' "$SERVER_CONF"; rc_is "$where: and server.conf still the old one" 0 "$?"
        fi
        has "$where: pending says it is not complete" 'Not complete' "$(mgr settings pending)"
        out=$(mgr settings confirm "$id" --json); rc=$?
        rc_is "$where: a confirm in time fails" 1 "$rc"
        has "$where: as a conflict" '"reason":"conflict"' "$(tr -d ' \n' <<<"$out")"
        lacks "$where: never as confirmed" '"kind":"confirmed"' "$(tr -d ' \n' <<<"$out")"
        [[ $before == "$(g16_files)" ]]; rc_is "$where: the old files are all back" 0 "$?"
        [[ $(g16_outcomes_of "$id") == rolled_back ]]; rc_is "$where: one outcome, rolled back" 0 "$?"
        ok_if "$where: nothing waits" test ! -e "$E/varlib/settings/pending"
        out=$(mgr settings confirm "$id" --json); rc=$?
        rc_is "$where: a second confirm fails too" 1 "$rc"
        has "$where: with the same reason" '"reason":"conflict"' "$(tr -d ' \n' <<<"$out")"
        has "$where: and the same words" 'The change was not complete' "$out"
    done
}
test_g16_only_a_marked_change_is_confirmed_and_any_is_rolled_back() {
    local out rc id before how
    before=$(sha256sum <"$SERVER_CONF")
    # A mark that cannot be written is a step that failed: rolled back, and nothing says applied.
    id=$(g16_plan verb=4)
    out=$(DARBAN_TEST_FAIL=change_complete mgr settings apply "$id" --json); rc=$?
    rc_is 'an apply that cannot mark its change fails' 1 "$rc"
    lacks 'with no applied record' '"kind":"applied"' "$(tr -d ' \n' <<<"$out")"
    lacks 'and never says applied' 'Applied.' "$out"
    has 'it says nothing was changed' 'Nothing was changed: the previous settings are back' "$out"
    [[ $before == "$(sha256sum <"$SERVER_CONF")" ]]; rc_is 'the old settings are back' 0 "$?"
    [[ $(g16_outcomes_of "$id") == rolled_back ]]; rc_is 'its outcome is rolled back' 0 "$?"
    ok_if 'and nothing waits' test ! -e "$E/varlib/settings/pending"
    # A whole change has the mark, and says how to keep it.
    id=$(g16_plan verb=4)
    mgr settings apply "$id" >/dev/null; rc_is 'an apply that works' 0 "$?"
    ok_if 'marks its change' test -s "$E/varlib/settings/pending/complete"
    out=$(mgr settings pending)
    has 'pending says how to keep it' "sudo darban settings confirm $id" "$out"
    lacks 'and not that it is incomplete' 'Not complete' "$out"
    mgr settings rollback "$id" >/dev/null; rc_is 'the timer rolls a marked change back' 0 "$?"
    [[ $before == "$(sha256sum <"$SERVER_CONF")" ]]; rc_is 'to the old settings' 0 "$?"
    # A record without the mark, as the version before this one wrote it: the timer and the boot unit roll it back,
    # and a confirm does not keep it.
    for how in timer boot confirm; do
        id=$(g16_plan verb=4)
        mgr settings apply "$id" >/dev/null
        rm -f "$E/varlib/settings/pending/complete"
        case $how in
            timer) mgr settings rollback "$id" >/dev/null; rc_is 'without the mark: the timer rolls it back' 0 "$?" ;;
            boot) mgr settings rollback --boot >/dev/null; rc_is 'without the mark: the boot rolls it back' 0 "$?" ;;
            confirm) mgr settings confirm "$id" >/dev/null; rc_is 'without the mark: a confirm is refused' 1 "$?" ;;
        esac
        [[ $before == "$(sha256sum <"$SERVER_CONF")" ]]; rc_is "without the mark, $how: the old settings are back" 0 "$?"
        [[ $(g16_outcomes_of "$id") == rolled_back ]]; rc_is "without the mark, $how: the outcome is rolled back" 0 "$?"
    done
    # A rollback that stopped half way leaves a change that can no longer be confirmed.
    id=$(g16_plan verb=4)
    mgr settings apply "$id" >/dev/null
    FAIL_RESTART=1 mgr settings rollback "$id" >/dev/null; rc_is 'a rollback whose restart fails is partial' 3 "$?"
    out=$(FAIL_RESTART=1 mgr settings confirm "$id" --json); rc=$?
    rc_is 'a confirm then rolls back, and is partial when that does not finish' 3 "$rc"
    lacks 'never confirmed' '"kind":"confirmed"' "$(tr -d ' \n' <<<"$out")"
    ok_if 'the change still waits' test -s "$E/varlib/settings/pending/record"
    out=$(mgr settings confirm "$id" --json); rc=$?
    rc_is 'the next confirm finishes the rollback and fails' 1 "$rc"
    has 'as a conflict' '"reason":"conflict"' "$(tr -d ' \n' <<<"$out")"
    [[ $(g16_outcomes_of "$id") == rolled_back ]]; rc_is 'with one outcome, rolled back' 0 "$?"
}
g16_writers() {
    # g16_writers <action call>...: runs each action in one shell, as a screen would call it, and prints "<call>=<status>".
    local call lines=('exec 3>/dev/null')
    for call in "$@"; do lines+=("rc=0; $call >>\"\$E/writers.out\" 2>&1 || rc=\$?; echo \"$call=\$rc\""); done
    action_harness "${lines[@]}" > "$E/writers.sh"
    : > "$E/writers.out"
    bash "$E/writers.sh" 2>/dev/null </dev/null
}
test_g16_no_writer_changes_anything_while_a_change_waits() {
    # B5-15: a rollback puts the settings file and the address file back whole, so every writer of them refuses while a
    # change waits, with ACT_CONFLICT (41), before it loads a rule, restarts a service or writes a file.
    local out before call
    local calls=(
        'act_set_download_access host.example 2222 root'
        'act_set_client_days 100'
        'act_set_link_hours 6'
        'act_set_user_ending_days 7'
        'act_set_user_volume_percent 80'
        'act_set_renew_remaining add'
        'act_toggle_update_notice'
        'act_set_countries kz'
        'act_set_country_mode no'
        'act_block_address 1.2.3.4'
        'act_update_lists'
        'act_dns_server_on 10.8.0.1'
        'act_dns_server_off'
        'act_set_dns_upstream 9.9.9.9'
        'act_dns_toggle DNS_DNSSEC dnssec'
        'act_set_name_lists ads'
        'act_own_name block add example.com'
        'act_update_name_lists'
        'act_set_tcp_mss 1400'
        'act_set_link_port 8444'
        'act_set_domain new.example.com'
        'act_set_verb 4'
        'act_port_share_leftovers_clear'
        'act_link_cert_set 127.0.0.1 self'
        'save_config'
    )
    g16_network
    sed -i '/^LINK_PORT=/d' "$E/cfg/config"
    mkdir -p "$E/varlib/settings/pending"
    before=$(g16_files)
    : > "$STUB_LOG"
    # The first link ever picks a port and saves it; in a harness of its own, since a refused link port stays in memory.
    out=$(g16_writers choose_link_port)
    has 'the first link, which saves its port, is refused' 'choose_link_port=41' "$out"
    out=$(g16_writers "${calls[@]}")
    for call in "${calls[@]}"; do has "$call is refused as a conflict" "$call=41" "$out"; done
    has 'and says why' 'A change of settings waits for its confirmation' "$(cat "$E/writers.out")"
    [[ $before == "$(g16_files)" ]]; rc_is 'no file changed' 0 "$?"
    lacks 'no rule was loaded' 'nft ' "$(cat "$STUB_LOG")"
    lacks 'no service was restarted' 'systemctl restart' "$(cat "$STUB_LOG")"
    lacks 'nothing was installed' 'apt-get' "$(cat "$STUB_LOG")"
    ok_if 'no list was downloaded' test ! -e "$E/cfg/geo/kz.v4"
    # A link whose port is saved already writes nothing, and works.
    echo 'LINK_PORT=8443' >> "$E/cfg/config"
    has 'a link with a saved port is not held up' 'choose_link_port=0' "$(g16_writers choose_link_port)"
    # The menu says the same, and goes back to its screen.
    before=$(g16_files)
    has 'the menu says why for how long shares last' 'waits for its confirmation' "$(menu '7\n3\n6\n0\n0\n')"
    has 'and for the update notice' 'waits for its confirmation' "$(menu '9\n3\n0\n0\n')"
    [[ $before == "$(g16_files)" ]]; rc_is 'and neither changes anything' 0 "$?"
    # Once nothing waits, the writers work again.
    rmdir "$E/varlib/settings/pending"
    calls=(
        'act_set_download_access host.example 2222 root'
        'act_set_client_days 100'
        'act_set_link_hours 6'
        'act_set_user_ending_days 7'
        'act_set_user_volume_percent 80'
        'act_set_renew_remaining add'
        'act_toggle_update_notice'
        'act_block_address 1.2.3.4'
        'act_set_dns_upstream 9.9.9.9'
        'act_dns_toggle DNS_DNSSEC dnssec'
        'act_own_name block add example.com'
        'act_set_tcp_mss 1400'
        'act_set_link_port 8444'
        'act_set_domain new.example.com'
    )
    out=$(g16_writers "${calls[@]}")
    for call in "${calls[@]}"; do has "$call works again" "$call=0" "$out"; done
}
test_g16_settings_set_is_refused_whole_while_a_change_waits() {
    local out rc id before end verb=3
    # A setting changed before the plan stays through the change, and one changed after it too.
    mgr settings set client_days=100 >/dev/null; rc_is 'a setting before the plan' 0 "$?"
    for end in confirm rollback; do
        verb=$((verb + 1))
        id=$(g16_plan "verb=$verb")
        mgr settings apply "$id" >/dev/null; rc_is "$end: a change waits" 0 "$?"
        before=$(sha256sum <"$E/cfg/config")
        out=$(mgr settings set link_hours=6 client_days=400 --json); rc=$?
        rc_is "$end: settings set fails" 1 "$rc"
        has "$end: as a conflict" '"reason":"conflict"' "$(tr -d ' \n' <<<"$out")"
        has "$end: failed, with nothing changed" '"status":"failed"' "$(tr -d ' \n' <<<"$out")"
        lacks "$end: and no partial record" '"kind":"partial"' "$(tr -d ' \n' <<<"$out")"
        [[ $before == "$(sha256sum <"$E/cfg/config")" ]]; rc_is "$end: nothing changed" 0 "$?"
        mgr settings "$end" "$id" >/dev/null; rc_is "$end: the change ends" 0 "$?"
        mgr settings set link_hours=6 >/dev/null; rc_is "$end: then settings set works again" 0 "$?"
        grep -q '^LINK_HOURS=6$' "$E/cfg/config"; rc_is "$end: and saves" 0 "$?"
        grep -q '^CLIENT_CERT_DAYS=100$' "$E/cfg/config"; rc_is "$end: the setting from before the plan is there still" 0 "$?"
        mgr settings set link_hours=12 >/dev/null
    done
}
test_g16_a_change_that_begins_to_wait_while_a_writer_waits_for_the_lock() {
    # The writer finds nothing waiting, then waits for the CA lock while another session applies a change: under the
    # lock it asks again.
    local out rc id before
    g16_network
    id=$(g16_plan verb=4)
    before=$(sha256sum <"$E/cfg/config")
    out=$(FLOCK_HOOK="FLOCK_HOOK= bash $E/manager.sh settings apply $id" mgr settings set link_hours=6 --json); rc=$?
    rc_is 'settings set that waited for the lock is refused' 1 "$rc"
    has 'as a conflict' '"reason":"conflict"' "$(tr -d ' \n' <<<"$out")"
    ok_if 'the change does wait' test -s "$E/varlib/settings/pending/record"
    [[ $before == "$(sha256sum <"$E/cfg/config")" ]]; rc_is 'and nothing was saved' 0 "$?"
    mgr settings rollback "$id" >/dev/null
    echo 'BLOCK_EXTRA=1.2.3.4/32' >> "$E/cfg/config"
    id=$(g16_plan verb=4)
    # The daily update of the lists meets the same: it is left for its next run, and that is no failure.
    out=$(FLOCK_HOOK="FLOCK_HOOK= bash $E/manager.sh settings apply $id" mgr geo-update); rc=$?
    rc_is 'the daily update that meets a change ends well' 0 "$rc"
    has 'and says when it runs again' 'The next daily run updates them.' "$out"
    : > "$STUB_LOG"
    out=$(mgr geo-update); rc=$?
    rc_is 'nor does one that starts while the change waits fail' 0 "$rc"
    has 'it says the same' 'The next daily run updates them.' "$out"
    lacks 'and loads no rule' 'nft ' "$(cat "$STUB_LOG")"
}

# ---------- a change of port-share: the link service goes with server.conf, and comes back with it ----------
share_server() {
    # share_server: OpenVPN on TCP 4443, an open link on a port of its own, whose address is in SHARE_URL, and a systemctl
    # that really runs the link program and remembers whether its unit is enabled. FAIL_LINKS: it never starts. The file
    # openvpn-fails-once: the next restart of OpenVPN fails, and only that one.
    template_server
    with_listeners 'port 4443' 'proto tcp4-server'
    start_links_stub
    cat > "$E/bin/systemctl" <<STUB
#!/usr/bin/env bash
E=$E pidfile=$LINKS_PIDFILE conf=$SERVER_CONF
STUB
    cat >> "$E/bin/systemctl" <<'STUB'
# systemd gives a service no file of the one who starts it: a link program that kept the pipe of --json (5) or of the
# records (3) would hold whoever reads that pipe to its end.
exec 3>&- 5>&- 9>&-
if [[ " $* " == *" restart openvpn-server@"* && -e $E/openvpn-fails-once ]]; then echo "systemctl $*" >> "$STUB_LOG"; rm -f "$E/openvpn-fails-once"; exit 1; fi
if [[ ${*: -1} != darban-links.service ]]; then exec bash "$E/bin/systemctl.real" "$@"; fi
up() { [[ -s $pidfile ]] && kill -0 "$(cat "$pidfile")" 2>/dev/null; }
down() {
    local old try
    up || return 0
    old=$(cat "$pidfile")
    kill "$old" 2>/dev/null
    for (( try = 0; try < 50; try++ )); do kill -0 "$old" 2>/dev/null || return 0; sleep 0.1; done
}
case " $* " in
    *" is-active "*) up; exit ;;
    *" is-enabled "*) [[ -e $E/links-enabled ]]; exit ;;
    *" show "*) cat "$pidfile" 2>/dev/null; exit 0 ;;
esac
echo "systemctl $*" >> "$STUB_LOG"
case " $* " in
    *" --no-block "*) ;;
    *" enable "*) : > "$E/links-enabled" ;;
    *" disable "*) rm -f "$E/links-enabled" ;;
    *" stop "*) down ;;
    # FAKE_RELOAD_FAIL: the signal never arrives.
    *" reload "*) if [[ -z ${FAKE_RELOAD_FAIL:-} ]]; then kill -HUP "$(cat "$pidfile")"; fi ;;
    *" restart "*)
        down
        if [[ -n ${FAIL_LINKS:-} ]]; then exit 1; fi
        host=$(sed -n 's/^LINK_HOST=//p' "$E/cfg/links.env") port=$(sed -n 's/^LINK_PORT=//p' "$E/cfg/links.env")
        read -r -a extra < <(sed -n 's/^LINK_EXTRA=//p' "$E/cfg/links.env")
        "$E/lib/darban-core" linkd --dir "$E/links" --cert "$E/cfg/link-cert.pem" --key "$E/cfg/link-key.pem" --host "$host" --port "$port" --interval 0.2 --idle-exit 1 "${extra[@]}" >>"$E/links.log" 2>&1 </dev/null &
        echo $! > "$pidfile" ;;
esac
exit 0
STUB
    chmod +x "$E/bin/systemctl"
    SHARE_URL=$(new_link)
}
share_boot() {
    # What the next boot reads: the unit enabled or not, its drop-in, and the tmpfiles rule.
    local file
    if [[ -e $E/links-enabled ]]; then echo enabled; else echo disabled; fi
    for file in "$E/units/darban-links.service.d/darban-port-share.conf" "$E/tmpfiles/darban-port-share.conf"; do
        if [[ -e $file ]]; then sha256sum <"$file"; else echo none; fi
    done
}
share_state() {
    # All a change of port-share touches: the files, what the next boot reads, links.env, the folder, and whether the link
    # service answers on the port links.env names.
    local port
    g16_files
    share_boot
    sha256sum <"$E/cfg/links.env"
    if [[ -d $E/run/darban-port-share ]]; then echo folder; else echo 'no folder'; fi
    port=$(sed -n 's/^LINK_PORT=//p' "$E/cfg/links.env")
    if systemctl is-active darban-links.service && in_manager tcp_port_open "$port"; then echo answers; else echo silent; fi
}
share_now() {
    # share_now <yes|no>: port_share that way, confirmed.
    local id
    id=$(g16_plan "port_share=$1")
    mgr settings apply "$id" >/dev/null && mgr settings confirm "$id" >/dev/null
}
flat() { tr -d ' \n'; }
conf_shares() { grep -Eq "^port-share 127\.0\.0\.1 [0-9]+ $E/run/darban-port-share$" "$SERVER_CONF"; }

test_g16_port_share_is_applied_confirmed_and_rolled_back() {
    local out rc id before boot
    share_server
    has 'a link is open, on a port of its own' ":$LINK_TEST_PORT/l/" "$SHARE_URL"
    before=$(share_state) boot=$(share_boot)
    # On. The plan says what it does to clients and to links.
    out=$(mgr settings plan port_share=yes)
    has 'the plan has its line' 'server.conf: port_share, no to yes' "$out"
    has 'it says the links move' 'the address of links changes: the links open now (1)' "$out"
    has 'and that OpenVPN restarts' 'OpenVPN restarts:' "$out"
    lacks 'profiles are not sent again' 'profiles must be shared again' "$out"
    out=$(mgr settings plan port_share=yes --json | flat)
    has 'the JSON has the field' '"field":"port_share","new":"yes","old":"no","where":"server.conf"' "$out"
    has 'the links open now' '"links_open":"1"' "$out"
    has 'and that they move' '"links_move":"true"' "$out"
    [[ $before == "$(share_state)" ]]; rc_is 'a plan changes nothing' 0 "$?"
    id=$(g16_plan port_share=yes)
    out=$(mgr settings apply "$id"); rc=$?
    rc_is 'it is applied' 0 "$rc"
    conf_shares; rc_is 'server.conf shares the port' 0 "$?"
    in_manager tcp_port_open "$(in_manager conf_port_share)"; rc_is 'the link page answers on its local port' 0 "$?"
    ok_if 'the folder OpenVPN writes in is there' test -d "$E/run/darban-port-share"
    [[ $boot == "$(share_boot)" ]]; rc_is 'what the next boot reads is still the old state' 0 "$?"
    has 'pending says the links move' '"links_move":"true"' "$(mgr settings pending --json | flat)"
    out=$(mgr settings rollback "$id"); rc=$?
    rc_is 'not confirmed, it is rolled back' 0 "$rc"
    [[ $before == "$(share_state)" ]]; rc_is 'server.conf and the link service are as before' 0 "$?"
    has 'and the link made before opens again' 'Download profile' "$(web "$SHARE_URL")"
    # Confirmed.
    id=$(g16_plan port_share=yes)
    out=$(mgr settings apply "$id") || { printf '%s\n' "$out"; tail -n 5 "$E/links.log"; } | sed 's/^/    | /'
    mgr settings confirm "$id" >/dev/null; rc_is 'it is confirmed' 0 "$?"
    has 'the link service starts at boot now' enabled "$(share_boot)"
    lacks 'with its drop-in and its rule' none "$(share_boot)"
    conf_shares; rc_is 'and the port stays shared' 0 "$?"
    # Off, not confirmed: the port serves both again.
    before=$(share_state) boot=$(share_boot)
    id=$(g16_plan port_share=no)
    mgr settings apply "$id" >/dev/null; rc_is 'turning it off is applied' 0 "$?"
    conf_shares; rc_is 'server.conf shares no port' 1 "$?"
    has 'the link opens on a port of its own' 'Download profile' "$(web "$SHARE_URL")"
    [[ $boot == "$(share_boot)" ]]; rc_is 'the next boot still reads the old state' 0 "$?"
    ok_if 'and the folder stays until it is confirmed' test -d "$E/run/darban-port-share"
    has 'nothing counts as left over while it waits' 'rc=1' "$(in_manager eval 'port_share_leftovers; echo "rc=$?"')"
    mgr settings rollback "$id" >/dev/null; rc_is 'it is rolled back' 0 "$?"
    [[ $before == "$(share_state)" ]]; rc_is 'the port is shared and the link page is behind it, as before' 0 "$?"
    # Off, confirmed.
    share_now no; rc_is 'turning it off is confirmed' 0 "$?"
    port_share_leftovers_gone; rc_is 'the drop-in, the rule and the folder are gone' 0 "$?"
    has 'and the link service does not start at boot' disabled "$(share_boot)"
    has 'the link still opens' 'Download profile' "$(web "$SHARE_URL")"
    stop_links_stub
}
test_g16_an_apply_of_port_share_killed_anywhere_is_rolled_back_whole() {
    local out rc id before want where
    share_server
    for want in yes no; do
        before=$(share_state)
        for where in pending after_server.conf before_openvpn after_openvpn after_links; do
            id=$(g16_plan "port_share=$want")
            DARBAN_TEST_FAIL=change_die_$where mgr settings apply "$id" >/dev/null; rc_not0 "$want, $where: the apply dies" "$?"
            ok_if "$want, $where: the change waits" test -s "$E/varlib/settings/pending/services/state"
            out=$(mgr settings confirm "$id" --json | flat)
            has "$want, $where: a confirm is refused" '"reason":"conflict"' "$out"
            [[ $(g16_outcomes_of "$id") == rolled_back ]]; rc_is "$want, $where: it is rolled back" 0 "$?"
            [[ $before == "$(share_state)" ]]; rc_is "$want, $where: all is as before" 0 "$?"
        done
        # A rollback that dies too is run again by the timer, from its first step.
        for where in after_server.conf before_openvpn after_openvpn after_links; do
            id=$(g16_plan "port_share=$want")
            mgr settings apply "$id" >/dev/null
            DARBAN_TEST_FAIL=change_die_$where mgr settings rollback "$id" >/dev/null; rc_not0 "$want, $where: the rollback dies" "$?"
            [[ -z $(g16_outcomes_of "$id") ]]; rc_is "$want, $where: with no outcome" 0 "$?"
            mgr settings rollback "$id" >/dev/null; rc_is "$want, $where: the next one finishes" 0 "$?"
            [[ $before == "$(share_state)" ]]; rc_is "$want, $where: and all is as before" 0 "$?"
        done
        share_now "$want"; rc_is "port_share=$want is confirmed" 0 "$?"
    done
    stop_links_stub
}
test_g16_port_share_that_does_not_work_is_rolled_back_whole() {
    local out rc id before want
    share_server
    for want in yes no; do
        before=$(share_state)
        id=$(g16_plan "port_share=$want")
        out=$(DARBAN_TEST_FAIL=change_links_new mgr settings apply "$id"); rc=$?
        rc_is "$want: a link page that does not answer fails the apply" 1 "$rc"
        has "$want: it names the step" 'The change did not work: the link page answering on' "$out"
        has "$want: and nothing was changed" 'Nothing was changed: the previous settings are back' "$out"
        [[ $before == "$(share_state)" ]]; rc_is "$want: OpenVPN and the link page are as before" 0 "$?"
        : > "$E/openvpn-fails-once"
        id=$(g16_plan "port_share=$want")
        out=$(mgr settings apply "$id"); rc=$?
        rc_is "$want: OpenVPN that does not come back fails the apply" 1 "$rc"
        [[ $before == "$(share_state)" ]]; rc_is "$want: and all is as before" 0 "$?"
        # A link page that does not come back holds the rollback up: nothing says the settings are back.
        id=$(g16_plan "port_share=$want")
        mgr settings apply "$id" >/dev/null
        out=$(FAIL_LINKS=1 mgr settings rollback "$id" --json | flat)
        has "$want: a rollback without the link page is partial" '"status":"partial"' "$out"
        ok_if "$want: the change still waits" test -d "$E/varlib/settings/pending"
        mgr settings rollback "$id" >/dev/null; rc_is "$want: the next one finishes" 0 "$?"
        [[ $before == "$(share_state)" ]]; rc_is "$want: with all as before" 0 "$?"
        share_now "$want"; rc_is "port_share=$want is confirmed" 0 "$?"
    done
    stop_links_stub
}
test_g16_a_boot_with_a_waiting_port_share_starts_the_old_state() {
    # A boot chooses what it starts before the unit that rolls back runs: what it reads is the old state, so the link
    # service starts, or does not, as before the change.
    local out id want before boot env
    share_server
    for want in yes no; do
        before=$(g16_files) boot=$(share_boot) env=$(sha256sum <"$E/cfg/links.env")
        id=$(g16_plan "port_share=$want")
        mgr settings apply "$id" >/dev/null
        # The reboot: nothing runs, and tmpfiles has made the folder of the rule that is there.
        systemctl stop darban-links.service; systemctl stop openvpn-server@server.service
        rm -rf "$E/run/darban-port-share"
        [[ ! -e $E/tmpfiles/darban-port-share.conf ]] || mkdir -p "$E/run/darban-port-share"
        : > "$STUB_LOG"
        out=$(mgr settings rollback --boot); rc_is "$want: the boot unit rolls it back" 0 "$?"
        [[ $before == "$(g16_files)" && $env == "$(sha256sum <"$E/cfg/links.env")" ]]; rc_is "$want: the files are the old ones, links.env too" 0 "$?"
        [[ $boot == "$(share_boot)" ]]; rc_is "$want: and so is what a boot reads" 0 "$?"
        if [[ $want == no ]]; then ok_if "$want: with the folder OpenVPN needs" test -d "$E/run/darban-port-share"
        else ok_if "$want: without the folder" test ! -e "$E/run/darban-port-share"; fi
        ! grep -Eq '^systemctl (--no-block )?(start|restart|enable|disable|reload) ' "$STUB_LOG"; rc_is "$want: the unit starts and enables nothing" 0 "$?"
        systemctl start openvpn-server@server.service
        systemctl restart darban-links.service
        share_now "$want"; rc_is "port_share=$want is confirmed" 0 "$?"
    done
    grep -q '^Before=darban-links.service$' "$REPO/systemd/darban-settings-boot.service"; rc_is 'the unit is ordered before the link service' 0 "$?"
    stop_links_stub
}
test_g16_a_confirm_of_port_share_that_dies_is_rolled_back_whole() {
    # Between what the next boot reads and the outcome: the change is not confirmed, so all of it goes back.
    local out rc id want before boot how
    share_server
    for want in yes no; do
        before=$(share_state) boot=$(share_boot)
        id=$(g16_plan "port_share=$want")
        mgr settings apply "$id" >/dev/null
        DARBAN_TEST_FAIL=change_die_kept mgr settings confirm "$id" >/dev/null; rc_not0 "$want: the confirm dies" "$?"
        [[ $boot != "$(share_boot)" ]]; rc_is "$want: after it changed what a boot reads" 0 "$?"
        [[ -z $(g16_outcomes_of "$id") ]]; rc_is "$want: and before the outcome" 0 "$?"
        mgr settings rollback "$id" >/dev/null; rc_is "$want: the timer rolls it back" 0 "$?"
        [[ $(g16_outcomes_of "$id") == rolled_back ]]; rc_is "$want: as its outcome says" 0 "$?"
        [[ $before == "$(share_state)" ]]; rc_is "$want: all is as before, the boot state too" 0 "$?"
        # The same, and then a reboot: this boot read the new state, so the service is queued to be as it was.
        id=$(g16_plan "port_share=$want")
        mgr settings apply "$id" >/dev/null
        DARBAN_TEST_FAIL=change_die_kept mgr settings confirm "$id" >/dev/null
        systemctl stop darban-links.service; systemctl stop openvpn-server@server.service
        rm -rf "$E/run/darban-port-share"
        : > "$STUB_LOG"
        mgr settings rollback --boot >/dev/null; rc_is "$want: the boot unit rolls it back" 0 "$?"
        [[ $(g16_outcomes_of "$id") == rolled_back && $boot == "$(share_boot)" ]]; rc_is "$want: and what a boot reads" 0 "$?"
        if [[ $want == yes ]]; then how=stop; else how=start; ok_if "$want: the folder is made for OpenVPN" test -d "$E/run/darban-port-share"; fi
        grep -q "^systemctl --no-block $how darban-links.service" "$STUB_LOG"; rc_is "$want: the link service is queued to $how" 0 "$?"
        ! grep -Eq '^systemctl (start|restart|stop) ' "$STUB_LOG"; rc_is "$want: and never waited for" 0 "$?"
        systemctl start openvpn-server@server.service
        systemctl restart darban-links.service
        # What starts it at boot cannot be changed: not confirmed, and it still waits.
        id=$(g16_plan "port_share=$want")
        mgr settings apply "$id" >/dev/null
        out=$(DARBAN_TEST_FAIL=change_keep mgr settings confirm "$id"); rc=$?
        rc_is "$want: a confirm that cannot keep it fails" 1 "$rc"
        has "$want: and says it still waits" 'so the change is not confirmed: it still waits' "$out"
        [[ -z $(g16_outcomes_of "$id") && $boot == "$(share_boot)" ]]; rc_is "$want: nothing is confirmed, and a boot reads the old state" 0 "$?"
        mgr settings confirm "$id" >/dev/null; rc_is "$want: the next confirm keeps it" 0 "$?"
    done
    # A change that moves no service keeps its confirm as it was.
    id=$(g16_plan verb=4)
    mgr settings apply "$id" >/dev/null
    ok_if 'verb: no service is in the record' test ! -e "$E/varlib/settings/pending/services"
    : > "$STUB_LOG"
    mgr settings confirm "$id" >/dev/null; rc_is 'verb: it is confirmed' 0 "$?"
    lacks 'verb: with no step for a service' 'darban-links.service' "$(cat "$STUB_LOG")"
    lacks 'verb: and no reload of systemd' 'daemon-reload' "$(cat "$STUB_LOG")"
    stop_links_stub
}
test_g16_what_a_plan_with_port_share_takes_and_refuses() {
    local out rc id before port
    share_server
    openvpn_says 2.7.9
    out=$(mgr settings plan port_share=maybe --json | flat); has 'port_share is yes or no' '"reason":"invalid"' "$out"
    out=$(mgr settings plan port_share=no); has 'off when it is off changes nothing' 'there is nothing to change' "$out"
    # Its order in the request does not matter: off comes first, on comes last.
    with_listeners 'port 1194' 'proto udp4'
    out=$(mgr settings plan port_share=yes --json | flat); has 'without TCP there is no port to share' '"reason":"invalid"' "$out"
    out=$(mgr settings plan port_share=yes protocol=both)
    has 'with TCP in the same plan there is' 'server.conf: port_share, no to yes' "$out"
    with_listeners 'port 4443' 'proto tcp4-server'
    mv "$E/cfg/link-cert.pem" "$E/cert.kept"
    out=$(mgr settings plan port_share=yes --json | flat); has 'without a certificate it is unavailable' '"reason":"unavailable"' "$out"
    mv "$E/cert.kept" "$E/cfg/link-cert.pem"
    printf 'port-share 127.0.0.1 8443\n' >>"$SERVER_CONF"
    out=$(mgr settings plan port_share=yes --json | flat); has 'a line of someone else is left alone' '"reason":"unavailable"' "$out"
    sed -i '/^port-share /d' "$SERVER_CONF"
    # A change of one of these alone: its effects, and no restart for what server.conf does not hold.
    out=$(mgr settings plan link_port=8444 --json | flat)
    has 'link_port: nobody is disconnected' '"sessions_cut":"0"' "$out"; has 'link_port: the links move' '"links_move":"true"' "$out"
    out=$(mgr settings plan server_address=127.0.0.2 --json | flat)
    has 'server_address: nobody is disconnected' '"sessions_cut":"0"' "$out"; has 'server_address: the links move' '"links_move":"true"' "$out"
    has 'server_address: profiles are sent again' '"resend_profiles":"true"' "$out"
    out=$(mgr settings plan verb=4 --json | flat); has 'verb: the links stay' '"links_move":"false"' "$out"
    out=$(mgr settings plan tcp_port=4444 --json | flat); has 'tcp_port, not shared: the links stay' '"links_move":"false"' "$out"
    has 'link_port says nobody is disconnected' 'OpenVPN does not restart, so nobody is disconnected' "$(mgr settings plan link_port=8444)"
    id=$(g16_plan link_port=8444)
    : > "$STUB_LOG"
    mgr settings apply "$id" >/dev/null; rc_is 'link_port is applied' 0 "$?"
    mgr settings rollback "$id" >/dev/null; rc_is 'and rolled back' 0 "$?"
    lacks 'with no restart of OpenVPN' 'restart openvpn-server@' "$(cat "$STUB_LOG")"
    # While it is shared.
    share_now yes; rc_is 'the port is shared' 0 "$?"
    out=$(mgr settings plan tcp_port=4444 --json | flat); has 'tcp_port, shared: the links move' '"links_move":"true"' "$out"
    out=$(mgr settings plan protocol=udp); has 'protocol says what to add' 'with port_share=no in the same plan' "$out"
    out=$(mgr settings plan link_port=8444); has 'link_port says it too' 'with port_share=no in the same plan' "$out"
    out=$(mgr settings plan protocol=udp port_share=no); rc=$?
    rc_is 'both together are a plan, in any order' 0 "$rc"
    has 'with the protocol' 'server.conf: protocol, tcp to udp' "$out"
    before=$(share_state)
    id=$(g16_plan link_port=8444 port_share=no tcp_port=4444)
    mgr settings apply "$id" >/dev/null; rc_is 'three keys are one change' 0 "$?"
    in_manager tcp_port_open 8444; rc_is 'the links are on the new port' 0 "$?"
    mgr settings rollback "$id" >/dev/null
    [[ $before == "$(share_state)" ]]; rc_is 'and go back as one' 0 "$?"
    # The port the links would go to is taken: before the plan, or between the plan and the apply.
    out=$(FAKE_BUSY_TCP=$LINK_TEST_PORT mgr settings plan port_share=no --json | flat); has 'a link port in use is port_in_use' '"reason":"port_in_use"' "$out"
    out=$(mgr settings plan port_share=no "tcp_port=$LINK_TEST_PORT" --json); rc=$?
    rc_not0 'the OpenVPN port cannot be the link port' "$rc"
    id=$(g16_plan port_share=no)
    : > "$STUB_LOG"
    out=$(FAKE_BUSY_TCP=$LINK_TEST_PORT mgr settings apply "$id" --json | flat)
    has 'one taken since the plan too' '"reason":"port_in_use"' "$out"
    lacks 'and nothing is done' 'systemd-run' "$(cat "$STUB_LOG")"
    [[ $before == "$(share_state)" ]]; rc_is 'nor changed' 0 "$?"
    # Links that never had a port of their own get one in the plan, which shows it.
    sed -i '/^LINK_PORT=/d' "$E/cfg/config"
    before=$(share_state)
    out=$(mgr settings plan port_share=no); has 'the plan picks a link port' 'settings: LINK_PORT, none to ' "$out"
    id=$(g16_plan port_share=no)
    mgr settings apply "$id" >/dev/null; rc_is 'it is applied' 0 "$?"
    port=$(sed -n 's/^LINK_PORT=//p' "$E/cfg/config")
    in_manager tcp_port_open "$port"; rc_is 'the links are there' 0 "$?"
    mgr settings rollback "$id" >/dev/null; rc_is 'it is rolled back' 0 "$?"
    [[ $before == "$(share_state)" ]]; rc_is 'and the link port is none again' 0 "$?"
    stop_links_stub
}
test_g16_a_link_made_while_the_links_move_says_so() {
    local out id
    share_server
    id=$(g16_plan verb=4)
    mgr settings apply "$id" >/dev/null
    out=$(menu '5\nalice\n1\n1\n0\n')
    has 'verb waits: a link is made' '/l/' "$out"
    lacks 'and nothing is said of the change' 'moves the address of links' "$out"
    mgr settings rollback "$id" >/dev/null
    id=$(g16_plan port_share=yes)
    mgr settings apply "$id" >/dev/null
    out=$(menu '5\nalice\n1\n1\n0\n')
    has 'port_share waits: a link is made, on the shared port' 'https://127.0.0.1:4443/l/' "$out"
    has 'and it says what a rollback does to it' 'If it is rolled back, this link stops opening' "$out"
    mgr settings confirm "$id" >/dev/null; rc_is 'the change is confirmed' 0 "$?"
    out=$(menu '5\nalice\n1\n1\n0\n')
    lacks 'then a link has nothing to warn of' 'moves the address of links' "$out"
    stop_links_stub
}
test_g16_a_record_of_the_version_before_is_rolled_back() {
    # A change applied by the version before this one has no services and no links_move in its record.
    local id before
    share_server
    before=$(share_state)
    id=$(g16_plan verb=4 link_port=8444)
    mgr settings apply "$id" >/dev/null
    sed -i '/^links_move/d' "$E/varlib/settings/pending/record"
    ok_if 'the record has no services' test ! -e "$E/varlib/settings/pending/services"
    has 'pending reads it' '"links_move":"false"' "$(mgr settings pending --json | flat)"
    mgr settings rollback "$id" >/dev/null; rc_is 'it is rolled back' 0 "$?"
    [[ $before == "$(share_state)" ]]; rc_is 'and all is as before' 0 "$?"
    stop_links_stub
}
# ---------- a change of link_cert: the certificate of the link page ----------
own_files() { make_test_ca 127.0.0.1 "$E/own-site" fullchain.pem privkey.pem "${1:-30}"; }
own_set() { menu "7\n5\n2\n2\n$E/own-site/fullchain.pem\n$E/own-site/privkey.pem\n0\n0\n"; }
self_set() { menu '7\n5\n2\n3\n2\n0\n0\n'; }
pem_fp() { openssl x509 -in "$1" -noout -fingerprint -sha256 2>/dev/null | sed 's/^.*=//'; }
served_now() {
    # The certificate the link service answers with, on the port it listens on now.
    timeout 5 openssl s_client -connect "127.0.0.1:$(sed -n 's/^LINK_PORT=//p' "$E/cfg/links.env")" </dev/null 2>/dev/null \
        | openssl x509 -noout -fingerprint -sha256 2>/dev/null | sed 's/^.*=//'
}
cert_all() {
    # All a change of link_cert or port_share touches: share_state, the pair in use, and the certificate that answers.
    share_state
    readlink "$E/cfg/link-cert/current"
    file_fp
    served_now
}
cert_choice() {
    # cert_choice <source>: what "settings certs" says of it, as one line of its JSON.
    mgr settings certs --json | flat | grep -oE "\{\"available\":\"(yes|no)\",\"reason\":(null|\"[a-z_]+\"),\"source\":\"$1\"\}"
}
cert_kept() {
    # cert_kept <key=value>...: that plan, applied and confirmed.
    local id
    id=$(g16_plan "$@")
    mgr settings apply "$id" >/dev/null && mgr settings confirm "$id" >/dev/null
}

test_g16_link_cert_is_applied_confirmed_and_rolled_back() {
    local out rc id before own pid shared held try
    share_server
    own_files; own=$(pem_fp "$E/own-site/fullchain.pem")
    has 'the menu takes the owner'"'"'s files once' 'Links use the trusted certificate from' "$(own_set)"
    has 'and goes back to a self-signed one' 'Links use a self-signed certificate for 127.0.0.1' "$(self_set)"
    for shared in no yes; do
        if [[ $shared == yes ]]; then share_now yes; rc_is 'the port is shared' 0 "$?"; fi
        before=$(cert_all) pid=$(cat "$LINKS_PIDFILE")
        out=$(mgr settings plan link_cert=own)
        has "shared $shared: the plan has its line" 'link page: link_cert, self to own' "$out"
        has "shared $shared: with the last day of each" "link page: valid_until, " "$out"
        has "shared $shared: nobody is disconnected" 'OpenVPN does not restart, so nobody is disconnected' "$out"
        has "shared $shared: no download stops" 'no download stops' "$out"
        out=$(mgr settings plan link_cert=own --json | flat)
        has "shared $shared: the JSON has the line" '"field":"link_cert","new":"own","old":"self","where":"links"' "$out"
        has "shared $shared: no session is cut" '"sessions_cut":"0"' "$out"
        has "shared $shared: no profile is sent again" '"resend_profiles":"false"' "$out"
        has "shared $shared: the links stay" '"links_move":"false"' "$out"
        has "shared $shared: the certificate fits" '"cert_mismatch":"false"' "$out"
        lacks "shared $shared: and no path" "$E" "$out"
        [[ $before == "$(cert_all)" ]]; rc_is "shared $shared: a plan changes nothing" 0 "$?"
        id=$(g16_plan link_cert=own)
        if [[ $shared == no ]]; then
            # A request of before the change waits half sent through the apply.
            python3 "$REPO/tests/held-request.py" "$SHARE_URL" "$E/go-cert" >"$E/held-cert.out" 2>&1 &
            held=$!
            for (( try = 0; try < 100; try++ )); do [[ -e $E/go-cert.ready ]] && break; sleep 0.1; done
        fi
        : > "$STUB_LOG"
        out=$(mgr settings apply "$id" --json); rc=$?
        if [[ $shared == no ]]; then
            : > "$E/go-cert"
            wait "$held"; rc_is 'a request in progress gets its answer' 0 "$?"
            has 'and its whole page' 'Download profile' "$(cat "$E/held-cert.out")"
        fi
        rc_is "shared $shared: it is applied" 0 "$rc"
        lacks "shared $shared: with no path in its answer" "$E/own-site" "$out"
        [[ $(file_fp) == "$own" && $(served_now) == "$own" ]]; rc_is "shared $shared: the link page answers with the owner's certificate" 0 "$?"
        [[ $(cat "$LINKS_PIDFILE") == "$pid" ]] && kill -0 "$pid"; rc_is "shared $shared: by a reload, not a restart" 0 "$?"
        lacks "shared $shared: and OpenVPN is left alone" 'restart openvpn-server@' "$(cat "$STUB_LOG")"
        [[ $(pair_count) == 2 ]]; rc_is "shared $shared: the pair from before is kept" 0 "$?"
        if grep -rq -e "$E/own-site" -e 'PRIVATE KEY' "$E/varlib/settings"; then result 0 "shared $shared: the record has no path and no key"; else result 1 "shared $shared: the record has no path and no key"; fi
        has "shared $shared: pending has the line" '"field":"link_cert"' "$(mgr settings pending --json | flat)"
        mgr settings rollback "$id" >/dev/null; rc_is "shared $shared: not confirmed, it is rolled back" 0 "$?"
        [[ $before == "$(cert_all)" ]]; rc_is "shared $shared: the old certificate answers again, and all is as before" 0 "$?"
        [[ $(cat "$LINKS_PIDFILE") == "$pid" ]]; rc_is "shared $shared: with the same link service" 0 "$?"
        [[ $(pair_count) == 1 ]]; rc_is "shared $shared: and the pair not kept is gone" 0 "$?"
        cert_kept link_cert=own; rc_is "shared $shared: it is confirmed" 0 "$?"
        [[ $(served_now) == "$own" && $(pair_count) == 1 ]]; rc_is "shared $shared: and stays, alone" 0 "$?"
        has "shared $shared: certs says which one is in use" '"fields":{"source":"own"}' "$(mgr settings certs --json | flat)"
        cert_kept link_cert=self; rc_is "shared $shared: a self-signed one is made and kept" 0 "$?"
        [[ $(served_now) == "$(file_fp)" && $(file_fp) != "$own" ]]; rc_is "shared $shared: and answers" 0 "$?"
    done
    has 'the one in use is nothing to change' 'there is nothing to change' "$(mgr settings plan link_cert=self)"
    stop_links_stub
}
test_g16_the_owners_files_are_given_once_and_never_shown() {
    local out rc id before word bad value reason
    share_server
    own_files
    before=$(cert_all)
    [[ $(cert_choice own) == '{"available":"no","reason":"not_set","source":"own"}' ]]; rc_is 'never given: own says not set' 0 "$?"
    out=$(mgr settings plan link_cert=own); has 'and the plan says where to give them' 'Give them once over SSH' "$out"
    has 'as unavailable' '"reason":"unavailable"' "$(mgr settings plan link_cert=own --json | flat)"
    for value in "$E/own-site/fullchain.pem" files copied ''; do
        out=$(mgr settings plan "link_cert=$value" --json 2>&1 | flat)
        has "link_cert=${value##*/} is refused" '"reason":"invalid"' "$out"
        lacks "link_cert=${value##*/} is not repeated" "$E/own-site" "$out"
    done
    ok_if 'nothing is remembered yet' test ! -e "$E/cfg/link-cert/own"
    [[ $before == "$(cert_all)" ]]; rc_is 'and nothing changed' 0 "$?"

    # A file the links refuse is not remembered; one they take is.
    out=$(menu "7\n5\n2\n2\n$E/own-site/fullchain.pem\n$E/own-site/fullchain.pem\n0\n0\n")
    has 'a key that does not fit is refused' 'Nothing changed' "$out"
    ok_if 'and not remembered' test ! -e "$E/cfg/link-cert/own"
    own_set >/dev/null
    [[ $(cat "$E/cfg/link-cert/own") == "$E/own-site/fullchain.pem"$'\n'"$E/own-site/privkey.pem" ]]; rc_is 'the files the links took are remembered' 0 "$?"
    [[ $(stat -c %a "$E/cfg/link-cert/own") == 600 ]]; rc_is 'for root only' 0 "$?"
    self_set >/dev/null
    ok_if 'they stay when the links use another certificate' test -s "$E/cfg/link-cert/own"
    has 'and Details shows them' "$E/own-site/fullchain.pem" "$(menu '7\n5\n3\n0\n0\n')"
    out=$(mgr settings certs; mgr settings certs --json)
    lacks 'the interface does not' "$E/own-site" "$out"
    [[ $(cert_choice own) == '{"available":"yes","reason":null,"source":"own"}' ]]; rc_is 'it says they can be chosen' 0 "$?"

    # Each way they can be unusable: the reason, a plan refused, and nothing changed.
    before=$(cert_all)
    cp -r "$E/own-site" "$E/own-kept"
    for bad in missing:gone ended:old key_mismatch:key wrong_address:name unreadable:text not_trusted:self; do
        reason=${bad%%:*} word=${bad#*:}
        rm -rf "$E/own-site"; cp -r "$E/own-kept" "$E/own-site"
        case $word in
            gone) rm -f "$E/own-site/privkey.pem" ;;
            old) own_files 1 ;;
            key) openssl ecparam -name prime256v1 -genkey -noout -out "$E/own-site/privkey.pem" 2>/dev/null ;;
            name) make_test_ca vpn.example.com "$E/own-site" fullchain.pem privkey.pem ;;
            text) echo 'no certificate' > "$E/own-site/fullchain.pem" ;;
            self) openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes -keyout "$E/own-site/privkey.pem" -out "$E/own-site/fullchain.pem" \
                -days 30 -subj /CN=127.0.0.1 -addext 'subjectAltName=IP:127.0.0.1' >/dev/null 2>&1 ;;
        esac
        [[ $(cert_choice own) == "{\"available\":\"no\",\"reason\":\"$reason\",\"source\":\"own\"}" ]]; rc_is "$reason: certs gives the reason" 0 "$?"
        out=$(mgr settings plan link_cert=own --json 2>&1); rc=$?
        rc_is "$reason: the plan is refused" 1 "$rc"
        has "$reason: as unavailable" '"reason":"unavailable"' "$(flat <<<"$out")"
        has "$reason: and says why" 'Your own certificate cannot be used: ' "$out"
        lacks "$reason: without a path" "$E/own-site" "$out"
        [[ $before == "$(cert_all)" ]]; rc_is "$reason: nothing changes" 0 "$?"
    done
    rm -rf "$E/own-site"; cp -r "$E/own-kept" "$E/own-site"

    # Gone between the plan and the apply: nothing is changed, and no timer is armed.
    id=$(g16_plan link_cert=own)
    rm -rf "$E/own-site"
    : > "$STUB_LOG"
    out=$(mgr settings apply "$id" --json 2>&1 | flat)
    has 'files gone since the plan are unavailable' '"reason":"unavailable"' "$out"
    lacks 'and no timer is armed' 'systemd-run' "$(cat "$STUB_LOG")"
    ok_if 'nothing waits' test ! -e "$E/varlib/settings/pending"
    [[ $before == "$(cert_all)" && $(pair_count) == 1 ]]; rc_is 'and nothing changed' 0 "$?"
    cp -r "$E/own-kept" "$E/own-site"
    out=$(DARBAN_TEST_FAIL=change_cert_copy mgr settings apply "$id"); rc=$?
    rc_is 'a copy that fails fails the apply' 1 "$rc"
    has 'with nothing changed' 'Nothing was changed' "$out"
    [[ $before == "$(cert_all)" && $(pair_count) == 1 && ! -e $E/varlib/settings/pending ]]; rc_is 'and nothing left behind' 0 "$?"

    # Renewed at the same paths: the same source, and a change.
    cert_kept link_cert=own; rc_is 'the files are chosen' 0 "$?"
    has 'again is nothing to change' 'there is nothing to change' "$(mgr settings plan link_cert=own)"
    own_files 40
    out=$(mgr settings plan link_cert=own)
    has 'renewed, the plan has the new last day' 'link page: valid_until, ' "$out"
    cert_kept link_cert=own; rc_is 'and it is kept' 0 "$?"
    cmp -s "$E/cfg/link-cert.pem" "$E/own-site/fullchain.pem"; rc_is 'the links use the renewed files' 0 "$?"
    [[ $(served_now) == "$(pem_fp "$E/own-site/fullchain.pem")" ]]; rc_is 'and the page answers with them' 0 "$?"

    # A certificate changed since the plan was made is another server than the plan read.
    id=$(g16_plan link_cert=self)
    self_set >/dev/null
    out=$(mgr settings apply "$id" --json 2>&1)
    has 'a certificate changed since is plan_stale' '"reason":"plan_stale"' "$(flat <<<"$out")"
    lacks 'without the path of the certificate' 'link-cert.pem' "$out"
    stop_links_stub
}
test_g16_the_owners_files_of_the_version_before_are_remembered_once() {
    local id
    share_server
    own_files
    own_set >/dev/null
    # As the version before wrote it: the pair says where it came from, and nothing else remembers that.
    rm -f "$E/cfg/link-cert/own" "$E/cfg/link-cert/current/choice"
    has 'the pair in use is the owner'"'"'s own' '"fields":{"source":"own"}' "$(mgr settings certs --json | flat)"
    [[ $(cert_choice own) == '{"available":"yes","reason":null,"source":"own"}' ]]; rc_is 'and can be chosen' 0 "$?"
    ok_if 'asking writes nothing' test ! -e "$E/cfg/link-cert/own"
    cert_kept link_cert=self; rc_is 'the links move to another certificate' 0 "$?"
    [[ $(head -n 1 "$E/cfg/link-cert/own") == "$E/own-site/fullchain.pem" ]]; rc_is 'and the files are remembered by then' 0 "$?"
    cert_kept link_cert=own; rc_is 'so they can come back' 0 "$?"
    # Once: another pair of before, with other files, does not replace what is remembered.
    printf '%s\n%s\n' "$E/elsewhere/a.pem" "$E/elsewhere/b.pem" > "$E/cfg/link-cert/current/origin"
    rm -f "$E/cfg/link-cert/current/choice"
    cert_kept link_cert=self
    [[ $(head -n 1 "$E/cfg/link-cert/own") == "$E/own-site/fullchain.pem" ]]; rc_is 'what is remembered stays' 0 "$?"
    # A pair taken from another tool is not the owner's own.
    rm -f "$E/cfg/link-cert/own"
    make_test_ca 127.0.0.1 "$E/panel-cert/site" fullchain.pem privkey.pem
    cert_kept link_cert=tool; rc_is 'one another tool got is chosen' 0 "$?"
    rm -f "$E/cfg/link-cert/current/choice"
    has 'and known as such, also without its word' '"fields":{"source":"tool"}' "$(mgr settings certs --json | flat)"
    cert_kept link_cert=self
    ok_if 'it is not remembered as the owner'"'"'s' test ! -e "$E/cfg/link-cert/own"
    stop_links_stub
}
test_g16_the_sources_of_link_cert() {
    local out id
    share_server
    out=$(mgr settings plan link_cert=letsencrypt)
    has 'without one of its own, letsencrypt says to get it first' 'Get it first from the menu' "$out"
    [[ $(cert_choice letsencrypt) == '{"available":"no","reason":"none_here","source":"letsencrypt"}' ]]; rc_is 'and certs that there is none' 0 "$?"
    [[ $(cert_choice tool) == '{"available":"no","reason":"none_here","source":"tool"}' ]]; rc_is 'nor of another tool' 0 "$?"
    [[ $(cert_choice self) == '{"available":"yes","reason":null,"source":"self"}' ]]; rc_is 'self-signed is always there' 0 "$?"
    : > "$STUB_LOG"
    make_test_ca 127.0.0.1 "$E/le/live/darban-ovpn-links" fullchain.pem privkey.pem
    make_test_ca 127.0.0.1 "$E/panel-cert/site" fullchain.pem privkey.pem 50
    cert_kept link_cert=letsencrypt; rc_is 'the one this tool got is taken' 0 "$?"
    cmp -s "$E/cfg/link-cert.pem" "$E/le/live/darban-ovpn-links/fullchain.pem" && [[ $(served_now) == "$(file_fp)" ]]; rc_is 'and answers' 0 "$?"
    cert_kept link_cert=tool; rc_is 'the one another tool got is taken' 0 "$?"
    cmp -s "$E/cfg/link-cert.pem" "$E/panel-cert/site/fullchain.pem" && [[ $(served_now) == "$(file_fp)" ]]; rc_is 'and answers' 0 "$?"
    lacks 'nothing was asked of Let'"'"'s Encrypt' certbot "$(cat "$STUB_LOG")"
    # One of its own that ends before a link would.
    make_test_ca 127.0.0.1 "$E/le/live/darban-ovpn-links" fullchain.pem privkey.pem 1
    [[ $(cert_choice letsencrypt) == '{"available":"no","reason":"ended","source":"letsencrypt"}' ]]; rc_is 'one that ends too soon is said' 0 "$?"
    has 'and refused' 'Renew it first from the menu' "$(mgr settings plan link_cert=letsencrypt)"
    stop_links_stub
}
test_g16_an_apply_of_link_cert_killed_anywhere_is_rolled_back_whole() {
    local out id before where
    share_server
    own_files; own_set >/dev/null; self_set >/dev/null
    share_now yes; rc_is 'the port is shared' 0 "$?"
    before=$(cert_all)
    # Before the record there is nothing to roll back, and the next change takes the pair that was made away.
    id=$(g16_plan link_cert=own)
    DARBAN_TEST_FAIL=change_die_pair_made mgr settings apply "$id" >/dev/null; rc_not0 'the apply dies before its record' "$?"
    ok_if 'nothing waits' test ! -e "$E/varlib/settings/pending"
    [[ $before == "$(cert_all)" ]]; rc_is 'and nothing changed' 0 "$?"
    for where in pending after_pair before_openvpn after_links after_cert; do
        id=$(g16_plan link_cert=own)
        DARBAN_TEST_FAIL=change_die_$where mgr settings apply "$id" >/dev/null; rc_not0 "$where: the apply dies" "$?"
        ok_if "$where: the change waits" test -s "$E/varlib/settings/pending/pair"
        out=$(mgr settings confirm "$id" --json | flat)
        has "$where: a confirm is refused" '"reason":"conflict"' "$out"
        [[ $(g16_outcomes_of "$id") == rolled_back ]]; rc_is "$where: it is rolled back" 0 "$?"
        [[ $before == "$(cert_all)" && $(pair_count) == 1 ]]; rc_is "$where: all is as before" 0 "$?"
    done
    # A rollback that dies too is run again by the timer, from its first step.
    for where in after_pair before_openvpn after_links after_cert; do
        id=$(g16_plan link_cert=own)
        mgr settings apply "$id" >/dev/null
        DARBAN_TEST_FAIL=change_die_$where mgr settings rollback "$id" >/dev/null; rc_not0 "$where: the rollback dies" "$?"
        [[ -z $(g16_outcomes_of "$id") && $(pair_count) == 2 ]]; rc_is "$where: with no outcome, and both pairs" 0 "$?"
        mgr settings rollback "$id" >/dev/null; rc_is "$where: the next one finishes" 0 "$?"
        [[ $before == "$(cert_all)" && $(pair_count) == 1 ]]; rc_is "$where: and all is as before" 0 "$?"
    done
    stop_links_stub
}
test_g16_a_link_service_that_does_not_take_the_certificate() {
    local out rc id before
    share_server
    own_files; own_set >/dev/null; self_set >/dev/null
    before=$(cert_all)
    id=$(g16_plan link_cert=own)
    out=$(FAKE_RELOAD_FAIL=1 mgr settings apply "$id"); rc=$?
    rc_is 'a service that does not take the new certificate fails the apply' 1 "$rc"
    has 'it names the step' 'The change did not work: the link page answering with its certificate' "$out"
    has 'and nothing was changed' 'Nothing was changed: the previous settings are back' "$out"
    [[ $before == "$(cert_all)" && $(pair_count) == 1 ]]; rc_is 'the old one answers' 0 "$?"
    # One that does not take the old certificate back holds the rollback up: nothing says the settings are back.
    id=$(g16_plan link_cert=own)
    mgr settings apply "$id" >/dev/null; rc_is 'the next apply works' 0 "$?"
    out=$(FAKE_RELOAD_FAIL=1 mgr settings rollback "$id" --json 2>&1); rc=$?
    rc_is 'a rollback the service does not take is partial' 3 "$rc"
    has 'it names the step too' 'rollback did not finish: the link page answering with its certificate' "$out"
    [[ -z $(g16_outcomes_of "$id") && -d $E/varlib/settings/pending ]]; rc_is 'the change still waits' 0 "$?"
    mgr settings rollback "$id" >/dev/null; rc_is 'and the next try finishes' 0 "$?"
    [[ $before == "$(cert_all)" && $(g16_outcomes_of "$id") == rolled_back ]]; rc_is 'with all as before' 0 "$?"
    # One from before the last update cannot take another certificate while it runs: the plan says so.
    rm -f "$E/links/.reloadable"
    out=$(mgr settings plan link_cert=own --json 2>&1)
    has 'a service that cannot reload makes it unavailable' '"reason":"unavailable"' "$(flat <<<"$out")"
    has 'and says what to do' 'It ends a minute after the last link' "$out"
    # With no link service the files are enough.
    stop_links_stub; sleep 0.3
    id=$(g16_plan link_cert=own)
    : > "$STUB_LOG"
    mgr settings apply "$id" >/dev/null; rc_is 'with no link service it is applied' 0 "$?"
    [[ $(file_fp) == "$(pem_fp "$E/own-site/fullchain.pem")" ]]; rc_is 'the pair is switched' 0 "$?"
    mgr settings rollback "$id" >/dev/null; rc_is 'and switched back' 0 "$?"
    [[ $(file_fp) != "$(pem_fp "$E/own-site/fullchain.pem")" ]]; rc_is 'to the old one' 0 "$?"
    ! grep -Eq '^systemctl (--no-block )?(start|restart|reload) darban-links' "$STUB_LOG"; rc_is 'and nothing was started' 0 "$?"
}
test_g16_a_boot_with_a_waiting_link_cert_starts_the_old_certificate() {
    local id shared old
    share_server
    own_files; own_set >/dev/null; self_set >/dev/null
    old=$(file_fp)
    for shared in no yes; do
        if [[ $shared == yes ]]; then share_now yes; rc_is 'the port is shared' 0 "$?"; fi
        id=$(g16_plan link_cert=own)
        mgr settings apply "$id" >/dev/null; rc_is "shared $shared: it is applied" 0 "$?"
        systemctl stop darban-links.service; systemctl stop openvpn-server@server.service
        : > "$STUB_LOG"
        mgr settings rollback --boot >/dev/null; rc_is "shared $shared: the boot unit rolls it back" 0 "$?"
        [[ $(file_fp) == "$old" ]] && pair_layout && pair_matches; rc_is "shared $shared: the old pair is in use" 0 "$?"
        [[ $(g16_outcomes_of "$id") == rolled_back && $(pair_count) == 1 ]]; rc_is "shared $shared: alone, with its outcome" 0 "$?"
        ! grep -Eq '^systemctl (--no-block )?(start|restart|reload|enable|disable) ' "$STUB_LOG"; rc_is "shared $shared: the unit starts nothing" 0 "$?"
        systemctl start openvpn-server@server.service
        systemctl restart darban-links.service; sleep 0.5
        [[ $(served_now) == "$old" ]]; rc_is "shared $shared: the service that starts after it has the old certificate" 0 "$?"
    done
    stop_links_stub
}
test_g16_a_renewal_while_a_change_waits_is_taken_when_it_ends() {
    local out rc id key end live=$E/le/live/darban-ovpn-links mark=$E/cfg/link-cert/refresh-due days=40 during
    share_server
    make_test_ca 127.0.0.1 "$live" fullchain.pem privkey.pem
    for key in link_cert=self verb=4; do
        for end in rollback confirm; do
            if [[ $(mgr settings certs --json | flat) != *'"fields":{"source":"letsencrypt"}'* ]]; then cert_kept link_cert=letsencrypt; fi
            if [[ $key == verb=* ]]; then key=verb=$(( ${key#*=} + 1 )); fi
            id=$(g16_plan "$key")
            mgr settings apply "$id" >/dev/null; rc_is "$key, $end: a change waits" 0 "$?"
            during=$(file_fp)
            # certbot renews, and runs the hook once.
            days=$((days + 1))
            make_test_ca 127.0.0.1 "$live" fullchain.pem privkey.pem "$days"
            out=$(mgr reload-links); rc=$?
            rc_is "$key, $end: the hook does not fail" 0 "$rc"
            has "$key, $end: it says the renewal comes later" 'links take it later' "$out"
            ok_if "$key, $end: and marks it" test -s "$mark"
            [[ $(file_fp) == "$during" && $(served_now) == "$during" ]]; rc_is "$key, $end: nothing changes while it waits" 0 "$?"
            mgr settings "$end" "$id" >/dev/null; rc_is "$key, $end: the change ends" 0 "$?"
            ok_if "$key, $end: the mark is gone" test ! -e "$mark"
            if [[ $key == link_cert=self && $end == confirm ]]; then
                [[ $(file_fp) == "$during" ]]; rc_is "$key, $end: the certificate that was confirmed stays" 0 "$?"
            else
                cmp -s "$E/cfg/link-cert.pem" "$live/fullchain.pem"; rc_is "$key, $end: the renewed certificate is in use" 0 "$?"
                has "$key, $end: from the same source" '"fields":{"source":"letsencrypt"}' "$(mgr settings certs --json | flat)"
            fi
            [[ $(served_now) == "$(file_fp)" && $(pair_count) == 1 ]]; rc_is "$key, $end: and answers, alone" 0 "$?"
        done
    done
    # The process dies once the change has ended, before it took the renewal: the five-minute check does.
    id=$(g16_plan link_cert=self)
    mgr settings apply "$id" >/dev/null
    make_test_ca 127.0.0.1 "$live" fullchain.pem privkey.pem 60
    mgr reload-links >/dev/null
    mgr sweep >/dev/null 2>&1
    ok_if 'the check leaves the mark while the change waits' test -s "$mark"
    DARBAN_TEST_FAIL=change_die_ended mgr settings rollback "$id" >/dev/null; rc_not0 'the rollback dies at its end' "$?"
    [[ $(g16_outcomes_of "$id") == rolled_back && ! -e $E/varlib/settings/pending && -s $mark ]]; rc_is 'the change has ended, and the mark is there' 0 "$?"
    # A service that does not take it keeps the mark for the next check.
    FAKE_RELOAD_FAIL=1 mgr sweep >/dev/null 2>&1
    ok_if 'a refresh that did not work keeps the mark' test -s "$mark"
    mgr sweep >/dev/null 2>&1; rc_is 'the five-minute check runs' 0 "$?"
    ok_if 'and the mark is gone' test ! -e "$mark"
    cmp -s "$E/cfg/link-cert.pem" "$live/fullchain.pem" && [[ $(served_now) == "$(file_fp)" ]]; rc_is 'the renewed certificate is in use, and answers' 0 "$?"
    [[ $(pair_count) == 1 ]]; rc_is 'and no pair is left over' 0 "$?"
    stop_links_stub
}
test_g16_a_confirm_of_link_cert_that_dies_after_its_outcome_keeps_the_hook() {
    # The outcome is written and the process dies: whatever finds the record next keeps the change, and certbot's hook.
    local out id how conf=$E/le/renewal/darban-ovpn-links.conf
    share_server
    make_test_ca 127.0.0.1 "$E/le/live/darban-ovpn-links" fullchain.pem privkey.pem
    mkdir -p "$E/le/renewal"
    for how in timer boot confirm; do
        echo 'authenticator = standalone' > "$conf"
        id=$(g16_plan link_cert=letsencrypt)
        mgr settings apply "$id" >/dev/null; rc_is "$how: it is applied" 0 "$?"
        DARBAN_TEST_FAIL=change_die_confirmed mgr settings confirm "$id" >/dev/null; rc_not0 "$how: the confirm dies" "$?"
        [[ $(g16_outcomes_of "$id") == confirmed && -d $E/varlib/settings/pending ]]; rc_is "$how: after its outcome, with the record still there" 0 "$?"
        if grep -q renew_hook "$conf"; then result 0 "$how: and before the hook"; else result 1 "$how: and before the hook"; fi
        case $how in
            timer) mgr settings rollback "$id" >/dev/null ;;
            boot) mgr settings rollback --boot >/dev/null ;;
            confirm) mgr settings confirm "$id" >/dev/null ;;
        esac
        rc_is "$how: the next one ends it" 0 "$?"
        ok_if "$how: nothing waits" test ! -e "$E/varlib/settings/pending"
        cmp -s "$E/cfg/link-cert.pem" "$E/le/live/darban-ovpn-links/fullchain.pem"; rc_is "$how: the change is kept" 0 "$?"
        [[ $(pair_count) == 1 ]]; rc_is "$how: and the pair from before is gone" 0 "$?"
        grep -qx "renew_hook = $E/sbin/darban reload-links" "$conf"; rc_is "$how: certbot's renewals reach the links" 0 "$?"
        cert_kept link_cert=self; rc_is "$how: back to a self-signed one" 0 "$?"
    done
    stop_links_stub
}
test_g16_a_link_made_while_link_cert_waits_keeps_both_pairs() {
    local out id before
    share_server
    own_files; own_set >/dev/null; self_set >/dev/null
    before=$(file_fp)
    id=$(g16_plan link_cert=own)
    mgr settings apply "$id" >/dev/null
    out=$(menu '5\nalice\n1\n1\n0\n')
    has 'a link is made while the change waits' '/l/' "$out"
    [[ $(pair_count) == 2 && $(served_now) == "$(pem_fp "$E/own-site/fullchain.pem")" ]]; rc_is 'with the certificate that waits, and both pairs stay' 0 "$?"
    out=$(self_set)
    has 'the menu does not change the certificate now' 'waits for its confirmation' "$out"
    lacks 'and does not say it did' 'Links use a self-signed certificate' "$out"
    [[ $(pair_count) == 2 && $(file_fp) == "$(pem_fp "$E/own-site/fullchain.pem")" ]]; rc_is 'nothing moved' 0 "$?"
    mgr settings rollback "$id" >/dev/null; rc_is 'it is rolled back' 0 "$?"
    [[ $(file_fp) == "$before" && $(served_now) == "$before" ]]; rc_is 'to the old certificate' 0 "$?"
    # A new address waits, and the certificate is for the old one: a link to try it can still be made.
    out=$(mgr settings plan server_address=127.0.0.2)
    has 'an address the certificate is not for is said' 'the certificate of the link page is not for the new address' "$out"
    has 'in JSON too' '"cert_mismatch":"true"' "$(mgr settings plan server_address=127.0.0.2 --json | flat)"
    id=$(g16_plan server_address=127.0.0.2)
    mgr settings apply "$id" >/dev/null; rc_is 'and not refused' 0 "$?"
    has 'a link is made for the new address' 'https://127.0.0.2:' "$(menu '5\nalice\n1\n1\n0\n')"
    [[ $(file_fp) == "$before" ]]; rc_is 'with the certificate as it was' 0 "$?"
    mgr settings rollback "$id" >/dev/null
    stop_links_stub
}
test_g16_link_cert_with_another_key_in_one_plan() {
    local out rc id before
    share_server
    before=$(cert_all)
    # In any order the certificate is made for the new address.
    out=$(mgr settings plan link_cert=self server_address=127.0.0.2 --json | flat)
    has 'an address and a certificate for it: both lines' '"field":"address","new":"127.0.0.2"' "$out"
    has 'and no mismatch' '"cert_mismatch":"false"' "$out"
    has 'the links move with the address' '"links_move":"true"' "$out"
    id=$(g16_plan link_cert=self server_address=127.0.0.2)
    mgr settings apply "$id" >/dev/null; rc_is 'they are one change' 0 "$?"
    openssl x509 -in "$E/cfg/link-cert.pem" -noout -ext subjectAltName | grep -q '127\.0\.0\.2'; rc_is 'the certificate is for the new address' 0 "$?"
    [[ $(served_now) == "$(file_fp)" ]]; rc_is 'and answers' 0 "$?"
    mgr settings rollback "$id" >/dev/null; rc_is 'and roll back as one' 0 "$?"
    [[ $before == "$(cert_all)" ]]; rc_is 'to the old address and the old certificate' 0 "$?"
    # An own certificate for the old address does not fit a plan that moves it.
    own_files; own_set >/dev/null
    out=$(mgr settings plan server_address=127.0.0.2 link_cert=own --json 2>&1 | flat)
    has 'files for another address are refused in it' '"reason":"unavailable"' "$out"
    self_set >/dev/null
    has 'twice in one plan is refused' '"reason":"invalid"' "$(mgr settings plan link_cert=own link_cert=self --json | flat)"
    # The certificate in use cannot serve links: port_share alone is refused, and with link_cert the new one counts.
    make_test_ca vpn.example.com "$E/cfg/link-cert/current" fullchain.pem privkey.pem
    systemctl reload darban-links.service; sleep 0.5
    before=$(cert_all)
    out=$(mgr settings plan port_share=yes)
    has 'port_share without a usable certificate says what to add' 'Add link_cert to the same plan' "$out"
    id=$(g16_plan port_share=yes link_cert=own)
    [[ -n $id ]]; rc_is 'with link_cert it is a plan' 0 "$?"
    out=$(mgr settings apply "$id"); rc=$?; rc_is 'and applied' 0 "$rc"
    if (( rc )); then printf '%s\n' "$out" | sed 's/^/    | /'; fi
    conf_shares; rc_is 'the port is shared' 0 "$?"
    [[ $(served_now) == "$(pem_fp "$E/own-site/fullchain.pem")" ]]; rc_is 'and the page behind it has the new certificate' 0 "$?"
    out=$(mgr settings rollback "$id"); rc=$?; rc_is 'not confirmed, it is rolled back' 0 "$rc"
    if (( rc )); then printf '%s\n' "$out" | sed 's/^/    | /'; tail -n 5 "$E/links.log" | sed 's/^/    | /'; fi
    [[ $before == "$(cert_all)" ]]; rc_is 'the port and the certificate are as before' 0 "$?"
    cert_kept port_share=yes link_cert=own; rc_is 'and both can be kept' 0 "$?"
    [[ $(served_now) == "$(pem_fp "$E/own-site/fullchain.pem")" ]]; rc_is 'and stay' 0 "$?"
    stop_links_stub
}
# ---------- cert.get: the job that gets this tool's Let's Encrypt certificate, apart from using it ----------
cg_server() {
    # cg_server: share_server with a public address, vpn.example.com, snap and apt that record what
    # they are asked, and a certbot that "issues" the certificate in $E/le-new as Let's Encrypt would (FAKE_CERTBOT_FROM:
    # another folder), runs this tool's hook as certbot does, and says in the log whether it got the CA lock's file
    # descriptor from whoever ran it. FAKE_CERTBOT: rate (the weekly limit), unreachable, or slow (it never ends).
    share_server
    echo vpn.example.com > "$E/cfg/domain"
    : > "$E/cfg/.server-setup-started"
    fake_snap
    make_test_ca vpn.example.com "$E/le-new" fullchain.pem privkey.pem 90
    printf '#!/usr/bin/env bash\nle=%q E=%q\n' "$E/le" "$E" > "$E/certbot.stub"
    cat >> "$E/certbot.stub" <<'STUB'
if [[ $1 == --version ]]; then echo "certbot 5.9.0"; exit 0; fi
echo "certbot $*" >> "$STUB_LOG"
if [[ -e /proc/$$/fd/9 ]]; then echo 'certbot: the CA lock was held' >> "$STUB_LOG"; fi
case ${FAKE_CERTBOT:-} in
    rate) echo 'An unexpected error occurred: too many certificates (5) already issued for this exact set of identifiers in the last 168h0m0s, retry after 2026-11-12 04:12:00 UTC'; exit 1 ;;
    unreachable) echo 'Timeout during connect (likely firewall problem)'; exit 1 ;;
    slow) sleep 41; exit 0 ;;
esac
mkdir -p "$le/live/darban-ovpn-links" "$le/renewal"
cp "${FAKE_CERTBOT_FROM:-$E/le-new}"/*.pem "$le/live/darban-ovpn-links/"
[[ -s $le/renewal/darban-ovpn-links.conf ]] || echo 'authenticator = standalone' > "$le/renewal/darban-ovpn-links.conf"
echo 'certbot: hook' >> "$STUB_LOG"
bash "$E/manager.sh" reload-links </dev/null >/dev/null 2>&1
exit 0
STUB
    chmod +x "$E/certbot.stub"
    cp "$E/certbot.stub" "$E/bin/certbot"
    cat > "$E/bin/apt-get" <<'STUB'
#!/usr/bin/env bash
echo "apt-get $*" >> "$STUB_LOG"
wait=$(sed -n 's/.*DPkg::Lock::Timeout=\([0-9]*\).*/\1/p' <<<"$*")
case " $* " in
    *" update "*) exit 0 ;;
    *" --download-only "*) if [[ -n ${FAKE_APT_SLOW:-} ]]; then sleep 43; fi; exit 0 ;;
    *" install "*)
        if [[ -n ${FAKE_APT_LOCKED:-} ]]; then sleep "${wait:-0}"; echo 'E: Could not get lock /var/lib/dpkg/lock-frontend'; exit 100; fi
        if [[ -n ${FAKE_APT_FAIL:-} ]]; then exit 100; fi
        echo 'dpkg: started' >> "$STUB_LOG"; sleep "${FAKE_DPKG_TIME:-0}"; echo 'dpkg: ended' >> "$STUB_LOG"
        cp "${STUB_LOG%/*}/certbot.stub" "${STUB_LOG%/*}/bin/certbot" ;;
esac
exit 0
STUB
    chmod +x "$E/bin/apt-get"
    printf '#!/usr/bin/env bash\nif [[ $1 == policy ]]; then echo "  Candidate: 2.9.0-1"; fi\n' > "$E/bin/apt-cache"
    chmod +x "$E/bin/apt-cache"
}
cg_run() {
    # cg_run [NAME=value]...: a cert.get job started, then run here to its end with those variables; CG_JSON is what
    # job get --json says of it, CG_ID its ID, and CG_TOOK the seconds its process ran. Its temporary files go to
    # $E/cg-tmp, which a job leaves empty.
    local start
    mkdir -p "$E/cg-tmp"
    CG_ID=$(job_id_of "$(mgr job start cert.get)")
    start=$SECONDS
    env TMPDIR="$E/cg-tmp" "$@" bash "$E/manager.sh" job run "$CG_ID" cert.get >"$E/cg.out" 2>&1 </dev/null
    CG_TOOK=$(( SECONDS - start ))
    CG_JSON=$(mgr job get "$CG_ID" --json)
}
cg_left_running() { pgrep -f "sleep $1" >/dev/null; }
test_cert_get_gets_it_and_the_links_keep_theirs() {
    local before pid new renewed id
    cg_server
    new=$(pem_fp "$E/le-new/fullchain.pem")
    before=$(cert_all) pid=$(cat "$LINKS_PIDFILE")
    : > "$STUB_LOG"
    cg_run
    has 'the job is done' '"state":"done"' "$CG_JSON"
    has 'in three steps' '"step":3,"steps":3' "$CG_JSON"
    has 'it is new' '"outcome":"new"' "$CG_JSON"
    has 'one of the 5 a week, as this server counts' '"counted":"yes"' "$CG_JSON"
    has 'for the address it read' '"address":"vpn.example.com"' "$CG_JSON"
    has 'with the day it ends' '"valid_until":"' "$CG_JSON"
    has 'and its result' 'certificate vpn.example.com new' "$CG_JSON"
    has 'it says how to use it' 'choose this one with link_cert=letsencrypt' "$CG_JSON"
    lacks 'no path in what it says' "$E" "$CG_JSON"
    grep -q 'certbot certonly --standalone' "$STUB_LOG"; rc_is 'certbot was asked' 0 "$?"
    lacks 'without the CA lock' 'certbot: the CA lock was held' "$(cat "$STUB_LOG")"
    grep -q ' vpn.example.com new$' "$E/varlib/link-certificates.log"; rc_is 'it is recorded in the weekly count' 0 "$?"
    grep -qx 'certbot_cert darban-ovpn-links' "$E/cfg/.server-setup-started"; rc_is 'and for Remove everything, though the links never took it' 0 "$?"
    has 'certbot ran its hook' 'certbot: hook' "$(cat "$STUB_LOG")"
    [[ $before == "$(cert_all)" ]]; rc_is 'the links keep theirs: no pair is made or switched' 0 "$?"
    [[ $(cat "$LINKS_PIDFILE") == "$pid" ]]; rc_is 'the same link service' 0 "$?"
    if grep -Eq 'systemctl (reload|restart|start) darban-links' "$STUB_LOG"; then result 0 'which was neither reloaded nor started'; else result 1 'which was neither reloaded nor started'; fi
    [[ $(cert_choice letsencrypt) == '{"available":"yes","reason":null,"source":"letsencrypt"}' ]]; rc_is 'link_cert=letsencrypt can be chosen' 0 "$?"
    id=$(g16_plan link_cert=letsencrypt)
    mgr settings apply "$id" >/dev/null; rc_is 'it is applied' 0 "$?"
    [[ $(served_now) == "$new" ]]; rc_is 'and the links answer with it' 0 "$?"
    mgr settings rollback "$id" >/dev/null; rc_is 'it is rolled back' 0 "$?"
    [[ $before == "$(cert_all)" ]]; rc_is 'and all is as before' 0 "$?"
    cert_kept link_cert=letsencrypt; rc_is 'it is confirmed' 0 "$?"
    [[ $(served_now) == "$new" ]]; rc_is 'and stays' 0 "$?"

    # Two starts in a row: the second finds it here and not due, and asks nothing.
    : > "$STUB_LOG"
    cg_run
    has 'a second start is done' '"state":"done"' "$CG_JSON"
    has 'with the one that is here' '"outcome":"present"' "$CG_JSON"
    has 'none of the 5 used' '"counted":"no"' "$CG_JSON"
    lacks 'nothing was asked of Let'"'"'s Encrypt' 'certbot ' "$(cat "$STUB_LOG")"
    [[ $(grep -c ' vpn.example.com ' "$E/varlib/link-certificates.log") == 1 ]]; rc_is 'and only one is counted' 0 "$?"

    # One that is due is renewed, and reaches the links that use it through the hook, by a reload.
    make_test_ca vpn.example.com "$E/le/live/darban-ovpn-links" fullchain.pem privkey.pem 1
    make_test_ca vpn.example.com "$E/le-renewed" fullchain.pem privkey.pem 90
    renewed=$(pem_fp "$E/le-renewed/fullchain.pem") pid=$(cat "$LINKS_PIDFILE")
    : > "$STUB_LOG"
    cg_run FAKE_CERTBOT_FROM="$E/le-renewed"
    has 'one that is due is renewed' '"outcome":"renewed"' "$CG_JSON"
    has 'a renewal is not counted' '"counted":"no"' "$CG_JSON"
    grep -q 'certbot renew --non-interactive --cert-name darban-ovpn-links' "$STUB_LOG"; rc_is 'certbot renewed it' 0 "$?"
    [[ $(served_now) == "$renewed" ]]; rc_is 'the links that use it answer with the renewed one' 0 "$?"
    [[ $(cat "$LINKS_PIDFILE") == "$pid" ]]; rc_is 'without a restart' 0 "$?"

    # While the links use another one, a renewal moves nothing.
    cert_kept link_cert=self; rc_is 'the links take a self-signed one' 0 "$?"
    before=$(cert_all) pid=$(cat "$LINKS_PIDFILE")
    make_test_ca vpn.example.com "$E/le/live/darban-ovpn-links" fullchain.pem privkey.pem 1
    : > "$STUB_LOG"
    cg_run
    has 'it is renewed' '"outcome":"renewed"' "$CG_JSON"
    [[ $before == "$(cert_all)" && $(cat "$LINKS_PIDFILE") == "$pid" ]]; rc_is 'and the links keep theirs' 0 "$?"
    if grep -Eq 'systemctl (reload|restart) darban-links' "$STUB_LOG"; then result 0 'their service is left alone'; else result 1 'their service is left alone'; fi
    stop_links_stub
}
test_cert_get_while_a_change_of_settings_waits() {
    local id before
    cg_server
    id=$(g16_plan verb=4)
    mgr settings apply "$id" >/dev/null; rc_is 'a change waits' 0 "$?"
    before=$(cert_all)
    : > "$STUB_LOG"
    cg_run
    has 'the job is not held up' '"state":"done"' "$CG_JSON"
    has 'and gets it' '"outcome":"new"' "$CG_JSON"
    lacks 'without the CA lock' 'certbot: the CA lock was held' "$(cat "$STUB_LOG")"
    ok_if 'the change still waits' test -s "$E/varlib/settings/pending/record"
    [[ $before == "$(cert_all)" ]]; rc_is 'and nothing it touched changed' 0 "$?"
    mgr settings rollback "$id" >/dev/null; rc_is 'it is rolled back' 0 "$?"
    ok_if 'and the hook left no mark behind' test ! -e "$E/cfg/link-cert/refresh-due"
    stop_links_stub
}
test_cert_get_ends_truthfully_when_it_fails() {
    local out retry
    cg_server
    : > "$STUB_LOG"
    cg_run FAKE_BUSY_TCP=80
    has 'TCP 80 taken: failed' '"state":"failed"' "$CG_JSON"
    has 'as a conflict' '"code":"conflict"' "$CG_JSON"
    has 'told apart' '"reason":"port_80_taken"' "$CG_JSON"
    lacks 'nothing was asked' 'certbot ' "$(cat "$STUB_LOG")"
    cg_run FAKE_CERTBOT=rate
    retry=$(date -u -d '2026-11-12 04:12:00 UTC' +%s)
    has 'the weekly limit: failed' '"state":"failed"' "$CG_JSON"
    has 'unavailable' '"code":"unavailable"' "$CG_JSON"
    has 'told apart' '"reason":"rate_limited"' "$CG_JSON"
    has 'with the time Let'"'"'s Encrypt gave' "\"retry_after\":\"$retry\"" "$CG_JSON"
    has 'and says so' 'used up; the next one can be issued after 2026-11-12 04:12:00 UTC' "$CG_JSON"
    cg_run FAKE_CERTBOT=unreachable
    has 'not reached: told apart' '"reason":"unreachable"' "$CG_JSON"
    has 'with what to check' 'TCP port 80 is open' "$CG_JSON"
    lacks 'without the output of certbot' 'likely firewall problem' "$CG_JSON"
    lacks 'nor a file of it' 'letsencrypt.log' "$CG_JSON"
    rm -f "$E/bin/certbot"
    cg_run FAKE_APT_FAIL=1
    has 'no client: told apart' '"reason":"client_install"' "$CG_JSON"
    cp "$E/certbot.stub" "$E/bin/certbot"
    echo 10.0.0.5 > "$E/cfg/domain"
    cg_run
    has 'a private address: told apart' '"reason":"no_address"' "$CG_JSON"
    echo vpn.example.com > "$E/cfg/domain"
    cg_run FAKE_CERTBOT=slow DARBAN_TEST_CERT_GET_LIMIT=2
    has 'the time ran out: told apart' '"reason":"time_out"' "$CG_JSON"
    (( CG_TOOK <= 9 )); rc_is "it ended in time (${CG_TOOK} s)" 0 "$?"
    ! cg_left_running 41; rc_is 'and certbot does not keep running' 0 "$?"
    ok_if 'no failure got a certificate' test ! -s "$E/le/live/darban-ovpn-links/fullchain.pem"
    ok_if 'nor a line in the weekly count' test ! -s "$E/varlib/link-certificates.log"
    [[ -z $(ls -A "$E/cg-tmp") ]]; rc_is 'and no temporary file is left' 0 "$?"
    # The menu: a refusal is a failure there too, and nothing is recorded as set.
    out=$(FAKE_CERTBOT=rate in_manager eval 'capture_records r act_link_cert_set vpn.example.com letsencrypt; echo "rc=$? records=[$r]"')
    has 'the menu says why' 'they are used up' "$out"
    has 'and that the current one stays' 'The current certificate stays' "$out"
    has 'it fails, and records nothing' 'rc=1 records=[]' "$out"
    stop_links_stub
}
test_cert_get_keeps_its_limit_and_never_stops_dpkg() {
    cg_server
    rm -f "$E/bin/certbot"
    : > "$STUB_LOG"
    cg_run FAKE_APT_SLOW=1 DARBAN_TEST_CERT_GET_LIMIT=3 DARBAN_TEST_CERT_INSTALL_NEED=1
    has 'a download that never ends: failed' '"state":"failed"' "$CG_JSON"
    has 'when the time ran out' '"reason":"time_out"' "$CG_JSON"
    (( CG_TOOK <= 10 )); rc_is "in time (${CG_TOOK} s)" 0 "$?"
    lacks 'dpkg never started' 'dpkg: started' "$(cat "$STUB_LOG")"
    ! cg_left_running 43; rc_is 'the download does not keep running' 0 "$?"
    : > "$STUB_LOG"
    cg_run DARBAN_TEST_CERT_GET_LIMIT=100
    has 'too little time left to install: failed' '"reason":"time_out"' "$CG_JSON"
    grep -q -- '--download-only install certbot' "$STUB_LOG"; rc_is 'the packages were downloaded' 0 "$?"
    lacks 'but dpkg was not started' 'dpkg: started' "$(cat "$STUB_LOG")"
    : > "$STUB_LOG"
    cg_run FAKE_APT_LOCKED=1 DARBAN_TEST_CERT_GET_LIMIT=4 DARBAN_TEST_CERT_INSTALL_NEED=1
    has 'another apt holds its lock: failed' '"reason":"time_out"' "$CG_JSON"
    [[ $(sed -n 's/.*DPkg::Lock::Timeout=\([0-9]*\) .*--no-download install.*/\1/p' "$STUB_LOG") -le 3 ]]; rc_is 'apt waits for its lock only within the limit' 0 "$?"
    (( CG_TOOK <= 8 )); rc_is "in time (${CG_TOOK} s)" 0 "$?"
    : > "$STUB_LOG"
    cg_run FAKE_DPKG_TIME=4 DARBAN_TEST_CERT_GET_LIMIT=4 DARBAN_TEST_CERT_INSTALL_NEED=2
    has 'dpkg that runs past the limit is not stopped' 'dpkg: ended' "$(cat "$STUB_LOG")"
    has 'and the job says the time ran out' '"reason":"time_out"' "$CG_JSON"
    grep -q 'package certbot' "$E/cfg/.server-setup-started"; rc_is 'the certbot it installed is recorded for removal' 0 "$?"
    # The snap: one that is late is aborted in snapd, and never counted as this tool's.
    rm -f "$E/bin/certbot"
    echo 203.0.113.9 > "$E/cfg/domain"
    : > "$STUB_LOG"
    cg_run FAKE_SNAP_SLOW=1 DARBAN_SNAP_UNDO=1 DARBAN_TEST_CERT_GET_LIMIT=4
    has 'a snap install that is late: failed' '"reason":"time_out"' "$CG_JSON"
    grep -q '^snap install --no-wait --classic certbot' "$STUB_LOG"; rc_is 'it was asked without waiting' 0 "$?"
    grep -q '^snap abort 8' "$STUB_LOG"; rc_is 'and aborted in snapd' 0 "$?"
    if grep -qx 'snap certbot' "$E/cfg/.server-setup-started"; then result 0 'it is not recorded as this tool'"'"'s'; else result 1 'it is not recorded as this tool'"'"'s'; fi
    ok_if 'and nothing of it is there' test ! -e "$E/snapd/certbot"
    (( CG_TOOK <= 10 )); rc_is "in time (${CG_TOOK} s)" 0 "$?"
    ! cg_left_running 37; rc_is 'nothing of it keeps running' 0 "$?"
    stop_links_stub
}
test_cert_get_killed_in_a_step_and_started_again() {
    local step pid try
    cg_server
    for step in 1 2; do
        rm -f "$E/bin/certbot"
        if [[ $step == 2 ]]; then cp "$E/certbot.stub" "$E/bin/certbot"; fi
        CG_ID=$(job_id_of "$(mgr job start cert.get)")
        # A process group of its own, which the test can kill whole, as the job's process and what it runs.
        setsid env FAKE_APT_SLOW=1 FAKE_CERTBOT=slow bash "$E/manager.sh" job run "$CG_ID" cert.get >/dev/null 2>&1 </dev/null &
        pid=$!
        for (( try = 0; try < 100; try++ )); do [[ $(mgr job get "$CG_ID" --json) == *"\"step\":$step,\"steps\":3"* ]] && break; sleep 0.1; done
        has "step $step shows as the job runs" "\"step\":$step,\"steps\":3" "$(mgr job get "$CG_ID" --json)"
        sleep 0.5
        kill -9 -- "-$pid" 2>/dev/null; wait "$pid" 2>/dev/null
        # systemd stops what is left in the unit of a job whose process died: timeout runs in a group of its own.
        pkill -f 'sleep 4[13]' || true
        for (( try = 0; try < 50; try++ )); do [[ $(mgr job get "$CG_ID" --json) == *'"state":"interrupted"'* ]] && break; sleep 0.1; done
        has "killed in step $step: interrupted" '"state":"interrupted"' "$(mgr job get "$CG_ID" --json)"
        cp "$E/certbot.stub" "$E/bin/certbot"
        cg_run
        has "the next start after step $step works" '"state":"done"' "$CG_JSON"
        rm -rf "$E/le/live" "$E/le/renewal"
        : > "$E/varlib/link-certificates.log"
    done
    stop_links_stub
}
test_g16_the_tool_is_not_uninstalled_while_a_change_waits() {
    # Its timer and its boot unit run the tool: without it, the change would stay for good, unconfirmed.
    local out rc id
    mkdir -p "$E/fake-lib" "$E/fake-sbin" "$E/fake-units"
    : > "$E/fake-sbin/darban"
    sed -e "s#^LIB=.*#LIB=$E/fake-lib#" -e "s#^SBIN=.*#SBIN=$E/fake-sbin#" -e "s#^UNITS=.*#UNITS=$E/fake-units#" \
        -e "s#^PENDING_CHANGE=.*#PENDING_CHANGE=$E/varlib/settings/pending#" \
        -e 's/^\[\[ \$EUID == 0 \]\] .*/:/' "$REPO/setup/uninstall.sh" > "$E/lib/uninstall.sh"
    uninstall_state_paths
    id=$(g16_plan verb=4)
    mgr settings apply "$id" >/dev/null
    out=$(bash "$E/manager.sh" uninstall 2>&1 <<<'uninstall')
    has 'the tool refuses' 'before uninstalling the tool' "$out"
    lacks 'before it asks' 'Uninstall Darban VPN?' "$out"
    ok_if 'and stays' test -e "$E/fake-sbin/darban"
    out=$(bash "$E/lib/uninstall.sh" --yes 2>&1 </dev/null); rc=$?
    rc_is 'the script alone refuses too' 1 "$rc"
    has 'it says why' 'A change of settings waits for its confirmation' "$out"
    ok_if 'and removes nothing' test -e "$E/fake-sbin/darban"
    # One that begins to wait while the screen asks: the action looks again under the lock.
    mgr settings rollback "$id" >/dev/null
    id=$(g16_plan verb=4)
    out=$(FLOCK_HOOK="FLOCK_HOOK= bash $E/manager.sh settings apply $id" bash "$E/manager.sh" uninstall 2>&1 <<<'uninstall')
    has 'a change applied while it asked is seen' 'before uninstalling the tool' "$out"
    ok_if 'and the tool stays' test -e "$E/fake-sbin/darban"
    mgr settings confirm "$id" >/dev/null
    out=$(bash "$E/manager.sh" uninstall 2>&1 <<<'uninstall')
    has 'once nothing waits it is removed' 'was removed' "$out"
    grep -q 'uninstall.sh" --yes --everything' "$REPO/setup/remove-server.sh"; rc_is 'removing everything does not wait' 0 "$?"
}

# ---------- G17: every setting through the machine interface ----------
test_g17_group_two_through_the_interface_gives_the_menus_file() {
    # A setting of group 2 changed by darban settings set, as settings.set runs it, gives the file the same change in
    # the menu gives.
    local out rc
    cp "$E/cfg/config" "$E/config.start"
    menu '7\n3\n6\n0\n0\n' >/dev/null
    menu '7\n6\n7\n400\n0\n0\n0\n' >/dev/null
    grep -q '^LINK_HOURS=6$' "$E/cfg/config" && grep -q '^CLIENT_CERT_DAYS=400$' "$E/cfg/config"; rc_is 'the menu changes both' 0 "$?"
    cp "$E/cfg/config" "$E/config.menu"
    cp "$E/config.start" "$E/cfg/config"
    out=$(mgr settings set link_hours=6 client_days=400 --json); rc=$?
    rc_is 'darban settings set changes both' 0 "$rc"
    has 'and records each' '"name":"client_days"' "$out"
    cmp -s "$E/cfg/config" "$E/config.menu"; rc_is 'the file is the one the menu writes' 0 "$?"
    out=$(mgr settings set link_hours=6); rc=$?
    rc_is 'the value it has already is no error' 0 "$rc"
    has 'and it says so' 'link_hours is 6 already; nothing changed.' "$out"
    # The schema refuses what the menu refuses, and a setting of group 3 goes only through a plan.
    out=$(mgr settings set link_hours=73 --json); rc=$?
    rc_is 'a value out of range fails' 1 "$rc"
    has 'as invalid' '"reason":"invalid"' "$out"
    out=$(mgr settings set tcp_mss=1400); rc=$?
    rc_is 'a setting of group 3 is refused' 2 "$rc"
    has 'it names the keys it takes' 'is not KEY=VALUE with a key of: download_ssh_host' "$out"
    cmp -s "$E/cfg/config" "$E/config.menu"; rc_is 'nothing changed then' 0 "$?"
    has 'the schema refuses as the menu does' 'REFUSED' "$("$E/lib/darban-core" config check --key link_hours --value 73 2>&1)"
}

test_g17_group_three_through_a_plan_gives_the_menus_files() {
    # A setting of group 3 planned, applied and confirmed gives the files the same change in the menu gives.
    local out id
    g16_network
    cp "$E/cfg/config" "$E/config.start"
    cp "$E/cfg/nat.nft" "$E/nat.start"
    menu '7\n6\n9\n1400\n0\n0\n0\n' >/dev/null
    menu '7\n4\n8444\n0\n0\n' >/dev/null
    grep -q '^TCP_MSS=1400$' "$E/cfg/config" && grep -q '^LINK_PORT=8444$' "$E/cfg/config"; rc_is 'the menu changes both' 0 "$?"
    cp "$E/cfg/config" "$E/config.menu"
    cp "$E/cfg/nat.nft" "$E/nat.menu"
    cp "$E/config.start" "$E/cfg/config"
    cp "$E/nat.start" "$E/cfg/nat.nft"
    out=$(mgr settings plan tcp_mss=1400 link_port=8444)
    id=$(sed -n 's/.*Plan \([0-9a-f]\{32\}\), good for.*/\1/p' <<<"$out")
    [[ $id =~ ^[0-9a-f]{32}$ ]]; rc_is 'a plan of both is made' 0 "$?"
    has 'it shows the settings file' 'settings: TCP_MSS, none to 1400' "$out"
    has 'and the NAT rules' 'NAT: tcp_mss, 1330 to 1400' "$out"
    mgr settings apply "$id" >/dev/null; rc_is 'it is applied' 0 "$?"
    mgr settings confirm "$id" >/dev/null; rc_is 'and confirmed' 0 "$?"
    cmp -s "$E/cfg/config" "$E/config.menu"; rc_is 'the settings file is the one the menu writes' 0 "$?"
    cmp -s "$E/cfg/nat.nft" "$E/nat.menu"; rc_is 'and so are the NAT rules' 0 "$?"
    # Not confirmed, it is rolled back with the rest.
    id=$(g16_plan link_port=8445 restart=yes)
    mgr settings apply "$id" >/dev/null; rc_is 'a second change is applied' 0 "$?"
    grep -q '^LINK_PORT=8445$' "$E/cfg/config"; rc_is 'the new link port is in place' 0 "$?"
    mgr settings rollback "$id" >/dev/null; rc_is 'and rolled back' 0 "$?"
    cmp -s "$E/cfg/config" "$E/config.menu"; rc_is 'the settings file is as it was' 0 "$?"
}

test_g17_blocked_destinations_never_claim_rules_they_did_not_put_back() {
    # N30-04: a save that fails puts the previous rules back and says so. When they cannot be put back either, it says
    # that plainly, nothing claims they are back, and the action is done in part, with a partial record.
    local out rc nat=$E/cfg/nat.nft
    built_server
    cp "$nat" "$E/nat.before"
    out=$(DARBAN_TEST_FAIL=save_config menu '7\n7\n3\n1.2.3.4\n0\n0\n0\n')
    has 'a setting not saved is said' 'The setting could not be saved, so the previous rules were put back.' "$out"
    if grep -q '1\.2\.3\.4/32' "$nat"; then result 0 'and the previous rules are back'; else result 1 'and the previous rules are back'; fi
    if grep -q '^BLOCK_EXTRA=' "$E/cfg/config"; then result 0 'nothing is saved'; else result 1 'nothing is saved'; fi
    out=$(DARBAN_TEST_FAIL=save_config,blocked_back menu '7\n7\n3\n1.2.3.4\n0\n0\n0\n')
    has 'rules not put back are said' 'and the previous rules could not be put back either' "$out"
    lacks 'and nothing says they are back' 'so the previous rules were put back' "$out"
    grep -q '1\.2\.3\.4/32' "$nat"; rc_is 'the new rules are the ones in use' 0 "$?"
    cp "$E/nat.before" "$nat"
    out=$(DARBAN_TEST_FAIL=save_config,blocked_back mgr settings set blocked_addresses=5.6.7.8 --json); rc=$?
    rc_is 'through darban settings set it is done in part' 3 "$rc"
    has 'with a partial record' '"id":"rules","what":"blocked"' "$(tr -d ' \n' <<<"$out")"
    out=$(DARBAN_TEST_FAIL=save_config mgr settings set blocked_addresses=5.6.7.8 --json); rc=$?
    rc_is 'rules that are back are a plain failure' 1 "$rc"
    if grep -q '5\.6\.7\.8/32' "$nat"; then result 0 'with the previous rules in use'; else result 1 'with the previous rules in use'; fi
    out=$(mgr settings set blocked_addresses=5.6.7.8 --json); rc=$?
    rc_is 'and without a fault the address is blocked' 0 "$rc"
    grep -q '^BLOCK_EXTRA=5.6.7.8/32$' "$E/cfg/config"; rc_is 'as its network' 0 "$?"
}

test_g17_a_settings_file_darban_core_cannot_judge_is_never_written_over() {
    # Without darban-core, load_config cannot judge the file: none of its values is used, and nothing is saved over it.
    local out
    cp "$E/cfg/config" "$E/config.start"
    out=$(bash -c 'source <(sed "\$d" "$E/manager.sh"); set +eu; DARBAN_CORE=$E/no-darban-core; load_config; printf "%s\n" "${CONFIG_ISSUES[@]}"; LINK_HOURS=6; save_config; echo "save $?"' 2>&1 </dev/null)
    has 'it says why' 'could not check' "$out"
    has 'and nothing is saved' 'save 1' "$out"
    cmp -s "$E/cfg/config" "$E/config.start"; rc_is 'the file is as it was' 0 "$?"
    # A darban-core that says 1 ("refused") but names no key has not judged the file either: that is never read as
    # "nothing refused", so the file's values are not taken unchecked.
    g17_core_config_exits 1
    out=$(bash -c 'source <(sed "\$d" "$E/manager.sh"); set +eu; load_config; printf "%s\n" "${CONFIG_ISSUES[@]}"; echo "unchecked $CONFIG_UNCHECKED"; LINK_HOURS=6; save_config; echo "save $?"' 2>&1 </dev/null)
    g17_core_back
    has '1 with no key is said' 'could not check' "$out"
    has 'and is not judged good' 'unchecked 1' "$out"
    has 'and nothing is saved over it' 'save 1' "$out"
    cmp -s "$E/cfg/config" "$E/config.start"; rc_is 'the file is still as it was' 0 "$?"
}

g17_core_config_exits() {
    # g17_core_config_exits <code>: darban-core answers "config ..." with that code and nothing else, as an older
    # darban-core without the settings would, and hands every other command to the real one.
    mv "$E/lib/darban-core" "$E/lib/darban-core.real"
    printf '#!/bin/bash\nif [[ $1 == config ]]; then exit %d; fi\nexec "%s" "$@"\n' "$1" "$E/lib/darban-core.real" >"$E/lib/darban-core"
    chmod 755 "$E/lib/darban-core"
}
g17_core_back() { mv -f "$E/lib/darban-core.real" "$E/lib/darban-core"; }

test_g17_settings_that_were_not_checked_never_build_the_rules() {
    # The settings in memory are only the defaults when darban-core could not check the file: the rules built from
    # them would silently take away every blocked destination. So blocking an address is refused, and the rules, the
    # list of blocked destinations and the settings file stay as they were.
    local out out2 rc nat=$E/cfg/nat.nft
    built_server
    out=$(mgr settings set blocked_addresses=5.6.7.8 --json); rc=$?
    rc_is 'an address is blocked first' 0 "$rc"
    cp "$nat" "$E/nat.before"; cp "$E/cfg/blocked.v4" "$E/blocked.before"; cp "$E/cfg/config" "$E/config.before"
    g17_core_config_exits 2
    out=$(menu '7\n7\n3\n1.2.3.4\n0\n0\n0\n')
    out2=$(mgr settings set blocked_addresses=1.2.3.4 --json); rc=$?
    g17_core_back
    has 'the menu says why' 'could not check' "$out"
    rc_is 'darban settings set is refused' 1 "$rc"
    has 'as unavailable' '"reason":"unavailable"' "$(tr -d ' \n' <<<"$out2")"
    cmp -s "$nat" "$E/nat.before"; rc_is 'the rules are as they were' 0 "$?"
    cmp -s "$E/cfg/blocked.v4" "$E/blocked.before"; rc_is 'the blocked destinations are as they were' 0 "$?"
    cmp -s "$E/cfg/config" "$E/config.before"; rc_is 'the settings file is as it was' 0 "$?"
    lacks 'nothing claims the rules are back' 'so the previous rules were put back' "$out"
}

# ---------- G18: backup and the blocklist through the machine interface ----------
api_run() { DARBAN_CALLER=api bash "$E/manager.sh" "$@" 2>"$E/api.err" </dev/null; }
test_g18_the_backup_key_without_the_menu() {
    # darban backup set-key writes the key, when it was set and who set it, by their ID; the same key again changes
    # nothing. A private key is refused, and repeated nowhere.
    local out rc conf=$E/cfg/backup.conf other who=0123456789abcdef0123456789abcdef before
    template_server
    other=age1$(printf 'p%.0s' $(seq 1 58))
    out=$(cli_stdout backup set-key "$AGE_KEY" --json); rc=$?
    rc_is 'a key is set' 0 "$rc"
    [[ $(json_at 'd["command"] + " " + d["status"] + " " + d["records"][0]["kind"]' <<<"$out") == 'backup set-key ok backup_key' ]]; rc_is 'its document has the key' 0 "$?"
    [[ $(json_at 'd["records"][0]["fields"]["fingerprint"]' <<<"$out") =~ ^SHA256:[0-9a-f]{12}$ ]]; rc_is 'by a short fingerprint' 0 "$?"
    has 'the key is kept' "BACKUP_RECIPIENT=$AGE_KEY" "$(cat "$conf")"
    has 'with who set it' 'BACKUP_KEY_BY=root' "$(cat "$conf")"
    has 'the file is for root only' 'mode 600' "mode $(stat -c %a "$conf")"
    out=$(mgr status)
    has 'Diagnostics say when it was set, and by whom' 'by root' "$(grep 'The backup key is SHA256:' <<<"$out")"
    lacks 'the first key is no change' 'The backup key was changed' "$out"
    before=$(cat "$conf")
    cli_stdout backup set-key "$AGE_KEY" --caller "person:$who" --json >/dev/null; rc_is 'the same key again' 0 "$?"
    [[ $(cat "$conf") == "$before" ]]; rc_is 'changes nothing' 0 "$?"
    : > "$STUB_LOG"
    cli_stdout backup set-key "$other" --caller "person:$who" --json >/dev/null; rc_is 'another key from a person' 0 "$?"
    has 'is kept' "BACKUP_RECIPIENT=$other" "$(cat "$conf")"
    has 'with the ID of the person' "BACKUP_KEY_BY=person:$who" "$(cat "$conf")"
    has 'and the key it replaced, by its fingerprint' 'BACKUP_KEY_REPLACED=SHA256:' "$(cat "$conf")"
    has 'Diagnostics warn of it' "by person:$who" "$(grep 'The backup key was changed' <<<"$(mgr status)")"
    sed -i 's/^BACKUP_KEY_CHANGED=.*/BACKUP_KEY_CHANGED=1700000000/' "$conf"
    out=$(mgr status)
    lacks 'for a week' 'The backup key was changed' "$out"
    has 'then they only name it' 'The backup key is SHA256:' "$out"
    before=$(cat "$conf")
    out=$(mgr backup set-key "AGE-SECRET-KEY-1$(printf 'Q%.0s' $(seq 1 58))"); rc_is 'a private key is refused' 2 "$?"
    lacks 'and not repeated' 'QQQQ' "$out"
    [[ $(cat "$conf") == "$before" ]]; rc_is 'the key stays' 0 "$?"
    # A file of v1.0, with the key only: nothing is said of when, and the same key reads 0.
    backup_key_set
    lacks 'a key with no time says nothing' 'The backup key is SHA256:' "$(mgr status)"
    out=$(cli_stdout backup set-key "$AGE_KEY" --json)
    [[ $(json_at 'd["records"][0]["fields"]["changed"]' <<<"$out") == 0 ]]; rc_is 'and 0 as the time' 0 "$?"
}
test_g18_a_new_key_makes_a_new_automatic_backup() {
    # The newest backup opens only with the key it was locked for: after a change of the key the daily one makes another,
    # though nothing else changed, and then none again.
    local other
    template_server
    backup_key_set
    other=age1$(printf 'p%.0s' $(seq 1 58))
    mgr backup-auto daily >/dev/null
    has 'a first backup' 'made 1' "made $(backups)"
    has 'its manifest names the key by a fingerprint' 'SHA256:' "$(manifest_value recipient)"
    lacks 'and not the key' "$AGE_KEY" "$(cat "$E/pki-backups/latest.manifest.json")"
    mgr backup-auto daily >/dev/null
    has 'none when nothing changed' 'made 1' "made $(backups)"
    cli_stdout backup set-key "$other" >/dev/null; rc_is 'another key' 0 "$?"
    has 'which makes no backup by itself' 'made 1' "made $(backups)"
    : > "$STUB_LOG"
    mgr backup-auto daily >/dev/null
    has 'the next daily one makes it' 'made 2' "made $(backups)"
    grep -q -- "age -r $other -o " "$STUB_LOG"; rc_is 'locked for the new key' 0 "$?"
    mgr backup-auto daily >/dev/null
    has 'once' 'made 2' "made $(backups)"
}
test_g18_the_blocklist_is_fixed_without_a_question() {
    local out rc serial
    serial=$(serial_of "$PKI/issued/alice.crt")
    printf '4\nalice\nalice\n0\n' | FAIL_GENCRL=1 bash "$E/manager.sh" >/dev/null 2>&1
    out=$(FAIL_GENCRL=1 bash "$E/manager.sh" crl fix --json 2>/dev/null </dev/null); rc=$?
    rc_is 'a repair that fails' 1 "$rc"
    [[ $(json_at 'd["status"] + " " + d["reason"]' <<<"$out") == 'failed unavailable' ]]; rc_is 'is unavailable' 0 "$?"
    out=$(cli_stdout crl fix --json); rc=$?
    rc_is 'the repair' 0 "$rc"
    ok_if 'the CRL lists the client' crl_lists "$CRL" "$serial"
    [[ $(json_at '[r["fields"]["what"] for r in d["records"] if r["kind"] == "repair"][0]' <<<"$out") == crl ]]; rc_is 'it says what it repaired' 0 "$?"
    [[ $(json_at '[r["fields"]["revoked"] for r in d["records"] if r["kind"] == "crl"][0]' <<<"$out") == "$(crl_count "$CRL")" ]]; rc_is 'and how many the list has' 0 "$?"
    [[ $(json_at 'int([r["fields"]["next_update"] for r in d["records"] if r["kind"] == "crl"][0]) > 1700000000' <<<"$out") == True ]]; rc_is 'and until when it holds' 0 "$?"
    out=$(cli_stdout crl fix --json); rc_is 'a second one has nothing to do' 0 "$?"
    [[ $(json_at '[r["fields"]["what"] for r in d["records"] if r["kind"] == "repair"][0]' <<<"$out") == none ]]; rc_is 'and says so' 0 "$?"
    has 'a person reads it too' 'The blocklist lists' "$(mgr crl fix)"
}
test_g18_a_request_of_the_interface_never_finishes_a_restore() {
    # A restore stopped half way: the interface is refused, with a word that says why, and nothing moves; the command
    # line finishes it first, as before.
    local out rc before cmd
    backed_up_server
    out=$(api_run job start backup.now --json); rc_is 'a backup job with a key starts' 0 "$?"
    rm -rf "$E/varlib/jobs"
    mv "$E/cfg/backup.conf" "$E/backup.conf.saved"
    out=$(api_run job start backup.now --json); rc_is 'without a key no job is made' 1 "$?"
    [[ $(json_at 'd["reason"] + " " + d["records"][0]["fields"]["word"]' <<<"$out") == 'unavailable no_key' ]]; rc_is 'and it says why' 0 "$?"
    has 'no job is there' 'No job' "$(mgr job list)"
    mv "$E/backup.conf.saved" "$E/cfg/backup.conf"
    : > "$PKI/old-pki"
    printf '2\n' | DARBAN_TEST_RESTORE_STOP=2 bash "$E/manager.sh" restore "$E/backup.tar" --ca-fingerprint "$(ca_fp)" >/dev/null 2>&1; rc_is 'a restore stops half way' 99 "$?"
    before=$(cat "$E/varlib/restore.journal")
    for cmd in 'crl fix' "backup set-key $AGE_KEY" 'user create Nima' 'profile end-link x'; do
        out=$(api_run $cmd --json); rc=$?
        rc_is "refused: $cmd" 1 "$rc"
        [[ $(json_at 'd["reason"] + " " + d["records"][0]["fields"]["word"]' <<<"$out") == 'unavailable restore_unfinished' ]]; rc_is "with the word: $cmd" 0 "$?"
    done
    out=$(api_run job start backup.now --json); rc_is 'no backup is made meanwhile' 1 "$?"
    [[ $(json_at 'd["records"][0]["fields"]["word"]' <<<"$out") == restore_unfinished ]]; rc_is 'for the same reason' 0 "$?"
    [[ $(cat "$E/varlib/restore.journal") == "$before" ]]; rc_is 'the restore is where it stopped' 0 "$?"
    mgr crl fix >/dev/null
    ok_if 'the command line finishes it first' test ! -e "$E/varlib/restore.journal"
}
g18_upload() {
    # g18_upload <file>: a whole upload of the machine interface with the bytes of the file; prints the ID of its restore.
    local id dir=$E/run/darban-restore
    id=$(printf '%032x' "$(( RANDOM * 32768 + RANDOM + 1 ))")
    mkdir -p "$dir" && chmod 700 "$dir" && cp "$1" "$dir/$id.tar" && chmod 600 "$dir/$id.tar" && printf '%s' "$id"
}
g18_why() { json_at 'd["reason"] + " " + d["records"][0]["fields"]["word"]' <<<"$1"; }
test_g18_a_preview_of_an_uploaded_backup_changes_nothing() {
    # What a restore would put back, by its own checks, with the CA named from outside; a backup that would be refused says
    # why in one word, and names no client. Nothing on the server changes, and the upload stays for the restore.
    local out rc fp id bad before wrong dir=$E/run/darban-restore
    wrong=$(printf 'ab%.0s' {1..32})
    backed_up_server
    fp=$(ca_fp)
    id=$(g18_upload "$E/backup.tar")
    before=$(server_tree)
    out=$(api_run backup preview --json --ca-fingerprint "$fp" -- "$id"); rc=$?
    rc_is 'the preview' 0 "$rc"
    [[ $(json_at 'd["command"] + " " + d["records"][0]["kind"] + " " + d["records"][0]["fields"]["unverified"]' <<<"$out") == 'backup preview restore_preview no' ]]; rc_is 'says that nothing after the backup is unknown' 0 "$?"
    [[ $(json_at 'd["records"][0]["fields"]["fingerprint"]' <<<"$out") == "$fp" ]]; rc_is 'and whose CA it is' 0 "$?"
    [[ $(json_at 'int(d["records"][0]["fields"]["created"]) > 1700000000' <<<"$out") == True ]]; rc_is 'and when it was made' 0 "$?"
    has 'with as many clients as darban restore --check says' "$(json_at 'd["records"][0]["fields"]["clients"]' <<<"$out") valid" "$(restore_run --check "$E/backup.tar" --ca-fingerprint "$fp")"
    [[ $(json_at 'd["records"][0]["fields"]["users"]' <<<"$out") == "$(tar -tf "$E/backup.tar" | grep -cE '^users/[0-9a-f]{32}\.json$')" ]]; rc_is 'and as many users as the archive holds' 0 "$?"
    [[ $(json_at 'len(d["records"])' <<<"$out") == 1 ]]; rc_is 'and no clash' 0 "$?"
    out=$(api_run backup preview --json --ca-fingerprint "$wrong" -- "$id"); rc_is 'another CA is refused' 1 "$?"
    [[ $(g18_why "$out") == 'invalid other_ca' ]]; rc_is 'as that' 0 "$?"
    printf 'not an archive\n' >"$E/bad.tar"
    bad=$(g18_upload "$E/bad.tar")
    out=$(api_run backup preview --json --ca-fingerprint "$fp" -- "$bad"); rc_is 'a file that is no backup is refused' 1 "$?"
    [[ $(g18_why "$out") == 'invalid bad_backup' ]]; rc_is 'as that' 0 "$?"
    out=$(api_run backup preview --json --ca-fingerprint "$fp" -- ffffffffffffffffffffffffffffffff); rc_is 'an upload that is not there' 1 "$?"
    [[ $(g18_why "$out") == 'not_found upload_gone' ]]; rc_is 'is gone' 0 "$?"
    api_run backup preview --json --ca-fingerprint "$fp" -- "$E/backup.tar" >/dev/null; rc_is 'a path is no upload' 2 "$?"
    api_run backup preview --json --ca-fingerprint "$fp" -- "../darban-restore/$id" >/dev/null; rc_is 'nor is a way to one' 2 "$?"
    api_run backup preview --json -- "$id" >/dev/null; rc_is 'and the CA must be named' 2 "$?"
    [[ $(server_tree) == "$before" ]]; rc_is 'no file of the server changed' 0 "$?"
    has 'no temporary folder is left' 'left 0' "left $(drill_leftovers)"
    ok_if 'no journal' test ! -e "$E/varlib/restore.journal"
    ok_if 'and the upload is still there' cmp -s "$E/backup.tar" "$dir/$id.tar"
    # This server's users are made again, as another server's would be: the same client, held by another user.
    rm -rf "$E/varlib/users"
    menu '0\n' >/dev/null
    out=$(api_run backup preview --json --ca-fingerprint "$fp" -- "$id"); rc_is 'a clash is shown, not refused' 0 "$?"
    [[ $(json_at 'd["records"][0]["kind"] + " " + str(len([r for r in d["records"] if r["kind"] == "clash"]) > 0)' <<<"$out") == 'restore_preview True' ]]; rc_is 'with each profile' 0 "$?"
    revoke_menu bob >/dev/null
    out=$(api_run backup preview --json --ca-fingerprint "$fp" -- "$id"); rc_is 'a backup older than a revocation is refused' 1 "$?"
    [[ $(g18_why "$out") == 'conflict older_than_ca' ]]; rc_is 'as that' 0 "$?"
    lacks 'and the client is not named' bob "$out"
    sed -i '1s/.*/# made by hand/' "$SERVER_CONF"
    out=$(api_run backup preview --json --ca-fingerprint "$fp" -- "$id"); rc_is 'a server this tool did not set up' 1 "$?"
    [[ $(g18_why "$out") == 'unavailable not_set_up' ]]; rc_is 'cannot be restored to' 0 "$?"
}
test_g18_a_restore_of_an_upload_is_a_job_that_deletes_it() {
    local out fp id job gone=ffffffffffffffffffffffffffffffff dir=$E/run/darban-restore
    backed_up_server
    fp=$(ca_fp)
    id=$(g18_upload "$E/backup.tar")
    : > "$PKI/old-pki"
    : > "$STUB_LOG"
    out=$(api_run job start --json --actor person:0b8e4f2a -- restore.run --upload "$id" --ca-fingerprint "$fp"); rc_is 'the job starts' 0 "$?"
    job=$(json_at 'd["records"][0]["fields"]["id"]' <<<"$out")
    has 'in its own unit, with the ID' "job run $job restore.run --upload $id" "$(cat "$STUB_LOG")"
    bash "$E/manager.sh" job run "$job" restore.run --upload "$id" --ca-fingerprint "$fp" >/dev/null 2>&1 </dev/null; rc_is 'it ends well' 0 "$?"
    out=$(mgr job get "$job" --json)
    has 'it is done' '"state":"done"' "$out"
    has 'for the person who asked' '"actor":"person:0b8e4f2a"' "$out"
    ok_if 'the backup is in place' test ! -e "$PKI/old-pki"
    ok_if 'no journal is left' test ! -e "$E/varlib/restore.journal"
    ok_if 'and the upload is deleted' test ! -e "$dir/$id.tar"
    # One that is refused changes nothing, and deletes its upload too.
    : > "$PKI/old-pki"
    id=$(g18_upload "$E/backup.tar")
    job=$(job_id_of "$(mgr job start restore.run --upload "$id" --ca-fingerprint "$(printf 'ab%.0s' {1..32})")")
    bash "$E/manager.sh" job run "$job" restore.run --upload "$id" --ca-fingerprint "$(printf 'ab%.0s' {1..32})" >/dev/null 2>&1 </dev/null; rc_is 'a restore of another CA fails' 1 "$?"
    has 'as a failure: nothing changed' '"state":"failed"' "$(mgr job get "$job" --json)"
    ok_if 'nothing did' test -e "$PKI/old-pki"
    ok_if 'and its upload is deleted' test ! -e "$dir/$id.tar"
    # An upload that is gone: the interface starts no job, and a job that finds it gone says so.
    out=$(api_run job start --json -- restore.run --upload "$gone" --ca-fingerprint "$fp"); rc_is 'without the upload no job starts' 1 "$?"
    [[ $(g18_why "$out") == 'not_found upload_gone' ]]; rc_is 'for that reason' 0 "$?"
    job=$(job_id_of "$(mgr job start restore.run --upload "$gone" --ca-fingerprint "$fp")")
    bash "$E/manager.sh" job run "$job" restore.run --upload "$gone" --ca-fingerprint "$fp" >/dev/null 2>&1 </dev/null; rc_is 'a job whose upload is gone fails' 1 "$?"
    has 'as not found' '"code":"not_found"' "$(mgr job get "$job" --json)"
    mgr job start restore.run --upload "../$gone" --ca-fingerprint "$fp" >/dev/null; rc_is 'a path is no upload' 2 "$?"
}
test_g18_an_unfinished_restore_is_ended_by_its_id() {
    # The status names the restore that stopped half way and what may end it; the jobs of the interface end that one only.
    local out fp id first job journal=$E/varlib/restore.journal
    backed_up_server
    fp=$(ca_fp)
    [[ $(json_at 'd["restore"]' <<<"$(cli_stdout status --json)") == None ]]; rc_is 'no restore is unfinished' 0 "$?"
    out=$(api_run job start --json -- restore.resume --restore 2026121608000012345); rc_is 'none can be finished' 1 "$?"
    [[ $(g18_why "$out") == 'not_found no_such_restore' ]]; rc_is 'since none is there' 0 "$?"
    : > "$PKI/old-pki"
    printf '2\n' | DARBAN_TEST_RESTORE_STOP=2 bash "$E/manager.sh" restore "$E/backup.tar" --ca-fingerprint "$fp" >/dev/null 2>&1; rc_is 'a restore stops half way' 99 "$?"
    first=$(sed -n 's/^id=//p' "$journal")
    out=$(cli_stdout status --json)
    [[ $(json_at 'd["restore"]["id"] + " " + d["restore"]["state"] + " " + str(d["restore"]["created"] > 1700000000)' <<<"$out") == "$first open True" ]]; rc_is 'the status has its ID, its state and the time of its backup' 0 "$?"
    id=$(g18_upload "$E/backup.tar")
    out=$(api_run job start --json -- restore.run --upload "$id" --ca-fingerprint "$fp"); rc_is 'no other restore starts' 1 "$?"
    [[ $(g18_why "$out") == 'unavailable restore_unfinished' ]]; rc_is 'while it is there' 0 "$?"
    out=$(api_run job start --json -- restore.rollback --restore "${first}9"); rc_is 'another ID undoes nothing' 1 "$?"
    [[ $(g18_why "$out") == 'not_found no_such_restore' ]]; rc_is 'since it is not this one' 0 "$?"
    mgr job start restore.rollback --restore ../x >/dev/null; rc_is 'nor does a path' 2 "$?"
    out=$(api_run job start --json -- restore.rollback --restore "$first"); rc_is 'its own ID starts the job' 0 "$?"
    job=$(json_at 'd["records"][0]["fields"]["id"]' <<<"$out")
    bash "$E/manager.sh" job run "$job" restore.rollback --restore "$first" >/dev/null 2>&1 </dev/null; rc_is 'which undoes it' 0 "$?"
    has 'and is done' '"state":"done"' "$(mgr job get "$job" --json)"
    ok_if 'the CA is as it was' test -e "$PKI/old-pki" -a ! -e "$journal"
    # Another restore began since: a job that names the first one leaves it alone.
    printf '2\n' | DARBAN_TEST_RESTORE_STOP=2 bash "$E/manager.sh" restore "$E/backup.tar" --ca-fingerprint "$fp" >/dev/null 2>&1; rc_is 'another restore stops half way' 99 "$?"
    id=$(sed -n 's/^id=//p' "$journal")
    [[ $id != "$first" ]]; rc_is 'with an ID of its own' 0 "$?"
    cp "$journal" "$E/journal.saved"
    job=$(job_id_of "$(mgr job start restore.resume --restore "$first")")
    bash "$E/manager.sh" job run "$job" restore.resume --restore "$first" >/dev/null 2>&1 </dev/null; rc_is 'the job of the first one fails' 1 "$?"
    has 'as a conflict' '"code":"conflict"' "$(mgr job get "$job" --json)"
    cmp -s "$journal" "$E/journal.saved"; rc_is 'and nothing moved' 0 "$?"
    # What cannot be done any more is refused before a job is made.
    sed -i 's/^state=.*/state=undoing/' "$journal"
    out=$(api_run job start --json -- restore.resume --restore "$id"); rc_is 'one being undone is not finished' 1 "$?"
    [[ $(g18_why "$out") == 'conflict undoing' ]]; rc_is 'for that reason' 0 "$?"
    [[ $(json_at 'd["restore"]["state"]' <<<"$(cli_stdout status --json)") == undoing ]]; rc_is 'as the status says' 0 "$?"
    sed -i 's/^state=.*/state=cleanup/' "$journal"
    out=$(api_run job start --json -- restore.rollback --restore "$id"); rc_is 'one that is done is not undone' 1 "$?"
    [[ $(g18_why "$out") == 'conflict committed' ]]; rc_is 'for that reason' 0 "$?"
    [[ $(json_at 'd["restore"]["state"]' <<<"$(cli_stdout status --json)") == committed ]]; rc_is 'as the status says' 0 "$?"
    cp "$E/journal.saved" "$journal"
    out=$(api_run job start --json -- restore.resume --restore "$id"); rc_is 'the job that finishes it starts' 0 "$?"
    job=$(json_at 'd["records"][0]["fields"]["id"]' <<<"$out")
    bash "$E/manager.sh" job run "$job" restore.resume --restore "$id" >/dev/null 2>&1 </dev/null; rc_is 'and ends well' 0 "$?"
    ok_if 'the backup is in place' test ! -e "$PKI/old-pki" -a ! -e "$journal"
}
test_g18_the_sweep_deletes_what_a_restore_left() {
    # An upload past its time goes; the folder of a restore that was killed, which holds a CA key, after a day, and only
    # while no restore is unfinished and none runs as a job.
    local dir=$E/run/darban-restore old=$E/varlib/.restore-stage.AAAAAAAA new=$E/varlib/.restore-stage.BBBBBBBB drill=$E/varlib/.drill.CCCCCCCC job f
    mkdir -p "$dir" "$old/files" "$new/files" "$drill/files"
    for f in a.part b.part c.tar d.tar; do printf 'x\n' >"$dir/$f"; done
    touch -d '20 minutes ago' "$dir/a.part" "$dir/d.tar"
    touch -d '70 minutes ago' "$dir/c.tar"
    touch -d '2 days ago' "$old"
    touch -d '2 hours ago' "$drill" "$new"
    printf 'id=1\nstage=%s\nstate=swapping\n' "$old" >"$E/varlib/restore.journal"
    mgr sweep >/dev/null
    ok_if 'an upload that stopped is deleted' test ! -e "$dir/a.part"
    ok_if 'one that still comes is not' test -e "$dir/b.part"
    ok_if 'a whole one nobody restored is deleted' test ! -e "$dir/c.tar"
    ok_if 'a whole one within its hour is not' test -e "$dir/d.tar"
    ok_if 'the folder of a drill that was killed is deleted' test ! -e "$drill"
    ok_if 'the folder of an unfinished restore stays' test -d "$old"
    rm -f "$E/varlib/restore.journal"
    job=$(job_core_t new --kind restore.run --actor root --gen '' --steps 4)
    mgr sweep >/dev/null
    ok_if 'and while a restore job is live' test -d "$old"
    job_core_t fail --id "$job" --text 'stopped'
    mgr sweep >/dev/null
    ok_if 'then it is deleted' test ! -e "$old"
    ok_if 'and one of today stays: it may wait for an answer' test -d "$new"
}
g18_versions() {
    # g18_versions: the state of the releases that darban update list gives the interface, and how many records it has.
    json_at 'd["records"][0]["fields"]["state"] + " " + str(len(d["records"]))' <<<"$1"
}
test_g18_update_list_says_what_the_last_check_found() {
    # The machine interface asks GitHub no more often than the menu does, and a check that failed never reads as "up to
    # date". A release is offered once its version and its data format are known.
    local out calls format cache=$E/cfg/.latest-version failed=$E/cfg/.update-check-failed details=$E/cfg/.latest-release
    fake_release
    format=$(awk -F= '$1 == "DARBAN_DATA_FORMAT" {print $2; exit}' "$REPO/lib/common.sh")
    set_installed_version 1.0.0
    mkdir -p "$E/varlib"
    : > "$STUB_LOG"
    out=$(api_run update list --json); rc_is 'it answers' 0 "$?"
    [[ $(g18_versions "$out") == 'off 1' ]]; rc_is 'a server that looks for no release says so' 0 "$?"
    [[ $(json_at 'd["records"][0]["fields"]["checked"] + " " + d["records"][0]["fields"]["installed"]' <<<"$out") == '0 1.0.0' ]]; rc_is 'with its version, and that it never looked' 0 "$?"
    ! grep -q '^curl ' "$STUB_LOG"; rc_is 'and asks nobody' 0 "$?"
    sed -i 's/^UPDATE_CHECK=no/UPDATE_CHECK=yes/' "$E/cfg/config"
    out=$(CURL_FAIL=1 CURL_RC=6 api_run update list --json); rc_is 'without internet it answers too' 0 "$?"
    [[ $(g18_versions "$out") == 'offline 1' ]]; rc_is 'that the check failed' 0 "$?"
    calls=$(grep -c '^curl ' "$STUB_LOG")
    out=$(api_run update list --json)
    [[ $(g18_versions "$out") == 'offline 1' && $(grep -c '^curl ' "$STUB_LOG") == "$calls" ]]; rc_is 'a failed check is not repeated at once' 0 "$?"
    printf '%s offline\n' "$(( $(date -u +%s) - 1 ))" > "$failed"
    echo "$format" > "$RELEASE/DATA-FORMAT"
    out=$(FAKE_HEADERS='HTTP/2 302\r\nlast-modified: Tue, 01 Dec 2026 00:00:00 GMT\r\n\r\nHTTP/2 200\r\nLast-Modified: Wed, 16 Dec 2026 08:00:00 GMT\r\n\r\n' api_run update list --json)
    [[ $(g18_versions "$out") == 'new 2' ]]; rc_is 'once it is due, the release is there' 0 "$?"
    [[ $(json_at '" ".join(d["records"][1]["fields"][k] for k in ("version", "published", "raises_data_format"))' <<<"$out") == "9.9.9 $(date -u -d '2026-12-16 08:00:00' +%s) no" ]]; rc_is 'with when it was published and its way back' 0 "$?"
    [[ $(json_at 'int(d["records"][0]["fields"]["checked"]) > 1700000000' <<<"$out") == True ]]; rc_is 'and when it looked' 0 "$?"
    calls=$(grep -c '^curl ' "$STUB_LOG")
    api_run update list --json >/dev/null
    [[ $(grep -c '^curl ' "$STUB_LOG") == "$calls" ]]; rc_is 'a second request asks nobody' 0 "$?"
    has 'a person reads it too' 'v9.9.9 is available' "$(mgr update list)"
    ok_if 'nothing was installed' test ! -e "$MARKER"
    rm -f "$details"
    echo "$((format + 1))" > "$RELEASE/DATA-FORMAT"
    out=$(api_run update list --json)
    [[ $(json_at 'd["records"][1]["fields"]["raises_data_format"]' <<<"$out") == yes ]]; rc_is 'a newer data format has no way back' 0 "$?"
    rm -f "$details" "$RELEASE/DATA-FORMAT"
    out=$(api_run update list --json)
    [[ $(json_at '" ".join(d["records"][1]["fields"][k] for k in ("version", "published", "raises_data_format"))' <<<"$out") == '9.9.9 0 no' ]]; rc_is 'a release that names no format is offered' 0 "$?"
    rm -f "$details"
    out=$(CURL_FAIL=1 CURL_RC=6 api_run update list --json)
    [[ $(g18_versions "$out") == 'offline 1' ]]; rc_is 'one whose format could not be asked for is not, yet' 0 "$?"
    rm -f "$failed"
    echo 'bad; version' > "$cache"
    [[ $(g18_versions "$(api_run update list --json)") == 'unknown 1' ]]; rc_is 'a damaged answer is not "up to date"' 0 "$?"
    echo 1.0.0 > "$cache"
    [[ $(g18_versions "$(api_run update list --json)") == 'current 1' ]]; rc_is 'the same version is' 0 "$?"
    rm -f "$cache"
    out=$(CURL_FAIL=1 FAKE_HEADERS='HTTP/2 429\r\nretry-after: 1200\r\n' api_run update list --json)
    [[ $(g18_versions "$out") == 'limited 1' ]]; rc_is 'a wait GitHub asked for is named' 0 "$?"
    # The version kept for going back, judged by the format of the data.
    stored_copy 20260101T000000 0.9.0 2
    echo 2 > "$E/varlib/data-format"
    [[ $(json_at '" ".join(d["records"][-1]["fields"][k] for k in ("version", "possible"))' <<<"$(api_run update list --json)") == '0.9.0 yes' ]]; rc_is 'the version before can be put back' 0 "$?"
    echo 3 > "$E/varlib/data-format"
    [[ $(json_at '" ".join(d["records"][-1]["fields"][k] for k in ("version", "possible"))' <<<"$(api_run update list --json)") == '0.9.0 no' ]]; rc_is 'and not once it cannot read the data' 0 "$?"
    # It answers while a restore is unfinished, and leaves that alone.
    printf 'id=1\nstate=swapping\n' > "$E/varlib/restore.journal"
    api_run update list --json >/dev/null; rc_is 'an unfinished restore does not stop it' 0 "$?"
    ok_if 'and is left as it is' grep -q '^state=swapping$' "$E/varlib/restore.journal"
}

# ---------- #134: the ways in of programs ----------
access_units() { mkdir -p "$E/units"; cp "$REPO/systemd/darban-api.socket" "$REPO/systemd/darban-api@.service" "$E/units/"; }
# The JSON document alone, on standard output: what the command says goes to standard error.
access_doc() { bash "$E/manager.sh" programs access "$@" --json 2>/dev/null </dev/null; }
access_json() { json_at 'd["records"][0]["fields"]["state"]' <<<"$(access_doc)"; }
test_programs_access_opens_and_closes() {
    # Off after an install; local is the socket and its group; remote adds the SSH account with root's home and its keys;
    # going back closes what it opened, and the group stays with its members.
    local out made id keys=$E/api-home/.ssh/authorized_keys core=$E/lib/darban-core
    access_units
    out=$(mgr programs access); rc_is 'it says what the access is' 0 "$?"
    has 'off after an install' 'Access for programs is off' "$out"
    [[ $(access_json) == off ]]; rc_is 'and in JSON' 0 "$?"
    ok_if 'no group is made by looking' test ! -s "$E/group"
    out=$(mgr programs access local); rc_is 'local' 0 "$?"
    has 'it says what local lets in' 'Access for programs is local' "$out"
    [[ $(access_json) == local ]]; rc_is 'local, read from the system' 0 "$?"
    ok_if 'the group is there' grep -q '^darban-api:x:990:' "$E/group"
    [[ $(cat "$E/varlib/api-group") == 990 ]]; rc_is 'marked as this tool'"'"'s by its GID' 0 "$?"
    ok_if 'no account for local' test ! -s "$E/passwd"
    grep -q 'systemctl enable --now darban-api.socket' "$STUB_LOG"; rc_is 'the socket is started' 0 "$?"
    grep -q 'programs access: off -> local' "$STUB_LOG"; rc_is 'and audited' 0 "$?"
    made=$("$core" programs add --identity "$E/varlib/identity.json" --name Shop --kind service --scopes read --reach own)
    id=$(awk -F '\t' '$1 == "program" {print $2}' <<<"$made")
    printf 'ssh-ed25519 %s shop@elsewhere\n' "$(printf '\0\0\0\vssh-ed25519\0\0\0 %s' "$(head -c 32 /dev/zero | tr '\0' 'k')" | base64 -w0)" \
        | "$core" programs ssh-add --identity "$E/varlib/identity.json" --keys "$keys" --id "$id" >/dev/null
    rc_is 'a key is given to a program' 0 "$?"
    out=$(mgr programs access remote); rc_is 'remote' 0 "$?"
    has 'it names the command that gives a key' 'sudo darban programs ssh-add' "$out"
    [[ $(access_json) == remote ]]; rc_is 'remote, read from the system' 0 "$?"
    ok_if 'the account is there' grep -q "^darban-api:x:991:990:Darban machine interface:$E/api-home:/bin/sh\$" "$E/passwd"
    grep -q "usermod -p \* -- darban-api" "$STUB_LOG"; rc_is 'its password opens nothing, and is not "locked"' 0 "$?"
    grep -q "^restrict,command=\"/usr/local/lib/darban/darban-core api --connect\" ssh-ed25519 .* program:$id\$" "$keys"; rc_is 'authorized_keys holds the key, for the one command' 0 "$?"
    lacks 'without its comment' 'shop@elsewhere' "$(cat "$keys")"
    "$core" programs disable --identity "$E/varlib/identity.json" --keys "$keys" --id "$id" >/dev/null
    lacks 'a disabled program'"'"'s key is gone at once' "program:$id" "$(cat "$keys")"
    out=$(mgr programs access local); rc_is 'back to local' 0 "$?"
    ok_if 'the account is gone' test ! -s "$E/passwd"
    ok_if 'with its home' test ! -e "$E/api-home"
    ok_if 'the group stays, though userdel took it' grep -q '^darban-api:x:990:' "$E/group"
    out=$(mgr programs access off); rc_is 'off' 0 "$?"
    [[ $(access_json) == off ]]; rc_is 'off again' 0 "$?"
    ok_if 'the group stays, with its members' grep -q '^darban-api:' "$E/group"
    out=$(mgr programs access off); rc_is 'off twice changes nothing' 0 "$?"
    out=$(mgr programs access sideways); rc_is 'a state that is not one' 2 "$?"
    out=$(mgr programs access local remote); rc_is 'two states' 2 "$?"
    out=$(api_run programs access local); rc_not0 'no request of the interface opens a way in' "$?"
    [[ $(access_json) == off ]]; rc_is 'and it stays closed' 0 "$?"
}
test_programs_access_takes_over_nothing() {
    # A group, an account or a unit of that name that this tool did not make stops it, and is left as it is.
    local out
    access_units
    echo 'darban-api:x:500:alice' >> "$E/group"
    out=$(mgr programs access local); rc_is 'a group of someone else' 1 "$?"
    has 'it says so' 'A group darban-api is on this server that this tool did not make' "$out"
    ok_if 'the group is left' grep -qx 'darban-api:x:500:alice' "$E/group"
    [[ $(access_json) == off ]]; rc_is 'nothing is opened' 0 "$?"
    : > "$E/group"
    echo 'darban-api:x:700:700::/home/darban-api:/bin/bash' >> "$E/passwd"
    out=$(mgr programs access remote); rc_is 'an account of someone else' 1 "$?"
    has 'it says so' 'An account darban-api is on this server that this tool did not make' "$out"
    out=$(mgr programs access off); rc_is 'not even to close' 1 "$?"
    ok_if 'the account is left' grep -q '^darban-api:x:700:' "$E/passwd"
    : > "$E/passwd"
    printf '[Socket]\nListenStream=/tmp/x.sock\n' > "$E/units/darban-api.socket"
    out=$(mgr programs access local); rc_is 'a unit of someone else' 1 "$?"
    has 'it says so' 'was not installed by this tool' "$out"
    ok_if 'and no group is made' test ! -s "$E/group"
    rm -f "$E/units/darban-api.socket" "$E/units/darban-api@.service"
    out=$(mgr programs access local); rc_is 'without the units' 1 "$?"
    has 'it says how to get them' 'The units of the socket are not installed' "$out"
}
test_programs_access_undoes_a_step_that_fails() {
    # Half done is undone: the access stays what it was, or the result says partial and what is left.
    local out
    access_units
    out=$(FAKE_SOCKET_FAILS=1 mgr programs access local); rc_is 'a socket that does not start' 1 "$?"
    has 'it says nothing changed' 'could not be started. Nothing was changed' "$out"
    ok_if 'the group made for it goes again' test ! -s "$E/group"
    out=$(FAKE_USERADD_FAILS=1 mgr programs access remote); rc_is 'an account that cannot be made' 1 "$?"
    has 'it says the access stays' 'Access stays off' "$out"
    [[ $(access_json) == off ]]; rc_is 'off, as it was' 0 "$?"
    mgr programs access local >/dev/null
    out=$(FAKE_USERADD_FAILS=1 mgr programs access remote); rc_is 'from local' 1 "$?"
    [[ $(access_json) == local ]]; rc_is 'local, as it was' 0 "$?"
    mgr programs access remote >/dev/null
    out=$(FAKE_USERDEL_FAILS=1 access_doc off); rc_is 'an account that cannot be removed' 3 "$?"
    [[ $(json_at 'd["status"] + " " + d["records"][0]["fields"]["what"]' <<<"$out") == 'partial access' ]]; rc_is 'is partial, and says which' 0 "$?"
    has 'that the keys still sign in' 'its keys still sign in' "$out"
    has 'and that no program can connect' 'no program can connect' "$out"
    out=$(mgr programs access)
    has 'looking says the same' 'its keys still sign in, but the socket is closed, so no program can connect' "$out"
    out=$(mgr programs access off); rc_is 'the same command again finishes it' 0 "$?"
    ok_if 'the account is gone' test ! -s "$E/passwd"
}
test_programs_access_in_the_diagnostics() {
    # Closed, one line; open, the socket, its group and for remote the key file and what sshd allows, each with what to do.
    local out keys=$E/api-home/.ssh/authorized_keys
    access_units
    out=$(mgr status)
    has 'closed is one line' 'Access for programs is off: no program can connect' "$out"
    lacks 'and nothing else of it' 'darban-api.socket' "$out"
    mgr programs access remote >/dev/null
    out=$(mgr status)
    has 'a socket that is not there' "$E/run/darban/api.sock is not there" "$out"
    has 'sshd lets the account in' 'sshd lets darban-api in with the keys of the programs' "$out"
    echo 'ssh-ed25519 AAAA stray' >> "$keys"
    out=$(FAKE_SSHD_T='pubkeyauthentication yes\nallowusers alice bob@10.0.0.1\nauthorizedkeysfile /etc/ssh/keys/%u' mgr status)
    has 'a key file changed by hand' 'is not what the programs give' "$out"
    has 'AllowUsers without it' 'AllowUsers, and darban-api is not one' "$out"
    has 'keys read elsewhere' 'sshd reads keys from /etc/ssh/keys/%u' "$out"
    out=$(FAKE_SSHD_T='pubkeyauthentication no\ndenygroups darban-*\nauthorizedkeysfile .ssh/authorized_keys' mgr status)
    has 'keys refused' 'PubkeyAuthentication no' "$out"
    has 'a group refused' 'DenyGroups' "$out"
}
test_programs_access_warns_of_other_keys_of_sshd() {
    # A key sshd takes for darban-api from anywhere but its key file is a warning, with the line of sshd_config that ends it.
    # The account is still let in with the keys of the programs, and that is said too.
    local out usual='pubkeyauthentication yes\nauthorizedkeysfile .ssh/authorized_keys .ssh/authorized_keys2'
    access_units
    mgr programs access remote >/dev/null
    out=$(FAKE_SSHD_T="$usual\nauthorizedkeyscommand none\ntrustedusercakeys none" mgr status)
    has 'the usual configuration lets it in' 'sshd lets darban-api in with the keys of the programs' "$out"
    lacks 'and has no other key' 'sshd also' "$out"
    out=$(FAKE_SSHD_T="$usual\nauthorizedkeyscommand /usr/bin/find-keys %u %f\ntrustedusercakeys /etc/ssh/ca.pub" mgr status)
    has 'a command that gives keys' 'sshd also asks /usr/bin/find-keys for keys of darban-api' "$out"
    has 'what to do about it' 'AuthorizedKeysCommand none, under Match User darban-api in /etc/ssh/sshd_config' "$out"
    has 'a CA of certificates' 'sshd also takes certificates of the CA in /etc/ssh/ca.pub for darban-api' "$out"
    has 'what to do about that' 'TrustedUserCAKeys none, under Match User darban-api' "$out"
    has 'the programs still get in' 'sshd lets darban-api in with the keys of the programs' "$out"
    mkdir -p "$E/more-keys"
    : > "$E/more-keys/darban-api"
    out=$(FAKE_SSHD_T="pubkeyauthentication yes\nauthorizedkeysfile %h/.ssh/authorized_keys $E/more-keys/%u $E/no-keys/%u" mgr status)
    has 'another key file' "sshd also reads keys of darban-api from $E/more-keys/darban-api" "$out"
    has 'what to do about the file' 'AuthorizedKeysFile .ssh/authorized_keys, under Match User darban-api' "$out"
    lacks 'one that is not there gives no key' "$E/no-keys" "$out"
    lacks 'its own file is no other' "sshd also reads keys of darban-api from $E/api-home" "$out"
}
test_programs_access_goes_with_uninstall_and_an_older_version() {
    # The uninstall removes the units, the account with its home, the group and its mark, and asks nothing new. Going back
    # to a version without the socket closes the access first, and keeps the group.
    local out lib=$E/fake-lib sbin=$E/fake-sbin backup=$E/backups-tool/20260101T000000
    access_units
    mgr programs access remote >/dev/null
    mkdir -p "$backup/sbin" "$backup/lib" "$backup/units" "$E/sbin"
    printf '#!/usr/bin/env bash\nDARBAN_VERSION=0.9.0\n' > "$backup/sbin/darban"
    out=$(menu '9\n4\n1\n0\n0\n')
    has 'going back says the access closes' 'has no socket for programs' "$out"
    out=$(menu '9\n4\n2\n')
    has 'it restores' 'Restored v0.9.0' "$out"
    ok_if 'the account is gone' test ! -s "$E/passwd"
    ok_if 'the units of the socket are gone' test ! -e "$E/units/darban-api.socket"
    ok_if 'the group stays' grep -q '^darban-api:' "$E/group"
    fresh
    access_units
    mgr programs access remote >/dev/null
    mkdir -p "$lib" "$sbin"
    : > "$sbin/darban"
    sed -e "s#^LIB=.*#LIB=$lib#" -e "s#^SBIN=.*#SBIN=$sbin#" -e "s#^UNITS=.*#UNITS=$E/units#" \
        -e 's/^\[\[ \$EUID == 0 \]\] .*/:/' "$REPO/setup/uninstall.sh" > "$E/lib/uninstall.sh"
    uninstall_state_paths
    out=$(bash "$E/lib/uninstall.sh" --yes 2>&1 </dev/null); rc_is 'uninstall succeeds' 0 "$?"
    ok_if 'no account' test ! -s "$E/passwd"
    ok_if 'no group' test ! -s "$E/group"
    ok_if 'no mark' test ! -e "$E/varlib/api-group"
    ok_if 'no home' test ! -e "$E/api-home"
    ok_if 'no unit' test ! -e "$E/units/darban-api.socket" -a ! -e "$E/units/darban-api@.service"
    grep -q "systemctl stop darban-api@\*.service" "$STUB_LOG"; rc_is 'the requests under way end' 0 "$?"
}
test_g18_an_update_is_a_job_of_the_version_that_was_offered() {
    local out job args=$E/get-args
    fake_release
    set_installed_version 1.0.0
    sed -i 's/^UPDATE_CHECK=no/UPDATE_CHECK=yes/' "$E/cfg/config"
    echo 3 > "$RELEASE/DATA-FORMAT"
    printf '#!/usr/bin/env bash\nprintf "%%s\\n" "$*" >%q\n' "$args" > "$E/lib/get.sh"
    out=$(api_run job start --json -- update.run --offered 9.9.9); rc_is 'a version nobody was offered starts no job' 1 "$?"
    [[ $(g18_why "$out") == 'not_found not_offered' ]]; rc_is 'for that reason' 0 "$?"
    api_run update list --json >/dev/null
    out=$(api_run job start --json -- update.run --offered 9.9.8); rc_is 'nor does another one' 1 "$?"
    [[ $(g18_why "$out") == 'not_found not_offered' ]]; rc_is 'for the same reason' 0 "$?"
    : > "$STUB_LOG"
    out=$(api_run job start --json -- update.run --offered 9.9.9); rc_is 'the one that is offered does' 0 "$?"
    job=$(json_at 'd["records"][0]["fields"]["id"]' <<<"$out")
    has 'in its own unit' "job run $job update.run --offered 9.9.9" "$(cat "$STUB_LOG")"
    bash "$E/manager.sh" job run "$job" update.run --offered 9.9.9 >/dev/null 2>&1 </dev/null; rc_is 'it ends well' 0 "$?"
    has 'the job is done' '"state":"done"' "$(mgr job get "$job" --json)"
    [[ $(cat "$args") == '--version v9.9.9' ]]; rc_is 'by the installer of that release' 0 "$?"
    rm -f "$args"
    # Another release came out before the job ran: it is not what the person saw.
    job=$(job_id_of "$(mgr job start update.run --offered 9.9.9)")
    echo 9.9.10 > "$RELEASE/VERSION"
    bash "$E/manager.sh" job run "$job" update.run --offered 9.9.9 >/dev/null 2>&1 </dev/null; rc_is 'a newer release stops the job' 1 "$?"
    out=$(mgr job get "$job" --json)
    has 'as failed' '"state":"failed"' "$out"
    has 'and a conflict' '"code":"conflict"' "$out"
    # Nothing is installed when the release cannot be asked for, or is withdrawn.
    job=$(job_id_of "$(mgr job start update.run --offered 9.9.10)")
    CURL_FAIL=1 CURL_RC=6 bash "$E/manager.sh" job run "$job" update.run --offered 9.9.10 >/dev/null 2>&1 </dev/null; rc_is 'without internet it fails' 1 "$?"
    has 'as unavailable' '"code":"unavailable"' "$(mgr job get "$job" --json)"
    job=$(job_id_of "$(mgr job start update.run --offered 9.9.10)")
    echo 1.0.0 > "$RELEASE/VERSION"
    bash "$E/manager.sh" job run "$job" update.run --offered 9.9.10 >/dev/null 2>&1 </dev/null; rc_is 'a release that was withdrawn is not installed' 1 "$?"
    has 'as not found' '"code":"not_found"' "$(mgr job get "$job" --json)"
    ok_if 'the installer never ran for those' test ! -e "$args"
    # An unfinished restore is no reason to refuse: the install finishes it, as one of the menu does.
    echo 9.9.9 > "$RELEASE/VERSION"
    touch -d '2 hours ago' "$E/cfg/.latest-version"
    api_run update list --json >/dev/null
    printf 'id=1\nstate=swapping\n' > "$E/varlib/restore.journal"
    api_run job start --json -- update.run --offered 9.9.9 >/dev/null; rc_is 'an unfinished restore does not stop an update' 0 "$?"
    mgr job start update.run --offered >/dev/null; rc_is '--offered needs a version' 2 "$?"
    mgr job start update.run --offered https://example.com/x >/dev/null; rc_is 'and an address is none' 2 "$?"
}
test_g18_going_back_to_the_previous_version_is_a_job() {
    local out job stored=$E/backups-tool/20260101T000000
    mkdir -p "$E/sbin" "$E/units" "$E/varlib"
    out=$(api_run job start --json -- update.rollback); rc_is 'with no version kept, no job starts' 1 "$?"
    [[ $(g18_why "$out") == 'not_found no_previous' ]]; rc_is 'for that reason' 0 "$?"
    stored_copy 20260101T000000 1.1.0 2
    echo 3 > "$E/varlib/data-format"
    out=$(api_run job start --json -- update.rollback); rc_is 'nor one to a version that cannot read the data' 1 "$?"
    [[ $(g18_why "$out") == 'data_format_newer previous_version' ]]; rc_is 'which has a reason of its own' 0 "$?"
    echo 2 > "$E/varlib/data-format"
    mkdir -p "$E/varlib/settings/pending"
    out=$(api_run job start --json -- update.rollback); rc_is 'nor while a change of settings waits' 1 "$?"
    [[ $(g18_why "$out") == 'conflict change_waiting' ]]; rc_is 'for that reason' 0 "$?"
    rmdir "$E/varlib/settings/pending"
    printf 'id=1\nstate=swapping\n' > "$E/varlib/restore.journal"
    out=$(api_run job start --json -- update.rollback); rc_is 'nor while a restore is unfinished' 1 "$?"
    [[ $(g18_why "$out") == 'unavailable restore_unfinished' ]]; rc_is 'for that reason' 0 "$?"
    # The job itself judges again.
    job=$(job_id_of "$(mgr job start update.rollback)")
    bash "$E/manager.sh" job run "$job" update.rollback >/dev/null 2>&1 </dev/null; rc_is 'a job that finds it unfinished fails' 1 "$?"
    has 'as unavailable' '"code":"unavailable"' "$(mgr job get "$job" --json)"
    rm -f "$E/varlib/restore.journal"
    ok_if 'nothing was put back by those' test ! -e "$E/lib/old-marker" -a -d "$stored"
    # One that stops while it replaces files did something: never "failed".
    job=$(job_id_of "$(mgr job start update.rollback)")
    job_with 'darban_place_tree() { return 1; }' "$job" update.rollback >/dev/null
    out=$(mgr job get "$job" --json)
    has 'one that stops half way is partial' '"state":"partial"' "$out"
    has 'and says so' 'going back stopped after it had begun' "$out"
    ok_if 'the stored version is kept' test -d "$stored"
    out=$(api_run job start --json -- update.rollback); rc_is 'it can be asked for again' 0 "$?"
    job=$(json_at 'd["records"][0]["fields"]["id"]' <<<"$out")
    # The stored library is a stand-in of one line: this version's goes back afterwards, so the test can read the job.
    cp "$E/lib/common.sh" "$E/common.saved"
    bash "$E/manager.sh" job run "$job" update.rollback >/dev/null 2>&1 </dev/null; rc_is 'and ends well' 0 "$?"
    cp "$E/common.saved" "$E/lib/common.sh"
    out=$(mgr job get "$job" --json)
    has 'the job is done' '"state":"done"' "$out"
    has 'with the version that is back' 'restored_version 1.1.0' "$out"
    ok_if 'its files are back, and its copy is used up' test -s "$E/lib/old-marker" -a ! -e "$stored"
    mgr job start update.rollback 1.0.0 >/dev/null; rc_is 'it takes no version' 2 "$?"
}

# ---------- #134: the programs, on the command line and in the menu ----------
# An SSH public key of ed25519 made of one letter: a stand-in a program on another server would give.
ssh_pub() { printf 'ssh-ed25519 %s %s@elsewhere\n' "$(printf '\0\0\0\vssh-ed25519\0\0\0 %s' "$(head -c 32 /dev/zero | tr '\0' "$1")" | base64 -w0)" "$1"; }
program_key_of() { grep -o 'drbp_[A-Za-z0-9_-]\{43\}' <<<"$1" | head -n1; }
restore_preview_of() { local id; id=$(g18_upload "$1"); api_run backup preview --json --ca-fingerprint "$2" -- "$id"; }
programs_doc() { bash "$E/manager.sh" programs "$@" --json 2>/dev/null </dev/null; }
test_programs_commands_make_and_change_programs() {
    # Each command is darban-core programs under it: the defaults of add, set-access that keeps what it is not given,
    # the key shown once, --yes for what cannot be undone, the users of a removed service left as the server's own, and
    # root's only.
    local out key id doc console
    out=$(mgr programs list); rc_is 'list with no program' 0 "$?"
    has 'it says how to make one' 'No program yet. To make one: sudo darban programs add NAME' "$out"
    out=$(mgr programs add Shop); rc_is 'add' 0 "$?"
    has 'a service by default' 'service · active · scopes read,manage · reach own' "$out"
    [[ $(json_at 'd["records"][0]["fields"]["max_users"]' <<<"$(programs_doc show Shop)") == None ]]; rc_is 'with no cap' 0 "$?"
    has 'the key is said to be shown once' 'shown this once' "$out"
    has 'and where it goes' 'Copy it now into the settings of the program' "$out"
    key=$(program_key_of "$out")
    [[ -n $key ]]; rc_is 'a key is printed' 0 "$?"
    id=$(awk -F '\t' '$1 == "program" && $9 == "Shop" {print $2}' <<<"$("$E/lib/darban-core" programs list --identity "$E/varlib/identity.json")")
    [[ $id =~ ^[0-9a-f]{32}$ ]]; rc_is 'it is in the store' 0 "$?"
    lacks 'the store keeps no key' "$key" "$(cat "$E/varlib/programs.json")"
    grep -q "programs add: $id (Shop, service, scopes read,manage, reach own)" "$STUB_LOG"; rc_is 'the audit names it' 0 "$?"
    ok_if 'the key is in no file: not the audit, a log or a record' bash -c '! grep -rqF -- "$1" "$2"' _ "$key" "$E"
    # With --json the key is in the document, and nowhere else: not even a temporary file left by the records.
    mkdir -p "$E/keep-tmp"
    doc=$(TMPDIR=$E/keep-tmp bash -c 'source <(sed "\$d" "$E/manager.sh"); rm() { :; }; main "$@"' _ programs add Bot --json 2>/dev/null </dev/null)
    rc_is 'add --json' 0 "$?"
    [[ $(json_at '[r["kind"] for r in d["records"]]' <<<"$doc") == "['program', 'program_key']" ]]; rc_is 'its records are the program and its key' 0 "$?"
    key=$(json_at 'd["records"][1]["fields"]["key"]' <<<"$doc")
    [[ $key == drbp_* ]]; rc_is 'the key is in the document' 0 "$?"
    ok_if 'the temporary files of the records were kept, and hold none' test -n "$(ls -A "$E/keep-tmp")"
    ok_if 'no file holds it' bash -c '! grep -rqF -- "$1" "$2"' _ "$key" "$E"
    console=$(json_at 'd["records"][0]["fields"]["id"]' <<<"$(programs_doc add Console --kind console --scopes read,admin)")
    [[ $(json_at '[d["records"][0]["fields"][k] for k in ("type", "reach", "scopes")]' <<<"$(programs_doc show "$console")") == "['console', None, 'read,admin']" ]]; rc_is 'a console is asked for by name, with no reach' 0 "$?"
    out=$(mgr programs add Shop); rc_is 'a name twice' 1 "$?"
    has 'is refused by the core' 'Not changed' "$out"
    out=$(mgr programs add Other --kind console --reach own); rc_is 'a console with a reach' 1 "$?"
    out=$(mgr programs set-access shop --max-users 500); rc_is 'set-access, by the name in any case' 0 "$?"
    [[ $(json_at '[d["records"][0]["fields"][k] for k in ("scopes", "reach", "max_users")]' <<<"$(programs_doc show Shop)") == "['read,manage', 'own', '500']" ]]; rc_is 'what it was not given stays' 0 "$?"
    mgr programs set-access Shop >/dev/null; rc_is 'set-access with nothing to change' 2 "$?"
    mgr programs set-access Shop --max-users 0 >/dev/null
    [[ $(json_at 'd["records"][0]["fields"]["max_users"]' <<<"$(programs_doc show Shop)") == None ]]; rc_is '0 is no cap' 0 "$?"
    out=$(mgr programs new-key Shop); rc_is 'new-key without --yes' 2 "$?"
    has 'says what it would do' 'makes the old key useless at once' "$out"
    out=$(mgr programs new-key Shop --yes); rc_is 'new-key' 0 "$?"
    [[ -n $(program_key_of "$out") && $(program_key_of "$out") != "$key" ]]; rc_is 'a new key is shown' 0 "$?"
    out=$(mgr programs disable Shop); rc_is 'disable' 0 "$?"
    has 'it says so' 'service · disabled' "$out"
    mgr programs enable Shop >/dev/null; rc_is 'enable' 0 "$?"
    out=$(ssh_pub k | bash "$E/manager.sh" programs ssh-add Shop 2>&1); rc_is 'an SSH key from standard input' 0 "$?"
    has 'is said' 'SSH key of' "$out"
    [[ $(json_at 'len(d["records"])' <<<"$(programs_doc ssh-list Shop)") == 1 ]]; rc_is 'and listed' 0 "$?"
    out=$(mgr programs remove Shop); rc_is 'remove without --yes' 2 "$?"
    has 'says that the users stay' "its users stay, as the server's own" "$out"
    out=$(mgr programs remove Shop --yes); rc_is 'remove' 0 "$?"
    has 'its users stay' "stay and go on connecting, as the server's own" "$out"
    grep -q "programs remove: $id" "$STUB_LOG"; rc_is 'and audited' 0 "$?"
    out=$(mgr programs show Shop); rc_is 'it is gone' 1 "$?"
    [[ $(json_at 'd["reason"]' <<<"$(programs_doc show Shop)") == not_found ]]; rc_is 'as not_found' 0 "$?"
    [[ $(json_at '[r["fields"]["name"] for r in d["records"]]' <<<"$(programs_doc list)") == "['Bot', 'Console']" ]]; rc_is 'the others stay' 0 "$?"
    out=$(api_run programs list); rc_not0 'no request of the interface lists them' "$?"
    has 'root'"'"'s only' "The programs are root's only" "$(cat "$E/api.err")"
    out=$(api_run programs add Sneaky); rc_not0 'nor makes one' "$?"
    [[ $(json_at 'len(d["records"])' <<<"$(programs_doc list)") == 2 ]]; rc_is 'and none was made' 0 "$?"
    mgr programs list extra >/dev/null; rc_is 'a word too many' 2 "$?"
    mgr programs add >/dev/null; rc_is 'add without a name' 2 "$?"
}
test_programs_screen_and_its_wizard() {
    # Settings > 9: the access and the programs; adding one is its name and Enter for the safe defaults, and it offers
    # to open the access, which Enter keeps closed. A program opens to its own screen; removing it defaults to No.
    local out
    out=$(menu '7\n0\n0\n')
    has 'Settings offers the programs, with the access and how many' "$(printf '%-24s %s' Programs 'access: off · 0 programs')" "$out"
    out=$(menu '7\n9\n2\nShop\n\n\n0\n0\n0\n')
    has 'the screen says what programs are' 'manage this server through its machine interface' "$out"
    has 'the wizard says the safe defaults' 'The safe defaults: a service' "$out"
    has 'Enter takes them' '1  Yes, with the safe defaults' "$out"
    has 'the key is shown once' 'shown this once' "$out"
    has 'with access off it says the program cannot connect yet' 'Access for programs is off, so Shop cannot connect until it is opened' "$out"
    has 'and offers to open it' '2  Off: no program can connect' "$out"
    has 'Enter keeps it' 'Nothing changed.' "$out"
    has 'the list shows it' 'service · active · scopes read,manage · reach own' "$out"
    [[ $(json_at 'd["records"][0]["fields"]["type"]' <<<"$(programs_doc show Shop)") == service ]]; rc_is 'it is made' 0 "$?"
    out=$(menu '7\n9\n2\nDesk\n2\n2\nread\n\n0\n0\n0\n')
    has 'the kind is chosen' '2  Console: managers sign in through it' "$out"
    has 'each scope is explained' 'admin: manage persons, programs and backups' "$out"
    [[ $(json_at '[d["records"][0]["fields"][k] for k in ("type", "scopes")]' <<<"$(programs_doc show Desk)") == "['console', 'read']" ]]; rc_is 'a console with its scopes' 0 "$?"
    out=$(menu '7\n9\n2\nBot\n2\n\n\n2\n100\n\n0\n0\n0\n')
    [[ $(json_at '[d["records"][0]["fields"][k] for k in ("scopes", "reach", "max_users")]' <<<"$(programs_doc show Bot)") == "['read,manage', 'all', '100']" ]]; rc_is 'a service with its reach and cap' 0 "$?"
    out=$(menu '7\n9\n3\n0\n0\n0\n0\n')
    has 'a program opens' 'Remove this program' "$out"
    out=$(menu '7\n9\n3\n6\n\n0\n0\n0\n0\n')
    has 'removing says the users stay' "stay and go on connecting, as the server's own" "$out"
    has 'and defaults to No' 'Cancelled; nothing changed.' "$out"
    out=$(menu '7\n9\n3\n5\n\n0\n0\n0\n0\n')
    has 'a new key says what it does' 'The old key stops working at once' "$out"
    has 'and defaults to No' 'Cancelled; nothing changed.' "$out"
    out=$(menu '7\n9\n1\n\n0\n0\n0\n')
    has 'each state is explained' 'Local: a program on this server connects to' "$out"
    out=$(printf '7\n9\n3\n6\n2\n0\n0\n0\n' | bash "$E/manager.sh" 2>&1)
    has 'removed with 2' 'is removed.' "$out"
    [[ $(json_at 'len(d["records"])' <<<"$(programs_doc list)") == 2 ]]; rc_is 'one less' 0 "$?"
    out=$(menu '7\n9\n9\n0\n0\n0\n')
    has 'a number that is no program' 'Unknown option "9"' "$out"
}
test_programs_in_the_backup_and_a_restore() {
    # The programs are in the backup, as darban/programs, with their hashes and SSH keys and never a key. A restore puts
    # them back, ends the sessions, and writes authorized_keys again while the access is remote; its rollback puts back
    # the programs it replaced. A backup without them leaves the programs of the server.
    local out fp before keys=$E/api-home/.ssh/authorized_keys key
    template_server
    backup_key_set
    access_units
    key=$(program_key_of "$(mgr programs add Shop)")
    mgr programs add Console --kind console >/dev/null
    ssh_pub k | bash "$E/manager.sh" programs ssh-add Shop >/dev/null 2>&1
    mgr programs access remote >/dev/null
    menu '1\nbob\n0\n' >/dev/null
    [[ $(manifest_value stores) == *"\"users\": $(users_format), \"programs\": 1}" ]]; rc_is 'the backup holds the programs' 0 "$?"
    (cd "$E" && opened_backup "$E/backup.tar")
    ok_if 'with no key of a program' bash -c '! grep -qaF -- "$1" "$2"' _ "$key" "$E/backup.tar"
    fp=$(ca_fp)
    [[ $(json_at '[r for r in d["records"] if r["kind"] == "restore_preview"][0]["fields"]["programs"]' <<<"$(restore_preview_of "$E/backup.tar" "$fp")") == 2 ]]; rc_is 'the preview says how many' 0 "$?"
    before=$(cat "$E/varlib/programs.json")
    mgr programs remove Shop --yes >/dev/null
    ssh_pub j | bash "$E/manager.sh" programs ssh-add Console >/dev/null 2>&1
    lacks 'the removed program'"'"'s key is out of authorized_keys' 'AAAAC3NzaC1lZDI1NTE5AAAAIGtra' "$(cat "$keys")"
    printf '{"version": 1, "sessions": []}\n' >"$E/varlib/sessions.json"
    out=$(printf '2\n' | DARBAN_TEST_RESTORE_FAIL=commit bash "$E/manager.sh" restore "$E/backup.tar" --ca-fingerprint "$fp" 2>&1); rc_is 'a restore that fails' 1 "$?"
    has 'is undone' 'The restore was undone' "$out"
    lacks 'and puts back the programs it replaced' 'Shop' "$(cat "$E/varlib/programs.json")"
    printf '{"version": 1, "sessions": []}\n' >"$E/varlib/sessions.json"
    out=$(printf '2\n' | bash "$E/manager.sh" restore "$E/backup.tar" --ca-fingerprint "$fp" 2>&1); rc_is 'the restore succeeds' 0 "$?"
    has 'it said the programs are replaced' 'The programs of the backup replace those of this server' "$out"
    has 'and that one changed since is as it was' 'or was disabled or removed, after the backup works again as it did then' "$out"
    lacks 'and nothing of the access, which is open' 'Access for programs is off on this server' "$out"
    [[ $(cat "$E/varlib/programs.json") == "$before" ]]; rc_is 'the programs of the backup are back' 0 "$?"
    ok_if 'the sessions opened through a console end' test ! -e "$E/varlib/sessions.json"
    has 'authorized_keys holds the key of the program restored' 'AAAAC3NzaC1lZDI1NTE5AAAAIGtra' "$(cat "$keys")"
    ok_if 'and the programs it replaced are kept' test -s "$(find "$E/pki-backups" -path '*pre-restore-*/darban/programs' | head -n1)"
    # With the access off, as on a new server, the restore says before it asks that no program connects.
    mgr programs access off >/dev/null
    out=$(printf '1\n' | bash "$E/manager.sh" restore "$E/backup.tar" --ca-fingerprint "$fp" 2>&1)
    has 'with the access off, it says so' 'Access for programs is off on this server, and a restore leaves it so' "$out"
    # A backup of before, without the programs, leaves those of the server.
    rm -f "$E/varlib/programs.json"
    menu '1\ncarol\n0\n' >/dev/null
    (cd "$E" && opened_backup "$E/old.tar")
    mgr programs add Later >/dev/null
    before=$(cat "$E/varlib/programs.json")
    out=$(printf '2\n' | bash "$E/manager.sh" restore "$E/old.tar" --ca-fingerprint "$fp" 2>&1); rc_is 'a backup without programs restores' 0 "$?"
    has 'and says they stay' 'The backup holds no programs: those of this server stay as they are' "$out"
    [[ $(cat "$E/varlib/programs.json") == "$before" ]]; rc_is 'the programs of the server stay' 0 "$?"
}

unfinished_restore() {
    # unfinished_restore <point>: a restore of $E/backup.tar that stops there.
    printf '2\n' | DARBAN_TEST_RESTORE_STOP=after:$1 bash "$E/manager.sh" restore "$E/backup.tar" --ca-fingerprint "$(ca_fp)" >/dev/null 2>&1
    rc_is "a restore stops after $1" 99 "$?"
}
programs_and_persons_are_held() {
    # programs_and_persons_are_held <when> <person ID> <what the refusal says>: no change of either is made, both are
    # listed, and the restore is where it was.
    local when=$1 id=$2 says=$3 out journal
    local programs persons
    programs=$(cat "$E/varlib/programs.json") persons=$(cat "$E/varlib/identity.json") journal=$(cat "$E/varlib/restore.journal")
    out=$(mgr programs disable Shop); rc_is "$when: a program is not disabled" 1 "$?"
    has "$when: it says why" 'Nothing was changed: the restore replaces the managers and the programs' "$out"
    has "$when: and what ends it" "$says" "$out"
    [[ $(g18_why "$(programs_doc disable Shop)") == 'unavailable restore_unfinished' ]]; rc_is "$when: the JSON has the word" 0 "$?"
    out=$(printf 'Neda\n' | bash "$E/manager.sh" persons add-owner --setup-code 2>&1); rc_is "$when: no owner is added" 1 "$?"
    has "$when: for the same reason" 'Nothing was changed: the restore replaces the managers and the programs' "$out"
    lacks "$when: and no name is asked for" 'Name of the owner' "$out"
    out=$(mgr persons reset-2fa "$id"); rc_is "$when: no TOTP is reset" 1 "$?"
    has "$when: the programs are listed" 'Shop' "$(mgr programs list)"
    has "$when: and the persons" "$id" "$(mgr persons list)"
    [[ $(cat "$E/varlib/programs.json") == "$programs" && $(cat "$E/varlib/identity.json") == "$persons" ]]; rc_is "$when: neither file changed" 0 "$?"
    [[ $(cat "$E/varlib/restore.journal") == "$journal" ]]; rc_is "$when: the restore is where it stopped" 0 "$?"
}
test_managers_and_programs_wait_for_an_unfinished_restore() {
    # A resume and a rollback both replace the managers and the programs, so until the restore is past its commit a change
    # of them is refused, by darban programs and darban persons alike, and neither finishes the restore. After it is
    # finished or undone, and once it is committed, a change is made and stays.
    local id how
    template_server
    backup_key_set
    id=$(printf 'Ali\n' | bash "$E/manager.sh" persons add-owner --setup-code 2>&1 | sed -n 's/.*with the ID \([0-9a-f]\{32\}\).*/\1/p')
    mgr programs add Shop >/dev/null
    menu '1\nbob\n0\n' >/dev/null
    (cd "$E" && opened_backup "$E/backup.tar")
    for how in --resume --rollback; do
        unfinished_restore started
        programs_and_persons_are_held "$how" "$id" 'Finish it: sudo darban restore --resume, or undo it'
        if [[ $how == --rollback ]]; then
            DARBAN_TEST_RESTORE_STOP=after:undo-pki restore_run --rollback >/dev/null; rc_is 'a rollback stops' 99 "$?"
            programs_and_persons_are_held 'undoing' "$id" 'Finish it: sudo darban restore --rollback'
        fi
        restore_run "$how" >/dev/null; rc_is "$how: it ends" 0 "$?"
        mgr programs disable Shop >/dev/null; rc_is "$how: then the program is disabled" 0 "$?"
        [[ $(json_at 'd["records"][0]["fields"]["state"]' <<<"$(programs_doc show Shop)") == disabled ]]; rc_is "$how: and stays so" 0 "$?"
        mgr persons reset-2fa "$id" >/dev/null; rc_is "$how: and a person changes" 0 "$?"
        mgr programs enable Shop >/dev/null
    done
    unfinished_restore committed
    mgr programs disable Shop >/dev/null; rc_is 'after the commit a program is disabled' 0 "$?"
    ok_if 'which leaves the cleanup to do' test -e "$E/varlib/restore.journal"
    printf 'Neda\n' | bash "$E/manager.sh" persons add-owner --setup-code >/dev/null 2>&1; rc_is 'and an owner is added' 0 "$?"
    restore_run --resume >/dev/null; rc_is 'the cleanup ends' 0 "$?"
    [[ $(json_at 'd["records"][0]["fields"]["state"]' <<<"$(programs_doc show Shop)") == disabled ]]; rc_is 'the program is still disabled' 0 "$?"
    has 'and the owner is there' 'Neda' "$(mgr persons list)"
}
test_a_restore_keeps_and_replaces_a_file_under_one_lock() {
    # Between the copy of the file that is kept and its replacement, no other process gets the lock of that file.
    local file
    template_server
    backup_key_set
    printf 'Ali\n' | bash "$E/manager.sh" persons add-owner --setup-code >/dev/null 2>&1
    mgr programs add Shop >/dev/null
    menu '1\nbob\n0\n' >/dev/null
    (cd "$E" && opened_backup "$E/backup.tar")
    real_flock
    for file in identity programs; do
        paused_restore "kept-before-$file" "$E/first.out"; rc_is "$file: the restore waits once the file is kept" 0 "$?"
        ok_if "$file: the copy is there" test -s "$E/varlib/$file.json.pre-restore"
        /usr/bin/flock -n "$E/varlib/$file.json.lock" true; rc_is "$file: its lock is held" 1 "$?"
        rm -f "$E/paused"
        wait
        rc_is "$file: the restore finishes" 0 "$(cat "$E/first.out.rc")"
        /usr/bin/flock -n "$E/varlib/$file.json.lock" true; rc_is "$file: and the lock is free" 0 "$?"
    done
}

# RUN_TESTS_EXTRA=<file>: more tests, for Lint's checks of this runner itself.
# shellcheck source=/dev/null  # The file is named only at run time.
if [[ -n ${RUN_TESTS_EXTRA:-} ]]; then source "$RUN_TESTS_EXTRA"; fi
mapfile -t TESTS < <(declare -F | awk '$3 ~ /^test_/ {print $3}' | sort)
parts_of_tests() {
    # "<part><tab><test>" for each test: the longest first, each to the part with the least time so far.
    printf '%s\n' "${TESTS[@]}" | awk -F '\t' -v other=5 '
        !names {if ($1 !~ /^#/ && $2 ~ /^[0-9]+(\.[0-9]+)?$/) time[$1] = $2; next}
        {printf "%.1f\t%s\n", ($1 in time) ? time[$1] : other, $1}' "$HERE/test-times.tsv" names=1 - |
        sort -t $'\t' -k1,1nr -k2,2 |
        awk -F '\t' -v parts="$PARTS" '{
            least = 1
            for (i = 2; i <= parts; i++) if (load[i] + 0 < load[least] + 0) least = i
            load[least] += $1
            print least "\t" $2}'
}
declare -A PART_OF=()
if (( PARTS > 1 )); then
    while IFS=$'\t' read -r PART t; do PART_OF[$t]=$PART; done < <(parts_of_tests)
    for t in "${TESTS[@]}"; do
        [[ -n ${PART_OF[$t]:-} ]] || { printf 'The tests could not be split in parts: %s is in none.\n' "$t" >&2; exit 2; }
    done
fi
SELECTED=0
for t in "${TESTS[@]}"; do
    (( PARTS == 1 || ${PART_OF[$t]:-0} == PART_NUMBER )) || continue
    [[ -z $FILTER || $t == *"$FILTER"* ]] || continue
    if [[ -n ${DARBAN_TEST_STAND_IN_ONLY:-} && $(declare -f "$t") != *DARBAN_REAL_EASYRSA* ]]; then continue; fi
    SELECTED=$((SELECTED + 1))
    if [[ -n ${DARBAN_TEST_LIST:-} ]]; then printf '%s\n' "$t"; continue; fi
    CURRENT=$t
    printf '%s\n' "$t"
    fresh
    RUN_CHECKS=$((PASS + FAIL)) RUN_FAILED=$FAIL RUN_SKIP=0
    "$t"
    # A test that ends before its first check proves nothing, and must not pass, unless it said why it cannot run.
    (( PASS + FAIL > RUN_CHECKS || RUN_SKIP )) || result 0 'no check ran'
    (( FAIL == RUN_FAILED )) || keep_evidence "$t"
    # Its link server goes with it, so the next test finds its ports free.
    stop_links_stub
done
# A filter that matches no test runs nothing, and must not pass either.
if (( SELECTED == 0 )); then printf 'No test matches: %s\n' "$FILTER" >&2; exit 1; fi
RUN_DONE=1
if [[ -n ${DARBAN_TEST_LIST:-} ]]; then exit 0; fi
if (( PARTS > 1 )); then printf '\nPart %d of %d: %d of the %d tests\n' "$PART_NUMBER" "$PARTS" "$SELECTED" "${#TESTS[@]}"; fi
printf '\n%d tests, %d passed, %d failed, %d tests skipped here\n' "$SELECTED" "$PASS" "$FAIL" "${#SKIPPED[@]}"
if (( ${#SKIPPED[@]} )); then printf 'Skipped here:\n'; printf '  %s\n' "${SKIPPED[@]}"; fi
if (( FAIL > 0 )); then printf 'Failed:\n'; printf '  %s\n' "${FAILED[@]}"; exit 1; fi
