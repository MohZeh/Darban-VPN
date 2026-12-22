#!/usr/bin/env bash
# Decides what CI runs, for the job Scope of .github/workflows/ci.yml.
# Prints code=true when a change needs the full tests, and code=false when it only touches documentation.
# Anything uncertain counts as code: a skipped test must never hide a problem.
#   EVENT=push BEFORE=<sha> bash scripts/ci-scope.sh
#   EVENT=pull_request BASE=<sha> bash scripts/ci-scope.sh
set -Eeuo pipefail

scope() {
    local from='' changed file
    # A tag is a release, and it always gets the full tests.
    case ${EVENT:-} in
        push) if [[ ${GITHUB_REF:-refs/heads/main} == refs/heads/* ]]; then from=${BEFORE:-}; fi ;;
        pull_request) from=${BASE:-} ;;
    esac
    # All zeros means a new branch or tag: there is nothing to compare with.
    if [[ -z $from || $from =~ ^0+$ ]]; then echo true; return; fi
    if ! changed=$(git diff --name-only "$from" HEAD 2>/dev/null) || [[ -z $changed ]]; then echo true; return; fi
    while IFS= read -r file; do
        case $file in
            *.md|docs/*|LICENSE|.github/ISSUE_TEMPLATE/*) ;;
            *) echo true; return ;;
        esac
    done <<<"$changed"
    echo false
}
# go=true when a Go file, go.mod (which pins the Go version) or this workflow (which pins the tools) changed, and
# vuln=true when go.mod or the workflow changed: a new vulnerability in the toolchain or the tools is found by the
# weekly run otherwise. Anything uncertain counts as changed.
golang() {
    local from='' changed
    case ${EVENT:-} in
        push) if [[ ${GITHUB_REF:-refs/heads/main} == refs/heads/* ]]; then from=${BEFORE:-}; fi ;;
        pull_request) from=${BASE:-} ;;
    esac
    if [[ -z $from || $from =~ ^0+$ ]] || ! changed=$(git diff --name-only "$from" HEAD 2>/dev/null) || [[ -z $changed ]]; then
        echo 'go=true'; echo 'vuln=true'; return
    fi
    if grep -Eq '(\.go|^go\.mod|^\.github/workflows/ci\.yml)$' <<<"$changed"; then echo 'go=true'; else echo 'go=false'; fi
    if grep -Eq '^(go\.mod|\.github/workflows/ci\.yml)$' <<<"$changed"; then echo 'vuln=true'; else echo 'vuln=false'; fi
}
# mutation=true when the CRL code, its tests or the runner that plants faults in it (tests/mutation) changed. The Go
# packages, the maintainer and the runner count as whole files. Of the three large Bash files, which most changes touch,
# only the functions count that tests/mutation/bash.tsv names: the code under test and the tests that should catch a
# fault. Anything uncertain counts as changed.
functions_of() {
    # functions_of <commit> <file> <names, with spaces between>: those functions as they are in that commit.
    git show "$1:$2" 2>/dev/null | awk -v names="$3" '
        BEGIN {n = split(names, list, " "); for (i = 1; i <= n; i++) want[list[i]] = 1}
        !inside && match($0, /^[A-Za-z_][A-Za-z0-9_]*\(\) *\{/) {
            name = $0; sub(/\(.*/, "", name)
            if (name in want) print
            if ($0 !~ /\} *$/) {inside = 1; keep = (name in want)}
            next
        }
        inside && keep {print}
        $0 == "}" {inside = 0}'
}
mutation() {
    local from='' changed file names
    local list=tests/mutation/bash.tsv
    case ${EVENT:-} in
        push) if [[ ${GITHUB_REF:-refs/heads/main} == refs/heads/* ]]; then from=${BEFORE:-}; fi ;;
        pull_request) from=${BASE:-} ;;
    esac
    if [[ -z $from || $from =~ ^0+$ ]] || ! changed=$(git diff --name-only "$from" HEAD 2>/dev/null) || [[ -z $changed ]]; then echo true; return; fi
    if grep -Eq '^(internal/(certcheck|caindex)/|bin/darban-crl-maintain$|tests/mutation/|scripts/ci-scope\.sh$|go\.mod$|\.github/workflows/ci\.yml$)' <<<"$changed"; then echo true; return; fi
    for file in lib/common.sh lib/darban/pki.sh tests/run-tests.sh; do
        grep -qxF -- "$file" <<<"$changed" || continue
        if [[ $file == tests/run-tests.sh ]]; then
            names=$(awk -F '\t' '!/^#/ && NF {n = split($5, t, " "); for (i = 1; i <= n; i++) print t[i]}' "$list" 2>/dev/null | sort -u | tr '\n' ' ')
        else
            names=$(awk -F '\t' -v file="$file" '!/^#/ && $1 == file {print $2}' "$list" 2>/dev/null | sort -u | tr '\n' ' ')
        fi
        if [[ -z $names || -z $(functions_of HEAD "$file" "$names") || $(functions_of "$from" "$file" "$names") != "$(functions_of HEAD "$file" "$names")" ]]; then echo true; return; fi
    done
    echo false
}
printf 'code=%s
' "$(scope)"
golang
printf 'mutation=%s\n' "$(mutation)"
# tests=<JSON>: the parts of tests/run-tests.sh the workflow runs side by side, one runner for each. A pull request runs
# the whole suite with the real Easy-RSA on both Ubuntu versions, and in one of the parts also the few tests that do
# something else with the stand-in (stand_in_only). The whole suite with the stand-in runs weekly and on a tag.
# scripts/check-test-parts.py checks these rows in Lint.
tests() {
    local rows='' ubuntu part only
    add() { rows+="${rows:+,}{\"ubuntu\":\"$1\",\"suite\":\"$2\",\"part\":$3,\"parts\":$4,\"stand_in_only\":$5}"; }
    for ubuntu in 24.04 26.04; do
        for part in 1 2 3 4 5; do
            only=false
            if [[ $ubuntu == 24.04 && $part == 1 ]]; then only=true; fi
            add "$ubuntu" 'real Easy-RSA' "$part" 5 "$only"
        done
    done
    if [[ ${EVENT:-} == schedule || ${GITHUB_REF:-} == refs/tags/* ]]; then
        for part in 1 2 3; do add 24.04 'stand-in Easy-RSA' "$part" 3 false; done
    fi
    printf '[%s]\n' "$rows"
}
printf 'tests=%s\n' "$(tests)"
