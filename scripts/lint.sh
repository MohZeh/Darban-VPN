#!/usr/bin/env bash
# Fast checks that need no server. CI runs this first; run it yourself on Linux before a commit.
set -Eeuo pipefail
cd -- "$(git -C "$(dirname -- "${BASH_SOURCE[0]}")" rev-parse --show-toplevel)"

mapfile -t scripts < <(git ls-files 'setup/*.sh' 'bin/*' 'lib/*.sh' 'scripts/*.sh' 'tests/*.sh' 'docs/assets/*.sh' | grep -v '^lib/darban/')
shellcheck --severity=warning "${scripts[@]}"
# The modules in lib/darban are parts of bin/darban, which sources them all, yet ShellCheck reads each file alone. So
# for them only, it is not told what only the whole program can know: a function whose callers, with or without
# arguments, are in another file (SC2120), and a variable assigned in another file (SC2154). SC2034, a variable used
# in another file, is off for every file in .shellcheckrc. Everything else is checked as in the other files.
mapfile -t modules < <(git ls-files 'lib/darban/*.sh')
shellcheck --severity=warning --exclude=SC2120,SC2154 "${modules[@]}"
printf 'ShellCheck: %d files and %d modules clean.\n' "${#scripts[@]}" "${#modules[@]}"
# Every Python file compiles, read only: no __pycache__ is written.
git ls-files -z '*.py' | python3 -c '
import sys
files = [f for f in sys.stdin.buffer.read().decode().split("\0") if f]
for f in files:
    with open(f, encoding="utf-8") as src:
        compile(src.read(), f, "exec")
print(f"Python: {len(files)} files compile.")
'
python3 scripts/check-repo.py
# How bin/darban sources its modules, and no function twice. CI also compares a refactor with its base.
python3 scripts/check-modules.py
# The check that no act_ function asks, caught at work on calls planted two deep.
python3 scripts/check-modules.py --self-test
# The lists of the mutation testing still match the code: each text to change is there exactly once. No test runs here.
"${GO:-go}" run ./tests/mutation -list | tail -n 1
# The suite's runner fails when its filter matches no test, so a mistyped name never passes with nothing run. This
# ends before any test starts.
if bash tests/run-tests.sh no_test_has_this_name >/dev/null 2>&1; then echo 'run-tests.sh passed a filter that matched no test' >&2; exit 1; fi
echo 'run-tests.sh: a filter that matches no test fails.'
# A test that calls exit ends the whole run; with status 0 it must still fail, and a test that passes must not.
extra=$(mktemp)
trap 'rm -f -- "$extra"' EXIT
printf '%s\n' "test_zz_lint_ends_early() { ok_if 'one check' true; exit 0; }" "test_zz_lint_passes() { ok_if 'one check' true; }" >"$extra"
if RUN_TESTS_EXTRA=$extra bash tests/run-tests.sh test_zz_lint_ends_early >/dev/null 2>&1; then echo 'run-tests.sh passed a run a test ended early with exit 0' >&2; exit 1; fi
RUN_TESTS_EXTRA=$extra bash tests/run-tests.sh test_zz_lint_passes >/dev/null 2>&1 || { echo 'run-tests.sh failed a test that passes' >&2; exit 1; }
echo 'run-tests.sh: a run that ends early fails, and a test that passes passes.'
