#!/usr/bin/env python3
"""Every test of tests/run-tests.sh is in exactly one of the parts CI runs, for each Ubuntu version and suite.

The parts are the ones scripts/ci-scope.sh gives the workflow, for a pull request and for the weekly run, and what each
holds is what the suite itself says it would run (DARBAN_TEST_LIST). The whole list is read from the file here, not
from the suite, so a mistake in how the suite splits itself shows. A name in tests/test-times.tsv that is no test any
more is only a warning.  --self-test: the check finds a part, a test and a name planted wrong.
"""
import collections
import json
import os
import pathlib
import re
import subprocess
import sys

ROOT = pathlib.Path(__file__).resolve().parent.parent
REAL = 'real Easy-RSA'


def split_problems(tests, parts):
    """tests: every name, as often as it is defined. parts: {number: names}, of what should be 1 to n."""
    found = []
    for name, times in collections.Counter(tests).items():
        if times > 1:
            found.append(f'{name} is defined {times} times, and only the last one runs')
    seen = collections.Counter(name for names in parts.values() for name in names)
    for name in sorted(set(tests) | set(seen)):
        if name not in tests:
            found.append(f'{name} is in a part and is no test')
        elif seen[name] != 1:
            found.append(f'{name} is in {seen[name]} parts, not in one')
    found += [f'part {number} holds no test' for number, names in sorted(parts.items()) if not names]
    return found


def matrix_problems(rows):
    """The parts of each Ubuntu version and suite are 1 to n, each once."""
    found, groups = [], collections.defaultdict(list)
    for row in rows:
        groups[row['ubuntu'], row['suite']].append((row['part'], row['parts']))
    for key, parts in groups.items():
        count = parts[0][1]
        if sorted(parts) != [(i, count) for i in range(1, count + 1)]:
            found.append(f'{", ".join(key)}: the parts are {sorted(parts)}, not 1 to {count} of {count}')
    for ubuntu in ('24.04', '26.04'):
        if (ubuntu, REAL) not in groups:
            found.append(f'no part runs the suite with the {REAL} on Ubuntu {ubuntu}')
    if not any(row.get('stand_in_only') for row in rows) and not any(suite != REAL for _, suite in groups):
        found.append('no part runs the tests that need the stand-in Easy-RSA')
    return found


def rows_of(event):
    env = dict(os.environ, EVENT=event, BASE='', BEFORE='')
    out = subprocess.run(['bash', 'scripts/ci-scope.sh'], cwd=ROOT, env=env, check=True, capture_output=True, text=True).stdout
    return json.loads(next(line[len('tests='):] for line in out.splitlines() if line.startswith('tests=')))


def listed(part, parts):
    env = dict(os.environ, DARBAN_TEST_LIST='1', DARBAN_TEST_PART=f'{part}/{parts}')
    for name in ('DARBAN_REAL_EASYRSA', 'DARBAN_TEST_STAND_IN_ONLY', 'RUN_TESTS_EXTRA'):
        env.pop(name, None)
    return subprocess.run(['bash', 'tests/run-tests.sh'], cwd=ROOT, env=env, check=True, capture_output=True, text=True).stdout.split()


def self_test():
    good = {1: ['test_a', 'test_c'], 2: ['test_b']}
    tests = ['test_a', 'test_b', 'test_c']
    row = {'suite': REAL, 'parts': 2}
    rows = [dict(row, ubuntu=u, part=p, stand_in_only=p == 1) for u in ('24.04', '26.04') for p in (1, 2)]
    if split_problems(tests, good) or matrix_problems(rows):
        sys.exit('check-test-parts.py: a right split is called wrong')
    planted = [
        split_problems(tests, {1: ['test_a'], 2: ['test_b']}),
        split_problems(tests, {1: ['test_a', 'test_c'], 2: ['test_b', 'test_c']}),
        split_problems(tests, {1: ['test_a', 'test_c', 'test_x'], 2: ['test_b']}),
        split_problems(tests, {1: tests, 2: []}),
        split_problems(tests + ['test_a'], good),
        matrix_problems(rows[1:]),
        matrix_problems(rows + rows[:1]),
        matrix_problems(rows[:2]),
        matrix_problems([dict(r, stand_in_only=False) for r in rows]),
    ]
    missed = [i for i, found in enumerate(planted, 1) if not found]
    if missed:
        sys.exit(f'check-test-parts.py: faults it did not find: {missed}')
    print(f'Self-test of the parts of the tests: {len(planted)} planted, each found.')


def main():
    if sys.argv[1:] == ['--self-test']:
        return self_test()
    suite = (ROOT / 'tests' / 'run-tests.sh').read_text(encoding='utf-8')
    tests = re.findall(r'^(test_\w+)\(\)', suite, re.M)
    problems, splits = [], {}
    for event in ('pull_request', 'schedule'):
        rows = rows_of(event)
        problems += [f'{event}: {p}' for p in matrix_problems(rows)]
        for count in {row['parts'] for row in rows}:
            splits.setdefault(count, {part: listed(part, count) for part in range(1, count + 1)})
    for count, parts in sorted(splits.items()):
        problems += [f'{count} parts: {p}' for p in split_problems(tests, parts)]
        print(f'Tests in {count} parts: ' + ', '.join(str(len(names)) for names in parts.values()) + f', of {len(tests)}.')
    times = (ROOT / 'tests' / 'test-times.tsv').read_text(encoding='utf-8').splitlines()
    gone = sorted({line.split('\t')[0] for line in times if line and not line.startswith('#')} - set(tests))
    for name in gone:
        print(f'::warning file=tests/test-times.tsv::{name} has a time and is no test any more: scripts/test-times.py makes the file again')
    for problem in problems:
        print(f'Tests in parts: {problem}', file=sys.stderr)
    return 1 if problems else 0


if __name__ == '__main__':
    sys.exit(main())
