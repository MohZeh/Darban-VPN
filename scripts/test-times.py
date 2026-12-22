#!/usr/bin/env python3
"""Writes tests/test-times.tsv, how long each test of tests/run-tests.sh takes, from the logs of CI runs.

The parts CI runs side by side are made equal with it. A test that is not in it counts as five seconds, so it is worth
making again only when the parts drift apart, or after many new tests:

    gh run view RUN --log > run.log
    python3 scripts/test-times.py run.log [another.log ...]

A time is the mean of the runs with the real Easy-RSA, the suite that is split. More than one log evens out slow runners.
A log needs every part of a green run: a test with no time in any of them is left out, and is named.
"""
import collections
import datetime
import pathlib
import re
import sys

ROOT = pathlib.Path(__file__).resolve().parent.parent
OUT = ROOT / 'tests' / 'test-times.tsv'
HEAD = '''# How long each test of tests/run-tests.sh takes in CI, in seconds, with the real Easy-RSA: name, a tab, seconds.
# Made by scripts/test-times.py from the logs of CI runs, which says how. Used only to make the parts equal.
'''


def read(path, times):
    """Adds the seconds between each test's name in the log and the next name, or the summary, of the same job."""
    running = {}
    with open(path, encoding='utf-8', errors='replace') as log:
        for line in log:
            fields = line.rstrip('\n').split('\t', 2)
            if len(fields) < 3 or not (fields[0].startswith('Test (') and 'real Easy-RSA' in fields[0]):
                continue
            match = re.match(r'\ufeff?(\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d\.\d{1,6})\d*Z (.*)$', fields[2])
            if not match:
                continue
            at, text = datetime.datetime.fromisoformat(match[1]), match[2]
            started = re.fullmatch(r'test_\w+', text)
            if not started and not re.match(r'Part \d+ of \d+: |\d+ tests, \d+ passed', text):
                continue
            job = fields[0]
            if job in running:
                name, since = running.pop(job)
                times[name].append((at - since).total_seconds())
            if started:
                running[job] = (text, at)


def main():
    if len(sys.argv) < 2:
        sys.exit(__doc__)
    times = collections.defaultdict(list)
    for path in sys.argv[1:]:
        read(path, times)
    suite = (ROOT / 'tests' / 'run-tests.sh').read_text(encoding='utf-8')
    tests = sorted(set(re.findall(r'^(test_\w+)\(\)', suite, re.M)))
    known = [name for name in tests if times.get(name)]
    if not known:
        sys.exit('No time of a test was found: is this the log of a CI run, from gh run view RUN --log?')
    with open(OUT, 'w', encoding='utf-8', newline='\n') as out:
        out.write(HEAD)
        for name in known:
            out.write(f'{name}\t{sum(times[name]) / len(times[name]):.1f}\n')
    print(f'{OUT.relative_to(ROOT).as_posix()}: {len(known)} of {len(tests)} tests.')
    for name in sorted(set(tests) - set(known)):
        print(f'No time for {name}')


if __name__ == '__main__':
    main()
