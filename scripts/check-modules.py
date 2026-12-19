#!/usr/bin/env python3
"""Checks how bin/darban is put together from its modules in lib/darban. It reads files; it runs no test.

1. bin/darban sources every module of lib/darban once, its screens in lib/darban/screens included, paths.sh first
   and config.sh second, by its absolute path where setup/install.sh places it (/usr/local/lib/darban/modules), each
   with a "# shellcheck source=" line naming the module.
2. No function is defined twice in the manager (bin/darban and its modules) and the libraries it sources
   (lib/common.sh, lib/ui.sh), except darban_error, which lib/ui.sh defines again on purpose.
3. Globals are assigned outside a function only in paths.sh and config.sh, and in bin/darban only DARBAN_VERSION,
   which the release, the update and the way back read there, and DARBAN_GEN, DARBAN_GEN_SEEN and DARBAN_GEN_ARGS,
   which make sure every file it sourced comes from one install. Every other module only defines functions.
4. A change whose title is a refactor ("refactor: ..." or "refactor(scope): ...") keeps the same set of functions as
   the commit it starts from: code moved between files, nothing gained or lost. This needs that commit and the
   title: TITLE='refactor: ...' python3 scripts/check-modules.py <base>. Without them, all the others run.
5. What only OpenVPN has is used only behind the engine boundary: lib/darban/engine.sh and the modules it owns,
   lib/darban/sessions.sh and lib/darban/pki.sh. Anywhere else in the manager, outside comments, none of these
   appears: Easy-RSA, the management interface (mgmt_*), the parsing of its status (connected_rows,
   CLIENT_LIST, "status 3"), the openvpn binary, a push line of server.conf, and the client-connect and
   client-disconnect lines. The other modules call the engine_* functions instead. ENGINE_ALLOWED lists the few
   exceptions, each with its reason.
6. An act_ function never asks and never reads the terminal, itself or through any function it calls, however deep: it
   reaches no prompt of lib/ui.sh (PROMPTS), no read whose input is not redirected or piped, no select and no
   /dev/tty. The calls are found by name in each body, outside comments, quoted text and here-documents; a function
   called by a name held in a variable is not followed. --self-test plants such calls, two deep among them, and
   fails unless each is caught and the reads from files, here-strings and pipes are not.
7. The core runs the VPN server and sells nothing (docs/design/core-boundary.md). In the files of CORE, tests and
   comments included, no word of selling (SALES) appears, and none of another program (OTHERS): "telegram", "panel" and
   a panel's name. Each is found whole or as a part of a name in code (AgentCredit, agent_credit, PanelGroup). A program
   that uses the core is a program or a console there, and who asks is a person (docs/design/program-access.md). CORE_ALLOWED is the whole list of the lines where one stands for something
   else, each with its reason; an entry that no line needs any more is a problem too. --self-test plants such words.
8. Nothing that is installed runs Python, so a server needs none (#120). In the files of INSTALLED_PARTS no line names
   python or pip, but a line that is a comment as a whole, and no file is a .py file. Go tests are not
   installed. PYTHON_ALLOWED lists the one exception, a package the removal takes away. --self-test plants such calls.
"""
import collections
import os
import pathlib
import re
import subprocess
import sys

ROOT = pathlib.Path(__file__).resolve().parents[1]
MANAGER = 'bin/darban'
MODULES = 'lib/darban'
INSTALLED = '/usr/local/lib/darban/modules/'
LIBRARIES = ('lib/common.sh', 'lib/ui.sh')
OVERRIDDEN = {'darban_error'}
SOURCE = re.compile(r'^source ' + re.escape(INSTALLED) + r'(\S+\.sh)$')
FUNCTION = re.compile(r'^\s*(?:function\s+)?([A-Za-z_][A-Za-z0-9_]*)\s*\(\)\s*\{')
REFACTOR = re.compile(r'^refactor(\([^)]*\))?!?:')
FIRST = ('paths.sh', 'config.sh')
GLOBALS = {f'{MODULES}/{name}' for name in FIRST}
MANAGER_GLOBALS = {'DARBAN_VERSION', 'DARBAN_GEN', 'DARBAN_GEN_SEEN', 'DARBAN_GEN_ARGS'}
ASSIGNMENT = re.compile(r'^([A-Za-z_][A-Za-z0-9_]*)(?:\[[^]]*\])?\+?=')
DECLARATION = re.compile(r'^(?:declare|typeset|readonly|export|local)\b')
ENGINE = {f'{MODULES}/{name}' for name in ('engine.sh', 'sessions.sh', 'pki.sh')}
ENGINE_DETAILS = {
    'Easy-RSA': re.compile(r'\brun_easyrsa\b|\bDARBAN_EASYRSA\b|\beasyrsa\b'),
    'the management interface': re.compile(r'\bmgmt_[a-z_]+\b'),
    'the status of the management interface': re.compile(r'\bconnected_rows\b|\bCLIENT_LIST\b|status 3\b'),
    'the openvpn binary': re.compile(r'(?<![\w/-])openvpn\s+--'),
    'a push line': re.compile(r'(?<![\w-])push "'),
    'the connection event lines': re.compile(r'\bclient-(?:connect|disconnect)\b'),
}
# A restore makes the CRL of the CA it restores with Easy-RSA, in a staging folder of its own, before that CA is the
# server's: as setup does, outside the running engine.
ENGINE_ALLOWED = {(f'{MODULES}/restore.sh', 'Easy-RSA')}


def git(*args):
    return subprocess.run(['git', '-C', str(ROOT), *args], capture_output=True, text=True, encoding='utf-8')


def functions(text):
    return [match.group(1) for line in text.splitlines() if (match := FUNCTION.match(line))]


def module_paths():
    return sorted(p.relative_to(ROOT).as_posix() for p in (ROOT / MODULES).rglob('*.sh'))


def source_problems():
    problems = []
    lines = (ROOT / MANAGER).read_text(encoding='utf-8').splitlines()
    sourced = []
    for number, line in enumerate(lines):
        if (match := SOURCE.match(line)):
            name = match.group(1)
            sourced.append(name)
            if number == 0 or lines[number - 1] != f'# shellcheck source={MODULES}/{name}':
                problems.append(f'{MANAGER}:{number + 1}: no "# shellcheck source={MODULES}/{name}" line above it')
    on_disk = [path[len(MODULES) + 1:] for path in module_paths()]
    for name, count in collections.Counter(sourced).items():
        if count > 1:
            problems.append(f'{MANAGER}: sources {name} {count} times')
    for name in sorted(set(sourced) - set(on_disk)):
        problems.append(f'{MANAGER}: sources {INSTALLED}{name}, which {MODULES} does not have')
    for name in sorted(set(on_disk) - set(sourced)):
        problems.append(f'{MODULES}/{name}: {MANAGER} never sources it from {INSTALLED}')
    for place, name in enumerate(FIRST):
        if name in on_disk and (len(sourced) <= place or sourced[place] != name):
            problems.append(f'{MANAGER}: {name} must be module number {place + 1} of those it sources')
    return problems, len(sourced)


def top_level(text):
    """The lines outside every function, with their numbers, without comments and empty lines."""
    lines = text.splitlines()
    number = 0
    while number < len(lines):
        line = lines[number]
        if FUNCTION.match(line) and not line[:1].isspace():
            if not (line.rstrip().endswith('}') and line.count('{') <= line.count('}')):
                number += 1
                while number < len(lines) and lines[number].rstrip() != '}':
                    number += 1
            number += 1
            continue
        if line.strip() and not line.lstrip().startswith('#'):
            yield number + 1, line
        number += 1


def global_problems(files):
    problems = []
    for path, text in files.items():
        if path in GLOBALS or path in LIBRARIES:
            continue
        for number, line in top_level(text):
            assigned = ASSIGNMENT.match(line)
            if path == MANAGER:
                if DECLARATION.match(line) or (assigned and assigned.group(1) not in MANAGER_GLOBALS):
                    problems.append(f'{path}:{number}: a global outside a function; only {" and ".join(sorted(GLOBALS))} '
                                    f'assign them, and {MANAGER} only {", ".join(sorted(MANAGER_GLOBALS))}')
            elif assigned or DECLARATION.match(line):
                problems.append(f'{path}:{number}: a global outside a function; only {" and ".join(sorted(GLOBALS))} assign them')
            else:
                problems.append(f'{path}:{number}: runs "{line.strip()[:60]}" when sourced; a module only defines functions')
    return problems


def engine_problems(files):
    problems = []
    for path, text in files.items():
        if path in ENGINE or path in LIBRARIES:
            continue
        for number, line in enumerate(text.splitlines(), 1):
            if line.lstrip().startswith('#'):
                continue
            for what, pattern in ENGINE_DETAILS.items():
                if (path, what) not in ENGINE_ALLOWED and pattern.search(line):
                    problems.append(f'{path}:{number}: uses {what}, which only {MODULES}/engine.sh and the modules it '
                                    f'owns may use; call an engine_* function')
    return problems


def duplicate_problems(files):
    where = collections.defaultdict(list)
    for path, text in files.items():
        for name in functions(text):
            where[name].append(path)
    problems = []
    for name, paths in sorted(where.items()):
        if len(paths) > 1 and not (name in OVERRIDDEN and set(paths) <= set(LIBRARIES)):
            problems.append(f'{name}() is defined {len(paths)} times: {", ".join(paths)}')
    return problems, set(where)


def base_functions(base):
    listed = git('ls-tree', '-r', '--name-only', base, '--', MANAGER, MODULES, *LIBRARIES)
    if listed.returncode != 0:
        return None
    names = set()
    for path in listed.stdout.split():
        if path == MANAGER or path in LIBRARIES or path.endswith('.sh'):
            names.update(functions(git('show', f'{base}:{path}').stdout))
    return names


PROMPTS = ('ask', 'prompt_valid', 'confirm_line', 'confirm_choice', 'choose_one', 'pause')
ACTION_PREFIX = 'act_'
NAME = re.compile(r'[A-Za-z_][A-Za-z0-9_]*')
HEREDOC = re.compile(r'(?<!<)<<-?\s*([\'"]?)([A-Za-z_][A-Za-z0-9_]*)\1')
READ = re.compile(r'(?<![\w$.{/=-])read(?![\w=)-])')
SELECT = re.compile(r'(?:^|[;&|({]|\b(?:then|do|else)\b)\s*select\s+\w+\s+in\b')


def function_bodies(text):
    """Each function of a file, by name: the lines of its body, the line of its name first, and its line number."""
    lines = text.splitlines()
    found = {}
    number = 0
    while number < len(lines):
        match = FUNCTION.match(lines[number])
        if match and not lines[number][:1].isspace():
            start = number
            if not (lines[number].rstrip().endswith('}') and lines[number].count('{') <= lines[number].count('}')):
                number += 1
                while number < len(lines) and lines[number].rstrip() != '}':
                    number += 1
            body = lines[start:number + 1]
            body[0] = body[0][match.end():]
            found[match.group(1)] = (start + 1, body)
        number += 1
    return found


def code_lines(lines):
    """The lines of a body as Bash runs them: no comments, no here-document, no text in quotes. What a "$(...)" inside
    double quotes runs is kept, so a call there still counts."""
    kept = []
    waiting = None
    for line in lines:
        if waiting is not None:
            kept.append('')
            if line.strip() == waiting:
                waiting = None
            continue
        kept.append(line)
        if (match := HEREDOC.search(line)) and not line.lstrip().startswith('#'):
            waiting = match.group(2)
    text = '\n'.join(kept)
    out = []
    stack = [['code', 0]]
    i = 0
    while i < len(text):
        c = text[i]
        state = stack[-1][0]
        if c == '\n':
            out.append(c)
            if state == 'comment':
                stack.pop()
            i += 1
            continue
        if state == 'comment':
            i += 1
            continue
        if state in ('sq', 'ansi'):
            if state == 'ansi' and c == '\\':
                out.append('  ')
                i += 2
                continue
            if c == "'":
                stack.pop()
            out.append(' ')
            i += 1
            continue
        if state == 'dq':
            if c == '\\':
                out.append('  ')
                i += 2
                continue
            if c == '"':
                stack.pop()
                out.append(' ')
            elif text.startswith('$(', i) and not text.startswith('$((', i):
                stack.append(['code', 1])
                out.append('$(')
                i += 2
                continue
            else:
                out.append(' ')
            i += 1
            continue
        # code, at the top or inside "$(...)"
        if c == '\\':
            out.append(text[i:i + 2])
            i += 2
            continue
        if c == "'":
            stack.append(['ansi' if i > 0 and text[i - 1] == '$' else 'sq', 0])
            out.append(' ')
        elif c == '"':
            stack.append(['dq', 0])
            out.append(' ')
        elif c == '#' and (i == 0 or text[i - 1] in ' \t\n;&|('):
            stack.append(['comment', 0])
        elif c == '(':
            stack[-1][1] += 1
            out.append(c)
        elif c == ')':
            out.append(c)
            if len(stack) > 1:
                stack[-1][1] -= 1
                if stack[-1][1] == 0:
                    stack.pop()
        else:
            out.append(c)
        i += 1
    return ''.join(out).split('\n')


def terminal_reads(raw, code):
    """Where a body reads the terminal: a read whose input is not redirected or piped, select, or /dev/tty."""
    found = []
    for number, line in enumerate(raw):
        if '/dev/tty' in line and not line.lstrip().startswith('#'):
            found.append((number, '/dev/tty'))
    for number, line in enumerate(code):
        if SELECT.search(line):
            found.append((number, 'select'))
        for match in READ.finditer(line):
            before, after = line[:match.start()], line[match.end():]
            if '<' in after or re.search(r'(?<!\|)\|(?!\|)', before):
                continue
            if re.search(r'\b(?:while|until)\b', before) and loop_redirected(code, number):
                continue
            found.append((number, 'read'))
    return found


def loop_redirected(code, number):
    """Whether the while or until loop that starts on this line has its input redirected at its done."""
    depth = 0
    for line in code[number:]:
        for word in re.findall(r'(?<![\w$-])(do|done)(?![\w-])', line):
            depth += 1 if word == 'do' else -1
            if depth == 0:
                # Its redirections, in any order: done 2>/dev/null <"$file" reads the file too.
                return bool(re.search(r'\bdone\b[^;|&]*<', line))
    return False


def action_problems(files):
    """No act_ function calls a prompt of lib/ui.sh or reads the terminal, itself or through any function it calls."""
    bodies = {}
    for path, text in files.items():
        for name, (start, body) in function_bodies(text).items():
            bodies.setdefault(name, []).append((path, start, body))
    problems = []
    ui = function_bodies(files.get('lib/ui.sh', ''))
    for prompt in PROMPTS:
        if prompt not in ui:
            problems.append(f'lib/ui.sh: no {prompt}(), which this check counts as a prompt; update PROMPTS')
    calls, reads = {}, {}
    for name, places in bodies.items():
        calls[name] = set()
        for path, start, body in places:
            code = code_lines(body)
            for line in code:
                for match in NAME.finditer(line):
                    word, a, b = match.group(), match.start(), match.end()
                    if word not in bodies or (a and line[a - 1] in '$-./{@:') or line[b:b + 1] in '=[-./' or line[b:b + 2] == '+=':
                        continue
                    calls[name].add(word)
            for number, what in terminal_reads(body, code):
                reads.setdefault(name, f'{path}:{start + number}: {what}')
    for action in sorted(name for name in bodies if name.startswith(ACTION_PREFIX)):
        parent = {action: None}
        queue = [action]
        while queue:
            name = queue.pop(0)
            why = 'a prompt of lib/ui.sh' if name in PROMPTS else (f'reads the terminal ({reads[name]})' if name in reads else '')
            if why:
                chain = []
                step = name
                while step is not None:
                    chain.append(step)
                    step = parent[step]
                path, start, _ = bodies[action][0]
                problems.append(f'{path}:{start}: {action} asks or reads the terminal: {" -> ".join(reversed(chain))}, {why}; '
                                f'an act_ function takes its answers as arguments, and its screen asks')
                continue
            for callee in sorted(calls.get(name, ())):
                if callee not in parent:
                    parent[callee] = name
                    queue.append(callee)
    return problems


CORE = ('api', 'internal', 'lib', 'bin', 'cmd')
SALES = {'agent', 'agents', 'buyer', 'buyers', 'seller', 'sellers', 'reseller', 'resellers', 'sale', 'sales', 'credit',
         'credits', 'balance', 'balances', 'price', 'prices', 'invoice', 'invoices', 'wallet', 'wallets'}
OTHERS = {'telegram', 'webpanel', 'panel', 'panels'}
# The words of a name: agent_credit, AgentCredit and agentCredit are each "agent" and "credit".
WORD = re.compile(r'[A-Z]+(?![a-z])|[A-Z]?[a-z]+')
RETIRED = re.compile(r'DRB-(?:AUTH-305|PERS-203|CRED-[0-9]{3})\b')
EVERY_LINE = re.compile('')
# (file, the lines of it, the words, why). The words are those the lines may hold, and no other.
CORE_ALLOWED = [
    ('api/v1/CHANGES.md', EVERY_LINE, SALES | OTHERS, 'the history of the contract, which says what was removed and when'),
    ('api/v1/errors.go', RETIRED, SALES | OTHERS, 'the retired rows of the error table, which is append only'),
    ('api/v1/testdata/codes.txt', RETIRED, SALES | OTHERS, 'the same rows'),
    ('bin/darban-backup-send', EVERY_LINE, {'telegram'}, 'it sends a backup to Telegram'),
    ('lib/darban/delivery.sh', EVERY_LINE, {'telegram'}, 'the screens that set that up'),
    ('lib/darban/paths.sh', re.compile('^DELIVERY_SENDERS='), {'telegram'}, 'the senders of a backup'),
    ('bin/darban', re.compile('^  backup-send  '), {'telegram'}, 'the help of that command'),
    ('internal/linkd/page.go', EVERY_LINE, {'agent'}, 'the User-Agent of a browser'),
    ('internal/linkd/server.go', re.compile('User-Agent'), {'agent'}, 'the User-Agent of a browser'),
    ('internal/backup/formats.go', re.compile(r'^\t3: \{'), {'credit'}, 'data format 3, as it was'),
    ('internal/backup/backup_test.go', re.compile('"a store no more"'), {'credit'}, 'a test that format 3 is refused'),
    ('internal/backup/format3_test.go', EVERY_LINE, {'agents', 'credit'}, 'a test that format 3 is refused'),
    ('internal/api/api_test.go', re.compile('"agents", "buyers", "telegram"'), {'agents', 'buyers', 'telegram'},
     'a test that no removed verb is listed'),
]


def core_files(folders=CORE):
    for folder in folders:
        for path in sorted((ROOT / folder).rglob('*')):
            if path.is_file():
                try:
                    yield path.relative_to(ROOT).as_posix(), path.read_text(encoding='utf-8')
                except UnicodeDecodeError:
                    continue


def core_problems(files, allowed):
    """No word of selling and none of another program in the core, but where the list allows it."""
    problems = []
    needed = set()
    for path, text in files:
        for number, line in enumerate([path, *text.splitlines()]):
            words = {word.lower() for word in WORD.findall(line.replace('WebPanel', 'Webpanel'))} & (SALES | OTHERS)
            for entry, (where, lines, may, _) in enumerate(allowed):
                if where == path and words & may and lines.search(line):
                    needed.add(entry)
                    words -= may
            if words:
                place = f'{path}:{number}' if number else f'{path}: its name'
                problems.append(f'{place}: says {", ".join(sorted(words))}: the core sells nothing and knows no program that '
                                f'uses it by its name or its sort (docs/design/core-boundary.md)')
    for entry, (where, lines, _, why) in enumerate(allowed):
        if entry not in needed:
            problems.append(f'CORE_ALLOWED: no line of {where} needs "{lines.pattern}" ({why}) any more: remove the entry')
    return problems


# What an install puts on a server, or runs there: the scripts, the units, and the Go code of darban-core.
INSTALLED_PARTS = ('api', 'bin', 'cmd', 'internal', 'lib', 'setup', 'systemd')
PYTHON = re.compile(r'python|\bpip3?\b', re.IGNORECASE)
PYTHON_ALLOWED = {'setup/remove-server.sh': 'python3-certbot'}
# A shebang is no comment.
COMMENT = {'.go': re.compile(r'\s*//'), '.md': re.compile('')}
SCRIPT_COMMENT = re.compile(r'\s*#(?!!)')


def python_problems(files):
    """No installed file calls Python."""
    problems = []
    for path, text in files:
        if path.endswith('_test.go') or '/testdata/' in path:
            continue
        if path.endswith('.py'):
            problems.append(f'{path}: a Python file among the installed ones: a server needs no Python (#120)')
            continue
        comment = COMMENT.get(pathlib.PurePosixPath(path).suffix, SCRIPT_COMMENT)
        for number, line in enumerate(text.splitlines(), 1):
            if comment.match(line):
                continue
            if path in PYTHON_ALLOWED:
                line = line.replace(PYTHON_ALLOWED[path], '')
            if PYTHON.search(line):
                problems.append(f'{path}:{number}: calls Python: a server needs none (#120): {line.strip()[:80]}')
    return problems


PYTHON_SELF_TEST = [
    ('lib/planted.sh', '# python3, in a comment, is no call\npython3 -I -c "$CODE"\nbash -c \'exec /usr/bin/python3.12 x\'\n'
                       'command -v python3 >/dev/null # python\necho clean\n'),
    ('bin/planted', '#!/usr/bin/env python3\n'),
    ('systemd/planted.service', '[Service]\nExecStart=/usr/bin/python3 /usr/local/lib/darban/links\n'),
    ('internal/planted.go', '// as Python reads it\nvar c = exec.Command("python3")\n'),
    ('internal/planted_test.go', 'var c = exec.Command("python3")\n'),
    ('lib/links.py', 'print()\n'),
    ('setup/remove-server.sh', "CERTBOT_PACKAGES='certbot|python3-certbot'\npython3-certbot && python3 x\n"),
]


def python_self_test():
    """A planted call of Python is caught in every kind of installed file; a comment and the package name are not."""
    problems = python_problems(PYTHON_SELF_TEST)
    wanted = ['lib/planted.sh:2:', 'lib/planted.sh:3:', 'lib/planted.sh:4:', 'bin/planted:1:', 'systemd/planted.service:2:',
              'internal/planted.go:2:', 'lib/links.py:', 'setup/remove-server.sh:2:']
    failed = [want for want in wanted if not any(problem.startswith(want) for problem in problems)]
    if len(problems) != len(wanted):
        failed.append(f'{len(problems)} problems, not {len(wanted)}: {problems}')
    for problem in failed:
        print(f'ERROR: self-test: {problem}', file=sys.stderr)
    print(f'Self-test of the check for Python: {len(wanted)} planted; {len(failed)} problem(s).')
    return 1 if failed else 0


CORE_SELF_TEST = [
    ('internal/planted.go', 'type AgentRef struct{}\nvar maxCredit = 1\n// the buyer pays\nconst a = "insufficient_credit"\n'
                            '// a User-Agent\nfunc Telegram() {}\n// Darban-WebPanel\nconst PanelGroup = "x"\n'),
    ('lib/agent.sh', 'echo fine\n'),
    ('lib/clean.sh', '# Salesforce, accredited, rebalanced, empaneled, a panelist and an agenda are other words.\n'),
    ('lib/words.sh', '# The web panel asks.\ndownload_panel() { :; }\n# tools such as panels\n# the console asks\n'),
    ('lib/sender.sh', 'SENDERS=(telegram)\nSENDERS=(telegram sales)\n'),
]


SELF_TEST = {
    'lib/ui.sh': '''ask() {
    read -r -p "$1" REPLY
}
prompt_valid() { ask "$1"; }
confirm_line() { ask "$1"; }
confirm_choice() { ask "$1"; }
choose_one() { ask "$1"; }
pause() { ask 'Enter'; }
info() { printf '%s\\n' "$*"; }
''',
    'lib/darban/planted.sh': '''act_planted() {
    local name
    name=$(planted_helper "$1")
}
planted_helper() { planted_inner; }
planted_inner() {
    # ask, in a comment, is no call
    info 'ask nobody'
    ask 'Name: '
}
act_reads() { planted_reader; }
planted_reader() { other_reader; }
other_reader() {
    IFS= read -r line
}
act_selects() { select x in a b; do break; done; }
act_tty() { planted_tty; }
planted_tty() { printf x >/dev/tty; }
act_clean() {
    local line a b pause=1
    while IFS= read -r line; do
        info "$line"
    done <"$1"
    IFS=$'\\t' read -r a b <<<"$2"
    printf '%s\\n' "$1" | while read -r line; do :; done
    { IFS= read -r a; IFS= read -r b; } <"$1"
    info "Not asked: $(printf 'ask %s' "$a")" "$pause" ${#a} $#
    cat <<EOF
ask
EOF
}
''',
}


def core_self_test():
    """A planted word of selling is caught, alone or in a name; a word that only holds one is not."""
    allowed = [('lib/sender.sh', re.compile('^SENDERS='), {'telegram'}, 'planted'),
               ('lib/gone.sh', EVERY_LINE, {'agent'}, 'planted')]
    problems = core_problems(CORE_SELF_TEST, allowed)
    wanted = ['internal/planted.go:1: says agent', 'internal/planted.go:2: says credit', 'internal/planted.go:3: says buyer',
              'internal/planted.go:4: says credit', 'internal/planted.go:5: says agent', 'internal/planted.go:6: says telegram',
              'internal/planted.go:7: says webpanel', 'internal/planted.go:8: says panel',
              'lib/words.sh:1: says panel', 'lib/words.sh:2: says panel', 'lib/words.sh:3: says panels',
              'lib/agent.sh: its name: says agent', 'lib/sender.sh:2: says sales:',
              'CORE_ALLOWED: no line of lib/gone.sh']
    failed = [want for want in wanted if not any(problem.startswith(want) for problem in problems)]
    if len(problems) != len(wanted):
        failed.append(f'{len(problems)} problems, not {len(wanted)}: {problems}')
    for problem in failed:
        print(f'ERROR: self-test: {problem}', file=sys.stderr)
    print(f'Self-test of the check of the core: {len(wanted)} planted; {len(failed)} problem(s).')
    return 1 if failed else 0


def self_test():
    """A planted prompt two calls deep, and a read, select and /dev/tty, are caught; reads from files are not."""
    problems = action_problems(SELF_TEST)
    text = '\n'.join(problems)
    wanted = ['act_planted asks or reads the terminal: act_planted -> planted_helper -> planted_inner -> ask, a prompt',
              'act_reads asks or reads the terminal: act_reads -> planted_reader -> other_reader, reads the terminal',
              'act_selects asks or reads the terminal: act_selects, reads the terminal', 'act_tty asks or reads the terminal']
    failed = [want for want in wanted if want not in text]
    if any('act_clean' in problem for problem in problems):
        failed.append('act_clean was reported, though it only reads files, here-strings and pipes')
    if len(problems) != len(wanted):
        failed.append(f'{len(problems)} problems, not {len(wanted)}: {problems}')
    for problem in failed:
        print(f'ERROR: self-test: {problem}', file=sys.stderr)
    print(f'Self-test of the check of the actions: {len(wanted) - len(failed)} of {len(wanted)} caught as planted; '
          f'{len(failed)} problem(s).')
    return 1 if failed else 0


def main():
    if sys.argv[1:] == ['--self-test']:
        return self_test() | core_self_test() | python_self_test()
    base = sys.argv[1] if len(sys.argv) > 1 else ''
    title = os.environ.get('TITLE', '').strip().splitlines()[0:1]
    title = title[0] if title else ''
    problems, sourced = source_problems()
    files = {path: (ROOT / path).read_text(encoding='utf-8') for path in (MANAGER, *module_paths(), *LIBRARIES)}
    found, names = duplicate_problems(files)
    problems += found
    problems += global_problems(files)
    problems += engine_problems(files)
    problems += action_problems(files)
    problems += core_problems(core_files(), CORE_ALLOWED)
    problems += python_problems(core_files(INSTALLED_PARTS))
    compared = 'not compared with a base'
    if base and not re.fullmatch(r'0+', base) and REFACTOR.match(title):
        before = base_functions(base)
        if before is None:
            problems.append(f'no commit {base} in this clone, so the functions of this refactor cannot be compared')
        else:
            compared = f'as a refactor, compared with the {len(before)} of {base[:12]}'
            for name in sorted(before - names):
                problems.append(f'{name}() is gone: a refactor keeps every function')
            for name in sorted(names - before):
                problems.append(f'{name}() is new: a refactor adds no function')
    elif base:
        compared = 'not compared: the title is not a refactor'
    for problem in problems:
        print(f'ERROR: {problem}', file=sys.stderr)
    print(f'Modules: {sourced} sourced, {len(names)} functions, {compared}; {len(problems)} problem(s).')
    return 1 if problems else 0


if __name__ == '__main__':
    sys.exit(main())
