#!/usr/bin/env python3
"""Real-terminal tests for the choice prompt. Linux only (uses a pty). Run: python3 tests/run-tty-tests.py

Each test presses real keys in a pseudo-terminal against the manager on the fake server from
fake-server.sh. Synthetic data only. Easy-RSA, systemd, ss and flock are still stand-ins.
"""
import os
import pty
import re
import select
import shutil
import signal
import subprocess
import sys
import tempfile
import termios
import time

HERE = os.path.dirname(os.path.abspath(__file__))
REPO = os.path.dirname(HERE)
UP, DOWN, ENTER, ESC, CTRL_C, TAB = '\x1b[A', '\x1b[B', '\r', '\x1b', '\x03', '\t'
CTRL_D, BACKSPACE = '\x04', '\x7f'
ANSI = re.compile(r'\x1b\[[0-9;?]*[A-Za-z]')
results = []


def check(name, condition, context=''):
    results.append((name, bool(condition)))
    print(('  ok   ' if condition else '  FAIL ') + name)
    if not condition and context:
        print('\n'.join('    | ' + line for line in context.splitlines()[-30:]))


class Manager:
    """The manager in a pty on a fresh fake server."""

    def __init__(self, base, colors=False, args=(), idle=None):
        self.env_dir = os.path.join(base, 'env')
        subprocess.run(['bash', os.path.join(HERE, 'fake-server.sh'), REPO, self.env_dir], check=True,
                       stdout=subprocess.DEVNULL)
        if idle is not None:
            # The real wait is 15 minutes.
            subprocess.run(['sed', '-i', f's/^IDLE_TIMEOUT=.*/IDLE_TIMEOUT={idle}/', self.env_dir + '/lib/ui.sh'], check=True)
        env = dict(os.environ, E=self.env_dir, SERVER_CONF=self.env_dir + '/server/server.conf',
                   STUB_LOG=self.env_dir + '/stub.log', EASYRSA_PKI=self.env_dir + '/pki',
                   PATH=self.env_dir + '/bin:' + os.environ['PATH'], TERM='xterm-256color', LC_ALL='C.UTF-8')
        env.pop('NO_COLOR', None)
        if not colors:
            env['NO_COLOR'] = '1'
        self.env = env
        self.master, slave = pty.openpty()
        self.slave = slave
        self.proc = subprocess.Popen(['bash', self.env_dir + '/manager.sh', *args], stdin=slave, stdout=slave,
                                     stderr=slave, env=env, start_new_session=True,
                                     preexec_fn=lambda: __import__('fcntl').ioctl(0, termios.TIOCSCTTY, 0))
        self.seen = ''
        # Where the next wait_for looks: just after the text it last found, or, after keys were pressed, at what
        # came after them. Text that arrived in the same read as the one before is still found, and a screen
        # from before the keys never answers.
        self.cursor = 0

    def wait_for(self, text, timeout=30):
        """Reads until text appears after the cursor, and moves the cursor past it."""
        end = time.time() + timeout
        while True:
            found = self.seen.find(text, self.cursor)
            if found >= 0:
                self.cursor = found + len(text)
                return True
            if time.time() >= end:
                return False
            ready, _, _ = select.select([self.master], [], [], 0.1)
            if ready:
                try:
                    self.seen += os.read(self.master, 65536).decode('utf-8', 'replace')
                except OSError:
                    return self.seen.find(text, self.cursor) >= 0

    def drain(self, seconds=0.4):
        end = time.time() + seconds
        out = ''
        while time.time() < end:
            ready, _, _ = select.select([self.master], [], [], 0.05)
            if ready:
                try:
                    out += os.read(self.master, 65536).decode('utf-8', 'replace')
                except OSError:
                    break
        self.seen += out
        return out

    def press(self, *keys):
        self.cursor = len(self.seen)
        for key in keys:
            os.write(self.master, key.encode())
            time.sleep(0.12)

    def left_as_found(self):
        """The manager has ended, and the terminal shows typed text and reads whole lines again. While a prompt waits it
        does neither: the manager reads by key."""
        try:
            self.proc.wait(timeout=20)
        except subprocess.TimeoutExpired:
            return False
        flags = termios.tcgetattr(self.slave)[3]
        return bool(flags & termios.ECHO and flags & termios.ICANON)

    def leave(self):
        """From the end of an action back to the menu, and out."""
        assert self.wait_for('Press Enter to return'), self.seen[-400:]
        self.press(ENTER)
        assert self.wait_for('Choose [0-9, Esc = exit]'), self.seen[-400:]
        self.press('0', ENTER)
        return self.left_as_found()

    def close(self):
        try:
            os.killpg(self.proc.pid, signal.SIGKILL)
        except OSError:
            pass
        self.proc.wait()
        os.close(self.master)
        os.close(self.slave)

    def index_state(self, name):
        with open(self.env_dir + '/pki/index.txt') as handle:
            return ''.join(line[0] for line in handle if line.rstrip('\n').endswith('/CN=' + name))

    def to_revoke_prompt(self):
        assert self.wait_for('Choose [0-9, Esc = exit]'), self.seen[-400:]
        self.press('4', ENTER)
        assert self.wait_for('Number or name'), self.seen[-400:]
        self.press('alice', ENTER)
        assert self.wait_for('Esc: Cancel'), self.seen[-400:]
        self.drain()


def plain(text):
    return ANSI.sub('', text)


def scenario(name, function, **options):
    print(name)
    base = tempfile.mkdtemp(prefix='darban-tty.')
    manager = Manager(base, **options)
    try:
        function(manager)
    except AssertionError as error:
        check(name + ': did not reach the expected screen', False, str(error))
    finally:
        manager.close()
        shutil.rmtree(base, ignore_errors=True)


def default_is_no(m):
    m.to_revoke_prompt()
    screen = plain(m.seen)
    check('option 1 is the safe answer', '1  No, keep this client' in screen, screen)
    check('option 2 names the client', '2  Revoke alice' in screen, screen)
    m.press(ENTER)
    check('Enter alone keeps the client', m.wait_for('Cancelled; nothing changed'), m.seen)
    check('index unchanged', m.index_state('alice') == 'V')
    check('cursor shown again', m.seen.rfind('\x1b[?25h') > m.seen.rfind('\x1b[?25l'))
    check('terminal echo restored', m.leave())


def down_then_enter_revokes(m):
    m.to_revoke_prompt()
    m.press(DOWN)
    m.drain()
    check('moving alone does nothing', m.index_state('alice') == 'V')
    m.press(ENTER)
    check('Down then Enter revokes', m.wait_for('Marked revoked'), m.seen)
    check('the restart question defaults to No', m.wait_for('1  No, do not restart'), m.seen)
    m.press(ENTER)
    check('revocation completes', m.wait_for('alice is revoked.'), m.seen)
    check('index revoked', m.index_state('alice') == 'R')


def digit_two_moves_only(m):
    m.to_revoke_prompt()
    m.press('2')
    m.drain()
    check('pressing 2 alone does nothing', m.index_state('alice') == 'V')
    m.press('1', ENTER)
    check('1 moves back and Enter keeps the client', m.wait_for('Cancelled; nothing changed'), m.seen)
    check('index unchanged', m.index_state('alice') == 'V')


def persian_digit_works(m):
    m.to_revoke_prompt()
    m.press('۲', ENTER)
    check('Persian 2 selects option 2', m.wait_for('Marked revoked'), m.seen)


def up_returns_to_no(m):
    m.to_revoke_prompt()
    m.press(DOWN, UP, ENTER)
    check('Down, Up, Enter keeps the client', m.wait_for('Cancelled; nothing changed'), m.seen)
    check('index unchanged', m.index_state('alice') == 'V')


def application_mode_arrows(m):
    m.to_revoke_prompt()
    m.press('\x1bOB', ENTER)
    check('arrow keys in application mode work', m.wait_for('Marked revoked'), m.seen)


def esc_cancels(m):
    m.to_revoke_prompt()
    m.press(DOWN)
    time.sleep(0.2)
    m.press(ESC)
    check('Esc cancels even on option 2', m.wait_for('Cancelled; nothing changed'), m.seen)
    check('index unchanged', m.index_state('alice') == 'V')
    check('terminal echo restored', m.leave())


def ctrl_c_cancels_and_restores(m):
    m.to_revoke_prompt()
    m.press(DOWN)
    m.press(CTRL_C)
    check('Ctrl+C cancels', m.wait_for('Cancelled.'), m.seen)
    check('index unchanged', m.index_state('alice') == 'V')
    check('cursor shown again', m.seen.rfind('\x1b[?25h') > m.seen.rfind('\x1b[?25l'))
    check('line wrap restored', m.seen.rfind('\x1b[?7h') > m.seen.rfind('\x1b[?7l'))
    check('back at the menu, and the terminal is restored', m.leave(), m.seen)


def unknown_keys_ignored(m):
    m.to_revoke_prompt()
    m.press('x', 'y', ' ', '9', '\x1b[3~', '\x1b[1;5C')
    m.drain()
    check('other keys change nothing', m.index_state('alice') == 'V')
    m.press(ENTER)
    check('still on option 1', m.wait_for('Cancelled; nothing changed'), m.seen)


def typed_ahead_keys_do_not_answer(m):
    assert m.wait_for('Choose [0-9, Esc = exit]')
    m.press('4', ENTER)
    assert m.wait_for('Number or name')
    # 2 and Enter arrive together with the name, before the question has been shown.
    os.write(m.master, ('alice' + ENTER + '2' + ENTER).encode())
    m.wait_for('Esc: Cancel')
    m.drain(1.0)
    check('type-ahead does not revoke', m.index_state('alice') == 'V', m.seen)


def hint_says_what_enter_does(m):
    m.to_revoke_prompt()
    check('the hint names the default', 'Enter: No, keep this client' in plain(m.seen), m.seen[-300:])
    check('the hint says how to choose otherwise', 'Another option: press' in plain(m.seen), m.seen[-300:])
    m.press(DOWN)
    check('the hint follows the selection', m.wait_for('Enter: Revoke alice'), m.seen[-300:])
    m.press(UP)
    check('and back again', m.wait_for('Enter: No, keep this client'), m.seen[-300:])


def colors_follow_the_risk(m):
    m.to_revoke_prompt()
    screen = m.seen
    check('No is green and selected', '\x1b[1m\x1b[32m\x1b[7m' in screen and 'No, keep this client' in screen, repr(screen[-500:]))
    check('Revoke is red', '\x1b[31mRevoke alice' in screen, repr(screen[-500:]))
    before = len(m.seen)
    m.press(DOWN)
    m.drain()
    screen = m.seen[before:]
    check('after moving, Revoke is selected in red', '\x1b[1m\x1b[31m\x1b[7m' in screen, repr(screen))


def rows_redraw_in_place(m):
    m.to_revoke_prompt()
    before = len(m.seen)
    m.press(DOWN, UP, DOWN)
    m.drain()
    screen = m.seen[before:]
    check('each key redraws in place', screen.count('\x1b[5A') >= 3, repr(screen))
    check('nothing else is printed while moving', 'Revoke which' not in screen, repr(screen))


def restart_needs_two_key_presses(m):
    assert m.wait_for('Choose [0-9, Esc = exit]')
    m.press('8', ENTER)
    assert m.wait_for('Choose [0-5')
    m.press('3', ENTER)
    assert m.wait_for('Esc: Cancel')
    check('the option is yellow', '\x1b[33mRestart OpenVPN' in m.seen, repr(m.seen[-400:]))
    m.drain()
    m.press(ENTER)
    check('Enter alone does not restart', m.wait_for('Cancelled; nothing changed'), m.seen)
    with open(m.env_dir + '/stub.log') as handle:
        check('no restart was issued', 'systemctl restart' not in handle.read())
    m.press(ENTER)
    assert m.wait_for('Choose [0-5')
    m.press('3', ENTER)
    assert m.wait_for('Esc: Cancel')
    m.drain()
    m.press(DOWN, ENTER)
    check('Down then Enter restarts', m.wait_for('listening on UDP 1194'), m.seen)


def revoke_alice(m):
    m.to_revoke_prompt()
    m.press(DOWN, ENTER)
    assert m.wait_for('Marked revoked')
    assert m.wait_for('Esc: Cancel')
    m.drain()
    m.press(ENTER)
    assert m.wait_for('alice is revoked.')
    m.press(ENTER)
    assert m.wait_for('Choose [0-9, Esc = exit]')


def list_offers_revoked_history(m):
    # Menu 2 lists the users; c shows the certificates, as menu 2 did before the users.
    revoke_alice(m)
    m.press('2', ENTER)
    check('menu 2 lists the users', m.wait_for('Esc = back'), m.seen)
    m.press('c', ENTER)
    assert m.wait_for('Esc: Cancel')
    check('the question is asked', 'Show revoked clients too?' in plain(m.seen), m.seen)
    check('the first view hides the revoked client', 'REVOKED' not in plain(m.seen), m.seen)
    m.drain()
    m.press(DOWN, ENTER)
    check('choosing option 2 shows it', m.wait_for('REVOKED'), m.seen)
    m.press(ENTER)
    check('back at the users', m.wait_for('Esc = back'), m.seen)
    m.press(ENTER)
    check('back at the menu', m.wait_for('Choose [0-9, Esc = exit]'), m.seen)


def cn_of(m, name):
    """The ID of the client called name, as tests/lib-ids.sh finds it: a client made before v2.0 has its name as
    its ID; a new one has a random ID, and its name in its record (#110)."""
    found = subprocess.run([m.env_dir + '/lib/darban-core', 'ledger', 'client', 'find', '--dir', m.env_dir + '/varlib/clients',
                            '--name', name], capture_output=True, text=True).stdout
    ids = [line.split('\t')[1] for line in found.splitlines() if line.startswith('id\t')]
    issued = [i for i in ids if os.path.exists(m.env_dir + '/pki/issued/' + i + '.crt')]
    if not ids:
        return name
    return ids[0] if len(ids) == 1 else issued[0]


def name_reuse_never_carries_old_settings(m):
    # #110: a client made again under a used name gets an ID of its own, so the server settings of the old name do
    # not reach it, and nothing is asked.
    revoke_alice(m)
    os.makedirs(m.env_dir + '/server/ccd')
    with open(m.env_dir + '/server/ccd/alice', 'w') as handle:
        handle.write('ifconfig-push 10.8.0.50 255.255.255.0\n')
    with open(m.env_dir + '/server/server.conf', 'a') as handle:
        handle.write('client-config-dir ccd\n')
    m.press('1', ENTER)
    assert m.wait_for('New client name')
    m.press('alice', ENTER)
    check('no question is asked: the client is made', m.wait_for('created and verified'), m.seen)
    new_id = cn_of(m, 'alice')
    check('under an ID of its own', new_id != 'alice' and m.index_state(new_id) == 'V', new_id)
    check('the old certificate stays revoked', m.index_state('alice') == 'R')


def diagnostics_start_with_a_summary(m):
    assert m.wait_for('Choose [0-9, Esc = exit]')
    m.press('8', ENTER)
    assert m.wait_for('Choose [0-5')
    start = len(m.seen)
    m.press('1', ENTER)
    check('it asks before the whole list', m.wait_for('See every check?'), m.seen)
    screen = plain(m.seen[start:])
    check('it starts with a summary', 'checks passed' in screen or 'out of' in screen, screen)
    check('the whole list waits', 'Revocation (CRL)' not in screen, screen)
    assert m.wait_for('Esc: Cancel')
    m.drain()
    m.press(DOWN, ENTER)
    check('the whole list comes on request', m.wait_for('Revocation (CRL)'), m.seen)


def share_chooser_moves_with_keys(m):
    assert m.wait_for('Choose [0-9, Esc = exit]')
    m.press('5', ENTER)
    assert m.wait_for('Number or name')
    m.press('alice', ENTER)
    assert m.wait_for('Esc: Cancel')
    screen = plain(m.seen)
    check('it asks how to share', 'How will alice get this profile?' in screen, screen)
    check('with two answers', '2  Keep it on the server' in screen and '3  ' not in screen.split('How will alice')[-1], screen)
    check('a server with one protocol asks no protocol question', 'Which protocol should this profile use?' not in screen, screen)
    m.drain()
    m.press(DOWN, ENTER)
    check('it shows where the file is', m.wait_for('Kept on the server'), m.seen)
    check('without asking for a password', 'Lock the private key' not in plain(m.seen), m.seen)
    # The question came with the line above, so it is already read: wait_for only looks at new output.
    m.drain()
    check('it asks which computer downloads it', 'Which computer will download it?' in plain(m.seen), m.seen)
    start = len(m.seen)
    m.press(ENTER)
    check('Windows gets its command', m.wait_for('Copy the command'), m.seen)
    m.drain()
    screen = plain(m.seen[start:])
    check('the Windows command is shown', 'USERPROFILE' in screen, screen)
    check('and only that one', '~/Downloads/' not in screen and 'sftp://' not in screen, screen)


def share_asks_the_protocol_with_both(m):
    # T2 (#117): a server with UDP and TCP asks once which protocol the profile uses; Enter is automatic.
    conf = m.env['SERVER_CONF']
    with open(conf, encoding='utf-8') as handle:
        rest = [line for line in handle.read().splitlines() if line.split(' ')[0] not in ('port', 'proto', 'local', 'explicit-exit-notify')]
    with open(conf, 'w', encoding='utf-8') as handle:
        handle.write('\n'.join(['local * 1194 udp', 'local * 443 tcp', 'explicit-exit-notify 1'] + rest) + '\n')
    assert m.wait_for('Choose [0-9, Esc = exit]')
    m.press('5', ENTER)
    assert m.wait_for('Number or name')
    m.press('alice', ENTER)
    assert m.wait_for('Esc: Cancel')
    screen = plain(m.seen)
    asked = screen.split('Which protocol should this profile use?')[-1]
    check('it asks which protocol the profile uses', 'Which protocol should this profile use?' in screen, screen)
    check('with automatic first, UDP only and TCP only', '1  Automatic: UDP first, TCP when UDP is blocked' in asked
          and '2  UDP only' in asked and '3  TCP only' in asked, screen)
    check('and the hint says Enter is automatic', 'Enter: Automatic' in asked, screen)
    m.drain()
    m.press(DOWN, DOWN, ENTER)
    assert m.wait_for('How will alice get this profile?')
    m.drain()
    m.press(DOWN, ENTER)
    check('then the file is kept on the server', m.wait_for('Kept on the server'), m.seen)
    with open(os.path.join(m.env_dir, 'clients', 'alice.ovpn'), encoding='utf-8') as handle:
        profile = handle.read().splitlines()
    check('TCP only gives the TCP remote alone', 'proto tcp4' in profile and 'remote vpn.example.com 443' in profile
          and not any(line.startswith('remote ') and ' udp' in line for line in profile), '\n'.join(profile[:8]))


def share_esc_means_later(m):
    assert m.wait_for('Choose [0-9, Esc = exit]')
    m.press('5', ENTER)
    assert m.wait_for('Number or name')
    m.press('alice', ENTER)
    assert m.wait_for('Esc: Cancel')
    m.drain()
    time.sleep(0.2)
    m.press(ESC)
    check('Esc keeps the file for later', m.wait_for('Kept on the server'), m.seen)
    check('terminal echo restored', m.leave())


def settings_and_menu_six_name_the_share_time(m):
    assert m.wait_for('Choose [0-9, Esc = exit]')
    # A file kept on the server, made by a second manager without a terminal while this one waits.
    subprocess.run(['bash', m.env_dir + '/manager.sh'], input='1\nbob\n0\n', env=m.env, text=True,
                   stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=120)
    m.press('7', ENTER)
    check('Settings opens', m.wait_for('Choose [0-12'), m.seen)
    screen = plain(m.seen)
    check('the time is in the sharing group, named for every share',
          re.search(r'SHARING\s+3\s+Shares expire after\s+24 hours', screen), screen)
    check('when a user needs attention is the last group',
          re.search(r'USERS\s+10\s+Users ending soon\s+3 days before the end\s+11\s+Users near their volume\s+from 90% used\s+12\s+Renewal before the end\s+starts fresh', screen), screen)
    m.drain()
    m.press(ENTER)
    assert m.wait_for('Choose [0-9, Esc = exit]')
    m.drain()
    m.press('6', ENTER)
    check('menu 6 shows the time a kept file has left', m.wait_for('24 h left'), m.seen)
    check('and that it was not read yet', m.wait_for('not read yet'), m.seen)


def backup_now_asks_for_a_key_and_shows_the_fingerprint(m):
    # The server folder as this tool's setup writes it, so the backup has everything it needs.
    env = m.env_dir
    shutil.copy(env + '/pki/ca.crt', env + '/server/ca.crt')
    shutil.copy(env + '/pki/private/server_abc123.key', env + '/server/server.key')
    with open(env + '/server/server.conf', 'w') as conf:
        conf.write('# Created by Darban OVPN server-setup.\nport 1194\nproto udp4\ndev tun\ntopology subnet\n'
                   'server 10.8.0.0 255.255.255.0\nca ca.crt\ncert server.crt\nkey server.key\ntls-crypt tls-crypt.key\n'
                   'crl-verify %s/server/crl.pem\nverb 3\n' % env)
    assert m.wait_for('Choose [0-9, Esc = exit]')
    m.press('8', ENTER)
    assert m.wait_for('Choose [0-5')
    m.press('4', ENTER)
    check('it asks how the backup is locked', m.wait_for('How is the backup locked?'), m.seen)
    assert m.wait_for('Esc: Cancel')
    m.drain()
    m.press(ENTER)
    check('the key comes first, with how to make one', m.wait_for('age-keygen -o darban-backup.key'), m.seen)
    assert m.wait_for('Your age public key')
    m.press('age1' + 'q' * 58, ENTER)
    check('the backup is made', m.wait_for('Backup made:'), m.seen)
    check('with the CA fingerprint', m.wait_for('CA fingerprint'), m.seen)
    check('and where the copy is', m.wait_for('This copy is on this server.'), m.seen)


def program_wizard_takes_the_safe_defaults_on_enter(m):
    # #134: Settings > Programs > Add a program. The name, then Enter is the safe defaults, and Enter at the offer to open
    # the access keeps it closed. Each prompt says what Enter does.
    assert m.wait_for('Choose [0-9, Esc = exit]')
    m.drain()
    m.press('7', ENTER)
    assert m.wait_for('Programs'), m.seen[-400:]
    m.drain()
    m.press('9', ENTER)
    assert m.wait_for('Add a program'), m.seen[-400:]
    m.drain()
    m.press('2', ENTER)
    assert m.wait_for('Name of the program'), m.seen[-400:]
    m.press('Shop', ENTER)
    check('Enter takes the safe defaults', m.wait_for('Enter: Yes, with the safe defaults'), m.seen)
    m.drain()
    m.press(ENTER)
    check('the key is shown once', m.wait_for('shown this once'), m.seen)
    check('closed access is said', m.wait_for('cannot connect until it is opened'), m.seen)
    check('Enter keeps the access as it is', m.wait_for('Enter: Keep it as it is (off)'), m.seen)
    m.drain()
    m.press(ENTER)
    check('and changes nothing', m.wait_for('Nothing changed.'), m.seen)
    m.drain()
    m.press(ENTER)
    check('the program is listed, with its safe defaults', m.wait_for('reach own'), m.seen)


def the_tenth_row_is_ten_or_zero(m):
    # Menu 2, a user: the last row is the tenth, one key chooses a row, and 1 then 0 end there. The deletion asks once, and
    # Enter keeps the user.
    assert m.wait_for('Choose [0-9, Esc = exit]')
    m.drain()
    m.press('2', ENTER)
    assert m.wait_for('Number, or a name or ID to search'), m.seen[-400:]
    m.press('1', ENTER)
    assert m.wait_for('What do you want to do with'), m.seen[-400:]
    assert m.wait_for('Esc: Cancel')
    m.drain()
    m.press('1', '0')
    check('1 and 0 choose the tenth row', m.wait_for('Enter: Delete the user (permanent)'), m.seen)
    m.drain()
    m.press(ENTER)
    check('it says that it is for good', m.wait_for('is PERMANENT and cannot be undone'), m.seen)
    check('Enter would keep the user', m.wait_for('Enter: No, keep this user'), m.seen)
    m.drain()
    m.press(ENTER)
    check('and does', m.wait_for('Cancelled; nothing changed.'), m.seen)
    check('nothing is revoked', m.index_state('alice') == 'V', m.index_state('alice'))


def ctrl_c_at_main_menu_exits(m):
    assert m.wait_for('Choose [0-9, Esc = exit]')
    m.drain()
    m.press(CTRL_C)
    time.sleep(0.5)
    check('Ctrl+C at the main menu exits at once', m.proc.poll() is not None, m.seen[-300:])
    check('and the terminal is restored', m.left_as_found())


def to_new_client_name(m):
    assert m.wait_for('Choose [0-9, Esc = exit]')
    m.press('1', ENTER)
    assert m.wait_for('New client name (Esc = cancel): '), m.seen[-400:]


def certificates(m):
    with open(m.env_dir + '/pki/index.txt') as handle:
        return handle.read()


def esc_cancels_a_typed_prompt(m):
    before = certificates(m)
    to_new_client_name(m)
    m.press('zed', ESC)
    check('Esc cancels, whatever was typed', m.wait_for('Cancelled; nothing changed'), m.seen)
    check('no certificate is made', certificates(m) == before)
    check('the terminal is restored', m.leave(), m.seen)


def ctrl_d_and_ctrl_c_still_cancel_a_typed_prompt(m):
    before = certificates(m)
    to_new_client_name(m)
    m.press(CTRL_D)
    check('Ctrl+D cancels', m.wait_for('Cancelled; nothing changed'), m.seen)
    assert m.wait_for('Press Enter to return')
    m.press(ENTER)
    to_new_client_name(m)
    m.press('zed', CTRL_C)
    check('Ctrl+C cancels', m.wait_for('Cancelled.'), m.seen)
    check('no certificate is made', certificates(m) == before)
    check('the terminal is restored', m.leave(), m.seen)


def esc_goes_back_in_a_numbered_menu(m):
    assert m.wait_for('Choose [0-9, Esc = exit]')
    m.press('8', ENTER)
    assert m.wait_for('Choose [0-5, Esc = back]'), m.seen[-400:]
    m.press(ESC)
    check('Esc goes back one level', m.wait_for('Choose [0-9, Esc = exit]'), m.seen)
    m.press('0', ESC)
    check('at the main menu it leaves, as Ctrl+D does', m.wait_for('To open this menu again'), m.seen)
    check('the terminal is restored', m.left_as_found())


def esc_does_not_take_the_suggested_value(m):
    before = certificates(m)
    assert m.wait_for('Enter: Create a client'), m.seen[-400:]
    m.drain()
    m.press(ENTER)
    assert m.wait_for('Client name [client1] (Esc = cancel): '), m.seen[-400:]
    m.press(ESC)
    check('Esc cancels', m.wait_for('Cancelled; nothing changed'), m.seen)
    check('client1 is not made', certificates(m) == before)
    check('and the menu follows', m.wait_for('Choose [0-9, Esc = exit]'), m.seen)


def arrow_keys_do_not_cancel_a_typed_prompt(m):
    to_new_client_name(m)
    # Left, Ctrl+Right, F1, F5, Delete and Alt+x, each as one key; then a letter too many, taken back.
    m.press('z', '\x1b[D', 'e', '\x1b[1;5C', '\x1bOP', '\x1b[15~', '\x1b[3~', '\x1bx', 'dd', BACKSPACE)
    m.drain()
    typed = m.seen[m.cursor:]
    check('nothing of them is shown', typed == 'zedd\b \b', repr(typed))
    m.press(ENTER)
    check('and they do not cancel', m.wait_for('created and verified'), m.seen)
    check('the name is what was typed', m.index_state(cn_of(m, 'zed')) == 'V', cn_of(m, 'zed'))


def pasted_text_arrives_whole(m):
    assert m.wait_for('Choose [0-9, Esc = exit]')
    # Longer than a line of the terminal, all of it in one write, Enter too.
    pasted = 'k' + 'x' * 900 + 'z'
    m.press(pasted + ENTER)
    check('a long line is read whole', m.wait_for('Unknown option "' + pasted + '"'), m.seen[-300:])
    assert m.wait_for('Choose [0-9, Esc = exit]')
    m.press('۱' + ENTER)
    check('a Persian digit chooses', m.wait_for('New client name (Esc = cancel): '), m.seen[-300:])
    m.press('کاربر شماره ۱۲ تهرانن' + BACKSPACE + ENTER)
    check('Persian text is taken', m.wait_for('created and verified'), m.seen[-600:])
    name = 'کاربر شماره 12 تهران'
    check('letter by letter, and Backspace takes one letter', m.index_state(cn_of(m, name)) == 'V', cn_of(m, name))


def esc_cancels_a_hidden_prompt(m):
    secret = 'violet staple 4 river'
    assert m.wait_for('(Esc = cancel): '), m.seen[-400:]
    m.press('Ali', ENTER)
    assert m.wait_for('not shown; Esc = cancel): '), m.seen[-400:]
    m.press(secret, ENTER)
    assert m.wait_for('The same password again: '), m.seen[-400:]
    m.press('violet', ESC)
    check('Esc cancels', m.wait_for('Cancelled; nothing changed'), m.seen)
    check('the terminal is restored', m.left_as_found())
    check('nothing of the password was shown', 'violet' not in m.seen, m.seen)


def a_prompt_nobody_answers_closes(m):
    assert m.wait_for('Choose [0-9, Esc = exit]')
    m.press('4')
    check('the idle timeout closes the manager', m.wait_for('closing the manager'), m.seen)
    check('and the terminal is restored', m.left_as_found())


def the_state_of_a_stopped_user_stands_out(m):
    core = [m.env_dir + '/lib/darban-core', 'users']
    where = ['--dir', m.env_dir + '/varlib/users', '--identity', m.env_dir + '/varlib/identity.json']
    assert m.wait_for('Choose [0-9, Esc = exit]')
    m.press('2', ENTER)
    assert m.wait_for('(Esc = back): '), m.seen[-400:]
    listed = subprocess.run(core + ['list'] + where, capture_output=True, text=True).stdout
    user = [line.split('\t')[1] for line in listed.splitlines() if line.startswith('user\t')][0]
    subprocess.run(core + ['set-duration'] + where + ['--id', user, '--days', '1'], check=True, stdout=subprocess.DEVNULL)
    subprocess.run(core + ['set-start'] + where + ['--id', user, '--start', str(int(time.time()) - 5 * 86400)], check=True,
                   stdout=subprocess.DEVNULL)
    m.press('1', ENTER)
    check('its screen says that the user is stopped, in bold red', m.wait_for('\x1b[1m\x1b[31mstopped: time ended '), repr(m.seen[-900:]))


for function, options in [
    (default_is_no, {}), (down_then_enter_revokes, {}), (digit_two_moves_only, {}), (persian_digit_works, {}),
    (up_returns_to_no, {}), (application_mode_arrows, {}), (esc_cancels, {}), (ctrl_c_cancels_and_restores, {}),
    (unknown_keys_ignored, {}), (typed_ahead_keys_do_not_answer, {}), (colors_follow_the_risk, {'colors': True}),
    (hint_says_what_enter_does, {}), (rows_redraw_in_place, {}), (restart_needs_two_key_presses, {'colors': True}), (list_offers_revoked_history, {}),
    (name_reuse_never_carries_old_settings, {}),
    (diagnostics_start_with_a_summary, {}),
    (share_chooser_moves_with_keys, {}), (share_asks_the_protocol_with_both, {}), (share_esc_means_later, {}), (settings_and_menu_six_name_the_share_time, {}),
    (backup_now_asks_for_a_key_and_shows_the_fingerprint, {}),
    (program_wizard_takes_the_safe_defaults_on_enter, {}),
    (the_tenth_row_is_ten_or_zero, {}),
    (ctrl_c_at_main_menu_exits, {}),
    (esc_cancels_a_typed_prompt, {}), (ctrl_d_and_ctrl_c_still_cancel_a_typed_prompt, {}), (esc_goes_back_in_a_numbered_menu, {}),
    (esc_does_not_take_the_suggested_value, {'args': ['welcome']}), (arrow_keys_do_not_cancel_a_typed_prompt, {}),
    (pasted_text_arrives_whole, {}), (esc_cancels_a_hidden_prompt, {'args': ['persons', 'add-owner']}),
    (a_prompt_nobody_answers_closes, {'idle': 3}), (the_state_of_a_stopped_user_stands_out, {'colors': True}),
]:
    scenario(function.__name__, function, **options)

failed = [name for name, passed in results if not passed]
print(f'\n{len(results) - len(failed)} passed, {len(failed)} failed')
sys.exit(1 if failed else 0)
