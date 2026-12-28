# Programs, their keys and what each may do (G24)

A web panel, a bot and a shop are separate programs ([the boundary of the core](core-boundary.md)). Each uses the core
through the machine interface with a key of its own. This document says what a program is, what the core lets it do, and
what is left when one of them is taken over. The frame around every request is in [machine-api.md](machine-api.md). The code
is `internal/programs` (the store and the keys), `internal/identity` (the table and the check) and `internal/api` (the
admission).

No program exists until the owner makes one (H7). Issue [#134](https://github.com/MohZeh/Darban-VPN/issues/134) comes in
four parts. The first says who a program is; the second says which users are its own, how many it may have, and how a request
acts once; the third gives the two ways in, the socket and the SSH account, which the core installs, opens, checks and
removes; the fourth gives root the commands `darban programs` and the Programs screen, and puts `programs.json` in the
backup. How the owner sets a program up, and how one is written, is in [Programs](../en/programs.md).

## What a program has

| Field | Meaning |
| --- | --- |
| `id` | 128 random bits, as 32 hexadecimal digits. It is never used again, also after the program is removed. |
| `name` | By the rules of a person's name. No two programs have the same one, in any letter case. |
| `kind` | `service` or `console`. It never changes. |
| `scopes` | One or more of `read`, `manage`, `settings`, `network` and `admin`. |
| `reach` | Of a service only: `own`, the users that belong to it, or `all`. |
| `max_users` | Of a service only: the most active users it may have, up to 1,000,000. 0, or left out, is no cap. |
| `disabled` | Its key is refused while this is true, and so are its SSH keys. |
| `ssh_keys` | Optional: up to 10 public SSH keys with which the program connects from another server (see below). |
| `created` | When it was made. |

The store is `/var/lib/darban/programs.json`, root's only (0600), read strictly and written whole (H2, H6), under its own
lock. A server holds at most 100 programs. A file that is there and cannot be read refuses every program, and nothing
replaces it with an empty one; root's own way in goes on working.

## The two kinds

- **A service acts for itself.** A shop makes the user a customer paid for; a bot reads how much is left. Nobody signs in. Its
  scopes, its reach and the marks of the table are all it may do.
- **A console does nothing for itself.** The owner, operators and viewers sign in through it, and each acts by their own
  role. Its scopes are a ceiling: through a console without `admin`, not even the owner manages persons. It must have
  `read`, because the verbs of signing in need it.

**Why two.** The wrong attempts of a sign-in are counted for the address of the person who types. Only the program sees
that address, so the core has to take the program's word for it. If a shop could also sign persons in, a shop that was taken
over could try the owner's password from a new made-up address each time, and no ban would ever stop it. So only a console
may touch a password, and a service is refused before the core looks up any person or hashes anything.

## The key

`drbp_` and 32 random bytes in base64url, 48 letters in all. The prefix tells a person, or a tool that scans for secrets, what
the text is.

- It is shown once, by `programs.add` or `programs.new_key`. The core keeps only its SHA-256. A slow hash is for passwords:
  nobody guesses 256 random bits, and a slow one would let a stranger keep the core busy.
- The hashes of all programs are compared, each in constant time.
- A new key makes the old one useless at once.
- It is sent in the body of every request over the socket, as `"program": {"key": "..."}`. It is never an argument of a
  command, and it is in no file, audit entry, log, answer or example. A text in an answer or in the audit that looks like a
  key is cut there, wherever the caller put it.

## The admission

For each request over the socket, after the strict parse and the lookup of the verb:

1. **The program, from its key.** No key, a wrong one, an old one, and that of a disabled or removed program get one answer,
   `program_refused`. These requests share one small bucket, so guessing is slow and never holds up a program that has its key.
2. **What its kind allows.** A service that sends a `session`, a `recheck`, `auth.login` or `auth.setup` gets
   `program_not_allowed`. So does a console that sends no session with any other verb.
3. **The scope.** The verb's scope is one of the program's scopes, or it is `program_not_allowed`.
4. **The rate.** A service has one bucket of its own. A console has one for each address, and then each person has theirs.
5. **The one check** of `internal/identity`: for a person, their role; for a service, the mark of the verb and its reach.

The one check reads the programs again. The commands of `darban` that act for a program (`--caller program:ID`) pass through
it too, under their own lock, so a service that was disabled a moment ago makes no user.

## The marks: what a service may do

A row of the table (`internal/identity/policy.go`) without a mark is never open to a service. So a verb added later is closed
until someone decides, and a test lists every verb with its mark.

| Mark | Which services | Verbs |
| --- | --- | --- |
| `own` | Both reaches. With `own`, only what belongs to the service. | `hello`, `whoami`, `plans.list`, `plans.get`, `users.*`, `profiles.*`, `shares.*`, `sessions.list`, `sessions.end`, `events.since`, `usage.user` |
| `whole` | Only the reach `all`. | `status`, `jobs.*`, `settings.*`, `cert.get`, `dns.*`, `geo.refresh`, `plans.create`, `plans.update`, `plans.remove`, `audit.*`, `backup.now`, `backup.list`, `update.*`, `crl.fix`, `usage.server`, `overview.*` |
| none | Never. | `auth.*`, `account.*`, `persons.*`, `programs.*`, `groups.*`, `users.assign`, `backup.set_key`, `backup.download`, `backup.download_part`, `restore.*` |

With the reach `own`:

- A user belongs to the service that made it, or that the owner gave it to, with its profiles, links, connections, events and
  usage.
- Any other object is `not_found`, as one that does not exist, and no list shows it (H5).
- The events of a user who was deleted stay in the log, and `events.since` gives them only to who reaches every user: nobody can say any more whose user that
  was. `next` passes them, so a service misses nothing else.
- A service renews its own users (`users.renew`). One that does not count for `max_users`, because the days are over, is renewed only within it.
- A service deletes its own users (`users.delete`), with all their profiles, for good.
- A user a person or root made is the server's own, and so is one whose program was removed. No service with the reach `own`
  finds it, also a later one with the same name.

## Whose each user is

The user's file holds the ID of its service in `program`. Nothing there means the server's own: a user a person or root made.

- **The owner sees it.** Every answer with a user has `program`. It is left out for the server's own, and for a user whose
  program was removed. `users.list` takes `program`, an ID, and finds the users of that one, also of a program that was
  removed. A service with the reach `own` gains nothing by the filter: the ID of another finds nothing.
- **When `programs.json` cannot be read**, nobody can tell whether a program is still there. Every program is refused then,
  so no person gets in either. Root still does, and sees the ID as the user's file has it. It is never left out then, because
  that would say the user is the server's own.
- **`users.assign`** gives one user to a service or, with no program, to the server. It is the owner's, with the scope `admin`,
  and no service may ask it. A program that is not there is `not_found`, and a console is `invalid`. It ends no session and
  changes no profile, and the cap of the service does not hold it up.
- **After a program was removed**, its users stay and go on connecting. Root finds them and gives them away on the server:

```sh
core=/usr/local/lib/darban/darban-core
at="--dir /var/lib/darban/users --identity /var/lib/darban/identity.json"
sudo $core users list $at --program OLD_PROGRAM_ID
sudo $core users assign $at --id USER_ID --program PROGRAM_ID
```

  A line `program USER PROGRAM` follows the line of each user that has one.

## The cap

`max_users` is compared with the service's active users. A user is active while one of their profiles is neither revoked nor
removed and their days have not ended, suspended or not.

- **What it binds.** Whatever the service asks for that makes one more user active: `users.create`, `profiles.add`,
  `users.add_days`, `users.set_duration`, `users.set_start`, `users.addon` and `users.renew`. Past the cap it is `user_limit_reached`. One
  place in the store decides, for every verb: it looks at whether the user counted before the change and counts after it.
- **What it does not bind.** A change that leaves the number the same or lower, also above a cap that was lowered. The owner,
  operators and root. A service with the reach `all` that changes a user of another: its own number does not grow.
- **When.** Under the CA lock before a certificate is issued, and again under the users' lock when the user is written. So a
  refused request leaves no certificate, and two at once do not both take the last place.
- **Lowering it cuts nobody off.** The users stay, and the service makes no new one until it is below.
- **A user's file that cannot be read** may be one of the service's. A change that needs the number is `unavailable` then, and
  does not say which file it is.
- **A deleted user** no longer counts.
- **Who sees it.** The service sees its `max_users` and `active_users` in `whoami`, and the owner sees both in `programs.get`.
  `active_users` is left out when it cannot be told.
- `programs.set_access` sets the cap together with the scopes and the reach. Left out there, it means no cap.

## A request that acts once: `reference`

A program asks for a user, and the connection is lost before the answer. It cannot know whether the user was made. With a
`reference`, a text of its own, it just asks again: a day or a month later, the core makes no second user, for as long as it
keeps the reference (below).

`users.create`, `users.add_days`, `users.add_volume`, `users.addon` and `users.renew` take one: 1 to 64 letters, digits and `. _ : -`, and
nothing that looks like a program's key.

| Asked again with the same reference | Answer |
| --- | --- |
| The same verb and the same params | `ok`, with the user as they are now. Nothing is changed and no certificate is issued. |
| A `users.create` whose user has had fewer profiles than it asks for | `partial`, with the part `profile`. Nothing is changed. Every profile the user ever had counts, the revoked and the removed ones too. |
| Other params, or another verb | `reference_used`. Nothing is changed. |
| A `users.create` whose user the caller no longer reaches | `reference_used`, and nothing is told of the user. No second one is made. |

- **Where it is kept.** In the user's own file, in the same write as the change, with the verb, the program that asked, a
  SHA-256 digest of the params and the time. So there is never one without the other, and a backup holds both.
- **What is compared.** The params without `reference` and `if_version`. The reference is looked for before `if_version`, the
  cap and the limits of the verb, because the change it names may be what moved them.
- **Where it is looked for.** For `users.create`, in all users. For the others, only in the user the request names.
- **Whose it is.** The program's that asked, also after `users.assign`. Two programs may use the same text. Persons and root
  share the server's own.
- **How long.** Each user keeps the last 1,000. The oldest then goes, and a request that names that one acts again.
- **A deleted user** takes their references with them (`users.delete`). So the same `users.create`, with the same reference, makes a new user.
- **A restore** brings back the references of the backup. A request done after it is not known, and acts again.
- **Not a `request_id`.** That one gives back the same answer for 24 hours at most, for any verb. A request may carry both. One whose
  `request_id` is `request_pending`, because the core stopped, is sent again with a new `request_id` and the same `reference`.
- **Not shown.** No verb lists references. The core does not know what the text stands for, so put nothing private in it.

### When the core stops in the middle

`users.create` issues the certificate first and writes the user after it.

- **Before the certificate is signed:** nothing was made. The retry makes the user.
- **After the user is written:** the retry is answered with that user. If the request asked for more profiles and the stop came
  between them, the user has fewer. The answer is then `partial` and says how many; add the rest with `profiles.add`. An add-on
  has no such stop: its profiles, its values and its reference are put on the user in one write.
- **Between the two:** there is a valid certificate that belongs to no user yet. The retry is `conflict`, because the name is
  in use, and it stays so: no second user and no second certificate are made. The owner has two ways out:
  - Revoke the certificate, from menu 4. That frees the name, and the next retry makes the user.
  - Open the menu. It makes a user of every certificate that has none. This one is the server's own, with no limits and no
    reference, so the owner sets its limits and gives it to the service with `users.assign`. The service then finds it in
    `users.list`; the retry itself stays `conflict`.

  An add-on that gives profiles is the same: a stop in between leaves a certificate that is no user's, nothing of the add-on is
  on the user, and the retry is `conflict` until that certificate is revoked. Then it puts the whole add-on on.

## Sessions belong to a console

`sessions.json` keeps, with each session, the ID of the console it was opened through and a stamp of the key the console had.

- A token used through another console is `session_expired`, and the session is not touched.
- Disabling or removing a console, or giving it a new key, ends the sessions opened through it. Each use compares the stamp
  too, so a change that stopped half way leaves no session that works.
- Enabling a console again brings no session back.

## Managing programs

The verbs `programs.list`, `get`, `add`, `set_access`, `new_key`, `disable`, `enable` and `remove` are the owner's, with the
scope `admin`. `add`, `set_access`, `new_key` and `remove` need the password again. Root has them all on the server:

```sh
sudo /usr/local/lib/darban/darban-core programs add --name "Web panel" --kind console --scopes read,manage,settings,network,admin
sudo /usr/local/lib/darban/darban-core programs add --name "Shop" --kind service --scopes read,manage --reach own --max-users 500
sudo /usr/local/lib/darban/darban-core programs list
```

The key is printed once, after the line of the program.

Removing a program cuts off no user. A change that is saved while the sessions could not be ended says so: `partial` with the
part `session` through the interface, exit status 1 from the command. A new key is given even then.

An owner can disable or remove the console they are using. Root enables it again, or makes another, over SSH.

### On the server: `darban programs` and the screen

Root's own way is `darban programs list`, `show`, `add`, `set-access`, `new-key`, `disable`, `enable`, `remove`, `ssh-add`,
`ssh-list` and `ssh-remove` (`lib/darban/programs.sh`), and the screen **Settings > Programs** (`lib/darban/screens/programs.sh`).
Each is a thin act over `darban-core programs`, which decides everything: the Bash side names a program by its ID or its
name, says what the core said, and writes one audit line, which never holds a key.

- `add` takes safe defaults: a service, the scopes `read,manage`, the reach `own`, no cap. A console is asked for with
  `--kind console`.
- `new-key` and `remove` say what they do and need `--yes`; on the screen their question answers No on Enter.
- `remove` says that the users of a service stay, as the server's own, and that the sessions of a console end.
- Only root runs them, and never through the machine interface: a request of a program has its own verbs, under the
  password again.

The screen is in Settings because it changes who may change the server, as Settings does, and the main menu is the work of
every day. Its line says the access and how many programs there are.

**The key goes nowhere but the screen.** It is never a record of fd 3, which `capture_records` writes to a temporary file, and
never in the audit, the log, a job's output or the journal: these commands are not jobs. In text it is printed by the act,
with a line that it is shown once and where to put it. With `--json` it is added to the document from memory, as the record
`program_key`, on the pipe to `darban-core cli result`, and nowhere else.

### Backup and restore

`programs.json` is the member `darban/programs` of a backup, beside `darban/identity`, with the hashes of the keys, the SSH
keys and the settings of every program, and never a key. Its version is in the manifest, under `stores.programs`.

- **Restore.** It is put back under the lock of the programs, in the same step of the journal as the identity. Then the
  sessions end, so nobody stays signed in through a console the backup may not have, and, while access is `remote`,
  `access_keys_sync` writes `authorized_keys` from it. The rollback puts the file it replaced back the same way.
- **What is back.** A program has the key it had then, also when it got a new one, or was disabled or removed, since. The
  persons have the passwords and the TOTP of then. The restore says both before it asks, and to look at them after. The
  access is not in the backup: it stays as this server has it, and the restore says so when it is off.
- **A backup without it**, one made before programs existed, leaves this server's programs as they are, as a backup
  without the identity does.
- **Users name their program by its ID.** A user whose program is not in the restored file is the server's own, as after
  `remove`.
- **`restore.preview`** and `darban backup preview` say how many programs a backup holds.
- **The data format is not raised.** A build of format 6 from before the member refuses a backup that holds it, whole: the
  member is not in its closed list and `stores.programs` is not a field it knows, so nothing is restored without the
  programs by mistake. A backup without programs reads as before. So there is no new format to guard (`internal/backup/formats.go`).

## The two ways in

A program reaches the core in one of two ways, and the owner opens each:

```sh
sudo darban programs access            # what is open now (--json too)
sudo darban programs access local      # the socket, for a program on this server
sudo darban programs access remote     # the socket, and the SSH account for a program on another server
sudo darban programs access off        # nothing
```

The state is read from the system each time: the socket enabled, and the account `darban-api` made by this tool. Nothing
else records it, so nothing can disagree with it. Only root changes it, on the server; no verb of the interface reaches it.
Each change is an action of its own (`act_programs_access`): it takes the lock, writes the record `access` with the state
after it and a line of the audit, and undoes what it did when a step fails. What it cannot undo is `partial`, with the
record `partial access`, which names the state now and what is left.

### What each state leaves on the server

| State | On the server |
| --- | --- |
| after an install | the two units in `/etc/systemd/system`, not enabled; no group, no account, no socket |
| `local` | `darban-api.socket` enabled and started, listening on `/run/darban/api.sock` (root:darban-api 0660); the group `darban-api`, with its GID in `/var/lib/darban/api-group` (0600) |
| `remote` | the same, and the system account `darban-api` (no password, shell `/bin/sh`, home `/var/lib/darban-api` root:root 0755), its `.ssh` (root:darban-api 0750) and `authorized_keys` (root:darban-api 0640); the library `/usr/local/lib/darban` is root:root 0711 and `darban-core` 0755, always, so that this account and `darban-link`, that of the link service, can run it and read nothing else there |
| `off` again | the units, not enabled, and the group with whatever accounts the owner put in it; the socket is stopped and its file gone; the account, its home and its processes are removed, and the library is 0700 again |
| after an uninstall | nothing: the units, the socket, the account, its home and the group are removed |

`off` ends the connections that wait. A request already under way finishes, and no job is touched: each job runs in a unit
of its own, not in a process of the socket.

The group stays when the access is closed, because the owner may have put the accounts of programs in it; it goes with an
uninstall. A unit, a group or an account named `darban-api` that this tool did not make is never taken over: the command
refuses with `conflict` and changes nothing. A unit is this tool's when its first line is the comment `# Darban:`; the
group, when its GID is the one in `/var/lib/darban/api-group`; the account, when it has that group, the home
`/var/lib/darban-api` and the comment `Darban machine interface`.

An install or an update keeps the state as it was: the units are written again and never enabled or disabled. Going back to
a version without the units closes the access, since that version cannot serve it. `darban uninstall` and the removal of
the server remove everything in the table. The programs themselves, with the hash of each key, are data in `/var/lib/darban`:
an uninstall keeps them for a new install, and the removal of the server deletes them with that folder.

### The socket

`darban-api.socket` listens on `/run/darban/api.sock`, mode 0660, of root and the group `darban-api`. A program on this server
runs as an account that the owner puts in that group (`usermod -aG darban-api ACCOUNT`); being of the group only opens the
socket, and every request still needs the program's key. With `Accept=yes`, each connection is one process of
`darban-api@.service`, which runs `darban-core api --socket` and ends after one request.

Floods are limited by the settings of systemd.socket(5), version 255:

- `TriggerLimitIntervalSec=0`. The trigger limit, 200 connections in 2 seconds by default with `Accept=yes`, puts the socket
  in a failure mode in which it accepts nothing until it is restarted by hand. One busy or faulty program would then lock
  every other out. It is off.
- `PollLimitIntervalSec=2s`, `PollLimitBurst=40`. When hit, the socket stops accepting only for the rest of the 2 seconds, so a
  flood slows itself and the socket comes back on its own.
- `MaxConnections=32`. A connection beyond 32 at once is refused until one ends.

Each process bounds its peer: the whole request must come within 30 seconds, and each 64 KiB of the response must be read
within 60 seconds. A peer that sends or reads nothing is cut, and its process ends, so 32 such peers hold the socket for a
minute at most. `SuccessExitStatus=1 3`, because a refused or half-done request is an answer and not a failure of the unit;
`CollectMode=inactive-or-failed`, so that what still fails leaves no unit behind.

**No sandbox.** `darban-api@.service` has none of the restrictions of `darban-links.service`. A request acts as root through
`darban`, which writes the CA, the files of OpenVPN, the firewall, the units of jobs and the backup, and restarts OpenVPN.
`ProtectSystem`, `ReadWritePaths`, `NoNewPrivileges` or a narrowed `CapabilityBoundingSet` would each break some of these
actions, and a list wide enough for all of them protects little. What limits a request is the core: the key, the scopes,
the reach and the checks of each action.

### The SSH account

For a program on another server, `remote` adds the system account `darban-api`. A program gets an SSH key of its own:

```sh
sudo /usr/local/lib/darban/darban-core programs ssh-add --id PROGRAM < key.pub
sudo /usr/local/lib/darban/darban-core programs ssh-list [--id PROGRAM]
sudo /usr/local/lib/darban/darban-core programs ssh-remove --id PROGRAM --fingerprint SHA256:...
```

Only strong keys are taken: Ed25519, ECDSA on P-256, P-384 or P-521, the security-key forms of Ed25519 and ECDSA P-256, and
RSA of 3072 to 16384 bits. A private key, a line with options or several keys, and a key already given to a program are
refused. A program holds at most 10. The keys are kept in `programs.json`, in the optional field `ssh_keys`.

`authorized_keys` is written whole from `programs.json`, under the lock of the programs, every time a program changes. A
program that is disabled or removed has no line, so its keys are refused at once. Each line is

```text
restrict,command="/usr/local/lib/darban/darban-core api --connect" ssh-ed25519 AAAA... program:ID
```

`restrict` turns off every forwarding, the agent, X11 and a terminal. The forced command runs whatever the client asks:
`darban-core api --connect` ignores its arguments and `SSH_ORIGINAL_COMMAND`, refuses to run as root, reads one request
from standard input, passes it to the socket and prints the response. When the socket does not answer it prints
`core_unavailable` (DRB-CORE-501). Its exit status is 0 when a response came, 1 when the core did not answer, 2 when it
refused to run, and 4 when the reader went away. It waits up to 15 minutes for each part of the response.

A change of a program that is saved while `authorized_keys` could not be written again is `partial`, with the part `ssh`:
the keys the file held still sign in, until root runs `darban programs access remote` again, which writes it. A restore of
`programs.json` needs only that one step too: `darban-core programs ssh-sync`, which `access_keys_sync` runs.

`/etc/ssh/sshd_config` is never changed. `darban status` says, when the access is remote, whether sshd would let the account
in by its key (`sshd -T`): keys taken, and the account not left out by `AllowUsers`, `DenyUsers`, `AllowGroups` or
`DenyGroups`. It also warns of each other source from which sshd takes a key for the account: `AuthorizedKeysCommand`,
`TrustedUserCAKeys`, and a file of `AuthorizedKeysFile` that is there and is not ours. The limits above are written on each
line of `authorized_keys`, so they are not on a key from elsewhere. The warning names the line that ends it, for a block
`Match User darban-api`.

**One account, not one for each program.** The key, not the account, says which program connects: each line of
`authorized_keys` runs the same command, which carries no name, and the program is known only by the key of the interface
in its request. An account for each program would add accounts, homes and lines of sshd to keep in step with
`programs.json`, and give a program nothing it can do: every account could run only the same command. Nothing of the account
is shared with a person (#140): no person signs in as it, and it can write nothing.

### Diagnostics

`darban status` has a group `Programs`. When the access is off it says so in one line, and warns of an account left without
the socket. When it is open it checks the socket, the group and its mode, and when remote, the account, whether its key file is what the
programs give, and what sshd allows, the file it reads keys from and any other source of keys included.

## Threat model

What an attacker gains, and what still limits them.

### A service is taken over

The attacker has its key, and so everything the service may do.

- **What they can do.** With the reach `own`: read, change, suspend and make users of that service, and take their profiles.
  With `all`: the same for every user, and the server's settings and updates when the scopes allow them. A `max_users` limits
  how many users they can make.
- **What they cannot do.** Try a password: they are refused before the attempts, so they cannot get an address banned or
  an account slowed down either. Manage persons, programs or the backup key, or take a backup or restore one. With `own`,
  read or change a user of another.
- **What they can still learn.** Whether a name is taken. Names are the server's, so `users.create` with the name of any
  valid certificate is `conflict`. Nothing else of that user is told.
- **What the owner does.** `programs.disable` at once, then a look at `audit.list` filtered by that program. Suspend the users
  it should not have made. After the service is clean, `programs.new_key` and `programs.enable`.
- **What to do before.** Give a service the fewest scopes, the reach `own`, and a `max_users`.

### A console is taken over

This is the worse case, and the core cannot make it harmless. A console sees every password and code typed into it, and tells
the core the address of each person.

- **What they can do.** Act as any person who signs in while they hold it, within that person's role and the console's scopes.
  Keep a password typed there and use it again. Try passwords from made-up addresses, which the ban of an address does not stop.
- **What still limits them.** The wait after each wrong attempt at an account, up to 30 seconds, whatever the address. TOTP:
  each code works once, and a stolen password alone opens no session. The password again, with a code, for persons,
  programs and the backup key. The scopes of the console, which its persons cannot raise above. A session that works only
  through that console, and ends after 30 minutes without use or 12 hours in all. The audit, which the interface cannot change.
- **What the owner does.** Over SSH, not through the console: disable it, which ends every session opened through it. Then set
  new passwords with `darban persons reset-password`, reset TOTP, and look at the persons and the programs for any that should
  not be there.
- **What to do before.** Use TOTP. Leave `admin` out of a console that does not need it.

### A key is stolen

A key of the interface alone does nothing from another machine: it must reach the socket on the server, through the group or
an SSH key. Someone who can is the program, until `programs.new_key`. The old key stops working at once, and the sessions of
a console with it.

### An SSH key of a program is stolen

The attacker can sign in as `darban-api` from anywhere sshd listens, and gets only `darban-core api --connect`.

- **What they can do.** Send requests to the socket, which are refused without the program's key of the interface. With both
  keys, everything the program may do, and no more.
- **What they cannot do.** Open a shell or a terminal, run another command, copy files, or forward a port, a socket or the
  agent: `restrict` and the forced command refuse them. Read or write anything as the account: its home and its key file are
  root's.
- **What the owner does.** `programs.disable`, which takes the program's lines out of `authorized_keys` at once, or
  `darban programs ssh-remove` for that key alone. `darban programs access local` closes SSH for every program.

### A backup is taken

A backup holds no key of a program: only the SHA-256 of each, which gives nothing back of 256 random bits, and the public SSH
keys. Restored on another server, it lets in the same programs, with the keys they already hold, and nobody else.

### A process of the group `darban-api` without a key

Being of the group opens the socket and nothing more. Every request without a right key is `program_refused`, from one small
bucket they all share. It can tell that the core is there, and fill that bucket; a program with its key is not slowed by it.

### Root

Root can read and change everything here, and the core does not defend against it.
