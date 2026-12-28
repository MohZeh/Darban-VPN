# The identity directory

The persons who may manage the server through a console, such as a web panel, their roles, and the one check that decides what each
of them may do. The console never decides it itself; the core does, for every request. The code is
`internal/identity`; root reaches it over SSH with `sudo darban persons`.

## The file

- One file per server, `/var/lib/darban/identity.json`, mode 0600, owned by root. Only `internal/identity` reads or
  writes it.
- It is read strictly: a typed struct, unknown keys, keys twice and keys that differ only in letter case refused,
  and every person checked before anything uses them.
- It is written on the ledger layer of `internal/ledger`: a temporary file beside it, synced, renamed over it, and
  the folder synced. Writers take an exclusive lock on `identity.json.lock`, and the check runs again under it.
- A file that is there but cannot be read stops every command, and is left as it was. It is never replaced by an
  empty or a new one. A file that is not there is an empty directory: no person, and no default account.
- `version` is the version of the format (1). A backup records it in its manifest, under `stores.identity`.

## A person

| Field | Meaning |
| --- | --- |
| `id` | 128 random bits, as 32 hexadecimal digits. Global: no two servers make the same one. |
| `name` | A label for menus, 1 to 64 characters of any script. Never used to find or merge a person. |
| `role` | Exactly one of `owner`, `operator`, `viewer`. |
| `disabled` | The person stays, and can no longer act. |
| `origin` | The ID of the server where the person was added (`/var/lib/darban/server-id`). |
| `version` | Grows by one at each change of the person. |
| `created` | Seconds since the epoch. |
| `password` | Optional. PBKDF2-HMAC-SHA256 from the Go standard library, 600,000 rounds, its own 16-byte salt. |
| `totp` | Optional second factor: the base32 secret, whether it is active, the last step used, and a new secret waiting for its first code (docs/design/sign-in.md). |
| `setup` | Optional one-time first sign-in code: its SHA-256 and when it expires. The code itself is never kept. |

Every person here manages the server. A customer of a shop, or an account of a chat, is no person of the core: the
program that has them keeps them (docs/design/core-boundary.md).

## The check

Every verb goes through one function before its handler runs. It takes the channel (`root`, `person` or `program`) and the
actor:

1. The actor, as the directory holds them now. A person who is not there, or is disabled, may do nothing. On the
   `root` channel the actor is root itself and no person. On the `program` channel it is a service, which acts for itself,
   as its store holds it now; a person who came through a console also needs that console to be there and not disabled.
2. The table of verbs. For a person, the role's access: `none` or `all`. For a service, the mark of the verb with the
   service's scopes and reach (docs/design/program-access.md): `none`, `own` or `all`. `own` means every object the
   handler reads or lists is limited to what the service made, and any other is `not_found`. No role has `own`.
3. Whether the verb is built. A verb of the table that no group has built yet is refused, whoever asks.

Each verb has a scope (`read`, `manage`, `settings`, `network`, `admin`). It must be one of the scopes of the service that
asks, or of the console the person came through.

The table names every verb of issues #110 to #134, and lives only in the core. `whoami` returns the person, the role
and the verbs they may use on their channel now, so a program builds its menus from it.

Rules the table keeps:

- Volume, duration, start and reset of a user, and group actions, are for owners and operators only.
- A verb without a mark is never open to a service: sign-in, the account, persons, programs, group actions, the backup key,
  the bytes of a backup and restores. A test holds the mark of every verb.
- Only an owner manages programs, and root over SSH.

Rules of the persons' verbs:

- Only an owner changes a role, and only through `persons.set_role`.
- Nobody changes their own role.
- The last owner who is not disabled cannot be removed, disabled or demoted.
- Disabling or removing a person, changing their role, and resetting their password or TOTP end their sessions,
  through the hook `internal/auth` fills in (docs/design/sign-in.md). They end too when the change is written and the disk did
  not confirm it: it is made for every reader. `darban persons` then says that the change is saved, and what went wrong, and
  exits with status 1.
- `persons.enable` gives a disabled person back what they had: the role, the password and the TOTP. Their sessions of before are
  ended first, so none comes back, and when they cannot be ended the person stays disabled. Enabling a person who is not
  disabled changes nothing.
- Through a console, adding, enabling or removing a person, or changing their role, needs the password again, with
  the current code when TOTP is on: the table marks those verbs `recheck`.
- While a restore is unfinished, no person and no program is changed, by root either (docs/design/machine-api.md).

No security rule relies on an ID being hard to guess: the check above decides, whatever the ID.

## Root over SSH

| Command | What it does |
| --- | --- |
| `sudo darban persons list` | The persons, with their IDs, roles and states. |
| `sudo darban persons add-owner` | An owner with a password root types twice. The core refuses a short or common one. |
| `sudo darban persons add-owner --setup-code` | An owner without a password, and a one-time code for the first sign-in, good for 30 minutes. The program they sign in with sends it to `auth.setup`, which takes it once. |
| `sudo darban persons reset-password ID` | A new password, typed by root. |
| `sudo darban persons reset-2fa ID` | The person's TOTP is removed. |

A password reaches `darban-core` on standard input, never on a command line.

The verbs of users, profiles and plans reach root too, through `darban-core users` (docs/design/users-and-profiles.md).

## Backup

The directory is the member `darban/identity` of the backup's closed list. The manifest records its version in
`stores.identity`, and a check refuses an archive where the two do not agree, or whose directory does not read. A
restore puts the backup's directory in place, keeps the one it replaced with the rest of what it replaced, and puts
it back if the restore is rolled back. A backup without a directory leaves this server's as it is. The restore
swaps the file, and puts it back, holding the same lock as the writers, so a write running meanwhile never undoes it.

There is no signed export or import of the directory in v1.1.

## Merging the directories of several servers

Written now, for a future main server; nothing merges yet.

- IDs are global, so two servers' persons never collide. Two entries with the same ID are the same person; the one
  with the higher `version` wins, and `origin` says where the person began.
- Nothing is ever merged by name or by any other free text.
- Plans come with their own global IDs, and are merged by them.
