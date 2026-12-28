# Actions and screens

The manager in Bash (`bin/darban` and `lib/darban`) keeps what it does apart from what it asks:

- An **action**, an `act_` function, never asks anything and never reads the terminal. It takes its answers as
  arguments, writes its results as records on file descriptor 3, and returns a status from the table below. It may
  print messages for the person, as `info`, `ok`, `warn` and `fail` do.
- A **screen**, an `scr_` function, asks, then calls actions. It turns their status into what the menu did before.
- An action reaches OpenVPN only through the `engine_*` functions of `lib/darban/engine.sh`.

`scripts/check-modules.py` checks the first rule over the whole call graph of the manager: no `act_` function reaches
a prompt of `lib/ui.sh` (`ask`, `prompt_valid`, `confirm_line`, `confirm_choice`, `choose_one`, `pause`), a `read`
whose input is neither redirected nor piped, `select`, or `/dev/tty`, however many calls deep. A function called by a
name held in a variable is not followed, so an action does not call one that way. `--self-test` plants such calls,
two deep among them, and fails unless each is caught. CI runs both in its Lint job.

## Records

A record is one line: its kind, then its fields, separated by a tab, as `darban-core` writes its own
(`internal/records`). A field is never empty and never holds a tab, a line break or NUL; `record` in
`lib/darban/core.sh` writes `-` for an empty field and refuses the others. No field of these actions needs a line
break, so the records stay one a line. Text that does hold line breaks, as the lines of the client table, is written
escaped for `printf %b`: a backslash as `\\` and a line break as `\n`.

`darban-core json` reads records on standard input and writes them as one JSON array, an object a record: `kind`, then
the fields by their names. `internal/records/json.go` holds the kinds and their field names. A field marked there as
one where `-` means none becomes `null`. A record of a kind it does not know, with another number of fields, with an
empty field or with text that is not UTF-8 fails the whole call, and nothing is written. A kind only ever gains fields
at its end.

## Status

| Status | Name | Meaning |
|---|---|---|
| 0 | | Done. |
| 1 | | Not done; the action said why. |
| 40 | `ACT_INVALID` | An argument is not valid. Nothing changed. |
| 41 | `ACT_CONFLICT` | What the action acts on changed since it was read, as another session can. Nothing changed. |
| 42 | `ACT_NOT_FOUND` | What it acts on is not there any more. |
| 43 | `ACT_PARTIAL` | The main step is done; a later one is not, and the action said what is left. |
| 44 | `ACT_UNAVAILABLE` | This server cannot do it, or a user's file it needs cannot be read. |
| 47 | `ACT_LIMIT` | The service that asked has as many active users as it may (`max_users`). Nothing changed. |
| 48 | `ACT_REFERENCE` | The reference was used before, for another request. Nothing changed. |

A number never changes and is never reused. 45 and 46 are retired: they stood for a sale the core refused, in builds
between two releases, and the core sells nothing (#227). They get no new meaning. `run_action` reports 40 to 48 as 1, as the menu and the commands did
before there were actions.

## Going back to the previous version

`act_restore_previous` (Setup, Restore previous version) judges by the format of the data, not by the version number.
Every install writes `/var/lib/darban/data-format` (`DARBAN_DATA_FORMAT` in `lib/common.sh`; it never goes down), and
each version declares the highest format it reads in the same constant in its own files. A stored copy whose
`lib/common.sh` has no such line, as every v1.0.x, reads format 1 only. When the stored copy reads less than the
marker, the action returns `ACT_UNAVAILABLE` before anything is touched, and the screen says so before it asks. When
the files are back but the link service that ran did not start again, it returns `ACT_PARTIAL` with a `partial links`
record, and keeps the stored copy. The copies are ordered by the number `setup/install.sh` writes in each, never by
their names, which come from the clock. A release says its format in the asset `DATA-FORMAT`, which the update screen
reads before it asks. `ca_lock` refuses to take the lock when the installed manager has another generation than the
process that asks, so a menu left open across an update changes nothing.

The installer has the same rule, for a version named by hand: `setup/get.sh` judges the release it unpacked before the
server setup, and `setup/install.sh` judges itself before it writes and again under the lock. The data outlives the tool,
so both judge it also when the tool is not installed. A damaged marker says nothing, and the version being installed must
not answer for it: the version installed now does, by the format in its `lib/common.sh`, so an install of the same
version, a repair and an update go on, and the install writes the marker again. When no installed version names a format
either, the install is refused, and the message says how to go on: remove the marker, when the server never had a newer
version. A refusal that was not needed costs one command, and an install that should have been refused costs the data. The installers of
v1.0.x are published and do not know the rule, which `docs/en/advanced.md` says.

## Calling an action

- An action whose failure ends the screen is called as any command: errexit stops the screen, with the action's own
  status, which `run_action` reports as 1.
- `capture_records <variable> <act_ function> [argument]...` runs an action in the same shell and puts its records in
  the variable. It returns the action's status, so the screen can tell 43 from 1.
- An action that only reads, as `act_client_table` and `act_sessions`, can be called in a command substitution with
  its records on standard output and its messages on the terminal: `{ data=$(act_x 3>&1 1>&4); } 4>&1`.

## Commands without the menu

`darban user`, `batch`, `profile`, `expiring`, `backup`, `crl`, `update list` and `programs` (`lib/darban/cli.sh`, G7) are a
second kind of caller of the same actions: they read the command line, find the user or the profile, call the action,
and say what its records say. Nothing in them asks, and none writes JSON. The rules, which N30-13 of the external review made explicit:

- **Success is exit status 0, and nothing else is.** A command ends with 0 done, 1 failed, 2 usage (decided before
  anything is read or changed), or 3 done in part. The status of an action decides: 0 is 0, `ACT_PARTIAL` is 3, every
  other failure is 1, with the reason (`invalid`, `conflict`, `not_found`, `unavailable`, `user_limit_reached`,
  `reference_used`, `error`) in the JSON. A
  half-done result also writes a record of kind `partial` (`what`, `id`, `detail`), which the text and the JSON both
  show; an action that returns `ACT_PARTIAL` writes one, and `cli_report` adds a general one when it did not.
- **An action checks all its preconditions again under the lock.** The menu may check them first, to say so before it
  asks; the action checks them again whatever the caller did. The command line gives only what is to be done: a
  revocation reads the serials of the certificate itself (`revoke_preconditions`, the same function the menu calls
  before its question), a name's use is read under the lock (`act_client_create ... auto`), and `add-days` adds to the
  days the store holds when its lock is taken.
- **No question is left in an action.** What `act_profile_add` needs from the user, the name of the profile, and the
  name of the client, it reads under the lock itself.
- **A name is found only by the lookup the menu uses**, and only when exactly one user, or one profile of the given
  user, has it, in any letter case. An ID is exact. Two of the same name is `ACT_CONFLICT`, with their IDs.
- **JSON is made by `darban-core`** from typed structs (`internal/clijson`): `list --json`, `expiring --json` and
  `status --json` have a `version` and a `kind` each, and so has the result of a command, from its records
  (`darban-core cli result`). The records of the commands are `user <ID> created|renamed`, `member <user> <profile>
  added|renamed|removed`, `limit <user> <what> <value>`, `renewal <user> fresh|add <days> <bytes>` and `partial`, besides those above. `darban programs access`
  writes `access <off|local|remote>`, the state after it; a change that stopped half way writes `partial access <state>
  <what is left>`, and a unit, a group or an account `darban-api` that this tool did not make is `ACT_CONFLICT`
  ([program-access.md](program-access.md)).

## Jobs

`darban job start KIND` runs an `act_` function as a long-running job in its own transient unit, `darban-job-<ID>`
(`lib/darban/jobs.sh`, `internal/jobs`, G15). The action does not know it is one: it writes its records and messages as
always, and `job_step <n> <of>` tells the job where it is. `docs/design/jobs.md` has the contract of a job and the order
of the locks.

## What is split

Every screen but the setup of a server, uninstalling this tool, and Remove everything:

- The clients and their links: the list (`scr_list`, `act_client_table`), creating (`act_client_create`), revoking
  (`act_client_revoke`, `act_session_end`), deleting a user (`act_user_delete`), sharing (`act_profile_write`), links and files (`act_files_sweep`,
  `act_shares_list`, `act_link_cancel`, `act_file_delete`) and who is connected (`act_sessions`).
- Settings: the server address (`act_set_domain`), the OpenVPN protocol and ports (`act_set_listeners`,
  `act_port_share_on`, `act_port_share_off`), how long shares last (`act_set_link_hours`), the link port
  (`act_set_link_port`), the link certificate (`act_link_cert_set`) and from when a user needs attention
  (`act_set_user_ending_days`, `act_set_user_volume_percent`), and what a renewal does with what is left (`act_set_renew_remaining`).
- Advanced: routing (`act_set_routing`), DNS for clients (`act_set_client_dns`), the VPN network
  (`act_set_vpn_network`), ciphers, keepalive and log detail (`act_set_ciphers`, `act_set_keepalive`,
  `act_set_verb`), client lifetime (`act_set_client_days`), download access (`act_set_download_access`) and TCP MSS
  (`act_set_tcp_mss`).
- Blocked destinations: countries (`act_set_countries`), their sites (`act_set_country_mode`), the owner's own
  addresses (`act_block_address`, `act_unblock_address`) and the lists (`act_update_lists`).
- DNS on this server: on and off (`act_dns_server_on`, `act_dns_server_off`), the upstream (`act_set_dns_upstream`),
  its switches (`act_dns_toggle`), the name lists (`act_set_name_lists`, `act_update_name_lists`) and the owner's own
  names (`act_own_name`).
- Maintenance: Diagnostics (`act_health`), the repair of the blocklist (`act_repair_crl`), restarting OpenVPN
  (`act_restart_openvpn`), a backup (`act_install_age`, `act_backup_now`) and its key (`act_backup_set_key`). A backup locked with a passphrase is
  made by its screen: age asks for the passphrase on the terminal.
- Restore (`act_restore_preview`, for the machine interface, `act_restore_apply`, `act_restore_resume`, `act_restore_rollback`, `act_restore_acknowledge`) and update
  (`act_update_versions` and `act_update_rollback`, for the machine interface, `act_update_install`, `act_restore_previous`,
  `act_toggle_update_notice`).

Each screen keeps its place in the module of what it changes, beside its actions; the menus are in
`lib/darban/screens`. An action takes what its screen asked, so it checks it again and says the same words when a
value is not valid; from the menu that never happens, since the screen checked it first.

`darban-core index --view table` lays out the client table of `darban list` and of `c` in menu 2 in one call, with the check
of the CA key that `darban list` needs: whether `private/ca.key` is the key of `ca.crt`. It answers only when it can
tell for sure; for an encrypted key, or one of a kind it does not read, openssl tells, with the words it always had.
The rows come with their sort fields, and Bash sorts them in its locale, as before. `tests/run-tests.sh` compares the
whole output with a written sample (`tests/fixtures/list-clients.txt`), in a UTF-8 locale and in the C locale.
