# Plan, apply, and confirm or roll back a change of settings

A change of the server's settings can leave OpenVPN running and still cut the owner off: a provider's firewall that
blocks the new port, a network the owner's own clients cannot route. The menu rolls a change back only when OpenVPN does
not come back. G16 (#123) adds the other half: a change made through `darban settings` stays only when a person says it
works, within 120 seconds; without that word it is rolled back, whatever happens meanwhile to the program that asked, the VPN, the
SSH session or the server itself. The code is `lib/darban/change.sh`; the verbs `settings.plan`, `settings.apply`,
`settings.confirm` and `settings.pending` of api/v1 run the same commands.

## The commands

| Command | Does | Result records | Fails with |
|---|---|---|---|
| `darban settings plan KEY=VALUE... [--json]` | reads the files, prepares the new ones, keeps the plan | `plan`, then one `change` per line of the difference | `invalid`, `conflict` (a change is waiting), `unavailable` |
| `darban settings apply PLAN [--json]` | puts the plan in place and arms the rollback | `applied` (the plan, the deadline) | `not_found`, `plan_stale`, `conflict`, `unavailable`; partial |
| `darban settings confirm PLAN [--json]` | keeps the change | `confirmed` | `not_found`, `confirm_expired`, `conflict` (the change is not complete); partial |
| `darban settings pending [--json]` | the change that waits, and the seconds left | `waiting`, then its `change` lines; nothing when none waits | |
| `darban settings certs [--json]` | which certificate the link page has, and which sources `link_cert` can take now | `link_cert`, then one `cert_source` per source | |
| `darban settings rollback [PLAN] [--boot] [--json]` | puts the old settings back now | `rolled_back` | partial |

`rollback` is what the timer and the boot unit run; root may run it too, to give up a change before its time.

The keys of G16 are those whose change is only a change of `server.conf` and of the NAT file:
`port` (a server that listens on one protocol), `routing` (`full` or `split`), `client_dns`, `vpn_network`,
`data_ciphers`, `keepalive` and `verb`. Each is checked as its menu screen checks it, and prepared by the same code
(`conf_set_directive`, `conf_listeners_file`, the NAT lines of `act_set_vpn_network`).

G17 adds `udp_port` and `tcp_port` (one listener each), `protocol` (`udp`, `tcp` or `both`; a listener that is added
gets a free port, and the protocol is refused while the TCP port is shared, unless `port_share=no` is in the same plan), `link_port` and `tcp_mss` (written to the
plan's copy of the settings file, `config`, by `config_write`, as the menu writes it; `tcp_mss` also regenerates the
NAT file), `server_address` (the address file `/etc/darban/domain`, `domain`; the profiles are resent), and
`restart=yes`, a plan that only restarts OpenVPN.

`port_share` (`yes` or `no`) is the first key that moves a service and not only files: the OpenVPN TCP port also serves
the link page, as in the menu (Settings > 2 > 5). `yes` needs a TCP listener, a server address and a certificate the link
page can use, the one it has or the one `link_cert` in the same plan chooses; a plan never gets one from the network,
since that can take minutes. `no` gives links a port of
their own again, and when none was ever chosen the plan chooses it and shows it as a `config` line. What it does to the
services is below.

`link_cert` is where the certificate of the link page comes from (Settings > 5):

| Value | Comes from | Can be chosen when |
|---|---|---|
| `letsencrypt` | what this tool got: certbot's `darban-ovpn-links`, else acme.sh's | it is here, for the server address, and lasts as long as a link may |
| `tool` | a certificate another tool got on this server (`CERT_SEARCH_DIRS`) | one is for the server address, trusted, and valid for more than a day |
| `own` | the owner's own files, given once over SSH, in the menu | they are still there, belong together, and are for the server address, trusted and valid for more than a day |
| `self` | a self-signed pair the apply makes | there is a server address |

A plan asks nothing of the network, so `letsencrypt` without a good certificate here is `unavailable`, and says to get it
first: from the menu, or with the job `cert.get`, which gets it and changes nothing the links use (`docs/design/jobs.md`). The checks are the menu's (`link_cert_choice`, `cert_state`). `darban settings certs` runs the same checks for all
four and gives a word for each that cannot be chosen: `not_set`, `missing`, `unreadable`, `ended`, `key_mismatch`,
`wrong_address`, `not_trusted`, `none_here` or `no_address`; `settings.get` hands these on. Choosing the source in use
again is a change when it was renewed there, and nothing to change otherwise.

**The interface takes no path and shows none**, to nobody: a person must not be able to make root open a
file of its choice. The two paths of `own` are in `/etc/darban/link-cert/own`, a line each, mode 0600. Only the menu
writes it, after the links took the files. It stays when the links move to another certificate, so `own` can bring the
files back, as they are then. A server whose owner gave files before this version gets it once, when the pair that came
from them stops being the one in use (`link_own_fill`). It is in no backup, and a restore does not touch it; it goes with
the rest of `/etc/darban`. Details in the menu shows the paths.

The keys of one plan are prepared in the order given, except that `port_share=no` goes first, since it makes others
possible (`link_port`, `protocol`), `port_share=yes` after the others, since it needs their listeners, and `link_cert`
last, since the certificate has to be for the server address of the plan. `server_address` alone is not refused when the
certificate is not for the new address: the plan says so (`cert_mismatch`).

A plan lists every line that changes: where (`server.conf`, `nat`, `config`, `domain` or `links`), the field, the old value and the new one. This tool
never edits the host's firewall (`host_firewall_check`), so no plan has a `firewall` line; the menu warns about a port the
firewall may block, as before.

The effects of a plan are:

- `sessions_cut`: the clients connected now, all of whom the restart disconnects (`-`, null, when OpenVPN's management
  interface cannot say). OpenVPN restarts only when `server.conf` changes, or for `restart=yes`; for the others
  (`link_port`, `server_address`, `tcp_mss`, `link_cert`) it is 0.
- `resend_profiles`: true for what the profiles carry, such as the ports, the protocol, `data_ciphers` and
  `server_address`.
- `links_open`: the links open now.
- `links_move`: the change gives links another address (`port_share`, `link_port`, `server_address`, and the TCP port
  while it is shared), so those open now may stop opening. The `waiting` record has it too: a link made while such a
  change waits has the address of the change, and stops opening if the change is rolled back. It is made all the same,
  since the owner needs one to try the new port, and the tool warns of it (`act_link_make`).
- `cert_mismatch`: the server address changes, `link_cert` is not in the plan, and the certificate of the link page is not
  for the new address, so browsers warn until it follows.

A change of `link_cert` alone cuts nobody off, asks for no new profile and moves no link, and the link service takes the
new certificate by a reload, so a download in progress goes on. A link service of an older version that cannot reload
makes the plan `unavailable`.

## The files

All in `/var/lib/darban/settings` (`CHANGE_DIR`), mode 0700, written by root only.

- `plans/<ID>/`: a plan, the ID 32 hexadecimal digits. `plan` holds its ID, when it was made, when it expires (10 minutes
  later) and its effects; `reads` holds the SHA-256 of every file the plan read (`server.conf`, the NAT file, the settings
  file `/etc/darban/config`, the address file `/etc/darban/domain`, and for `link_cert` the certificate in use), or
  `absent`; `cert` holds the source `link_cert` chose, by its name; `changes` holds the lines of the
  difference; `files/` holds the new `server.conf`, NAT file (`nat`), settings file (`config`) and address file
  (`domain`), only those that change. An expired plan is removed by the next plan and is `not_found`.
- `pending/`: the change that waits for its confirmation. `record` holds the plan's ID, when it was applied, its deadline
  (applied + 120 seconds), who applied it and whether links move; `changes` its lines; `old/` the files as they were before, `new/` the files
  that were put. It is made as `pending.new/`, every file synced, and renamed to `pending/` in one rename, before the first
  effect of the apply. While it is there, nothing else changes `server.conf`, the NAT file, the settings file or the
  address file (below).
- `pending/services/`: only for a change of `port_share`, and made with the rest of `pending.new/`. `state` holds the
  local port of the link page before and after (`-` for none), and whether `darban-links.service` was enabled and was
  running; beside it are copies of its drop-in (`dropin`), the tmpfiles rule (`rule`) and `links.env` (`env`), each only
  when it was there. A record without this folder, one written by an older version among them, moves no service, and is
  rolled back by its files alone.
- `pending/pair`: only for a change of `link_cert`. `old` and `new` are the IDs of two folders in
  `/etc/darban/link-cert/pairs`, where every certificate of the link page is with its key, and `active` says whether the
  link service ran. It never holds a path or a key. `old` is `-` when there was no certificate. Both folders stay as long
  as the change waits, whoever cleans up meanwhile (`link_pair_waits`). A record without this file changes no certificate.
- `pending/complete`: the mark that every step of the apply worked, down to OpenVPN listening again. It is written last,
  after the files are synced, whole and renamed, and removed as the first step of a rollback. Only a change that has it
  can be confirmed. A record without it, one written by a version before the mark among them, is a change that is not
  complete.
- `outcomes`: the final result of the last 20 changes, one line each: the plan's ID, `confirmed` or `rolled_back`, and
  the time, with `incomplete` after it when a confirm rolled the change back for lack of the mark. It is written in full
  to a temporary file, synced and renamed.

## The states

```
plan ──apply──► pending ──every step worked──► pending, complete ──confirm (before the deadline)──► confirmed
                   │                              │
                   ├──timer (at the deadline), boot unit, rollback, late confirm──┴──► rolled back
                   │
                   ├──confirm of a change that is not complete──► rolled back
                   │
                   └──a rollback that does not finish──► pending, not complete, reported partial; tried again
```

1. **Apply**, under the CA lock. The plan must exist and not be expired, else `not_found`. No change may be pending
   (`conflict`). Each file the plan read is read again and hashed: one hash that differs is `plan_stale`, and nothing
   changes. The pending record is written and renamed into place; then the transient timer
   `darban-settings-rollback-<ID>.timer` is armed with `systemd-run --on-active=120 --on-unit-inactive=30`; only then are
   the files put in place, the NAT file loaded, OpenVPN restarted when it has to be and its listeners waited for, and the
   link service moved when the change is one of `port_share`. For `link_cert` the new pair is copied, or made, and checked
   in a folder of its own before the record, so a source that does not work changes nothing; after the record one rename
   puts it in use, and the link service, when it runs, reloads and has to answer with its fingerprint. When the timer cannot be
   armed, the pending record is removed, nothing was changed, and the apply fails `unavailable`. With DNS on this server
   and a new VPN network, Unbound moves too. Last, `pending/complete` is written, and only then does the apply say the
   change is applied. When any of these steps does not work (OpenVPN does not come back on the new files, Unbound cannot
   move, the link page does not answer, the mark cannot be written), the apply rolls the change back at once, under the lock it holds, and fails:
   "nothing was changed", or partial when the rollback did not finish.
2. **Confirm**, under the CA lock. When the pending change is the plan named and its deadline has not passed, what the
   next boot reads is made to follow the change (only for one with `pending/services`, below), and then `confirmed` is written to `outcomes`, the pending record is removed and the timer stopped. When the deadline has passed, the
   confirm rolls the change back itself, under the same lock, and answers `confirm_expired`. When the change has no
   `pending/complete`, the apply died half way (it held this lock until its end, so it cannot be still running), or a
   rollback did: the confirm rolls the change back at once and answers `conflict`, not `confirm_expired`, since the
   person was in time. A second confirm answers the same, from the `incomplete` of the outcome. When the plan was already
   rolled back for another reason (`outcomes`), it answers `confirm_expired`; when it was already confirmed, it answers ok
   again. `darban settings pending`, which takes no lock, says in its text when the waiting change is not complete.
3. **Rollback**, under the CA lock, the same with and without the mark, which it removes first. Each file of `old/` is put back by a rename, the NAT file loaded, OpenVPN restarted when
   it has to be and its listeners waited for, Unbound moved back when the VPN network changed, and the link service put
   back where it was when `port_share` changed. For `link_cert` one rename puts the old pair in use again, and the link
   service has to answer with its fingerprint when it runs. Each step makes something so, whatever it was, so a rollback that stopped
   anywhere runs again from its first step. Only when every step worked is
   `rolled_back` written to `outcomes`, the record removed, the timer stopped, and the rollback recorded in the system
   journal (`journalctl -t darban`, which `audit.list` reads). A step that fails keeps the pending record, says which step
   failed, and ends as partial (`ACT_PARTIAL`, with a `partial` record): it never says the old settings are back. The
   timer runs the rollback again 30 seconds later, until it finishes.

**Exactly one final result.** Confirm and rollback take the same lock, the CA lock, and each decides from the pending
record and `outcomes` as they are once the lock is held: the first to hold it writes the outcome, and the other finds it.
The outcome is written before the pending record is removed, so a crash between the two leaves a record whose outcome is
known: the next rollback or boot finds `confirmed` and only removes the record, never rolling a confirmed change back.
For `link_cert=letsencrypt` it also sets certbot's hook, as the confirm does between the two.

**Confirmation is a person's act.** Only `darban settings confirm`, which a person runs, or a program sends for a person
who pressed the button (G8b), writes `confirmed`. Nothing in this tool confirms by itself: not OpenVPN coming back, not a
check of health, not the boot. A test reads `lib/darban/change.sh` and finds the confirm called by no other function.

## What runs now, and what the next boot reads

**An apply changes what runs now. What the next boot reads changes only at confirm.**

| | The apply changes it | It stays as it was until the confirm |
|---|---|---|
| `port_share=yes` | the line of `server.conf`, the folder `/run/darban-port-share`, `links.env`, the link service on its local port | `darban-links.service` not enabled, no drop-in, no tmpfiles rule |
| `port_share=no` | the line of `server.conf`, `links.env`, the link service on the link port, or stopped when no link is open | `darban-links.service` enabled, its drop-in, its tmpfiles rule, and the folder |

The reason is the boot. systemd decides what a boot starts, and tmpfiles makes its folders, before the boot unit runs: the
unit is itself one job of that decision. A service the apply had disabled would not be part of the boot that rolls the
change back, and the unit could bring it back only by starting it itself, from inside the boot. With the rule, a boot that
meets a waiting change reads the old state, the unit puts the old files back, and the right services start with them. The
files of a plan, such as `server.conf`, need no such care: they are read when the service starts, after the unit. The
certificate of the link page is such a file: the apply switches the pair that is in use now, with no second state kept for
a boot, and at a boot the unit switches it back before `darban-links.service` starts and reads it. So with the port shared,
when that service starts at each boot, it starts with the old certificate; without it, the next link starts it.

A confirm makes the persistent state follow the change first, and writes the outcome after it. If the process dies
between the two, the change is not confirmed: the rollback, from the timer or at boot, finds the persistent state other
than the record has it, and puts that back as well. When the state cannot be changed, the confirm puts back what it had
changed and fails, and the change still waits; when it cannot be put back either, the confirm is partial. A change
without `pending/services`, such as one of `verb`, has none of these steps.

The link service has to answer for the apply and for the rollback to count as done, as OpenVPN has to listen. One that
did not run before the change does not hold its rollback up.

## The boot unit

The transient timer does not outlive a reboot. `darban-settings-boot.service` (oneshot, `WantedBy=multi-user.target`,
`ConditionPathExists=/var/lib/darban/settings/pending`) runs `darban settings rollback --boot` at each boot when a change
is pending, before OpenVPN starts: whatever its deadline, a change that was not confirmed before the reboot is rolled back.
When the rollback does not finish, the unit arms the same transient timer, which tries again every 30 seconds.

At boot the rollback only puts the old files back (and loads the NAT file, which replaces its own table whole, so a second
load by `darban-nat.service` is harmless). It restarts nothing and waits for no listener: the unit is ordered before
`openvpn-server@server.service`, `darban-nat.service`, `unbound.service` and `darban-links.service`, whose start jobs wait for it, so a blocking
`systemctl restart` there would wait for a job that waits for it, until the unit's timeout killed it with the record still
there. Those services start after it with the old files; Unbound's file is written, checked and renamed without starting
Unbound. A service that is somehow running already is only queued to restart (`--no-block`), and so is the timer that
tries again. Only after a confirm that died does the unit find the persistent state of the link service changed: it puts
it back, and queues the service to start, or to stop, since this boot had read the other state.

For `link_cert` the unit only switches the pair back, by one rename. A renewal that was put off (below) is not taken at
boot either: the five-minute check takes it.

## What else is refused while a change waits

A rollback puts back whole files: `server.conf`, the NAT file, the settings file and the address file. So while
`pending/` exists, every other writer of any of them refuses with `conflict` (`change_held`, `ACT_CONFLICT`) and says a
change waits for its confirmation, before it loads a rule, restarts a service or writes a file. Each asks under the CA
lock, since a change can begin to wait while it waits for that lock; one that downloads or installs something first asks
before that too.

| Writer | Writes | While a change waits |
|---|---|---|
| `darban settings set`, `settings.set` | the settings file | refused once, before the first key: nothing changes, never partial |
| Download access, client days, link hours, users ending soon, users near their volume, link port, update notice | the settings file | refused |
| Countries, their sites, own addresses (`blocked_commit`) | NAT, the settings file | refused |
| DNS on this server, its upstream and its switches | `server.conf`, NAT, the settings file | refused |
| Name lists and own names (`names_commit`) | the settings file | refused |
| TCP MSS (`mss_apply`) | NAT, the settings file | refused |
| Server address (`act_set_domain`) | the address file | refused |
| The settings of the menu that restart OpenVPN (`new_conf_file`, `conf_apply`), port sharing | `server.conf` | refused |
| A restore of the CA (`act_restore_apply`) | all of them | refused |
| The certificate of the link page, from the menu (`act_link_cert_set`) | the pair in use | refused, before anything is asked of the network |
| Getting this tool's Let's Encrypt certificate, the job `cert.get` (`act_cert_get`) | nothing of a change: certbot's or acme.sh's own folder | not held up, and holds up nothing; a renewal it brings is put off by the hook (below) |
| A new link (`ensure_link_cert`) | the pair in use, when it is renewed or cannot be used | the link is made with the pair in use, also when the certificate is not for the address that waits; only one that is missing or ended refuses it |
| A renewal: certbot's hook, acme.sh's reload command (`darban reload-links`) | the pair in use | put off, exit 0 (below) |
| Update the lists, as a job or from the menu | NAT, the settings file | refused |
| The daily update of the lists (`geo_daily`) | NAT, the settings file | skipped with a line saying so, exit 0; the next daily run updates them |
| The first link ever (`choose_link_port`) | the link port, in the settings file | refused; a link whose port is saved writes nothing and works |
| The five-minute sweep, the link service, connection events | none of them | run as always |

**A renewal is put off, never lost.** certbot runs its hook once, and reports a hook that fails. So while any change waits,
of `link_cert` or of another key, `darban reload-links` changes nothing, writes the mark
`/etc/darban/link-cert/refresh-due`, synced, and exits 0; so it does when another operation holds the CA lock. The end of
the change, kept or rolled back, takes the renewal (`link_refresh_finish`), after the outcome is written and the record is
gone. The mark is removed only when the certificate was taken and the link service, if it runs, answers with it; as long
as it is there, the five-minute check (`darban sweep`) tries again; its units, with a read-only `/etc`, may write
`/etc/darban` for this (`ReadWritePaths`). A renewal that comes while that runs writes the mark
anew, and that one stays.

`save_config` refuses too, for a writer that did not ask. The apply and the rollback do not pass through it: they copy
whole files.

Restore previous version refuses as well (`change_held_version`), before it asks and again under the CA lock: an older
version may have no `darban settings`, and then neither the timer nor the boot unit could roll the change back. So does
the uninstall of the tool, for the same reason, in the menu and in `setup/uninstall.sh` itself; the removal of everything
does not wait, since the server it would roll back goes too: it stops the timer of the change, and deletes the change
with the rest of `/var/lib/darban`. The menu
itself shows the plan of a change before it asks, and applies it as before: the person who answers is at the terminal.

## The locks

G16 adds no lock. Plan, apply, confirm and rollback take the CA lock (`ca_lock`, number 4 in `docs/design/jobs.md`),
and nothing else; the pending record is the mark of an unfinished change, as the journal is of a restore. A restore that
is unfinished keeps the CA lock refused (`darban_lock`), so no change is applied and no rollback runs until it is finished;
the timer tries again. The CA lock is never held while a person is asked.

## Errors

| Case | Reason | Code |
|---|---|---|
| A key or a value that is not valid, or a plan with nothing to change | `invalid` | DRB-CORE-103 |
| The port of a plan is held by another program, when it is made or, for `port_share`, when it is applied | `port_in_use` | DRB-NET-201 |
| The plan is not there, or expired | `not_found` | DRB-NET-204 |
| A file the plan read has changed | `plan_stale` | DRB-NET-202 |
| A change is already waiting (another plan, another writer), or the value clashes with a route or a setting | `conflict` | DRB-CORE-202 |
| Confirm of a change that is not complete | `conflict` | DRB-CORE-202 |
| Confirm after the deadline, or after the rollback | `confirm_expired` | DRB-NET-203 |
| OpenVPN not active, the files not in a form the plan knows, no certificate for `port_share=yes`, a source of `link_cert` that has none to use, or the timer cannot be armed | `unavailable` | DRB-CORE-203 |
| A rollback that did not finish, or a confirm that left what the next boot reads in neither state | partial, exit 3 | |

`darban settings` exits 0 when done, 1 when it failed and nothing was changed, 2 for a mistake in the command, and 3 when
a rollback, or a confirm, did not finish. With `--json` the reason is in the result document (`internal/clijson`).
