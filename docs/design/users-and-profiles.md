# Users and profiles

A user is whom the server serves. A profile is the certificate of one of the user's devices: one certificate
for each device, and the number of profiles is the user's device limit. There is no `duplicate-cn`, so a second
connection with the same profile ends the first. The code is `internal/users`; root reaches it over SSH with
`darban-core users`, as the menu does.

## The store

- One folder per server, `/var/lib/darban/users`, mode 0700, root's only. Only `internal/users` reads or writes it.
- One file for each user, `<ID>.json`, with every profile of the user in it. The plans are in `plans.json`.
- `profiles.index` says which user holds each profile, a line `PROFILE<tab>USER` each, so a profile's user, and
  whether a new profile is free, are known without reading every user. The users' files are what counts. A write
  that gives a user a profile puts it in the index first, and in the user's file after it, so the index never lacks
  a profile a user holds; a line whose user does not list the profile is no claim. The index is made again from the
  users when it is not there.
- Every file is read strictly: a typed struct, unknown keys, keys twice and keys that differ only in letter case
  refused, and every value checked before anything uses it.
- Every file is written on the ledger layer of `internal/ledger`: a temporary file beside it, synced, renamed over
  it, and the folder synced. Writers take an exclusive lock on `/var/lib/darban/users.lock`, and the check of the
  identity directory runs under it, before the verb reads anything.
- A file that is there but cannot be read stops what wanted it, and is left as it was. It is never replaced by an
  empty or a new one. A list leaves out a user whose file cannot be read, and names its ID to the owner and
  operators.
- `format` is the version of the files (3). A backup records it in its manifest, under `stores.users`.
- Formats 1 and 2 were only ever written by builds between two releases, so nothing converts them (#228, #134). A store of one is refused as
  a whole, with its format in the message, and left byte for byte as it is: no user is added next to the old ones. A backup
  of it is refused before anything changes. A server of v1.0.x has no store: its first start makes one of format 3.

## A user

| Field | Meaning |
| --- | --- |
| `id` | 128 random bits, as 32 hexadecimal digits. Global: no two servers make the same one. |
| `name` | 1 to 64 characters of any script, renamable. Never used to find or merge a user. |
| `program` | The ID of the service the user belongs to, or none for the server's own ([program-access.md](program-access.md)). |
| `status` | `active`, or `suspended` (G10). |
| `version` | Grows by one at each change of the user. |
| `created` | Seconds since the epoch. |
| `plan` | The base plan the user was made or last renewed from, if any. |
| `volume` | Bytes the user may move, download and upload together; 0 is no limit. |
| `reset` | `never`, or `30d`: every 30 days from the user's start. |
| `duration` | Days from the start; 0 is no limit. |
| `start` | `first`: the first accepted connection, recorded once in `started` (G21), while the user has a duration. `at`: `started` holds it already. |
| `renewal` | The last renewal: a random ID, when it was, which way was used for what was left, and the days and bytes carried over ([below](#renewing-a-user-g10)). |
| `references` | The last 1,000 requests that named a `reference`, so each acts once. No verb shows them. |

A user's file is at most 768 KiB: 500 profiles and 1,000 references, each with the longest of everything, fit in it. A backup
takes 64 MiB in all, so about 110 users as full as that, or far more ordinary ones.

A user has no engine: each profile has its own, so one user could later hold profiles of two.

The owner and operators set the volume, the duration, the start and the reset, always; nobody else does. The duration and
the start are enforced ([below](#the-time-of-a-user-g21)), and so are the volume and its reset
([below](#the-volume-of-a-user-g21)). `users.renew` gives both anew ([below](#renewing-a-user-g10)).

## A profile

| Field | Meaning |
| --- | --- |
| `id` | The common name of its certificate (G5). There is no other ID. |
| `name` | 1 to 64 characters of any script, renamable; `P1`, `P2`... by default. |
| `engine` | `openvpn`. The store refuses any other: [what a second engine must provide](core-boundary.md#what-a-second-engine-must-provide). |
| `status` | `active`, `revoked` or `removed`. |
| `created`, `revoked` | Seconds since the epoch; `revoked` is when it was revoked or removed. |
| `openvpn` | What only OpenVPN has: `ca_id`, the CA that issued the certificate, as the client's record says. Absent for a client made before v2.0, which has none. |

A part such as `openvpn` goes only with its own engine: a file where the two do not match is refused when it is read.

- `profiles.add` gives a user one more profile: a new certificate, which the engine issues first.
- `profiles.revoke` follows the revocation of the certificate. The profile stays listed, as revoked.
- `profiles.remove` is a revocation, then the profile is hidden from every list. The user's file keeps it, so no
  other user can ever take its certificate.

### Suspending a user (G10)

`users.suspend` sets the user's `status` to `suspended`; `users.resume` sets it back to `active`. Nothing is revoked:
every certificate stays valid, and a revoked or removed profile stays so after a resume. A suspended user still counts
as an active one (below). Suspending ends the user's open sessions and removes the open
links of their profiles at that moment; a resume brings no link back (B5-06).

A new connection is refused by `bin/darban-ovpn-event`, which OpenVPN runs at each connection. It reads
`darban-denied`, beside `server.conf`: a first line `# darban-denied 1`, then the active profiles of the users
who are suspended, whose time is up or whose volume is used up, one for each line, and the removed profiles the CA does not have ([below](#the-users-follow-the-ca)). Root writes the file whole, from the users (`darban-core users denied`): at a suspend and a
resume, at a change of a user's days or volume, in a restore before OpenVPN starts, and by the five-minute check,
which makes a lost or stale file again and writes nothing when the list is the same. A suspended user gets no new profile (`profiles.add` and an add-on that gives profiles are refused, under the CA lock
that a suspension takes too), so the list needs no write for one. A file that is missing or does not
start with that line refuses nothing, so the script never holds up a connection for any other reason. It works only
while the connection events are on in `server.conf`; a suspension on a server where they are off is `partial`.

The open session of a suspended user ends at the suspension. When OpenVPN did not answer then, the five-minute check ends
it: the check ends the session of every profile on the list, whatever the reason. It reads the users again under the CA lock
first, so the session of a user who was resumed meanwhile stays. A session that cannot be ended is tried again at
each check, and only one that ended is in the audit log.

A user whose file cannot be read may be suspended, and nobody can tell which profiles are theirs. So while there is
such a file, every name on the list that no user who can be read holds stays on it, and the rest of the list is
written from the other users as always. `darban status` names the file. A list that cannot be read is then left as it is.

### The time of a user (G21)

A user's days count from `started`, and end `duration` days of 86,400 seconds later: the first second after them is the
first in which the user may not connect (`User.Ends`, `internal/users/limits.go`). A user is then in one of three states,
which the menu and `User.time` of the interface show: `waiting`, `running`, with the end, or `ended`.

**The first connection.** With the start `first`, the days wait until OpenVPN accepts a connection of any of the user's
profiles. `darban-core users connected` records that moment in `started`, under the store's lock, once.

- It is recorded only for a user who has a duration. Without one nothing counts from it. So days given to a user who had no
  limit wait for the next connection, also when the user connected before; otherwise 30 days given today to a user of last
  year would have ended already. The command and the menu say what the days wait for, or when they end, as soon as they are
  set.
- The moment is the wall clock of the event when it agrees, within two seconds, with the age of the event by the clock since
  boot, which nothing moves. When it does not, the clock was changed in between, and the moment is now less that age. It is
  never after now, nor before the user was made.
- The job that reads the events (`darban events`) records it, with one call for all the connections of a run, which reads only the
  users of those profiles. A user whose days do not wait is not written. An event that cannot be applied yet and waits for a
  later run is looked at the first time only, so it cannot begin days that were set anew after it.
- An event can be lost, and events can be off. So the five-minute check asks OpenVPN who is connected, when some user's days
  wait, and records the time of the check for a client that is. A connection that began and ended between two checks, with no
  event, begins nothing: the next one does.
- Days set to wait while a device of the user is connected do not need a new connection: the same check finds the open one, and they
  begin within five minutes.

**The end.** The profiles of a user whose time is up join the list `darban-denied`, which the connection script reads already; it
does not know the two reasons apart. The five-minute check (`sweep_limits`) writes the list, ends the open sessions of those
users, as of all on the list, and then removes their links and kept files, as for a suspension. So access ends within five minutes after the time.
The check asks OpenVPN once who is connected and what each session moved, reads the users once, without the CA lock, and takes the lock and
writes the list only when something is to be done. Ending is not revoking: every certificate stays valid.

A session is ended through the management interface. Where there is none, it lasts until OpenVPN restarts; where the connection
events are off, the script refuses nobody, and only the check ends what connects. `darban status` says both while a user has a
duration. `/var/lib/darban/users-ended` holds the users whose time was up at the last look and when it ended, and those whose
volume was used up and what it was, so the audit log says each end once. It is made again when it is missing, and is in no backup.

**A change of the days** acts at once. `users_limits_act` (`lib/darban/clients.sh`) is the one place for it, under the CA lock and
after the change is written: for the menu, `darban user set-days`, `set-start` and `add-days`, `darban batch add-days`, an add-on, and
so for every verb of the interface, which runs those commands. It writes the list, and ends the sessions and links of a user who has no
time left. What fails after the change makes it `partial`.

**Suspended and ended** are two things. A resume does not let in a user whose time is up, and more days do not let in one who is
suspended. A suspension does not stop the clock. A user whose time is up gets no new profile; an add-on that gives profiles and enough
days is put on them.

### The volume of a user (G21)

Usage is OpenVPN's own count of the bytes inside the tunnel, download and upload together, of all profiles of the user, with
about 24 bytes for each packet. The record of it decides who is refused.

**What was checked** (OpenVPN 2.7.10 with DCO, kernel 7.0, Ubuntu 24.04 and 26.04, UDP and TCP, in CI):

- `time_unix` of the disconnect event is `Connected Since (time_t)` of `status 3`, to the second.
- `status 3` asks the kernel, so its bytes are those of that moment.
- **With DCO the bytes of the event are not the last ones.** They are what OpenVPN heard from the kernel the last time something
  asked it, `status 3` or its own status file. A session of about 4.2 MB ended with 4 to 6 thousand bytes when nothing had asked, and
  with 2.1 MB when a `status` came halfway: after a clean end, a second connection of the profile, a client that vanished and
  a killed session. Only when OpenVPN itself stops or restarts does it ask first, and the event has everything. Neither a newer
  OpenVPN nor the kernel's message about the end says more. Asking more often costs little but proves nothing: OpenVPN writes its
  file only when something wakes it.
- Without DCO, OpenVPN moves the bytes itself, and every event has all of them.
- The counters of nftables go on until the last packet, and stay after the session. They count the packet inside the tunnel
  only: OpenVPN's number was 5% higher for downloads, and 19% for packets of 128 bytes.

#### The rest of a session

With DCO, `table ip darban_volume` counts what each address in the tunnel sent and got, for everybody, with a limit or without. It is a
table of its own, since loading `nat.nft` deletes `table ip darban`. It refuses nothing. In CI it took 0.7% to 2% of the highest speed.

- **The mark.** Each five-minute check asks `status 3` and then reads the counters. For each address, `/run/darban-events/meter.json` keeps what
  the counters said and which session was open there, with its bytes (`internal/usage/meter.go`).
- **The end.** The event names the address. The job that reads the events asks `status 3` and the counters again. What the address moved since its
  mark, less what OpenVPN says of the sessions there since then, is the rest of the session that ended last. An event that has everything
  leaves no rest. Bytes that OpenVPN reports of a new session at the same address come off first, so nothing counts twice.
- **A lost event.** A marked session that is not open at the next check gets its rest then.
- **No answer of OpenVPN** at an end: the event's own number is counted, and the next check that has an answer adds the rest.
- **A user whose file cannot be written.** The mark moves on, and the end is kept in `meter.json` until it can be written.
- **Loading.** The first connection after a start loads the table, and so does each check that finds it gone. `darban status` warns when it
  is not there. Without DCO it is loaded only for the watcher (below). Uninstalling removes it.

What is still not exact, and only for what a session moved after the last look:

- It is counted without OpenVPN's part of each packet, so it is up to about 5% low for downloads, and 16% for the smallest packets. A user who
  reconnects all the time gains no more than that.
- When the table is deleted by somebody else, what it held is lost.
- Between OpenVPN's answer and the reading of the counters a few thousandths of a second pass.
- OpenVPN gives a free address to somebody else at once only when the network is nearly full. What they move before the event is
  applied, normally within a second, and before OpenVPN lists them, may then count for the one before.

#### Counted once

A user's file of usage holds what each profile used in this period, and for each profile its last 8 sessions: the
boot, the start, and the bytes counted so far. The key of a session is **(boot, profile, start)**. A number that arrives,
from `status 3` or from the event, adds only what it is above the number kept for its key, and both are one write. So an
event applied twice, a sample after its event, or two samples in the wrong order add nothing, and a lost event loses only what
passed since the last sample. A late event finds the entry of its own session, whatever connected since.

- The certificate's serial is not in the key: `status 3` does not give it, and a profile has one certificate. Neither are the
  client's address and port: they were the same in both sources, but a UDP client may change them while it is connected.
- **Two sessions of one profile that start in the same second** share one entry, which keeps the higher number. The smaller
  of the two is not counted; nothing is counted twice. OpenVPN ends the first when the second is accepted, so that is
  normally a few kilobytes, and at most what the first moved while the second was still in its handshake.
- When a ninth session comes, the oldest entry goes, and the latest start that went is kept. An event of this boot that is not
  in the list and is not newer than that adds nothing: it was counted, or it is lost, but never counted twice. An open session is
  always counted. Entries of another boot go, since the queue is a tmpfs and takes no event of another boot.
- An event's usage is written first. When it cannot be, the event waits, as for a client's record.
- **An event without a start or without bytes** (`-`, a value that did not look right) has no key, so it adds nothing. What the samples
  counted stays, the rest of the event is applied, and it leaves the queue. OpenVPN gave all three at every end that was measured.
- A profile that is revoked or removed stays in the user's file, so it keeps its bytes until the period ends.

#### Periods

Bytes belong to the period in which they are read. The file keeps when the count began and when it starts again (`resets`).

- **Reset.** With `30d`, the count starts again 30, 60, 90... days after `started`, or after `created` when there is none. The
  first look after that moment puts the profiles at 0 and keeps the sessions, so an open one goes on from its last
  number. Up to five minutes of traffic before the reset may count after it.
- **A first limit.** Everybody's usage is counted, so a user who had no limit may have used more than the one they get now. The
  count then starts from that moment, as days given to a user who had none do. An open session goes on from its last number, and the
  history stays. The file says whether it counts against a limit, and the first look that finds a limit and no such mark starts the
  count, so a stop between the two writes changes nothing. The command and the menu say that the count starts now.
- **Any other change** of the limit, the reset or the start never puts the count at 0. It only sets `resets` anew.
- **A clock that jumps.** A reset keeps the numbers and the start of the period before it. When the time now is before the start
  of the period, the clock had jumped ahead: the period before comes back, with what was counted since added to it. So nobody keeps a
  fresh volume after the clock is right again. One period is kept, and a renewal or a first limit drops it. Days and hours of the
  history that the jump pushed out are lost.
- **Renewal.** The count starts again from now ([Renewing a user](#renewing-a-user-g10)). Like a change of the limit, it asks `status 3`
  first, before any lock, so what an open session moved before it is in the old period.
- With no sample at all (no management interface), a session counts whole in the period in which it ends.

#### At the end

The profiles of a user whose volume is used up join `darban-denied` as those of one whose time is up: the same check ends the open
sessions and removes the links and the kept files, with a reason of its own (`volume_used_up`) wherever the owner sees it. After the
reset the same check lets them in again, within five minutes. The user still counts as an active one. A user passes the limit by what
their devices move until the check runs, which the watcher makes a matter of seconds; all of it is in the record.

A change of the volume or of the reset acts at once, in `users_limits_act`, as a change of the days: for the menu, `darban user set-volume`,
`add-volume` and `set-reset`, `darban batch add-volume` and an add-on, and so for the verbs that run them.

#### Between two checks: the watcher

While a user with a volume limit is connected, `darban-core watch` (`darban-watch.service`, `internal/watch`) reads the counters of
`table ip darban_volume` every 10 seconds. When a user has moved most of what was left to them, it asks for the five-minute check at once. It
decides nothing else: the check counts by what OpenVPN says and by the profile's name, and refuses and ends sessions as always. So an address
that belongs to somebody else by now costs one check too many, and never a connection.

- **Whom it watches.** `/run/darban-watch/users.json`: for each such user what is left and the addresses of their sessions. Each check that has an
  answer of OpenVPN writes it whole. The job that reads the events adds the address of a new connection, from its event, so OpenVPN
  is not asked at each connection. A user who may not connect is not in it. Without anybody to watch the file goes.
- **The border.** It asks when the addresses of a user moved 80% of what was left to them, and at least 1 MiB, since the last check. The packet filter
  counts up to 16% less than OpenVPN, for the smallest packets, so at 80% the limit is not passed yet, whatever the packets. A higher
  border would miss it by up to one more reading; a lower one only asks more often. At any border a user passes the limit by at most what they move in one reading
  and one check, so the border does not depend on the time between two readings.
- **How often it asks.** Never more than once in 10 seconds, which is the reading itself, so the interval adds nothing to the time. Each check that
  ends nothing leaves at most a fifth of what was left, down to the 1 MiB: a user with 1 TB asks for about ten checks in all. The highest load is
  one check every 10 seconds, while users who are near their limits take turns.
- **A check that changes nothing** for the user, because OpenVPN did not answer or the usage could not be written, is asked for again after 10
  seconds, then 20, 40 and so on up to 5 minutes. The same holds while the counters or the file cannot be read. Another user who reaches the border is not
  held up by it.
- **A start after a gap.** What was moved since the last answer is only in the watcher's memory. When it starts, after an update or a failure, and
  that answer is more than 10 seconds old, it asks for the check once. The file `asked-at-start` there says when, and no start asks
  again for a minute, so a watcher that fails again and again makes no fast loop.
- **How it asks.** It makes the file `/run/darban-watch/check-now`. `darban-sweep.path` starts `darban-sweep.service` while the file is there, and the
  service removes it before anything else. A request made while a check runs therefore starts the next one after it, and systemd never runs the same service
  twice at once. A run by hand, or the one for a kept file, may meet it, as before: an older answer never replaces a newer one in the file.
- **A change of the volume** while somebody is connected makes the same request, so a first limit or a smaller one is watched within a second or so.
- **What it may do.** It runs as root with one capability, `CAP_NET_ADMIN`, without which the kernel shows no counters. It can write only in
  `/run/darban-watch`, sees no key, no user, no usage and no management interface, and opens no socket but netlink. It cannot start a unit.
- **Its life.** `darban-watch.path` starts it when the file of the users is there, and it ends when the file is gone. Both path units are installed, kept for *Restore
  previous version* and removed with the other units of the events; an update starts a running watcher again. The check starts a path unit that failed. `/run` is empty after a reboot, so nothing is
  watched until somebody connects, and a restored backup brings nothing of it.
- **An older version.** The script of the events stays when one is restored, and v1.0.1 takes no event with an address in the tunnel. So the script writes
  the address only while `darban-watch.path` is installed.
- **Without DCO** the counters are loaded only while a user with a limit is connected, and only the watcher reads them: OpenVPN's event has every byte
  there. The check removes them when nobody is left to watch. The Acceptance run does it with `disable-dco`, over UDP.
- **The time.** Up to 10 seconds until the reading, then the check and the end of the session, so about 13 seconds at the most: 160 MB at 100 Mbit/s. The
  Acceptance run measures it from the limit to the last byte.
- **Why 10 seconds.** The owner chose it. Reading every 5 seconds ended a session 2.8 to 4.7 seconds after the limit in the Acceptance runs, about 8 at the
  most, for twice the load.
- **The cost.** With 253 limited users connected and nobody near a limit, the watcher and every `nft` it runs together take less than 1% of one
  processor core; the Scale run fails otherwise. It measured 0.06% to 0.09%, 6 to 9 ms for each reading.
  The worst case has no limit: with all of them near their limits and a check after every reading, the watcher takes as much, and the checks 13% to
  21% of one core.

#### What can be forged

The end of a session is written by OpenVPN's own system user, so whoever runs as that user can report an end that never was, and use up a
user's volume. An end is not counted when it cannot be true (`odd`, `internal/users/volume.go`):

- it began more than 5 seconds after now;
- it began before its profile was made, and no sample of `status 3` ever showed it;
- it says more bytes than 20 Gbit/s move in the time since it began.

It leaves the queue, the rest of it is applied, and the audit log says how many there were and why, in one line for each run. A number that is
possible is believed. The samples of the open sessions come from OpenVPN itself, and are not judged. The guides say what remains, in
"Trust boundary".

#### Users from before

`usage/began` holds when this server began to count: at the update, or when the users' store is made. A session that began before it is a
baseline: its bytes up to its first sample are not counted, and what follows is. So everybody's usage begins at 0 at the update, and a client that
stays connected through it loses nothing after it. The installer and the guides say so.

#### Where it lives

`/var/lib/darban/usage/<USER ID>.json`, one file for each user who has used anything, read strictly and written on
`internal/ledger`, by `internal/usage` only. Not in the user's own file: a write every five minutes would change `version` under a
caller's `if_version`. From the first version it also holds the bytes of each profile by hour (24) and by day (30), with the node, so
[the history](#the-history) brought no second format.

- **Size.** At most 768 KiB. The hours and the days are lists of numbers from one start for the whole file, not a time beside each, and
  one number is at most 2^53, 16 digits. A profile with a name of 128 characters, 8 sessions, 24 hours, 30 days and the period before is then
  about 1.4 KB, and 500 of them about 690 KiB; with a time beside each number they would be 1.2 MB. A test holds the worst case. Should a file
  still be too large, the oldest days and then the hours are left out, never the count of the period or the sessions.
- **Locks.** `usage.lock` is held only to read and write these files. The order is the CA lock, the users' lock, the usage lock.
  OpenVPN is asked before any of them.
- **A damaged file** is left as it is, and concerns only its user: nothing more is counted, the user's events wait, whoever is on
  `darban-denied` stays there, and nobody is added. `darban status` names the file and
  says what to do: put it back from a backup, or delete it, and then this user's count starts at 0.
- **Backup.** `usage/<USER ID>.json` are members, with their version in `stores.usage`. A restore puts back the usage of
  the users it adds, so a new server goes on from the backup's numbers; a user this server has keeps the usage it has. A rollback
  removes what the restore added.
- **An older version.** The data format rises to 7. A version before it would ignore the folder, count nothing and refuse nobody
  for the volume, without a word. So *Restore previous version* is refused, as for every newer format, and the update says so
  before it starts. Such a version also refuses a backup that holds usage, by the member and by `stores.usage`. A backup of
  format 6 is restored here; it has no usage, and the restore says that the counts start at 0.
- **Removal.** Removing the server removes the files. Uninstalling the tool only keeps them, and `darban-denied`.

#### The history

Two verbs read what the files of usage hold already. They write nothing, take no lock, since a file is only ever replaced whole, and start
no process. No format changed for them, so nothing of a backup, an update or a way back did.

| Verb | Who | What it gives |
| --- | --- | --- |
| `usage.server` | every person; a service with the reach `all` | the bytes of all users together, for each of the last 24 hours |
| `usage.user` | every person; a service, of its own users | what counts against the volume now, and the bytes of each of the last 30 days, split by profile |

- **Every period is there.** The answer has one entry for each hour or day asked for, the oldest first and the running one last, with 0 bytes, or no
  profile, where nothing was counted. That is also so for the time before this server began to count. A program needs to fill no gap.
- **An hour and a day are those of UTC,** and `start` says when each begins. A day of another time zone cannot be made of them.
- **Bytes belong to the hour and the day in which they are read,** as they belong to a period: at the check every five minutes and at the end of a session. Where OpenVPN
  has no management interface, a session is in the hour in which it ended.
- **The history is not the count.** A reset, a first limit or a renewal puts the count at 0 and leaves the hours and the days, so their sum may be more than `used`.
- **A revoked or removed profile** stays in the days it had, by its ID, until 30 days are over. No list shows a removed profile, so a program has no name for it.
  A suspended user, or one whose time is up, keeps the history like any other.
- **A deleted user** has no history: `usage.user` is `not_found` at once. The bytes of their last 24 hours stay in `usage.server`, of nobody, until they are
  that old ([Deleting a user](#deleting-a-user)).
- **`node`** is `local` in both. The bytes are stored for each profile on each node, so several servers can be summed later.
- **A file that cannot be read.** `usage.server` leaves that user out and counts them in `unread`, so nobody takes a sum that is too low for the whole. `usage.user` of that
  user fails.
- **After a restore** the users it added have the days of the backup, and a user this server had keeps their own.
- **After an update from a version that did not count,** and after going back to a version that keeps this format, there is nothing to change: the first begins empty, the
  second reads the same files.
- **Bounds.** 24 hours and 30 days for each profile are in the 768 KiB of a file ([above](#where-it-lives)), and `hours` and `days` of the verbs are at most that.
- **The cost,** as a program gets the answers in the Scale run, with every hour and day in the files:

  | Verb | 253 users | 1,000 users |
  | --- | ---: | ---: |
  | `usage.server` | 46 to 61 ms | 64 to 79 ms |
  | `usage.user` | 38 to 49 ms | 42 to 50 ms |
  | `overview.attention`, whole, with a limit on every user | 0.25 to 0.35 s | 0.26 to 0.37 s |

**Near the limit.** `overview.attention` lists an active user from 90% of their volume on, as `user_volume`, with when the count starts again. Whoever has used all of it is there
too, as `ended`. The owner sets the part with `user_volume_percent`, 50 to 99, in Settings, item 11. What a renewal carried over is part of the volume here. It changes nothing for the user. It is read when a program
asks, so nothing is sent.

#### When something is missing

| Missing | What still holds | `darban status` |
| --- | --- | --- |
| The connection events | The check counts and ends sessions. A connection is not refused, and lasts until the next check. | a warning, with how to turn them on |
| The management interface | A session is counted when it ends, and a user whose volume is used up is refused at the next connection. An open session is not ended. | a warning |
| One answer of OpenVPN | The next answer, or the end of the session, has everything. | nothing |
| The kernel's counters, with DCO | What the last check counted, and what the event says. The next check loads them. | a warning |
| The watcher | The five-minute check, so a user passes the limit by up to five minutes of traffic. | a warning |
| The connection events, for the watcher | A connection is watched from the next check on. | the warning above |
| The server stops suddenly | What the last check wrote. At most five minutes are lost, also at a reboot that ends the queue before it is read. | nothing |

Each warning is given only while a user has a volume limit.

#### The cost of the five-minute check

At most 253 clients are connected, since the VPN network is a /24. Measured parts, on the CI runners:

| Part | 253 users | 1,000 users |
| --- | ---: | ---: |
| The check today | 86 to 104 ms | 118 to 121 ms |
| Reading the files of usage, with 30 days | 16 to 25 ms (a quarter of the 1,000) | 62 to 100 ms |
| Writing those of 253 connected users, 16 at a time | 26 to 60 ms | the same |

The Scale run measures the whole, with 24 hours and 30 days in the file of every user, and its limit is one second. It took 0.37 to 0.52 s with 253
users and 0.37 to 0.54 s with 1,000. A slow disk makes the writes longer; only the usage lock waits for them.

### Renewing a user (G10)

`users.renew` (#114) gives a user new days and a new volume, and the count of the volume starts again. `darban user renew` and item 9 of a
user in the menu do the same. The core knows no price and no payment: a program that sells asks for it after it was paid.

**What the user gets.** The values of a base plan as they are now, or a volume and days by value, 0 for no limit. A value given beside a plan wins,
and `plan` names that plan all the same. Without a plan both values are needed, the reset and the kind of start stay the user's own, and `plan` is
empty. A removed plan is `not_found`. With the start `created` the days count from the renewal, with `first` from the next connection. No profile is
made and no certificate issued or revoked. A suspended user stays suspended. The menu and the command name each active profile whose certificate
ends before the new days do.

**What is left** is lost with `fresh` and added with `add`. A request may say which; otherwise the setting `renew_remaining` does, `fresh` when it is not
set. The answer and the audit log say which one was used.

| With `add` | Days | Volume |
| --- | --- | --- |
| Days and volume are left | added, a day that has begun as a whole one | added |
| The days are over | nothing | nothing, whatever was left |
| The volume is used up | added | nothing |
| The days still wait for the first connection | all added, and they go on waiting | added |
| No limit before, or none after | nothing on that side | nothing on that side |

- Days that ran already and are carried over do not wait again: all days then count from the renewal, also with the start `first`.
- No more days are carried over than the user had. A start in the future is a clock that was wrong.
- When the usage cannot be read, nobody can tell what is left: `add` is refused, and `fresh` works.
- A sum above the largest days or volume is refused, and nothing is changed.

**The volume that is carried over counts once.** It is not in `volume`, which holds for every period, but beside it, in the first period after the
renewal. Without a reset that lasts until the next renewal. Whether the first period still runs is said by the file of usage (`turns`, how many periods have
passed), so when the clock had jumped ahead the carried volume comes back with its period. A period that ends while the days wait is not one of
them. `carried` of a user says how much counts now. `set-volume` sets the whole volume and drops it; `add-volume` and an add-on keep it. One function
(`User.ceiling`) is the limit of now for whoever compares: the list of the refused, the watcher, new profiles and links, and `overview.attention`.

**One write.** The user's file is written once, with the days, the volume, the reference and the ID of the renewal, and that is the whole
renewal. The file of usage keeps the ID its count began for. Whoever reads it or counts, the check, the end of a session or the next
renewal, compares the two first, and starts the count again when they differ, before anything is added. So a stop between the two files loses nothing and repeats
nothing. The ID is random and not a number, because the two files may be of two moments, as in a backup made during a renewal: two
numbers could then be the same by chance. A user who was never renewed keeps their count.

The renewal acts at once, in `users_limits_act`: whoever was refused connects with the same profiles, and an open session goes on. A service
renews only a user it reaches, and one that does not count for `max_users` only within it. With a `reference` a renewal is done once,
also when the setting has changed since; the command then finishes a step that was not done the first time.

### Deleting a user

`users.delete` removes a user for good. `darban user delete USER --yes` and item 10 of a user in menu 2 are the same action, `act_user_delete`.

**The order.** Everything is under the CA lock, from the first check to the last write.

1. **The checks,** for every profile, also the revoked and the removed ones, before anything changes: `darban-core users delete-check`, then what a
   revocation asks (`revoke_preconditions`). One that fails stops the whole deletion with nothing changed.
2. **The revocations.** Every certificate of the user that is valid in the CA is revoked, whatever the user's file says of the profile. Then one CRL that
   lists them all is published (`engine_revoke_all`), not one for each.
3. **What is open.** The sessions end, and the links, the kept files and the recorded copies for the SSH user go.
4. **The record.** `darban-core users delete` asks the CA again, removes the user's file, then their lines in the index, then their usage but
   for the hours below. The removal of the file is the deletion.
5. The audit log gets one line with the ID, the name and the bytes used in the period, and an automatic backup is made, since the one made with the CRL still
   has the user.

**A certificate that cannot be revoked here** stops it, when it may still connect. The answer names the profile and says why (the record `why`):

| Word | The certificate |
| --- | --- |
| `lost` | The CA's database does not have it, and it is of this CA, or of one nobody knows. |
| `other_ca` | It is of another CA, and the CA file of `server.conf` holds that CA, or cannot be read. |
| `unmanaged` | Its name is the server's own in the CA, or one this tool cannot manage. |

A certificate of a CA that `server.conf` does not accept cannot connect, and is no reason. The user can still be suspended, and the profile removed. A user whose
file cannot be read cannot be deleted: nobody can say which certificates are theirs.

**When it stops half way.** After the first revocation the result is `partial`, never `failed`, and the user stays listed until the last step. The same
command finishes it: what is revoked is not revoked again, and a CRL that is missing is published.

| It stops after | What there is | What finishes it |
| --- | --- | --- |
| a revocation in the CA | The CRL does not list it: `darban status` and the menu say so, as after one revocation that stops. | the same command, or `darban repair-crl` for the CRL alone |
| the CRL | The user is listed with revoked profiles. | the same command |
| the user's file | The user is gone. The lines of the index name a user who is not there, which is no claim on a profile; the usage is whole. | the next write of the index; the five-minute check, for the usage |
| the index | The usage is whole. | the five-minute check |

The index never lacks a profile somebody holds: the file goes first. `users-ended` and `darban-denied` are made from the users after it, and the five-minute
check makes them again. No certificate of the user is valid when the file goes, so nothing makes another user for one
([The users follow the CA](#the-users-follow-the-ca)).

**One CRL for all.** A CRL is made from the whole database of the CA, and none is published that leaves out a certificate revoked there (`darban_verify_crl`).
So the journal of a revocation that stopped is the same for one certificate and for many. With 500 profiles this saves 499 publications of
4 to 8 seconds each on a large server. After five minutes of revoking (`REVOKE_SECONDS`) the CRL is published for those done, and the result
is `partial`: a program always gets its answer within the 10 minutes a request may be pending.

**Sessions.** OpenVPN is asked once who is connected. A session it cannot end is the record `open_session`, and does not hold the deletion up: the certificate is revoked.

**What stays, on purpose:**

- The names of the revoked certificates, in the CA's database and in the records of the clients. So the rule for a name that was used before holds, and
  `darban list --all` still shows them.
- The lines of the audit log, and the events in `events.since`.
- The bytes of the last 24 hours, without a user, a profile or a day, so that `usage.server` does not drop. The file is
  `usage/<ID>.json` still. The five-minute check removes it once nothing in it is that young (`darban-core users forget-usage`). It takes only a file whose user is not in
  the store, never that of a damaged user, and nothing while a restore is unfinished. No backup holds it.
- The backups made before. On the same server, one from before a revocation is refused, since it is older than the CA in use. One made between the
  revocations and the end brings the user back in the list, and their certificates stay revoked. On a new server a backup from before the deletion brings the user
  back, and their certificates are valid again.

**What goes with the record.** The references: the same `users.create` makes a new user. The user no longer counts for `max_users`. A
session's last bytes, or an event, that come after the deletion are of nobody: they are dropped, and nothing waits for them.

### Who is an active user

`active` (`internal/users/active.go`) counts the active users of one program, by one rule (`counts`): a user counts while
at least one of their profiles is `active` and their days have not ended, suspended or not. The cap of a service
(`max_users`) is compared with it, and `whoami` and `programs.get` show it.

### Names

A free name, of a user or of a profile, never goes into a line of a profile's file: the file is built from the list
of allowed directives (G4), and named by the common name, or offered under an ASCII-safe name (G5). A name with a line
break, a carriage return or any other control character is refused before anything is written.

## Plans

`plans.json` holds the plans, each with a random, global ID. A `base` plan gives a new user its volume, duration,
reset, start and number of profiles; an `add-on` adds volume, days or profiles. Either gives defaults only: the
owner and operators change any user's values afterwards, and a user keeps them when the plan changes or goes. A plan has
no price: a program that sells keeps the price itself, by the plan's ID (docs/design/core-boundary.md).

### An add-on on a user

`users.addon` puts an add-on on a user. Its volume and days are added to the limits the user has under the lock, never to
those the caller last saw. A user without a volume limit has nothing to add volume to, and one without a time limit
nothing to add days to: both are refused. Each profile it gives is a new certificate, named with the next of `P1`,
`P2`...; such an add-on is refused for a suspended user, and for one who has no days or no volume left even with it. Everything is checked under the CA lock before any certificate is issued, and
again under the users' lock when the user is written. The user, its limits and its new profiles are one write, so an
add-on is on the user whole or not at all. A certificate issued before a write that failed is valid and no user's: the
result is partial and names it.

## The verbs

Every verb goes through the check of the identity directory with its channel (docs/design/identity-directory.md).
The reach limits every list and every lookup: a service whose reach is `own` reaches only the users that belong to it, and
any other is `not_found`, the same answer as for one that is not there. A person reaches every user. What a service may ask
is in [program-access.md](program-access.md).

| Verb | Who |
| --- | --- |
| `users.list`, `users.get` | owner, operator, viewer |
| `users.create`, `users.addon` | owner, operator |
| `users.assign` | owner |
| `users.rename`, `users.set_volume`, `users.set_duration`, `users.set_start`, `users.set_reset` | owner, operator |
| `profiles.rename`, `profiles.revoke` | owner, operator |
| `profiles.add`, `profiles.remove` | owner, operator |
| `users.delete` | owner, operator |
| `plans.list`, `plans.get` | owner, operator, viewer |
| `plans.create`, `plans.update`, `plans.remove` | owner, operator |

`users.list` searches by a user's ID, part of a name in any letter case, a profile's ID, or the ID of a share of a
file kept on the server, whose record names the profile it was made for. It filters by state, and comes in pages.

A caller that acts before the store records it, as one that issues a certificate before `profiles.add`, asks
`Allowed` first, and the verb checks again under the lock. `ProfileName` (`darban-core users profile-name`) also says
the name the new profile would get, or why it would be refused, so a name that cannot be used issues nothing.

## The menu

Menu 2, **Users and profiles**, lists the users, 20 to a page, and searches them as `users.list` does. A user opens
with its limits and its profiles, and offers: add a profile (a certificate issued as menu 1 issues one, whose client
is named for the user and the profile, then shared as a new client is), rename the user, rename a profile, revoke a
profile (as menu 4 revokes a client), and remove one (revoked first when it is still active). The last entry deletes the user, after one question whose
default is No, and goes back to the list. `c` shows the table of
the certificates, as `darban list` does.

## The migration

The store is made once, by `darban-core users migrate`: every client of the CA that no user holds becomes a user with
one profile, `P1`, named as the client was, with the CA its record names and no limits. Nothing changes for its
certificate, its key, its file or its record. In the run that makes the store, a client whose every certificate is revoked
becomes a user with a revoked profile, so it stays listed; the server's own certificate is never a user's.

- The first run writes every user in a folder beside the store, and renames it into place once all of it is written.
- It is safe to run again: a client a user holds already is never adopted twice. A later run makes the users follow the CA
  ([below](#the-users-follow-the-ca)).
- A client whose record cannot be read is left as it is, and named; a run after its repair adopts it. A user's file
  or a CA database that cannot be read stops the run, and nothing is written.
- A client made in the menu becomes a user with one profile as soon as its certificate is issued.

## The users follow the CA

A certificate is changed in the CA first and in the users after it, so a write that fails in between, or a restore, leaves
the two apart. The CA is what counts, and it is only read. One function, `compare` (`internal/users/reconcile.go`), says
where they differ; `darban-core users migrate` acts on it, and `darban-core users ca-check` only says it, for
`darban status` and the user's screen.

| The CA | The users | What is done |
| --- | --- | --- |
| a certificate that is valid now | no user holds it | a user is made, as in the migration |
| the server's certificate, or one that is revoked or expired | no user holds it | nothing |
| revoked | the profile is `active` | it is recorded as `revoked`, so it no longer counts for `max_users` |
| not in the database | the profile is `active` | nothing by itself: it is named, and shown as `unlisted` |
| a certificate that is valid now | the profile is `revoked` or `removed` | nothing by itself: it is named, with how to revoke it again |

- It runs in the five-minute check, when the menu opens, in `darban repair-crl` (`crl.fix` of the interface), and at the end of a restore, which says
  how many profiles no longer connect. It runs under the CA lock, and a second run changes nothing.
- A database that cannot be read, is empty, or does not have the server's own certificate says nothing: no user changes.
- `ca.seen` in the store is the mark of the database the users were last put right by, a SHA-256. While it is the same, the
  menu and the five-minute check read no user's file, and the check takes no lock. The mark is written last, so a run that stopped half way is run again. It is in no backup, and
  counts for nothing while the index of the profiles is not there, as after a restore.
- The menu and the five-minute check do not wait for the CA lock: while something else holds it, the next check does it.
  Only a store that is not there yet is waited for. While a restore is
  unfinished, the check leaves it to the end of the restore.
- Removing a profile the CA has revoked already only hides it.
- A restore refuses a backup that does not know a revocation the CA in use has. It cannot know one when this server has another CA by then, or
  when neither its database nor its CRL can be read. The users kept here may know it all the same: that is the last row of the table.
- An `unlisted` profile cannot be revoked. When its record names another CA than this one, it cannot connect, and removing
  it hides it. Otherwise it may be a certificate of this CA that the database lost, and in no CRL. Removing it then puts it on
  `darban-denied` for as long as the CA does not have it as revoked, and it is not removed while the connection events are
  off. While the database cannot be read, what the list refuses of the revoked and removed profiles stays.
- An `unlisted` profile counts as an active one until it is removed.

## The connection events

The job that reads the queue of the connection events (`darban events`) records the first connection of a user and when each
client was seen, ends links and kept files, and writes the log of `events.since`. After a restart of OpenVPN up to 253
events wait at once, and whoever connects meanwhile waits behind them.

Until version 2.0 the job started `darban-core` for each event, to write one line to the log, and each of them read the whole log. In CI,
253 events took 4 to 7 seconds with an empty log, and 37 to 54 seconds with one of 3.6 MB, just before it turns. Now each
turn of the job is two calls to `internal/queue`, with the rest between them:

1. `darban-core queue take` moves the entries of `new/` to `work/`, reads and checks each once, and sets aside what is not an event.
2. In Bash, under the CA lock: the records of the clients, in one call, then the links and the kept files, only of a client that has one.
3. `darban-core queue finish` writes the events to the log, with one read and one sync, and deletes their entries. An
   event that could not be applied waits instead.

- The locks, the job and its limits (500 events or 60 seconds a run) stay in Bash.
- The entries are deleted last. A crash before that applies the turn again: the records and the links end the same, and the log may
  have an event twice, as `events.since` says it may.
- A log that cannot be written holds no event back; `darban status` names it.
- The Scale run applies 253 waiting events, and says whether that took less than a second, also with a log of 3.6 MB.

## Backup

Each user's file and the plans are members of the backup's closed list, as `users/<ID>.json` and `users/plans.json`;
the index is not, since the core makes it again. The manifest records the version in `stores.users`, and a check
refuses an archive where the two do not agree, or whose users do not read. A restore treats them as the records of
the clients: a user this server has stays, and one only the backup has comes back, under the store's lock; a
rollback removes those it added. Then the index goes, and at the end of the restore it is made again and the users are
made to [follow the restored CA](#the-users-follow-the-ca).

Removing the server removes the store with the CA.
