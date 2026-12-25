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
| `plan` | The base plan the user was made from, if any. |
| `volume` | Bytes the user may move, download and upload together; 0 is no limit. |
| `reset` | `never`, or `30d`: every 30 days from the user's start. |
| `duration` | Days from the start; 0 is no limit. |
| `start` | `first`: the first accepted connection, recorded once in `started` (G21), while the user has a duration. `at`: `started` holds it already. |
| `references` | The last 1,000 requests that named a `reference`, so each acts once. No verb shows them. |

A user's file is at most 768 KiB: 500 profiles and 1,000 references, each with the longest of everything, fit in it. A backup
takes 64 MiB in all, so about 110 users as full as that, or far more ordinary ones.

A user has no engine: each profile has its own, so one user could later hold profiles of two.

The owner and operators set the volume, the duration, the start and the reset, always; nobody else does. The duration and
the start are enforced ([below](#the-time-of-a-user-g21)). The volume and its reset are only stored and shown: nothing
counts usage yet, and `users.renew`, `usage.user` and `usage.server` are in the table of verbs but not built.

## A profile

| Field | Meaning |
| --- | --- |
| `id` | The common name of its certificate (G5). There is no other ID. |
| `name` | 1 to 64 characters of any script, renamable; `P1`, `P2`... by default. |
| `engine` | `openvpn`. The store refuses any other: [what a second engine must provide](core-boundary.md#what-a-second-engine-must-provide). |
| `status` | `active`, `revoked` or `removed`. |
| `created`, `revoked` | Seconds since the epoch; `revoked` is when it was revoked or removed. |
| `openvpn` | What only OpenVPN has: `ca_id`, the CA that issued the certificate, as the client's record says. Absent for a client made before v1.1, which has none. |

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
who are suspended or whose time is up, one for each line, and the removed profiles the CA does not have ([below](#the-users-follow-the-ca)). Root writes the file whole, from the users (`darban-core users denied`): at a suspend and a
resume, at a change of a user's days, in a restore before OpenVPN starts, and by the five-minute check,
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
The check reads the users once, without the CA lock; it asks OpenVPN only when a user waits or a profile is refused, and takes the lock and
writes only when something is to be done. Ending is not revoking: every certificate stays valid.

A session is ended through the management interface. Where there is none, it lasts until OpenVPN restarts; where the connection
events are off, the script refuses nobody, and only the check ends what connects. `darban status` says both while a user has a
duration. `/var/lib/darban/users-ended` holds the users whose time was up at the last look and when it ended, so
the audit log says each end once. It is made again when it is missing, and is in no backup.

**A change of the days** acts at once. `users_limits_act` (`lib/darban/clients.sh`) is the one place for it, under the CA lock and
after the change is written: for the menu, `darban user set-days`, `set-start` and `add-days`, `darban batch add-days`, an add-on, and
so for every verb of the interface, which runs those commands. It writes the list, and ends the sessions and links of a user who has no
time left. What fails after the change makes it `partial`.

**Suspended and ended** are two things. A resume does not let in a user whose time is up, and more days do not let in one who is
suspended. A suspension does not stop the clock. A user whose time is up gets no new profile; an add-on that gives profiles and enough
days is put on them.

### The volume of a user (G21)

Usage is OpenVPN's own count of the bytes inside the tunnel, download and upload together, of all profiles of the user, with
about 24 bytes for each packet. The record of it decides who is refused. A quota in the kernel only stops the traffic in time.

**What was checked** (OpenVPN 2.7.10 with DCO, kernel 7.0, Ubuntu 24.04 and 26.04, UDP and TCP, in CI):

- `time_unix` of the disconnect event is `Connected Since (time_t)` of `status 3`, to the second, and the bytes are the
  same count: after a clean end, a second connection of the profile, a client that vanished, and a restart of OpenVPN.
- `status 3`, asked as soon as the connection script has written its event, has the tunnel address already.
- After a restart of OpenVPN a client got the address another one had before it.
- One named quota shared through a map of addresses stopped a download at 60,000,000 bytes. OpenVPN had counted 5% more: the
  kernel joins packets before nftables sees them. On a real server the difference was 1.5 to 3.5%.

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
- **Renewal.** One function starts the count again from now, for `users.renew` (#114). Like a change of the limit, it asks `status 3`
  first, before any lock, so what an open session moved before it is in the old period.
- With no sample at all (no management interface), a session counts whole in the period in which it ends.

#### The quota

The table `ip darban_volume` has one named quota for each user who has a limit and is connected, and a map from tunnel address to
quota, so all devices of a user share one. An upload is counted in `prerouting`, from OpenVPN's interface only, and a download in
`postrouting`: traffic to the server itself is in it, as in OpenVPN's count. Without such a user there is no table.

The table is never repaired, only made whole again, in one transaction, from three things: who has which address, by the last answer of
`status 3`; the users' limits; and what the record says is left. This is done:

- by the job that reads the events, before its other work, when an event is of a user with a limit, and at any connection while
  there is a table, since the address may have been another's;
- by the five-minute check, which also covers a lost event;
- at a change of the volume, the reset or the start, in `users_limits_act`, and at a suspension or a resume.

So a reconnection with another address, an address taken over, a restart of OpenVPN and a new VPN network need no rule of
their own. The table and the last answer are in the kernel and in `/run`, and a reboot takes both. Nothing in the event's line changes.

An older answer never replaces a newer one: each has the time since boot at which it was asked. One lock covers reading the last
answer and loading the table, and nobody waits for OpenVPN under it.

**How exact.** Until the job has loaded the quota, a new connection has no brake: normally less than a second, which the
acceptance run measures. Those bytes are in the record. After that a user can pass the limit by the difference of the two
counts, up to about 5% of what they moved since the quota was last set, five minutes at most: at 100 Mbit/s, 190 MB. When the quota is
used up a little before the record says so, the next check gives the rest.

**At the end** the user is refused as one whose time is up: `darban-denied`, the open sessions, the links and the kept
files, by the five-minute check, with a reason of its own (`volume_used_up`) wherever the owner sees it. A user who comes back
before that check finds a quota of 0. After the reset the same check lets them in again, within five minutes.

#### Where it lives

`/var/lib/darban/usage/<USER ID>.json`, one file for each user who has used anything, read strictly and written on
`internal/ledger`, by `internal/usage` only. Not in the user's own file: a write every five minutes would change `version` under a
caller's `if_version`. From the first version it also holds the bytes of each profile by hour (24) and by day (30), with the node, so
the history (`usage.server`, `usage.user`) brings no second format.

- **Size.** At most 768 KiB. The hours and the days are lists of numbers from one start for the whole file, not a time beside each, and
  one number is at most 2^53, 16 digits. A profile with a name of 128 characters, 8 sessions, 24 hours, 30 days and the period before is then
  about 1.4 KB, and 500 of them about 690 KiB; with a time beside each number they would be 1.2 MB. A test holds the worst case. Should a file
  still be too large, the oldest days and then the hours are left out, never the count of the period or the sessions.
- **Locks.** `usage.lock` is held only to read and write these files. The order is the CA lock, the users' lock, the usage lock.
  OpenVPN is asked before any of them.
- **A damaged file** is left as it is, and concerns only its user: nothing more is counted, the user's events wait, whoever is on
  `darban-denied` stays there, and nobody is added. There is no quota for that user. `darban status` names the file and
  says what to do: put it back from a backup, or delete it, and then this user's count starts at 0.
- **Backup.** `usage/<USER ID>.json` are members, with their version in `stores.usage`. A restore puts back the usage of
  the users it adds, so a new server goes on from the backup's numbers; a user this server has keeps the usage it has. A rollback
  removes what the restore added.
- **An older version.** The data format rises to 7. A version before it would ignore the folder, count nothing and refuse nobody
  for the volume, without a word. So *Restore previous version* is refused, as for every newer format, and the update says so
  before it starts. Such a version also refuses a backup that holds usage, by the member and by `stores.usage`. A backup of
  format 6 is restored here; it has no usage, and the restore says that the counts start at 0.
- **Removal.** Removing the server removes the files and the table. Uninstalling the tool only removes the table, because nobody
  would keep it right any more, and says that the volume is no longer enforced. The files and `darban-denied` stay.

#### When something is missing

| Missing | What still holds | `darban status` |
| --- | --- | --- |
| The connection events | The check counts, sets the quotas, and ends sessions. A new connection has no quota until the next check, and is not refused at connect. | a warning, with how to turn them on |
| The management interface | A session is counted when it ends, and a used-up user is refused at the next connection. No quota, and an open session is not ended. | a warning |
| nftables, or the table does not load | The count, the refusal and the end of the session, so up to five minutes over the limit. | a warning, while a user with a limit is connected |
| One answer of OpenVPN | The quotas in the kernel go on. The next check catches up. | nothing |
| The server stops suddenly | What the last check wrote. At most five minutes are lost, also at a reboot that ends the queue before it is read. | nothing |

Each warning is given only while a user has a volume limit.

#### The cost of the five-minute check

At most 253 clients are connected, since the VPN network is a /24. Measured parts, on the CI runners:

| Part | 253 users | 1,000 users |
| --- | ---: | ---: |
| The check today | 86 to 104 ms | 118 to 121 ms |
| Reading the files of usage, with 30 days | 16 to 25 ms (a quarter of the 1,000) | 62 to 100 ms |
| Writing those of 253 connected users, 16 at a time | 26 to 60 ms | the same |
| Replacing the table with 253 quotas | 11 to 15 ms | the same |

With the start of the added processes and the question to OpenVPN, about 0.2 to 0.35 s. The Scale run measures the whole, and its limit
is one second. A slow disk makes the writes longer; only the usage lock waits for them.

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
`P2`...; such an add-on is refused for a suspended user. Everything is checked under the CA lock before any certificate is issued, and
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
profile (as menu 4 revokes a client), and remove one (revoked first when it is still active). `c` shows the table of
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

Until version 1.1 the job started `darban-core` for each event, to write one line to the log, and each of them read the whole log. In CI,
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
