# Changes to the contract

Until `v2.0.0`, every change to something that already exists in `api/v1` is written here: the date, what changed,
and why. The core decides, and every program that connects follows. Additions are written here too. After `v2.0.0`
the contract only grows (README.md).

## 2026-12-06

- The first contract (G8a, #147): the frame, the types of the 96 verbs of the policy table, the table of error
  codes, and the examples.
- `shares.list` and `shares.end` (#148) are verbs, next to `shares.create`.
- G8b (#112), the frame of `darban-core api`: two codes are added, `request_id_used` (DRB-CORE-206) and
  `request_pending` (DRB-CORE-207), for a `request_id` used again (docs/design/machine-api.md). `channel_not_allowed`
  (DRB-AUTH-302) and `quota_exhausted` (DRB-LIM-301) are raised now; `core_unavailable` (DRB-CORE-501) is the web
  panel's to raise when the socket does not answer. `bad_request` (DRB-CORE-101) also covers a request whose parts do
  not fit the way it came in (a session sent by the bot, an actor sent by the panel, a password again with a verb
  that does not need it, a command of the SSH client). `Response.Until` is also set by `request_pending`. No code,
  name or type changed. These are additions.
- G8c (#148), the verbs: one code is added, `not_servable` (DRB-USER-206), for a profile no route hands out because
  its user is suspended or the profile is not active (H4); `user_expired` (DRB-USER-201) is raised now, by
  `internal/users.ErrEnded`, for a user whose days have ended. `engine_busy`, `engine_unreachable` and
  `engine_timeout` are raised now by the verbs that ask OpenVPN, and `profile_in_use` and `no_store` by the verbs of
  the users store. The ID of a share in `shares.list` and `shares.end` is the link's 64-hex key; a share made before
  G8c has no transport of its own and shows the server's. `events.since` gives `next`, the last sequence number it
  examined, so the next call starts after it even when no event of that page was the caller's. Every session, event
  and usage record carries `node` (`local`) and `engine` (`openvpn`). A revoke whose CRL was not published is
  `partial`, never `failed` (B4-05). No code, name or type changed. These are additions.

## 2026-12-07

- G15 (#122), the jobs: a fifth state, `interrupted`, is added to the job states (`JobInterrupted`). A job that was
  queued or running when the server restarted, or whose process ended without saying how, is read as `interrupted`,
  never as `done`. A reader that knew four states sees a value it did not know, so a panel treats any state but
  `queued` and `running` as the end of the job. No field of `Job` changed. The row `busy` (DRB-CORE-201) is raised
  now, by `internal/jobs.ErrBusy`; its code and meaning are the same. This is an addition.
- G16 (#123), plan, apply and confirm: `plan_stale` (DRB-NET-202) and `confirm_expired` (DRB-NET-203) are raised
  now, by `darban settings apply` and `darban settings confirm`, and `port_in_use` (DRB-NET-201) by a plan of a port
  another program holds; their codes and meanings are the same, only their "reserved" notes changed. `SettingsPlan`'s
  `sessions_cut` is the number of clients connected now; the core gives no number when OpenVPN's management interface
  cannot say, and G8b reads that as unknown. No type changed.
- G17 (#124), every setting through the machine interface: `settings.get`, `settings.set` (group 2), `settings.plan`,
  `settings.apply`, `settings.confirm`, `settings.pending`, `dns.lists`, `dns.refresh` and `geo.refresh` have
  handlers. One schema in `internal/settings` checks a setting for the menu and for the interface alike. `Setting`
  gains `hint`, set on `server_address` when it holds an IP address, since a DNS name lets the server move without
  new profiles. `SettingsPlan`'s `sessions_cut` is now nullable (`*int`): null when OpenVPN cannot say how many
  clients are connected. A plan's `where` may now be `config` (the settings file) or `domain` (the server address)
  as well as `server.conf` and `nat`; its new keys are `udp_port`, `tcp_port`, `protocol`, `link_port`, `tcp_mss`,
  `server_address` and `restart`. `plan_stale`, `confirm_expired` and `port_in_use` are raised now through the
  interface; their codes and meanings are the same. `dns.lists` gives each list's `kind`, `downloaded` or `own`.
  `dns.refresh` refreshes every list that is on and refuses a request that names lists (`invalid`). No code is added
  or reused. The keys of the examples changed to match the schema. These are additions, except `sessions_cut`, whose
  type widens.

## 2026-12-10

- The outcome of a request after it acted (follow-up to #112 and #148). Nothing that changed the server, or may have, is
  `failed` any more: it is `partial`, with one of three new values of `what`. `outcome`: whether the request was done is
  not known, because the command it ran stopped without an answer; look at the state before asking again. `result`: it
  was done, and its result could not be read, so `result` holds only what is known (a `User` with its `id` alone, an
  empty `Settings`, a `Share` without `url`, a `JobRef` without `job`, an `Applied` with `deadline` 0). `session`: the
  profile is revoked and a connection of it may still be open (`profiles.revoke`), or the password is set and no session
  was opened (`auth.setup`, with an empty `token`). These answers were `internal`, or, for an open connection, `ok`.
- The `request_id` of a request that ended with `outcome` answers `request_pending` without `until`. `request_id_used`
  also covers a request whose response is not kept any more, and `unavailable` a server with too many requests whose end
  is not known. No code, name or type changed, and no status is added.
- `port_share` (follow-up to #123 and #124) is a setting: `settings.get` shows it, `yes` or `no`, and `settings.plan`
  takes it, in group 3. `SettingsPlan` gains two optional fields, `links_open`, the links open now, and `links_move`, true
  when the change gives links another address, so that those open now may stop opening. `Pending` gains `links_move`: a
  link made while that change waits may stop opening if it is rolled back. A field that is absent is not known, or false.
- `Setting`'s `restart` is now false for `link_port`, `server_address` and `tcp_mss`, and the `sessions_cut` of a plan of
  these alone is 0: OpenVPN does not restart for them any more. `port_in_use` and `unavailable` can now also answer
  `settings.apply`, when a port was taken or the certificate ended after the plan was made, and `settings.confirm` is
  `partial` when what starts the link page at boot is left in neither state. No code, name or type changed.
- `link_cert` (follow-up to #123 and #124) is a setting: where the certificate of the link page comes from,
  `letsencrypt` (the one this tool got), `tool` (one another tool got on the server), `own` (the owner's own files, given
  once over SSH) or `self` (self-signed). `settings.plan` takes it, in group 3, with `restart` false. It takes no path, and
  no answer ever has one. `Setting` gains the optional `sources`, for `link_cert` only: each of the four (`SettingSource`:
  `value`, `available`, and `reason` when it is not available). `reason` is `not_set`, `missing`, `unreadable`, `ended`,
  `key_mismatch`, `wrong_address`, `not_trusted`, `none_here` or `no_address`; show any other word as "cannot be used". An
  absent `sources`, or an empty `value`, is not known. A source that is not available is refused by `settings.plan` with
  `unavailable`, and by `settings.apply` when it stopped being so after the plan was made.
- `SettingsPlan` gains the optional `cert_mismatch`: the plan changes `server_address`, and the certificate of the link
  page is not for the new address. A plan's `where` may now be `links` too, with the fields `link_cert`, `valid_until` and
  `certificate`. No code, name or type changed.
- `cert.get` (follow-up to #122, #123 and #124) is a verb: no parameter, a `JobRef`, as `dns.refresh`. Its job gets this
  tool's Let's Encrypt certificate for the server address, or renews it when it is due, and keeps it ready; the links keep
  theirs until `link_cert=letsencrypt` is planned, applied and confirmed. Its scope is `network` and its roles owner and
  operator, as `settings.plan` and `settings.apply`. Its job has 3 steps: 1 the client is made ready, 2 Let's Encrypt is
  asked, 3 it is ready; a step that is not needed passes at once, so there are always three. It ends within 300 seconds.
  `busy` answers it while another job runs.
- `Job` gains the optional `facts`, an object of strings: what the job found, by name. `cert.get` gives `address`; when
  `done`, `outcome` (`new`, `renewed` or `present`, one that was here and not due, with nothing asked), `valid_until` (an
  epoch) and `counted` (`yes` when it is one of the 5 new certificates a week Let's Encrypt gives an address, as this
  server counts); when `failed`, `reason`: `port_80_taken` (code `conflict`), `unreachable`, `rate_limited` (with
  `retry_after`, an epoch, when Let's Encrypt gave it), `client_install`, `time_out`, `no_address` or `not_kept` (the
  others are `unavailable`). Show any other word as a failure without a reason. The refusal of `link_cert=letsencrypt`
  now also names `cert.get`. No code, name or type changed.

## 2026-12-13

- G15 (#122), the jobs: a sixth state, `partial`, is added (`JobPartial`): the job did part of what it was for, so
  something changed and something did not. `result` holds what was done, `error` what was not, and `code` is empty.
  `failed` now means that nothing was changed. `jobs.list` filters by it, and a panel already treats any state but
  `queued` and `running` as the end. `Job` gains the optional `actor`: who started it, `root`, `person:ID`,
  `service:NAME`, or for a job of the command line the user that ran sudo. A job asked for while the tool was being
  updated is refused (`internal`), as the other writers refuse it. No code, name or type changed. These are additions.

## 2026-12-14

- G23 (#133), the agents' credit: `agents.credit_get`, `agents.credit_ledger`, `agents.credit_add`, `agents.set_cap` and
  `agents.set_plans` have handlers, and so do `plans.list` and `plans.get`. An agent's `plans.list` and `plans.get` show
  only the plans the owner opened for them; any other plan is `not_found`. `Plan`'s `cost` is filled now: the plan's
  cost in units, absent for a plan without one; an agent can be opened only plans with a cost. `agents.credit_add` by
  `sales` must send a `request_id`, the order ID of the payment, which the ledger keeps for ever: the same order again
  answers the entry already there and adds nothing, also after the frame forgot the request; the same order with another
  agent or other units is `conflict`. `insufficient_credit` (DRB-CRED-301) and `agent_cap_reached` (DRB-CRED-302) are
  now raised by the store (`internal/users`); the verbs that sell come next. A credit file that is full answers
  `unavailable`. `CreditEntry`'s `by` is `root`, `sales` or a person's ID. A person who is not an agent has no credit:
  `not_found` (DRB-CRED-204). No code, name or type changed. These are additions.

  ```json
  {"verb": "agents.credit_add", "request_id": "order-20261214-1", "actor": {"service": "sales"},
   "params": {"agent": "9d3a7e1f5b2c48d6a0e4f7b1c3d5e826", "units": 40}}
  ```

  answers, the first time and every time after:

  ```json
  {"request_id": "order-20261214-1", "status": "ok", "result": {"entry": {"id": "f0e1d2c3b4a5469788796a5b4c3d2e1f",
   "time": 1796083200, "agent": "9d3a7e1f5b2c48d6a0e4f7b1c3d5e826", "kind": "added", "units": 40, "by": "sales",
   "order": "order-20261214-1"}, "credit": {"agent": "9d3a7e1f5b2c48d6a0e4f7b1c3d5e826", "balance": 140, "cap": 40,
   "active_users": 12, "plans": ["3e7b1d9f2a4c46e8b0d5f3a7c9e1b240"]}}}
  ```

- G23 (#133), an agent's sale: `users.create` has a handler. It runs `darban user create` for the caller, so the users'
  store checks again, under its lock, what that caller may make. An agent sells only their own user (`owner` empty or
  themselves; another person is `not_found`), from a base plan opened for them (any other plan is `not_found`), with
  the plan's values only (`volume`, `duration`, `reset` or `start` given is `invalid`) and at most as many `profiles` as
  the plan gives (at least one). The plan's cost is taken from their units when the user is written: a balance short of
  the cost is `insufficient_credit` (DRB-CRED-301), a full cap `agent_cap_reached` (DRB-CRED-302), and either issues
  nothing. The owner, operators and `sales` take no units; a user they make for an agent counts toward the agent's cap.
  `profiles` gives each profile's name; the user is made with the first, and each further one is added as
  `profiles.add` adds one: one that could not be added is a `partial` with `what` `profile`. A certificate the CA
  signed whose issue then failed is `partial`, never `failed`: `what` `profile`, its ID, "the certificate is signed,
  and its user was not made"; the `result` is then a user with only the `name` given, and no units are taken. No code,
  name or type changed. These are additions.

  ```json
  {"verb": "users.create", "request_id": "r-3c9e",
   "session": {"token": "...", "channel": "local", "address": "127.0.0.1"},
   "params": {"name": "Sara", "plan": "3e7b1d9f2a4c46e8b0d5f3a7c9e1b240", "profiles": [{"name": "Phone"}]}}
  ```

  answers, when the agent's balance is short of the plan's cost:

  ```json
  {"request_id": "r-3c9e", "status": "failed", "error": "insufficient_credit", "code": "DRB-CRED-301",
   "detail": "insufficient_credit: user create"}
  ```
- G23 (#133), the add-ons: `users.addon` has a handler. It runs `darban user addon` for the caller, so the users'
  store checks again, under its lock, what that caller may do. An agent puts only an add-on opened for them (any other
  plan is `not_found`) on one of their own users, and pays its cost; the owner, operators and `sales` pay nothing, and
  then `cost` is 0 and `balance` null. The add-on's volume and days go on the user's limits as they are when it is
  written; a user with no volume limit, or no time limit, has nothing to add them to: `invalid`, and nothing is issued
  or taken. Each profile the add-on gives is a new certificate, named the next of P1, P2.... `if_version` is checked
  before anything is run. Certificates issued for an add-on that could not then be put on the user are a `partial` with
  `what` `addon` and the user's ID, and nothing is taken; `result` is then the user as they are. A full cap does not
  refuse an add-on. `darban user addon --json` writes a record of a new kind, `charge` (`entry`, `units`), when an agent
  paid. No code, name or type changed. These are additions.

  ```json
  {"verb": "users.addon", "request_id": "r-5a1d",
   "session": {"token": "...", "channel": "local", "address": "127.0.0.1"},
   "params": {"user": "7c1e9a3f5b2d48e6a0c4f8b2d6e1a3c5", "plan": "5b9d1f3a7c2e48b6a0d4f8c2e6a1b3d7"}}
  ```

  answers, for an agent with 140 units and an add-on of 3:

  ```json
  {"request_id": "r-5a1d", "status": "ok", "result": {"user": {"id": "7c1e9a3f5b2d48e6a0c4f8b2d6e1a3c5", "...": "..."},
   "cost": 3, "balance": 137}}
  ```

## 2026-12-15

- G10 part 1 (#114), `users.suspend` and `users.resume` are verbs, for the owner and operators as the policy table
  says; an agent gets `role_forbidden`. No type changed: both take a `UserRef` (with `if_version`) and answer a `User`.
  A suspension refuses every active profile of the user at connect, ends their open sessions, and removes their open
  share links at that moment (not at the next sweep), and revokes nothing. A resume lets the profiles that are not
  revoked connect again, within their time and volume, and brings no link back. A suspended user still counts toward
  an agent's cap. Suspending a user already suspended, or resuming one already active, changes nothing. A request
  whose status changed but whose session could not be ended (`what: "session"`), whose links could not all be
  removed (`links`), or whose refused-connection list could not be written, or is not read by a server whose
  connection events are off (`connect`), is `partial` with that `what`, never `ok` and never `failed`; the same
  request again finishes it. This is an addition.

- G10 part 2 (#114), the group actions `groups.suspend`, `groups.resume`, `groups.add_days` and `groups.add_volume` are
  verbs, for the owner and operators only (an agent, a viewer and a buyer get `role_forbidden`). No type changed. A group
  is 1 to 50 users, each by ID and once; 51, none, a repeated or malformed ID, or a value out of range is `invalid`
  before anything changes. They run under one lock, and `result.users` has an entry for each user in the order asked:
  `ok`, `partial` (done, with something left: a session, a link or the list of refused connections) or `failed` with its
  `error` and `code`. A user that fails does not stop the others. The whole response is `ok` when every user is `ok`,
  and `partial` when some are not, with `partial` naming what is left. A group counts against the person's rate limit as
  one request for each user, and is refused whole with `quota_exhausted` when the bucket is short. There is no group
  revoke and no group renew. This is an addition.

## 2026-12-16

- G18 part 1 (#125), the backups and the blocklist. One verb is added, `backup.download_part`, with its types
  `DownloadPartParams` (`download`, `offset`) and `DownloadPart` (`download`, `offset`, `size`, `data` in base64), and the
  constant `DownloadPartSize` (512 KiB): an answer is one JSON document of at most 1 MiB, so the bytes of a backup need a
  way out, and a backup of a large server is larger than one answer. Its row of the policy table is that of
  `backup.download`: the owner, no password again. `backup.now`, `backup.list`, `backup.download`, `backup.set_key` and
  `crl.fix` have handlers now; no field of theirs changed.
- `backup.download` was said to be served once. It is now read by `backup.download_part`, by the person who asked for it
  only, as often as they ask until `expires` (10 minutes); a person has at most four open, and a fifth ends their oldest.
  The next part starts at `offset` plus the length of `data`, and the last one ends at `size`; check the whole against
  `sha256`. A backup that was pruned meanwhile, or an ID past its time, is `not_found`, and a file that was replaced or
  damaged is `conflict`: begin again from `backup.list`. An offset outside the file is `invalid`. The rate limits are the
  usual ones: on `quota_exhausted`, wait until `until` and ask for the same offset. A part is not kept for a retry of its
  `request_id` (`request_id_used`): ask again without one, or with a new one.
- `backup.set_key`: a key that is not a public key of age, checksum included, or is a private key, is `invalid`, and is not
  repeated. The key that is already set changes nothing; its `changed` is 0 when it was set before the time was written
  down. No backup is made by it: offer `backup.now` next.
- `crl.fix`: a connection of a revoked client that could not be ended is a `partial` with `what` `session`, and links or
  files that could not be deleted one with `links`, as in `profiles.revoke`.
- `unavailable` (DRB-CORE-203) is answered to every verb that runs a command of `darban` on the users, their profiles, the
  backups' key or the blocklist while a restore is unfinished. Until now such a request finished the restore first, which
  may stop OpenVPN for minutes. The last word of `detail` says why: `restore_unfinished`, and for `backup.now` also
  `no_key` (no backup key is set) and `no_age` (the package age is not installed).
- No code is added, and no type changed. These are additions.
- G18 part 2 (#125), the restore. One verb is added, `restore.upload_part`, with its types `UploadPartParams` (`upload`,
  `offset`, `size`, `data` in base64) and `UploadPart` (`upload`, `received`, `expires`), and the constants `UploadPartSize`
  (512 KiB) and `MaxUpload` (32 MiB): a request is one JSON document of at most 1 MiB, so an opened backup needs a way in.
  Its row of the policy table is that of `restore.upload`: the owner, never from Telegram. The first part has no `upload`
  and begins one; each other part starts at `received`. Any other offset is `conflict`, except the last part again with the
  same bytes. While another person's upload is here the answer is `busy`, with `until`.
- `restore.upload` takes two more params, `size` and `sha256`, of the whole file, and both are needed: the core compares them
  before it gives the ID of the restore. Until now the verb had no handler.
- `restore.preview` has one more field, `unverified`: this server cannot know what was issued or revoked after the backup.
  `restore.run` has its own params type, `RestoreRunParams`: those of `restore.preview` and `accept_unverified`, false when
  it is left out. An unverified restore without it is `conflict`, and nothing was changed: show the owner what it means and
  ask for their yes.
- `restore.run` with any of `clashes` is `profile_clash` (DRB-BAK-201), which was reserved and is now answered.
- `ca_fingerprint` is taken in either case, with or without colons and `SHA256:`; `restore.preview` gives it back as the
  diagnostics show it, with colons and without `SHA256:`. The example had that prefix.
- `status` has one more field, `restore`: the unfinished restore, with `id`, `state` (`open`, `committed` or `undoing`) and
  `created`, or null. `restore.resume` and `restore.rollback` take that `id`, not the one of `restore.upload`.
- The last word of `detail` says why a backup is refused: `other_ca`, `bad_backup`, `older_than_ca`, `users_unread`,
  `not_set_up`, `upload_gone` or `restore_unfinished`; and for `restore.resume` and `restore.rollback` `no_such_restore`,
  `undoing` or `committed`.
- No code is added. These are additions.
- G18 part 3 (#125), the updates: `update.list`, `update.run` and `update.rollback` are built. `update.list` has two more
  fields: `state`, what the last check of the official releases found (`new`, `current`, `limited`, `offline`, `bad`, `off` or
  `unknown`), and `checked`, when a check last worked, 0 for never. Without them an empty `offered` would read as "up to date"
  on a server that cannot reach GitHub, or that does not look. The core asks GitHub at most once an hour, whoever asks here.
  `published` is 0 when it is not known.
- `update.run` takes only the version `update.list` offers: any other is `not_found`, with the word `not_offered`.
  `update.rollback` is `data_format_newer` (DRB-UPD-201), raised now, when the version kept cannot read the data, `not_found`
  with `no_previous`, `conflict` with `change_waiting`, or `unavailable` with `restore_unfinished`.
- No code is added. These are additions.
- #227, the core sells nothing. The owner decided on 2026-12-16 that the core has one job, running the VPN server; a shop, a
  bot and a web panel are programs of their own that use it (docs/design/core-boundary.md). What follows was never in a
  release, and is removed now because nothing of `api/v1` is removed after `v2.0.0`. What another program can use again is
  listed in docs/design/work-for-other-programs.md.
  - Removed verbs, with their types and examples: `agents.credit_get`, `agents.credit_ledger`, `agents.credit_add`,
    `agents.set_cap`, `agents.set_plans` and `buyers.create`, since selling and customers are a shop's; `telegram.link` and
    `telegram.bind`, since which chat account is whose is the bot's; `panel.update`, since the panel updates itself.
  - Removed roles: `agent`, `buyer` and `sales`. They were parts of a shop. The roles are `owner`, `operator` and `viewer`.
  - Removed from the frame: `actor`, with its type, and the channel `telegram`. They were the bot's way in. A request that
    has `actor` is refused as any unknown key is (`bad_request`). #134 gives every program a way in of its own.
  - Removed fields: `telegram` of a person and of `persons.add`, for the same reason; `cost` of a plan, of `plans.create`
    and of `plans.update`, since the shop keeps the price by the plan's ID; `owner` of a user and of `users.create`, since it
    named an agent or a buyer.
  - `users.addon` answers a `User`, as the other verbs of a user do, and no longer `Addon` with `cost` and `balance`: nobody
    pays here. What it adds, and its checks, are the same.
  - Codes: none is removed or renumbered. These are retired, never raised again and never used for something else:
    `never_from_telegram` (DRB-AUTH-305), `link_expired` (DRB-PERS-202), `telegram_in_use` (DRB-PERS-203), the `not_found` of
    the area CRED (DRB-CRED-204), `insufficient_credit` (DRB-CRED-301) and `agent_cap_reached` (DRB-CRED-302).
- The repository is `MohZeh/Darban-VPN` since 2026-12-16, and the Go package is `github.com/MohZeh/Darban-VPN/api/v1`. A program
  changes its import path when it moves to a commit that has this line; a commit before it keeps the old path. No request
  and no answer changes.
- #228, no engine is assumed. The owner decided on 2026-12-16 that the core is not tied to OpenVPN for ever. No second engine is
  built, but nothing of `api/v1` changes after `v2.0.0`, so what assumed OpenVPN changes now:
  - `User` has no `engine` any more. Each profile has its own, as before, so one user can later hold profiles of two engines.
  - `ca_id` of a `Profile` moves into a part of its own, `"openvpn": {"ca_id": "..."}`, since only OpenVPN has one. The part is
    absent when there is nothing to say, as `ca_id` was: a client made before v2.0 has none.
  - `Share` and `ProfileFile` have two more fields, `engine` and `file_type`, so a program knows what it hands out. The type is
    `ovpn` (`FileTypeOVPN`) for every profile of `openvpn`.
  - A program ignores a key it does not know in an answer, and skips a profile whose `engine` it does not know (README.md).
  - No request changes, and no code is added. `engine` of a session and of an event stays as it was. How a program asks for a
    profile of another engine is decided with that engine, as an optional field.
- `users.add_days`, `users.add_volume`, `users.expiring` and `profiles.download` have handlers now (#134); they were in
  the contract without one. `CertificateEnd` has one more field, `user`: the ID of the user who holds the certificate,
  empty when none does. No code is added, and no request changes.
- #134 part 1 (G24), every program has a key of its own. Until now the interface knew one caller besides root. Programs are
  services, which act for themselves, and consoles, which persons sign in through (docs/design/program-access.md).
  - The frame has `program`, with the `key` of the program. **Every request over the socket needs it**, and root over sudo
    sends none. The owner makes the key with `programs.add`, or root with `darban-core programs add`.
  - Added verbs, with their types: `programs.list`, `programs.get`, `programs.add`, `programs.set_access`,
    `programs.new_key`, `programs.disable`, `programs.enable` and `programs.remove`, for the owner and root. `add`,
    `set_access`, `new_key` and `remove` need the password again. The key is in the answer of `add` and `new_key` only, and is
    not kept for a retry.
  - Added codes: `program_refused` (DRB-AUTH-308), for no key, a wrong one, or one of a program that is disabled or removed;
    and `program_not_allowed` (DRB-AUTH-309), when the kind, the scopes or the reach of the program do not allow the verb.
    `channel_not_allowed` (DRB-AUTH-302) is retired: each program has scopes of its own, in place of one ceiling for all.
  - A console that sends a verb without a session gets `program_not_allowed`, where it was `bad_request`.
  - A session works only through the console it was opened through, and ends when that console is disabled, removed or given a
    new key.
  - `hello` and `whoami` have `program`, the program that asks: its name, kind, scopes and reach, never its key. For a service,
    `whoami` has no `person`, and `role` is empty.
  - `hello` lists the same verbs as `whoami`. Until now it left out those that need the password again.
  - An audit entry has `program`, the ID, and `audit.list` filters by it. Its `channel` is `root`, `person`, `program`, or `-`
    when the program was not known. The `actor` of a job may be `program:ID`.
  - `persons.add` and `persons.add_owner` take `setup_code`, where the name was `setup_link`: the core gives a one-time code,
    and knows no page it could link to. The answer has `setup`, as before.

## 2026-12-17

- Every verb marked built has a handler now. These were in the contract and answered `not_available`: `users.list`,
  `users.get`, `users.rename`, `users.set_volume`, `users.set_duration`, `users.set_start`, `users.set_reset`,
  `profiles.rename`, `profiles.remove`, `plans.create`, `plans.update`, `plans.remove`, the nine `persons.*`, and the six
  `account.*`. `hello` and `whoami` list them. No type and no field changes.
  - `if_version` that is not the version now is `conflict` (DRB-CORE-202). The text of `UserRef` said `version_conflict`,
    which no verb ever answered. That row (DRB-USER-202) stays reserved.
  - The first sign-in code of `persons.add` and `persons.add_owner` is in the answer only, and is not kept for a retry: a
    retry with the same `request_id` is `request_id_used`.
  - `plans.create` of a base plan takes `reset` `never` and `start` `first` when they are left out. `plans.update` with no
    value to change is `invalid`.
  - `users.set_start` also takes `created`: the duration starts when the user was made. The user then shows `at`, with the time.
  - `profiles.remove` may be `partial` with a new value of `what`, `profile`: it is revoked and still listed, and the same
    verb again finishes it. `persons.*` and `account.*` may be `partial` with `session`.
  - `account.sessions_end` takes either `session` or `others`. Both, or neither, is `invalid`.
  - The password and the code of `recheck` are checked once, before the `request_id`. So a retry of a verb that needs them
    needs a new code when TOTP is on, and after `account.password` the new password.
- The users of each program, a cap on them, and requests that act once (#134, part 2):
  - `User` has `program`, the ID of the service the user belongs to. It is left out for the server's own user and for one
    whose program was removed. `users.list` takes `program`, an ID, as a filter.
  - A new verb, `users.assign`: the owner gives a user to a service or, without `program`, to the server.
  - `programs.add` and `programs.set_access` take `max_users`, the most active users of a service; 0 or left out is no cap, and
    a console has none. `Program` shows it. `whoami` of a service and `programs.get` also give `active_users`, which is left out
    when it cannot be told.
  - `users.create`, `users.add_days`, `users.add_volume` and `users.addon` take `reference`, 1 to 64 letters, digits and
    `. _ : -`. The same request again with it changes nothing and is `ok`, for as long as it is kept (2026-12-28).
  - Two codes are added: `user_limit_reached` (DRB-USER-302), a service at its `max_users`, and `reference_used`
    (DRB-USER-207), a reference that named another request before.

## 2026-12-18

- The ways in of programs (#134, part 3). No verb, type or code is added.
  - The core installs `darban-api.socket` and `darban-api@.service` itself, not enabled; root opens them with
    `darban programs access local` or `remote`. The socket cuts a peer whose request does not come whole within 30 seconds,
    or that reads nothing of the response for 60 seconds.
  - Over SSH, a program signs in as `darban-api` with a key of its own, which runs `darban-core api --connect`: one
    request on standard input, one response on standard output. When the socket does not answer, `--connect` prints the
    response `core_unavailable` (DRB-CORE-501) itself.
  - `Program` of the store may hold `ssh_keys`; the interface does not show them. A change of a program may be `partial`
    with a new value of `what`, `ssh`: it is saved, and the SSH keys could not be written again.
- The programs in a backup (#134, part 4): `RestorePreview` gives `programs`, how many programs the backup holds. A backup
  holds `programs.json` as it is: the hashes of the keys and the SSH public keys, never a key. This is an addition.

## 2026-12-19

- The time of a user (G21, #131). No verb and no code is added.
  - `User` has `time`, where its days stand: `waiting` for the first connection, `running`, or `ended`; it is left out for a
    user with no duration. `ends` is when the days end, or ended, in seconds since the epoch; it is left out while they wait.
  - `started` is recorded at the first accepted connection, only for a user with a duration. Days given to a user who had
    none wait for the next connection, so `started` goes then.
  - At the end the user is refused at connect, and their sessions end, within five minutes. `users.set_duration`,
    `users.set_start`, `users.add_days`, `groups.add_days` and `users.addon` act on that at once, so they may be `partial`, with the
    values of `what` that `users.suspend` has: `connect`, `session` and `links`.
  - `profiles.add` for a user whose time is up is `user_expired` (DRB-USER-201). `users.set_start` takes no time after the year 9999.

## 2026-12-22

- The overview (G22, #132). `overview.addresses`, `overview.attention` and `overview.health` have a handler now. Their types
  changed first, so that a second engine or a second network needs no change of a field:
  - `Addresses` is `networks`, one entry (`NetworkAddresses`) for each VPN network: `engine`, `cidr`, `size`, `free` and
    `addresses`. Before, `cidr`, `free` and `addresses` were those of one network. `free` is null, and `addresses` empty, when the
    engine cannot say who is connected.
  - The state `assigned` of an address is gone: nothing on the server knows of an address that a profile keeps while it is not
    connected. `server`, the server's own address, is new.
  - `Attention` has `more`, how many items are left out past 100, and `unread`, the kinds of which something could not be read.
    An item has `name`, what a person calls the object, and `ended`.
  - The setting `user_ending_days` is new: from how many days before their end `user_expiring` lists a user, 1 to 30, 3 when it
    is not set. It applies at once (`settings.set`). `users.expiring` keeps its own `days`.
  - The kind `first_password` is gone: it was about a web panel, not the core. `user_volume` stays, and is not given yet: it
    comes with the history of the usage (G21).
  - `Health` has `engines`, each with whether it runs, where it had `openvpn`; `networks`, the free addresses of each, where it had
    `free_addresses`; `sessions`, null when it is not known; `link_service` as `idle`, `running`, `failing` or `unknown`, where it was true or
    false, since the service runs only while a link is open; and `problems` as objects, `code` and `level`, where they were strings.
- A new verb, `persons.enable`: an owner lets a disabled person act again, with the role, the password and the
  second factor they had. It takes and gives what `persons.disable` does, needs `recheck`, and brings no old session back.
  Enabling a person who is not disabled changes nothing and is `ok`. This is an addition.

## 2026-12-25

- The volume of a user (G21, #131). One code is added, `volume_used_up` (DRB-USER-208). No verb is added.
  - `User` has `used`, the bytes all its profiles moved in this period, download and upload together, as the engine counts them. It
    is null when it cannot be read. `left` is what the limit leaves, left out without one; `used_up` is true once nothing is left;
    and `resets` is when the period ends, left out with the reset `never`.
  - Once the volume is used up the user is refused at connect, and their sessions end, within five minutes. `status` stays as it is.
    `users.set_volume`, `users.set_reset`, `users.add_volume`, `groups.add_volume` and `users.addon` act on that at once, so they may
    be `partial`, with the values of `what` that `users.set_duration` has: `connect`, `session` and `links`.
  - The first limit of a user who had none counts from that moment: `used` is 0 then. Any other change keeps it.
  - `profiles.add`, and every way to hand out a profile, is `volume_used_up` for such a user. They still count for `max_users`.

## 2026-12-26

- The history of the usage (G21, #131). `usage.server` and `usage.user` have a handler now.
  - `ServerUsage` has `unread`: of how many users the usage could not be read, so their bytes are missing from `hours`.
  - `hours` and `days` have one entry for each period that was asked for, the oldest first and the running one last, also where nothing
    was counted. All 24 hours, or all 30 days, when the request does not say how many; more than that is `invalid`. Both are of UTC.
  - `period_start` of `UserUsage` is left out while nothing was counted.
- `overview.attention` gives `user_volume` (#132): an active user who has used 90% of their volume or more. `time` is when the
  count starts again, left out with the reset `never`; `ended` is true once the volume is used up.
- The setting `user_volume_percent` is new: from what part of their volume `user_volume` lists a user, 50 to 99, 90 when it is not
  set. It applies at once (`settings.set`).
- The renewal of a user (G10, #114). `users.renew` has a handler now. No verb and no code is added.
  - Its params have `remaining`, `fresh` or `add`: what becomes of the days and the volume that are left. Left out, the setting
    `renew_remaining` holds. They have `reference` too, as `users.add_days` has it. Without a plan both `volume` and `duration` are
    needed.
  - `User` has `renewal`, the last renewal: `time`, `remaining`, and the `days` and the `volume` that were carried over. The days are in
    `duration`; the volume is not in `volume`, since it counts in the first period only.
  - `User` and `UserUsage` have `carried`, how much of that volume counts now, left out when it is nothing. `left` has it in it.
  - It acts at once on who may connect, so it may be `partial`, with the values of `what` that `users.set_duration` has.
- The setting `renew_remaining` is new: `fresh`, which it is when it is not set, or `add`. It applies at once (`settings.set`).
- A new verb, `users.delete`: it deletes a user for good, with access as `profiles.remove` has it. It takes `user` and `if_version`, and gives `id`. Every
  certificate of the user is revoked first, and the user goes last, so a deletion that stopped is `partial`, with one new value of `what`: `user`, the user is still
  listed, and the same verb again finishes it. The others are `crl`, `links`, `profile` and `session`. No code is added. This is an addition.
  - Afterwards the user is `not_found` for every verb, `reference` of their `users.create` makes a new user, and `events.since` gives their events only to who
    reaches every user. `usage.server` keeps the bytes of their last 24 hours.

## 2026-12-28

- A `users.create` asked again with its `reference` is `partial`, with the part `profile`, when the user has had fewer profiles than
  the request asks for: the first request stopped between them. It was `ok`. The profiles revoked or removed since count, so a user
  who lost one later is still `ok`. Nothing is added by the retry: add the rest with `profiles.add`. The other verbs that take a
  `reference` stay as they were: each writes its change whole.
- `audit.list` answers any `page` past the end with no entries and the right `total` and `pages`, as `users.list` does.
- A `request_id` of a verb that only reads is not kept. The same request asked again runs again, and answers with what is there
  now; it was answered with the first response for 24 hours, or with `request_id_used` for `backup.download_part`. A read never
  answers `request_pending` or `request_id_used` any more. A program changes nothing.
- A request nested deeper than 64 levels is `bad_request`. No request of the contract comes near it.
- A change that was written, and that the disk did not confirm, is `partial` with the part `outcome`. It was `failed`.
- A new upload of a backup deletes the earlier one of the same person only once it has begun. One that is refused, or fails,
  leaves the earlier one as it was. The room the earlier one holds counts as free.
- The text says how long the two IDs of a request are kept. Nothing about it changed.
  - `reference` is kept in the record of the user. A user keeps the last 1,000. They go with a deleted user, and after a restore
    they are as old as the backup. After that the same request acts again.
  - `request_id` is kept for 24 hours, but at most 20,000 are kept for all programs together. When they are full, the oldest that
    ended go first. One that is pending is never dropped to make room.
- `profiles.download` needs the scope `manage`; it was `read`. The file holds the private key of the profile. A program with `read`
  alone gets `program_not_allowed`, and `hello` does not list the verb for it. The roles are the same: owners and operators.
- `restore.run` and `persons.set_role` need `recheck` through a console, as `persons.add` does: without it they are
  `reauth_required`, and nothing is done. No service may use either, as before.
- While a restore is unfinished, the verbs that change `persons.*` or `programs.*`, `account.password`, `account.totp_enroll`,
  `account.totp_confirm`, `account.totp_disable` and `auth.setup` are `unavailable`, and `detail` ends with
  `restore_unfinished`. They were `ok`, and the end of the restore replaced what they had changed. They are taken again once the
  restore is committed, finished or undone. `auth.login`, `auth.logout`, `account.sessions_end` and reading go on. No code is added.
- After a change of a person, a program or the own account that the disk did not confirm (`partial`, with the part `outcome`),
  the sessions it ends are ended and the SSH keys are written again, as after any other. `result` holds the verb's result: the key,
  the code or the session that is shown once. When the sessions could not be ended either, the part `session` is there too.
  `auth.login` and the use of a session go on, and are `ok`.
- The release that was to be `v1.1.0` is `v2.0.0` (the owner, 2026-12-28), and the Go package is
  `github.com/MohZeh/Darban-VPN/v2/api/v1`, since Go asks for `/v2` in the path of a module from its version 2 on. A program written
  in Go changes its import path when it moves to a commit that has this line. The contract is the same: it stays version 1,
  `hello` answers `"api": "v1"`, and no request and no answer changes. What this file said of `v1.1.0` it now says of `v2.0.0`.
