# Jobs and the order of the locks

Long work, such as refreshing the lists, a backup, a restore, getting a certificate or an update, takes longer than one
request, and an update replaces the files of the tool that runs it. The core keeps it as a **job**: the caller starts
it, gets an ID, and reads its state with `jobs.get` and `jobs.list` (api/v1) later, from the same process or from another,
whatever restarted in between. G15 (#122) builds the runner and its command line, `darban job`; the verbs of the machine
interface are wired to it in G8b and G8c.

## The kinds

| Kind | Runs | Steps |
|---|---|---|
| `geo.refresh` | `act_update_lists`: the list of each blocked country | one for each country |
| `dns.refresh` | `act_update_name_lists`: each name list that is on | one for each list |
| `backup.now` | `act_backup_now` | 1 |
| `cert.get` | `act_cert_get`: gets this tool's Let's Encrypt certificate, or renews it when it is due, and keeps it ready; the links keep theirs | 3: the client is made ready, Let's Encrypt is asked, it is ready |
| `update.run [version]` | `act_update_install`, for the latest release when no version is given | 1 |
| `update.run --offered VERSION` | the same, of the version the machine interface offered, and only while the official release still offers it | 1 |
| `update.rollback` | `act_update_rollback`: the version the latest update replaced, put back by `act_restore_previous` | 1 |
| `restore.run FILE --ca-fingerprint SHA256 [--accept-unverified]` | `scr_restore_from`, as `darban restore` runs it | 4: the backup is checked, the new folders are staged, the swaps and the commit, the cleanup |
| `restore.run --upload ID --ca-fingerprint SHA256 [--accept-unverified]` | the same, of a backup the machine interface uploaded; the upload is deleted however the job ends | 4 |
| `restore.resume`, `restore.rollback` `[--restore ID]` | `act_restore_resume`, `act_restore_rollback`; with an ID, of that restore and no other | 1 |

A job runs an existing `act_` function. It is not a copy of its logic: the menu, the commands and the jobs share one.
The restore job is the restore of `darban restore`, with its checks, its journal (`restore.journal`) and its rollback;
the only difference is that nobody is asked, so `scr_restore_from` takes `--confirmed` and `--accept-unverified`, which
it refuses unless it runs as a job. The one who starts the job has said yes, and a restore that cannot know what was
revoked after the backup is refused unless they said so too.

## cert.get: getting the certificate apart from using it

Up to v1.1 `cert.get` ran `act_link_cert_set <address> letsencrypt`: it got the certificate and put it in use at once,
and a refusal by Let's Encrypt ended it `done`. It now only gets it, so that a change of `link_cert` spends its 120
seconds on checking, not on the network: `le_cert_get` runs certbot or acme.sh and ends with the files in their own
folder (certbot's live folder, or acme.sh's folder for the links). It makes, switches and serves no pair of the links,
starts or reloads no service, and takes no CA lock. `link_cert=letsencrypt`, planned, applied and confirmed, then puts it
in use. The menu calls both, one after the other (`get_trusted_cert_now` is `le_cert_get` then `le_cert_use`), with the
same screens and texts as before; its refusal is now a failure there too, and records no setting.

- **The address** is read once, at the start. The certificate is for that address, which the end says (`address`), and
  a plan checks it against the address of its own moment (`link_cert_choice`), so an address changed meanwhile can only
  make it not chosen, never wrong.
- **One that is here** (certbot's or acme.sh's, for this address, valid for as long as a link lasts, with more than a
  third of its life left, as certbot and acme.sh count it) ends the job at once: `present`, nothing asked, none of the 5
  used. So two starts in a row never use two; the job lock allows one at a time.
- **A renewal** reaches the links when they use this tool's certificate, through certbot's hook or acme.sh's reload
  command (`darban reload-links`), also when the job asked for it. When they use another one, nothing moves:
  `reload_links_locked` reloads no service for a pair that did not change unless the links use this tool's certificate.
  While a change of settings waits the hook puts it off with its mark, as for any renewal.
- **The deadline** is one, `CERT_GET_LIMIT` (300 seconds) for the whole job. What goes over the network runs under
  `timeout` with what is left of it (`cert_limited`); `timeout` stops its whole process group, so certbot's or acme.sh's
  listener goes with it and TCP 80 is free again. This tool opens no firewall rule for the request (its input chain
  accepts), so none is left to close. dpkg is never stopped, since that leaves apt broken: the packages are downloaded
  first, under the deadline, and the install (`--no-download`) starts only while `CERT_INSTALL_NEED` (120 seconds) is
  left, 60 for dpkg and 60 for the request; apt's wait for its lock (`DPkg::Lock::Timeout`) is what is left minus those
  120 seconds, never more than 120. The job may outlast the deadline only by a dpkg that was given its 60 seconds and
  took longer, and by the five seconds `timeout` gives before it kills. The snap is asked for without waiting
  (`snap install --no-wait`) and watched until 30 seconds before the end; a change not done by then is aborted in
  snapd, which undoes it, and is waited for in those 30 seconds. Only a change of this job that ended `Done` is
  recorded as this tool's certbot; one undone, or still going, is not.
- **Effects.** An installed client is no effect of the job: it is preparation that a retry finds and does not repeat,
  and Remove everything knows it (`record_added`). A failed job that installed one is `failed`. A certificate that
  Let's Encrypt issued is the effect: the job then ends `done`, except when acme.sh got it and could not put it in its
  folder, which ends as `Done in part` (`ACT_PARTIAL`), the way of every kind, and the next start puts it there without
  a new request. A request stopped by the deadline counts nothing, as this server counts only what it has.
- **Facts.** A job may say what it found by name, `facts` of `jobs.get` (`darban-core job fact`), for outcomes its result
  and code do not tell apart; a job without any has none. `cert.get` gives `address`; when done, `outcome` (`new`,
  `renewed` or `present`), `valid_until` (an epoch) and `counted` (`yes` when it is one of the 5 a week, as this server
  counts); when failed, `reason`: `port_80_taken` (code `conflict`), `unreachable` (Let's Encrypt could not reach the
  server: its firewall or its address), `rate_limited` (with `retry_after`, an epoch, when Let's Encrypt gave one),
  `client_install`, `time_out`, `no_address` (no public address), `not_kept`; each of these is `unavailable`. A program
  shows any other word as a failure without a reason. No text of a step or of the end names a path or a key, and what
  certbot or acme.sh said is never passed on as it is.
- **A job stopped half way** (its process killed, or a restart) is `interrupted`, as any job, and the next start works:
  certbot's and apt's locks go with their processes, a temporary file of the request is in the job's own temporary
  folder, and a snap change that went on is watched again, not asked for anew.
- **From the command line**, `darban job start cert.get` no longer changes the links' certificate: use the menu
  (Settings › 5), or `darban settings plan link_cert=letsencrypt` after it. Nothing in this tool started it otherwise.

## The contract

1. **Every job has an ID, an actor and a generation.** The ID is 32 hexadecimal digits. All three are in the job's
   file (`internal/jobs`).
   - **The actor** of a job started through the machine interface is who the check accepted: `person:ID` (the console's
     session), `program:ID` (a service that asked for itself), or `root` (no verb that starts a job is open to root's channel of
     the interface now: root starts one with `darban job start`). `darban-core api` passes it as `job start --actor`, an
     option before the `--` that every word of a request follows, so no body can set it. A job of the command line is
     the user that ran `sudo`, or `root`; no such name holds a colon. `jobs.get` gives it (`actor`), and the unit of
     the job writes it into the journal where a command writes the user (`audit`), since the unit has no `SUDO_USER`.
   - **The generation** is `DARBAN_GEN`, the install the request was accepted under: the one `darban-core api` read
     when it admitted the request (`job start --gen`), or that of the `darban` process on the command line.
     `darban-core job new` compares it with the installed script under the job lock and refuses another one, with no
     job made: `Darban was updated. Quit and run it again.`, the refusal `ca_lock` gives every other writer (N30-08).
2. **Its state is durable and whole.** It is one file in `/var/lib/darban/jobs`, `<ID>.json`, mode 0600 in a folder of
   mode 0700. Only `darban-core job` writes it, each time by writing and syncing a temporary file in the same folder and
   renaming it over the old one, so a reader never meets half a file. The file has a `format` number; a later
   `darban-core` reads every format up to its own. The last 30 lines of output are kept, and the last 100 finished jobs.
3. **How a job ends.** `done`: everything was done. `failed`: nothing was changed. `partial`: something was done and
   something was not (N30-13): `result` holds the records of what was done, `error` what was not, and there is no
   `code`. An action says so by `ACT_PARTIAL`; `darban job run` then exits 3.

   | Kind | `partial` when | `failed` when |
   |---|---|---|
   | `geo.refresh`, `dns.refresh` | some lists were updated and some were not; or the settings could not be saved and the rules not taken back | no list was updated, or a change of settings waits |
   | `backup.now` | never: the archive is made or it is not | no backup was made |
   | `cert.get` | acme.sh got the certificate and could not keep it | every other failure |
   | `update.run` | the update stopped after it had replaced `darban-core`, the library or the command | it replaced none of them |
   | `update.rollback` | it stopped after it had begun to replace files, or the version is back and the link service did not start again | nothing was changed |
   | `restore.run`, `restore.resume`, `restore.rollback` | it stopped and left its journal, or it is done and its cleanup or NAT rules are not | nothing was changed, or what changed was undone |

4. **A job that was running when the server restarted is `interrupted`, never `done`.** This is decided at the first
   read, not at boot. The process that runs a job holds an exclusive `flock` on `<ID>.run` from before it says `running`
   until it has said how the job ended. Whoever reads a job that is `queued` or `running` tries that lock without waiting:
   when it is not held, the process is gone, and the job is written as `interrupted` with the time. After a boot nothing
   holds any lock, so every job that was going is found so by the first `job get` or `job list` that meets it. Reading at
   first use was chosen over a boot unit because it needs no unit that could itself fail to run, and because it covers a job
   whose process was killed or crashed on a server that never rebooted. A `queued` job whose process has not taken the lock
   within 60 seconds, the time `systemd-run` needs, is interrupted too. A job that has ended is never changed again.
5. **Update and restore jobs.**
   - An update job replaces `darban-core` and every file of the tool, while its own process runs. It is finished all the
     same: the shell that runs it has read its functions already, a file replaced by a rename leaves the old one to
     whoever has it open, and how the job ended is written by `darban-core job finish`, which finds the new binary at the
     same path and reads the same file format. The generation check of `ca_lock` (N30-08, #198) refuses a process whose
     files were replaced under it, so that an open menu does not run old code on new data. It cannot refuse the update
     job, since nothing the job does after the files are replaced takes the CA lock: `act_update_install` does not take it
     (`install.sh` takes the lock itself, in its own process, at the new generation), and `job_run` ends with
     `darban-core job finish` or `fail`, which take only the job's own lock. A test replaces the generation and the binary
     in the middle of a job and reads `done` afterwards, and the lock-order test says the runner never mentions `ca_lock`.
   - `update.rollback` replaces the same files with older ones. It takes the CA lock before it does, in
     `act_restore_previous`, and nothing after it does. It goes back only to a version that reads this server's data format,
     and is refused while a restore is unfinished, since an older version may not know the journal.
   - The text of an interrupted update or way back says to start it again, or to run the installer over SSH.
   - A restore job is the restore that exists, with its journal. A restore that stops half way leaves its journal, and
     `restore.resume` and `restore.rollback` are jobs of the same code as `darban restore --resume` and `--rollback`.
     The text of an interrupted restore job says to look at the status, which names the unfinished restore.
   - What a killed restore leaves is deleted by `darban sweep` (`restore_sweep`): its stage, which holds the CA key, after
     a day, under the CA lock, and only while there is no journal and no restore job that is queued or running.
6. **The order of the locks is one, written below, and is checked by `test_locks_nest_in_one_order_and_never_twice`.**

## The order of the locks

Taken in this order, never the other way round, and never twice in a process:

1. **The setup lock**, `darban_setup_lock` (`/run/darban-setup.lock`, file descriptor 8): held by `server-setup.sh` and
   `install.sh` from their start to their end. A job and a restore never take it.
2. **The job lock**, `.start.lock` in the jobs folder: held by `darban-core job new` only while it looks for a running
   job and writes the new one. It is given back before the new job's process exists, so no job holds it.
   Inside it, `darban-core` may take the lock of one job's state file, `<ID>.lock`, which it holds only for one read and
   one write, and waits for nothing else while it holds it.
3. **The run lock of the job**, `<ID>.run`: held by the process of a job for its whole life, as the mark that it is
   alive. It is taken without waiting (`flock -n`), by the job's own process once, and a reader only tries it, so nothing
   ever waits for it and it can be in no cycle. Everything the job's action takes comes after it.
4. **The CA lock**, `ca_lock` (`darban_lock`, `/run/darban.lock`, file descriptor 9): the lock of every change to the CA,
   the settings and the server files. `install.sh` holds it while it replaces the files, and gives it back before it
   runs `darban restore --resume`, which takes it itself. A restore takes it in `act_restore_apply`,
   `act_restore_resume` and `act_restore_rollback` and keeps it through the whole restore, with its journal as the
   mark of an unfinished one. While a journal is there, no other process takes it (`darban_lock` refuses), but the restore.
   A change of settings (G16, `docs/design/plan-apply-confirm.md`) adds no lock: its plan, apply, confirm and rollback
   each take the CA lock, and its pending record is the mark of a change not yet confirmed or rolled back, as the journal
   is of a restore. Confirm and rollback holding the same lock is what lets only one of them end a change.
5. **The users' lock and the identity lock** (`$USERS_DIR.lock`, `$IDENTITY_FILE.lock`): taken by `darban-core` around each
   write of the users, their profiles, the plans and the persons, and by a restore (`restore_locked`)
   around what it puts back. Always inside the CA lock, or by a command that needs none. The attempts lock of a channel of the console's
   sign-in (`attempts-CHANNEL.json.lock`, `internal/auth`) comes just before the identity lock: a sign-in holds it while
   it checks the password, and takes the identity lock inside it, and nothing else. `programs.json.lock`, beside them, is
   held around each write of the programs, with no lock taken inside it: the sessions of a console are ended after it is let
   go. Who reads the programs takes no lock, since a write replaces the whole file.
6. **The lock of the link files**, `links_locked` (`$LINK_DIR/.lock`): the innermost of the manager's. The link service,
   which runs as the user `darban-link`, takes it and nothing else, and nothing run under it takes any lock above.
7. **The consoles' sessions and the stores of the machine interface** (G8b, `docs/design/machine-api.md`):
   `sessions.json.lock` beside the identity directory, and `rate.json.lock`, `requests.json.lock`,
   `downloads.json.lock` and `audit.jsonl.lock` in `/var/lib/darban/api`, and `upload.json.lock` in
   `/run/darban-restore`. Each is held for one read and one write of its own file (that of the upload also while one part is
   written, or the whole is read once), with no
   other lock taken under it, and never while a verb runs: a request running is the state `pending` of its request
   ID, not a held lock. A restore takes the sessions' lock inside the CA lock, to end every session (B4-04).

A job never holds a lock while waiting for a person: its process asks nobody, and what it runs reaches no prompt (the
check of `scripts/check-modules.py` covers the `act_` functions; `scr_restore_from` takes its answers as options).
The only thing a job holds for its whole life is its run lock, which nobody waits for.

## Reading a job

`darban job get ID [--json]` and `darban job list [--state S] [--json]` read it; `--json` is the document of
`jobs.get` and `jobs.list` of api/v1: the kind, the state (`queued`, `running`, `done`, `partial`, `failed` or
`interrupted`), the actor, the
step N of M and the percent when it is known (a job of several steps knows the part that is behind it), the last lines of
output, the result, the error with its code, and the facts the job gave (above, `cert.get`). A line of output is cleaned before it is kept: without colours, without
the address of a link or of anything else that has a scheme, and without a word of 40 characters or more, which a link's
token is, or a value that follows `token=`, `password=` and the like. A failed job's code is one of api/v1's names:
`invalid`, `conflict`, `not_found`, `unavailable` or `internal`.

One job runs at a time. A second `darban job start` while one is `queued` or `running` is refused as `busy` (the code
`DRB-CORE-201`), with exit status 1 and, with `--json`, the reason `busy`.
