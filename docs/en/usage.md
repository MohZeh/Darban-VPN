# Everyday tasks

[Back to README](../../README.md) · [فارسی](../fa/usage.md)

Open the menu with:

```bash
sudo darban
```

The top of the menu shows the state of the server, the [blocklist](glossary.md#blocklist-crl), your clients and any problem that needs attention.

## How to answer

- **In a list of options:** the line `Enter: ...` says what Enter does now. To choose another option, press `↑`/`↓` or its number, then Enter. Moving alone does nothing.
- **In a question with a suggestion:** Enter accepts what is in the brackets.
- **In a question without a suggestion:** Enter alone cancels.
- **To cancel or go back, anywhere:** press `Esc`. Nothing is changed. In the main menu it leaves the tool.

Risky questions start on the safe answer. Persian digits work too.

## Add a person or device

1. Press `1` **Create client**, and type a name such as `ali-phone`. It becomes a user with one profile.
2. Choose how to send the profile. See [Sharing a profile](sharing.md).

Each profile is one device. A second device that connects with the same profile disconnects the first, so give each device its own profile: add one to the person's user in `2` **Users and profiles**. Then you can revoke one device without affecting the others.

## See who is connected

Press `3` **Connected now**. It shows each client's address, how long it has been connected, and the traffic of this session, down and up. The top of the menu also counts them, and the table of certificates (`c` in menu `2`) marks them as connected.

## Users and profiles

Press `2` **Users and profiles**. It lists the users, 20 to a page. Type a user's number to open it, or part of a name, a user's ID or a profile's ID to search. A user shows its profiles, and lets you:

- add a profile for one more device. It gets a certificate of its own, and is shared as a new client is.
- rename the user or a profile, in any language. The certificates do not change.
- revoke a profile (permanent). It stays listed, as revoked.
- remove a profile. It is revoked first, then hidden from the lists. A profile marked `unlisted` is one whose certificate this CA does not have, for example after [a restore](advanced.md#users-after-a-restore); removing it hides it, and it cannot connect from then on.
- change the days: how long the user may connect ([below](#give-a-user-a-number-of-days)).
- change the volume: how much the user may download and upload ([below](#give-a-user-a-volume)).
- renew the user: new days and a new volume ([below](#renew-a-user)).
- delete the user (permanent), with all their profiles ([below](#delete-a-user)).

Type `c` in the list to see the certificates. The table shows who is valid, when each certificate expires, and when each device was last seen: `now`, `12 min ago`, or `never`, which means not since [connection events](advanced.md#connection-events) were turned on. The end of a session counts when the server closes it, which can be up to about two minutes after the device went away. Revoked clients are hidden, and the tool offers to show them. `sudo darban list` prints the same table.

## Give a user a number of days

For example, 30 days that begin when the person first connects:

1. Open the user in `2` **Users and profiles**, and press `7` **Change the days**.
2. Type `30`. For a user who had no time limit, the days wait for the next connection: the list then says `waits for a connection`. For a user whose days count from when they were made, or from a date, they do not wait: they count from that time, so 30 days for an old user can be over at once. Press `f` then.
3. At that connection the 30 days begin, and the list says until when, in UTC.

In the same place, `+30` adds 30 days to what the user has, `0` is no time limit, and `f` counts the days anew from the next connection. If a device of the user is connected now, they begin with that connection, within five minutes.

When the days end:

- The person's device is disconnected and cannot connect again. The app shows that the connection failed; it does not say why, so tell the person yourself.
- It happens within five minutes after the time, not at the exact second.
- In menu `2`, the state of the user is `stopped: time ended`, with the date, in red.
- Their open links and the files kept for them go too. Nothing is revoked.

To let the person in again, give more days: `+30`, or `f` to begin anew. The same profile on the same device connects at once; no new file is needed. If the days ended long ago, adding a few may not be enough: the tool says when the new end is. Suspending a user does not stop the days: they go on counting.

`sudo darban status` warns when this server cannot refuse or disconnect such a user, and how to fix it: refusing needs [connection events](advanced.md#connection-events), which a normal install has.

## Give a user a volume

For example, 50 GB that starts again every 30 days:

1. Open the user in `2` **Users and profiles**, and press `8` **Change the volume**.
2. Type `50`. That is 50 GB for all devices of the user together. The tool says how much is left.
3. Press `8` again, and type `r`. The count then starts again every 30 days, from the day the user's days began, or from the day the user was made when they have no days.

In the same place, `+10` adds 10 GB, `0` is no volume limit, and `n` never starts the count again.

**What is counted:** everything the user's devices download and upload through the VPN, together, as OpenVPN counts it. A GB is 1,000,000,000 bytes.

- Everybody's usage is counted, with a limit or without. The page of a user shows it as **Usage**, and the list says what is left.
- The first limit of a user who had none counts from that moment. Later changes keep the count.
- Revoking or removing a profile does not lower the usage.
- **After an update from a version that did not count,** each user's usage begins at the update, from 0. A volume a user already had acts from then on.

When the volume is used up, the user is refused and disconnected as when [the days end](#give-a-user-a-number-of-days), and nothing is revoked. In menu `2`, the state of the user is then `stopped: volume used up`. With more volume the same profiles connect at once. After a reset they connect within five minutes.

**How exact it is:** the tool looks every ten seconds at what a connected user has moved, and disconnects them at most about 13 seconds after the volume is used up. What their devices move in that time passes the limit: up to about 160 MB at 100 Mbit/s without a pause, and more on a faster line. That is in the usage too. What a connection moves in its last minutes, after the last look, can be counted a little low, normally by about 5%. If the server stops suddenly, up to five minutes of usage can be lost.

`sudo darban status` warns when something stands in the way of the limit, and names a usage file that cannot be read, with what to do.

## Renew a user

When a person pays for another month, or their days or volume ran out:

1. Open the user in `2` **Users and profiles**, and press `9` **Renew the user**.
2. Choose what they get. Enter is the same again: the user's plan, or the days and the volume they had. You can also choose another plan, or type other days and another volume.
3. If days or volume are left, the tool asks what becomes of them: **start fresh**, and they are lost, or **add what is left**. With 5 days and 10 GB left, 30 days and 50 GB more become 35 days and 60 GB.
4. The tool shows what the user will have and what is lost. Enter renews.

The count of the volume starts again. The profiles stay as they are, so the person needs no new file and can connect at once, also after the days ended. When the new days wait for a connection, the page of the user says `from the next connection`: the first one after the renewal.

- A user whose days are over has nothing left to add, not even volume.
- With a volume that starts again every 30 days, the volume you add from before counts in the first 30 days only.
- A suspended user stays suspended until you resume them.
- A renewal makes no new certificate. If one ends before the new days do, the tool says so with its name and the date: add a new profile before then.

In **7 Settings**, `12` **Renewal before the end** sets what Enter means in step 3. It is **start fresh** at first.

## Delete a user

To remove a person with all their devices:

1. Open the user in `2` **Users and profiles**, and choose `10` **Delete the user (permanent)**.
2. Read what goes. Enter keeps the user. To delete, press `2`, then Enter.

This cannot be undone. Every profile of the user is revoked and never connects again, their open connections end, and their links and the files kept for them on this server go. Then the user goes too: the name, the days, the volume and the usage are deleted, and no list shows the user any more. To block a person only for a while, suspend them instead: `sudo darban user suspend USER`.

- **If it stops half way,** the tool says what is left, and the user stays in the list. Delete the user again: it goes on where it stopped.
- **If a certificate cannot be revoked here** and may still connect, for example after a restore of another CA, the tool names the profile and changes nothing. You can still suspend the user, or remove that profile.
- **What stays:** the names of the revoked certificates, in the CA and in `sudo darban list --all`, and the lines of the audit log. The traffic of the user's last 24 hours, without a name, still counts in the traffic of the server for a day.
- **Backups made before still have the user.** On this server such a backup never lets the old profiles connect again. If you restore it on a new server, the user comes back and the old profiles may work: delete the user again there. With a key for automatic backups set, a new backup without the user is made at once.

## Send a profile again

For example, after a new phone or a changed server address:

1. Press `5` **Share a profile**.
2. Choose the client and the way to send it.

## Remove a person or device

1. Press `4` **Revoke client (permanent)**, and choose the client.
2. Press `2` to move to the revoke option, then Enter.

The old profile can no longer connect, on any device. The tool also ends the open connection of that client alone, while other users stay connected. If ending that one connection is not possible, for example on a server this tool did not set up, the tool says so and asks whether to restart OpenVPN, which drops everyone for a few seconds. If you answer No, the open connection can last up to an hour. This cannot be undone, but you can later create a new client with the same name.

Revoking also ends the open links of that client and deletes the copies of its profile kept on the server. If the link service holds the link files at that moment, the revocation still finishes and the tool says `link cleanup unfinished`. Then run **Maintenance › Fix the blocklist**, or `sudo darban repair-crl`. Until then, the menu and the diagnostics name the client, and a new client with that name cannot be created.

## See a link again, cancel it, or delete a file left on the server

Press `6` **Links and files**. It lists the open links, with the time left and whether the file was downloaded, and then the profile files kept on the server, with the time left and whether the file was read. Choose one, and the tool shows what you can do with it:

- **A link:** show it again and copy it, if you lost it, or cancel it. A link made before `v1.0.0-rc.8` cannot be shown again.
- **A file:** show the download commands again and copy one, or delete the file after you confirm.

A number alone never removes anything. The client keeps working either way. A link's password is not kept, so it cannot be shown again.

## Change the server address, protocol or port

Open **7 Settings**:

- `1` **Server address**
- `2` **OpenVPN protocol**: UDP only, TCP only, or both, and their ports. UDP is the default and the fastest. Choose TCP, or both, only when a network your clients use blocks UDP; see [UDP, TCP or both](advanced.md#udp-tcp-or-both).

After changing either one, send the profiles again, because each profile holds the address, protocol and port it was made with. A new port must also be open in your provider's firewall.

The same menu holds the sharing settings: `3` **Shares expire after**, for links and files kept on the server, `4` **Link port** and `5` **Link certificate**. `6` **Advanced** holds the VPN settings; see [Advanced settings](advanced.md#advanced-settings). `7` **Blocked destinations** keeps VPN clients from reaching the addresses of chosen countries, such as Iran, Russia or China, or addresses of your own, through this server, so those sites never see its address, and can send the sites of those countries outside the VPN, so they still open; see [Blocked destinations](advanced.md#blocked-destinations). `8` **DNS on this server** makes clients ask this server for names, with its own settings; see [DNS on this server](advanced.md#dns-on-this-server).

`10` **Users ending soon** is for a web panel or a bot: from how many days before their time ends a user is shown there as needing attention, from `1` to `30`. The default is `3`. It changes nothing for the user, and applies at once.

`11` **Users near their volume** is the same for the volume: from how much of it used a user is shown there, from `50` to `99` percent. The default is `90`.

`12` **Renewal before the end** is what a [renewal](#renew-a-user) does with the days and the volume that are left, when you or a program do not say: start fresh, the default, or add what is left.

## Update the tool

Run the install command again, or use **9 Setup**, then `2` **Check for updates**:

```bash
sudo darban update
```

Only the tool changes, and clients stay as they are. OpenVPN does not restart, except once, when an update turns on [connection events](advanced.md#connection-events): connected users then drop for a few seconds and reconnect by themselves, and the update says so first. If the earlier install lacks a rule the new version needs, such as the TCP MSS limit, the update adds it. It also moves the TCP MSS limit to the default, `1330`, unless you set another value in **Settings › Advanced › TCP MSS**. To go back, use **9 Setup**, then `4` **Restore previous version**. Going back to a version without connection events removes their units first; the event script and its lines in `server.conf` stay, so every client still connects, and the tool shows the command that removes them. Going back is refused when the stored version cannot read the data this server keeps now, because it would lose the names of clients and the users and their profiles: this is so for any version before v2.0 once the server has the data of v2.0. An update that changes how the data is kept says so before it asks, and then the way back is a backup made with the older version.

## Check the server

Open **8 Maintenance**, then `1` **Diagnostics**. It starts with one line that says whether all checks passed, then lists only what needs attention, each with what to do; **Show all checks** shows the whole list. Or run this for the whole list:

```bash
sudo darban status
```

The exit status is `1` when a check found a problem, and `0` otherwise, so scripts can use it too. Warnings do not change it. When the output is cut short, as with `| head`, the checks stop there and the status is `141`, as with any command; it is then neither a pass nor a fail. The checks run on the server, so they cannot see your provider's firewall. If something is wrong, see [Troubleshooting](troubleshooting.md).

**Back up the CA now**, item `4` of the same menu, makes an encrypted backup of the CA, and sets the key for automatic ones; see [Backup](advanced.md#backup).

## Remove the tool

Open **9 Setup**:

- `5` **Uninstall this tool only:** OpenVPN keeps running.
- `6` **Remove everything:** the tool, OpenVPN, and every client. Every profile stops working, unless you later restore an encrypted backup made with **Back up the CA now**.

See [what each one removes](advanced.md#what-removal-does).

## Commands without the menu

For a script, or a program that manages this server, everything menu 2 does with users and profiles has a command that asks no question. Each is the same action the menu runs, so it checks the same things.

```bash
sudo darban user create NAME [--plan ID] [--volume BYTES] [--days N] [--reset never|30d] [--start first|created] \
    [--profile-name NAME] [--reference TEXT] [--caller CALLER]
sudo darban user rename USER NAME
sudo darban user set-days USER DAYS [--if-version N] [--caller CALLER]
sudo darban user set-start USER first|created|DATE|SECONDS [--if-version N] [--caller CALLER]
sudo darban user add-days USER DAYS [--reference TEXT] [--caller CALLER]
sudo darban user add-volume USER BYTES [--reference TEXT] [--caller CALLER]
sudo darban user set-volume USER BYTES [--if-version N] [--caller CALLER]
sudo darban user set-reset USER never|30d [--if-version N] [--caller CALLER]
sudo darban user addon USER PLAN [--reference TEXT] [--caller CALLER]
sudo darban user renew USER [--plan ID] [--volume BYTES] [--days N] [--reset never|30d] [--start first|created] \
    [--remaining fresh|add] [--reference TEXT] [--if-version N] [--caller CALLER]
sudo darban user suspend USER
sudo darban user resume USER
sudo darban user delete USER --yes [--if-version N] [--caller CALLER]
sudo darban batch suspend USER...
sudo darban batch resume USER...
sudo darban batch add-days --days N USER...
sudo darban batch add-volume --volume BYTES USER...
sudo darban profile add USER [NAME] [--caller CALLER]
sudo darban profile rename PROFILE NAME [--user USER]
sudo darban profile revoke PROFILE --yes [--user USER]
sudo darban profile remove PROFILE --yes [--user USER]
sudo darban profile share PROFILE [--protocol auto|udp|tcp] [--user USER]
sudo darban profile download PROFILE [--protocol auto|udp|tcp] [--user USER] --json
sudo darban profile link PROFILE [--protocol auto|udp|tcp] [--lifetime SECONDS] [--user USER]
sudo darban profile end-link LINK
sudo darban expiring [--days N]
```

- **Choosing a user or a profile.** Give an ID, as menu 2 shows it. A user can also be given by name, found as menu 2 searches; a profile by name only together with `--user`, among that user's profiles. A name that two users, or two profiles, have is an error, never a guess: nothing is changed, and the command lists the IDs.
- **Limits.** `user create` takes a plan, or the limits themselves (bytes, days, volume reset, when the days start); a value given with a plan wins over the plan's. `add-days` and `add-volume` add to what the user has when the command runs, never to what you last saw. A user with no limit has nothing to add to, and the command refuses.
- **Volume.** `user set-volume` sets the bytes all profiles of the user may download and upload together, 0 for no volume limit, and `user set-reset` whether the count starts again every 30 days. The first limit of a user who had none counts from then on. They, `add-volume` and an add-on with bytes act at once, as a change of the days does: whoever has volume again connects, and whoever has none left is refused and disconnected. See [Give a user a volume](#give-a-user-a-volume).
- **Days.** `user set-days` sets the number of days, 0 for no time limit, and `user set-start` when they begin: at the `first` connection from now on, when the user was `created`, on a date such as `2027-01-31` (UTC), or at a time in seconds since 1970. Each says when the days end now. They, `add-days` and an add-on with days act at once: whoever has time again connects, and whoever has none left is refused and disconnected. If a step after the change fails, the exit status is 3 and the result says what is left; the five-minute check finishes it. `--if-version` changes the user only when nobody changed it since you read that version.
- **First profile and caller.** `--profile-name` names the user's first profile. `--caller` is for the machine interface: who asked (`root`, the default, `person:ID` or `program:ID`), checked again under the lock.
- **Doing it once.** `--reference` takes a text of your own, 1 to 64 letters, digits and `. _ : -`. The same command again with it changes nothing and succeeds, also months later, so a script that does not know whether its command ran can just run it again. Any other command with that text is refused. Each user keeps the last 1,000.
- **Add-ons.** `user addon` puts an add-on plan on a user: its bytes and days are added to the user's limits as they are when the command runs, and each profile it gives is a new certificate. A user with no volume limit, or no time limit, has nothing to add the add-on's bytes or days to, and the command refuses. Everything is checked before any certificate is issued.
- **Renewal.** `user renew` gives new days and a new volume, and starts the count of the volume again. It takes a base plan, or both `--volume` and `--days`; a value given with a plan wins over the plan's. `--remaining` says what becomes of what is left, `fresh` or `add`; without it the setting `renew_remaining` holds. It acts at once, like a change of the days. See [Renew a user](#renew-a-user).
- **Suspend and resume.** `user suspend` refuses every profile of the user at connect, ends their open sessions and removes their open links, and revokes nothing. `user resume` lets the profiles that are not revoked connect again; it brings no link back. Both can be run again: the second run changes nothing, or finishes what the first left (the result then says what, with exit status 3). A session that could not be ended at that moment ends at the next five-minute check.
- **Groups.** `batch` runs one action on 1 to 50 users at once, each by ID and once, under one lock, and says what it did for each user. A user that fails does not stop the others; the exit status is 3 when any user is not done. A suspension writes the list of refused connections once for the whole group, before it ends any session. Without the management interface of OpenVPN a suspension is partial, because a session that is open cannot be ended or known to be absent: the users are suspended and refused at connect all the same, and each says so. There is no group revoke and no group renew.
- **A certificate signed, and its issue unfinished.** If issuing fails after the CA signed, the result is partial, never failed: the certificate is valid, and its user is not made. Revoke it from menu 4 if it is not wanted.
- **Delete.** `user delete` revokes every profile of the user, ends their connections, links and files, and removes the user last. If it stops after something was revoked, the exit status is 3, the user is still listed, and the same command finishes it. If a certificate stands in the way, nothing is changed and the exit status is 1. See [Delete a user](#delete-a-user).
- **Nothing is asked.** `revoke`, `remove` and `user delete` are permanent, so they need `--yes`. Without it nothing is changed and the exit status is 2. A profile that is still valid is revoked first by `remove`.
- **Names.** A name with a line break or any other control character is refused, and no file is made. A name never goes into the profile as a directive of OpenVPN.
- **`profile share`** keeps the profile on the server, with the copy for the SSH user, and prints the commands that fetch it, as menu 5 does.
- **`profile link`** makes a temporary link, as menu 5 does, and prints its ID and address. It asks nothing, so the link port and a certificate must be there already: make the first link from the menu. **`profile end-link`** ends an open link by that ID.
- **`profile download`** is for the machine interface: the whole profile, private key included, in the JSON document only, so it needs `--json`. It keeps nothing on the server and makes no share; to get a file, use `profile share`.
- **`expiring`** lists the valid certificates that end within `--days` days (30 by default, as the warning of `list`), and the users whose time limit, counted from its start, ends within that time or has ended.

Add `--json` to any of these, and to `list` and `status`, for one JSON document on standard output instead of text; what the command says as it works goes to standard error. Every document has a `version` (1 now) and a `kind`, and a field is only ever added to it.

| Command | `kind` | What it holds |
|---|---|---|
| `list --json` | `list` | `summary` (valid, revoked, expired, expiring soon), `clients` (ID, name, state, expiry, days left, last seen, connected, profile kept on the server, why it cannot be revoked), `hidden`, `pending` |
| `status --json` | `status` | `ok`, `counts`, `checks` (group, level, text), and `vpn_network`: `cidr`, `pool_size` (253 for a /24), `connected` and `free`, which are `null` when the server cannot say who is connected; and `restore`, a restore that stopped half way: its `id`, its `state` (`open`: it can be finished or undone, `committed`: only finished, `undoing`: only undone) and when its backup was made (`created`), or `null`; and `engines`, each VPN engine and whether it runs (`engine`, `running`); and `link_service`: `idle` (no link is open), `running` or `failing` |
| `expiring --json` | `expiring` | `days`, `certificates`, `users` |
| `update list --json` | `result` | in `records`: `versions` (the version installed, what the last check of the releases found, and when), `release` (the newer version, if there is one) and `previous` (the version kept for going back, and whether it can read this server's data). GitHub is asked at most once an hour |
| the commands that change something | `result` | `status` (`ok`, `partial`, `failed`), `exit`, `reason`, and `records` of what was done |

**Exit status.** `0` it did what was asked. `1` it failed: nothing was changed, or it could not finish; the reason is printed (`reason` in JSON: `invalid`, `conflict`, `not_found`, `unavailable`, `user_limit_reached`, `reference_used` or `error`). `2` a mistake in the command, such as a missing argument or no `--yes`: nothing was read and nothing was changed. `3` it is done in part: for example the certificate of a new user is issued, but the user was not made. The record of kind `partial` says what is left, and the text says it too; the exit status is never 0 then. `status` keeps its own: `1` when a check is bad, in text and in JSON.

## Long-running jobs

Refreshing the lists of countries or of names, a backup, getting a certificate for the link page, an update and a restore take longer than one command. They run as jobs, in a unit of their own, so they go on when the one who started them is gone, and the update can replace the tool that started it. One job runs at a time: a second is refused as busy.

```bash
sudo darban job start KIND [ARGUMENT]...    # prints the ID of the job
sudo darban job get ID                      # kind, state, step N of M, the last lines, the result
sudo darban job list [--state STATE]
```

`KIND` is `geo.refresh`, `dns.refresh`, `backup.now`, `cert.get`, `update.run [VERSION]`, `update.rollback`, `restore.run FILE --ca-fingerprint SHA256 [--accept-unverified]`, `restore.resume` or `restore.rollback`. A job is `queued`, `running`, `done`, `partial`, `failed` or `interrupted`. `partial` means part was done and part was not, such as one list of two that was not updated, or an update that stopped after it had replaced files; `failed` means nothing was changed. `job get` also says who started the job. A job that was running when the server restarted is `interrupted`, never `done`. The last lines of output never hold a link's address or a token. `--json` gives the document of `start` (kind `result`), `get` (kind `job`) or `list` (kind `jobs`). The exit status of `start` is 0 when the job started, 1 when it did not (the reason `busy` when another job runs), 2 for a mistake in the command.

`cert.get` gets this tool's Let's Encrypt certificate for the server address, or renews it when it is due, and keeps it ready; it no longer puts it in use. The links keep their certificate until you choose this one: `sudo darban settings plan link_cert=letsencrypt`, then `apply` and `confirm`, or from the menu, Settings › 5, which gets it and puts it in use in one go. One that is already here and not due ends the job at once, with nothing asked of Let's Encrypt, so a second start never uses another of the 5 new certificates a week it gives an address. The job takes at most 5 minutes, in three steps: the program that asks is made ready, Let's Encrypt is asked, the certificate is ready. When it fails, `job get` says why: TCP port 80 is used by another program, Let's Encrypt could not reach the server (its firewall, or the address), the weekly limit is used up (with the time Let's Encrypt gave), the program could not be installed, the time ran out, or the server has no public address.

## A change that stays only when confirmed

Ports, protocol, routing, the DNS pushed to clients, the VPN network, ciphers, keepalive, log detail and sharing the TCP port with the link page change `server.conf`, and restart OpenVPN. OpenVPN can come back and still leave you without access, for example when the provider's firewall blocks a new port. With `darban settings`, such a change stays only when you confirm it: a plan shows what changes, `apply` puts it in place, and without `confirm` within 120 seconds the previous settings come back by themselves, even after a reboot.

```bash
sudo darban settings plan KEY=VALUE...    # what changes; prints the ID of the plan
sudo darban settings apply PLAN           # puts it in place; confirm within 120 seconds
sudo darban settings confirm PLAN         # keeps it
sudo darban settings pending              # the change that waits, and the seconds left
sudo darban settings certs                # which certificates the link page can use now
sudo darban settings rollback             # gives it up now
```

`KEY` is `port`, `udp_port`, `tcp_port`, `protocol` (`udp`, `tcp` or `both`), `port_share` (`yes` or `no`), `routing` (`full` or `split`), `client_dns`, `vpn_network`, `data_ciphers`, `keepalive` or `verb`, as in `vpn_network=10.9.0.0`, or one that does not restart OpenVPN: `link_port`, `server_address`, `tcp_mss` or `link_cert`. `restart=yes` only restarts it. `port_share=yes` needs a certificate for the link page: the one it has (Settings > 5), or one from `link_cert` in the same plan. The plan says whether links change their address; a link made while such a change waits stops opening if the change is rolled back. A plan is good for 10 minutes; `apply` refuses it with the reason `plan_stale` when the settings changed since it was made. A `confirm` that comes too late gets `confirm_expired`, and the previous settings are back. A change that stopped half way, for example because the process was killed, cannot be confirmed: `confirm` rolls it back and answers `conflict`. While a change waits, no other setting can be changed: the menu and `darban settings set` say so, the daily update of the lists waits for its next run, and only the very first link, which saves its port, cannot be made. A certificate renewed in that time is used once the change has ended. The tool cannot be uninstalled then either. A rollback that cannot finish says so (exit status 3), keeps the change waiting and tries again every 30 seconds. `--json` gives the document of kind `result`.

`link_cert` says where the certificate of the link page comes from: `letsencrypt` (the one this tool got), `tool` (one that another tool, such as certbot or 3x-ui, got on this server), `own` (your own files) or `self` (self-signed, with a browser warning). Open links take it at once, and no download stops. A plan requests nothing from Let's Encrypt: get that certificate first from the menu (Settings > 5). Give your own files once, over SSH, in Settings > 5 > Use another certificate. After that, `link_cert=own` can choose them again at any time, here or through the machine interface, and take the files as they are then, so a renewal at the same paths is used. The command and the interface never take or show the path of a file; Details in the menu shows it. `sudo darban settings certs` says which of the four can be chosen now, and why not for the others.

## Access for programs

A web panel, a bot or a shop manages this server through its machine interface, with a key of its own. No program can connect after an install. `programs access` opens the way in, and closes it:

```bash
sudo darban programs access            # what is open now (--json too)
sudo darban programs access local      # a program on this server, through the socket
sudo darban programs access remote     # also a program on another server, over SSH
sudo darban programs access off        # no program connects
```

- **`local`** starts the socket `/run/darban/api.sock`. A program on this server connects as an account of the group `darban-api`: `sudo usermod -aG darban-api ACCOUNT`.
- **`remote`** also makes the SSH account `darban-api`. A program on another server signs in as it with an SSH key that you give that program: `sudo darban programs ssh-add PROGRAM < key.pub`. The key runs the machine interface and nothing else: no shell, no files, no forwarding. Your `sshd_config` is not changed; `darban status` says if it keeps the account out, or takes keys for it from elsewhere too.
- **`off`** stops the socket and removes the SSH account. A request under way finishes, and no job stops. The group stays, with the accounts you put in it.

Only root changes it. An update keeps it as it is; `darban uninstall` removes all of it. A unit, group or account named `darban-api` that this tool did not make is never taken over: the command says so and changes nothing.

The programs themselves are made and changed in the menu, **Settings > Programs**, or with `sudo darban programs add NAME`, `show`, `set-access`, `new-key`, `disable`, `enable`, `remove`, `ssh-add`, `ssh-list` and `ssh-remove`. The key of a program is shown once. [Programs](programs.md) goes through it step by step.

## All commands

```bash
sudo darban                # menu
sudo darban --no-clear     # menu that never clears the screen
sudo darban list           # active clients
sudo darban list --all     # including revoked clients
sudo darban list --json    # the same as JSON (status --json, expiring --json too)
sudo darban user ...       # users without the menu (see above)
sudo darban profile ...    # their profiles without the menu
sudo darban expiring       # what expires soon
sudo darban job ...        # long-running jobs (see above)
sudo darban settings ...   # a change that stays only when confirmed (see above)
sudo darban programs access [off|local|remote]   # which programs can connect (see above)
sudo darban programs list  # the programs, and what each may do (add, show, remove and more: see programs.md)
sudo darban connected      # clients connected right now
sudo darban status         # diagnostics checklist
sudo darban repair-crl     # publish a fresh blocklist and finish a revocation
sudo darban crl fix        # the same, with no question asked (--json too)
sudo darban update list    # the version installed, a newer release, and the one kept for going back (--json too)
sudo darban backup set-key age1...   # the public key backups are locked with
sudo darban update         # check for a release and install it
sudo darban enable-events  # turn on connection events (one OpenVPN restart)
sudo darban links-setup    # let the link service read what it serves, and nothing else
sudo darban about          # version, project address and contact
sudo darban uninstall      # remove only this tool
sudo darban remove-all     # remove this tool, OpenVPN, the CA and profiles
sudo darban version
sudo darban help
```

The menu closes after 15 minutes without input. Each color has one meaning: cyan for the keys to press, magenta for what to type or do, green, yellow and red for success, warnings and errors, and red for menu items that cannot be undone. Every message also has its own symbol and words, so it reads the same without colors. `NO_COLOR=1` turns colors off. Actions are recorded in the system journal: `sudo journalctl -t darban`.
