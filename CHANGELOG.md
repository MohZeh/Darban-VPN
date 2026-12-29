# Changelog

All notable changes are recorded here. The format follows [Keep a Changelog](https://keepachangelog.com/) and versions follow [Semantic Versioning](https://semver.org/).

## [Unreleased]

## [2.0.0-rc.1] - 2026-12-29

**Going back from v2.0 to v1.0 is not possible.**
v1.0 cannot read the data of v2.0, and its installer does not warn you.
Before you update, take a snapshot of the whole server in your provider's panel.

What the update does to a running server:
- With connection events on, as v1.0 turns them on, OpenVPN is not restarted and `server.conf` is not changed. Connected users stay connected. With them off, turning them on restarts OpenVPN once.
- Open links keep working; only a download in progress at that moment is cut.
- Your clients become users with one profile each. Usage is counted from 0.
- TCP MSS moves from 1280 to 1330.

New in this version:
- Users with several profiles, a number of days, a data volume, renewal and suspension.
- UDP, TCP or both; blocked destinations by country; your own DNS on this server.
- Backups sent to Telegram, email or cloud storage.
- Commands and an interface for programs, such as a web panel or a bot.

This is a release candidate of the first release named Darban VPN, for testing on a server that is not in use. The menu of a v1.0 server does not offer it. To install or update it:

```bash
sudo bash -c 'curl -fsSL https://github.com/MohZeh/Darban-VPN/releases/download/v2.0.0-rc.1/get.sh | bash'
```

### Added
- **Users and profiles** (menu 2). A user has a profile for each device, and a name in any language that can be changed. A new client gets a random ID; a client made before keeps its name as its ID.
- **Days.** A user's days can begin at the first connection. When they end, the user is disconnected and cannot connect again until you give more.
- **Data volume.** A user's download and upload are counted together. A user who has used up the volume is stopped within seconds. The volume can start again every 30 days.
- **Renew, suspend, delete.** A renewal keeps the profiles. A suspension revokes nothing and is undone with a resume. Deleting a user revokes every profile and cannot be undone. `sudo darban batch` acts on up to 50 users at once.
- **UDP, TCP or both,** for networks that block UDP, chosen in the setup or in Settings. With both, a profile tries UDP first. The TCP port can also serve the link page. Profiles must be shared again to use a new listener.
- **Blocked destinations** (Settings › 7): VPN clients are kept from the addresses of chosen countries, or your own, so those sites never see this server. Or their sites go outside the VPN.
- **DNS on this server** (Settings › 8): clients ask this server, which can also block ads, malware, a country's sites hosted abroad and names of your own.
- **Backups.** Each new backup of the CA is tried as a restore before it is locked, and can be sent locked to Telegram, by email or with rclone. `sudo darban restore --check` tries an opened one and changes nothing.
- **Commands without the menu,** such as `darban user`, `darban profile` and `darban expiring`, with `--json` output.
- **Access for programs** (`sudo darban programs`, and Settings › Programs). A program has its own key, with limits on what it may do, and connects on this server or over SSH. People who sign in through a program have a password and an optional second step. No program can connect until you open the access.
- **Settings that are confirmed or rolled back** for programs and scripts: a change that is not confirmed in time is undone.
- **Open in OpenVPN Connect:** on Android, the page of a link with a trusted certificate has a button that imports the profile.
- **Link certificate:** a test with Let's Encrypt's staging server, and `acme.sh` where a server has no snap.
- **Diagnostics** show how full the connection tracking table is, and name more faults with what to do.

### Changed
- The product is now named **Darban VPN**.
- **The link service no longer runs as root.** It runs as a user of its own, `darban-link`, and limits the size of a request and its memory.
- **On a new server, OpenVPN runs as a user of its own,** `darban-openvpn`. A server set up before keeps `nobody`, and Diagnostics say so.
- A new setup gives clients the DNS `1.1.1.1` and `9.9.9.9`, not Google's, which passes part of the server's address on. An existing server keeps its DNS.
- A new setup installs certbot after OpenVPN already runs, so the VPN does not wait for it.
- **Remove everything** also deletes the users, the programs and every other piece of data this tool keeps.
- An install or a way back that cannot read the data of the server is refused before anything changes.
- **Esc** cancels or goes back in every prompt and menu.
- The list of clients, the menu, a new client and a revocation are much faster on a server with many clients.

### Fixed
- **Connected now** no longer shows `udp4:` and the port in the address; it has a column for the protocol.
- A backup is made only when it would restore, also with many clients.
- On a server with several CAs, the CRLs of the other CAs stay in the CRL file.
- A certificate of the link page that another tool renewed reaches open links within five minutes.
- The setup keeps an APT file and firewall rules that you changed, and two setups cannot run at once.
- A command run while an update is half way waits instead of mixing two versions.
- A profile is refused when a value in it could add a line of its own to the file.

### Removed
- The tool no longer uses Python, and the setup no longer installs `socat`.

### Going back to v1.0
**This is not possible.** Setup › Restore previous version refuses it, and the installer of v1.0 does not check, so do not run its install command on a server that has had v2.0, also after **Uninstall this tool only**. To go back, restore the snapshot you took before the update, then revoke again every client that you revoked after that day.

## [1.0.1] - 2026-11-20

Fixes and hardening after `v1.0.0`, from its test on a real server and from a review of the code since. A server on `v1.0.0-rc.6` or later reaches it from the menu (Setup › 2) or with `sudo darban update`. Where connection events are already on, as `v1.0.0` turns them on, the update does not restart OpenVPN.

### Added
- **A restore names a backup of another server.** When the backup's server address is a public IPv4, or a name of one, that is not this server's, the preview of `sudo darban restore` says so before anything changes, and Diagnostics keep saying so after it: the profiles made from then on would send clients to the old server. Change it in Settings › 1, then share each client again. Behind NAT this cannot be told, and nothing is said.

### Changed
- **The link service sees less, and does less.** Besides what `v1.0.0` hid from it, the SSH host keys, the other private keys under `/etc/ssl/private` and the logs are hidden from it too, and it may make only the system calls of an ordinary service.
- `/var/log/darban-setup.log` says when each slow part of the install began and how long it took, in lines that start with `==`: the package step, apt, and certbot. A certbot install from the menu is timed in this tool's journal. A slow install can be read with `grep '^==' /var/log/darban-setup.log`.

### Fixed
- **A new link no longer cuts a download of another link.** Each link restarted the link service, so someone opening a link at that moment got an error and had to try again. A link service that is running now takes a new link as it is, and only a reload brings it a changed certificate.
- One address could hold every connection of the link service by sending its requests a byte at a time, and then no link opened for anyone. One address now holds at most 8 at a time.
- **Diagnostics said "VPN clients are kept apart" when `server.conf` has `client-to-client`.** With that line, OpenVPN passes traffic between clients itself, past the firewall rules that keep them apart. Diagnostics now say so, with how to remove it. The setup never writes it.
- `sudo darban restore --resume` and `--rollback` act only on a journal whose working folder is the one a restore made beside it. A journal that names any other folder is reported as unreadable, with nothing changed.
- On a public address, the setup no longer waits for the certbot snap when snapd does not answer. The VPN install goes on, and the first link tries again.

### Going back to v1.0.0
Setup › Restore previous version goes back to `v1.0.0`. A link service of this version still running then ends at the next link, which starts the one of `v1.0.0`.

## [1.0.0] - 2026-11-18

The first stable release. It replaces `v1.0.0-rc.10`, with the changes from its test on a real server and from the reviews before this release: OpenVPN tells the tool of each connection, a profile kept on the server ends like a link, the CA can be backed up encrypted and restored, the link service sees less, and the busiest screens are simpler. The sections of the release candidates below record the way here. A server on `v1.0.0-rc.6` or later reaches it from the menu (Setup › 2) or with `sudo darban update`. The update restarts OpenVPN once, to turn connection events on, and says so first: connected users drop for a few seconds and reconnect by themselves.

### Added
- **Connection events.** OpenVPN tells the tool each time a client connects or disconnects, so a link ends within seconds of its first connection. The update turns them on only on a `server.conf` this tool's setup made, and only when every check passes. Diagnostics show them in a group of their own. Where they are off, a check every five minutes ends the links of connected clients.
- **List clients** has a **LAST SEEN** column: `now`, how long ago, or `never`, and `-` while connection events are off.
- **A profile kept on the server ends like a link:** at its time, or at the first connection of its client, with the copy made for the SSH user. The time is **Shares expire after**, in Settings › Sharing. Menu 6 shows the time left for each file, and whether it was read. A file kept by an earlier version gets the whole time from the update.
- **An encrypted backup of the CA,** in Maintenance › **Back up the CA now**. It is encrypted to an `age` public key, so the server cannot open it, or with a passphrase for that one backup. It holds the CA and its key, the issued certificates with their keys, the server's own files and settings, and the client records, never a profile. Restoring it needs the private key or the passphrase, which stay with you. A backup is also made after each new client, each revocation, and once a day when something changed. The newest 14 are kept in `/var/backups/darban-pki`.
- Diagnostics show the newest backup. **The newest backup of the CA is missing or damaged** means its archive was deleted, or no longer has the bytes its manifest recorded; the daily backup then makes a new one.
- **Restore** of a backup opened with your key, with `sudo darban restore <file.tar> --ca-fingerprint <sha256>` or `--ca-from <profile.ovpn>`. Every check runs before anything changes. A backup of the CA in use that does not know a certificate issued, or a revocation made, after it is refused with nothing changed. A restore that stopped half way is finished with `--resume` or undone with `--rollback`, and Diagnostics name it until then.
- **Diagnostics** open with one summary line and only what needs attention, each with what to do; **Show all checks** shows the rest. `sudo darban status` still prints every check.
- **Connected now** shows how long each session has lasted and its traffic.

### Changed
- **The link service sees less.** OpenVPN's files, the Let's Encrypt folder, the backups, the client records, the event queue and `/etc/shadow` are hidden from it, and it can open no unix socket, so OpenVPN's management interface is out of its reach. It needs none of them. On a server without connection events, a link therefore ends within five minutes of the connection, not ten seconds.
- **Settings › Link certificate** shows the state and four choices: **Keep it**, which is what Enter does, **Renew now** (or **Get a trusted one**), **Use another certificate**, and **Details**, with the dates, the fingerprint and this week's certificates.
- **The link result** shows what to send first, then the choices to copy it; the rest is under **More about this link**. **Keep it on the server** asks which computer will download the file and shows that one command.
- The header shows a healthy blocklist as one mark on the server line, and the menu has one hint line.
- The link certificate and its key change as one pair, and the pair kept to undo a change is a real copy. A certificate made only for clients is refused, with the reason.
- **Uninstall this tool only** removes this tool's hook from certbot's renewal of the link certificate, keeps the certificate, and says that certbot still renews it and how to delete it. Using the certificate again puts the hook back.

### Fixed
- A link made at the moment the link service ended was sometimes refused with "the port for links, is now used by another program", although no other program held the port.
- A revocation whose links the link service held at that moment stopped short. The rest now runs: the CRL, the copies and the session. It says `link cleanup unfinished`, Diagnostics show it in red, and `sudo darban repair-crl` finishes it. The repair finds what a revoked certificate left by the certificate inside each file, so a link of a client issued again under the same name stays.
- **Remove everything** with the certificate kept did not report a failed removal of certbot.
- Diagnostics check the CRL as OpenVPN reads it: missing, unreadable for OpenVPN's user, or due for renewal within 7 days. They warn when the NAT rules run but their file is gone, so a reboot would cut the internet, and the install writes the file again. With a link open, they check that the link port answers with the link certificate.
- On Ubuntu 26.04, an update sometimes stopped with "INSTALL INCOMPLETE: could not load the NAT rules", and Diagnostics sometimes said the TCP MSS rule was missing, although the rules were loaded and right. The check read the rules before nftables had finished printing them.
- `sudo darban status | head` no longer says it ended unexpectedly; it ends with status `141`, as any command cut short.

### Going back to v1.0.0-rc.10
Setup › Restore previous version works. rc.10 has no connection events, so their units are removed first. The event script and its lines in `server.conf` stay, every client still connects, and the tool shows the command that removes them. rc.10's own link service then ends a link by asking OpenVPN, as before. Backups made by this version stay in `/var/backups/darban-pki`; rc.10 neither makes nor reads them.

## [1.0.0-rc.10] - 2026-11-14

Release candidate for `v1.0.0`, for testing on a server that is not in use. It replaces `v1.0.0-rc.9`, with the fixes from its test on a real server: a kept link certificate now really survives a removal, the Link certificate screen is clear, and the settings menus explain themselves. A server on `v1.0.0-rc.6` or later reaches it from the menu (Setup › 2) or with `sudo darban update`.

### Changed
- **Settings › Link certificate** asks "What do you want to do?", and Enter changes nothing. The Let's Encrypt row says whether it renews this tool's certificate or gets a new one, one of 5 a week. A self-signed certificate can be chosen again, after a confirmation, and the fingerprint can be shown.
- After a new install, a kept certificate that ends sooner than a link may last is renewed without a question. It is judged against the link lifetime, not a fixed 25 hours.
- **Remove everything** says until when the kept certificate is valid.
- **Settings** and **Advanced** open with a line on what they hold, mark with `*` the items that restart OpenVPN, and each setting first says what it changes. DNS, data ciphers and keepalive offer common values as a numbered list; a value can still be typed. The VPN network question suggests a free network, and the link port question shows the free ports.

### Fixed
- **Remove everything** with the certificate kept still purged Ubuntu's `certbot` package when the setup had installed it, and that purge deletes `/etc/letsencrypt`. The next install then asked Let's Encrypt for a new certificate. certbot's packages are now removed, not purged, when the certificate is kept.
- A renewal by certbot's timer restarted the link service and cut a download in progress. certbot's hook now reloads it; an older hook in certbot's renewal file is moved to the reload.

## [1.0.0-rc.9] - 2026-11-14

Release candidate for `v1.0.0`, for testing on a server that is not in use. It replaces `v1.0.0-rc.8`, with the changes from its test on a real server and from three rounds of review: the update notice shows at once, the link certificate is judged by itself and reaches open links without a restart, and the certbot snap is installed more reliably. A server on `v1.0.0-rc.6` or later reaches it from the menu (Setup › 2) or with `sudo darban update`.

### Changed
- The menu looks for a new release when it starts, at most once an hour, and the first screen waits up to two seconds for the answer, so a new version shows at once. **Setup** shows the state beside **Check for updates**: a new version, up to date with the time of the check, or why it is not known. The setting is now called **Update notice**.
- Whether browsers trust the link certificate is judged from the certificate itself: its dates, its address, its key and who issued it. The Settings line, the note for the person and the password question all use this check. Before, a link into the Let's Encrypt folder or a copy from another tool counted as trusted whatever its state.
- **Settings › Link certificate** shows the source, `Valid from … until …`, whether certbot's timer is active, and the new and renewed certificates this tool recorded in the last 7 days, with the note that Let's Encrypt keeps the real count.
- This server's record of certificates no longer blocks a request; it only warns. Let's Encrypt decides, and its own refusal time is shown.
- A renewal says how it ended: renewed, not due yet, or failed with the current certificate kept. After a new install, a kept certificate that cannot be used is named with the reason.
- A certificate changed in Settings reaches open links at once: the link service reloads it, a download in progress finishes, and the tool checks that the port answers with it. One the service does not take is undone.

### Fixed
- A failed update check is tried again ten minutes later, not the next day, and keeps the version known before. A refusal for GitHub's own limit is named, and its time is kept.
- Renewals were recorded as new certificates. Each line now says new or renew; older lines count as unknown.
- A failed certbot snap install is tried once more, and an install snapd is still working on is waited for. A certbot snap that was already on the server is only refreshed, and **Remove everything** no longer removes it.

### Going back to v1.0.0-rc.8
Setup › Restore previous version still works, and nothing breaks. rc.8 reads the same update and certificate records, but its own behavior returns: the daily update check, every recorded certificate counted toward the weekly limit, and trust judged from the kind of file.

## [1.0.0-rc.8] - 2026-11-11

Release candidate for `v1.0.0`, for testing on a server that is not in use. It replaces `v1.0.0-rc.7`, with the changes from its test on a real server: the link certificate is kept and renewed instead of requested again, and menu 6 can show a link again. A server on `v1.0.0-rc.6` or later reaches it from the menu (Setup › 2) or with `sudo darban update`.

### Changed
- Menu 6 is **Links and files (show, cancel, delete)**. It says how long a link and a file stay, groups open links and files on the server, and a chosen row opens what can be done with it: show a link again and copy it, or cancel it; show the download commands again and copy one, or delete the file after a confirmation. A number alone removes nothing. Links made before this version cannot be shown again.
- When the link certificate this tool got earlier already covers the address, it is renewed with `certbot renew` instead of requested anew. certbot tells Let's Encrypt which certificate it replaces, and such a renewal can be exempt from the weekly limit.
- **Settings › Link certificate** shows how many of the 5 new Let's Encrypt certificates a week for this address were used. When none is left, no request is sent, and the tool says when the next one can be.
- When Let's Encrypt refuses a certificate for the weekly limit, the tool shows the time it gives. Other failures point to certbot's log.

### Fixed
- **Remove everything** no longer deletes the link certificate by default. Let's Encrypt gives at most 5 new certificates a week for the same address, and each new install asked for one. It now asks, keeps the certificate unless you choose to delete it, and a new install on the same server takes it back without a question or a request.

## [1.0.0-rc.7] - 2026-11-10

Release candidate for `v1.0.0`, for testing on a server that is not in use. It replaces `v1.0.0-rc.6`, with the fixes from an audit of its code: safer link certificates, a lock shared by the link service and the menu, and exact guides. A server on `v1.0.0-rc.6` reaches it from the menu (Setup › 2) or with `sudo darban update`; an older one needs the install command.

### Removed
- The install no longer moves settings and files from the tool's earlier name, `mzx-openvpn-manager`, and the diagnostics no longer accept its NAT table, `mzx_openvpn`. No server uses that name any more.

### Fixed
- A link certificate whose key does not match it, whatever left them so, is replaced at the next link. Before, every link failed until the certificate was changed by hand.
- A new link certificate, from Let's Encrypt or self-signed, is made beside the current one and then put in place, so a failure keeps the current pair.
- Cancelling a link, revoking its client, or removing an expired link now waits for a download in progress, so the link service cannot write back the record of a link that is being removed.
- The guides say that a password the administrator chose may have spaces or symbols, and only the suggested one has none; that revoking ends the client's open connection when it can, and asks what to do when it cannot; and that opening the downloaded profile was tested on Android and Windows.

## [1.0.0-rc.6] - 2026-11-10

Release candidate for `v1.0.0`, for testing on a server that is not in use. It replaces `v1.0.0-rc.5`, with the fixes and changes from its test on a real server. A server on `v1.0.0-rc.5` or older reaches it with the install command, not with `darban update`; from this version on, `darban update` offers the next test version.

### Changed
- A test version is offered the newest release, test versions included, so `darban update` moves a release candidate to the next one and then to the final version. A final version is still offered only final versions. Up to `v1.0.0-rc.5`, a test version was offered nothing; leave it once with the install command of the newer version.
- Settings shows the link port by number, also before the first link: the port that link will take.
- The password question shows the suggested password on its own line, in the color it has with the link, and says that Enter uses it. A password of your own is a word or a short phrase of at least 9 characters, in English letters, digits, spaces or symbols, so it types the same on every device.
- Keeping the profile on the server asks no password, since the admin fetches it over SSH, and offers to copy the Windows command, the macOS or Linux command, or the SFTP address.

### Fixed
- A setting saved from the menu takes effect at once. Each action runs apart from the menu, which kept the values it had read at start: Settings showed the old link lifetime, link port, new client lifetime or download access, and the next link or client still used them, until the menu was opened again.

## [1.0.0-rc.5] - 2026-11-10

Release candidate for `v1.0.0`, for testing on a server that is not in use. It replaces `v1.0.0-rc.4`, with the changes asked for after its test on a real server: easier sharing, a link lifetime setting, and menus ordered by use. The main menu numbers changed.

### Changed
- The menus are ordered by use and grouped. The main menu: 1 Create client, 2 List clients, 3 Connected now (moved from Maintenance), 4 Revoke client, 5 Share a profile, 6 Waiting to be picked up, 7 Settings, 8 Maintenance, 9 Setup. Settings groups the server address and port, then the link lifetime, port and certificate, then Advanced; the link port moved there from Advanced.
- "Active links" and "Delete server copy" are one item, **Waiting to be picked up**: open links, with the time left and whether the file was downloaded, then profile files kept on the server. A row's number cancels the link or deletes the file.
- Sharing a profile asks one question with two answers: a temporary link, or keeping the file on the server with every command to download it, which replaces "My own computer" and "Later". The QR code is no longer a way of its own: it holds the same link, so it is an option of the link's copy question.
- How long a temporary link works is a setting, **Settings › Link lifetime**: 24 hours by default, or any whole number of hours from 1 to 72. Sharing no longer asks for it. When the link's certificate ends sooner, the link gets the whole hours left, and the tool says so.
- A temporary link is shown with its password and its note in one block, under `Link:`, `Password:` and `Note:`, with no frame or indent, so one mouse selection takes all of it. The password is bold and colored.
- After a link, Enter copies that block to the clipboard of your own computer, over SSH, where the terminal allows it (OSC 52). A second option copies it without the password, to send that another way. After a download, the password can be copied the same way.

## [1.0.0-rc.4] - 2026-11-09

Release candidate for `v1.0.0`, for testing on a server that is not in use. It replaces `v1.0.0-rc.3`, whose setup stopped on a public IP address.

### Changed
- A first link takes the first free port of 9347, 9563 and 9741 instead of 443, 8443 and 9443, which panels such as 3x-ui and tools such as Portainer often use; a link would then hold their port while it lasts. A port already saved stays as it is, and Settings › Advanced › Share link port changes it.
- TCP MSS for VPN traffic is limited to 1280 instead of 1300, for a little more room on paths with a smaller MTU.

### Fixed
- A new server on a public IP address finishes the setup again. In `v1.0.0-rc.3` the setup stopped without a word right after "OpenVPN ... installed": reading certbot's version from `apt-cache` ended early, `apt-cache` was killed by SIGPIPE, and `pipefail` turned that into a failure. The certbot step now reads to the end, and nothing that fails inside it can stop the setup.
- A temporary link opens on a device that is already connected to the same server. The TCP MSS limit covered traffic through the server, but not connections to the server itself, so the page did not load through the VPN on networks that drop split packets. The limit now also covers those, and diagnostics check it.
- Esc on the question of how long a link works says that the client was still created, and where to share or revoke it.

## [1.0.0-rc.3] - 2026-11-09

Release candidate for `v1.0.0`, for testing on a server that is not in use. It replaces `v1.0.0-rc.2`, with the fixes from its first test on a real server and from an audit of the code and the guides.

### Changed
- A temporary link works for at most 24 hours, 1 hour or 15 minutes, and ends sooner once a connection with its profile is seen; Enter means 24 hours. Until then the page and the file can be opened again, and menu `5` shows whether the file was downloaded.
- The Persian README, guides and link page are rewritten in plain, formal Persian, with the technical names kept as they are. They say only what is checked, and the English guides now carry the same additions: a split tunnel in the connection check, the self-signed certificate case, the TCP MSS term, and what not to send in a problem report.
- The link page is in Persian when the device's language is Persian, and in English otherwise. It no longer has a button that opens OpenVPN Connect directly, which opened the app on Android without importing the profile; the downloaded file is opened instead.
- The note to send with a link is shown in English only, because a terminal shows Persian backwards. The Persian note is in the sharing guide.
- A new server suggests a random free UDP port from 1024 to 1999 instead of 1194.
- A suggested key password is 9 characters in one piece, without dashes.
- Profiles carry the client's name for OpenVPN Connect to show, instead of the server address.
- The Setup menu lists About first, then the update entries, and the two removals last.
- The end of a new install, leaving the menu, the README and the guides say how to open the menu again: `sudo darban`.
- Links take a trusted certificate already on the server for the same address, from certbot, a panel such as 3x-ui, or acme.sh, and copy it again after a renewal there. **Settings › Link certificate** also takes a certificate file by its path. A Cloudflare Origin certificate is named and not used, because browsers trust it only through Cloudflare's proxy.
- Colors have one meaning each, across the menus and messages: cyan for the title and the keys to press, blue for groups and values, dim for labels and hints, magenta for what to type or do (every command, and the part after `→`), green, yellow and red for success, warnings and errors, and red for menu items that cannot be undone. Only the eight basic colors are used, so a light or dark terminal shows them in its own theme, and every message keeps its symbol and words. `NO_COLOR=1` still turns them off.
- The Let's Encrypt question lists Yes first, and Enter means Yes. The setup installs certbot on a public address, so the first link does not wait for it.

### Fixed
- Websites open through the VPN on networks that drop split packets, such as many mobile and home networks; before, only apps that send small packets worked. TCP is limited to segments that fit in one tunnel packet, an update adds the rule to an existing install, and diagnostics check it.
- The port for links, and port 80 for a certificate, count a program that listens only on the public address, and the remembered link port is checked again for each link, with the name of the program that took it.
- Check for updates no longer shows curl's 404 line while no stable release exists; it says the installed version is the newest offered.
- Esc on the question of how long a link works cancels: no link is made, no password is shown for one, and the tool does not wait for a connection.
- Messages and guides say what is really checked. Diagnostics report the TCP MSS rule, not that websites open on every network. A link ends when a connection with its profile is seen, checked every 10 seconds, and a server without a local management interface is told that its links last until their time is up. A trusted certificate for links is possible, not promised.
- Taking a certificate from another tool copies the certificate and key beside the current pair, checks them as a pair, and only then replaces it, so a failure or a renewal half way keeps the current pair.
- The link page ignores a language marked `q=0`.
- The guides show Setup's current numbers, and a test compares them with the menu.
- The backup that Remove everything makes is named as not encrypted, on screen and in the guide. The guide's command for an install without questions fails when the download fails.

## [1.0.0-rc.2] - 2026-11-08

Release candidate for `v1.0.0`, for testing on a server that is not in use. It replaces `v1.0.0-rc.1`, whose documented install command stopped at the first question.

### Changed
- The install command is now `sudo bash -c 'curl -fsSL .../get.sh | bash'`, with options after `bash -s --`. The README, the guides and the hints in the tool use it.

### Fixed
- The install command no longer stops at the first question. With `curl ... | sudo bash`, as `v1.0.0-rc.1` and earlier showed it, sudo on Ubuntu 24.04 and 26.04 keeps the keys from the setup questions over SSH, as a normal user and as root. That form on a new server is now refused before anything is downloaded, with the command that works.

## [1.0.0-rc.1] - 2026-11-08

Release candidate for `v1.0.0`, for testing on a server that is not in use.

### Changed
- Enter means no password on the key. A password, when chosen, is much slower to guess from a stolen file.
- A trusted certificate for an IP address comes from a certbot that is new enough, or from the Certbot snap; a server with neither is not offered one.
- While the link certificate is self-signed, each share by link offers a trusted certificate again. Enter still means No.
- Messages and guides say only what is shown: a connected client proves the server and the provider's firewall, not the internet on the device; the note for a self-signed link asks to go past the warning only for that link.

### Fixed
- Diagnostics check the rules that really run: both rules that keep clients apart, NAT for the current VPN network, and an ALLOW rule in `ufw`.
- An update repairs NAT left on another network, and a failed NAT rule leaves the install marked unfinished, so the same command tries again.
- Repairing an install that stopped half way no longer fails on files that were never copied.
- A trusted link certificate that still works stays when a new one cannot be had.
- Remove everything never deletes the profile folder as a whole, and removing or revoking a profile also deletes the copy made for a non-root download user.
- The Advanced menu no longer prints every shell variable.
- Diagnostics report NAT that sends traffic out through an interface the server no longer has, or through another one than the default route, and a NAT rule without masquerade. An update moves NAT from a missing interface to the one of the default route.
- A temporary link never lasts longer than its certificate; a longer time is asked again.
- The installer says when it could not check a NAT file edited by hand, and setup and guides no longer tie the browser warning to a domain name.

## [1.0.0-beta.1] - 2026-11-07

First pre-release, for testing only.

### Server
- Set up a new Ubuntu 24.04 or 26.04 server with OpenVPN from the stable project channel, and the Virtual HWE kernel only if the running kernel needs it.
- Continue a setup that stopped half way, or undo it.
- Keep clients apart from each other and from the cloud metadata service.
- Remove only what the setup added: files, `ufw` rules, repository files and certificates that were there before stay.
- Remove everything the setup added, or only the tool.

### Clients
- Create, list, revoke, and reuse a revoked name safely.

### Sharing
- One-time temporary links, QR codes and `scp`/`sftp` commands.
- Optional password on the private key.

### Reliability
- Daily CRL renewal, with protection against a restored old CA database.
- Repair of interrupted revocations.
- Advanced settings with automatic rollback.

### Maintenance
- Update notice, update, and restore of the previous version from inside the tool.
