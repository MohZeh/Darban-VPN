# Advanced

[Back to README](../../README.md) · [فارسی](../fa/advanced.md)

You do not need this page for normal use.

## Read the script before running it

Download it, read it, then run it:

```bash
curl -fsSL https://github.com/MohZeh/Darban-VPN/releases/download/v1.0.1/get.sh -o get.sh
```

```bash
sudo bash get.sh
```

The one-line command runs `curl` inside `sudo` on purpose. In the form `curl ... | sudo bash`, sudo reads the pipe and, on Ubuntu, runs the command in a terminal of its own, so the keys you press never reach the setup questions. `get.sh` notices that form on a new server and stops before it downloads anything.

`get.sh` downloads the release and checks it against `SHA256SUMS`. If they do not match, it runs nothing. The checksum comes from the same release, so it catches a damaged download, not a compromised account.

If you doubt a release, GitHub can check it with its own attestation: `gh release verify v1.0.1 --repo MohZeh/Darban-VPN`, and for a file you downloaded, `gh release verify-asset v1.0.1 get.sh --repo MohZeh/Darban-VPN`. The installer does not run these checks.

From v2.0, a release also has signed build provenance for each file, which says that this repository's release workflow built it from the tagged commit. For a file you downloaded: `gh attestation verify darban-ovpn-amd64.tar.gz --repo MohZeh/Darban-VPN`.

## Install a specific version

Use the address of that release. It installs its own version:

```bash
sudo bash -c 'curl -fsSL https://github.com/MohZeh/Darban-VPN/releases/download/v1.0.1/get.sh | bash'
```

A server never goes back to an older version by itself. You have to name the version, with `--version` and its number. From v2.0, the installer first looks at how this server keeps its data. When the version you named cannot read that data, it says so, installs nothing and changes nothing.

### Going back from v2.0 to v1.0

**This is not possible.** v1.0 cannot read the data of v2.0. The names of clients, and the users and their profiles, would be lost.

- **v1.0 does not warn you.** Its installer is older than this rule, so it does not know that it must stop. Do not run an install command of v1.0 on a server that has v2.0. This also holds when you uninstalled only the tool, because its data is still on the server.
- **Take a snapshot before the update.** Before you update from v1.0 to v2.0, take a snapshot of the whole server in your provider's panel. To go back, restore that snapshot.
- **After the snapshot is restored, check your clients.** The server is again as it was that day. A client you made after it is gone, and one you revoked after it works again: revoke it again.

## Install without questions

```bash
sudo bash -c 'set -o pipefail; curl -fsSL https://github.com/MohZeh/Darban-VPN/releases/download/v1.0.1/get.sh | bash -s -- --yes --host vpn.example.com --port 1194'
```

`set -o pipefail` makes the command fail when the download fails, so a script that runs it sees the error. Without it, a failed download still ends with status 0, although nothing is installed.

| Option | Meaning |
|---|---|
| `--yes` | Ask nothing; use the defaults |
| `--host NAME\|IP` | The address clients connect to |
| `--port N` | The UDP port |
| `--proto udp\|tcp\|both` | What OpenVPN listens on: UDP (the default), TCP only, or both. The setup never asks about it. `both` needs OpenVPN `2.7.5` or newer |
| `--tcp-port N` | The TCP port, with `--proto tcp` or `both`: from 1024 to 65535, or `443`. Without it, a random free port from 1024 to 1999, never 1194 or the UDP port. With `--proto tcp`, `--port` is not used |
| `--subnet A.B.C.0` | The VPN network, a private `/24` |
| `--dns "IP [IP]"` | DNS for clients |
| `--split-tunnel` | Send only VPN traffic through the server |
| `--open-ufw` | Add the `ufw` rules. With `--yes` alone, `ufw` is not changed |
| `--install-kernel` | Install the Virtual HWE kernel even if the running kernel has the `ovpn` module |

## What the install does

- Adds the OpenVPN project's apt repository (stable channel) and installs `openvpn`, `easy-rsa` and `nftables`.
- On a public address, also installs `certbot`, as the last step, when OpenVPN already runs, so temporary links can get a Let's Encrypt certificate: Ubuntu's package for a domain name, and the Certbot project's snap for an IP address. A failed snap install is tried once more, and an install snapd is still working on is waited for. A certbot snap that was already on the server is only refreshed, and **Remove everything** leaves it there. If this fails, the VPN install goes on, and the first link tries again.
- If the running kernel has no `ovpn` module, installs `linux-image-virtual-hwe-24.04` or `linux-image-virtual-hwe-26.04`, matching the system, without recommended packages. If apt plans firmware or graphics packages, the setup stops. A container needs no kernel.
- Creates a CA in `/root/pki` and a server certificate valid for 10 years.
- Makes the system user `darban-openvpn`, which OpenVPN runs as once it has started. It has no home and no login shell, and nothing else runs as it. A user or a group of that name that the setup did not make stops it before it changes anything.
- Writes `/etc/openvpn/server/server.conf`, enables IPv4 forwarding, and adds NAT for the VPN only, in its own nftables table.
- Keeps clients apart: they cannot reach each other, or the cloud provider's metadata service at `169.254.169.254`, through the server. They can still reach other private networks the server reaches. A `client-to-client` line added to `server.conf` would let OpenVPN pass traffic between clients itself, past these rules, so Diagnostics report it.
- Limits TCP MSS for VPN traffic to 1330 in both directions, or to the value set in **Settings › Advanced › TCP MSS**, only for connections that announce a larger one: traffic through the server, and connections to the server itself, such as a temporary link opened on a device that is already connected.
- Starts OpenVPN, and writes details to `/var/log/darban-setup.log`.
- Turns on [connection events](#connection-events), with one more restart of OpenVPN, before any client exists.

If a kernel is added, the current one stays as a fallback and nothing reboots automatically. The VPN works at once without [DCO](glossary.md#dco).

The address comes from the network interface. Behind NAT, it is looked up with `api.ipify.org`, then `ifconfig.me`, which see this server's address.

| Default | Value |
|---|---|
| VPN port | A random free UDP port from 1024 to 1999, never 1194 |
| VPN network | First free `/24` from `10.8.0.0` |
| Routing | All client IPv4 traffic |
| Client DNS | `1.1.1.1`, `9.9.9.9` |

## A server that already runs OpenVPN

If `/etc/openvpn/server/server.conf` exists, the server setup is skipped, and the installer does not change your OpenVPN configuration or restart it. It expects:

- OpenVPN 2.7 over IPv4, with the listener lines of [UDP, TCP or both](#udp-tcp-or-both), and exactly one `tls-crypt` directive using `/etc/openvpn/server/tls-crypt.key`
- Easy-RSA 3 at `/usr/share/easy-rsa/easyrsa`, with its PKI in `/root/pki` and a CA key without a passphrase
- The server certificate recorded in the PKI's `index.txt`
- `crl-verify /etc/openvpn/server/crl.pem` with a valid CRL. When the `ca` file holds other CAs too, put the CRL of each in the same file: the tool keeps them when it publishes its own, and **Diagnostics** name a CA whose CRL is not there. The tool does not renew the CRL of another CA
- The unit `openvpn-server@server.service`, running

If a check fails, the installer stops before installing anything and says why. On such a server **Remove everything** is refused, and changing the VPN network is refused because this tool does not manage its NAT. [Connection events](#connection-events) stay off, because they need lines in your `server.conf`.

For single-client disconnect, add a local management socket. The same socket lets a temporary link end when a connection is seen; without it, links end only when their time is up:

```text
management /run/openvpn-server/darban.sock unix
```

## Connection events

With connection events, OpenVPN tells this tool when a client connects and when a session ends. A temporary link, or a file kept on the server, then ends within seconds of the first connection, and the table of certificates (`sudo darban list`, or `c` in menu `2`) shows when each client was last seen.

- **The script.** OpenVPN runs `/usr/local/libexec/darban-ovpn-event` as its own user, the one `server.conf` names, at each connection and at the end of each session. It writes one line into a queue, and never holds up a connection, even when the queue is missing or full. It refuses only the profiles of a user who is suspended or whose time is up.
- **The lines.** The install adds three lines to `server.conf`: `script-security 2`, and `client-connect` and `client-disconnect` with that script. Adding them restarts OpenVPN once, and if OpenVPN does not come back, the previous file is restored.
- **The queue.** `/run/darban-events` is a tmpfs of its own, of 2 MB, so a full queue never fills `/run`. Its path unit starts `darban events` as root, which checks each line and applies it. A malformed line is set aside in `bad/`, with its reason; one that cannot be applied now waits and is tried again, at the latest by the next five-minute check.
- **The five-minute check.** `darban-sweep.timer` runs `darban sweep` a minute after boot and every five minutes: it applies what is left, ends expired links and files kept on the server, and ends the link or file of a client that is connected although no event said so. It also begins the days of a user who waits for the first connection and is connected, and refuses and disconnects a user whose time is up. It ends the open connection of a suspended user too, when that could not be done at the moment of the suspension.
- **The watcher of the volumes.** While a user with a volume limit is connected, `darban-watch.service` reads the kernel's counters every ten seconds. When most of what was left is gone, it asks for the five-minute check at once, which counts, and disconnects the user once the volume is used up. It starts and ends by itself, and can do nothing but read the counters and ask.
- **The timer for kept files.** `darban-expire.timer` runs the same check when the next file kept on the server is due, so a file goes at its time within a few seconds as a rule. The tool sets it again after each file it makes or deletes. It does not survive a reboot, and if it cannot be set the five-minute check deletes the file, at most five minutes late; **Diagnostics** then warn.
- **Which share.** When a profile names its share, OpenVPN passes the name to the script, and a connection ends only that share; another copy of the same client leaves it. Profiles do not name it yet: whether every OpenVPN Connect imports such a profile is still being tested. `SHARE_ID_IN_PROFILE=yes` in `/etc/darban/config` turns it on, for that test only. The name can only narrow what a connection ends; it never lets anyone in.

The lines are written only into a `server.conf` this tool's setup made, and only when each check passes: no other `client-connect` or `client-disconnect` script, `script-security` not set to 0 or 1, the script can run as the user `server.conf` names, OpenVPN's unit does not limit `LimitNPROC` to 64 or less, and the queue is mounted. Otherwise the install says why, nothing changes, and links end as before: when their time is up, or when the five-minute check sees the connection. After fixing the cause, turn them on with:

```bash
sudo darban enable-events
```

**Diagnostics** show the group **Connection events**: the queue, its path unit and the five-minute check, events waiting more than 10 minutes, lines set aside, and the process limits of OpenVPN. Darban shows the faults it can see. If one connection's event is lost silently, that link stays open until it expires.

**Trust boundary.** The queue takes what the user OpenVPN runs as writes. `server.conf` names that user, and `sudo darban status` says which it is:

- **`darban-openvpn`**, on a server set up by v2.0 or later. Only root, and OpenVPN with its script, can write there. What is left is OpenVPN itself: if it were taken over, it could report what did not happen.
- **`nobody`**, on a server set up before that. An update does not change it. Any other program that runs as `nobody` on this server can write there too, so run no other service as `nobody` on such a server. A new install gives OpenVPN a user of its own.

Whoever can write there can end a client's temporary link early, make the table of certificates show a wrong `LAST SEEN`, or fill the queue, so that links end only when their time is up. It can also report the end of a session that moved more than it did, and so use up a user's volume. Darban does not count what cannot be true: a session that began after now or before its profile was made, or more bytes than a connection can move in that time. Below that it cannot tell. It cannot open a link, let a client in, or touch a file outside the queue. Run nothing else as the user of OpenVPN, whichever it is.

**Uninstall this tool only** stops the timer for kept files first, then removes the units and the queue, and keeps the script and its lines, so OpenVPN needs no restart and every client still connects; the script then records nothing. The summary shows the command that removes them, in this order: the lines, a restart of OpenVPN, then the script. The user `darban-openvpn` stays too, because OpenVPN does not start without it. **Remove everything** removes all of it.

## Advanced settings

Open **Settings › Advanced**. Items marked `*` (1 to 6, and the OpenVPN protocol in **Settings**) change `server.conf` and restart OpenVPN: connected users drop for a few seconds and reconnect by themselves. Each item first says what it changes. Where common values exist, they come as a numbered list: type the number, or type a value of your own.

| # | Setting | Notes |
|---|---|---|
| 1 | Traffic routing | **Full tunnel** sends all client IPv4 traffic through the server, and IPv6 goes directly, outside the VPN; **split tunnel** only the VPN network. Switching to full adds default DNS if none is set. The server needs NAT for the full tunnel |
| 2 | DNS for clients | One or two IPv4 addresses, or one from the list: Cloudflare, Google (tells the DNS of each site asked for the first three parts of this server's address), Quad9 (blocks known malicious sites), AdGuard (blocks ads and trackers). Not used in a split tunnel, where clients keep their own |
| 3 | VPN network | A private `/24` ending in `.0`, not overlapping an existing route; the tool suggests a free one. NAT follows the change. Refused if this tool did not create the NAT. Fixed addresses from `client-config-dir` or `ifconfig-pool-persist` are not updated |
| 4 | Data ciphers | `AES-256-GCM`, `AES-128-GCM`, `CHACHA20-POLY1305`, separated by colons, or one of three ready lists. Others would turn DCO off. Clients with no cipher in common must get a new profile |
| 5 | Keepalive | Ping interval and timeout in seconds, or one from the list: normal `10 60`, mobile networks `20 120`, quicker `5 30`. The timeout must be at least twice the interval |
| 6 | Log detail | `0` to `6`, where `3` is normal. `4` and up are for troubleshooting and can log private details |
| 7 | New client lifetime | Days for new client certificates, such as `365` or `730`, or `0` for the Easy-RSA default of 825 days. No restart |
| 8 | Download access | SSH address, port and user shown in `scp` and `sftp` commands. No restart |
| 9 | TCP MSS | The largest TCP segment through the VPN, from `536` to `1460`, or `0` for the default, `1330`. Lower it, for example to `1280`, only when websites still do not open on some network. It applies at once to new connections, with no restart, and backups keep it |

The link settings are in **Settings** itself, under **SHARING**: **Shares expire after**, which holds for files kept on the server too, **Link port** and **Link certificate**. None of them restarts OpenVPN.

### Link certificate

**Settings › Link certificate** shows the certificate links use now, and how it is renewed. **Details** also names the program that got it, and **Diagnostics** do too.

- **certbot** gets this tool's Let's Encrypt certificate, as before: Ubuntu's package for a domain name, the Certbot project's snap for an IP address.
- **acme.sh** only when the server has no snap and certbot cannot do it: an IP address needs certbot 5.3 or newer, which Ubuntu does not ship yet, or Ubuntu's certbot cannot be installed. The tool downloads the one file `acme.sh` of version 3.1.6, at the commit of its release on GitHub, and installs it only when the file has the SHA-256 written in the tool. Nothing else of acme.sh is needed: no DNS, deploy or notify scripts. It lives in `/var/lib/darban-acme`, with its own account and settings, and nothing in root's home or crontab. The timer `darban-acme.timer` renews the certificate twice a day when it is due, and the renewal reaches open links. acme.sh is GPLv3 and runs as a program of its own; none of its code is in this tool.
  If the download does not have that SHA-256, nothing is installed: the download was cut short or changed on the way. Try again later; if it fails again, update Darban, or install snap so certbot is used.
- **Test Let's Encrypt with its staging server** asks Let's Encrypt's staging server for a test certificate. It shows that TCP 80, the address and the way to a certificate work, without using one of the 5 certificates a week. Browsers do not trust it. It has a name of its own, `darban-ovpn-links-staging` with certbot or `/var/lib/darban-acme/staging` with acme.sh, and it never replaces, renews or counts as the links' certificate. The screen shows where it is kept and offers to delete it. **Remove everything** deletes it in any case.

**Remove everything** removes acme.sh, its timer and the certificates it got, when this tool installed it.

**How a change is applied:** you confirm it, `server.conf` is backed up next to itself (the newest five are kept), and OpenVPN restarts. If a port OpenVPN listens on, UDP or TCP, does not return within 5 seconds, the previous file is restored and OpenVPN restarted. If that also fails, an urgent message says so. This check is local: it cannot prove that clients reach the server from the internet.

### UDP, TCP or both

**Settings › OpenVPN protocol** chooses how clients reach OpenVPN:

| # | Choice | What it means |
|---|---|---|
| 1 | UDP only (recommended) | The default, and the fastest |
| 2 | TCP only | For a network that blocks UDP. Every profile that uses UDP stops working, so the question says so and its default is No |
| 3 | Both: UDP first, TCP when UDP is blocked | One OpenVPN listens on both. A profile shared afterwards tries UDP, and after 5 seconds without an answer, TCP. Needs OpenVPN `2.7.5` or newer |
| 4 | Change a port | With both, it asks which one |
| 5 | Share the TCP port | Shown only while OpenVPN listens on TCP; see below |

**TCP is for networks that block UDP, not a way to hide the VPN.** A careful look still sees OpenVPN. TCP inside TCP is slower, especially on a lossy network, so UDP stays the default and comes first with both. Where only web ports are open, type `443` as the TCP port.

The suggested TCP port is a random free one from 1024 to 1999, as for UDP, never 1194, the link port or this server's UDP port; Enter takes it. A typed port from 1024 to 65535, or `443`, is taken when no other program uses it on TCP and it is not the link port. Before anything changes, the screen says which port to open in your provider's firewall and which profiles stop working or need to be shared again. The mode is read from `server.conf` alone:

```text
port 1543
proto udp4
```

for UDP only, `proto tcp4-server` in place of `proto udp4` for TCP only, and for both:

```text
local * 1543 udp
local * 443 tcp
```

`explicit-exit-notify 1` stays only with a UDP listener, and profiles with a UDP remote have it too: a client that quits ends its session at once, instead of about two minutes later. **Diagnostics** check each port and its ufw rule with its own protocol, a TCP port that is also the link port, and OpenVPN older than `2.7.5` with both.

**Share the TCP port.** Off by default. With it on, a connection to the OpenVPN TCP port that is not OpenVPN goes to the link page, which then listens on `127.0.0.1` only and stays up: whoever probes the port sees an ordinary HTTPS site, and links use that port instead of one of their own, so `443` can serve both. OpenVPN tells the link page each visitor's real address through files in `/run/darban-port-share`, so the limit per address still works. Turning it on or off restarts OpenVPN, with the same backup and rollback.

`/etc/darban/config` holds tool settings. It is read as data and never executed.

```text
DOWNLOAD_SSH_HOST=203.0.113.10
DOWNLOAD_SSH_PORT=22
DOWNLOAD_SSH_USER=root
CLIENT_CERT_DAYS=825
LINK_PORT=9347
UPDATE_CHECK=no
TCP_MSS=1280
```

The menu looks for a new release when it starts, at most once an hour, by asking GitHub's API, which then sees this server's address, and waits up to two seconds for the answer, so a new version shows on the first screen. After a failed check it tries again ten minutes later, or when GitHub says its limit allows. That limit counts every program on the server's address, the VPN clients' traffic included. **Setup** shows the state beside **Check for updates**: a new version, up to date with the time of the check, or why it is not known. `UPDATE_CHECK=no` turns the notice off, as does **Setup › Update notice**. The tool never installs an update by itself.

## Blocked destinations

**Settings › Blocked destinations** keeps VPN clients from reaching chosen addresses through this server, so those sites and services never see the server's address and cannot report it. A blocked connection is refused at once, so an app does not wait. A change applies immediately, to connections already open too, and OpenVPN does not restart.

| # | Item | Notes |
|---|---|---|
| 1 | Countries | The countries your users live in, up to 10. The list offers Iran, Afghanistan, Russia, China, Turkey, Belarus and Turkmenistan by number; type the two-letter code of any other, such as `kz`. Numbers and codes turn a country on or off |
| 2 | Their sites | **Blocked**: they do not open while the VPN is connected. **Outside the VPN**: they open, through the user's own internet. **Outside the VPN, except Android phones**. See below |
| 3 | Block an address | A public IPv4 address, or a range no larger than `/8`, such as `203.0.114.0/24`; up to 200 |
| 4 | Unblock an address | One of your own, from a numbered list |
| 5 | Update the lists | `darban-geo.timer` also does this every day. A list that looks wrong, such as one with less than half the ranges of the last, is refused, and the last good one stays in use |

The lists come from [Chocolate4U/Iran-v2ray-rules](https://github.com/Chocolate4U/Iran-v2ray-rules), made each day from public GeoIP data; the list of Iran is the one panels such as 3x-ui use as `geoip:ir`, with the ranges of Iranian CDNs (ArvanCloud, Derak, IranServer, ParsPack) added.

**Their sites outside the VPN.** Blocking keeps the server's address hidden, but those sites then do not open while the VPN is connected. Outside the VPN, each client that connects also gets the ranges of the countries as routes outside the tunnel: it sends them through its own internet, so those sites open, see the user's own address as without the VPN, and never see this server's. Connection events must be on: their script gives the routes, from `/etc/openvpn/server/darban-direct.routes`, so a new list reaches each client at its next connection, without a restart.

- OpenVPN 3 counts the options a server pushes, and refuses a connection above 256 KiB before `3.11.1` and 768 KiB from then. So there are two lists: OpenVPN 2 and OpenVPN 3 from `3.11.1`, which OpenVPN Connect `3.7.3` on Android and `3.9.0` on Windows have, get `darban-direct.routes`; an older OpenVPN 3 gets `darban-direct-small.routes`. Any other client gets none. Each list takes the largest ranges first, while they fit.
- What a list cannot hold stays blocked for that client, so the server's address still never shows; those sites just do not open. Iran (about 2,100 ranges) fits whole for new apps. Russia (about 12,900) and China (about 7,300) do not: the largest ranges go, about 91% of Russia's addresses and 99.8% of China's, and the menu says so.
- Tested with Iran on Android 13 or newer and on Windows: the connection took 3 to 7 seconds, and no traffic to Iran passed the server. Android 12 and older, which turn a list into many more routes, and iOS were not tested. If Android users cannot connect, choose **outside the VPN, except Android phones**.
- A site of the country hosted elsewhere, about one Iranian site in five, is not in the list, and still goes through the VPN.

Only IPv4 goes through the VPN, so only IPv4 is blocked. In a split tunnel no traffic to the internet passes this server, so nothing is blocked there. The ranges are written into `/etc/darban/nat.nft` itself, so they load at boot with NAT and stay when the VPN network changes. **Diagnostics** show how many ranges are refused, and warn when a list is more than a week old. The settings are `BLOCK_COUNTRIES`, `COUNTRY_DIRECT` and `BLOCK_EXTRA` in `/etc/darban/config`, and the lists are in `/etc/darban/geo`.

## DNS on this server

**Settings › DNS on this server** runs Unbound on this server. Clients are told to ask it for every name, at the server's first address inside the VPN, such as `10.8.0.1`, and it asks the upstream DNS. It never asks the name servers of sites itself, so they see that DNS and never this server, and it sends no part of any address on (no EDNS Client Subnet). It is what blocking names will need.

| # | Item | Notes |
|---|---|---|
| 1 | DNS on this server | On or off. Installs Unbound if it is not here yet, and restarts OpenVPN once, since clients are told the new DNS. Needs the full tunnel |
| 2 | Upstream DNS | The DNS this server asks: Cloudflare, Google, Quad9, AdGuard, or one or two addresses. Only Unbound restarts. While this is on, **Settings › Advanced › 2** sets the same |
| 3 | DNS over TLS | This server asks the upstream DNS over TLS, port 853, so the network of the server's provider cannot read or change its questions. Only with the four DNS of the list, whose certificates are checked by name |
| 4 | Clients must use it | DNS a client sends to any other server is answered by this one, and DNS over TLS from clients is refused. DNS over HTTPS cannot be told from other web traffic and still passes; Firefox is told to keep its own off. On by default |
| 5 | DNSSEC check | Answers of signed names are checked, so a forged one is refused. On by default |
| 6 | Name lists | Each on or off: **Iranian sites hosted abroad**, **Ads and trackers** (about 92,000 names) and **Malware and phishing** (about 17,000), from the same source as the lists of countries. See below |
| 7 | Names you block | A name such as `example.com`, with every name under it; a number removes one. Up to 200 |
| 8 | Names you allow | A name that always passes, with every name under it, even when a list blocks it, for a site a list blocks by mistake. Up to 200 |
| 9 | Update the name lists | `darban-geo.timer` also does this every day |

While Unbound is down, clients cannot open any name. A drop-in, `/etc/systemd/system/unbound.service.d/darban.conf`, starts it again at once, and **Diagnostics** name it when it does not run, when clients are told another DNS, and when the rules that send DNS here are not loaded. The tool's file is `/etc/unbound/unbound.conf.d/darban.conf`; anything else of Unbound is left as it is. With ufw active, the rule `ufw allow in on tun0 to any port 53` is added. A new VPN network moves all of it to the new address.

**Blocked names.** Unbound answers "no such name" for each blocked name, from a zone of response policy, `/etc/unbound/darban.rpz`. Clients reach none of those sites through this server, so they never see its address. **Iranian sites hosted abroad** are the names of Iran's list whose every address lies outside Iran: about one Iranian site in five, which neither blocking addresses nor sending Iran outside the VPN reaches. The server asks the upstream DNS for every name of Iran's list to find them, once a week, which takes a few minutes. A client that uses DNS over HTTPS, or a DNS of its own while item 4 is off, does not ask this server, and passes. Names chosen while DNS on this server is off apply once it is on.

A restore onto a server that does not run it tells clients the upstream DNS instead, and says so. The settings are `DNS_SERVER`, `DNS_UPSTREAM`, `DNS_TLS`, `DNS_FORCE`, `DNS_DNSSEC`, `NAME_LISTS`, `NAMES_BLOCK` and `NAMES_ALLOW` in `/etc/darban/config`.

## Firewall ports

| Port | Needed for |
|---|---|
| Your chosen UDP port, TCP port, or both | VPN clients (**Settings › OpenVPN protocol**) |
| 9347, 9563 or 9741 TCP | Temporary links. The first one that no other program uses on any address is chosen and kept, and checked again for each link. If another program has taken it, the tool names that program. These ports are uncommon on purpose: panels such as 3x-ui, and tools such as Portainer, often use 443, 8443 and 9443. **Settings › Link port** sets another one |
| 80 TCP, for a moment | Only for a Let's Encrypt certificate, when it is requested and at each renewal: about every 60 days for a domain name, and for each new six-day certificate of an IP address |

## Darban next to the host's firewall and ban tools

**What Darban touches.** In nftables, only its own two tables: `table ip darban`, and `table ip darban_volume`, which counts what each client moves and blocks nothing. The second one is always there with [DCO](glossary.md#dco), and without it only while a user with a volume limit is connected. Darban deletes and rebuilds these and nothing else, and never flushes the whole ruleset. With ufw, only the rules it adds itself, each labelled `Darban-OVPN`; it never resets ufw. Rules you or another tool add stay as they are. To see Darban's part: `sudo nft list table ip darban`, and the same with `darban_volume`.

**A ban on an address.** With **Share the TCP port** on, the VPN and the link page use one port, so a ban on a source address blocks both for that address. Behind CGNAT many users share one address, so one ban can block many of them.

**CrowdSec.** Its nftables bouncer hooks `input` and `forward` by default (`nftables_hooks: [input, forward]`). On `forward`, a reply is dropped when the address it comes from is on the community blocklist, and for a VPN client that address is the site it asked. Some sites and CDNs then fail to open without any message, and **Diagnostics** cannot see it. If you run CrowdSec, set `nftables_hooks` to `input` only in the bouncer's configuration, then restart the bouncer.

**SSH.** The updates of your Ubuntu release are enough: do not build OpenSSH by hand or add repositories you do not trust. Do not copy an old `KexAlgorithms` line from a hardening guide: it removes the post-quantum hybrid key exchange that OpenSSH on both releases uses by default. To check what a connection uses, run `ssh -v your-server` and read the line `kex: algorithm:`. OpenSSH on Ubuntu 26.04 has `PerSourcePenalties`, which already slows down repeated failed logins; 24.04 does not.

**Backups.** A backup made with a passphrase uses symmetric encryption, which quantum computers weaken far less than public-key encryption; you must type the passphrase each time. A backup made for an `age1` key uses an ordinary public-key recipient.

## The blocklist (CRL)

OpenVPN reads the CRL for each new connection. A daily timer renews it when 60 days or fewer remain, or when the published file is not valid.

```bash
sudo darban-crl-maintain --check
```

```bash
sudo journalctl -u darban-crl.service -n 20 --no-pager
```

### A revocation that did not finish

If a certificate is revoked in the CA but the CRL is not published, **that client can still connect**. The menu, the list and the diagnostics name it until this is fixed. After fixing the cause, run **Maintenance › Fix the blocklist** or `sudo darban repair-crl`. It publishes the CRL, removes the leftover profile and handles the active session.

The repair finds what is left by the certificate inside each file, not by the name: an open link, the profile kept on the server, and the copy made for the SSH user. Only those that hold a revoked certificate are deleted, so the links and files of a client created again with the same name stay. A link or file whose certificate cannot be identified, for example a damaged one or one from another CA, is not deleted. The diagnostics name it, a new client with that name cannot be created, and you can delete it yourself in **Links and files**.

The same repair puts the list of users right: the CA is what counts. A valid certificate without a user gets one, and a profile the CA has revoked is recorded as revoked. The menu does this too when it opens, and so does the five-minute check. None of them ever changes the CA, and when the CA index or the file of a user cannot be read, no user is changed.

### Restoring an old backup of the CA

Restoring an older `index.txt` could make revoked clients valid again. The tool treats this as an error and refuses to publish a CRL that drops an unexpired revoked certificate, even in the timer and in repair. **Restore the current `index.txt`.** Only if you really want the revocation undone:

```bash
sudo darban-crl-maintain --renew --allow-crl-shrink
```

This protection relies on the published CRL. If `index.txt` and `crl.pem` both come from the same old backup, the tool sees no contradiction, and later revocations are lost. After any restore, compare the revoked list with your own records.

## Certificates

Only the CRL renews automatically. The menu warns 30 days before the CA or server certificate expires; renewing those is manual work with Easy-RSA. A client certificate that expires needs a new client.

## Backup

**Maintenance › Back up the CA now** makes an encrypted backup of the CA. With it, a lost server comes back with its CA, every client and its blocklist, and the profiles already on devices keep working.

**What it holds:** the CA and its private key, the index of the CA, every client certificate and key, the CRL, the server certificate, key and `tls-crypt.key`, `server.conf`, the settings of this tool, the list of the server's endpoints when there is one, when each client was last seen, the users with their limits, their plans and what they have used, the persons who manage the server, and the [programs](programs.md#backups) with a hash of each key. It never holds the profile files, the NAT file, the backup settings, the key of a program or any software.

**Encrypted for a key only you have.** The backup is encrypted with [age](https://age-encryption.org). On your own computer, make a key once:

```bash
age-keygen -o darban-backup.key
```

It prints a public key that starts with `age1`. Give the tool only that public key; keep the file on your computer. The server can then make backups at any time, and can never open one. With a key set, a backup is also made after each change to the CA, such as a new client or a revocation, and once a day when something changed. The daily backup runs right after the daily blocklist (CRL) check, and only when that check succeeds; when it fails, **Diagnostics** show the failed check. What users have used is in a backup as it was when that backup was made, and a change of it alone makes no new one, so on a new server the count goes on from that number. Without a key, **Back up the CA now** can use a passphrase instead, for that one backup.

**Diagnostics** show a short fingerprint of the key, when it was set and by whom: `root`, or the ID of a person who manages the server. When it replaced another key, they warn for a week, so a change you did not make does not go unseen. After a change of the key, the next automatic backup is made even when nothing else changed, because the older ones open only with the old private key. Keep that key as long as you keep those backups.

The tool offers to install the small `age` package the first time.

**Where it is:** `/var/backups/darban-pki`, readable only by root, with a `.manifest.json` beside each backup: when it was made, on which server, the CA fingerprint, how many clients, the checksum of the archive, an ID of this server, and a sequence number. The newest 14 by that number are kept, so a clock set back never deletes the backup just made. The server ID is made with the first backup, in `/var/lib/darban/server-id`. **This copy is on this server. To recover from a lost server you need a copy elsewhere and your private key.** The tool shows an `scp` command for it. A user other than `root` gets a copy in its home folder, which is safe, since it is encrypted.

**Write the CA fingerprint down.** **Back up the CA now** shows it on a line of its own, under the name of the file, and **Diagnostics** show it too. A restore asks for it, or for a profile from one of your devices, because it must know the right CA from something outside the backup.

**The restore drill.** Before a backup is locked, the tool restores its tar into a temporary folder and checks it as a restore would: the CA key belongs to its CA, the server certificate is of that CA and matches its key, the CA index is whole, the CRL is signed by the CA, and no profile is held by two users. The folder is readable by root only and is removed afterwards, even when the drill stops half way. A backup that passed says so. A backup whose drill failed is **kept anyway**, since a doubtful backup is better than none; the reason is shown and written to the audit log, **Diagnostics** warn until a later backup passes, and that time the older backups are **not** deleted, so a good one is never pushed out by a bad one. The server cannot open a locked backup, so the drill can only run at this moment.

**Hooks.** After each backup, every program in `/etc/darban/backup-hooks/` gets the paths of the archive and its manifest, and nothing else. Only root's own files with mode 700 run, in a folder with mode 700, two minutes at most each; one that does not stop then is killed. A hook that fails never fails the backup; **Diagnostics** name it.

**Sending backups elsewhere.** A backup that stays on the server is lost with the server. **Maintenance › Send backups elsewhere** sends each new backup, locked as it is, to Telegram, to email or to cloud storage; more than one can be on. It asks one thing at a time, does not show a secret as you type it, and first sends a small test file. Settings are kept only when the test works; when it fails you can enter the values again or cancel, and what was there before stays as it was. Each screen shows whether a sender is on, and whether its last send failed. Before anything is sent there must be a backup key (**Maintenance › 4**), or no backup is made by itself. `sudo darban backup-send` sends the newest backup now.

**Telegram.**

1. In Telegram, talk to `@BotFather`, send `/newbot` and follow it. It gives you a token that looks like `123456789:ABC...`.
2. Open your new bot and press Start.
3. In the tool, choose **Telegram** and paste the token. Then send any message to the bot (for a channel: make the bot an admin and post a message there) and press Enter. The tool lists the chats it finds, by name; choose one. A file may be up to 50 MB.

**Email.**

1. Make an email account only for this, and not your main one: its password is kept on this server. Gmail and some others need an "app password" (Google Account, Security), not your usual password.
2. In the tool, choose **Email**. Give the SMTP server of your provider, the port (587 is the default; 465 means TLS from the start, and any other port must start TLS first, or nothing is sent), the user name and the password.
3. The sender and receiver addresses default to your user name. A file may be up to 18 MB.

**Cloud storage.**

1. Install `rclone` yourself (`sudo apt install rclone`; the tool never installs it) and connect your storage on this server with `sudo rclone config`. The connection gets a name, such as `drive`.
2. In the tool, choose **Cloud storage (rclone)**. It lists your connections; choose one. The folder defaults to `darban`.

**What leaves the server, and where the secrets are.** Only the encrypted `.tar.age`, after it is checked to begin as an age file. The message holds the server name, the time the backup was made and its SHA-256, in Telegram its size too, and no client name. Every certificate is checked, and a secret is never an argument or an environment variable of a program: `curl` is given its address and password on its standard input. Each sender is a small file `darban-send-telegram`, `darban-send-email` or `darban-send-rclone` in the hooks folder, root's, mode 700, that only starts `/usr/local/libexec/darban-backup-send`; a hook of your own with one of those names is never touched, and a link is refused. The settings, secrets included, are in `/etc/darban/backup-send.conf`, mode 600, which no backup, report or log holds. A failed send never fails the backup; **Diagnostics** name the hook. **Turn it off** deletes the secret. **Remove everything** deletes the settings and the script; an update and a restore leave them, and **Uninstall this tool only** leaves them and says so.

### Restore

Open the backup on your computer, copy the `.tar` to the server, and restore it:

```bash
age -d -i darban-backup.key darban-pki-<server>-<time>.tar.age > darban-pki.tar
```

```bash
sudo darban restore darban-pki.tar --ca-fingerprint <the SHA-256 fingerprint you wrote down>
```

Instead of the fingerprint, `--ca-from client.ovpn` takes the CA from a profile of one of your devices. On a new server, set the server up first as usual; the restore then replaces its new CA. OpenVPN keeps the user it has on this server, `darban-openvpn` or `nobody`, whichever the backup names.

**Try a backup first.** After you open a backup on your computer, you can try it without restoring anything:

```bash
sudo darban restore --check darban-pki.tar --ca-fingerprint <the SHA-256 fingerprint you wrote down>
```

It runs the same checks as a restore, in a temporary folder that is removed afterwards, and prints what it checked. It changes nothing on the server, takes no journal, and works while OpenVPN is running. `--ca-from client.ovpn` works too, and without either the CA is not compared with one from outside the backup. The exit status is 0 for a good backup, 1 for a bad one, and 2 for a wrong command. It does not look at what only a restore can know: whether this server has issued or revoked clients after the backup, and whether its users clash with the backup's.

**The server address.** A backup holds the settings of the server it was made on, its address among them. When that address is not one of this server's own, the restore says so before it asks, and **Diagnostics** warn until you change it under **Settings › Server address**. Then send each profile again: one made with the old address connects to the old server. Behind NAT, where the public address of this server is on none of its interfaces, the tool cannot tell, and says nothing.

Nothing changes until every check has passed: the archive must have the manifest of a backup of this tool, and may hold only the files above, as regular files of a limited size; each must match its checksum, and each is read as data of its kind, such as a certificate, a key, a setting or a record, and never run; the CA must be the one you named, with its private key; the server certificate must come from that CA. `server.conf` is written again from the template of this tool, with only its listeners (UDP, TCP or both), network, routing, DNS, ciphers, keepalive and log detail taken from the backup; any other line, such as `up`, refuses the whole restore. A shared TCP port is not restored: turn it on again in **Settings › OpenVPN protocol**. A Darban older than `v2.0.0` refuses a backup of a server with TCP, which is right: it cannot run one. A CRL that is missing, cannot be read or has expired is said so, and a new one is made with the restored CA.

**Changes after the backup.** When the server still has the same CA, the tool compares the backup with that CA's index and blocklist. A backup that does not know a certificate issued, or a revocation made, after it was made is older than the CA in use: the restore is refused, nothing changes, and the tool names each such client with its serial. Use a newer backup, or keep the CA in use. A certificate that only expired since, or one the backup has revoked, is fine.

On a new server, with another CA, or where the index of the same CA cannot be read, the tool cannot know them. It still checks what the blocklist of the same CA lists, if there is one. Then it says "Revocations and certificates issued after <time> cannot be known" and asks you to type the server name, which it shows on a line of its own. A certificate issued after the backup would connect after the restore, and this tool could not list or revoke it. After the restore, **Diagnostics** warn until you revoke, and issue again, any client you are not sure of, and then run:

```bash
sudo darban restore --acknowledge
```

<a id="users-after-a-restore"></a>

**Users after a restore.** The users of this server stay, with their own usage, and those of the backup come back, with the usage the backup has. Then the list is put right by the restored CA. A user of this server whose certificate came from another CA can no longer connect: the restore says how many such profiles there are, **Diagnostics** name them, and the menu marks them `unlisted`. They are never removed by themselves. Remove the ones you do not want in **2 Users and profiles**, or with `sudo darban profile remove ID --yes`. When the tool cannot tell which CA a certificate came from, it says that the profile may still connect; once you remove it, OpenVPN refuses it. That needs [connection events](#connection-events).

A profile you revoked after the backup may be valid again in the restored CA. When the users of this server still know that it was revoked, the restore and **Diagnostics** name it. Nothing is revoked by itself: revoke it again in `4` **Revoke client**, or with `sudo darban profile revoke ID --yes`.

<a id="persons-and-programs-after-a-restore"></a>

**Persons and programs after a restore.** The persons who sign in through a console and the [programs](programs.md) are those of the backup again, with the passwords, the two-step sign-in and the keys they had then. A password or a key you changed after the backup is the old one again, and a person or a program you disabled or removed after it works again as it did then. One added after the backup is gone. Everyone signed in is signed out. A backup without persons, or without programs, leaves those of this server as they are. After each restore, look at both lists, and disable, remove or change again what should not work:

```bash
sudo darban persons list
```

```bash
sudo darban programs list
```

Whether programs may connect at all is not in the backup. It stays as it is on this server: off on a new one, until you [open it](programs.md#1-open-access).

**What the end of a restore checks:** that OpenVPN is really running, each of its ports is open, and the blocklist and **Diagnostics** are healthy. It does not connect a client.

<a id="a-restore-that-stopped"></a>

**If a restore stops half way,** for example at a power cut, OpenVPN stays off, even after a reboot, until it is done. The next run of this tool, or of the installer, finishes it. `sudo darban persons` and `sudo darban programs` do not: they show their lists, and refuse a change until the restore is finished or undone, because the restore would replace it. A console and other programs get the same refusal, and people can still sign in. OpenVPN is started with the restored files only once they are all in place and checked, and it is enabled at boot again only once the restore is done, so a power cut even then leaves it off after a reboot.

Until the restore is done, `--rollback` undoes it: the CA, the server files, the settings, the client records it added and OpenVPN are as they were. It says so only once each of them is back. What it could not put back is named, and the next `--rollback` goes on from there; nothing finishes that restore forward any more, the installer included, which then stops and says so. Once the restore is done, it is not undone; only its cleanup can be left, and `--resume` finishes it. A `--resume` or `--rollback` that waited for another one decides only once it holds the lock, and only on the restore it was asked for: it never acts on a restore that was finished, or undone, meanwhile, nor on another restore begun since. To finish it or undo it yourself:

```bash
sudo darban restore --resume
```

```bash
sudo darban restore --rollback
```

What the restore replaced is kept, readable only by root and **not encrypted**, in `/var/backups/darban-pki/pre-restore-<id>` for 30 days, then deleted. The last message of the restore gives the date, and **Diagnostics** warn from 7 days before. To keep it longer, copy it elsewhere first. A copy whose restore did not finish its cleanup, or whose time cannot be read, is never deleted; **Diagnostics** name it.

### The copy Remove everything offers

The backup that **Remove everything** offers is a `.tar.gz` file in `/root`, readable only by root. It holds the CA with its private key, the OpenVPN server files, the profiles, the settings, and the data of the tool in `/var/lib/darban`: the users, their limits and what they have used, the names of the clients, the managers and the programs. It is **not encrypted**. Move it off the server, and keep it encrypted. When it cannot be made completely, nothing is removed.

**It is a copy to look things up in, not one the tool restores.** `sudo darban restore` takes only the backups of [**Back up the CA now**](#backup). To be able to bring this server back, make one of those first and keep it, with its key, off the server. To take a file out of the `.tar.gz`, open it in a folder of its own, which changes nothing else on the server:

```bash
sudo mkdir -m 700 /root/old-server
```

```bash
sudo tar -xzf /root/darban-backup-<time>.tar.gz -C /root/old-server
```

**Remove everything** keeps the encrypted backups in `/var/backups/darban-pki`. It deletes the `pre-restore-*` folders there, since what a restore replaced is not encrypted.

## What removal does

| Option | Removes | Keeps |
|---|---|---|
| **Setup › Uninstall this tool only** | The tool, its timers, open links, the units and queue of connection events, the counters of the usage, this tool's hook in certbot's renewal file, and the temporary folders of a restore, unless one is unfinished | OpenVPN, PKI, CRL, `server.conf`, profiles, settings, the users, managers and programs in `/var/lib/darban`, the backups, the link certificate from Let's Encrypt, which certbot goes on renewing, the user `darban-openvpn`, which OpenVPN needs to start, and the event script with its lines in `server.conf`, so OpenVPN needs no restart |
| **Setup › Remove everything** | The tool, OpenVPN and its user `darban-openvpn`, CA, profiles, NAT, connection events, all of `/var/lib/darban` (the users, managers, programs and the record of when clients were seen), the copies of profiles this tool made in the home of an SSH user, the `pre-restore-*` folders, the repository, the packages and the certbot the setup added | The link certificate it got from Let's Encrypt, unless you choose to delete it, so a new install here uses it without a new request; the Virtual HWE kernel unless you choose otherwise, the encrypted backups, the optional backup, a copy of a profile that was changed after this tool made it, and what was there before: other files in the profile folder, `ufw` rules, and repository files, which are put back |

**After Uninstall, do not delete `/etc/darban` while the VPN is in use.** It holds the NAT rules, and without them clients have no internet after the next restart of the server. `/var/lib/darban` holds the users, the managers and the programs, which a new install finds again. The last message of the uninstall names what else stays and holds a private key: the profiles, a `pre-restore-*` folder, and copies in the home of an SSH user. Nothing deletes those by itself any more. Where the tool installed acme.sh, its timer goes on renewing the certificate, and the message says how to stop it.

**After Uninstall, nothing renews the CRL.** Renew it yourself before it expires, or OpenVPN may refuse clients. Blocked destinations stay blocked, since they are part of NAT, but their lists are no longer updated.

**After Remove everything, every `.ovpn` file stops working,** even if you install OpenVPN again. Only restoring an encrypted backup made with **Back up the CA now** brings the old CA, and with it the old profiles, back. Copies on devices are not deleted; they just cannot connect. A backup is offered first and is the default. This option works only on a server the setup created. While a restore is unfinished it refuses, and says how to finish it. Packages are removed only if the setup added them and nothing else needs them. The running kernel is never removed. Closing ports in your provider's firewall is up to you.

If a setup stopped half way, undo it with:

```bash
sudo bash /usr/local/lib/darban/remove-server.sh --yes
```
