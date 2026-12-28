<img src="docs/assets/hero.png" alt="Darban OVPN: your own OpenVPN server, run from one terminal menu. Temporary links that end at the first connection the server sees, verified revocation and automatic rollback on Ubuntu 24.04 and 26.04." width="100%">

<div align="center">

**Run your own OpenVPN server from one terminal menu, on a clean Ubuntu 24.04 or 26.04 VPS.**

[![CI](https://github.com/MohZeh/Darban-VPN/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/MohZeh/Darban-VPN/actions/workflows/ci.yml)
[![Release](https://img.shields.io/github/v/release/MohZeh/Darban-VPN?sort=semver)](https://github.com/MohZeh/Darban-VPN/releases)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)
![Ubuntu 24.04 and 26.04](https://img.shields.io/badge/Ubuntu-24.04%20%7C%2026.04-E95420?logo=ubuntu&logoColor=white)

[فارسی](README.fa.md) · [Getting started](docs/en/getting-started.md) · [Connect a device](docs/en/connect-devices.md) · [Everyday tasks](docs/en/usage.md) · [Troubleshooting](docs/en/troubleshooting.md) · [Case study](docs/case-study.md)

</div>

Darban (دربان, "gatekeeper") installs a current OpenVPN server and then handles the daily work: creating clients, delivering their profiles safely, revoking access, and keeping the revocation list valid. Every risky change is confirmed first and, where possible, rolled back automatically if it fails.

## Install or update

On a **fresh Ubuntu 24.04 or 26.04 VPS**, connected through direct SSH. The same command also updates an existing installation:

```bash
sudo bash -c 'curl -fsSL https://github.com/MohZeh/Darban-VPN/releases/download/v1.0.1/get.sh | bash'
```

Press Enter to accept the suggested address and port, and Enter again to install. The tool then offers to create your first client, shares it, and tells you when it connects.

**To open the menu later**, connect to the server over SSH and type the command below. The VPN keeps running when you leave the menu.

```bash
sudo darban
```

**[Follow the step-by-step guide](docs/en/getting-started.md)**, from a new server to your first connected user.

## Why Darban

- **A server in minutes.** Enter accepts a working default at every step, and you see your first client connect.
- **Profiles that travel safely.** A link stops working when its time is up, or once a connection with its profile is seen, and a messenger's preview cannot use it up.
- **Revocation you can trust.** The revocation list is checked against the CA, and a client that is not really blocked is named until it is.

## Features

**Clients**
- Create, list and revoke clients, with clear expiry information
- Issue a new certificate under a revoked name; old profiles stay blocked
- See every valid certificate, and why one cannot be managed if that is the case
- See who is connected, and end one client's session without touching the others, when OpenVPN's management interface is available

**Users**
- One user for each person, with a profile for each device
- A number of days for a user, from the first connection or from a date; when they end, the user cannot connect until you give more, and nothing is revoked
- A volume for a user, once or again every 30 days, for download and upload together; when it is used up, the user is refused until there is more, and nothing is revoked
- Renew a user with new days and a new volume; the profiles on their devices stay as they are
- Suspend a user and let them in again, with the same profiles
- Delete a user for good, with every profile revoked
- Commands for scripts that ask nothing, with JSON output

**Sharing**
- Temporary links valid for at most 24 hours, or another time from 1 to 72 hours in Settings, which end sooner once a connection with their profile is seen, and QR codes
- A trusted certificate for links, for a domain name or a public IP address: one already on the server, or a free one from Let's Encrypt
- Optional short password on the private key, for links without a trusted certificate
- `scp` and `sftp` commands for your own operating system

**Server**
- Daily CRL renewal, with protection against a restored old CA database silently un-revoking clients
- Advanced settings for routing, DNS, network, ciphers and keepalive, with automatic rollback
- TCP MSS for VPN traffic is limited, so websites also open on networks that drop split packets
- Blocked destinations: VPN clients cannot reach the addresses of chosen countries, such as Iran, Russia or China, or addresses you choose, through the server, so those sites never see its address; the sites of those countries can go outside the VPN instead, so they still open
- DNS on this server: clients ask the server for names, and it asks the DNS you choose, over TLS if you like, so sites never see the server; DNS clients send elsewhere can be made to come here; it can block names too: Iranian sites hosted abroad, ads and trackers, malware and phishing, or names you choose
- UDP, TCP or both, for networks that block UDP
- Encrypted backup of the CA and the users, locked with a key only you have, and sent to Telegram, email or cloud storage if you like
- Update notice in the menu, update and restore from inside the tool
- A setup that stops half way continues on the next run, or can be undone
- Diagnostics, updates and removal keep working on a broken server
- Clean removal: only what the setup itself added

## How it works

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/assets/how-it-works-dark.png">
  <img src="docs/assets/how-it-works-light.png" alt="Architecture diagram. An admin reaches the darban tool over SSH. The tool issues and revokes certificates in the Easy-RSA PKI, which produces a verified CRL in crl.pem; a daily timer renews that file. The tool also edits server.conf and rolls back on failure. OpenVPN reads both files. For sharing, the tool creates a temporary link in the link service, and the VPN user downloads the profile over HTTPS; the link ends at the first connection the server sees. The VPN user connects to OpenVPN through the VPN tunnel, and traffic reaches the internet through NAT." width="100%">
</picture>

Green is management, blue is profile delivery and orange is VPN traffic. The tool is written in Bash and Go. The link service is a small Go program that runs as a system user of its own, and only while a link exists, unless you share the VPN's TCP port with it. See [the case study](docs/case-study.md) for the reasoning behind the main decisions.

## Programs

A web panel, a bot or a shop can manage this server for you, each with a key of its own and only what you allow it: a
service that makes users when someone pays, or a console where you and your helpers sign in. Nothing can connect until you
open access and make a program. The key is shown once, and is never in a log or a backup. See [Programs](docs/en/programs.md)
for the steps, and a complete example program for the people who write one.

## Security model

- A profile holds a private key, so every link has a time limit, and there are no permanent links. A short password on the key can be added for a link without a trusted certificate, and sent another way.
- Clients cannot reach each other, or the cloud provider's metadata service, through the server.
- The link service finds a link by a hash of its token and never keeps the token itself. The tool keeps the whole address, readable by root only, so **Links and files** can show it again. Tokens never reach the logs.
- The CA key has no passphrase, because the daily CRL renewal must run unattended. **Anyone who gains root on the server can issue certificates**, so protect the server and keep an encrypted backup elsewhere.
- Updates are checked against a checksum published with the release. This detects a damaged download, not a compromised GitHub account.

Report vulnerabilities as described in [SECURITY.md](SECURITY.md).

## Known limits

- Only Ubuntu 24.04 and 26.04 are supported for server setup, with one OpenVPN server that listens on UDP, TCP or both, and the layout described in [Advanced](docs/en/advanced.md#a-server-that-already-runs-openvpn).
- Only IPv4 goes through the VPN. A client with its own IPv6 connection uses it directly for IPv6.
- Client, server and CA certificates are not renewed automatically; only the CRL is.

## Project status

Automated tests run on every code change and once a week, separately on Ubuntu 24.04 and 26.04. They include a real installation answered in a real terminal, real client traffic through the tunnel and NAT, revocation, rollback, updates and full removal. A virtual machine also proves a real reboot and DCO. The release candidates were also installed on real servers, behind a provider's firewall, with real networks and client apps. Changes are listed in the [changelog](CHANGELOG.md).

## Guides

| Guide | For |
|---|---|
| [Getting started](docs/en/getting-started.md) | From a new server to your first connected user |
| [Connect a device](docs/en/connect-devices.md) | The person receiving a link: Android, iPhone, Windows, macOS, Linux |
| [Everyday tasks](docs/en/usage.md) | Adding and removing people, updating, all commands |
| [Sharing a profile](docs/en/sharing.md) | Links, QR codes, your own computer, passwords |
| [Troubleshooting](docs/en/troubleshooting.md) | What to do when something does not work |
| [Advanced](docs/en/advanced.md) | Reading the script first, unattended install, existing servers, settings, backup |
| [Programs](docs/en/programs.md) | Letting a web panel, a bot or a shop manage this server, and writing one |
| [Glossary](docs/en/glossary.md) | What the words mean |

## Contributing

Bug reports and focused pull requests are welcome. Please read [CONTRIBUTING.md](CONTRIBUTING.md).

## Need this on your server?

I build and maintain automation for Linux servers, VPNs and integrations. For installation, hardening or custom work: **[zehtabex@gmail.com](mailto:zehtabex@gmail.com)**

## License

[MIT](LICENSE). Darban OVPN is an independent project, not affiliated with or endorsed by OpenVPN Inc. OpenVPN is a registered trademark of OpenVPN Inc.
