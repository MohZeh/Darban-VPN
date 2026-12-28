# Security policy

## Reporting a vulnerability

Please do not open a public issue for a security problem.

Report it through [GitHub private vulnerability reporting](https://github.com/MohZeh/Darban-VPN/security/advisories/new). Include the affected version, the steps to reproduce it, and its impact. Do not include real private keys, profiles or tokens.

This is a project maintained in spare time, so responses are best effort. I will acknowledge a report as soon as I can, and publish the fix and advisory together.

## Supported versions

Only the latest stable release receives security fixes. Pre-releases are for testing.

## What this tool protects, and what it does not

**In scope**
- Unauthorized access to a profile through a temporary link
- A revoked client staying able to connect without a visible warning
- Tokens, keys or passwords reaching logs
- Privilege or file-permission mistakes by the tool itself
- A tampered or damaged release being installed by accident
- A program doing more than its key, its scopes and its reach allow, or a person doing more than their role allows

**Out of scope**
- An attacker who already has root on the server. The CA key has no passphrase, so that the CRL can renew unattended.
- A compromised GitHub account. Release checksums detect damage, not a malicious release.
- Vulnerabilities in OpenVPN, Easy-RSA or Ubuntu themselves. Report those to their projects.
- What a program does within what you allowed it. A web panel, a bot or a shop is software of its own, and its problems are reported to its project.

## Who is trusted with what

**Root.** Root on the server can do everything, and nothing here is a defence against it.

**Programs.** A web panel, a bot or a shop uses the machine interface of this server with a key of its own. After an install, access is off and there is no program. Only root opens access, with `darban programs access`.
- Every request of a program carries its key. The key is shown when it is made and never again, since the server keeps its hash and not the key. The key of a program that is disabled or removed is refused.
- **A service** acts for itself, within its scopes. With the reach `own`, it sees and changes only its own users; with `all`, those of everyone, and the settings and updates of the server when its scopes allow them. It cannot sign a person in, manage persons or programs, or download or restore a backup.
- **A console** is what people sign in through, each with their own password and role. Its scopes are a ceiling for all of them. A console sees every password and code typed into it, so trust it as you trust the people who use it. Leave the scope `admin` out of a console that does not need it, and use two-step sign-in.
- A key gives a program everything it was allowed. Give each program the fewest scopes it needs, and a service the reach `own` and a cap on its users.

**The socket.** A program on this server connects to `/run/darban/api.sock`, which only root and the group `darban-api` can open. Being in that group opens the socket and nothing more. A request that is allowed is carried out as root, because it changes the CA, OpenVPN and the firewall. What limits it is the check of the key, the scopes, the reach and the role, not a sandbox.

**The SSH account.** A program on another server signs in as `darban-api`, an account that exists only while access is `remote`. It has no password. Its key file holds only the SSH keys you gave to programs that are not disabled, and each of them runs one command, which passes a request to the socket: no shell, no terminal, no files and no forwarding. The request still needs the key of the program. These limits are on the keys of that file. If your own `sshd_config` takes keys for every account from elsewhere too (`AuthorizedKeysCommand`, `TrustedUserCAKeys` or another `AuthorizedKeysFile`), they are not on those keys. This tool never changes `sshd_config`; `darban status` warns of it, and says which line keeps such keys away from this account.

**One CA.** The tool manages one CA, its own. If your `server.conf` trusts another CA too, its clients can connect, but this tool cannot revoke them or renew its CRL.

## What each part runs as

| Part | Runs as |
|---|---|
| The `darban` tool, its scheduled jobs, and a request from a program | root |
| The link service | `darban-link`. It may open a port under 1024, and OpenVPN's keys, the CA and the users are hidden from it |
| The watcher of volumes, which runs while a user with a volume limit is connected | root, with one capability only, `CAP_NET_ADMIN`, which the network counters of the kernel need. It has no network, and the CA, the users and the keys of the server are hidden from it. It refuses nobody itself: it asks for the check that does |
| The SSH account for programs | `darban-api`. Its home and its key file are root's, and a key of that file can only pass a request on |
| OpenVPN | `darban-openvpn` once it has started, on a server set up by `v2.0.0` or later. A server set up before keeps the user in its `server.conf`, `nobody` as a rule |

## Advice for operators

- Keep an encrypted backup of the CA outside the server.
- Allow SSH with keys only, and keep the system updated.
- Treat every `.ovpn` file as a password.
- If a temporary link was used by someone else, revoke that client.
- If the key of a program leaked, make a new one: `sudo darban programs new-key NAME --yes`. If a program was taken over, disable it first: `sudo darban programs disable NAME`.
- After a restore, look at the persons and the programs. Their passwords and keys are those of the backup again: see [Restore](docs/en/advanced.md#restore).
