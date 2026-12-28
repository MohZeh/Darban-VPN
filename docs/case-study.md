# Case study: making a VPN server safe to run by hand

[Back to README](../README.md)

## The problem

Running an OpenVPN server looks simple until something goes wrong. The tutorials cover installation, but the risky moments come later:

- A profile holds a private key, yet it often travels through a chat app.
- "Revoked" in the CA does not mean blocked. OpenVPN only enforces what is in the published CRL.
- One bad configuration change can cut off every user at once.
- Installers tend to pull in more than they need, and rarely undo it cleanly.

The goal for Darban was a tool that one person can use safely on a small VPS, with the failure cases designed first.

## Decision 1: short-lived links that survive link previews

**The trap.** The obvious design is a link that deletes the file on its first request. But messengers fetch links to build previews. The link would be used up by the app before the person ever saw it, and the first real user would see "already used", which should mean a stolen profile.

**The first design** took a deliberate `POST` from a button, which preview bots do not send, and then allowed a few downloads. A person who pressed the button and failed to open the app could still use the link up.

**The design now.** Neither the page nor a download uses the link up. It ends when the server sees the first connection with that profile after the link was made, or when its time is up. The first connection is the only sign that the profile arrived where it should, so a preview, a second try or a wrong browser costs nothing. The page has a plain download and no form, and a `POST` is refused.

**The button that opens the app.** An early version had one and lost it: OpenVPN Connect opened, but did not import the profile. The app adds a query of its own to the address, and the link service most likely answered that address as an unknown link. The service now ignores a query on the file, and the button is back, on Android and with a trusted certificate only. The download stays beside it, for when the button does nothing.

**The supporting choices.**
- The link service finds a link by a hash of its token and never keeps the token. The tool keeps the whole address, readable by root only, so it can show it again. Tokens are kept out of logs.
- The profile copy lives in `/run`, so it disappears on reboot.
- An ended, expired and unknown link all return the same answer.
- The service runs only while a link exists, except when it shares OpenVPN's TCP port and must always answer there.

**The trade-off.** A bare IP address used to mean a self-signed certificate and a browser warning. Let's Encrypt now issues short-lived certificates for public IP addresses, so the tool offers a trusted certificate for an IP address or a hostname. It asks first, because this installs certbot and needs TCP port 80 for a moment. A self-signed certificate stays the fallback: it encrypts the link but does not prove whose server it is, so the tool says so, suggests a password on the key, and shows the fingerprint.

## Decision 2: treat the CRL as something that can silently go wrong

**The trap.** Two failure modes look like success:

1. A certificate is marked revoked, but publishing the CRL fails. The client can still connect.
2. An old `index.txt` is restored from a backup. A fresh CRL now correctly matches the database and silently un-revokes clients. Every check based on "does the CRL contain the database's revocations" still passes.

**The design.** Verification works in both directions: the CRL must contain every revocation in the database, and the database must know about every revocation in the CRL. Publishing refuses to drop an unexpired revoked certificate, including during the unattended daily run. Undoing that needs one explicit flag.

Unfinished revocations need no state file of their own, because they can be derived from the database and the published CRL. That means the warning cannot get out of step with reality, and it appears by name until the problem is fixed.

**The limit.** If the CRL is restored from the same old backup as the database, the two agree, and the tool cannot tell. The documentation says so.

## Decision 3: every risky change has a way back

**The design.** Changing the port, DNS, network or ciphers follows one path: back up, apply atomically, restart, and check the service and the listening port. If the service does not return, the old file is restored. Changing the network also moves NAT, and restores it together with the configuration.

The message reports what actually happened. If the rollback itself fails, the tool does not claim that nothing changed.

Confirmations use the same idea: the safe answer is the default, and moving to a dangerous option does nothing until Enter is pressed. Keys pressed before a question appears are discarded, so they cannot answer it.

Removal is also designed in. The setup records what it adds, so **Remove everything** takes only that, leaves packages other software needs, and never removes the running kernel.

## Installing less

The server needs one thing from the kernel: the `ovpn` module. The package file lists show that the plain `linux-image-virtual-hwe-24.04` and `linux-image-virtual-hwe-26.04` kernels include it, so no DKMS, headers, firmware or graphics packages are needed. If the running kernel already has the module, no kernel is installed at all. The setup shows apt's own simulated package list, and stops if firmware or graphics packages appear in it.

Questions follow the same rule. Installation asks only for the address and port, and everything else has a default that can be changed later.

## How it is tested

The first three layers run on every code change and once a week. The reboot test runs weekly and for each release.

| Layer | What it proves | What it cannot prove |
|---|---|---|
| Behavior tests against a stand-in server, with real OpenSSL | Failure paths: rollbacks, restored databases, refused operations, real HTTPS for links | Real packages and systemd |
| Key-press tests in a real pseudo-terminal | Arrow keys, cancel, and terminal state after `Ctrl+C` | How it looks in a given terminal |
| Acceptance test on throwaway Ubuntu 24.04 and 26.04 machines, each with its own result | A real install answered in a real terminal, real client traffic and DNS through the tunnel and NAT, ufw, revocation, rollback, update, full removal | A reboot, the provider's firewall, client apps |
| Reboot test in a fresh Ubuntu cloud image | The kernel install, a real reboot, services coming back, DCO, and a client connecting from outside | A provider's firewall and hardware, client apps |

The last column is checked by hand on a real VPS before each stable release.

## What is still open

- IPv6 is not tunneled. The server is IPv4 only, so a client with its own IPv6 uses it directly.
- Certificates other than the CRL are not renewed automatically.
