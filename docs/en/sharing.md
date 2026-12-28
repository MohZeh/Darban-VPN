# Sharing a profile

[Back to README](../../README.md) · [فارسی](../fa/sharing.md)

A profile (`.ovpn` file) holds a private key: whoever has it can connect as that client. After creating a client, or from menu `5`, choose one way to send it:

| Way | Best for |
|---|---|
| **Temporary link** | Sending it to someone else. This is the usual choice. It can also show a QR code |
| **Keep it on the server** | Fetching the file yourself with `scp` or `sftp`, now or later |

## Temporary link

1. Choose **Temporary link**.
2. The link works for at most the time set in **Settings › Shares expire after**: 24 hours, unless you set another whole number of hours from 1 to 72. If the link's certificate ends sooner, the link gets the whole hours the certificate has left, and the tool says so.
3. Open the TCP port the tool shows in your provider's firewall.
4. Send what the tool shows under **Send this to the person**: the link, and the password and the note when there are any. Enter copies them all; see [Copying what you send](#copying-what-you-send).

The link stops working when its time is up, or once the server sees a connection with this profile, usually within a few seconds, whichever comes first. Until then, the person can open it and download the file again, so a mistake on the phone costs nothing. The person follows [Connect a device](connect-devices.md). There are no permanent links, because a link stays in chat histories.

**If the link stopped working before the person connected:** someone else may have connected with it. Revoke the client and create a new one.

To see a link again, copy it or cancel it, use menu `6`.

### Copying what you send

The tool shows the link, the password and the note together, each under its own label:

```text
Link:
https://203.0.113.10:9347/l/…
Password:
k7m3xt9vw
Note:
Your browser will warn that this connection is not private, …
```

The block to send comes first, right after one line that says how long the link works. Then the tool asks **Copy it to your clipboard?**, and Enter copies all of them in this order. With a password, the second option, **Copy without the password**, leaves it out, so you can send it another way. **More about this link** shows what holds for every link: menu 6 for later, the firewall port, the certificate fingerprint when the browser will warn, and a word on safety.

The text goes over SSH to the clipboard of your own computer. Windows Terminal, kitty, WezTerm and Alacritty allow it, and iTerm2 when its settings allow applications to use the clipboard. PuTTY and the macOS Terminal do not, and neither does tmux unless its `set-clipboard` option is on. The tool cannot see whether it worked. If pasting does not give the text, select the lines from `Link:` down with the mouse: they have no frame and no indent, so the selection holds only that text.

### QR code

For a phone in front of you, choose **Show a QR code** in the copy question, and scan it with the phone. It holds the same temporary link, because a whole profile is usually too large for a readable QR code. The tool offers to install the small `qrencode` package the first time. The copy question then comes back without this option.

## Keep it on the server

Use this when a link cannot be used, for example when your provider does not let you open a TCP port, or to fetch the file to your own computer over SSH.

1. Choose **Keep it on the server**.
2. The tool asks which computer will download it: Windows, macOS or Linux, or an SFTP app such as WinSCP or FileZilla. It shows only that command or address, and offers to copy it, as in [Copying what you send](#copying-what-you-send). Run it now or later; menu 6 shows the commands again.
3. The file goes by the same rule as a link: when its time in **Settings › Shares expire after** is up, or once the server sees a connection with this profile, whichever comes first. At its time it is deleted within a few seconds as a rule, and at the latest by the next five-minute check. To delete it sooner, use menu `6`.

Menu `6` shows how long each file has left, and **file read** once the file the command fetches was read after it was made. Darban cannot tell by whom; it is a hint, and never a reason to delete. It is not shown on a file system mounted with `noatime`, where reads leave no trace, or before the copy for a user other than `root` is made. A file kept from a version before `v1.0.0` gets the whole time from the first check after the update.

This way asks for no password: the file comes to you over SSH, which already checks that it is your server.

If you log in with a user other than `root`, that user gets a private copy of the file in its home folder. The address, port and user come from **Settings › Advanced › Download access**.

**The copy for that user.** The tool records each copy it makes, in any home and for any user, and deletes it when its share ends: when the client connects, when its time is up, when it becomes a link, or when it is shared again. Sharing a file again always makes a new share. A revocation deletes every recorded copy that holds the revoked certificate, and the file of that name in the home of the user set now when it holds it too. It does not look in other homes, nor on devices.

Nothing in that home is written over or deleted unless it is, at that moment, the copy the tool made. A file of the same name that the tool did not make stays as it is, and the copy gets a name of its own, which the command shows. A copy changed after it was made is kept, and stays known: **Diagnostics** name it until you delete it, and a revocation still deletes it when it holds the revoked certificate. A copy whose writing fails is removed at once. That user receives private keys, so you trust it like yourself with these files; the tool cannot guard against that user racing it in its own home.

## A password on the key

Usually no password is needed, and Enter means **No password**. A password helps most when the link has no trusted certificate: the browser then cannot tell the real server from one placed in between. A password sent by another route keeps the file useless to anyone who only has the link.

A password is offered only for a temporary link. Answer **Yes, make a password**, and the tool shows a suggested password on its own line: a random one of 9 characters in one piece, such as `k7m3xt9vw`, easy to type on a phone. Press Enter to use it. Or type your own: a word or a short phrase of at least 9 characters, in English letters, digits, spaces or symbols, so it types the same on every device. It is shown with the link, and cannot be shown again later. It is safer to send it by another route than the link, for example by SMS or a call, so one leak is not enough: choose **Copy without the password**, and send the password separately.

The app asks for it when connecting. So that it asks only once, turn on **Save private key password** in OpenVPN Connect when importing the profile, or later in the profile's settings.

The key is locked so that each guess takes a long time, which makes a short password hard to guess from a stolen file. It is not impossible: if a link was used by someone else, revoke the client anyway.

## UDP only or TCP only

When the server listens on both UDP and TCP, menu `5` asks once which protocol the profile uses. Enter, **Automatic**, gives the profile as before: UDP first, then TCP after 5 seconds without an answer. **UDP only** and **TCP only** give a profile with only the endpoints of that protocol, for a client that should never fall back, or must not try UDP at all. With one protocol on the server, nothing is asked.

## After changing the address or port

Profiles keep the address they were made with. Send them again from menu `5`.

## The browser warning

On a domain name or a public IP address, a link can have a trusted certificate, and the browser then shows no warning. The setup already installs `certbot` for it. Getting one can still fail, for example when TCP port 80 is closed in the provider's firewall; the tool then says so.

1. **A trusted certificate already on this server** comes first: one that certbot, a panel such as 3x-ui or x-ui, or acme.sh got for the same address. The tool asks, and Enter uses it. The link service gets a copy, and when the certificate is renewed there, the next link takes the new one. While a link is open, the five-minute check takes it too, so the open link does not end with the old certificate.
2. Otherwise the tool offers a free certificate from **Let's Encrypt**, and Enter means Yes. It needs TCP port 80 open in your provider's firewall for a moment, when the certificate is requested and at each renewal.

Until the link has a trusted certificate, the question comes back each time you share by link.

**Settings › Link certificate** shows two lines, the certificate and how it is renewed, and asks what to do. Enter changes nothing:

1. **Keep it.**
2. **Renew now** for this tool's Let's Encrypt certificate, which certbot does only when it is due, or **Get a trusted one** otherwise, which is one of 5 new a week. A private address has no such row.
3. **Use another certificate:** one that certbot, a panel such as 3x-ui, or acme.sh got; your own files (fullchain and key); or a self-signed one, after a confirmation, while this tool's Let's Encrypt certificate stays in `/etc/letsencrypt`.
4. **Details:** the dates, where the certificate came from, its fingerprint, and the certificates recorded this week.

A certificate changed there reaches open links at once: the link service reloads it, a download in progress finishes, and the tool checks that the port answers with the new certificate. If it does not, the previous one is put back and the tool says so.

A **Cloudflare Origin certificate** is not used, and the tool says so. Browsers trust it only through Cloudflare's proxy, and the VPN address cannot go through that proxy, because the proxy passes only web traffic and OpenVPN is not that, over TCP either. A Let's Encrypt certificate works for a domain whose DNS is at Cloudflare, with the proxy off for that name.

- **Domain name:** the certificate comes from Ubuntu's `certbot` package, and certbot renews it by itself. If a renewal fails, for example because port 80 is closed, the tool asks again when a link needs a new one.
- **IP address:** Let's Encrypt gives a six-day certificate, and a new one is requested when a link needs it. This needs `certbot` 5.3 or newer, which Ubuntu does not have yet, so the tool uses a certbot that is new enough, or installs it from the Certbot project as a snap. A server with neither is not offered one.

**Let's Encrypt gives at most 5 new certificates a week for the same address**, one more every 34 hours, and deleting one does not give it back. So the tool renews the certificate it got instead of asking for a new one, keeps it when you remove everything, and uses it again after a new install on the same server. When it is kept, Ubuntu's `certbot` package is removed, not purged: a purge would delete `/etc/letsencrypt`, and the certificate with it. The removal says until when the kept certificate is valid.

After a new install, a kept certificate that ends sooner than a link may last is renewed without a question. When certbot renews the certificate, by its timer or for a link, the tool's hook in certbot's renewal file copies it for the links, and the link service reloads it: open links get it at once, and a download in progress finishes.

**Uninstall this tool only** keeps the certificate, and certbot goes on renewing it; only this tool's hook is taken out of the renewal file, since the program it runs is removed. The removal names the certificate and the command that deletes it. A new install puts the hook back. A hook someone else set in that file stays.

The tool records each certificate it asked for, as new or renewed. **Settings › Link certificate** shows:

- whether browsers trust the certificate now, checked from the certificate itself: its dates, its address, its key and who issued it;
- where it came from, and its dates (`Valid from … until …`);
- whether certbot's renewal timer is active;
- how many new and renewed certificates this tool recorded in the last 7 days.

That count is only this server's record: Let's Encrypt keeps the real one, and renewals by certbot's own timer are not in it. So when the record shows the week used up, the tool warns and asks anyway. If Let's Encrypt refuses, the tool shows the time Let's Encrypt gives, and the link uses a self-signed certificate until then.

A renewal ends one of three ways, and the tool says which: renewed, with the new end date; not due yet, so nothing was issued; or failed, and the current certificate stays. After a new install, a kept certificate that cannot be used is named with the reason, for example that it is for another address.

If a new certificate cannot be had while the current trusted one still works, the current one stays, and the tool says when it ends. Otherwise, if you choose No, or the request fails, the tool makes a self-signed certificate. The link is still encrypted, but the browser cannot confirm that it reaches this server, so it warns. In that case:

- The tool shows the certificate fingerprint. A person who knows how to view certificate details in the browser can compare it with a fingerprint you send another way.
- Put a password on the key, and send it separately. If the person cannot receive the profile with confidence, use **Keep it on the server** or a trusted certificate.
- The tool adds a short note for the person under `Note:`, and copies it with the link. It asks the person to go past the warning only for this link, which came straight from you.

The tool shows the note in English, because a terminal shows Persian backwards. In Persian, send this:

> مرورگر هشدار می‌دهد که این اتصال خصوصی نیست، چون این سرور گواهی معتبر ندارد. فقط برای همین لینک که مستقیم از من به دستت رسیده، Advanced و بعد Continue را بزن. این کار را برای سایت‌های دیگر نکن.

If you send the password separately, add:

> فایل قفل است و رمز آن جداگانه به دستت می‌رسد.

## How links are protected

- Opening a link or downloading the file does not use it up, so a messenger's preview or a mistake costs nothing.
- The link ends when the server sees a connection with the profile after the link was made. With [connection events](advanced.md#connection-events) on, as the install sets them up on a server its setup made, OpenVPN tells this tool of each connection, and the link ends within seconds. A connection in the same 10 milliseconds as the link was made does not end it; only a device that already has the certificate can connect that soon. Darban shows the faults it can see, under **Connection events** in the diagnostics. If one connection's event is lost silently, that link stays open until it expires; a client that is still connected then is found by the five-minute check.
- Without connection events, the five-minute check asks OpenVPN's management interface, so a shorter connection can be missed. The link service itself cannot reach that interface, which also takes commands. A server with neither, such as one this tool did not set up and without a local management interface, cannot see connections: its links work until their time is up, and the tool says so when it makes one. Menu `6` shows whether the file was downloaded.
- The page is in Persian when the device's language is Persian, and in English otherwise.
- The link service finds a link by a hash of its token and never keeps the token. The tool keeps the whole address in `/run/darban-link-urls`, which only root reads, so menu 6 can show it again; a link made before `v1.0.0-rc.8` cannot be shown again.
- The copy of the profile is kept in `/run/darban-links`, which a reboot clears.
- The link service runs as a system user of its own, `darban-link`, which the install makes and an uninstall removes. It can read the open links and the certificate they are served with, and nothing else of this tool: not the addresses of the links, the CA, the clients or the settings. `sudo darban status` checks this under **Temporary links**, and `sudo darban links-setup` puts it right.
- No link is made to last past the time of its user, and the links of a user who is suspended or revoked end at once; when their time is up, within five minutes.
- Revoking a client deletes its open links.
- A copy left behind by a crash is removed after a minute.
- The link service runs only while a link exists, or always when [**Share the TCP port**](advanced.md#udp-tcp-or-both) is on. Tokens never reach the logs. Creating a link and each download are recorded with the client's name and IP address.

On Android, the page also has a button, **Open in OpenVPN Connect**, that imports the profile into the app without a download. It is there only when the certificate of the link is trusted and is for the address the page was opened with, because the app refuses any other. The app fetches the file from the link, so this counts as a download in menu `6` and in the logs, and it does not end the link. **Download profile** is always there. The button was tested on Android 14 with OpenVPN Connect 3.7.3; opening the downloaded file worked on every device tested, Android and Windows.
