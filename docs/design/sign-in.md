# Sign-in

A console, such as a web panel, never decides who is signed in. It passes on what the person typed and the address of its own
connection, and the core decides, so a console that was taken over can skip none of the checks. The code is
`internal/auth`; the persons, their passwords and their TOTP live in the identity directory
(docs/design/identity-directory.md). The machine interface answers these verbs
([machine-api.md](machine-api.md)), and root reaches them with `darban-core auth` too.

## Channels and addresses

Every request names its channel, the network it came over, as the console knows it from the listener the connection
reached: `local`, `vpn` or `internet`. Each channel has its own wrong attempts, in a file and under a lock of its
own, so the internet never touches `local`, not even by holding its lock.

The address is the IP address of the caller's own connection: one address, no port, no zone, an IPv4 address inside
IPv6 taken as IPv4. Nothing else is taken. No header that a proxy sets is ever read, anywhere in the core
(`TestNoProxyHeaders` checks the source).

## First sign-in

There is no default account and no default password. A server without persons refuses everything.

1. Root runs `sudo darban persons add-owner --setup-code`, or an owner adds a person through a console with a code. The
   one-time code is good for 30 minutes; the directory keeps only its SHA-256.
2. `auth.setup` takes the code once, under the directory's lock, and sets the password the person chose. The core
   refuses a short or common password (the rules are in `internal/identity/password.go`), and a refused password
   does not use the code up. A wrong, used or expired code counts against the address.
3. A session begins. The person may turn TOTP on next, from that session.

## Sessions

- `auth.login` takes the person's ID, the password, the current TOTP code when TOTP is on, the channel and the address,
  and returns a session token: 32 random bytes, shown once.
- A session lasts 30 minutes after its last use and 12 hours in all. A token works only on the channel it was given on.
  Each use checks again that the person is there and not disabled.
- A session keeps a stamp of the credentials its sign-in checked: a SHA-256 of the password hash, and of the TOTP
  secret while TOTP is on. Opening the session and each use compare it with the directory as it is now, and refuse a
  session whose credentials changed. So a sign-in checked just before a reset of the password or of TOTP never makes a
  session after it, even when the reset lands between the check and the session (B4-02). A code taken does not change
  the stamp, so signing in on one device never ends another's session. A person's own change of password or TOTP ends
  their other sessions and gives the one that made it the new stamp.
- A session belongs to the console it was opened through: the machine interface passes the ID of the program, which no request
  can name. A token used through another console is no session. Disabling or removing a console, or giving it a new key, ends
  the sessions opened through it, and each use checks the console again (docs/design/program-access.md).
- `sessions.json` keeps only the SHA-256 of each token, with the session's public ID, the person, the console, the channel, the
  last address, and when it began and was last used. Root's only, read strictly, written on the ledger layer.
- A person has at most 20 sessions; the oldest ends when they open one more.
- `account.sessions` lists the caller's own sessions; `account.sessions_end` ends one of them by its ID, or all but the
  one asking. Another person's session is `not_found`.
- Disabling or removing a person, changing their role, and root's reset of their password or TOTP end every session
  of theirs at once, through the directory's `Sessions` hook. `darban-core persons` ends them too.
- Changing one's own password and turning TOTP on or off end every other session of the person.

## TOTP

- Optional on every channel. RFC 6238 as authenticator apps take it by default: HMAC-SHA1, six digits, 30-second steps.
  A code is taken for the step before, the step of now and the step after.
- The core makes the secret (160 random bits) and keeps it, root's only. `account.totp_enroll` returns it once, with
  its `otpauth://` link for the QR code, after the password, and the current code when TOTP is already on.
- TOTP is on only after the first correct code (`account.totp_confirm`). For a new phone the new secret waits beside
  the old one, which still signs in until a code of the new one is confirmed.
- Each code is taken once: the directory keeps the last step used, and only a later step signs in.
- `account.totp_disable` needs the password and the current code. Root's `darban persons reset-2fa` removes TOTP.

## Asking again

These need the password again, plus the current code when TOTP is on: changing the password; turning TOTP on or off or
enrolling it again; adding, enabling or removing a person, or changing their role; adding or removing a program, or changing its
access or its key; changing the backup key; and starting a restore (`restore.run`), which replaces every person and program.
Every other verb needs only the session.

The table of verbs (`internal/identity/policy.go`) marks these verbs `recheck`, and the core's one check refuses them
through a console with `recheck_required` unless the request went through `auth.Recheck` in that same request. G18 calls
it for the backup key and for a restore. A wrong password there counts as a wrong sign-in.

It is called once for a request, and returns what it checked. The change of a password and of TOTP takes that value, and
never checks the password or the code a second time: a code is taken once, and a wrong password is one wrong attempt.

## Wrong attempts

Wrong attempts never lock an account.

| Rule | Value |
| --- | --- |
| An address is banned after | 5 wrong attempts within 15 minutes, on one channel |
| The ban lasts | 15 minutes, twice as long at each ban after, up to 24 hours |
| Bans are forgotten | 24 hours after the last one ends |
| Each wrong attempt at an (account, channel), from any address, makes the next wait | 1 second, twice as long each time, up to 30 seconds |
| The wait is forgotten | 1 hour after the last wrong attempt |

- A banned address is refused by the core itself, on sign-in and on every use of a session. How a console is reached,
  and any firewall rule of its port, is the console's own.
- An attempt made before its wait is over is refused without checking the password, and counts against the address.
- A right password clears the account's wait and the address's count; an address's bans are kept, so a repeat comes
  back longer.
- A sign-in as a person who does not exist, is disabled or has no password costs the same time as a wrong password,
  and gets the same `sign_in_failed`.
- The attempts live in `attempts-local.json`, `attempts-vpn.json` and `attempts-internet.json`, under a lock each, so
  they hold between runs of `darban-core`. Each keeps at most 8,192 addresses and 8,192 accounts; what no rule needs
  any more is dropped.
- Root sees the bans of a channel with `darban-core auth bans --channel CHANNEL`, and lifts one with
  `darban-core auth unban`.

## The record of each request

Each verb records an entry: the time, the verb, the channel, the address, the person and the session when known, and
the result, through the service's `Record` hook. Through the machine interface, the frame writes one audit entry for
every request itself, these verbs included (`docs/design/machine-api.md`), and leaves the hook empty.

## Backup

`sessions.json` and the attempts files are not backed up. A restored token would bring back a session that was
ended, and the attempts only matter for minutes or hours. Every use of a session checks the person against the
directory as it is now, so a session never outlives a restore that removed or disabled its person, and a role
restored is the role checked. Beyond that, a restore that puts an identity directory in place (or puts the old one
back when it is undone) removes `sessions.json` under its lock, so every session ends and each person signs in
again (B4-04).

## Root over SSH

`darban-core auth VERB --dir /var/lib/darban` reads one JSON object on standard input, strictly, and prints one. Every
secret (password, code, token) is on standard input, never on a command line. The verbs and their fields are in
`darban-core help`.
