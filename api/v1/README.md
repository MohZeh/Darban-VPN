# Machine interface contract, version 1

This folder is the contract of Darban's machine interface: the types of every request and answer, the table of
error codes, and one example of each verb. It holds no handler. The interface that answers with these types is
`darban-core api` (G8b, #112).

A program written in Go imports the Go package `github.com/MohZeh/Darban-VPN/v2/api/v1` and pins a commit of this repository
until `v2.0.0`, then the tag.

## Stability rule

Decided by the owner on 2026-12-06:

- **Until `v2.0.0`,** an existing field, type or verb may still change. Each change is written in
  [CHANGES.md](CHANGES.md), with its date and the reason. The core decides, and every program that connects follows it;
  no change waits for one of them (the owner, 2026-12-16).
- **An error code is never reused,** before or after `v2.0.0`. A code never changes its name, a row of the table is
  never removed, and a number is never used again. The table only grows.
- **From `v2.0.0` on,** nothing that exists changes: no field, type, verb, name or meaning. The contract only grows,
  with new verbs, new optional fields and new codes. A change that cannot be made that way is a new version
  of the contract, `api/v2`, beside this one.
- **The version of the contract is not that of the program.** Darban `v2.0.0` is the first release with this contract, and the
  contract is version 1: `hello` answers `"api": "v1"`. The `v2` in the import path is the program's: Go asks for it in the path
  of a module from its version 2 on.

## What belongs here

The contract is how another program uses the VPN server. It has no cost, no customer and no chat account: a program that
sells or chats keeps those itself. [The boundary of the core](../../docs/design/core-boundary.md) says what is inside,
what is outside, and how to decide where something new goes.

## The frame

One request is one JSON document (`Request`), and it gets one answer (`Response`).

- `verb` names the verb and `params` holds its parameters, of the type `Lookup(verb).Params` gives (`{}` when it
  has none).
- `request_id` makes a retried request act once. One of a verb that only reads is not kept: such a request runs again each
  time, and answers with what is there now. Any other is kept for 24 hours, but at most 20,000 are kept for all programs
  together. When they are full, the oldest that ended go first. One that is pending is never dropped to make room.
- `reference`, in the params of `users.create`, `users.renew`, `users.addon`, `users.add_days` and `users.add_volume`, does the same
  for longer. It is kept in the record of the user: the last 1,000 of each user. It goes with a deleted user, and after a
  restore it is as old as the backup.
- `program` holds the key of the program that asks. Every request over the socket has it. The owner makes a program, and is
  shown its key once. A service, such as a shop or a bot, acts for itself and sends nothing more. A console, which
  persons sign in through, adds `session` (the core session token, the channel and the address from its own connection).
  Root over `sudo` sends neither. A request cannot name who asks: `actor` is an unknown key.
- A program asks `hello` what it is, and which verbs it may use. [Programs and their keys](../../docs/design/program-access.md)
  has the kinds, the scopes and the reach.
- `recheck` is the password again, with the current code when the person's TOTP is on, for the thirteen verbs that need
  it. No request has a field that says the password was checked; only the core decides that.
- No request carries the state of the server as the caller sees it. The core reads it under its lock every time.
  `if_version` is only a precondition: the change is refused with `conflict` when the object changed.

Every document is read with `Decode`. A key the type does not have, a key twice, or two keys that differ only in
letter case are refused before anything is decoded (H2). So is a document nested deeper than 64 levels.

That is how the core reads a request. A program reads an answer the other way: it ignores a key it does not know, since the
contract grows by new keys, and it skips a profile, a share or a session whose `engine` it does not know. So it decodes an
answer with `encoding/json`, not with `Decode`.

An answer has one of three statuses. Only `ok` is success:

| Status | Exit | What it holds |
|---|---|---|
| `ok` | 0 | `result` |
| `partial` | 3 | `result` for what was done, and `partial`: what was not done, as the record `partial` of the commands of `darban` |
| `failed` | 1 | `error` and `code` from the table, with `detail` for a person and `until` for a time-limited refusal; no result |

Exit 2 is a request that could not be read at all.

`failed` means that nothing was changed. A request that acted, or may have, is never `failed`. Its `partial` then says so
with one of three values of `what`: `outcome`, whether it was done is not known, so look at the state before asking again;
`result`, it was done, and `result` holds only what is known; `session`, a connection or a session is not as the verb
leaves it. [The design](../../docs/design/machine-api.md) has the cases.

## Error codes

The table is `Errors` in [errors.go](errors.go). Every code is `DRB-<AREA>-<NNN>`, and
[testdata/codes.txt](testdata/codes.txt) lists every code ever assigned. A test fails when the two disagree.

- Areas: `AUTH`, `USER`, `NET`, `VPN`, `CORE`, `BAK`, `UPD`, `LIM`, `PERS`, `CRED`.
- Ranges: `1xx` a bad input, `2xx` the state of the server or a conflict, `3xx` a permission or a limit, `5xx` an
  internal fault.
- `204` is `not_found` in every area, and nothing else. It is also the answer for an object the caller does not own.
  A verb's `not_found` is that of its area (`Verb.Area`).
- Each row says which refusals of the core it stands for now: a Go error, a status of the commands of `darban`,
  "reserved" with the group that will raise it, or "retired" with the issue that removed what raised it. A retired code
  is never raised again and never used for something else.
- To add a code: a new row in `errors.go` and a new line in `testdata/codes.txt`, in the same pull request, with
  the next free number of its range.

The statuses of the commands of `darban` (`lib/darban/paths.sh`) map to the interface this way:

| Command status | Interface |
|---|---|
| `ACT_INVALID` (40) | `invalid`, `DRB-CORE-103` |
| `ACT_CONFLICT` (41) | `conflict`, `DRB-CORE-202` |
| `ACT_NOT_FOUND` (42) | `not_found`, `DRB-USER-204` |
| `ACT_PARTIAL` (43) | status `partial`, exit 3; no error code, since part of it was done |
| `ACT_UNAVAILABLE` (44) | `unavailable`, `DRB-CORE-203`; going back to a version that cannot read this server's data is `data_format_newer`, `DRB-UPD-201` |
| `ACT_LIMIT` (47) | `user_limit_reached`, `DRB-USER-302` |
| `ACT_REFERENCE` (48) | `reference_used`, `DRB-USER-207` |

A restore refused because a profile would be held by two users is `profile_clash`, `DRB-BAK-201`.

## Examples

`examples/<verb>.json` is one request of each verb and the answer `ok` to it. `examples/frame/` shows a partial
answer and refused ones. Later tests compare the core's real answers with them.

The examples are written from typed values by `examples/gen_examples.go`. After a change of a type, run
`go generate` in this folder. The tests decode every example into its types and fail when the two differ.

## Verbs and the policy

The verbs here are exactly the verbs of the one policy table, `internal/identity/policy.go`, which says who may use
each one. A test fails when a verb is in one list and not the other.
