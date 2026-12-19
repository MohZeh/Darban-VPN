# The boundary of the core

The core has one job: **running the VPN server**. The owner decided this on 2026-12-16
([#227](https://github.com/MohZeh/Darban-VPN/issues/227)).

A web panel, a bot and a shop are separate programs. They use the core through its contract, [`api/v1`](../../api/v1/README.md),
and they adapt to it. The core does not know them by name, and waits for none of them.

## What is inside, and what is outside

| Inside the core | Outside, in the program that needs it |
| --- | --- |
| Certificates, profiles, and the files and links that hand them out | A shop's pages, and the messages to its customers |
| Users: their volume, days, start, reset and profiles | Customers: who they are, what they bought, how to reach them |
| Plans and add-ons, as limits ready to use | The price of a plan, credit, balances, invoices and payments |
| Connections, usage and their limits | Reports on sales and income |
| The persons who manage the server, their roles and their sign-in | Which chat account belongs to which person |
| Settings, the firewall, DNS, the certificate of the link page | A panel's own address, certificate and firewall rules |
| Backup, restore and updates of the core, and sending a backup away | Backup and updates of the other program |
| The way in for a program, its key, and [what each may do](program-access.md) | How a program decides what its own users may do |

## How a program works with the core

- It asks through `api/v1`, and never reads or writes the core's files.
- It has a key of its own, from the owner, with the scopes it needs. A shop or a bot is a service, which acts for itself and
  can be limited to the users it made. A web panel is a console, which persons sign in through.
- It keeps its own data in its own place, and refers to the core's by ID: the price of a plan by the plan's ID, a
  customer by the user's ID.
- It decides first, then asks. A shop takes the payment, then asks for the user. The core checks what it can know: the
  request, the limits and the server. It cannot check a payment.
- It may ask twice after a lost answer. A `request_id` makes the second request return the first answer.
- When it is stopped or removed, the VPN goes on working.

## Where does a new feature go?

Ask one question: **would a server without any other program still need it?** If yes, it belongs in the core. If no, it
belongs to the program that needs it.

| Feature | Would a server alone need it? | So |
| --- | --- | --- |
| Suspend a user | Yes. The owner does it from the SSH menu too. | In the core. |
| Suspend a user who has not paid | Only the second half is new, and a server alone knows no payment. | The shop decides, and asks the core to suspend. |
| Send the newest backup to Telegram | Yes. A server alone must not keep its only backup on itself. | In the core, though it speaks to Telegram. |
| Answer a user who writes to a bot | No. | In the bot. |

Sometimes a program needs something the core does not give. Then the core may get a small, neutral part that any program
can use, such as a limit on the number of active users, and never the rule of one program, such as what an agent pays.

## What a second engine must provide

OpenVPN is the only engine today, and no other is planned. The core is not tied to it for ever, so the contract and the
users' store assume no engine (#228). This is what another one would have to bring.

| Part | What it must give | Where OpenVPN has it |
| --- | --- | --- |
| A name | One word, the same in every profile, share, session and event. | `EngineOpenVPN` in `api/v1` |
| Connections | Who is connected now, with the transport, both addresses, the start and the bytes of each, and the end of one connection. It must tell apart "not there", "did not answer" and "nothing was ended". | `Engine` in `internal/node`: `Name`, `Conns`, `End`; `Transport` if its own is not UDP |
| Access | Issue what a device needs to connect, for an ID the core gives, and take it back for good. | `engine_issue`, `engine_revoke` |
| A profile's file | Check every value, then write the file from the list of the server's endpoints. | `engine_profile_name`, `engine_profile_check`, `engine_profile_write` |
| The type of that file | A constant, as `ovpn` is. | `FileTypeOVPN` in `api/v1`, `fileTypes` in `internal/api` |
| Its part of a profile | Only what no other engine has, in an optional part with the engine's name. It is absent when there is nothing to say. | `openvpn`, with `ca_id`, in `api/v1` and `internal/users` |
| Suspension and the end of the days | Refuse the profiles of a user who is suspended or whose time is up at connect, and say whether it can. | `engine_deny_write`, `engine_deny_ready` |
| Events | Report each connection and its end, with the bytes. Usage, the volume limit and the first connection need them. | `enable_events` and the `events_*` functions |
| Routes and DNS | Tell its clients the routes and the DNS server. | `engine_push`, `engine_pushed_routes` |
| Words for the screens | Its version, and what it lacks when it cannot say who is connected. | `engine_version_line`, `engine_sessions_need` |
| A place in a backup | Its keys and settings as members of the closed list, with a check for each, and a new data format. | `pki/` and `server/` in `internal/backup` |

The functions are in `lib/darban/engine.sh`, which lists them at its top.

### What is not ready for one today

- `engine.sh` is one set of functions, and nothing chooses between engines. The callers do not say which engine they mean.
- A `Node` has one `Engine`, and the log of events writes `openvpn` for every event.
- The users' store refuses every other engine, and no request can ask for one. How a program asks is decided with the
  second engine, as an optional field.
- A profile's ID is the common name of a certificate. A client's record, the CA's database and the migration of the first
  start all begin from there.
- The files on disk, the link page and its links to the apps are for `.ovpn` files.
- Setup, the settings of the ports and the protocol, the firewall rules, the VPN network, the diagnostics and the restore
  know one `server.conf` and one network.

## What keeps it so

- `scripts/check-modules.py` refuses the words of selling, and the names of other programs, in `api`, `internal`, `lib`,
  `bin` and `cmd`. The few places where such a word means something else are listed there, each with its reason.
- Codes that only a sale raised stay in the table of errors as "retired", and their numbers are not used again.
- What was designed or built here and belongs elsewhere is in [Work for other programs](work-for-other-programs.md), with
  links to the code as it was.
