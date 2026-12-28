# Work for other programs

The core has one job: running the VPN server. Some of what was designed or built here belongs to other programs: a web
panel, a Telegram bot, a shop ([the boundary of the core](core-boundary.md)). It leaves the core before v2.0.0 ([#227](https://github.com/MohZeh/Darban-VPN/issues/227),
[#134](https://github.com/MohZeh/Darban-VPN/issues/134)). This list says what there is, where to find it, and what to
change when it is used again, so nobody has to start from nothing. What #134 gives to every program is built: a key of its
own, what it may do, the users it made and a cap on them, a `reference` that makes a user once, the socket and the SSH
account, the `darban programs` commands, the Programs screen and the programs in a backup
([program-access.md](program-access.md)). How the owner sets one up, and how a program is written, with a complete example,
is in [Programs](../en/programs.md).

Every link to code goes to one commit of `main`, `0445eae`, which still has all of it. The links keep
working after the code is gone from the newest version. To get the files themselves:

```bash
git clone https://github.com/MohZeh/Darban-VPN.git
cd Darban-VPN
git checkout 0445eae
```

The code is under the MIT License: a program that copies a part keeps the copyright notice with it.

**How far it got**

| Mark | Meaning |
| --- | --- |
| built | code with tests that passed in CI; never in a release |
| part built | some of it has code, and the list says which part |
| designed | types or a written design only, no code behind it |

## What to know first

- **The packages cannot be imported.** They are under `internal/`, which Go keeps to this module. Copy the files. The
  contract's types, `api/v1`, can be imported.
- **Money and the VPN user are no longer in one write.** Here, the credit and the user were written one after the other
  under one lock, and a stop in between was repaired. A separate shop has its own database, so it needs three steps:
  1. take the units, or record the payment, as *pending*, with an order number;
  2. ask the core, with that number as `reference` (#134), so asking again never makes a second user;
  3. mark the order *done*; or, when the core refused it, give the units back.

  After a stop, the shop asks the core again for each pending order, with the same `reference`.
- **A user can be deleted** (`users.delete`), and their `reference` goes with them. So the shop asks again only for an order that is still pending: for a user it had
  deleted, the same order number would make a new one.
- **The core is not the place to look up a customer.** It knows which program a user belongs to, not which agent or
  buyer. The shop keeps that.

## For a shop: agents, credit and prices

Built in [#215](https://github.com/MohZeh/Darban-VPN/pull/215), [#216](https://github.com/MohZeh/Darban-VPN/pull/216)
and [#217](https://github.com/MohZeh/Darban-VPN/pull/217), for [#133](https://github.com/MohZeh/Darban-VPN/issues/133).

| What | State | Where | When used again |
| --- | --- | --- | --- |
| The whole design: who pays, when, and what happens after a stop | built | [`docs/design/agent-credit.md`](https://github.com/MohZeh/Darban-VPN/blob/0445eaeb06b65c6017eac759647d093ea2d99c90/docs/design/agent-credit.md) | Keep the rules. Replace the part on one lock with the three steps above. |
| The ledger: every change of a balance is an entry, and the balance is their sum | built | [`internal/users/credit.go`](https://github.com/MohZeh/Darban-VPN/blob/0445eaeb06b65c6017eac759647d093ea2d99c90/internal/users/credit.go) | The idea fits any database. The file format holds about 70,000 entries. |
| Giving back what a stopped sale took | built | [`repair`](https://github.com/MohZeh/Darban-VPN/blob/0445eaeb06b65c6017eac759647d093ea2d99c90/internal/users/credit.go#L383) | Becomes the check of pending orders. |
| A payment credited once, by its order number, for ever | built | [`CreditAdd`](https://github.com/MohZeh/Darban-VPN/blob/0445eaeb06b65c6017eac759647d093ea2d99c90/internal/users/creditverbs.go#L153) | Keep it: an order number is unique in the ledger. |
| Taking the cost of a sale, an add-on and a renewal | built | [`charge`](https://github.com/MohZeh/Darban-VPN/blob/0445eaeb06b65c6017eac759647d093ea2d99c90/internal/users/creditverbs.go#L295), [`RenewCharge`](https://github.com/MohZeh/Darban-VPN/blob/0445eaeb06b65c6017eac759647d093ea2d99c90/internal/users/creditverbs.go#L355) | Keep the checks and their order: plan opened, cost, cap, balance. |
| An agent's cap on active users, and who counts | built | [`counts`](https://github.com/MohZeh/Darban-VPN/blob/0445eaeb06b65c6017eac759647d093ea2d99c90/internal/users/creditverbs.go#L50) | The core keeps a cap for each program. A cap for each agent is the shop's. |
| The plans opened for an agent, and their cost | built | [`SetPlans`](https://github.com/MohZeh/Darban-VPN/blob/0445eaeb06b65c6017eac759647d093ea2d99c90/internal/users/creditverbs.go#L238), [`plansReach`](https://github.com/MohZeh/Darban-VPN/blob/0445eaeb06b65c6017eac759647d093ea2d99c90/internal/users/plans.go#L170) | The core keeps plans without a price. The shop keeps the price by the plan's ID. |
| An agent's sale, and an add-on they pay for | built | [`internal/users/verbs.go`](https://github.com/MohZeh/Darban-VPN/blob/0445eaeb06b65c6017eac759647d093ea2d99c90/internal/users/verbs.go), [`internal/users/addon.go`](https://github.com/MohZeh/Darban-VPN/blob/0445eaeb06b65c6017eac759647d093ea2d99c90/internal/users/addon.go), [`internal/api/sale.go`](https://github.com/MohZeh/Darban-VPN/blob/0445eaeb06b65c6017eac759647d093ea2d99c90/internal/api/sale.go) | The core keeps making the user and adding the volume; only the paying moves. |
| Merging two ledgers without counting an entry twice | built | [`MergeCredit`](https://github.com/MohZeh/Darban-VPN/blob/0445eaeb06b65c6017eac759647d093ea2d99c90/internal/users/credit.go#L444) | Useful for a restore, or for several servers. |
| The requests, the answers and the errors | built | [`internal/api/credit.go`](https://github.com/MohZeh/Darban-VPN/blob/0445eaeb06b65c6017eac759647d093ea2d99c90/internal/api/credit.go), [types](https://github.com/MohZeh/Darban-VPN/blob/0445eaeb06b65c6017eac759647d093ea2d99c90/api/v1/persons.go#L165), [an example](https://github.com/MohZeh/Darban-VPN/blob/0445eaeb06b65c6017eac759647d093ea2d99c90/api/v1/examples/agents.credit_add.json) | A good start for the shop's own interface. The codes `DRB-CRED-*` stay reserved in the core: use a prefix of your own. |

**Tests worth copying first**, since they hold the hard cases:

- [two charges at the same moment never go below zero](https://github.com/MohZeh/Darban-VPN/blob/0445eaeb06b65c6017eac759647d093ea2d99c90/internal/users/credit_test.go#L327)
- [two sales at the same moment never go below zero](https://github.com/MohZeh/Darban-VPN/blob/0445eaeb06b65c6017eac759647d093ea2d99c90/internal/users/sale_test.go#L158)
- [a stopped charge is given back](https://github.com/MohZeh/Darban-VPN/blob/0445eaeb06b65c6017eac759647d093ea2d99c90/internal/users/credit_test.go#L368), and [so is a sale whose user was not written](https://github.com/MohZeh/Darban-VPN/blob/0445eaeb06b65c6017eac759647d093ea2d99c90/internal/users/sale_test.go#L192)
- [an entry from a backup is not given back by mistake](https://github.com/MohZeh/Darban-VPN/blob/0445eaeb06b65c6017eac759647d093ea2d99c90/internal/users/credit_test.go#L498)
- [a damaged ledger is left as it was](https://github.com/MohZeh/Darban-VPN/blob/0445eaeb06b65c6017eac759647d093ea2d99c90/internal/users/credit_test.go#L428)

**Rules the owner decided (2026-11-22)**, for the shop to keep or change:

- Every plan has a cost in units. A sale and a renewal take it; revoking a user gives nothing back.
- An agent sells only plans opened for them, on fixed terms, and reaches only their own users.
- Payments are add-ons with one common shape: make an invoice, check a payment, give it back. Telegram Stars and one
  crypto gateway come first. A payment is believed only from the gateway itself, never from a screenshot.

## For a Telegram bot

Planned for the first form of [#134](https://github.com/MohZeh/Darban-VPN/issues/134). Most of it was not built.

| What | State | Where | When used again |
| --- | --- | --- | --- |
| A key that runs one command: no shell, no PTY, no forwarding | part built | [`BotKeyLine`](https://github.com/MohZeh/Darban-VPN/blob/0445eaeb06b65c6017eac759647d093ea2d99c90/internal/api/cli.go#L317), [its tests](https://github.com/MohZeh/Darban-VPN/blob/0445eaeb06b65c6017eac759647d093ea2d99c90/internal/api/cli_test.go#L66), [the design](https://github.com/MohZeh/Darban-VPN/blob/0445eaeb06b65c6017eac759647d093ea2d99c90/docs/design/machine-api.md) | The core has it for every program: the SSH account `darban-api`, whose keys run the machine interface and nothing else (#134). The bot only needs the key it is given. |
| Who wrote a message: a person by their numeric Telegram ID | part built | [`ByTelegram`](https://github.com/MohZeh/Darban-VPN/blob/0445eaeb06b65c6017eac759647d093ea2d99c90/internal/identity/account.go#L46) | Moves to the bot: it keeps which Telegram account is which person. |
| Linking an account with a link that works once, for 10 minutes | designed | [`TelegramLink` and `TelegramBindParams`](https://github.com/MohZeh/Darban-VPN/blob/0445eaeb06b65c6017eac759647d093ea2d99c90/api/v1/persons.go#L245) | The rules are below. |
| A buyer made on their first message | designed | [the request](https://github.com/MohZeh/Darban-VPN/blob/0445eaeb06b65c6017eac759647d093ea2d99c90/api/v1/examples/buyers.create.json) | The bot's own record of a customer; the core needs none. |
| What is never done through Telegram | built | [the flag `no-bot`](https://github.com/MohZeh/Darban-VPN/blob/0445eaeb06b65c6017eac759647d093ea2d99c90/internal/identity/policy.go) | Keep the idea: no restore, no backup file and no sign-in through a chat. |
| Request limits for each kind of person | built | [`internal/api/rate.go`](https://github.com/MohZeh/Darban-VPN/blob/0445eaeb06b65c6017eac759647d093ea2d99c90/internal/api/rate.go) | Tighter for buyers than for managers: 20 at once, then one every 5 seconds. |

**Linking rules**

- The link is `t.me/<bot>?start=<code>`. It lasts 10 minutes and works once.
- Keep the numeric `from.id`, never the username: a username can be given up and taken by someone else.
- Tell every owner when an account is linked, with a way to undo it.
- Never ask a person to type the number: one wrong digit gives the role to a stranger.

**Events the bot should tell the owners about:** an account linked, a sign-in from the internet, a change of role,
credit added, and many revocations in a row.

## For a web panel

Moved to [MohZeh/Darban-WebPanel#13](https://github.com/MohZeh/Darban-WebPanel/issues/13).

| What | State | Where | When used again |
| --- | --- | --- | --- |
| How the panel is reached: over SSH, from inside the VPN, or from the internet | designed | [Darban-WebPanel#13](https://github.com/MohZeh/Darban-WebPanel/issues/13), with the first text of [#143](https://github.com/MohZeh/Darban-VPN/issues/143) | The panel's own work, with a helper of its own for the firewall and the certificate. |
| Updating the panel | designed | [the request](https://github.com/MohZeh/Darban-VPN/blob/0445eaeb06b65c6017eac759647d093ea2d99c90/api/v1/examples/panel.update.json) | The panel updates itself. |
| The systemd units of the socket, tried on a real server | built | [the test](https://github.com/MohZeh/Darban-VPN/blob/0445eaeb06b65c6017eac759647d093ea2d99c90/tests/acceptance-ci.sh#L1510), [the design](https://github.com/MohZeh/Darban-VPN/blob/0445eaeb06b65c6017eac759647d093ea2d99c90/docs/design/machine-api.md) | The core installs them itself (#134). |

**What stays in the core, ready for any panel.** Use it through the interface; there is no need to copy it:

- sign-in with a password and a second factor, sessions, and limits on wrong attempts: [`docs/design/panel-sign-in.md`](https://github.com/MohZeh/Darban-VPN/blob/0445eaeb06b65c6017eac759647d093ea2d99c90/docs/design/panel-sign-in.md);
- managers and their roles: [`docs/design/identity-directory.md`](https://github.com/MohZeh/Darban-VPN/blob/0445eaeb06b65c6017eac759647d093ea2d99c90/docs/design/identity-directory.md);
- every request and answer, with an example of each: [`api/v1/README.md`](https://github.com/MohZeh/Darban-VPN/blob/0445eaeb06b65c6017eac759647d093ea2d99c90/api/v1/README.md), [examples](https://github.com/MohZeh/Darban-VPN/tree/0445eaeb06b65c6017eac759647d093ea2d99c90/api/v1/examples);
- changes to settings that undo themselves when nobody confirms them: [`docs/design/plan-apply-confirm.md`](https://github.com/MohZeh/Darban-VPN/blob/0445eaeb06b65c6017eac759647d093ea2d99c90/docs/design/plan-apply-confirm.md);
- long work that goes on when the connection is cut: [`docs/design/jobs.md`](https://github.com/MohZeh/Darban-VPN/blob/0445eaeb06b65c6017eac759647d093ea2d99c90/docs/design/jobs.md).

## Adding to this list

When something leaves the core for another program, it gets a row here in the same pull request: what it is, how far it
got, a link to a fixed commit, and what must change. When the other project has taken it over, the row says where it went.
