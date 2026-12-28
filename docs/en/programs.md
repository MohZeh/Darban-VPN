# Programs

A program is software that manages this server for you: a web panel, a Telegram bot, a shop that sells VPN accounts. It
talks to the server through its machine interface, with a key of its own, and does only what you allow it.

The first part is for you, the owner of the server. The second part, [for the writer of a program](#for-the-writer-of-a-program),
is for whoever writes the program.

## For the owner

### What a program is, and the two kinds

Every program has a name, a key, and a list of what it may do. Nothing can connect until you open access and make a
program.

- **A service** acts for itself: a shop makes a user when someone pays, a bot tells a user how many days are left. By
  default it sees and changes only the users it made itself, and you can cap how many it may have.
- **A console** does nothing for itself: people sign in through it with their own password, such as a web panel where you
  and your helpers work. Each person does only what their role allows.

When you are not sure, make a service: it is the safe default.

Everything below can be done in the menu too: **Settings > Programs** (`sudo darban`, then 7, then 9).

### 1. Open access

After an install, no program can connect. Choose how programs reach the server:

```bash
sudo darban programs access local      # the program runs on this server
sudo darban programs access remote     # the program runs on another server, over SSH
```

`remote` also lets programs on this server in. `sudo darban programs access off` closes it again.

### 2. Make the program and keep its key

```bash
sudo darban programs add Shop
```

This makes a service that may read and manage users (the scopes `read` and `manage`), reaches only its own users, and has
no cap. The key is printed once, like this:

```text
The key of Shop, shown this once:
drbp_...
```

Copy it now into the settings of the program, and keep it as secret as a password. The server keeps a hash of it, never the
key, and can never show it again. It is not in any log or backup either.

To choose something else, give it when you make the program:

```bash
sudo darban programs add Panel --kind console --scopes read,manage,settings
sudo darban programs add Bot --scopes read --reach all --max-users 100
```

The scopes are `read` (see users and the state of the server), `manage` (make and change users, and get their profiles and links),
`settings`, `network` and `admin`. Give only what the program needs.

### 3a. A program on this server

The program runs as an account of this server. Put that account in the group `darban-api`, and restart the program:

```bash
sudo usermod -aG darban-api ACCOUNT
```

It then connects to the socket `/run/darban/api.sock`.

### 3b. A program on another server

1. Open access with `remote` (step 1).
2. On the program's server, make an SSH key for it, and send yourself its public line (the file that ends in `.pub`):

   ```bash
   ssh-keygen -t ed25519 -f ~/.ssh/darban_program
   cat ~/.ssh/darban_program.pub
   ```

3. On this server, give that line to the program:

   ```bash
   echo 'ssh-ed25519 AAAA... shop@server' | sudo darban programs ssh-add Shop
   ```

4. The program connects with `ssh darban-api@SERVER`, and sends its request on standard input. That key runs the
   machine interface and nothing else: no shell, no files, no forwarding.

`sudo darban programs ssh-list Shop` shows its SSH keys, and `sudo darban programs ssh-remove Shop FINGERPRINT` removes one.

### 4. The people who sign in through a console

A person who signs in through a console, such as a web panel, needs an ID and a password. The first one, an owner, is made
here on the server:

1. Run this:

   ```bash
   sudo darban persons add-owner
   ```

2. Type the name of the person, then a password twice. It is not shown as you type. It needs at least 10 characters, and a
   common password is refused.
3. The tool says `Owner "Sara" added, with the ID ...`. **Keep that ID:** the person signs in with the ID and the
   password, not with the name.

When the owner should choose their own password, add `--setup-code`. The tool then prints a one-time code instead: the
console asks for it at the first sign-in, and then for a new password. The code works once, for 30 minutes.

An owner adds the other people in the console. When someone cannot sign in any more, find their ID with the first command,
then use the one that fits:

```bash
sudo darban persons list
sudo darban persons reset-password ID    # a new password, which you type
sudo darban persons reset-2fa ID         # removes the two-step sign-in, for a lost phone
```

Both resets sign the person out everywhere.

In the console, some actions ask for the password again, and for the current code when the two-step sign-in is on: adding,
enabling or removing a person, changing their role, adding, changing or removing a program, changing the backup key, and starting a restore.

### The cap on users

A service with a cap may have at most that many active users. Past it, the program gets the answer `user_limit_reached`,
and no user or certificate is made. Change it at any time:

```bash
sudo darban programs set-access Shop --max-users 50
```

`--max-users 0` takes the cap away. `sudo darban programs show Shop` says how many active users it has now.

### A key that leaked

Make a new key. The old one stops working at once, so put the new one in the program straight away:

```bash
sudo darban programs new-key Shop --yes
```

### Disable or remove a program

```bash
sudo darban programs disable Shop      # refused until you enable it again; nothing is lost
sudo darban programs enable Shop
sudo darban programs remove Shop --yes
```

Removing is for good: its key and its SSH keys are refused from then on. The users a service made stay, and go on
connecting, as the server's own. Everyone signed in through a removed console is signed out.

### What `darban status` checks

`sudo darban status` has a part for programs. It says whether the socket is listening with the right owner and mode, whether
the group `darban-api` is there, and, when access is `remote`, whether sshd lets the account `darban-api` in with the
keys of the programs, whether its key file holds exactly those keys, and whether your `sshd_config` takes keys for that account
from elsewhere too. Each problem comes with the command that fixes it.

### Backups

A backup holds the programs, with the hash of their keys, their SSH keys and their settings, and never a key itself. A
restore puts them back, signs out everyone signed in through a console, and writes the SSH keys again when access is
`remote`. The users of a service stay its own. A backup made before programs existed leaves this server's programs as they are.

After a restore, each program connects with the key it had at the time of the backup, also when you gave it a new key, disabled
it or removed it since: [look at the list](advanced.md#persons-and-programs-after-a-restore).

While a restore is unfinished, persons and programs cannot be changed: [finish it or undo it first](advanced.md#a-restore-that-stopped).

## For the writer of a program

The program sends one request, a JSON document, and reads one answer, a JSON document. One request per connection.

- **On the server itself:** connect to the Unix socket `/run/darban/api.sock`, write the request, close your writing side,
  and read the answer to the end.
- **From another server:** run `ssh darban-api@SERVER` with the program's SSH key, write the request on its standard input,
  close it, and read the answer from its standard output.

### The request

```json
{
  "verb": "users.create",
  "request_id": "7d0f6c1e-order-1001",
  "program": {"key": "drbp_..."},
  "params": {"name": "alice", "duration": 30, "reference": "order-1001"}
}
```

- `verb` is what to do, such as `users.create`, `users.get`, `users.list` or `users.add_days`.
- `program` holds the key, in every request. Read it from a file or an environment variable, never from the command line,
  and never write it to your logs.
- `params` are the details of the verb.
- `request_id` and `reference` are below.

### The answer

```json
{"request_id": "7d0f6c1e-order-1001", "status": "ok", "result": {"id": "...", "name": "alice"}}
```

`status` is `ok`, `partial` (part of it was done; `partial` says which) or `failed`. A failed answer has `error`, a
name to act on, `code`, a number to search for, and `detail`, words for a person:

| `error` | What it means | What to do |
| --- | --- | --- |
| `program_refused` | The key is wrong, or the program is disabled or removed. | Stop, and tell the owner. |
| `program_not_allowed` | The program may not do this verb. | Ask the owner for the scope. |
| `invalid` | Something in the request is wrong. | Fix the request; sending it again does not help. |
| `not_found` | No such user, or not one this program reaches. | Check the ID. |
| `user_limit_reached` | The program has as many active users as its cap. | Tell your customer; ask the owner to raise the cap. |
| `conflict` | Something changed it in the meantime. | Read it again, then decide. |
| `request_pending` | The same `request_id` is still running. | Wait the seconds in `until`, then ask again. |
| `request_id_used` | That `request_id` was used for another request. | Use a new one. |
| `core_unavailable` | The server is busy or restarting. | Wait a little and send it again. |

### The server at a glance

Three verbs give a dashboard what it shows first. They read only, and are about the whole server, so a service needs the
scope `read` and `--reach all`; a person who signs in through a console may be a viewer.

| Verb | What it gives |
| --- | --- |
| `overview.health` | The data for one sentence: `state` (`ok`, `warn` or `bad`), the `problems` as codes, each engine and whether it runs, how many clients are connected, and the free addresses. |
| `overview.attention` | What needs a person, the most urgent first: a user whose days end soon or have ended (from 3 days before the end, or the number in **Settings › Users ending soon**), a user who has used most of their volume or all of it (from 90%, or the number in **Settings › Users near their volume**), a setting that waits for its confirmation, the CRL or a certificate near its end, a job that failed, a list that is no longer refreshed. At most 100; `more` counts the rest, and `unread` names what could not be read. |
| `overview.addresses` | The addresses of each VPN network: free, or connected with the user and the profile. |

`overview.health` runs every check of `sudo darban status`, so ask it once a minute, not every second. The other two are light.

### How much was used

Two verbs give the history for a chart. They read only, with the scope `read`.

| Verb | Who may ask | What it gives |
| --- | --- | --- |
| `usage.server` | A service with `--reach all`, or a person through a console | The bytes of all users together, for each of the last 24 hours. `unread` is how many users are missing from the sums, because their usage could not be read. |
| `usage.user` | A service for its own users, or a person through a console | What counts against the volume now (`used`), and the bytes of each of the last 30 days, split by profile. |

- Bytes are download and upload together. Every hour or day is in the answer, the oldest first and the running one last, also where nothing was used.
- Hours and days are those of UTC. `start` is when each begins, in seconds since 1970.
- The numbers grow at the check every five minutes, and when a device disconnects. So once every five minutes is often enough to ask.
- The days go on when the volume starts again, so their sum may be more than `used`. A removed profile stays in the days it was used.
- The history begins at the update to the version that counts.

### Renew a user

When a customer pays again, `users.renew` gives the same user new days and a new volume, and starts the count of the volume again. The profiles stay, so the customer needs no new file, and connects at once also after the days ended.

```json
{
  "verb": "users.renew",
  "request_id": "0b5c1f7a",
  "program": {"key": "drbp_..."},
  "params": {"user": "USER_ID", "plan": "PLAN_ID", "remaining": "add", "reference": "order-1002"}
}
```

- Give a base plan in `plan`, or both `volume` (bytes) and `duration` (days), with 0 for no limit. A value given beside a plan wins over the plan's.
- `remaining` says what becomes of the days and the volume that are left: `fresh`, they are lost, or `add`, they are added. Without it the owner's setting holds. A user whose days are over has nothing left.
- The answer is the user. `renewal` says which way was used and what was carried over, and `carried` how many of those bytes count now. With a volume that starts again every 30 days they count in the first 30 days only.
- A user whose days are over takes a place of the cap again, so the answer may be `user_limit_reached`.
- The server knows no price: ask for the renewal after the customer paid, with the order in `reference`.

### `request_id` and `reference`

Networks break. The program cannot always know if a request arrived. Two things make a retry safe:

- **`request_id`** is your ID of one request, up to 64 letters, digits and `. _ : -`. Send it again with the very same
  request after a timeout, and the server answers what it did the first time, without doing it twice. Use a new one for
  each new request. The server keeps an ID for 24 hours, but at most 20,000 for all programs together. When they are full, the
  oldest finished ones go first. A request that is not finished keeps its ID. A request that only reads, such as `users.get`,
  needs none: it always answers with what is there now, also with an ID that was used before.
- **`reference`** is your ID of the thing you sell, such as an order number, on `users.create`. A second `users.create`
  with the same `reference` answers with the user the first one made, even days later and with another `request_id`. So a
  customer who pays once gets one user. `users.renew`, `users.add_days`, `users.add_volume` and `users.addon` take one too:
  one order renews a user once.

**A second `users.create` may answer `partial`**, with `profile`. The first request then stopped before it made every profile you
asked for. The server adds none by itself: make the missing ones with `profiles.add`. A profile that was made and removed
later is not missing.

**A `reference` does not last for ever.** The server keeps it in the record of the user:

- A user keeps the last 1,000. The oldest then goes.
- When a user is deleted, their references go too.
- After a backup is restored, only the references from before the backup are there.

The same request then acts again. So also keep your own record of the orders you have done, and check it after a restore.

Send a `request_id` with every request that changes something, and a `reference` with every `users.create` and
`users.renew` that comes from an order.

### A full example

[docs/examples/darban_program.py](../examples/darban_program.py) is a complete program in Python, with the standard
library only. It makes a user with a `reference`, asks again and gets the same user, and says plainly when the cap is
reached. The tests of this project run that very file against a real server, through the socket and over SSH.

```bash
DARBAN_PROGRAM_KEY=drbp_... python3 darban_program.py --name alice --reference order-1001
DARBAN_PROGRAM_KEY=drbp_... python3 darban_program.py --ssh darban-api@SERVER --ssh-identity ~/.ssh/darban_program --name alice --reference order-1001
```

The whole list of verbs and their params is in [the machine interface](../../api/v1/README.md).
