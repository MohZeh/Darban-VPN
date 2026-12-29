# Contributing

Bug reports and focused improvements are welcome. For a larger change, please open an issue first, so we can agree on the approach.

## Project layout

```text
bin/       the darban menu and the CRL maintainer
lib/       shared checks and the terminal interface
lib/darban/  the parts of the darban menu, and its screens in screens/
cmd/       darban-core, the Go program the menu calls
internal/  its packages: users, identity, backup, the link service (linkd), the machine interface (api) and more
api/       the contract of the machine interface, with examples
setup/     get.sh, server-setup.sh, install.sh, uninstall.sh, remove-server.sh
systemd/   units for CRL renewal, backups, connection events, temporary links and the machine interface
scripts/   Lint, the builds and the helpers of CI
tests/     automated tests
docs/      guides in English and Persian
```

`bin/darban` keeps only its version, the help and the reading of its arguments. It sources its parts in `lib/darban/` in one fixed order, `paths.sh` first and `config.sh` second, then the other parts, then its screens in `lib/darban/screens/`, by absolute path: `setup/install.sh` places them in `/usr/local/lib/darban/modules/`, before `bin/darban` itself, and the release archive carries them. The tests source a copy of `paths.sh` whose paths point into a fake server. Each function is defined in one file only. Outside a function, only `paths.sh` and `config.sh` assign globals, and `bin/darban` only `DARBAN_VERSION`; every other module only defines functions. `scripts/check-modules.py` checks all of this in Lint, and for a pull request titled `refactor:` it also checks that the set of functions stays the same.

## Running the tests

On Linux, from the repository root. These use only a temporary directory and synthetic data:

```bash
bash tests/run-tests.sh
python3 tests/run-tty-tests.py
go test ./...
```

Pass part of a test name to run a subset: `bash tests/run-tests.sh temporary_link`. `DARBAN_TEST_PART=2/5` runs the second of five parts of the suite, as CI does on runners side by side.

The parts take about the same time, by `tests/test-times.tsv`. A new test needs no line there: it counts as five seconds, and Lint fails when a test is not in exactly one part. When the parts drift apart, make the file again from the log of a green run:

```bash
gh run view RUN --log > run.log
python3 scripts/test-times.py run.log
```

A pull request runs the suite with the real Easy-RSA, and with the stand-in only the tests that differ with it (`DARBAN_TEST_STAND_IN_ONLY=1`). The whole suite with the stand-in runs weekly and on a tag.

`tests/acceptance-ci.sh` **reconfigures the machine it runs on**. Use it only on a disposable Ubuntu 24.04 or 26.04 machine. After the install it runs two parts; `1` or `2` after `--i-know` runs only one, as CI does on two runners. `tests/release-smoke.sh` does the same with a published release (the workflow Release smoke test runs it for each new release, by hand against a published tag, and on a pull request that changes it), and `tests/vm-reboot.sh` runs inside a virtual machine and needs KVM. `tests/scale-ci.sh` also reconfigures its machine: after a real setup it fills the CA with fake clients and writes how long the everyday commands take to the CI summary. CI runs it weekly, and on a pull request with the label `scale`, from its next push. `tests/tunnels-ci.sh` connects about 50 real clients at once, each in its own network namespace, sends traffic through every tunnel, and writes the connection times, the loss and the server's CPU and memory to the CI summary. It reconfigures its machine too. CI runs it weekly, on a tag, and by hand with `tunnels`, never on a pull request.

## Mutation testing of the CRL code

The CRL is what keeps a revoked client out, so its tests are tested too. `tests/mutation` plants one small fault at a time in that code, such as `>` made `>=` or a check left out, and runs the tests that should fail for it. The faults of the Go code are made from the code itself; those of the Bash code are the rows of `tests/mutation/bash.tsv`, one for each decision. Your files are not changed.

CI runs it weekly, by hand with `mutation`, on a tag, and on a pull request that changes that code, its tests or the runner. Its summary counts the mutations, and those that were caught, allowed to survive, and surviving. On Linux, all of it takes a few minutes:

```bash
bash scripts/build-core.sh && go run ./tests/mutation
```

The run fails for a fault that survived: no test noticed it. Look at it in this order:

1. Does it show a real fault in the code? Open an issue, and fix the code.
2. Could anyone see the difference? For Bash, only the tests named in the row ran, not the whole suite: if another test already checks it, name that one. Otherwise write the test, beside the other tests of that function, and name it in the row.
3. Only when nobody could see a difference, add it to `tests/mutation/allowed.tsv` with one line of reason. "Hard to test" is not a reason. The run fails for an entry without a reason, and for one whose mutation is caught or gone.

When the text of a row in `bash.tsv` is no longer exactly once in its function, Lint fails. Look at the decision again and write the row for the code as it is now, with `go run ./tests/mutation -list` to check it. A run that "says nothing" means that the runner or a tool failed, not a test; it never counts as caught.

## Before opening a pull request

- Add a test that fails without your change.
- Run `bash scripts/lint.sh`. It needs [ShellCheck](https://www.shellcheck.net/) and checks scripts, file modes and documentation links.
- Update the guides in both `docs/en` and `docs/fa` when behavior changes. Leave `CHANGELOG.md` alone: it is written when a release is prepared.
- Keep a pull request to one purpose.
- A draft pull request runs Lint and the unit tests, and has no **CI result**, only "Draft result: Lint and unit tests", so it cannot merge. The acceptance and other slow tests start when it is marked ready for review.
- Never include real keys, profiles, addresses or tokens, including in test data.

## Design rules

- **Fail closed.** If a check cannot run, treat the result as a failure.
- **Tell the truth.** Never report success, or "nothing changed", without knowing it.
- **Ask before changing a server, and keep a way back.** The safe answer is always the default.
- **Keep the core to its one job: running the VPN server.** Selling, chats and web pages belong to other programs. [The boundary of the core](docs/design/core-boundary.md) says how to decide; `scripts/check-modules.py` refuses the words of selling in the core's code.
- **Add no dependency without a clear need.** Install it only when it is used.

## Commit messages

This project uses [Conventional Commits](https://www.conventionalcommits.org/): `fix: keep revoked serials when republishing the CRL`.

## Releases

Set the same version in `VERSION` and `DARBAN_VERSION` in `bin/darban`, add its section to `CHANGELOG.md`, and push a tag such as `v1.2.0` or `v1.2.0-rc.1`. The workflow tests the code, publishes the release and then runs the one-line command from it; if only that test is at fault, fix it and run the workflow Release smoke test by hand with the same tag. A tag with a suffix becomes a pre-release, which is never offered as an update.
