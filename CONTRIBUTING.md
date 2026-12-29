# Contributing to Patuvra

Thank you for wanting to help. This page says how to report a problem, how to propose a change and
what a change needs before it can be merged.

## Reporting
* **A security problem:** never in a public issue. Follow `SECURITY.md`.
* **A bug:** open an issue with the bug form. The output of `pctl version` and `pctl doctor` and the
  exact step that failed are what we need most. Remove domains, addresses and secrets first.
* **An idea:** open an issue with the feature form before writing code, so the design can be agreed
  first. Larger changes get a short decision record in `docs/adr/`.

## Working on the code
Nothing has to be installed beyond Python 3.11 or later and Git.

```bash
python3 -m unittest tests.unit.test_decide      # the module you work on: seconds, no root, no network
python3 tools/unittest_clean.py --fast          # after each change: all but 13 slow modules, about two minutes on four cores
python3 tools/unittest_clean.py --jobs 0        # all of them, as CI runs them: 10 to 20 minutes
```
Most of the time is in those modules, which cut an upgrade or a deploy off at every step and look at what is left; `--fast`
names each with the files whose change needs it. A test that needs a
program you do not have (`age`, `restic`, PostgreSQL, Caddy) is skipped and named at the end;
`sudo tools/ci/unit-tools.sh` installs them on Ubuntu, and CI fails when a test is skipped there that it has not
announced. The end-to-end suite (`poc/e2e.sh`) installs the platform into a disposable virtual machine and needs nested
KVM; say in your pull request whether you could run it.

## Rules a change has to meet
These rules are what keep the platform small enough to audit. The unit tests enforce most of them.

1. **No new dependencies.** The control plane (`pctl/`) uses the Python standard library only. The
   console (`console/`) has no build step and no third-party JavaScript.
2. **Every change comes with a test** that fails without it. A fix for a security problem gets a
   regression test. A test runs the code; one that reads a file's text and looks for words in it is
   accepted only where nothing can be run, and the list of those is kept (`release/text-tests.json`).
3. **Security rules are not negotiable:** policy is an allow-list; no container gets the Docker
   socket; secrets exist in plaintext only on tmpfs and never in logs, arguments or the environment
   of other processes; desired state is accepted only from signed commits; an AI agent may request,
   a person confirms (`docs/threat-model.md`).
4. **The software names itself in one place,** `pctl/product.py`. Code and console text take the
   product name from there; runtime identifiers stay neutral (`paas-*`).
5. **Nothing specific to one installation** in the code: no real domains, addresses, people or
   accounts. Examples use `example.com`.
6. **Public interfaces are stable.** A change to anything listed in `docs/interfaces.md` updates
   that document and says how existing installations move over.
7. **Say what happened.** Messages to the operator name the cause and the next step, in plain
   language. A state that is not proven is never shown as healthy: what could not be read is "not
   known", and a new check comes with a test of exactly that case.
8. **A rule stands alone.** What decides goes into a module that imports nothing of the platform and
   works on facts (`docs/adr/0009-size-budget-and-module-boundaries.md`).

## Pull requests
* One topic per pull request, with a description of what changes for the operator.
* Add a line to `CHANGELOG.md` under "Unreleased".
* Update the documentation that the change makes wrong.
* Agree to the contributor licence agreement in your first pull request (next section).

## Licence of contributions
Patuvra is published under the AGPL-3.0, with Apache-2.0 for `templates/` and `examples/`, and
Psychevus also offers it under a commercial licence (`docs/licensing.md`). To keep that possible,
contributions are accepted under `CLA.md`: you keep your copyright and allow Psychevus to license
your contribution under these and other terms. The agreement also commits Psychevus to keep every
published contribution available under an open-source licence.

## Conduct
Everyone taking part is expected to follow `CODE_OF_CONDUCT.md`.
