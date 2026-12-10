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
Nothing has to be installed beyond Python 3.12 and Git.

```bash
python3 -m unittest discover -s tests/unit      # about 10 seconds, no root, no network
```
Some tests skip themselves when `ssh-keygen`, `age` or systemd are missing. The end-to-end suite
(`poc/e2e.sh`) installs the platform into a disposable virtual machine and needs nested KVM; say in
your pull request whether you could run it.

## Rules a change has to meet
These rules are what keep the platform small enough to audit. The unit tests enforce most of them.

1. **No new dependencies.** The control plane (`pctl/`) uses the Python standard library only. The
   console (`console/`) has no build step and no third-party JavaScript.
2. **Every change comes with a test** that fails without it. A fix for a security problem gets a
   regression test.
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
   language. A state that is not proven is never shown as healthy.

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
