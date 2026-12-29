# Trusted computing base: review for 0.25

Section 8 of the directive that came with the independent review of 0.24.0 asked for a defensive review of every
component that holds or reaches root, and of every decision that still rests on what the Bridge broker says. This is
that review, done internally on the 0.25 tree. It is **not an independent audit** and is not presented as one. Where
it found something that could be fixed in 0.25 the fix has a register item and a regression test; the rest is listed
as open, with what closing it would take.

The broker is the process behind Bridge (`paas-console-broker.service`). Since 0.24 it runs as its own user,
`paas-broker`, with no capability, no D-Bus, no Docker socket of its own (the guard's), and write access to the state
and run trees through ACLs (`pctl/brokeraccess.py`). The review assumes **the broker is taken over**: a bug in its
HTTP handling, a dependency, or a stolen root of its process gives an attacker everything the broker user can do.

**Since 0.26 (R14-39)** the premise is smaller: the broker reads the state tree and writes only Bridge's own directories
in it and the event log ([architecture.md](architecture.md), "What the broker does not run"). The records root decides by
(the active release, holds, approvals, failures, the history, jobs, stored releases) are root's alone to write, and an
approval in Bridge is a root action. The tables below describe 0.25; where they say the broker writes the state tree,
the entry is closed by that, and what rests on **who the person is** is unchanged.

## What a broker taken over can do, and what stops it

| Component | How the broker reaches it | Who is authenticated, by whom | What root checks itself | What still rests on the broker's word |
|---|---|---|---|---|
| hostctl (`pctl/hostctl.py`) | a local socket, `SO_PEERCRED` | the peer's uid (the kernel) | every argv against a short list: `systemctl` verbs on `paas-*` units only, `systemd-run` of fixed pctl commands (rootcall shapes) or unprivileged ones, `journalctl` for one container tag with root's redaction | which of the allowed commands to run, and when |
| rootcall (`pctl/rootcall.py`) | `systemd-run pctl --json bridge ACTION` through hostctl | nobody: the person is `asserted_by` | the shape of every argument and payload; then the action does every check it does for the CLI (policy, release integrity, the admission rule for code and data, locks); 0.25: a durable record before and after (R11-69) | **the person** (identity, role, app scope), the typed confirmation, and `--schema-changed-ok` (that the person ticked the box) |
| Docker guard (`pctl/dockerguard.py`) | the Docker socket mounted over the guard's | the peer's uid (`SO_PEERCRED`, 0.25 R11-58) | the security floor for every container request; a non-root peer cannot exec, attach, copy, export, read logs of or commit an app's containers, nor mount secrets; it sees `Env` hidden | the broker may still exec into **service** containers (it reads databases for Bridge's pages) |
| Bootstrap, installer, upgrade (`host/*.sh`) | not at all | the operator (SSH + sudo) | signed tags against keys on the server (`docs/release-keys.md`), pinned images and binaries | nothing |
| Registry and its fence (`pctl/regfence.py`) | not at all (nftables: only root may connect; up to 0.26 the intake too) | uid, by the kernel's socket owner match | image digests at deploy | nothing; R11-56 made the fence follow the live registry's name |
| Build (`pctl/builder.py`) | requests a build through hostctl (`systemd-run` as the build user) | the build user (kernel) | the build runs in a VM, unprivileged on the host | which commit to build: the deploy checks the tree again |
| Intake (`pctl/intake.py`) | not at all | GitHub's OIDC token (signature, issuer, audience, repository pinned on first use) | the image's labels and tree, checked again by autodeploy | R14-88: root took GitHub's keys from the copy the intake keeps, and the token did not name the image; since 0.26 the job states the image, GitHub signs it, root checks it with keys of its own |
| State signing | the key is hidden from the broker's unit (0.23) | root signs commits Bridge asks for, after deriving them again (rootcall `*-apply`) | the change is proposed again from the request and the repository, with every policy check | that the person asked for it |
| Backup, restore (`pctl backup`, `pitr.py`) | rootcall actions (run, verify, drill); no restore from Bridge | as rootcall | restic's own checks; bucket lock proved with backup.env's key (B-BACKUP); 0.25: a replacing PITR restore is admitted against what the running code ran on (R11-67) | that the person asked for a backup run or a drill (both harmless to data) |
| Vault (`pctl/vault.py`) | rootcall `vault-push` | as rootcall | age recipients checked before upload; nothing is deleted automatically | that the person asked for a push |
| Release integrity (`stored_release_problems`) | the broker writes the state tree, root reads it | root's own record of what it wrote (ciphertext digest, spec digest) | every stored spec root replays | nothing for specs; **0.25 found the release history's database measurement was trusted as written** (R11-68, fixed) |
| Credentials (users, passkeys, sessions) | the broker owns the user store and the session tokens | the broker (password + TOTP, passkeys, OIDC) | none: root never sees a credential | everything about who the person is |
| Administrative sessions | the broker | as above | none | R11-39/40: what makes a lasting way in needs a sign-in less than 10 minutes old, and since 0.27 the person's passkey or next code each time (`pctl/stepup.py`); lowering access never waits |
| Systemd isolation | — | — | each unit's sandbox settings, pinned by tests/unit/test_units.py (no `systemd-analyze security` score is measured yet) | — |

## Decisions that still rest only on the broker's word

1. **Who the person is.** Root records `asserted_by` and systemd's invocation id, and since 0.25 writes both to its
   own file before acting (R11-69), but it cannot tell whether a person was there. A broker taken over can ask for any
   rootcall action under any name. What bounds it: the actions are the ones Bridge offers a person, each runs every
   check the CLI runs, and none of them deletes data or a backup.
2. **The typed confirmation and `--schema-changed-ok`.** Root sees only the flag. A broker taken over can roll back
   across a changed schema, or retreat a held canary, as a person could. The admission rule still applies everything
   that does not depend on the person's word (the measurement, root's own copy of it since R11-68, the declarations).
3. **Which commit Bridge's settings, clone, import and launch actions mean.** Root derives the change again from the
   request and the repository and runs every policy check; a broker can still ask for a change a person did not.
4. **Reads.** Everything Bridge shows is read by the broker: app logs (redacted by root), service databases (it execs
   `psql` in service containers), root's record of what the app catalog fetched (R11-25; the broker cannot reach the registry itself, R9-1).
   A broker taken over reads what Bridge can show.

## The remaining concerns the directive listed

| Concern | Status in 0.25 | Notes |
|---|---|---|
| Broker access to application secrets | PARTIAL | R11-58: no exec, logs, archive or `Env` of app containers for the broker. Service containers (databases) are still exec'd for Bridge's pages: a broker taken over reads app data |
| Broker-writable status representations | PARTIAL | release specs (R7-1), the release-command ledger (R10-2 mirror and journal), and since 0.25 the database measurement (R11-68) have root-side copies. The events file, the history's other fields and the jobs' history are still the broker's to write; the journal keeps an independent copy of every event (docs/audit.md) |
| Registry-wide read access | VERIFIED for other host users and the broker (R3-3, R9-1) and, since 0.27, for the intake: the port answers root only, and root brings in what CI delivered (`pctl/outbox.py`) | an app's images are visible to Bridge's pages by design |
| Credential scope | PARTIAL | the broker holds no signing key, no R2 key, no registry credential; it holds the user store and session tokens, which are its job |
| Sensitive administrative actions during fresh sessions | IMPLEMENTED (R11-39, R11-40) | ways in that outlive the session, connecting services and the platform's settings ask for the person again since 0.27 (`pctl/stepup.py`; before, a sign-in under 10 minutes old). A blanket rule for every admin action was tried in 0.25 and **not kept**: removing access, ending sessions and turning single sign-on off must work from any session during an incident, and they are admin actions |
| Backup deletion authority | VERIFIED by design | Bridge has no delete action for backups; R2 objects are under bucket lock and the platform's key has no configuration rights (B-BACKUP) |
| Bootstrap trust | PARTIAL | the first install trusts the machine it runs on and the get.sh checksum the owner checks by hand; there is no measured boot |
| Release signer trust | VERIFIED for signed tags and the two-release rotation (docs/release-keys.md, REL-KEYROTATE); OPEN: no standby key yet (REL-STANDBY-KEY) | the owner's key passphrase is the only thing that signs a release |
| Recovery credential handling | PARTIAL | the recovery kit is encrypted to a passphrase the owner keeps; the live server's kit is out of date until the owner runs `sudo pctl recovery-kit --passphrase` |
| Key rotation | PARTIAL | release keys rotate through two releases (exercised on test releases); OPEN: rotating the host's own keys (state signing, the vault's age identity) is neither documented nor tested |
| Independent revocation | OPEN | revoking a person is the broker's (the user store). Root cannot revoke a person on its own, because it does not know people |

## Independent authorization of high-impact actions (designed, not built)

The step that would take the person out of "the broker's word" for the actions that matter most (a rollback or a
retreat with `--schema-changed-ok`, the state-changing `*-apply` actions, a service's creation):

1. The owner pins approver passkeys with root, over SSH: a root-only command (not built; working name "approvers pin") copies the public key
   of a passkey already registered in Bridge into a root-only file (`/etc/paas/approvers.json`). SSH and sudo are a
   channel the broker does not control; a passkey the broker registers later is not an approver until the owner pins
   it.
2. For such an action, Bridge first asks root for a challenge (a rootcall action): 32 random bytes, bound to the
   action's exact words and payload digest, kept by root for two minutes, usable once.
3. The browser signs it with the passkey (WebAuthn `get`, user verification required); the broker passes the
   assertion to root with the request; root verifies the signature against the pinned key with the standard
   library's `signatures` module (already used for sign-in), the origin and the RP ID, and the challenge's binding.
4. Root records which pinned passkey approved, beside `asserted_by`.

What it costs: a second passkey prompt for those actions, an SSH step per approver, and a browser path the release
gate must drive. It is not in 0.26; the register keeps R11-69's residual open.
