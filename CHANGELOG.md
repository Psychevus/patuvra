# Changelog

## 0.25.0

Review #12 (docs/threat-model.md, R11-56 to R11-58), after 0.24.0 went live: the live server's registry was not the
one 0.24 looked for, the standby's fencing is now model-checked and counts on its own boot clock, and the console can
no longer reach an app's secrets through Docker (R4-1's residual). And an independent review of 0.24.0 (six
observations, all reproduced, R11-59 to R11-64): a scheduled slot that could run twice, a held canary replaced by a
release that was not admitted, a fence confirmed without its restart policy, evidence for a release command
removed, a promotion that said more than it knew, and release evidence judged too leniently.
Upgrading: nothing to run first. On a server installed by the proof-of-concept path the upgrade recreates
`poc-registry` once on its volume (seconds) so that it refuses deletes; image-gc then collects on it. A warm standby
restarts its wait once after the upgrade (its old note has no boot clock), so a takeover is not offered until a full
silence has passed on the standby's own clock. Make a new recovery kit after the upgrade if you have not since 0.24.

* **Independent review of 0.24.0 (R11-59 to R11-64; docs/threat-model.md).**
  * A scheduled slot never runs twice because a note was lost (R11-59, high): teardown and GC keep a job's container
    when the note that it is being retired cannot be written (`job.evidence_kept`), and a run is `not_started`
    (retried) only on affirmative evidence: its container made and never started, or its image not on the host
    (Compose is then not run). A container gone with nothing recording why is `uncertain`. The jobs model explores
    the lost note, and explores the same states on every run.
  * A release command's container whose outcome cannot be checked against its witnesses is kept (R11-60).
  * A held canary is never replaced by a newer release (R11-61, high): the newer release must be admitted first, and
    the canary retreats only under the rule of every retreat; otherwise the release waits (`deploy.waits_for_canary`,
    autodeploy `held`). A previous release with no readable spec is "could not be compared".
  * A fence is confirmed only with every restart policy read back as `no` (R11-62, high); a pairing that cannot be
    read is an unknown fence state. A promotion says what its fence step recorded (R11-63).
  * Release evidence: `release/gate-suites.json` lists every suite's required steps; counts must agree with the
    names, a bool is not a count, duplicates count once (R11-64).
  * **Migration declarations and one admission rule for code and data (R11-67).** `[migration] kind = "none" |
    "expand" | "forward" | "destructive" | "irreversible" | "unknown"` in paas.toml: destructive and irreversible
    releases wait for approval and are never run as a canary; going back across them needs a person even on an
    unchanged schema; `none` and `expand` are checked against the database after the release command
    (`deploy.migration_contradicted`), schema items now compared one by one so a rename beside an addition shows.
    A point-in-time restore that replaces a live database is refused when the running release ran on another schema
    (`--schema-changed-ok`); recovery says when it undid a deploy after its migration ran
    (`deploy.recovered_on_migration`). docs/rollback.md, "Migration declarations" and "Restores".
  * Root keeps its own copy of what each release's database looked like when it went live (R11-68): a release
    history changed by someone else makes a retreat "could not compare", never "same". Every Bridge root action is
    recorded by root, durably, before it acts; one it cannot record is refused (R11-69).
  * A container kept as evidence is named by the doctor (R11-66, high finding after ten minutes) until a teardown or
    GC can let it go; root keeps the list in `state/evidence-kept.json`.
  * `register.py check --previous-tree` refuses an item verified in the previous release that went back to partial or
    open without a `reopened` note; the release gate runs it against its previous tree (R11-65).
  * **A failed switch says when the edge was not put back (R11-70, medium).** A deploy, a recovery or a canary
    start that could not put the edge back to the serving release suppressed that failure and still said "previous
    release keeps serving". Now an urgent `edge.routes_not_restored` event, the error in the message and the history
    record; the reconcile timer puts it back. Found by reviewing every broad exception handler (docs/error-handling.md).
  * **Resources closed on every path; a warnings policy (Q-RESOURCES).** The samples database, files read for the
    environment report and the OS mirror, and the test suite's servers, sockets and directories are closed when
    something fails too. CI runs the unit suite through `tools/unittest_clean.py`, which fails on any
    `ResourceWarning`; `tools/excepts.py` keeps the count of silent broad handlers per module from growing. A
    point-in-time restore names a database it could not count, a promotion says when its first base backup failed.
  * **Backup protection levels (B-BACKUP-LEVELS).** `pctl backup status` and Bridge's Recovery page say how well
    the backups are protected, each level only on root's record: local, remote, remote with verified retention (a
    delete refused this month), independently immutable (not verifiable yet: it reads "not verified"), and whether
    a restore was proven in the last 35 days. docs/runbooks/backup-restore.md.
  * **One source for engineering status (REL-ONESOURCE).** docs/assessment.md's counts and docs/benchmarks.md's gate
    timings are generated from the register and the release evidence, and `register.py check` refuses them stale;
    it also refuses a verified item that depends on an unverified one (it found three, now on V-VMGATE-0.24) and an
    acceptance criterion moved without a reason. docs/governance.md lists what protects the repository and the
    releases, with the exact GitHub rulesets the owner applies (REL-PROTECTED stays blocked on the owner).
  * **First module out of pctl.py (A-MODULES).** The host's samples (root's minutely collection, where they are
    kept, the forecasts and the CPU-throttle reading) are `pctl/samples.py`, the doctor's findings on what waits for
    a person `pctl/attention.py`; pctl.py is 7,404 lines and tests/unit/test_architecture.py keeps it from growing,
    keeps modules from importing pctl when they load, and refuses load-time import cycles. docs/architecture.md,
    "Module layout and its checks".
  * **The doctor names what waits for a person (O-ATTENTION).** A canary held because the database does not allow a
    retreat, a release command cut off half way (its deploy waits), an unreadable release-command ledger, a migration
    that contradicted its declaration and a deploy undone by recovery after its migration ran were each recorded but
    named by no doctor finding; now each is, with the command that resolves it. docs/runbooks/troubleshooting.md,
    "What waits for a person". The console and the intake also close their listeners when they leave on an idle exit.
  * **One run, one id (O-CORRELATION).** Every event carries `run`: in a root unit (a Bridge action, a timer) the
    unit's invocation id, the one its `bridge.root_action` event names and journald keeps, so a person's action and
    everything the root unit did for it can be listed together with `pctl events --run ID`. docs/audit.md.
* **Bridge, redesigned.** The overview leads with what needs you, each item with its one-click answer and Undo. The
  server's readings and every app share one 30-minute clock: point at any chart and the whole page shows that minute.
  Every environment sits in one table with filters, a quick look sheet, and activity since your last visit. The
  sidebar shows page names, counts and every app live; the command menu (Ctrl K) says what an action will do to
  visitors, and how to undo it, before it runs. New screenshots in the README.
* **The live server's registry (R11-56, medium).** A server installed by the proof-of-concept path runs its registry
  as `poc-registry`; 0.24 knew only `paas-registry`, so on such a server the upgrade did not make the registry refuse
  deletes (R11-27), image-gc collected nothing and the standby did not ship the registry. The name is now found on
  the server; a registry left with its old settings is a doctor finding.
* **Fencing model-checked (R11-57, medium).** `tools/model/fencing_model.py` drives the primary's lease and the
  standby's promote decision through every order of ships, lost heartbeats, reboots and clock steps. It found that
  the standby counted the primary's silence on its wall clock and took the first heartbeat at its word: a clock step
  or a primary whose clock ran behind could let it promote while the primary still wrote. The standby now counts on
  its own boot clock; after the upgrade a standby restarts its wait once (its old note has no boot clock).
* **The console no longer reaches an app's secrets through Docker (R11-58, medium; R4-1's residual).** The Docker guard
  reads who connects: a client other than root cannot exec, attach, copy, export, read the logs of or commit an app's
  container, cannot mount the rendered secrets, and sees an app's environment values hidden in an inspect.

## 0.24.0

The 0.23.0 gate's leftovers and three more internal reviews (docs/threat-model.md, R11-17 to R11-55): root checks a
stored release against its own id, the registry refuses deletes,
images no release needs are collected, sessions can no longer make lasting ways in, Bridge keeps no key to the
backups' bucket, the warm standby works on an installed server, and the P0 hardening review of 2026-12-18 (fencing
that says whether it worked, a canary held on a changed schema, a run identity for scheduled jobs, release evidence
judged from its fields). High among them: R11-47 (found on the live server: Bridge could not reach host control
after an upgrade from 0.22), R11-50 and R11-53.
Upgrading: nothing to run first. The upgrade seals the releases stored by older versions once (`pctl
release-integrity seal-legacy`), recreates the image registry once on its volume (seconds) and moves root's metric
samples. An app whose `database` names another app's database stops at its next deploy: check `pg_database` owners
before upgrading. A key Bridge kept for R2 is named by the doctor until it is removed; lock rules made before 0.24
need `pctl backup lock-rules` again. Make a new recovery kit after the upgrade.

* **P0 hardening review of 2026-12-18 (R11-50 to R11-55; docs/threat-model.md).**
  * A fence says whether it worked (R11-50, high): requested, attempted, confirmed or failed, from a second
    listing after the kill; a failed listing is never "nothing running"; promote reports `stonith-unconfirmed` or
    `stonith-failed` when the provider's check did not confirm, records a forced promote's overrides
    (`standby.unsafe_override`); `fenced_now` fails closed.
  * A canary on a changed schema is held, not retreated (R11-51): `deploy.canary_held` until a person retreats with
    `pctl canary abort --schema-changed-ok` (Bridge: a checkbox in Retreat) or promotes; the same admission rule as
    rollback (`datastate.retreat_decision`).
  * Teardown and GC keep a release command's container until its outcome is written (R11-52).
  * Scheduled jobs have a durable run identity and each slot runs once (R11-53): `started` before the container,
    no `--rm`, settled from the container's exit code or `uncertain` (`job.uncertain`), only `not_started` is
    retried; `tools/model/jobs_model.py` checks it.
  * Release evidence is judged from its fields; a skipped acceptance test fails it (R11-54). T35, T37 and T40 had
    been sealed as passed in the 0.19.0 to 0.23.0 evidence while the gate VM had no console; the gate now runs them.
  * Root checks a request an agent prepared before running it; every root action leaves `bridge.root_action`; a
    root command started by Bridge gets no working directory (R11-55).
  * Found by this version's first release gate: a job whose release teardown or GC retired was recorded
    `not_started` and would have run again (its container was gone); it is `interrupted`. Bridge's doctor no longer
    opens root's image record (root publishes the last collection's outcome for it); Bridge names the image
    collection timer and draws "–", not "0/min", until a stream's traffic has arrived; the hourly audit says when
    it could not make the doctor's alerts. Two tests of R11-47 failed on GitHub's runner (no paas-broker group;
    sudo gives pctl the runner's role) and act as root and the broker's group of their own now.

* **An upgrade leaves the console broker its access, and the proxy the new version's configuration (R11-46,
  medium).** Found on the live server after its upgrade to 0.23.0: the upgrade recorded the installation after
  bootstrap had set the broker's entries, so its `install -d -m 0755` set the state tree's ACL mask to r-x and the new
  `install.json` had no write entry (the doctor said the broker lacked rw on both, until `sudo pctl broker-access
  apply`); and nothing rendered the proxy's configuration again until a deploy changed a route, so 0.23.0's access
  log mode stayed unapplied ("proxy: on-disk config differs from rendered routes"). The record now makes the tree only
  where it is missing and is followed by `pctl broker-access apply` (the upgrade, its way back and the installer); the
  watchdog applies the routes again when the configuration on disk is not what this version renders. Neither could
  fail the gate's upgrade suite, which failed only on high findings: it now fails on any finding of medium or more
  the previous release did not report that is still there four minutes after the upgrade. `tests/unit/test_upgrade.py`
  and `tests/unit/test_deploy_recovery.py` (4 of 6 new fail without it). After an upgrade to 0.23.0: `sudo pctl
  broker-access apply` once ([docs/upgrade.md](docs/upgrade.md)).
* **After an upgrade from 0.22, Bridge reaches host control again (R11-47, high).** Found on the live server after
  its upgrade from 0.22.0 to 0.23.0: systemd makes a socket's directory once per boot, and 0.22 had made
  `/run/paas-hostctl` 0700, so the broker's own user could not pass through it to the socket 0.23 made for its group.
  Until the next boot every systemctl, systemd-run and log read of Bridge's failed: its doctor, readiness and drift,
  the apps' logs, and what root's units do for it (a rollback, a backup run); the remote MCP's readiness,
  platform_context and drift_report (and at times its doctor) answered "internal error (see the server journal)"
  with nothing in the journal. `pctl broker-access apply`, which bootstrap, the upgrade and the installer run, now
  gives that directory (and the Docker guard's, kept 0700 the same way) the socket unit's mode (0711); its check and the doctor walk the socket's path as the broker's
  group and the doctor calls it high; an apply writes the doctor's record again at once (it went on naming for up to
  an hour what it had set right); a failing MCP tool is written to the journal with its trace; the gate's upgrade
  suite connects to host control as the broker's user. `tests/unit/test_broker_access.py` and
  `tests/unit/test_mcp_remote.py` (4 of 5 new fail without it). After an upgrade from 0.22 to 0.23.0: `sudo chmod
  0711 /run/paas-hostctl /run/paas-guard` once, or a reboot ([docs/upgrade.md](docs/upgrade.md)).
* **A failed upgrade goes back to what ran, also from a checkout moved to the new tag (R11-48, medium).** The
  upgrade took the commit to go back to from the checkout's HEAD: one moved to the new tag first (`git checkout
  v0.23.0`, as on the live server, whose upgrade recorded from = to) would have gone "back" to the release that had
  failed. When the checkout is not the version that runs, it is now that version's signed tag, verified against the
  server's release keys; without one the upgrade stops before changing anything and asks for `--from`.
  `tests/unit/test_upgrade.py` (3 new, all fail without it).
* **New build logs stay readable to Bridge (R11-49, low).** A build chmod'ed its new log 0600 after making it in a
  directory that hands down the broker's read, which set the log's ACL mask to nothing (the live server's doctor named
  the two logs of its next deploys); the VM builder's setup did the same to the records and logs directories. Both
  keep the broker's read now, as the container setup did. `tests/unit/test_builder.py` (2 new, both fail without it).
* **Root's search for a signer's key no longer reads through links in users' homes (R11-44, low).** To tell the
  doctor and readiness whether an allowed signer's private key is on this host, root globbed every home under /home
  and read each `*.pub` by name: a local user's link had root read a root-only file and keep its second word in the
  cache Bridge reads, and a file holding an allowed signer's public key beside any file made root report that
  signer's key as on this host and sign its own commits (automatic deploys, launches, imports) with the user's file.
  Each key file is now reached without a link and must hold a well-formed public key; a key in a user's home is still
  reported but root signs only with a key in its own directories; a home of more than 200,000 entries is cut and the
  check shown as unknown. `tests/unit/test_signer_scan.py` (4 of 9 fail without it). Needs a shell account on the
  server.
* **The sudo door measured with a hostile caller (B-ENV).** `tests/realistic/hostile_env_e2e.py` gives a user in
  paas-ops 111 hostile variables (PYTHON*, LD_*, GIT_*, DOCKER_*, SSH_*, proxies, every PAAS_* pctl reads,
  SUDO_UID=0), a planted home and a hostile working directory, and traces root's pctl and every program it starts:
  sudo refused -E, --preserve-env and each variable, root's process had root's HOME and the caller's uid, and no
  program it started got a variable or touched the bait. It found R11-44. Root's git and findmnt now run from /
  rather than the caller's directory (findmnt resolved this sandbox's mount source against it; git would look for a
  repository there, which its own ownership check refuses). The release gate runs it on the installed guest;
  `tests/unit/test_sudo_boundary.py` keeps the sudoers rules it measured.
* **The doctor names a local backup repository the console broker can delete (B-BACKUP).** A RESTIC_REPOSITORY below
  the state or run tree, or below any directory whose entries the broker's own user can change (its own, its
  group's, a named-group entry with write, or anyone's without the sticky bit), is removed by whoever takes the broker
  over with one rename (measured with the real broker user: `mv` of root's 0700 repository succeeded). Root's record
  of the backups now says so, Bridge lists it first among what the backups do not protect against, and the doctor
  reports it (high) with the way out: a directory only root writes, or R2. `tests/unit/test_backup_exposure.py`
  (5 of 7 fail without it).
* **A takeover measured: RPO and RTO between two servers (X-STANDBY-PREP).** `tools/dr/dr.py` writes through the
  primary (each write with a token of its own, acknowledged only once PostgreSQL committed it), makes the failure
  (power off, cut the link, pause), promotes the standby, keeps writing through both, and reports the acknowledged
  writes the standby does not hold and the window they span, holes, seconds to the standby's first write and first
  answer (and through the public name after a DNS or tunnel switch), and writes the old primary still took once
  the standby had: a split brain, or "not exclusive" when no fence is configured. A trial that measured nothing is
  an error, never a pass. `poc/dr.sh` runs crash, partition and pause trials between two disposable VMs joined by a
  private link; on two real servers it is X-STANDBY-2HOST (docs/dr-test.md). `tests/unit/test_dr.py` runs whole
  trials against a fake pair whose losses are known. Not run between servers yet: no RPO or RTO figure exists.
* **A warm standby works on an installed server (R11-30, medium).** The installer runs Docker with
  userns-remap, so the recovering engine's postgres (uid 70 in the image) is uid 100070 on the host; warm gave
  the engine's archive and data volumes, and each WAL file it copied, host uid 70. The engine could not remove the
  base backup it had unpacked, warm failed at every run, and promote refused for want of a recovering engine: on
  any real installation the standby never became warm. The test between two Docker daemons had used daemons
  without remapping. Ownership now follows Docker's remapped uid of postgres. Measured between two remapped
  daemons (`tests/realistic/standby_e2e.py`): 0.23 fails at warm; now every check passes. No live server has a
  standby.
* **Bridge keeps no key to the backups' bucket (B-BACKUP).** Up to 0.23 Bridge's R2 connection asked for the
  bucket-scoped key and kept it in the integration store, which the console's broker decrypts: a broker taken over
  could write the bucket and delete every object no lock rule covered (measured on the S3 mock: an older month's
  pack deleted, 204; this month's refused by its rule). The backups' key is in `backup.env` alone, root's file;
  Bridge's R2 card shows root's record of the backups (bucket, month, root's own lock proof), and "Verify deletion
  protection" asks root to prove the month's lock with that key in its own unit, then adds whether Bridge's
  Cloudflare token could change the lock rules. Connecting R2 in Bridge is refused with where the key goes.
  **Upgrade note:** a key Bridge kept before 0.24 is named by the doctor and on the R2 card (Remove the old key,
  or `sudo pctl integrations disconnect r2`) until it is removed; revoke it in Cloudflare unless `backup.env` uses
  the same one.
* **An old session can no longer make any lasting way in (R11-40, medium).** Beyond a passkey, an admin's web
  session of any age could invite an account or reset one and be handed the link, point single sign-on at a
  provider of its choosing whose people then joined as admin, give an account more access, or make an MCP
  connection key (deploy, up to a year); a deploy session could let an MCP client in (a refresh token that each
  use renews). Each of these now needs a web sign-in less than 10 minutes old, and Bridge offers to sign in again
  and comes back to the same page; lowering, turning off, removing and declining never wait (measured: a
  half-hour-old admin session and a three-hour-old deploy session did all six, the admin it invited signed in
  later; now each is refused and a fresh sign-in still may).
* **A session can no longer add a passkey of its own (R11-39, medium; R11-38, low).** Any web session could
  register a passkey on its account for as long as it lasted (1 to 12 hours), so whoever got hold of one (an
  unlocked browser, a token read out of the page) added a passkey of their own and signed in as that person
  afterwards, whenever they liked. Adding a passkey now needs a sign-in less than 10 minutes old. And removing a
  passkey or changing the password ended no session: the session the removed passkey had opened went on until it
  expired, and an account below admin had no way to end its other sessions. Both now end every other session of
  the account, and Your account has "Sign out other sessions" (measured: a half-hour-old admin session added a
  passkey that signed in, and a removed passkey's session and a changed password's other session kept working;
  now refused, and both sessions end).
* **"Backups cannot be deleted from this host" is said only of the backups themselves (R11-37, medium).** The
  off-server layout the runbook documents, a repository per month below `RESTIC_REPOSITORY_BASE`
  (`RESTIC_EPOCH=monthly`), was known to the backup alone: root's record, Bridge's readiness and recovery views, the
  doctor and the recovery kit read `RESTIC_REPOSITORY`, called that setup "a local directory on this host" ("Backups
  never leave this host", medium), and the kit a person opens after losing the server named it as the backup target.
  And deletion protection counted as verified whenever Bridge's R2 connection had seen a delete refused in
  `lockprobe/` of its bucket: with the backups in a local directory, in another bucket, nowhere at all, or in a month
  whose lock rules had run out (measured: verified in all six cases, true in one). Every reader of `backup.env` now
  takes the month's repository; the claim holds only for this month's repository in the bucket the backups write to,
  proven by a delete refused in that month's own `lockprobe`, which root checks after each backup with the backups'
  own key (`sudo pctl backup verify-lock` does it at once) or Bridge's "Verify deletion protection". The kit says how
  to find the month's repository, and both backup findings of the doctor now say to write `backup.env`: connecting R2
  in Bridge checks a bucket and never decided where the backups go. **Upgrade note:** lock rules made before 0.24
  lock no month's probe; run `pctl backup lock-rules` again and apply its output, or the readiness item stays open.
* **Root judges the backups from its own record (R11-36, low).** The doctor took the age of the last backup from
  the event log, and the recovery kit's key digests, the last check and restore test from `backup/status.json`,
  both in the state tree the console broker writes. A broker taken over could keep it from saying "Restore keys
  changed since the last recovery kit" or "Last backup is N h old" (both high), and set the backup metric (measured:
  no finding on the old tree, both now). Root's record is now in its ledger directory, Bridge gets a copy, and the
  age also comes from the newest snapshot restic lists. The first write after the upgrade takes over the kit, restore
  test and drill once; runs and checks start again from the next backup.
* **A takeover keeps the volumes' files usable when the two servers' remapped ids differ (R11-35, low).** Under
  userns-remap a container's uid N is host uid base+N, and promote copied each volume with the primary's numbers.
  The bases differ whenever `/etc/subuid` gave Docker another range (useradd gives the first ordinary user 100000,
  dockremap then 165536): the restored files then belonged to nobody in the containers, and an app could not
  write its own uploads (measured between two daemons with 100000 and 231072: "Permission denied" before, written
  after). The primary now says its base with every heartbeat, and promote gives each restored volume's files the
  same ids in this server's range, links never followed, set-id bits kept. A primary before 0.24 does not say: the
  plan tells you to compare `/etc/subuid` on both servers.
* **Every program root starts is reviewed for what it reads (B-ENV).** The 39 programs pctl starts by name each
  have a reviewed line saying what they read besides their arguments (configuration under /etc, files in $HOME,
  variables) and why none of it is the broker's to write; a new program fails `tests/unit/test_root_programs.py`
  until someone has looked at it, and curl is always started with -q.
* **The release gate records each platform unit's memory peak, and how long a deploy takes.** systemd 255 and
  later log a unit's memory peak when it stops; the install test now keeps those of every `paas-*` service over the
  whole run (`tools/bench/unit_memory.py`), so the root timers' memory limit, still unset, can be set from measured
  figures (Debian 12's systemd, 252, logs none, and the file says so). It also times five deploys of the reference
  app from a signed commit pushed to the new version answering (`tools/bench/deploy_latency.py`). Both are sealed
  with the other measurements, measured and not judged.
* **A promotion soon after a shipment no longer drops WAL that had reached the standby (R11-28, low).** The
  recovering engine restores only its own archive, which `paas-standby-warm.timer` fills once a minute; promote
  ended recovery without the segments that had arrived since, so `pctl standby promote --force` within that minute
  of a shipment lost up to a minute of the primary's committed writes that were already on the standby (measured:
  420 of 421 rows). Promote now copies everything that arrived first. A promotion without `--force` waits three
  minutes after the last heartbeat, by which time warm had copied everything; it lost nothing before either.
* **A promotion or `pctl setup` no longer takes the registry's volume for its container (R11-29, low).** `docker
  inspect paas-registry` answers for any object of that name: on a standby without a registry container, whose
  shipped volume the promotion had put in place, promote ran `docker start paas-registry`, failed, and stopped at
  that step on every rerun; `pctl setup` did the same on a server whose registry container had been removed. Every
  existence check by name now asks for a container. docs/standby.md now says what the design allows: up to about
  two minutes of writes (a segment closes within 60 s and ships within the next minute), not one.
* `poc/soak.sh start` wrote no ssh configuration for its fresh VM and could not reach it; it uses
  `poc/vm/ssh-config.sh` now, as `poc/dr.sh` does.
* **A soak test, ready to run (V-SOAK).** `tools/soak/soak.py` sends traffic through the front door, has the
  reconcile timer deploy a new release every hour, samples the platform's memory per unit, its record files, the
  disk and the registry every five minutes, and judges the run: 72 hours, memory within 5 % of the first hour,
  every record under the code's own bound, at most 1 % failed requests over the run and in its worst hour, every
  deploy active. `poc/soak.sh` runs it in a disposable VM of its own (docs/soak.md). `tests/unit/test_soak.py`
  shows the judge fails each criterion on a run that breaks it. Not run yet: no soak result exists.
* **Beta programme (X-BETA-PREP): what a report holds and what a tester agrees to, and a checklist.**
  docs/beta.md now lists every field of `pctl report` (a test fails when the report gains one the page does not
  name), says that Patuvra has no telemetry, and says what posting a report means: the issue is public, it is
  counted by its number and read only to fix problems, and it is edited or deleted on request. The Beta report
  form asks for that consent before it can be sent. docs/beta-checklist.md gives each of the eight scenarios its
  steps, what "done" means and what to paste when it fails. Nobody outside the project has used them yet.
* **The image registry refuses deletes; the intake could remove any app's images (R11-27, low).** registry:3's
  own configuration allows deletes, `pctl setup` started the registry with it, and the registry fence lets the
  intake's uid in for its uploads: a client of that uid deleted another app's manifest (202, then gone), after
  which a rollback to that release, a standby or a recreated container could not pull it. The registry now runs
  with `REGISTRY_STORAGE_DELETE_ENABLED=false` (deletes answer 405; cancelling an upload still works); one started
  before 0.24 is created again on its volume, with its images, by bootstrap (`pctl image-gc --settle`) or the next
  collection; root's image collection removes in the registry's storage. Acceptance T43 checks the 405.
  `tests/realistic/registry_fence_e2e.py` (`intake_delete`) fails on 0.22.0 and on the code before; 14 of
  `tests/unit/test_image_gc.py`'s 36 cases fail there. Live 0.22.0 and 0.23.0 have it (the intake taken over first).
* **Images no release needs leave the registry and Docker's store (B-GC).** Nothing removed an image: every
  upload, build, import and ready-made app stayed in the loopback registry and every pull in Docker's store, so a
  server that deploys often filled its disk (100 deploys of a small app: 34 MB and 100 images, growing linearly).
  `paas-image-gc.timer` now runs `pctl image-gc --apply` daily: it keeps every image a stored release, root's own
  record of what ran (which the console broker cannot write), the desired state, the catalog, a container or an
  upload in progress needs, and anything first seen less than `image_gc_grace_days` (7) ago, then deletes the rest
  through the registry's API, runs the registry's own collector, removes the empty directories it leaves and
  restarts the registry (a running one keeps answering for layers it just removed, measured), and removes the
  matching images from Docker's store. Every push holds a shared lock the collector waits for, and the intake
  checks at commit that each layer it said was here still is. The same 100 deploys stay at 4.2 MB and 8 images.
  `prune_releases` no longer deletes the release an interrupted deploy, a canary or an approval is on its way to,
  and a destroyed preview's release directories go with it. `pctl image-gc` alone shows what would go and why the
  rest stays; docs/image-gc.md. Acceptance T43. `tests/unit/test_image_gc.py`: 29 cases fail on the code before;
  `tests/realistic/image_gc_e2e.py` against the real registry: 9 of 9 pass, 2 of 2 fail before.
* **Root's minutely samples are kept where only root writes (R11-23, medium).** `pctl metrics collect` opened
  `state/metrics.db` through sqlite, by name, in the state tree the console broker writes, and sqlite follows a
  link there: a broker taken over could have root create a database file anywhere, or write one into any empty
  file, every minute. The samples are now in `/var/lib/paas-metrics` (root's, the broker reads them for Bridge's
  charts); every reader opens them read-only; the old samples are taken once, as data only, without following a
  link, and the old file is removed. Acceptance T42. `tests/unit/test_metrics_home.py`: 13 cases fail on the code
  before. Live 0.22.0 and 0.23.0 have it (a broker takeover first).
* **Root uses a stored release only if it is the one its id names (B-SPECS, R11-18, medium).** Release
  directories live in the state tree the console broker writes. Root re-checked a stored release's Compose file
  and environment against policy but took the rest as found: a broker taken over that edited a release's bindings,
  hosts, jobs or secrets file had root, at a rollback, a boot or a watchdog revive, give the app another app's
  database credentials, seed a new database from any database of the service, route hostnames it named to the app,
  decrypt secrets of its choosing into it, or run an edited job. A release id is the digest of what the release is,
  so root now checks a stored release against its own id (and its secrets file against the digest the release
  names, and each binding's role against the environment's own) before it uses any of it, everywhere it reads one;
  a refused release is not revived, rolled back to or given secrets, and `pctl doctor` reports a running one
  (high). `pctl release-integrity check` lists every stored release root would refuse. Releases written by an
  older version under ids computed from other fields are recorded once, at this upgrade (`pctl release-integrity
  seal-legacy`, run by bootstrap); a standby takes the primary's record over when it is promoted.
  `tests/unit/test_release_integrity.py`: 13 cases fail on 0.23.0. Live 0.22.0 has it (a broker takeover first).
* **Release keys (REL-KEYROTATE): rotation and revocation exercised on test releases; verify.sh judges a key when
  the release was made (R11-17).** `tests/unit/test_key_rotation.py` takes a server through a rotation with
  throwaway keys: the new key is learnt only from a release the old one signed, a tag the retired key signed after
  its end is refused, anything a removed key signed is refused, and verify.sh accepts the new key's releases.
  verify.sh judged `valid-before` at the time it ran, so after a rotation no release the old key had signed would
  have verified (no rotation has happened yet); it now uses the time the release's provenance names. The standby
  key that docs/release-keys.md calls for does not exist yet: the page now says so (REL-STANDBY-KEY).
* **External validation (X-AUDIT-PREP): a brief for an independent security review.** `docs/audit-brief.md` says
  what to look for, the six footholds to assume (the console broker, an app container, the build VM, the intake, a
  repository, an AI client), the trusted core, where the project itself thinks the weak points are, a severity
  scale, the rules of engagement and how to rebuild the disposable machines and rerun every adversarial test.
  Corrected: the two reviews of 2026-12-01 were called independent in SECURITY.md and the threat model; they were
  done for the project, like every review since, and are now named Review #1 and #2. No independent review has
  been done.

## 0.23.0

Two more reviews of the trusted core with the console broker assumed taken over (docs/threat-model.md, Reviews #10
and #11): R10-1 to R10-8, R11-1 to R11-16 and R11-19, each reproduced on the code before it and covered by a test
that fails there, six of them high (R10-5, R10-8, R11-4, R11-10, R11-14, R11-19). R11-19 needed no broker: one app's
own paas.toml could reach another app's databases on a shared PostgreSQL service. The release gate's first round
found three more on installed servers (R11-20 to R11-22), one of them high: Bridge answered 500 on its main pages;
its second round three more (R11-24 to R11-26), one of them high: the deployments page answered 500; its third
round four more (R11-31 to R11-34), one of them high: a settings change stopped Bridge from starting, and private
access over WireGuard never worked; its fourth round three low ones (R11-41 to R11-43); its fifth round one more low one (R11-45). The console broker no longer runs as root (its own user, no capability, reaching root's files only through the ACL entries root sets); Bridge's
changes to what runs, its backups and the vault's push are made in root's units; every realistic test runs in the
release gate or says why it cannot; the deploy and the release-command ledger are model-checked on their real code.
Upgrading: nothing to run first. After the upgrade, make a new recovery kit (`sudo pctl recovery-kit --to <your
key>`): it carries the integration store's new key and the backups' new restore steps. If you use the vault, write
down its manifest signer (`pctl vault status`); scripts that call `vault_restore.py` need `--signer`. Going back to
an older release now needs `--allow-older`. The first backup may rebuild restic's cache (it follows root's new home
unless `backup.env` sets `RESTIC_CACHE_DIR`).

* **An app binds only its own databases (R11-19, high).** A binding's database is `<database>_<env>`, and `database`
  is whatever the app's paas.toml says: root granted the binding's role an existing database of that name whoever
  owned it, and seeded a new database from another of that name whoever owned it. Whoever could change one app's
  paas.toml (its repository, or a person limited to that app) could start its preview as a copy of another app's
  production database, or connect to another app's databases; no broker takeover was needed. Measured on PostgreSQL 17
  against the first 0.23.0 candidate. Root now asks PostgreSQL who owns a database before it grants or seeds: an
  existing database goes only to the role that owns it, a seed comes only from one of the same app's environments, and
  a point-in-time copy back goes to the database's owner. A database owned by another role (made by hand, say) stops
  that binding's next deploy with the reason. `tests/unit/test_binding_owner.py` (5 cases fail without the fix) and
  `tests/realistic/binding_owner_e2e.py` (2 of 4 without it). Live 0.22.0 has it.
* **The unit tests pass under sudo too (found by the public checks after the gate's round 7).** GitHub's runner runs
  the unit tests as root through sudo, where pctl takes the caller's role from `SUDO_UID`: eight tests new in 0.23 ran
  pctl as that caller instead of as root (refused, 77), or had another user import a module from a home it cannot
  enter. They now run pctl as root itself, as the installed host and the release gate do, skip when not root, and
  copy the module where the other user can read it. No change to the platform.
* **Found by the release gate (round 5), fixed before release (R11-45).** Bridge's request rate for an app was its
  last complete minute alone, so a visit showed there only once its minute had ended, up to a minute later: right
  after 60 requests the app's stream read 0/min (R11-45, low). The rate is now the last 60 seconds, the minute in
  progress included; the per-minute series stay complete minutes. `test_pctl.py` (1 new test and 1 changed, both
  fail on the round-5 tree). The round's other failures were the gate's own: the ready-made app the browser launched
  (384 MB) was still running when the Compose import asked for 512 MB more, and Bridge rightly refused it for want
  of memory in the test VM's 1.5 GB; the release switch and the timers' deploys after it had no room for a second
  copy either. Each browser launch is now taken off again once its journey has checked it, the Compose import asks
  for 128 MB a service, and `poc/realistic.sh` removes any launch a journey left before the switch. The switch test
  now fails when the switch command fails or no request reached the new release, and says what the command said;
  the timers test says why a reconcile did not apply a commit, and counts only units that failed during its own
  manual operations.
* **Found by the release gate (round 4), fixed before release (R11-41 to R11-43).** A CI upload whose connection
  dropped in the middle of a part could not carry on: the intake answers a part sent again from the old offset with
  where it has got to (409), but it refused the part before reading it and closed the connection with it unread, so
  the client's send failed before it saw the answer, at every try (R11-41, low; the install test's unit suite met it
  as a broken pipe on a two-byte part). A refused part of a signed-in upload is now read before the answer (up to a
  whole part, 95 MiB, within 60 s; anyone else's up to 64 KiB, within 5 s). `test_intake.py` (2 new tests, both fail
  on the round-4 tree). Bridge's live traffic picture was empty for a frame each time the overview drew it again
  (when traffic data arrives, and every 10 s): it now starts from the width it was last drawn at (R11-42, low). The
  overview transferred 127.4 KB against its budget of 120 KB, unnoticed because the browser check counted the font
  only when it had arrived before it looked (R11-43, low): the Deployments, Activity, Doctor, Access and AI client
  pages come with the pages loaded on demand (`pages.js`), and the overview now transfers 115.8 KB.
  `test_console_ui_regressions.py` (2 new tests, both fail on the round-4 tree) sums what Bridge serves for the
  overview, the way it serves it, and `tests/browser/ui_regressions.js` counts the empty frames (4 in 11 s before, none
  after). The browser journeys start a new launch for the ready-made app and the Compose import, and the gate's
  realistic suite runs the release switch and the timers whenever the wizard's launch went live.
* **Found by the release gate (round 3), fixed before release (R11-31 to R11-34).** The broker's own user reads
  /etc/paas through the entries bootstrap sets there, and a file root replaces is a new file without them: after
  `pctl notify --set` or `pctl ingress --apply` rewrote platform.toml, the broker, which reads it at every start,
  could not start (Bridge down until the next upgrade); `pctl access enable` made /etc/paas/access and its state
  unreadable to it, so private access over WireGuard failed (421 for the Bridge name, 403 "origin not verifiable": 4 of
  the gate's 9 private-access checks); web sign-in's state likewise (R11-31, high: availability). Root now gives each
  file it writes there, and a directory of the plan made after bootstrap, the entries bootstrap gives them; enabling
  WireGuard access restarts Bridge, as web sign-in does, so a running broker learns the name; an unreadable access
  state turns private access off instead of stopping the broker. `tests/unit/test_broker_etc_rewrite.py` (5 of 7 fail
  on the round-3 tree, with the real broker user). `pctl events export` failed on Debian 12, whose journalctl (systemd
  252) refuses an ISO time: it now passes "@seconds", resolves relative times ("30 days ago") with systemd-analyze
  and cuts the journal and the file by the same window (R11-32, low; 4 new tests in `test_auditlog.py`, all fail on
  the round-3 tree). A new install has no backup target until its owner sets one, and the nightly backup failed every
  night: the doctor called it a failed job (high) and the owner's alerts said so (R11-33, low; the Debian install met
  it when the timer fired during the run). The nightly unit now does nothing and succeeds until a target exists, and
  the doctor says "Backups are not configured" (medium); `pctl backup run` by hand still refuses
  (`test_backup_unconfigured.py`, 4 of 5 fail). Bridge: "g a" opened Ask instead of Activity, the overview's live
  traffic map was marked as an image while it holds a link per app (screen readers announced none; axe:
  nested-interactive), and the scheduled jobs' timer was listed by its id (R11-34, low; `test_console_ui_regressions.py`,
  3 of 4 fail). The browser journeys' checks follow four elements renamed or added since 0.20, and the install test no
  longer needs jq, which a fresh Debian 12 lacks.
* **Found by the release gate (round 2), fixed before release (R11-24 to R11-26).** The broker's own user met two
  more of root's trees on the gate's installed server that the sandbox did not have. Bridge's deployments page asked
  whether root's feed for the image intake exists (root's, for the intake's group only): Python refuses to answer
  that for anyone else, and the page answered 500 on every installation (R11-24, high: availability). It now reads
  what root's autodeploy run records each minute: whether the feed is published, and each intake app's last upload,
  without its token. Ready-made apps already fetched showed as "not fetched": the registry answers root and the
  intake only (R11-25, low); Bridge now reads root's record of its verified fetch (a launch is still checked by root,
  against the registry). The setup guide counted a standalone server's desired state wrong: the broker could not open
  root's own state repository (R11-26, low); it now has a read entry on it (it reads the clone root makes of it
  already) and git names it safe. The crypto posture's tunnel line no longer runs `pgrep -a`, which looked into
  every process's descriptors (refused for root's; harmless). `tests/unit/test_installed_reads.py` (13 tests, 12 fail
  on the round-2 tree); the broker-user test binds scratch copies of these trees too (5 of 8 checks on the round-2
  tree, 8 of 8 now).
* **Found by the release gate (round 1), fixed before release (R11-20 to R11-22).** On installed servers the
  console broker's own user could not open root's state repository, below root's 0700 git home: Bridge's overview,
  deployments, doctor and app settings answered 500 on every installation (R11-20, high: availability). The broker
  read it as root up to 0.23, and the sandbox's broker-user test had no git home. The broker now reads the state
  repository and traverses the git home above it, nothing else there; root clones into a directory that already
  carries that entry, and an upgrade's bootstrap gives it to an existing clone. A second bootstrap run set 7 of the
  broker's entries again each time, because its chmods set the ACL's mask (R11-21, low): it keeps the mask now.
  metrics.db, made by sqlite 0644, gave the broker read only where it is given read and write (R11-22, low): root
  makes it first. `tests/unit/test_installed_layout.py` (12 tests, all fail on the round-1 tree); the broker-user test
  now builds root's trees as an installer does (3 of 8 checks fail without the fix). The gate's own harness: the
  realistic tests on the installed host run with the host's timers paused (its watchdog removed the tests' containers
  as belonging to no release of its own, mid-test: jobs_e2e and replicas_e2e; reproduced here with that clean-up
  running beside them), the broker-user test runs where /etc/paas exists (in its own mount namespace), the boundary
  test no longer counts the fixture's own health check as a teardown hook, T39 prints "no" for a refused write (dash
  ended the shell first) and T01 and T39 log what changed or what is missing.
* **Security (R11-16): a repository or mirror cannot take a server back to an older signed release.** git verifies
  a tag's signature, not that the signed tag is the one its name says: a newer tag name moved onto an older release's
  signed tag verified, and `install.sh --upgrade` and `get.sh` installed the older release; a mirror that dropped its
  newest tags made an older release the newest. Now a signed tag must name itself and its release's version, the
  upgrade refuses a release older than the one running and `get.sh` one older than the release it comes from, unless
  `--allow-older` (a moved name is refused even then). `get.sh` also runs again after an earlier run refused its
  release (it reported "local changes" in its own clone). `tests/unit/test_release_rollback.py`. Upgrade note: going
  back on purpose (`install.sh --upgrade --to vOLD`) now needs `--allow-older`.
* **Console broker (A-BROKER-UID step 3b): it runs as its own user, with no capability.** The unit runs as
  `paas-broker` with an empty capability bounding set (0.22.0: root with CAP_CHOWN, CAP_DAC_OVERRIDE,
  CAP_DAC_READ_SEARCH, CAP_FOWNER and CAP_KILL), so outside what `pctl broker-access` gives it, file permissions apply
  to it like to any user. Host control and the Docker guard listen for its group (`root:paas-broker 0660`; bootstrap
  makes a changed socket again and restarts the broker after its ACLs are set), and host control accepts root and
  that user only. An app's logs come through host control, which runs one journalctl shape and has root redact the
  running release's secret values before the answer leaves; nothing is shown if it cannot. The repository parser
  always runs in a transient unit as nobody; drift, the offsite copy's status, the count of encrypted files and
  WireGuard's peers are root's records (WireGuard's peers need CAP_NET_ADMIN, which the 0.22 broker lacked too); the
  direct-HTTPS check reads listeners by uid. The proxy writes its access log 0640 so Bridge's traffic view can read
  it. The doctor reports what root's hourly `broker-access check` finds. `tests/realistic/broker_user_e2e.py` runs
  Bridge's requests as root with 0.22's capabilities and as the new user with none (8 of 8 checks; 5 of 8 on the tree
  before), `edge_log_mode_probe.py` checks the pinned Caddy's log mode; both run in the gate. Acceptance T40 checks the
  running unit on the gate VM. Upgrade note: an access log the proxy made 0600 before is opened to the broker by
  `pctl broker-access apply`, which the upgrade runs.
* **Security (R11-15): importing a build costs root what an image costs.** The build worker read the build VM's
  image archive index whole, followed any number of nested manifests and read QEMU's monitor lines to their end: a
  build VM whose guest was taken over could run it out of memory. Indexes and monitor lines are now at most 1 MiB, an
  archive names at most 256 manifests and holds at most 100,000 entries. `tests/unit/test_build_archive_cost.py`.
* **Security (R11-14): root's units have a home of their own.** Thirteen root units ran with HOME=/var/lib/paas,
  the state tree the broker writes, and the tools they run read their settings from $HOME: a `.pth` file left in
  `~/.local` ran as root at the hourly audit (ufw is a Python program), `~/.curlrc` made the build worker write any
  file, `~/.popt` made the standby shipper's rsync run a command, `~/.gitconfig` ran one through git. Root's units,
  Bridge's root commands and the scheduled jobs now run with HOME=/var/lib/paas-home (root's, 0700) and
  PYTHONNOUSERSITE=1, curl reads no `.curlrc`, and the doctor reports such files left in the state tree.
  `tests/unit/test_root_home.py` fails on the old code; acceptance T41 checks it on the gate VM. Needs a broker taken
  over first; live 0.22.0 has the old units. Upgrade note: restic's cache follows $HOME unless backup.env sets
  RESTIC_CACHE_DIR, so the first backup after the upgrade rebuilds it; an old one in /var/lib/paas/.cache stays
  until removed.
* **Security (R11-13): what root's readers parse costs what they return.** Root's readers of the broker's records
  were bounded in bytes, not in parse cost: 64 MB of short lines planted in a history cost the root process that
  read it 2.7 GB and 26 s, and a deeply nested line stopped the audit export. Line records are now read from their
  end, a strict reader refuses a file with more lines than root writes, a JSON file over 1 MiB that could make more
  than 2 million values is refused before parsing (`safefs.load_json`, `pctl.read_json`), and nesting too deep is a
  ValueError (`safefs.loads`). The same history now costs 8 MB and 0.03 s. `tests/unit/test_record_parse_cost.py`
  fails on the old code. Needs a broker taken over first; live 0.22.0 has the old code.
* **Security (R11-12): root no longer reads through a link in the broker's trees.** Root read its state files by
  name, so a link the broker left at one had root read a file the broker cannot read; the autodeploy timer then
  merged it into the record it wrote after a failed check, which put the registry token (hidden from the broker) in
  the state tree. Every read below the broker's trees now opens its directory without following a link and refuses
  a link, a FIFO or a device (`safefs.open_read`, behind `pctl.read_json` and 183 former reads by name);
  `tests/unit/test_no_raw_reads.py` lists the rest with their reasons. Needs a broker taken over first; live 0.21.0
  and 0.22.0 have the old code.
* **Security (R11-11): root no longer chmods or chowns through a link in the broker's trees.** Root made
  directories there with `mkdir(exist_ok=True)` and then `os.chmod` / `os.chown` by name, which follow a link: a
  broker taken over that left one had the autodeploy timer chmod its target 0700 within a minute (`/usr` or `/etc`
  among them, which stops every service not running as root), every boot chown it to the proxy's uid, a service's
  creation chmod it and write the sealed password into it. The `/etc/paas` directories the broker writes were not
  treated as its at all. Every such change is now made on a descriptor reached without following a link
  (`safefs.ensure_dir`, `set_file`), those `/etc/paas` directories are registered with the state and run trees, the
  temporary import login moved to `/run/paas-import`, and `tests/unit/test_no_raw_chmods.py` lists every remaining
  chmod or chown by name with its reason. Needs a broker taken over first; live 0.21.0 and 0.22.0 have the old code.
* **Security (R11-10, high): root parses Compose files where nothing of the broker's reaches.** Every deploy rendered
  an app's `compose.yaml` in a fresh directory below `/run/paas-sandbox`, which the console broker's unit lets it
  write: a broker taken over could swap the file between root's copy and the parser's read (20 of 20 runs with the
  real Docker CLI), so root deployed a Compose file nobody signed for an app with its secrets, or leave links there
  that root wrote and chmodded through. Root now parses in `/run/paas-parse`, its own; the broker in its unit's
  RuntimeDirectory. The Supabase drill and key generation no longer make temporary directories in the broker's trees.
  `tests/realistic/parse_swap_e2e.py` runs in the gate. Needs a broker taken over first; live 0.21.0 and 0.22.0 have
  the old code.
* **Console broker (A-BROKER-UID step 3a): a user of its own, given root's files by ACL.** Bootstrap makes the system
  user `paas-broker`, and `pctl broker-access apply` gives it what Bridge uses of the state, run and build trees and
  of `/etc/paas` with POSIX ACLs (default ACLs carry them to what root makes later); `pctl broker-access check` lists
  what is missing or too narrow. The proxy's admin socket, the apps' secret values and the services' runtime files are
  kept from it; the proxy's route files and default pages it reads, never writes. New files in a shared tree get their group bits (the ACL's mask) only
  where an ACL is there to hold them. Acceptance T39 checks the user on the gate VM.
* **Security (R11-9):** root's `pctl console` made and chmodded `/run/paas/console` by name: with a link left there by
  a broker taken over, an admin minting a sign-in link chmodded any directory 0700 (and on 0.21.0 wrote the session
  list into it). Now reached and written without following links. Live 0.21.0 has the old code.
* **Console broker (A-BROKER-UID step 2, R11-7): what it can read is a list.** Its unit hid named files and left it,
  as root with CAP_DAC_READ_SEARCH, every other secret of the host: the password hashes, the SSH host keys, the
  private keys of the Bridge certificate and of the direct-HTTPS proxy with its ACME account, the registry login,
  WireGuard's keys, the standby's key, and the build VM's SSH key and QEMU monitor socket. `/etc/paas/keys` is now an
  empty directory in its namespace with only the nine entries Bridge uses bound into it, and those secrets are hidden
  by name. Bridge reads the public half where it asked whether a private key exists, and the SSH posture is root's
  reading of `sshd -T` from the last two hours (`pctl metrics collect` records it). `tests/unit/test_broker_view.py`
  keeps the list and the code in step; acceptance T35 plants a key, a file beside the build key and a listening socket
  beside the monitor, and checks the running broker sees none of them. Needs a broker taken over first; live 0.21.0
  and 0.22.0 have the old unit.
* **Measurement (R11-8):** `tools/arch/reach.py` now follows a module a method hands back; Bridge's integration routes
  were counted at a few lines each, and every figure for the broker's routes together was about 230 lines low
  (`release/evidence/apex3/reach-accessors.txt`).
* **Release gate (V-REALISTIC-GATE): every realistic test runs in the gate, or says why it cannot.**
  `tests/realistic/manifest.json` gives each file in `tests/realistic/` a place: 24 run as steps of their own in the
  install test on Ubuntu 24.04 and Debian 12, against the installed host's systemd, journald and its own dockerd
  (userns-remap); 4 run on the acceptance VM after the reboot (`poc/install-test.sh --realistic`: the browser launch,
  the release switch under live traffic, the timers, the vault, private access); 2 are left out with the reason and
  what covers them instead. `tests/realistic/run_gate.py` runs each with a timeout and judges it: it passes only when
  it exits 0, prints JSON, no line says `"ok": false` and none says it skipped. The gate seals each machine's results
  into the evidence, and `tools/release/evidence.py check` refuses evidence in which a placed test did not run or
  failed. The docker guard test is now one of those steps. A re-run of the gate in the same results directory no
  longer passes an earlier seal to the new one as a suite, and takes the measurements of this run only.
* **Fixed: two realistic results that proved nothing (R11-5, R11-6).** `backup_manifest_e2e.py` (the restore test
  against a broker that writes the manifest) had failed 3 of 5 cases since 0.23's foreign-path check, for a reason
  in the harness, and nothing ran it. `vault_ps1_signer.py` (Restore-Vault.ps1 against a forged manifest) printed its
  three runs with no verdict: it now checks each (0.22.0: 1 of 3; this tree: 3 of 3) and refuses to run without
  PowerShell or age 1.3+. `poc/realistic.sh` never read `switch_test.py`'s `"ok": false`: it does now.

* **Security (A-BROKER-UID step 1): the console broker no longer holds the host's age identity.** That identity
  decrypts every app's secrets and every service's admin password, and the broker read it for three things. The
  integration store now has its own key (`/etc/paas/keys/integrations.agekey`, made by bootstrap, which moves an older
  store to it once with `pctl integrations rekey`; after that the host's key never opens anything in the store, the
  broker writes that directory). Log redaction in Bridge takes the values root wrote for the running release on
  tmpfs. A Valkey service's health in Bridge shows root's reading from the last minute (`pctl metrics collect`), and
  says when there is none. The broker's unit hides `host.agekey`. **After upgrading, make a new recovery kit**
  (`pctl recovery-kit --to <your key>`): it carries the store's new key, and Bridge shows the old kit as out of date.

* **Fix (R11-2, medium): root wrote the integration store through a link the broker could leave.** Root's
  `age -o /etc/paas/integrations/<id>.tmp`, chmod and rename followed a link at that name in a directory the broker
  writes, so a broker taken over could make the next `pctl integrations connect` or `check` (or `pctl notify
  telegram`) run as root overwrite any file with a ciphertext and make it 0600. The ciphertext now comes back on
  age's standard output and is written with safefs; reads do not follow links either.

* **Fix (R11-4, high): root wrote by name in the `/etc/paas` directories the console broker writes.** The deploy
  keys' `known_hosts` was rewritten through `known_hosts.tmp` with every line the broker had put in it, so a link the
  broker left there made an admin's `pctl repo trust` or `pctl repo connect` write the broker's command into root's
  shell start-up file (reproduced: the next shell ran it); autodeploy does the same write every minute when a built-in
  host is missing. The tunnel token, the web accounts' lock file and a new deploy key had the same flaw. All of them
  now write with safefs and read without following links, and the unit test that lists root's writes by name checks
  that no write it calls root-only is in a directory the broker can write (two of its reasons were wrong).

* **Fix (R11-3, medium): root's tools wrote their outputs in the build tree through links.** ssh-keygen (the build
  keys), curl (the cloud image), qemu-img (the base and the builds' disks) and cloud-localds wrote by name in
  directories the build VM's user and the console broker write, so a link there made root create or truncate
  another file and give the disks to the build user. Each tool now writes into a fresh directory only root can write
  and the file moves into place; the guest's console is read without following a link; and the broker's unit no
  longer writes `/var/lib/paas-build` at all (Bridge only reads it).

* **Security (A-CONSOLIDATE step 3): Bridge no longer signs the desired state in the broker.** An app's settings, an
  environment's clone, a Compose import and a launch from a repository, and the reviews before them, run as root
  units (`paas-bridge-settings-apply-*` and so on, through host control), with the request on the unit's standard
  input; root proposes again and checks everything again before it commits. The broker's unit hides
  `/etc/paas/keys/state-signing`, the key reconcile trusts: up to 0.22.0 a broker taken over could sign any commit
  with it, here or anywhere it copied the key to. Every POST route of the broker together now reaches 4,214 lines of
  `pctl/` (11,642 on 0.22.0), 2,354 without the analysis of a repository, which stays in the broker because it parses
  untrusted input. Acceptance T35 drives a settings review and apply through the real broker.

* **Fix (R11-1, low): a Compose file of more than about 4 KB can be imported from Bridge.** The import routes'
  schema took a 64 KB file, but the front and the broker refused any body over the 4 KB default with 413 "body too
  large". Each route with a long field now takes a body of twice that field plus room for its options.

* **Performance (P-MEM-1): every command starts from cached bytecode; the 0.22 "memory regression" explained.**
  0.22.0's evidence showed the platform's memory without Docker 51 % above 0.21.0's (Ubuntu 116.7 to 176.3 MB). The
  code did not grow: the gate's round 2 added a request to Bridge (the R9-8 check) just before the measurement, and
  the console front and broker it started, 59.7 MB, had never been running when earlier gates measured. Looking
  into it found two real costs. Python never caches the bytecode of the file it runs, and the installed commands
  were links to the modules themselves: every `pctl` command and timer run compiled pctl.py's 6,000 lines, and so
  did each start of the broker, the Docker guard and hostctl. Every command now starts from `pctl/entry.py`, which
  loads its module from the bytecode the installer writes (`compileall --invalidation-mode checked-hash`, checked
  against the source's hash). Measured on one machine (`tools/bench/startup.py`, 0.22.0 against now): a command's
  peak 42.7 to 22.7 MB and its CPU 0.18 to 0.11 s; the Docker guard and hostctl 68.4 to 28.2 MB; the console front
  and broker 56.6 to 30.6 MB (0.21.0: 42.2 MB, 67.6, 56.3). And the footprint never counted the Docker guard, which every timer's docker call keeps running,
  nor hostctl or the metrics export: `tools/bench/footprint.py` now counts every resident `paas-*` unit, names each,
  and the gate measures two states (at rest, Bridge open) against `release/footprint-budget.json`; a figure over its
  limit fails the gate (docs/footprint.md). `pctl doctor` says when the bytecode is missing or stale. The unprivileged
  front, intake and metrics export still import the standard library alone, and `import pctl` in a run is the running
  module, no longer a second copy beside it. Upgrading: nothing to do; the installer writes the bytecode and relinks
  the commands, and `host/uninstall.sh` now removes all five links.
* **Architecture (A-CONSOLIDATE): Bridge's changes to what runs are made by root, not inside the console broker.**
  A rollback, a canary's promote or abort, and a request an agent prepared and a person confirmed used to run the
  whole deploy engine inside the broker's process. Each now runs as its own transient root unit,
  `paas-bridge-<action>-<id>.service`, started through host control (`pctl --json bridge ...`, one fixed shape per
  action, `pctl/rootcall.py`); the broker checks the person, their role and the typed confirmation and reads the
  answer back. Measured on a static call graph (`tools/arch/reach.py`): the code these three routes can reach in the
  broker went from 3,351 lines to 204, and no function of the console's modules reaches the deploy engine any more
  (`tests/unit/test_arch_reach.py` keeps it so). Bridge shows the same answers, including the database comparison
  of a held rollback; the run's log lines are in the broker's journal, and `journalctl -u 'paas-bridge-*'`
  shows when each ran. On a host without systemd (`pctl serve` on a
  development machine) Bridge cannot make these changes; `sudo pctl rollback` still can.
  The same now holds for Bridge's backup run and check, a stateful service's creation, backup and restore drill, and
  the vault's push: restic, `pg_dump` and the containers they start run in root's unit, under the same locks as
  before, for up to 59 minutes. Those five routes went from 4,050 lines to 1,099, every POST route together from
  9,910 to 7,175 (0.22.0: 11,642). The acceptance suite checks a backup check through the real broker.
* **Reliability (R10-6): a deploy cut off in its switch could leave an app serving a failing release, or nothing.**
  Found by model-checking the deploy journal on the real code (`tools/model/deploy_model.py`: a deploy cut off before
  each of its effects, then the watchdog, a reconcile or boot). A deploy killed or cut off by a power loss after the
  new release started was finished when its containers were healthy to Docker, but a release without a health check
  of its own is healthy whatever it answers: one that answered 500 became active, which the deploy's own check
  through the edge would have refused (1,650 of 10,808 runs on 0.22.0). And a recovery while the proxy was down left
  its route on a release it had just torn down (or moved it to one), until something else applied the routes: the
  app answered 502. Now an interrupted switch is committed only when the edge answers 200 from the new
  release, checked again; without that evidence it is undone and the next reconcile deploys it again. Recovery writes
  the routes whatever the proxy's state, and the watchdog puts any live route back on the release `active.json`
  names (`routes.converged` event). Upgrading: nothing to do.
* **Reliability (R10-7, low): two failures after a power loss could leave an app down until someone ran
  `pctl boot`.** Secret files live on tmpfs; docker.service writes them again before Docker starts the containers,
  and when that fails (it may: it never keeps Docker down) Docker cannot start a container whose secret file is
  missing (measured: `release/evidence/review10/docker_tmpfs_secret-sandbox.txt`), and the watchdog's restarts
  cannot either. Only boot brought it back, and boot stopped at its first error, the edge proxy, before any app,
  and ran once. Now boot starts the data services and apps even when the edge does not start, writes the routes
  for when it does, and fails, so systemd runs it again (`Restart=on-failure`, bounded); the watchdog starts a
  release whose secret files are missing with its files written again. New event and notification:
  `boot.edge_failed`. Upgrading: nothing to do (the upgrade installs the new unit).
* **Security (R10-8, high): a vault restore could take a vault the console broker wrote, recovery kit included.**
  A restore took the newest manifest it could open, signed by any key or by none, unless `--signer` was given; and
  the broker could read the key that signs the server's manifests, so even `--signer` took one it signed. The kit in
  a manifest holds the restic password, the host's keys and the steps a new machine follows: a broker taken over,
  which can decrypt the bot token and knows the owner's public key, could hand the next machine a vault of its own
  (reproduced on 0.22.0 with the real age, restic and ssh-keygen: `tests/realistic/vault_plant_e2e.py`). Now the
  broker's unit hides the signing key (Bridge still shows its fingerprint), an unsigned manifest is always refused,
  and every restore names its signer: `vault_restore.py fetch|folder|mirror` refuse to start without
  `--signer SHA256:...`, or `--any-signer`, which prints the key that signed before anything else
  (`Restore-Vault.ps1`: `-Signer` or `-AnySigner`). The recovery kit's `RECOVERY.md` records the signer.
  Upgrading: write down the manifest signer from `pctl vault status` (or Bridge > Recovery) if you use the vault,
  and make a new recovery kit (`sudo pctl recovery-kit ...`) so it records it; scripts that call `vault_restore.py` need
  `--signer`.
* **Security (R10-5): the console broker could plant a backup snapshot that a recovery restores as root.** The
  broker could read the backups' password and the repository's credentials (`/etc/paas/keys/restic.pass`,
  `/etc/paas/backup.env`, and root's copies of `/etc/paas`). With them anyone can write a snapshot of any path, and
  it becomes the newest; the recovery kit restored the newest snapshot whole onto `/` of the new machine, so a
  broker taken over could leave a cron file for the machine that replaces the one it was caught on, and the restore
  test called a forged snapshot proven (reproduced on 0.22.0 with the real restic:
  `release/evidence/review10/backup_plant_e2e-0.22.0.jsonl`). The broker's unit now hides these files, the upgrade
  moves the copies 0.21.0 and older left in `/var/lib/paas/upgrades` to `/var/lib/paas-upgrades/legacy` (nothing is
  deleted), and Bridge shows root's record of the backups (`pctl backup facts`, refreshed after every backup, check
  and restore test and hourly). `pctl backup restore-test` refuses a snapshot holding paths the backup never takes,
  and the kit's steps restore only `/var/lib/paas` and `/etc/paas` of a snapshot that holds only the platform's
  paths. Upgrading: nothing to do; if a recovery kit is printed or stored, make a new one (`pctl recovery-kit`) for the
  new steps. With R2 connected the broker can still delete the bucket's objects: the bucket lock protects them.
* **Security (R10-4, found before release): the ledger's journal witness believed any local sender.** Every process
  on the host can write to the systemd journal. The first version of the witnesses (unreleased) took a `done` record
  from anyone who sent one with the right fields, so a process of the console's front, the build user or a parser
  sandbox (nobody), or the broker, could make the next deploy skip a release command that never ran (reproduced with
  a real journald: `release/evidence/review10/ledger_witness_e2e-d59b3d2.jsonl`). A journal record now counts only
  when journald stored uid 0 and a unit other than the broker's for it, and the ledger is no longer written inside
  the broker at all.
* **Security (R10-2, closes most of R9-6's residual): the release-command ledger is witnessed where the console
  cannot write.** The ledger is in the state tree, which the console broker writes: a broker taken over could delete
  it with the release history, or rewrite its last line, and a finished migration ran again on the next deploy or
  rollback (reproduced on 0.22.0 with a real journald: 6 of 6 tampering cases). Every transition now also goes to
  root's mirror, `/var/lib/paas-ledger/<app>/<env>.jsonl`, and to the systemd journal (`SYSLOG_IDENTIFIER=paas-ledger`,
  with its sender). A witness that says the command finished skips it whatever the file says; one that disagrees with
  the file, or cannot be read, holds the deploy for a person (`pctl release-step APP ENV rerun|done --release ID`).
  The witnesses never make a command run, and a start root's mirror cannot record is refused (docs/jobs.md).
  Nothing to run on upgrade; records from before it are the file's alone.
* **Verification: the release-command ledger is model-checked on its real code.** `tools/model/ledger_model.py`
  explores every sequence of deploy outcomes, crashes, container exits, garbage collection, a person's decisions,
  tampering, journal rotation and forged journal records up to a bound (296 639 states at 7 events) and checks
  that a finished command is never run again, a cut-off one never before a person decided, and one that never
  finished is never skipped as finished. It found two bugs in the first versions of the witnesses before release
  (R10-3: a person's decision was accepted while the command still ran; R10-4: a forged record was believed);
  depth 5 runs with the unit tests.
* **Uninstall (R10-1): `--purge-data` deletes every directory of the platform.** Up to 0.22.0 it left the root-only
  directories beside `/var/lib/paas`, among them `/var/lib/paas-upgrades`, which holds copies of `/etc/paas` with its
  keys, and `/var/lib/paas-git`. It now removes `/var/lib/paas-*`, `/var/lib/private/paas-*` and `/run/paas-*` too.

## 0.22.0

A fourth review of the trusted core with the console broker assumed taken over (docs/threat-model.md, Review #9):
seven findings, each reproduced on 0.21.0 and covered by a test that fails there, two of them high (root's scripts
and root's locks below the broker's trees). Alongside: canary objectives, `pctl export`, a journald copy of the audit
events, TLS measured from the server's side, and the first benchmarks (docs/benchmarks.md).
Upgrading: nothing to run first. After the upgrade, only root and the intake reach the image registry on
127.0.0.1:5000 (anything else that pulled from it directly now gets a refused connection); the first restore test
reports "not verified" until the next backup; copies of `/etc/paas` and network-change records made by earlier
upgrades stay in `/var/lib/paas/upgrades/` and `/var/lib/paas/net-changes/`, are no longer read, and hold old secrets:
delete them once you no longer need them; the journal copy of events starts with the first event after the upgrade.
The upgrade's second half is the new version's own, so this upgrade already holds the platform's timers while it
replaces the control plane (a scheduled job due in those seconds is recorded as missed) and goes back if Bridge
answered before and does not after.

* **Security (R9-1, closes R3-3 for every account but the intake): the image registry answers root and the intake
  only.** The registry on 127.0.0.1:5000 has no accounts, and on 0.21.0 every account on the host reached it: the
  read-only agent account, cloudflared and the ingress proxy could list every app's repositories, pull every image
  and start blob uploads (reproduced with real Docker; with Docker's defaults, containers on the default bridge
  too). An nftables table now refuses new connections to that port on loopback and into the default bridge for
  every uid but root and `paas-intake`. It loads before Docker starts (`paas-registry-fence.service`), again at boot
  and before `pctl setup` starts the registry; `pctl registry-fence status` shows it and `pctl audit` reports a
  registry running unfenced. The intake keeps access to every app's repositories (docs/threat-model.md, Review #9).
* **Backups (R9-2): the restore test checks the manifest made with the snapshot, not the live one.** 0.21.0 compared
  the restored files with the manifest in the state tree, which the console broker can write: emptied, it made the
  test report a proven restore that checked nothing; pointed at a path with `..`, it read a file outside the
  restore. Each snapshot now carries root's SHA-256 of its manifest as a tag; the test restores that snapshot, uses
  its manifest only when the digest matches and only for files inside its volumes. Upgrading: the first restore
  test after the upgrade reports "not verified" until the next `pctl backup run` (the nightly one at the latest).
* **Jobs (R9-3): a run stopped because its release was retired is `interrupted`, not `failed`.** A deploy, teardown
  or GC that retires a release stops the scheduled jobs still running on it; 0.21.0 recorded those runs as failures
  and raised `job.failed`. They are now recorded as interrupted with the reason, raise `job.interrupted`, and are
  not run again. GC now also settles a release command's outcome before it removes the container (R8-4 did this for
  teardown only).
* **Security (R9-4): the upgrade, the installer and the maintenance window no longer trust the state tree.** The
  console broker can write `/var/lib/paas`, and 0.21.0's scripts used it as root's own: a failed upgrade put back
  whatever copy of `/etc/paas` it found there (a replaced one chose the trusted release keys), the pruning of old
  copies split names on spaces (a planted name deleted a directory in the folder the upgrade was started from), and
  `install.json`, `maintenance.json` and bootstrap's `chmod` followed planted links, `net-safe-apply.sh` kept the
  netplan file its rollback installs there, and a FIFO in place of `automation.json` made every upgrade's bootstrap
  wait for ever. Copies of `/etc/paas` now live in `/var/lib/paas-upgrades` (root's only) and are put back only with
  the digest they had when made; network-change records live in `/var/lib/paas-net-changes`; every record is written
  to a fresh name and renamed, and state JSON is read without following links or waiting on FIFOs. Upgrading: copies
  made by earlier upgrades stay in `/var/lib/paas/upgrades/` (and `/var/lib/paas/net-changes/`) and are no longer
  read or pruned; they hold old secrets, so delete them once you no longer need them
  (`sudo rm -r /var/lib/paas/upgrades /var/lib/paas/net-changes`).

* **Security (R9-5): root's locks, appends and scratch files below the broker's trees.** The minutely autodeploy
  opened its lock in the run tree with `"w"` by name: a link there made it truncate any file root may write,
  database files in Docker's volumes included. The hourly host self-test wrote 16 and 64 MiB through fixed names in
  the state tree, opened with `O_TRUNC`. The job runner, the route switch and the signals cache followed links to
  create their locks, and a FIFO where root appends events or takes a lock made the watchdog, reconcile and every
  deploy wait for ever. Locks and appends now go through safefs (no links, regular files only, never blocking on
  a FIFO), the self-test makes fresh files, and the remaining small state reads are bounded. A unit test now parses
  every module and fails on a new open for writing that is not listed with a reason. Nothing to run on upgrade.
* **Safety (R9-6): an unreadable release-command ledger is no longer read as empty.** A ledger past the reader's
  bound, or a FIFO or directory in its place, read as "never ran", so a finished release command (a migration) could
  run again on a re-deploy or rollback; an unreadable release history did the same. Both now hold the step for a
  person. The ledger is compacted (newest entry per release, decisions unchanged) instead of growing for ever;
  record rotation reads only the end of a file and never through a link; the backup manifest and job histories are
  read the same way; backup, drill and import records are cut at 4 MiB. Nothing to run on upgrade.
* **Recovery (R9-7): point-in-time base backups finish on a database that keeps writing.** 0.21.0 took them with
  `pg_basebackup -X fetch`, which collects the WAL of the backup at its end; a checkpoint meanwhile could remove it,
  and the backup failed (measured from 192 MiB with steady writes, and at 1.3 GiB in the restore benchmark). Nothing
  was lost, but the nightly base stopped renewing. Base backups now stream their WAL through a temporary slot
  (`-X stream`); restore and the standby unpack it with the base, which stays usable without the archive. Nothing to
  run on upgrade; bases made by 0.21.0 and older still restore.
* **Canary: an objective of the release's own.** `canary_slo_error_rate` and `canary_slo_p95_ms` set an absolute
  5xx rate and p95 latency that a canary must keep, even when the previous release was just as bad. A breach needs
  evidence (an exact binomial test, held to p < 0.001 per look so that a canary exactly at its objective is stopped in
  under 1 % of runs, measured by `tools/bench/canary_sim.py --objective`) and retreats as a regression does. Without
  these settings nothing changes (docs/canary.md).
* **Export: `pctl export --to DIR`.** One directory with every app's configuration (the state repository as a git
  bundle, each environment's applied release), every PostgreSQL database as plain SQL with its roles, Valkey as RDB
  and every backed-up volume as tar, a manifest with SHA-256 for every file, and a statement of where this server's
  data lives and where copies go. Secrets stay encrypted; the keys are only in the recovery kit (docs/export.md).
* **Audit: every event also goes to the systemd journal, and `pctl events export` reads it back with its sender.**
  events.jsonl is in the tree the console broker can write; journald adds the sending process, user and unit, which
  a sender cannot set. The export (admin) lists each event with its source and reports events only the file has
  (added afterwards) and events only the journal has (removed from the file) (docs/audit.md). Nothing to run on
  upgrade; the journal copy starts with the first event after it.
* **Benchmarks: the Docker guard's cost and point-in-time restore times.** `tools/bench/guard_overhead.py` and
  `tools/bench/pitr_restore.py`, with their method and first numbers in docs/benchmarks.md (taken in a sandbox, not
  on a production server).
* **Crypto posture: TLS is measured from the server's side.** `pctl crypto` used the host's own `openssl s_client`,
  which describes that client (Ubuntu 24.04's OpenSSL 3.0 never offers a post-quantum group). It now sends the
  ClientHello a current browser sends and reads the group Bridge picks (`pctl/tlsprobe.py`, no cryptography of its
  own). Measured: Bridge's unchanged TLS code agrees on X25519 on Ubuntu 24.04 and on X25519MLKEM768 on Ubuntu
  26.04; the pinned Caddy agrees on X25519MLKEM768. docs/crypto.md has a post-quantum migration plan per channel.
* **Found by the release gate (round 1), fixed before release (R9-8, R9-9).** The freeze imported `safefs` at the
  top of `console.py`, and Bridge's front, which its unit runs as `python3 -I` from a link, could not start on any
  installation; a test now runs every such entry point the way its unit does, the install test asks Bridge for its
  page, and an upgrade goes back if Bridge stops answering. The upgrade replaced pctl's modules one by one while the
  minutely timers kept firing, so a run in between mixed two versions (a `paas-jobs` run failed); the upgrade now
  holds the timers until it ends. A unit test of the TLS probe used a server setting that Debian 12's Python 3.11
  does not have; it now uses that Python's defaults, which are the same classical server.

## 0.21.0

A third adversarial review of the trusted core with the broker assumed taken over (docs/threat-model.md, Review #8),
and the recovery paths (release command, rollback, point-in-time restore, standby promotion) made to act only on
what they can prove. Fifteen findings, each reproduced on 0.20.0 and covered by a test that fails there.
Upgrading: nothing to run first. The first reconcile after the upgrade clones the state repository again into
`/var/lib/paas-git/repo`; the old checkout `/var/lib/paas/repo` is no longer used (an info finding says it can be
removed).

* **Security, critical (R8-11): root no longer runs git in repositories the broker can write.** Reconcile, the
  build worker and autodeploy ran git in `/var/lib/paas/repo`, `/var/lib/paas/autodeploy/src` and temporary clones
  under `/run/paas`. git runs programs a repository's own config names (`core.fsmonitor`,
  `core.alternateRefsCommand`, `gpg.ssh.program`, `core.askPass`): one line written by a taken-over broker ran a
  program as root outside every sandbox (reproduced: `tests/realistic/git_trust_e2e.py`, 0/4 on 0.20). Root's
  repositories now live in `/var/lib/paas-git`, root's git refuses any repository or local remote below a tree the
  broker can write, and temporary clones use root's own `/tmp`. (pctl/gittrust.py)
* **Security, critical (R8-1): job and release-command overrides.** Their per-run Compose override was written to
  `/run/paas/jobs` and read back by name; a broker that swapped it in between (it won 10 of 10 real races) chose the
  job's mounts and entrypoint. Overrides are rendered into root's private staging folder, and Compose run as root
  refuses any file outside one. (`tests/realistic/apex_boundary_e2e.py`)
* **Security: teardown without Compose (R8-2).** `docker compose down` ran lifecycle hooks from a broker-writable
  `compose.json`, and a hook may be privileged. Releases are now retired by label: stop, remove, then networks.
* **Security: the Docker guard pins what it checked (R8-3).** A request is forwarded to the container id the guard
  inspected, so a container renamed in between is never reached; a missing container is refused (404).
* **Security: writes in broker trees without following links, race-free (R8-12).** Each directory is opened from the
  last with `O_NOFOLLOW`; the build tree `/var/lib/paas-build`, which had no check, is covered: records, logs,
  archives, known_hosts, the worker lock. (pctl/safefs.py)
* **Security: signature checks count only an SSH signature in the commit header (R8-13).** A PGP-signed commit with
  the SSH marker in its message was "allowed signer" once its key sat in the broker-writable keyring. Only
  ssh-keygen's verdict naming an allowed principal counts now.
* **Security: root's own record of the applied commit (R8-14).** It was read from the state tree, so a broker could
  mark an unsigned head "already applied" and reconcile skipped its signature check. Root keeps it below
  `/var/lib/paas-git`; the first run after the upgrade checks the head's signature once.
* **Root's readers neither hang nor crash on planted state (R8-15).** A FIFO or a device link where root reads its
  state blocked the watchdog forever, and deeply nested JSON crashed it; files are now opened without blocking,
  must be regular and at most 64 MiB, and too deep counts as unreadable. Every Python entry point runs isolated and
  every unit with its home in the state tree points Docker's client at `/etc/paas/docker`.
* **Release command outcome before removal (R8-4).** Exit code, out of memory and time-out reach the ledger before
  the container is removed; time-out, OOM, 137 and 143 are "interrupted" and hold for a person instead of counting
  as a failure a redeploy would repeat. (docs/jobs.md)
* **Rollback: unknown is not none (R8-5).** A database binding the target release had that cannot be measured now
  is "unknown" (held, or confirmed by a person), no longer "no database". (docs/rollback.md)
* **Point-in-time restore (R8-6).** No copy-back while an earlier replace is pending or unsettled; journals are
  created exclusively and fsynced. On 0.20 a second restore replaced the live database and lost the first journal.
  (docs/pitr.md)
* **Standby (R8-7 .. R8-10).** Promote restarts a recovering engine that vanished (instead of pointing at `warm`,
  which refuses), reports four readiness levels and says "promoted" only when applications are up, never starts a
  second engine on a data volume another container mounts, and supports fencing: a fence command (STONITH, run
  first, failure stops promote) and a lease that makes a primary cut off from its standby fence itself. Neither is
  proof of exclusive writes against a frozen primary; docs/standby.md says what each covers.
* **Engineering register.** `release/register.json` lists every item of the 1.0 programme with its status and
  evidence; `tools/register.py check` refuses a register that drops an item or marks one verified without evidence,
  and the release gate runs it.

## 0.20.0

A second adversarial review of the trusted core, assuming the Bridge broker is taken over (docs/threat-model.md,
Review #7), and every recovery path made to prove its postconditions. Upgrading servers: run
`pctl docker-guard check` and `pctl service check` first; both list what the stricter rules would refuse.

* **Security, critical (R7-1): root no longer runs release files the broker can write.** The watchdog's revive,
  boot and the job runner ran `docker compose` with `compose.json` and `override.json` from the release folder,
  which the broker can write, and trusted the stored list of host folders. A taken-over broker could make the next
  revive start an app privileged, in the host's PID namespace, with `/` mounted (reproduced on Docker 29.9). Root
  now renders both files itself from the checked release into a root-only folder (`/run/paas-exec`) and re-derives
  host mounts from policy; a release that asks for more than policy grants is not revived and says why.
  (`tests/realistic/broker_tamper_e2e.py`)
* **Root writes no file through a link (R7-2)** in `/var/lib/paas` or `/run/paas`.
* **Service records are checked, not trusted (R7-3).** A record whose image, address, names or limits differ from
  what pctl would have written is refused. New: `pctl service check`. (docs/services.md)
* **Point-in-time resume reports what the catalog shows (R7-4).** It reads the catalog back after acting and keeps
  an "unsettled" journal (critical finding) instead of reporting success; a journal naming another service's
  database is refused; `resume --discard-journal`; settled journals are kept. (docs/pitr.md)
* **Release command (R7-5).** `rerun`/`done` are decided under the lock and refused while the command runs; each run
  records its container, pid and boot, and the container's exit code settles a run whose pctl was killed (the
  container is no longer started with `--rm`, which lost it). (docs/jobs.md)
* **Environment clone reseals secrets (R7-6).** `--secrets copy` produced a file the new environment refused to
  open; secrets are now resealed to the new environment and checked by decryption, live-looking credentials are
  named in the review, and `--drop-secret KEY` leaves keys out. (docs/environments.md)
* **Standby promotion is journaled and resumable (R7-7).** After a promotion the warm timer could start a second
  PostgreSQL on the promoted data; promote now turns it off, holds its lock, and warm refuses. A promotion that
  stops half way resumes from the first step not done; a database counts as promoted only when it says so.
  (docs/standby.md)
* **Canary statistics measured.** `tools/bench/canary_sim.py` simulates canaries through the real test: false
  alarms stay under 1 % despite the repeated looks, so the test is unchanged; results in docs/canary.md.
* **Release gate.** The differential signature tests are required (a missing reference implementation fails).

## 0.19.0

An adversarial review of the trusted core (docs/threat-model.md, Review #6). Upgrading servers: run
`pctl docker-guard check` first; it lists any existing container the stricter guard would refuse.

* **Security, critical (R6-1): the Docker guard reads a body the way Docker does.** Docker matches JSON keys without
  regard to case; the guard did not, so `"hostconfig": {"privileged": true}` slipped past it. Reaching this needed
  a process allowed to use the guard (the Bridge broker) to be taken over first. Bodies of create, update, exec,
  volume and network requests are now rebuilt into one canonical form, checked, and only that form reaches dockerd;
  two spellings of one field, non-ASCII keys and unknown fields with a value are refused. (docs/docker-guard.md)
* **Docker guard: links, existing containers, strict heads.** A bind source with a symbolic link anywhere in its path
  is refused (R6-2). Start, exec, attach, copying files and export are checked against the container they name, so
  a container made outside the policy cannot be started or entered through the guard (R6-3). Request heads must be
  strict HTTP/1.x (no bare LF), inspect errors refuse, remote build contexts and URL imports are refused, and at most
  192 connections are relayed at once. New: `pctl docker-guard check`.
* **A release's command runs once (R6-5).** A ledger records each release command: a rollback, a redeploy or
  reconcile never runs a finished migration again, and one cut off while running holds the deploy until a person
  says `pctl release-step APP ENV rerun` or `done`. (docs/jobs.md)
* **Automatic rollbacks are integrity first (R6-7).** When the database state cannot be compared, the watchdog now
  holds instead of rolling back, and says why. `recovery = "availability"` in an environment keeps the old rule.
  A person's rollback is unchanged. (docs/rollback.md)
* **Canary releases and the database (R6-6).** A promoted canary records the database state, so later rollbacks
  can compare; a retreat reports when the canary's migrations changed the schema the previous release now uses.
* **Canary errors judged by an exact test (R6-8).** The 5xx rule is a one-sided binomial test against the previous
  release (p < 0.01) and works at any traffic size: 10 failures in 10 requests is a regression, no longer "too few
  requests". (docs/canary.md)
* **Point-in-time replace survives a crash (R6-9).** `pitr restore --replace` keeps a durable journal; a replace cut
  off midway is finished or undone by the next watchdog run, and Doctor reports one it cannot settle.
  `pctl service pitr NAME resume`. (docs/pitr.md)
* **Warm standby: no split brain the standby can see (R6-10).** The heartbeat's age no longer trusts the primary's
  clock alone; promote refuses while the primary's public names still answer with a Patuvra release; promote
  revokes the primary's shipping key, and the old primary reports that as a critical Doctor finding.
  (docs/standby.md)
* **Crypto verified against outside vectors (R6-11).** The passkey and sign-in verifiers pass 1,732 Project Wycheproof
  vectors (ECDSA P-256, Ed25519, RSA 2048-4096) with no mismatch, agree with pyca/cryptography on random and mutated
  inputs, and the CBOR decoder survives a fuzzer; all three now run in the unit suite. (docs/crypto.md)
* **Release gate.** The VM gate now also runs the guard's adversarial checks against the test server's real dockerd
  under systemd, and `pctl docker-guard check` on a fresh install.
* Docker guard: the files a Supabase-compatible stack mounts from `/run/paas/svc/<name>` are allowed. 0.18.0
  refused to re-create such a stack (its gateway, auth, REST, storage and TLS parts); servers on 0.18.0 can add
  `bind_roots = ["/run/paas/svc"]` under `[docker_guard]` in platform.toml until they upgrade.
* Release files made on Windows are now byte for byte the ones made on Linux (`tools/release/attest.py`: LF line
  ends in SHA256SUMS, "/" paths in the SBOM).

## 0.18.0 (2026-12-11)

* **Warm standby.** `pctl standby pair` on this server and `pctl standby accept` on a second one: every minute the
  databases' WAL, every 15 minutes the app volumes, images, configuration and state go over SSH to a write-only
  endpoint (pinned host key, pinned source address). The standby keeps each PostgreSQL service replaying, read-only,
  and `pctl standby promote --confirm PROMOTE` takes over in minutes with at most about a minute of writes lost. It
  refuses while the primary is still heard from. Doctor reports a standby that falls behind. (docs/standby.md)
* **Point-in-time recovery for PostgreSQL.** `pctl service pitr main on` archives every WAL segment (at most about a
  minute behind) and takes nightly base backups into a volume of its own that also rides the nightly host backup.
  `pctl service pitr main restore --to 2026-12-11T20:15:00Z` rebuilds the service as it was at that second in a
  throw-away engine with no network, proves it, and only when asked copies one database back, beside the live one
  or in its place with the current one kept. Bridge shows the window. (docs/pitr.md)
* **Clone an environment.** `pctl env clone shop production staging [--data] [--secrets copy]`, or Settings > Clone
  environment in Bridge: a new environment with the same settings, private by default under its own host name, its own
  databases and roles. Secrets only when asked (the same ciphertext, nothing decrypted). With `--data` its databases
  and volumes start as copies of the source's, once, when its first release creates them; a seed never writes into
  existing data and switches the copy's database schedules off. A signed commit on a standalone server, otherwise the
  files and diff to commit. (docs/environments.md)
* **Bring an app over from Fly.io, Render, Heroku, Dokku, Kamal, Railway or Netlify.** Launch reads the deploy file
  the repository already has (fly.toml, render.yaml, app.json + Procfile, config/deploy.yml, railway.json/toml,
  netlify.toml) and carries over the port, health check, start, build and release commands, workers, cron jobs,
  instance counts, memory, volumes, domains, plain variables, secret names and databases (as bound services). It
  shows what carries over, what changes and what is left out before anything is written. `pctl convert PATH`.
  (docs/migrate.md)
* **Replicas.** `replicas = 3` in an environment runs three copies of the routed service behind the edge (least
  connections, a copy that refuses connections is skipped for 10 s, requests retried on another copy). Deploys,
  canaries, capacity admission, the watchdog and Doctor count every copy; the live route files keep switches and
  re-addressing reload-free. (docs/replicas.md)
* **Release command.** `[release] command = ["npx", "prisma", "migrate", "deploy"]` runs once for every new release,
  on its own image with its secrets and limits, after the images are on the host and before anything starts or
  traffic moves. A failure starts nothing, keeps the previous release serving and marks the release failed, with the
  output in its history. (docs/jobs.md, "Release command")
* **Workers on the same image.** `[autodeploy] also = ["worker"]` puts each new image into the other services that run
  it (a Procfile's worker, a queue consumer), in the same signed state commit and in previews.
* **Per-app access.** An account can be limited to some apps, each with its own role (`pctl users apps
  kim@example.com shop=deploy blog=read`, or Access > People > Limit to some apps). A limited account sees its apps
  and nothing else of the server; the broker checks the limit on every request and refuses anything not on a short
  list of app pages and actions. (docs/team.md)
* **Prometheus / OpenMetrics export.** A snapshot every minute: host, every live release and container, the edge's
  golden signals per release, deploys, jobs, canaries, the Docker guard, backups and Doctor. It is served on
  127.0.0.1:9464 by an unprivileged socket-activated server (opt-in), copied to node_exporter's textfile directory
  if asked, or printed by `pctl metrics export`. Starter alert rules in docs/metrics-export.md.
* **Canary releases judged on evidence.** `strategy = "canary"` sends a sticky share of real traffic to a new
  release (`canary_steps = [10, 50]`), compares it every 30 seconds with the release it would replace (5xx rate and
  p95 from the edge's own access log) and steps up, promotes, or retreats on its own. A regression or unhealthy
  containers retreat at once; thin evidence is marked as such; every step's evidence stays in the history.
  `pctl canary status|promote|abort`, a canary card in Bridge, `paas_canary=always` to opt in. (docs/canary.md)
* **Docker guard.** Every Docker request of the platform now passes a policy proxy with a fixed floor that no
  configuration, signed state or Bridge action can lower: no privileged containers, host namespaces, devices,
  unconfined security profiles, host paths outside the directories the platform renders or platform.toml grants,
  bind-backed volumes, ports published beyond loopback, swarm, plugins or BuildKit sessions. Refusals answer 403
  with the reason and Doctor reports them as high. `pctl docker-guard status`. (docs/docker-guard.md)
* **The Bridge broker can no longer reach host root.** Its unit mounts the guard over `/run/docker.sock`, hides
  containerd and systemd's bus, and runs with `ProtectSystem=strict`; its systemctl and systemd-run calls go
  through `paas-hostctl`, which runs only a short list (threat model R4-1).
* **Scheduled jobs.** `[jobs.NAME]` in an app's `paas.toml` runs a command on a cron schedule (five fields or
  `@daily` and friends, any IANA time zone), in the environments it names, never in previews. Jobs are part of the
  release: signed and reviewed with it, run on the live release's image digest with its secrets, network and limits,
  and brought back by a rollback. The command is a list of arguments and no shell interprets it. A run that is
  still going is never started twice (`skipped`), a run past its `timeout` is stopped, and every slot is recorded:
  ok, failed, timeout, skipped, or missed while the server was down (`catch_up = true` runs the newest missed slot
  once). `job.failed` and `job.missed` reach notifications. `pctl jobs list|history|run`, Bridge > an environment >
  Jobs (with Run now for deploy sessions, the job's name typed), `GET /api/jobs`, `POST /api/jobs/run`.
  `paas-jobs.timer` ticks every minute and starts each run as its own systemd unit. docs/jobs.md.
* A job's container carries its release's labels but is not one of its services: health, container counts,
  revival and drift ignore it (`containers(..., jobs=False)`); tearing a release down stops its jobs.
* Single sign-on: `--allow-unverified-email` now only lets an address open the invitation sent to it. Linking an
  existing account or joining by domain needs the provider's own `email_verified` (or Entra's `xms_edov`), so a
  self-service directory cannot take over the owner's account by registering its address.
* Rollbacks: a migration ledger with the same number of entries but different contents is reported as "rewritten",
  no longer as "applied since: 0", and a ledger table that disappeared is reported as a change.
* The README and docs/product.md quote the measured memory (267 MB with the Docker engine, 115 MB without, Ubuntu
  24.04, one app, release evidence 0.17.0) instead of an estimate.
* Timer memory: each platform timer records the memory peak of its own run from its cgroup before systemd drops
  the unit's accounting, so `tools/bench/footprint.py` and the release evidence report them (they were empty in
  0.17.0). docs/footprint.md.
* Fixed: `tools/release/attest.py` on Windows computed another tree digest for an exported tree (paths with
  `\`), so it refused the release evidence; paths are now always written with "/".

## 0.17.0 (2026-12-11)
* **Builds without a Dockerfile.** A server build of a commit with no Dockerfile is built from a recipe: Next.js,
  Nuxt, SvelteKit, Astro, React Router and Remix, NestJS, Angular, Vite and other Node.js apps (npm, pnpm, Yarn,
  Bun), Django, FastAPI, Flask and other Python apps (uv, Poetry, pip), Go, Rust and static sites. The recipe reads
  files and never runs them, and writes an ordinary Dockerfile: every base image pinned by digest, dependencies
  installed from the lockfile in frozen mode, development dependencies left behind, the app run as uid 10001 with
  a health probe that works in its image. The Dockerfile is in the build log, in Bridge > Launch and in
  `pctl build recipe APP`; `--eject DIR` writes it for the repository to take over. `builder = "auto"` (the
  default) keeps building a repository's own Dockerfile; `[autodeploy.recipe]` sets the start or build command.
  docs/recipes.md.
* Bridge > Launch proposes a build on this server for a public repository without a Dockerfile, and shows the
  recipe, its evidence and the Dockerfile it writes. `pctl init` writes that Dockerfile into the repository
  instead of the old, unpinned templates, which are gone.
* `tools/recipes/pins.py` shows which pinned base images and tools are behind (`--write` updates them).
* **Repositories on any Git host.** `[autodeploy] repo` takes a repository on GitLab, Gitea, Forgejo, Codeberg,
  Bitbucket or any Git server: public over https, private over SSH with a read-only ed25519 deploy key that belongs
  to that one app. `pctl repo connect APP URL` (and Bridge > Launch) makes the key, says where to add it on that
  host, and pins the host's SSH key in a list of its own: the published keys of GitHub, GitLab and Bitbucket ship
  with Patuvra, Codeberg's are checked against its published fingerprints, and any other host is trusted only
  after an admin compares its fingerprint. Every fetch uses only that key and those host keys, without an agent or
  user SSH config. `pctl repo key|check|trust|forget-key` manage them. Links in Bridge go to the right host.
  docs/repositories.md.
* Bridge > Launch reads public repositories from any host (still only public addresses, now also without
  following redirects) and private ones over SSH, and builds them on this server.

* **Team accounts.** Bridge has accounts with their own role (read, deploy, admin), invitations by link, and three
  ways to sign in: passkeys (WebAuthn, phishing-resistant, up to 10 per person), single sign-on with any OpenID
  Connect provider (Google Workspace, Microsoft Entra ID, Okta, Keycloak, Authentik, Zitadel and others), and a
  password with a one-time code. Access > People invites, changes roles, resets a lost sign-in, turns accounts
  off and removes them; Access > Your account adds passkeys and changes the password; sessions show who holds them
  and every change is an event. `pctl users` does the same on the server. docs/team.md.
* Single sign-on uses the authorization code flow with PKCE, a nonce and state bound to one sign-in, and ID tokens
  checked against the provider's keys (RS256, ES256, EdDSA). An identity opens an account only when it is already
  linked, follows an invitation, or has a verified address at one of the organisation's domains (for Google, a
  Workspace account of that domain); `--join-role` lets the organisation's people join without an invitation. An
  address alone never takes over an account that signs in another way.
* Passkeys, signatures, CBOR and the QR code for authenticator apps are implemented with the Python standard library
  and checked against OpenSSL and a software authenticator in the tests. Every kind of sign-in shares the existing
  limits per address and overall.
* The owner's password and code from earlier versions keep working: that sign-in becomes the account `owner`, with
  the email address set by `pctl users set owner --email ...`.
* Bitbucket's SSH host moved to `ssh.bitbucket.org` on 2026-12-10 (same host keys); `git@bitbucket.org:` addresses
  are rewritten to it.

* **Rollbacks know your database.** Each deploy records the schema of every PostgreSQL database it is bound to and
  the migration ledgers it finds (Prisma, Django, Alembic, Rails, golang-migrate, Knex, Drizzle, Flyway, Sequelize,
  TypeORM, `pctl service migrate`). A rollback to a release that ran on another schema names what changed and
  waits for a person (`--schema-changed-ok`, or the box in Bridge); the watchdog holds instead of rolling back on
  its own and alerts (`rollback.held`). A release that fails after migrating is reported (`deploy.schema_changed`).
  docs/rollback.md.
* **Security: the console's broker no longer takes the front's word for where a request came from.** The
  unprivileged front passes the visitor's connection itself; the broker reads the listener and the WireGuard peer
  address from the kernel. Before, a front that had been taken over could have claimed an admin device's address.
  docs/threat-model.md, review #3.
* Who may run which `pctl` command, action and flag is decided in one table before anything runs; anything not
  listed needs admin (`pctl mcp` treated unknown subcommands as read).
* Fixed: an upgrade that failed and went back left `/etc/paas` as the newer version had changed it. Going back now
  restores it exactly as it was before the upgrade; what the failed version left is kept beside the copy.
* **A release gate on real machines.** `poc/release-gate.sh` runs, on fresh VMs against one exact tree: the
  installation on Ubuntu 24.04 and Debian 12, the acceptance suite (now T01-T38), the fault matrix judged against
  what each failure is promised, a reboot, and an upgrade from the previous release of a server in use, under load,
  including a failed upgrade that has to go back. The outcome is `release/evidence/<version>.json`, bound to the tree
  by a digest; the publication check refuses a release without it. docs/release-gate.md.
* `tools/bench/footprint.py` measures the platform's own memory (PSS per component: Docker, the proxy, the
  platform's services; apps reported apart), the same way every time; the release gate records it on a fresh
  install. docs/footprint.md.
* `pctl report` prints what a bug or beta report needs to know about a server (system, kernel, virtualisation,
  memory, Docker, build and edge setup, counts of apps, services and findings) and nothing that identifies it.
  The beta programme and its "Beta report" issue form: docs/beta.md.
* The command line moved from pctl.py into cli.py and the table of who may run what into roles.py; every name
  stays available from pctl.py and the commands, options and help texts are unchanged.
* **Signed, reproducible release files.** `tools/release/attest.py` makes, from a signed tag and without the network,
  the source archive, a CycloneDX SBOM of everything an installation runs or fetches (each pinned image with its
  digest, restic and age with their SHA-256, the unpinned system packages marked as such), the release gate's
  evidence and an in-toto/SLSA provenance statement, byte for byte the same on any machine; the maintainer signs
  their checksums with the release key and `tools/release/verify.sh` checks them. Release keys may carry
  `valid-after`/`valid-before`; the rotation policy, a standby key and the steps after a compromise are in
  docs/release-keys.md.
* The documentation was checked against the code: docs/architecture.md describes the platform as it is now, and a
  test keeps every link working and every `pctl` command a page names real.
* **What 1.0 will promise.** docs/interfaces.md now says what "stable", "additive", "experimental" and "internal"
  each guarantee, which upgrade paths are tested, that everything Patuvra writes stays readable across 1.x, and what
  is not covered. The 0.17 interfaces are listed, and a test keeps every row's stability one the promise defines.
* Fixed (found by the release gate): stopping Docker also stopped `paas-routes`, and starting Docker did not bring
  it back, so a container that restarted on a new address kept a stale route until the next watchdog pass. The
  watcher now stays up and reconnects to Docker by itself.
* Fixed: `tools/release/attest.py` needed Python 3.11.4 or later; it now unpacks with the same refusals on Debian 12's
  Python 3.11.2 (found by the release gate).
* Fixed: when no terminal reads stderr (scripts, CI, agents), a refused command's JSON error line now carries its
  hint, such as `--schema-changed-ok` for a held rollback.
* Fixed (found by the release gate): a restic process that died while holding a lock blocked every later backup,
  restore and drill until someone ran `restic unlock` by hand. The nightly backup now clears such stale locks first
  (never a live one), and every restic command Patuvra runs waits up to 5 minutes for another one's lock instead of
  failing at once.
* While Docker is stopped (not restarted), an app that writes to stdout pauses once its 64 KB log pipe is full and
  resumes when Docker is back, a documented limit of Docker's live-restore. The fault matrix now promises exactly
  that for a stopped daemon (the proxy loses nothing), and docs/architecture.md says so.
* `pctl guide` and the installer's last message give the exact command that switches automation on, with the
  directory the server was installed from; `install.sh --finish` says which command fixes what it refuses.

## 0.16.5 (2026-12-11)
* Fixed: after a reboot, an app whose `/` answers with a 4xx status through the front door (a media server, an
  API) was reported as "not serving" in the boot story, although it was up. The check read the release header
  from successful answers only; it now reads it from every answer the app itself gives.

## 0.16.4 (2026-12-11)
* Fixed: `pctl plan` listed an environment switched off in Git (`enabled = false`) as a deploy, although reconcile
  skips it. It now shows `none` with `skipped: switched off`.
* The unit tests pass without root again, as the README says (11 failed as an ordinary user): a parser sandbox
  outside `/run` for non-root callers, the signing-key scan looks blind only when it would search `/root`, and the
  two tests that need root to mean anything skip without it.

## 0.16.3 (2026-12-11)
* **`pctl setup --move-signer`.** A server that signs its desired state with another key on the host (a test key,
  an earlier setup) moves to the standalone key `/etc/paas/keys/state-signing` (`platform-host`): one commit signed
  by the new key records the change, then the old key leaves `allowed_signers` (the previous file is kept as
  `allowed_signers.before-move`). Nothing else in the setup runs.
* Doctor: the standalone setup's own key is no longer a medium finding. When the repository and its key are this
  server's by choice, Doctor says so once, as information, with the trade-off; any other key on the host stays a
  medium finding and now names the command that fixes it. Readiness still lists signing off the host as missing.

## 0.16.2 (2026-12-11)
* **Turn remote MCP on and off from Bridge.** Access > AI clients has **Turn on** (host name, at most read or
  read and propose) and **Turn off** for admins, doing what `pctl mcp remote on/off` does, including the tunnel
  route when Cloudflare is connected. The sign-in address is the Bridge address you use, and must be one this
  console answers on. The console picks up the new host at once, without a restart.
* Fixed: the connection key form's fields were unstyled.

## 0.16.1 (2026-12-10), the first public release
* **`pctl mcp remote on` routes the MCP host itself** when the Cloudflare integration is connected and the
  tunnel runs from its token: the name goes into the tunnel just before the rule that would otherwise answer for
  it, every other rule and setting is kept, and a proxied DNS record is created only when neither a record nor a
  wildcard already points at the tunnel. Everything is checked before the first write; a name routed elsewhere
  is refused. `remote off` removes the route; `--no-route` leaves it to you.
* **One-command install:** `curl -fsSL https://psychevus.com/patuvra/get.sh | sudo bash -s -- --domain example.com`.
  `get.sh` clones the repository, picks the newest release, verifies its signature against the release keys it
  carries and runs `install.sh` from that tag; an unverified release is refused. docs/install.md.
* README with screenshots of Bridge, rendered from demo fixtures (`tests/browser/fixtures/demo`, apps shop, status
  and blog on example.com; `tests/browser/demo_fixtures.py` fills in live traffic, resource history and the clock).
  `mock_console.js --now` fixes the page's clock.
* Repository checks for the public repository: unit tests, hygiene, shell scripts and every Bridge page
  (`.github/workflows/tests.yml`), CodeQL, issue forms, CODEOWNERS, SUPPORT.md, Dependabot for the actions.
  Social preview and a dark-background mark in `docs/brand/`.
* **New identity: the deployable p.** A bold p with a diagonal seam and a live lime module replaces the keystone
  arch: mark, lockups, app icon and favicon in `docs/brand/assets/`, the brand guide in docs/brand/patuvra.md.
  Bridge follows it: night and off-white with live lime for what is live, primary or selected (dark olive in the
  light theme), Inter as `bridge-sans.woff2` in place of Geist, the new mark in the rail and on the sign-in
  screen. README screenshots and the social preview re-rendered.

## 0.16.0 (2026-12-10)
* **Remote MCP, with sign-in through Bridge.** AI clients on any machine (claude.ai, Claude Code, ChatGPT, Cursor,
  VS Code) connect to `https://<mcp-name>/mcp` and get the same tools as `pctl mcp`. The client opens Bridge, a person
  approves it with **Read only** or **Read and propose**, and it appears under Access > AI clients, where it can be
  disconnected at once. OAuth 2.1 as the MCP authorization specification (2026-07-28) asks: protected resource and
  authorization server metadata, client ID metadata documents and dynamic registration, PKCE S256, resource
  indicators, `iss` in the response; tokens are stored hashed, refresh tokens rotate and reuse ends the grant. Both
  the current protocol and the `initialize` handshake are served; checked with the official MCP Python SDK
  (`tests/interop/mcp_sdk.py`). Off until `sudo pctl mcp remote on --host ... --bridge ...`; connection keys for
  header-only clients (`pctl mcp key`). docs/mcp.md.
* **Waiting for you.** A rollback that an AI client or Ask Bridge prepared now shows on every Bridge page until a
  person rolls back or dismisses it.
* **Bridge pages in the new design.** Applications shows each environment's requests over the last 30 minutes
  (sparkline, rate, server errors). An app's overview opens on a 30-minute request chart with requests now, server
  errors, the slowest 5% and memory against its limit. Activity opens on a 24-hour strip of what happened per hour.
  Doctor opens on one sentence, every finding as a mark on a tape (click one to open it) and the first step of the
  most pressing finding. Platform, Situation and Recovery keep a row of their sections under the top bar that marks
  the section being read. Fixed: the requests column showed "null" next to an environment without errors.

## 0.15.0 (2026-12-10)
* **Ask Bridge answers with the provider you connect; the model on the server is gone.** Integrations > Assistant
  offers Claude, Gemini and ChatGPT as presets (fixed endpoint, so a key only goes to its provider) plus Other for any
  OpenAI-compatible endpoint, a model server you run included. The model is picked from the provider's own list when
  none is named. Connecting a provider switches Ask on; without one the Ask panel shows how to connect it. The
  on-server engine of 0.14.0 (llama.cpp with Gemma 4 E4B, `pctl ask setup`/`remove`, `paas-ask.service`) is removed:
  it was slow on a CPU and needed about 5 GB of disk and 3 to 4 GB of memory. Upgrading stops it and deletes its
  units, `/var/lib/paas-ask` and `/etc/paas/ask.key`; an engine setting of `local` reads as off until a provider is
  connected. OpenAI gets `max_completion_tokens` and its default temperature.

## 0.14.0 (2026-12-10)
* **Ask Bridge.** Ask about your server in Bridge (press `a`) or with `pctl ask`, in English or Persian. Answers
  come from a model on your own server by default (Gemma 4 E4B in llama.cpp, CPU only, set up with
  `sudo pctl ask setup`, pinned by SHA-256), started on the first question and stopped when idle or when a build
  needs the memory. A cloud model (Gemini or any OpenAI-compatible endpoint) is an opt-in integration with a
  privacy note, and falls back to the local one. It reads only, marks every tool result as untrusted, and can at
  most prepare a rollback that a person confirms in Bridge or with `sudo pctl confirm`. Questions are not logged
  (docs/ask-bridge.md). From the first live install: setup leaves the runtime readable by the service's own user
  and installs libgomp1 when it is missing, and the doctor's memory-budget check does not count the model as a
  workload outside the platform.
* **Bridge, redesigned.** A quiet dark panel by default (light on request): one face, Geist, subset to 16 KB as
  `bridge-sans.woff2` (replaces Bridge Display); hairline edges; colour kept for state. A slim rail with every page
  in reach, and pages that use the whole width. The Overview leads with **live traffic**: requests flow from
  visitors through the tunnel, the front door and the proxy into one stream per app environment, each as wide as
  its last minute of traffic, with errors and p95; then the server in one strip, a card per app with its requests
  over the last 30 minutes, and a right column for what needs a look and what just happened. The request-path
  explainer moved to Platform. Overview transfer: about 101 KB of the 120 KB budget.
* **`GET /api/traffic`.** Requests and 5xx errors per minute for every routed app environment, read from the
  proxy's own access log through the same per-minute store as release signals (`intel.traffic`).
* **A paused autodeploy stays paused.** An upgrade's bootstrap enabled `paas-autodeploy.timer` and `.path` again
  although the owner had paused autodeploy (found in the first live upgrade to 0.13.0; doctor reported it as high).
  Bootstrap now reads the pauses before it enables them, and `pctl automation pause autodeploy` also holds the
  upload trigger (`paas-autodeploy.path`), not only the timer.

## 0.13.0 (2026-12-10)
* **Moving an existing installation onto this repository.** `host/migrate-id.sh OLD [--apply] [--back]` renames
  what carries the install-path identifier (control-plane folders and links, unit paths, the AI operations account
  with its home, keys and SSH limits, the key-only login drop-in, the sudoers rule, the audit watches). It shows the
  changes first, keeps a copy of every file it touches, checks sudo and sshd before they are used and puts the SSH
  files back when sshd refuses them. `install.sh --upgrade --from COMMIT` names the commit an installation from
  another tree runs, so a failed upgrade goes back to it. `poc/migrate-rehearsal.sh` rehearses the whole move in
  the install-test VM: old code installed as on the live server, three apps, the move, the upgrade, a deploy, and
  the way back (docs/upgrade.md).
* **Bridge and the stories say who and what in words.** Event titles, release details and the server's stories no
  longer show raw ids: "mcp:admin" is "admin over MCP", a console session is "a Bridge session", "rollback:manual"
  is "from the command line", a failed stage is "the health check", "128m" is "128 MB", seconds are rounded, "->"
  is "→" and repeats are "×3". The same tables live in `pctl/words.py` and `console/app.js`. Dates in titles and
  release details are 24-hour; the releases timeline names who did something once; image digests show as
  name@digest without the registry path and no longer break inside the digest; the session clock sits on its own
  line in the sidebar; the disk chart is called "Disk used"; findings about the server itself no longer repeat
  "this server" on the Overview.
* **Publishing from a fresh history** (docs/publishing.md): `tools/publish/fresh-history.sh` builds the public
  repository as one commit of a reviewed ref and checks it (hygiene scan, release gate, unit tests) without pushing.
  `tools/publish/hygiene.py` finds key material, tokens, public addresses, personal e-mail addresses and home
  folders, plus the words of a deny file kept outside the repository; a unit test keeps the working tree clean.
* **Debian 12 is supported** next to Ubuntu 24.04 (x86_64). The installer, bootstrap and preflight share one list of
  supported systems (`host/os.sh`); Docker comes from Docker's Debian repository (same pinned key). On Debian the
  installer also turns on daily security updates and reads SSH failures for fail2ban from the journal. Container
  builds run unconfined there instead of with the Ubuntu AppArmor profile (Debian 12 does not restrict user
  namespaces). The OS-updates dependency follows the system (deb.debian.org). Python 3.11 is the floor now, checked
  by a unit test. `PAAS_POC_OS=debian12 poc/install-test.sh` runs the whole install test on Debian 12.
* **Build VM on a fresh Ubuntu:** the build VM could not resolve names when the host's `/etc/resolv.conf` points at
  systemd-resolved's stub (127.0.0.53, the Ubuntu 24.04 default), so its base was never prepared. QEMU forwards the
  guest's lookups to exactly those servers; the build VM's firewall now lets port 53 through to them, and to nothing
  else on the host or private ranges. IPv6 site-local (fec0::/10) is dropped too. Found by the install test on a
  fresh VM; servers whose resolv.conf names public resolvers were not affected.
* Bridge: opening Launch again after a finished launch starts a new one instead of showing the old result.
* **Automatic deploys and reconcile no longer collide** on the local state repository: autodeploy now syncs it under
  pctl's own lock. Both run every minute; when they met, git's index.lock failed the reconcile run and the hourly
  audit reported a "Background job 'reconcile' failed" finding that was not real (install test round 13).
* Bridge on a fresh server: charts with a single reading say when it was taken instead of drawing a dot in a corner;
  the status band says the line starts with the second reading; the axis label sits at the top again; Needs
  attention takes the full width when no repository is connected (Delivery then lives only on Deployments); the
  traffic map keeps the page's type size; server settings show their values in units (1.5 GB, 30 min) with bold for
  what platform.toml sets; Recovery says "this server only" instead of "covered" while an off-server copy is
  missing; the app tabs share the width on phones; no internal approval codes in readiness or Doctor texts.
* Bridge loads `machine.js` (Platform's machine and network, Data's proof levels) on first use instead of with every
  page: the Overview transfers about 112 KB instead of 119 KB.
* Bridge, Applications: one card per app with a status edge, and its environments in rows that line up across apps:
  release (and a waiting one), how long it has been live, containers up and restarts, memory, address. On phones each
  environment folds into two short lines. Doctor groups its findings by what they are about (this server first,
  then each app environment, worst first) and drops the repeated "app/env:" prefix from titles.
* **Build VM on its own network:** QEMU's user network now gives the build VM 192.0.2.0/24 (a documentation range)
  instead of its default 10.0.2.0/24. On a host that is itself a QEMU guest (a cloud VM, the install test) the
  default made the build VM's own address equal to the host's, so a build that tried the host's address reached
  itself and the firewall check could not tell. Now that address leaves the VM and is dropped like every other
  address of the host (install test round 14, step 37).
* `host/uninstall.sh` stops and disables the timers by name before removing their units (`systemctl disable` takes no
  pattern, so before every timer outlived its service file and systemd logged "Unit to trigger vanished").
* Debian: the installer writes fail2ban's journal setting before installing the package, so its first start no
  longer fails once.
* Bridge copy: sizes as people write them (384 MB, 1.5 GB; also in server texts, no more "MiB" or "384m"), seconds
  with one decimal under ten and a space before the unit, numbers that never wrap away from their unit, counted
  nouns without "(s)" in server texts too, deploy stages in words ("failed at the health check"), rollbacks
  "from Bridge" or "confirmed by admin over MCP" instead of `rollback:console` ids, no words in capitals for
  failures, network errors in words instead of the browser's "Failed to fetch", the palette key of this machine
  (⌘ or Ctrl). Activity titles open their environment (no separate "Environment" link). Situation on a server
  without apps says it is ready for a first app instead of "serving normally".
* Bridge layout: resource history with fewer than two readings shows the readings and when the lines start instead of
  empty frames; the request path opens one step at a time with its reasons in a band under the row; release notches
  spread along the rail; ready-made app cards keep the name on one line with the version under it; selects and
  checkboxes in the app's style; the palette's selected row stands out from its key hints; signal deltas carry
  their unit and no colour of their own; the launch page no longer covers its buttons with a "live" toast.
* Bridge loads the pages most visits never open (Integrations, Launch, Situation, Recovery, Data: `pages.js`) on
  first use, like `machine.js`: the Overview transfers about 90 KB instead of 116 KB, room for the redesign.
* The install test now also builds in the build VM itself (nested KVM): setup from the verified Ubuntu base, a push
  built in the VM and deployed, and the same reachability probe as the container builds.
* **Bridge has a new look.** A night-ink navigation rail and status band, chart-paper pages, one signal yellow for
  "act here" and "you are here", and a condensed display face for headings and readings (Instrument Sans, OFL,
  served from the server itself, 10 KB). The Overview opens with the state of the server in one line, the last
  hour of CPU, memory, app memory budget, disk and load, then the apps, what needs attention and what happened.
  Getting started folds into one line once most steps are done. Labels are in sentence case.
* The sign-in screens say which server you are connecting to and what each session role may do, with a copy button
  per command; the page title and screen carry the product name before any API call.
* Phones and narrow windows: the navigation slides in below 960 px; tables with a few columns become one card per
  row; findings put their severity under the title; app tabs fit; long commands wrap instead of being cut off.
  Text no longer overlaps or overflows at any of 1440, 1280, 1100, 900, 768 and 390 px (checked on every page).
* The app page puts its tabs right under the name: the environment switch, what is live and the address sit in
  one line above them. Overview shows what is live with the way back, resources and containers; the release rail,
  release details, comparisons and every deploy and rollback (by day, with who and how) move to a Releases tab,
  which `[`, `]` and `c` open. Charts with no readings in the range say so instead of drawing an empty grid.
* Platform > The machine draws its storage latency ruler in HTML, so its labels keep their size at any width
  (they shrank to about 8 px before); CPU issues the kernel reports fold into one line you can open. The network
  posture follows the real setup (direct HTTPS or the tunnel), and "open to the internet" is judged by the audit's
  allowed ports instead of "only port 22", so SSH on another port no longer shows red.
* Situation and Recovery read as sentences: commands in "What to do" show as commands, counts are proper plurals
  everywhere ("1 change", not "1 change(s)"), a pending reboot lists each package once, and internal codes are gone.
* Error texts in Bridge, deploy records and alerts keep their end (where the cause is) and are cut at a word, so
  they never start in the middle of an address. Activity has plain titles for every event the platform records
  (ready-made apps, Compose imports, previews, notifications, settings changes, audit findings and more).
* Integrations lists each feature as a ledger line, ready ones first; a missing permission is a link that jumps to
  the provider that grants it. Deployments without a connected repository say what connecting one does and offer
  "Launch from a repository". "Reboot pending" says since when instead of "for 0 days".
* **Import an app from a Docker Compose file** (Bridge > Launch > Docker Compose file, `pctl import compose`). Paste or
  upload a `compose.yaml`: it is read in the sandbox, never run, and the review shows every service, the user each one
  will run as, what changes to fit the platform (renamed services, host folders that become volumes, settings the
  platform handles itself) and what cannot run here (the Docker socket, `privileged`, host networking, file mounts),
  with the reason. Variables become settings to fill in; passwords and tokens become secrets, generated when left
  empty. Importing copies every image into this server's registry with each layer checked against its digest,
  pins it, picks a non-root user from the image itself, seals the secrets for the state repository, commits the app
  signed and deploys it, private until you publish it. Images without a shell get a health check that runs with
  their own curl or wget, or a clear request to add one. Bridge shows each image's copy and then the deploy, step by
  step. Without this server's own signer, `--out DIR` writes the files to commit. Guide: `docs/compose-import.md`.
* `paas.toml` **`secrets_env`**: deliver chosen secrets as environment variables (for images that read nothing else),
  only to the `secrets_for` services, through a root-only file on tmpfs; never in Git or the rendered override.
* Fixed: the validator refused any `$$` in `compose.yaml` (Compose's own escape for a literal `$`).
* Bridge > Launch starts with a choice of what to launch: a Git repository, a Docker Compose file or a ready-made app.
* **Resource history in Bridge**: the Overview shows the server's CPU, memory, disk and load over the last hour,
  6 hours, day, week or month, and each app page shows the environment's CPU and memory against its limits. One
  chart per measure, a shared crosshair with the exact values, arrow keys to step through them, and the same numbers
  as a table. Gaps where nothing was recorded stay gaps. The samples were already taken every minute; host CPU time
  and app CPU time are now recorded too, so CPU is shown as a share of the server and as cores used by an app.
  API: `GET /api/metrics?scope=host|APP/ENV&range=1h|6h|24h|7d|30d`.
* **Server settings from Bridge** (Platform > Server settings, `pctl config`): the memory budget, the largest app,
  CPUs per app, releases kept, the automatic rollback window, the risk gate, where builds run and the build limits,
  the server's name. Each value is typed and bounded, the review shows old and new values and when each takes
  effect, and only those lines of `platform.toml` change (comments stay). Trust settings (signed commits, signers,
  domain, public ports, certificates) are not reachable from a web page. The console cannot write `/etc`: it runs
  `pctl config set` as its own unit, which checks everything again. Switching where builds run prepares the new
  mode in the background.
* **Change an app's settings from Bridge** (app page > Settings > Edit settings): memory, CPUs, host names, private
  and plain variables of one environment. Bridge shows the new `paas.toml` as a diff with the validator's findings,
  the risks (a host name that stops working, an app that becomes public) and the memory it needs, and changes
  nothing until it is applied. On a standalone server it is a signed commit to the state repository and reconcile
  deploys it (blue-green); elsewhere Bridge hands over the file to commit and sign. API: `GET /api/app/settings`,
  `POST /api/app/settings/propose`, `POST /api/app/settings/apply` (admin).
* Bridge UI work without a server: `tests/browser/capture_api.py` records the API of a test VM,
  `tests/browser/mock_console.js` replays it, screenshots every page and reports overflowing or overlapping text.
* Container builds (round 9 of the VM test, on Ubuntu 24.04): a build from a Docker Hub image failed at once,
  because BuildKit's client needs a writable Docker config folder for its registry token and the container's root is
  read-only. It now has one on BuildKit's own tmpfs. BuildKit also gets about a minute to start instead of about two
  seconds, which a busy host can exceed. `sudo pctl build setup` now runs a small test build (pull a pinned busybox,
  run one step) and is only done when that works; before, it only started BuildKit, so it reported ready on a server
  where every build would fail.
* Bridge > Launch > Ready-made apps: after Fetch, the card no longer falls back to "not fetched" while the copy runs.
  Bridge looked before the background unit had saved its first record; the record is now saved before the unit starts,
  and a unit that cannot start shows as failed with its reason.
* Ready-made apps on an installed server: the catalog is read from `/usr/local/share/<id>/templates` there (it was
  looked for next to the modules, which only exists in a checkout; round 8 of the VM test). Bridge answers a catalog
  that cannot be read with its reason instead of a bare 500.
* VM test harness: a step now fails at its first failing command (bash ignored `set -e` inside the `if` that ran
  it, so only the last command counted), and `tee` into a step's log appends instead of truncating it.
* **Builds on servers without KVM** (opt-in, docs/autodeploy.md): `build_isolation = "container"` in platform.toml,
  then `sudo pctl build setup`. Each build then runs in a throwaway container instead of the build VM. It uses rootless
  BuildKit, pinned by digest, inside Docker's remapped user namespace: read-only, no capability but SETUID and
  SETGID, a memory, CPU and process ceiling, and the source in and the image out as streams. Its own network sits
  behind the `paas_buildnet` firewall table: no connection to the host or private ranges, DNS only to the configured
  resolvers. On Ubuntu 24.04 the `paas-build` AppArmor profile gives back the user namespaces that rootless BuildKit
  needs, and it is installed only while the setting is on. The VM stays the default. The docs list exactly what is
  weaker (shared kernel, more kernel surface). Bridge > Launch offers builds on this server when the setting is on,
  and otherwise names it as the way forward on a host without KVM.
* The hourly audit now also flags `systempaths=unconfined`. It accepts the build container's settings only while the
  container is exactly what Patuvra starts.
* **Bridge API reference** (docs/api.md): every route with its role, query or body keys and what it does; a test
  fails when a route is added without it.
* **Launch your own repository, built on this server**: Bridge > Launch proposes, for a public GitHub repository with
  a Dockerfile, `[autodeploy] build = "server"` with `repo = "https://github.com/Owner/app.git"` (public
  repositories need no deploy key now). The first image is built by the next autodeploy run in the throwaway build
  VM and every later push deploys by itself; no CI, no keys. The launch screen shows the build as its own stage
  and a failed build with its log command. When the host cannot run the build VM (no KVM, too little memory) the
  wizard says why and keeps the GitHub Actions path.
* Reconcile waits for an app whose image digest is still the "not built yet" placeholder (64 zeros) instead of
  failing a deploy every few minutes, and drift does not report it.
* **Ready-made apps** (`pctl catalog`, Bridge > Launch > Ready-made apps, docs/catalog.md): Uptime Kuma and Gitea,
  pinned by the digest of their linux/amd64 image. Fetch copies exactly those bytes into this server's registry
  (manifest, config and every layer checked against their digest and size; the registry token is never passed to
  the storage host), and the app runs from there as user 1000 with a read-only root filesystem, named volumes,
  `strategy = "recreate"` and `private = true` until its admin account is claimed. Launching goes through the
  wizard and the same policy as any app.
* Launch: the live probe of a private app carries its pass (it waited for an answer the edge never gives
  without one); a recreate app is sized as one copy, not old + new.
* `pctl gitops` no longer fails for a user that may not look into `/root`.
* **Private environments** (`private = true` in `[env.<env>]` of paas.toml): served only to browsers opened from
  Bridge ("Open private app", a pass cookie for that host), like previews; a 401 page for everyone else, and no
  outside-watch alerts for them.
* **Notifications from Bridge**: Integrations > Notifications takes the address (ntfy, Slack, Mattermost, Discord
  or JSON), sends a test before saving, stores it encrypted and unlocks the "Alerts when something needs you"
  feature. `pctl notify --set` still takes precedence; `pctl notify` shows the source.
* **SSH on any port**: the installer, bootstrap, preflight and net-safe-apply read the ports SSH really uses
  (`ssh.socket`, else `sshd -T`; host/ssh-ports.sh), allow exactly those in ufw and write them to
  `allowed_public_ports`, so the audit does not report them. An `OpenSSH` ufw rule counts for port 22.
* **CI delivery over direct HTTPS** (`pctl ingress --apply --intake --intake-host NAME`): GitHub Actions can
  hand images to a server that has no Cloudflare Tunnel. Only `/_paas/` of that one name reaches the intake (its
  certificate is ordered at start), Bridge stays private, `--no-intake` removes it. Tested against the real proxy.
* **Alerts for serious problems**: the hourly audit now sends every critical or high `pctl doctor` finding to the
  notification address (`doctor.finding`, once a day while it lasts, at once when it turns critical) and says when
  it is gone (`doctor.resolved`). New absolute checks: "Disk is almost full" (under 8 % or 3 GiB free, critical
  under 3 % or 1 GiB) and "Host memory is nearly exhausted" (under 5 %, told only when two runs in a row see it,
  so a build does not page anyone). State in `<state_dir>/alerts.json`.
* **Notifications** (`pctl notify`, pctl/notify.py, docs/notifications.md): `--set URL` points failures, crash
  loops, failed backups, releases waiting for approval and failed upgrades at an address the owner reads; ntfy,
  Slack/Mattermost and Discord get a readable message with title and priority (the format follows the address),
  anything else the event as JSON as before. `--test` sends one and reports what the address answered. The
  address is never printed whole. Getting started lists it as an optional step.
* Bridge names the automatic-deploy job on the Platform page (it showed its raw id). Browser journeys that had
  fallen behind the console (error banner, request-path lanes, integration features, background jobs) are current.
* **Upgrades** (`install.sh --upgrade`, host/upgrade.sh, docs/upgrade.md): to the newest release tag, verified
  against the release keys the server trusted at install (`release-signers` -> `/etc/paas/release_signers`), never
  against keys a release brings itself. Apps keep running; a copy of `/etc/paas` is kept; when the front door or
  an app that served before does not serve again within two minutes it goes back to the previous commit by
  itself. `pctl version` says which release and checkout an installation came from. The preflight lets an
  existing installation through with little free memory or disk (a warning there, not a refusal).
* **Getting started in Bridge**: the overview shows the same steps as `pctl guide` until a new installation has what
  it needs. Only the next step is open; it offers the page that does it (Launch, Access, Recovery, the Cloudflare
  Tunnel as the alternative to direct HTTPS) or the root command to copy. Read role, `GET /api/guide`.
* The firewall facts of `pctl ingress` are never guessed: where `ufw status` cannot be read (the sandboxed console
  broker) the facts a root run recorded in the last two hours stand in (the hourly audit refreshes them), otherwise
  the step says unknown.
* **First run on a clean machine** (`poc/install-test.sh`: the installer, setup, a first app, direct HTTPS and
  removal in a throwaway VM). What it found is fixed: `install.sh --check` passes on a fresh server and lists what
  the installer sets up itself as "todo"; the preflight waits for a just-booted clock; a second run of the
  installer recognises its own front door and container networks; `memory_budget` is sized from the machine's
  memory instead of a fixed 7g; `.gitattributes` keeps scripts on LF when the tree is checked out on Windows.
* **Getting started** (`pctl guide`, pctl/guide.py): what is set up on this server and the one next step, in the
  order a new installation needs (state repository, how visitors arrive, automation, a first app, browser sign-in,
  backups). It changes nothing and reads the same facts the individual commands use.
* Removed `host/offsite-telegram/`: an add-on of one installation that needs a private relay service. The
  platform still honours any add-on's status file (`platform.offsite_status`), which may now name its destination.
* **Direct HTTPS without Cloudflare** (`pctl ingress [--apply | --off | --check]`, pctl/ingress.py, docs/network.md):
  `paas-ingress.service` runs the pinned proxy binary as a host service on ports 80 and 443, in front of the same
  front door the tunnel uses, so routing and release switches are unchanged and both paths can run side by side.
  Certificates are ordered on demand and only for exactly routed names; headers a visitor could forge are removed
  and the visitor's address comes from the connection. `pctl audit` and Readiness know the two ports are open on
  purpose. `--apply --console` also publishes Bridge at the web sign-in host (password and one-time code), through
  the console's own internet-facing listener. Image delivery from CI and wildcard routes are not served this way.
  Tested against the real proxy (visitor, ingress, front door, app, console socket) with its internal CA; not yet
  run on a server with a public certificate authority.
* **Licence** (owner decision 2026-12-09, docs/licensing.md): the Community edition is AGPL-3.0-only with a
  commercial licence available; `templates/` and `examples/` are Apache-2.0. Added LICENSE, NOTICE, CONTRIBUTING.md,
  CLA.md (draft, needs legal review), CODE_OF_CONDUCT.md, issue and pull-request templates and a reporting process
  in SECURITY.md. Bridge shows the licence and, once a public repository is set, a link to the source.
  `tests/unit/test_publication.py` lists what is still open before publication; with `PAAS_RELEASE=1` it fails
  until every item is closed.
* **One-command install** (`install.sh`, docs/install.md): checks the host, offers to enable ufw (SSH allowed first)
  and fail2ban when they are missing, writes `platform.toml` from the production template with the domain and the
  instance name, installs with the console on and the timers off; `--finish` switches automation on, `--check`
  changes nothing. Not yet run on a clean VM.
* **Standalone setup** (`pctl setup [--apply]`, pctl/standalone.py): a state repository, its signing key and a
  loopback registry on the server itself, so a single server works with no other account. Plan first, idempotent,
  refused when the host follows a remote repository; the trust trade-off is printed with the plan.
* The unit tests pass on the exported tree and in a plain container (tools that are missing skip their tests;
  signature checks no longer depend on the developer's git configuration).

## 0.12.0 - 2026-12-03 (post-quantum recovery, honest crypto posture)
* **Post-quantum vault recipients** (docs/vault.md, docs/crypto.md):
  - native age `age1pq1` keys (ML-KEM-768 + X25519 hybrid, age 1.3.0+) beside classical `age1` keys;
    mixing the two is refused, as age itself refuses it;
  - keys are validated, not pattern-matched: bech32 checksum, exact payload size, the FIPS 203 modulus
    check on every ML-KEM coefficient, no all-zero X25519 part; stored exactly as given; private keys and
    plugin recipients refused; a 1959-character key is passed as a file or on stdin;
  - every file is checked for exactly the configured age stanzas before it leaves the server;
  - age 1.3.2 is pinned by SHA-256 and verified against its Sigsum transparency-log proof
    (`tools/age/verify-release.sh`); bootstrap test-decrypts every existing secret with the new binary
    before switching; interoperability with age 1.4.0 is tested on every run.
* **Least-privilege Telegram bot:** only "Post messages". The bot edits its own index message, which the
  owner pins once; several candidate channels need explicit confirmation (`--chat`); unneeded rights are
  named. **Nothing is deleted automatically:** older generations and manifests stay as recovery points
  until the owner deletes them (`pctl vault cleanup --delete gN`); a growth forecast shows what the channel
  holds.
* **Consistency gate:** `restic check` must pass before anything is listed, packaged or uploaded.
* **Key check** (`pctl vault challenge`): an encrypted file with a random code that proves, on the owner's
  computer, that the private key opens this vault, without the key or any backup leaving it.
* **Offline recovery package** (`pctl vault package`): the repository freshly encrypted to the owner's keys,
  the signed manifest, the restore tool, `Restore-Vault.ps1` for Windows PowerShell 5.1 and 7, a README and
  SHA256SUMS; the zip's SHA-256 is shown for checking after download. It needs no Telegram, bot or server.
* **`pctl crypto`** (agent tool `crypto_posture`): every channel classified from measurements on the host
  (post-quantum hybrid, symmetric, classical key exchange, classical signature, key beside the data), with
  the verdict that the host is not quantum-resistant as a whole while any channel relies on classical key
  exchange.
* **WireGuard:** optional per-device preshared key (`pctl access psk DEVICE`), delivered through a root-only
  file read over SSH; the device template no longer repeats `[Interface]`; an MTU hint for nested VPNs;
  enrollment and VPN-coexistence guidance checked against primary sources (docs/access.md).
* **Explainable failures:** a desired state that cannot be parsed is now an event (once per commit), a
  story and a precise doctor finding, instead of a silent timer failure.
* **Portability analysis** finds direct HTTP use of Supabase Auth and the Data API (`/auth/v1/`,
  `/rest/v1/`) and database-side schedulers (`pg_cron`), not only client-library calls.
* Third-party notices for the RFC 8032 Ed25519 and BIP-173 bech32 code adapted in `vault_restore.py`.

## 0.11.0 - 2026-12-03 (independent access, an owner-held vault)
* **Private access over WireGuard** (`pctl access`, docs/access.md) replaces the mandatory Cloudflare
  Zero Trust plan, whose onboarding asks for payment details:
  - one key per device, ideally generated on the device;
  - a split tunnel that routes only the host's /32;
  - no forwarding (nftables, ahead of Docker);
  - Bridge on a listener bound to the interface, with a Let's Encrypt certificate through DNS-01
    (the challenge is written through a token limited to one zone);
  - the device is the login: a session is bound to the device, its role is capped live, and removal
    revokes at once;
  - SSH forwarding stays as the independent emergency path; Cloudflare Access remains an optional
    provider.

  Tests: unit tests, and a VM end-to-end run with simulated devices in network namespaces (9/9).
* **Vault** (`pctl vault`, docs/vault.md, experimental): an encrypted, secondary off-site copy of the
  backups in the owner's private Telegram channel.
  - It reuses the restic repository: no second backup engine.
  - Volumes of at most 16 MiB are age-encrypted to the owner's public keys. The private keys never
    reach the server.
  - The manifest is signed (`ssh-keygen -Y sign`, Ed25519, verified in pure Python by the restore
    tool) and pinned.
  - Pushes are incremental and resumable, follow 429 `retry_after`, and read back after upload.
  - Generations keep retention bounded and respect the 48-hour delete limit.
  - Recovery proofs: an HMAC under a key only the decrypted manifest reveals.
  - A standalone restore tool works from Telegram, from a Telegram Desktop export or from a local
    mirror; with `--rebind`, a replacement bot can restore too.
  - Bridge shows its freshness, read-back, proof and cleanup on the Recovery page.

  Tests: 17 unit tests against a fake Bot API with fault injection; 9 VM scenarios, including a restore
  in a clean container and a secret scan of disk, logs and journal; browser suite 66/66.
* The recovery kit is built by `kit_bytes()`, shared by `pctl recovery-kit` and the vault.
* Fixed: since private access was enabled, `paas-audit` failed hourly and doctor raised two high
  findings for the WireGuard port. The endpoint is platform-managed. It is exempt only while access
  is enabled, and only for UDP on that port.
* `tools/export/push.sh` can push to a branch other than `main`.


## 0.10.0 - 2026-12-02 (from evidence to understanding)
* **Situation** (`pctl situation`, MCP `situation`, `GET /api/situation`, Bridge > Situation, `g w`;
  docs/situation.md) answers six questions from facts the platform already records, with no language
  model and no external call:
  - *what changed*: a ledger of the platform's own events and package upgrades (folded per apt run,
    mapped to the component they touch), with repeated changes folded;
  - *why*: suspects upstream of a failure in a dependency graph whose edges say *when* they matter
    (serving, next restart, next deploy, a restore), graded high/medium/low, and the unrelated changes
    counted as cleared so nobody re-checks them;
  - *what is affected*: blast radius through the graph, with alternatives (IPv4 or IPv6) lost only
    when all are lost; watched sites hosted elsewhere appear separately and are never blamed on
    local changes;
  - *what could fail next*: tripwires, each naming its trigger (the next reboot, a restore, loss of
    the server, time) and how to disarm it;
  - *what to do*: the actions, the owner's first;
  - *can I recover*: proof debt, the last proof of a reboot, a restore and a rebuild drawn as a line
    with one tick per change since;
  - plus what-if scenarios (IPv4, IPv6, Cloudflare, GitHub, container engine, disk full).
  Collected only by privileged runs (metrics timer every 5 minutes, or the CLI); the broker reads the
  cache, as in 0.9.1. An adversarial review before release found 13 defects, all fixed with a
  regression test each. Among them: failures did not combine (IPv4 and IPv6 both down); a degraded disk
  was reported as taking services down; a down app could be left out of the headline; folded deploys
  hid proof debt; a recovery-only dependency could be named as the cause of an outage; unreadable facts
  were guessed; the tunnel unit was looked up under the wrong name; and a paused reconciliation was
  shown as running.
* Situation page, after a review of production screenshots: a temporary service (a benchmark or a
  test) created and deleted within six hours is one ledger line, "temporary service X (lived 7 min)",
  in the display only; down sites hosted elsewhere get one action per kind of problem ("restore X and Y
  where they are hosted", "give Z a DNS record") with the reason shown once, instead of only the first site; a known, harmless boot-path fact is a tripwire but not a to-do; trigger
  labels no longer wrap into tall pills; on a phone the what-if table becomes labelled cards and
  affected items wrap instead of being cut off. A watched site can carry the owner's plan
  (`[platform.watch_plans]` in platform.toml); a down site with a plan gets that plan as its action, in
  Situation and in doctor, instead of generic advice the owner has decided against.
* **Fixed: Bridge's launch wizard could not check a proposal since 0.9.1.** The hardened broker (root
  without CAP_SETUID) correctly refused to render compose itself, so the policy check failed and nothing
  could be launched from Bridge. The 0.9.1 regression ran the browser suite without an image, so it
  skipped the launch journey; 0.10.0's regression runs it through the realistic suite. Now, a process
  that cannot switch users hands the render to PID 1: a transient unit runs it as `nobody`, without
  network or new privileges, under the same memory, task and CPU caps. It is still never rendered as
  root. On this host, under the broker's own restrictions, a normal compose file renders and one that
  reads `/etc/shadow` is refused.
* **Boot path facts** (pctl/bootpath.py, `state/boot.json`, written by the host watch): where GRUB's
  core image lives, whether package updates reinstall it, and whether partitioning tools would call
  that space free. Findings feed doctor and the situation's tripwires.
* **host/grub-refresh.sh**: `check`, `backup`, `apply` (approval-gated, booted system only) and
  `rollback` (also from a rescue system, `GRUB_TARGET_ROOT`). Backups are bound to the disk's GPT id,
  so a rollback refuses a backup taken from another disk. Rehearsed on a byte-level replica of the
  boot disk: 23/23 checks (tests/vm/grub-rehearsal.sh; docs/runbooks/grub-boot.md).
* **Key-only SSH waits for password clients**: `host/ssh-access.sh password-clients` lists who logged
  in with a password recently; `disable-passwords` refuses while that list is not empty, unless
  `--despite-password-clients`. Rehearsed 54/54 (docs/runbooks/ssh-access.md).
* **Power-loss durability test** (tests/vm/crash-durability.sh): commits through a platform
  PostgreSQL service, kills the VM's QEMU process mid-stream, boots, and compares every acknowledged
  commit with what was recovered; a control round with `synchronous_commit=off` proves the test can
  see loss.
* **Storage measurements**: host/flush-series.py (flush latency over time with disk, iowait and steal
  per sample) and host/bench-mixed.py (fixed-rate app, database and backup load together, using a
  temporary service that is purged afterwards).
* **CPU throttling is reported** (measured, not assumed): a container that uses its CPU quota stalls
  every request until the next 100 ms period. On production, 6–9 % throttled time moved an app's p99
  from 2.5 ms to 57–66 ms on a 95 % idle host. Each minute's metrics now keep the cgroup counters, and
  doctor reports an app stalled at least 5 % (low) or 10 % (medium) of the last hour. A healthcheck
  alone costs 1.5 % at 0.5 CPU but 4.7 % at 0.25 CPU (each run starts an interpreter inside the app's
  quota), so `pctl status` shows what each healthcheck starts, and the finding names that cause first.
* **Storage findings** (measured with the tools above on a production host): 0 of 25,239 acknowledged commits lost
  across 4 power cuts; flush p50 1.45 ms, steady across 45 minutes, with a provider-side tail (p99.9
  about 5 ms, rare flushes up to 18 ms); a first write into fresh or preallocated blocks costs 2–6
  times more on ext4, which PostgreSQL's defaults avoid (kept); a database and an app do not slow each
  other here; a backup dump saturates the database's own CPU quota (about 1.5 s per night at today's
  size; the backup format was kept after measuring that compression is not the cost).
* **Off-server backups with bounded locks**: `RESTIC_EPOCH=monthly` keeps one repository per month,
  and `pctl backup lock-rules` prints age-based R2 lock rules plus a lifecycle expiry, so deletion
  protection never becomes unbounded storage.
* Readiness and integration texts describe time-limited locks, not permanent immutability.


## 0.9.1 - 2026-12-02 (no false drift or firewall alarms from the Bridge)
* **Drift is computed only where compose can be rendered as 'nobody'.** The hardened Bridge broker is
  root without CAP_SETUID/CAP_SETGID, so its renders failed; its warm-up loop cached that failure every
  two minutes and every view (CLI doctor included) reported "Drift between Git and running state" for all
  environments while a Bridge session was open. Now:
  - `can_drop_privileges()` reads the effective capabilities; a process without them never renders and
    never falls back to root (the render raises instead);
  - `drift_cached()` lets such a process read only the last privileged result, and never cache its own;
  - the metrics timer (privileged, minutely) refreshes drift every 5 minutes, so the Bridge stays current
    without a CLI run.
* **The security audit is computed only where the firewall can be read.** Without CAP_NET_ADMIN
  `ufw status` prints nothing; the broker read that as "firewall inactive" (high) and every bound socket
  as reachable, and cached it for a minute. `can_read_firewall()` gates it: the Bridge reads the last
  privileged result (metrics timer every 10 minutes, hourly `pctl audit`, CLI); a direct audit without
  access reports `firewall_unreadable` instead of guessing.
* **A gateway is reported unreachable only after it fails a re-check.** The network snapshot read the
  kernel's cached neighbour state; one leftover FAILED entry raised "IPv6 gateway does not answer
  neighbour discovery" (high) while IPv6 worked (gateway ping 0.8 ms, HTTPS 200). A FAILED or
  INCOMPLETE entry now triggers one ping and a second read; the snapshot keeps `cached_state`.
* Export hygiene allows deprecated site-local IPv6 (fec0::/10); the address-scope test uses a neutral
  public address.
* The local image registry logs at info level (was debug: about 1.5 MB of journal per hour).


## 0.9.0 - 2026-12-02 (the platform knows its machine; recovery proven by content)
* **Recovery proofs beyond row counts** (docs/services.md):
  - backups record, inside the dump's own snapshot, a content fingerprint of every table, every
    sequence, the schema in 12 sections and the cluster's roles;
  - drills prove eight levels: restored, bytes, roles, content, schema, sequences (never behind their
    data), the app's own login over SCRAM with read access to every granted table, and the app's
    declared restore `checks` (new binding key), run as the app, read-only;
  - a credential rotated after the backup is re-applied and the login proven again, and the result
    says so; roles are proven before that step can influence them;
  - a failed drill exits 3 and names the table, schema section, role, sequence or check;
  - measured on production under 1,298 write TPS: all levels proven in 4.1 s; a tampered fingerprint
    with an unchanged row count was caught and named.
* **Host profile** (`pctl host`, pctl/hostprofile.py): measures the machine after every boot
  (flush latency, queued and serial random reads with O_DIRECT, CPU throughput and scaling, steal)
  and explains it. Uses: planner hints for new PostgreSQL services (planner only, never durability), a
  safe memory budget doctor checks admission against, and drift detection (a 4-second sample every
  6 h, alarm after two slow samples in a row). Events `host.profiled`, `host.changed`, `host.degraded`.
* **Network intelligence** (`pctl net`, pctl/netintel.py; docs/network.md): per-family addresses,
  gateways and host routes, firewall parity, exposure (listeners x global addresses x firewall),
  Docker IPv6, DNS per resolver, outbound HTTPS, full-size packets, and which external dependencies
  have IPv6 at all. Snapshot every 10 minutes, probes hourly or at once when addressing changes.
  `pctl watch` checks dual-stack names over each family.
* **Bridge > Platform**: "The machine" (latency ruler with p50/p99 and drift samples, memory
  allocation against the safe budget, what the platform does with the profile, guest-reported CPU
  vulnerabilities) and "Network" (one lane per address family, dependency table, what the platform
  noticed). **Bridge > Data** shows the proof levels and names a failed drill's cause.
* **Doctor**: memory budget above the measured safe budget (high); host drift; network findings;
  sealed credentials left behind by deleted services.
* **host/net-safe-apply.sh**: network changes with validation in a scratch root, a checkpoint, an
  independent PID-1-owned rollback timer and 11 checks across both families.
* **host/bench-extended.py**: bounded disk (queue-depth scaling, latency percentiles, fsync and
  fdatasync), CPU, network, Docker and PostgreSQL benchmarks; results in docs/baseline.md.
* **Security**: database and cache secrets no longer appear on `docker exec` command lines
  (inherited from the environment instead); `service delete --purge` removes the sealed credentials.

## 0.8.0 - first import
Initial import of the private source snapshot. Earlier development history is kept separately.
Highlights of this snapshot:
* outside-in watch of public hostnames (DNS, HTTPS, certificates, provider failure signatures);
* deterministic stories: what happened, told from events with their evidence; boot contract measured
  after every host start;
* console request-path lens: every hop, why it survives Docker restarts, the address each route dials;
* console tunnel-only listener (Access always required) and a capability-limited root broker with
  typed request bodies;
* stateful services: PostgreSQL and Valkey as first-class infrastructure (own lifecycle, private networks,
  least-privilege bindings, consistent backups, isolated restore drills, explained health and index advice);
* request path independent of the Docker daemon: systemd-held front door, address-based upstreams kept
  current from Docker events, proxy access log written directly, native tunnel connector;
* Bridge console split into an unprivileged HTTP front and a root broker on a peer-checked socket;
* signed GitOps desired state, verified merges, blue/green releases, auto-rollback, watchdog;
* encrypted backups (restic + age), restore tests, recovery kit, rolling object-lock epochs;
* integrations (GitHub, GHCR, Cloudflare, R2, Neon, Supabase) tested against local mocks;
* fault-injection suite (tests/reliability/faults.py) and 35 acceptance tests.
