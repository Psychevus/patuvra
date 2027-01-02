# Audit trail: what happened, and who said so

Every deploy, rollback, backup, sign-in change and failure is an event. `pctl events` lists the newest ones from
`events.jsonl` in the state tree, which is what Bridge shows too.

The console broker writes that file too: its own events go there. A broker taken over could add a line to it, change one, or
remove one. So each event is also sent to the systemd journal over journald's native socket, as `SYSLOG_IDENTIFIER=paas-event`.
journald adds fields that the sender cannot set: the process (`_PID`, `_COMM`), the user (`_UID`), the systemd unit
it runs in (`_SYSTEMD_UNIT`) and the boot. An event that the broker wrote says it came from the broker's unit, whatever
its text claims. The journal's files are outside every tree the broker may write.

## One run, one id (0.25)

Every event carries `run`, the id of the process that wrote it. When root runs in a systemd unit (a Bridge action
through rootcall, a timer) the id is the unit's invocation id: the same id the action's `bridge.root_action` event
names as `unit`, and journald's trusted `_SYSTEMD_INVOCATION_ID`. So a person's action in Bridge, the root unit that
carried it out and every event that unit wrote (the deploy, its health checks, its failure) share one id. Outside a
unit, or for anyone but root, the id is a fresh random one per process: it is a label, never a permission.

```bash
pctl events                          # each line ends with "run" and the id's first 12 characters
pctl events --run 0123456789ab       # only that run's events, among the newest 5,000
```

The broker and other long-lived processes write all their events under one id for their whole life; what ties a
broker event to a person is still `asserted_by` and the journal's source (below).

## Export

```bash
sudo pctl events export --since 2026-12-01 [--until 2026-12-31] [--out /root/audit-december.jsonl]
```

The export writes one JSON line per event, taken from the journal, with a `source` object holding `systemd_unit`,
`systemd_invocation_id`, `uid`, `pid`, `comm`, `boot_id` and `hostname`. A last line holds a summary:

* `by_source`: how many events each unit sent;
* `only_in_file`: events in `events.jsonl` that the journal never received. These were added to the file afterwards,
  or written while the journal was unreachable;
* `only_in_journal`: events the journal received that the file no longer has. These were removed from the file, or
  were rotated out of it (the file keeps its newest 5 MB and one older generation).

Both lists are reported and never reconciled. With `--out`, the file is created new, for root only (0600).

The export needs admin (`sudo`). `pctl events` (the list) still needs read.

## Signed exports

For somebody who keeps the trail elsewhere (an auditor, a customer, yourself in a year), an export can carry a signature of this server, a number, and the fingerprint of the one before it:

```bash
sudo pctl events export --sign --since 2026-12-01 --out 2026-12.jsonl       # the first: 2026-12.jsonl and 2026-12.jsonl.sig
sudo pctl events export --sign --since last --out 2027-01.jsonl             # each next one begins where the last ended
sudo pctl events export --sign --org acme --since last --out acme-01.jsonl  # one organization's part, with numbers of its own
pctl events key                                                             # this server's public key: give it to them another way than the files
```

They check it with the platform, on any machine, or with nothing but OpenSSH:

```bash
pctl events verify 2026-12.jsonl 2027-01.jsonl --key audit-signing.pub

echo "patuvra-audit $(cat audit-signing.pub)" > signers
ssh-keygen -Y verify -f signers -I patuvra-audit -n patuvra-audit -s 2026-12.jsonl.sig < 2026-12.jsonl
```

`verify` says for each file whether it is as this server signed it, and for all of them together whether one is missing, whether two have the same number, whether one follows another file than the
one you gave, and whether a time lies between them that none covers. OpenSSH alone checks the signature; the last line of each file has the number, the times and the SHA-256 of the file before.

A signed export ends in the past (ten seconds ago at the latest), so that nothing is still on its way when it is made. An organization's export has the events about its apps and about its own people, and
not the rest of the server.

The key is made on the server with the first signed export (`/etc/paas/keys/audit-signing`, Ed25519, for root only) and is in the backups of the configuration. **It says which server made a file,
and that the file was not changed since. It does not say that the server told the truth:** root on it can write into the journal before the export, and has the key. What you gain is that nobody, root
included, can change afterwards what somebody else already holds without them seeing it. So hand the exports over regularly, and keep them where this server cannot write.

## What it proves, and what it does not

* journald drops any field whose name a client starts with an underscore, so a sender cannot claim another process
  or unit. This was measured against a real journald: a datagram claiming `_PID=1` and
  `_SYSTEMD_UNIT=paas-reconcile.service` was stored with the sender's real pid and no such unit.
* The text of an event is still what its sender wrote. The journal shows who sent it, not that it is true.
* The journal is as durable as journald's configuration: volatile (`/run/log/journal`) unless `/var/log/journal`
  exists, and rotated by size and age (`journalctl --disk-usage`). For a trail that must outlive the server, ship the
  journal off it (for example with `systemd-journal-upload`) or export it regularly.
* Root can rewrite the journal. To detect that, turn on Forward Secure Sealing (`journalctl --setup-keys`, then
  `journalctl --verify`). The platform does not turn it on for you, because the verification key must be kept off the
  server.
* A change Bridge asks root for (a rollback, a canary step, a confirmed request, a backup, a service, a commit to
  the desired state) runs as its own root unit and leaves one `bridge.root_action` event (0.24): the action, its
  names, whether it was done, and `asserted_by`, the person the broker says asked. Root cannot check that name: the
  broker authenticated the person, and a broker taken over can name anyone. What it cannot forge is the unit: `unit`
  is systemd's INVOCATION_ID for the root unit that ran, and the journal copy carries the sender's real unit. A
  request an agent prepared (MCP, Ask Bridge) is read back from the broker's state tree, so root checks every field
  of it again before a confirmation runs it (`pctl.pending_action_checked`).

Proof: `tests/unit/test_auditlog.py`, `tests/unit/test_auditsign.py` (signed exports, with the real `ssh-keygen`), `tests/realistic/org_e2e.py` on an installed server, and `tests/realistic/audit_journal_e2e.py` against a real systemd-journald,
4 of 4 (`release/evidence/sovereignty/audit_journal_e2e.jsonl`). Three events sent by pctl's own `Ctx.event` arrived with
their real pid. A line added to the file and a line removed from it were both reported. The spoofed fields were
dropped. The unit name in `_SYSTEMD_UNIT` needs systemd's cgroups, so the sandbox could not show it; the VM gate checks
it on a real host.

## The release-command ledger

The release-command ledger uses the same channel with its own identifier, `SYSLOG_IDENTIFIER=paas-ledger`, and a
root-only mirror beside it (docs/jobs.md, "Release command"; docs/threat-model.md R10-2). Its records are not part of
`pctl events export`; `journalctl -t paas-ledger -o json` lists them with their senders. Every local process can
write to the journal, so a record counts as a witness only when journald stored uid 0 and a unit other than the
console broker's for it (R10-4); others are ignored and logged as a warning when a decision meets them.
