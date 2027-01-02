# Soak test (V-SOAK)

The release gate runs each test for minutes. A leak, a record file that nobody cuts or a timer that slowly fails
shows only over days. The soak test runs the platform for 72 hours on a disposable VM, with traffic and a deploy
every hour, samples it every five minutes and then judges the run against fixed criteria.

The 72 hours have not been run yet. Shorter runs were made in a container (`release/evidence/review15/soak-6h.txt`,
six hours of 0.26.0): they try the tool and the code, and the tool's own verdict on such a run is a failure for its
length and its host. Nothing on this page is a result.

## What it measures

`tools/soak/soak.py run`, inside the VM, as root:

* **traffic**: 2 requests a second through the front door, in turn to the seeded apps (`hello` production and
  staging, `other`), counted a minute at a time: answered, 5xx, no answer within 5 s, and the 95th percentile;
* **deploys**: every hour a signed commit changes `other`'s memory limit (alternating, so each is a new release),
  and the reconcile timer deploys it, not the harness; the time until the new release is active;
* **samples**, every 5 minutes: the platform's memory per resident unit and container
  ([footprint.md](footprint.md)'s measure, PSS), the timers' recorded peaks, each resident unit's open
  descriptors, how often systemd started each again and which units failed, the kernel's count of memory kills, the
  size of every record file below the platform's state, the free disk, the registry's size, Docker's image count and
  the journal's size; once an hour what the doctor calls high or critical;
* **the run itself**: the machine (virtual or container, system, kernel, processors, memory), the installed release,
  the digest of the tree the tool belongs to (the one the release gate seals: `tools/release/evidence.py`), whether
  the installed files are that tree's, and the commit it was copied from.

Requests, deploys and samples do not wait for each other: a deploy that takes minutes leaves no hole in the others.

### A record that lasts

Each line is on the disk before the next thing is done, and carries the hash of the line before it. The unit starts
the tool again when it ends with an error (`Restart=on-failure`), or start it yourself with the same words:

* after a stop with at most three samples missing the run goes on and ends when its hours are full;
* after a longer hole, or a restart of the machine, the hours begin anew. The earlier lines stay and count for every
  criterion but the duration and the memory;
* time is counted by the clock since the machine started, so a wall clock that was set forward adds no hour.

## How it is judged

`tools/soak/soak.py judge DIR` passes only when all of these hold:

| Criterion | Passes when |
|---|---|
| log | no line of the four logs is missing, changed or torn in the middle |
| host | the machine is a computer or a VM of its own; a container is named and not counted |
| candidate | one release from the first sample to the last, and every installed file is that of one tree, named by its digest |
| duration | the longest stretch without a hole of more than three samples is at least 72 hours; a shorter run is reported and never counted, and every hole is listed |
| memory | each resident unit's, and the platform's, median over the last hour is within 5 % of its median over the first hour after an hour's warm-up (only growth counts); a unit present in fewer than 90 % of the samples (the console's, which stop when Bridge is idle) is listed, not judged |
| health | no unit failed, none was started again by systemd, the kernel killed nothing for its memory (its own count, of the whole machine: in a container it holds what happened outside it too), no resident unit's open files grew by more than half and 20, at most 5 % of the samples could not be taken, and the doctor names nothing high or critical at the end that it did not name at the beginning |
| records | every record file with a bound in the code (events, release histories, the release-command ledger and its mirror, job runs, backups, drills, imports, the proxy's access log) under it at every sample; the metrics database (kept 35 days) projected from its growth to 35 days under 1 GiB; no other file grew by more than 1 MiB |
| requests | failed requests (5xx or no answer) at most 1 % of all, over the run and in its worst hour, and at least 95 % of those that were due were sent |
| deploys | every deploy became active, and nine of ten that were due were made |

The bounds are the code's own; `tests/unit/test_soak.py` fails when one changes without the harness, and checks
that the judge fails each criterion on a made-up run that breaks it.

## Running it

On a host with nested KVM, as root, from a checkout of the release to soak (on Patuvra's own VPS this needs the
owner's go-ahead, like every VM of the release gate):

```bash
poc/soak.sh start            # fresh VM (its own directory, unit, port 47224 and firewall table), bootstrap with the
                             # timers on, the acceptance seed, then the soak as a unit of the guest
poc/soak.sh status           # whenever: the unit, the hours so far without a hole, and what would fail already
poc/soak.sh collect /root/soak-X.Y.Z    # after 72 hours: the logs and the verdict (verdict.json, with each log's hash)
poc/soak.sh destroy
```

The VM is the release gate's kind (`poc/vm/create.sh`): user-mode networking and a firewall table that keeps it
off the host's own services. It never touches a running app of the host.

The verdict belongs to one release: `candidate.digests` in it is the `digest` of that release's evidence
(`release/evidence/X.Y.Z.json`), or it was another tree. A run of an earlier one says nothing about the next: soak the
final candidate.
