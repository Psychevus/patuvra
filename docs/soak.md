# Soak test (V-SOAK)

The release gate runs each test for minutes. A leak, a record file that nobody cuts or a timer that slowly fails
shows only over days. The soak test runs the platform for 72 hours on a disposable VM, with traffic and a deploy
every hour, samples it every five minutes and then judges the run against fixed criteria.

It has not been run yet. Nothing on this page is a result.

## What it measures

`tools/soak/soak.py run`, inside the VM, as root:

* **traffic**: 2 requests a second through the front door, in turn to the seeded apps (`hello` production and
  staging, `other`), counted a minute at a time: answered, 5xx, no answer within 5 s, and the 95th percentile;
* **deploys**: every hour a signed commit changes `other`'s memory limit (alternating, so each is a new release),
  and the reconcile timer deploys it, not the harness; the time until the new release is active;
* **samples**, every 5 minutes: the platform's memory per resident unit and container
  ([footprint.md](footprint.md)'s measure, PSS), the timers' recorded peaks, each resident unit's open
  descriptors, the size of every record file below the platform's state, the free disk, the registry's size,
  Docker's image count and the journal's size.

## How it is judged

`tools/soak/soak.py judge DIR` passes only when all of these hold:

| Criterion | Passes when |
|---|---|
| duration | the samples span at least 72 hours; a shorter run is reported and never counted |
| memory | each resident unit's, and the platform's, median over the last hour is within 5 % of its median over the first hour after an hour's warm-up (only growth counts); a unit present in fewer than 90 % of the samples (the console's, which stop when Bridge is idle) is listed, not judged |
| records | every record file with a bound in the code (events, release histories, the release-command ledger and its mirror, job runs, backups, drills, imports, the proxy's access log) under it at every sample; the metrics database (kept 35 days) projected from its growth to 35 days under 1 GiB; no other file grew by more than 1 MiB |
| requests | failed requests (5xx or no answer) at most 1 % of all, over the run and in its worst hour |
| deploys | every deploy became active |

The bounds are the code's own; `tests/unit/test_soak.py` fails when one changes without the harness, and checks
that the judge fails each criterion on a made-up run that breaks it.

## Running it

On a host with nested KVM, as root, from a checkout of the release to soak (on Patuvra's own VPS this needs the
owner's go-ahead, like every VM of the release gate):

```bash
poc/soak.sh start            # fresh VM (its own directory, unit, port 47224 and firewall table), bootstrap with the
                             # timers on, the acceptance seed, then the soak as a unit of the guest
poc/soak.sh status           # whenever: the unit and how many lines each record has
poc/soak.sh collect /root/soak-0.24.0   # after 72 hours: the results and the verdict (verdict.json)
poc/soak.sh destroy
```

The VM is the release gate's kind (`poc/vm/create.sh`): user-mode networking and a firewall table that keeps it
off the host's own services. It never touches a running app of the host. The run can be stopped and started
again on the same directory; the judge orders the samples by time and counts the whole span.
