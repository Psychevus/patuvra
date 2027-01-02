# What each app used: by the hour, for a bill or to know

```bash
sudo pctl usage --on                                # count from now on
pctl usage                                          # this month, by app
pctl usage --month 2026-12 --org acme --by day      # one organization, day by day
pctl usage --since 2026-12-01 --until 2026-12-08 --by hour --csv > week.csv
sudo pctl usage --url https://billing.example.com/patuvra      # also send every finished hour there
```

In Bridge: **Access > Usage**. For programs: `GET /api/v1/usage` ([api-v1.md](api-v1.md)). Until it is turned on nothing is counted and nothing is kept.

## What is counted

Once a minute, for each environment that has containers, jobs and releases on trial with them:

| Figure | Where it comes from |
|---|---|
| `cpu_seconds` | the kernel's own counter of each container. What it counted while nobody looked is counted at the next look, so nothing is lost and nothing is counted twice |
| `memory_gib_hours` | the memory each container held (as `docker stats` says it: without files that the kernel keeps in memory as long as nobody needs the room), over the time |
| `storage_gib_hours` | the size of the environment's volumes and of the database services that only this environment uses, measured once a day. A database that several environments share is in none of them. `null`: not measured |
| `requests`, `response_bytes` | the front door's log: requests under the app's names that went to one of its releases, answered or not, and the bytes of the answers' bodies. Not in it: requests that the sign-in of a private app stopped, traffic on a [TCP port](ports.md), and what the app itself sent out |
| `minutes` | how much of the hour somebody looked. An hour of a server that ran the whole time has 59 to 61 |

**`minutes` is there so that nobody bills a guess.** A server that slept for half an hour has 30 there, and the memory of that half hour is not in the figures. A container that lived for less
than a minute between two looks is not seen at all.

An hour is written down once, two minutes after it is over, with the organization and customer that the app had then. It does not change afterwards, also when the app moves to another
organization or the clock is set back. 14 months are kept, in `usage/` of the state tree (one line for each hour), and they are in the backups.

The figures describe what ran here. They are not prices: those, taxes and invoices are your billing's work.

## Sending it to a billing system

`--url` sends every finished hour as [CloudEvents](https://github.com/cloudevents/spec/blob/main/cloudevents/formats/json-format.md) in the batched JSON form, one event for each environment:

```json
[{"specversion": "1.0", "id": "3f9c1a7be204/2026-12-30T13:00:00Z/shop/production", "source": "/patuvra/box-one",
  "type": "patuvra.usage.hour", "subject": "cus_123", "time": "2026-12-30T14:00:00Z", "datacontenttype": "application/json",
  "data": {"from": "2026-12-30T13:00:00Z", "to": "2026-12-30T14:00:00Z", "organization": "acme", "customer": "cus_123",
           "app": "shop", "env": "production", "minutes": 60, "cpu_seconds": 412.7, "memory_gib_hours": 0.51,
           "storage_gib_hours": 2.4, "requests": 18230, "response_bytes": 92110233}}]
```

`subject` is the organization's customer number, or its id, or the app's name if it is in none. The address must be `https://`, or plain `http://` on this machine.

**Every event arrives at least once, and has an id that never changes.** An hour is sent again, with growing pauses up to an hour, until the address answers with a 2xx. The next hour waits for it. So
the receiver counts by `id` and counts nothing twice. If it takes nothing for an hour, the doctor says so and the owner is told ([notifications.md](notifications.md)).

**Every message is signed** as the [Standard Webhooks](https://github.com/standard-webhooks/standard-webhooks/blob/main/spec/standard-webhooks.md) specification says, with the headers `webhook-id`,
`webhook-timestamp` and `webhook-signature`. The secret (`whsec_…`) is shown once, when the address is set. Libraries for it exist in most languages; by hand it is
`base64(HMAC-SHA256(secret, id + "." + timestamp + "." + body))`. Check it before you believe a message, and refuse timestamps that are more than a few minutes off.

```bash
sudo pctl usage --test                       # an empty event of type patuvra.usage.test, now
sudo pctl usage --new-secret                 # another secret: for a day messages carry both signatures
sudo pctl usage --resend 2026-12-01          # those hours once more, with the ids they had
sudo pctl usage --url none                   # keep counting, send nowhere
sudo pctl usage --off                        # neither; what was counted stays
```

A new address gets the hours from then on; `--resend` gives it the earlier ones. The secret is in `/etc/paas/keys/usage-secret` (root only).

## Who sees it

Everybody who sees an app sees what it used. An account limited to some apps, or in an organization, sees those, without what the billing calls the customer.

Proof: `tests/unit/test_usage.py`, and `tests/realistic/org_e2e.py` on an installed server, where the figures are held against a program that burns a known amount of CPU and a client that counts its
own requests.
