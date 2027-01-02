# Organizations: some of the apps, and the people who work on them

One server often carries the apps of several customers or teams. An organization puts some of the apps and the people who work on them under one name:

- its people see its apps and nothing else of the server: no other app's name, no server pages, no settings;
- each has a role in it, and another one on single apps where that is needed;
- a **manager** of the organization invites, changes and removes its people, without being an admin of anything;
- what its apps use is counted under its name, for a bill ([usage.md](usage.md));
- it can be given its own part of the audit trail, signed ([audit.md](audit.md#signed-exports)).

Without organizations nothing changes: accounts are as [team.md](team.md) says.

## Making one

In Bridge: **Access > Organizations > New organization**. Or on the server:

```bash
sudo pctl org make acme "Acme GmbH" --customer cus_123     # --customer: what your billing calls it (optional)
sudo pctl org apps acme shop blog                          # exactly these; an app belongs to one organization at most
sudo pctl org invite acme mia@example.com manager          # a link that works once; the account sees acme's apps only
sudo pctl org person acme lee@example.com read shop=deploy blog=none     # somebody who has an account here already
pctl org                                                   # all of them, their apps and people
```

| Role | On every app of the organization | Besides |
|---|---|---|
| `read` | sees it | |
| `deploy` | also rolls back, approves releases, runs jobs | |
| `manager` | as `deploy` | invites people, changes their roles, takes them out, withdraws invitations |

`APP=none` hides an app from somebody, `APP=read` and `APP=deploy` give another role there. An app that comes to the organization later has the role on the organization. Changes
apply at the person's next click.

## What a manager can and cannot do

A manager sees **Access > Your organization** and works on its people there. Before somebody gets more than they had, Bridge asks the manager for their passkey or code once more, as it does
for an admin ([team.md](team.md#it-is-you-once-more)).

A manager cannot:

- change which apps the organization has, its name or its customer number, or see what the billing calls it;
- see or change the people of another organization, or learn that there is one;
- take in an account that exists on the server already, or replace an invitation that somebody else has sent to the same address: an admin does that;
- raise an account that may only read on this server to one that deploys: that account may be in other organizations too. An
  admin of the server does it (`pctl org person`), and it counts from the person's next sign-in;
- take themselves out: another manager or an admin does.

## Accounts that were there before

An account without a limit sees every app. When an admin adds it to an organization, that ends: it sees the organization's apps. What it was given by name before
(`pctl users apps`) it keeps. An account can be in several organizations and sees the apps of all of them, each with its role there.

Who leaves the last organization, or whose organization is removed, sees nothing then, and not everything again. To let an account see every app once more, take it out and lift its limit:
`sudo pctl users apps EMAIL`.

An admin of the server is in no organization: there is nothing they do not have. An account that becomes an admin leaves them.

`sudo pctl org remove ID` takes the organization away. Its apps go on running, its people keep their accounts, its open invitations end, and the hours that were counted keep its name.

## How far apart they are

The apps of two organizations share this server's kernel, its Docker, its front door and its disk, like all apps here. What keeps them apart is what keeps any two apps apart: each
environment has networks of its own, containers run without extra rights, and memory, CPU and log share are limited ([threat-model.md](threat-model.md)). What keeps the *people* apart is
Bridge's broker: it reads the list of accounts again at each request and refuses what is about an app that is not theirs. An address of Bridge that is not on the short list for limited
accounts is refused, so a new page is closed to them until somebody opens it on purpose.

That is right for customers who trust you to run their apps, and for teams of one company. For customers who may attack each other through what they deploy, use one server for each. A shared
kernel is not a wall between enemies.

An organization has no memory or CPU budget of its own: limits are per environment (`memory`, `cpus` in `paas.toml`), and the server's budget is for all.

## Where it is kept

In the list of accounts, `/etc/paas/keys/users/users.json` (root and the broker), under `orgs`. It is in every backup of the configuration. Every change is an event with who made it:
`org.made`, `org.changed`, `org.removed`, `org.person`, `org.left`, and `user.invited` with the organization's id.

After going back to 0.27, which knows nothing of organizations, their people keep the limit they had been given by name. Whoever was in an organization and had none sees nothing, because the
limit they carry names no app.

Proof: `tests/unit/test_orgs.py` asks every address of the broker as a manager for an app of another organization, and walks 300 random ways through joining, leaving and moving apps;
`tests/realistic/org_e2e.py` does it on an installed server with two organizations, through the real Bridge.
