# Beta programme

Patuvra's own tests run on virtual machines of one host ([release-gate.md](release-gate.md)). Servers in the wild
differ: other providers, other kernels, no nested virtualisation, little memory, a firewall in front, an image the
provider customised. Before 1.0, the platform has to have been installed and used on such servers by people who did
not write it. This page is how that happens and how it is counted.

## Who

At least ten people, independent of the maintainers, each on their own server, together covering:

| Axis | Coverage wanted |
|---|---|
| System | Ubuntu 24.04 and Debian 12, at least three servers each |
| Provider | at least five different providers, and at least one home server or self-managed hypervisor |
| Memory | at least two servers with 2-4 GB, at least two with 8 GB or more |
| Virtualisation | at least three servers without `/dev/kvm` (builds in a container, or images from CI only) |
| Edge | the Cloudflare tunnel and direct HTTPS (`pctl ingress`), each on at least two servers |
| Use | at least five servers running a real app (not a demo) for two weeks or more |

## What a tester does

Each scenario has a short checklist in the issue form; testers report what happened, including what was confusing.

1. Install with the one-command installer on a fresh server ([install.md](install.md)).
2. Deploy a first app: a ready-made app, a repository with a Dockerfile, and one without (a recipe).
3. Connect a private repository on GitLab, Gitea or GitHub and push a change.
4. Add a PostgreSQL database to an app, deploy a schema change, then try to roll back.
5. Invite a second person; sign in with a passkey.
6. Reboot the server; check that every app came back.
7. Back up, then restore a volume or a database (`pctl service drill`).
8. Upgrade to the next release when it comes out.

## How to report

Open an issue with the **Beta report** form and paste the output of:

```bash
sudo pctl report
```

It says what kind of server this is (system, kernel, virtualisation, CPUs, memory, disk, Docker version, how
builds and the edge are set up, how many apps and services, the timers, the number of doctor findings by severity,
the open readiness items) and never which one: no host name, address, domain, app name, key or path. Read it before
pasting. A failure also needs `pctl doctor` and the end of the relevant log; remove anything private from those.

## How it is counted

A tester counts when their report names a scenario as done on their server. The coverage table below is updated
from the reports, by issue number, and only from them: nothing is counted from private messages or estimates.

1.0 waits until the table above is covered, every scenario has been done by at least five testers, and no
report of severity high or critical is open.

## Coverage so far

None yet. The programme starts with 0.17.
