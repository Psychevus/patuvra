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

`pctl report` prints; it sends nothing. Patuvra has no telemetry: it never reports to the project on its own (it
fetches releases and images, and talks to the services you connect it to). What reaches the project is what you
paste.

### What the report holds

Every field, and nothing else (a test fails when a field is added without a line here):

| Field | What it is |
|---|---|
| `schema`, `version` | the report's format and the Patuvra version that wrote it |
| `installed` | the release, version and time the installer recorded (no path, no host) |
| `os`, `kernel`, `arch` | the system's ID and version, the kernel release, the CPU architecture |
| `virtualization` | what `systemd-detect-virt` answers (`kvm`, `none`, ...) |
| `cpus`, `memory_mb`, `disk_gb` | the counts, and the root file system's total and free gigabytes |
| `kvm`, `nested_kvm` | whether `/dev/kvm` exists, and the KVM module's nested setting |
| `docker` | Docker's version |
| `build_isolation`, `edge` | how builds run (`vm`, `container`) and the edge (`tunnel`, `direct`, `none`) |
| `apps`, `services` | how many app environments are active, and how many services of each kind (`postgres`, ...) |
| `timers` | whether each background timer is enabled |
| `doctor` | how many `pctl doctor` findings there are of each severity (counts, not the findings) |
| `readiness` | how many readiness checks pass, and the ids of those that do not (`tunnel`, `backups`, ...) |

No host name, address, domain, app or service name, user, key, secret, path of yours or log line is in it. The
kernel release can name your provider's kernel build (`...-aws`); remove it if that matters to you.

### What you agree to by posting

* The issue is **public**: anyone can read what you paste, and it stays in the repository's history.
* The report is counted in the coverage table on this page by its issue number, and read to find and fix what
  went wrong. Nothing else is done with it: it is not sold, not combined with anything about you, and not used to
  contact you outside the issue.
* You can ask, in the issue, for it to be edited or deleted; the maintainers do it and say so there. A count it
  made in the coverage table goes with it.
* A failure also needs `pctl doctor` and the end of the relevant log: those can hold names, domains and addresses,
  so read them and remove anything private before you paste. Never paste a secret, a key or a token; if one slips
  in, rotate it, then ask for the issue to be edited.

The form asks you to tick that you read the report and agree to this before it can be sent.

## Getting help

[`.github/SUPPORT.md`](../.github/SUPPORT.md): `pctl doctor` and `pctl explain` first, the runbooks, then the
repository's Discussions for questions and an issue for a bug. A security problem never goes in public:
[SECURITY.md](../SECURITY.md). Each scenario's steps, what "done" means and what to paste when it fails:
[beta-checklist.md](beta-checklist.md).

## How it is counted

A tester counts when their report names a scenario as done on their server. The coverage table below is updated
from the reports, by issue number, and only from them: nothing is counted from private messages or estimates.

1.0 waits until the table above is covered, every scenario has been done by at least five testers, and no
report of severity high or critical is open.

## Coverage so far

None yet. The programme starts with 0.17.
