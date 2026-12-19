# Patuvra - product identity and design direction

> A private platform where applications are built, inspected and launched safely on your own server.
> Name, mark and colours: docs/brand/patuvra.md (professional trademark clearance pending).

## What it is
A single-host, GitOps-native private PaaS that a developer actually prefers over hosted
platforms: deploys from signed commits, health-gated blue/green releases, instant offline
rollback, previews, encrypted secrets, and an operator experience that explains itself.
It has no database of its own and no third-party Python dependencies; its control plane is a set of systemd
units. Its memory is measured, not estimated: at rest 283 MB including the Docker engine and 131 MB without it on a fresh
Ubuntu 24.04 install with one app, 326 MB and 176 MB with Bridge open (release evidence for 0.24.0;
[footprint.md](footprint.md) has the method).

## Product principles
1. **Calm by default, evidence on demand.** The first screen answers "is everything fine?" in one
   sentence. Every claim links to the observation behind it.
2. **The machine does the routine; the human decides the irreversible.** Deterministic automation
   for convergence and healing; explicit, typed confirmation for anything that changes production,
   and out-of-band human confirmation for anything an AI agent requests.
3. **Git is the source of truth; the host is a cache.** Every running release is reproducible from a
   commit and a digest. Nothing is clicked into existence.
4. **One accent, zero theatre.** No decorative charts, no gradients, no dashboards-for-dashboards.
   Visual weight is reserved for state that needs attention.
5. **Keyboard first, mouse friendly, phone capable.**
6. **Intelligence without dependence.** Diagnosis, failure explanation, regression detection and
   onboarding are deterministic and work offline. Language models are optional clients (via MCP),
   never part of the control loop, and they cannot bypass roles.

## Vocabulary (used identically in CLI, console, API, MCP and docs)
| Term | Meaning |
|---|---|
| app | a deployable unit with its own repo and manifest |
| environment | production, staging, or a preview (`pr-<n>`) of an app |
| release | an immutable, content-addressed snapshot (sha256 of manifest + digests + config + secret ciphertext) |
| live | the release currently receiving traffic |
| rail | the ordered history of releases of one environment |
| observation / likely cause / next step | the three parts of every diagnosis |

## Visual identity ("Bridge")
* **Palette**: night (#0a0a0b) and off-white (#f4f3eb); one accent, *Live lime* (#c5f82a dark / #536900 light),
  reserved for live, primary and selected states. Semantic colours only for state: amber settling/warning, coral
  failing, lilac running.
* **Type**: Inter, subset and served by Bridge itself (no third-party font requests), tabular numerals,
  monospace only for identifiers (release ids, digests, commands).
* **Shape**: 8 to 12 px radius, hairline borders, generous line-height, dense lists instead of card grids.
* **Mark**: the deployable p (docs/brand/patuvra.md).

## Signature interactions
* **Release Rail** - every environment shows its releases as notches on a rail: filled lime = live,
  hollow = previous, diamond = failed/blocked. Click to inspect, Shift-click two to compare, `[` `]`
  to move, `c` to compare with live, one button + typed confirmation to roll back.
* **Vitals sentence** - "3 apps across 4 environments. Everything is healthy. 416 MB of 6 GB memory
  budget committed - last deploy 4 min ago."
* **Attention list** - Doctor findings, each expandable into Observed / Likely cause / Next steps with
  copyable commands labelled by risk (safe / changes-state / destructive).
* **Command palette** (`⌘K`, `/`) - every page, app, environment, domain, finding and action.
* **Golden signals by release** - traffic, 5xx rate and latency per release from proxy logs, with a
  regression verdict against the previous release.
* **Topology** - Internet -> Cloudflare -> proxy -> app environments, drawn from real routes; unlinked
  pieces are dashed, healthy flows animate subtly (and stop under reduced motion).

## Experience map
| Moment | Experience |
|---|---|
| Onboard a repo | `pctl init ./app --name app --write` detects the framework, writes Dockerfile, manifest and CI workflow; `pctl validate` before the first PR |
| Deploy | merge a signed commit; the console shows the new notch appear and become live |
| Something breaks | Doctor shows the finding with evidence; `pctl explain` classifies the failure and proposes the recovery |
| Roll back | select the previous notch, review the diff, type the environment, confirm |
| AI assistance | an agent (MCP, read-only role) investigates and may *request* a rollback; a human confirms with `pctl confirm <id>` |

## Differentiation
Most self-hosted panels optimise for clicking things into existence and keep their own database.
Patuvra optimises for *not needing to look*: reproducible state in Git, releases that explain
themselves, a control loop that recovers from its own interruption, and an AI interface that can
investigate everything but change nothing without a human.
