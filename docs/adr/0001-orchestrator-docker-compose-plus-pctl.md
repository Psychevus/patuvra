# ADR-0001: Docker Compose + a small control plane (pctl) instead of a PaaS panel

Status: accepted (PoC verified) - 2026-12-01

## Context
10-15 independent apps on one 12 GiB VPS. Needs GitOps, health-gated deploys, rollback,
previews, isolation, and AI-operability. Candidates evaluated: Coolify, Dokploy, CapRover,
Dokku, Kamal 2, Komodo, k3s, Nomad, Docker Swarm, doco-cd, plain Compose.

## Decision
Plain Docker Compose files as the app manifest, driven by `pctl`, a dependency-free Python
control plane (stdlib only) run from systemd timers.

## Reasons
* Panels (Coolify/Dokploy/CapRover) keep state in their own DB (not Git), hold root-equivalent
  access (Docker socket, root SSH key), cost 0.5-1.5 GiB RAM, and Coolify disclosed 11 critical
  flaws in Jan 2026. Dokploy is the best panel option and remains the fallback (ADR alternative).
* doco-cd deploys Compose from Git but has no health-gated switch, release history or rollback;
  adding those around it would duplicate the control loop.
* Kamal 2 / kamal-proxy is push-based over SSH from CI (CI compromise = root on host).
* k3s/Nomad: RAM and operational weight; Nomad is BSL-licensed.
* Compose files stay portable (`docker compose up` locally), pctl adds policy at deploy time.

## Consequences
As written on the date above, and no longer true: about 1.9k lines of Python, and no GUI. What the control plane costs
today and what bounds it is in [ADR-0009](0009-size-budget-and-module-boundaries.md).
