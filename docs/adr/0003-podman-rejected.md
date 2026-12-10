# ADR-0003: Podman/Quadlet considered and rejected (for now)

Status: accepted - 2026-12-01

Podman + Quadlet + systemd would remove the root daemon and give native health-gated units,
timers and socket activation. On Ubuntu 24.04 the archive has podman 4.9.3 with netavark 1.4.0,
which predates network isolation options and several Quadlet features; using newer builds means
a third-party repo for the whole container stack. Docker 29 with userns-remap, no published
ports, and no socket exposure to containers captures most of the security benefit.
Revisit when the host moves to Ubuntu 26.04 (Podman 5.x in the archive).
