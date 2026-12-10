# ADR-0007: Docker userns-remap on

Status: accepted (PoC verified) - 2026-12-01

Container uid 0 maps to host uid 100000 (Caddy runs as host uid 100000; apps as 110001).
A container escape lands in an unprivileged host uid. Costs: no host network/pid for containers
(policy forbids them anyway), containerd image store unavailable (overlay2 is used), volume and
secret ownership must be mapped (pctl derives the base from daemon.json + /etc/subuid without
calling Docker). Enabling it on a host with existing containers hides them - fine for a fresh
host, must be decided before the first workload.
