# ADR-0008: Observability without a metrics stack

Status: accepted - 2026-12-01. How lines reach the journal changed with [ADR-0010](0010-each-container-its-own-log-share.md)

journald (bounded to 1 GiB / 30 days) is the only log store; Docker's journald driver tags
every line with app/env/release. Metrics come from cgroup v2 files and /proc into SQLite
(`pctl metrics collect`, 1/min, 35-day retention) and sysstat for host history; `pctl capacity`
does a linear 7-day forecast. Prometheus/Grafana/Loki would cost 300-600 MiB of RAM on a
12 GiB host for little added value at this scale. Revisit (VictoriaMetrics + vmalert) if more
than ~20 services or multi-host. External uptime monitoring is mandatory (free tier).
