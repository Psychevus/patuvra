# Prometheus / OpenMetrics export

Every minute, `paas-metrics.timer` writes one snapshot of the platform in the OpenMetrics text format to
`/run/paas-metrics/paas.prom`. You can scrape it in three ways:

* **Loopback endpoint** (opt-in): run `sudo systemctl enable --now paas-metrics-export.socket` to serve the snapshot
  at `http://127.0.0.1:9464/metrics`. The server never runs pctl. It runs as a throwaway user with no network of its
  own and a read-only file system, and it can read only that file. If the timer has stopped, it answers 503 instead
  of serving old numbers as current. To reach it from elsewhere, use your WireGuard access or an SSH tunnel. It is
  never published on a public address.
* **node_exporter**: set `metrics_textfile_dir = "/var/lib/node_exporter/textfile_collector"` in platform.toml.
  The same snapshot is copied there.
* **By hand**: `pctl metrics export` prints the snapshot. It needs the read role.

## What is in it

| Family | Labels | Meaning |
|---|---|---|
| `paas_build_info` | `version` | platform version |
| `paas_host_memory_total_bytes`, `_available_bytes`, `paas_host_disk_total_bytes`, `_free_bytes`, `paas_host_load` | `window` | the host |
| `paas_host_cpu_seconds_total`, `paas_host_cpu_busy_seconds_total` | | CPU time, all cores |
| `paas_app_memory_committed_bytes`, `paas_app_memory_budget_bytes` | | admission: limits reserved vs `memory_budget` |
| `paas_release_info`, `paas_release_since_timestamp_seconds`, `paas_release_pending` | `app`, `env`, `release`, `source` | what is live, since when, and whether a release waits for approval |
| `paas_docker_up`, `paas_edge_up` | | 1 when Docker, and the proxy in front of the apps, answer. While Docker does not, nothing below that needs it is in the snapshot |
| `paas_app_up` | `app`, `env` | 1 when every container of the live release runs and is healthy; 0 also for an app that has none left |
| `paas_app_copies` | `app`, `env` | how many copies of the app run now, only where the number follows the load (`replicas_max`, since 0.28) |
| `paas_objective_breached`, `paas_objective_used_ratio` | `app`, `env`, `objective` | whether the app keeps what it promises ([objectives.md](objectives.md)), and how much of what a day allows was used in the last one; only for apps with an objective (since 0.28) |
| `paas_service_up` | `service`, `kind` | the same for a data service, unless it is stopped on purpose |
| `paas_container_healthy`, `_restarts_total`, `_memory_bytes`, `_cpu_seconds_total`, `_cpu_throttled_seconds_total` | `app`, `env`, `container` | each container of a live release |
| `paas_http_requests_5m`, `paas_http_error_ratio_5m`, `paas_http_latency_5m_seconds` | `app`, `env`, `release`, `quantile` | the edge's golden signals per release, last 5 minutes |
| `paas_deploys_total` | `app`, `env`, `result` | outcomes kept in the history |
| `paas_job_last_result`, `paas_job_last_duration_seconds`, `paas_job_recent_failures`, `paas_job_recent_missed` | `app`, `env`, `job`, `result` | scheduled jobs |
| `paas_canary_weight_percent` | `app`, `env`, `release` | a running canary's share |
| `paas_docker_guard_refused_total`, `paas_docker_guard_installed` | | the Docker guard |
| `paas_backup_last_success_timestamp_seconds` | | last complete backup: every part stored |
| `paas_backup_last_run_complete` | | 1 when the newest run stored every part, 0 when it was partial or failed |
| `paas_service_backup_last_success_timestamp_seconds` | `service` | last complete dump of a data service |
| `paas_doctor_findings` | `severity` | open findings, from the hourly audit |

The snapshot never contains a secret, an environment value or a log line.

## Alert rules to start from

```yaml
groups:
- name: platform
  rules:
  - alert: AppErrorsHigh
    expr: paas_http_error_ratio_5m > 0.05 and paas_http_requests_5m > 50
    for: 5m
  - alert: AppDown
    expr: paas_app_up == 0
    for: 3m
  - alert: DataServiceDown
    expr: paas_service_up == 0
    for: 3m
  - alert: DockerDown
    expr: paas_docker_up == 0
    for: 3m
  - alert: EdgeDown
    expr: paas_edge_up == 0
    for: 3m
  - alert: BackupOld
    expr: time() - paas_backup_last_success_timestamp_seconds > 30 * 3600
  - alert: JobFailing
    expr: paas_job_last_result{result=~"failed|timeout"} == 1
  - alert: DockerGuardRefused
    expr: increase(paas_docker_guard_refused_total[1h]) > 0
  - alert: DoctorCritical
    expr: paas_doctor_findings{severity="critical"} > 0
  - alert: SnapshotStale
    expr: time() - paas_snapshot_timestamp_seconds > 300
  - alert: ServerDown
    expr: up{job="patuvra"} == 0
    for: 3m
```

`up{job="patuvra"}` takes the name you give this server in `scrape_configs`. Prometheus keeps the label `job` for that name: a
scheduled job's own name is in `exported_job` there, unless you set `honor_labels: true`.

Proof: `tests/unit/test_openmetrics.py`. The snapshot passes the reference OpenMetrics parser
(`prometheus_client`), labels are escaped, the file is written 0644, the server answers only `/metrics`, and a
stale snapshot gets 503.
