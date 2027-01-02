"""The settings this release knows, by table: a key in paas.toml or platform.toml that is none of them does nothing, and is said.

Until 0.25 such a key was accepted without a word (LEAD-2 of the reassessment): `stratgey = "recreate"`, `drain_second = 30` or a
table named `[environments.production]` changed nothing, and the owner believed a safety or rollback option was on. The keys of
compose.yaml and of [bindings.X], [jobs.X], [release], [migration], [data], [rehearsal] and [autodeploy] were always checked by their own readers;
these are the rest. It is a warning, not a refusal: a file with a harmless leftover goes on deploying.

    app(paas)          [warning] of a paas.toml, app-wide ones first       (pctl validate, pctl plan, doctor)
    of_env(paas, env)  those that concern one environment
    server(conf)       [warning] of a platform.toml                        (doctor)

tests/unit/test_known_keys.py reads the sources for every key they ask for, so that a new setting cannot be forgotten here, and
checks every TOML block of the documentation against these tables.
"""
from __future__ import annotations

import difflib
import re

import issues

EXAMPLE = re.compile(r"[:/]OWNER/")      # in the values that host/files/platform.production.toml ships with: nobody has set them

APP = {"name", "route_service", "port", "health_path", "watch_path", "env", "defaults", "bindings", "jobs", "release", "migration",
       "backup", "autodeploy", "data", "rehearsal"}
BACKUP = {"volumes"}
ENV = {"memory", "cpus", "pids", "strategy", "drain_seconds", "wait_timeout", "read_only", "hosts", "secrets", "secrets_for",
       "secrets_env", "enabled", "compat", "egress", "egress_try", "ports", "host_dirs", "private", "recovery", "replicas", "replicas_max", "scale_cpu", "scale_requests", "scale_down_after", "slo_error_rate", "slo_p95_ms", "variables", "bindings", "seed",
       "canary_steps", "canary_step_seconds", "canary_min_requests", "canary_require_traffic", "canary_slo_error_rate",
       "canary_slo_p95_ms", "canary_step_rules", "canary_segment"}
PLATFORM = {
    "accept_verified_merges", "acme_ca", "acme_email", "age_identity", "allow_non_fast_forward", "allowed_domains",
    "allowed_public_ports", "allowed_signers", "auto_rollback_window", "autodeploy_ssh_config", "backup_env", "backup_images",
    "backup_keep_days", "backup_keep_months", "backup_keep_weeks", "build_base_max_days", "build_cache_gb",
    "build_cache_keep_gb", "build_cache_max_days", "build_cache_total_gb", "build_container_cpus", "build_container_image",
    "build_container_memory_mb", "build_container_probe_image", "build_dir", "build_disk_reserve_gb", "build_isolation",
    "build_memory_reserve_mb", "build_timeout_min", "build_vm_cpus", "build_vm_memory_mb", "build_vm_ssh_port",
    "console_hosts", "deploy_key_dir", "direct_https", "direct_https_bind", "direct_https_console", "direct_https_intake",
    "docker_restart_after", "domain", "edge_compose", "edge_domain", "edge_log_drop_headers", "edge_network", "edge_project", "exec_dir", "git_dir",
    "image_gc", "image_gc_grace_days", "image_scan", "instance_id", "instance_name", "intake_audience", "intake_feed_dir",
    "intake_state_dir", "keep_releases", "ledger_dir", "legacy_app_env", "memory_budget", "metrics_dir",
    "alive_url", "metrics_textfile_dir", "notify_format", "notify_second_format", "notify_second_url", "notify_source", "notify_url", "offsite_status", "onboarding_local_commit",
    "onboarding_local_paths", "organization", "otlp_events", "otlp_requests", "otlp_traceparent", "otlp_url", "preview_budget", "preview_domain", "proxy_container", "proxy_url",
    "registry_container", "release_check", "release_repository", "repo_branch", "repo_dir", "repo_url",
    "require_signed_commits", "run_dir", "state_dir", "usage", "usage_url", "watch_hosts", "watch_plans"}
POLICY = {"allowed_registries", "max_memory", "max_cpus", "allowed_cap_add", "require_healthcheck", "auto_apply_max_risk",
          "max_previews_per_app", "preview_ttl_hours", "image_signatures", "app_ports"}
HOST_DIR = {"path", "grants"}
# what is taken apart before any check of its own sees it. A string in secrets_for has always worked: it stays
SHAPES = {"route_service": str, "env": dict, "defaults": dict, "backup": dict, "bindings": dict}
ENV_SHAPES = {"hosts": list, "secrets_for": (list, str)}
SHAPE_NAMES = {str: "a text", dict: "a table", list: "a list", (list, str): "a list"}
DOCKER_GUARD = {"bind_roots"}
SERVER = {"platform", "policy", "host_dirs", "docker_guard"}


def variables_of(m):
    """`secrets_env` in one level: {"VARIABLE": "KEY"} for every service that gets the secrets, {"web.VARIABLE": "KEY"} for `web` alone, whose own
    entry counts more. TOML reads an unquoted `web.VARIABLE = "KEY"` as a table; both mean the same here."""
    if not isinstance(m, dict):
        return m
    out: dict = {}
    for k, v in m.items():
        out.update({f"{k}.{var}": key for var, key in v.items()} if isinstance(v, dict) else {k: v})
    return out


def _near(key: str, known: set[str]) -> str | None:
    near = difflib.get_close_matches(key.lower().replace("-", "_"), sorted(known), 1, 0.72)
    if near:
        return near[0]
    return next((k for k in sorted(known, key=len, reverse=True) if len(k) >= 3 and (key.startswith(k) or k.startswith(key) and len(key) >= 4)),
                None)


def _unknown(table, known: set[str], where: str, elsewhere: dict[str, set[str]] | None = None) -> list[str]:
    out = []
    for key in sorted(table) if isinstance(table, dict) else []:
        if key in known:
            continue
        home = next((name for name, keys in (elsewhere or {}).items() if key in keys), None)
        near = None if home else _near(str(key), known)
        shown = f"[{where + '.' if where else ''}{key}]" if isinstance(table[key], dict) and not home else f"{f'[{where}] ' if where else ''}{key}"
        out.append(f"{shown} is not a setting this release knows, so it does nothing"
                   + (f"; it belongs in {home}" if home else f"; did you mean {f'[{near}]' if shown.startswith('[') and shown.endswith(']') else near}?"
                      if near else ""))
    return out


def misshapen(paas: dict) -> str | None:
    """The first setting of an app that is another kind of value than its readers take apart: `env = 1`, `hosts = "a.b"`."""
    def wrong(table: dict, shapes: dict, where: str = "") -> list[str]:
        return [f"{where}{k} must be {SHAPE_NAMES[kind]}" for k, kind in shapes.items() if k in table and not isinstance(table[k], kind)]
    out = wrong(paas, SHAPES)
    if not out:
        envs = paas.get("env") or {}
        out = wrong(envs, dict.fromkeys(envs, dict), "env.")
        for name, table in (("defaults", paas.get("defaults") or {}), *((f"env.{e}", t) for e, t in envs.items())):
            out += wrong(table, ENV_SHAPES, f"{name}.") if isinstance(table, dict) else []
    return out[0] if out else None


def shared(paas: dict) -> list[str]:
    """What concerns every environment of the app."""
    out = _unknown(paas, APP, "", {"[env.<environment>]": ENV})
    out += _unknown(paas.get("backup"), BACKUP, "backup")
    return out + _unknown(paas.get("defaults"), ENV, "defaults", {"the top of the file": APP})


def own(paas: dict, env: str) -> list[str]:
    envs = paas.get("env")
    return _unknown((envs or {}).get(env) if isinstance(envs, dict) else None, ENV, f"env.{env}", {"the top of the file": APP - ENV})


def of_env(paas: dict, env: str) -> list[str]:
    return shared(paas) + own(paas, env)


def app(paas: dict) -> list[str]:
    envs = paas.get("env")
    return shared(paas) + [w for e in (sorted(envs) if isinstance(envs, dict) else []) for w in own(paas, e)]


def server(conf: dict) -> list[str]:
    """`conf`: platform.toml as it is written, not merged with the defaults."""
    out = _unknown(conf, SERVER, "", {"[platform]": PLATFORM, "[policy]": POLICY})
    out += _unknown(conf.get("platform"), PLATFORM, "platform", {"[policy]": POLICY})
    out += _unknown(conf.get("policy"), POLICY, "policy", {"[platform]": PLATFORM})
    out += _unknown(conf.get("docker_guard"), DOCKER_GUARD, "docker_guard", {})
    dirs = conf.get("host_dirs")
    return out + [w for n in (sorted(dirs) if isinstance(dirs, dict) else []) for w in _unknown(dirs[n], HOST_DIR, f"host_dirs.{n}")]


def findings(p, ctx) -> list[dict]:
    """The doctor's: one per file, with what to do."""
    import tomllib

    import safefs
    files = []
    for name in p.list_apps(ctx.repo) if ctx.repo.exists() else []:
        try:
            files.append((name, f"apps/{name}/paas.toml in the state repository", app(p.load_paas(ctx.repo, name)), f"pctl validate {name}"))
        except (p.PctlError, OSError, ValueError):
            continue                                       # a file that cannot be read is reconcile's failure, and said there
    if ctx.conf_path.is_file():
        files.append(("platform", str(ctx.conf_path), server(tomllib.loads(safefs.read_text(ctx.conf_path))), "pctl doctor"))
    return [issues.finding("medium", ("A setting" if len(warned) == 1 else f"{len(warned)} settings") + " of "
                          + (f"{name} do" if name != "platform" else "this server do") + ("es" if len(warned) == 1 else "") + " nothing",
                          warned[:6], [{"text": "a misspelt name, the wrong table, or a setting of another release", "confidence": "high"}],
                          [issues.act(f"correct or remove it in {where}, then {check}")], subject=name)
            for name, where, warned, check in files if warned]
