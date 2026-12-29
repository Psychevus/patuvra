"""Server settings that are safe to change from Bridge: a short allow-list of platform.toml keys, each typed and
bounded, written line by line so the rest of the file (comments, keys Bridge does not know) stays as it was.

Everything about trust stays out of reach here: the state repository, its signers, signed commits, public ports,
the domain, direct HTTPS and certificates have their own commands (pctl setup, pctl domain, pctl ingress) and are
never changed from a web page. Bridge's broker cannot write /etc itself; it runs `pctl config set` through systemd,
which checks everything again (pctl.py, config command)."""
import json
import math
import os
import re
import tomllib

from product import PRODUCT
import safefs  # noqa: E402 - pctl's own module: reads below the broker's trees


class ConfigError(Exception):
    pass


def _cpus() -> int:
    return os.cpu_count() or 1


def _mem_total() -> int:
    try:
        with safefs.ropen("/proc/meminfo") as f:           # closed on the early return too
            for line in f:
                if line.startswith("MemTotal:"):
                    return int(line.split()[1]) * 1024
    except OSError:
        pass
    return 0


# key: (section, kind, label, help, when it takes effect)
FIELDS = {
    "instance_name": ("platform", "text", "Server name",
                      "How this installation names itself: in Bridge, notifications and the recovery kit.", "now"),
    "organization": ("platform", "text", "Organization", "Shown in Bridge beside the server name. Optional.", "now"),
    "memory_budget": ("platform", "size", "Memory for apps",
                      "What all apps together may reserve, a release starting beside the live one included. A deploy "
                      "that would go over it waits.", "at the next deploy"),
    "keep_releases": ("platform", "int", "Releases kept per environment",
                      "Older releases and their images are removed. A rollback reaches only the kept ones.",
                      "at the next deploy"),
    "auto_rollback_window": ("platform", "int", "Automatic rollback window (seconds)",
                             "A release that fails its health check this long after going live is rolled back by "
                             "itself. 0 turns this off.", "at the next deploy"),
    "max_memory": ("policy", "size", "Most memory per app",
                   "The validator refuses an app environment that asks for more.", "at the next deploy"),
    "max_cpus": ("policy", "float", "Most CPUs per app", "The validator refuses an app environment that asks for more.",
                 "at the next deploy"),
    "auto_apply_max_risk": ("policy", "int", "Risk gate",
                            "A release whose risk score is above this waits for a person to approve it. Lower is "
                            "stricter: 0 holds every change, 4 lets routine image updates through.", "at the next deploy"),
    "build_isolation": ("platform", "choice", "Where builds run",
                        "vm: a throwaway virtual machine (needs KVM; the default and the stronger isolation). "
                        "container: a hardened container for servers without KVM, weaker isolation "
                        "(docs/autodeploy.md). Changing it prepares the new mode in the background.", "after setup"),
    "build_timeout_min": ("platform", "int", "Build time limit (minutes)",
                          "A build that runs longer is stopped and reported.", "at the next build"),
    "build_cache_keep_gb": ("platform", "int", "Build cache kept per app (GB)",
                            "The cache is pruned to this after each build.", "at the next build"),
    "build_cache_total_gb": ("platform", "int", "Build cache of all apps together (GB)",
                             "The cache of the app built longest ago goes first when it is more. 0 means a fifth of the "
                             "disk, at most 40.", "after the next build"),
    "build_memory_reserve_mb": ("platform", "int", "Memory kept free during builds (MB)",
                                "A build waits until this much memory stays free beside it.", "at the next build"),
}
CHOICES = {"build_isolation": ("vm", "container")}
INTS = {"keep_releases": (2, 50), "auto_rollback_window": (0, 86400), "auto_apply_max_risk": (0, 12),
        "build_timeout_min": (5, 240), "build_cache_keep_gb": (1, 1000), "build_cache_total_gb": (0, 10000),
        "build_memory_reserve_mb": (256, 65536)}
TEXT_RE = re.compile(r"^[^\x00-\x1f\x7f\"\\]{0,80}\Z")


def defaults(pctl) -> dict:
    import builder
    d = {**pctl.DEFAULT_CONF["platform"], **pctl.DEFAULT_CONF["policy"], **builder.DEFAULTS}
    d.setdefault("build_isolation", "vm")
    d.setdefault("instance_name", "")
    d.setdefault("organization", "")
    return d


def bounds(pctl, key: str, effective: dict) -> dict:
    if key == "memory_budget":
        total = _mem_total()
        return {"min": "256m", "max": f"{max(256, (total - (512 << 20)) >> 20)}m" if total else None}
    if key == "max_memory":
        return {"min": "64m", "max": str(effective.get("memory_budget") or "")}
    if key == "max_cpus":
        return {"min": 0.1, "max": float(_cpus())}
    if key in INTS:
        lo, hi = INTS[key]
        return {"min": lo, "max": hi}
    if key in CHOICES:
        return {"choices": list(CHOICES[key])}
    return {"max_length": 80}


def show(pctl, ctx, text: str) -> dict:
    """Each changeable setting: its value now, where it comes from, its bounds and when a change takes effect."""
    conf = tomllib.loads(text)
    d = defaults(pctl)
    eff = {k: (conf.get(sec) or {}).get(k, d.get(k)) for k, (sec, *_rest) in FIELDS.items()}
    out = []
    for k, (sec, kind, label, help_, effect) in FIELDS.items():
        out.append({"key": k, "section": sec, "kind": kind, "label": label, "help": help_, "effect": effect,
                    "value": eff[k], "default": d.get(k), "set_in_file": k in (conf.get(sec) or {}),
                    **bounds(pctl, k, eff)})
    return {"file": str(pctl.CONF_PATH), "settings": out,
            "elsewhere": [f"{PRODUCT['cli']} setup: the state repository and its signing key",
                          f"{PRODUCT['cli']} domain: the platform domain",
                          f"{PRODUCT['cli']} ingress: direct HTTPS, ports 80 and 443, certificates",
                          f"{PRODUCT['cli']} notify, or Integrations > Notifications: where alerts go"]}


def clean(pctl, ctx, text: str, changes: dict) -> dict:
    """Typed, bounded values for known keys; anything else is refused."""
    if not isinstance(changes, dict) or not changes:
        raise ConfigError("nothing to change")
    unknown = sorted(set(changes) - set(FIELDS))
    if unknown:
        raise ConfigError(f"not changeable here: {', '.join(unknown)} (edit {pctl.CONF_PATH} by hand, or use its own command)")
    conf = tomllib.loads(text)
    d = defaults(pctl)
    eff = {k: (conf.get(sec) or {}).get(k, d.get(k)) for k, (sec, *_r) in FIELDS.items()}
    out = {}
    for k, raw in changes.items():
        kind = FIELDS[k][1]
        if kind == "text":
            v = str(raw).strip()
            if not TEXT_RE.match(v):
                raise ConfigError(f"{k}: at most 80 characters, no quotes, backslashes or control characters")
        elif kind == "size":
            v = str(raw).strip().lower()
            if not re.fullmatch(r"[0-9]{1,7}[kmg]?", v):
                raise ConfigError(f"{k}: a size such as 512m or 4g")
            n = pctl.parse_size(v)
            b = bounds(pctl, k, {**eff, **out})
            if n < pctl.parse_size(b["min"]) or (b.get("max") and n > pctl.parse_size(b["max"])):
                raise ConfigError(f"{k}: between {b['min']} and {b['max']}")
        elif kind == "float":
            try:
                v = float(raw)
            except (TypeError, ValueError) as e:
                raise ConfigError(f"{k}: a number") from e
            b = bounds(pctl, k, eff)
            if isinstance(raw, bool) or not math.isfinite(v) or not b["min"] <= v <= b["max"]:
                raise ConfigError(f"{k}: between {b['min']} and {b['max']}")
            v = round(v, 2)
        elif kind == "int":
            if isinstance(raw, bool) or not re.fullmatch(r"-?[0-9]{1,6}", str(raw).strip()):
                raise ConfigError(f"{k}: a whole number")
            v = int(str(raw).strip())
            lo, hi = INTS[k]
            if not lo <= v <= hi:
                raise ConfigError(f"{k}: between {lo} and {hi}")
        else:
            v = str(raw).strip()
            if v not in CHOICES[k]:
                raise ConfigError(f"{k}: one of {', '.join(CHOICES[k])}")
        if v != eff[k]:
            out[k] = v
    if "max_memory" in out or "memory_budget" in out:
        mm = pctl.parse_size(out.get("max_memory", eff["max_memory"]))
        mb = pctl.parse_size(out.get("memory_budget", eff["memory_budget"]))
        if mm > mb:
            raise ConfigError("max_memory cannot be larger than memory_budget")
    return out


def _value(v) -> str:
    if isinstance(v, bool):
        return "true" if v else "false"
    if isinstance(v, (int, float)):
        return str(v)
    return json.dumps(v)


def edit(text: str, values: dict) -> str:
    """platform.toml with `values` written into their sections; read back, it must differ in exactly these keys."""
    lines = text.splitlines()
    for k, v in values.items():
        sec = FIELDS[k][0]
        start = next((i for i, ln in enumerate(lines) if ln.split("#", 1)[0].strip() == f"[{sec}]"), None)
        if start is None:
            lines += ["", f"[{sec}]"]
            start = len(lines) - 1
        end = next((i for i in range(start + 1, len(lines)) if lines[i].lstrip().startswith("[")), len(lines))
        at = next((i for i in range(start + 1, end) if re.match(rf"\s*{k}\s*=", lines[i])), None)
        line = f"{k} = {_value(v)}"
        if at is not None:
            comment = re.search(r"(?<!\s)\s+#[^\"]*$", lines[at])           # a trailing comment without quotes in it
            lines[at] = line + (comment.group(0) if comment else "")
        else:
            while end > start + 1 and not lines[end - 1].strip():
                end -= 1
            lines.insert(end, line)
    out = "\n".join(lines).rstrip("\n") + "\n"
    try:
        after = tomllib.loads(out)
    except tomllib.TOMLDecodeError as e:
        raise ConfigError(f"platform.toml would not parse after the change ({e}): edit it by hand") from e
    before = tomllib.loads(text)
    for sec in set(before) | set(after):
        want = {**(before.get(sec) or {}), **{k: v for k, v in values.items() if FIELDS[k][0] == sec}}
        if (after.get(sec) or {}) != want:
            raise ConfigError("platform.toml is laid out in a way that cannot be edited safely: edit it by hand")
    return out


def plan(pctl, ctx, text: str, changes: dict) -> dict:
    values = clean(pctl, ctx, text, changes)
    new = edit(text, values) if values else text
    conf = tomllib.loads(text)
    d = defaults(pctl)
    rows = [{"key": k, "label": FIELDS[k][2], "old": (conf.get(FIELDS[k][0]) or {}).get(k, d.get(k)), "new": v,
             "effect": FIELDS[k][4]} for k, v in values.items()]
    notes = []
    if values.get("build_isolation") == "container":
        notes.append("Builds will run in a hardened container instead of the build VM: weaker isolation (shared "
                     "kernel). Setup runs in the background and must pass a test build first.")
    if values.get("build_isolation") == "vm":
        notes.append("Builds go back to the build VM. Everything of the container mode is removed.")
    if "auto_apply_max_risk" in values and values["auto_apply_max_risk"] > int(conf.get("policy", {}).get("auto_apply_max_risk", d["auto_apply_max_risk"])):
        notes.append("A higher risk gate lets riskier releases go live without a person approving them.")
    if values.get("auto_rollback_window") == 0:
        notes.append("Automatic rollback is switched off: a failing release stays live until someone rolls it back.")
    return {"changes": rows, "nothing": not values, "notes": notes, "text": new, "values": values}
