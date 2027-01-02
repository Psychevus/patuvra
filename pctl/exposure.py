"""What is open on this server, and what runs otherwise than Git and its release say: `pctl audit` and `pctl drift`."""
from __future__ import annotations

import contextlib
import json
import subprocess

import egressrule
import safefs
import ufwrules


def managed_public(ctx) -> set[tuple[str, int]]:
    """Public sockets the platform itself opens on purpose (and documents): the WireGuard endpoint of
    private access (docs/access.md). Kernel WireGuard answers nothing without a registered key."""
    out: set[tuple[str, int]] = set()
    with contextlib.suppress(Exception):
        import wgaccess
        st = wgaccess.load()
        if wgaccess.on() and st.get("port"):
            out.add(("udp", int(st["port"])))
    if ctx.p.get("direct_https"):            # the TLS ingress (pctl ingress): web traffic without a tunnel
        out |= {("tcp", 80), ("tcp", 443)}
    import ports                             # those that apps have by their paas.toml, within the server's own app_ports
    return out | {("tcp", n) for n in ports.open_now(ctx)}


def managed_private(ctx) -> set[tuple[str, str, int]]:
    """Listeners the platform binds to its private-access interface only (`address%interface`, as ss
    prints a BindToDevice socket): Bridge for registered WireGuard devices. Not public, whatever the port."""
    out: set[tuple[str, str, int]] = set()
    with contextlib.suppress(Exception):
        import wgaccess
        st = wgaccess.load()
        if wgaccess.on() and st.get("host_ip"):
            out.add(("tcp", f"{st['host_ip']}%{st.get('iface') or wgaccess.IFACE}", 443))
    return out


def socket_finding(proto: str, local: str, *, allowed: set[int], managed: set[tuple[str, int]],
                   private: set[tuple[str, str, int]], firewalled: bool, fw_known: bool) -> dict | None:
    """One listening socket from `ss -ln` (proto "tcp"/"udp", local "addr:port") -> an audit finding or None."""
    addr, _, port = local.rpartition(":")
    if not port.isdigit() or is_loopback(addr):
        return None
    n = int(port)
    if (addr, n) == (egressrule.SERVER, egressrule.PORT):
        return None                          # paas-names, on an address of this machine's own loopback that no network leads to (docs/egress.md)
    if (proto, n) in managed or (proto, addr.strip("[]"), n) in private:
        return None                          # the private-access endpoint and listener (pctl access status)
    if n in allowed or (proto == "udp" and n in (68, 546)):
        return None
    # host sockets are filtered by ufw (Docker-published ports are checked separately, they bypass ufw):
    # bound-but-firewalled is low, actually reachable is high
    wildcard = addr.strip("[]").split("%")[0] in ("0.0.0.0", "*", "::")
    where = "bound on all interfaces, " if wildcard else ""
    return {"severity": "low" if firewalled else "high" if fw_known else "medium", "kind": "exposed_socket",
            "detail": f"{proto} {local}" + (f" ({where}blocked by ufw)" if firewalled else
                                            "" if fw_known else " (firewall not readable here)")}


def is_loopback(addr: str) -> bool:
    a = addr.strip("[]").split("%")[0]
    return a.startswith("127.") or a == "::1"


def build_container_expected(ctx, c: dict, weak: list[str]) -> bool:
    """The build container of build_isolation = "container" (builder.py) relaxes Docker's confinement in exactly these
    ways, and only it: its name, its labels, the pinned BuildKit image, the remapped user namespace, no added
    capability but SETUID and SETGID, no host mount but the id map. Anything else is still a finding."""
    import builder as bd
    with contextlib.suppress(Exception):
        hc, cfg = c["HostConfig"], c["Config"]
        labels = cfg.get("Labels") or {}
        aa = {"apparmor=unconfined", f"apparmor={bd.APPARMOR}"}
        binds = [m for m in c.get("Mounts") or [] if m.get("Type") == "bind"]
        return (bd.isolation(ctx) == "container" and c["Name"].lstrip("/") == bd.CTR
                and labels.get("paas.platform") == "true" and labels.get("paas.role") == "build"
                and cfg.get("Image") == bd.buildkit_image(ctx) and not hc.get("Privileged")
                and hc.get("UsernsMode") in ("", None) and hc.get("NetworkMode") == bd.CTR
                and set(hc.get("CapAdd") or []) <= {"SETUID", "SETGID", "CAP_SETUID", "CAP_SETGID"}
                and [x.upper() for x in hc.get("CapDrop") or []] in (["ALL"], ["CAP_ALL"])
                and all(o in bd.CTR_SECURITY or o in aa for o in weak)
                and all(m.get("Source") == str(bd.Paths(ctx).subid) for m in binds))
    return False


def sockets(p, ctx, ufw: dict, fw_known: bool) -> list[dict]:
    """What listens on this host where others may get to it, with what the firewall says of each port."""
    known = {"allowed": {int(x) for x in ctx.p["allowed_public_ports"]}, "managed": managed_public(ctx), "private": managed_private(ctx)}
    found = []
    for proto in ("tcp", "udp"):
        for line in p.run(["ss", "-H", f"-{proto[0]}lnp"]).stdout.splitlines():
            parts = line.split()
            port = parts[3].rpartition(":")[2] if len(parts) > 3 else ""
            if not port.isdigit():
                continue
            closed = ufw["active"] and not ufwrules.lets_in(ufw, proto, int(port))
            # the tunnel's QUIC client sockets: unconnected UDP on an ephemeral port, outbound only, and the
            # firewall drops anything that arrives on them, so they expose nothing
            if proto == "udp" and '"cloudflared"' in line and closed and int(port) >= 32768:
                continue
            found.append(socket_finding(proto, parts[3], firewalled=closed, fw_known=fw_known, **known))
    return [f for f in found if f]


def audit(p, ctx, emit: bool = True) -> dict:
    import hostboot
    import aside
    with aside.part(p, ctx, "the facts about the signing keys"):
        p.signer_key_facts(ctx)            # refresh the cache the sandboxed console reads
    findings: list[dict] = []
    fw_known = p.can_read_firewall()
    ufw = ufwrules.read(p.run(ufwrules.ASK, check=False).stdout if fw_known else "")
    if fw_known:                         # refresh the firewall facts the sandboxed console reads (guide, ingress)
        with aside.part(p, ctx, "the facts about the firewall"):
            import ingress
            ingress.firewall(p, ctx)
    findings += sockets(p, ctx, ufw, fw_known)
    all_c = p.inspect(p.run(["docker", "ps", "-aq", "--no-trunc"]).stdout.split())
    for c in all_c:
        name = c["Name"].lstrip("/")
        labels = c["Config"].get("Labels") or {}
        hc = c["HostConfig"]
        for port, binds in (hc.get("PortBindings") or {}).items():
            for b in binds or []:
                if not is_loopback(b.get("HostIp") or "0.0.0.0"):
                    findings.append({"severity": "high", "kind": "public_port", "detail": f"{name} {port} -> {b.get('HostIp') or '0.0.0.0'}:{b.get('HostPort')}"})
        if hc.get("Privileged"):
            findings.append({"severity": "high", "kind": "privileged", "detail": name})
        if hc.get("VolumesFrom"):
            findings.append({"severity": "critical", "kind": "volumes_from", "detail": f"{name} <- {hc['VolumesFrom']}"})
        weak = [o for o in (hc.get("SecurityOpt") or []) if o.startswith(("apparmor", "seccomp", "label", "systempaths"))
                or o.replace("=", ":") == "no-new-privileges:false"]
        if weak and build_container_expected(ctx, c, weak):
            weak = []                   # the opt-in build container: exactly what it needs (docs/autodeploy.md)
        if weak:
            findings.append({"severity": "high", "kind": "weakened_confinement", "detail": f"{name} {weak}"})
        if labels.get("paas.managed") == "true" and str(c["Config"].get("User") or "0").split(":")[0] in ("", "0", "root"):
            findings.append({"severity": "medium", "kind": "root_user", "detail": name})
        tunnel = (labels.get("paas.platform") == "true" and labels.get("paas.role") == "tunnel"
                  and str(c["Config"].get("Image", "")).endswith(hostboot.TUNNEL_IMAGE_DIGEST))
        if hc.get("NetworkMode") == "host" and not tunnel:      # the edge tunnel is the one intended exception
            findings.append({"severity": "medium", "kind": "host_network", "detail": name})
        for m in c.get("Mounts") or []:
            if "docker.sock" in (m.get("Source") or ""):
                findings.append({"severity": "critical", "kind": "docker_socket", "detail": name})
        if not any(k.startswith("paas.") for k in labels):          # a drill, a rehearsal and a step of a backup are the platform's as well
            findings.append({"severity": "medium", "kind": "unmanaged_container", "detail": name})
        elif labels.get("paas.managed") == "true" and not ctx.env_dir(str(labels.get("paas.app") or "?").replace("/", "_"),
                                                                      str(labels.get("paas.env") or "?").replace("/", "_")).is_dir():
            findings.append({"severity": "medium", "kind": "unknown_app_container", "detail": name})     # gc leaves it
    if not fw_known:
        findings.append({"severity": "low", "kind": "firewall_unreadable",
                         "detail": "this process cannot read the firewall (no CAP_NET_ADMIN); run pctl audit as root"})
    elif not ufw["active"]:
        findings.append({"severity": "high", "kind": "firewall_inactive", "detail": "ufw not active"})
    # the registry answers root only, and the apps of one data service do not reach each other
    if fw_known:
        import regfence
        import egress
        import svcfence
        for look in (lambda: regfence.finding(ctx), lambda: svcfence.finding(p, ctx), lambda: egress.finding(p, ctx)):
            with contextlib.suppress(OSError, subprocess.SubprocessError):
                if f := look():
                    findings.append(f)
    # root runs git only where the broker cannot write
    if ctx.repo_ignored is not None:
        findings.append({"severity": "info", "kind": "repo_dir_ignored",
                         "detail": f"platform.repo_dir {ctx.repo_ignored} lies in a tree the console broker can write, "
                                   f"so it is not used: the state repository is {ctx.repo}. Remove the setting"})
    old_checkout = ctx.state / "repo" / ".git"
    if old_checkout.exists() and ctx.repo != ctx.state / "repo":
        findings.append({"severity": "info", "kind": "old_state_checkout",
                         "detail": f"{old_checkout.parent} is the state repository's checkout of earlier releases; "
                                   f"nothing uses it now ({ctx.repo} does), so it can be removed"})
    # plaintext secret heuristics in the desired-state repo
    if ctx.repo.exists():
        for f in ctx.repo.rglob("*"):
            if ".git" in f.parts or not f.is_file() or f.stat().st_size > 1_000_000:
                continue
            if f.name.endswith(".env") or f.name.startswith(".env"):
                findings.append({"severity": "high", "kind": "plaintext_env_file", "detail": str(f.relative_to(ctx.repo))})
            elif f.suffix != ".age":
                text = safefs.read_text(f, errors="ignore")
                if p.redact(text) != text:
                    findings.append({"severity": "high", "kind": "secret_pattern_in_repo", "detail": str(f.relative_to(ctx.repo))})
    # credentials persisted with a release: override.json stays on disk as long as the release does
    for f in sorted((ctx.state / "apps").glob("*/*/releases/*/override.json")):
        with contextlib.suppress(OSError, ValueError, AttributeError, RecursionError):
            for sname, svc in (safefs.load_json(f).get("services") or {}).items():
                env_text = json.dumps(svc.get("environment") or {})
                if p.redact(env_text) != env_text:
                    findings.append({"severity": "high", "kind": "secret_in_release_override",
                                     "detail": f"{f.relative_to(f.parents[4])} ({sname}): move it to file or env_file injection, then rotate it"})
    for fnd in findings if emit else []:
        if fnd["severity"] in ("high", "critical"):
            ctx.event("audit.violation", **fnd)
    return {"ts": p.iso(), "findings": findings, "ok": not any(f["severity"] in ("high", "critical") for f in findings)}


def drift(p, ctx) -> dict:
    import holds
    began = p.iso()                         # whoever reads this later asks what was deployed since (readmodels._still)
    issues, waiting = [], {}                # waiting: differences the platform holds on purpose, each with its cause
    desired = set()
    if ctx.repo.exists():
        for app, env, pv in p.desired_targets(ctx, ctx.repo):
            if pv is not None and p.preview_expired(pv):
                continue
            desired.add((app, env))
            try:
                spec = p.build_spec(ctx, app, env)
            except p.PctlError as e:
                issues.append(f"{app}/{env}: cannot render desired state: {e}")
                continue
            act = ctx.active(app, env)
            dec = holds.decision(p, ctx, app, env, spec)
            if dec["kind"] == "off":                            # switched off in Git: nothing should run there
                if act:
                    issues.append(f"{app}/{env}: switched off in Git (enabled = false) but still running "
                                  f"(pctl destroy {app} {env} keeps its releases)")
            elif dec["kind"] not in ("deploy", "unchanged"):
                waiting[f"{app}/{env}"] = {"release": spec["release"], **dec}
            elif not act:
                issues.append(f"{app}/{env}: desired but not deployed")
            elif act["release"] != spec["release"]:
                issues.append(f"{app}/{env}: running {act['release']} but desired {spec['release']}")
    for app, env in p.all_active(ctx):
        act = ctx.active(app, env)
        if not act:          # removed concurrently (destroy/gc) since all_active() listed it
            continue
        rspec = p.stored_spec(ctx, app, env, act["release"]) or {}
        cs = p.containers([f"paas.app={app}", f"paas.env={env}", f"paas.release={act['release']}"])
        n_expected = p.expected_containers(rspec) if rspec.get("compose") else 0
        n_running = sum(1 for c in cs if c["State"]["Running"])
        if n_running < n_expected:
            issues.append(f"{app}/{env}: {n_running}/{n_expected} containers running")
        if (app, env) not in desired and ctx.repo.exists():
            issues.append(f"{app}/{env}: running but not in desired state (orphan)")
    routes, live = p.routes_table(ctx), p.live_routing(ctx)
    rendered = p.canonical(p.render_caddy(ctx, routes, live=live))
    on_disk = (ctx.state / "caddy" / "caddy.json")
    if on_disk.exists() and p.read_text(on_disk) != rendered:
        issues.append("proxy: on-disk config differs from rendered routes")
    if live:   # the live files are the switch: they must name exactly the active releases
        d = ctx.state / "caddy" / "live"
        for key, r in sorted(routes.items()):
            for ext, want in p.live_values(r):
                have = p.read_text(d / f"{p.live_name(key)}.{ext}")
                if have != want:
                    issues.append(f"{key}: live route file .{ext} is {str(have)[:40]}, expected {str(want)[:40]}")
    return {"ts": began, "issues": issues, "waiting": waiting, "ok": not issues}
