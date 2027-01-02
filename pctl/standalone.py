"""Standalone setup: everything a first deploy needs, kept on this one server (docs/install.md, `pctl setup`).

A fresh install has no desired-state repository, nobody who may sign it, and no registry for images built
here. The full model keeps all three away from the host: a private repository on a forge, the owner's
signing key on the owner's computer, a registry elsewhere. That model stays the recommendation, and
`pctl readiness` keeps saying so. This module sets up the simple one, so that a single server works with no
other account:

* a bare state repository on this server, with a first signed commit that carries the host's age recipient;
* a signing key on this server, listed in allowed_signers;
* a registry on the loopback address, for images that `build = "server"` produces;
* the three matching settings in platform.toml.

What that trades away is said plainly in the plan: root on this server can sign desired state, so the
signature check protects against a tampered repository but not against a compromised host. Moving to a
remote repository and an off-host key later needs no reinstall (docs/repositories.md).

Every step is planned first, done only with --apply, skipped when already true, and refused outright when
the host already follows a remote repository.
"""
from __future__ import annotations

import json
import os
import re
import sys
import tempfile
import tomllib
from pathlib import Path
import knownkeys
import safefs  # noqa: E402 - pctl's own module: reads below the broker's trees

STATE_REPO = Path("/srv/git/state.git")
SIGN_KEY = Path("/etc/paas/keys/state-signing")
PRINCIPAL = "platform-host"
REGISTRY = "127.0.0.1:5000"                 # = autodeploy.LOCAL_REGISTRY, builder.LOCAL_REGISTRY
REGISTRY_NAME = "paas-registry"
# poc/seed.sh starts the registry as poc-registry: every server installed by the proof-of-concept path, the first live
# server among them. Its platform.toml from that time names no registry_container, and upgrades never rewrite
# platform.toml, so the name is found on the host (registry_name). 0.24 knew only paas-registry: on such a server the
# registry kept accepting deletes, image-gc collected nothing and the standby never received the images.
POC_REGISTRY_NAME = "poc-registry"
REGISTRY_NAMES = (REGISTRY_NAME, POC_REGISTRY_NAME)
CONTAINER_NAME_RE = re.compile(r"^[a-zA-Z0-9][a-zA-Z0-9_.-]{0,127}$")
REGISTRY_IMAGE = "docker.io/library/registry:3@sha256:82f6ff4a7f982960c8aa51617fea3aabc485df6e55cce80d22deb1de36f1bc3c"
# The registry's API refuses DELETE from every client. registry:3's own configuration allows deletes, and up to 0.26 the
# fence let the intake in for its uploads, so a taken-over intake could remove any app's manifests and layers (measured:
# 202). The fence lets only root in now; the setting stays, for a registry whose fence failed to load. Uploads are
# unaffected (cancelling one still answers 204); root's image collection removes what no release needs in the storage
# itself (imagegc.unlink_manifest), and its collector runs whatever this setting says.
REGISTRY_ENV = ("REGISTRY_STORAGE_DELETE_ENABLED=false",)
# The image's own settings are those of a developer's machine: each step of each question goes to the journal, 40 MB a day on a server where nobody
# deploys, in the room that the apps' logs share. At "info" an upload still leaves its requests and their answers.
REGISTRY_LOG = "REGISTRY_LOG_LEVEL=info"
PLACEHOLDER = knownkeys.EXAMPLE
README = """# Desired state

This repository is what the platform runs. Each app has a directory under `apps/` with a `paas.toml` and a
`compose.yaml`; a signed commit here is deployed by the next reconcile, and reverting a commit rolls back.
`keys/recipients.txt` lists the age recipients that secrets are encrypted to.
"""


class SetupError(Exception):
    pass


# ----------------------------------------------------------------------------------------- configuration
def edit_conf(text: str, repo_url: str, registry: str) -> tuple[str, list[str]]:
    """platform.toml with the standalone settings, and what changed. Only three keys are touched, each only
    when it is absent or still the template's example; a value the owner set is never replaced. The result
    must parse and must say what was asked, otherwise nothing is written."""
    try:
        before = tomllib.loads(text)
    except tomllib.TOMLDecodeError as e:
        raise SetupError(f"platform.toml does not parse: {e}") from e
    lines, changed = text.splitlines(), []
    plat, pol = before.get("platform") or {}, before.get("policy") or {}

    def section(name: str) -> tuple[int, int]:
        start = next((i for i, l in enumerate(lines) if l.strip() == f"[{name}]"), None)
        if start is None:
            lines.extend(["", f"[{name}]"])
            start = len(lines) - 1
        end = next((i for i in range(start + 1, len(lines)) if re.match(r"\s*\[", lines[i])), len(lines))
        while end > start + 1 and not lines[end - 1].strip():
            end -= 1
        return start, end

    def set_key(sec: str, key: str, value: str, replace: bool) -> None:
        start, end = section(sec)
        at = next((i for i in range(start + 1, end) if re.match(rf"\s*{re.escape(key)}\s*=", lines[i])), None)
        if at is None:
            lines.insert(end, f"{key} = {value}")
        elif replace:
            lines[at] = f"{key} = {value}"
        else:
            return
        changed.append(key)

    url = str(plat.get("repo_url") or "")
    if not url or PLACEHOLDER.search(url):
        set_key("platform", "repo_url", f'"{repo_url}"', True)
    elif url != repo_url:
        raise SetupError(f"repo_url is already {url!r}: this host follows another state repository, standalone setup is not for it")
    if plat.get("onboarding_local_commit") is not True:
        set_key("platform", "onboarding_local_commit", "true", True)
    regs = pol.get("allowed_registries")
    want = f"{registry}/"
    if regs is None or (isinstance(regs, list) and all(isinstance(r, str) and PLACEHOLDER.search(r) for r in regs)):
        set_key("policy", "allowed_registries", f'["{want}"]', True)
    elif isinstance(regs, list) and want not in regs:
        set_key("policy", "allowed_registries", "[" + ", ".join(f'"{r}"' for r in [*regs, want]) + "]", True)
    out = "\n".join(lines) + "\n"
    after = tomllib.loads(out)
    ok = (after["platform"].get("repo_url") == repo_url and after["platform"].get("onboarding_local_commit") is True
          and want in after["policy"].get("allowed_registries", []))
    untouched = all(after.get(s, {}).get(k) == v for s in before for k, v in before[s].items()
                    if (s, k) not in {("platform", "repo_url"), ("platform", "onboarding_local_commit"), ("policy", "allowed_registries")})
    if not ok or not untouched:
        raise SetupError("platform.toml has a layout this command cannot edit safely: set repo_url, onboarding_local_commit "
                         f"and allowed_registries by hand ({repo_url}, true, {want})")
    return (out if changed else text), changed


# ------------------------------------------------------------------------------------------------- facts
def facts(pctl, ctx, conf_path: Path, repo: Path = STATE_REPO, key: Path = SIGN_KEY) -> dict:
    """What is true now. Read-only."""
    url = str(ctx.p.get("repo_url") or "")
    placeholder = not url or bool(PLACEHOLDER.search(url))
    remote = not placeholder and not url.startswith("/")
    go = pctl.gitops_status(ctx)
    on_host = [s for s in go["signers"] if s.get("private_key_on_host")]
    signer = next((s for s in on_host if s["private_key_on_host"] == str(key)), None)
    others = [s for s in on_host if s["private_key_on_host"] != str(key)]
    # the broker's own user reads root's repository through its entry: git calls a repository of another
    # user's dubious unless it is named
    trust = ["-c", f"safe.directory={repo}"] if os.environ.get("PAAS_SANDBOXED") == "1" else []
    head = pctl.run(["git", *trust, "--git-dir", str(repo), "rev-parse", "--verify", "-q", "refs/heads/" + ctx.p["repo_branch"]],
                    check=False).stdout.strip() if (repo / "HEAD").is_file() else ""
    name = _own_registry(pctl, ctx)
    reg = pctl.run(["docker", "inspect", "--type", "container", "-f", "{{if .NetworkSettings.Networks}}{{.State.Running}}{{end}}", name],
                   check=False)                                                   # one that runs without a network is none (registry_cut_off)
    other = "" if reg.returncode == 0 else _port_owner(pctl)
    try:
        conf_changes = edit_conf(safefs.read_text(conf_path), str(repo), REGISTRY)[1] if conf_path.is_file() and not remote else []
        conf_error = "" if conf_path.is_file() else f"{conf_path} does not exist (run the installer first)"
    except SetupError as e:
        conf_changes, conf_error = [], str(e)
    return {"repo_url": url, "remote": remote, "signer": signer, "other_signers": others, "key_exists": pctl.key_present(key), "repo_exists": (repo / "HEAD").is_file(),
            "repo_head": head, "registry_running": reg.returncode == 0 and reg.stdout.strip() == "true",
            "registry_exists": reg.returncode == 0, "registry_name": name, "registry_other": other, "conf_changes": conf_changes, "conf_error": conf_error}


def _signer_detail(ctx, f: dict, key: Path) -> str:
    olds = ", ".join(f"{s['principal']} ({s['private_key_on_host']})" for s in f["other_signers"])
    if f["other_signers"] and f["repo_head"]:
        return (f"move signing from {olds} to {key} as {PRINCIPAL}: one signed commit records the change, then the old "
                f"key is no longer trusted")
    if f["other_signers"] and not f["signer"]:
        return f"create {key} (Ed25519) and list it as {PRINCIPAL}, then stop trusting {olds}"
    if f["signer"]:
        return f"{f['signer']['principal']} ({f['signer']['fingerprint']})"
    return f"create {key} (Ed25519) and list it in {ctx.p['allowed_signers']} as {PRINCIPAL}"


def _port_owner(pctl) -> str:
    """A container that already publishes the registry's port (an earlier registry under another name)."""
    r = pctl.run(["docker", "ps", "--filter", f"publish={REGISTRY.rsplit(':', 1)[1]}", "--format", "{{.Names}}"], check=False)
    return r.stdout.split()[0] if r.returncode == 0 and r.stdout.split() else ""


def plan(pctl, ctx, conf_path: Path, repo: Path = STATE_REPO, key: Path = SIGN_KEY) -> dict:
    import standbyrole
    if why := standbyrole.not_here(pctl, ctx, "state repository and signing key"):
        return {"applicable": False, "reason": why, "steps": [], "todo": 0}
    f = facts(pctl, ctx, conf_path, repo, key)
    if f["remote"]:
        return {"applicable": False, "reason": f"this host follows a remote state repository ({f['repo_url']}); nothing to set up",
                "steps": [], "todo": 0}
    reg_done = f["registry_running"] or bool(f["registry_other"])
    steps = [
        {"id": "signer", "label": "A signing key for desired state on this server", "done": bool(f["signer"]) and not f["other_signers"],
         "detail": _signer_detail(ctx, f, key)},
        {"id": "repo", "label": "A state repository on this server", "done": bool(f["repo_head"]),
         "detail": (f"{repo} at {f['repo_head'][:12]}" if f["repo_head"] else
                    f"create {repo} with a first signed commit (README, keys/recipients.txt with this host's age recipient)")},
        {"id": "registry", "label": "A registry on the loopback address for images built here", "done": reg_done,
         "detail": (f"{f['registry_other'] or f['registry_name']} on {REGISTRY}" if reg_done else
                    f"start {f['registry_name']} on {REGISTRY} (registry:3, pinned by digest, data in the volume {f['registry_name']})")},
        {"id": "conf", "label": "platform.toml points at them", "done": not f["conf_changes"] and not f["conf_error"],
         "detail": (f["conf_error"] or (f"set {', '.join(f['conf_changes'])} in {conf_path}" if f["conf_changes"] else
                                        f"repo_url = {f['repo_url']}"))},
    ]
    return {"applicable": True, "steps": steps, "todo": sum(not s["done"] for s in steps), "blocked": f["conf_error"] or None,
            "tradeoff": "The signing key is on this server, so root here can sign desired state: signatures protect against a "
                        "tampered repository, not against a compromised host. `pctl readiness` keeps this listed until the "
                        "repository and the key move off the host."}


# ------------------------------------------------------------------------------------------------- apply
def apply(pctl, ctx, conf_path: Path, repo: Path = STATE_REPO, key: Path = SIGN_KEY, only: str | None = None) -> dict:
    """Do the missing steps in dependency order. Each one is checked again before it runs, so a second run
    after an interruption continues instead of repeating. `only` limits it to one step (`pctl setup --move-signer`)."""
    p = plan(pctl, ctx, conf_path, repo, key)
    if not p["applicable"]:
        raise SetupError(p["reason"])
    if p.get("blocked") and only is None:
        raise SetupError(p["blocked"])
    todo = {s["id"] for s in p["steps"] if not s["done"] and (only is None or s["id"] == only)}
    done = []
    if "signer" in todo:
        olds = facts(pctl, ctx, conf_path, repo, key)["other_signers"]
        _make_signer(pctl, ctx, key)
        if olds:
            if (repo / "HEAD").is_file():
                with pctl.locked(ctx):
                    _record_move(pctl, pctl.Ctx(conf_path), repo, key, olds)
            _untrust(pctl, ctx, olds)
        done.append("signer")
    if "repo" in todo:
        _make_repo(pctl, ctx, repo, key)
        done.append("repo")
    if "registry" in todo:
        _start_registry(pctl, _own_registry(pctl, ctx))
        done.append("registry")
    if "conf" in todo:
        new, changed = edit_conf(safefs.read_text(conf_path), str(repo), REGISTRY)
        if changed:
            pctl.write_atomic(conf_path, new, 0o600)
        done.append("conf")
    if "repo" in done:
        broker_entries(ctx)
    after = plan(pctl, pctl.Ctx(conf_path), conf_path, repo, key)
    if done:
        ctx.event("setup.standalone", steps=done, remaining=after["todo"])
    return {**after, "applied": done}


def _make_signer(pctl, ctx, key: Path) -> None:
    signers = Path(ctx.p["allowed_signers"])
    if not key.exists():
        key.parent.mkdir(mode=0o700, parents=True, exist_ok=True)      # no chmod: Bridge's own user has an entry on it
        pctl.run(["ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-C", PRINCIPAL, "-f", str(key)])
        os.chmod(key, 0o400)
    pub = key.with_suffix(".pub") if key.suffix else Path(str(key) + ".pub")
    fields = safefs.read_text(pub).split()
    if len(fields) < 2 or fields[0] != "ssh-ed25519":
        raise SetupError(f"{pub} is not an Ed25519 public key")
    line = f'{PRINCIPAL} namespaces="git" {fields[0]} {fields[1]}'
    old = safefs.read_text(signers) if signers.is_file() else ""
    if fields[1] not in old:
        pctl.write_atomic(signers, old + ("" if not old or old.endswith("\n") else "\n") + line + "\n", 0o644)


def _record_move(pctl, ctx, repo: Path, key: Path, olds: list[dict]) -> None:
    """One commit signed by the new key on top of the branch, so the head that reconcile checks is trusted once
    the old key is not. It changes no file. Pushed, never forced: an autodeploy that raced it makes this fail
    before any key is untrusted, and a second run continues."""
    branch = ctx.p["repo_branch"]
    names = ", ".join(s["principal"] for s in olds)
    base = __import__("gittrust").tmp_base(ctx)   # never the run tree for root
    with tempfile.TemporaryDirectory(prefix="paas-setup-signer-", dir=str(base) if base else None) as tmp:
        wd = Path(tmp) / "state"
        pctl.git(ctx, "clone", "--quiet", "--branch", branch, str(repo), str(wd))
        pctl.git(ctx, "-C", str(wd), "-c", f"user.name={PRINCIPAL}", "-c", f"user.email={PRINCIPAL}",
                 "-c", "gpg.format=ssh", "-c", f"user.signingkey={key}", "commit", "-q", "--allow-empty", "-S", "-m",
                 f"Desired state is signed by {PRINCIPAL} from now on; {names} is no longer trusted")
        if pctl.ssh_signed_by_allowed(ctx, wd, "HEAD") != PRINCIPAL:
            raise SetupError(f"the commit signed with {key} does not verify against {ctx.p['allowed_signers']}: nothing changed")
        pctl.git(ctx, "-C", str(wd), "push", "--quiet", "origin", f"HEAD:{branch}")


def _untrust(pctl, ctx, olds: list[dict]) -> None:
    """Drop the old signers' lines from allowed_signers (a copy of the file stays next to it). Only lines whose
    key is one of theirs go; their private key files are left for the owner to delete."""
    signers = Path(ctx.p["allowed_signers"])
    text = safefs.read_text(signers)
    blobs = set()
    for s in olds:
        pub = Path(s["private_key_on_host"] + ".pub")
        if pub.is_file():
            blobs.add(safefs.read_text(pub).split()[1])
    keep = [l for l in text.splitlines() if not (l.split() and any(b in l.split() for b in blobs))]
    if len(keep) == len(text.splitlines()):
        return
    pctl.write_atomic(signers.with_name(signers.name + ".before-move"), text, 0o644)
    pctl.write_atomic(signers, "\n".join(keep) + "\n", 0o644)


def broker_entries(ctx) -> None:
    """Root, after it made the state repository (here, or a standby's promotion): the broker's read entries on it, as
    bootstrap's `pctl broker-access apply` gives them. A failure is the doctor's to report."""
    import brokeraccess
    try:
        brokeraccess.apply(ctx)
    except Exception as e:                       # noqa: BLE001
        print(f"Bridge may not be able to read the state repository yet ({type(e).__name__}: {e}): sudo pctl broker-access apply", file=sys.stderr)


def durable(pctl, ctx, repo: Path, first=None) -> bool:
    """Pushes into the state repository are on the disk before they are answered (gittrust.DURABLE). The push is served by a
    git that reads only the repository's own settings, so it is set there: at its creation, and by the next reconcile
    (desired.sync_repo) for one made before 0.26 or by hand. True when it was not set; `first` is what else such a server
    needs once, done before the setting so that a cut-off try does it again."""
    if not (repo / "HEAD").is_file():
        return False
    key, value = __import__("gittrust").DURABLE[1].split("=")
    if pctl.git(ctx, "-C", str(repo), "config", "--local", "--get", key, check=False).stdout.strip() == value:
        return False
    if first:
        first()
    pctl.git(ctx, "-C", str(repo), "config", "--local", key, value)
    return True


def _make_repo(pctl, ctx, repo: Path, key: Path) -> None:
    branch = ctx.p["repo_branch"]
    recipient = safefs.read_text((Path(ctx.p["age_identity"]).parent / "host.recipient")).strip()
    pctl.native_age_recipients([recipient])
    if repo.is_dir():
        __import__("desired").clear_locks(pctl, repo)       # of a setup that lost its power
    if not all((repo / x).exists() for x in ("HEAD", "objects", "refs")):       # without one of them git calls it no repository
        repo.parent.mkdir(parents=True, exist_ok=True)
        pctl.git(ctx, "init", "--quiet", "--bare", "-b", branch, str(repo))
    durable(pctl, ctx, repo)
    base = __import__("gittrust").tmp_base(ctx)   # never the run tree for root
    with tempfile.TemporaryDirectory(prefix="paas-setup-state-", dir=str(base) if base else None) as tmp:
        wd = Path(tmp) / "state"
        pctl.git(ctx, "init", "--quiet", "-b", branch, str(wd))
        (wd / "keys").mkdir()
        (wd / "README.md").write_text(README)
        (wd / "keys" / "recipients.txt").write_text(recipient + "\n")
        pctl.git(ctx, "-C", str(wd), "add", "README.md", "keys/recipients.txt")
        pctl.git(ctx, "-C", str(wd), "-c", f"user.name={PRINCIPAL}", "-c", f"user.email={PRINCIPAL}",
                 "-c", "gpg.format=ssh", "-c", f"user.signingkey={key}", "commit", "-q", "-S", "-m", "Start the desired state")
        pctl.git(ctx, "-C", str(wd), "push", "--quiet", str(repo), f"HEAD:{branch}")     # never forced: an existing branch refuses


def registry_name(pctl, conf: dict | None = None) -> str:
    """The loopback registry's container on this server: registry_container in platform.toml when it is set; else the
    first of REGISTRY_NAMES that exists as a container with the platform's label (paas.platform=true); else
    REGISTRY_NAME, the one `pctl setup` starts."""
    name = (conf or {}).get("registry_container")
    if name:
        if not CONTAINER_NAME_RE.match(str(name)):
            raise SetupError(f"registry_container {name!r} is not a container name")
        return str(name)
    for n in REGISTRY_NAMES:
        r = pctl.run(["docker", "inspect", "--type", "container", n], check=False)
        if r.returncode != 0:
            continue
        try:
            info = json.loads(r.stdout)[0]
        except (ValueError, IndexError, TypeError):
            continue
        if ((info.get("Config") or {}).get("Labels") or {}).get("paas.platform") == "true":
            return n
    return REGISTRY_NAME


def _own_registry(pctl, ctx) -> str:
    """The name under which setup starts one here: that of the first servers where it stands. Beside it a second one began with an empty volume."""
    name = registry_name(pctl, ctx.p)
    return name if name in REGISTRY_NAMES else REGISTRY_NAME


def _start_registry(pctl, name: str = REGISTRY_NAME, limit: float | None = None) -> None:
    import making
    import regfence                    # before the port opens: the registry answers root only
    try:
        regfence.apply()
    except regfence.FenceError as e:
        raise pctl.PctlError(f"the registry stays off: {e}") from None
    # --type container: the registry's volume has the same name, and a bare inspect answers for it
    if name not in REGISTRY_NAMES:
        raise pctl.PctlError(f"{name} is not a registry name pctl starts")
    r = pctl.run(["docker", "inspect", "--type", "container", name], check=False)
    try:
        if r.returncode == 0:
            try:
                info = json.loads(r.stdout)[0]
            except (ValueError, IndexError):
                info = {}
            if registry_recreatable(info) and (not registry_current(info) or registry_cut_off(info)):
                recreate_registry(pctl, name, limit)        # started before 0.24: with deletes on; same volume
                return
            pctl.run(["docker", "start", name], timeout=limit)
            return
        making.named(pctl, registry_argv(name), timeout=limit)
    except pctl.PctlError as e:                      # it stood at the end of all that Docker said of the pull (R14-318)
        if re.search(r"address already in use|port is already allocated", str(e)):
            raise pctl.PctlError(f"this server's image registry needs {REGISTRY}, and another program listens there. Which: sudo ss -Htlnp 'sport = :5000'. "
                                 "Stop it or give it another port, then: sudo pctl setup --apply") from None
        raise


def registry_argv(name: str = REGISTRY_NAME) -> list[str]:
    """`docker run` of the loopback registry, as `pctl setup` starts it: its data in the volume of its own name."""
    if name not in REGISTRY_NAMES:
        raise SetupError(f"{name} is not a registry name pctl starts")
    env = [x for e in (*REGISTRY_ENV, REGISTRY_LOG) for x in ("-e", e)]
    return ["docker", "run", "-d", "--name", name, "--restart", "unless-stopped", "-p", f"{REGISTRY}:5000",
            "--label", "paas.platform=true", "--log-driver", "journald", *env,
            "-v", f"{name}:/var/lib/registry", REGISTRY_IMAGE]


def registry_current(info: dict) -> bool:
    """Does this container (docker inspect) run with this release's registry settings? How much somebody's own writes into the log is theirs."""
    env = set((info.get("Config") or {}).get("Env") or [])
    return all(e in env for e in REGISTRY_ENV) and (REGISTRY_LOG in env or not registry_recreatable(info))


def registry_cut_off(info: dict) -> bool:
    """Has Docker forgotten the network of this container? It does when a start failed because another program had the port (29.1, not 29.10): each start
    after that one goes well, and what runs then has no address and no port. Only a container that is made again gets one."""
    return "NetworkSettings" in info and not (info["NetworkSettings"] or {}).get("Networks")


def registry_recreatable(info: dict) -> bool:
    """A container `pctl setup` or poc/seed.sh started: one of REGISTRY_NAMES, the platform's label, its data in the
    volume of its own name. Only that one is created again; another is left as it is."""
    name = str(info.get("Name") or "").lstrip("/")
    if name not in REGISTRY_NAMES:
        return False
    if ((info.get("Config") or {}).get("Labels") or {}).get("paas.platform") != "true":
        return False
    mounts = [m for m in info.get("Mounts") or [] if m.get("Destination") == "/var/lib/registry"]
    return len(mounts) == 1 and mounts[0].get("Type") == "volume" and mounts[0].get("Name") == name


def recreate_registry(pctl, name: str = REGISTRY_NAME, limit: float | None = None) -> None:
    """The registry again, with this release's settings, on the same volume: its images stay. The caller holds the
    deploy lock and the push locks (imagegc.settle) or nothing else runs yet (`pctl setup`)."""
    import making
    argv = registry_argv(name)                    # refuses a name pctl does not start before anything is removed
    pctl.run(["docker", "rm", "-f", name], timeout=limit)
    making.named(pctl, argv, timeout=limit)


def human(p: dict) -> str:
    if not p["applicable"]:
        return p["reason"]
    out = [f"standalone setup: {len(p['steps']) - p['todo']}/{len(p['steps'])} in place"]
    out += [f"  {'ok ' if s['done'] else '-- '} {s['label']}: {s['detail']}" for s in p["steps"]]
    if p.get("applied") is not None:
        out.append("applied: " + (", ".join(p["applied"]) or "nothing (already in place)"))
    if p["todo"]:
        out += ["", p["tradeoff"], "", "apply with: pctl setup --apply"]
    elif p.get("applied"):
        out += ["", "next: switch automation on (sudo ./install.sh --finish), then launch an app from the console"]
    return "\n".join(out)
