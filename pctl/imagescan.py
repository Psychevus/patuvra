"""Known faults in the images that run here: `pctl scan` (docs/image-scan.md). Off until `image_scan = true` in platform.toml.

Trivy looks at them, and is given nothing to do harm with. Its image is pinned by digest, and it runs with no network, no rights, a read-only file system and the
two files it needs: the image, written out by Docker, and the list of known faults, which this server fetches itself and checks against its digest. In March 2026
releases of that very tool were replaced by ones that sent secrets away; from here one could not have. What it answers is read as data.

Once a day (with paas-image-gc.timer), each image once for each list and scanner. Nothing is stopped or refused for what is found: the doctor names the critical ones
that have a fix, and whoever has looked at one says so with a reason and an end (`--accept`)."""
from __future__ import annotations

import contextlib
import datetime
import json
import re
import shutil
import sqlite3
import subprocess
import tarfile
import time
from pathlib import Path

import images
import issues
import making
import rootledger
import safefs
import unittime
from words import plural

SCANNER = "docker.io/aquasec/trivy:0.77.0@sha256:6c905f47039ccead7e05e9c452b9a880e02d5a410d7eb6b70fa71fd9f7f54a36"
LISTS = (("mirror.gcr.io", "aquasec/trivy-db", "2"), ("ghcr.io", "aquasecurity/trivy-db", "2"))       # Trivy's own order
LAYER = "application/vnd.aquasec.trivy.db.layer.v1.tar+gzip"
HOME = Path("/var/lib/paas-scan")                      # root's own; what is in it goes with the end of each run
NAME = "paas-scan"
RECORD, SHOWN = "image-scan.json", "cache/image-scan.json"            # root's, in its ledger; the copy that Bridge may read
MEMORY_MB, RESERVE_MB = 512, 300
LIST_MAX, ROOM = 8 << 30, 3 << 30
EACH, EVERY_H, OLD_DAYS = 900, 20, 7
SEVERITIES = ("CRITICAL", "HIGH", "MEDIUM", "LOW", "UNKNOWN")
WORST = 40                                             # kept of one image, the critical ones first
OUT_MAX = 16 << 20
TEMPLATE = '''{{- range . }}{{ $t := .Target }}{{ list "" $t .Class .Type | toJson }}
{{ range .Vulnerabilities }}{{ list .VulnerabilityID .PkgName .InstalledVersion .FixedVersion .Severity $t | toJson }}
{{ end }}{{ end }}'''
ARGS = ["image", "--input", "/in/image.tar", "--cache-dir", "/cache", "--cache-backend", "memory", "--skip-db-update", "--skip-java-db-update", "--skip-check-update",
        "--skip-version-check", "--offline-scan", "--scanners", "vuln", "--format", "template", "--template", TEMPLATE, "--quiet"]
CONFINED = ["--network", "none", "--read-only", "--user", "65534:65534", "--cap-drop", "ALL", "--security-opt", "no-new-privileges", "--memory", f"{MEMORY_MB}m",
            "--memory-swap", f"{MEMORY_MB}m", "--cpus", "1", "--pids-limit", "128", "--log-driver", "none", "--tmpfs", "/tmp:size=256m,mode=1777"]
ID_RE = re.compile(r"[A-Z][A-Z0-9]*-[A-Za-z0-9-]{4,40}\Z")


class ScanError(Exception):
    pass


# --------------------------------------------------------------------------------------------- the records
def load(p, ctx) -> dict:
    try:
        d = safefs.load_json(ctx.state / SHOWN if p.in_broker() else rootledger.mirror_dir(ctx) / RECORD, limit=32 << 20)
    except FileNotFoundError:
        return {}
    except (OSError, ValueError) as e:
        return {"error": f"the record of the last scan cannot be read ({e})"}
    return d if isinstance(d, dict) else {"error": "the record of the last scan does not hold what it should"}


def _save(p, ctx, d: dict) -> None:
    rootledger.make_ledger(ctx)
    text = json.dumps(d, indent=1, sort_keys=True)
    p.write_atomic(rootledger.mirror_dir(ctx) / RECORD, text)
    with contextlib.suppress(OSError, p.PctlError):
        p.ensure_dir((ctx.state / SHOWN).parent, 0o700)
        p.write_atomic(ctx.state / SHOWN, text)


# ------------------------------------------------------------------------------------- the list of known faults
def newest(opener=None, public=None) -> tuple[images.Upstream, dict]:
    """Where the list is today, and its one layer. The second place is asked when the first gives none."""
    said = []
    for host, repo, tag in LISTS:
        try:
            up = images.Upstream(host, repo, opener, *([public] if public else []))
            m = safefs.loads(up.get(f"manifests/{tag}", images.MANIFEST_TYPES[0], lambda r: r.read(1 << 20)), host)
            layer = next(x for x in m["layers"] if x["mediaType"] == LAYER)
            if images.DIGEST_RE.match(layer["digest"]) and 0 < int(layer["size"]) <= LIST_MAX:
                return up, layer
            said.append(f"{host}: its manifest is not one")
        except (images.ImageError, ValueError, KeyError, TypeError, StopIteration) as e:
            said.append(f"{host}: {e or 'no such layer'}")
    raise ScanError("the list of known faults could not be fetched (" + "; ".join(said) + ")")


def unpack(archive: Path, to: Path) -> dict:
    """The two files of the list, and nothing else that may be in the archive."""
    sizes, want = 0, {"trivy.db", "metadata.json"}
    to.mkdir(parents=True)
    to.parent.chmod(0o755)                             # whatever the umask is: the scanner is nobody
    to.chmod(0o755)
    with tarfile.open(archive, "r|gz") as t:
        for m in t:
            if m.name.removeprefix("./") not in want or not m.isreg():
                continue
            sizes += m.size
            if sizes > LIST_MAX or m.size > shutil.disk_usage(to).free - (1 << 30):
                raise ScanError(f"the list of known faults has {m.size >> 20} MB unpacked: more than there is room for")
            f = to / m.name.removeprefix("./")
            with f.open("xb") as out:
                shutil.copyfileobj(t.extractfile(m), out, 1 << 20)
            f.chmod(0o644)
            want.discard(f.name)
    if want:
        raise ScanError(f"the list of known faults came without {' and '.join(sorted(want))}")
    return safefs.load_json(to / "metadata.json", limit=65536)


def _java(to: Path) -> None:
    """Trivy looks a Java archive up by its checksum in a second list of 800 MB, and ends at the first archive when it has none. It gets an empty one: archives that say
    in themselves what they are (what Maven and Gradle build) are judged, the others are passed over."""
    to.mkdir()
    to.chmod(0o755)
    with contextlib.closing(sqlite3.connect(to / "trivy-java.db")) as c:
        c.executescript("create table artifacts(id integer primary key, group_id text, artifact_id text);"
                        "create table indices(artifact_id integer, version text, sha1 blob, archive_type text);")
        c.commit()
    day = "2100-01-01T00:00:00Z"
    (to / "metadata.json").write_text(json.dumps({"Version": 1, "NextUpdate": day, "UpdatedAt": day, "DownloadedAt": day}))
    for f in to.iterdir():
        f.chmod(0o644)


# --------------------------------------------------------------------------------------------- one image
def in_use(p, ctx) -> dict[str, dict]:
    """Image id -> its name and who runs it: an app's environment, a data service, or the platform itself. What is not the platform's is not looked at."""
    out: dict[str, dict] = {}
    for c in p.run(["docker", "ps", "-q", "--no-trunc"]).stdout.split():
        r = p.run(["docker", "inspect", c], check=False)
        if r.returncode != 0:
            continue                                                   # gone since
        c_ = json.loads(r.stdout)[0]
        said = (c_.get("Config") or {}).get("Labels") or {}
        if said.get("paas.app"):
            who = f"{said['paas.app']}/{said.get('paas.env') or '-'}"
        elif said.get("paas.service-name"):
            who = f"service {said['paas.service-name']}"
        elif said.get("paas.platform") == "true":
            who = "platform"
        else:
            continue
        row = out.setdefault(c_["Image"], {"image": (c_.get("Config") or {}).get("Image") or c_["Image"], "used_by": []})
        if who not in row["used_by"]:
            row["used_by"] = sorted([*row["used_by"], who])
    return out


def reduce(text: str) -> dict:
    """What the scanner said, in counts and the worst of it. An image in which it knew nothing is not one without faults."""
    knows, seen = [], {}
    for line in text.splitlines():
        if not line.strip():
            continue
        try:
            row = [str(x) for x in safefs.loads(line, "the answer")]
        except (ValueError, TypeError):
            raise ScanError(f"the scanner answered something else than asked for: {line[:80]!r}") from None
        if row[0] == "" and len(row) == 4:
            knows.append({"where": row[1].replace("/in/image.tar", "").strip(" ()")[:120], "kind": row[3][:40]})
        elif len(row) == 6 and ID_RE.match(row[0]):
            sev = row[4] if row[4] in SEVERITIES else "UNKNOWN"
            seen[(row[0], row[1], row[2])] = {"id": row[0], "package": row[1][:120], "has": row[2][:80], "fixed": row[3][:120], "severity": sev,
                                              "where": row[5].replace("/in/image.tar", "").strip(" ()")[:120]}
        else:
            raise ScanError(f"the scanner answered something else than asked for: {line[:80]!r}")
    rows = sorted(seen.values(), key=lambda r: (SEVERITIES.index(r["severity"]), not r["fixed"], r["id"], r["package"]))
    return {"knows": knows[:50], "counts": {s: sum(r["severity"] == s for r in rows) for s in SEVERITIES},
            "with_a_fix": {s: sum(r["severity"] == s and bool(r["fixed"]) for r in rows) for s in SEVERITIES}, "worst": rows[:WORST]}


def _said(cmd: list[str], home: Path) -> tuple[int, str, str]:
    """Its exit code and what it said, in two files that cannot grow past OUT_MAX: a program nobody trusts could otherwise fill root's memory with its answer."""
    with (home / "out").open("w+b") as out, (home / "err").open("w+b") as err:
        code = subprocess.run(["prlimit", f"--fsize={OUT_MAX}", "--", *cmd], stdin=subprocess.DEVNULL, stdout=out, stderr=err, timeout=EACH, check=False).returncode
        out.seek(0)
        err.seek(max(0, err.tell() - 300))
        return code, out.read().decode("utf-8", "replace"), err.read().decode("utf-8", "replace").strip()


def look(p, image: str, lists: Path, home: Path) -> dict:
    tar = home / "image.tar"
    try:
        p.run(["docker", "save", "-o", str(tar), image], timeout=EACH)
        tar.chmod(0o644)
        p.run(["docker", "rm", "-f", NAME], check=False)
        soon = time.monotonic() + making.STILL
        while True:
            code, out, err = _said(["docker", "run", "--rm", "--name", NAME, "--label", "paas.scan=true", *CONFINED, "-v", f"{lists}:/cache:ro", "-v", f"{tar}:/in/image.tar:ro",
                                    SCANNER, *ARGS], home)
            if code != 125 or not making.gives_way(p.run, NAME, err, soon):                 # 125: Docker never started it
                break
    except subprocess.TimeoutExpired:
        raise ScanError(f"not done after {EACH // 60} minutes") from None
    finally:
        p.run(["docker", "rm", "-f", NAME], check=False)                # one that is still there when `docker run` was ended, or never started
        tar.unlink(missing_ok=True)
    if code != 0 or len(out) >= OUT_MAX:
        raise ScanError(f"the scanner ended with {code}" + {137: " (out of its memory)"}.get(code, "") + (": it said more than is read" if len(out) >= OUT_MAX else f": {err}"))
    return reduce(out)


# --------------------------------------------------------------------------------------------- a run
def _room(p, home: Path, used: dict) -> None:
    import builder
    largest = 0
    for i in used:
        r = p.run(["docker", "image", "inspect", "--format", "{{.Size}}", i], check=False)
        largest = max(largest, int(r.stdout.strip() or 0) if r.returncode == 0 else 0)
    free = shutil.disk_usage(home).free
    if free < (need := ROOM + 2 * largest + (2 << 30)):
        raise ScanError(f"{p.fmt_bytes(free)} free on the disk, and a scan takes up to {p.fmt_bytes(need)} for a while")
    if (mb := builder.mem_available_mb()) < MEMORY_MB + RESERVE_MB:
        raise ScanError(f"{mb} MB of memory are free, and a scan takes {MEMORY_MB}")


def run(p, ctx, app: str | None = None, home: Path = HOME, source=newest, clock=None) -> dict:
    """Every image that runs, or an app's. What was looked at with the same list and scanner is not looked at again."""
    now = clock() if clock else datetime.datetime.now(datetime.timezone.utc)
    home.mkdir(mode=0o700, exist_ok=True)
    with p.flocked(home / ".lock", blocking=False):
        rec = load(p, ctx)
        rec.pop("error", None)
        have, rec["tried"] = rec.get("images") or {}, p.iso(now.timestamp())
        try:
            used = in_use(p, ctx)
            _room(p, home, used)
            up, layer = source()
            _clean(home)
            if any(not _same(have.get(i), layer) for i in used):
                images._download(up, layer, home / "list.tgz")
                rec["list"] = {"digest": layer["digest"], "of": str(unpack(home / "list.tgz", home / "cache" / "db").get("UpdatedAt") or "")[:19] + "Z"}
                (home / "list.tgz").unlink()
                _java(home / "cache" / "java-db")
            for i, row in used.items():
                if _same(have.get(i), layer) or app and not any(w.split("/")[0] == app for w in row["used_by"]):
                    continue
                unittime.allow(2 * EACH)
                try:
                    have[i] = {**look(p, i, home / "cache", home), "list": layer["digest"], "scanner": SCANNER, "at": p.iso(now.timestamp())}
                except (ScanError, p.PctlError) as e:
                    have[i] = {**(have.get(i) or {}), "error": str(e)[:400]}
            rec["images"] = {i: {**have[i], **used[i]} for i in used if i in have}
            if app is None:
                rec["done"] = p.iso(now.timestamp())
        except (ScanError, images.ImageError, OSError, p.PctlError, tarfile.TarError, ValueError) as e:
            rec["error"] = str(e)[:400]
        finally:
            _clean(home)
        with p.locked(ctx, "image-scan"):                                   # who accepted one while it ran is not to do it again
            if ok := load(p, ctx).get("accepted"):
                rec["accepted"] = ok
            _save(p, ctx, rec)
    if rec.get("error"):
        ctx.event("images.scan_failed", error=rec["error"])
    else:
        ctx.event("images.scanned", images=len(rec["images"]), failed=len(failed(rec)), critical=sum(len(_open(rec, r, now)) for r in rec["images"].values()))
    return rec


def failed(rec: dict) -> list[dict]:
    return [r for r in (rec.get("images") or {}).values() if r.get("error")]


def _same(row: dict | None, layer: dict) -> bool:
    return bool(row) and not row.get("error") and (row.get("list"), row.get("scanner")) == (layer["digest"], SCANNER)


def _clean(home: Path) -> None:
    shutil.rmtree(home / "cache", ignore_errors=True)
    for f in ("list.tgz", "image.tar", "out", "err"):
        (home / f).unlink(missing_ok=True)


def due(p, ctx, clock=None) -> bool:
    """For the timer: it is on, and the last whole run was not today."""
    if ctx.p.get("image_scan") is not True:
        return False
    now = clock() if clock else datetime.datetime.now(datetime.timezone.utc)
    done = load(p, ctx).get("done")
    return not done or (now - datetime.datetime.fromisoformat(done.replace("Z", "+00:00"))).total_seconds() > EVERY_H * 3600


# --------------------------------------------------------------------------------------------- what it means
def accept(p, ctx, fault: str, reason: str, days: int, who: str, clock=None) -> dict:
    """A person has looked at it: until then the doctor is silent about this one, wherever it is."""
    if not ID_RE.match(fault):
        raise p.PctlError(f"{fault!r} is no fault's number (CVE-2026-1234)")
    if not reason.strip():
        raise p.PctlError("say why with --reason: it is shown to whoever looks next")
    if not 1 <= days <= 365:
        raise p.PctlError("--days: from 1 to 365")
    now = clock() if clock else datetime.datetime.now(datetime.timezone.utc)
    with p.locked(ctx, "image-scan"):
        rec = load(p, ctx)
        if "tried" not in rec:
            raise p.PctlError(rec.get("error") or "nothing was scanned yet: pctl scan --now")
        rec.setdefault("accepted", {})[fault] = {"reason": reason.strip()[:300], "until": p.iso((now + datetime.timedelta(days=days)).timestamp()), "by": who}
        _save(p, ctx, rec)
    ctx.event("images.fault_accepted", fault=fault, until=rec["accepted"][fault]["until"], reason=reason.strip()[:300], by=who)
    return rec


def _open(rec: dict, row: dict, now: datetime.datetime) -> list[dict]:
    """The critical ones that have a fix and that nobody has accepted."""
    ok = {k for k, a in (rec.get("accepted") or {}).items() if isinstance(a, dict) and
          datetime.datetime.fromisoformat(str(a.get("until", "1970-01-01T00:00:00Z")).replace("Z", "+00:00")) > now}
    return [w for w in row.get("worst") or [] if w["severity"] == "CRITICAL" and w["fixed"] and w["id"] not in ok]


def findings(p, ctx, clock=None) -> list[dict]:
    if ctx.p.get("image_scan") is not True:
        return []
    now = clock() if clock else datetime.datetime.now(datetime.timezone.utc)
    rec, out = load(p, ctx), []
    done = rec.get("done")
    if (no := failed(rec)) and not rec.get("error"):
        out.append(issues.finding("medium", f"{plural(len(no), 'image')} could not be looked at for known faults", [f"{', '.join(r['used_by'])}: {r['error']}" for r in no][:6], [],
                                  [issues.act("pctl scan --now", "safe", "tries again, and says what is wrong")]))
    if rec.get("error") or done and (now - datetime.datetime.fromisoformat(done.replace("Z", "+00:00"))).days >= OLD_DAYS:
        out.append(issues.finding("medium", "The images were not looked at for known faults", [rec.get("error") or f"the last time was {done}"], [],
                                  [issues.act("pctl scan --now", "safe", "does it now, and says what is wrong")]))
    mine: dict[str, list[str]] = {}
    for row in (rec.get("images") or {}).values():
        if bad := _open(rec, row, now):
            for who in row["used_by"]:
                mine.setdefault(who, []).extend(f"{w['id']} in {w['package']} {w['has']} (fixed in {w['fixed']})" for w in bad)
    apps = {w: b for w, b in mine.items() if "/" in w}
    for who, bad in sorted(apps.items()):
        out.append(issues.finding("high", f"Known critical faults in the image of {who}", [f"{plural(len(bad), 'critical fault')} with a fix", *bad[:6]], [],
                                  [issues.act("build it again on a newer base image, with newer packages", "changes-state", "then deploy"),
                                   issues.act(f"pctl scan {who.split('/')[0]}", "safe", "everything that was found in it"),
                                   issues.act("pctl scan --accept ID --reason TEXT", "safe", "you looked, and it does not concern this app")], subject=who))
    if rest := {w: b for w, b in mine.items() if "/" not in w}:
        out.append(issues.finding("medium", "Known critical faults in the images of services or of the platform", [f"{w}: {'; '.join(b[:3])}" for w, b in sorted(rest.items())][:8], [],
                                  [issues.act("pctl service list", "safe", "a newer build of an engine comes with an update of the platform, then: pctl service update NAME")]))
    return out


def words(d: dict, app: str | None = None, on: bool = True) -> str:
    out = []
    if d.get("error"):
        out.append(f"The last scan did not end well: {d['error']}")
    if not d.get("images"):
        return "\n".join(out or ["No image was looked at yet: pctl scan --now" + ("" if on else ", and image_scan = true in platform.toml for every day (docs/image-scan.md)")])
    out.append(f"{d.get('done') or d['tried']}, with the list of {(d.get('list') or {}).get('of') or 'an unknown day'}")
    for r in sorted((d.get("images") or {}).values(), key=lambda r: r["used_by"]):
        if app and not any(w.split("/")[0] == app for w in r["used_by"]):
            continue
        said = ", ".join(f"{n} {s.lower()} ({r['with_a_fix'][s]} with a fix)" for s, n in (r.get("counts") or {}).items() if n)
        out += ["", f"{', '.join(r['used_by'])}: {r['image'].partition('@')[0]}",
                f"  {'not looked at: ' + r['error'] if r.get('error') else said or ('nothing known' if r.get('knows') else 'nothing in it that the scanner knows: that says nothing about it')}"]
        for w in (r.get("worst") or [])[:WORST if app else 5]:
            out.append(f"  {w['severity']:<9}{w['id']:<18}{w['package']} {w['has']}" + (f"  fixed in {w['fixed']}" if w["fixed"] else "  no fix yet") + (f"  [{w['where']}]" if app else ""))
    for k, a in sorted((d.get("accepted") or {}).items()):
        out.append(f"\naccepted until {a['until'][:10]}: {k} by {a['by']}: {a['reason']}")
    return "\n".join(out)
