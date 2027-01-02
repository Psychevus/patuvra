#!/usr/bin/env python3
"""Known faults in the images that run (`pctl scan`, docs/image-scan.md) on an INSTALLED server: the real scanner, today's real list, the Docker guard.

    sudo python3 tests/realistic/image_scan_e2e.py [--keep]

An app of the test's own runs an image whose package list says that it has an OpenSSL of 2021 (its files are those of the platform's own registry image). It is
labelled like an app; no release and no route are made. One line of JSON per check, exit 1 on any failure:
  found         the fault is named, with the version that has the fix, and exit 1 of `pctl scan` is only for a scan that failed
  others        the platform's own images were looked at in the same run
  once          the same image is not looked at twice with one list, and the list (160 MB) is not fetched again
  confined      with the very options the scanner gets, a program in its image reaches no address, no host name and no metadata service, and writes neither the list, nor
                the image, nor its own file system
  others_kept   the broker's account cannot mount the scanner's directory; root cannot mount it to write
  nothing_left  no container, no copy of an image and no list stay behind"""
from __future__ import annotations

import argparse
import json
import subprocess
import sys
import tempfile
import time
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path[:0] = [str(HERE.parents[1] / "pctl")]
import dockerguard  # noqa: E402
import imagescan  # noqa: E402
import pctl  # noqa: E402
import safefs  # noqa: E402
import standalone  # noqa: E402

APP, IMAGE = "scan-e2e", "scan-e2e:test"
GUARD = "unix:///run/paas-guard/docker.sock"
RESULTS: list[bool] = []


def check(name: str, ok: bool, **detail) -> None:
    RESULTS.append(bool(ok))
    print(json.dumps({"check": name, "ok": bool(ok), **detail}), flush=True)


def sh(*cmd: str, timeout: int = 900, **kw) -> subprocess.CompletedProcess:
    return subprocess.run(cmd, capture_output=True, text=True, timeout=timeout, **kw)


def scan(*args: str) -> tuple[int, dict]:
    r = sh("pctl", "--json", "scan", *args)
    try:
        return r.returncode, json.loads(r.stdout)
    except ValueError:
        return r.returncode, {"error": (r.stdout + r.stderr)[-500:]}


def an_old_image() -> None:
    sh("docker", "rm", "-f", "-v", APP)
    if (r := sh("docker", "create", "--name", APP, "--entrypoint", "sleep", standalone.REGISTRY_IMAGE, "3600")).returncode:
        raise SystemExit(f"the image cannot be made: {r.stderr}")
    with tempfile.TemporaryDirectory() as t:
        db = Path(t) / "installed"
        where = next(w for w in ("/usr/lib/apk/db/installed", "/lib/apk/db/installed") if not sh("docker", "cp", f"{APP}:{w}", str(db)).returncode)
        out, mine = [], False
        for line in db.read_text().splitlines():
            mine = line in ("P:libcrypto3", "P:libssl3") if line.startswith("P:") else mine
            out.append("V:3.0.0-r0" if mine and line.startswith("V:") else line)
        db.write_text("\n".join(out) + "\n")
        sh("docker", "cp", str(db), f"{APP}:{where}", check=True)
    sh("docker", "commit", APP, IMAGE, check=True)
    sh("docker", "rm", "-f", "-v", APP)
    sh("docker", "run", "-d", "--name", APP, "--network", "none", "--label", f"paas.app={APP}", "--label", "paas.env=test", "--entrypoint", "sleep", IMAGE, "3600", check=True)


def mine(d: dict) -> dict:
    return next((r for r in (d.get("images") or {}).values() if f"{APP}/test" in r["used_by"]), {})


def forgive(since: float) -> None:
    """The guard notes whoever asks for more than the policy allows, and the doctor says it for a day. What this test asked for on purpose is taken off that list."""
    path = pctl.Ctx().state / dockerguard.STATS
    said = safefs.load_json(path)
    recent = [r for r in said["recent"] if r["t"] < since or f"{imagescan.HOME}/" not in r["reason"]]
    safefs.replace_in_dir(path, json.dumps({"refused_total": said["refused_total"] - len(said["recent"]) + len(recent), "recent": recent}))


def main() -> int:
    a = argparse.ArgumentParser()
    a.add_argument("--keep", action="store_true")
    keep = a.parse_args().keep
    an_old_image()
    try:
        code, d = scan("--now")
        row = mine(d)
        faults = [w for w in row.get("worst") or [] if w["package"] in ("libcrypto3", "libssl3") and w["has"] == "3.0.0-r0" and w["fixed"]]
        check("found", code == 0 and faults and row["counts"]["CRITICAL"] + row["counts"]["HIGH"] >= 5, exit=code, error=d.get("error") or row.get("error"), counts=row.get("counts"),
              first=faults[:1], list=d.get("list"))
        edge = [r for r in (d.get("images") or {}).values() if "platform" in r["used_by"]]
        check("others", edge and all(r.get("knows") and not r.get("error") for r in edge), images=[[r["image"].partition("@")[0], r["counts"], r.get("error")] for r in edge])

        code, again = scan("--now")
        newer = again.get("list") != d.get("list")                       # the list is made anew every six hours: possibly just now
        check("once", code == 0 and again.get("done") != d.get("done") and (newer or mine(again).get("at") == row.get("at")), at=[row.get("at"), mine(again).get("at")], newer_list=newer)

        imagescan.HOME.mkdir(mode=0o700, exist_ok=True)
        (imagescan.HOME / "cache").mkdir()
        (imagescan.HOME / "cache").chmod(0o777)
        (imagescan.HOME / "image.tar").write_text("x")
        (imagescan.HOME / "image.tar").chmod(0o666)
        tries = {"address": "wget -q -T 3 -O - http://1.1.1.1/", "name": "nslookup mirror.gcr.io", "metadata": "wget -q -T 3 -O - http://169.254.169.254/", "list": "echo x > /cache/x",
                 "image": "echo x > /in/image.tar", "itself": "echo x > /usr/local/bin/x", "root": "test $(id -u) = 0"}
        script = "; ".join(f"({c}) >/dev/null 2>&1 && echo {n}" for n, c in tries.items()) + "; echo x > /tmp/x && echo ran"
        mounts = ["-v", f"{imagescan.HOME}/cache:/cache:ro", "-v", f"{imagescan.HOME}/image.tar:/in/image.tar:ro"]
        at = ["docker", "-H", GUARD, "run", "--rm"]
        r = sh(*at, *imagescan.CONFINED, *mounts, "--entrypoint", "sh", imagescan.SCANNER, "-c", script, timeout=120)
        check("confined", r.stdout.split() == ["ran"], could=r.stdout.split(), said=r.stderr[-300:])

        asked = time.time()
        rw = sh(*at, "-v", f"{imagescan.HOME}/cache:/cache", "--entrypoint", "true", imagescan.SCANNER)
        user = "paas-broker" if not sh("id", "-u", "paas-broker").returncode else None
        broker = sh("runuser", "-u", user, "--", *at, *mounts, "--entrypoint", "true", imagescan.SCANNER) if user else None
        forgive(asked)
        check("others_kept", "may not be mounted" in rw.stderr and (broker is None or broker.returncode != 0), root_to_write=rw.stderr[:160], broker=broker and broker.stderr[:160])
        (imagescan.HOME / "image.tar").unlink()
        (imagescan.HOME / "cache").rmdir()

        left = sorted(f.name for f in imagescan.HOME.iterdir())
        check("nothing_left", left == [".lock"] and not sh("docker", "ps", "-aq", "--filter", "label=paas.scan=true").stdout.strip(), left=left)
    finally:
        if not keep:
            sh("docker", "rm", "-f", "-v", APP)
            sh("docker", "rmi", IMAGE)
    return 0 if all(RESULTS) and len(RESULTS) == 6 else 1


if __name__ == "__main__":
    sys.exit(main())
