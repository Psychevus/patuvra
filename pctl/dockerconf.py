"""Docker as this server's owner set it up: /etc/docker/daemon.json, what Docker holds already, where its packages come from.

Up to 0.26 the installer and every upgrade put the platform's own file in its place. An owner who had moved Docker's data to a larger
disk (`data-root`, as Docker's guide says) lost that line with the next upgrade: Docker began with an empty directory, every app and
every database was away, and going back to the release before did not bring them back, because that one writes its own file as well
(R14-309).

    text(ours, theirs)      what the file has to say, and which of the owner's settings are not in it
    home(settings)          Docker's directory
    waits_for(*places)      a unit that does not start without the disks these are on
    beside(ours, theirs)    whether what Docker holds on this server can stay where it is, and what there is to say about it
    sources(etc, uri, suite)    apt's own files that name Docker's repository for this system

It is asked before the platform is installed (host/bootstrap.sh, host/preflight.sh), so it needs nothing of it:

    python3 -I pctl/dockerconf.py merge OURS THEIRS    prints the text to install; on stderr a line for each setting that is not kept
    python3 -I pctl/dockerconf.py same OURS THEIRS     ends with 0 when THEIRS already says all that the platform needs
    python3 -I pctl/dockerconf.py home THEIRS          prints Docker's directory
    python3 -I pctl/dockerconf.py wait PLACE [PLACE]   prints a drop-in for a unit that keeps its data in these places
    python3 -I pctl/dockerconf.py beside OURS THEIRS   ends with 1 when the platform must not be installed here; prints why, or a warning
    python3 -I pctl/dockerconf.py holds PLACE          prints "container NAME" or "volume NAME" for each that Docker keeps in this directory
    python3 -I pctl/dockerconf.py sources ETC URI SUITE    prints apt's files that name the repository, those switched off left out"""
from __future__ import annotations

import ipaddress
import json
import os
import re
import sys
from pathlib import Path

SUBUID = Path("/etc/subuid")
POOLS, REMAP = "default-address-pools", "userns-remap"
NEEDED = ("iptables", "ip-forward", "ip-masq")            # `false`: no container of the platform reaches anything
DEFAULT_HOME = "/var/lib/docker"


def home(settings: dict) -> str:
    root = settings.get("data-root")
    return root if isinstance(root, str) and root.startswith("/") else DEFAULT_HOME


def waits_for(*places: str) -> str:
    """Without it Docker began in the empty directory below the mount point, and what was made there was gone when the disk was back
    (R14-308). A place with a letter that means something in a unit file is left out: a line that systemd cannot read says nothing."""
    where = dict.fromkeys(x for p in places if p.startswith("/") for x in (p, os.path.realpath(p)) if re.fullmatch(r"/[A-Za-z0-9/._+@:-]*", x))
    return ("# This unit does not start while a disk that its data is on is not there: it would begin again with nothing.\n[Unit]\n"
            f"RequiresMountsFor={' '.join(where)}\n")


def _pools(ours: list, theirs) -> list:
    """The platform's networks come first: its services and the firewall's rule have addresses out of them. A pool of the owner's own
    is there for more of them."""
    if not isinstance(theirs, list) or not theirs:
        return ours
    if all(x in theirs for x in ours):
        return theirs
    out = list(ours)
    for x in theirs:
        try:
            base = ipaddress.ip_network(x["base"], strict=False)
            if not any(base.overlaps(ipaddress.ip_network(y["base"], strict=False)) for y in out if ipaddress.ip_network(y["base"]).version == base.version):
                out.append(x)
        except (ValueError, KeyError, TypeError):
            continue                                       # Docker would not start with it
    return out


def _remapped(user) -> bool:
    """Whether containers can get their user ids from this user's range. (With another one Docker has another directory.)"""
    if not isinstance(user, str) or not re.fullmatch(r"[a-z_][a-z0-9_-]*(:[a-z_][a-z0-9_-]*)?", user):
        return False
    name = user.partition(":")[0]
    try:
        return name == "default" or any(line.startswith(name + ":") for line in SUBUID.read_text().splitlines())
    except OSError:
        return False


def merged(ours: dict, theirs: dict) -> tuple[dict, dict]:
    """(all of it, {setting of the owner's that is not kept: its value})."""
    out = {**theirs, **ours}
    if _remapped(theirs.get(REMAP)):
        out[REMAP] = theirs[REMAP]
    if POOLS in ours:
        out[POOLS] = _pools(ours[POOLS], theirs.get(POOLS))
    if "log-driver" in ours and theirs.get("log-driver") != ours["log-driver"]:
        out.pop("log-opts", None)                          # another driver's options: Docker does not start with them
    for k in NEEDED:
        if out.get(k) is False:
            del out[k]
    if out.get("bridge") == "none":
        del out["bridge"]
    return out, {k: v for k, v in theirs.items() if k not in out or out[k] != v and k != POOLS}


def text(ours: str, theirs: str | None) -> tuple[str, dict]:
    """A file that says all of it stays as it is, to the byte: Docker is started again after every change of it."""
    mine, own = json.loads(ours), {}
    if theirs and theirs.strip("\ufeff \t\r\n"):
        try:
            own = json.loads(theirs.lstrip("\ufeff"))
        except ValueError as e:
            return ours, {"": f"it is not JSON ({e})"}
        if not isinstance(own, dict):
            return ours, {"": "it is not a list of settings"}
    out, lost = merged(mine, own)
    if out == own:
        return theirs or ours, lost
    return ours if out == mine else json.dumps(out, indent=2) + "\n", lost


def _several(kind: str, names: list[str]) -> str:
    more = f" and {len(names) - 4} more" if len(names) > 4 else ""
    return f"the {kind}{'' if len(names) == 1 else 's'} {', '.join(names[:4])}{more}" if names else ""


def holds(place: Path) -> tuple[list[str], list[str], list[str]]:
    """What Docker keeps in this directory: (the containers in use, those that have ended, the volumes). Read from its own files, because a
    Docker that is stopped holds it all the same."""
    used, ended = [], []
    for f in sorted(place.glob("containers/*/config.v2.json")):
        try:
            c = json.loads(f.read_text(encoding="utf-8"))
            again = (json.loads((f.parent / "hostconfig.json").read_text(encoding="utf-8")).get("RestartPolicy") or {}).get("Name")
            stays = bool(c["State"]["Running"]) or again not in (None, "", "no")
            name = str(c["Name"]).lstrip("/")
        except (OSError, ValueError, KeyError, TypeError, AttributeError):
            name, stays = f.parent.name[:12], True         # what cannot be read is not called superfluous
        (used if stays else ended).append(name)
    return used, ended, sorted(d.name for d in place.glob("volumes/*") if (d / "_data").is_dir())


def beside(ours: str, theirs: str | None) -> tuple[bool, str]:
    """(whether the platform can be installed on this server, what to say). With user ids of their own (`userns-remap`) Docker keeps its containers and
    volumes in another directory. A server that ran things in Docker before was told "this host is ready", and with the installation they stopped
    and were out of sight, without a word (R14-314)."""
    if theirs is not None and text(ours, theirs)[0] == theirs:
        return True, ""                                    # an installation, or what one left: nothing changes for what is there
    try:
        own = json.loads((theirs or "").lstrip("\ufeff") or "{}")
    except ValueError:
        own = {}
    own = own if isinstance(own, dict) else {}
    root = Path(home(own))
    if own.get(REMAP):
        used = [n for d in sorted(root.glob("*.*")) if re.fullmatch(r"\d+\.\d+", d.name) for n in holds(d)[0]]
        return True, (f"Docker is started again with the platform's settings: {_several('container', used)} may publish ports on 127.0.0.1 only from then on"
                      if used else "")
    used, ended, volumes = holds(root)
    if used or volumes:
        what = " and ".join(x for x in (_several("container", used), _several("volume", volumes)) if x)
        return False, (f"Docker holds things of your own on this server: {what}. With the platform's settings it works in another directory, so they would "
                       "stop and be out of sight. Nothing was changed: docs/install.md, \"A server that has Docker already\"")
    return True, f"{_several('container', ended)}, which ended, will be out of sight (docker rm, where it is not needed)" if ended else ""


def _entries(f: Path):
    """What a file of apt's names: (repository, system), for each entry that is switched on."""
    try:
        lines = f.read_text(encoding="utf-8", errors="replace").splitlines()
    except OSError:
        return
    if f.suffix != ".sources":
        for m in filter(None, (re.match(r"\s*deb\s+(?:\[[^\]]*\]\s*)?(\S+)\s+(\S+)", ln) for ln in lines)):
            yield m[1].rstrip("/"), m[2]
        return
    for part in "\n".join(ln for ln in lines if not ln.startswith("#")).split("\n\n"):
        d = {k.lower(): v.split() for k, v in re.findall(r"^([A-Za-z-]+):((?:.*)(?:\n[ \t].*)*)", part, re.M)}
        if "deb" in d.get("types", []) and (d.get("enabled") or ["yes"])[0].lower() not in ("no", "false", "0", "off", "without", "disable"):
            yield from ((u.rstrip("/"), s) for u in d.get("uris", []) for s in d.get("suites", []))


def sources(etc: Path, uri: str, suite: str) -> list[str]:
    """Two entries with two keys for one repository, and apt reads none of its lists any more: the installer wrote its own beside the one that a
    Docker from Docker's older instructions had, and the system's security updates ended that day, unnoticed (R14-313)."""
    files = [etc / "sources.list", *sorted(f for f in etc.glob("sources.list.d/*") if f.suffix in (".list", ".sources"))]
    return [str(f) for f in files if (uri.rstrip("/"), suite) in _entries(f)]


def main(argv: list[str]) -> int:
    if [len(argv), *argv[:1]] == [4, "sources"]:
        print("\n".join(sources(Path(argv[1]), argv[2], argv[3])))
        return 0
    if argv[:1] == ["wait"] and argv[1:]:
        print(waits_for(*argv[1:]), end="")
        return 0
    if [len(argv), *argv[:1]] == [2, "holds"]:
        used, ended, volumes = holds(Path(argv[1]))
        print("".join(f"{kind} {n}\n" for kind, names in (("container", used + ended), ("volume", volumes)) for n in names), end="")
        return 0
    if [len(argv), *argv[:1]] == [2, "home"]:
        try:
            own = json.loads(Path(argv[1]).read_text(encoding="utf-8-sig"))
        except (OSError, ValueError):
            own = {}
        print(home(own if isinstance(own, dict) else {}))
        return 0
    if len(argv) != 3 or argv[0] not in ("merge", "same", "beside"):
        print(__doc__, file=sys.stderr)
        return 2
    ours = Path(argv[1]).read_text(encoding="utf-8")
    try:
        theirs = Path(argv[2]).read_text(encoding="utf-8")
    except (FileNotFoundError, NotADirectoryError):
        theirs = None
    except UnicodeDecodeError:
        theirs = "\0"
    if argv[0] == "beside":
        may, said = beside(ours, theirs)
        print(said, end="")
        return 0 if may else 1
    out, lost = text(ours, theirs)
    if argv[0] == "same":
        return 0 if theirs is not None and out == theirs else 1
    sys.stdout.write(out)
    for k, v in lost.items():
        print(f"{k}: {json.dumps(v)}" if k else v, file=sys.stderr)
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
