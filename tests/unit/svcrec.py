"""A complete service record for tests: what services.create writes, with the fields a test cares about on top.
Since 0.20 root refuses a record whose derived fields (container, volume, network, image, address) do not match its
name (services.record_problems), so fixtures that wrote only a few fields fill in the rest here."""
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "pctl"))
import services as _S  # noqa: E402


def full(svc: dict) -> dict:
    name, kind = svc["name"], svc.get("kind", "postgres")
    subnet = svc.get("subnet") or (svc["ip"].rsplit(".", 1)[0] + ".0/24" if svc.get("ip") else "172.30.250.0/24")
    out = {"kind": kind, "container": _S.container(name), "volume": _S._volume(name), "network": f"paas-svc-{name}",
           "image": _S.CATALOG[kind]["image"], "subnet": subnet, "ip": subnet.rsplit(".", 1)[0] + ".10", "cpus": 1.0,
           "memory": _S.CATALOG[kind]["default_memory"]}
    if kind == "supabase":
        out["components"] = ["auth", "rest", "gw", "tls"]
    return {**out, **svc}
