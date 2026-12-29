"""Product identity: the one place that names the SOFTWARE (docs/licensing.md says why there is one).

Three identities are kept apart:
* product  - the software (this file).
* instance - one installation (platform.toml: instance_name, instance_id, domain, organization). It keeps its
             name whatever the product is called.
* runtime  - neutral internal identifiers that never carry a brand: units paas-*, labels paas.*,
             /etc/paas, /var/lib/paas, schema ids paas.*.
"""
from __future__ import annotations

import re
import socket

PRODUCT = {
    "name": "Patuvra",                 # product name (owner decision 2026-12-02; professional trademark clearance pending)
    "id": "patuvra",                   # install-path identifier (/usr/local/lib/<id>); kept by existing installations,
                                       # changes only with a migration (fresh installs of the product use "patuvra")
    "console": "Bridge",               # name of the web console component
    "cli": "pctl",
    "vendor": "Psychevus",             # parent brand of the future public product
    "vendor_url": "https://psychevus.com",
    "website": "https://psychevus.com/patuvra",
    "repository": "https://github.com/Psychevus/patuvra",   # public Community repository (owner decision 2026-12-10)
    "license": "AGPL-3.0-only",        # owner decision 2026-12-09: AGPL core + commercial licence (docs/licensing.md);
                                       # templates/ and examples/ are Apache-2.0
    "edition": "community",            # no enforcement of any kind
}


# FROZEN compatibility names: what earlier releases put into public interfaces. They describe the past,
# so a product rename must NOT change them (docs/interfaces.md lists each one and its removal plan).
LEGACY_APP_ENV: tuple[str, ...] = ()   # no earlier public names


def host_script(command: str) -> str:
    """How to run one of the scripts of host/ on this server: they are part of the installed release, wherever the
    checkout is, and whether there still is one."""
    return f"sudo /usr/local/lib/{PRODUCT['id']}/current/host/{command}"


def slug(text: str, fallback: str = "instance") -> str:
    s = re.sub(r"[^a-z0-9-]+", "-", (text or "").lower()).strip("-")[:40]
    return s or fallback


def instance(conf: dict) -> dict:
    """This installation's identity. Never derived from the product name except as a last default."""
    name = (conf.get("instance_name") or PRODUCT["name"]).strip()[:60]
    return {"name": name, "id": slug(conf.get("instance_id") or name or socket.gethostname()),
            "domain": conf.get("domain") or None, "organization": (conf.get("organization") or "").strip()[:80] or None}


def public() -> dict:
    """What the console and agents may show about the software."""
    return {k: PRODUCT[k] for k in ("name", "console", "cli", "vendor", "vendor_url", "edition", "license", "repository")}
