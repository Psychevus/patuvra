"""Private access over WireGuard: Bridge on a private address, reachable only from registered devices.

Why (docs/access.md): Cloudflare Access needs a Zero Trust account with payment details on file; SSH
forwarding works but is per-session and awkward on phones. WireGuard is in the kernel, needs one UDP port,
answers nothing to unauthenticated packets, and its cryptokey routing gives every device a verified address.

Model:
* one interface (paas-wg); the host takes the first address of a private /24, every device one /32 and its
  OWN key pair (preferably generated on the device: then only its public key ever reaches the server);
  a device's AllowedIPs is the host's /32 only, so its other traffic and its other VPNs are untouched
* forwarding from the interface is dropped (own nftables table, ahead of Docker's rules): a device reaches
  the host's Bridge listener and nothing behind the host
* the console listens on <host-ip>:443, bound to the interface (SO_BINDTODEVICE), TLS from Let's Encrypt
  (DNS-01 through the Cloudflare integration, so no inbound port for ACME); the broker maps the peer address
  to a registered device and role and binds every session it mints to that device; removing a device
  revokes its sessions at the next request
* the bridge name is a DNS-only A record to the private address: no AAAA, no proxied record, nothing that
  points at the origin
* SSH (127.0.0.1:7070 over a forward) stays the recovery path and needs none of this

Public data (device names, public keys, addresses) lives in STATE (tracked by etckeeper); the server key
and the rendered wg-quick file live under /etc/paas/keys (never tracked). Stdlib only.
"""
from __future__ import annotations

import base64
import ipaddress
import contextlib
import json
import os
import re
import subprocess
import time
from pathlib import Path
import safefs  # noqa: E402 - pctl's own module: reads below the broker's trees

IFACE = "paas-wg"
STATE = Path("/etc/paas/access/wireguard.json")
KEY_DIR = Path("/etc/paas/keys/wg")
WG_CONF = KEY_DIR / f"{IFACE}.conf"          # wg-quick derives the interface name from the file name
CLIENT_DIR = Path("/root/paas-access")       # server-generated device files (only when no --pubkey), preshared keys
PSK_DIR = KEY_DIR / "psk"                    # per-device preshared keys (optional post-quantum layer), 0600
TLS_DIR = Path("/etc/paas/keys/tls")
UNIT_DIR = Path("/etc/systemd/system")
WG_UNIT = UNIT_DIR / "paas-wg.service"
SOCKET_UNIT = UNIT_DIR / "paas-console-wg.socket"
WANTED = UNIT_DIR / "multi-user.target.wants" / WG_UNIT.name     # systemd's own mark of an enabled unit
TLS_DROPIN = UNIT_DIR / "paas-console.service.d" / "tls.conf"
NET = Path("/sys/class/net")
NFT_TABLE = "paas_wg"
DEFAULT_NET = "10.147.83.0/24"
DEFAULT_PORT = 51820
ROLES = ("read", "deploy", "admin")
NAME_RE = re.compile(r"^[a-z0-9][a-z0-9-]{0,31}$")
HOST_RE = re.compile(r"^(?=.{4,253}$)([a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$")
UFW_TAG = "paas private access"


class AccessError(Exception):
    pass


# ----------------------------------------------------------------------------- pure (unit-tested)
def valid_key(k: str) -> bool:
    try:
        return isinstance(k, str) and len(k) == 44 and len(base64.b64decode(k, validate=True)) == 32
    except (ValueError, TypeError):
        return False


def load(path: Path = STATE) -> dict:
    try:
        return safefs.load_json(Path(path))
    except FileNotFoundError:
        return {}


def on() -> bool:
    """Switched on, as opposed to only set up: the devices and settings stay after `pctl access disable`, and come
    with a recovery kit to a server where nobody has switched it on yet."""
    return WANTED.is_symlink()


def configure(st: dict, *, host: str, net: str | None = None, port: int | None = None,
              endpoint_v4: str | None = None, endpoint_v6: str | None = None) -> dict:
    """Settings for enable (idempotent: existing values stay unless given)."""
    host = (host or st.get("bridge_host") or "").lower().rstrip(".")
    if not HOST_RE.match(host):
        raise AccessError(f"invalid bridge host {host!r} (e.g. bridge.example.com)")
    n = ipaddress.ip_network(net or st.get("net") or DEFAULT_NET)
    if n.version != 4 or not n.is_private or n.prefixlen > 28:
        raise AccessError(f"{n} must be a private IPv4 network of /28 or larger")
    if st.get("devices") and st.get("net") and str(n) != st["net"]:
        raise AccessError("the network cannot change while devices are registered")
    p = int(port or st.get("port") or DEFAULT_PORT)
    if not 1024 <= p <= 65535:
        raise AccessError("the port must be between 1024 and 65535")
    out = {**st, "iface": IFACE, "net": str(n), "host_ip": str(next(n.hosts())), "port": p, "bridge_host": host,
           "devices": st.get("devices") or {}}
    for k, v in (("endpoint_v4", endpoint_v4), ("endpoint_v6", endpoint_v6)):
        if v:
            ip = ipaddress.ip_address(v)
            if ip.version != (4 if k.endswith("v4") else 6) or ip.is_loopback or ip.is_unspecified or ip.is_multicast \
                    or ip.is_link_local:
                raise AccessError(f"{k} must be a routable IPv{4 if k.endswith('v4') else 6} address of this host")
            out[k] = str(ip)
    return out


def add_device(st: dict, name: str, pubkey: str, role: str, by: str, now: float | None = None) -> dict:
    if not st.get("net"):
        raise AccessError("private access is not enabled (pctl access enable --host bridge.<domain>)")
    if not NAME_RE.match(name or ""):
        raise AccessError("device names: lowercase letters, digits and '-', at most 32 characters")
    if role not in ROLES:
        raise AccessError(f"role must be one of {', '.join(ROLES)}")
    if not valid_key(pubkey):
        raise AccessError("not a WireGuard public key (44 characters of base64)")
    devs = st.setdefault("devices", {})
    if name in devs:
        raise AccessError(f"device {name!r} exists; remove it first to replace its key")
    if any(d["pubkey"] == pubkey for d in devs.values()):
        raise AccessError("this public key already belongs to another device")
    n = ipaddress.ip_network(st["net"])
    used = {st["host_ip"]} | {d["ip"] for d in devs.values()}
    ip = next((str(a) for a in n.hosts() if str(a) not in used), None)
    if not ip:
        raise AccessError(f"no free address left in {n}")
    devs[name] = {"pubkey": pubkey, "ip": ip, "role": role, "added": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(now)),
                  "by": by}
    return devs[name]


def set_psk(st: dict, name: str, now: float | None = None) -> Path:
    """A new preshared key for one device. WireGuard mixes it into every handshake: with it, recorded traffic
    stays confidential even if Curve25519 falls to a quantum computer, as long as the key itself never
    travelled over a classical channel. It goes to a root-only file (read it over SSH), never to stdout."""
    d = (st.get("devices") or {}).get(name)
    if not d:
        raise AccessError(f"no device {name!r}")
    psk = _run(["wg", "genpsk"]).stdout.strip()
    if not valid_key(psk):
        raise AccessError("wg genpsk returned no key")
    _write(PSK_DIR / name, psk + "\n", 0o600)
    out = CLIENT_DIR / f"{name}.psk"
    _write(out, f"# add this line to the [Peer] section of the {name} tunnel, then delete this file (shred -u {out})\n"
                f"PresharedKey = {psk}\n", 0o600)
    d["psk"] = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(now))
    return out


def device_psks(st: dict) -> dict:
    out = {}
    for name, d in (st.get("devices") or {}).items():
        f = PSK_DIR / name
        if d.get("psk") and f.is_file():
            out[name] = safefs.read_text(f).strip()
    return out


def remove_device(st: dict, name: str) -> dict:
    devs = st.get("devices") or {}
    if name not in devs:
        raise AccessError(f"no device {name!r}")
    return devs.pop(name)


def device_for(st: dict, peer: str | None) -> dict | None:
    """The registered device behind a peer address seen on the interface listener, or None."""
    for name, d in (st.get("devices") or {}).items():
        if peer and d.get("ip") == peer and d.get("role") in ROLES:
            return {"name": name, **d}
    return None


def server_conf(st: dict, private_key: str, psks: dict | None = None) -> str:
    n = ipaddress.ip_network(st["net"])
    lines = ["# managed by paas (pctl access); edit with pctl, not by hand", "[Interface]",
             f"Address = {st['host_ip']}/{n.prefixlen}", f"ListenPort = {st['port']}", f"PrivateKey = {private_key}",
             # nothing a device sends is forwarded (own table, before Docker's iptables-nft chains)
             f"PostUp = nft -f {KEY_DIR / 'forward.nft'}", f"PostDown = nft delete table inet {NFT_TABLE} || true", ""]
    for name, d in sorted((st.get("devices") or {}).items()):
        lines += [f"# {name} ({d['role']})", "[Peer]", f"PublicKey = {d['pubkey']}"]
        if (psks or {}).get(name):
            lines.append(f"PresharedKey = {psks[name]}")
        lines += [f"AllowedIPs = {d['ip']}/32", ""]
    return "\n".join(lines)


def forward_nft() -> str:
    return (f"table inet {NFT_TABLE} {{}}\ndelete table inet {NFT_TABLE}\n"
            f"table inet {NFT_TABLE} {{\n  chain forward {{\n    type filter hook forward priority -10; policy accept;\n"
            f"    iifname \"{IFACE}\" counter drop\n    oifname \"{IFACE}\" counter drop\n  }}\n}}\n")


def fence_again(p) -> None:
    """wg-quick loads this table when the interface comes up, and never again: for whoever finds that somebody took the firewall's rules out."""
    f = KEY_DIR / "forward.nft"
    if f.is_file() and Path("/sys/class/net", IFACE).exists():
        p.run(["nft", "-f", str(f)], check=False)


def endpoint(st: dict) -> str:
    """The public address devices connect to."""
    if ep := st.get("endpoint_v4") or st.get("endpoint_v6"):
        return ep
    raise AccessError(f"this server has no public address of its own: pctl access enable --endpoint-v4 ADDRESS names the one "
                      f"devices reach it at (its router forwards UDP {st.get('port') or DEFAULT_PORT} to it)")


def client_conf(st: dict, server_pub: str, name: str, private_key: str | None = None) -> str:
    """The device's tunnel. Split tunnel: only the host's private address goes through it, so the device's
    other traffic, DNS and VPNs are unchanged. Without private_key it is a template for a device that
    generated its own key (WireGuard app: Add empty tunnel)."""
    d = st["devices"][name]
    ep = endpoint(st)
    ep_s = f"[{ep}]" if ":" in ep else ep
    out = [f"# {st['bridge_host']} for device {name} ({d['role']}); open https://{st['bridge_host']}/ when connected",
           *(["[Interface]", f"PrivateKey = {private_key}"] if private_key else
             ["# paste from the next line on, directly below the PrivateKey line of the tunnel your WireGuard app created"]),
           f"Address = {d['ip']}/32",
           "# MTU = 1280   (uncomment if Bridge pages stall, e.g. when another VPN such as OpenVPN carries this one)",
           "", "[Peer]", f"PublicKey = {server_pub}",
           *(["# PresharedKey = (the line pctl access psk wrote for this device)"] if d.get("psk") else []),
           f"AllowedIPs = {st['host_ip']}/32",
           f"Endpoint = {ep_s}:{st['port']}", "PersistentKeepalive = 25"]
    if st.get("endpoint_v4") and st.get("endpoint_v6"):
        out.append(f"# over IPv6 instead: Endpoint = [{st['endpoint_v6']}]:{st['port']}")
    return "\n".join(out) + "\n"


def socket_unit(st: dict) -> str:
    return f"""[Unit]
Description=PaaS web console, WireGuard-only listener (registered devices; TLS)
# bound to the interface: a packet that did not arrive through WireGuard never reaches it
DefaultDependencies=no
BindsTo=paas-wg.service
After=paas-wg.service

[Socket]
ListenStream={st['host_ip']}:443
BindToDevice={IFACE}
NoDelay=true
FileDescriptorName=wg
Service=paas-console.service

[Install]
WantedBy=paas-wg.service
"""


def wg_unit() -> str:
    return f"""[Unit]
Description=PaaS private access (WireGuard {IFACE}; Bridge for registered devices)
After=network.target
Wants=paas-console-wg.socket

[Service]
Type=oneshot
RemainAfterExit=yes
ExecStart=/usr/bin/wg-quick up {WG_CONF}
ExecStop=/usr/bin/wg-quick down {WG_CONF}
ExecReload=/bin/bash -c 'exec /usr/bin/wg syncconf {IFACE} <(exec /usr/bin/wg-quick strip {WG_CONF})'

[Install]
WantedBy=multi-user.target
"""


def tls_dropin() -> str:
    return (f"[Service]\n# the front reads the bridge certificate as systemd credentials (it cannot read {TLS_DIR})\n"
            f"LoadCredential=tls.crt:{TLS_DIR / 'bridge.crt'}\nLoadCredential=tls.key:{TLS_DIR / 'bridge.key'}\n")


def parse_dump(dump: str, st: dict) -> list[dict]:
    """`wg show paas-wg dump` -> per device: last handshake and traffic (no keys in the output)."""
    by_key = {d["pubkey"]: n for n, d in (st.get("devices") or {}).items()}
    out = []
    for line in dump.splitlines()[1:]:
        f = line.split("\t")
        if len(f) >= 8 and f[0] in by_key:
            hs = int(f[4] or 0)
            out.append({"device": by_key[f[0]], "endpoint_seen": f[2] != "(none)", "last_handshake": hs or None,
                        "rx": int(f[5] or 0), "tx": int(f[6] or 0)})
    return out


# ----------------------------------------------------------------------------- system
def _run(cmd: list[str], inp: str | None = None, check: bool = True) -> subprocess.CompletedProcess:
    r = subprocess.run(cmd, input=inp, text=True, capture_output=True)
    if check and r.returncode:
        raise AccessError(f"{cmd[0]} {cmd[1] if len(cmd) > 1 else ''} failed: {(r.stderr or r.stdout).strip()[:300]}")
    return r


def _write(path: Path, text: str, mode: int) -> bool:
    path.parent.mkdir(parents=True, exist_ok=True)
    if path.exists() and safefs.read_text(path) == text and (path.stat().st_mode & 0o777) == mode:
        return False
    safefs.replace_in_dir(path, text, mode)
    _share(path)
    return True


def _share(path: Path) -> None:
    """The broker reads the access state (the device list and the Bridge name) as its own user: the file and its
    directory, made after bootstrap, get the entries its plan gives them. Nothing for the keys."""
    if os.geteuid() != 0:
        return
    import brokeraccess
    with contextlib.suppress(OSError):
        brokeraccess.share(path)


def save(st: dict, path: Path = STATE) -> None:
    _write(path, json.dumps(st, indent=1, sort_keys=True) + "\n", 0o644)


def genkey() -> tuple[str, str]:
    priv = _run(["wg", "genkey"]).stdout.strip()
    pub = _run(["wg", "pubkey"], inp=priv + "\n").stdout.strip()
    return priv, pub


def server_keys() -> tuple[str, str]:
    kf = KEY_DIR / "server.key"
    if not kf.exists():
        priv, _ = genkey()
        _write(kf, priv + "\n", 0o600)
    priv = safefs.read_text(kf).strip()
    return priv, _run(["wg", "pubkey"], inp=priv + "\n").stdout.strip()


def public_endpoints() -> dict:
    """The host's own public addresses (route lookup; nothing leaves the host)."""
    out = {}
    for fam, probe in (("4", "1.1.1.1"), ("6", "2606:4700:4700::1111")):
        r = _run(["ip", f"-{fam}", "route", "get", probe], check=False)
        m = re.search(r"\bsrc (\S+)", r.stdout)
        if m and ipaddress.ip_address(m.group(1)).is_global:
            out[f"endpoint_v{fam}"] = m.group(1)
    return out


def ufw_rules(st: dict) -> list[str]:
    return [f"allow {st['port']}/udp comment '{UFW_TAG}: WireGuard'",
            f"allow in on {IFACE} to {st['host_ip']} port 443 proto tcp comment '{UFW_TAG}: Bridge'"]


def enable(old: dict, st: dict) -> list[str]:
    """Switch it on with these settings. What does not come up leaves nothing open behind it: no firewall rule for an
    interface that is not there, and the settings that worked before."""
    was = on()
    moved = was and any(old.get(k) != st.get(k) for k in ("net", "host_ip", "port"))
    if moved:                     # the address, the listener and the firewall rules are the old ones': all of them again
        disable(old)
    try:
        done = apply(st, start=True)
    except AccessError:
        if moved or not was:
            disable(st)
        if moved:
            with contextlib.suppress(AccessError):
                apply(old, start=True)
        raise
    save(st)
    return done


def apply(st: dict, start: bool = False) -> list[str]:
    """Render and (re)load everything for the current state. Idempotent; device changes are live
    (wg syncconf: no interface restart, connected devices stay connected). A server on which private access is
    off gets the files only: removing a device there must not open it again."""
    done = []
    if not Path("/usr/bin/wg-quick").exists():
        raise AccessError("wireguard-tools is not installed: sudo apt-get install wireguard-tools")
    priv, _pub = server_keys()
    changed_conf = _write(WG_CONF, server_conf(st, priv, device_psks(st)), 0o600)
    _write(KEY_DIR / "forward.nft", forward_nft(), 0o600)
    units = _write(WG_UNIT, wg_unit(), 0o644) | _write(SOCKET_UNIT, socket_unit(st), 0o644)
    if units:
        _run(["systemctl", "daemon-reload"])
        done.append("units written")
    if not start and not on():
        return [*done, "private access is off, so nothing was started (pctl access enable)"]
    if _run(["ufw", "status"], check=False).stdout.startswith("Status: active"):
        have = _run(["ufw", "status"], check=False).stdout
        for rule in ufw_rules(st):
            if rule.split(" comment ")[1].strip("'") not in have:
                _run(["ufw", *rule.split(" comment ")[0].split(), "comment", rule.split(" comment ")[1].strip("'")])
                done.append(f"ufw: {rule.split(' comment ')[0]}")
    if interface() != "active":
        _run(["systemctl", "enable", "paas-wg.service", "paas-console-wg.socket"])
        # on its own: `systemctl enable --now` answers 0 for a unit that it could not start
        if _run(["systemctl", "restart", "paas-wg.service"], check=False).returncode:
            raise AccessError(f"WireGuard does not start here: {_why()}")
        _run(["systemctl", "stop", "paas-console.service"], check=False)   # the front picks up the new listener next time
        done.append(f"{IFACE} up on {st['host_ip']}, UDP {st['port']}")
    elif changed_conf:
        _run(["systemctl", "reload", "paas-wg.service"])
        done.append("peers synced (no restart)")
    if _run(["systemctl", "start", "paas-console-wg.socket"], check=False).returncode:
        raise AccessError(f"{IFACE} is up, but Bridge does not listen on it: journalctl -u paas-console-wg.socket -n 20")
    return done


def interface() -> str:
    """The unit's state, or "gone": it stays "active" when somebody deletes the interface it made."""
    unit = _run(["systemctl", "is-active", "paas-wg.service"], check=False).stdout.strip()
    return "gone" if unit == "active" and not (NET / IFACE).exists() else unit


def _why() -> str:
    """What wg-quick itself said of its last start."""
    log = _run(["journalctl", "-q", "-o", "cat", "-n", "40", "-u", "paas-wg.service"], check=False).stdout
    said = [x.strip().rstrip(".") for x in log.rpartition("Starting paas-wg.service")[2].splitlines()[1:]
            if x.strip() and not x.startswith(("[#]", "[!]", "paas-wg.service", "Failed to start", "Cannot find device"))]
    why = "; ".join(said[:2])[:300] or "journalctl -u paas-wg.service -n 40 says why"
    return why + (" (this kernel has no WireGuard: `modprobe wireguard` must work)" if "Unknown device type" in why else "")


def disable(st: dict) -> list[str]:
    done = []
    units = ("paas-console-wg.socket", "paas-wg.service")
    for u in units:
        _run(["systemctl", "disable", "--now", u], check=False)
    _run(["systemctl", "reset-failed", *units], check=False)      # one that never came up is not a fault any more
    done.append("interface down, listener closed")
    if st.get("port") and _run(["ufw", "status"], check=False).stdout.startswith("Status: active"):
        for rule in ufw_rules(st):
            _run(["ufw", "--force", "delete", *rule.split(" comment ")[0].split()], check=False)
        done.append("ufw rules removed")
    return done


def status(st: dict) -> dict:
    up = interface()
    sock = _run(["systemctl", "is-active", "paas-console-wg.socket"], check=False).stdout.strip()
    peers = parse_dump(_run(["wg", "show", IFACE, "dump"], check=False).stdout, st) if up == "active" else []
    seen = {p["device"]: p for p in peers}
    tls = (TLS_DIR / "bridge.crt").exists()
    exp = None
    if tls:
        r = _run(["openssl", "x509", "-noout", "-enddate", "-in", str(TLS_DIR / "bridge.crt")], check=False)
        exp = r.stdout.strip().removeprefix("notAfter=") or None
    return {"enabled": bool(st.get("net")) and on(), "interface": up, "listener": sock, "bridge_host": st.get("bridge_host"),
            "host_ip": st.get("host_ip"), "port": st.get("port"), "tls": tls, "tls_expires": exp,
            "endpoints": {k: st[k] for k in ("endpoint_v4", "endpoint_v6") if st.get(k)},
            "devices": [{"name": n, "ip": d["ip"], "role": d["role"], "added": d["added"], "preshared_key": d.get("psk"),
                         "last_handshake": (seen.get(n) or {}).get("last_handshake")}
                        for n, d in sorted((st.get("devices") or {}).items())]}
