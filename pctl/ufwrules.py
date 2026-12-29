"""What ufw lets in, read from what it says. Asked with `verbose`, because only then it gives the ports of an application profile
("22/tcp (OpenSSH)") and what happens to the ports that no rule names ("Default: deny (incoming)"). Up to 0.26 a port that was open through a
range, a list or a profile was called "blocked by ufw" by the audit (R14-295)."""
from __future__ import annotations

import re

ASK = ["ufw", "status", "verbose"]
RULE = re.compile(r"^(\S+(?: \S+)*) +(ALLOW|DENY|REJECT|LIMIT)(?: (IN|OUT|FWD))? +([^#]+)(?:#(.*))?$")     # a long name has one blank behind it
PORTS = re.compile(r"(\d+(?::\d+)?(?:,\d+(?::\d+)?)*)(?:/(\w+))?")
ANYONE = re.compile(r"(?:Anywhere|[\d:,]+)(?:/\w+)?")                 # a rule may ask for the port that the caller comes from: anybody can take that one
INSIDE = re.compile(r"(?:lo$|paas-|wg|tun|tap|tailscale|zt|docker|br-|veth|virbr)")        # interfaces where the internet does not come in
NOBODY = re.compile(r"(?:lo$|docker|br-|veth|virbr)")                  # those where only this server itself and what runs on it does


def read(text: str) -> dict:
    """{"active", "default": what happens to a port that no rule names, "rules": [{"family", "to", "action", "direction", "from", "comment"}]}.
    ufw prints IPv6 rules with a "(v6)"; everything else is IPv4."""
    default = re.search(r"^Default: (\w+) \(incoming\)", text, re.M)
    out = {"active": "Status: active" in text, "default": default[1] if default else "deny", "rules": []}
    for line in text.splitlines():
        m = RULE.match(line)
        if m:
            to, action, direction, frm, comment = m.groups()
            v6 = "(v6)" in to or "(v6)" in frm
            out["rules"].append({"family": "6" if v6 else "4", "to": to.replace(" (v6)", ""), "action": action, "direction": direction or "IN",
                                 "from": frm.replace(" (v6)", "").strip(), "comment": (comment or "").strip()})
    return out


def where(to: str) -> tuple[str, str, str, str] | None:
    """What a rule is about: address ("" for any), ports ("" for all), protocol ("" for all), interface ("" for all). None for the name of a
    profile without its ports, which is what ufw says when it is asked without `verbose`."""
    to, _, on = to.partition(" on ")
    address, _, last = re.sub(r" \([^()]*\)", "", to).rpartition(" ")                       # without the name of the profile
    m = PORTS.fullmatch(last)
    if m:
        return address, m[1], m[2] or "", on
    host, _, proto = last.partition("/")                                               # "Anywhere/tcp"; of "10.0.0.0/8" it is a number
    if address or not re.fullmatch(r"Anywhere|[0-9A-Fa-f]*[.:][0-9A-Fa-f.:]*", host):
        return None
    return "" if host == "Anywhere" else host, "", proto if proto in ("tcp", "udp") else "", on


def _in(ports: str, port: int) -> bool:
    return any(int(a) <= port <= int(b or a) for a, _, b in (x.partition(":") for x in ports.split(",")))


def lets_some_in(ufw: dict, port: int) -> bool:
    """Whether anybody at all reaches this TCP port from another machine: from a few addresses, or over a network of the owner's (Tailscale, WireGuard).
    Asked for SSH. The installer gave a server with such a rule another one, for everybody, and no upgrade went ahead without that (R14-319)."""
    for family in "46":
        for r in ufw["rules"]:
            said = where(r["to"]) if r["family"] == family and r["direction"] == "IN" else None
            if not said or said[2] not in ("", "tcp") or NOBODY.match(said[3]) or said[1] and not _in(said[1], port):
                continue
            if r["action"] in ("ALLOW", "LIMIT"):
                return True
            if ANYONE.fullmatch(r["from"]) and not said[0] and not said[3]:
                break
        else:
            if ufw["default"] == "allow":
                return True
    return False


def lets_in(ufw: dict, proto: str, port: int, families: str = "46") -> bool:
    """Whether somebody outside gets as far as this port, over one of the families. The first rule about it decides, as in the firewall; one that
    closes it for some, for an address or an interface, leaves it open to the others."""
    for family in families:
        for r in ufw["rules"]:
            said = where(r["to"]) if r["family"] == family and r["direction"] == "IN" else None
            if not said or said[2] not in ("", proto) or INSIDE.match(said[3]):
                continue
            address, ports, _, on = said
            anyone = bool(ANYONE.fullmatch(r["from"]))
            if ports and not _in(ports, port) or not ports and not anyone:
                continue                        # about other ports, or about somebody who may do everything
            if r["action"] in ("ALLOW", "LIMIT"):
                return True
            if anyone and not address and not on:
                break
        else:
            if ufw["default"] == "allow":
                return True
    return False


# what ufw keeps of a rule while it is off, in user.rules and user6.rules; a profile stands there with its ports
KEPT = re.compile(r"^### tuple ### (?:allow|limit)\S* (tcp|udp|any) ([\d:,]+|any) .* in(?:_\S+)?(?: comment=\S+)?$", re.M)
LOCAL = {68, 111, 123, 323, 546, 631, 5353, 5355}        # the network's own programs: addresses, time, names, printers. Nobody's site
QUIET = {"avahi-daemon", "chronyd", "cloudflared", "cups-browsed", "dhclient", "dhcpcd", "docker-proxy", "ntpd", "rpc.statd", "rpcbind",
         "systemd-network", "systemd-resolve", "systemd-timesyn"}        # as `ss` cuts them; what Docker publishes does not come through ufw


def closes(sockets: str, kept: str, ssh: set[int]) -> list[str]:
    """What answers from outside while ufw is off and does not once it is on: ["80/tcp (nginx)"]. `sockets`: `ss -Htulnp`; `kept`: the rules it has
    already. The installer switches it on: a server that had a site of its owner's beside the platform was closed without a word (R14-317)."""
    let = [(proto, int(a), int(b or a)) for proto, ports in KEPT.findall(kept) if ports != "any" for a, _, b in (x.partition(":") for x in ports.split(","))]
    out: dict[tuple[int, str], str] = {}
    for line in sockets.splitlines():
        x = line.split(None, 6)
        proto, (address, _, port) = x[0] if x else "", x[4].rpartition(":") if len(x) > 5 else ("", "", "")
        host, _, on = address.partition("%")
        host = host.strip("[]")
        if proto not in ("tcp", "udp") or not port.isdigit() or host.startswith("127.") or host == "::1" or INSIDE.match(on or "-"):
            continue
        n, who = int(port), re.search(r'"([^"]+)"', x[6]) if len(x) > 6 else None
        if n in LOCAL or proto == "tcp" and n in ssh or who and (who[1] in QUIET or proto == "udp" and n >= 32768):        # a client's own socket
            continue
        if not any(p in ("any", proto) and a <= n <= b for p, a, b in let):
            out[n, proto] = who[1] if who else "the kernel: WireGuard, NFS"
    return [f"{n}/{proto} ({who})" for (n, proto), who in sorted(out.items())]


if __name__ == "__main__":          # host/ssh-ports.sh. What ufw said, or `ss`, comes on the standard input
    import sys
    from pathlib import Path
    if sys.argv[1] == "closes":     # closes DIR PORT...: these are SSH's
        rules = [f.read_text(encoding="utf-8", errors="replace") for f in (Path(sys.argv[2], n) for n in ("user.rules", "user6.rules")) if f.is_file()]
        print(", ".join(closes(sys.stdin.read(), "\n".join(rules), {int(x) for x in sys.argv[3:]})))
        sys.exit(0)
    said = read(sys.stdin.read())
    sys.exit(not (said["active"] and lets_some_in(said, int(sys.argv[1]))))         # PORT, of SSH: does ufw let anybody in?
