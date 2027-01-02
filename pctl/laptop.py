"""Signing in from a laptop (docs/laptop.md): `pctl login` there shows a short code, a person who is signed in to Bridge types it in, and that laptop holds a key
of its own from then on. The names in the requests are those of RFC 8628.

The key opens `/api/v1` as the person who let it in, and never more than that person may at the moment of the request: an account that is turned off, lowered or
limited to some apps takes its laptops with it. It never has the admin role. Root commits an app's files only for a key that root has made (apikeys.admin), and
nothing here is root's: Bridge's broker writes this list, and could let itself in anyway, up to exactly this far."""
from __future__ import annotations

import contextlib
import hashlib
import hmac
import json
import secrets
import threading
import time

import access
import redaction
import safefs
import users
import weblogin

PREFIX = "pvl_"
LETTERS = "BCDFGHJKLMNPQRSTVWXZ"        # no vowels, so no words, and nothing that looks like something else (RFC 8628, 6.1)
ASKED_FOR = 600                         # seconds that a code can be typed in
EVERY = 5                               # seconds between two questions of the laptop whether somebody has
FROM_ONE, WINDOW = 10, 600              # so many codes for one address
WAITING, MOST = 200, 200                # codes at a time; laptops
DAYS = (1, 90)
SEEN_EVERY = 3600
RANK = {"read": 1, "deploy": 2, "admin": 3}
SHOWN = ("name", "role", "created", "exp", "by", "from", "last_used")


class Refused(ValueError):
    """In the words of RFC 8628 where a program reads them (`code`), in a sentence for everybody else."""

    def __init__(self, said: str, code: str | None = None):
        super().__init__(said)
        self.code = code


def _file(ctx):
    return ctx.state / "laptops" / "logins.json"


@contextlib.contextmanager
def _store(p, ctx, first: bool = False):
    """{asked: {code: ...}, in: {id: ...}}, read and written under one lock. `first`: the laptop that asks may be the first one ever."""
    f = _file(ctx)
    if first:
        p.ensure_dir(f.parent, 0o700)
    elif not f.parent.is_dir():
        yield {"asked": {}, "in": {}}
        return
    with p.flocked(f.with_suffix(".lock")):
        st = p.read_json(f, {}) or {}
        now = time.time()
        for k in ("asked", "in"):
            st[k] = {i: x for i, x in (st.get(k) or {}).items() if isinstance(x, dict) and x.get("exp", 0) > now}
        before = json.dumps(st, sort_keys=True)
        yield st
        if json.dumps(st, sort_keys=True) != before:
            p.write_atomic(f, json.dumps(st, indent=1))


def _hash(secret: str) -> str:
    return hashlib.sha256(secret.encode()).hexdigest()


def _plain(said: str, most: int = 60) -> str:
    return " ".join("".join(c if c.isprintable() else " " for c in said).split())[:most]


def code(said: str) -> str:
    """As it is kept: a person types it in small letters, with a space, or without the hyphen."""
    return "".join(c for c in str(said).upper() if c in LETTERS)


def shown(kept: str) -> str:
    return f"{kept[:4]}-{kept[4:]}"


class Laptops:
    """The broker's side. `now_is(who)`: what the person who let a laptop in may do at this moment, or None (console.Broker)."""

    def __init__(self, p, now_is):
        self.p, self.now_is = p, now_is
        self.lock, self.came, self.polled = threading.Lock(), {}, {}

    # ---- the laptop, before anybody knows it
    def start(self, name: str, role: str, address: str) -> dict:
        name = _plain(name) or "a laptop"
        with self.lock:
            now = time.time()
            self.came = {a: ts for a, ts in ((a, [t for t in ts if now - t < WINDOW]) for a, ts in self.came.items()) if ts}
            if len(self.came.setdefault(address, [])) >= FROM_ONE:
                raise Refused("too many codes were asked for from this address: try again in ten minutes", "slow_down")
            self.came[address].append(now)
        device, user = redaction.token(32), "".join(secrets.choice(LETTERS) for _ in range(8))
        ctx = self.p.Ctx()
        with _store(self.p, ctx, first=True) as st:
            while len(st["asked"]) >= WAITING:           # who asks for codes without end takes them from himself, and from the oldest
                by = [x["from"] for x in st["asked"].values()]
                many = max(set(by), key=by.count)
                del st["asked"][min((k for k, x in st["asked"].items() if x["from"] == many), key=lambda k: st["asked"][k]["at"])]
            st["asked"][user] = {"device": _hash(device), "name": name, "role": role, "from": address, "at": int(now), "exp": now + ASKED_FOR}
        return {"device_code": device, "user_code": shown(user), "expires_in": ASKED_FOR, "interval": EVERY}

    def poll(self, device: str) -> dict:
        """The key, once, when somebody has let it in; else Refused with one of the four words of the RFC."""
        want, now = _hash(device), time.time()
        ctx = self.p.Ctx()
        with _store(self.p, ctx) as st:
            user = next((k for k, x in st["asked"].items() if hmac.compare_digest(str(x.get("device")), want)), None)
            if user is None:                             # nothing is noted for a word that stands for no code: whoever sends such words without end fills nothing
                raise Refused("the code has ended: start again", "expired_token")
            self.polled = {k: t for k, t in self.polled.items() if k in st["asked"]}
            early, self.polled[user] = now - self.polled.get(user, 0) < EVERY - 1, now
            if early:
                raise Refused("asked again too soon", "slow_down")
            x = st["asked"][user]
            if not (said := x.get("answer")):
                raise Refused("nobody has typed the code in yet", "authorization_pending")
            del st["asked"][user]
            if said == "no":
                denied = True
            else:
                denied, key, lid = False, PREFIX + redaction.token(32), secrets.token_hex(5)
                while len(st["in"]) >= MOST:
                    del st["in"][min(st["in"], key=lambda k: st["in"][k].get("last_used") or st["in"][k]["created"])]
                st["in"][lid] = {"hash": _hash(key), "name": x["name"], "from": x["from"], "created": int(now), "exp": int(now) + said["days"] * 86400,
                                 **{k: said[k] for k in ("role", "who", "by")}}
        if denied:
            raise Refused("it was declined in Bridge", "access_denied")
        ctx.event("laptop.signed_in", laptop=lid, name=x["name"], role=said["role"], by=said["by"], **{"from": x["from"]})
        return {"access_token": key, "token_type": "Bearer", "expires_in": said["days"] * 86400, "id": lid, "name": x["name"], "role": said["role"], "by": said["by"]}

    # ---- the person, in Bridge
    def asked(self, said: str, meta: dict, address: str) -> dict:
        with _store(self.p, self.p.Ctx()) as st:
            x = st["asked"].get(code(said))
        if not x or x.get("answer"):
            raise Refused("there is no such code now: look at it again on the laptop, or start `pctl login` once more. A code works for ten minutes, once")
        best = min(RANK.get(meta.get("role"), 0), RANK["deploy"])
        kinds = [":" in a if "." in a or ":" in a else None for a in (x["from"], address)]
        return {"code": shown(code(said)), "name": x["name"], "role": x["role"] if RANK[x["role"]] <= best else "read", "may": [r for r in ("read", "deploy") if RANK[r] <= best],
                "apps": sorted(a for a in meta.get("apps") or {} if a), "from": x["from"], "minutes": int(time.time() - x["at"]) // 60, "expires_in": int(x["exp"] - time.time()),
                "same_place": None if None in kinds or kinds[0] != kinds[1] else x["from"] == address}      # an address of the other kind says nothing

    def decide(self, said: str, allow: bool, role: str | None, days: int, who: dict, by: str) -> dict:
        ctx, kept = self.p.Ctx(), code(said)
        may = self.now_is(who)
        if allow:
            if role not in ("read", "deploy"):
                raise Refused("a laptop may read, or deploy")
            if not may or RANK[role] > RANK.get(may["role"], 0):
                raise Refused(f"this needs the {role} role yourself")
            if not DAYS[0] <= days <= DAYS[1]:
                raise Refused(f"{DAYS[0]} to {DAYS[1]} days")
        with _store(self.p, ctx) as st:
            x = st["asked"].get(kept)
            if not x or x.get("answer"):
                raise Refused("the code has ended meanwhile: start `pctl login` once more")
            x["answer"] = {"role": role, "days": days, "who": who, "by": by} if allow else "no"
        if not allow:
            ctx.event("laptop.declined", name=x["name"], by=by, **{"from": x["from"]})
        return {"allowed": allow, "name": x["name"]}

    # ---- who asks with such a key
    def session(self, key: str, cap: str | None = None) -> dict | None:
        """As Bridge's sessions are described: never more than the person may now, nor than `cap`, the most that the listener it came through allows."""
        ctx, want = self.p.Ctx(), _hash(key)
        try:
            rows = (safefs.load_json(_file(ctx)).get("in") or {}).items()
        except (OSError, ValueError, AttributeError):        # nobody can say which count: none does
            return None
        now = time.time()
        found = next(((i, x) for i, x in rows if isinstance(x, dict) and hmac.compare_digest(str(x.get("hash")), want) and x.get("exp", 0) > now), None)
        may = self.now_is(found[1]["who"]) if found else None
        if not may:
            return None
        lid, x = found
        if (x.get("last_used") or 0) < now - SEEN_EVERY:
            with contextlib.suppress(OSError, self.p.PctlError), _store(self.p, ctx) as st:
                if lid in st["in"]:
                    st["in"][lid]["last_used"] = int(now)
        role = min((x["role"], may["role"], cap or "admin", "deploy"), key=lambda r: RANK.get(r, 0))
        return {"id": f"laptop-{lid}", "role": role, "exp": x["exp"], "laptop": lid, "name": x["name"], "by": x["by"], **({"apps": may["apps"]} if may.get("apps") else {})}

    # ---- what there is
    def listed(self, who: dict | None = None) -> list[dict]:
        """`who`: only those this person let in."""
        with _store(self.p, self.p.Ctx()) as st:
            return [{"id": i, **{k: x.get(k) for k in SHOWN}, "mine": who is not None and x["who"] == who, "stopped": self.now_is(x["who"]) is None}
                    for i, x in sorted(st["in"].items(), key=lambda kv: -kv[1]["created"])]

    def end(self, which: str, by: str, who: dict | None = None) -> int:
        """One, or "all". `who`: only of what this person let in."""
        ctx = self.p.Ctx()
        with _store(self.p, ctx) as st:
            gone = {i: x for i, x in st["in"].items() if which in ("all", i) and (who is None or x["who"] == who)}
            for i in gone:
                del st["in"][i]
        for i, x in gone.items():
            ctx.event("laptop.ended", laptop=i, name=x["name"], by=by)
        return len(gone)


def in_words(rows: list[dict], day) -> str:
    return "\n".join(f"{r['id']}  {r['name']:<24} {r['role']:<7} until {day(r['exp'])}  last used {day(r['last_used'])}  let in by {r['by']}" + ("  (that account may not sign in now)" if r["stopped"] else "")
                     for r in rows)


def person(meta: dict, wg: dict) -> dict:
    """Who a session of Bridge belongs to, for as long as a laptop stays signed in."""
    if meta.get("web"):
        return {"user": meta.get("user") or users.OWNER}
    if meta.get("device"):                               # its key as well: another device may get the name later
        return {"device": meta["device"], "key": ((wg.get("devices") or {}).get(meta["device"]) or {}).get("pubkey")}
    return {"email": meta["email"]} if meta.get("email") else {"ssh": meta.get("role", "read")}


def may(who: dict, *, web: dict, wg: dict, conf: dict) -> dict | None:
    """What that person may do at this moment: {role, apps}, or None for one who may not sign in now."""
    if "user" in who:
        db = users.load(legacy=web)
        role = users.role_now(db, who["user"], web.get("role", "admin")) if weblogin.host(web) else None
        return {"role": role, "apps": users.apps_now(db, who["user"])} if role else None
    if "device" in who:
        d = (wg.get("devices") or {}).get(who["device"]) or {}
        return {"role": d["role"], "apps": {}} if d.get("role") in RANK and d.get("pubkey") == who.get("key") else None
    role = access.role_for(who["email"], conf) if "email" in who else who.get("ssh")
    return {"role": role, "apps": {}} if role in RANK else None


def place(headers: dict, via: str) -> str:
    """Who a request is counted for, and what Bridge shows of where the laptop is."""
    return weblogin.address(headers.get("Cf-Connecting-Ip", "")) if via == "tunnel" else {"wg": "the WireGuard network"}.get(via, "the server itself, or an SSH tunnel to it")
