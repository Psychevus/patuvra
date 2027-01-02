#!/usr/bin/env python3
"""pctl for your laptop: sign in to a server once, then read its logs as they are written, see how its apps are, and roll one back.

One file that needs Python 3.8 or newer and nothing else, on Linux, macOS and Windows. Your server gives it to you:

    curl -fsSO https://bridge.example.org/pctl.py
    python3 pctl.py login https://bridge.example.org

It is not the pctl that runs on the server: it asks the server's versioned API (docs/laptop.md) and can do no more than you may in Bridge."""
import argparse
import contextlib
import getpass
import http.client
import json
import os
import platform
import re
import socket
import ssl
import sys
import tempfile
import time
import urllib.error
import urllib.parse
import urllib.request

BASE = "/api/v1"
WAIT = 20                               # seconds that a question for new lines may take
PATIENCE = 120                          # and that a server may be away while a log is followed
UNSAFE = re.compile(r"\x1b(?!\[[0-9;]{0,20}m)|[\x00-\x08\x0b-\x1a\x1c-\x1f\x7f-\x9f]")        # colours stay, what moves the cursor or sets a title goes


class Failed(Exception):
    def __init__(self, said, code=None, hint=None):
        super().__init__(said)
        self.code, self.hint = code, hint


# ---- what is kept here
def place():
    if os.environ.get("PCTL_CONFIG"):
        return os.environ["PCTL_CONFIG"]
    if os.name == "nt":
        return os.path.join(os.environ.get("APPDATA") or os.path.expanduser("~"), "pctl", "logins.json")
    return os.path.join(os.environ.get("XDG_CONFIG_HOME") or os.path.join(os.path.expanduser("~"), ".config"), "pctl", "logins.json")


def kept():
    try:
        with open(place(), encoding="utf-8") as f:
            d = json.load(f)
        return d if isinstance(d, dict) and isinstance(d.get("servers"), dict) else {"servers": {}}
    except FileNotFoundError:
        return {"servers": {}}
    except (OSError, ValueError) as e:
        raise Failed("{} cannot be read: {}".format(place(), e))


def keep(d):
    path = place()
    os.makedirs(os.path.dirname(path), mode=0o700, exist_ok=True)
    fd, tmp = tempfile.mkstemp(dir=os.path.dirname(path))           # 0600 from its first moment
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            json.dump(d, f, indent=1)
        os.replace(tmp, path)
    except OSError:
        with contextlib.suppress(OSError):
            os.unlink(tmp)
        raise


# ---- the server
def address(said):
    """https://HOST[:PORT], from what a person types."""
    u = urllib.parse.urlsplit(said if "://" in said else "https://" + said)
    if u.scheme not in ("https", "http") or not re.fullmatch(r"[0-9A-Za-z._-]+(:[0-9]+)?|\[[0-9A-Fa-f:.]+\](:[0-9]+)?", u.netloc):
        raise Failed("{!r} is no address of a server: write https://bridge.example.org".format(said))
    if u.scheme == "http" and u.hostname not in ("127.0.0.1", "localhost", "::1"):
        raise Failed("the key would cross the network readable: use https://{}, or an SSH tunnel to http://127.0.0.1:7070".format(u.netloc))
    return "{}://{}".format(u.scheme, u.netloc.lower())


class _Stay(urllib.request.HTTPRedirectHandler):
    """Never to another address: the key would go along."""

    def redirect_request(self, *a, **k):
        return None


class Server:
    def __init__(self, url, key=None, ca=None):
        self.url, self.key = url, key
        try:
            ctx = ssl.create_default_context(cafile=ca) if url.startswith("https") else None
        except OSError as e:
            raise Failed("{}: {}".format(ca, e))
        self.open = urllib.request.build_opener(_Stay, *([urllib.request.HTTPSHandler(context=ctx)] if ctx else []),
                                                *([urllib.request.ProxyHandler({})] if url.startswith("http://") else [])).open

    def ask(self, path, body=None, timeout=60, **query):
        q = {k: v for k, v in query.items() if v is not None}
        req = urllib.request.Request(self.url + BASE + path + ("?" + urllib.parse.urlencode(q) if q else ""), method="GET" if body is None else "POST",
                                     data=None if body is None else json.dumps(body).encode(), headers={"Accept": "application/json", "User-Agent": "pctl-laptop"})
        if body is not None:
            req.add_header("Content-Type", "application/json")
        if self.key:
            req.add_header("Authorization", "Bearer " + self.key)
        try:
            with self.open(req, timeout=timeout) as r:
                raw, status = r.read(), r.status
        except urllib.error.HTTPError as e:
            raw, status = e.read(), e.code
        except (urllib.error.URLError, http.client.HTTPException, OSError) as e:
            raise Failed("{} does not answer: {}".format(self.url, getattr(e, "reason", None) or e), "away")
        try:
            got = json.loads(raw.decode())
            if not isinstance(got, dict):
                raise ValueError
        except ValueError:
            if status in (502, 503, 504) or 520 <= status < 530:
                raise Failed("{} does not answer now (HTTP {})".format(self.url, status), "away")
            raise Failed("{} is not the address of a panel with this API (HTTP {})".format(self.url, status), status,
                         "behind Cloudflare Access a program cannot sign in: use the server's WireGuard name or an SSH tunnel" if 300 <= status < 404 else None)
        if status == 503 or status == 502:
            raise Failed(got.get("error") or "the server is busy", "away")
        if status == 401:
            raise Failed("the server does not know this login (any more)", 401, "sign in again: pctl login {}".format(self.url))
        if status >= 400:
            raise Failed(str(got.get("error") or "HTTP {}".format(status)), got.get("error"), got.get("hint"))
        return got


def server(args):
    """The one that is meant: --server, PCTL_SERVER, or the one signed in to last."""
    d = kept()
    said = args.server or os.environ.get("PCTL_SERVER") or d.get("last")
    if not said:
        raise Failed("not signed in to a server yet", hint="pctl login https://bridge.example.org")
    url = address(said)
    if args.server or url not in d["servers"]:
        names = [u for u in d["servers"] if urllib.parse.urlsplit(u).netloc.startswith(said)]
        url = url if url in d["servers"] else names[0] if len(names) == 1 else url
    mine = d["servers"].get(url) or {}
    key = os.environ.get("PCTL_KEY") or mine.get("key")
    if not key:
        raise Failed("not signed in to {}".format(url), hint="pctl login {}".format(url))
    return Server(url, key, args.ca or mine.get("ca"))


# ---- what is shown
def say(text="", file=None):
    f = file or sys.stdout
    text = str(text)
    if f.isatty():
        text = UNSAFE.sub("\ufffd", text)              # what an app writes in its log does not steer this terminal
    try:
        f.write(text + "\n")
    except UnicodeEncodeError:
        f.write(text.encode(f.encoding or "ascii", "replace").decode(f.encoding or "ascii") + "\n")


def show(args, got, text):
    say(json.dumps(got, indent=1, ensure_ascii=False) if args.json else text)


def table(rows, head):
    rows = [head] + [[str(c) for c in r] for r in rows]
    wide = [max(len(r[i]) for r in rows) for i in range(len(head))]
    return "\n".join("  ".join(c.ljust(w) for c, w in zip(r, wide)).rstrip() for r in rows)


def day(sec):
    return time.strftime("%Y-%m-%d", time.localtime(sec)) if sec else "never"


# ---- the commands
def login(args):
    url = address(args.url)
    s, name = Server(url, ca=args.ca), args.name or "{} ({})".format(socket.gethostname().split(".")[0] or "a laptop", platform.system() or "?")
    if args.key:
        key = getpass.getpass("the key (pctl api-key add on the server): ").strip() if sys.stdin.isatty() else sys.stdin.readline().strip()
        s.key = key
    else:
        a = s.ask("/login", {"name": name, "role": args.role})
        say("Open {} where you are signed in to Bridge, and type this code:\n\n    {}\n".format(a["verification_uri"], a["user_code"]), sys.stderr)
        say("Waiting. It works for {} minutes. Let nobody else give you a code: whoever has you type one gets what you may.".format(a["expires_in"] // 60), sys.stderr)
        every, end = a["interval"], time.time() + a["expires_in"]
        while True:
            time.sleep(every)
            try:
                s.key = s.ask("/login/token", {"device_code": a["device_code"]})["access_token"]
                break
            except Failed as e:
                if e.code == "slow_down":
                    every += 5
                elif e.code not in ("authorization_pending", "away"):
                    raise Failed(e.hint or str(e))
                if time.time() > end:
                    raise Failed("nobody typed the code in: start again")
    me = s.ask("/me")
    d = kept()
    d["servers"][url] = dict({"key": s.key, "role": me["role"], "expires": me["expires"]}, **({"ca": os.path.abspath(args.ca)} if args.ca else {}))
    d["last"] = url
    keep(d)
    show(args, {"server": url, "role": me["role"], "apps": me["apps"], "expires": me["expires"]},
         "Signed in to {}: {}{}, until {}.".format(url, me["role"], on(me), day(me["expires"])))


def on(me):
    names = ", ".join(sorted(me["apps"]))
    return " on " + names if names else ", with no app of this server yet" if me.get("limited") else ""


def logout(args):
    s, d, ended = server(args), kept(), False
    try:
        ended = s.ask("/logout", {})["ended"]
    except Failed as e:                                 # any other answer: this key counts no more there, or an admin made it, who can take it back
        if e.code == "away" and not args.here:
            raise Failed(str(e), hint="its key stays valid until somebody ends it in Bridge, under Access. To forget it here all the same: pctl logout --here")
    d["servers"].pop(s.url, None)
    if d.get("last") == s.url:
        d["last"] = next(iter(d["servers"]), None)
    keep(d)
    show(args, {"server": s.url, "ended": ended}, "Signed out of {}.".format(s.url) if ended else "Forgotten here. {} did not end the key: it had ended already, or it is one of `api-key`, or nobody answered.".format(s.url))


def who(args):
    s = server(args)
    me = s.ask("/me")
    show(args, dict(me, server=s.url), "{}: {}{}, until {}{}".format(s.url, me["role"], on(me), day(me["expires"]),
                                                                    ". Let in by {}".format(me["by"]) if me.get("by") else ""))


def servers(args):
    d = kept()
    show(args, [{"server": u, "role": x.get("role"), "expires": x.get("expires"), "last": u == d.get("last")} for u, x in d["servers"].items()],
         "\n".join("{} {}  {}, until {}".format("*" if u == d.get("last") else " ", u, x.get("role"), day(x.get("expires"))) for u, x in d["servers"].items()) or "none: pctl login https://bridge.example.org")


def apps(args):
    rows = server(args).ask("/environments")["environments"]
    show(args, rows, table([[r["app"], r["env"], r["health"], r["release"][:12], (r.get("since") or "")[:16].replace("T", " "), " ".join(r["hosts"])] for r in rows], ["APP", "ENV", "HEALTH", "RELEASE", "SINCE", "NAMES"])
         if rows else "no app serves here")
    return 0 if all(r["health"] in ("healthy", "starting") for r in rows) else 1


def logs(args):
    s, q = server(args), {"app": args.app, "env": args.env, "service": args.service}
    if args.follow:
        if args.search or args.since or args.until:
            raise Failed("--search, --since and --until look back in time: leave out -f")
        return follow(s, q, args)
    got = s.ask("/logs", n=args.lines, search=args.search, since=args.since, until=args.until, **q)
    if args.json:
        return show(args, got, "")
    for line in got["lines"]:
        say(line)
    if got.get("complete") is False and got.get("back_to"):
        say("-- there may be older lines: go on with --until {}".format(got["back_to"]), sys.stderr)


def follow(s, q, args):
    """Until Ctrl-C. A connection that breaks, or a server that restarts, is waited for: the next answer goes on where the last one ended."""
    after, away = None, None
    while True:
        began = time.time()
        try:
            got = s.ask("/logs/follow", timeout=WAIT + 40, n=args.lines, wait=WAIT, after=after, **q)
        except Failed as e:
            if e.code != "away" or after is None or away and began - away > PATIENCE:
                raise
            if away is None:
                away = began
                say("-- the server does not answer; trying again", sys.stderr)
            time.sleep(2)
            continue
        if away is not None:
            away = None
            say("-- it answers again", sys.stderr)
        if got.get("lost"):
            say("-- the server's journal dropped {} lines of all containers together".format(got["lost"]), sys.stderr)
        for line in got["lines"]:
            say(json.dumps({"line": line}, ensure_ascii=False) if args.json else line)
        sys.stdout.flush()
        after = got["after"]
        if not got["lines"] and (got["busy"] or time.time() - began < 1):
            time.sleep(2)


def releases(args):
    got = server(args).ask("/releases", app=args.app, env=args.env)
    show(args, got, table([[r["ts"][:19].replace("T", " "), r["release"][:12], r["result"], "live" if r["release"] == got["active"] and r is last(got) else "", r.get("reason") or r.get("source") or ""] for r in got["history"]],
                          ["TIME (UTC)", "RELEASE", "RESULT", "", "WHY"]) if got["history"] else "nothing was deployed there")


def last(got):
    return next((r for r in reversed(got["history"]) if r["release"] == got["active"]), None)


def rollback(args):
    s, name = server(args), "{}/{}".format(args.app, args.env)
    if not args.yes:
        if not sys.stdin.isatty():
            raise Failed("this changes what visitors get: say --yes")
        sys.stderr.write("{} goes back to {}. Type {} to go on: ".format(name, args.to or "the release before", name))
        sys.stderr.flush()
        if sys.stdin.readline().strip() != name:
            raise Failed("nothing was changed")
    got = s.ask("/rollback", dict({"app": args.app, "env": args.env, "confirm": name}, **({"to": args.to} if args.to else {})), timeout=1800)
    show(args, got, "{} is back. {}".format(name, "pctl logs {} {} -f shows what it says".format(args.app, args.env)))


def approve(args):
    show(args, server(args).ask("/approve", {"app": args.app, "env": args.env, "release": args.release}, timeout=1800), "approved: the deploy goes on at the next pass")


def doctor(args):
    rows = server(args).ask("/doctor", timeout=180)["findings"]
    show(args, rows, "\n".join("{:<8} {}{}".format(r["severity"], r["title"], "\n         next: " + r["next"] if r.get("next") else "") for r in rows) or "nothing to say")
    return 1 if any(r["severity"] in ("critical", "high") for r in rows) else 0


def events(args):
    rows = server(args).ask("/events", limit=args.lines)["events"]
    show(args, rows, "\n".join("{}  {:<26} {}".format(e["ts"][:19].replace("T", " "), e["event"], "/".join(str(e[k]) for k in ("app", "env") if e.get(k))) for e in reversed(rows)))


def parser():
    ap = argparse.ArgumentParser(prog="pctl", description="Your server from your laptop. Sign in once: pctl login https://bridge.example.org",
                                 epilog="A program signs in with PCTL_SERVER and PCTL_KEY (a key of `pctl api-key add` on the server).")
    ap.add_argument("--server", help="another one than the last: its address, or how its name begins")
    ap.add_argument("--ca", help="a file with the certificate authority to trust, for a server that has its own")
    ap.add_argument("--json", action="store_true", help="for programs")
    sub = ap.add_subparsers(dest="cmd", metavar="COMMAND")
    sub.required = True

    def cmd(name, fn, what, target=False):
        c = sub.add_parser(name, help=what, description=what[0].upper() + what[1:] + ".")
        c.set_defaults(fn=fn)
        if target:
            c.add_argument("app")
            c.add_argument("env", nargs="?", default="production", help="default: production")
        return c

    c = cmd("login", login, "sign in: a code is shown here, and you type it in Bridge")
    c.add_argument("url", help="where Bridge is, https://bridge.example.org")
    c.add_argument("--role", choices=["read", "deploy"], default="deploy", help="the most this laptop may do (deploy: roll back and approve; default); in Bridge you can give less")
    c.add_argument("--name", help="how Bridge calls this laptop; default: its host name")
    c.add_argument("--key", action="store_true", help="with a key that an admin made on the server, instead of a code")
    c = cmd("logout", logout, "end this laptop's key and forget it")
    c.add_argument("--here", action="store_true", help="forget it here also when the server does not answer")
    cmd("whoami", who, "what you may do, and until when")
    cmd("servers", servers, "the servers this laptop is signed in to")
    cmd("apps", apps, "every environment, its health and its names; exit 1 when one is not well")
    c = cmd("logs", logs, "an app's log; -f shows it as it is written", True)
    c.add_argument("-f", "--follow", action="store_true")
    c.add_argument("-n", "--lines", type=int, default=50, metavar="N")
    c.add_argument("--service", help="one part of the app; default: the one visitors reach")
    c.add_argument("--search", metavar="TEXT")
    c.add_argument("--since", metavar="WHEN", help="30m, 2h, 7d, or a time")
    c.add_argument("--until", metavar="WHEN")
    cmd("releases", releases, "what was deployed there", True)
    c = cmd("rollback", rollback, "back to the release before, or to another one", True)
    c.add_argument("--to", metavar="RELEASE")
    c.add_argument("--yes", action="store_true")
    c = cmd("approve", approve, "let a release go on that the risk gate holds", True)
    c.add_argument("release")
    cmd("doctor", doctor, "what the server finds wrong with itself; exit 1 for something serious")
    c = cmd("events", events, "what happened, newest last")
    c.add_argument("-n", "--lines", type=int, default=30, metavar="N")
    return ap


def main(argv=None):
    args = parser().parse_args(argv)
    try:
        return args.fn(args) or 0
    except Failed as e:
        say("pctl: {}".format(e) + ("\nhint: {}".format(e.hint) if e.hint and e.hint != str(e) else ""), sys.stderr)
        return 1
    except BrokenPipeError:                             # | head
        os.dup2(os.open(os.devnull, os.O_WRONLY), sys.stdout.fileno())
        return 0
    except KeyboardInterrupt:
        return 130


if __name__ == "__main__":
    sys.exit(main())
