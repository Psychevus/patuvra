"""An image from the app's own Dockerfile: what in it can say whether the app is healthy, and what its server writes to.

Docker's health check runs inside the container, so it needs a program that is there. An image from a recipe carries one
(recipes.py). Up to 0.26 the launch wizard and `pctl init` asked every other image with `/bin/healthcheck`, which only recipes put
there, or with node or python because the repository has a package.json: a repository with a Dockerfile of its own for Go, PHP,
Ruby, Java or a site behind nginx never became healthy, and the reason was "not known".

    last_stage(text)                 what the image is made of in the end: its base, its port, its own HEALTHCHECK, a wget it was given
    listens(last, read)              (port, "why") of its server: EXPOSE, its command, nginx' configuration, what the base image is known for
    health_test(last, port, path)    Compose's `test` for it, and as_yaml(test) for the file people read
    lacks(last)                      what the owner has to add to the Dockerfile first, "" when nothing
    scratch_dirs(last)               where its server writes at every start: tmpfs, because the root filesystem is read-only
"""
from __future__ import annotations

import json
import re
from collections.abc import Callable

TIMEOUT = 4                       # seconds a question may take; Docker's own timeout around it is one longer
WGET = "COPY --from=busybox:stable-musl /bin/wget /bin/wget"        # a static program that asks, and nothing else
# Images made without a shell. The -dev and debug tags of the same names have one, elsewhere
_BARE = re.compile(r"^scratch$|(?:^|/)distroless/|^cgr\.dev/", re.I)
_FROM = re.compile(r"FROM\s+(?:--\S+\s+)*(\S+)(?:\s+AS\s+(\S+))?", re.I)
_COPIED = re.compile(r"COPY\s+--from=\S+\s+(?:--\S+\s+)*(/\S*?(wget|busybox))\s+(/[A-Za-z0-9/_.-]*)$", re.I)
_CONF = re.compile(r"(?:COPY|ADD)\s+(?!--from)(?:--\S+\s+)*[\[\"']*(?:\./|/)?([\w./@-]+)[\"',]*\s+[\"']?/etc/nginx/", re.I)
# A port in the words of a command: --port 80, --server.port=8501, -p 3000, 0.0.0.0:8000, http.server 8000
_IN_WORDS = [re.compile(p) for p in (r"--[\w.-]*port[=\s\"',]+(\d{2,5})\b", r"(?:^|[\s\"'=@/])(?:[\d.]+|\[::\]|\*)?:(\d{2,5})(?=[\"'\s,/\]]|$)",
                                     r"(?:^|[\s\"'])-[pl][\"'\s,]+(\d{2,5})\b", r"\bhttp\.server[\"'\s,]+(\d{2,5})\b")]
# What a server listens on when nobody tells it otherwise. Its base image says EXPOSE, and a Dockerfile on top of it need not
_KNOWN = [(re.compile(p), port) for p, port in ((r"(?:nginx|httpd|caddy|openresty)(?::|$)", 80), (r"php:\S*apache", 80),
                                                (r"(?:nginx-unprivileged|tomcat|jetty)(?::|$)", 8080))]

# Whatever has a shell has one of these. A redirect counts as alive; a site that insists on HTTPS hears that it is behind one.
_ANY = """u='{url}'
if command -v curl >/dev/null; then curl -fsS -m {t} -o /dev/null "$u"
elif command -v wget >/dev/null; then wget -nv -t 1 -T {t} --header 'X-Forwarded-Proto: https' -O /dev/null "$u"
else bash -c 'exec 3<>/dev/tcp/127.0.0.1/{port} && printf "GET {path} HTTP/1.0\\r\\nHost: 127.0.0.1\\r\\n\\r\\n" >&3 &&
  read -r v s r <&3 && {{ [ "$s" -lt 400 ] || {{ echo "HTTP Error $s"; exit 1; }}; }}'
fi"""


def _lines(text: str):
    """A Dockerfile's instructions, one a line: comments gone, continued lines joined."""
    whole = ""
    for raw in text.splitlines():
        s = raw.strip()
        if s.startswith("#") or not s and not whole:
            continue
        if s.endswith("\\"):
            whole += s[:-1] + " "
            continue
        yield " ".join((whole + s).split())
        whole = ""
    if whole:
        yield " ".join(whole.split())


def last_stage(text: str) -> dict:
    """{"base", "port", "health": [...] | None, "wget": [...] | None} of the stage that becomes the image."""
    args = dict(re.findall(r"(?im)^[ \t]*ARG[ \t]+([A-Za-z_]\w*)=[\"']?([^\s\"']+)", text))
    stages: dict[str, dict] = {}
    new = {"base": "", "port": None, "health": None, "wget": None, "conf": None, "cmd": ""}
    now: dict = {**new}
    for line in _lines(text):
        if m := _FROM.match(line):
            image = re.sub(r"\$\{?(\w+)(?::-([^}]*))?\}?", lambda v: args.get(v[1]) or v[2] or "", m[1])
            now = {**stages[image.lower()]} if image.lower() in stages else {**new, "base": image}
            if m[2]:
                stages[m[2].lower()] = now
        elif m := re.match(r"EXPOSE\s+(\d+)", line, re.I):
            now["port"] = now["port"] or int(m[1])
        elif m := re.match(r"HEALTHCHECK\s+(.*)", line, re.I):
            cmd = re.match(r"(?:--\S+\s+)*CMD\s+(\[.*\])$", m[1], re.I)      # as words: a shell line needs a shell
            try:
                argv = json.loads(cmd[1]) if cmd else None
            except ValueError:
                argv = None
            now["health"] = argv if argv and all(isinstance(x, str) and "\n" not in x for x in argv) else None
        elif m := re.match(r"(?:CMD|ENTRYPOINT)\s+(.*)", line, re.I):
            now["cmd"] = f"{now['cmd']} {m[1]}"[-2000:]
        elif m := _COPIED.match(line):
            to = m[3] + m[2] if m[3].endswith("/") else m[3]
            now["wget"] = [to] if to.endswith("wget") else [to, "wget"]
        elif m := _CONF.match(line):
            now["conf"] = m[1]
    return now


def _image(last: dict) -> str:
    """nginx:1.29-alpine of registry.example/library/nginx:1.29-alpine@sha256:..."""
    return str(last.get("base") or "").split("@")[0].rsplit("/", 1)[-1]


def serves_files(last: dict) -> bool:
    """Is it a web server with a folder of finished files, and no program of the project's?"""
    return re.match(r"(?:nginx|nginx-unprivileged|caddy|httpd|openresty|lighttpd|static-web-server)(?::|$)", _image(last)) is not None


def listens(last: dict, read: Callable[[str], str | None] = lambda name: None) -> tuple[int, str] | None:
    """The port its server listens on and what says so, None when nothing does. read: a file of the repository, by its path."""
    if last.get("port"):
        return last["port"], f"Dockerfile: EXPOSE {last['port']}"
    for rx in _IN_WORDS:
        if (m := rx.search(str(last.get("cmd") or ""))) and 0 < int(m[1]) < 65536:
            return int(m[1]), f"Dockerfile: the command says {m[1]}"
    if last.get("conf") and ".." not in last["conf"].split("/"):
        m = re.search(r"^[ \t]*listen[ \t]+(?:\[::\]:|[\d.*]+:)?(\d{1,5})\b", read(last["conf"]) or "", re.M)
        if m and 0 < int(m[1]) < 65536:
            return int(m[1]), f"{last['conf']}: listen {m[1]}"
    return next(((port, f"Dockerfile: FROM {last['base']}, which listens there") for rx, port in _KNOWN if rx.match(_image(last))), None)


def _bare(last: dict) -> list[str] | None:
    """For an image without a shell: the program in it that can ask, [] when there is none. None: it has a shell."""
    base = str(last.get("base") or "")
    if not _BARE.search(base) or base.startswith("cgr.dev/") and base.split("@")[0].endswith("-dev"):
        return None
    if last.get("wget"):
        return list(last["wget"])
    if "distroless/" in base and "debug" in base.rsplit(":", 1)[-1]:
        return ["/busybox/wget"]
    return []


def health_test(last: dict, port: int, path: str) -> list[str]:
    url, bare = f"http://127.0.0.1:{port}{path or '/'}", _bare(last)
    if bare is None:
        return ["CMD-SHELL", _ANY.format(url=url, port=port, path=path or "/", t=TIMEOUT).replace("$", "$$")]
    if not bare:
        if last.get("health"):                       # its author's own, as words
            return ["CMD", *(str(x).replace("$", "$$") for x in last["health"])]
        for part, program in (("distroless/nodejs", "/nodejs/bin/node"), ("cgr.dev/chainguard/node", "node")):
            if part in last["base"]:
                return ["CMD", program, "-e", f"fetch('{url}',{{redirect:'manual'}}).then(r=>process.exit(r.status<400?0:1),()=>process.exit(1))"]
        if "distroless/python3" in last["base"] or "cgr.dev/chainguard/python" in last["base"]:
            return ["CMD", "python3", "-c", f"import urllib.request as r;r.urlopen('{url}',timeout={TIMEOUT})"]
    return ["CMD", *(bare or ["/bin/wget"]), "-q", "-T", str(TIMEOUT), "--header", "X-Forwarded-Proto: https", "-O", "/dev/null", url]


def as_yaml(test: list[str], indent: str = "      ") -> list[str]:
    """`test:` as lines of compose.yaml: a program and its words on one, a script as a block that can be read and changed."""
    if test[0] != "CMD-SHELL":
        return [f"{indent}test: {json.dumps(test)}"]
    return [f"{indent}test:", f"{indent}  - CMD-SHELL", f"{indent}  - |-", *(f"{indent}    {ln}" for ln in test[1].splitlines())]


def lacks(last: dict) -> str:
    if health_test(last, 1, "/")[1] != "/bin/wget" or last.get("wget"):
        return ""
    return (f"the image is built on {last['base']}, which has no shell and nothing that could ask the app whether it is healthy: "
            f"add this line to the Dockerfile's last stage, or the release never counts as healthy: {WGET}")


# Where the web server of an image writes at every start, in folders of root's: {a variable that each image built on it has: the folders}
WRITES = {"NGINX_VERSION": ("/var/cache/nginx", "/run"), "HTTPD_PREFIX": ("/usr/local/apache2/logs",)}


def scratch_dirs(last: dict) -> list[str]:
    for name, var in (("nginx", "NGINX_VERSION"), ("httpd", "HTTPD_PREFIX")):
        if re.match(rf"{name}(?::|$)", _image(last)):
            return [*WRITES[var]]
    return ["/run"] if re.match(r"php:\S*apache", _image(last)) else []
