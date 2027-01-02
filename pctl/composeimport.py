"""Import an app that comes with a Docker Compose file (Bridge > Launch > Compose file, `pctl import`).

The file is untrusted input. Docker Compose itself reads it, as 'nobody' with no network (pctl.sandboxed), with every
${VARIABLE} replaced by a marker, so the result shows exactly where each variable lands (composevars.py). From that the
import builds an app this platform runs like any other: one compose.yaml under its policy and one paas.toml.

What changes, and is shown before anything is written:
  * each image is copied into this server's registry and pinned by digest (images.copy); `build:` is not imported;
  * services run as a numeric non-root user (the image's own, else one of their own), with no capabilities;
  * a service has a name of letters and digits, and keeps every name the others know it by as an alias in the app's network;
  * published ports go: the proxy routes https://<host> to one service and port, everything else stays inside the app;
  * folders from the project become named volumes (they start empty); single files and the Docker socket refuse;
  * variables that hold secrets become encrypted secrets, given to the services as the same environment variables
    (paas.toml secrets_env); plain ones are written into compose.yaml. A command that holds a secret reads it when it starts;
  * apps with data in volumes deploy one copy at a time (strategy = "recreate") and start private;
  * what has no counterpart here is named, with what it means.
"""
from __future__ import annotations

import json
import os
import re
import shlex
import tempfile
import time
from pathlib import Path
import appsecrets
import composefile
import composesecrets
import composevars
import hostclaims
import machine
import ownimage
import safefs
from composesecrets import is_secret
from composevars import MARK, MARK_RE, settled
from words import SIZE_RE, plural, size_text

LIMIT = 64 * 1024
SECRET_KEY_RE = re.compile(r"^[A-Z_][A-Z0-9_]{0,63}\Z")
ENV_NAME_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]{0,127}\Z")
VOL_RE = re.compile(r"^[a-z][a-z0-9_-]{0,30}\Z")
FILE_EXT = re.compile(r"(?i:\.(conf(ig)?|cfg|cnf|ini|json|ya?ml|toml|js|mjs|ts|php|py|rb|sh|xml|env|txt|pem|crt|key|p12|pfx|lua|sql|html?|properties|log|acl|rules|"
                      r"htpasswd|template|tmpl|tpl|j2))\Z|(^|/)([A-Z][a-z]+file|passwd|hosts|crontab)\Z")
# folders of the server itself: what a monitoring agent reads there is not an app's to see here, and an empty volume in its place helps nobody
INSTALLS = re.compile(r"\b(?:apk|apt|apt-get|yum|dnf|microdnf) (?:-\S+ )*(?:add|install)\b")                   # what only root can do when a container starts
JAVA, ITS_HEAP = {"JAVA_HOME", "JAVA_VERSION"}, re.compile(r"-Xmx|RAMPercentage")
SERVERS_OWN = re.compile(r"/(proc|sys|dev|boot|run|var/run|var/lib/docker|lib/modules)(/|\Z)|/((etc|usr|bin|sbin|lib|root|home|opt|srv|var|var/lib|var/log)/?)?\Z")
WEB_PORTS = (80, 8080, 3000, 8000, 5000, 2368, 8888, 9000, 4000, 8081, 3001, 443, 8443)
WEB_WORDS = {"web", "app", "frontend", "front", "ui", "www", "server", "proxy", "nginx", "gateway"}
# what an app keeps its data in, or talks to: never the web where anything else can be it, whatever port it publishes
BEHIND_RE = re.compile(r"(?:^|[/_-])(postgres(?:ql)?|postgis|pgvector|timescaledb|mysql|mariadb|percona|mongo(?:db)?|redis|valkey|keydb|dragonfly|memcached|rabbitmq|nats|"
                       r"kafka|zookeeper|etcd|clickhouse(?:-server)?|elasticsearch|opensearch|logstash|meilisearch|typesense|qdrant|weaviate|minio(?:/mc)?|garage|influxdb|"
                       r"cassandra|couchdb|neo4j|spicedb|browserless|chrome|docker-socket-proxy)(?:[:@]|$)", re.I)
# those of them that speak HTTP, and at which port: alone in a file, one of these is what its person wants to reach
SPEAKS_HTTP = {"rabbitmq": 15672, "clickhouse": 8123, "clickhouse-server": 8123, "elasticsearch": 9200, "opensearch": 9200, "meilisearch": 7700, "typesense": 8108,
               "qdrant": 6333, "weaviate": 8080, "minio": 9000, "garage": 3900, "influxdb": 8086, "couchdb": 5984, "neo4j": 7474,
               "browserless": 3000, "chrome": 3000}
# and where those answer everybody whose first page is an error for one without a key
ANSWERS_AT = {"minio": "/minio/health/live", "typesense": "/health", "influxdb": "/ping", "couchdb": "/_up", "weaviate": "/v1/.well-known/ready"}
# the path that a health check asks for
ASKS_FOR = re.compile(r"(?<![\w./:@-])(?:http://)?(?:localhost|127\.0\.0\.1|0\.0\.0\.0|\[::1\])(?::(?P<port>\d{1,5}))?(?P<path>/[A-Za-z0-9/_.~-]{0,120})(?=[\s\"';|&)]|\Z)")
RANDOM = ("/dev/random", "/dev/urandom")
ROOTS_HOME = "/root"
# an address on one's own computer, and the settings in which it is meant for the app itself or for its health check
LOCAL_URL = re.compile(r"(https?)://(?:localhost|127\.0\.0\.1|0\.0\.0\.0)(?::(\d{1,5}))?(?![\w.:-])", re.I)
LOCAL_HOST = re.compile(r"(?:localhost|127\.0\.0\.1):(\d{1,5})\Z", re.I)
INSIDE = re.compile(r"(?i)internal|health|probe|listen|bind")
# images of databases that do not start for the first time without one of these
_MYSQL = ("MYSQL_ROOT_PASSWORD", "MYSQL_ROOT_PASSWORD_FILE", "MYSQL_ALLOW_EMPTY_PASSWORD", "MYSQL_RANDOM_ROOT_PASSWORD")
_POSTGRES = ("POSTGRES_PASSWORD", "POSTGRES_PASSWORD_FILE", "POSTGRES_HOST_AUTH_METHOD")
FIRST_PASSWORD = {"library/mysql": _MYSQL, "library/percona": _MYSQL, "library/postgres": _POSTGRES, "postgis/postgis": _POSTGRES, "pgvector/pgvector": _POSTGRES,
                  "timescale/timescaledb": _POSTGRES,
                  "library/mariadb": (*_MYSQL, *(f"MARIADB_{x}" for x in ("ROOT_PASSWORD", "ROOT_PASSWORD_FILE", "ROOT_PASSWORD_HASH", "ROOT_PASSWORD_HASH_FILE",
                                                                         "ALLOW_EMPTY_ROOT_PASSWORD", "RANDOM_ROOT_PASSWORD")))}
ALIAS_RE = re.compile(r"[A-Za-z0-9_]([A-Za-z0-9_.-]{0,125}[A-Za-z0-9_])?\Z")
# what each part of the app takes over (the platform's policy checks it again)
KEEP = {"image", "user", "environment", "command", "entrypoint", "working_dir", "healthcheck", "volumes", "tmpfs", "depends_on", "init",
        "stop_grace_period", "stop_signal", "tty", "stdin_open", "hostname", "shm_size", "container_name", "networks", "links", "ports", "expose",
        "env_file", "build", "secrets", "configs", "deploy", "scale", "profiles", "ulimits", "read_only"}
NOT_WRITTEN = {"build", "env_file", "secrets", "configs", "profiles", "healthcheck", *("environment", "command", "entrypoint")}      # `at` says nothing of these
# the platform does these itself, named in one line; None: they have no meaning on a server
HANDLED = {"restart": "restarts", "logging": "logs (journald)", "mem_limit": "limits", "memswap_limit": "limits", "mem_swappiness": "limits",
           "mem_reservation": "limits", "cpus": "limits", "cpu_shares": "limits", "cpu_quota": "limits", "cpu_period": "limits", "cpu_percent": "limits",
           "cpu_count": "limits", "cpuset": "limits", "pids_limit": "limits", "blkio_config": "limits", "labels": "labels", "annotations": "labels",
           "label_file": "labels", "cap_drop": "capabilities (no part has any)", "oom_score_adj": "memory pressure", "oom_kill_disable": "memory pressure",
           "pull_policy": "pulls (images come from this server's registry)", "platform": f"the platform ({machine.platform()})", "attach": None, "develop": None}
# nothing here does the same, and most apps run without it: named with what it means
LEFT_OUT = {"extra_hosts": "names of its own for addresses, or a way to this server: give the address in the app's settings",
            "dns": "DNS servers of its own", "dns_search": "DNS search names", "dns_opt": "DNS options", "domainname": "its domain name",
            "post_start": "a command after its start", "pre_stop": "a command before its stop", "sysctls": "kernel settings", "group_add": "extra groups",
            "pre_start": "a command before its start"}
# never given to an app on this platform
REFUSED = {"privileged": "full access to this server", "cap_add": "extra kernel capabilities",
           "network_mode": "another network stack", "pid": "the host's processes", "ipc": "the host's shared memory",
           "devices": "host devices", "device_cgroup_rules": "host devices", "userns_mode": "the host user namespace",
           "security_opt": "a weaker security profile", "volumes_from": "another container's files",
           "cgroup": "the host's cgroup", "cgroup_parent": "another cgroup", "runtime": "another container runtime",
           "uts": "the host's name", "external_links": "containers of other projects",
           "gpus": "GPUs", "isolation": "another isolation", "storage_opt": "storage options", "mac_address": "a fixed MAC"}
# what every container of Docker has when a file says nothing, and two that only make a database faster: an image does without them once it runs as its own user
USUAL_CAPS = frozenset("CHOWN DAC_OVERRIDE FSETID FOWNER MKNOD NET_RAW SETGID SETUID SETFCAP SETPCAP NET_BIND_SERVICE SYS_CHROOT KILL AUDIT_WRITE "
                       "SYS_NICE IPC_LOCK".split())
MAX_STOP, MOST_FILES = 120, 524288               # seconds a part may take to end (pctl.MAX_STOP_SECONDS); open files (manifest.OPEN_FILES)


def takes_no_error(test: str) -> bool:
    """Whether a health check says no when it is answered with an error: wget does, and curl with -f. Word by word: one pattern for the whole of it
    took a minute for 60,000 letters, and Bridge answered nobody meanwhile."""
    for part in re.split(r"[|;&]", test):
        if re.search(r"\bwget\b", part):
            return True
        curl = re.search(r"\bcurl\b", part)
        for word in re.split(r"[\s\"']+", part[curl.end():]) if curl else ():
            if word in ("--fail", "--fail-with-body") or "f" in word and re.fullmatch(r"-[A-Za-z]+", word):
                return True
    return False


def asks_too_much(key: str, said) -> bool:
    """A key of REFUSED may also say what is true here anyway: no new privileges, Docker's usual network, its usual capabilities."""
    if key == "security_opt":
        return any(not re.fullmatch(r"no-new-privileges([:=]true)?", str(x)) for x in said)
    if key == "cap_add":
        return any(str(x).upper().removeprefix("CAP_") not in USUAL_CAPS for x in said)
    usual = {"network_mode": ("bridge", "default"), "ipc": ("private", "shareable", "none"), "runtime": ("runc",), "cgroup": ("private",)}
    return str(said) not in usual.get(key, ())


# PostgreSQL's images on Alpine keep their data as user 70, the user of this server's own databases, and have no other in
# their list. The same tag without the suffix is the same PostgreSQL on Debian, with a user (999) that is free here.
ON_DEBIAN_RE = re.compile(r"^((?:(?:docker\.io|mirror\.gcr\.io|public\.ecr\.aws/docker)/)?(?:(?:library/)?postgres|postgis/postgis)):"
                          r"(?:(.+)-)?alpine[0-9.]*\Z")


class ImportError_(Exception):
    pass


# ------------------------------------------------------------------------------------------ reading the file
variables = composevars.variables
# what may hold a secret: the plan says what becomes of the variables there (_Import.environment, .started, .health)
LATER = ("environment", "command", "entrypoint", "healthcheck")
HOME = "/nonexistent"                            # where `~` leads whoever reads the file (manifest)
PROJECT = "/compose-project"                     # the folder of the Compose file, as Compose is told: what lies below it is the project's own
PLACE_RE = re.compile(r"services[.\[]([A-Za-z0-9_.-]+?)\]?\.([a-z_]+)")               # where, in the words of Compose: services.web.healthcheck.disable
PATIENCE = 180                                   # seconds after its start until which a health check of the file does not end the deploy
MOST_SECONDS = 60                                # for asking Compose again and again (_read)
ENV_FILE_RE, ASIDE = re.compile(r"""(?<![\w.$/-])env_file(?=["']\s*:|\s*:(?:\s|$))"""), "x-paas-env-file"           # what _answer calls it
OWN_USE_RE = re.compile(r"\$\{PAASVAR_(\d{1,6})[^{}$]*\}")
CUT_SIZE_RE = re.compile(r'strconv\.ParseFloat: parsing "(__paasvar\d{1,6})": invalid syntax')


def parse(pctl, text: str, values: dict | None = None) -> tuple[dict, dict]:
    """(the Compose model as JSON with a marker where each variable lands, the variables). Docker Compose reads it.

    `values`: what the owner gave. Where a variable is part of an image's name, a path or a user it has its value already, or its default, and
    `at` says where. Up to 0.26 a marker stood there too: Compose could not read a port, and the import asked a registry for the tag "__paasvar_TAG__"."""
    if not isinstance(text, str) or not text.strip():
        raise ImportError_("the Compose file is empty")
    if len(text.encode()) > LIMIT:
        raise ImportError_(f"the Compose file is larger than {LIMIT // 1024} KB")
    if re.search(r"^[ \t]*(include|extends)[ \t]*:", text, re.M):
        raise ImportError_("the file uses include or extends, which need other files: paste one self-contained Compose file")
    given = {k: v for k, v in (values or {}).items() if isinstance(v, str)}
    try:
        vars_ = variables(text, given)
        data = _read(pctl, text, vars_, given)
    except composevars.Unreadable as e:
        raise ImportError_(str(e)) from e
    if not isinstance(data, dict) or not isinstance(data.get("services"), dict) or not data["services"]:
        raise ImportError_(_no_start(data["x-names"]) if isinstance(data, dict) and data.get("x-names") else "the file defines no services")
    chosen = {x.strip() for x in (given.get("COMPOSE_PROFILES") or "").split(",")}
    data["x-profiles"] = {n: s["profiles"] for n, s in data["services"].items() if isinstance(s, dict) and s.get("profiles")
                          and not {*s["profiles"], "*"} & chosen}
    # in the order of the file: Compose gives them by name
    data["services"] = {n: data["services"][n] for n in sorted(data["services"], key=lambda n: _line(text, n)) if n not in data["x-profiles"]}
    made_up = data.pop("x-made-up")
    for s in data["services"].values():                                    # a port that nobody has named is none
        for key, of in (("ports", _ports), ("expose", _exposed)):
            if isinstance(s, dict) and s.get(key):
                s[key] = [p for p in s[key] if not set(of({key: [p]})) & set(made_up)]
    for v in vars_.values():
        v["at"] = [w for w in v.get("at") or () if w.rpartition(".")[0] not in data["x-profiles"]]
    if not data["services"]:
        raise ImportError_(_no_start([p for ps in data["x-profiles"].values() for p in ps]))

    def put(name: str, where: str | None) -> str:
        got = settled(name, vars_, given)
        if where and name in vars_:
            vars_[name]["at"].append(where)
            if not got and where.endswith(".image"):
                vars_[name]["needed"] = f"the image of {where[:-6]!r}"
        return got or ""
    for name, s in data["services"].items():
        if isinstance(s, dict):
            for key in s:
                if key not in LATER and not key.startswith("x-"):
                    s[key] = _filled(s[key], lambda var, key=key: put(var, f"{name}.{key}" if key in KEEP - NOT_WRITTEN else None))
            for m in s.get("volumes") or []:                       # a variable stood for a relative path, and its value is an absolute one
                if isinstance(m, dict) and m.get("type") == "bind" and m.get("source"):
                    m["source"] = str(m["source"]).removeprefix(PROJECT + "/") if str(m["source"]).startswith((PROJECT + "//", PROJECT + "/~")) \
                        else os.path.normpath(str(m["source"]))
            if m := ON_DEBIAN_RE.match(str(s.get("image") or "")):
                s["x-was"], s["image"] = s["image"], f"{m.group(1)}:{m.group(2) or 'latest'}"
    used = set(MARK_RE.findall(json.dumps(data["services"], ensure_ascii=False)))       # one in a comment is none of the file's
    for name in [*used]:
        used |= _behind(name, vars_)
    real = {name for _, _, name, _, _ in composevars.uses(re.sub(r"(?m)^[ \t]*#.*$", "", text))}
    data["x-says"] = {k: v.get("says") for k, v in vars_.items() if v["required"] and k in real and k not in used and not v["at"] and not given.get(k)}
    return data, {k: v for k, v in vars_.items() if k in used or v["at"]}


def _no_start(profiles: list[str]) -> str:
    names = sorted(set(profiles))
    return (f"every service of the file belongs to a profile ({', '.join(names)}), so none starts by itself: say which with COMPOSE_PROFILES={names[0]} among "
            "the values (--set, or a .env), or remove `profiles:` from the services you want")


def _line(text: str, service: str) -> int:
    """Where the file names a service."""
    m = re.search(rf"^[ \t]+[\"']?{re.escape(service)}[\"']?[ \t]*:", text, re.M)
    return m.start() if m else len(text)


def _behind(name: str, vars_: dict) -> set[str]:
    """The variables in the default of another, and in theirs."""
    seen: set[str] = set()
    todo = [name]
    while todo:
        new = {n for n in MARK_RE.findall((vars_.get(todo.pop()) or {}).get("default") or "") if n in vars_} - seen
        seen |= new
        todo += new
    return seen


def _filled(node, value):
    if isinstance(node, str):
        return MARK_RE.sub(lambda m: value(m.group(1)), node)
    if isinstance(node, list):
        return [_filled(x, value) for x in node]
    return {k: _filled(v, value) for k, v in node.items()} if isinstance(node, dict) else node


def _read(pctl, text: str, vars_: dict, given: dict) -> dict:
    """What Compose makes of the file. Every use of a variable has a marker of its own. Where Compose needs to know the value it names the marker, and is
    asked again with that use's value, or with a stand-in: elsewhere the same variable keeps its marker, and nothing made up gets into the app."""
    body, uses = composevars.numbered(text)
    put = {}
    for n, (name, op) in enumerate(uses):
        if op not in (":+", "+"):
            put[n] = composevars.USE.format(n)
        elif settled(name, vars_, given) or is_secret(name) or op == "+" and name in given:         # ${X:+y} is y only when X has a value
            put[n] = "1"
    profiles, unnamed, names, until = ["*"], 0, [], time.monotonic() + MOST_SECONDS
    with tempfile.TemporaryDirectory(prefix="paas-import-") as d:
        def compose(*what: str) -> str:
            env = {composevars.OWN.format(n): v for n, v in put.items()}
            return pctl.sandboxed(["docker", "compose", "-p", "paasimport", "--project-directory", PROJECT, *(["--env-file", ".env"] if env else []),
                                   *(x for p in profiles for x in ("--profile", p)), "-f", "compose.yaml", "config", *what, "--no-env-resolution"],
                                  Path(d), extra_env=env)
        while True:
            try:
                out = _answer(pctl, compose, Path(d) / "compose.yaml", body, put, "--format", "json")
                break
            except pctl.PctlError as e:
                asked = _asked(str(e), put)
                if not asked and profiles == ["*"] and re.search(r"\bprofiles[\"']?\s*:", text):
                    profiles = [x.strip() for x in (given.get("COMPOSE_PROFILES") or "").split(",") if x.strip()]        # all at once do not go together
                    names = _answer(pctl, compose, Path(d) / "compose.yaml", body, put, "--profiles").split()
                    continue
                if not asked:
                    raise ImportError_("Docker Compose cannot read this file: " + _compose_error(str(e), uses)) from e
                if time.monotonic() > until:
                    raise ImportError_("the file has variables in too many places where Compose needs their values: write those of ports, sizes and addresses "
                                       "into the file") from e
                for n, said in asked.items():
                    name = uses[n][0]
                    value, needed = composevars.told(name, said, settled(name, vars_, given), unnamed)
                    everywhere = needed is None and not is_secret(name)
                    same = [i for i, u in enumerate(uses) if u[0] == name and put.get(i) == composevars.USE.format(i)] if everywhere else [n]
                    put.update(dict.fromkeys(same, value))
                    if needed != "":
                        vars_[name].setdefault("at", []).append(".".join(m.groups()) if (m := PLACE_RE.search(said)) else "a place where Compose needs its value")
                    if needed:
                        vars_[name]["needed"], unnamed = needed, unnamed + 1
    try:
        data = json.loads(composevars.USE_RE.sub(lambda m: MARK.format(uses[int(m.group(1))][0]) if int(m.group(1)) < len(uses) else m.group(), out))
        return {**data, "x-names": names, "x-made-up": range(composevars.FIRST_PORT, composevars.FIRST_PORT + unnamed)} if isinstance(data, dict) else data
    except (ValueError, RecursionError) as e:
        raise ImportError_("Docker Compose gave no model for this file") from e


def _answer(pctl, compose, file: Path, body: str, put: dict, *what: str) -> str:
    """What `compose(*what)` says of a file with this `body`, the same from each Compose. Version 2, which Ubuntu's own package has, wants to read the files
    of `env_file` all the same, or leaves them out of its answer: it is asked without them, and names them where it puts in no values. And of a size it
    names only what stands before the unit (R14-370)."""
    def ask(text: str, *more: str) -> str:
        file.write_text(text)
        try:
            return compose(*what, *more)
        except pctl.PctlError as e:
            raise pctl.PctlError(CUT_SIZE_RE.sub(r"invalid size: '\1__'", str(e))) from e
    if not ENV_FILE_RE.search(body):
        return ask(body)
    try:
        if '"env_file"' in (out := ask(body)):
            return out
    except pctl.PctlError as e:
        if "env file " not in str(e) or " not found" not in str(e):
            raise
    out = ask(ENV_FILE_RE.sub(ASIDE, body)).replace(ASIDE, "env_file")
    if "json" not in what:
        return out
    try:
        data, raw = json.loads(out), json.loads(OWN_USE_RE.sub(lambda m: put.get(int(m[1]), ""), ask(body, "--no-interpolate")))
        for name, s in (data.get("services") or {}).items():
            s |= {k: v for k, v in raw["services"][name].items() if k == "env_file"}
        return json.dumps(data)
    except (ValueError, RecursionError, LookupError, TypeError, AttributeError) as e:
        raise ImportError_("Docker Compose gave no model for this file") from e


def _asked(error: str, put: dict) -> dict[int, str]:
    """{the number of a use whose marker Compose could not take: the line that says so}. The text may be cut at its start: a line that does not say what
    is wrong counts only when no other does."""
    found = {int(x): line for line in error.splitlines() for x in composevars.USE_RE.findall(line) if put.get(int(x)) == composevars.USE.format(x)}
    return {n: line for n, line in found.items() if any(kind[0] in line for kind in composevars.KINDS)} or found


def _compose_error(text: str, uses: list = ()) -> str:
    lines = [l for l in text.splitlines() if l.strip() and "level=warning" not in l]
    said = (lines[-1] if lines else text)[:600]
    for pattern in (composevars.OWN_RE, composevars.USE_RE):              # in the names of the file
        said = pattern.sub(lambda m: "${" + uses[int(m.group(1))][0] if int(m.group(1)) < len(uses) else m.group(), said)
    return said[:300]


# ------------------------------------------------------------------------------------------ helpers
def service_name(name: str, taken: set) -> str:
    # "my-db" becomes "mydb", not "my_db": some clients refuse '_' in host names
    base = re.sub(r"[^a-z0-9_]", "", name.lower()).strip("_") or "svc"
    if not base[0].isalpha():
        base = "s_" + base
    base = base[:28]
    out, i = base, 2
    while out in taken:
        out, i = f"{base[:26]}_{i}", i + 1
    taken.add(out)
    return out


def renamed(services) -> dict[str, str]:
    """{the file's name of a service: its name here}. One that may keep its name keeps it, whatever stands above it."""
    taken: set = set()
    same = {n: service_name(n, taken) for n in services if service_name(n, set()) == n}
    return {n: same.get(n) or service_name(n, taken) for n in services}


def volume_name(name: str, taken: set) -> str:
    base = re.sub(r"[^a-z0-9_-]", "_", name.lower()).strip("_-") or "data"
    if not base[0].isalpha():
        base = "v_" + base
    base = base[:28]
    out, i = base, 2
    while out in taken:
        out, i = f"{base[:26]}_{i}", i + 1
    taken.add(out)
    return out


def secret_key(name: str) -> str:
    k = re.sub(r"[^A-Z0-9_]", "_", name.upper())[:64]
    return k if SECRET_KEY_RE.match(k) else ("S_" + k)[:64]


def _seconds(v) -> float | None:
    if v in (None, ""):
        return None
    if isinstance(v, (int, float)):
        return float(v) / 1e9 if v > 10000 else float(v)       # compose JSON gives nanoseconds for some versions
    total, found = 0.0, False
    for num, unit in re.findall(r"([0-9.]{1,20})(h|ms|m|s|us|ns)", str(v)):
        total += float(num) * {"h": 3600, "m": 60, "s": 1, "ms": .001, "us": 1e-6, "ns": 1e-9}[unit]
        found = True
    return total if found else None


def _yaml(value, indent: int = 0) -> list[str]:
    """Block-style YAML for the generated compose.yaml; every scalar is a JSON string or number (valid YAML)."""
    pad = "  " * indent
    out = []
    if isinstance(value, dict):
        for k, v in value.items():
            key = k if re.fullmatch(r"[A-Za-z_][A-Za-z0-9_.-]*", k) else json.dumps(k)
            if isinstance(v, (dict, list)) and v:
                out.append(f"{pad}{key}:")
                out += _yaml(v, indent + 1)
            else:
                out.append(f"{pad}{key}: {_scalar(v)}")
    elif isinstance(value, list):
        for v in value:
            if isinstance(v, dict) and v:
                first, *rest = _yaml(v, indent + 1)
                out.append(f"{pad}- {first.strip()}")
                out += rest
            else:
                out.append(f"{pad}- {_scalar(v)}")
    return out


def _scalar(v) -> str:
    if v is None:
        return "null"
    if isinstance(v, bool):
        return "true" if v else "false"
    if isinstance(v, (int, float)):
        return json.dumps(v)
    if isinstance(v, (dict, list)):
        return "{}" if isinstance(v, dict) else "[]"
    return json.dumps(str(v))


# ------------------------------------------------------------------------------------------ the plan
class _Import:
    """One import while it is worked out: the parsed file and what it becomes, a step at a time (plan)."""

    def __init__(self, pctl, ctx, data: dict, opts: dict, images: dict | None) -> None:
        import images as img
        self.pctl, self.ctx, self.data, self.opts, self.img, self.images = pctl, ctx, data, opts, img, images or {}
        self.src: dict[str, dict] = data["services"]
        self.name = str(opts.get("name") or "").strip()
        if not pctl.NAME_RE.match(self.name):
            raise ImportError_("app name: lowercase letters, digits and '-', starting with a letter (max 31)")
        self.values = {k: v for k, v in (opts.get("values") or {}).items() if isinstance(v, str)}
        self.env_names: dict = opts.get("env_names") or {}
        self.given = set(opts.get("given") or ())    # secrets that have a value already, which nobody writes down (apply)
        self.kinds: dict = opts.get("kinds") or {}
        self.findings: list[dict] = []
        self.rename: dict[str, str] = {}             # the file's service name -> the name here
        self.also: dict[str, list[str]] = {}         # the name here -> what else the others call it
        self.var_rows: dict[str, dict] = {}
        self.vars: dict[str, dict] = {}
        # what each service gets as a secret: {(service, ENV_NAME): SECRET_KEY}, and each secret's text with a marker for every variable in it
        self.given_to: dict[tuple[str, str], str] = {}
        self.secret_values: dict[str, str] = {}
        self.secret_rows: dict[str, dict] = {}
        self.no_file: dict[str, list[str]] = {}      # a file with settings that nobody gave -> the services that read it
        self.as_text: dict[str, list[str]] = {}      # a secret that stands in the file as text -> the services that have it
        self.no_files: dict[str, list[str]] = {}     # a service -> the files next to the Compose file that it mounts
        self.services: dict[str, dict] = {}
        self.volumes: dict[str, dict] = {}
        self.vtaken: set = set()
        self.vmap = {vol: volume_name(vol, self.vtaken) for vol in data.get("volumes") or {}}
        self.folders: dict[str, str] = {}            # a folder of the project -> the volume it is here
        self.hurried: list[str] = []                 # services whose health check in the file gives up sooner than PATIENCE
        self.inside: dict[str, list[str]] = {}       # a service -> the ports it publishes in the file, which only the app's own services reach here
        self.handled: set = set()
        self.summary: list[dict] = []
        self.route, self.port = "", 0
        self.st: dict = {}                           # the owner's choices (settings)
        self.front: set[int] = set()                 # the ports at which the web was reached on one's own computer
        self.others: dict[str, dict[str, str]] = {}  # what a further environment has instead (about_addresses)
        self.addresses: dict[str, dict] = {}         # a setting that had such an address -> {"was": the file's, "at": the services, environment: what it is there}

    def note(self, level: str, text: str, service: str | None = None) -> None:
        self.findings.append({"level": level, "service": service, "text": text})

    def new_volume(self, wanted: str) -> str:
        vol = volume_name(wanted, self.vtaken)
        self.volumes[vol] = {}
        return vol

    # ---- the whole file

    def names(self) -> None:
        """A service is reached by its name here and, as aliases in the app's own network, by every name the file has for it: the one it had, its
        container's, its aliases, and the second name in a `links`. Up to 0.26 its old name was replaced in the values of the others, also in
        `https://my-app.example.com`, but not in their commands, and the other names led nowhere."""
        self.rename = renamed(self.src)
        if left := self.data.get("x-profiles") or {}:
            self.note("info", f"not imported, for {'it belongs' if len(left) == 1 else 'they belong'} to a profile and {'does' if len(left) == 1 else 'do'} not start by "
                              f"{'itself' if len(left) == 1 else 'themselves'}: {_and([f'{n} ({chr(44).join(why)})' for n, why in left.items()])}. Of a profile that you want: "
                              "COMPOSE_PROFILES=NAME among the values")
        owner = {new: new for new in self.rename.values()}
        for old, s in self.src.items():
            new, more = self.rename[old], [old, str(s.get("container_name") or "")]
            if "." in str(s.get("hostname") or ""):
                more.append(s["hostname"])                       # one without a dot is found under it already (composefile.called)
            for at in (s.get("networks") or {}).values():
                more += [str(x) for x in (at or {}).get("aliases") or []]
            self.also[new] = [n for n in dict.fromkeys(more) if n != new and ALIAS_RE.match(n) and self.free(owner, n, new, "the file calls it so")]
        for old, s in self.src.items():
            for link in s.get("links") or []:
                self.link(owner, self.rename[old], *str(link).partition(":")[::2])
        if other := [f"{old!r} is called {new!r}" for old, new in self.rename.items() if old != new]:
            self.note("info", f"service names are letters and digits here: {_and(other)}. The others still reach {'it' if len(other) == 1 else 'each'} by the name in the file")

    def free(self, owner: dict, name: str, new: str, why: str) -> bool:
        if owner.setdefault(name, new) != new:
            self.note("warn", f"is not reached as {name!r} here, though {why}: {owner[name]!r} has that name", new)
        return owner[name] == new

    def link(self, owner: dict, new: str, to: str, alias: str) -> None:
        """`links` are from before Compose had networks: services of one file reach each other anyway. A second name in one (db:mysql) is an alias."""
        if to not in self.rename:
            self.note("block", f"links to {to!r}, which is not in this file", new)
        elif alias and owner.setdefault(alias, self.rename[to]) != self.rename[to]:
            self.note("block", f"reaches {to!r} as {alias!r}, a name another service has too: use one name for each", new)
        elif alias and alias != self.rename[to] and alias not in self.also[self.rename[to]] and ALIAS_RE.match(alias):
            self.also[self.rename[to]].append(alias)

    def kind_of(self, name: str) -> str:
        """secret or config: the owner's word, else what the name looks like. One that was given as empty holds nothing."""
        if (said := self.kinds.get(name)) in ("secret", "config"):
            return said
        default = str((self.vars.get(name) or {}).get("default") or "").lower()
        holds = self.values.get(name) != "" and "." not in name and default not in composesecrets.SAYS_NOTHING
        return "secret" if is_secret(name) and holds or composesecrets.password_in(self.values.get(name)) else "config"

    def files_of(self, s: dict) -> list[tuple[str, list | None, bool]]:
        """(name, the variables in it, whether the service needs it) of each file its `env_file` names. None: nobody gave this file."""
        out = []
        for f in s.get("env_file") or []:
            f = f if isinstance(f, dict) else {"path": f}
            name = _own_path(str(f.get("path") or ""))
            same = [n for n in self.env_names if f"/{n}".endswith(f"/{name}")] or [n for n in self.env_names if Path(n).name == Path(name).name]
            if len(same) != 1 and len(self.env_names) == 1:
                same = [*self.env_names]                           # one file given, whatever it is called
            out.append((name, self.env_names[same[0]] if len(same) == 1 else None, f.get("required") is not False))
        return out

    def variables(self, vars_: dict) -> None:
        """Secret or plain, and where the value of each comes from."""
        self.vars = vars_
        for s in self.src.values():
            for _, names, _ in self.files_of(s):
                for name in names or ():
                    vars_.setdefault(name, {"default": None, "required": False})
            for k, raw in (s.get("environment") or {}).items():
                if raw is None:                                    # `- NAME` with no value: taken from the shell
                    vars_.setdefault(k, {"default": None, "required": False})
        for name in sorted(vars_):
            self.row(name)
        while self.spread():
            pass
        secret = {n: r for n, r in self.var_rows.items() if r["kind"] == "secret"}
        composesecrets.sources({n: r for n, r in secret.items()}, self.shared(), self.literals([r["default"] for r in secret.values() if r["default"]]))
        for name, r in self.var_rows.items():
            if r["kind"] == "config":
                r["value"] = settled(name, vars_, self.values) or ""
                r["set"] = r["given"] or r["value"] != ""
                r["origin"] = "given" if r["given"] else "default" if r["value"] else "none"
                if vars_[name].get("needed") and not r["value"]:
                    self.note("block", f"{name} has no value, and the file needs one for {vars_[name]['needed']}: give it one")

    def row(self, name: str) -> dict:
        """One variable. Part of an image's name, of a port or a path (`at`, composeimport.parse) it is written into the files, so it is no secret."""
        v = self.vars[name]
        given = bool(self.values.get(name)) or name in self.given
        self.var_rows[name] = {"name": name, "kind": "config" if v.get("at") else self.kind_of(name), "default": v["default"], "required": v["required"],
                               "says": v.get("says") or "", "value": None, "set": given, "given": given, "used_by": list(dict.fromkeys(v.get("at") or ()))}
        return self.var_rows[name]

    def spread(self) -> bool:
        """A variable that lands in a secret-looking setting (POSTGRES_PASSWORD: ${PGPASS}) is a secret everywhere, and so is one whose default holds one,
        unless the owner said it is plain: otherwise it would be written into compose.yaml. True when there was one."""
        found = {used for s in self.src.values() for k, raw in (s.get("environment") or {}).items() if raw is not None
                 for used in composesecrets.hidden(k, str(raw)) if self.kinds.get(used) != "config"}
        for name, r in self.var_rows.items():
            inside = MARK_RE.findall(r["default"] or "") if not r["given"] else ()
            text = r["default"] if not r["given"] else self.values.get(name)
            if composesecrets.password_in(text) and self.kinds.get(name) != "config" or self.secrets_in(*(MARK.format(n) for n in inside)):
                found.add(name)
        new = [r for r in (self.var_rows.get(n) for n in found) if r and r["kind"] != "secret" and not self.vars[r["name"]].get("at")
               and self.values.get(r["name"]) != ""]
        for r in new:
            r["kind"] = "secret"
        return bool(new)

    def shared(self) -> set[str]:
        """The variables that two services are given under different names: what they tell each other (POSTGRES_PASSWORD here, DB_PASS there)."""
        places: dict[str, set] = {}
        for old, s in self.src.items():
            texts = {**{k: str(v) for k, v in (s.get("environment") or {}).items()}, **{f"({k})": json.dumps(s.get(k), ensure_ascii=False) for k in LATER[1:]}}
            texts.update({n: MARK.format(n) for _, names, _ in self.files_of(s) for n in names or () if n not in texts})
            for setting, text in texts.items():
                for name in MARK_RE.findall(text):
                    places.setdefault(name, set()).add((old, setting))
        return {n for n, at in places.items() if len({o for o, _ in at}) > 1 and len({k for _, k in at}) > 1}

    def literals(self, defaults: list[str]) -> set[str]:
        """The secrets that stand in the file as plain text, in a setting, an address or a command. A variable with one of them as its default keeps it."""
        out: set[str] = set()
        for s in self.src.values():
            for k, raw in (s.get("environment") or {}).items():
                if raw is not None and not MARK_RE.search(str(raw)) and composesecrets.literal(k, str(raw)):
                    out.add(str(raw))
            text = json.dumps([s.get(k) for k in LATER], ensure_ascii=False)
            out |= {m.group(1) for m in composesecrets.ADDRESS_RE.finditer(text) if not MARK_RE.search(m.group(1))}
            commands = json.dumps([s.get(k) for k in LATER[1:]], ensure_ascii=False)
            out |= {d for d in defaults if re.search(rf"(?i)(pass\w{{0,40}}|--?a(uth)?|-p)[\"' =:,]*{re.escape(d)}(?![\w-])", commands)}
        return out

    def fill(self, text: str, where: str = "") -> str:
        """`text` with the values of its plain variables; a secret is none of them (environment, started, health)."""
        def value(m) -> str:
            row = self.var_rows.get(m.group(1)) or {}
            if where and row:
                row["used_by"].append(where)
            return (row.get("value") or "").replace("$", "$$")
        return MARK_RE.sub(value, text)

    def secrets_in(self, *texts) -> list[str]:
        return [n for n in dict.fromkeys(MARK_RE.findall(" ".join(str(t) for t in texts))) if (self.var_rows.get(n) or {}).get("kind") == "secret"]

    def web(self) -> None:
        """The service that answers the web, and its port."""
        src, ends = self.src, composefile.once({"services": self.src})
        old = next((o for o, n in self.rename.items() if self.opts.get("route") in (o, n)), None)
        if not old:
            def rank(o: str) -> tuple:
                ports, more, keeps = _ports(src[o]), _exposed(src[o]), _keeps_data(src[o])
                return (keeps == 0 or o in ends, keeps is not None, not ports, not any(p in WEB_PORTS for p in ports + more), not more,
                        not WEB_WORDS & set(re.split(r"[-_.]", o.lower())), list(src).index(o))
            old = min(src, key=rank)
            if _keeps_data(src[old]) == 0:
                self.note("block", f"nothing in it serves the web, as far as can be told: {_and([*self.rename.values()])} {'is' if len(src) == 1 else 'are'} what an app keeps "
                                   "its data in. A file like this goes with the source of an app: launch the app from its repository and give it databases of this server "
                                   "(pctl service create). Does one of them answer browsers all the same? Say which (--route NAME)")
        self.route = self.rename[old]
        of_image = (self.images.get(self.route, {}).get("config") or {}).get("ports", [])
        cand = _ports(src[old]) + _exposed(src[old]) + [int(p.split("/")[0]) for p in of_image if p.split("/")[0].isdigit()]
        if (http := _keeps_data(src[old])) and (http in cand or not cand):
            cand = [http]                                         # RabbitMQ has 5672 first, and ClickHouse 9000: neither is for browsers
        self.port = int(self.opts.get("port") or next((p for p in cand if p in WEB_PORTS), cand[0] if cand else 0))
        if not 1 <= self.port <= 65535:
            if not any(v.get("needed") == composevars.PORT for v in self.vars.values()):          # that one is told of already
                self.note("block", f"which port of {self.route!r} serves the web? It publishes none: choose one")
            self.port = 8080
        if http and self.opts.get("route") not in (self.route, old):
            self.note("warn", f"is what an app keeps its data in, and nothing else in the file answers browsers: it is what is reached from outside here, at port {self.port}. "
                              "Is another port meant? Say which (--port N)", self.route)
        self.front = {int(p["published"]) for p in src[old].get("ports") or [] if isinstance(p, dict) and str(p.get("published") or "").isdigit()}

    def public(self, new: str, k: str, text: str) -> str:
        """http://localhost:8080, where the web publishes port 8080, is the app's own address on one's own computer. Here it is another one, and an app that keeps the
        old one sends each browser there, its sign-in page first (BookStack, Ghost; up to 0.26, R14-276)."""
        def at(env: str) -> str:
            host = self.st["hosts"][env][0]
            whole = LOCAL_HOST.match(text)
            return host if whole and int(whole[1]) in self.front else LOCAL_URL.sub(
                lambda m: f"https://{host}" if int(m[2] or (443 if m[1].lower() == "https" else 80)) in self.front else m[0], text)
        there = {env: at(env) for env in self.st["environments"]}
        now = next(iter(there.values()))
        if now == text or INSIDE.search(k):
            return text
        self.addresses.setdefault(k, {"was": text, "at": [], **there})["at"].append(new)
        return now

    def about_addresses(self) -> dict[str, dict[str, str]]:
        """Says what became of them. What each further environment needs for itself: {environment: {NAME: value}}."""
        import releasespec
        first, *others = self.st["environments"]
        receive = {s for s, _ in self.given_to} if self.given_to else {self.route}
        out: dict[str, dict[str, str]] = {e: {} for e in others}
        by_hand = []
        for k, a in self.addresses.items():
            for r in self.var_rows.values():
                if r["value"] == a["was"]:                         # the review shows what it is here
                    r["value"] = a[first]
            if {*a["at"]} <= receive and releasespec.VARIABLE_RE.match(k):
                for e in others:
                    out[e][k] = a[e]
            else:
                by_hand.append(k)
        if self.addresses:
            self.note("info", "the app's own address on one's own computer is its address here: " + _and([f"{k} ({', '.join(a['at'])}) is {a[first]}" for k, a in self.addresses.items()])
                      + (f". For {_and(others)} write your own into the app: {_and(by_hand)}" if others and by_hand else "")
                      + ". An environment that you add later needs its own ([env.NAME.variables] in paas.toml)")
        return out

    # ---- one service

    def service(self, old: str, s: dict) -> None:
        new = self.rename[old]
        self.refusals(new, s)
        ref = str(s.get("image") or "")
        if s.get("x-was"):
            self.note("info", f"{s['x-was']} keeps its data as user 70, which belongs to this server's own databases: {ref}, the "
                              f"same version on Debian, is imported instead", new)
        try:
            parsed = self.img.parse_ref(ref) if ref else None
        except self.img.ImageError as e:
            parsed = None
            if not any(v.get("needed") == f"the image of {old!r}" for v in self.vars.values()):      # that one is told of already
                self.note("block", str(e), new)
        info = self.images.get(new) or {}
        out: dict = {"image": info.get("local") or f"{self.img.REGISTRY}/import/{self.name}/{new}@{self.pctl.UNBUILT}"}
        out["user"], who = self.user(new, s, info)
        env, (mounts, tmpfs), config = self.environment(new, s), self.storage(new, s, info, out["user"]), info.get("config") or {}
        if config and _for_root(config) and "HOME" not in (*env, *(config.get("env") or ())) and any(t.startswith(ROOTS_HOME + ":") for t in tmpfs):
            env["HOME"] = ROOTS_HOME                              # it looks for its data in its home, which is root's when it starts as root
        if env:
            out["environment"] = dict(sorted(env.items()))
        self.first_password(new, s, env, (parsed or {}).get("repo"))
        out.update(self.started(new, s, info))
        if s.get("working_dir"):
            out["working_dir"] = s["working_dir"]
        if mounts:
            out["volumes"] = mounts
        if tmpfs:
            out["tmpfs"] = tmpfs
        if health := self.health(new, s, info):
            out["healthcheck"] = health
        if s.get("depends_on"):
            dep = s["depends_on"]
            conds = {} if isinstance(dep, list) else dep
            out["depends_on"] = {self.rename.get(d, d): {"condition": (conds.get(d) or {}).get("condition", "service_started")}
                                 for d in dep if d in self.rename}
        for key in ("init", "stop_signal", "tty", "stdin_open", "hostname"):
            if s.get(key) not in (None, ""):
                out[key] = s[key]
        self.about_start(new, s, info, out)
        if self.also.get(new):
            out["networks"] = {"default": {"aliases": self.also[new]}}
        if files := (s.get("ulimits") or {}).get("nofile"):
            most = int(files.get("soft") or files.get("hard") or 0) if isinstance(files, dict) else int(files)
            out["ulimits"] = {"nofile": MOST_FILES if most < 1 else min(MOST_FILES, max(1024, most))}
        if grace := _seconds(s.get("stop_grace_period")):
            out["stop_grace_period"] = f"{min(MAX_STOP, max(1, int(grace)))}s"
            if grace > MAX_STOP:
                self.note("info", f"may take {int(grace)} seconds to end in the file (stop_grace_period): here it gets {MAX_STOP} at most", new)
        self.services[new] = out
        self.published(new, s)
        self.summary.append({"service": new, "was": old, "image": parsed["display"] if parsed else ref, "user": out["user"],
                             "user_why": who, "volumes": [f"{m['source']}:{m['target']}" for m in mounts],
                             "ports": _ports(s) + _exposed(s), "route": new == self.route, "local": info.get("local"),
                             "digest": info.get("digest"), "size": info.get("size")})

    def about_start(self, new: str, s: dict, info: dict, out: dict) -> None:
        config, own = info.get("config") or {}, s.get("entrypoint")
        first, then = (own or config.get("entrypoint")), s.get("command") or (None if own else config.get("cmd"))
        words = [shlex.split(x) if isinstance(x, str) else x for x in (first, then)]
        if s.get("init") is None and (its := composefile.own_init(*words)):
            out["init"] = False
            self.note("info", f"its image brings an init of its own ({its}): the platform's is left out (init: false)", new)
        said = " ".join(str(x) for part in words for x in part or [])
        if JAVA & {*(config.get("env") or ())} and not ITS_HEAP.search(" ".join([said, *map(str, (out.get("environment") or {}).values())])):
            self.note("info", "runs on Java, which uses a quarter of its memory unless it is told more, and ends when that is full. For a large app: more memory, or "
                              "a larger part with JAVA_TOOL_OPTIONS=-XX:MaxRAMPercentage=60 among its variables", new)
        if got := INSTALLS.search(said):
            self.note("warn", f"installs programs when it starts ({got[0]}), which only root can, and nothing runs as root here: it will not start like this. Build them "
                              "into an image of your own. For something that runs by the clock, take the service out and make it a job of the app (docs/jobs.md)", new)

    def started(self, new: str, s: dict, info: dict) -> dict:
        """`command` and `entrypoint`. A secret in them is read by a shell of the container when it starts, from the variable it is given as: written into
        the file it would stand in Git as plain text, and left out a `redis-server --requirepass` lets everybody in (both up to 0.26, R14-261)."""
        parts = {k: [str(x) for x in s[k]] if isinstance(s[k], list) else shlex.split(str(s[k])) for k in ("entrypoint", "command") if s.get(k)}
        secret = self.secrets_in(*(x for words in parts.values() for x in words))
        if not secret:
            return {k: [self.fill(x, f"{new}.{k}") for x in words] for k, words in parts.items()}
        self.shell_for(new, secret, "its command", info)
        first, own = parts.get("entrypoint"), parts.get("command") or []
        if first is None:                                          # known once the image is copied; the review shows the command alone
            config = info.get("config") or {}
            first, own = [str(x).replace("$", "$$") for x in config.get("entrypoint") or []], own or config.get("cmd") or []
        words = [*first, *own]
        if len(words) == 3 and re.fullmatch(r"(/usr)?(/bin/)?(ba|da|a)?sh", words[0]) and re.fullmatch(r"-[a-z]*c", words[1]):
            return {"entrypoint": [*words[:2], self.in_script(words[2], f"{new}.command")]}
        return {"entrypoint": ["sh", "-c", "exec " + " ".join(self.quoted(x, f"{new}.command") for x in words)]}

    def shell_for(self, new: str, names: list[str], what: str, info: dict) -> None:
        for name in names:
            self.secret(new, name, MARK.format(name), [name], f"{new}, {what}")
        if (info.get("probe") or {}).get("shell") is False:
            self.note("block", f"{what} holds {', '.join(names)}, a secret, and its image has no shell that could read it when it starts: give it to the "
                               "app as a variable or a file, if it can read one", new)
        else:
            self.note("info", f"{what} reads {', '.join(names)} from the encrypted secrets when it runs", new)

    def quoted(self, word: str, where: str) -> str:
        """One word for a shell, as it stands, with the secrets in it read from their variables."""
        out, at = "", 0
        for m in MARK_RE.finditer(word):
            if m.group(1) in self.secrets_in(m.group()):
                rest = self.fill(word[at:m.start()], where)
                out, at = out + (shlex.quote(rest) if rest else "") + f'"$${{{m.group(1)}}}"', m.end()
        rest = self.fill(word[at:], where)
        return out + (shlex.quote(rest) if rest or not out else "")

    def in_script(self, script: str, where: str) -> str:
        """The text of a `sh -c`, with the secrets in it read from their variables, inside single quotes too."""
        out, at, single, double, i = "", 0, False, False, 0
        while i < len(script):
            m = MARK_RE.match(script, i)
            if m and self.secrets_in(m.group()):
                use = f"$${{{m.group(1)}}}"
                out, at = out + self.fill(script[at:i], where) + (f"'\"{use}\"'" if single else use), m.end()
            single, double = (script[i] == "'" and not double) != single, (script[i] == '"' and not single) != double
            i = m.end() if m else i + (2 if script[i] == "\\" and not single else 1)
        return out + self.fill(script[at:], where)

    def refusals(self, new: str, s: dict) -> None:
        """What of this service is refused, what is left out, and what the platform does itself."""
        said = {k: v for k, v in s.items() if v not in (None, False, [], {}, "")}
        for k in sorted(k for k in said if k in REFUSED and asks_too_much(k, said[k])):
            if k == "network_mode" and str(s[k]).startswith("service:"):
                self.note("block", f"shares the network of {s[k][8:]!r} (network_mode): not supported; let them talk over the app network", new)
            else:
                self.note("block", f"{k}: needs {REFUSED[k]}, which no app gets here", new)
        if "cap_add" in said and not asks_too_much("cap_add", said["cap_add"]):
            self.note("info", f"no part has capabilities here ({', '.join(map(str, said['cap_add']))}): an image that wants them to start as root does without", new)
        reserved = ((((s.get("deploy") or {}).get("resources") or {}).get("reservations") or {}).get("devices")) or []
        if reserved:
            self.note("block", "deploy reserves a GPU or another device, which no app gets here", new)
        self.handled.update(HANDLED[k] for k in said if HANDLED.get(k))
        if set((s.get("deploy") or {}).get("resources") or ()) & {"limits", "reservations"}:
            self.handled.add("limits")
        if left := [f"{k} ({LEFT_OUT[k]})" for k in LEFT_OUT if k in said]:
            self.note("warn", "left out, for nothing here does the same: " + "; ".join(left), new)
        if more := sorted(k for k in (said.get("ulimits") or {}) if k != "nofile"):
            self.note("warn", f"left out: its limits for {', '.join(more)} (ulimits)", new)
        copies = s.get("scale") or (s.get("deploy") or {}).get("replicas")
        if copies not in (None, 1):
            self.note("info", f"runs {copies} times in the file, once here (docs/replicas.md: copies are for the part that serves the web)", new)
        known = (KEEP, HANDLED, LEFT_OUT, REFUSED)
        if unknown := sorted(k for k in said if not any(k in table for table in known) and not k.startswith("x-")):
            self.note("warn", "not imported: " + ", ".join(unknown), new)
        if s.get("build") and not s.get("image"):
            self.note("block", "builds from source (build:) and names no image: put the app in a Git repository and launch it "
                               "from there, or name a published image", new)
        elif s.get("build"):
            self.note("info", f"has build: and image {s['image']}: the published image is imported", new)
        for f, names, needs in self.files_of(s):
            if names is None and needs:
                self.no_file.setdefault(f, []).append(new)
        if s.get("secrets") or s.get("configs"):
            self.note("block", "uses Compose secrets or configs (files next to the Compose file): set those values as variables "
                               "in the file instead", new)

    def user(self, new: str, s: dict, info: dict) -> tuple[str, str]:
        """(user, why): the file's, when it is a numeric non-root one; else the image's own (known once copied)."""
        u = str(s.get("user") or "")
        uid = u.split(":")[0]
        numeric = uid.isdigit() and int(uid) != 0
        if numeric and int(uid) not in self.pctl.RESERVED_UIDS:
            got = u if ":" in u else f"{u}:{u}", f"the file's user {u}"
        elif info.get("user"):
            got = info["user"], info.get("user_why") or "its image's user"
        else:
            got = "10001:10001", "decided when the image is copied (its own user when it has one)"
        if u and not numeric:
            self.note("info", f"user {u!r} in the file: runs as {got[0]} here (numeric, non-root)", new)
        return got

    def environment(self, new: str, s: dict) -> dict[str, str]:
        """Plain values stay, variables are filled in, secrets go to the secrets file."""
        plain, own = {}, {self.fill(k): v for k, v in (s.get("environment") or {}).items()}
        for _, names, _ in self.files_of(s):                      # what a file gives counts less than what stands in `environment`
            for name in names or ():
                own.setdefault(name, MARK.format(name) if "." not in name else (self.values.get(name) or "").replace("$", "$$"))
        for k, raw in own.items():
            v = MARK.format(k) if raw is None else str(raw)       # `- NAME` with no value: taken from the shell
            used = [name for name in MARK_RE.findall(v) if name in self.var_rows]
            if self.secrets_in(v) or not used and composesecrets.literal(k, v):
                self.secret(new, k, v, used)
            else:
                plain[k] = self.public(new, k, self.fill(v, f"{new}.{k}"))
        return plain

    def first_password(self, new: str, s: dict, env: dict, repo: str | None) -> None:
        """A database whose password is to be filled in (Nextcloud's own example), or stands in a file that nobody gave (Firefly's): it would end at each start,
        and the app with it."""
        need, own = FIRST_PASSWORD.get(repo or "", ()), s.get("command") or ["-"]
        first = (shlex.split(own) if isinstance(own, str) else own)[0]
        if not need or s.get("entrypoint") or not str(first).startswith(("-", "postgres", "mysqld", "mariadbd")):      # the image's client, and no database
            return
        if any(env.get(k) or (new, k) in self.given_to for k in need):
            return
        there = next((k for k in need if k in (s.get("environment") or {})), None)
        files = [name for name, names, _ in self.files_of(s) if names is None]
        self.note("block", "is a database that does not start for the first time without a password: " + (
            f"{there} is empty in the file. Write one there, and the same wherever the app has it" if there else
            f"{need[0]} is not set" + (f" ({_and(files)}, where it may stand, is not part of what you gave)" if files else "") + ". Set it"), new)

    def secret(self, new: str, k: str, v: str, used: list[str], where: str | None = None) -> None:
        """Variable `k` of service `new` holds a secret: `v` is its text, `used` the variables of the file in it, `where` they stand."""
        if not ENV_NAME_RE.match(k):
            self.note("block", f"environment {k!r} holds a secret but is not a valid variable name", new)
            return
        for name in used:
            self.var_rows[name]["used_by"].append(where or f"{new}.{k}")
        # plain variables in it have their values from here on, and `$$`, Compose's word for a dollar, is one
        text = MARK_RE.sub(lambda m: m.group() if self.secrets_in(m.group()) else (self.var_rows.get(m.group(1)) or {}).get("value") or "", v.replace("$$", "$"))
        key = secret_key(MARK_RE.fullmatch(v).group(1)) if MARK_RE.fullmatch(v) else secret_key(k)
        if self.secret_values.get(key, text) != text:
            key = secret_key(f"{new}_{k}")
        for n in range(2, 100):
            if self.secret_values.get(key, text) == text:
                break
            key = secret_key(f"{new}_{k}"[:60] + f"_{n}")
        self.secret_values[key] = text
        self.given_to[new, k] = key
        row = self.secret_rows.setdefault(key, {"key": key, "from": [], "vars": sorted(set(used)), "literal": not used})
        row["from"].append(f"{new}.{k}")
        if not used:
            self.as_text.setdefault(k, []).append(new)

    def secrets_env(self) -> dict[str, str]:
        """paas.toml's secrets_env: a variable that every service with secrets has in the file, once; else with the service that has it (web.NAME). Up to 0.26
        each service got the secrets of all, and two that name one variable for two values could not be imported."""
        getters = {service for service, _ in self.given_to}
        out: dict[str, str] = {}
        for var in sorted({v for _, v in self.given_to}):
            keys = {service: self.given_to[service, v] for service, v in self.given_to if v == var}
            out.update({var: keys[min(keys)]} if set(keys) == getters and len(set(keys.values())) == 1 else {f"{s}.{var}": keys[s] for s in sorted(keys)})
        return out

    def storage(self, new: str, s: dict, info: dict, user: str) -> tuple[list[dict], list[str]]:
        """(mounts, tmpfs): everything lasting becomes a named volume, and what the file keeps in memory stays there, for the user that the service
        runs as."""
        config = info.get("config") or {}
        mounts: list[dict] = []
        tmpfs: list[str] = [s["tmpfs"]] if isinstance(s.get("tmpfs"), str) else [str(x) for x in s.get("tmpfs") or []]
        for m in s.get("volumes") or []:
            if not isinstance(m, dict):
                continue
            target = str(m.get("target") or "")
            if m.get("type") == "tmpfs":
                said = m.get("tmpfs") or {}
                tmpfs.append(f"{target}:size={_bytes(said.get('size')) or '64m'}" + (f",mode={int(said['mode']):o}" if said.get("mode") else ""))
            elif vol := self.mounted(new, m, target):
                anonymous = m.get("type") == "volume" and not m.get("source")
                mounts.append({"type": "volume", "source": vol, "target": target,
                               **({"read_only": True} if m.get("read_only") and not anonymous else {})})
                if sub := (m.get("volume") or {}).get("subpath"):
                    self.note("warn", f"mounts only {sub!r} of the volume {vol!r} at {target} in the file: here it gets all of it", new)
        covered = {m["target"] for m in mounts} | {t.split(":")[0] for t in tmpfs}
        if (size := _bytes(s.get("shm_size"))) and "/dev/shm" not in covered:
            tmpfs.append(f"/dev/shm:size={size}")
        tmpfs += self.writes(new, config, covered | {*(config.get("volumes") or ())})
        for target in config.get("volumes") or []:                       # VOLUME in the image: kept across releases too
            if target not in covered and not any(target.startswith(c.rstrip("/") + "/") for c in covered):
                mounts.append({"type": "volume", "source": self.new_volume(f"{new}_{Path(target).name or 'data'}"), "target": target})
        if (below := [m["target"] for m in mounts if m["target"].startswith(ROOTS_HOME + "/")]) and ROOTS_HOME not in covered:
            tmpfs.append(f"{ROOTS_HOME}:size=64m")
            self.note("info", f"keeps data in {_and(below)}, and only root may enter {ROOTS_HOME} in its image: that folder is its own here, in memory (64 MB), "
                              "with what is kept in it", new)
        return mounts, [composefile.held_by(t, user) for t in tmpfs]

    def writes(self, new: str, config: dict, covered: set[str]) -> list[str]:
        """The folders of root's that the web server of this image writes in before it listens, in memory. It is made to start as root and has nobody
        to say so, and what is built on it is the same: the official nginx image did not come up here (R14-284)."""
        if not _for_root(config):
            return []                                                 # made to run as somebody else: it writes where that one may
        more = [d for var, dirs in ownimage.WRITES.items() if var in (config.get("env") or ()) for d in dirs
                if not {d, f"/var{d}"} & covered]                     # /var/run is /run
        if more:
            self.note("info", f"writes in {_and(more)} at every start, which belong{'s' if len(more) == 1 else ''} to root in its image: "
                              "there it gets memory here, 64 MB each (`tmpfs`)", new)
        return [f"{d}:size=64m" for d in more]

    def mounted(self, new: str, m: dict, target: str) -> str | None:
        """The named volume that stands for this mount here; None: not imported (and a finding says why)."""
        source = str(m.get("source") or "")
        if m.get("type") == "volume" and source:
            vol = self.vmap.get(source) or self.vmap.setdefault(source, volume_name(source, self.vtaken))
            said = (self.data.get("volumes") or {}).get(source) or {}
            if vol not in self.volumes and (said.get("external") or said.get("driver") not in (None, "local") or said.get("driver_opts")):
                kind = "is one that exists already" if said.get("external") else "is kept somewhere else (a driver or its options)"
                self.note("warn", f"the volume {source!r} {kind} in the file: here it is one of this app and starts empty (copy existing data in after "
                                  "the import)", new)
            self.volumes[vol] = {}
            return vol
        if m.get("type") == "volume":                         # anonymous: kept across releases as a named volume
            return self.new_volume(f"{new}_{Path(target).name or 'data'}")
        if source.endswith("docker.sock") or target.endswith("docker.sock"):
            self.note("block", "mounts the Docker socket: that is control of this whole server, never given to an app", new)
            return None
        if target in ("/etc/localtime", "/etc/timezone"):
            self.note("info", f"mounts the host's {target}: not imported; set TZ as a variable for a time zone", new)
            return None
        if source == "/dev/null":
            self.note("info", f"mounts /dev/null at {target}, which hides what the image has there: not imported", new)
            return None
        if source in RANDOM and target in RANDOM:                  # Metabase's own file: from the time when /dev/random kept a program waiting
            self.note("info", f"mounts {source} at {target}: not imported, a container has both", new)
            return None
        if SERVERS_OWN.match(source):
            self.note("block", f"mounts this server's own {source} at {target}: no app gets it here", new)
            return None
        both = [Path(x).suffix.lower() for x in (source, target)]
        if FILE_EXT.search(target) or FILE_EXT.search(source) or both[0] == both[1] not in ("", ".d"):
            self.no_files.setdefault(new, []).append(f"{_own_path(source)} (at {target})")
            return None
        source = source.rstrip("/")
        if not (vol := self.folders.get(source)):
            several = sum(any(isinstance(x, dict) and x.get("type") == "bind" and str(x.get("source")).rstrip("/") == source for x in o.get("volumes") or [])
                          for o in self.src.values()) > 1
            vol = self.folders[source] = self.new_volume(Path(source).name if several else f"{new}_{Path(target).name or 'data'}")
        return vol

    def about_folders(self) -> None:
        """A folder of the project is a volume here, one for all the services that mount it: up to 0.26 each got its own, and what the one wrote the other
        never saw (Mastodon's uploads)."""
        if not self.folders:
            return
        users = {vol: [n for n, s in self.services.items() if any(m["source"] == vol for m in s.get("volumes") or [])] for vol in self.folders.values()}
        rows = [f"{_own_path(source)} is {vol!r} ({', '.join(users[vol])})" for source, vol in self.folders.items()]
        self.note("warn", ("this folder becomes a named volume and starts" if len(rows) == 1 else "these folders become named volumes and start")
                  + f" empty (copy existing data in after the import): {_and(rows)}")
        for inner in self.folders:
            if outer := next((o for o in self.folders if inner.startswith(o + "/")), None):
                self.note("warn", f"{_own_path(inner)} lies inside {_own_path(outer)} in the file. Here they are two volumes, and what is written into the one is not in the other")

    def health(self, new: str, s: dict, info: dict) -> dict | None:
        """The file's own health check within the platform's bounds; for the service that answers the web always one."""
        hc = s.get("healthcheck") or {}
        test = hc.get("test")
        off = bool(hc.get("disable")) or test in ("NONE", ["NONE"])
        if test and not off:
            words = [str(x) for x in test] if isinstance(test, list) else ["CMD-SHELL", str(test)]
            if secret := self.secrets_in(*words):
                self.shell_for(new, secret, "its health check", info)
                where = f"{new}.healthcheck"
                words = ["CMD-SHELL", self.in_script(words[1], where) if words[0] == "CMD-SHELL" else " ".join(self.quoted(x, where) for x in words[1:])]
            h = {"test": [self.fill(x, f"{new}.healthcheck") for x in words]}
            for k, lo, hi in (("interval", 5, 300), ("timeout", .5, 30), ("start_period", 0, 300), ("start_interval", .5, 10)):
                sec = _seconds(hc.get(k))
                if sec is not None:
                    h[k] = f"{max(lo, min(hi, sec)):g}s"
            if tries := int(hc.get("retries") or 0):
                h["retries"] = max(1, min(10, tries))
                if tries > 10:                                    # the same time in fewer steps: a slow start is not taken for a failure
                    h["interval"] = f"{min(300, max(5, (_seconds(hc.get('interval')) or 30) * tries / 10)):g}s"
            return self.patient(new, h, _seconds(hc.get("interval")))
        if new != self.route:
            return {"test": ["NONE"]} if off else None            # said so in the file: else the image's own check counts
        if off:
            self.note("info", "has its health check switched off in the file: what serves the web needs one here", new)
        ih = (info.get("config") or {}).get("healthcheck") or {}
        if ih.get("Test") and ih["Test"][0] in ("CMD", "CMD-SHELL"):
            test = [str(x).replace("$", "$$") for x in ih["Test"]]
        else:
            test = probe_test(info.get("probe"), self.port)
            if test is None and (info.get("probe") or {}).get("shell") is False:
                self.note("block", "serves the web and needs a health check, and its image has no shell, curl or wget that could ask it. Does its own program have "
                                   'a command for that? Add it to the file (healthcheck: test: ["CMD", "/app", "healthcheck"]). Else take a variant of the image '
                                   "that has a shell, or build your own from it (docs/compose-import.md)", new)
            else:
                self.note("warn", f"no health check in the file or the image: a generic one asks port {self.port}; replace it with "
                                  f"the app's own health URL when it has one", new)
            test = test or ["CMD-SHELL", generic_probe(self.port)]
        return {"test": test, "interval": "30s", "timeout": "5s", "start_period": "60s", "start_interval": "2s", "retries": 3}

    def patient(self, new: str, h: dict, every: float | None) -> dict:
        """A first start takes longer here than where the file was written: the app has a limit of its own for processor and memory, and its database is
        empty. With Docker alone one that is called unhealthy goes on and is there a moment later. Here that ends the deploy, as it did for Twenty: its
        check gives up after 100 seconds, and its first start took 111 (R14-281). As long as it starts, a check that fails does not count, and one that
        succeeds does."""
        start = _seconds(h.get("start_period")) or 0
        missing = PATIENCE - start - h.get("retries", 3) * (_seconds(h.get("interval")) or 30)
        if missing > 0:
            h["start_period"] = f"{start + missing:g}s"
            if every and every < 5:                               # Docker asks every five seconds then, and this one was to be asked more often
                h.setdefault("start_interval", f"{max(.5, every):g}s")
            self.hurried.append(new)
        return h

    def published(self, new: str, s: dict) -> None:
        named = {_port_words(p): p for p in s.get("ports") or [] if isinstance(p, dict)}
        if new == self.route and named:
            self.note("info", f"serves the web: https://<host> goes to port {self.port} (the published host port is not used)", new)
            named = {k: p for k, p in named.items() if str(p.get("target")) != str(self.port) and p.get("target") not in (80, 443)}
        if named and new == self.route:
            self.note("warn", f"publishes {_and([*named])} too: only the web is reached from outside here. For what does not speak HTTP, [env.production.ports.NAME] in paas.toml gives one a port of the server (docs/ports.md)", new)
        elif named:
            self.inside[new] = [*named]

    def parts_that_end(self) -> None:
        """One that does one thing and ends, such as a `migrate`: another service waits for its end (composefile.once). Without that a service
        that ends is started again here, for ever."""
        ends = composefile.once({"services": self.services})
        for row in self.summary:
            old, new = row["was"], row["service"]
            if new in ends:
                row["once"] = True
            elif new != self.route and (r := str(self.src[old].get("restart") or "")).startswith(("no", "on-failure")):
                self.note("warn", f"may end by itself in the file (restart: {r}). Here it is started again whenever it does. If it has one thing to do, "
                                  f"let a service wait for its end: depends_on: {{ {old}: {{ condition: service_completed_successfully }} }}", new)

        if names := [r["service"] for r in self.summary if r.get("once")]:
            one = len(names) == 1
            self.note("info", f"{_and(names)} {'does' if one else 'do'} one thing and {'ends' if one else 'end'}, and what waits for {'its' if one else 'their'} end starts then. "
                              f"{'It runs' if one else 'They run'} at every start of the app, also after a restart of the server")

    # ---- what is written

    def settings(self) -> dict:
        """The owner's choices, checked: environments, hosts, memory, health path."""
        opts, name = self.opts, self.name
        envs = [e for e in (opts.get("environments") or ["production"]) if e in ("production", "staging")] or ["production"]
        domain = self.ctx.p.get("domain") or "example.com"
        hosts = {e: [h.strip().lower() for h in (opts.get("hosts") or {}).get(e, []) if h.strip()]
                 or [f"{name}.{domain}" if e == "production" else f"{name}-{e}.{domain}"] for e in envs}
        for h in (h for hs in hosts.values() for h in hs):
            if not self.pctl.HOST_RE.match(h):
                raise ImportError_(f"{h!r} is not a valid host name")
        mem = str(opts.get("memory") or suggested_memory(self.src))
        if not SIZE_RE.match(mem):
            raise ImportError_("memory: a size like 512m or 1g")
        hp = str(opts.get("health_path") or "")                   # none: asked_at, once the services are known
        if hp and not re.fullmatch(r"/[A-Za-z0-9/_.~-]{0,120}", hp):
            raise ImportError_("health path: a URL path like /health")
        return {"environments": envs, "hosts": hosts, "memory": mem, "health_path": hp,
                "private": opts.get("private", True) is not False}

    def asked_at(self) -> str:
        """The path where the web says that it is there: the one that its own health check asks for, or that is known of its image. Up to 0.26 it was "/" for all,
        and an S3 server or an API that answers "/" with an error never went live (R14-288)."""
        s = self.services[self.route]
        test = " ".join(str(x) for x in (s.get("healthcheck") or {}).get("test") or [])
        own = [m["path"] for m in ASKS_FOR.finditer(test) if m["path"] != "/" and int(m["port"] or 80) == self.port] if takes_no_error(test) else []
        known = BEHIND_RE.search(str(self.src[next(o for o, n in self.rename.items() if n == self.route)].get("image") or ""))
        kind = known.group(1).lower() if known and self.opts.get("port") in (None, SPEAKS_HTTP.get(known.group(1).lower())) else ""     # else a page of its own
        path = own[0] if own else ANSWERS_AT.get(kind, "/")
        if path != "/":
            self.note("info", f"before a release gets visitors, and after, the platform asks it for {path}{', as its own health check does' if own else ''} (health_path)", self.route)
        return path

    def paas_toml(self, st: dict) -> str:
        q = json.dumps
        paas = [f'name = "{self.name}"', f'route_service = "{self.route}"', f"port = {self.port}", f'health_path = "{st["health_path"]}"',
                f"# imported from a Docker Compose file: {plural(len(self.services), 'service')}, images copied into this server's registry", "",
                "[defaults]", f'memory = "{st["memory"]}"   # for each service', "cpus = 1.0",
                *(['strategy = "recreate"   # data in volumes: one copy at a time'] if self.volumes else []),
                "read_only = true   # as the file says of each service" if all((s or {}).get("read_only") is True for s in self.src.values()) else
                "read_only = false   # imported images may write outside their volumes; set true once you know they do not",
                "wait_timeout = 420   # a first start makes the tables, for minutes on a small server", "drain_seconds = 5"]
        if self.given_to:
            paas.append(f"secrets_for = {q([n for n in self.services if any(s == n for s, _ in self.given_to)])}")
        paas.append("")
        for e in st["environments"]:
            paas += [f"[env.{e}]", f"hosts = {q(st['hosts'][e])}"]
            if self.secret_values:
                paas.append(f'secrets = "secrets.{e}.env.age"   # {", ".join(sorted(self.secret_values)[:6])}')
                paas.append("secrets_env = { " + ", ".join(f"{k if re.fullmatch(r'[A-Za-z0-9_-]+', k) else q(k)} = {q(v)}"
                                                           for k, v in self.secrets_env().items()) + " }")
            if st["private"]:
                paas.append("private = true   # only browsers opened from Bridge reach it; delete this line to publish it")
            if own := self.others.get(e):
                paas += ["", f"[env.{e}.variables]", *(f"{k} = {q(v)}" for k, v in own.items())]
            paas.append("")
        if self.volumes:
            paas += ["[backup]", f"volumes = {q(sorted(self.volumes))}", ""]
        return "\n".join(paas)

    def compose_yaml(self) -> str:
        compose: dict = {"services": self.services}
        if self.volumes:
            compose["volumes"] = {v: {} for v in sorted(self.volumes)}
        return "\n".join([f"# {self.name}: imported from a Docker Compose file (edit freely; Git is the source of truth)",
                          *_yaml(compose)]) + "\n"

    def secret_list(self) -> list[dict]:
        """Values come from the variables (or the text of the file); some are made at import."""
        out = []
        for key, text in sorted(self.secret_values.items()):
            unset = [v for v in dict.fromkeys(MARK_RE.findall(text)) if self.var_rows[v]["origin"] == "made"]
            out.append({"key": key, "env": sorted({k for (_, k), s in self.given_to.items() if s == key}),
                        "from": self.secret_rows[key]["from"], "vars": self.secret_rows[key]["vars"],
                        "generated": bool(unset), "unset": unset})
        return out

    def about_values(self) -> None:
        """What became of the variables, a line for each kind of news and not for each variable."""
        for name, r in self.var_rows.items():
            for inner in _behind(name, self.vars) if r["used_by"] and not r["given"] else ():
                self.var_rows[inner]["used_by"] += r["used_by"]
        rows = [r for r in self.var_rows.values() if r["used_by"]]
        for r in rows:
            r["used_by"] = list(dict.fromkeys(r["used_by"]))
            if others := self.vars[r["name"]].get("others"):
                if not r["given"]:
                    self.note("info", f"{r['name']} has two defaults in the file, {composevars.shown(r['default'])!r} and "
                                      f"{composevars.shown(others[0])!r}: it is one value here, the first")
        if self.no_file:
            one = len(self.no_file) == 1
            self.note("warn", f"settings in {'a file that is' if one else 'files that are'} not part of what you gave (env_file): "
                              f"{_and([f'{f} for {_and(names)}' for f, names in self.no_file.items()])}. Add {'it' if one else 'each'} "
                              f"(--env-file FILE; in Bridge the box below the Compose file)")
        if self.as_text:
            self.note("warn", "written in the file as plain text and looks secret: "
                              + _and([f"{k} ({', '.join(at)})" for k, at in self.as_text.items()]) + ". Moved to the encrypted secrets (change what others may have read)")
        if new := [r["name"] for r in rows if r["origin"] == "made" and r["default"] and not r.get("like")]:
            self.note("info", f"new random values instead of the file's defaults, which anybody can read: {_and(new)}")
        like: dict[str, list[str]] = {}
        for r in rows:
            if r.get("like"):
                like.setdefault(r["like"], []).append(r["name"])
        if like:
            self.note("info", "one default in the file is one secret here: " + "; ".join(f"{_and(n)} {'gets' if len(n) == 1 else 'get'} the value of {k}" for k, n in like.items()))
        for name, says in (self.data.get("x-says") or {}).items():
            self.note("info", f"the file asks for {name}, which nothing here needs{': ' + composevars.shown(says) if says else ''}")
        empty = [r for r in rows if r["origin"] == "none" and not self.vars[r["name"]].get("needed")]
        for r in empty:
            if r["required"]:
                self.note("block", f"the file requires {r['name']}{': ' + composevars.shown(r['says']) if r['says'] else ''}. Give it a value")
        if rest := [r["name"] for r in empty if not r["required"] and r["default"] is None and r["name"] not in self.values]:
            self.note("warn", f"no value for {_and(rest, 12)}: empty, as Docker Compose leaves {'it' if len(rest) == 1 else 'them'}. Give what this app needs of "
                              "them (an address of its own, a provider's key)")


def _and(names: list[str], most: int = 8) -> str:
    """A list as a person says it: "a, b and c", and how many more."""
    names = list(dict.fromkeys(names))
    if len(names) > most:
        return ", ".join(names[:most]) + f" and {len(names) - most} more"
    return " and ".join([", ".join(names[:-1]), names[-1]] if len(names) > 1 else names)


def _own_path(path: str) -> str:
    """A path as the file has it: `./data` for what lies beside it, `~/data` for what lies in its person's home."""
    return next((word + path[len(folder):] for folder, word in ((PROJECT, "."), (HOME, "~")) if path.startswith(folder + "/")), path)


def _port_words(p: dict) -> str:
    return f"{p.get('target')}" + (f"/{p['protocol']}" if p.get("protocol") not in (None, "tcp") else "")


def _bytes(v) -> str | None:
    """A size as Compose writes it (bytes, as text or a number) or as a person does, in the words of a tmpfs option."""
    try:
        n = int(v) if str(v).isdigit() else _size(str(v or ""))
    except ValueError:
        return None
    return None if n <= 0 else f"{n >> 20}m" if n >= 1 << 20 and not n % (1 << 20) else str(n)


def _ports(s: dict) -> list[int]:
    return [int(p["target"]) for p in s.get("ports") or [] if isinstance(p, dict) and str(p.get("target", "")).isdigit()]


def _exposed(s: dict) -> list[int]:
    return [int(str(p).split("/")[0]) for p in s.get("expose") or [] if str(p).split("/")[0].isdigit()]


def _for_root(config: dict) -> bool:
    """The image starts its program as root."""
    return str(config.get("user") or "root").partition(":")[0] in ("0", "root")


def _keeps_data(s: dict) -> int | None:
    """For what an app keeps its data in, as its image's name tells: the port where it speaks HTTP, 0 when it speaks none. None: it is no such thing."""
    image = str(s.get("image") or "")
    if not (known := BEHIND_RE.search(image)):
        return None
    port = SPEAKS_HTTP.get(known.group(1).lower(), 0)
    return port if known.group(1).lower() != "rabbitmq" or "management" in image or port in _ports(s) + _exposed(s) else 0       # a plugin of it


def plan(pctl, ctx, data: dict, vars_: dict, opts: dict, images: dict | None = None) -> dict:
    """What the import makes of a parsed file: services, findings, variables, and the two files. Writes nothing.

    opts: name, environments, hosts {env: [..]}, route, port, health_path, memory, values {VAR: value},
          kinds {VAR: "secret"|"config"}, private (default true).
    images: {service: images.resolve(...) result, plus "local" and "user" once copied} when known."""
    im = _Import(pctl, ctx, data, opts, images)
    st = im.st = im.settings()
    im.names()
    im.variables(vars_)
    im.web()
    for old, s in im.src.items():
        im.service(old, s)
    for service, files in im.no_files.items():
        im.note("block", f"mounts {'the file' if len(files) == 1 else 'the files'} {_and(files)}: files next to the Compose file are not imported. Build them into "
                         "an image, or set the values as variables", service)
    st["health_path"] = st["health_path"] or im.asked_at()
    im.parts_that_end()
    im.about_folders()
    if im.inside:
        im.note("info", "published ports that only the app's own services reach here: " + "; ".join(f"{s} {', '.join(ps)}" for s, ps in im.inside.items())
                + ". [env.production.ports.NAME] in paas.toml gives one a port of the server (docs/ports.md)")
    if im.hurried:
        im.note("info", f"a first start may take longer here than the file expects: what the health check of {_and(im.hurried)} says does not end the deploy within "
                        f"the first {PATIENCE // 60} minutes (start_period)")
    if im.handled:
        im.note("info", "the platform handles these itself: " + ", ".join(sorted(im.handled)))
    if len(im.services) > 12:
        im.note("block", "more than 12 services: split the app")
    im.others = im.about_addresses()
    files = {f"apps/{im.name}/compose.yaml": im.compose_yaml(), f"apps/{im.name}/paas.toml": im.paas_toml(st)}
    secrets = im.secret_list()
    im.about_values()
    return {"name": im.name, "route": im.route, "port": im.port, **st, "services": im.summary, "findings": im.findings,
            "variables": [_public_row(r) for r in im.var_rows.values()], "secrets": secrets, "files": files, "stateful": bool(im.volumes),
            "secrets_env": im.secrets_env(), "blocked": any(f["level"] == "block" for f in im.findings),
            "_secret_templates": im.secret_values, "_rows": im.var_rows}


def _public_row(r: dict) -> dict:
    """A variable for the review: its name, what it is, where it stands and where its value comes from."""
    return {**{k: r[k] for k in ("name", "kind", "required", "value", "set", "used_by", "origin")}, "default": composevars.shown(r["default"])}


def probe_test(probe: dict | None, port: int) -> list | None:
    """A health check for an image without a shell (exec form, from what the copy found in its layers); None: use
    the generic shell probe (a shell is there, or nothing is known yet), or no probe can run at all."""
    if not probe or probe.get("shell"):
        return None
    url = f"http://127.0.0.1:{port}/"
    if probe.get("curl"):
        return ["CMD", probe["curl"], "-s", "-o", "/dev/null", url]
    if probe.get("wget"):
        return ["CMD", *probe["wget"].split(), "-q", "-O", "/dev/null", url]
    return None


def generic_probe(port: int) -> str:
    """A health probe that works with whatever the image has: curl, wget, nc, or bash."""
    url = f"http://127.0.0.1:{port}/"
    return (f"curl -s -o /dev/null {url} || wget -q -O /dev/null {url} || nc -z 127.0.0.1 {port} "
            f"|| bash -c '</dev/tcp/127.0.0.1/{port}'")


def suggested_memory(src: dict) -> str:
    """The largest limit the file gives one service, else 512m (each service gets this much here)."""
    best = 0
    for s in src.values():
        for v in (s.get("mem_limit"), ((s.get("deploy") or {}).get("resources") or {}).get("limits", {}).get("memory")):
            if v:
                try:
                    best = max(best, int(v) if str(v).isdigit() else _size(str(v)))
                except ValueError:
                    pass
    if not best:
        return "512m"
    mib = max(128, min(8192, -(-best // (1 << 20))))
    return f"{mib}m"


def _size(v: str) -> int:
    m = re.fullmatch(r"([0-9.]+)\s*([kmg]?)i?b?", v.strip().lower())
    if not m:
        raise ValueError(v)
    return int(float(m.group(1)) * {"": 1, "k": 1 << 10, "m": 1 << 20, "g": 1 << 30}[m.group(2)])


def secret_file_values(pl: dict, values: dict) -> dict:
    """The values that go into the encrypted secrets file: variables filled in, some of them made (once per variable)."""
    out = composesecrets.filled(pl["_secret_templates"], pl["_rows"], values)
    for key, value in out.items():
        if any(c in value for c in "\n\r\0"):
            raise ImportError_(f"the value of {key} has a line break, and a secret is one line of text: a file of several lines (a PEM key) goes in as "
                               "base64, and the app decodes it")
    return out


# ------------------------------------------------------------------------------------------ review, import
def with_values(opts: dict) -> dict:
    """The options, with what the given `.env` files say among the values (`env`: their texts by file name, or one text). From there on only their
    names go along (`env_names`): the values of secrets are sealed and never written down."""
    if not (files := opts.get("env")):
        return opts
    files, values, names = {".env": files} if isinstance(files, str) else files, {}, {}
    try:
        for f, text in files.items():
            said = composevars.dotenv(str(text))
            for k, v in said.items():
                if values.setdefault(k, v) != v:
                    raise ImportError_(f"{k} has another value in {f} than in the file before it: an app gets one of them. Give one file, and set the other")
            names[f] = sorted(said)
    except composevars.Unreadable as e:
        raise ImportError_(str(e)) from e
    return {**{k: v for k, v in opts.items() if k != "env"}, "values": {**values, **(opts.get("values") or {})}, "env_names": names}


def propose(pctl, ctx, text: str, opts: dict, images: dict | None = None) -> dict:
    """The review: the plan, the platform's own validator on the two files, memory, and how it reaches production."""
    opts = with_values(opts)
    data, vars_ = parse(pctl, text, opts.get("values"))
    if not str(opts.get("name") or "").strip():
        opts = {**opts, "name": default_name(pctl, ctx, text, data)}
    pl = plan(pctl, ctx, data, vars_, opts, images)
    pl["validation"] = validate(pctl, ctx, pl)
    st = pctl.status(ctx)
    budget, committed = st["host"]["memory_budget"], st["host"]["committed_app_memory"]
    copies = 1 if pl["stateful"] else 2
    parts = [s for s in pl["services"] if not s.get("once")]                  # as manifest.services_memory counts them
    need = pctl.parse_size(pl["memory"]) * len(parts) * len(pl["environments"]) * copies
    pl["capacity"] = {"need": need, "free": budget - committed, "budget": budget, "fits": committed + need <= budget, "copies": copies}
    if not pl["capacity"]["fits"]:
        pl["findings"].append({"level": "block", "service": None, "text": f"needs {pctl.fmt_bytes(need)} of memory "
                               f"({size_text(pl['memory'])} for each of {plural(len(parts), 'service')}) but only "
                               f"{pctl.fmt_bytes(max(0, budget - committed))} of the budget is free: lower memory, or raise the budget"})
        pl["blocked"] = True
    pl["mode"] = write_mode(pctl, ctx)
    return pl


def default_name(pctl, ctx, text: str, data: dict) -> str:
    """A name when none is given: the file's own `name:`, else the service that publishes a port, else the first;
    a free one (an existing app is never replaced)."""
    m = re.search(r"(?m)^name:\s*[\"']?([A-Za-z][A-Za-z0-9_.-]*)", text)
    svcs = list(data.get("services") or {})
    web = [n for n, s in (data.get("services") or {}).items() if s.get("ports")]
    raw = (m.group(1) if m else (web or svcs or ["app"])[0]).lower()
    base = re.sub(r"-+", "-", re.sub(r"[^a-z0-9-]", "-", raw)).strip("-").lstrip("0123456789-")[:27].rstrip("-") or "app"
    name, n = base, 2
    while (ctx.repo / "apps" / name).exists() and n < 100:
        name, n = f"{base}-{n}", n + 1
    return name


def public(pl: dict) -> dict:
    return {k: v for k, v in pl.items() if not k.startswith("_")}


def write_mode(pctl, ctx) -> str:
    go = pctl.gitops_status(ctx)
    if go["repo"]["kind"] == "remote":
        return "pull-request"
    if any(s.get("signing_key") for s in go["signers"]) and ctx.p.get("onboarding_local_commit"):
        return "local-commit"
    return "manual"


def validate(pctl, ctx, pl: dict) -> dict:
    """The platform's validator on a scratch copy of the files (secrets files do not exist yet)."""
    valid = {"ok": True, "errors": []}
    with tempfile.TemporaryDirectory(prefix="paas-import-check-") as tmp:
        repo = Path(tmp)
        for rel, content in pl["files"].items():
            (repo / rel).parent.mkdir(parents=True, exist_ok=True)
            (repo / rel).write_text("\n".join(l for l in content.splitlines() if not l.startswith("secrets = ")) + "\n")
        try:
            for e in pl["environments"]:
                spec = pctl.build_spec(ctx, pl["name"], e, repo=repo)
                valid["errors"] += [f"{e}: {v}" for v in (*spec.get("violations", []), *hostclaims.refusals(
                    pctl, ctx, pl["name"], e, spec["env_config"].get("hosts"), repo=repo))]
        except pctl.PctlError as ex:
            valid["errors"].append(str(ex))
        except Exception as ex:   # noqa: BLE001 - the validator must never take the review down
            valid["errors"].append(f"validator error: {type(ex).__name__}: {str(ex)[:160]}")
    valid["ok"] = not valid["errors"]
    return valid


def jobs_dir(ctx) -> Path:
    d = ctx.state / "imports"
    d.mkdir(parents=True, exist_ok=True, mode=safefs.shared_mode(d, 0o700, True, acl_of=d.parent, default=True))
    return d


def status(ctx, name: str) -> dict:
    if not re.fullmatch(r"[a-z][a-z0-9-]{0,30}", name or ""):
        raise ImportError_("invalid app name")
    f = jobs_dir(ctx) / f"{name}.status.json"
    try:
        return safefs.load_json(f)
    except (OSError, ValueError):
        return {"app": name, "state": "none"}


def running(pctl, ctx, name: str) -> bool:
    """An import of this name is at work now: its process holds the lock, or its unit was just started. What the status file
    says is not asked: an import that was killed, or a server that went down, leaves "fetching" in it."""
    if (unit := str(status(ctx, name).get("unit") or "")) and pctl.run(
            ["systemctl", "show", "-p", "ActiveState", "--value", unit], check=False).stdout.strip() in ("active", "activating"):
        return True
    try:
        with pctl.locked(ctx, f"import-{name}", blocking=False):
            return False
    except BlockingIOError:
        return True


def _status(ctx, name: str, **rec) -> dict:
    f = jobs_dir(ctx) / f"{name}.status.json"
    cur = {}
    try:                                   # the state tree: bounded, no FIFO, no link followed on write
        cur = safefs.load_json(f, 1 << 20)
        cur = cur if isinstance(cur, dict) else {}
    except (OSError, ValueError, RecursionError):
        pass
    cur.update(rec, app=name, t=time.time())
    safefs.replace_in_dir(f, json.dumps(cur))
    return cur


def _blocks(pl: dict) -> list[str]:
    """What stands in the way of this import, and whose it is."""
    return [f"{f['service']}: {f['text']}" if f.get("service") else f["text"] for f in pl["findings"] if f["level"] == "block"]


def apply(pctl, ctx, text: str, opts: dict, who: str, start=True) -> dict:
    """Start the import (local-commit mode): check everything again, encrypt the secrets for the state repository, save
    the job (root-only) and run `pctl import finish NAME` as its own unit: copy the images, pin them, commit, deploy.
    The answer's "app" is the name it has: the caller may have given none."""
    import secrets as _s
    opts = with_values(opts)
    pl = propose(pctl, ctx, text, opts)
    if pl["mode"] != "local-commit":
        raise ImportError_("importing from Bridge needs this server's own state repository and signer (standalone setup); "
                           "elsewhere run `sudo pctl import compose FILE --name NAME --out DIR` and commit the files it writes")
    if pl["blocked"]:
        raise ImportError_("resolve these first: " + "; ".join(_blocks(pl))[:600])
    if not pl["validation"]["ok"]:
        raise ImportError_("the platform's validator refuses the result: " + "; ".join(pl["validation"]["errors"][:3]))
    if pctl.gitops_status(ctx)["reconcile_paused"]:
        raise ImportError_("automatic reconcile is paused by the owner; resume it first (pctl automation resume reconcile)")
    if running(pctl, ctx, pl["name"]):
        raise ImportError_(f"an import of {pl['name']} is already running")
    if (ctx.repo / "apps" / pl["name"]).exists():
        raise ImportError_(f"an app named {pl['name']!r} already exists")
    values = secret_file_values(pl, opts.get("values") or {})
    for v in values.values():
        if len(v) >= 6:
            pctl._KNOWN_SECRETS.add(v)
    sealed = {}
    if values:
        import base64
        for e in pl["environments"]:
            ct = seal(pctl, ctx, pl["name"], e, values)
            if ct is None:
                raise ImportError_("the state repository has no keys/recipients.txt with age recipients")
            sealed[e] = base64.b64encode(ct).decode()
    job = {"text": text, "opts": {**{k: v for k, v in opts.items() if k != "values"}, "name": pl["name"],
                                  "kinds": {r["name"]: r["kind"] for r in pl["variables"]},      # what the value of one showed is not seen again
                                  "given": [r["name"] for r in pl["variables"] if r["kind"] == "secret" and r["origin"] == "given"]},
           "config_values": {k: v for k, v in (opts.get("values") or {}).items()
                             if any(r["name"] == k and r["kind"] == "config" for r in pl["variables"])},
           "sealed": sealed, "who": who, "generated": sorted({v for s_ in pl["secrets"] for v in s_["unset"]})}
    safefs.replace_in_dir(jobs_dir(ctx) / f"{pl['name']}.job.json", json.dumps(job))     # no link followed
    unit = f"paas-import-{pl['name']}-{_s.token_hex(3)}" if start else None
    rec = _status(ctx, pl["name"], state="fetching", unit=unit, since=pctl.iso(), env=pl["environments"][0], commit=None,
                  error=None, images=[{"service": x["service"], "image": x["image"], "state": "waiting"} for x in pl["services"]])
    if start:
        try:
            pctl.run(["systemd-run", f"--unit={unit}", "--collect", "--quiet", "--description", f"import {pl['name']}",
                      "/usr/local/sbin/pctl" if Path("/usr/local/sbin/pctl").exists() else "pctl", "import", "finish", pl["name"]])
        except Exception as ex:   # noqa: BLE001
            _status(ctx, pl["name"], state="failed", error=f"could not start the import: {str(ex)[:200]}")
            raise ImportError_(f"could not start the import: {ex}") from ex
    ctx.event("import.started", app=pl["name"], services=len(pl["services"]), by=who)
    return {**rec, "hosts": pl["hosts"]}


def copy_images(pctl, ctx, data: dict, name: str, rename: dict | None = None, on_progress=None, resolve=None, copy=None) -> dict:
    """Resolve and copy every service's image; answer {service: info + local + user}."""
    import images as img
    import imagesign
    import imagetrust
    import intake
    resolve, copy = resolve or img.resolve, copy or img.copy
    rename = rename or renamed(data["services"])
    out = {}
    for old, s in data["services"].items():
        new = rename[old]
        try:
            if on_progress:
                on_progress(new, "resolving", None)
            info = resolve(str(s.get("image") or ""))
            if on_progress:
                on_progress(new, "copying", info)
            origin = imagesign.look(ctx, info)
            mounts = [str(m["target"]) for m in s.get("volumes") or [] if isinstance(m, dict) and m.get("target")]
            got = copy(info, f"import/{name}/{new}", mounts=mounts,
                       progress=(lambda done, total, i, n, new=new: on_progress(new, f"copying {done * 100 // max(total, 1)}%", None))
                       if on_progress else None)
            imagetrust.keep(ctx, origin, info["digest"])
            want = str(s.get("user") or "")
            cfg = dict(info["config"])
            if want and not want.split(":")[0].isdigit():       # the file names a user: look it up in the image
                cfg["user"] = want
            user, why = img.run_as({**info, "config": cfg}, got.get("passwd") or {}, set(pctl.RESERVED_UIDS), 10001,
                                   got.get("owners") or ())
        except (img.ImageError, imagetrust.SignError, intake.Refused) as e:
            raise ImportError_(f"{new}: {e}") from e
        out[new] = {**info, "local": got["image"], "user": user, "user_why": why, "probe": got.get("probe")}
        if on_progress:
            on_progress(new, "ready", out[new])
    return out


def finish(pctl, ctx, name: str) -> dict:
    """The import unit: copy the images, pin them, commit the app signed, let reconcile deploy it, and say what became of it."""
    try:
        with pctl.locked(ctx, f"import-{name}", blocking=False):
            return _finish(pctl, ctx, name)
    except BlockingIOError:
        raise ImportError_(f"an import of {name} is already running") from None


def _outcome(pctl, ctx, name: str, envs: list[str]) -> dict:
    """What serves after the deploy, and for an environment where nothing does, why, in the words of `pctl status`."""
    import envstate
    why = {}
    for e in envs:
        if not ctx.active(name, e):
            try:
                st = envstate.now(pctl, ctx, name, e)
            except pctl.PctlError:                              # Git as this server has it does not name the app
                st = {"said": "the reconcile after the import did not get as far as this app", "next": "pctl reconcile"}
            why[e] = st["said"] if "now: " in st["said"] else f"{st['said']} (now: {st['next'] or f'pctl explain {name} {e}'})"
    return {"state": "live" if not why else "not-live", "error": "; ".join(f"{name}/{e}: {t}" for e, t in why.items()) or None}


def _finish(pctl, ctx, name: str) -> dict:
    import base64
    jf = jobs_dir(ctx) / f"{name}.job.json"
    try:
        job = safefs.load_json(jf)
    except (OSError, ValueError) as e:
        raise ImportError_(f"no import job for {name}") from e
    rows = {r["service"]: r for r in status(ctx, name).get("images") or []}

    def progress(svc, state, info):
        if svc in rows:
            rows[svc]["state"] = state
            if info and info.get("digest"):
                rows[svc].update(digest=info["digest"], size=info.get("size"))
            if info and info.get("user"):
                rows[svc].update(user=info["user"], user_why=info.get("user_why"))
        _status(ctx, name, images=list(rows.values()))
    try:
        opts = {**job["opts"], "values": job.get("config_values") or {}}
        data, vars_ = parse(pctl, job["text"], opts["values"])
        imgs = copy_images(pctl, ctx, data, name, on_progress=progress)
        pl = plan(pctl, ctx, data, vars_, opts, imgs)
        pl["validation"] = validate(pctl, ctx, pl)
        if pl["blocked"] or not pl["validation"]["ok"]:
            raise ImportError_("; ".join(_blocks(pl) + pl["validation"]["errors"])[:600])
        _status(ctx, name, state="committing")
        go = pctl.gitops_status(ctx)
        key = next(s["signing_key"] for s in go["signers"] if s.get("signing_key"))
        principal = next(s["principal"] for s in go["signers"] if s.get("signing_key"))
        with tempfile.TemporaryDirectory(prefix="paas-import-") as tmp:
            wd = Path(tmp) / "state"
            pctl.git(ctx, "clone", "--quiet", "--branch", ctx.p["repo_branch"], ctx.p["repo_url"], str(wd))
            if (wd / "apps" / name).exists():
                raise ImportError_(f"an app named {name!r} already exists in the state repository")
            for rel, content in pl["files"].items():
                (wd / rel).parent.mkdir(parents=True, exist_ok=True)
                if rel.endswith("paas.toml") and not job.get("sealed"):
                    content = "\n".join(l for l in content.splitlines() if not l.startswith("secrets = ")) + "\n"
                (wd / rel).write_text(content)
            for e, ct in (job.get("sealed") or {}).items():
                (wd / "apps" / name / f"secrets.{e}.env.age").write_bytes(base64.b64decode(ct))
            pctl.git(ctx, "-C", str(wd), "add", "-A")
            pctl.git(ctx, "-C", str(wd), "-c", "user.name=Bridge import", "-c", f"user.email={principal}", "-c", "gpg.format=ssh",
                     "-c", f"user.signingkey={key}", "commit", "-q", "-S", "-m",
                     f"import {name}: {plural(len(pl['services']), 'service')} from a Docker Compose file via Bridge by {job.get('who', 'admin')}")
            sha = pctl.git(ctx, "-C", str(wd), "rev-parse", "HEAD").stdout.strip()
            pctl.git(ctx, "-C", str(wd), "push", "--quiet", "origin", f"HEAD:{ctx.p['repo_branch']}")
        _status(ctx, name, state="deploying", commit=sha)
        jf.unlink(missing_ok=True)
        ctx.event("import.committed", app=name, commit=sha[:12], services=len(pl["services"]))
        pctl.run(["pctl" if not Path("/usr/local/sbin/pctl").exists() else "/usr/local/sbin/pctl", "reconcile"], check=False, timeout=1800)
        return _status(ctx, name, **_outcome(pctl, ctx, name, pl["environments"]))
    except Exception as ex:
        msg = str(getattr(ex, "reason", None) or ex)[:400]
        _status(ctx, name, state="failed", error=msg)
        ctx.event("import.failed", app=name, error=msg)
        raise


def seal(pctl, ctx, name: str, env: str, values: dict) -> bytes | None:
    """The secrets file of one environment, encrypted to the state repository's recipients (None: no recipients)."""
    import subprocess
    recips = [l.strip() for l in (pctl.read_text(ctx.repo / "keys" / "recipients.txt") or "").splitlines()
              if l.strip() and not l.startswith("#")]
    if not recips:
        return None
    pctl.native_age_recipients(recips)
    data = appsecrets.dotenv(pctl, f"{name}/{env}", values)
    p = subprocess.run(["age", *sum((["-r", r] for r in recips), []), "-a"], input=data, capture_output=True, timeout=30)
    if p.returncode != 0:
        raise ImportError_("encrypting the secrets failed")
    return p.stdout


def write_out(pctl, ctx, text: str, opts: dict, out: Path) -> dict:
    """For a state repository this server does not commit to: copy the images here, then write the app's files into
    `out` for the owner to commit and sign, the secrets encrypted."""
    opts = with_values(opts)
    data, vars_ = parse(pctl, text, opts.get("values"))
    name = str(opts.get("name") or "").strip() or default_name(pctl, ctx, text, data)
    if not pctl.NAME_RE.match(name):
        raise ImportError_("--name: lowercase letters, digits and '-', starting with a letter")
    opts = {**opts, "name": name}
    imgs = copy_images(pctl, ctx, data, name)
    pl = plan(pctl, ctx, data, vars_, opts, imgs)
    pl["validation"] = validate(pctl, ctx, pl)
    if pl["blocked"] or not pl["validation"]["ok"]:
        raise ImportError_("; ".join(_blocks(pl) + pl["validation"]["errors"])[:600])
    import appsettings
    values = secret_file_values(pl, opts.get("values") or {}) if pl["secrets"] else {}
    sealed = {f"secrets.{e}.env.age": appsecrets.seal(pctl, ctx, f"{name}/{e}", values) for e in (pl["environments"] if pl["secrets"] else ())}
    appsettings.hand_over({Path(rel).name: content if pl["secrets"] else
                           "\n".join(l for l in content.splitlines() if not l.startswith("secrets = ")) + "\n"
                           for rel, content in pl["files"].items()} | {f: data for f, (data, _) in sealed.items()}, out)
    lines = [human(pl), "", f"wrote {out}/compose.yaml and {out}/paas.toml (images pinned, copied into this server's registry)",
             *(f"wrote {out}/{f} (encrypted to {to})" for f, (_, to) in sealed.items())]
    lines.append(f"next: copy them to apps/{name}/ in your state repository, commit signed, push")
    return {**public(pl), "out": str(out), "text": "\n".join(lines)}


def human(pl: dict) -> str:
    lines = [f"{pl['name']}: {plural(len(pl['services']), 'service')}, the web on {pl['route']}:{pl['port']}, "
             f"{size_text(pl['memory'])} each" + (", data in volumes (one copy at a time)" if pl["stateful"] else "")]
    for x in pl["services"]:
        lines.append(f"  {x['service']:<14} {x['image']}  user {x['user']}" + (f"  volumes {', '.join(x['volumes'])}" if x["volumes"] else ""))
    for f in pl["findings"]:
        lines.append(f"  {dict(block='BLOCK', warn='note ', info='     ')[f['level']]} {(f['service'] + ': ') if f['service'] else ''}{f['text']}")
    for v in pl["variables"]:
        lines.append(f"  variable {v['name']} ({v['kind']}): " + {"given": "set", "made": "generated at import", "none": "empty"}.get(
            v["origin"], f"the file's default {v['default']!r}"))
    if pl.get("validation") and not pl["validation"]["ok"]:
        lines += ["  validator:"] + [f"    {e}" for e in pl["validation"]["errors"]]
    return "\n".join(lines)


def next_step(pl: dict) -> str:
    """The last line of the review: how to go on from here."""
    if pl["blocked"]:
        return "not possible like this: resolve the lines marked BLOCK first"
    if not pl["validation"]["ok"]:
        return "not possible like this: the validator refuses the result (above)"
    return "import: add --yes" if pl["mode"] == "local-commit" else "write the files: add --out DIR, then commit them"


def result(name: str, r: dict) -> str:
    """What `pctl import` says at its end, and `pctl import status`."""
    if not r.get("commit"):
        return f"{name}: {r.get('state')}" + (f" ({r['error']})" if r.get("error") else "")
    said = {"live": "live", "not-live": f"NOT live: {r.get('error')}", "deploying": "being deployed"}.get(r.get("state"), str(r.get("state")))
    return f"{name}: committed {str(r['commit'])[:12]}, {said}"
