"""What a failed deploy says about its cause: the app's own words first, what a pattern makes of them second.

Until 0.25 the text of the whole failure, Compose's progress lines included, went through a list of patterns and the
first that matched was told "with high confidence": an app that said `integration data breaks v1.37.0` and a database that
was down were both explained as something else (OPX-8 of the reassessment). Now:

    own_words(logs)          the lines of the app's own log that say what went wrong
    of_record(rec, app, env) a failed history record -> {"own", "class", "title", "explanation", "evidence", "actions",
                             "confidence"}
    classify_failure(text)   the pattern alone, for text that is not a record

Each pattern carries how sure it is. One that only says that the health check failed is "low" and says that the cause is not
known; the app's own words are the title then.
"""
from __future__ import annotations

import re

# (class, pattern, how sure, title, explanation, actions)   the first match wins, ordered by specificity
FAILURE_CLASSES = [
    ("secrets_scope", r"secrets scope mismatch", "high",
     "Secrets file is bound to another app/environment",
     "Each secrets file carries PAAS_SCOPE=<app>/<env>; the file in this app's directory was "
     "encrypted for a different scope (often copied from another app).",
     ["Make it again: pctl secrets encrypt KEY ... --scope {app}/{env} --out secrets.{env}.env.age  (it asks for each value), then put it at "
      "apps/{app}/secrets.{env}.env.age in the state repository"]),
    ("signature", r"not signed by an allowed signer", "high",
     "Desired-state commit is not signed by a trusted key",
     "pctl only applies commits signed by keys listed in allowed_signers.",
     ["Sign the merge commit (git config commit.gpgsign true) or add the CI signing key to /etc/paas/allowed_signers"]),
    ("history", r"does not descend from last applied", "high",
     "Branch history was rewritten",
     "The new commit is not a descendant of the last applied commit (force-push). This protects "
     "against rolling back to old, possibly vulnerable, configuration.",
     ["Restore the branch to include the last applied commit, or set allow_non_fast_forward deliberately"]),
    ("capacity", r"memory admission denied", "high",
     "Not enough memory budget for this release",
     "Blue/green briefly runs old and new releases together; the peak exceeds memory_budget.",
     ["pctl capacity", "Lower memory in paas.toml or use strategy = \"recreate\" for this app", "Remove idle previews"]),
    ("policy", r"blocked:", "high",
     "Release blocked by policy",
     "The release asks for something this server does not allow, or that another app has. Nothing was started.",
     ["pctl validate {app}"]),
    ("compose_refused", r"invalid compose project", "high",
     "Docker Compose refuses the app's compose.yaml",
     "It does not fit together with what the platform adds to it. Nothing was started; Compose's own words name the service and the place.",
     ["Correct apps/{app}/compose.yaml", "pctl validate {app}"]),
    ("no_user_range", r"(unshare|clone)[^\n]{0,40} user namespace: no space left on device", "high",
     "This server lets no container start",
     "Every container has a range of users of its own here, and the kernel gives none: user.max_user_namespaces is 0, as guides for servers without "
     "containers have it. It has nothing to do with the disk. What runs goes on until it is started again.",
     ["grep -rn max_user_namespaces /etc/sysctl.conf /etc/sysctl.d  (the line to take out)", "sysctl -w user.max_user_namespaces=15000", "pctl deploy {app} {env}"]),
    ("disk_full", r"(no space left on device|ENOSPC|disk quota exceeded)", "high",
     "The server's disk is full",
     "Something could not be written because no space was left. The release that serves is not touched.",
     ["df -h", "pctl capacity", "pctl deploy {app} {env}  (once there is room)"]),
    ("networks", r"(non-overlapping IPv4 address pool|address pools have been fully subnetted)", "high",
     "No container network is left for this release",
     "Every environment and every release has a network of its own, and all that Docker may make are taken. The release is "
     "not at fault, and what serves is not touched.",
     ["pctl doctor", "docker network ls", "pctl deploy {app} {env}  (once one is free)"]),
    ("registry_auth", r"(unauthorized: |authentication required|denied: requested access|pull access denied)", "high",
     "Registry refused the image pull",
     "The host could not authenticate to the registry or lacks read access to this package.",
     ["Check the read-only GHCR token in /etc/paas/docker/config.json", "Confirm the package grants read access to the token owner"]),
    ("own_image_missing", r"(?:manifest for|no such image:|resolve reference) \"?127\.0\.0\.1:5000/", "high",
     "This server's own image registry does not have this image",
     "What is built, imported or uploaded here is kept in it, and this release is read from it. The nightly backups have a copy of each "
     "image that the releases here need. What serves is not touched.",
     ["pctl recovery images  (puts back every one that is missing and that a backup has)",
      "pctl autodeploy run {app} --retry  (makes it again, where this server builds or copies it)"]),
    ("image_missing", r"(manifest unknown|not found: manifest|no such image|failed to resolve reference)", "high",
     "Image digest does not exist in the registry",
     "The digest in compose.yaml was not pushed (or was garbage-collected).",
     ["Re-run the CI build for this commit", "Check retention rules for the package"]),
    ("registry_stalled", r"(did not arrive within \d+ minutes|did not answer for the image before)", "high",
     "The registry did not deliver the image in time",
     "It took the connection and then stopped sending, or the line is too slow for an image of this size. It is asked again by itself, "
     "and what has arrived is kept; the other apps do not wait for it.",
     ["Retry now: pctl deploy {app} {env}", "Rollback works offline: pctl rollback {app} {env}"]),
    ("registry_off", r"dial tcp 127\.0\.0\.1:5000: [^\n]*(?:refused|timeout)", "high",
     "This server's own image registry did not run",
     "What is built, imported or uploaded here is kept in it, and this release is read from it. The watchdog starts it again within a "
     "minute, and the release is tried again by itself. What serves is not touched.",
     ["pctl doctor  (it says so when the registry does not come back)", "Retry now: pctl deploy {app} {env}"]),
    ("registry_unreachable", r"(dial tcp .*(refused|timeout)|i/o timeout|TLS handshake timeout|no such host)", "medium",
     "Registry unreachable",
     "The image is not on the host and the registry could not be reached. Running releases are unaffected; "
     "rollbacks to images already on the host still work.",
     ["Retry later: pctl deploy {app} {env}", "Rollback works offline: pctl rollback {app} {env}"]),
    ("own_memory", r"(?:OutOfMemoryError: (?:Java heap space|GC overhead limit exceeded)|JavaScript heap out of memory|Reached heap limit)", "high",
     "The program ran out of the memory that it allows itself",
     "Java and Node.js keep to a part of the container's memory, and end when that is full though there is room left. Java takes a quarter unless it is told more.",
     ["Java: a variable of the app, JAVA_TOOL_OPTIONS=-XX:MaxRAMPercentage=60", "Node.js: NODE_OPTIONS=--max-old-space-size=N, in MB, about 75 % of the memory",
      "Or raise memory in paas.toml for {env}: their part grows with it"]),
    ("oom", r"(OOMKilled|out of memory|exited \(137\))", "medium",
     "Process was killed for exceeding its memory limit",
     "The container hit its memory limit (memory = swap, no overcommit).",
     ["Raise memory in paas.toml for {env}", "For Node.js set NODE_OPTIONS=--max-old-space-size to ~75% of the limit"]),
    ("readonly_fs", r"(read-only file system|EROFS)", "high",
     "App writes to its read-only root filesystem",
     "Containers run with a read-only root filesystem; only /tmp and declared volumes are writable.",
     ["Write to /tmp (tmpfs) or declare a named volume for persistent paths",
      "Next.js: .next/cache must be writable - mount it as a volume or point the cache to /tmp"]),
    ("missing_part", r"(cannot find (?:module|package)|ModuleNotFoundError|No module named|ERR_MODULE_NOT_FOUND|exec format error|"
                     r"cannot open shared object|executable file not found)", "high",
     "The image lacks something the app needs to start",
     "The program started and did not find a module, a library or a binary for this server's processor: the build "
     "left it out.",
     ["Install it in the Dockerfile's last stage (production dependencies too), rebuild and push",
      "Run the image on your machine: docker run --rm IMAGE"]),
    ("own_init", r"can only run as pid 1|(?:must|has to|needs? to) (?:be|run as) (?:pid|process) 1\b", "high",
     "The image brings an init of its own, which has to be the first process",
     "The platform starts a small init before every program, so that an app gets its signals and leaves no dead processes. An image with s6-overlay (those of "
     "linuxserver.io and serversideup, among others) has one already, and that one ends when it is not process 1.",
     ["Write  init: false  at this service in apps/{app}/compose.yaml"]),
    ("starts_as_root", r"((?:chown|chgrp|setpriv|su-exec|gosu|setgroups|setgid|setuid|setresuid|usermod|groupmod|s6-\S+)\b[^\n]{0,200}"
                       r"operation not permitted|\bs6-[^\n]{0,200}(?:permission denied|lacking the privileges)|"
                       r"(?:must|needs? to|has to|should) be (?:run|started|executed) (?:as|by|with) root|"
                       r"(?:are|is) you root\?|must be root\b)", "high",
     "The image wants to start as root",
     "Its start script changes owners or users before it starts the app. Nothing runs as root here: the container has the "
     "app's own user from the start, and its new volumes belong to that user already.",
     ["Use the image's rootless variant when it has one (look for a tag with rootless, slim or unprivileged)",
      "Or start the app itself instead of the script: entrypoint: [\"node\", \"server.js\"] in compose.yaml (the image's CMD)"]),
    ("no_ipv6", r"(?:listen|bind|socket\(\)|\('::)[^\n]{0,120}?(?:address family not supported|EAFNOSUPPORT|protocol family unavailable)|"
                r"address '?::'? is not available|(?:\A|[\n|])\s*(?:OSError|RuntimeError): (?:\[Errno 97\] )?address family not supported by protocol", "high",
     "The app wants to listen on IPv6, and this server has none",
     "It asks for an address such as [::]:8080. IPv6 is switched off in this server's kernel (ipv6.disable=1 where it starts), and the proxy comes over IPv4 anyway.",
     ["Let it listen on 0.0.0.0, mostly with a variable: HOSTNAME (Next.js), server__host (Ghost), N8N_LISTEN_ADDRESS, PGADMIN_LISTEN_ADDRESS",
      "Or switch IPv6 on: take ipv6.disable=1 out of the kernel's command line and start the server again"]),
    ("address_scheme", r"sqlalchemy\.dialects:postgres\b", "high",
     "SQLAlchemy takes no address that begins with postgres://",
     "It has wanted postgresql:// since version 1.4. Both mean the same to PostgreSQL itself.",
     ["A database of this server: scheme = \"postgresql\" under its [bindings.NAME] in apps/{app}/paas.toml, and push",
      "An address of your own: write it with postgresql://, then pctl secrets set {app} {env} NAME"]),
    ("permission", r"(EACCES|permission denied|operation not permitted)", "medium",
     "Permission denied inside the container",
     "The app runs as a non-root uid; files or directories in the image are owned by root.",
     ["In the Dockerfile: chown the app directories to the runtime uid (e.g. 10001) before USER",
      "It is not your image? Take its variant without root when it has one (a tag with rootless or unprivileged), or mount a volume where it writes",
      "A volume that was there before keeps its owner: ls -ln $(docker volume inspect -f '{{{{.Mountpoint}}}}' VOLUME)"]),
    ("port_closed", r"nothing in \S+ takes a connection on port \d+", "high",
     "The app does not listen on a port that its paas.toml gives to others",
     "A table ports.NAME says which service listens on which port. Nobody answered there from outside the container, so the release did not go live. What serves is not touched.",
     ["Compare `service` and `to` in that table with what the program listens on (it has to be 0.0.0.0, not 127.0.0.1)", "pctl logs {app} {env}", "pctl deploy {app} {env}"]),
    ("not_listening", r"(connection refused|ECONNREFUSED|Connection reset by peer)", "medium",
     "Health check could not reach the app",
     "The app is not listening on the expected port/interface when the health check runs.",
     ["Check paas.toml port matches the app's listen port", "Bind to 0.0.0.0 (Next.js: HOSTNAME=0.0.0.0)",
      "If startup is slow, raise wait_timeout or start_period"]),
    ("part_failed", r"service \"[^\"\n]{1,80}\" didn't complete successfully: exit \d+", "high",
     "A part that runs before the app ended with an error",
     "compose.yaml makes the app wait for the end of this part (service_completed_successfully). It failed, so the app was not started.",
     ["pctl logs {app} {env} -n 200 --release {release}"]),
    ("part_slow", r"condition \"service_completed_successfully\" of service \"[^\"\n]{1,80}\" not met", "high",
     "A part that runs before the app had not ended in time",
     "compose.yaml makes the app wait for the end of this part (service_completed_successfully), and it was still running when wait_timeout was over.",
     ["Raise wait_timeout in apps/{app}/paas.toml (at most 600 seconds)",
      "Or run it as the release command, [release] in paas.toml: once for each release, with a time limit of its own (docs/jobs.md)"]),
    ("health_timeout", r"(is unhealthy|application not healthy after|health check)", "low",
     "Release did not become healthy in time",
     "Docker's health check kept failing as long as it and wait_timeout allow. Why is not known: read what the app said.",
     ["pctl logs {app} {env} -n 200 --release {release}",
      "It was still starting? Give it longer: start_period under healthcheck in apps/{app}/compose.yaml (at most 300s), and wait_timeout in paas.toml beyond that",
      "Run the health command locally against the image"]),
    ("crash", r"exited (?:\(\d+\)|once\b|\d+ times)", "low",
     "Process exited during startup",
     "The main process terminated before becoming healthy. Why is not known: read what the app said.",
     ["pctl logs {app} {env} -n 200 --release {release}"]),
    # stage-only fallbacks (old history records carry the stage but no error text)
    ("pull_failed", r"^\s*pull\b", "medium",
     "Images could not be fetched",
     "The release failed while fetching images (registry, network or credentials). This is treated as an "
     "infrastructure problem: the release is retried with backoff and the running release keeps serving.",
     ["Retry now: pctl deploy {app} {env}", "Rollback works offline: pctl rollback {app} {env}"]),
]
_COMPILED = [(c, re.compile(p, re.I), sure, t, e, a) for c, p, sure, t, e, a in FAILURE_CLASSES]
GENERIC = ("health_timeout", "crash", "pull_failed", "unknown")
NETWORK = ("not_listening", "registry_unreachable")
_ENDED = re.compile(next(p for c, p, *_ in FAILURE_CLASSES if c == "crash"))

# somebody the app talks to: where a refused or unanswered connection went
_PEER = [re.compile(p, re.I) for p in (
    r"at \"(?P<host>[^\"\s]{1,120})\"(?: \([^)]{1,60}\))?,? port (?P<port>\d{1,5})",                   # libpq
    r"(?:ECONNREFUSED|ETIMEDOUT|EHOSTUNREACH|ECONNRESET) \[?(?P<host>[0-9A-Za-z._:-]{1,120}?)\]?:(?P<port>\d{1,5})\b",    # Node.js
    r"dial (?:tcp|udp)[46]? \[?(?P<host>[0-9A-Za-z._:-]{1,120}?)\]?:(?P<port>\d{1,5})\b",              # Go
    r"(?:connect(?:ing|ion)? to|reach) [\"']?(?:\w+://)?(?:[^@\s/\"']{1,120}@)?\[?(?P<host>[0-9A-Za-z._-]{1,120})\]?:(?P<port>\d{1,5})\b",
    r"host='(?P<host>[^']{1,120})', port=(?P<port>\d{1,5})",                                           # Python requests
)]
_NAME = re.compile(r"(?:getaddrinfo (?:ENOTFOUND|EAI_AGAIN) |could not translate host name \"|lookup )(?P<host>[0-9A-Za-z._-]{1,120})", re.I)
_LOOP = re.compile(r"(?:127\.\d+\.\d+\.\d+|localhost|0\.0\.0\.0|::1?)\Z", re.I)

_PREFIX = re.compile(r"^[A-Za-z0-9_.-]{1,80}\s+\|\s?")                     # "web-1  | "
_FRAME = re.compile(r"(?:at\s|File \"|from\s|\.\.\.|\^|[{}\[\]();, ]*$|- /|Require stack|#\d*(?:\s|$)|thrown in /|"
                    # what Node.js prints of an error below its message
                    r"(?:errno|code|syscall|path|dest|address|port|hostname|length|severity|detail|hint|position|file|line|routine): (?:'[^']*'|-?\d+|undefined),?$)")
_SAYS = re.compile(r"(?:Error\b|Exception\b|\bERR!|\b(?:ECONN\w+|ENOTFOUND|EAI_AGAIN|ETIMEDOUT|EACCES|EROFS|ENOSPC|ENOENT)\b|"
                   r"\b(?:error|fatal|panic|critical|cannot|can't|could not|couldn't|unable|"
                   r"refused|denied|failed|failure|not found|not permitted|missing|invalid|unknown|breaks?|broken|required)\b)", re.I)


_COLOUR = re.compile(r"\x1b\[[0-9;]*m")
_NUMBER = re.compile(r"\d+")
# A line that says of itself that it is no complaint (0.27, R14-216). nginx's own start script says `info: can not modify
# /etc/nginx/conf.d/default.conf (read-only file system?)` at every start with a read-only root, and that was told as the cause,
# "with high confidence", of whatever went wrong with an nginx image afterwards.
_ASIDE = re.compile(r"(?:\S+\s+){0,5}?(?:(?:INFO|DEBUG|NOTICE|TRACE)\b|LOG:\s|[\[(<](?i:info|debug|notice|trace)[\])>]|level=\"?(?i:info|debug|notice|trace)\b)"
                    r"|(?:\S+:\s+)?(?i:info|debug|notice|trace):\s|\[[\d.]+s\]\[(?:warning|info|debug|trace)\b"                # Java's own
                    r"|\{[^\n]{0,400}?\"(?:(?:level|lvl|severity|log\.level)\"\s*:\s*\"(?i:info|debug|notice|trace)|s\"\s*:\s*\"[ID]\d?)\"")    # LOG: PostgreSQL's, "s":"I" MongoDB's


def _first(pat: re.Pattern, text: str) -> re.Match | None:
    """The first match of `pat` in a line that is not only by the way."""
    for m in pat.finditer(text):
        line = text[text.rfind("\n", 0, m.start()) + 1:m.end()]
        if not _ASIDE.match(_PREFIX.sub("", _COLOUR.sub("", line)).lstrip()):
            return m
    return None


_OF = re.compile(r"([A-Za-z0-9_.-]{1,80})\s+\|")                                  # Compose puts "web-1  | " before what shop-production-4be0…-web-1 says
_NAMED = re.compile(r"\bcontainer ([\w.-]+)|\bservice \"([^\"\n]{1,80})\"")


def spoke(logs: str, error: str) -> tuple[list[str], list[str]]:
    """(the log lines of the containers that the error is about, those of the others). A web that ended was explained with what its database had said
    in passing (R14-272)."""
    lines = str(logs or "").splitlines()
    of = [m[1] if (m := _OF.match(x)) else "" for x in lines]
    theirs: set[str] = set()
    for name, part in _NAMED.findall(str(error or "")):
        fits = {o for o in of if o and (o.rpartition("-")[0] == part if part else f"-{name}".endswith(f"-{o}"))}
        theirs |= fits if part else set(sorted(fits, key=len)[-1:])                # app-web-1 before web-1
    return [x for x, o in zip(lines, of) if o in theirs], [x for x, o in zip(lines, of) if o not in theirs]


def about(logs: str, error: str) -> list[str]:
    """The log lines that count for this error: of the containers it names, also when they said nothing, else all."""
    theirs, others = spoke(logs, error)
    return theirs if theirs or _NAMED.search(str(error or "")) and any(map(_OF.match, others)) else others


def kept(logs: str, error: str, most: int = 2000) -> str:
    """The end of the logs, for the record: what the error is about comes last, and is what is left when not all of it fits. The lines that say
    what went wrong are in it in any case: Ruby and Python programs print them above a stack that is longer than that."""
    theirs, others = spoke(logs, error)
    text = "\n".join([*others, *theirs])
    if len(text) <= most:
        return text
    end = text[-most:].partition("\n")[2]                                       # whole lines
    if missing := [raw[:300] for raw, _ in _last(_told(about(logs, error)), 2) if raw[:300] not in end]:
        head = "\n".join([*missing, "..."])
        end = head + "\n" + end[-(most - len(head) - 1):].partition("\n")[2]
    return end or text[-most:]


def _told(raw: list[str], width: int = 300, all_: bool = False) -> list[tuple[str, str]]:
    """[(the log line, what it says without prefix and colour)]: those that say what went wrong; `all_`: all but stack frames."""
    lines: list[tuple[str, str]] = []
    for one in raw:
        said = " ".join(_COLOUR.sub("", _PREFIX.sub("", one)).split())
        if said and not _FRAME.match(said) and (not lines or lines[-1][1] != said[:width]):
            lines.append((one, said[:width]))
    return lines if all_ else [x for x in lines if _SAYS.search(x[1]) and not _ASIDE.match(x[1])]


def _last(lines: list[tuple[str, str]], n: int) -> list[tuple[str, str]]:
    """The last `n` that say something of their own: a program that was started six times says the same six times, at another time of day."""
    out: dict[str, tuple[str, str]] = {}
    for x in reversed(lines):
        out.setdefault(_NUMBER.sub("0", x[1]), x)
        if len(out) == n:
            break
    return [*out.values()][::-1]


def own_words(logs: str, error: str = "", n: int = 2, width: int = 300) -> str:
    """The app's own log (the end of `docker compose logs`) without prefixes and stack frames: the last lines that say
    what went wrong, or its last lines when none does. "" when it said nothing. `error`: only of the containers that it names."""
    lines = about(logs, error)[-400:]
    # the first of the last run of telling lines is the cause; what follows is often its echo
    return " / ".join(x for _, x in _last(_told(lines, width) or _told(lines, width, all_=True), n))


def _peer(text: str, port: int | None) -> dict | None:
    """The other side of a failed connection, when it is not the app itself."""
    for pat in _PEER:
        for m in pat.finditer(text):
            host, there = m["host"], int(m["port"])
            if not _LOOP.match(host):
                return {"at": f"{host}:{there}", "loop": False}
            if port and there != port:
                return {"at": f"{host}:{there}", "loop": True}
    m = _NAME.search(text)
    return {"at": m["host"], "loop": False, "name": True} if m else None


def _around(text: str, start: int, end: int, more: int = 160, most: int = 240) -> str:
    """What stands around a place, in whole lines unless they are very long."""
    a, b = max(0, start - more), end + more
    before, after = text.rfind("\n", max(0, a - most), a), text.find("\n", b, b + most)
    first = before + 1 if before >= 0 or a <= most else a
    return text[first:after if after >= 0 else b + most if len(text) <= b + most else b]


def classify_failure(text: str, app: str = "", env: str = "", *, stage: str = "", port: int | None = None,
                     release: str = "") -> dict:
    """Map raw failure text (error + logs) to an explained, actionable incident class."""
    text = text or ""
    fill = {"app": app, "env": env, "release": (release or "RELEASE")[:12]}

    def out(cls, title, expl, evidence, actions, sure):
        return {"class": cls, "title": title, "explanation": expl, "evidence": evidence.strip(),
                "actions": [a.format(**fill) for a in actions], "confidence": sure}
    pulling = stage in ("pull", "prepare") or not stage and re.match(r"\s*pull\b", text)
    for cls, pat, sure, title, expl, actions in _COMPILED:
        m = _first(pat, text)
        if not m or cls == "registry_off" and not pulling:          # an app may have a port 5000 of its own
            continue
        around = _around(text, m.start(), m.end())
        if cls in NETWORK and not pulling:
            peer = _peer(text, port)
            if peer:
                why = ("In a container this address is the container itself: the app has to use the database's own address "
                       "(a [bind] gives it)." if peer["loop"] else
                       "Its name does not resolve inside the container." if peer.get("name") else
                       "The app reached for it while it started and got no answer: it was down, restarting, or the address is wrong.")
                return out("dependency", f"Something the app needs did not answer: {peer['at']}", why, around,
                           ["pctl service list", "pctl logs {app} {env} -n 200 --release {release}",
                            "pctl deploy {app} {env}  (once it answers)"], "medium")
            if cls == "registry_unreachable" and stage:      # nothing was pulled at this stage
                continue
        return out(cls, title, expl, around, actions, sure)
    if not pulling and (peer := _peer(text, port)):
        return out("dependency", f"Something the app needs did not answer: {peer['at']}",
                   "The app reached for it while it started and got no answer.", text[-600:],
                   ["pctl service list", "pctl deploy {app} {env}  (once it answers)"], "low")
    return out("unknown", "Unclassified failure", "No known pattern matched; read the evidence below.", text[-600:],
               ["pctl logs {app} {env} -n 200 --release {release}"], "low")


def _ours(stage: str, why: str, app: str, env: str, rel: str) -> dict | None:
    """A failure whose reason the platform knows, because it measured, decided or cut something off itself: no pattern is needed."""
    def d(cls, title, said, *actions):
        return {"class": cls, "title": title, "explanation": said, "evidence": why, "confidence": "high", "actions": list(actions)}
    if stage == "canary":
        said = ("It answered a part of the requests and did worse than the release before it; the numbers are in the evidence."
                if why.startswith("regression") else
                "It answered a part of the requests and missed the app's own objective (canary_slo_* in paas.toml)."
                if why.startswith("objective broken") else
                "Its containers stopped being healthy while it answered a part of the requests." if "not healthy" in why else
                "It was ended before its last step, by a person or for another release.")
        return d("canary", "Its canary was taken back", said, f"pctl signals {app} {env}",
                 f"pctl logs {app} {env} -n 200 --release {rel}", f"pctl deploy {app} {env}  (tries the same release again)")
    if stage == "recovery" or stage == "release" and "stopped part way" in why:
        return d("release_command", "Its release command was cut off",
                 "It had started and did not come to its end (the deploy or the server stopped, or it ran out of time or memory). What it "
                 "changed in the database is still there, and the release before it goes on with that. Only a person can tell how far it came.",
                 f"pctl release-step status {app} {env}", f"pctl release-step rerun {app} {env}  (it is run again by the next deploy)",
                 f"pctl release-step done {app} {env}  (its work is complete: the next deploy skips it)")
    if stage == "release" and re.search(r"\bexited 12[67]\b", why):
        m = re.search(r"\bexec (\S{1,80}) failed: No such file|(?:^|: )([\w./@-]{1,80}): (?:command )?not found", why)
        name = f"`{m[1] or m[2]}`" if m else "program"
        return d("release_program", f"The image has no {name}, which its release command starts",
                 "Nothing ran, and the release before it goes on. An image that is built here without a Dockerfile keeps what the release command needs: when the command was "
                 "named after the build, the image is built again within a minute or two and deployed by itself. An image of your own Dockerfile has to bring the program in its "
                 "last stage, and a tool that is among the development packages is left out by `npm ci --omit=dev`.",
                 f"pctl build status {app}  (is a new image on its way?)", "Or install it in the Dockerfile's last stage (a tool of development: move it to dependencies), and push",
                 f"pctl deploy {app} {env}  (tries the same release again)")
    if stage == "health" and "was still at work when the time was over" in why:
        return d("still_starting", "It was still at work when its time was over",
                 "The app, its database included, used a processor until then, and its health check did not succeed yet. A first start often makes the tables, or changes them "
                 "after an update, and that takes minutes on a small server. It was stopped at the end of wait_timeout; what it has done is still in its volumes and its database.",
                 f"Give it longer: wait_timeout in apps/{app}/paas.toml (at most 600 seconds), and more than one processor if the server has them (cpus)",
                 f"pctl deploy {app} {env}  (tries the same release again)", f"pctl logs {app} {env} -n 200 --release {rel}")
    if stage == "proxy-verify" and (m := re.search(r"status=(\d+)", why)) and (known := _reached(app, env, rel, m[1], why)):
        return d(*known)
    if stage == "prepare" and "own rules are gone" in why:
        return d("firewall", "Docker's own rules were gone from this server's firewall",
                 "Without them nobody gets through to the apps, or they are not kept apart. Something emptied the firewall: another firewall that was "
                 "started, `iptables -F`, `nft flush ruleset`. The watchdog brings them back within a minute or two, and the release is tried again by itself.",
                 "pctl doctor  (it says so when they do not come back)", f"pctl deploy {app} {env}  (tries it again now)")
    return None


_NO_ROOM = re.compile(r"no space left on device|\bENOSPC\b", re.I)
_IN_MEMORY = re.compile(r"(?<![\w./-])/(?:tmp|dev/shm)(?=[/\s'\":)]|\Z)")
FORWARDED = "iptables -S DOCKER-USER; nft list chains | grep -E '^table|hook forward'"          # reach.RULES: what stands between the proxy and an app


def _reached(app: str, env: str, rel: str, status: str, why: str) -> tuple | None:
    """(class, title, explanation, *actions) of a release that is healthy inside and did not answer through the proxy (routing.proven)."""
    toml, logs = f"apps/{app}/paas.toml", f"pctl logs {app} {env} -n 200 --release {rel}"
    if "nothing takes a connection" in why:
        m = re.search(r"\(port (\d+)(?:; inside listens ([^)]{0,800}))?\)", why)
        port, inside = m.groups() if m else ("in paas.toml", None)
        itself = f"Let it listen on 0.0.0.0, port {port} (Next.js: HOSTNAME=0.0.0.0; Vite, Flask, uvicorn: --host 0.0.0.0)"
        other = f"Correct port in {toml}: it is where the program listens"
        if not inside:
            says, does = "the program listens for itself only (127.0.0.1, localhost), or at another port", [itself, other]
        elif f"[::]:{port}" in inside.split(", "):
            says, does = f"the program listens at {inside}, which takes IPv6 alone there, and the proxy comes over IPv4", [itself]
        elif any(x.endswith(f":{port}") for x in inside.split(", ")):
            says, does = f"the program listens at {inside}, which is for itself only", [itself]
        else:
            says, does = f"the program listens at {inside}, which is another port", [other]
        return ("not_listening", "Nobody outside its container can connect to the app",
                f"Its health check asks from the inside, and gets an answer. From outside nothing listens at port {port}: {says}.", *does, logs)
    if "takes no more connections" in why:
        return ("stuck", "The app does not take the connections that come in",
                "Its program listens at the right port, and does nothing with what arrives there, from inside its container either: it is busy with its start, or it "
                "hangs. Its health check asks for something else, and is content.",
                f"Let the health check in apps/{app}/compose.yaml ask the app itself, over HTTP: it is waited for then until it answers", logs)
    if "does not arrive" in why or "has no address" in why:
        return ("not_reached", "The proxy does not get through to the app",
                "Its containers are healthy, and no connection to them comes about. It is not the release's fault: a rule of this server's firewall is the "
                "usual reason, and then nobody gets through to the other apps either.",
                "pctl doctor  (it names the apps that nobody gets through to)",
                f"{FORWARDED}  (a DROP or REJECT among the first, or a chain that is not Docker's with policy drop)", f"pctl deploy {app} {env}  (tries it again)")
    if status == "0":
        return ("health_slow", "The app gave the proxy no answer",
                f"It is healthy and takes connections. What the platform asks for through the proxy, health_path of {toml}, had no answer within five "
                "seconds, twenty times in a row.",
                "A health path should not wait for a database or another service", logs)
    if status[0] in "45":
        said, late = f"The proxy asks for health_path of {toml}. The health check of the container asks for something else, and is content with the answer.", ""
        if status in ("502", "503", "504"):                     # routing.NOT_YET
            said += (" A program says this as long as it is not ready, and a proxy inside the app (nginx, for one) as long as what is behind it does not "
                     "answer. A new release that says so is waited for until wait_timeout is over.")
            late = f"If it only needs longer to start, raise wait_timeout in {toml} (at most 600 seconds)"
        return ("health_answer", f"The app answers its health_path with {status}", said,
                *([f"Name a path that the app has, under health_path in {toml}"] if status[0] == "4" else [late] if late else []), logs)
    return None


# what Docker's health check said when it was asked last (rollout.asked_last): (class, pattern, title, explanation, actions)
_ASKED = [
    ("health_program", re.compile(r"(exec: \"[^\"]+\": (?:stat [^:]+: no such file or directory|executable file not found)|exit 12[67]\b)"),
     "The health check's program is not in the image",
     "This says nothing about the app: Docker asks inside the container with the command under `healthcheck` in compose.yaml, and the "
     "image does not have it.",
     ["Name a program the image has (curl, wget, or the app's own) in apps/{app}/compose.yaml",
      "Or give it one, in the Dockerfile's last stage: COPY --from=busybox:stable-musl /bin/wget /bin/wget"]),
    ("not_listening", re.compile(r"; its program listens at (?P<there>[^;]+), not at port (?P<port>\d+)"),
     "The app listens at another port than {port}",
     "{port} is what port in paas.toml says and what the health check asks, and nobody is there: the program listens at {there}. Some images take another "
     "port when they do not run as root (pgAdmin: 8080 for 80).",
     ["Write the port where it listens into apps/{app}/paas.toml (port) and into the health check of apps/{app}/compose.yaml. The import of a Compose "
      "file takes it as well: --port, or Port in Bridge",
      "Or let the program listen at {port}: most have a variable for it, such as PORT", "pctl logs {app} {env} -n 200 --release {release}"]),
    ("health_answer", re.compile(r"(?:returned error: |HTTP/[\d.]+ |HTTP Error |ERROR )(?P<code>[45]\d\d)\b"),
     "The app answers its health check with {code}",
     "It runs and is reached, and says {code} instead of a status below 400. 404: it has no such path. 400 or 403: often a framework that "
     "answers only to its own host names (Django: ALLOWED_HOSTS), and the check asks for 127.0.0.1. 5xx: read what the app said.",
     ["Correct the path under healthcheck in apps/{app}/compose.yaml and health_path in paas.toml, or let the app answer it",
      "pctl logs {app} {env} -n 200 --release {release}"]),
    ("health_slow", re.compile(r"(exceeded timeout|timed out|deadline exceeded)", re.I),
     "The app does not answer its health check in time",
     "It took the connection and gave no answer within the check's timeout.",
     ["A health path should not wait for a database or another service", "pctl logs {app} {env} -n 200 --release {release}"]),
]


def _asked(said: str, app: str, env: str, kw: dict) -> dict | None:
    fill = {"app": app, "env": env, "release": (kw["release"] or "RELEASE")[:12]}
    for cls, pat, title, expl, actions in _ASKED:
        if m := pat.search(said):
            fill.update(m.groupdict())
            return {"class": cls, "title": title.format(**fill), "explanation": expl.format(**fill), "evidence": said, "confidence": "high",
                    "actions": [a.format(**fill) for a in actions]}
    got = classify_failure(said, app, env, **kw)
    return got if got["class"] not in GENERIC else None


def no_room(said: str) -> bool:
    return bool(_NO_ROOM.search(said))


def _folder_full(said: str, free: int | None) -> dict | None:
    """An app that has no space left has seldom filled the server's disk: its /tmp is in memory and small. The path that it names tells, or the room that the
    disk had at that moment (rollout.disk_free). "The server's disk is full" was said of all of them (R14-287)."""
    at = _IN_MEMORY.search(next((ln for ln in said.splitlines() if no_room(ln)), ""))
    if not at and (free is None or free < 1 << 30):
        return None
    where = at[0] if at else "/tmp"
    return {"class": "memory_full", "confidence": "high" if at else "medium",
            "title": f"The app's {where} is full" if at else "One of the app's folders in memory is full",
            "explanation": "/tmp and /dev/shm of a container are in memory here, with room for 64 MB each unless compose.yaml gives them more, and so is every other folder "
                           "under tmpfs there." + (f" The server's disk had {free / 1e9:.0f} GB free." if free else ""),
            "actions": [f'Give it more under its service in apps/{{app}}/compose.yaml: tmpfs: ["{where}:size=512m"]. What is in it counts as memory: raise memory in paas.toml too',
                        "Or let the program use a folder in one of its volumes: many have a setting for it, such as TMPDIR"]}


def _decides(asked: dict | None, rec: dict) -> bool:
    """The app runs, and what its health check says is the whole reason: the check's program is missing, or the app itself refuses
    the request (4xx). What has a cause of its own, which the app's log may name: a 5xx, no answer in time, a 403 (nginx's word for a
    file that it may not read), and an app that ended."""
    return bool(asked) and not _ENDED.search(str(rec.get("error") or "")) and (
        asked["class"] == "health_program" or re.search(r" with 4(?!03)\d\d\Z", asked["title"]) is not None)


def of_record(rec: dict, app: str, env: str, port: int | None = None) -> dict:
    """What a failed or blocked history record says. The app's own log is read before Compose's messages about it, and before
    either what the health check itself said, when that decides."""
    stage, logs = str(rec.get("stage") or ("policy" if rec.get("result") == "blocked" else "")), str(rec.get("logs") or "")
    logs = "\n".join(about(logs, f"{rec.get('error') or ''}\nservice \"{rec.get('service') or ''}\""))
    own = own_words(logs)
    kw = {"stage": stage, "port": port, "release": str(rec.get("release") or "")}
    asked = _asked(str(rec["health"]), app, env, kw) if rec.get("health") else None
    if _decides(asked, rec):
        return {**asked, "own": own}
    if known := _ours(stage, str(rec.get("error") or ""), app, env, str(rec.get("release") or "RELEASE")[:12]):
        return {**known, "own": own}
    got = classify_failure(logs, app, env, **kw) if logs.strip() else {"class": "unknown"}
    if got["class"] in GENERIC:
        why = rec.get("reasons") or ""
        rest = " ".join(str(x) for x in (rec.get("stage"), "; ".join(map(str, why)) if isinstance(why, list) else why, rec.get("error")) if x)
        if rec.get("result") == "blocked":
            rest = "blocked: " + rest
        got = classify_failure(rest, app, env, **kw)
    if got["class"] == "disk_full" and stage not in ("pull", "prepare") and (full := _folder_full(got["evidence"], rec.get("disk_free"))):
        got = {**got, **full, "actions": [a.format(app=app) for a in full["actions"]]}
    if got["class"] in ("health_timeout", "unknown") and asked:      # the check's own last answer; of an app that ended it
        got = asked                                                  # could only say that nobody is there
    if got["class"] == "unknown" and stage == "prepare" and rec.get("error"):       # nothing of the app ran yet: these are the platform's words
        got = {**got, "class": "not_prepared", "title": str(rec["error"])[:300], "confidence": "medium", "actions": [f"pctl deploy {app} {env}  (tries it again now)"],
               "explanation": "This server could not prepare the release: nothing of it was started, and what serves is not touched. It is tried again by itself."}
    if got["class"] in GENERIC and own:
        got = {**got, "title": f"{got['title'] if got['class'] != 'unknown' else 'Failed'}; the app said: {own[:160]}"}
    return {**got, "own": own}
