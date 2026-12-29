"""What stopped a build, in one sentence that names the next step (R14-357).

BuildKit ends with `process "/bin/sh -c npm ci" did not complete successfully: exit code: 1`, and that line was all that Bridge, the message and
`pctl build status` said of a build that failed. The reason stands further up, in the words of a tool that does not know where it runs: "set
POSTGRES_URL" to somebody who has set it, for the app that runs. These are the endings that builds of real repositories had. For any other the last
line stays what is said, and the log has the rest.
"""
from __future__ import annotations

import re

STEP = re.compile(r"^#(\d+) (?:\[[^\]]*\] )?ERROR: ", re.M)           # BuildKit's plain progress: `#15 ERROR: process ...`
AS_USUAL = {"package-lock.json": "npm install", "pnpm-lock.yaml": "pnpm install", "yarn.lock": "yarn install", "bun.lock": "bun install", "uv.lock": "uv lock",
            "poetry.lock": "poetry lock"}
LOCKS = (("package-lock.json", r"npm ci. can only install packages when your package\.json"), ("pnpm-lock.yaml", r"ERR_PNPM_OUTDATED_LOCKFILE"),
         ("yarn.lock", r"Your lockfile needs to be updated|The lockfile would have been (?:modified|created) by this install"),
         ("bun.lock", r"lockfile had changes, but lockfile is frozen"), ("uv.lock", r"The lockfile at .{1,40} needs to be updated"),
         ("poetry.lock", r"pyproject\.toml changed significantly since poetry\.lock"))
NAME = r"([A-Z][A-Z0-9]*_[A-Z0-9_]+)"
VARIABLE = (rf"\b{NAME}(?: environment variable)? (?:is|was) (?:not set|not defined|not provided|required|missing|undefined)", rf"[Ee]nvironment variable not found: {NAME}",
            rf"[Mm]issing (?:required )?(?:environment|env) (?:variable|var)s?:? {NAME}", rf"\b{NAME} not found\. Declare it as envvar",
            r"(?:[Ii]nvalid|[Mm]issing|[Uu]ndefined)(?: required)? environment variables?()")
COMPILER = (r"pg_config executable not found|mysqlclient.{0,80}pkg-config|command '?(?:gcc|g\+\+|cc|x86_64-linux-gnu-gcc)'? failed: No such file|"
            r"No such file or directory: '(?:gcc|g\+\+|cc|c\+\+|make)'|Unknown compiler\(s\)|gyp ERR! find Python|gyp ERR! stack Error: not found: make")
GIT = r"spawn git ENOENT|Couldn't find the binary git|not found: git\b|ENOENT: no such file or directory, posix_spawn 'git'|Cannot find command 'git'|git: (?:command )?not found|No such file or directory: 'git'|error looking up git"
NO_KEY = r"Could not read from remote repository|could not read Username for|Permission denied \(publickey\)|Host key verification failed"
NO_LOGIN = r"npm error code E40[13]\b|ERR_PNPM_FETCH_40[13]\b|\b401 (?:Client Error: )?Unauthorized\b|Request failed \\?\"40[13] "
DATABASE = (r"Can't reach database server at|\bconnect ECONNREFUSED [\w.:\[\]]{1,60}:(?:5432|5433|3306|27017)\b|\bnone\.invalid\b|could not translate host name|"
            r"Is the server running (?:on|locally)|Can't connect to MySQL server|(?:PostgresError|DatabaseError|OperationalError)\b[^\n]{0,80}\bconnect")
RUST = r"can't find Rust compiler|Rust not found, installing|requires Rust"


def _of_step(log: str) -> str:
    """What the step wrote that failed. BuildKit runs others beside it, and what one of those prints is no reason."""
    failed = STEP.search(log)
    if not failed:
        return log[-20000:]
    return "\n".join(re.findall(rf"^#{failed[1]} [\d.]+ (.*)", log, re.M))


def stand_in(name: str) -> str:
    """A value that has the form of what such a variable holds, and leads nowhere (.invalid is no domain, RFC 2606)."""
    kind = "postgresql" if re.search(r"DATABASE|POSTGRES|PG", name) else "redis" if "REDIS" in name else "https"
    return f"{kind}://none.invalid/none" if re.search(r"_(?:URL|URI|DSN)$", name) else "none"


def says(log: str, recipe: bool) -> str:
    """The sentence, or "" where the log has none of these endings. `recipe`: built without a Dockerfile of the repository's own."""
    text = _of_step(log)
    for lock, pattern in LOCKS:
        if re.search(pattern, text):
            named = "pyproject.toml" if lock in ("uv.lock", "poetry.lock") else "package.json"
            return f"{lock} is older than {named}: run `{AS_USUAL[lock]}` on your own machine and commit {lock}"
    if re.search(COMPILER, text):
        return "a package has to be compiled, and the image has no compiler: " + (
            "set compiler = true under [autodeploy.recipe], or take a version of the package that is ready made" if recipe else "install one in the Dockerfile before this step")
    if re.search(GIT, text):
        return "a package comes from Git, and the image has no git: " + ("set compiler = true under [autodeploy.recipe]" if recipe else "install it in the Dockerfile before this step")
    if re.search(NO_KEY, text):
        return "a package comes from a Git repository that wants a login, and a build has none: publish it as a package, commit it, or build the image in your CI"
    if re.search(NO_LOGIN, text):
        return "a package registry wants a login, and a build is given none of the app's secrets: commit the package, or build the image in your CI"
    if re.search(RUST, text):
        return "a package is not ready made for this Python and wants a Rust compiler: take a newer version of it, or name an older Python in .python-version"
    if "JavaScript heap out of memory" in text:
        return "Node ran into its own memory limit: set NODE_OPTIONS=--max-old-space-size=3072 for the build" + (
            ", for example build_command = \"NODE_OPTIONS=--max-old-space-size=3072 npm run build\" under [autodeploy.recipe]" if recipe else " step in the Dockerfile")
    if re.search(r"exit code: 137\b", log):
        return "the build needed more memory than it may have (build_vm_memory_mb, or build_container_memory_mb for builds in a container)"
    if re.search(DATABASE, text):
        return ("the build asks the app's database, and a build reaches none: let such a page be made when somebody asks for it "
                "(Next.js: export const dynamic = \"force-dynamic\"), or build the image in your CI")
    for pattern in VARIABLE:
        found = re.search(pattern, text)
        if found:
            asks, given = (f"the build asks for {found[1]}", f"{found[1]}={stand_in(found[1])}") if found[1] else ("the build asks for environment variables", "NAME=none")
            return f"{asks}, and a build is given none of the app's secrets. Where any value will do: " + (
                f"build_command = \"{given} npm run build\" under [autodeploy.recipe]" if recipe else f"RUN {given} ... in the Dockerfile")
    unknown = re.search(r"(?:getaddrinfo (?:ENOTFOUND|EAI_AGAIN)|Could not resolve host:?|Temporary failure in name resolution[^\n]{0,80}?|dial tcp: lookup) ([A-Za-z0-9.-]+\.[a-z]{2,})", text)
    return f"the build could not reach {unknown[1]}" if unknown else ""
