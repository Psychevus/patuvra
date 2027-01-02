#!/usr/bin/python3 -I
"""The one file every installed command starts from: /usr/local/sbin/pctl and the scripts units run directly
(the console front, the route watcher, the image intake, the metrics export, the log relay, the name server) are links to it (host/bootstrap.sh).

Why a launcher (docs/footprint.md, "Starting from bytecode"): Python never caches the bytecode of the file it is
asked to run, only of the modules that file imports. Up to 0.22.0 the links pointed at the modules themselves, so
every start compiled them from source: pctl.py (6,000+ lines) on each command and each timer run, console.py on
each start of the front. Compiling costs CPU and leaves its working memory behind in the process: measured on
one machine, `pctl version` peaked at 42.7 MB and took 0.18 s of CPU compiled (0.22.0), 22.7 MB and 0.11 s from
bytecode; the console front and broker held 56.6 MB compiled, 30.6 MB from bytecode, the Docker guard and hostctl
68.4 and 28.2 MB (Python 3.13, release/evidence/apex3/startup-sandbox.json). This file is a few lines, so compiling it costs nothing, and the module it
names is loaded from its cached bytecode (installed by host/bootstrap.sh, `compileall --invalidation-mode
checked-hash`: Python checks each cached file against its source's hash before using it).

What each command may import does not change: the module is loaded from its own file without adding the library
directory to sys.path, so the unprivileged front, intake and metrics export still see the standard library alone
(tests/unit/test_entry_points.py) and, where it is named here, the files that need no more than that
(NEEDS); pctl adds its directory itself, as before. The module is registered under
its own name, so `import pctl` anywhere in the run is this same module and never a second copy.
"""
import importlib.util
import os
import sys

# link name -> the module it runs; the module's main(argv) is the command
COMMANDS = {
    "pctl": "pctl",
    "paas-console-front": "console",
    "paas-routewatch": "routewatch",
    "paas-intake": "intake",
    "paas-metrics-export": "openmetrics",
    "paas-logrelay": "logrelay",
    "paas-names": "egressdns",
    "paas-ports": "portrelay",
}
NEEDS = {"console": ("arrivals",), "intake": ("arrivals", "machine", "signatures"), "logrelay": ("logshare",), "egressdns": ("egressrule", "unittime"), "portrelay": ("portrule", "unittime")}      # what strangers send slowly; RS256

SYSTEM = ("/usr/local/sbin", "/usr/local/bin", "/usr/sbin", "/usr/bin", "/sbin", "/bin")


def load(name: str, lib: str):
    for need in NEEDS.get(name, ()):
        if need not in sys.modules:
            load(need, lib)
    path = os.path.join(lib, name + ".py")
    spec = importlib.util.spec_from_file_location(name, path)
    if spec is None or spec.loader is None:
        raise ImportError(f"cannot load {path}")
    mod = importlib.util.module_from_spec(spec)
    sys.modules[name] = mod          # before it runs: `import <name>` inside it, or later, finds this one
    try:
        spec.loader.exec_module(mod)
    except BaseException:
        sys.modules.pop(name, None)
        raise
    return mod


def main() -> int:
    called = os.path.basename(sys.argv[0])
    name = COMMANDS.get(called)
    if name is None:
        sys.stderr.write(f"{called}: not a command of this platform (run one of: {', '.join(sorted(COMMANDS))})\n")
        return 2
    # the same for whoever calls. Programs answer in the caller's language: on a server that speaks German a firewall that is on was "not active", every
    # hour again (R14-322); and after `su` on Debian ufw, nft and sshd are in no directory of root's PATH (R14-323)
    os.environ["LC_ALL"] = "C.UTF-8"
    os.environ.pop("LANGUAGE", None)
    path = [d for d in os.environ.get("PATH", "").split(":") if d.startswith("/")]
    os.environ["PATH"] = ":".join([*path, *(d for d in SYSTEM if d not in path)])
    # and this server's Docker. In a shell that names another one (a rootless Docker's or a remote one's DOCKER_HOST, a context) a deploy started the
    # release there and said "deployed", while this server went on with the one before (R14-329). Bridge's broker has the socket named, which is
    # the Docker guard's in its unit; whose sign-ins to registries count is the caller's to say
    for k in [k for k in os.environ if k.startswith(("DOCKER_", "COMPOSE_")) and k != "DOCKER_CONFIG"]:
        if os.environ[k] != "unix:///run/docker.sock":
            del os.environ[k]
    os.environ["DOCKER_CONTEXT"] = "default"
    # and what it starts does not speak for it: each of systemd's own programs tells the unit how it ended, and the unit writes a warning for each,
    # five a minute. Only unittime.allow speaks to it (R14-338)
    if "NOTIFY_SOCKET" in os.environ:
        os.environ["PAAS_NOTIFY_SOCKET"] = os.environ.pop("NOTIFY_SOCKET")
    lib = os.path.dirname(os.path.realpath(__file__))
    return load(name, lib).main(sys.argv[1:])


if __name__ == "__main__":
    sys.exit(main())
