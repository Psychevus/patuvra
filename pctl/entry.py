#!/usr/bin/python3 -I
"""The one file every installed command starts from: /usr/local/sbin/pctl and the four scripts units run directly
(the console front, the route watcher, the image intake, the metrics export) are links to it (host/bootstrap.sh).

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
(R9-8, tests/unit/test_entry_points.py); pctl adds its directory itself, as before. The module is registered under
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
}


def load(name: str, lib: str):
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
    lib = os.path.dirname(os.path.realpath(__file__))
    return load(name, lib).main(sys.argv[1:])


if __name__ == "__main__":
    sys.exit(main())
