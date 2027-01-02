"""No new read by name in pctl without a reason (R11-12).

Root reads its state below trees the console broker writes. Path.read_text(), read_bytes() and open(path) follow a
link at the path: up to 0.23 a link the broker left at a state file made root read a file the broker cannot read and,
where root writes back what it read (the autodeploy record after an error), copy it into the state tree. Reads go
through safefs (read_text, read_bytes, ropen, read_bounded, and pctl.read_json / read_text built on them): below the
registered trees they refuse a link, a FIFO and a device; elsewhere they read as before. This test lists every read
by name left in pctl/*.py; each must be in REVIEWED with the reason it is safe.
Run: python3 -m unittest discover -s tests/unit -v"""
import ast
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
MODULES = {"pctl", "safefs"}           # pctl.read_text and safefs.read_text are the safe ones

BROKER = ("the console broker's own process (Bridge's API): it reads what it can read itself; once it is not root "
          "(A-BROKER-UID step 3b) a link it follows reaches nothing it could not open")
FRONT = "the unprivileged console front or the broker: console.py imports the standard library alone (R9-8)"
INTAKE = "the intake's own account and tree (paas-intake); it imports the standard library alone (R9-8)"
METRICS = "the metrics export's own account, serving its own textfile directory; standard library alone (R9-8)"
KIT = "vault_restore.py runs on the owner's machine from the recovery kit, with no pctl beside it"

SETUP = "run by the installer and the upgrade before pctl is there (standard library alone): root's own files in /etc, and what the installer wrote"
RELAY = "the account of its own that this service has (paas-names, paas-ports): it writes in its own runtime directory, and reads what root wrote in one that is root's"

REVIEWED = {
    ("openrepo.py", "_member"): "O_NOFOLLOW; a copy that root's sqlitecopy made in the export's own directory (0700)",
    ("openrepo.py", "store_images"): "O_NOFOLLOW; the registry's own files, whose contents are compared with the digest they are called after",
    ("egressdns.py", "resolvers"): RELAY + "; /etc/resolv.conf",
    ("egressdns.py", "held"): RELAY,
    ("egressdns.py", "__init__"): RELAY,
    ("egressdns.py", "look"): RELAY,
    ("portrelay.py", "read"): RELAY,
    ("console.py", "_analysis"): BROKER,
    ("console.py", "_http_handler"): FRONT + "; its own packaged assets",
    ("console.py", "asset_version"): FRONT + "; its own packaged assets",
    ("console.py", "build_log"): BROKER,
    ("console.py", "check_token"): FRONT,
    ("console.py", "do_GET"): FRONT + "; its own packaged assets",
    ("console.py", "ig_github_finish"): BROKER,
    ("console.py", "list_tokens"): FRONT,
    ("console.py", "machine"): BROKER,
    ("console.py", "platform_settings"): BROKER,
    ("console.py", "platform_settings_apply"): BROKER + "; `pctl config set` reads the file again as root",
    ("console.py", "platform_settings_propose"): BROKER,
    ("console.py", "services"): BROKER,
    ("dockerconf.py", "_entries"): SETUP + "; apt's own files below /etc",
    ("dockerconf.py", "_remapped"): SETUP,
    ("dockerconf.py", "holds"): SETUP + "; Docker's own directory, which only root enters",
    ("dockerconf.py", "main"): SETUP,
    ("buildaway.py", "stop"): "the kernel's own text about a process",
    ("builder.py", "_said"): "the log that is open already, by its descriptor",
    ("dockerguard.py", "outdated"): "the kernel's own list of what this process has mapped",
    ("intake.py", "__init__"): INTAKE,
    ("intake.py", "_published"): INTAKE + "; root's feed, which only root writes",
    ("intake.py", "_read"): INTAKE,
    ("intake.py", "commit"): INTAKE,
    ("openmetrics.py", "serve"): METRICS,
    ("stateformat.py", "main"): "its own release's pctl.py, in the directory root installed; standard library alone, so "
                                "that it runs before anything else of the release",
    ("vault_restore.py", "cmd_mirror"): KIT,
    ("vault_restore.py", "finish"): KIT,
    ("vault_restore.py", "scan_folder"): KIT,
}


def by_name_reads() -> dict:
    out = {}
    for f in sorted((ROOT / "pctl").glob("*.py")):
        tree = ast.parse(f.read_text(), str(f))
        for fn in ast.walk(tree):
            if not isinstance(fn, (ast.FunctionDef, ast.AsyncFunctionDef)):
                continue
            for n in ast.walk(fn):
                hit = False
                if isinstance(n, ast.Call) and isinstance(n.func, ast.Attribute) and n.func.attr in ("read_text", "read_bytes"):
                    of = ast.unparse(n.func.value)      # `p` is the platform where a function takes it first (def f(p, ctx, …))
                    hit = of not in MODULES and not (of == "p" and [a.arg for a in fn.args.args[:2]] == ["p", "ctx"])
                elif isinstance(n, ast.Call) and isinstance(n.func, ast.Name) and n.func.id == "open":
                    mode = n.args[1] if len(n.args) > 1 else next((k.value for k in n.keywords if k.arg == "mode"), None)
                    m = mode.value if isinstance(mode, ast.Constant) else ("r" if mode is None else "?")
                    hit = "r" in str(m) and "+" not in str(m)
                if hit:
                    out.setdefault((f.name, fn.name), []).append(f"{f.name}:{n.lineno} {ast.unparse(n)[:90]}")
    return out


class NoRawReads(unittest.TestCase):
    def test_every_read_by_name_is_reviewed(self):
        new = {k: v for k, v in by_name_reads().items() if k not in REVIEWED}
        self.assertFalse(new, "a read by name below trees the broker writes follows its links (R11-12): use "
                              "safefs.read_text / read_bytes / ropen, or add a reviewed reason:\n  "
                              + "\n  ".join(x for v in new.values() for x in v))

    def test_no_stale_entries(self):
        reads = by_name_reads()
        self.assertFalse([k for k in REVIEWED if k not in reads], "REVIEWED names functions that no longer read")


if __name__ == "__main__":
    unittest.main()
