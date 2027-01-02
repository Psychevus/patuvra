"""No new write by name in pctl without a reason (R9-5, B-EXHAUST).

Root runs pctl with every right its unit leaves it, below trees the console broker writes. A write there must go
through safefs (pctl.write_atomic, append_jsonl, open_lock / flocked, safefs.replace_in_dir, dir_lock): a plain
open(path, "w"/"a"), Path.write_text, or os.open with O_CREAT or O_TRUNC but neither O_EXCL nor O_NOFOLLOW follows a
link the broker left there, and waits for ever on a FIFO. This test lists every such call in pctl/*.py; each one
must be in REVIEWED with the reason it is safe. A new one fails the test until someone has looked at it.
Run: python3 -m unittest discover -s tests/unit -v"""
import ast
import re
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]

TMP = "a directory made by mkdtemp or TemporaryDirectory for this call"
CLONE = "a temporary clone in root's own temporary directory (gittrust.tmp_base, R8-11)"
ROOT_ONLY = "a root-only path outside the broker's trees"
BROKER = "the console broker's own process, in its own sandbox: it gains nothing it could not write itself"
INTAKE = "the intake's own account and tree (paas-intake), with a random temporary name"
OUT = "a destination the operator names on the command line"
RANDOM = "a fresh random name opened exclusively"

RELAY = "the account of its own that this service has (paas-names, paas-ports): it writes in its own runtime directory, and reads what root wrote in one that is root's"
SCAN = ROOT_ONLY + " (/var/lib/paas-scan, which the run made and takes away)"

REVIEWED = {
    ("appfiles.py", "propose"): TMP,
    ("egressdns.py", "_keep"): RELAY,
    ("imagescan.py", "unpack"): SCAN,
    ("imagescan.py", "_java"): SCAN,
    ("imagescan.py", "_said"): SCAN,
    ("portrelay.py", "say"): RELAY,
    ("appsettings.py", "_spec"): TMP,
    ("appsettings.py", "commit_and_reconcile"): CLONE + "; links and paths outside it are refused first",
    ("appsettings.py", "hand_over"): OUT,
    ("autodeploy.py", "commit_files"): CLONE,
    ("autodeploy.py", "commit_state"): CLONE,
    ("builder.py", "install_apparmor"): ROOT_ONLY + " (/etc/apparmor.d)",
    ("builder.py", "write_eject"): OUT,
    ("catalog.py", "fetch"): TMP,
    ("composeimport.py", "_answer"): TMP,
    ("composeimport.py", "validate"): TMP,
    ("composeimport.py", "_finish"): CLONE,
    ("console.py", "_keep_analysis"): BROKER,
    ("console.py", "ig_github_start"): BROKER,
    ("envclone.py", "_spec_with"): TMP,
    ("images.py", "_download"): TMP,
    ("forwarding.py", "back"): ROOT_ONLY + " (settings of the kernel under /proc/sys)",
    ("ingress.py", "bound_queues"): ROOT_ONLY + " (a setting of the kernel under /proc/sys)",
    ("integrations.py", "rekey"): ROOT_ONLY + " (/etc/paas/keys/integrations.moved)",
    ("intake.py", "_refresh"): INTAKE,
    ("intake.py", "_write"): INTAKE,
    ("intake.py", "save_blob"): TMP,
    ("intake.py", "upload"): INTAKE,
    ("intake.py", "wake"): INTAKE,
    ("onboarding.py", "_materialise"): TMP,
    ("onboarding.py", "apply"): CLONE,
    ("onboarding.py", "validation"): TMP,
    ("publicname.py", "access_tls"): ROOT_ONLY + " (/etc/.gitignore)",
    ("starter.py", "init_project"): OUT + "; an existing file is refused",
    ("standalone.py", "_make_repo"): TMP,
    ("standby.py", "observe"): ROOT_ONLY + " (/var/lib/paas-standby)",
    ("standby.py", "pair"): ROOT_ONLY + " (/var/lib/paas-standby)",
    ("supabase.py", "write_object"): RANDOM + " (open 'xb')",
    ("terminal.py", "say"): "the null device, in place of a terminal that is gone",
    ("trial.py", "image"): TMP,
    ("vault.py", "challenge_create"): OUT,
    ("vault_restore.py", "cmd_mirror"): OUT,
    ("vault_restore.py", "write_kit"): OUT,
}

WRITE = set("wax+")
SKIP_OPEN_OWNERS = {"os", "tarfile", "gzip", "zipfile", "io", "urllib", "webbrowser"}


def _mode(call: ast.Call, pos: int) -> str:
    if len(call.args) > pos and isinstance(call.args[pos], ast.Constant) and isinstance(call.args[pos].value, str):
        return call.args[pos].value
    for k in call.keywords:
        if k.arg == "mode" and isinstance(k.value, ast.Constant) and isinstance(k.value.value, str):
            return k.value.value
    return "r"


def _names(node) -> set:
    return {n.attr for n in ast.walk(node) if isinstance(n, ast.Attribute)} | \
           {n.id for n in ast.walk(node) if isinstance(n, ast.Name)}


def raw_writes(src: str) -> list[tuple[str, int, str]]:
    """(enclosing function, line, what) for every write by name in a module's source."""
    out, stack = [], []

    class V(ast.NodeVisitor):
        def visit_FunctionDef(self, n):
            stack.append(n.name)
            self.generic_visit(n)
            stack.pop()
        visit_AsyncFunctionDef = visit_FunctionDef

        def visit_Call(self, n):
            fn, where = n.func, (stack[0] if stack else "<module>")
            if isinstance(fn, ast.Name) and fn.id == "open" and WRITE & set(_mode(n, 1)):
                out.append((where, n.lineno, f"open({_mode(n, 1)!r})"))
            elif isinstance(fn, ast.Attribute) and fn.attr == "open":
                owner = fn.value.id if isinstance(fn.value, ast.Name) else None
                if owner == "os" and len(n.args) > 1:
                    fl = _names(n.args[1])
                    if fl & {"O_CREAT", "O_TRUNC", "O_WRONLY", "O_RDWR", "O_APPEND"} and not fl & {"O_EXCL", "O_NOFOLLOW"}:
                        out.append((where, n.lineno, "os.open without O_EXCL or O_NOFOLLOW"))
                elif owner not in SKIP_OPEN_OWNERS and WRITE & set(_mode(n, 0)):
                    out.append((where, n.lineno, f".open({_mode(n, 0)!r})"))
            elif isinstance(fn, ast.Attribute) and fn.attr in ("write_text", "write_bytes"):
                out.append((where, n.lineno, fn.attr))
            self.generic_visit(n)
    V().visit(ast.parse(src))
    return out


class NoRawOpens(unittest.TestCase):
    def test_every_write_by_name_has_been_reviewed(self):
        found = {}
        for f in sorted((ROOT / "pctl").glob("*.py")):
            for where, line, what in raw_writes(f.read_text()):
                found.setdefault((f.name, where), []).append(f"{f.name}:{line} {what} in {where}()")
        new = [x for k, v in sorted(found.items()) if k not in REVIEWED for x in v]
        self.assertEqual(new, [], "writes by name below trees the broker may write: use safefs, or review and "
                                  "add the function to REVIEWED with the reason it is safe")
        stale = sorted(set(REVIEWED) - set(found))
        self.assertEqual(stale, [], "REVIEWED names functions that no longer write by name: remove them")

    def test_no_root_only_reason_names_a_directory_the_broker_writes(self):
        """"Root-only" was the reason given for three writes in directories the broker's unit lets it write
        (/etc/paas/keys/deploy, keys/tunnel, keys/users), and one of them gave root code execution (R11-4). Every path
        a ROOT_ONLY reason names is checked against the unit's ReadWritePaths."""
        unit = (ROOT / "host" / "systemd" / "paas-console-broker.service").read_text()
        rw = [p.lstrip("-") for ln in unit.splitlines() if ln.startswith("ReadWritePaths=")
              for p in ln.split("=", 1)[1].split()]
        self.assertIn("/var/lib/paas", rw)
        bad = []
        for key, why in REVIEWED.items():
            if not why.startswith(ROOT_ONLY):
                continue
            for path in re.findall(r"/[\w./-]+", why[len(ROOT_ONLY):]):
                path = path.rstrip(".,)")
                if any(path == d or path.startswith(d.rstrip("/") + "/") or d.startswith(path.rstrip("/") + "/")
                       for d in rw):
                    bad.append((key, path))
        self.assertEqual(bad, [])

    def test_the_scan_sees_what_it_should(self):
        src = 'import os\ndef a(p):\n    open(p, "w")\n    p.write_text("x")\n' \
              'def b(p):\n    os.open(p, os.O_WRONLY | os.O_CREAT | os.O_TRUNC)\n' \
              'def c(p):\n    os.open(p, os.O_WRONLY | os.O_CREAT | os.O_EXCL)\n    open(p)\n'
        self.assertEqual([(w, k) for w, _, k in raw_writes(src)],
                         [("a", "open('w')"), ("a", "write_text"), ("b", "os.open without O_EXCL or O_NOFOLLOW")])


if __name__ == "__main__":
    unittest.main()
