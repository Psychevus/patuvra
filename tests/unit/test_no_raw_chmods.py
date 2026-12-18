"""No new chmod or chown by name in pctl without a reason (R11-11).

Root changes modes and owners below trees the console broker writes (the state and run trees, the /etc/paas
directories its unit leaves writable). os.chmod(path), os.chown(path), Path.chmod() and the xattr calls follow a link
at the path: up to 0.23 a link the broker left where root did `mkdir(); os.chmod(d, 0o700)` had root chmod its
target, /usr or /etc as well, every minute from the autodeploy timer, and chown it to the proxy's uid at each boot
(edge_up). Below those trees a mode or an owner changes on a descriptor: safefs.ensure_dir and set_file (pctl's
ensure_dir), or fchmod/fchown on a descriptor safefs opened. This test lists every by-name call in pctl/*.py; each
one must be in REVIEWED with the reason it is safe. A new one fails the test until someone has looked at it.
Run: python3 -m unittest discover -s tests/unit -v"""
import ast
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
NAMES = {"chmod", "chown", "lchown", "setxattr", "removexattr"}

TMP = "a directory or file this call made itself (mkdtemp, NamedTemporaryFile) in root's own temporary directory"
ROOT_ONLY = "a root-only path outside the broker's trees"
BUILD = ("the build tree: the broker only reads it (its unit, A-BROKER-UID step 2) and the build VM's user writes only "
         "run/ and cache/, which it cannot replace (the tree's root is root's, 0711)")
BROKER = "the console broker's own process, in its own sandbox: it gains nothing it could not change itself"
OUT = "a destination the operator names on the command line (or root's /root/paas-recovery)"
VOLUME = ("a Docker volume's own mount point or a file root made in it: the container boundary, not the broker's "
          "(listed in docs/threat-model.md, R11-11 residual)")
FD = "on a descriptor (fsetxattr / fremovexattr): os.setxattr and os.removexattr take the descriptor here"

REVIEWED = {
    ("autodeploy.py", "bring_in"): TMP + " (gittrust.tmp_base, never the run tree for root: R8-11)",
    ("brokeraccess.py", "_set"): FD,
    ("builder.py", "_layout"): BUILD,
    ("builder.py", "setup"): BUILD,
    ("builder.py", "install_apparmor"): ROOT_ONLY + " (/etc/apparmor.d)",
    ("builder.py", "ctr_ready"): BUILD,
    ("builder.py", "setup_container"): BUILD,
    ("builder.py", "_vm_build"): BUILD + "; the image file was just written there by safefs.fopen",
    ("builder.py", "_container_build"): BUILD + "; the image file was just written there by safefs.fopen",
    ("builder.py", "build"): BUILD + "; the log was just opened there by safefs.fopen",
    ("composeimport.py", "write_out"): OUT,
    ("console.py", "ig_github_start"): BROKER,
    ("console.py", "_keep_analysis"): BROKER,
    ("export.py", "export"): OUT + "; a new directory, refused when it exists",
    ("fencing.py", "_write"): ROOT_ONLY + " (/etc/paas/keys/standby: hidden from the broker)",
    ("gittrust.py", "ensure_home"): ROOT_ONLY + " (root's git home beside the state tree, never below it: R8-11)",
    ("intake.py", "write_feed"): ROOT_ONLY + " (/var/lib/paas-intake-feed: root writes it, the intake only reads)",
    ("integrations.py", "rekey"): ROOT_ONLY + " (/etc/paas/keys/integrations.moved)",
    ("integrations.py", "github_jwt"): TMP + " (/dev/shm)",
    ("onboarding.py", "_clone"): BROKER + "; its own mkdtemp directory",
    ("openmetrics.py", "write"): ROOT_ONLY + " (/run/paas-metrics, or the operator's textfile directory)",
    ("pctl.py", "sandboxed"): TMP + " (root's /run/paas-parse, R11-10)",
    ("pctl.py", "git"): ROOT_ONLY + " (root's git home: gnupg-empty)",
    ("pctl.py", "recovery_kit"): OUT,
    ("pctl.py", "tunnel_binary"): ROOT_ONLY + " (/usr/local/lib/paas)",
    ("pctl.py", "ingress_binary"): ROOT_ONLY + " (/usr/local/lib/paas)",
    ("safefs.py", "_drop_acls"): FD,
    ("standalone.py", "_make_signer"): ROOT_ONLY + " (the standalone signing key's directory)",
    ("standby.py", "pair"): ROOT_ONLY + " (/etc/paas/keys/standby)",
    ("standby.py", "accept"): ROOT_ONLY + " (/var/lib/paas-standby)",
    ("standby.py", "_sync_archive"): VOLUME,
    ("standby.py", "warm"): VOLUME,
    ("standby.py", "shift_owners"): VOLUME + "; relative to os.fwalk's descriptors, links never followed (chown with "
                                    "follow_symlinks=False, chmod only on what is not a link), at a promotion, before any "
                                    "container mounts the volume (R11-35)",
    ("standby.py", "one"): VOLUME + "; shift_owners' own helper (R11-35)",
    ("supabase.py", "keygen"): TMP,
    ("supabase.py", "write_object"): VOLUME,
    ("vault.py", "save_conf"): ROOT_ONLY + " (/etc/paas/vault.json)",
    ("vault.py", "signer"): ROOT_ONLY + " (/etc/paas/keys/vault_sign: hidden from the broker)",
    ("vault.py", "challenge_create"): OUT,
    ("vault.py", "package"): OUT,
    ("vault_restore.py", "write_kit"): OUT,
    ("wgaccess.py", "_write"): ROOT_ONLY + " (/etc/paas/access, /etc/paas/keys/wg, /root/paas-access, /etc/systemd/system)",
}


def by_name_calls() -> dict:
    out = {}
    for f in sorted((ROOT / "pctl").glob("*.py")):
        tree = ast.parse(f.read_text(), str(f))
        for fn in ast.walk(tree):
            if not isinstance(fn, (ast.FunctionDef, ast.AsyncFunctionDef)):
                continue
            for n in ast.walk(fn):
                if isinstance(n, ast.Call) and isinstance(n.func, ast.Attribute) and n.func.attr in NAMES:
                    out.setdefault((f.name, fn.name), []).append(f"{f.name}:{n.lineno} {ast.unparse(n)[:90]}")
    return out


class NoRawChmods(unittest.TestCase):
    def test_every_chmod_or_chown_by_name_is_reviewed(self):
        new = {k: v for k, v in by_name_calls().items() if k not in REVIEWED}
        self.assertFalse(new, "chmod/chown by name below trees the broker writes follows its links (R11-11): use "
                              "safefs.ensure_dir / set_file (pctl.ensure_dir), or add a reviewed reason:\n  "
                              + "\n  ".join(x for v in new.values() for x in v))

    def test_no_stale_entries(self):
        calls = by_name_calls()
        self.assertFalse([k for k in REVIEWED if k not in calls], "REVIEWED names functions that no longer chmod")


if __name__ == "__main__":
    unittest.main()
