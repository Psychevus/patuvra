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

SCAN = ROOT_ONLY + " (/var/lib/paas-scan, which the run made and takes away; the scanner, nobody, has to read it)"

REVIEWED = {
    ("openrepo.py", "_own"): "below the descriptor of a directory that a restore fills before anything runs in it; no link is followed",
    ("openrepo.py", "add"): "a fifo or a device that was made a line before, below the descriptor of a directory that a restore fills before anything runs in it",
    ("openrepo.py", "meta"): FD,
    ("standstill.py", "_as"): FD,
    ("standstill.py", "_one"): "below the descriptor of a copy in a directory of root's own (0700): no app reaches it to put a link there",
    ("imagescan.py", "unpack"): SCAN,
    ("imagescan.py", "_java"): SCAN,
    ("imagescan.py", "look"): SCAN,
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
    ("console.py", "ig_github_start"): BROKER,
    ("console.py", "_keep_analysis"): BROKER,
    ("export.py", "export"): OUT + "; a new directory, refused when it exists",
    ("gittrust.py", "ensure_home"): ROOT_ONLY + " (root's git home beside the state tree, never below it: R8-11)",
    ("integrations.py", "rekey"): ROOT_ONLY + " (/etc/paas/keys/integrations.moved)",
    ("integrations.py", "github_jwt"): TMP + " (/dev/shm)",
    ("newvolumes.py", "own"): VOLUME + "; relative to os.fwalk's descriptors, links never followed, before any container of "
                             "the app has mounted the volume",
    ("newvolumes.py", "one"): VOLUME + "; own's helper",
    ("onboarding.py", "_clone"): BROKER + "; its own mkdtemp directory",
    ("livecopy.py", "_named"): ROOT_ONLY + " (a folder it just made beside a volume's _data, for other names of the store's files)",
    ("signers.py", "git"): ROOT_ONLY + " (root's git home: gnupg-empty)",
    ("recoverykit.py", "create"): OUT,
    ("safefs.py", "_drop_acls"): FD,
    ("sqlitecopy.py", "_child"): ROOT_ONLY + " (a new directory in root's ledger, handed to the owner of one file)",
    ("standalone.py", "_make_signer"): ROOT_ONLY + " (the standalone signing key, which ssh-keygen just made)",
    ("standby.py", "pair"): ROOT_ONLY + " (/etc/paas/keys/standby)",
    ("standby.py", "accept"): ROOT_ONLY + " (/var/lib/paas-standby)",
    ("standby.py", "_own_archive"): VOLUME + "; the directory Docker made for it, which is not the container's to replace",
    ("formerdata.py", "_move"): VOLUME + "; the directory Docker made for it, before any container has it: the owner and mode of the one its files come from",
    ("standby.py", "build_copy"): VOLUME + "; the same, before the engine starts",
    ("succession.py", "renumber"): VOLUME + "; and the platform's own trees, before anything of the restored or promoted server runs: "
                                   "relative to os.fwalk's descriptors, links never followed (DR-05, R11-35)",
    ("succession.py", "one"): VOLUME + "; renumber's own helper",
    ("succession.py", "named"): VOLUME + "; renumber's own helper: a name below the descriptor of its directory, no link followed",
    ("supabase.py", "keygen"): TMP,
    ("supabase.py", "write_object"): FD,
    ("vault.py", "signer"): ROOT_ONLY + " (/etc/paas/keys/vault_sign: hidden from the broker)",
    ("vault.py", "challenge_create"): OUT,
    ("vault.py", "package"): OUT,
    ("vault_restore.py", "write_kit"): OUT,
    ("trial.py", "image"): TMP,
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
