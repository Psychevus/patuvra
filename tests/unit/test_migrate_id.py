"""host/migrate-id.sh: an installation made under one install-path identifier moves to another and back.

Runs against a fake root (PAAS_MIGRATE_ROOT); in that mode the script edits passwd instead of calling usermod and
skips sshd -t, visudo and systemctl, which the VM rehearsal covers on a real host.
"""
import hashlib
import os
import subprocess
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
SCRIPT = ROOT / "host" / "migrate-id.sh"


def tree(root: Path) -> dict:
    out = {}
    for p in sorted(root.rglob("*")):
        rel = str(p.relative_to(root))
        if rel.startswith("var/lib/paas"):   # where the copies are kept
            continue
        if p.is_symlink():
            out[rel] = "-> " + os.readlink(p)
        elif p.is_file():
            out[rel] = hashlib.sha256(p.read_bytes()).hexdigest()[:12]
        else:
            out[rel] = "dir"
    return out


class MigrateId(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        r = self.r = Path(self.tmp.name)
        old = "oldname"

        def put(rel, text, mode=0o644):
            p = r / rel
            p.parent.mkdir(parents=True, exist_ok=True)
            p.write_text(text)
            p.chmod(mode)

        put(f"usr/local/lib/{old}/pctl.py", "print('pctl')\n", 0o755)
        put(f"usr/local/lib/{old}/maintenance.sh", "#!/bin/sh\n", 0o755)
        put(f"usr/local/share/{old}/console/index.html", "<!doctype html>\n")
        (r / "usr/local/sbin").mkdir(parents=True)
        os.symlink(f"/usr/local/lib/{old}/pctl.py", r / "usr/local/sbin/pctl")
        os.symlink("/usr/bin/true", r / "usr/local/sbin/other")
        unit = (ROOT / "host/systemd/paas-maintenance.service").read_text().replace("/patuvra/", f"/{old}/")
        put("etc/systemd/system/paas-maintenance.service", unit)
        put("etc/systemd/system/paas-reconcile.service", "[Service]\nExecStart=/usr/local/sbin/pctl reconcile\n")
        put("etc/passwd", f"root:x:0:0:root:/root:/bin/bash\n{old}-agent:x:998:998::/var/lib/{old}-agent:/bin/bash\n")
        put(f"var/lib/{old}-agent/.profile", "# agent\n")
        put(f"etc/ssh/{old}/{old}-agent.keys", "ssh-ed25519 AAAA agent\n", 0o644)
        ssh = ROOT / "host/files/ssh"
        put(f"etc/ssh/sshd_config.d/01-{old}-auth.conf", (ssh / "01-patuvra-auth.conf").read_text(), 0o600)
        put(f"etc/ssh/sshd_config.d/10-{old}-agent.conf",
            (ssh / "10-patuvra-agent.conf").read_text().replace("patuvra", old), 0o600)
        put(f"etc/sudoers.d/{old}", (ROOT / "host/files/sudoers-patuvra").read_text(), 0o440)
        put(f"etc/audit/rules.d/50-{old}.rules",
            (ROOT / "host/files/audit/50-patuvra.rules").read_text().replace("patuvra", old), 0o640)
        put("etc/paas/platform.toml", 'instance_name = "Patuvra"\n')

    def tearDown(self):
        self.tmp.cleanup()

    def run_it(self, *args, ok=True):
        env = dict(os.environ, PAAS_MIGRATE_ROOT=str(self.r))
        p = subprocess.run(["bash", str(SCRIPT), *args], env=env, capture_output=True, text=True, timeout=60)
        if ok:
            self.assertEqual(p.returncode, 0, p.stdout + p.stderr)
        return p

    def test_plan_changes_nothing_and_names_every_move(self):
        before = tree(self.r)
        out = self.run_it("oldname", "patuvra").stdout
        self.assertEqual(tree(self.r), before)
        for want in ("usr/local/lib/oldname -> ", "usr/local/sbin/pctl -> /usr/local/lib/patuvra/pctl.py",
                     "paas-maintenance.service (paths)", "oldname-agent -> patuvra-agent", "01-patuvra-auth.conf",
                     "10-patuvra-agent.conf", "sudoers.d/oldname ->", "50-patuvra.rules", "Nothing was changed"):
            self.assertIn(want, out)
        self.assertNotIn("paas-reconcile", out)
        self.assertNotIn("sbin/other", out)

    def test_apply_moves_everything_and_back_restores_it(self):
        before = tree(self.r)
        out = self.run_it("oldname", "patuvra", "--apply").stdout
        r = self.r
        self.assertIn("done", out)
        self.assertFalse((r / "usr/local/lib/oldname").exists())
        self.assertTrue((r / "usr/local/lib/patuvra/pctl.py").is_file())
        self.assertTrue((r / "usr/local/share/patuvra/console/index.html").is_file())
        self.assertEqual(os.readlink(r / "usr/local/sbin/pctl"), "/usr/local/lib/patuvra/pctl.py")
        self.assertEqual(os.readlink(r / "usr/local/sbin/other"), "/usr/bin/true")
        self.assertIn("/usr/local/lib/patuvra/maintenance.sh", (r / "etc/systemd/system/paas-maintenance.service").read_text())
        passwd = (r / "etc/passwd").read_text()
        self.assertIn("patuvra-agent:x:998:998::/var/lib/patuvra-agent:", passwd)
        self.assertNotIn("oldname", passwd)
        self.assertTrue((r / "var/lib/patuvra-agent/.profile").is_file())
        self.assertTrue((r / "etc/ssh/patuvra/patuvra-agent.keys").is_file())
        agent = (r / "etc/ssh/sshd_config.d/10-patuvra-agent.conf").read_text()
        self.assertIn("Match User patuvra-agent", agent)
        self.assertIn("/etc/ssh/patuvra/%u.keys", agent)
        self.assertNotIn("oldname", agent)
        self.assertEqual((r / "etc/ssh/sshd_config.d/10-patuvra-agent.conf").stat().st_mode & 0o777, 0o600)
        self.assertTrue((r / "etc/ssh/sshd_config.d/01-patuvra-auth.conf").is_file())
        self.assertFalse(list((r / "etc/ssh/sshd_config.d").glob("*oldname*")))
        self.assertEqual((r / "etc/sudoers.d/patuvra").stat().st_mode & 0o777, 0o440)
        self.assertFalse((r / "etc/sudoers.d/oldname").exists())
        rules = (r / "etc/audit/rules.d/50-patuvra.rules").read_text()
        self.assertIn("-w /usr/local/lib/patuvra/ -p wa -k patuvra", rules)
        self.assertNotIn("oldname", rules)
        kept = list((r / "var/lib/paas/upgrades").glob("*-migrate-id-oldname-patuvra.tgz"))
        self.assertEqual(len(kept), 1)
        self.assertEqual(kept[0].stat().st_mode & 0o777, 0o600)
        # a second run finds nothing to do; the way back gives the same tree as before
        self.assertIn("nothing to do", self.run_it("oldname", "patuvra", "--apply").stdout)
        self.run_it("oldname", "patuvra", "--back", "--apply")
        self.assertEqual(tree(self.r), before)

    def test_half_done_state_is_refused(self):
        (self.r / "usr/local/lib/patuvra").mkdir(parents=True)
        p = self.run_it("oldname", "patuvra", "--apply", ok=False)
        self.assertNotEqual(p.returncode, 0)
        self.assertIn("both", p.stderr)
        self.assertTrue((self.r / "usr/local/lib/oldname/pctl.py").is_file())

    def test_bad_identifiers_are_refused(self):
        for args in (("Oldname", "patuvra"), ("oldname", "../x"), ("patuvra", "patuvra")):
            self.assertNotEqual(self.run_it(*args, ok=False).returncode, 0, args)


if __name__ == "__main__":
    unittest.main()
