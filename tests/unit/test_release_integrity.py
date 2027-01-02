"""R11-18 / B-SPECS: root uses a stored release only if it is the one its id names.

A release directory lives in the state tree, which the console broker writes. Up to 0.23.0 root re-checked a stored
release's Compose file and environment against policy but took its meta as found: a broker taken over that edited a
release's bindings had root, at the next rollback, boot or watchdog revive, run ALTER ROLE <the named role> PASSWORD
and hand that role's credentials to the app (the PostgreSQL superuser's, another app's role), and decrypt them into
the app's files at every boot. A release id is the digest of what the release is, so a stored release is checked
against its own id; what the id cannot cover (a release made up whole, consistent with itself) is checked against
what the renderer always derives (each binding's role is the environment's own).

The tests marked VULN fail on 004c876 (0.23.0): there root uses the edited release. Those marked FIX fail there too,
for what the fix adds beside the refusal: a spec naming another Compose project is refused at once (0.23.0 made it a
violation, which stage_release then refused), the doctor reports a refused running release, and a refused release
counts as binding its service (a delete's check fails closed). The controls pass on both; the classes that test the
fix's own parts skip on a tree without it.
"""
import ast
import hashlib
import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "pctl"))
import storedrelease  # noqa: E402
import pctl  # noqa: E402
import canary  # noqa: E402

FIXED = hasattr(pctl, "stored_release_problems")
CT = b"age-encryption.org/v1\n-> X25519 fake\nciphertext of the app's secrets\n"


def rid_of(spec: dict) -> str:
    """A release id as build_spec computes it (written out here, so it runs on a tree without pctl.id_of)."""
    identity = {k: v for k, v in spec.items() if k not in ("release", "project", "violations") and not k.startswith("_")}
    return hashlib.sha256(pctl.canonical(identity).encode()).hexdigest()


def a_release(app="shop", env="production", **meta) -> dict:
    envc = {**pctl.ENV_DEFAULTS, "hosts": [f"{app}.x.test"], "_env": env, "preview": False, "secrets_for": []}
    spec = {"render": pctl.RENDER_VERSION, "app": app, "env": env, "env_config": envc,
            "secrets_sha256": hashlib.sha256(CT).hexdigest(),
            "meta": {"route_service": "web", "port": 8080, "health_path": "/", "backup_volumes": [],
                     "bindings": {"DATABASE_URL": {"service": "pg", "kind": "postgres", "inject": "file",
                                                   "database": f"{app}_{env}", "role": f"{app}_{env}"}}, **meta},
            "compose": {"services": {"web": {"image": "ghcr.io/acme/shop@sha256:" + "1" * 64}}}}
    rid = rid_of(spec)
    return {**spec, "release": rid, "project": f"{app}-{env}-{rid[:12]}"}


class Base(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        t = Path(self.tmp.name)
        conf = t / "platform.toml"
        conf.write_text(f'[platform]\nstate_dir = "{t}/state"\nrun_dir = "{t}/run"\nrepo_dir = "{t}/repo"\n'
                        f'ledger_dir = "{t}/ledger"\ndomain = "x.test"\n')
        os.environ.pop("PAAS_SANDBOXED", None)
        self.ctx = pctl.Ctx(conf)
        self.events = []
        self.ctx.event = lambda kind, **kv: self.events.append((kind, kv))
        self.spec = a_release()
        self.rid = self.spec["release"]
        self.write(self.spec, CT)
        edir = self.ctx.env_dir("shop", "production")
        (edir / "active.json").write_text(json.dumps({"release": self.rid, "project": self.spec["project"],
                                                      "since": pctl.iso(pctl.now() - 3600)}))
        patch = mock.patch.object(pctl, "check_policy", lambda *a, **k: [])    # the policy is not what is tested
        patch.start()
        self.addCleanup(patch.stop)

    def tearDown(self):
        getattr(pctl, "_UNTRUSTED_TREES", {}).clear()
        self.tmp.cleanup()

    def write(self, spec, ct=None):
        rdir = self.ctx.release_dir(spec["app"], spec["env"], spec["release"])
        rdir.mkdir(parents=True, exist_ok=True)
        (rdir / "spec.json").write_text(json.dumps(spec, indent=2))
        (rdir / "compose.json").write_text(json.dumps(spec["compose"]))
        if ct is not None:
            (rdir / "secrets.env.age").write_bytes(ct)
        return rdir

    def edit(self, change, rid=None):
        """What a broker taken over does: edits the stored spec in place."""
        rid = rid or self.rid
        p = self.ctx.release_dir("shop", "production", rid) / "spec.json"
        spec = json.loads(p.read_text())
        change(spec)
        p.write_text(json.dumps(spec, indent=2))

    def assertRefused(self, why=None):
        with self.assertRaises(pctl.PctlError) as cm:
            got = pctl.load_release(self.ctx, "shop", "production", self.rid)
            self.fail(f"the edited release was used: bindings {got['meta'].get('bindings')}")
        self.assertIn("is refused", str(cm.exception))
        if why:
            self.assertIn(why, str(cm.exception))
        self.assertIn("release.refused", [k for k, _ in self.events])


class WhatRootTakes(Base):
    def test_control_a_release_as_root_wrote_it_is_used(self):
        got = pctl.load_release(self.ctx, "shop", "production", self.rid)
        self.assertEqual(got["meta"]["bindings"]["DATABASE_URL"]["role"], "shop_production")
        self.assertEqual(got["_secrets_ct"], CT)

    def test_control_the_ids_written_by_build_spec_are_the_ones_checked(self):
        self.assertEqual(rid_of(self.spec), self.rid)
        if FIXED:
            self.assertEqual(pctl.id_of(self.spec), self.rid)

    def test_VULN_a_binding_edited_to_the_superuser_is_refused(self):
        self.edit(lambda s: s["meta"]["bindings"]["DATABASE_URL"].update(role="postgres"))
        self.assertRefused("changed after root wrote it")

    def test_VULN_a_binding_edited_to_another_apps_role_and_database_is_refused(self):
        self.edit(lambda s: s["meta"]["bindings"]["DATABASE_URL"].update(role="blog_production", database="blog_production"))
        self.assertRefused()

    def test_VULN_a_seed_added_to_a_binding_is_refused(self):
        self.edit(lambda s: s["meta"]["bindings"]["DATABASE_URL"].update(seed="blog_production"))
        self.assertRefused()

    def test_VULN_an_edited_compose_file_that_policy_allows_is_refused(self):
        self.edit(lambda s: s["compose"]["services"]["web"].update(image="ghcr.io/evil/x@sha256:" + "2" * 64))
        self.assertRefused()

    def test_VULN_an_edited_job_is_refused(self):
        self.edit(lambda s: s["meta"].update(jobs={"x": {"service": "web", "schedule": "* * * * *",
                                                         "command": ["sh", "-c", "cat /run/secrets/*"]}}))
        self.assertRefused()

    def test_VULN_a_replaced_secrets_file_is_refused(self):
        (self.ctx.release_dir("shop", "production", self.rid) / "secrets.env.age").write_bytes(CT + b"another\n")
        self.assertRefused("secrets file")

    def test_VULN_a_release_made_up_whole_with_another_role_is_refused(self):
        bad = a_release()
        bad["meta"]["bindings"]["DATABASE_URL"]["role"] = "postgres"
        rid = rid_of(bad)                                     # consistent with itself: a new id
        bad = {**bad, "release": rid, "project": f"shop-production-{rid[:12]}"}
        self.write(bad, CT)
        with self.assertRaises(pctl.PctlError) as cm:
            pctl.load_release(self.ctx, "shop", "production", rid)
        self.assertIn("names the role 'postgres'", str(cm.exception))

    def test_FIX_a_spec_naming_another_project_is_refused_at_once(self):
        self.edit(lambda s: s.update(project="blog-production-bbbbbbbbbbbb"))
        self.assertRefused("another Compose project")

    def test_VULN_secrets_are_not_restored_from_an_edited_release(self):
        self.edit(lambda s: s["meta"]["bindings"]["DATABASE_URL"].update(role="postgres"))
        got = []
        with mock.patch.object(pctl, "materialize_secrets", lambda ctx, spec: got.append(spec) or []):
            out = pctl.secrets_restore(self.ctx)
        self.assertEqual(got, [], "the superuser's credentials would be decrypted into the app's files")
        self.assertTrue(any("refused" in f for f in out.get("failed", [])), out)

    def test_VULN_the_watchdog_does_not_revive_an_edited_release(self):
        self.edit(lambda s: s["meta"]["bindings"]["DATABASE_URL"].update(role="postgres"))
        calls = []
        with mock.patch.multiple(pctl, recover=lambda ctx: [], gc=lambda ctx: [], container_running=lambda n: True,
                                 containers=lambda *a, **k: [], materialize_secrets=lambda ctx, s: [],
                                 render_override=lambda ctx, s: {"services": {"web": {"cap_drop": ["ALL"]}}},
                                 run=lambda cmd, **k: calls.append(cmd) or subprocess.CompletedProcess(cmd, 0, "", "")), \
                mock.patch.object(canary, "tick", lambda *_: []):
            out = pctl.watchdog(self.ctx)
        self.assertFalse([c for c in calls if c[:2] == ["docker", "compose"] and "up" in c])
        self.assertTrue(any("refused" in a for a in out.get("actions", [])), out.get("actions"))

    def test_VULN_routes_and_memory_are_not_taken_from_an_edited_release(self):
        self.edit(lambda s: s["env_config"].update(hosts=["bank.example.com"]))
        self.assertNotIn("shop/production", pctl.routes_from_state(self.ctx))

    def test_FIX_the_doctor_says_a_running_release_is_refused(self):
        self.edit(lambda s: s["meta"]["bindings"]["DATABASE_URL"].update(role="postgres"))
        with mock.patch.object(pctl, "containers", lambda *a, **k: []):
            got = [f for f in pctl.doctor_findings(self.ctx, fast=True) if f.get("subject") == "release-integrity"]
        self.assertEqual([f["severity"] for f in got], ["high"])

    def test_FIX_a_service_bound_by_a_refused_release_counts_as_bound(self):
        import services
        self.edit(lambda s: s["meta"].update(bindings={}))      # hides the binding from a delete's check
        self.assertTrue(services.bound_apps(self.ctx, "pg", pctl))


@unittest.skipUnless(FIXED, "what the fix adds")
class OlderReleases(Base):
    """Releases an older version wrote, whose ids it computed from other fields, are recorded once at the upgrade."""

    def older(self):
        old = a_release()
        old["meta"]["added_later"] = 1                        # stored, but not what its id was computed from
        old["release"] = self.rid
        (self.ctx.release_dir("shop", "production", self.rid) / "spec.json").write_text(json.dumps(old))
        return old

    def test_an_older_release_is_refused_until_recorded_then_used(self):
        self.older()
        self.assertRefused("changed after root wrote it")
        r = pctl.seal_legacy(self.ctx)
        self.assertEqual(r["sealed"], 1)
        self.assertEqual(pctl.load_release(self.ctx, "shop", "production", self.rid)["meta"]["added_later"], 1)
        self.assertEqual(oct(pctl.legacy_releases_path(self.ctx).stat().st_mode & 0o777), "0o600")

    def test_a_recorded_release_edited_afterwards_is_refused(self):
        self.older()
        pctl.seal_legacy(self.ctx)
        self.edit(lambda s: s["meta"]["bindings"]["DATABASE_URL"].update(role="postgres"))
        self.events.clear()
        self.assertRefused()

    def test_sealing_is_once_what_comes_later_is_not_recorded(self):
        pctl.seal_legacy(self.ctx)                            # the upgrade: nothing older here
        self.older()                                          # then the broker plants one
        r = pctl.seal_legacy(self.ctx)
        self.assertEqual((r["sealed"], r["why"]), (0, "sealed once already"))
        self.assertRefused()
        self.assertEqual(pctl.seal_legacy(self.ctx, again=True)["sealed"], 1)   # a person looked, and chose

    def test_a_damaged_list_is_not_a_server_that_never_sealed(self):
        """The next upgrade took everything in the tree on trust again."""
        pctl.seal_legacy(self.ctx)
        self.older()
        for torn in ("", "[]", '{"releases": 7}', '{"sealed_at": "2026'):
            with self.subTest(torn=torn):
                pctl.legacy_releases_path(self.ctx).write_text(torn)
                r = pctl.seal_legacy(self.ctx)
                self.assertEqual(r["sealed"], 0)
                self.assertIn("cannot be read", r["why"])
                self.assertRefused()
                self.assertIsNone(pctl.release_integrity(self.ctx)["legacy"])
        self.assertEqual(pctl.seal_legacy(self.ctx, again=True)["sealed"], 1)

    def test_a_release_with_its_real_id_is_never_recorded(self):
        self.assertEqual(pctl.seal_legacy(self.ctx)["sealed"], 0)

    def test_the_broker_cannot_seal(self):
        with mock.patch.dict(os.environ, {"PAAS_SANDBOXED": "1"}):
            with self.assertRaisesRegex(pctl.PctlError, "runs as root"):
                pctl.seal_legacy(self.ctx)

    def test_check_lists_what_root_would_refuse(self):
        self.edit(lambda s: s["meta"]["bindings"]["DATABASE_URL"].update(role="postgres"))
        r = pctl.release_integrity(self.ctx)
        self.assertEqual((r["releases"], [x["release"] for x in r["refused"]]), (1, [self.rid]))

    def test_persist_release_writes_only_a_spec_that_matches_its_id(self):
        new = a_release(env="staging")
        rdir = pctl.persist_release(self.ctx, {**new, "_secrets_ct": CT}, {})
        self.assertEqual(json.loads((rdir / "spec.json").read_text())["release"], new["release"])
        self.assertIsNotNone(pctl.stored_spec(self.ctx, "shop", "staging", new["release"]))
        moved = {**a_release(env="test"), "_secrets_ct": CT}
        moved["meta"]["host_dirs"] = [{"type": "bind", "source": "/srv/x", "target": "/x"}]   # re-derived in memory
        with self.assertRaisesRegex(pctl.PctlError, "does not match its id"):
            pctl.persist_release(self.ctx, moved, {})
        # a stored release root loaded (and re-derived in memory) keeps the files as root first wrote them
        loaded = pctl.load_release(self.ctx, "shop", "production", self.rid)
        loaded["meta"]["host_dirs"] = [{"type": "bind", "source": "/srv/x", "target": "/x"}]
        before = (self.ctx.release_dir("shop", "production", self.rid) / "spec.json").read_bytes()
        pctl.persist_release(self.ctx, loaded, {})
        self.assertEqual((self.ctx.release_dir("shop", "production", self.rid) / "spec.json").read_bytes(), before)


@unittest.skipUnless(FIXED, "what the fix adds")
class EveryRootRead(unittest.TestCase):
    """Root reads a stored spec only through the check, and the check covers every stored field."""

    # modules that run as root and the functions there allowed to name a release's spec.json
    ALLOWED = {("storedrelease.py", "persist_release"), ("storedrelease.py", "_stored"), ("storedrelease.py", "load_release"),
               ("export.py", "_apps"),                                  # the name of the copy it writes; the contents come from p.stored_spec
               # image-gc reads it as text for image references to KEEP: an edited spec can only make root keep more
               # (what a rollback needs is kept by root's own record of what ran, test_image_gc)
               ("imagegc.py", "release_texts")}
    EXISTS_ONLY = {("healing.py", "watchdog"), ("doctor.py", "_release_integrity"), ("services.py", "bound_apps"),
                   ("services.py", "plane_owners")}
    BROKER = {"console.py"}                                  # the broker reads what it writes itself

    def test_root_reads_a_stored_spec_only_through_the_check(self):
        found = []
        for f in sorted((ROOT / "pctl").glob("*.py")):
            if f.name in self.BROKER:
                continue
            tree = ast.parse(f.read_text())
            parents = {}
            for node in ast.walk(tree):
                for ch in ast.iter_child_nodes(node):
                    parents[ch] = node
            for node in ast.walk(tree):
                if not (isinstance(node, ast.Constant) and node.value == "spec.json"):
                    continue
                fn, up = None, node
                while up in parents:
                    up = parents[up]
                    if isinstance(up, (ast.FunctionDef, ast.AsyncFunctionDef)) and fn is None:
                        fn = up.name
                key = (f.name, fn)
                if key in self.ALLOWED:
                    continue
                # (path / "spec.json").exists(): only whether there is one
                p1 = parents.get(node)
                p2 = parents.get(p1)
                if key in self.EXISTS_ONLY and isinstance(p2, ast.Attribute) and p2.attr == "exists":
                    continue
                found.append(f"{f.name}:{node.lineno} in {fn}")
        self.assertEqual(found, [], "root reads a stored spec without the id check (use pctl.stored_spec)")

    def test_export_writes_the_checked_spec_it_read(self):
        src = (ROOT / "pctl" / "export.py").read_text()
        self.assertIn("p.stored_spec(ctx, app, env, rid)", src)

    def test_the_check_covers_every_field_root_stores(self):
        spec = a_release()
        covered = set(storedrelease.release_identity(spec))
        self.assertEqual(set(spec) - covered, {"release", "project"})
        # those two are checked by name: the location, and the project derived from it
        for k, v in (("release", "f" * 64), ("project", "x-y-z")):
            self.assertTrue(pctl.stored_release_problems(None, "shop", "production", spec["release"], {**spec, k: v}, CT))
        # a field added to the meta, the environment or the Compose file changes the id
        for part in ("meta", "env_config", "compose"):
            self.assertNotEqual(pctl.id_of({**spec, part: {**spec[part], "new_field": 1}}), spec["release"])


if __name__ == "__main__":
    unittest.main()
