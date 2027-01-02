"""Whose container is that? (R14-223)

`pctl audit` names every container that is not the platform's. Up to 0.25 it knew an app's and a shared part's only: the
throwaway engine of a restore drill was "unmanaged" to `pctl audit`, `pctl doctor` and Bridge, and so was each helper that
lives for seconds to fill or read a volume, which had no label at all. A list with false names in it is a list nobody
reads. Now everything pctl starts carries a label that begins with `paas.`, and that is what the audit, the uninstaller
and the repair of Docker's networks go by.
Run: python3 -m unittest discover -s tests/unit -v"""
import ast
import sys
import tempfile
import types
import unittest
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "pctl"))
import exposure  # noqa: E402

# the list itself has no label: (file, function) and where the label is
ELSEWHERE = {("supabase.py", "engine_args"): "the lines below it add paas.platform for the service, paas.drill for a drill"}


def box(name: str, labels: dict | None, **host) -> dict:
    return {"Name": f"/{name}", "Config": {"Labels": labels, "User": "10001", "Image": "x"}, "HostConfig": host, "Mounts": []}


class Platform:
    """As much of pctl as the audit asks."""
    PctlError = RuntimeError

    def __init__(self, boxes: list[dict]):
        self.boxes = boxes

    def signer_key_facts(self, ctx) -> None:
        pass

    def can_read_firewall(self) -> bool:
        return False

    def run(self, cmd, **_kw):
        return types.SimpleNamespace(returncode=0, stderr="", stdout="ids" if cmd[:2] == ["docker", "ps"] else "")

    def inspect(self, _ids) -> list[dict]:
        return self.boxes

    def iso(self) -> str:
        return "2026-12-24T00:00:00Z"


class TheAudit(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.state = Path(tmp.name)
        (self.state / "apps" / "shop" / "production").mkdir(parents=True)
        self.ctx = types.SimpleNamespace(p={"allowed_public_ports": []}, state=self.state, run=self.state / "run", repo=self.state / "none", repo_ignored=None,
                                         env_dir=lambda app, env: self.state / "apps" / app / env)

    def named(self, *boxes: dict) -> list[tuple[str, str]]:
        found = exposure.audit(Platform(list(boxes)), self.ctx, emit=False)["findings"]
        return [(f["kind"], f["detail"]) for f in found if f["kind"] != "firewall_unreadable"]

    def test_what_the_platform_started_for_a_while_is_its_own(self):
        self.assertEqual(self.named(box("quirky_bell", {"paas.step": "true"}), box("paas-drill-orders-1", {"paas.drill": "true"}),
                                    box("paas-rehearse-shop-1", {"paas.rehearsal": "shop"}), box("paas-edge-caddy-1", {"paas.platform": "true"}),
                                    box("shop-1", {"paas.managed": "true", "paas.app": "shop", "paas.env": "production"})), [])

    def test_the_fences_are_looked_at_where_they_can_be_seen(self):
        """The one of the registry, the one between the apps of a data service (R14-256), and what limits where an app may go (R15-60); Bridge's broker may not look."""
        import egress
        import ingress
        import regfence
        import svcfence
        p = Platform([])
        with mock.patch.object(regfence, "finding", return_value={"kind": "registry_open", "detail": "", "severity": "high"}), \
                mock.patch.object(svcfence, "finding", return_value={"kind": "services_open", "detail": "", "severity": "high"}), mock.patch.object(ingress, "firewall"), \
                mock.patch.object(egress, "finding", return_value={"kind": "egress_open", "detail": "", "severity": "high"}):
            for sees, want in ((False, []), (True, ["registry_open", "services_open", "egress_open"])):
                p.can_read_firewall = lambda sees=sees: sees
                self.assertEqual([f["kind"] for f in exposure.audit(p, self.ctx, emit=False)["findings"] if f["kind"].endswith("_open")], want)

    def test_somebody_elses_is_named(self):
        self.assertEqual(self.named(box("erp-db-1", {"com.docker.compose.project": "erp"}), box("alone", None), box("odd", {"mypaas.x": "1"})),
                         [("unmanaged_container", "erp-db-1"), ("unmanaged_container", "alone"), ("unmanaged_container", "odd")])

    def test_an_apps_container_whose_app_is_gone_is_named(self):
        self.assertEqual(self.named(box("old-1", {"paas.managed": "true", "paas.app": "old", "paas.env": "production"})),
                         [("unknown_app_container", "old-1")])

    def test_a_label_does_not_hide_what_a_container_may_do(self):
        self.assertEqual(self.named(box("paas-drill-1", {"paas.drill": "true"}, Privileged=True, NetworkMode="host")),
                         [("privileged", "paas-drill-1"), ("host_network", "paas-drill-1")])


class TheSource(unittest.TestCase):
    def test_every_container_pctl_makes_carries_a_label(self):
        """A container without one is named as somebody else's, holds up the repair of Docker's networks and stays behind
        when the platform is removed."""
        bare, seen = set(), 0
        for f in sorted((ROOT / "pctl").glob("*.py")):
            tree = ast.parse(f.read_text())
            functions = [n for n in ast.walk(tree) if isinstance(n, ast.FunctionDef)]
            for node in ast.walk(tree):
                words = [e.value if isinstance(e, ast.Constant) else None for e in node.elts[:2]] if isinstance(node, (ast.List, ast.Tuple)) else []
                if words not in (["docker", "run"], ["docker", "create"]):
                    continue
                seen += 1
                inside = list(ast.walk(node))
                texts = [n.value for n in inside if isinstance(n, ast.Constant) and isinstance(n.value, str)]
                names = [n.id if isinstance(n, ast.Name) else n.attr for n in inside if isinstance(n, (ast.Name, ast.Attribute))]
                if not any(t.startswith("paas.") for t in texts) and not any("label" in n for n in names):
                    where = [g.name for g in functions if g.lineno <= node.lineno <= (g.end_lineno or 0)]
                    bare.add((f.name, where[-1] if where else ""))
        self.assertGreater(seen, 30)                               # the search still finds them
        self.assertEqual(bare, set(ELSEWHERE), "a container without a paas. label (or a line of ELSEWHERE that is no longer true)")
