"""Release evidence for tests, made of what the gate of 0.27.0 really measured (release/evidence/0.27.0.json), in the form a
gate of this tree would seal: what tests/unit/test_release_evidence_strict.py takes apart and test_publish.py publishes."""
from __future__ import annotations

import copy
import importlib.util
import json
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
BUDGET = ROOT / "release/footprint-budget.json"
spec = importlib.util.spec_from_file_location("evfix_footprint", ROOT / "tools/bench/footprint.py")
footprint = importlib.util.module_from_spec(spec)
spec.loader.exec_module(footprint)
NAMES = [f"{m}-{os}" for m in ("deploy-latency", "footprint-bridge", "footprint", "guard", "pitr", "routine", "startup", "unit-memory")
         for os in ("debian", "ubuntu")]           # the order in which 0.27.0's gate handed its files to the seal
SEALED = json.loads((ROOT / "release/evidence/0.27.0.json").read_text())


def measurements() -> list[dict]:
    out = [{"name": n, **copy.deepcopy(m)} for n, m in zip(NAMES, SEALED["measurements"], strict=True)]
    for m in out:
        if "footprint" in m["name"]:                        # a service that 0.27.0 did not have, with a figure of the same kind
            m["units"].setdefault("paas-logs", m["units"]["paas-routes"])
            m["budget"] = footprint.judge(m, json.loads(BUDGET.read_text()), "/opt/platform/release/footprint-budget.json")
    return out


def guests() -> dict[str, dict]:
    return copy.deepcopy(SEALED["guests"])
