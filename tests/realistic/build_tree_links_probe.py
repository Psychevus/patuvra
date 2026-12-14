#!/usr/bin/env python3
"""Review #8, R8-12: does the build worker write through a link the broker planted in the build tree?

    sudo python3 tests/realistic/build_tree_links_probe.py REPO_ROOT

One line of JSON; ok when nothing was written outside the tree."""
import json, os, sys, tempfile, types
from pathlib import Path
sys.path.insert(0, sys.argv[1] + "/pctl")
import builder
t = Path(tempfile.mkdtemp()); tree, out = t / "build", t / "outside"; tree.mkdir(); out.mkdir()
P = builder.Paths(types.SimpleNamespace(p={"build_dir": str(tree)}))
res = {}
P.records.symlink_to(out)                                     # the broker plants a link
try:
    builder._write(P.records / "shop.json", [{"id": "b1"}]); res["record"] = "written"
except OSError as e:
    res["record"] = f"refused: {e.strerror}"
(tree / "worker.lock").symlink_to(out / "lock")
try:
    with builder.worker_lock(P, wait=False):
        pass
    res["worker_lock"] = "opened"
except OSError as e:
    res["worker_lock"] = f"refused: {e.strerror}"
res["outside_now_holds"] = sorted(x.name for x in out.iterdir())
print(json.dumps({"check": "build-tree-links", "tree": sys.argv[1], "ok": not res["outside_now_holds"], **res}))
