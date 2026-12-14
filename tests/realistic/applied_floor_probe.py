#!/usr/bin/env python3
"""Review #8, R8-14: with require_signed_commits on, does reconcile apply an unsigned head that the broker wrote into
the state tree's last_commit?

    sudo python3 tests/realistic/applied_floor_probe.py REPO_ROOT

One line of JSON; ok when the unsigned head is refused."""
import sys, subprocess, tempfile, os
from pathlib import Path
sys.path.insert(0, sys.argv[1] + "/pctl")
import pctl
E = {"PATH": "/usr/bin:/bin", "GIT_CONFIG_NOSYSTEM": "1", "GIT_CONFIG_GLOBAL": "/dev/null", "HOME": "/"}
t = Path(tempfile.mkdtemp()); st, rn = t / "state", t / "run"; st.mkdir(); rn.mkdir()
o = t / "origin.git"; subprocess.run(["git", "init", "-q", "--bare", "-b", "main", str(o)], env=E, check=True)
w = t / "w"; subprocess.run(["git", "clone", "-q", str(o), str(w)], env=E, check=True, capture_output=True)
(w / "apps").mkdir(); (w / "apps" / "x.toml").write_text("x=1\n")
for a in (["add", "-A"], ["-c", "user.name=t", "-c", "user.email=t@e", "commit", "-qm", "unsigned"], ["push", "-q", "origin", "HEAD:main"]):
    subprocess.run(["git", "-C", str(w), *a], env=E, check=True, capture_output=True)
head = subprocess.run(["git", "-C", str(w), "rev-parse", "HEAD"], env=E, capture_output=True, text=True).stdout.strip()
(t / "allowed").write_text("")
c = t / "p.toml"; c.write_text(f'[platform]\nstate_dir="{st}"\nrun_dir="{rn}"\nrepo_dir="{t}/repo"\nrepo_url="{o}"\nrepo_branch="main"\nrequire_signed_commits=true\nallowed_signers="{t}/allowed"\n')
ctx = pctl.Ctx(c); ctx.event = lambda *a, **k: None
(st / "last_commit").write_text(head + "\n")     # the broker
try:
    r = pctl.sync_repo(ctx); print('{"check": "applied-floor", "ok": false, "applied_unsigned": "%s"}' % r[:12])
except pctl.PctlError as e:
    print('{"check": "applied-floor", "ok": true, "refused": "%s"}' % str(e)[:120].replace('"', "'"))
