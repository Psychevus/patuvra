"""Releases made up by tests. Since 0.24 root checks every stored release against its own id (a release id is the
digest of what the release is) before using any of it (pctl.stored_release_problems, R11-18). Fixtures that write a
few fields of a spec under a made-up id test what lies beneath that check (policy re-checks, recovery, routes), so
they turn it off here; tests/unit/test_release_integrity.py tests the check itself, on releases with real ids."""
from unittest import mock


def trust(case, pctl) -> None:
    """For one test: stored releases are taken as root wrote them. `pctl` is the module object the test loaded (some
    tests load their own copy). Only where the check exists: an older tree under test has none."""
    if hasattr(pctl, "stored_release_problems"):
        for name, fake in (("stored_release_problems", lambda *a, **k: []), ("id_of", lambda spec: spec["release"])):
            patch = mock.patch.object(pctl, name, fake)
            patch.start()
            case.addCleanup(patch.stop)


def ways(way: dict) -> tuple[dict, dict]:
    """The two parts of the proxy's way to an app (routing.to_app): the first try, and the one that waits for the app."""
    return way["routes"][0]["handle"][0], way["errors"]["routes"][0]["handle"][0]


def canary_record(release: str, previous: str = "0" * 63 + "f", **more) -> dict:
    """A whole record of a running canary (canary.start). Up to 0.27 a reader took any object with a release in it for one, and
    fixtures wrote no more than that."""
    return {"release": release, "previous": previous, "project": f"shop-production-{release[:12]}", "upstream": f"shop-production-{release[:12]}-web-1:3000",
            "steps": [10, 50], "step": 0, "weight": 10, "step_seconds": 300, "min_requests": 50, "require_traffic": False, "slo": None,
            "secret": "5e" * 16, "started": 1_800_000_000.0, "step_started": 1_800_000_000.0, "source": "git", "reason": "deploy", "risk": "low",
            "t0": 1_800_000_000.0, "secrets": 0, "evidence": [], **more}
