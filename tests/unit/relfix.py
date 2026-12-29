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
