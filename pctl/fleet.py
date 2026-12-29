"""One look at every release's containers, for a pass over all of them.

The watchdog looks at every environment each 30 seconds. It asked Docker twice for each (`docker ps`, `docker
inspect`): with 24 environments that was half of the 90 processes of a pass and most of its 3.7 seconds of CPU. Now it
asks once for all. What one look for many cannot give is freshness: the pass acts on an environment (a revival may take
minutes) and the picture of the next one is old by then. So the picture only ever says "nothing to do here"; where it
says anything else, that environment is read again by itself before anything is done about it."""
from __future__ import annotations

from collections import defaultdict


def quiet(cs: list[dict], expected: int, restarts: dict) -> bool:
    """Is there nothing to do about these: as many as there should be, all of them running, none unhealthy, none
    restarted since the last pass."""
    for c in cs:
        st = c["State"]
        if not st["Running"] or st.get("Restarting") or (st.get("Health") or {}).get("Status") == "unhealthy":
            return False
        if int(c.get("RestartCount", 0)) != int(restarts.get(c["Id"], c.get("RestartCount", 0))):
            return False
    return bool(cs) and len(cs) >= expected


class Fleet:
    def __init__(self, containers) -> None:
        self.containers = containers            # pctl.containers
        self.seen: dict[tuple, list[dict]] | None = None

    def _look(self) -> dict[tuple, list[dict]]:
        by = defaultdict(list)
        for c in self.containers(["paas.managed=true"]):
            lb = (c.get("Config") or {}).get("Labels") or {}
            by[lb.get("paas.app"), lb.get("paas.env"), lb.get("paas.release")].append(c)
        return by

    def all(self) -> list[dict]:
        if self.seen is None:
            self.seen = self._look()
        return [c for cs in self.seen.values() for c in cs]

    def of(self, app: str, env: str, rel: str, expected: int, restarts: dict) -> list[dict]:
        """The containers of this release: from the one look where they are quiet, else as they are now."""
        if self.seen is None:
            self.seen = self._look()
        cs = self.seen.get((app, env, rel), [])
        return cs if quiet(cs, expected, restarts) else \
            self.containers([f"paas.app={app}", f"paas.env={env}", f"paas.release={rel}"])
