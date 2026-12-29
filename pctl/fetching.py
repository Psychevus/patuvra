"""What a deploy does before it begins, while others may have the platform's lock: its images, and a rehearsal.

A deploy fetched its images with the lock in its hand. A registry that stalls in the middle of a layer kept it for five
minutes: no other app was deployed, none could be rolled back, and nothing was healed; and an image that needs longer than
those five minutes never arrived. What a release lacks is now fetched before anything of the deploy has begun, and an app
that has each deploy rehearsed on a copy of its data (rehearse.py) is copied and tried then. Who asked begins anew
afterwards, with what is true then; a pass over every app (desired.reconcile) goes on with the others every minute meanwhile."""
from __future__ import annotations

import subprocess
import threading
import time

PULL = 900                          # seconds for one image; the layers that have arrived by then are kept by Docker
SHORT = 300                         # where other apps' pushes wait for the same run (autodeploy); reconcile takes its time afterwards
BEGIN = 600                         # seconds after its start in which a command still begins to fetch another image
EVERY = 60.0                        # seconds between two passes while images are on their way
AT_ONCE = 3                         # images
HERE = "here"
FETCHING, REHEARSING = "fetching", "rehearsing"        # what a deploy answers that has changed nothing yet
WAITS = {FETCHING: "its images are on their way", REHEARSING: "it is tried on a copy of the data first"}


def fetch(p, img: str, silent: set, limit: int = PULL, env: dict | None = None) -> str:
    """"" once the image is here, else why not. A registry that took the connection and never answered goes into `silent`: it is
    not asked for the next image, which would take as long again."""
    host = img.split("/", 1)[0]
    if host in silent:
        return f"{host} did not answer for the image before this one"
    try:
        r = p.run(["docker", "pull", "-q", img], check=False, timeout=limit, env=env)
    except subprocess.TimeoutExpired:
        silent.add(host)
        return f"it did not arrive within {limit // 60} minutes"
    return "" if r.returncode == 0 else p.redact((r.stderr or "").strip())[-300:] or "docker pull failed"


def is_here(p, img: str) -> bool:
    return p.run(["docker", "image", "inspect", img], check=False).returncode == 0


def need(p, img: str) -> None:
    """An image the platform itself runs, named by its digest: fetched when it is not here. `docker pull` asks the registry for one that
    is, too, so no database could be made or updated while Docker Hub did not answer."""
    if not is_here(p, img):
        p.run(["docker", "pull", "-q", img], timeout=PULL)


def lacking(p, spec: dict) -> list[str]:
    return [i for i in dict.fromkeys(s["image"] for s in spec["compose"]["services"].values()) if not is_here(p, i)]


def brought(p, spec: dict, silent: set | None = None) -> bool:
    """A start failed, an image of the release that serves was not on this server, and now it is. Somebody's `docker system prune -a`
    takes it, and a server that is put back from its backups has only what they hold. The digest says that it is the same one."""
    silent = set() if silent is None else silent
    gone = lacking(p, spec)
    return bool(gone) and all([not fetch(p, i, silent, SHORT) for i in gone])


class Ahead:
    """What one command fetches. `turn`: the lock it has (turns.py)."""
    def __init__(self, p, turn, begin: float = BEGIN, limit: int = PULL):
        self.p, self.turn, self.until, self.limit = p, turn, time.monotonic() + begin, limit
        self.said: dict[str, str] = {}                  # image (or rehearsal): "" while it is on its way, then HERE, or why it did not come
        self.keys: set[str] = set()                     # the environments that waited for one
        self.awaited: set[str] = set()                  # and those that do, since the last wait
        self.silent: set[str] = set()
        self.room, self.stage, self.news, self.fresh = threading.BoundedSemaphore(AT_ONCE), threading.Lock(), threading.Condition(), False

    def wants(self, key: str, spec: dict) -> bool:
        """True: images of this release are on their way, or wait for the next run of this command. False: nothing to wait for;
        what did not come is in `why`."""
        return any([self._does(key, i, lambda i=i: fetch(self.p, i, self.silent, self.limit), self.room) for i in lacking(self.p, spec)])

    def rehearses(self, key: str, what: str, work) -> bool:
        """The same for a rehearsal, one after the other."""
        return self._does(key, what, work, self.stage)

    def _does(self, key: str, what: str, work, room) -> bool:
        if self.said.get(what):
            return False
        self.keys.add(key)
        if what not in self.said and time.monotonic() < self.until:
            self.said[what] = ""
            threading.Thread(target=self._bring, args=(what, work, room), daemon=True).start()
        if what in self.said:
            self.awaited.add(key)
        return True

    def why(self, images: list[str]) -> str | None:
        return next((f"{i}: {self.said[i]}" for i in images if self.said.get(i) not in (None, "", HERE)), None)

    def _bring(self, what: str, work, room) -> None:
        said = "it could not be asked for"
        try:
            with room:
                said = work() or HERE
        except Exception as e:  # noqa: BLE001 - whatever it was, it is the answer: who waits for it must not wait for ever
            said = self.p.redact(str(e))[-300:] or type(e).__name__
        finally:
            with self.news:
                self.said[what], self.fresh = said, True
                self.news.notify_all()

    def wait(self, limit: float | None = None) -> None:
        """Others have the lock until it is known of one more of them, or `limit` seconds are over."""
        self.awaited.clear()
        with self.turn.aside(), self.news:
            self.news.wait_for(lambda: self.fresh or all(self.said.values()), limit)
            self.fresh = False


def deployed(p, turn, ask, limit: int = PULL):
    """`ask(ahead)` does all of it from the beginning and answers what the deploy answered; again, while that is one of WAITS."""
    ahead = Ahead(p, turn, float("inf"), limit)
    while (got := ask(ahead)) in WAITS:
        ahead.wait()
    return got
