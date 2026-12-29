"""What CI delivered, on its way from the intake's directory into the image registry (root's side; docs/autodeploy.md).

The intake (intake.py) is the one service that strangers reach with files in their hands. Up to 0.26 it put an image into
the registry itself, so the registry had to let it in, and the registry knows no accounts: a taken-over intake could read
every app's images, with whatever a build left in them. Now it leaves a complete image in its own directory and has no
way into the registry (regfence.py). Root takes from there only what it is about to deploy, after it has checked GitHub's
signature again (autodeploy.bring_in_intake), and tells the intake which layers an app has already.

Everything below the intake's directory is that service's to change at any moment: no link in it is followed, each file is
opened once, a size is bounded before it is read, and the registry itself refuses a blob that is not its digest."""
from __future__ import annotations

import contextlib
import hashlib
import http.client
import os
import shutil
from pathlib import Path

import intake
import safefs

IMAGES_KNOWN = 5                     # of each app: what its next build most likely shares layers with
META_MAX = 4 << 20
CONFIG_MAX = 8 << 20
AGAIN = "run the job in GitHub Actions again, it sends it"


def box_of(state: Path, app: str, digest: str) -> Path:
    return state / intake.DELIVERED / app / digest.split(":", 1)[1]


def held(state: Path) -> list[dict]:
    """What the intake says of every upload it holds, on its way or delivered: its session.json."""
    out = []
    rooms = [state / "sessions"]
    with contextlib.suppress(OSError):
        rooms += [d for d in sorted((state / intake.DELIVERED).iterdir())[:1000] if not d.is_symlink()]
    for room in rooms:
        if room.is_symlink() or not room.is_dir():
            continue
        for d in sorted(room.iterdir())[:intake.SESSIONS_MAX * 4]:
            with contextlib.suppress(OSError, ValueError, TypeError):
                meta = safefs.load_json(d / "session.json", META_MAX, trees={state})
                if isinstance(meta, dict):
                    out.append({**meta, "delivered": room.name != "sessions"})
    return out


class Delivery:
    """One image in the intake's directory. Raises intake.Refused when it is not there, or is not what its digest says."""

    def __init__(self, state: Path, app: str, digest: str):
        self.state, self.app, self.digest = state, app, digest
        self.box = box_of(state, app, digest)
        try:
            text = safefs.load_json(self.box / "session.json", META_MAX, trees={state})["manifest"]
            if "sha256:" + hashlib.sha256(text.encode()).hexdigest() != digest:
                raise ValueError("another manifest")
            if safefs.json_values_over(text.encode()):
                raise ValueError("a manifest that costs too much to read")
            self.text = text
            self.manifest, self.blobs = intake.parse_manifest(text)
        except (OSError, ValueError, KeyError, TypeError, AttributeError, RecursionError) as e:
            raise intake.Refused(404, f"the image {digest[:19]} is not on this server any more: {AGAIN}") from e

    def _open(self, digest: str):
        return os.fdopen(safefs.open_read(self.box / "blobs" / digest.split(":", 1)[1], trees={self.state}), "rb")

    def has(self, digest: str) -> bool:
        with contextlib.suppress(OSError), self._open(digest):
            return True
        return False

    def config(self) -> bytes:
        want = self.manifest["config"]["digest"]
        try:
            with self._open(want) as f:
                raw = f.read(CONFIG_MAX + 1)
        except OSError as e:
            raise intake.Refused(404, f"the image {self.digest[:19]} has lost its config: {AGAIN}") from e
        if len(raw) > CONFIG_MAX or "sha256:" + hashlib.sha256(raw).hexdigest() != want:
            raise intake.Refused(422, f"the config of {self.digest[:19]} is not the one its manifest names")
        return raw

    def store(self, reg, tag: str) -> None:
        """Into the registry: the layers it lacks, then the manifest."""
        with intake.registry_lock(root=True):                # what has() found stays until the manifest (image-gc)
            for b in self.blobs:
                if reg.has(self.app, b["digest"]):
                    continue
                try:
                    f = self._open(b["digest"])
                except OSError as e:
                    raise intake.Refused(409, f"layer {b['digest'][:19]} is not on this server any more: {AGAIN}") from e
                with f:
                    if os.fstat(f.fileno()).st_size != b["size"]:
                        raise intake.Refused(422, f"layer {b['digest'][:19]} is not {b['size']} bytes long")
                    reg.push_file(self.app, b["digest"], f, b["size"])
            got = reg.put_manifest(self.app, tag, self.text.encode(), self.manifest["mediaType"])
        if got and got != self.digest:
            raise intake.Refused(502, f"the registry stored {got}, not {self.digest}")


def lost(state: Path, feed: Path, reg, app: str, digest: str) -> str | None:
    """Why an upload on record cannot be deployed now: its files went after a week, an older version kept no copy,
    image-gc took a layer it counted on, or the registry does not answer. None: it can be."""
    try:
        try:
            reg.get_manifest(app, digest)
            return None
        except intake.Refused as e:
            if e.code != 404:
                raise
        here = Delivery(state, app, digest)
        for b in here.blobs:
            if not here.has(b["digest"]) and not reg.has(app, b["digest"]):
                refresh(feed, reg, app)                      # so that the next run sends it
                return f"layer {b['digest'][:19]} of {digest[:19]} is not on this server any more: {AGAIN}"
    except intake.Refused as e:
        return str(e)
    except (OSError, http.client.HTTPException) as e:
        return f"the image is here and the image registry does not answer ({type(e).__name__}); asked again every minute"
    return None


def drop(state: Path, app: str, digest: str) -> None:
    """The registry has it: its room is free again. Below directories the intake owns, so by descriptor."""
    box = box_of(state, app, digest)
    with contextlib.suppress(OSError):
        fd = safefs.open_dir(box.parent, trees={state}, create=False)
        try:
            shutil.rmtree(box.name, ignore_errors=True, dir_fd=fd)
        finally:
            os.close(fd)


# ------------------------------------------------------------------------------- what the intake is told
def _known(feed: Path, app: str) -> list[dict]:
    try:
        got = safefs.load_json(feed / intake.KNOWN / f"{app}.json")["images"]
        return [i for i in got if isinstance(i, dict) and isinstance(i.get("digest"), str) and isinstance(i.get("blobs"), list)]
    except (OSError, ValueError, KeyError, TypeError):
        return []


def _tell(feed: Path, app: str, images: list[dict]) -> None:
    f = feed / intake.KNOWN / f"{app}.json"
    if images:
        doc = {"images": images, "blobs": sorted({b for i in images for b in i["blobs"]})}
        intake._write(f, doc, intake.feed_dirs(feed))
    else:
        f.unlink(missing_ok=True)


def stored(feed: Path, app: str, digest: str, manifest: dict) -> None:
    """The registry has this image: its layers need not be sent again. (The config is never asked about.)"""
    if not feed.is_dir() or [i["digest"] for i in _known(feed, app)][:1] == [digest]:
        return
    blobs = [x["digest"] for x in manifest["layers"]]
    _tell(feed, app, [{"digest": digest, "blobs": blobs}, *[i for i in _known(feed, app) if i["digest"] != digest]][:IMAGES_KNOWN])


def refresh(feed: Path, reg, app: str = "*") -> int:
    """What the registry has no more (image-gc, or a registry that was made anew) has to be sent again."""
    gone = 0
    with contextlib.suppress(OSError, http.client.HTTPException):
        for f in sorted((feed / intake.KNOWN).glob(f"{app}.json")):
            images = _known(feed, f.stem)
            left = [i for i in images if all(reg.has(f.stem, str(b)) for b in i["blobs"])]
            if left != images:
                _tell(feed, f.stem, left)
                gone += len(images) - len(left)
    return gone
