# Removing images no release needs (`pctl image-gc`)

Every upload, build, import and ready-made app pushes an image into this server's loopback registry
(127.0.0.1:5000), and every deploy pulls one into Docker's image store. Up to 0.23 nothing removed either, so a
server that deploys often filled its disk: 100 deploys of one small app kept 34 MB in the registry and 100 images in
Docker's store (release/evidence/apex3/image_gc-c4a9921.jsonl). From 0.24 `paas-image-gc.timer` removes, once a
day, what no release, rollback target, upload or container needs; the same 100 deploys stay flat at 4.2 MB and 8
images (image_gc-fixed.jsonl).

```
pctl image-gc                       # what would go, and why each kept image stays (changes nothing)
pctl image-gc --apply               # remove it (what the timer runs)
pctl image-gc --apply --repository web --grace-days 0
```

## What stays

An image stays, whatever its age, when any of these names it:

| Reason shown | What |
|---|---|
| a stored release names it | every release directory left after `prune_releases`: the active one, the previous one, the `keep_releases` rollback targets, a canary, an interrupted deploy, one waiting for approval |
| root's record says it ran | the last `keep_releases` + 1 releases of each environment, in root's own record (`/var/lib/paas-ledger/images.json`), which the console broker cannot write: deleting release directories cannot make root delete what a rollback needs |
| desired state | what the repository's `apps/` names now (a release still to come) |
| a ready-made app pins it | the catalog's images |
| a container uses it | running or stopped |
| an upload in progress reuses its layers | the intake told a client a layer was already here; the manifest holding it stays until that upload ends |
| first seen less than the grace period ago | `image_gc_grace_days` (default 7) after the collector first saw it; the first run after an upgrade has seen nothing before, so it removes nothing |
| the newest of its repository | the image each repository got last (by when the collector first saw it). Not for ever where only a Compose import writes, `import/APP/SERVICE`: one that nothing names (the import failed, nobody committed it, or the app has that service no longer) goes after 30 days, or at once with `--repository import/APP/SERVICE --grace-days 0` (0.27) |

The children of a kept multi-platform index stay with it.

## How a collection runs

1. It takes the deploy lock and the registry's push lock. Every push (the intake, builds and image imports, the
   Compose import's image copies, the catalog) holds that lock shared from its first layer to its manifest, so no
   push is half done.
2. It removes each manifest that is not kept, and the tags that point to it, in the registry's storage. The
   registry's API refuses deletes from every client (R11-27): `pctl setup` starts it with
   `REGISTRY_STORAGE_DELETE_ENABLED=false`, because the registry fence lets the intake in for its uploads and a
   taken-over intake could otherwise have removed any app's images. A registry started before 0.24 is created
   again on its volume, with its images, at the upgrade (`pctl image-gc --settle`, run by bootstrap) or at the next
   collection.
3. It runs the registry's own collector (`registry garbage-collect`, never `--delete-untagged`), then removes the
   empty directories that collector leaves (they grow with every deploy otherwise).
4. It restarts the registry. A running registry keeps answering for the layers its collector just removed, so the
   next push that reuses one would skip it and store a manifest no pull can complete (measured:
   release/evidence/apex3/image_gc-measured.txt). The intake also checks, when an upload commits, that every layer
   it said was here still is, and asks the client again for one that went.
5. It removes from Docker's store each image that no container uses, has no tag, is known only by names in this
   registry, and no kept reference names.

Only the registry `pctl setup` started is collected: the container `registry_container` names in platform.toml,
else `paas-registry` or, on a server the proof-of-concept path installed, `poc-registry` (the first of the two that
exists with the label `paas.platform=true`), running this release's pinned image. A registry the owner runs under
that name with another image is left alone. Before 0.25 only the setting or `paas-registry` was looked at: a
`poc-registry` was neither settled nor collected (R11-56).

The watchdog keeps it running (0.27): one that was stopped is started within a minute, one that was removed is made again on
its volume, and one that does not answer in two passes is started again, three times an hour at most. When it does not come
back, `registry.down` is sent and `pctl doctor` says why. A server that no longer builds or imports anything can do without
it: take `127.0.0.1:5000/` out of `allowed_registries`, then `docker rm -f paas-registry`; the volume of that name holds the images.

At every upgrade (`pctl image-gc --settle`) and before every collection, a registry started with older settings is
created again on its volume so that it refuses deletes (R11-27). One that cannot be (another name, a bind mount, the
platform's label missing) is left as it is, and `pctl doctor` says so: "The image registry still runs with its old
settings" (medium).

The result is in `pctl events` (`images.collected`, `images.collect_failed`). When the last collection failed,
`pctl doctor` shows "Old images are not being removed" (medium). Bridge's doctor (the broker) cannot read root's
record; root writes the last collection's time, outcome and error to `/var/lib/paas/cache/image-gc.json` for it.

## Settings (platform.toml, `[platform]`)

| Key | Default | |
|---|---|---|
| `image_gc` | `true` | `false`: the timer does nothing (`pctl automation pause image-gc --reason TEXT` also stops it) |
| `image_gc_grace_days` | `7` | never an image first seen less than this many days ago |
| `image_scan` | `false` | `true`: the same timer looks at the images that run for known faults ([image-scan.md](image-scan.md)) |
| `registry_container` | found on the server | the loopback registry's container name; unset: `paas-registry`, or `poc-registry` where poc/seed.sh started it |
| `keep_releases` | `5` | how many rollback targets keep their release directory, and so their images |

## Rolling back further than what is kept

`pctl rollback` can reach the releases whose directory is kept (`keep_releases`) and those root's record says ran.
An older release's image may be gone: deploy its commit again from Git (`pctl build run APP --ref BRANCH` on a
server that builds, or a new upload from CI), which builds and pushes the image anew. Raise
`keep_releases` before a risky change if you want a longer window; each kept release keeps its images.

## What it does not do

* Images from other registries (ghcr.io, Docker Hub) in Docker's store stay: the platform pulls them for services
  and the build VM, and their owner is not this server. `docker image prune` without `-a` would remove the
  images releases were pulled from by digest (Docker 29 counts them as dangling), so do not run it on a platform
  host.
* A regular environment that is destroyed keeps its release directories (and so its images) until it is created
  again or the directories are removed; a preview's go with it.
