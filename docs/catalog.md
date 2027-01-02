# Ready-made apps (`pctl catalog`, Bridge > Launch > Ready-made apps)

Some apps people want on their own server are not apps they wrote: an uptime monitor, a Git server. The catalog
launches a short list of them with the same guarantees as your own apps, and without trusting a moving tag.

| App | Image (pinned by digest) | Memory | Data |
|---|---|---|---|
| Uptime Kuma | `ghcr.io/louislam/uptime-kuma:2.5.13-slim-rootless` | 384m | volume `data` at `/app/data` |
| Gitea | `ghcr.io/go-gitea/gitea:28.4.0-rootless` | 512m | volumes `data` (`/var/lib/gitea`) and `config` (`/etc/gitea`) |

The entries live in `templates/catalog/apps.toml`. Each one is reviewed by hand and checked by `pctl/catalog.py`
before it is used (numeric user 1000 or higher, a healthcheck without shell, named volumes, sizes, no `$` anywhere).

## How it works
1. **Fetch** (`sudo pctl catalog fetch ID`, or the Fetch button). The server downloads exactly the pinned
   manifest of the image for its processor (`digest` for x86_64, `digest_arm64` for ARM64) and refuses it unless its sha256 equals the pin. Then the config and every
   layer stream to disk and are checked against their digest and size; a layer that is longer than its manifest
   says is cut off. The same bytes go into this server's own registry as `catalog/<id>:<tag>`. Nothing is
   unpacked or run. Bridge starts the copy in the background (`paas-catalog-<id>-*` unit) and shows its progress.
   Upstream is GHCR only (anonymous pulls, no rate limit). The registry token is never sent on to the storage
   host the download is redirected to, and redirects must stay on HTTPS.
2. **Launch** (`sudo pctl catalog launch ID [--name N] [--host H] [--public]`, or the Launch button). The launch
   wizard gets the entry instead of a repository analysis and writes `compose.yaml` and `paas.toml`:
   image `127.0.0.1:5000/catalog/<id>@<digest>`, the entry's user, read-only root filesystem, tmpfs for `/tmp`,
   named volumes (and `[backup] volumes`), its healthcheck, `strategy = "recreate"` (one copy at a time: two
   would write the same data) and `private = true`. The platform policy checks them like any app; nothing is
   relaxed for the catalog. The proposal is always rebuilt from the reviewed file, never from a stored copy.
3. **Private first.** Both apps give the first visitor the admin account. Until you remove `private = true`, the
   edge serves the app only to a browser that holds its pass (the app page's "Open private app" button), and
   answers everyone else with a short 401 page. Claim the admin account, then open it to everybody in the app's
   **Settings** (or delete the line from `paas.toml` and commit).

Apps run from this server's registry, so a changed or deleted tag upstream, an outage of GHCR or a rate limit
cannot change or stop what runs here. Launching from Bridge needs the local state repository of
`pctl setup` (`onboarding_local_commit`); with a remote state repository the wizard shows the two files for a
pull request, and CI is not needed because the image is already pinned.

## Updating an entry
A new tag means a new digest for each processor (`digest` and `digest_arm64`: the image's manifest, not the index), a review of the image's user, writable
paths and health tool (`python3 -I poc/catalog-inspect.py ID` downloads it with the same checks and reports them), and a run of the install test that launches both apps (`poc/install-test.sh`, steps
`catalog:`). Apps already running keep their digest until their `compose.yaml` is changed.
