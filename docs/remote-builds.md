# Builds on another machine

A build takes memory and processors from the apps beside it: with the build VM, a server needs about 8 GB more than its apps
use, for a few minutes a day. With this, the builds of a server run on a second machine, and the image comes back. Nothing
else changes: the same `build = "server"` in `paas.toml`, the same pages in Bridge, the same logs and records.

```
# on the server with the apps
sudo pctl build remote builder.example.org [--port 22]       # prints the command for the other machine
# on the build machine (the same version installed; no app is needed there)
sudo pctl build accept --key 'ssh-ed25519 AAAA… paas-build-for' --from 203.0.113.10
#   it prepares the build VM (or container) when that was not done yet, and prints its SSH host key
# on the server with the apps again
sudo pctl build remote builder.example.org --fingerprint SHA256:…
```

The last command compares the fingerprint, pins the host key, asks the other machine whether it can build, and only then
gives it the builds. From there on:

- `pctl build remote` says where builds run and how that machine is now; `pctl build status` and Bridge name it too.
- `pctl build remote --off` builds here again. `pctl build accept --off` on the build machine ends what every other server may
  do there.
- The build machine takes builds for as many servers as you accept, and for its own apps. It builds one at a time; the others
  wait, and say so.
- A build machine isolates builds as [its own](autodeploy.md) settings say: the VM where there is KVM, or
  `build_isolation = "container"` in its `platform.toml`. Memory limits, processors and the size of the caches are that machine's too.
- `build_timeout` is the app's, from its `paas.toml`.

## What travels

| | |
|---|---|
| There | the tar of exactly one commit; a recipe's Dockerfile and files; the browser-visible build variables of an app with `build_env`; the name of the app; the web address of its repository, which becomes a label of the image |
| Back | the log, as it is written; the image as an OCI archive |
| Never | the deploy key of a repository, secrets of an app, the registry's login, any other setting of this server |

The link is SSH with a key of its own (`/etc/paas/keys/build/`). On the build machine that key may start one command, from one
address: `restrict,from="…",command="pctl build serve …"`. It opens no shell and no tunnel. The build machine has no way to the
server with the apps: every connection goes out from there.

What comes back is read like an image of this server's own build VM: every blob against its digest, the labels against the commit
and tree that were asked for, the processor against this server's. Then it goes into this server's registry, and is deployed
like any other.

## When something goes wrong

| What | What happens |
|---|---|
| The build machine does not answer, has too little memory or disk now, or builds for somebody else | the push waits, says why in `pctl build status`, and is tried again every minute. After half an hour the doctor names it |
| The connection is lost during a build | that machine stops the build when it sees the end of the connection. The push is built again; after the third time it counts as failed, since the build itself may be what takes the machine down |
| The build fails | as here: the reason from the log, and the next push tries again |
| `pctl build stop` | ends the build on the other machine too |
| `/etc/paas/build-away.json` cannot be read | nothing is built, and it says so. Builds do not come back to a server that was relieved of them |
| The two servers have different versions | it says so when they do not understand each other. Upgrade both |
| The processors differ (amd64 and arm64) | refused: an image is built for the processor it runs on |

## What to trust it with

**A build machine must be trusted like the server itself.** Whoever controls it decides what is in the images that this
server runs; the checks above say that the image belongs to the commit it was asked for, not that it was made from it honestly.
It also sees the source of every app that it builds, and the build variables. The other way round, a server that may
have its builds made there can run its own code inside that machine's build VM or container, as the authors of its apps can: accept
only servers you trust as much as the code you build at home. Each app of each server has a cache of its own, so no server
can put something into another one's builds.

SSH access for root with a key has to be possible on the build machine (`PermitRootLogin prohibit-password`, or
`forced-commands-only`), from the address that you gave.

A recovery kit does not contain this link: a new server builds for itself until you give the builds away again.
