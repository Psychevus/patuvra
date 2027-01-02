# Signed images

Every image that runs here is pinned by its digest, so it cannot change after it came in. Whether it was the right one when it came in is
another question. A tag on a registry can be moved by whoever holds a password for it. With a rule in `/etc/paas/platform.toml` an image from
outside runs only when it carries a signature by a key you trust:

```toml
[policy.image_signatures]
"ghcr.io/acme/" = "acme.pub"              # signed with the key in /etc/paas/image-keys/acme.pub
"docker.io/library/postgres" = "none"     # runs without a signature
"*" = "refuse"                            # anything else from outside does not run
```

- A name that ends in `/` is everything below it. One that does not is that repository alone. The longest name that fits decides.
- `"*"` is for everything that no other name fits. Without it, what no rule names runs as before. Without the table nothing is asked for.
- Docker Hub's short names have their full form here: `postgres` is `docker.io/library/postgres`. A rule names no tag, and fits every one: `postgres:17@sha256:…` too.
- A rule that cannot be read lets nothing in that it could have been about, and `pctl doctor` says so (high).

## The key
```bash
cosign generate-key-pair                                   # on the machine that signs: cosign.key stays there
sudo install -D -m 644 cosign.pub /etc/paas/image-keys/acme.pub     # on this server
cosign sign --key cosign.key ghcr.io/acme/app@sha256:…     # after each build
```
ECDSA P-256 (what cosign makes) and Ed25519 are read. Both forms of a signature are: the bundle that cosign 3 writes, and that of cosign 2 in a tag
beside the image. `cosign sign` without a key ("keyless") is not: who signed would have to be asked of an outside service at each deploy. An
attestation (`cosign attest`) is a report about an image and never counts as its signature, also when the same key made it.

## When it is looked at
1. **When an image comes in**, by a Compose import or from GHCR for an app with `[autodeploy] image`. Its registry is asked for the signatures, and one that
   the rules refuse is not copied. A registry that does not answer is not taken for one without signatures: the import ends and says so.
2. **At every deploy, start of a stored release and rollback.** Root wrote down where the image came from and keeps the signatures, in its ledger, where
   Bridge cannot write. They are checked again with the key that is there today, without the network. So a key that you replace refuses what the old
   one signed, until it is signed again. An image keeps its origin under any name it gets here.

What runs goes on running when a rule changes. `pctl image-signatures` shows the rules and what each running image's next deploy would meet, and the doctor names
those that would be refused (medium). `pctl image-signatures --fetch APP` asks the registries again: after signing something late, or for an image
that came in before 0.28. Of such an import this server does not know the origin; say it, and it is believed only when that registry really has this very image:
```bash
sudo pctl image-signatures --fetch shop --from docker.io/library/redis:7
```

## What is not asked
Images this server built itself, images your CI delivered with GitHub's word on which one they are ([autodeploy.md](autodeploy.md)), and the
ready-made apps, whose digests are reviewed with each release ([catalog.md](catalog.md)). The platform's own containers have their digests in the code.

A signature says who vouches for an image, not that it is free of known faults.
Bridge shows a release without judging this part: root's records are not open to it, and root decides when it starts something.
