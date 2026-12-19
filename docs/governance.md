# Repository and release governance

What protects the public repository and its releases, what is enforced by GitHub, and what still rests on one
person. The register's items are named; their status is in docs/register.md.

| Control | Status | How |
|---|---|---|
| Signed release tags | in place | every release tag is an SSH signature by a key listed in `release-signers`; `tools/release/verify.sh` and the installers refuse anything else (docs/release-keys.md) |
| Release evidence before publishing | in place | a release is published only from a tree its VM release gate sealed (`tools/release/evidence.py check`) |
| Key rotation and revocation | exercised on test releases | REL-KEYROTATE: a rotation takes two releases; a removed key verifies nothing |
| Main never rewritten or deleted | **external blocker** (REL-PROTECTED) | the ruleset below, applied by the owner |
| Release tags never moved or deleted | **external blocker** (REL-PROTECTED) | the ruleset below, applied by the owner |
| Required checks before main moves | **not compatible with the release flow yet** | releases fast-forward main and the checks run on the pushed commit; requiring them first needs releases to go through a pull request (a decision for the owner) |
| Signed commits on main | **not in place** | the release commits on main are not signed; the release tag that names them is. Requiring signed commits blocks the current flow |
| Independent review of changes | **not in place** | one maintainer; the internal reviews are not independent (X-AUDIT) |
| Release authority separation | **not in place** | the same person builds, gates and signs; the gate's evidence binds the tree, not the person |
| Offline secondary signing key | **external blocker** (REL-STANDBY-KEY) | the owner makes it on their own machine; its public line goes into `release-signers` in a release the current key signs |

## Applying the rulesets (the owner, once)

The rules are in `tools/release/rulesets.json`. With a token of the repository's owner that has administration
rights (never one kept on a server):

```
python3 -c 'import json; d=json.load(open("tools/release/rulesets.json")); json.dump(d["main"], open("/tmp/main.json","w")); json.dump(d["tags"], open("/tmp/tags.json","w"))'
gh api -X POST repos/Psychevus/patuvra/rulesets --input /tmp/main.json
gh api -X POST repos/Psychevus/patuvra/rulesets --input /tmp/tags.json
gh api repos/Psychevus/patuvra/rulesets          # read back: both listed, enforcement "active"
```

No bypass actor is listed: once applied, nobody, the owner included, rewrites main or moves a release tag without
first removing the ruleset, which GitHub records in the repository's audit log.

REL-PROTECTED is verified when the release script reads both rulesets back from GitHub's API and refuses to publish
without them. Until then it stays blocked on the owner.

## Emergency recovery

- **The signing key is lost:** without a standby key (REL-STANDBY-KEY) no installation can verify a new release; the
  recovery is a new key announced out of band and installed by hand on each server (docs/release-keys.md). This is
  the reason the standby key is P1.
- **The signing key is stolen:** the owner's next release removes it from `release-signers`, and a key removed
  from the list verifies nothing. Until that release reaches a server, a release the thief signs verifies there: the
  window is as long as the owner takes to notice and publish.
- **The GitHub account is taken over:** installations verify signatures, not GitHub; a release without a valid
  signature is refused, and the rulesets above keep existing tags from being moved without leaving a record.
