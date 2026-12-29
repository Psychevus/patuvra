# Repository and release governance

What protects the public repository and its releases, what is enforced by GitHub, and what still rests on one
person. The register's items are named; their status is in docs/register.md.

| Control | Status | How |
|---|---|---|
| Signed release tags | in place | every release tag is an SSH signature by a key listed in `release-signers`; `tools/release/verify.sh` and the installers refuse anything else (docs/release-keys.md) |
| Release evidence before publishing | in place | `tools/release/publish.sh` makes no tag for a tree its VM release gate did not seal (`tools/release/evidence.py check`) |
| Key rotation and revocation | exercised on test releases | REL-KEYROTATE: a rotation takes two releases; a removed key verifies nothing |
| Main never rewritten or deleted | in place since 2026-12-19 (REL-PROTECTED) | the ruleset below; `tools/release/publish.sh` reads it back from GitHub and refuses to publish without it |
| Release tags never moved or deleted | in place since 2026-12-19 (REL-PROTECTED) | as above, for `v*` tags |
| Required checks before main moves | **ready, to be applied by the owner** (REL-PROTECTED) | the ruleset below asks for every check of the `tests` and `codeql` workflows; a release's commit runs them on `candidate/VERSION` before main takes it. Until it is applied, `tools/release/publish.sh` refuses to publish |
| Signed commits on main | **not in place** | the release commits on main are not signed; the release tag that names them is. Requiring signed commits blocks the current flow |
| Independent review of changes | **not in place** | one maintainer; the internal reviews are not independent (X-AUDIT) |
| Release authority separation | **not in place** | the same person builds, gates and signs; the gate's evidence binds the tree, not the person |
| Offline secondary signing key | **external blocker** (REL-STANDBY-KEY) | the owner makes it on their own machine; its public line goes into `release-signers` in a release the current key signs |

## The rulesets

The rules are in `tools/release/rulesets.json`, and `tools/release/rulesets.py check OWNER/REPO` compares them with what
GitHub enforces. To apply them to a repository that does not have them, with a token of the repository's owner that has administration
rights (never one kept on a server):

```
python3 -c 'import json; d=json.load(open("tools/release/rulesets.json")); json.dump(d["main"], open("/tmp/main.json","w")); json.dump(d["tags"], open("/tmp/tags.json","w"))'
gh api -X POST repos/Psychevus/patuvra/rulesets --input /tmp/main.json
gh api -X POST repos/Psychevus/patuvra/rulesets --input /tmp/tags.json
gh api repos/Psychevus/patuvra/rulesets          # read back: both listed, enforcement "active"
```

A repository that has the ruleset of before 0.27 (without the checks) gets the new rules into the same one:
`gh api -X PUT repos/Psychevus/patuvra/rulesets/ID --input /tmp/main.json`, with the ID the last command lists.
Let the checks pass once on a `candidate/` branch before you apply it: a check that never ran green would shut main.

### How a release reaches main

GitHub judges a commit, not the branch it came from: once every required check passed on it, main takes it as a
fast-forward, without a pull request.

```
git push origin HEAD:refs/heads/candidate/0.27.0                                  # the checks run here
tools/release/rulesets.py passed Psychevus/patuvra "$(git rev-parse HEAD)"        # says which did not pass, or that all did
git push origin HEAD:main && git push origin :refs/heads/candidate/0.27.0
tools/release/publish.sh --check
```

A check that can no longer pass for a reason of its own (a runner image that is gone, say) keeps main shut. That is
meant: the owner then changes `rulesets.json` and the ruleset, both on record, and does not push around it.

No bypass actor is listed: once applied, nobody, the owner included, rewrites main or moves a release tag without
first removing the ruleset, which GitHub records in the repository's audit log.

A public repository shows its rulesets to anyone, but who may bypass them only to an administrator: run by anyone else,
the check says that it could not see that part.

## Emergency recovery

- **The signing key is lost:** without a standby key (REL-STANDBY-KEY) no installation can verify a new release; the
  recovery is a new key announced out of band and installed by hand on each server (docs/release-keys.md). This is
  the reason the standby key is P1.
- **The signing key is stolen:** the owner's next release removes it from `release-signers`, and a key removed
  from the list verifies nothing. Until that release reaches a server, a release the thief signs verifies there: the
  window is as long as the owner takes to notice and publish.
- **The GitHub account is taken over:** installations verify signatures, not GitHub; a release without a valid
  signature is refused, and the rulesets above keep existing tags from being moved without leaving a record.
