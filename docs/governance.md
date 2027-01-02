# Repository and release governance

What protects the public repository and its releases, what is enforced by GitHub, and what still rests on one
person. The register's items are named; their status is in docs/register.md.

| Control | Status | How |
|---|---|---|
| Signed release tags | in place | every release tag is an SSH signature by a key listed in `release-signers`; `tools/release/verify.sh` and the installers refuse anything else (docs/release-keys.md) |
| Release evidence before publishing | in place | `tools/release/publish.sh` makes no tag for a tree its VM release gate did not seal (`tools/release/evidence.py check`) |
| Key rotation and revocation | exercised on test releases | REL-KEYROTATE: a rotation takes two releases; a removed key verifies nothing |
| Main never rewritten or deleted | read as in place on 2026-12-19 and 2026-12-29 (REL-PROTECTED) | the ruleset below; `tools/release/publish.sh` reads it back from GitHub and refuses to publish without it |
| Release tags never moved or deleted | read as in place on 2026-12-19 and 2026-12-29 (REL-PROTECTED) | as above, for `v*` tags |
| Required checks before main moves | read as in place on 2026-12-29 (REL-PROTECTED) | the ruleset below asks for every check of the `tests` and `codeql` workflows; a release's commit runs them on `candidate/VERSION` before main takes it. Without it `tools/release/publish.sh` refuses to publish |
| Signed commits on main | **not in place** | the release commits on main are not signed; the release tag that names them is. Requiring signed commits blocks the current flow |
| Independent review of changes | **not in place** | one maintainer; the internal reviews are not independent (X-AUDIT) |
| Release authority separation | **not in place** | the same person builds, gates and signs; the gate's evidence binds the tree, not the person |
| Offline secondary signing key | **external blocker** (REL-STANDBY-KEY) | the owner makes it on their own machine; `tools/release/keys.py add` lists its public half, and it counts from the next release on that the current key signs (docs/release-keys.md, "The second key") |
| Published files are the tag's | in place since 0.28 | `publish.sh` reads a release back and compares every file with what the tag makes; the `release` workflow does the same once the release is published, and on demand for an older one |

What GitHub enforces is a setting there and can change without a commit here: a day in this table is the day it was read. What
holds now is what `tools/release/rulesets.py check Psychevus/patuvra` answers.

## The rulesets

The rules are in `tools/release/rulesets.json`, and `tools/release/rulesets.py check OWNER/REPO` compares them with what
GitHub enforces. To apply them to a repository that does not have them, with a token of the repository's owner that has administration
rights (never one kept on a server):

```
tools/release/rulesets.py show main > /tmp/main.json && tools/release/rulesets.py show tags > /tmp/tags.json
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

### The stricter profile

With a second maintainer the same file has more to offer (`"strict"` in `tools/release/rulesets.json`): a change to main
needs a pull request approved by somebody other than who pushed last, an approval ends with the next push, every commit is
signed, main stays a straight line, and the checks have to pass on the newest main.

```
tools/release/rulesets.py check Psychevus/patuvra --profile strict       # names each part that is not in place; changes nothing
tools/release/rulesets.py show main --profile strict > /tmp/main.json    # the whole ruleset, to be applied as above
```

It is the owner's decision and act. `publish.sh` does not ask for it, because with one maintainer the second approval never
comes and main would be shut for good. Two things change with it: the release commit has to be signed, and it reaches main
through a pull request instead of the push above.

## Emergency recovery

- **The signing key is lost:** without a standby key (REL-STANDBY-KEY) no installation can verify a new release; the
  recovery is a new key announced out of band and installed by hand on each server (docs/release-keys.md). This is
  the reason the standby key is P1.
- **The signing key is stolen:** the owner's next release removes it from `release-signers`, and a key removed
  from the list verifies nothing. Until that release reaches a server, a release the thief signs verifies there: the
  window is as long as the owner takes to notice and publish.
- **The GitHub account is taken over:** installations verify signatures, not GitHub; a release without a valid
  signature is refused, and the rulesets above keep existing tags from being moved without leaving a record.
