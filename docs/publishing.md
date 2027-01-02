# The public repository

`https://github.com/Psychevus/patuvra` has been public since December 2026. This page says what goes into it with a release,
how it is set up, and what keeps private things out of it. Who may change it, and how a commit reaches `main`:
[governance.md](governance.md).

## With every release
Before the commit is frozen, what others do is read again: `tools/competitors.py tags` names what they released since, `fetch DIR` and
`verify DIR` hold each cell of [the comparison](comparison.md) against that source. It is part of what the gate seals, so it cannot be
corrected afterwards; `publish.sh` only says when it is older than seven days.

1. The release gate proves the commit on virtual machines ([release-gate.md](release-gate.md)); its evidence is committed.
2. The commit goes to `candidate/VERSION`, every required check passes on it there, and `main` takes it
   ([governance.md](governance.md#how-a-release-reaches-main)).
3. `tools/release/publish.sh --check` says what is still missing; `--publish` signs the tag with the release key, uploads the
   release's files and makes the GitHub release with its section of the CHANGELOG. It runs on the maintainer's own machine:
   the key is nowhere else ([release-keys.md](release-keys.md)).
4. `get.sh` of the new tag is served at `https://psychevus.com/patuvra/get.sh`, byte for byte
   (`curl -fsSL https://psychevus.com/patuvra/get.sh | diff - get.sh` prints nothing). Every release needs this: `FLOOR` in it
   is the release it comes from, and an older copy still accepts releases down to an older floor.

## The hygiene scan
`tools/publish/hygiene.py [--history] [--deny-file FILE] [REPO]` reports private keys, age identities, GitHub,
AWS, Slack, Telegram and API-key shapes; public IPv4 addresses (documentation ranges, public resolvers and the
Cloudflare ranges the code names are expected); e-mail addresses outside reserved example domains; home folders
named after a person; and every word of the deny file: the words that must never appear, such as a server's address, kept
in a file outside the repository. With `--history` it also checks author, committer and tagger addresses. A unit test runs
it over the working tree, so a new finding fails the suite before it is ever committed.

## How it started
With a **fresh history**: one first commit with exactly the files of a reviewed commit, made by
`tools/publish/fresh-history.sh`. The development history from before it holds no keys, tokens, addresses or private
domains (every commit, branch and tag was scanned), but it does hold a personal e-mail address and earlier states of the
code that nobody should have to read, and a history cannot be cleaned in parts without rewriting all of it. The script
exports the files, makes the one commit, then runs the hygiene scan, the publication check and the unit tests over the
result. It never pushes.

## Settings
What the repository's settings hold beside the rulesets of [governance.md](governance.md#the-rulesets), for whoever has to set
them again:
- Features: Issues and Discussions on, Wiki and Projects off; squash merge only, branches deleted after merge.
- Security: private vulnerability reporting, secret scanning with push protection, Dependabot alerts, CodeQL
  (`.github/workflows/codeql.yml`).
- Social preview: `docs/brand/social-preview.png`. Website: `https://psychevus.com/patuvra`.
- Contributor licence agreement: a check such as CLA Assistant (a GitHub App, it needs no Actions) with `CLA.md`, before
  the first outside contribution is merged.
