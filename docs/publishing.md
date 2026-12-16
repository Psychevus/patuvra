# Publishing the public repository

The public repository starts from a **fresh history**: one first commit with exactly the files of a reviewed
commit of the private development repository. The private repository keeps the full history.

## Why not the development history
A scan of every commit, branch and tag of the development repository (`tools/publish/hygiene.py --history`) finds
no key material, tokens, server addresses or private domains in any file. Their content is clean because the tree
was exported with a hygiene scan from the start. What the history does hold:

- commits authored with a personal address, not the project's public identity;
- branches with earlier states of the code, kept for the development record, not meant for the public;
- test data from before later clean-ups (for example a test address on a real domain).

None of this is dangerous, but none of it belongs in the public record, and a history cannot be cleaned
selectively without rewriting every commit. A fresh history has none of it by construction.

## How
1. Settle the open items in docs/licensing.md, "Before publication" (contact addresses, licensor, repository URL,
   release key), and run the VM release gate on the commit to publish ([release-gate.md](release-gate.md)).
   `PAAS_RELEASE=1 python3 -m unittest tests/unit/test_publication.py` passes only when both are done.
2. Write the words that must never appear (this installation's IP addresses, domains, the owner's name) into a
   file **outside** the repository, one per line.
3. Build the public repository:
   ```bash
   tools/publish/fresh-history.sh --ref <reviewed commit or tag> --out ../patuvra-public \
     --author "Patuvra maintainers <public address>" --deny-file ~/patuvra-deny.txt
   ```
   It exports the files, makes the one commit, then runs the hygiene scan over the new repository (files and
   commit identities), the release gate and the unit tests. It never pushes.
4. Create the public repository (empty, no README or licence from the hosting service), then push as the script
   prints. Enable private vulnerability reporting (SECURITY.md) and protect `main`.
5. Sign the first release tag with the release key (docs/upgrade.md).
6. Serve `get.sh` of that tag at `https://psychevus.com/patuvra/get.sh` (the address README.md and docs/install.md
   give), byte for byte, and check it: `curl -fsSL .../get.sh | diff - get.sh`.
   Serve it again at every release: its `FLOOR` is the release it comes from (`tests/unit/test_release_rollback.py`
   keeps it equal to `pctl/pctl.py`'s VERSION), and an older copy accepts releases down to an older floor.
7. Dress the repository (Settings):
   - About: "Your own server, run like a platform: deploys from Git, health-gated releases, encrypted backups and
     a console that explains itself.", website `https://psychevus.com/patuvra`, topics `self-hosted paas
     deployment devops docker gitops security mcp homelab vps`.
   - Social preview: `docs/brand/social-preview.png`.
   - Features: Issues and Discussions on, Wiki and Projects off; squash merge only, branches deleted after merge.
   - Security: private vulnerability reporting, secret scanning with push protection, Dependabot alerts, CodeQL
     (`.github/workflows/codeql.yml`).
   - Branch protection on `main`: pull requests only, the `tests` checks required, signed commits.
   - Contributor licence agreement: install CLA Assistant (a GitHub App, it needs no Actions) with `CLA.md`.
   - Issue chooser: add `contact_links` to `.github/ISSUE_TEMPLATE/config.yml` for "Report a vulnerability"
     (`<repository>/security/advisories/new`) and Discussions, and a tests badge and a release badge to README.md.
8. Publish a GitHub release for the tag with the matching CHANGELOG.md section.

From then on the public repository is the upstream: development happens there, so that outside pull requests and
the maintainers' work share one history. Patuvra Pro lives in a separate private repository and builds on the
public one; no Pro code is ever committed here.

## The hygiene scan
`tools/publish/hygiene.py [--history] [--deny-file FILE] [REPO]` reports private keys, age identities, GitHub,
AWS, Slack, Telegram and API-key shapes; public IPv4 addresses (documentation ranges, public resolvers and the
Cloudflare ranges the code names are expected); e-mail addresses outside reserved example domains; home folders
named after a person; and every word of the deny file. With `--history` it also checks author, committer and
tagger addresses. A unit test runs it over the working tree, so a new finding fails the suite before it is ever
committed.
