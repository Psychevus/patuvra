# Competitor recheck, 15 December 2026

Read from the projects' own Git tags (`git ls-remote --tags`, then the tagged commit's date) and the changelog files in
those tagged trees. Nothing was installed or tested hands-on. Hosted platforms (Railway, Render, Fly.io, Vercel) were
not rechecked this time.

| Project | Newest release tag | Tagged | Read | What it changes for the matrix |
|---|---|---|---|---|
| Coolify | v4.7.11 | 2026-12-14 | `CHANGELOG.md` at the tag, 4.7.7 to 4.7.11 | A large hardening release (access checks across the panel, S3 endpoints pinned, `/data/coolify` mode 700, uploads bounded) and backup SFTP through OpenSSH with post-quantum key exchange. Added since 4.7.6: weak-key warnings, server patch notices, Compose `include`, service catalog updates. No mark moves. |
| Dokploy | v0.31.12 | 2026-12-11 | tag only (no changelog in the tree; release notes not reachable from the sandbox) | Not assessed beyond the version. |
| CapRover | v1.17.0 | 2026-12-11 | `CHANGELOG.md` at the tag | Compose `command`/`entrypoint`, deployment history view, Git auth choice, secure randomness for one-click secrets, cluster setup over OpenSSH with post-quantum key exchange. No mark moves. |
| Kamal | v2.12.0 | 2026-06-18 | release page (2.11.0, 2.12.0) | OpenTelemetry for deploy logs, a local registry for remote builders, deploy-lock waiting. No mark moves. |
| Dokku | v0.38.34 | 2026-10-30 | `HISTORY.md` at the tag | Bug fixes. No mark moves. |

Correction: the 12 December recheck named Coolify 4.7.6, Dokploy 0.30 and Kamal 2.10 as current. Dokploy 0.31.0 was
tagged on 5 November and Kamal 2.12.0 on 18 June, so that line was already out of date when it was written. The
marks it supported did not depend on those versions.
