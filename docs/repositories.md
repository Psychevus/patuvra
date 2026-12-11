# Repositories on any Git host

An app's `[autodeploy] repo` can live on GitHub, GitLab, Gitea, Forgejo, Codeberg, Bitbucket or any other Git
server. Public repositories are read over https. Private ones are read over SSH with a deploy key that belongs to
that one app and can only read.

| Address | Means |
|---|---|
| `https://gitlab.com/acme/shop.git` | a public repository, read anonymously over https (no user or password in the address) |
| `git@gitlab.com:acme/shop.git` | a private repository, read over SSH with the app's deploy key |
| `ssh://git@git.example.com:2222/team/shop.git` | the same on another port |
| `github-shop:Acme/shop.git` | the older form: an alias in root's `~/.ssh/config` (GitHub only, still accepted) |

Nested groups (`gitlab.com/acme/web/shop`) work. Bitbucket serves SSH only on `ssh.bitbucket.org` since
2026-12-10, so `git@bitbucket.org:...` is read from there, with the same pinned keys. The host type is recognised for gitlab.com, github.com,
bitbucket.org, codeberg.org and gitea.com; for a self-hosted server set it once so links in Bridge go to the right
pages:

```toml
[autodeploy]
repo = "git@git.example.com:team/shop.git"
forge = "gitea"          # github, gitlab, gitea (also Forgejo), bitbucket or git (no web links)
build = "server"
```

Repositories outside GitHub are built on this server (`build = "server"`). Builds in GitHub Actions, the CI gate,
branch previews and GitHub deployment statuses use GitHub's own identity tokens and stay GitHub-only.

## Connecting a private repository

Bridge > Launch: paste the SSH address and the app's name, then follow the screen. From the command line:

```
sudo pctl repo connect shop git@gitlab.com:acme/shop.git
```

1. **The host.** The server keeps its own list of trusted SSH host keys in `/etc/paas/keys/deploy/known_hosts`,
   separate from root's. The keys that GitHub, GitLab and Bitbucket publish ship with Patuvra, and Codeberg's are
   accepted only when they match its published fingerprints. For any other host the command shows the
   fingerprints the host offers; compare them with what that server's admin publishes, then confirm:
   `sudo pctl repo connect shop git@git.example.com:team/shop.git --fingerprint SHA256:...`
   (or `sudo pctl repo trust git.example.com --fingerprint SHA256:...`). A host key that changes later stops every
   fetch with a clear message instead of being accepted.
2. **The key.** The first run makes an ed25519 key for the app (`/etc/paas/keys/deploy/<app>`, root only) and
   prints its public half with where to add it: GitHub Settings > Deploy keys, GitLab Settings > Repository >
   Deploy keys, Gitea and Forgejo Settings > Deploy Keys, Bitbucket Repository settings > Access keys. Leave write
   access off.
3. **The check.** Run the command again (or press Check again in Bridge). It reads the branches without cloning;
   once that works it prints the `[autodeploy]` lines to use.

Every SSH call uses only that app's key, only the pinned host keys, no agent, no user SSH config and no
interactive prompt. One app's key cannot read another app's repository unless the owner adds it there too.

## Managing keys

| Command | Role | Does |
|---|---|---|
| `pctl repo check APP` | read | reads the configured repository's branches and says what is missing |
| `pctl repo key APP [--rotate]` | admin | shows the app's public key; `--rotate` replaces it (add the new one, then remove the old one from the host) |
| `pctl repo forget-key APP` | admin | deletes the app's key from this server |
| `pctl repo trust HOST [--port N] [--fingerprint SHA256:...]` | admin | pins a host's SSH key |

Each change is recorded in the audit trail (`repo.key_made`, `repo.key_removed`, `repo.host_trusted`).
