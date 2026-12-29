# Repositories on any Git host

This page is about the repositories your **apps** are built from. The one repository that says what runs, the state
repository, is in [the last section](#the-state-repository-on-a-host-of-your-own).

An app's `[autodeploy] repo` can live on GitHub, GitLab, Gitea, Forgejo, Codeberg, Bitbucket or any other Git
server. Public repositories are read over https. Private ones are read over SSH with a deploy key that belongs to
that one app and can only read.

| Address | Means |
|---|---|
| `https://gitlab.com/acme/shop.git` | a public repository, read anonymously over https (no user or password in the address) |
| `git@gitlab.com:acme/shop.git` | a private repository, read over SSH with the app's deploy key |
| `ssh://git@git.example.com:2222/team/shop.git` | the same on another port |
| `git@git.example.com:/srv/git/shop.git` or `ssh://git@git.example.com/srv/git/shop.git` | a directory on a server with nothing but git and SSH; without the slash before it (`git@git.example.com:shop.git`) it is in the user's home |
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

## The state repository on a host of your own

After `pctl setup` the state repository and the key that signs it are on the server. For production, keep both somewhere
else: then root on the server cannot approve its own changes, and what should run survives the server. It takes about ten
minutes and no reinstallation. You need an empty **private** repository on any Git host (`git@git.example.com:me/state.git`
below) and Git 2.34 or later on your computer.

**1. On the server: a key that can only read.**
```bash
sudo ssh-keygen -q -t ed25519 -N '' -C state-repository -f /etc/paas/keys/deploy_key
sudo cat /etc/paas/keys/deploy_key.pub                # add it to the repository as a deploy key WITHOUT write access
ssh-keyscan -t ed25519 git.example.com | sudo tee /etc/paas/ssh_known_hosts
ssh-keygen -lf /etc/paas/ssh_known_hosts              # compare with the fingerprint your Git host publishes
```

**2. On your computer: the history, and a key that signs.**
```bash
git clone root@SERVER:/srv/git/state.git && cd state
git remote set-url origin git@git.example.com:me/state.git && git push origin main
ssh-keygen -t ed25519 -C you@example.com -f ~/.ssh/state-signing      # use a passphrase
git config gpg.format ssh; git config user.signingkey ~/.ssh/state-signing; git config commit.gpgsign true
```
Push the history as it is: the server applies only what continues the commit it applied last, and refuses an empty or
rewritten one.

**3. On the server: follow it.**
```bash
echo 'you@example.com namespaces="git" ssh-ed25519 AAAA…' | sudo tee -a /etc/paas/allowed_signers    # state-signing.pub
sudoedit /etc/paas/platform.toml       # repo_url = "git@git.example.com:me/state.git", onboarding_local_commit = false
sudo pctl reconcile                    # must end without an error and change nothing
```

**4. Try it, then retire the server's own key.** Change something small in an `apps/…/paas.toml`, commit, push, and watch
`pctl status`. When that deployed, delete the `platform-host` line from `/etc/paas/allowed_signers`: from now on the
server cannot sign for itself. `pctl readiness` shows "Desired state is signed off this host", and you need a new
[recovery kit](runbooks/backup-restore.md#the-keys-a-restore-needs-never-in-a-backup-recovery-kit).

What changes in daily use: Bridge can no longer commit for you. Its Launch and Settings pages show the files instead, and you
commit them yourself.

To move it once more, to another host or another name, repeat steps 2 and 3 without the signing key. A `repo_url` whose
repository lacks this server's history is refused, and what runs stays as it is.
