# Runbook: SSH keys, key-only login and the AI operations account

Two things are set up here, each by itself and each reversible: a key for you, after which password login can be
switched off, and, if you want one, an SSH login of its own for an AI assistant, which can look but not change.

The tool is on every server, and it runs as root:
```bash
cd /usr/local/lib/patuvra/current/host        # the commands of this page are run from here
./ssh-access.sh status
```
Each stage takes a backup first (`/root/backups/*-pre-ssh-*`), runs `sshd -t` before it reloads sshd, and reloads
instead of restarting, so open sessions stay up. `tests/vm/ssh-access-flow.sh` rehearses all of it in a virtual machine.

**Who still uses a password?** `./ssh-access.sh password-clients` lists every user@address whose
most recent login in the last 14 days used a password, from the sshd journal.
Key-only mode would lock each of them out at its next connection, which is why stage B refuses while the list is not
empty.

## 0. On your computer: create two keys
The two keys must be separate, so the AI's access can be revoked without touching yours.

macOS / Linux:
```bash
ssh-keygen -t ed25519 -f ~/.ssh/patuvra_admin -C "patuvra-admin"    # use a passphrase
ssh-keygen -t ed25519 -f ~/.ssh/patuvra_agent -C "patuvra-agent"
```
Windows (PowerShell):
```powershell
ssh-keygen -t ed25519 -f $env:USERPROFILE\.ssh\patuvra_admin -C "patuvra-admin"
ssh-keygen -t ed25519 -f $env:USERPROFILE\.ssh\patuvra_agent -C "patuvra-agent"
```
Send only the two `.pub` files: `patuvra_admin.pub` and `patuvra_agent.pub`. Private keys never
leave your computer. `check-key` refuses a private key without printing it.

Optional `~/.ssh/config`:
```
Host patuvra-admin
  HostName <server address>
  User root
  IdentityFile ~/.ssh/patuvra_admin
  IdentitiesOnly yes
Host patuvra-agent
  HostName <server address>
  User patuvra-agent
  IdentityFile ~/.ssh/patuvra_agent
  IdentitiesOnly yes
  ForwardAgent no
```

## 1. Stage A: install keys (additive; password login unchanged)
```bash
./ssh-access.sh install-keys /path/patuvra_admin.pub /path/patuvra_agent.pub      # the second one only for an AI's own login
```
* Adds the owner key to `/root/.ssh/authorized_keys` (idempotent).
* Writes the agent key to `/etc/ssh/patuvra/patuvra-agent.keys`. The file is owned by root, so the
  agent cannot add keys or remove its own limits. The key carries the options
  `no-agent-forwarding,no-X11-forwarding,no-user-rc`.
* Installs `/etc/ssh/sshd_config.d/10-patuvra-agent.conf`. This `Match User patuvra-agent` block
  allows key login only and turns off agent, X11, tunnel and remote forwarding. Settings for every
  other user are unchanged (verified with `sshd -T`).

Test from your computer, keeping the current session open:
```bash
ssh patuvra-admin true
ssh patuvra-agent 'sudo -n pctl status'
```

## 2. Whatever connects with the password: give it a key
An editor, a backup tool or an AI assistant that logs in as root with the password stops working at stage B. Before it:
* **Keep the login, change only the method**: in that program's SSH settings choose the identity file
  `~/.ssh/patuvra_admin` (or add `IdentityFile` to the `~/.ssh/config` entry it uses), and connect once. On the server
  `./ssh-access.sh password-clients` then no longer lists your address.
* **Or give an AI assistant its own login** (recommended for everyday work): it connects as
  `patuvra-agent@<server>` with `~/.ssh/patuvra_agent`, and the root login is kept for deliberate work.

What the agent's login can do:
* read what `sudo -n pctl status`, `doctor`, `logs` and the other reading commands answer, and the docs in
  `/usr/local/share/patuvra/docs/`;
* ask for a rollback, which waits until a person runs `pctl confirm`. It cannot deploy;
* not read `/root`, Docker, keys or secrets. Its guard's settings file belongs to root, so it cannot take the guard away.
  The guard does nothing in root's own sessions.

## 3. Stage B: key-only login, with an automatic revert
```bash
./ssh-access.sh password-clients      # must be empty: nobody whose last login used a password
./ssh-access.sh disable-passwords 15
```
* Refuses while `password-clients` lists anyone. `--despite-password-clients` overrides this; use it
  only if you know that client has a working key. The automatic revert still protects you.
* Installs `01-patuvra-auth.conf`, which sets `PasswordAuthentication no`,
  `KbdInteractiveAuthentication no` and `PermitRootLogin prohibit-password`. sshd uses the first
  value it reads, so this file overrides `50-cloud-init.conf`.
* Starts a timer, `patuvra-ssh-revert.timer`. If you do nothing, password login comes back after
  15 minutes.
* Confirm from a **new** key login as root:
  ```bash
  ssh patuvra-admin
  /usr/local/lib/patuvra/current/host/ssh-access.sh confirm
  ```
  `confirm` refuses unless the journal shows a key login as root after key-only mode started.

## Recovery
| Situation | Action |
|---|---|
| Locked out within the revert window | wait for the revert, or for the time left: `systemctl list-timers patuvra-ssh-revert.timer` |
| Locked out after confirming | provider control panel, KVM console: log in as root with the password (sshd settings don't apply to the console), then `/usr/local/lib/patuvra/current/host/ssh-access.sh revert-passwords` |
| Console unusable | provider rescue mode: mount the disk, delete `etc/ssh/sshd_config.d/01-patuvra-auth.conf`, reboot normally |
| Undo stage A | delete the owner key line from `/root/.ssh/authorized_keys`, then `rm /etc/ssh/sshd_config.d/10-patuvra-agent.conf /etc/ssh/patuvra/patuvra-agent.keys && sshd -t && systemctl reload ssh` |
| AI misbehaves / agent key leaked | `./ssh-access.sh revoke-agent` (new logins refused), then `pkill -u patuvra-agent` (ends open sessions) |
| Rotate a key | revoke-agent (agent key only) or remove the owner key line, then run `install-keys` again with the new `.pub` |

Keep the root password set (`passwd -S root` shows `P`), because the provider console needs it.
`disable-passwords` warns if it is missing.

## Status
```bash
./ssh-access.sh status   # fingerprints, effective settings, advertised methods, pending revert
```
