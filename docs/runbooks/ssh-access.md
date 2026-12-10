# Runbook: SSH keys, key-only login and the AI operations account (Phase 1b)

Tool: `host/ssh-access.sh` (root, on the host). Each stage is reversible. Each stage takes a
backup first (`/root/backups/*-pre-ssh-*`), runs `sshd -t` before any reload, and reloads sshd
without restarting it, so open sessions stay up. Validated in the PoC VM against a copy of the
production sshd configuration with `tests/vm/ssh-access-flow.sh`: 54/54 checks
(`/root/platform-evidence/rehearsals-2026-12-02/ssh-access-flow.log`). The VM is prepared
reproducibly by `tests/vm/ssh-access-prep.sh`.

**Who still uses a password?** `host/ssh-access.sh password-clients` lists every user@address whose
most recent login in the last 14 days used a password, from the sshd journal. On 2026-12-02 this was a
single client: the agent client's SSH connection, logging in as root with the password (8 logins,
never a key). Key-only mode would lock that connection out at its next reconnect. That is why stage B
refuses while the list is not empty.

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
host/ssh-access.sh install-keys /path/patuvra_admin.pub /path/patuvra_agent.pub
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

## 2. Switch the agent client's connection to a key
Today the agent client connects as root with the password. Change its SSH connection so that it uses a
key, then reconnect once. Do this before stage B.
* **Keep root, change only the method** (no change in how the agent works): in the client's SSH
  connection settings, choose the identity file `~/.ssh/patuvra_admin` (or add `IdentityFile` to the
  `~/.ssh/config` entry the client uses). Reconnect. On the server, run
  `host/ssh-access.sh password-clients`; it must print nothing for your address.
* **Or move the agent to the agent account** (recommended for routine work; it limits what the AI can
  do): connect as `patuvra-agent@<server>` with `~/.ssh/patuvra_agent`. Remove the root connection,
  or keep it only for deliberate admin work.
* The agent account has the docs in `/usr/local/share/patuvra/docs/`.
* The guard's settings file is owned by root, so the agent cannot remove the hook. The hook does nothing
  in root sessions.
* The agent cannot read `/root` (including this repository), Docker, keys or secrets. It cannot
  deploy. It can request a rollback, which waits for a human to run `pctl confirm`.
* Admin work, and anything that handles real secrets, stays with the owner. Run the reviewed
  commands in your own admin session (`ssh patuvra-admin`).

## 3. Stage B: key-only login, with an automatic revert
```bash
host/ssh-access.sh password-clients      # must be empty: nobody whose last login used a password
host/ssh-access.sh disable-passwords 15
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
  /root/platform/host/ssh-access.sh confirm
  ```
  `confirm` refuses unless the journal shows a key login as root after key-only mode started.

## Recovery
| Situation | Action |
|---|---|
| Locked out within the revert window | wait for the revert, or for the time left: `systemctl list-timers patuvra-ssh-revert.timer` |
| Locked out after confirming | provider control panel, KVM console: log in as root with the password (sshd settings don't apply to the console), then `host/ssh-access.sh revert-passwords` |
| Console unusable | provider rescue mode: mount the disk, delete `etc/ssh/sshd_config.d/01-patuvra-auth.conf`, reboot normally |
| Undo stage A | delete the owner key line from `/root/.ssh/authorized_keys`, then `rm /etc/ssh/sshd_config.d/10-patuvra-agent.conf /etc/ssh/patuvra/patuvra-agent.keys && sshd -t && systemctl reload ssh` |
| AI misbehaves / agent key leaked | `host/ssh-access.sh revoke-agent` (new logins refused), then `pkill -u patuvra-agent` (ends open sessions) |
| Rotate a key | revoke-agent (agent key only) or remove the owner key line, then run `install-keys` again with the new `.pub` |

Keep the root password set (`passwd -S root` shows `P`), because the provider console needs it.
`disable-passwords` warns if it is missing.

## Status
```bash
host/ssh-access.sh status   # fingerprints, effective settings, advertised methods, pending revert
```
