# Integration center (0.4.0)

Bridge > Integrations shows **capabilities first**: what Patuvra can do right now (import from GitHub,
public domains without open ports, login-protected URLs, off-server and ransomware-resistant backups,
a database per preview, ...) and exactly which connection and permission unlocks each one. Providers
come second. Code: `pctl/integrations.py` (stdlib only), API in `pctl/console.py`, UI in
`console/flows.js`.

## Rules
* **Narrow credentials.** Each provider asks for the smallest credential that does the job and the
  card says what Patuvra can *never* do with it.
* **Probe before storing.** A credential is tested with read-only calls; if its identity probe fails,
  nothing is stored. Capabilities show as verified, "read works" (write proven on first use),
  missing or error. Protection claims (R2 deletion protection) need proof: "read works" never counts.
* **Encrypted, write-only.** Credentials are age-encrypted to the store's own key
  (`/etc/paas/keys/integrations.agekey`, since 0.23; the host's key before) in
  `/etc/paas/integrations/<id>.age` (backed up encrypted; the recovery kit carries the key), decrypted
  only in memory. The store has its own key because Bridge needs these credentials and must not hold
  the host's, which decrypts every app's secrets: the console broker's unit hides the host's key.
  Bootstrap moves an older store to the new key once (`pctl integrations rekey`) and records it; after
  that the host's key never opens anything in the store, root's reads included (the console writes
  that directory). Root writes and reads the files there without following a link (R11-2). Credentials are never returned by the API (fingerprints only), never on a command line (auditd
  records argv; the CLI reads JSON on stdin) and added to pctl's redaction set before any call.
* **No external change without approval.** Probes only read (the R2 lock probe writes one tiny
  object). Creating tunnels, DNS records, Access apps or database branches are separate, confirmed
  actions that need the owner's approval; this release plans them, it does not perform them.
* **Admin sessions only.** Connecting needs `sudo pctl console --role admin`; read and deploy
  sessions can look but not change.

## Providers
| Provider | Credential | Capabilities (probe) | Never |
|---|---|---|---|
| GitHub | Private GitHub App from a one-click manifest (Contents read, Actions read, Metadata) | repo.read (installation token lists repos), actions.read, events (needs a tunnel) | push, merge, open PRs, change workflows, read secrets |
| GHCR | classic PAT with only read:packages (GitHub App and fine-grained tokens cannot pull) | pull (registry token for a package) | push, delete |
| Cloudflare | account-owned API token from a prefilled template | token (verify), tunnel, dns, access (read probes) | other zones, billing, R2 data |
| Cloudflare R2 | none in Bridge since 0.24: the bucket-scoped S3 key (Object Read & Write) is in `/etc/paas/backup.env`, which root reads | read and write from root's record of the backups, lock (root's delete must be refused with 409) | keep a key to the bucket, change lock rules, touch other buckets |
| Neon | project-scoped API key | project, branches | delete the project |
| Supabase | scoped access token | health, pooler | read data, change settings |
| Notifications | an address you own: ntfy topic, Slack/Mattermost/Discord webhook, or a JSON receiver | send (a test message must get 2xx; sent on save and on check) | read anything, send secret values (messages are redacted); `pctl notify --set` takes precedence (docs/notifications.md) |
| Telegram vault (experimental) | bot token (@BotFather) + a private channel, found automatically | bot (getMe), channel (private, administered), post, pin, delete (rights from getChatMember) | read other chats, post elsewhere, hold the decryption key (docs/vault.md) |

## GitHub App (manifest flow)
Bridge posts the manifest to github.com (CSP `form-action` allows exactly github.com); the owner
clicks Create; GitHub redirects the browser to `/github-callback?code&state` on the console origin;
the console checks the single-use state (1 h) and exchanges the code for the app key once. After
"Install", GitHub redirects again with `installation_id`, which is never trusted: the console asks
GitHub (JWT) which installations exist. The JWT is RS256-signed with openssl (stdlib has no RSA); the
key only touches /dev/shm for the duration of the signature. Not yet exercised against github.com
(it creates an external resource): first real run needs the owner.

## Backups: why R2 needs proof
R2 has no versioning: once a lock is gone, deletes are final. A single long-lived restic repository
would need **indefinite** locks, because restic keeps reusing old data packs and an age-based lock
expires data that new snapshots still need. Indefinite locks grow storage without bound and block
legitimate maintenance, so they are not used. Instead each month gets its own repository
(`RESTIC_EPOCH=monthly`, `epoch-YYYY-MM/`). Every snapshot then references only objects uploaded in its
own month, and a time-limited lock per monthly prefix covers it completely. A lifecycle rule expires
whole months after their lock ends. `pctl backup lock-rules` generates both. Storage is bounded at about
(lock days + 35) / 30 full copies, no prune is ever needed, and `locks/` is never locked. Any token
with R2 admin rights can remove the rules, so `Verify deletion protection` also checks that the
Cloudflare token stored on this host cannot read the bucket's lock configuration. Pruning happens
only from the owner's computer with a short-lived admin token (backup-restore.md).

A refused delete proves the rule it hit, nothing more. Each month's rules therefore lock that month's own
`epoch-YYYY-MM/lockprobe`, and "Ransomware-resistant backups" (with readiness's "Backups cannot be deleted
from this host") is judged for the backups themselves: their repository must be this month's, at the root of
the bucket where the delete was refused, as `backup.env` says (root's record of it), and the refusal must be
this month's, from root's check after each backup with `backup.env`'s own key or from `Verify deletion
protection` here. "Off-server backups" says where the backups go, not what a connection could do. Until 0.24
a refused delete in `lockprobe/` of the connected bucket counted, wherever the backups were (R11-37).

Since 0.24 Bridge keeps no key to the bucket. Up to 0.23 it asked for the bucket-scoped key and kept it in the
integration store, which the console's broker decrypts: a broker taken over could write the bucket and delete
every object no lock rule covered (an older month's packs, say: `release/evidence/apex3/backup_key_out_of_bridge.txt`).
The key lives in `backup.env` alone, root's file, and `Verify deletion protection` asks root to prove this month's
lock with it in its own unit (`pctl bridge backup-verify-lock`, the same as `sudo pctl backup verify-lock`);
Bridge then adds whether its Cloudflare token could change the bucket's lock rules, which can only lower the
claim. A key Bridge kept before 0.24 is named by the doctor and on the R2 card (Remove the old key) until it is
removed; nothing uses it.

## GitOps trust (pctl gitops_status, commit_trust)
* Signers: fingerprints, and a signer whose **private key is on this host** is flagged (today: the
  synthetic `platform-ci`, A9).
* Verified merges (opt-in `accept_verified_merges`): a merge made in GitHub's UI is applied only if its
  first parent is trusted, the merged branch head is signed by an allowed signer and its tree equals
  `git merge-tree` of the two parents. The owner's signing key never needs to be on the host, and
  GitHub's web-flow signature is not needed: the content is proven, not the person who clicked merge.
