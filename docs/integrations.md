# Connections to other services

Bridge > Integrations shows first **what Patuvra can do** right now (launch from a repository, public domains without
open ports, pages behind your login, backups off this server, alerts, ...) and, for what it cannot do yet, the one
connection that unlocks it. The connections come second. None of them is needed to run apps. On the server:
`pctl integrations list`. Code: `pctl/integrations.py`, API in `pctl/console.py`, UI in `console/pages.js`.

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
* **No change at a provider without your word.** Probes only read (the R2 lock probe writes one tiny
  object). The tunnel, DNS records and Access apps of a domain are an action of their own: `pctl domain plan` shows them,
  and nothing is created before you confirm `pctl domain apply` ([domains.md](domains.md)).
* **Only what is used.** A provider is offered when something in Patuvra works with it, and it asks for the permissions that
  something needs. Up to 0.26 Bridge also took a Neon and a Supabase key and promised "a database per preview" and "database
  health next to the apps" for them; no code did either. A key given then is shown as not used: disconnect it and revoke it.
* **Admin sessions only.** Connecting needs `sudo pctl console --role admin`; read and deploy
  sessions can look but not change.

## Providers
| Provider | Credential | Capabilities (probe) | Never |
|---|---|---|---|
| GitHub | Private GitHub App from a one-click manifest (Deployments: write, and the Metadata every App has) | deployments.write: each deploy shows on GitHub as queued, live, failed or waiting | read your code or your secrets, push, merge, open PRs, change workflows |
| GHCR | classic PAT with only read:packages (GitHub App and fine-grained tokens cannot pull) | pull: push-to-deploy takes the images of a private package | push, delete |
| Cloudflare | account-owned API token from a prefilled template | token (verify), tunnel, dns, access (read probes) | other zones, billing, R2 data |
| Cloudflare R2 | none in Bridge since 0.24: the bucket-scoped S3 key (Object Read & Write) is in `/etc/paas/backup.env`, which root reads | read and write from root's record of the backups, lock (root's delete must be refused with 409) | keep a key to the bucket, change lock rules, touch other buckets |
| Notifications | an address you own: ntfy topic, Slack/Mattermost/Discord webhook, or a JSON receiver; and a second one, for what that does not take | send (a test message to each must get 2xx; sent on save and on check) | read anything, send secret values (messages are redacted); `pctl notify --set` takes precedence (docs/notifications.md) |
| AI provider | an API key of Claude, Gemini or ChatGPT, or the address of any OpenAI-compatible endpoint, one of your own (Ollama) too | chat (one tiny test request on save and on check): Ask Bridge answers questions with read-only tools | change anything (a rollback it prepares waits for your word), send secret values; what it does send to the provider: [ask-bridge.md](ask-bridge.md) |
| Telegram vault (experimental) | bot token (@BotFather) + a private channel, found automatically | bot (getMe), channel (private, administered), post, pin, delete (rights from getChatMember) | read other chats, post elsewhere, hold the decryption key (docs/vault.md) |

## GitHub App (manifest flow)
The App is for one thing: the deployments GitHub shows beside a commit and a pull request. Reading a repository needs no App:
Launch and push-to-deploy read public ones over HTTPS and private ones with a deploy key of their own
([repositories.md](repositories.md)). An App made with 0.26 or earlier may also read your code and your workflow runs; its card
says so, and you can take both away in the App's settings on GitHub.

Bridge posts the manifest to github.com (CSP `form-action` allows exactly github.com); the owner
clicks Create; GitHub redirects the browser to `/github-callback?code&state` on the console origin;
the console checks the single-use state (1 h) and exchanges the code for the app key once. After
"Install", GitHub redirects again with `installation_id`, which is never trusted: the console asks
GitHub (JWT) which installations exist. The JWT is RS256-signed with openssl (stdlib has no RSA); the
key only touches /dev/shm for the duration of the signature. The flow is tested against a stand-in for GitHub's API, not yet
against github.com itself.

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

On any other S3 server the proof is Object Lock (`pctl/s3lock.py`, since 0.27). There a plain delete always succeeds, it only
hides the object, so root tries to delete the version it has just written, also with the bypass of governance mode, and
reads the retention: 31 days or more, and this month's repository begun under it. In compliance mode nobody can lift it,
and the level is "Independently protected, immutable"; R2 cannot show that much (backup-restore.md).

## Who may change what runs
* Signers: `pctl readiness`, on Bridge's overview too, lists who may sign and names a signer whose **private key is on this
  host**: whoever is root here can then sign for it. A server that keeps its own state repository starts that way
  ([repositories.md](repositories.md#the-state-repository-on-a-host-of-your-own) moves it off).
* Verified merges (opt-in `accept_verified_merges`): a merge made in GitHub's UI is applied only if its
  first parent is trusted, the merged branch head is signed by an allowed signer and its tree equals
  `git merge-tree` of the two parents. The owner's signing key never needs to be on the host, and
  GitHub's web-flow signature is not needed: the content is proven, not the person who clicked merge.
