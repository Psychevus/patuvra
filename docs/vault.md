# Vault: an experimental encrypted copy of the backups in a private Telegram channel

**Status: experimental, secondary.** The vault is an extra off-site copy of the backups. Telegram is
not durable object storage: it offers no SLA, accounts and bots can be banned, and its limits can
change. The vault never replaces a primary off-site target (Cloudflare R2, Backblaze B2, any
S3-compatible store, or SFTP, all configured through `RESTIC_REPOSITORY`). Use it as a second,
independent, zero-cost copy, or as the only off-site copy until a primary target exists.

The same encrypted volumes can also leave the server as an **offline recovery package** (a zip you
download and keep), which needs neither Telegram nor a bot (see [Offline recovery package](#offline-recovery-package)).

## What it is, and what it is not

- **A transport, not a backup engine.** `pctl backup run` already makes database-consistent restic
  snapshots: `pg_dump` for PostgreSQL, RDB for Valkey, files with a SHA-256 manifest. The vault
  copies the files of that restic repository. restic has already encrypted, deduplicated and
  authenticated them. Nothing is backed up twice, and no second backup format exists.
- **Owner-only decryption.** Every object is encrypted again with [age](https://age-encryption.org)
  to the owner's **public** keys before upload. The matching private keys never come to the server,
  and the server never asks for them. So neither Telegram nor a thief of the server can read the
  vault copy. Restore runs on the owner's computer.
- **Post-quantum by choice of key.** An `age1pq1…` recipient (age 1.3.0+, `age-keygen -pq`) makes
  every vault file ML-KEM-768 + X25519 hybrid; see [Encryption modes](#encryption-modes).
- **Self-describing.** Every volume carries its own header. A folder exported with Telegram Desktop
  can be rebuilt with no bot, no server and no manifest.
- **Signed manifest.** One manifest per change lists:
  - every volume: message id, file id, SHA-256 of the ciphertext;
  - every repository file: size, SHA-256, and the volumes that hold it;
  - the restic snapshots it covers;
  - by default, the recovery kit.

  The manifest is signed with the server's vault key (`ssh-keygen -Y sign`, Ed25519) and encrypted
  like the volumes. An **index message**, which the bot edits and the owner pins once, points at the
  newest manifest.

```
pctl backup run ──▶ restic repository (local, rest-server)
                          │  restic check (consistency gate), then list: snapshots, index, keys, data, config
                          ▼
                    pctl vault push ── pack ≤16 MiB ── age -R <owner keys> ── stanza check ──▶ sendDocument
                          │                                                                   (private channel)
                          └── manifest ── ssh-keygen -Y sign ── age ──▶ sendDocument ──▶ edit the index message
owner's computer: vault_restore.py fetch|folder|mirror  or  Restore-Vault.ps1 ── age -d -i <owner key> ── restic check
```

## Encryption modes

| Mode | Recipient | age stanza | Protects against | Needs |
|---|---|---|---|---|
| **post-quantum hybrid** | `age1pq1…` (1959 characters) | `mlkem768x25519` | today's attackers **and** a future quantum computer decrypting files recorded today ("harvest now, decrypt later"), as long as either ML-KEM-768 or X25519 holds | age **1.3.0+** to encrypt and to decrypt |
| classical | `age1…` (62 characters) or `ssh-ed25519` | `X25519` / `ssh-ed25519` | today's attackers; **not** a future quantum computer | any age |

- The mode is a property of the recipient set. age refuses to mix post-quantum and classical
  recipients in one file, so `pctl vault recipient add` refuses it too. To move from classical to
  post-quantum, remove the classical keys and add `age1pq1` keys: a new generation starts, and the
  older generations stay readable with the old keys.
- Every file is checked before it leaves the server: its age header must carry exactly the stanzas
  of the configured recipients (`assert_encrypted`). A file that would go out unencrypted, or to an
  unexpected key type, stops the push.
- Recipients are validated, not pattern-matched: bech32 checksum, exact payload size (1216 bytes for
  `age1pq1`: a 1184-byte ML-KEM-768 encapsulation key plus a 32-byte X25519 key; 32 bytes for `age1`),
  every ML-KEM coefficient below q = 3329 (FIPS 203 modulus check), no all-zero X25519 key. The key
  is stored exactly as given. Private keys (`AGE-SECRET-KEY-…`), plugin recipients and anything with
  whitespace inside are refused, and redaction removes `AGE-SECRET-KEY-PQ-1…` from every log.
- The fingerprint shown everywhere is `age:` + the first 16 hex digits of SHA-256 over the full
  recipient string, so two people can compare a 1959-character key in one glance.
- **What this does not mean.** Only the vault files are post-quantum. The manifest *signature* is
  classical Ed25519 (forging it would need a quantum computer at the time of the attack, and a forged
  manifest still decrypts nothing). The rest of the platform is classified channel by channel by
  `pctl crypto` ([crypto.md](crypto.md)); it is not quantum-resistant as a whole.
- **age version.** The server runs age 1.3.2, pinned by SHA-256 and verified against its Sigsum
  transparency-log proof (`tools/age/verify-release.sh`). Before bootstrap switches binaries, it
  decrypts every existing `/etc/paas` secret with the new one and refuses to continue on any
  difference. Files written by older age versions stay readable: the format is unchanged.

## Telegram's limits and how the vault handles them

The limits are taken from the Bot API documentation (core.telegram.org/bots/api) as of December 2026.

| Limit | Vault behaviour |
|---|---|
| Bots upload up to 50 MB, download up to 20 MB | Volumes hold at most 16 MiB of plaintext; age adds about 0.03 % (plus 1.6 KB of header per post-quantum recipient). Every object stays downloadable by a bot. Larger restic packs are split across volumes. |
| About 20 messages per minute in a channel; `429` carries `retry_after` | Sends are paced 3.2 s apart. A `429` waits `retry_after` (up to 120 s), otherwise the push stops cleanly and the next run resumes. |
| `deleteMessage` works only for messages younger than 48 hours | Nothing is deleted automatically. Superseded manifests and retired generations stay as older recovery points until the owner decides (see [Retention](#retention-nothing-is-deleted-without-the-owner)). |
| Pinning needs the "Edit messages" right in a channel | The bot does not pin. It edits its own index message (which needs only "Post messages"); the owner pins that message once by hand. |
| File ids belong to one bot | The manifest records message ids too. With a replacement bot, `--rebind` forwards each message once to get a new file id, then deletes the forwarded copy. |
| `getChat` shows the pinned message | The index is found without the server: it is the pinned message. Or pass `--index-message ID`. |

## Least privilege for the bot

The bot needs one right: **Post messages**. With it, a bot can post, edit its own posts (the index)
and delete its own posts (a failure alert, a forwarded copy). Bridge and `pctl vault connect` read the
bot's rights and say which are not needed:

| Right | Needed | Why |
|---|---|---|
| Post messages | **yes** | uploads, the index message, the failure alert |
| Edit messages | no | only for pinning, which the owner does once by hand |
| Delete messages | no | the bot deletes only its own posts, which "Post messages" allows; nothing else is deleted automatically |
| everything else (invite, manage, ban, stories, video chats) | no | turn them off |

If the bot finds several channels where it is an administrator, `pctl vault connect` lists them and
connects only after `--chat ID` confirms one. With exactly one, it says which one it chose. A public
chat is refused.

## Consistency, integrity, idempotency

- **Consistency gate.** `restic check --no-cache` must pass before anything is listed, packaged or
  uploaded. A damaged repository is never copied.
- **Consistent listing.** restic writes packs, then their index, then the snapshot. The vault lists
  `snapshots/` first, then `index/`, `keys/` and `data/`. Every snapshot in the listing therefore
  has all of its data in the listing, even while a backup runs. The REST server is append-only.
- **Integrity at every step:**
  - each repository file is read and checked against its content address (the file name is its
    SHA-256) before upload; a damaged local file is refused, never copied;
  - each volume is checked to be age-encrypted to exactly the configured recipients before upload;
  - each volume's ciphertext SHA-256 is recorded;
  - the manifest is downloaded back and compared before the index points at it;
  - age's authenticated encryption detects any modification or truncation;
  - the restore tool checks every file's size and SHA-256, and can run `restic check --read-data`.
- **Authenticity.** age does not authenticate the sender. Anyone who knows the owner's public key can
  produce a valid age file. The manifest signature closes that gap. A volume counts only if its
  ciphertext hash is listed in a signed manifest. Every restore names the server's signer
  (`--signer SHA256:...`) and refuses a manifest signed by any other key; an unsigned manifest is
  refused whatever the flags. The index carries the manifest's SHA-256, and the restore compares it.
- **Who holds the signing key.** `/etc/paas/keys/vault_sign` is root's: the push runs in root's unit,
  and the console broker's unit hides the key (R10-8), so a broker taken over cannot sign a generation
  of its own, although it can decrypt the bot token and post to the channel. Bridge shows the public
  half. A process running as root can sign; see the threat model below.
- **Idempotent and resumable:**
  - the state (`/var/lib/paas/vault/state.json`) is written after every volume;
  - a sequence number is reserved before each upload;
  - an upload that reached Telegram but whose reply was lost becomes a recorded orphan. It is harmless:
    no manifest references it;
  - a file counts as held only once its last byte is uploaded.
- **Self-repair.** A sample of volumes is read back after each push, and all of them every 30 days.
  A volume that does not read back identically is forgotten, and its files are sent again on the
  next push.

## Generations

A generation is one complete copy of one repository. A new generation starts when:
- the repository changes (for example a new monthly epoch, `RESTIC_EPOCH=monthly`);
- the recipients change (old volumes cannot be re-keyed, so removing a key needs a fresh copy);
- more than 60 % of the uploaded bytes are obsolete (after a prune).

Within a generation, pushes are incremental: restic files are immutable, so only new files are sent.

## Retention: nothing is deleted without the owner

- A new generation does not remove the previous one. It is listed under "Older generations" (Bridge >
  Recovery, `pctl vault status`) with its message count and size, as an older recovery point.
- Superseded manifests stay in the channel; the index points at the newest.
- `pctl vault cleanup --delete gN` (or the button in Bridge) is the only way the bot deletes anything.
  It deletes what is younger than 48 hours and lists the rest, by message range or a filename search
  such as `pv-g2-`, for the owner to delete by hand. `pctl vault cleanup --done gN` records that.
- **Growth forecast.** `pctl vault status` shows what the channel holds, the average growth per day,
  and the projection for a year, so the owner can decide when to retire a generation.

## Scheduling and notifications

- `paas-backup.service` starts `paas-vault.service` after every complete backup (`OnSuccess=`).
  `paas-vault.timer` pushes twice a day (05:40 and 17:40 UTC, randomized by 20 minutes), also what an incomplete run
  stored.
- A push with nothing new sends nothing. Until a bot and a recipient are configured, and while the
  owner has paused it (`pctl automation pause vault --reason ...`), the service is a no-op.
- A failure is recorded as the event `vault.failed` (forwarded to `notify_url`) and shown in Bridge
  under Recovery. The channel gets at most one generic line per failure streak ("Vault: the upload
  step failed..."). The line names no host, no path and no error, and the bot deletes it when the
  next push succeeds.
- Freshness: Bridge marks the copy stale after 36 hours. Recovery shows the newest snapshot the
  vault holds, the last read-back, the key check and the last recovery proof.

## Key check: prove the key before you need it

`pctl vault challenge` writes `vault-key-check-<time>.age` to `/root/paas-recovery/`: an
ASCII-armored age file, encrypted to the configured recipients, that contains a random confirmation
code and nothing else. The server keeps only the code's SHA-256.

On your computer:
```powershell
age -d -i C:\keys\vault.key vault-key-check-20261203-120430.age
# or, from an unzipped recovery package:
.\Restore-Vault.ps1 -Key C:\keys\vault.key -KeyCheck .\vault-key-check-20261203-120430.age
```
Send back only the confirmation code (Bridge > Recovery > "Confirm my key", or
`pctl vault challenge verify CODE`). It proves that your private key opens files encrypted for this
vault, without the key or any backup leaving your computer. If the recipients change later, Bridge
marks the confirmation as "for an earlier key set".

## Recovery proof

`vault_restore.py` ends with a one-line receipt:

```
PVPROOF1 <vault>.<generation>.<manifest>.<files>.<bytes>.<restic-check>.<time>.<mac>
```

The MAC uses a key that exists only in the server's state and inside the encrypted manifest. Only
someone who decrypted the manifest can produce the line, and the server can tell a real restore from
a claim. Paste it into Bridge > Recovery, or run `pctl vault proof '<line>'`. Package restores report
generation 1,000,000 + the package number.

**End-to-end recovery of the real backups counts as proven only after the owner has restored on their
own computer and the proof line is recorded.** Tests with disposable keys prove the mechanism, not the
owner's key or copy.

## Offline recovery package

```bash
pctl vault package [--out DIR]          # default /root/paas-recovery
```

The package is `vault-recovery-<time>.zip` (mode 0600). It is built from the same consistency-checked
repository, freshly encrypted to the vault recipients, and needs no Telegram, no bot and no server:

| File | Content | Secret? |
|---|---|---|
| `vault/pv-pN-000001.age` … | the restic repository in volumes, age-encrypted | encrypted |
| `vault/pv-pN-manifest.age` | the signed manifest, including the recovery kit | encrypted |
| `vault_restore.py` | the restore tool (Python 3.9+, standard library only) | no |
| `Restore-Vault.ps1` | the Windows wrapper (Windows PowerShell 5.1 and PowerShell 7) | no |
| `README.txt`, `SHA256SUMS` | what this is; the SHA-256 of every other file | no |

`pctl vault package` and Bridge show the **SHA-256 of the zip**. Compare it after download, before
running anything inside:

```powershell
scp root@<server>:/root/paas-recovery/vault-recovery-20261203-120437.zip .
(Get-FileHash .\vault-recovery-20261203-120437.zip -Algorithm SHA256).Hash.ToLower()
```

Then:

```powershell
winget install FiloSottile.age restic.restic Python.Python.3.12      # once; age 1.3.0+ for age1pq1 keys
Expand-Archive .\vault-recovery-20261203-120437.zip -DestinationPath .\vault-pkg
cd .\vault-pkg
.\Restore-Vault.ps1 -Key C:\keys\vault.key -Signer SHA256:<manifest signer>
```

The script checks age's version, verifies `SHA256SUMS`, refuses a non-empty output folder, rebuilds
the repository into `.\restore`, runs `restic check --read-data`, and prints the `PVPROOF1` line. It
passes the key's path to age and never reads, copies or prints the key. If PowerShell refuses to run
scripts, start it with `powershell -ExecutionPolicy Bypass -File .\Restore-Vault.ps1 ...` (this
affects only that one run).

The package is real production data, encrypted: keep it on storage you control. Packages are not
deleted automatically; remove old ones from `/root/paas-recovery` when you no longer need them.

## Setup (owner)

1. **An age key on your computer** (once). This key is what opens the vault: keep it with your
   password manager or on paper, never on the server.
   ```powershell
   winget install FiloSottile.age       # 1.3.0 or newer
   age-keygen -pq -o vault.key          # post-quantum; prints "Public key: age1pq1..."
   age-keygen -y vault.key > vault.pub  # the public half, to send to the server
   ```
   A classical `age-keygen -o vault.key` (`age1…`) or an existing `ssh-ed25519` key also works,
   without post-quantum protection.
2. **Enroll the public key** (the whole file, exactly as generated):
   ```bash
   pctl vault recipient add --file vault.pub --label laptop     # or: ... add - < vault.pub
   pctl vault status            # shows the mode, the key's length and its age:… fingerprint
   pctl vault challenge         # then decrypt the key-check file at home and send back the code
   ```
3. **A bot.** In Telegram, open @BotFather, send `/newbot`, choose a name and a username ending in
   `bot`, and copy the token.
4. **A new private channel** used only for the vault: no public link, and no other members needed.
   Channel settings > Administrators > add the bot, allowing only **Post messages**. Then post any
   message in the channel, so the bot can find it.
5. **Connect.** Either Bridge > Integrations > Telegram vault, or over SSH:
   ```bash
   pctl vault connect                   # token typed without echo; channel found automatically
   pctl vault connect --chat -100...    # only if it lists several channels: confirm one
   ```
   The first copy starts by itself. Write down the "manifest signer" fingerprint (`pctl vault status`,
   Bridge > Recovery; the recovery kit's `RECOVERY.md` records it too): every restore asks for it.
6. **Pin the index** once: in the channel, pin the message that starts with "Vault index".
7. **Prove it once** from your computer (below), then paste the proof line into Bridge.

## Restore (owner's computer, without the server)

The tool is `pctl/vault_restore.py`: one file, Python 3.9+, standard library only, plus `age`
(1.3.0+ for post-quantum vaults), and `restic` for `--check`. It is in every recovery package and in
the product repository. Keep a copy next to your key.

```bash
# from Telegram (token asked without echo, or VAULT_BOT_TOKEN)
python3 vault_restore.py fetch --chat -100... --identity vault.key --signer SHA256:... --out restore --check
# from a Telegram Desktop export (Settings > Advanced > Export Telegram data, or the channel's
# "Export chat history" with files), or from an unzipped recovery package: no bot needed
python3 vault_restore.py folder ChatExport_... --identity vault.key --signer SHA256:... --out restore --check
# then
restic -r restore/repo --password-file restore/kit/keys/restic.pass snapshots
restic -r restore/repo --password-file restore/kit/keys/restic.pass restore latest --target restored
```

`restore/kit/` contains the recovery kit: the restic password, the host's age identity and the
backup configuration. Treat it like the kit you keep offline. `docs/runbooks/disaster-recovery.md`
continues from there.

`--signer` is required: the kit is what the next machine trusts, and the channel's members, Telegram
and whoever holds the bot token can all post files encrypted to your public key. Without the
fingerprint, `--any-signer` takes a manifest signed by any key (never an unsigned one) and prints that
key before anything else: compare it with every record you have (Bridge, the kit, the package's
`README.txt`) before you use what it rebuilds. `Restore-Vault.ps1` has the same pair, `-Signer` and
`-AnySigner`.

**If the bot, its token or the index is lost:**
- *Token lost or leaked:* in @BotFather, `/revoke` gives a new token for the same bot. File ids stay
  valid. Run `pctl vault connect` with the new token.
- *Bot deleted:* create a new bot, make it an administrator of the channel ("Post messages"), and
  restore with `--rebind`. Or use a Telegram Desktop export, which needs no bot at all.
- *Index not pinned:* pass `--index-message ID` (the id is in `pctl vault status`), or pin it.
- *No manifest anywhere:* `folder --no-manifest` rebuilds from volume headers alone. The result is
  unauthenticated, and `restic check` is then the only completeness test.
- *Wrong key:* the tool says that none of the files opens with this key; `Restore-Vault.ps1 -KeyCheck`
  tests a key against a key-check file.

## A copy you control: your computer or an external drive

```bash
python3 vault_restore.py mirror --chat -100... --identity vault.key --signer SHA256:... --dir D:/vault [--prune]
```

The mirror downloads only volumes it does not have yet, verifies each against the signed manifest,
and keeps everything encrypted. Any disk will do, including a USB drive. A later
`folder D:/vault ...` restores from it with no Telegram at all. Run it weekly with Task Scheduler,
cron or launchd. The bot token on that computer can post to the vault channel and delete the bot's
own messages younger than 48 hours. Keep it in the OS keychain or an environment variable, not in a
script.

## Threat model

| Threat | Outcome |
|---|---|
| Telegram, or someone with access to the channel, reads it | Sees only age ciphertext with opaque names (`pv-g1-000012.age`): no hostnames, paths or sizes beyond the volume size. |
| Someone records the channel today and later has a quantum computer | With `age1pq1` recipients: still cannot decrypt (ML-KEM-768). With classical recipients: could decrypt. |
| Someone with the owner's public key posts forged volumes or manifests | Rejected: volumes must match a manifest signed by the vault key, and every restore names that key (`--signer`); an unsigned manifest is refused whatever the flags. Up to e6f8a59 a restore without `--signer` took any signer or none (R10-8). |
| The bot token leaks | The holder can post to the channel and delete the bot's own messages younger than 48 hours. Older copies survive. Revoke in @BotFather. |
| The console broker is taken over | It can decrypt the bot token, stop pushes, post to the channel and delete the bot's fresh messages (48 hours). It cannot decrypt the vault, delete older generations or sign a manifest: its unit hides the signing key (R10-8; up to e6f8a59 it could read it and hand the next machine a vault of its own, kit included: `tests/realistic/vault_plant_e2e.py`). |
| Root on the server is compromised | As above, and it can sign: a generation written after the compromise is the attacker's. Restore one written before it: `--manifest-message ID` (fetch) or the older manifest files of an export (folder), whose generation and time the restore prints first. |
| The owner's age key is lost | The vault cannot be opened, by anyone. Keep two recipients of the same mode (for example a laptop key and a paper key). |
| Telegram deletes the channel or bans the bot | The copy is gone. That is why the vault is secondary, and why the mirror and the offline package exist. |

No credential appears in logs:
- the token is stored age-encrypted to the host, like every integration credential;
- it exists only in request URLs, which are never logged;
- errors are sanitised;
- the token is typed without echo and never placed on a command line, which auditd records.

`tests/realistic/vault.sh` checks this on every run, across `/etc/paas`, `/var/lib/paas`, `/var/log`
and the journal.

## Format (for recovery without this tool)

- **Volume** (plaintext inside age): `PVLT1\n` + one JSON line
  `{"v":1,"vault","gen","seq","ts","entries":[{"p":path,"o":offset,"n":length,"size","h":sha256}]}`
  + `\n`, then the entries' bytes in order.

  Paths are `config`, `keys/<sha256>`, `snapshots/<sha256>`, `index/<sha256>` or `data/<sha256>`.
  `data/<x>` lives at `data/<x[:2]>/<x>` in a restic repository.
- **Manifest** (plaintext inside age): `PVMF1\n` + one JSON line + `\n` + an OpenSSH signature
  (`-----BEGIN SSH SIGNATURE-----`, namespace `paas-vault`) over exactly that JSON line.

  Fields:
  - `files`: `{path: {"s": size, "h": sha256, "v": [seq...]}}`;
  - `volumes`: `[{"seq","msg","fid","uid","name","size","h"}]`;
  - `snapshots`;
  - `kit` (base64 `.tgz`) and `kit_sha256`;
  - `proof_key`;
  - `package` (offline packages only).

  To check the signature by hand:
  `ssh-keygen -Y check-novalidate -n paas-vault -s sig < body`.
- **Index** (a plain text message, no secrets):
  `PVIDX1 v=<vault> g=<generation> n=<manifest> m=<message id> h=<sha256 of the manifest ciphertext> f=<file id>`.

## Commands

| Command | What it does |
|---|---|
| `pctl vault status` | Local state only (no network): mode, recipients, freshness, generations, index, key check, proof, forecast, package |
| `pctl vault connect [--chat ID]` | Token without echo (Enter keeps the stored one); finds the channel (several: asks for `--chat`); checks rights; refuses a public chat |
| `pctl vault recipient add KEY\|--file F\|- --label L` / `remove L` / `list` | Owner public keys; validated; a change starts a new generation |
| `pctl vault push [--if-configured]` | Consistency gate, incremental push, manifest, index, sample read-back |
| `pctl vault check [--all]` | Read back a sample, or every volume; reports whether the index is pinned and current |
| `pctl vault challenge [--out DIR]` / `challenge verify CODE` | Key-check file; confirm the code from it |
| `pctl vault package [--out DIR]` | Offline recovery package (no Telegram needed) |
| `pctl vault proof 'PVPROOF1 ...'` | Record a recovery proof |
| `pctl vault cleanup [--delete GEN] [--done GEN\|all]` | Older generations: delete on the owner's command, list what to delete by hand, mark done |
