"""Integration center (stdlib only).

Each provider declares the credential it needs, the capabilities that credential can unlock, a
read-only probe per capability, and the platform features those capabilities enable. Bridge shows
the feature map first ("what can the platform do right now, and what is missing"), providers second.

Security model (docs/integrations.md):
* Credentials are age-encrypted in /etc/paas/integrations/<id>.age (root 0600) to the store's own recipient
  (integrations.agekey beside host.agekey, since 0.23; earlier, the host's), and decrypted only in memory. The store has
  its own identity because Bridge needs these credentials and must not hold the host's age identity, which decrypts
  every app's secrets (A-BROKER-UID): the broker's unit hides host.agekey, and root re-encrypts an older store once
  (`pctl integrations rekey`, run by bootstrap; after it the host's identity never opens anything there: the broker
  writes this directory). Non-secret metadata and probe results live in /var/lib/paas/integrations/. Secret values are never returned by any API, never put on a command
  line (auditd records argv) and are registered with pctl.redact before any network call.
* Probes are read-only. Anything that creates or changes an external resource (a tunnel, a DNS
  record, an Access app, a database branch) is a separate, explicitly confirmed action and needs the
  owner's approval; this module only plans those changes.
* Credentials are validated before they are stored: a credential that fails its identity probe is
  rejected, so the store never holds a typo.
* Endpoints can be redirected for tests with PAAS_INTEGRATION_BASE_<PROVIDER>=http://127.0.0.1:port.
"""
from __future__ import annotations

import base64
import contextlib
import datetime as dt
import hashlib
import hmac
import json
import os
import re
import secrets
import subprocess
import tempfile
import time
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path

from product import PRODUCT   # noqa: E402
import safefs  # noqa: E402 - pctl's own module (R9-5)
UA = "paas-integrations"
P = PRODUCT["name"]
SECRET_DIR = Path(os.environ.get("PAAS_INTEGRATION_SECRET_DIR", "/etc/paas/integrations"))
KEY_NAME = "integrations.agekey"          # the store's own identity, beside host.agekey (the recovery kit carries it)

# ----------------------------------------------------------------------------------- registry
# capability states: granted | missing | untested (needs a write to prove) | error | unknown
# Ask Bridge's cloud engines: OpenAI-compatible chat endpoints. The model is picked from the provider's own list when
# none is named (the newest "prefer" model that is not a preview), so a preset does not age with model names.
AI_PRESETS = {
    "claude": {"name": "Claude (Anthropic)", "base_url": "https://api.anthropic.com/v1", "prefer": "haiku",
               "fallback": "claude-haiku-5-5"},
    "gemini": {"name": "Gemini (Google)", "base_url": "https://generativelanguage.googleapis.com/v1beta/openai", "prefer": "flash"},
    "openai": {"name": "ChatGPT (OpenAI)", "base_url": "https://api.openai.com/v1", "prefer": "mini"},
    "custom": {"name": "Other OpenAI-compatible endpoint", "base_url": "", "prefer": ""},
}
AI_SKIP = ("lite", "nano", "image", "tts", "audio", "preview", "exp", "live", "embed", "realtime", "search", "transcribe", "thinking")


def ai_headers(cfg: dict) -> dict:
    h = {"Authorization": f"Bearer {cfg.get('api_key', '')}"}
    if cfg.get("provider") == "claude":               # Anthropic's own model list wants its own headers
        h.update({"x-api-key": cfg.get("api_key", ""), "anthropic-version": "2023-06-01"})
    return h


def ai_limits(provider: str | None, tokens: int, temperature: float | None = None) -> dict:
    """OpenAI's newer models take max_completion_tokens and only their default temperature; the others take the
    classic fields."""
    if provider == "openai":
        return {"max_completion_tokens": tokens}
    return {"max_tokens": tokens, **({"temperature": temperature} if temperature is not None else {})}


def pick_model(ids: list[str], prefer: str) -> str | None:
    """The newest model whose name has `prefer` and none of the special-purpose words."""
    ok = [i for i in ids if prefer and prefer in i.lower() and not any(w in i.lower() for w in AI_SKIP)]
    key = lambda i: [int(n) for n in re.findall(r"\d+", i)] + [-len(i)]
    return max(ok, key=key) if ok else None


PROVIDERS: dict[str, dict] = {
    "github": {
        "name": "GitHub", "group": "Source", "credential": "GitHub App (read, plus deploy status; created in one click)",
        "base": "https://api.github.com",
        "fields": [{"key": "app_id", "label": "App ID"}, {"key": "slug", "label": "App slug"},
                   {"key": "client_id", "label": "Client ID"},
                   {"key": "private_key", "label": "Private key (PEM)", "secret": True, "multiline": True}],
        "caps": {"repo.read": "Read the repositories you select", "actions.read": "Read build (Actions) status",
                 "deployments.write": "Show each deploy on GitHub (Deployments: queued, live, failed, waiting)",
                 "events": "Receive push events (needs a public tunnel)"},
        "never": ["push, merge or open pull requests", "change workflows or settings", "read Actions secrets",
                  "push images", "sign commits the host would accept"],
        "setup": "manifest",
        "docs": "https://docs.github.com/en/apps/sharing-github-apps/registering-a-github-app-from-a-manifest",
    },
    "ghcr": {
        "name": "GitHub Container Registry", "group": "Source", "credential": "Pull token (classic PAT, read:packages only)",
        "base": "https://ghcr.io",
        "fields": [{"key": "username", "label": "GitHub user (ideally a machine user)"},
                   {"key": "token", "label": "Token with only read:packages", "secret": True},
                   {"key": "package", "label": "A package to test, e.g. owner/app (optional)", "optional": True}],
        "caps": {"pull": "Pull private images by digest"},
        "never": ["push or delete images", "read source code"],
        "setup": "token",
        "steps": ["Public images need no credential at all: skip this if your packages are public.",
                  "Otherwise create a classic token with only read:packages (fine-grained tokens and GitHub App "
                  "tokens cannot pull from GHCR), ideally for a machine user that has Read on your packages only."],
        "link": "https://github.com/settings/tokens/new?scopes=read:packages&description=paas-pull",
    },
    "cloudflare": {
        "name": "Cloudflare", "group": "Edge", "credential": "Account API token",
        "base": "https://api.cloudflare.com/client/v4",
        "fields": [{"key": "account_id", "label": "Account ID"},
                   {"key": "api_token", "label": "Account API token", "secret": True},
                   {"key": "zone_id", "label": "Zone ID of your domain", "optional": True},
                   {"key": "team_domain", "label": "Zero Trust team domain (team.cloudflareaccess.com)", "optional": True}],
        "caps": {"token": "Token is active", "tunnel": "Manage the Cloudflare Tunnel", "dns": "Manage DNS records in your zone",
                 "access": "Manage Access applications and policies"},
        "never": ["change other zones", "read or change billing", "touch Workers, Pages or R2 data"],
        "setup": "token",
        "steps": ["Create an account-owned token from the prefilled template (DNS edit + Access edit are preset).",
                  "Add 'Cloudflare One Connector: cloudflared - Edit' (the tunnel permission has no template key).",
                  f"Limit the DNS permission to the one zone {P} may use, then create the token and paste it here."],
        "link": "https://dash.cloudflare.com/?to=/:account/api-tokens&name=paas&permissionGroupKeys="
                + urllib.parse.quote(json.dumps([{"key": "dns", "type": "edit"}, {"key": "access_acct", "type": "edit"}])),
    },
    "r2": {
        # Since 0.24 Bridge keeps no key to the bucket: the backups' own key is in backup.env, which root reads and the
        # broker cannot, and root proves the lock with it after every backup (R11-37). The bucket-scoped key Bridge kept
        # up to 0.23 could write and delete every object a lock rule did not cover, and the broker decrypts the
        # integration store (B-BACKUP). What Bridge shows here is root's record of the backups.
        "name": "Cloudflare R2", "group": "Backups",
        "credential": "The backups' own key in /etc/paas/backup.env, read by root; Bridge keeps none",
        "base": None,   # https://<account_id>.r2.cloudflarestorage.com
        "fields": [],
        "caps": {"read": "Backups go to this bucket (root's record)", "write": "Nightly backups land there",
                 "lock": "Deletion protection (bucket lock) verified by root"},
        "never": ["keep a key to the bucket (root reads backup.env)", "change bucket settings or lock rules",
                  "delete locked backups", "touch other buckets"],
        "setup": "root",
        "steps": ["Best: a separate Cloudflare account just for backups (hardware-key 2FA). This server must never hold a "
                  "token with R2 admin rights: such a token can remove lock rules and then delete everything.",
                  "Create a bucket (for example paas-backups). Backups go to one restic repository per month "
                  "(RESTIC_EPOCH=monthly), so a time-limited lock covers every object the newest snapshot needs. "
                  f"Apply the rules from '{P} backup lock-rules' (one age-based lock per monthly prefix, plus a lifecycle "
                  "rule that expires old months): storage stays bounded and nothing is locked forever. Never lock locks/.",
                  "Create an R2 API token with 'Object Read & Write' limited to that bucket only, and put its S3 key in "
                  "/etc/paas/backup.env on the server: RESTIC_REPOSITORY_BASE=s3:https://<account>.r2.cloudflarestorage.com/"
                  "<bucket>, RESTIC_EPOCH=monthly, AWS_ACCESS_KEY_ID, AWS_SECRET_ACCESS_KEY (docs/runbooks/backup-restore.md). "
                  "Bridge never sees it.",
                  f"Run 'Verify deletion protection' here or 'sudo {P} backup verify-lock' (root does it after each "
                  f"backup too): root writes epoch-YYYY-MM/lockprobe with that key and must fail to delete it (409).",
                  "Pruning old backups happens only from your own computer with a short-lived admin token "
                  "(docs/runbooks/backup-restore.md), never from this server."],
        "link": "https://dash.cloudflare.com/?to=/:account/r2/api-tokens",
    },
    "telegram": {
        "name": "Telegram vault (experimental)", "group": "Backups", "credential": "Bot token of a dedicated bot + your private channel",
        "base": "https://api.telegram.org",
        "fields": [{"key": "bot_token", "label": "Bot token from @BotFather", "secret": True},
                   {"key": "chat_id", "label": "Channel ID (found automatically when empty)", "optional": True}],
        "caps": {"bot": "Bot token is valid", "channel": "A private channel the bot administers",
                 "post": "Post documents to the channel (the only right it needs)",
                 "index": "Keep one index message current (you pin it once)"},
        "never": ["read your other chats", "post anywhere but the vault channel", "delete or edit anything but its own posts",
                  "delete an older recovery copy unless you tell it to",
                  "upload anything that is not encrypted to your own keys", "hold the key that decrypts the vault"],
        "setup": "token",
        "steps": ["An extra copy only: Telegram is not durable storage. Keep R2, B2, S3 or SFTP as the main off-site copy.",
                  "In Telegram, open @BotFather, send /newbot, pick a name and a username ending in 'bot', copy the token.",
                  "Create a NEW private channel just for the vault (no public link). Channel settings > Administrators > Add "
                  "the bot and allow ONLY 'Post messages' (turn off Edit, Delete and everything else).",
                  "Post any message in the channel (so the bot can find it), then connect here or run "
                  f"'{P.lower()} vault connect' over SSH (the token is read without echo).",
                  "Add your age PUBLIC key as a recipient (post-quantum age1pq1... recommended; the private key never comes here).",
                  "After the first copy, pin the message that starts with 'Vault index' in the channel (once)."],
        "link": "https://t.me/BotFather",
    },
    "notify": {
        "name": "Notifications", "group": "Alerts",
        "credential": "An address that receives messages: a private ntfy topic, or a Slack, Mattermost or Discord webhook",
        "base": "",
        "fields": [{"key": "url", "label": "Address (https://...)", "secret": True},
                   {"key": "format", "label": "Format: ntfy, slack, discord or json (empty: follows the address)", "optional": True}],
        "caps": {"send": "Send a message to that address (a test message is sent when you save or check)"},
        "never": ["read anything from the address", "send your apps' secret values (every message is redacted)"],
        "check": "sends one test message to it",
        "setup": "token",
        "steps": ["Phone notifications: install the ntfy app, subscribe to a long random topic name (it works like a "
                  "password), and enter https://ntfy.sh/<that topic> here. A self-hosted ntfy works the same way.",
                  "Slack, Mattermost or Discord: create an incoming webhook for a channel and paste its address.",
                  "You hear about failed deploys, crash loops, failed backups, releases that wait for approval and "
                  "serious problems the hourly check finds. An address set on the server with pctl notify --set takes precedence."],
        "link": "https://docs.ntfy.sh/",
    },
    "ai": {
        "name": "AI provider (Ask Bridge)", "group": "Assistant",
        "credential": "An API key from Claude, Gemini or ChatGPT, or any OpenAI-compatible endpoint",
        "base": "",
        "fields": [{"key": "provider", "label": "Provider", "choices": [[k, v["name"]] for k, v in AI_PRESETS.items()]},
                   {"key": "api_key", "label": "API key", "secret": True},
                   {"key": "model", "label": "Model", "optional": True,
                    "placeholder": "Leave empty for the provider's current fast model"},
                   {"key": "base_url", "label": "Endpoint", "optional": True, "only": {"provider": "custom"},
                    "placeholder": "https://openrouter.ai/api/v1, or http://127.0.0.1:11434/v1 for Ollama"}],
        "caps": {"chat": "Answer Ask Bridge questions with tools (a one-token test call when you save or check)"},
        "never": ["change anything on this server (a rollback it prepares waits for your confirmation)",
                  "see your secret values (every tool result is redacted before it is sent)"],
        "check": "sends one tiny test request",
        "setup": "token",
        "steps": ["Your questions and the server data Ask Bridge reads for them (app names, health, errors, recent "
                  "activity) are sent to this provider. Keep that in mind for servers that hold personal data.",
                  "Free plans may use what you send to improve the provider's products and may have people read it: "
                  "check its terms. Google's free Gemini API tier is one of these, and Google allows only its paid "
                  "service for users in the EEA, Switzerland and the UK.",
                  "Create a key at the provider (Anthropic Console, Google AI Studio or the OpenAI platform) and paste it here.",
                  "To keep everything on your own machines, pick Other and point it at a model server you run, such as "
                  "Ollama on another machine or on 127.0.0.1."],
        "link": "",
    },
    "neon": {
        "name": "Neon", "group": "Databases", "credential": "Project-scoped API key",
        "base": "https://console.neon.tech/api/v2",
        "fields": [{"key": "project_id", "label": "Project ID"}, {"key": "api_key", "label": "Project-scoped API key", "secret": True}],
        "caps": {"project": "Read the project", "branches": "Create and delete database branches for previews"},
        "never": ["delete the project", "manage members or other projects"],
        "setup": "token",
        "steps": ["In Neon: Organization settings > API keys > create a key scoped to one project (Editor on that project only)."],
        "link": "https://console.neon.tech/app/settings/api-keys",
    },
    "supabase": {
        "name": "Supabase", "group": "Databases", "credential": "Scoped access token",
        "base": "https://api.supabase.com",
        "fields": [{"key": "project_ref", "label": "Project ref"}, {"key": "access_token", "label": "Scoped access token", "secret": True}],
        "caps": {"health": "Read project health", "pooler": "Read pooler connection settings"},
        "never": ["read data in your database", "change project settings"],
        "setup": "token",
        "steps": ["Create a scoped access token limited to this project with read access to project health and connection "
                  "pooling. Apps connect with their own Postgres role, never postgres or service_role."],
        "link": "https://supabase.com/dashboard/account/tokens",
    },
}

# capabilities whose "untested" state must never count as available (security claims need proof)
PROOF_REQUIRED = {("r2", "lock")}

# platform features and what unlocks them: (provider, capability) pairs, all required
FEATURES = [
    {"id": "import", "name": "Import from GitHub", "needs": [("github", "repo.read")],
     "benefit": f"Pick a repository; {P} reads it to detect the framework, env vars and build strategy."},
    {"id": "build_status", "name": "Live build progress", "needs": [("github", "actions.read")],
     "benefit": "Deploy progress starts at the CI build, not when the image appears."},
    {"id": "deploy_status", "name": "Deploys on GitHub", "needs": [("github", "deployments.write")],
     "benefit": "Each pushed commit shows its deploy (queued, live, failed, waiting for approval) with the live URL."},
    {"id": "private_images", "name": "Private images", "needs": [("ghcr", "pull")],
     "benefit": "Pull private GHCR images by digest (public images need nothing)."},
    {"id": "domains", "name": "Public domains, no open ports", "needs": [("cloudflare", "tunnel"), ("cloudflare", "dns")],
     "benefit": "Each app and preview gets a hostname through an outbound-only tunnel."},
    {"id": "protected", "name": "Login-protected URLs", "needs": [("cloudflare", "access")],
     "benefit": "Bridge, previews and staging behind your email login (Cloudflare Access)."},
    {"id": "offsite_backup", "name": "Off-server backups", "needs": [("r2", "write")],
     "benefit": "Nightly encrypted backups survive the loss of this server."},
    {"id": "ransomware", "name": "Ransomware-resistant backups", "needs": [("r2", "write"), ("r2", "lock")],
     "benefit": "Even root on this server cannot delete or overwrite existing backups."},
    {"id": "vault", "name": "Telegram vault (experimental)", "needs": [("telegram", "post")],
     "benefit": "An extra encrypted off-site copy of the backups in your private channel; only your own key opens it."},
    {"id": "alerts", "name": "Alerts when something needs you", "needs": [("notify", "send")],
     "benefit": "Failed deploys, crash loops, failed backups and serious problems reach your phone or chat."},
    {"id": "ask_cloud", "name": "Ask Bridge on a cloud model", "needs": [("ai", "chat")],
     "benefit": "Faster, stronger answers in Ask Bridge; the questions and the data they need leave the server."},
    {"id": "preview_db", "name": "A database per preview", "needs": [("neon", "branches")],
     "benefit": "Every preview gets its own copy-on-write Postgres branch, deleted with the preview."},
    {"id": "managed_pg", "name": "Managed Postgres health", "needs": [("supabase", "health")],
     "benefit": "Database health and pooler settings next to the apps that use them."},
]


# ------------------------------------------------------------------------------- storage
def state_dir(ctx) -> Path:
    d = ctx.state / "integrations"
    d.mkdir(parents=True, exist_ok=True)
    return d


def in_broker() -> bool:
    """Inside the console broker's sandbox (pctl.in_broker, without importing pctl)."""
    return os.environ.get("PAAS_SANDBOXED") == "1"


def _host_recipient(ctx) -> str:
    return safefs.read_text((Path(ctx.p["age_identity"]).parent / "host.recipient")).strip()


def key_file(ctx) -> Path:
    return Path(ctx.p["age_identity"]).parent / KEY_NAME


def recipient_file(ctx) -> Path:
    return key_file(ctx).with_name("integrations.recipient")


def moved_file(ctx) -> Path:
    """Written by root once the store has moved to its own identity; from then on nothing in it is opened with the
    host's. In the keys directory, which the broker cannot write; the recovery kit carries it."""
    return key_file(ctx).with_name("integrations.moved")


def _recipient(ctx) -> str:
    """The store's own recipient; the host's on a server bootstrap has not given one yet (rekey moves those)."""
    with contextlib.suppress(OSError):
        r = safefs.read_text(recipient_file(ctx)).strip()
        if r.startswith("age1"):
            return r
    return _host_recipient(ctx)


def identities(ctx) -> list[str]:
    """What may decrypt the store here: its own identity; for root, until the store has moved (rekey), also the host's,
    for a credential saved before the store had one. Never the host's in the broker, whose unit hides it. And never
    after the move: the broker writes this directory, and root opening what it planted there with the host's identity
    (re-encrypting it to a key the broker holds, above all) would decrypt any ciphertext of the host's for it."""
    key = key_file(ctx)
    own = [str(key)] if key.is_file() else []
    if in_broker():
        return own
    if moved_file(ctx).exists():
        return own
    return own + [str(ctx.p["age_identity"])]


def _encrypt(ctx, cfg: dict, out: Path) -> None:
    """The ciphertext comes back on age's stdout and is written by safefs: the broker writes this directory, and up
    to 0.23 root's `age -o <id>.tmp`, chmod and rename followed a link it left at that name (R11-2)."""
    p = subprocess.run(["age", "-r", _recipient(ctx)], input=json.dumps(cfg).encode(), capture_output=True, timeout=30)
    if p.returncode != 0 or not p.stdout:
        raise RuntimeError("age encryption failed")
    safefs.write_atomic(out, p.stdout, {SECRET_DIR}, mode=0o600)


def save_secret(ctx, pid: str, cfg: dict) -> None:
    safefs.ensure_dir(SECRET_DIR, 0o700)   # the broker's user writes it too: 0770 with its ACL
    _encrypt(ctx, cfg, SECRET_DIR / f"{pid}.age")


def _ciphertext(f: Path) -> bytes | None:
    """The file's bytes, opened without following a link (the broker writes this directory), at most 1 MiB."""
    try:
        fd = safefs.open_file(f, os.O_RDONLY, 0, {SECRET_DIR})
    except OSError:
        return None
    try:
        data = os.read(fd, (1 << 20) + 1)
    finally:
        os.close(fd)
    return data if len(data) <= 1 << 20 else None


def _decrypt(data: bytes | None, ident: str) -> dict | None:
    if not data:
        return None
    p = subprocess.run(["age", "-d", "-i", ident], input=data, capture_output=True, timeout=30)
    if p.returncode != 0:
        return None
    try:
        got = json.loads(p.stdout)
    except ValueError:
        return None
    return got if isinstance(got, dict) else None


def load_secret(ctx, pid: str) -> dict | None:
    f = SECRET_DIR / f"{pid}.age"
    if not f.exists():
        return None
    data = _ciphertext(f)
    for ident in identities(ctx):
        got = _decrypt(data, ident)
        if got is not None:
            return got
    return None


def rekey(ctx) -> dict:
    """Root (bootstrap): once, each credential the store's own identity cannot open, decrypted with the host's and
    encrypted again to the store's recipient; then moved_file, after which the host's identity is never used here
    again (identities). A file neither opens is left as it is."""
    if in_broker():
        raise RuntimeError("the store is re-encrypted by root, outside the broker")
    out = {"rekeyed": [], "kept": [], "unreadable": []}
    key, moved = key_file(ctx), moved_file(ctx)
    if not key.is_file() or not recipient_file(ctx).is_file():
        return {**out, "skipped": f"no {key} yet (bootstrap makes it)"}
    if moved.exists():
        return {**out, "skipped": "no credential left to move: the store has its own identity"}
    for f in sorted(SECRET_DIR.glob("*.age")) if SECRET_DIR.is_dir() else []:
        data = _ciphertext(f)
        if data is None:
            out["unreadable"].append(f.name)
        elif _decrypt(data, str(key)) is not None:
            out["kept"].append(f.name)
        elif (cfg := _decrypt(data, str(ctx.p["age_identity"]))) is not None:
            _encrypt(ctx, cfg, f)
            out["rekeyed"].append(f.name)
        else:
            out["unreadable"].append(f.name)
    tmp = moved.with_name(moved.name + ".tmp")
    tmp.write_text(json.dumps({"moved": out["rekeyed"], "kept": out["kept"], "unreadable": out["unreadable"]}) + "\n")
    os.chmod(tmp, 0o400)
    os.replace(tmp, moved)
    return out


def fingerprint(v: str) -> str:
    return hashlib.sha256(v.encode()).hexdigest()[:10]


def public_meta(pid: str, cfg: dict) -> dict:
    out = {}
    for f in PROVIDERS[pid]["fields"]:
        v = cfg.get(f["key"])
        if v in (None, ""):
            continue
        out[f["key"]] = {"fingerprint": fingerprint(v), "set": True} if f.get("secret") else v
    return out


def _write(path: Path, data: dict) -> None:
    safefs.replace_in_dir(path, json.dumps(data, indent=1))                         # the state tree (R9-5)


def _read(path: Path) -> dict:
    try:
        return safefs.load_json(path)
    except (OSError, ValueError):
        return {}


# ---------------------------------------------------------------------------------- HTTP
class ProbeError(Exception):
    def __init__(self, status: int, message: str, body: dict | None = None):
        super().__init__(message)
        self.status, self.body = status, body or {}


def base_url(pid: str, cfg: dict | None = None) -> str:
    env = os.environ.get(f"PAAS_INTEGRATION_BASE_{pid.upper()}")
    if env:
        return env.rstrip("/")
    if pid == "r2":
        acct = (cfg or {}).get("account_id", "")
        if not re.fullmatch(r"[0-9a-f]{32}", acct):     # the account id becomes a hostname (review BR-12)
            raise ProbeError(0, "Cloudflare account ID must be 32 hex characters")
        return f"https://{acct}.r2.cloudflarestorage.com"
    return PROVIDERS[pid]["base"]


def http(method: str, url: str, headers: dict | None = None, body: bytes | None = None, timeout: float = 10) -> tuple[int, dict, bytes]:
    if not url.startswith(("https://", "http://127.0.0.1", "http://localhost")):
        raise ProbeError(0, "refusing a non-TLS endpoint")
    req = urllib.request.Request(url, data=body, method=method, headers={"User-Agent": UA, **(headers or {})})

    class NoRedirect(urllib.request.HTTPRedirectHandler):      # never resend credentials elsewhere (review BR-12)
        def redirect_request(self, *a, **k):
            return None
    try:
        with urllib.request.build_opener(NoRedirect).open(req, timeout=timeout) as r:
            return r.status, dict(r.headers), r.read(2_000_000)
    except urllib.error.HTTPError as e:
        return e.code, dict(e.headers or {}), e.read(200_000)
    except (urllib.error.URLError, TimeoutError, OSError) as e:
        raise ProbeError(0, f"cannot reach {urllib.parse.urlsplit(url).netloc}: {getattr(e, 'reason', e)}")


def jget(method: str, url: str, headers: dict | None = None, body: dict | None = None) -> tuple[int, dict]:
    data = json.dumps(body).encode() if body is not None else None
    h = {"Accept": "application/json", **(headers or {})}
    if data is not None:
        h["Content-Type"] = "application/json"
    code, _, raw = http(method, url, h, data)
    try:
        return code, json.loads(raw or b"{}")
    except ValueError:
        return code, {}


# ------------------------------------------------------------------------- GitHub (JWT)
def b64u(b: bytes) -> str:
    return base64.urlsafe_b64encode(b).rstrip(b"=").decode()


def github_jwt(cfg: dict, now: int | None = None) -> str:
    """RS256 JWT for the app, signed with openssl (stdlib has no RSA); the key only touches a tmpfs file."""
    now = int(now or time.time())
    header = b64u(json.dumps({"alg": "RS256", "typ": "JWT"}, separators=(",", ":")).encode())
    claims = b64u(json.dumps({"iat": now - 60, "exp": now + 540, "iss": cfg.get("client_id") or str(cfg["app_id"])},
                             separators=(",", ":")).encode())
    signing = f"{header}.{claims}".encode()
    tmpdir = "/dev/shm" if os.path.isdir("/dev/shm") else None
    with tempfile.NamedTemporaryFile("w", dir=tmpdir, delete=True) as kf:
        os.chmod(kf.name, 0o600)
        kf.write(cfg["private_key"]); kf.flush()
        p = subprocess.run(["openssl", "dgst", "-sha256", "-sign", kf.name], input=signing, capture_output=True, timeout=10)
    if p.returncode != 0:
        raise ProbeError(0, "the private key is not a valid PEM RSA key")
    return f"{header}.{claims}.{b64u(p.stdout)}"


def gh_headers(token: str, bearer: bool = True) -> dict:
    return {"Authorization": f"Bearer {token}", "Accept": "application/vnd.github+json", "X-GitHub-Api-Version": "2022-11-28"}


def probe_github(cfg: dict) -> dict:
    base = base_url("github")
    jwt = github_jwt(cfg)
    code, app = jget("GET", f"{base}/app", gh_headers(jwt))
    if code != 200:
        raise ProbeError(code, "GitHub rejected the app credentials" if code in (401, 403) else f"GitHub /app returned {code}")
    code, inst = jget("GET", f"{base}/app/installations", gh_headers(jwt))
    insts = inst if isinstance(inst, list) else []
    caps = {"repo.read": {"state": "missing", "detail": "install the app on at least one repository"},
            "actions.read": {"state": "missing", "detail": "app has no Actions: read permission"},
            "deployments.write": {"state": "missing", "detail": "app has no Deployments: write permission"},
            "events": {"state": "missing", "detail": "needs a public URL (Cloudflare Tunnel); polling is used until then"}}
    actions, extra = [], []
    perms = app.get("permissions") or {}
    over = [k for k, v in perms.items() if v == "write" and k != "deployments"]
    if over:
        extra.append(f"the app can write: {', '.join(sorted(over))} - {P} only needs read (and Deployments: write)")
    if not insts:
        actions.append({"text": f"Install the app on the repositories {P} may read",
                        "link": f"https://github.com/apps/{app.get('slug') or cfg.get('slug')}/installations/new"})
    repos = 0
    if insts:
        i = insts[0]
        ip = i.get("permissions") or {}
        code, tok = jget("POST", f"{base}/app/installations/{i['id']}/access_tokens", gh_headers(jwt),
                         {"permissions": {"contents": "read", "metadata": "read"}} if ip.get("contents") else {})
        if code == 201 and tok.get("token"):
            code, rr = jget("GET", f"{base}/installation/repositories?per_page=1", gh_headers(tok["token"]))
            repos = rr.get("total_count", 0) if code == 200 else 0
        if ip.get("contents") in ("read", "write") and repos:
            caps["repo.read"] = {"state": "granted", "detail": f"{repos} repositor{'y' if repos == 1 else 'ies'} "
                                 f"({i.get('repository_selection', 'selected')}) on {i.get('account', {}).get('login', '?')}"}
        if ip.get("actions") in ("read", "write"):
            caps["actions.read"] = {"state": "granted", "detail": "workflow runs readable"}
        if ip.get("deployments") == "write":
            caps["deployments.write"] = {"state": "granted", "detail": "deploys are shown on GitHub"}
    return {"identity": f"app {app.get('slug')} (id {app.get('id')})", "caps": caps, "actions": actions, "notes": extra,
            "scope": {"installations": len(insts), "repositories": repos}}


def github_manifest(origin: str, instance_id: str = "paas", instance_name: str = "") -> dict:
    """The manifest Bridge posts to GitHub. Read permissions plus Deployments: write (deploy status); no webhook until a tunnel exists."""
    if not re.match(r"^https?://(127\.0\.0\.1|localhost|\[::1\])(:\d{1,5})?$|^https://[a-z0-9.-]+$", origin or ""):
        raise ValueError("origin must be the console address")
    name = f"{instance_id[:24]}-{secrets.token_hex(3)}"
    return {"name": name, "url": "https://github.com", "description": f"{instance_name or instance_id} ({P}): read access for imports and build status; deploy status",
            "redirect_url": f"{origin}/github-callback", "setup_url": f"{origin}/github-callback",
            "public": False, "default_permissions": {"contents": "read", "metadata": "read", "actions": "read", "deployments": "write"},
            "default_events": []}


def github_exchange(code: str) -> dict:
    if not re.fullmatch(r"[A-Za-z0-9_-]{8,128}", code or ""):
        raise ValueError("invalid code")
    status, conv = jget("POST", f"{base_url('github')}/app-manifests/{code}/conversions",
                        {"Accept": "application/vnd.github+json"})
    if status != 201 or not conv.get("pem"):
        raise ProbeError(status, "GitHub did not accept the code (it is valid for one hour and can be used once)")
    return {"app_id": str(conv["id"]), "slug": conv.get("slug", ""), "client_id": conv.get("client_id", ""),
            "private_key": conv["pem"]}


# ------------------------------------------------------------------------------- GHCR
def probe_ghcr(cfg: dict) -> dict:
    basic = base64.b64encode(f"{cfg['username']}:{cfg['token']}".encode()).decode()
    scope = f"&scope=repository:{cfg['package']}:pull" if cfg.get("package") else ""
    code, body = jget("GET", f"{base_url('ghcr')}/token?service=ghcr.io{scope}", {"Authorization": f"Basic {basic}"})
    if code != 200 or not body.get("token"):
        raise ProbeError(code, "GHCR rejected the token (classic PAT with read:packages required)")
    caps = {"pull": {"state": "granted" if cfg.get("package") else "untested",
                     "detail": f"pull token issued for {cfg['package']}" if cfg.get("package") else "login works; add a package to test a pull"}}
    return {"identity": f"ghcr.io user {cfg['username']}", "caps": caps, "actions": [], "notes": []}


# ------------------------------------------------------------------------- Cloudflare
def probe_cloudflare(cfg: dict) -> dict:
    base, h = base_url("cloudflare"), {"Authorization": f"Bearer {cfg['api_token']}"}
    acct = cfg["account_id"]
    code, v = jget("GET", f"{base}/accounts/{acct}/tokens/verify", h)
    if code != 200 or (v.get("result") or {}).get("status") != "active":
        code2, v2 = jget("GET", f"{base}/user/tokens/verify", h)      # user-owned tokens work too
        if code2 != 200 or (v2.get("result") or {}).get("status") != "active":
            raise ProbeError(code, "Cloudflare says the token is not active (or the account ID is wrong)")
        v = v2
    exp = (v.get("result") or {}).get("expires_on")
    caps = {"token": {"state": "granted", "detail": f"active{', expires ' + exp if exp else ''}"}}

    def cap(name, url, what):
        c, body = jget("GET", url, h)
        if c == 200 and body.get("success", True):
            caps[name] = {"state": "untested", "detail": f"read works; {what} is proven on first use"}
        elif c in (401, 403):
            caps[name] = {"state": "missing", "detail": "permission not on the token"}
        else:
            caps[name] = {"state": "error", "detail": f"HTTP {c}"}
    cap("tunnel", f"{base}/accounts/{acct}/cfd_tunnel?per_page=1&is_deleted=false", "creating a tunnel")
    if cfg.get("zone_id"):
        cap("dns", f"{base}/zones/{cfg['zone_id']}/dns_records?per_page=1", "writing a record")
    else:
        caps["dns"] = {"state": "missing", "detail": "add the zone ID of your domain"}
    cap("access", f"{base}/accounts/{acct}/access/apps?per_page=1", "creating an Access app")
    actions = []
    if caps["tunnel"]["state"] == "missing":
        actions.append({"text": "Add 'Cloudflare One Connector: cloudflared - Edit' to the token"})
    return {"identity": f"account {acct[:6]}...", "caps": caps, "actions": actions, "notes": []}


# ----------------------------------------------------------------------- R2 (SigV4)
def sigv4(method: str, url: str, cfg: dict, body: bytes = b"", now: dt.datetime | None = None,
          region: str = "auto", service: str = "s3") -> dict:
    """AWS Signature V4 headers for one S3 request (R2 uses region 'auto')."""
    now = now or dt.datetime.now(dt.timezone.utc)
    u = urllib.parse.urlsplit(url)
    amz, day = now.strftime("%Y%m%dT%H%M%SZ"), now.strftime("%Y%m%d")
    payload = hashlib.sha256(body).hexdigest()
    q = "&".join(f"{urllib.parse.quote(k, safe='-_.~')}={urllib.parse.quote(v, safe='-_.~')}"
                 for k, v in sorted(urllib.parse.parse_qsl(u.query, keep_blank_values=True)))
    headers = {"host": u.netloc, "x-amz-content-sha256": payload, "x-amz-date": amz}
    signed = ";".join(sorted(headers))
    canon = "\n".join([method, urllib.parse.quote(u.path or "/", safe="/-_.~"), q,
                       "".join(f"{k}:{headers[k]}\n" for k in sorted(headers)), signed, payload])
    scope = f"{day}/{region}/{service}/aws4_request"
    sts = "\n".join(["AWS4-HMAC-SHA256", amz, scope, hashlib.sha256(canon.encode()).hexdigest()])
    k = ("AWS4" + cfg["secret_access_key"]).encode()
    for part in (day, region, service, "aws4_request"):
        k = hmac.new(k, part.encode(), hashlib.sha256).digest()
    sig = hmac.new(k, sts.encode(), hashlib.sha256).hexdigest()
    return {"Authorization": f"AWS4-HMAC-SHA256 Credential={cfg['access_key_id']}/{scope}, SignedHeaders={signed}, Signature={sig}",
            "x-amz-content-sha256": payload, "x-amz-date": amz}


def s3(method: str, cfg: dict, key: str = "", query: str = "", body: bytes = b"") -> tuple[int, bytes]:
    url = f"{base_url('r2', cfg)}/{cfg['bucket']}/{urllib.parse.quote(key)}" + (f"?{query}" if query else "")
    code, _, raw = http(method, url, sigv4(method, url, cfg, body), body if method in ("PUT", "POST") else None)
    return code, raw


LOCKED = (409, 403)          # R2 answers 409 ObjectLockedByBucketPolicy for locked objects


def lock_probe_key(epoch: str) -> str:
    """This month's probe object, beside its repository (epoch-YYYY-MM/lockprobe, locked by that month's rule of
    'pctl backup lock-rules'). Until 0.24 it was one lockprobe/paas-probe for every month: it proved a rule for
    lockprobe/ and nothing about the months the backups write to (R11-37)."""
    if not re.fullmatch(r"epoch-\d{4}-\d{2}", epoch or ""):
        raise ValueError(f"not a backup epoch: {epoch!r}")
    return f"{epoch}/lockprobe"


def r2_verify_lock(cfg: dict, epoch: str) -> dict:
    """Create (once a month) this month's probe object, then try to delete it: the delete must FAIL for this
    month's backups to be ransomware-resistant. A tiny object restic never reads (it lists only its own
    directories), reused by every later verification in the month (an overwrite of a locked object is refused
    too, which proves the lock just as well). The result names the month it proves."""
    key = lock_probe_key(epoch)
    pcode, _ = s3("PUT", cfg, key, body=b"deletion-protection probe\n")
    if pcode not in (200, 201) and pcode not in LOCKED:
        return {"write": {"state": "missing", "detail": f"write refused ({pcode})"},
                "lock": {"state": "unknown", "detail": "cannot test without write access"}}
    write = {"state": "granted", "detail": "test object written"} if pcode in (200, 201) else \
        {"state": "untested", "detail": "probe object already exists and is locked"}
    dcode, _ = s3("DELETE", cfg, key)
    hcode, _ = s3("HEAD", cfg, key)
    if dcode in LOCKED or (dcode in (200, 204) and hcode == 200):
        lock = {"state": "granted", "epoch": epoch,
                "detail": f"delete in {epoch}/ refused ({dcode}): this month's backups survive a compromised host"}
    else:
        lock = {"state": "missing", "epoch": epoch,
                "detail": f"delete in {epoch}/ succeeded ({dcode}): apply the rules from 'pctl backup lock-rules' "
                          f"(from 0.24 they lock each month's lockprobe too; regenerate them before the date they print)"}
    return {"write": write, "lock": lock}


def cloudflare_can_unlock(cf: dict, r2: dict) -> bool | None:
    """Can the Cloudflare token stored on this host read (and so probably change) the backup bucket's
    lock rules? If yes, a compromised host could remove the locks and then delete the backups."""
    code, _ = jget("GET", f"{base_url('cloudflare')}/accounts/{r2['account_id']}/r2/buckets/{r2['bucket']}/lock",
                   {"Authorization": f"Bearer {cf['api_token']}"})
    return True if code == 200 else False if code in (401, 403, 404) else None


# ------------------------------------------------------------------------------ Neon
def probe_neon(cfg: dict) -> dict:
    base, h = base_url("neon"), {"Authorization": f"Bearer {cfg['api_key']}"}
    code, proj = jget("GET", f"{base}/projects/{cfg['project_id']}", h)
    if code in (401, 403, 404):
        raise ProbeError(code, "Neon rejected the key for this project")
    if code != 200:
        raise ProbeError(code, f"Neon returned {code}")
    code, br = jget("GET", f"{base}/projects/{cfg['project_id']}/branches", h)
    n = len(br.get("branches", [])) if code == 200 else 0
    p = proj.get("project") or {}
    return {"identity": f"project {p.get('name') or cfg['project_id']} ({p.get('region_id', '?')})",
            "caps": {"project": {"state": "granted", "detail": f"Postgres {p.get('pg_version', '?')}"},
                     "branches": {"state": "untested" if code == 200 else "missing",
                                  "detail": f"{n} branches; creating one is proven by the first preview" if code == 200 else f"HTTP {code}"}},
            "actions": [], "notes": []}


# --------------------------------------------------------------------------- Supabase
def probe_supabase(cfg: dict) -> dict:
    base, h = base_url("supabase"), {"Authorization": f"Bearer {cfg['access_token']}"}
    ref = cfg["project_ref"]
    code, health = jget("GET", f"{base}/v1/projects/{ref}/health?services=db,pooler", h)
    if code in (401, 404):
        raise ProbeError(code, "Supabase rejected the token for this project")
    caps = {}
    if code == 200 and isinstance(health, list):
        bad = [s.get("name") for s in health if s.get("status") not in ("ACTIVE_HEALTHY", "HEALTHY", None)]
        caps["health"] = {"state": "granted", "detail": "healthy" if not bad else f"unhealthy: {', '.join(bad)}"}
    else:
        caps["health"] = {"state": "missing" if code == 403 else "error",
                          "detail": "missing: " + ", ".join(health.get("missing_permissions", [])) if code == 403 else f"HTTP {code}"}
    code, pool = jget("GET", f"{base}/v1/projects/{ref}/config/database/pooler", h)
    caps["pooler"] = {"state": "granted", "detail": f"{(pool[0] if isinstance(pool, list) and pool else pool).get('pool_mode', '?')} pooling"}\
        if code == 200 else {"state": "missing" if code == 403 else "error", "detail": f"HTTP {code}"}
    if all(c["state"] != "granted" for c in caps.values()):
        raise ProbeError(code, "the token cannot read this project")
    return {"identity": f"project {ref}", "caps": caps, "actions": [], "notes": []}


# --------------------------------------------------------------------------- Telegram
def telegram_discover(bot) -> list[dict]:
    """Private channels the bot was made an administrator of (or saw a post in) during the last 24 hours:
    [{"id", "title"}]. Public chats are left out (the vault refuses them anyway)."""
    found: dict = {}
    for u in bot.call("getUpdates", {"timeout": 0, "limit": 100,
                                     "allowed_updates": ["my_chat_member", "channel_post", "message"]}) or []:
        cm, post = u.get("my_chat_member") or {}, u.get("channel_post") or {}
        chat = cm.get("chat") or post.get("chat") or {}
        if chat.get("type") in ("channel", "supergroup") and not chat.get("username") and \
                (post or (cm.get("new_chat_member") or {}).get("status") == "administrator"):
            found.setdefault(str(chat["id"]), {"id": str(chat["id"]), "title": (chat.get("title") or "")[:64]})
    return list(found.values())


# Rights the vault needs in its channel, and the ones it does not (least privilege; docs/vault.md):
# posting is enough, since bots may edit and delete their OWN channel posts. Pinning (which needs
# "Edit messages of others" in channels) is optional: the owner can pin the index message by hand once.
TG_NEEDED = {"can_post_messages": "Post messages"}
TG_OPTIONAL = {"can_edit_messages": "Edit messages of others (only lets the bot pin the index itself)"}
TG_UNNEEDED = {"can_delete_messages": "Delete messages of others", "can_change_info": "Change channel info",
               "can_invite_users": "Invite users via link", "can_promote_members": "Add new admins",
               "can_manage_chat": "Manage the channel", "can_restrict_members": "Ban users",
               "can_post_stories": "Post stories", "can_edit_stories": "Edit stories of others",
               "can_delete_stories": "Delete stories of others", "can_manage_video_chats": "Manage live streams"}


def probe_telegram(cfg: dict) -> dict:
    """getMe, the channel (private, administered by the bot, confirmed when there is a choice) and the
    bot's rights there, with any right it does not need. A single channel found by discovery is written
    back into cfg so connect() stores it; with several, nothing is chosen for the owner."""
    import vault_restore as vr
    try:
        bot = vr.Bot(cfg["bot_token"], os.environ.get("PAAS_INTEGRATION_BASE_TELEGRAM"), tries=2)
        me = bot.call("getMe")
    except vr.TgError as e:
        raise ProbeError(e.code, "Telegram rejected the bot token" if e.code in (401, 404) else str(e))
    except vr.VaultError as e:
        raise ProbeError(400, str(e))
    caps = {"bot": {"state": "granted", "detail": f"@{me.get('username')}"}}
    actions, notes = [], []
    chat_id = cfg.get("chat_id")
    later = {"state": "missing", "detail": "no channel yet"}
    if not chat_id:
        try:
            found = telegram_discover(bot)
        except vr.TgError:
            found = []
        if len(found) == 1:
            chat_id = cfg["chat_id"] = found[0]["id"]
            notes.append(f"channel found automatically: \"{found[0]['title']}\" ({found[0]['id']})")
        elif len(found) > 1:
            for c in found:
                actions.append({"text": f"\"{c['title']}\": pctl vault connect --chat {c['id']}"})
            return {"identity": f"@{me.get('username')}", "choices": found,
                    "caps": {**caps, "channel": {"state": "missing", "detail": f"{len(found)} channels found: confirm which one"},
                             "post": later, "index": later},
                    "actions": [{"text": "The bot administers several private channels. Choose the vault's explicitly:"}] + actions,
                    "notes": notes}
    if not chat_id:
        actions.append({"text": "Add the bot to your private channel as an administrator (only 'Post messages'), "
                                "post any message there, then connect again"})
        return {"identity": f"@{me.get('username')}", "caps": {**caps, "channel": later, "post": later, "index": later},
                "actions": actions, "notes": notes}
    try:
        chat = bot.call("getChat", {"chat_id": chat_id})
        member = bot.call("getChatMember", {"chat_id": chat_id, "user_id": me["id"]})
    except vr.TgError:
        no = {"state": "missing", "detail": "the bot cannot see this chat"}
        return {"identity": f"@{me.get('username')}", "caps": {**caps, "channel": no, "post": no, "index": no},
                "actions": [{"text": "Make the bot an administrator of the channel"}], "notes": notes}
    admin = member.get("status") == "administrator"
    channel = chat.get("type") == "channel"
    title = (chat.get("title") or "")[:64]
    if chat.get("username"):
        caps["channel"] = {"state": "error", "detail": "this chat is PUBLIC: use a private channel"}
        actions.append({"text": "Make the channel private (remove its public link) or use a new private channel"})
    elif not channel:
        caps["channel"] = {"state": "missing", "detail": f"a {chat.get('type')} chat: use a private channel"}
    else:
        caps["channel"] = {"state": "granted" if admin else "missing", "detail": f"private channel \"{title}\""}
    right = lambda k: admin and bool(member.get(k))   # noqa: E731
    caps["post"] = {"state": "granted" if right("can_post_messages") else "missing",
                    "detail": "allowed" if right("can_post_messages") else "allow 'Post messages' for the bot"}
    caps["index"] = {"state": "granted" if right("can_edit_messages") else "untested",
                     "detail": "the bot can pin the index itself" if right("can_edit_messages") else
                     "you pin the index message once by hand after the first copy (the bot needs no pin right)"}
    extra = [label for k, label in TG_UNNEEDED.items() if right(k)]
    if extra:
        notes.append("not needed, you can turn these off for the bot: " + ", ".join(extra))
    if caps["channel"]["state"] == "error":
        raise ProbeError(400, "the chat is public: the vault needs a private channel")
    return {"identity": f"@{me.get('username')} in \"{title}\"", "caps": caps, "actions": actions, "notes": notes,
            "title": title, "extra_rights": extra}


def probe_notify(cfg: dict) -> dict:
    """The address must be acceptable (https, or http to this machine) and answer a test message with 2xx."""
    import notify
    try:
        url = notify.check_url(cfg.get("url") or "")
        fmt = notify.format_for(url, (cfg.get("format") or "").strip().lower() or None)
    except notify.NotifyError as e:
        raise ProbeError(400, str(e)) from e
    rec = {"ts": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()), "event": "notify.test", "by": "Bridge"}
    try:
        with urllib.request.urlopen(notify.request(url, fmt, rec, None), timeout=10) as r:   # noqa: S310 - checked above
            code = int(getattr(r, "status", 200) or 200)
    except urllib.error.HTTPError as e:
        raise ProbeError(e.code, f"the address answered HTTP {e.code}") from e
    except (urllib.error.URLError, OSError) as e:
        raise ProbeError(0, f"the address cannot be reached: {getattr(e, 'reason', e)}") from e
    return {"identity": f"{notify.shown(url)} ({fmt})",
            "caps": {"send": {"state": "granted", "detail": f"test message accepted (HTTP {code})"}},
            "actions": [], "notes": []}


def probe_ai(cfg: dict) -> dict:
    """Picks the model when none is named (the provider's list), then one chat completion of at most one token proves
    the endpoint, the key and the model name. A picked model is kept in cfg, so it is stored with the key."""
    base = (cfg.get("base_url") or "").rstrip("/")
    if not re.fullmatch(r"https://[A-Za-z0-9.-]+(:\d+)?(/[A-Za-z0-9._~/-]*)?", base) \
            and not re.fullmatch(r"http://127\.0\.0\.1(:\d+)?(/[A-Za-z0-9._~/-]*)?", base):
        raise ProbeError(400, "the endpoint must be an https:// address (or a model server on 127.0.0.1)")
    preset = AI_PRESETS.get(cfg.get("provider") or "custom", AI_PRESETS["custom"])
    if not cfg.get("model"):
        code, body = jget("GET", base + "/models", ai_headers(cfg))
        if code in (401, 403):
            raise ProbeError(code, f"the provider refused the key (HTTP {code})")
        ids = [str(m.get("id") or m.get("name") or "").removeprefix("models/") for m in (body.get("data") or body.get("models") or [])
               if isinstance(m, dict)]
        cfg["model"] = pick_model(ids, preset["prefer"]) or preset.get("fallback") or ""
        if not cfg["model"]:
            raise ProbeError(400, "name a model: the provider's model list did not offer one to pick"
                             + (f" (it lists {', '.join(sorted(ids)[:6])})" if ids else ""))
    code, body = jget("POST", base + "/chat/completions", ai_headers(cfg),
                      {"model": cfg["model"], "messages": [{"role": "user", "content": "ping"}],
                       **ai_limits(cfg.get("provider"), 1)})
    who = f"{cfg['model']} at {urllib.parse.urlsplit(base).netloc}"
    if code in (401, 403):
        raise ProbeError(code, f"the provider refused the key (HTTP {code})")
    if code == 404:
        raise ProbeError(code, f"the provider has no model {cfg['model']!r} (HTTP 404)")
    if code == 429:
        return {"identity": who, "caps": {"chat": {"state": "untested", "detail": "the key works but its limit is reached right now"}},
                "actions": [], "notes": ["rate limited (HTTP 429): try again in a minute"]}
    if code != 200 or not body.get("choices"):
        raise ProbeError(code, f"unexpected answer from the provider (HTTP {code})")
    return {"identity": who, "caps": {"chat": {"state": "granted", "detail": "test request answered"}}, "actions": [], "notes": []}


PROBES = {"ai": probe_ai, "github": probe_github, "ghcr": probe_ghcr, "cloudflare": probe_cloudflare,
          "neon": probe_neon, "supabase": probe_supabase, "telegram": probe_telegram, "notify": probe_notify}


# --------------------------------------------------------------------------- operations
def validate_fields(pid: str, cfg: dict) -> dict:
    if pid not in PROVIDERS:
        raise ValueError(f"unknown integration {pid!r}")
    out = {}
    for f in PROVIDERS[pid]["fields"]:
        v = cfg.get(f["key"])
        v = v.strip() if isinstance(v, str) else v
        if not v:
            if f.get("optional"):
                continue
            raise ValueError(f"{f['label']} is required")
        if not isinstance(v, str) or len(v) > 8192 or (not f.get("multiline") and ("\n" in v or "\r" in v)):
            raise ValueError(f"{f['label']} has an unexpected format")
        if f.get("choices") and v not in [c[0] for c in f["choices"]]:
            raise ValueError(f"{f['label']} must be one of: {', '.join(c[0] for c in f['choices'])}")
        out[f["key"]] = v
    if pid == "ai":
        preset = AI_PRESETS[out["provider"]]
        if preset["base_url"]:
            out["base_url"] = preset["base_url"]       # a preset's endpoint is fixed: a key is not sent elsewhere
        elif not out.get("base_url"):
            raise ValueError("Endpoint is required for Other")
    return out


def run_probe(pid: str, cfg: dict, prior: dict | None = None) -> dict:
    t0 = time.time()
    try:
        res = PROBES[pid](cfg)
        caps = res["caps"]
        status = "connected" if all(c["state"] in ("granted", "untested") for c in caps.values()) else "needs attention"
        res.update(status=status, error=None)
    except ProbeError as e:
        res = {"status": "unreachable" if e.status == 0 else "invalid", "error": str(e), "caps": {}, "actions": [], "notes": []}
    res["checked_at"] = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
    res["latency_ms"] = int((time.time() - t0) * 1000)
    return res


def register_secrets(pctl, cfg: dict, pid: str) -> None:
    """Make pctl.redact() scrub these values from every log line and API response."""
    for f in PROVIDERS[pid]["fields"]:
        if f.get("secret") and cfg.get(f["key"]):
            pctl._KNOWN_SECRETS.add(cfg[f["key"]])
            for line in cfg[f["key"]].splitlines():
                if len(line) >= 12:
                    pctl._KNOWN_SECRETS.add(line)


ROOT_HELD = {"r2": "R2 is set in /etc/paas/backup.env on the server, which root reads: since 0.24 Bridge keeps no key "
                   "to the bucket (a key it kept could write and delete what no lock rule covers). Put the bucket's S3 key "
                   "there (docs/runbooks/backup-restore.md), then Verify deletion protection"}


def connect(pctl, ctx, pid: str, fields: dict, who: str = "") -> dict:
    if pid in ROOT_HELD:
        raise ValueError(ROOT_HELD[pid])
    try:
        cfg = validate_fields(pid, fields)
    except ValueError as e:              # a form problem, not a transport error: nothing stored
        return {"saved": False, "status": "invalid", "error": str(e), "caps": {}, "actions": [], "notes": []}
    register_secrets(pctl, cfg, pid)
    res = run_probe(pid, cfg)
    if res["status"] in ("invalid", "unreachable"):
        ctx.event("integration.rejected", provider=pid, reason=res["error"])
        return {"saved": False, **res}
    save_secret(ctx, pid, cfg)
    meta = {"provider": pid, "connected_at": res["checked_at"], "by": who, "public": public_meta(pid, cfg)}
    _write(state_dir(ctx) / f"{pid}.json", meta)
    _write(state_dir(ctx) / f"{pid}.status.json", res)
    ctx.event("integration.connected", provider=pid, identity=res.get("identity"), by=who)
    if pid == "ai":                               # connected to be used: Ask Bridge answers with it from now on
        with contextlib.suppress(Exception):
            import ask
            ask.save_settings(ctx, {**ask.settings(ctx), "engine": "cloud"})
    return {"saved": True, **res}


def check(pctl, ctx, pid: str) -> dict:
    if pid not in PROVIDERS:                      # never decrypt arbitrary files (review BR-11)
        raise ValueError(f"unknown integration {pid!r}")
    if pid in ROOT_HELD:
        raise ValueError(ROOT_HELD[pid])
    cfg = load_secret(ctx, pid)
    if not cfg:
        raise ValueError(f"{pid} is not connected")
    register_secrets(pctl, cfg, pid)
    prior = _read(state_dir(ctx) / f"{pid}.status.json").get("caps")
    before = dict(cfg)
    res = run_probe(pid, cfg, prior)
    if pid == "telegram" and cfg != before and res["status"] not in ("invalid", "unreachable"):
        save_secret(ctx, pid, cfg)                  # the probe found the channel: keep it
        meta = _read(state_dir(ctx) / f"{pid}.json")
        meta["public"] = public_meta(pid, cfg)
        _write(state_dir(ctx) / f"{pid}.json", meta)
    _write(state_dir(ctx) / f"{pid}.status.json", res)
    return res


def r2_target(target: dict | None) -> dict | None:
    """The account and bucket root's record says the backups write to, when that is R2 ({account_id, bucket, epoch})."""
    t = target or {}
    host = str(t.get("endpoint") or "")
    acct = host.split(".", 1)[0]
    if t.get("provider") != "Cloudflare R2" or host != R2_HOST.format(acct) or not t.get("bucket"):
        return None
    return {"account_id": acct, "bucket": t["bucket"], "epoch": t.get("epoch")}


def unlock_check(pctl, ctx, target: dict | None) -> dict:
    """Bridge's half of 'Verify deletion protection': can the Cloudflare token Bridge keeps change the backups' bucket's
    lock rules? Root proved the lock itself (pctl.backup_lock_check, backup.env's key); this only ever lowers the
    claim, so it may live in Bridge's state ({"unlockable": True|False|None, "checked_at"})."""
    r2, cf = r2_target(target), load_secret(ctx, "cloudflare")
    res = {"unlockable": None, "checked_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())}
    if r2 and cf:
        register_secrets(pctl, cf, "cloudflare")
        with contextlib.suppress(ProbeError, OSError, ValueError, KeyError):
            res["unlockable"] = cloudflare_can_unlock(cf, r2)
    _write(state_dir(ctx) / "r2.unlock.json", res)
    ctx.event("integration.r2_lock_verified", unlockable=res["unlockable"])
    return res


def legacy_key(ctx) -> bool:
    """A key to the bucket that Bridge kept up to 0.23 (the broker decrypts it): Disconnect removes it (B-BACKUP)."""
    return (SECRET_DIR / "r2.age").exists() or (state_dir(ctx) / "r2.json").exists()


def disconnect(ctx, pid: str, who: str = "") -> dict:
    if pid not in PROVIDERS:
        raise ValueError(f"unknown integration {pid!r}")
    for p in (SECRET_DIR / f"{pid}.age", state_dir(ctx) / f"{pid}.json", state_dir(ctx) / f"{pid}.status.json"):
        p.unlink(missing_ok=True)
    ctx.event("integration.disconnected", provider=pid, by=who)
    return {"disconnected": pid, "note": "revoke the credential at the provider too"}


R2_HOST = "{}.r2.cloudflarestorage.com"


def backup_protection(target: dict | None, nightly: dict | None, unlockable: bool | None = None) -> dict:
    """Do the backups themselves sit where deletion protection was proven, for this month's repository (R11-37)?

    target: root's record of where the backups write (pctl.backup_target, with the bucket and the month); nightly:
    root's own probe with the backups' key from backup.env (pctl.backup_lock_check, after each backup and on Verify);
    unlockable: whether the Cloudflare token Bridge keeps can change the bucket's lock rules (unlock_check; it only
    ever lowers the claim). Until 0.24 the claim came from Bridge's R2 connection: a delete refused in lockprobe/ of
    whatever bucket was connected, with a key Bridge kept (B-BACKUP), while the backups could go to a local directory,
    another bucket, or nowhere, and the months' rules could have run out. {"uses_bucket", "protected", "detail"}."""
    t = target or {}
    host, bucket, epoch = t.get("endpoint"), t.get("bucket"), t.get("epoch")
    out = lambda ok, why: {"uses_bucket": bool(r2_target(t)), "protected": ok, "detail": why}   # noqa: E731
    if not t or t.get("where") in (None, "nowhere"):
        return out(False, "the backups are not configured: there is no repository to protect")
    where = f"{t.get('provider')} at {host}" + (f"/{bucket}" if bucket else "")
    if t.get("provider") != "Cloudflare R2":
        return out(False, f"the backups go to {where}: only R2 bucket locks are verified here")
    if not epoch:
        return out(False, "one repository for every month (RESTIC_REPOSITORY): an age-based lock frees objects its newest "
                          "snapshot still needs; set RESTIC_REPOSITORY_BASE and RESTIC_EPOCH=monthly (backup-restore.md)")
    if t.get("prefix"):
        return out(False, f"the monthly repositories lie below {t['prefix']}/ in the bucket: the lock rules name epoch-* "
                          "at the bucket's root")
    if unlockable:
        return out(False, "the Cloudflare token on this host can change the bucket's lock rules: remove R2 admin rights "
                          "from it (or keep backups in a separate account)")
    n = nightly or {}
    if n.get("epoch") == epoch and n.get("endpoint") == host and n.get("bucket") == bucket:
        return out(n.get("state") == "granted", f"{n.get('detail')} (checked by root with the backups' own key, {n.get('ts')})")
    if n.get("state") == "granted":
        return out(False, f"verified for {n.get('bucket')}/{n.get('epoch')}, not for this month's repository "
                          f"{bucket}/{epoch}: Verify deletion protection again, or wait for tonight's backup")
    return out(False, f"not verified for {where}/{epoch}: Verify deletion protection (root checks with backup.env's key)")


def protection(ctx, backups: dict) -> dict:
    return backup_protection(backups.get("target"), backups.get("lock"),
                             _read(state_dir(ctx) / "r2.unlock.json").get("unlockable"))


def _backup_features(feats: list, backups: dict, prot: dict) -> None:
    """Off-server and ransomware-resistant backups say what the backups do, not only what a connection could do."""
    tgt = backups.get("target") or {}
    for f in feats:
        ok = {"offsite_backup": tgt.get("where") == "off-server", "ransomware": prot["protected"]}.get(f["id"])
        if ok is None:
            continue
        why = (prot["detail"] if f["id"] == "ransomware" else
               "the backups are not configured" if not tgt or tgt.get("where") == "nowhere" else
               f"the backups go to {tgt.get('provider')} at {tgt.get('endpoint')} ({tgt.get('where')})")
        f["ready"], f["detail"] = ok, why
        if ok:
            f["missing"] = []
        elif not f["missing"]:
            f["missing"] = [{"provider": "backup_env", "cap": "target", "label": why, "provider_name": "backup.env"}]


def _r2_status(ctx, backups: dict, prot: dict) -> tuple[bool, dict, dict]:
    """Bridge's R2 card from root's record of the backups (no key here since 0.24): (connected, public, status)."""
    tgt, lock = backups.get("target") or {}, backups.get("lock") or {}
    r2 = r2_target(tgt)
    old = legacy_key(ctx)
    notes = (["Bridge still keeps the R2 key pasted before 0.24, which can write and delete what no lock rule covers: "
              "Disconnect removes it (root uses backup.env's key)"] if old else [])
    if not r2:
        return old, {}, ({"status": "needs attention", "caps": {}, "notes": notes,
                          "actions": [{"text": "Disconnect the old key"}]} if old else {})
    where = f"{r2['bucket']} ({r2['account_id'][:8]}...)"
    caps = {"read": {"state": "granted", "detail": f"the backups' repository is {tgt.get('endpoint')}/{r2['bucket']}"
                     + (f"/{r2['epoch']}" if r2.get("epoch") else "") + " (backup.env)"},
            "write": {"state": "untested", "detail": "root's nightly backup writes there; Recovery shows the last one"},
            "lock": {"state": "granted" if prot["protected"] else "missing", "detail": prot["detail"],
                     **({"epoch": lock.get("epoch")} if lock.get("epoch") else {})}}
    unlock = _read(state_dir(ctx) / "r2.unlock.json")
    st = {"identity": f"bucket {where}, this month's repository {r2.get('epoch') or 'one for every month'}",
          "caps": caps, "checked_at": lock.get("ts") or unlock.get("checked_at"),
          "status": "connected" if prot["protected"] and not old else "needs attention",
          "actions": ([] if prot["protected"] else [{"text": "Add this month's lock rule (pctl backup lock-rules), then "
                                                             "Verify deletion protection"}])
          + ([{"text": "Disconnect the old key"}] if old else []),
          "notes": notes}
    return True, {"account_id": r2["account_id"], "bucket": r2["bucket"], "epoch": r2.get("epoch")}, st


def overview(ctx, backups: dict | None = None) -> dict:
    """Everything Bridge needs: providers with public metadata + probe status, and the feature map. With `backups`
    ({"target", "lock"}: root's record of them) the two backup features judge the backups themselves (R11-37)."""
    provs, granted = [], set()
    backups_ = backups or {}
    prot = protection(ctx, backups_)
    for pid, p in PROVIDERS.items():
        meta = _read(state_dir(ctx) / f"{pid}.json")
        st = _read(state_dir(ctx) / f"{pid}.status.json") if meta else {}
        if pid == "r2":                           # root's record, not a connection of Bridge's (B-BACKUP)
            on, pub, st = _r2_status(ctx, backups_, prot)
            meta = {"public": pub, "connected_at": None} if on else {}
        for c, v in (st.get("caps") or {}).items():
            # "untested" (read works, write proven on first use) is enough for convenience features, never
            # for a protection claim: deletion protection counts only once a delete was actually refused
            if v.get("state") == "granted" or (v.get("state") == "untested" and (pid, c) not in PROOF_REQUIRED):
                granted.add((pid, c))
        provs.append({"id": pid, "name": p["name"], "group": p["group"], "credential": p["credential"],
                      "fields": p["fields"], "caps": p["caps"], "never": p["never"], "setup": p["setup"],
                      "steps": p.get("steps", []), "link": p.get("link"), "docs": p.get("docs"), "check": p.get("check"),
                      "connected": bool(meta), "meta": meta.get("public", {}), "connected_at": meta.get("connected_at"),
                      "status": st or None, **({"legacy_key": legacy_key(ctx)} if pid == "r2" else {})})
    feats = []
    for f in FEATURES:
        missing = [{"provider": pid, "cap": c, "label": PROVIDERS[pid]["caps"][c], "provider_name": PROVIDERS[pid]["name"]}
                   for pid, c in f["needs"] if (pid, c) not in granted]
        feats.append({"id": f["id"], "name": f["name"], "benefit": f["benefit"], "ready": not missing, "missing": missing})
    if backups is not None:
        _backup_features(feats, backups, prot)
    return {"providers": provs, "features": feats}
