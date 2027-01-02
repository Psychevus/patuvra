"""Supabase-compatible data plane as a stateful service of the platform (kind "supabase").

Why it exists: an app written for Supabase (Auth, the Data API, RLS on auth.uid(), pg_cron, the opaque
sb_publishable_/sb_secret_ keys) needs more than PostgreSQL. One service instance is a complete, private
data plane for ONE app environment, each part pinned by digest and run like every other service:

  db    supabase/postgres   the engine, its Supabase roles/schemas/extensions; single writer, own volumes
  auth  supabase/gotrue     Supabase Auth (password, TOTP MFA, admin API); runs its own schema migrations
  rest  postgrest           the Data API
  gw    envoy               Supabase's own gateway config (pctl/supabase_gateway.py, unchanged upstream)
  tls   caddy               HTTPS with a private CA; the app trusts that CA through a bound file
  storage supabase/storage-api  optional: Supabase Storage (buckets, objects, signed URLs) on a local file volume
  egress  envoy             optional: the only way out, a CONNECT proxy to an allowlist of host:port (pg_net callbacks)

Everything sits on the service's internal network (no egress, no published port, fixed addresses). Keys and
passwords are generated here (OpenSSL + stdlib, no custom cryptography), sealed with age like every service
credential, and materialised on tmpfs only (pctl secrets-restore re-creates them before Docker starts).

One restore procedure serves three purposes, so each is exercised by the others:
  * import from a hosted Supabase project (pctl service import),
  * the nightly backup's drill (restore into an isolated instance, prove content and schema),
  * disaster recovery.
It follows Supabase's own documented migration format (the CLI's `db dump` role/schema/data scripts,
reproduced below with their exclusion lists): fresh engine -> Auth's own `auth migrate` -> the source's
extensions -> roles -> schema -> data with triggers off (session_replication_role = replica).
With Storage, the files travel too: bytes are copied object by object and proved through the Storage API, and
backups carry them as a tar with their metadata. Vault secrets are carried as re-encryptable statements (read in
the same snapshot, encrypted again with this plane's own key on restore), so they move and back up with the rest.
Not claimed: Realtime, Studio, the connection pooler, branching, image transformations, or point-in-time recovery.
"""
from __future__ import annotations

import base64
import contextlib
import errno
import hashlib
import hmac
import json
import os
import re
import sys
import secrets
import shutil
import tempfile
import time
import uuid
from pathlib import Path
import logshare
import making
import openrepo
import pgrights
import resticcmd
import safefs
import schemaproof
import supabase_own as _own

ENGINE = {"image": "docker.io/supabase/postgres:17.6.1.136@sha256:f371b5f3f2ac0a05703f33d6e6134515fb2498cab708fb948a0aeb7481467c00",
          "version": "17.6.1.136", "major": 17, "uid": 100, "gid": 101, "port": 5432, "data": "/var/lib/postgresql/data",
          "config": "/etc/postgresql-custom", "default_memory": "1g", "min_memory": "640m"}

# octet: fixed address on the service network (.10 is the engine); uid: dedicated, never an app's (RESERVED_UIDS)
COMPONENTS = {
    "auth": {"image": "docker.io/supabase/gotrue:v2.199.0@sha256:85c8323c05854ba911a8b2968c513e7e1b4cf7ebf75a30124ae923e7127cf01f",
             "version": "2.199.0", "uid": 10201, "memory": "96m", "port": 9999, "octet": 11},
    "rest": {"image": "docker.io/postgrest/postgrest:v14.18@sha256:c7cd7e265a85b05248abf53f4473fcec7e327c282d0bd0cf60f1551996d09fcf",
             "version": "14.18", "uid": 10202, "memory": "96m", "port": 3000, "octet": 12},
    "gw": {"image": "docker.io/envoyproxy/envoy:v1.39.6@sha256:1fde8efee875e4e4f6a39a90fe49d9338e1caacce5762034ef9fb4bbb9ad6aed",
           "version": "1.39.6", "uid": 10203, "memory": "96m", "port": 8000, "octet": 13},
    "tls": {"image": "docker.io/library/caddy:2.11.9-alpine@sha256:003a97808e781aa9f7e75cc2f43d34d461099031faf5e20faefb9f61126836f0",
            "version": "2.11.9", "uid": 10204, "memory": "48m", "port": 443, "octet": 14},
    # Supabase Storage on a file volume (upstream self-hosting default, version as upstream's docker-compose pins it)
    "storage": {"image": "docker.io/supabase/storage-api:v1.98.7@sha256:4d72e2a446855a8c5e9c91b5772b39a28e9f492ef032bb30f2bb9e9749efca6f",
                "version": "1.98.7", "uid": 10205, "memory": "256m", "at_least": "192m", "port": 5000, "octet": 15},
    # the plane's only route out: CONNECT to an allowlist (same Envoy image as the gateway, its own uid and config)
    "egress": {"image": "docker.io/envoyproxy/envoy:v1.39.6@sha256:1fde8efee875e4e4f6a39a90fe49d9338e1caacce5762034ef9fb4bbb9ad6aed",
               "version": "1.39.6", "uid": 10206, "memory": "48m", "port": 3128, "octet": 16},
    # Edge Functions from prebuilt eszip bundles (version as upstream's docker-compose pins it); never downloads code
    "functions": {"image": "docker.io/supabase/edge-runtime:v1.79.2@sha256:24e7dcf98a5da18ee8bbb2f7ed9de8852bdc482a276d07a4a28312fc12b91deb",
                  "version": "1.79.2", "uid": 10207, "memory": "256m", "port": 9000, "octet": 17},
}
# A worker for every core of the host is upstream's default: each has its own copy of every filter (70 MB on 64 cores before the
# first request). And 30,000 connections at once is more than 96 MiB hold: beyond these the next one is refused, and the
# plane goes on
ENVOY_ARGS = ["--disable-hot-restart", "--log-level", "warn", "--concurrency", "2"]
# What waits in a connection is memory of the part that holds it, for the kernel too. With Linux's own buffers and Envoy's own
# (1 MB for each connection to a part) 1,000 clients that read slowly needed 1,100 MB here, and a hundred were enough to have it
# killed. With these 400 need 82 MB, and one client is served as fast as before: every part is on this server
GATEWAY_CONNECTIONS = 400
GATEWAY_BUFFER = 16384          # bytes Envoy keeps of one connection before it stops reading the other side
SOCKET_BUFFERS = ["--sysctl", "net.ipv4.tcp_rmem=4096 16384 32768", "--sysctl", "net.ipv4.tcp_wmem=4096 16384 32768"]
PART_CONNECTIONS = 200          # from the gateway to each part; more requests wait in the gateway, where they cost less than in PostgREST
# Storage sends a file in pieces of 64 KB: four or five of them wait for each client that reads slowly, and what was sent stays in
# memory until Node looks for it. 40 visitors with a file of 4 MB each, or 200 that do not read, take 65 to 85 MB for that, beside 110
# of its own: with 192 MB it was killed within a minute. Node takes 262 MB for its own when nobody tells it what it has
STORAGE_HEAP = 7 / 16           # of the part's memory, for Node's objects; the rest is for the pieces and the program itself
# PostgREST takes a request whole before it looks at it, at ten to twenty times its size: one of 4 MB in small rows, from any
# visitor of a published data API, had it killed for its memory. The front door turns away what is larger than the first number
# (413), the plane's own HTTPS end, which the owner's apps use, what is larger than the second; more never got through
DATA_PATH, DATA_BODY, DATA_BODY_OF_APPS = "/rest/v1/", 2 << 20, 5 << 20
TLS_FILES = 288                 # open files of the plane's own TLS end, two for each client that is served: the next one waits
TLS_HEAP = "36MiB"              # what Go keeps to, of the 48 MB it has: it knows nothing of a container's limit
ORDER = ("egress", "auth", "rest", "storage", "functions", "gw", "tls")
DEFAULT_COMPONENTS = ("auth", "rest", "gw", "tls")
STORAGE_TENANT = "stub"           # upstream self-hosting values: files live at <volume>/stub/stub/<bucket>/<name>/<version>
STORAGE_DIR = "/var/lib/storage"
FUNCTIONS_DIR = "/var/lib/paas-functions"     # bundles (read-only in the part); its config is /etc/paas-functions
FUNCTION_NAME_RE = re.compile(r"^[a-z0-9][a-z0-9_-]{0,62}$")
FUNCTION_ENV_RE = re.compile(r"^[A-Z][A-Z0-9_]{0,63}$")
COMPONENT_UIDS = {ENGINE["uid"], *(c["uid"] for c in COMPONENTS.values())}
OUTPUTS = ("url", "publishable_key", "secret_key", "anon_key", "service_role_key", "db_url")
# what every browser of the owner's site already holds: a binding with only these READS the plane (a media host,
# a second front end) and never owns it. Every other output is a key to the whole plane.
PUBLIC_OUTPUTS = ("url", "publishable_key", "anon_key")
DEFAULT_OUTPUTS = ("url", "publishable_key", "secret_key")
CA_BUNDLE = "PAAS_SUPABASE_CA"        # one file with every bound data plane's CA (NODE_EXTRA_CA_CERTS points here)
ROLE_SECRETS = ("postgres", "authenticator", "supabase_auth_admin")


def role_secrets(svc: dict | None = None, comps=None) -> tuple:
    """Login roles this plane's parts use; each has its own password. Storage adds its admin role."""
    comps = comps if comps is not None else (svc or {}).get("components") or ()
    return ROLE_SECRETS + (("supabase_storage_admin",) if "storage" in comps else ())

# Supabase CLI `db dump` (supabase/cli apps/cli/src/command-internal/pg-dump.env.ts, fetched 2026-12-03):
INTERNAL_SCHEMAS = ["information_schema", "pg_*", "_analytics", "_realtime", "_supavisor", "auth", "etl", "extensions",
                    "pgbouncer", "realtime", "storage", "supabase_functions", "supabase_migrations", "cron", "dbdev",
                    "graphql", "graphql_public", "net", "pgmq", "pgsodium", "pgsodium_masks", "pgtle", "repack", "tiger",
                    "tiger_data", "timescaledb_*", "_timescaledb_*", "topology", "vault"]
DATA_EXCLUDED_SCHEMAS = ["information_schema", "pg_*", "graphql", "graphql_public", "pgsodium", "pgsodium_masks", "pgtle",
                         "repack", "tiger", "tiger_data", "timescaledb_*", "_timescaledb_*", "topology", "vault", "etl",
                         "extensions", "pgbouncer", "realtime", "supabase_migrations", "_analytics", "_realtime", "_supavisor",
                         # pg_net's request queue and response log: a carried queue row would be SENT AGAIN by the
                         # copy's worker (a duplicate callback), and responses expire within hours anyway
                         "net",
                         # a plane without a Storage component has no storage tables (Storage creates them), so its
                         # rows stay out; with one, they are carried (data_excluded) and the files travel beside them
                         "storage"]
DATA_EXCLUDED_TABLES = ["auth.schema_migrations", "storage.migrations", "supabase_functions.migrations"]
# paas_export_*: the temporary read-only login a hosted project's owner may create for an import instead of handing
# over the postgres password (like the CLI's cli_login_* roles): never carried, never compared.
RESERVED_ROLES = ["anon", "authenticated", "authenticator", "cli_login_.*", "dashboard_user", "pgbouncer", "postgres",
                  "service_role", "supabase_.*", "pgsodium_keyholder", "pgsodium_keyiduser", "pgsodium_keymaker", "pgtle_admin",
                  "paas_export_.*"]
EXPORT_ROLE_RE = r"paas_export_[a-z0-9_]{1,40}"
ALLOWED_CONFIGS = ["pgaudit.*", "pgrst.*", "session_replication_role", "statement_timeout", "track_io_timing"]

# The CLI's three scripts, as POSIX sh (they run inside the engine image; PG* comes from the environment).
DUMP_SCHEMA_SH = r"""set -eu
pg_dump --schema-only --quote-all-identifier ${DUMP_ROLE:+--role "$DUMP_ROLE"} --exclude-schema "$EXCLUDED_SCHEMAS" ${SNAPSHOT:+--snapshot=$SNAPSHOT} \
| sed -E 's/^\\(un)?restrict .*$/-- &/' \
| sed -E 's/^CREATE SCHEMA "/CREATE SCHEMA IF NOT EXISTS "/' \
| sed -E 's/^CREATE TABLE "/CREATE TABLE IF NOT EXISTS "/' \
| sed -E 's/^CREATE SEQUENCE "/CREATE SEQUENCE IF NOT EXISTS "/' \
| sed -E 's/^CREATE VIEW "/CREATE OR REPLACE VIEW "/' \
| sed -E 's/^CREATE FUNCTION "/CREATE OR REPLACE FUNCTION "/' \
| sed -E 's/^CREATE TRIGGER "/CREATE OR REPLACE TRIGGER "/' \
| sed -E 's/^CREATE PUBLICATION "supabase_realtime/-- &/' \
| sed -E 's/^CREATE EVENT TRIGGER /-- &/' \
| sed -E 's/^         WHEN TAG IN /-- &/' \
| sed -E 's/^   EXECUTE FUNCTION /-- &/' \
| sed -E 's/^ALTER EVENT TRIGGER /-- &/' \
| sed -E 's/^ALTER PUBLICATION "supabase_realtime_/-- &/' \
| sed -E 's/^ALTER FOREIGN DATA WRAPPER (.+) OWNER TO /-- &/' \
| sed -E 's/^ALTER DEFAULT PRIVILEGES FOR ROLE "supabase_admin"/-- &/' \
| sed -E 's/^GRANT ALL ON FOREIGN DATA WRAPPER (.+) TO "postgres" WITH GRANT OPTION/-- &/' \
| LC_ALL=C sed -E "s/^GRANT (.+) ON [A-Z ]+ \"($EXCLUDED_SCHEMAS)\"[. ]/-- &/" \
| LC_ALL=C sed -E "s/^REVOKE (.+) ON [A-Z ]+ \"($EXCLUDED_SCHEMAS)\"[. ]/-- &/" \
| sed -E 's/^(CREATE EXTENSION IF NOT EXISTS "pg_tle").+/\1;/' \
| sed -E 's/^(CREATE EXTENSION IF NOT EXISTS "pgsodium").+/\1;/' \
| sed -E 's/^(CREATE EXTENSION IF NOT EXISTS "pgmq").+/\1;/' \
| sed -E 's/^COMMENT ON EXTENSION (.+)/-- &/' \
| sed -E 's/^CREATE POLICY "cron_job_/-- &/' \
| sed -E 's/^ALTER TABLE "cron"/-- &/' \
| sed -E 's/^SET transaction_timeout = 0;/-- &/'
"""
DUMP_DATA_SH = r"""set -eu
printf 'SET session_replication_role = replica;\n\n'
pg_dump --data-only --quote-all-identifier ${DUMP_ROLE:+--role "$DUMP_ROLE"} --exclude-schema "$EXCLUDED_SCHEMAS" \
  --exclude-table auth.schema_migrations --exclude-table storage.migrations --exclude-table supabase_functions.migrations \
  --schema '*' ${SNAPSHOT:+--snapshot=$SNAPSHOT} \
| sed -E 's/^\\(un)?restrict .*$/-- &/'
printf 'RESET ALL;\n'
"""
# Any GRANT to a reserved role is the engine's business, not the dump's: role memberships, and since PostgreSQL 15
# privileges on configuration parameters too (a hosted project grants SET ON PARAMETER to supabase_realtime_admin, a
# role an engine without Realtime does not have; the first real import failed on exactly that line, all rolled back).
DUMP_ROLES_SH = r"""set -eu
pg_dumpall --roles-only ${DUMP_ROLE:+--role "$DUMP_ROLE"} --quote-all-identifier --no-role-passwords --no-comments \
| sed -E 's/^\\(un)?restrict .*$/-- &/' \
| sed -E "s/^CREATE ROLE \"($RESERVED_ROLES)\"/-- &/" \
| sed -E "s/^ALTER ROLE \"($RESERVED_ROLES)\"/-- &/" \
| sed -E "s/ (NOSUPERUSER|NOREPLICATION)//g" \
| sed -E "s/^-- (.* SET \"($ALLOWED_CONFIGS)\" .*)/\1/" \
| sed -E "s/^GRANT .* TO \"($RESERVED_ROLES)\"( |;)/-- &/" \
| uniq
printf 'RESET ALL;\n'
"""
# pg_cron's tables are extension configuration: a schema-filtered pg_dump leaves their rows out, so the jobs (and
# their run history) are carried as a fourth part, ids and sequence positions included. Not a CLI script: ours.
DUMP_CRON_SH = r"""set -eu
if [ "$(psql -X -At -c "SELECT to_regclass('cron.job') IS NOT NULL")" != t ]; then printf -- '-- no pg_cron\n'; exit 0; fi
psql -X -q -At -v ON_ERROR_STOP=1 <<SQL
BEGIN ISOLATION LEVEL REPEATABLE READ, READ ONLY;
${SNAPSHOT:+SET TRANSACTION SNAPSHOT '$SNAPSHOT';}
SELECT '-- pg_cron jobs and run history (extension tables, not in the data dump)';
SELECT 'COPY cron.job (' || string_agg(quote_ident(attname), ', ' ORDER BY attnum) || ') FROM stdin;' FROM pg_attribute
  WHERE attrelid = 'cron.job'::regclass AND attnum > 0 AND NOT attisdropped;
COPY cron.job TO STDOUT;
SELECT '\.';
SELECT 'COPY cron.job_run_details (' || string_agg(quote_ident(attname), ', ' ORDER BY attnum) || ') FROM stdin;' FROM pg_attribute
  WHERE attrelid = 'cron.job_run_details'::regclass AND attnum > 0 AND NOT attisdropped;
COPY cron.job_run_details TO STDOUT;
SELECT '\.';
SELECT format('SELECT pg_catalog.setval(%L, %s, %s);', 'cron.jobid_seq', last_value, CASE WHEN is_called THEN 'true' ELSE 'false' END) FROM cron.jobid_seq;
SELECT format('SELECT pg_catalog.setval(%L, %s, %s);', 'cron.runid_seq', last_value, CASE WHEN is_called THEN 'true' ELSE 'false' END) FROM cron.runid_seq;
COMMIT;
SQL
"""
# Vault secrets are encrypted with the engine's own root key, so their ciphertext means nothing elsewhere. They are
# carried as statements that encrypt them again on restore (vault.create_secret), read in the same snapshot. The
# file is as sensitive as the data dump (which holds Auth's password hashes): it lives only in the scratch volume
# (removed after) and the encrypted restic repository. A secret this engine cannot decrypt stops the dump.
DUMP_VAULT_SH = r"""set -eu
if [ "$(psql -X -At -c "SELECT to_regclass('vault.decrypted_secrets') IS NOT NULL")" != t ]; then printf -- '-- no vault\n'; exit 0; fi
psql -X -q -At -v ON_ERROR_STOP=1 <<SQL
BEGIN ISOLATION LEVEL REPEATABLE READ, READ ONLY;
${SNAPSHOT:+SET TRANSACTION SNAPSHOT '$SNAPSHOT';}
DO \$v\$ BEGIN IF EXISTS (SELECT 1 FROM vault.decrypted_secrets WHERE decrypted_secret IS NULL AND secret IS NOT NULL) THEN
  RAISE EXCEPTION 'a Vault secret cannot be decrypted with this engine''s key'; END IF; END \$v\$;
SELECT '-- Vault secrets, re-encrypted with the restoring engine''s own key';
SELECT format('SELECT vault.create_secret(%L, %L, %L);', decrypted_secret, name, coalesce(description, ''))
  FROM vault.decrypted_secrets ORDER BY created_at, id;
COMMIT;
SQL
"""
# What the project added to the schemas `auth` and `storage`, which the CLI's dump leaves out (supabase_own.py): these two
# are written when the dump is taken, for the schemas this plane has.
DUMPS = (("roles", DUMP_ROLES_SH), ("schema", DUMP_SCHEMA_SH), ("data", DUMP_DATA_SH), ("cron", DUMP_CRON_SH),
         ("vault", DUMP_VAULT_SH), ("own_functions", None), ("own", None))
RESTORE_ORDER = ("roles", "own_functions", "schema", "data", "cron", "vault", "own")
RESTORE_ROLE = "paas_restore"

# Inside the restore transaction, before the schema: (1) the default privileges the dump restores (every role but
# supabase_admin, whose lines the CLI comments out) start from the built-in state, because pg_dump writes them as
# changes to that state; (2) objects are created by a superuser that has no default privileges, because pg_dump
# writes each object's privileges as changes to the built-in defaults too. Without both, a restored function the
# source had revoked from anon would be executable by anon again (Supabase's defaults grant it).
RESTORE_PRELUDE = f"""DO $paas$ DECLARE r record; BEGIN
  FOR r IN SELECT d.defaclrole::regrole::text AS role, n.nspname, d.defaclobjtype AS t, x.grantee
           FROM pg_default_acl d JOIN pg_namespace n ON n.oid = d.defaclnamespace, aclexplode(d.defaclacl) x
           WHERE d.defaclrole <> 'supabase_admin'::regrole AND n.nspname !~ '^pg_' AND n.nspname <> 'information_schema'
  LOOP
    EXECUTE format('ALTER DEFAULT PRIVILEGES FOR ROLE %s IN SCHEMA %I REVOKE ALL ON %s FROM %s', r.role, r.nspname,
      CASE r.t WHEN 'r' THEN 'TABLES' WHEN 'S' THEN 'SEQUENCES' WHEN 'f' THEN 'FUNCTIONS' WHEN 'T' THEN 'TYPES' END,
      CASE WHEN r.grantee = 0 THEN 'PUBLIC' ELSE r.grantee::regrole::text END);
  END LOOP; END $paas$;
CREATE ROLE {RESTORE_ROLE} SUPERUSER NOLOGIN;
SET ROLE {RESTORE_ROLE};"""
RESTORE_POSTLUDE = f"""RESET ROLE;
REASSIGN OWNED BY {RESTORE_ROLE} TO postgres;
DROP OWNED BY {RESTORE_ROLE};
DROP ROLE {RESTORE_ROLE};"""


def dump_env() -> dict:
    return {"EXCLUDED_SCHEMAS": "|".join(INTERNAL_SCHEMAS), "RESERVED_ROLES": "|".join(RESERVED_ROLES),
            "ALLOWED_CONFIGS": "|".join(ALLOWED_CONFIGS)}


def data_excluded(storage: bool = False) -> list[str]:
    """Schemas whose rows a dump leaves out; with a Storage component the storage tables are carried."""
    return [x for x in DATA_EXCLUDED_SCHEMAS if not (storage and x == "storage")]


def dump_env_for(kind: str, storage: bool = False) -> dict:
    env = dump_env()
    if kind == "data":
        env["EXCLUDED_SCHEMAS"] = "|".join(data_excluded(storage))
    return env


class SupabaseError(Exception):
    pass


# --------------------------------------------------------------------------- pure helpers (unit-tested)

def b64u(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).decode().rstrip("=")


def opaque_key(prefix: str, project_ref: str = "supabase-self-hosted") -> str:
    """Same construction as Supabase's self-hosted generator: prefix + 22 random chars + '_' + checksum."""
    intermediate = prefix + b64u(secrets.token_bytes(17))[:22]
    return intermediate + "_" + b64u(hashlib.sha256(f"{project_ref}|{intermediate}".encode()).digest())[:8]


def hs256_jwt(payload: dict, secret: str) -> str:
    head = b64u(json.dumps({"alg": "HS256", "typ": "JWT"}, separators=(",", ":")).encode())
    body = b64u(json.dumps(payload, separators=(",", ":")).encode())
    sig = hmac.new(secret.encode(), f"{head}.{body}".encode(), hashlib.sha256).digest()
    return f"{head}.{body}.{b64u(sig)}"


def der_to_p1363(der: bytes, size: int = 32) -> bytes:
    """ECDSA signature: ASN.1 DER SEQUENCE{INTEGER r, INTEGER s} -> fixed-width r||s (JWS ES256)."""
    if len(der) < 8 or der[0] != 0x30:
        raise SupabaseError("not a DER ECDSA signature")
    i = 2 if der[1] < 0x80 else 2 + (der[1] & 0x7F)
    out = b""
    for _ in range(2):
        if der[i] != 0x02:
            raise SupabaseError("malformed DER integer")
        n = der[i + 1]
        v = der[i + 2:i + 2 + n].lstrip(b"\x00")
        if len(v) > size:
            raise SupabaseError("integer too large")
        out += v.rjust(size, b"\x00")
        i += 2 + n
    return out


def parse_ec_text(text: str) -> tuple[bytes, bytes, bytes]:
    """`openssl pkey -text` of a P-256 key -> (d, x, y), each 32 bytes."""
    blocks, cur = {}, None
    for line in text.splitlines():
        s = line.strip()
        if s.endswith(":") and re.fullmatch(r"[A-Za-z ]+:", s):
            cur = s[:-1].lower()
            blocks[cur] = ""
        elif cur and re.fullmatch(r"[0-9a-f:]+", s):
            blocks[cur] += s.replace(":", "")
        else:
            cur = None if not re.fullmatch(r"[0-9a-f:]+", s) else cur
    d = bytes.fromhex(blocks.get("priv", "")).lstrip(b"\x00").rjust(32, b"\x00")
    pub = bytes.fromhex(blocks.get("pub", ""))
    if len(d) != 32 or len(pub) != 65 or pub[0] != 4:
        raise SupabaseError("unexpected EC key format from openssl")
    return d, pub[1:33], pub[33:]


def memory_split(p, total: str, components: list[str]) -> dict:
    """The service's memory is the whole data plane's; the engine gets what the components leave. A plane that was made when a part had less
    keeps its engine's least share: that part then has what is left for it, and never less than it had."""
    tot, least = p.parse_size(total), p.parse_size("256m")
    parts = {c: p.parse_size(COMPONENTS[c]["memory"]) for c in components}
    for c in parts:
        if (short := least + sum(parts.values()) - tot) > 0 and (floor := COMPONENTS[c].get("at_least")):
            parts[c] = max(parts[c] - short, p.parse_size(floor))
    db = tot - sum(parts.values())
    if db < least:
        raise SupabaseError(f"memory {total} leaves {db // 2**20} MiB for the engine (at least 256 MiB): raise --memory")
    return {"db": db, **parts}


def component_ip(svc: dict, comp: str) -> str:
    return svc["subnet"].replace(".0/24", f".{COMPONENTS[comp]['octet']}")


def api_url(svc: dict) -> str:
    return f"https://{component_ip(svc, 'tls')}"


def render_envoy() -> str:
    from supabase_gateway import ENVOY_YAML
    return re.sub(r"(max_active_downstream_connections: )\d+", rf"\g<1>{GATEWAY_CONNECTIONS}", ENVOY_YAML)


def render_cds(svc: dict) -> str:
    from supabase_gateway import CDS_YAML
    have = set(svc.get("components") or [])

    def addr(m):
        name = m.group(2)
        if name in ("auth", "rest", "storage", "functions") and name in have:
            return f"{m.group(1)}{component_ip(svc, name)}{m.group(3)}{COMPONENTS[name]['port']}"
        return f"{m.group(1)}127.0.0.1{m.group(3)}9"           # not deployed: refused at once (503), never resolved
    out = re.sub(r"(\n +address: )([a-z]+)(\n +port_value: )(\d+)", addr, CDS_YAML)
    out = re.sub(r"( max_connections: )\d+", rf"\g<1>{PART_CONNECTIONS}", out)
    out = re.sub(r"(?m)^( +)connect_timeout: .*$", rf"\g<0>\n\g<1>per_connection_buffer_limit_bytes: {GATEWAY_BUFFER}", out)
    if re.search(r"address: (?!127\.0\.0\.1|172\.)", out):
        raise SupabaseError("gateway cluster left with a DNS name")
    return out


def render_lds(keys: dict, public_url: str) -> str:
    """Exactly the substitutions of upstream's docker-entrypoint.sh (sed), done here so the result goes to tmpfs."""
    from supabase_gateway import LDS_TEMPLATE_YAML
    # no Studio: unusable. The same on every start: a new value each time was a new listener for Envoy, which keeps the old
    # one for ten minutes; nine starts in that time and it was killed for its memory
    dashboard = "disabled:{SHA}" + base64.b64encode(hashlib.sha1(hmac.digest(keys["secret_key"].encode(), b"dashboard", "sha256")).digest()).decode()
    values = {"ANON_KEY": keys["anon_key"], "ANON_KEY_ASYMMETRIC": keys["anon_key_asymmetric"],
              "SERVICE_ROLE_KEY": keys["service_role_key"], "SERVICE_ROLE_KEY_ASYMMETRIC": keys["service_role_key_asymmetric"],
              "SUPABASE_PUBLISHABLE_KEY": keys["publishable_key"], "SUPABASE_SECRET_KEY": keys["secret_key"],
              "SUPABASE_PUBLIC_URL": public_url, "DASHBOARD_BASIC_AUTH": dashboard}
    out = re.sub(r"(per_connection_buffer_limit_bytes: )\d+.*", rf"\g<1>{GATEWAY_BUFFER}", LDS_TEMPLATE_YAML)
    for k, v in values.items():
        if not re.fullmatch(r"[A-Za-z0-9._:/{}=+-]+", v):
            raise SupabaseError(f"refusing to render {k}: unexpected characters")
        out = out.replace("${" + k + "}", v)
    if "${" in out:
        raise SupabaseError("gateway template has an unrendered variable")
    return out


HOST_RE = re.compile(r"^(?=.{1,253}$)([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$")


def public_host(svc: dict) -> str | None:
    """The plane's public name (pctl service expose), e.g. an app's own api.<domain>. Bound apps reach it inside the
    host (their containers resolve it to the TLS component); browsers reach the allowed paths through the front door."""
    h = (svc.get("public") or {}).get("host")
    return h if h and HOST_RE.match(h) else None


def public_url(svc: dict) -> str:
    h = public_host(svc)
    return f"https://{h}" if h else ((svc.get("auth") or {}).get("public_url") or api_url(svc))


def render_caddyfile(svc: dict) -> str:
    ip, gw = component_ip(svc, "tls"), f"{component_ip(svc, 'gw')}:{COMPONENTS['gw']['port']}"
    body = f"\trequest_body {DATA_PATH}* {{\n\t\tmax_size {DATA_BODY_OF_APPS}\n\t}}\n"
    out = ("{\n\tadmin off\n\tauto_https disable_redirects\n\tskip_install_trust\n\tpersist_config off\n"
           f"\tdefault_sni {ip}\n" + "}\n\n"
           f"https://{ip} {{\n\ttls internal\n{body}\treverse_proxy {gw}\n}}\n")
    if public_host(svc):     # same private CA: bound apps that resolve the public name here trust it already
        out += f"\nhttps://{public_host(svc)} {{\n\ttls internal\n{body}\treverse_proxy {gw}\n}}\n"
    return out


def data_bound(host: str, paths: list[str]) -> list[dict]:
    """The front door's route that keeps a too large request from the data API, where it is published. It ends nothing: what it
    lets through goes on to the plane's own routes."""
    return [{"match": [{"host": [host], "path": [DATA_PATH + "*"]}], "handle": [{"handler": "request_body", "max_size": DATA_BODY}]}] \
        if DATA_PATH in paths else []


EGRESS_RE = re.compile(r"^(?=.{1,253}:)([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}:(443|80)$")


def egress_allow(svc: dict) -> list[str]:
    return sorted({a for a in (svc.get("egress_allow") or []) if EGRESS_RE.match(a)})


# Auth's mail relay. GoTrue speaks SMTP directly (no proxy support), so the egress part carries it as one fixed TCP
# route to the relay; GoTrue resolves the relay's real name to the egress part (--add-host) and verifies its
# certificate end to end. 465 is implicit TLS, 587 STARTTLS (GoTrue picks TLS from the port).
SMTP_PORTS = (465, 587)
SMTP_PASSWORD_FILE = "smtp_pass.age"
MAIL_RE = re.compile(r"^[A-Za-z0-9.!#$%&'*+/=?^_`{|}~-]{1,64}@(?=.{1,253}$)([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$")
SMTP_USER_RE = re.compile(r"^[!-~]{1,128}$")
SENDER_NAME_RE = re.compile(r"^[^\x00-\x1f\x7f<>\"\\,;]{1,64}$")


def smtp_of(svc: dict) -> dict | None:
    """The plane's mail relay settings (never the password), or None: Auth then sends no e-mail at all."""
    s = (svc.get("auth") or {}).get("smtp")
    return s if isinstance(s, dict) and s.get("host") else None


def smtp_options(relay: str | None, user: str | None, sender: str | None, sender_name: str | None,
                 current: dict | None = None) -> dict:
    """Validated relay settings; a value not given keeps the current one. relay is HOST:PORT (a public DNS name,
    port 465 or 587), sender the From address Auth's e-mails carry."""
    cur = dict(current or {})
    if relay is not None:
        host, _, port = relay.strip().lower().rpartition(":")
        if not HOST_RE.match(host) or not port.isdigit() or int(port) not in SMTP_PORTS:
            raise SupabaseError(f"SMTP relay must be HOST:465 or HOST:587 with a public DNS name (got {relay!r})")
        cur.update(host=host, port=int(port))
    if user is not None:
        if not SMTP_USER_RE.match(user):
            raise SupabaseError("SMTP user must be 1-128 printable characters without spaces")
        cur["user"] = user
    if sender is not None:
        if not MAIL_RE.match(sender.strip()):
            raise SupabaseError(f"SMTP sender must be a plain e-mail address (got {sender!r})")
        cur["from"] = sender.strip()
    if sender_name is not None:
        if sender_name and not SENDER_NAME_RE.match(sender_name):
            raise SupabaseError("SMTP sender name must be 1-64 characters without control characters, quotes, <>, comma or ;")
        cur["sender_name"] = sender_name
    missing = [k for k in ("host", "port", "user", "from") if not cur.get(k)]
    if missing:
        raise SupabaseError(f"SMTP needs {', '.join(missing)} (--smtp HOST:PORT, --smtp-user, --smtp-from)")
    return {k: cur[k] for k in ("host", "port", "user", "from", "sender_name") if cur.get(k)}


def smtp_password(S, p, ctx, svc: dict) -> str:
    f = S.secret_dir(ctx) / svc["name"] / SMTP_PASSWORD_FILE
    if not f.exists():
        raise SupabaseError(f"{svc['name']}: SMTP is set but its sealed password is missing ({f}); "
                            "pctl service configure NAME --smtp HOST:PORT --smtp-password-file - (or --smtp-off)")
    return S._open(p, ctx, f).strip()


def render_egress(svc: dict) -> str:
    """Envoy as an HTTP CONNECT proxy: a tunnel opens only to an allowlisted host:port; anything else gets 403.
    The engine (pg_net) and other parts use it through https_proxy; they have no other route out."""
    typ = "type.googleapis.com/envoy.extensions."
    dns = {"name": "egress_dns", "dns_lookup_family": "V4_ONLY"}
    deny = [{"match": {"connect_matcher": {}}, "direct_response": {"status": 403}},
            {"match": {"prefix": "/"}, "direct_response": {"status": 403}}]
    hosts = [{"name": "allowed", "domains": egress_allow(svc), "routes": [
        {"match": {"connect_matcher": {}},
         "route": {"cluster": "out", "timeout": "0s", "upgrade_configs": [{"upgrade_type": "CONNECT", "connect_config": {}}]}}]}] \
        if egress_allow(svc) else []
    hcm = {"@type": typ + "filters.network.http_connection_manager.v3.HttpConnectionManager", "stat_prefix": "egress",
           "access_log": [{"name": "envoy.access_loggers.stdout",
                           "typed_config": {"@type": typ + "access_loggers.stream.v3.StdoutAccessLog"}}],
           "route_config": {"name": "egress", "virtual_hosts": hosts + [{"name": "refused", "domains": ["*"], "routes": deny}]},
           "http_filters": [{"name": "envoy.filters.http.dynamic_forward_proxy",
                             "typed_config": {"@type": typ + "filters.http.dynamic_forward_proxy.v3.FilterConfig",
                                              "dns_cache_config": dns}},
                            {"name": "envoy.filters.http.router",
                             "typed_config": {"@type": typ + "filters.http.router.v3.Router"}}]}
    listeners = [{"name": "egress", "address": {"socket_address": {"address": "0.0.0.0",
                                                                  "port_value": COMPONENTS["egress"]["port"]}},
                  "filter_chains": [{"filters": [{"name": "envoy.filters.network.http_connection_manager",
                                                  "typed_config": hcm}]}]}]
    clusters = [{"name": "out", "connect_timeout": "10s", "lb_policy": "CLUSTER_PROVIDED",
                 "cluster_type": {"name": "envoy.clusters.dynamic_forward_proxy",
                                  "typed_config": {"@type": typ + "clusters.dynamic_forward_proxy.v3.ClusterConfig",
                                                   "dns_cache_config": dns}}}]
    smtp = smtp_of(svc)
    if smtp:
        # one fixed TCP route to Auth's mail relay: bytes pass through untouched (TLS is between Auth and the relay)
        listeners.append({"name": "smtp", "address": {"socket_address": {"address": "0.0.0.0", "port_value": smtp["port"]}},
                          "filter_chains": [{"filters": [{"name": "envoy.filters.network.tcp_proxy", "typed_config": {
                              "@type": typ + "filters.network.tcp_proxy.v3.TcpProxy", "stat_prefix": "smtp", "cluster": "smtp",
                              "idle_timeout": "300s",
                              "access_log": [{"name": "envoy.access_loggers.stdout",
                                              "typed_config": {"@type": typ + "access_loggers.stream.v3.StdoutAccessLog"}}]}}]}]})
        clusters.append({"name": "smtp", "type": "LOGICAL_DNS", "dns_lookup_family": "V4_ONLY", "connect_timeout": "10s",
                         "lb_policy": "ROUND_ROBIN", "load_assignment": {"cluster_name": "smtp", "endpoints": [{"lb_endpoints": [
                             {"endpoint": {"address": {"socket_address": {"address": smtp["host"], "port_value": smtp["port"]}}}}]}]}})
    cfg = {"overload_manager": {"resource_monitors": [{
        "name": "envoy.resource_monitors.global_downstream_max_connections",
        "typed_config": {"@type": typ + "resource_monitors.downstream_connections.v3.DownstreamConnectionsConfig",
                         "max_active_downstream_connections": 256}}]},
        "static_resources": {"listeners": listeners, "clusters": clusters}}
    return json.dumps(cfg, indent=1)


def proxy_env(svc: dict) -> dict:
    """What a part needs to go out through the egress component (empty without one)."""
    if "egress" not in (svc.get("components") or []):
        return {}
    url = f"http://{component_ip(svc, 'egress')}:{COMPONENTS['egress']['port']}"
    no = ",".join(["localhost", "127.0.0.1", svc["subnet"], *([component_ip(svc, "gw")] if "gw" in (svc.get("components") or []) else []),
                   *([public_host(svc)] if public_host(svc) else [])])
    return {"http_proxy": url, "https_proxy": url, "HTTP_PROXY": url, "HTTPS_PROXY": url, "no_proxy": no, "NO_PROXY": no}


def storage_env(svc: dict) -> dict:
    """Non-secret Storage settings: upstream's self-hosting values (file backend), no image transformations."""
    return {"STORAGE_BACKEND": "file", "FILE_STORAGE_BACKEND_PATH": STORAGE_DIR, "GLOBAL_S3_BUCKET": STORAGE_TENANT,
            "TENANT_ID": STORAGE_TENANT, "REGION": "local", "FILE_SIZE_LIMIT": str(52428800),
            "UPLOAD_SIGNED_URL_EXPIRATION_TIME": "7200", "STORAGE_PUBLIC_URL": public_url(svc),
            "REQUEST_ALLOW_X_FORWARDED_PATH": "true", "ENABLE_IMAGE_TRANSFORMATION": "false", "NODE_ENV": "production",
            "SERVER_HOST": "0.0.0.0", "SERVER_PORT": str(COMPONENTS["storage"]["port"]), "LOG_LEVEL": "info"}


def postgrest_conf() -> str:
    return "\n".join([
        'db-uri = "@/run/secrets/db_uri"', 'jwt-secret = "@/run/secrets/jwks"', 'db-schemas = "public,graphql_public"',
        'db-anon-role = "anon"', 'db-extra-search-path = "public,extensions"', 'db-max-rows = 1000',
        'admin-server-host = "127.0.0.1"', 'admin-server-port = 3001', 'server-host = "0.0.0.0"', 'server-port = 3000',
        'jwt-cache-max-entries = 1000', ""])


def auth_options(site_url: str | None, redirect_urls: list | None, current: dict | None = None) -> dict:
    """Where Auth's e-mail links land: the app's own URL (GOTRUE_SITE_URL, else https://localhost) and the other
    URLs a redirect_to may name (GOTRUE_URI_ALLOW_LIST; `*` and `**` as Auth reads them). https only, no
    credentials, query or fragment on the site URL."""
    from urllib.parse import urlsplit
    out = dict(current or {})
    if site_url is not None:
        u = urlsplit(site_url)
        if u.scheme != "https" or not u.hostname or u.username or u.password or u.query or u.fragment or \
                not re.fullmatch(r"[a-z0-9.-]+", u.hostname) or len(site_url) > 300:
            raise SupabaseError(f"site URL must be https://HOST[/PATH] (got {site_url!r})")
        out["site_url"] = site_url.rstrip("/")
    if redirect_urls is not None:
        bad = [r for r in redirect_urls if not re.fullmatch(r"https://[a-z0-9.*-]+(:[0-9]{1,5})?(/[A-Za-z0-9._~%*/-]*)?", r)]
        if bad or len(redirect_urls) > 20:
            raise SupabaseError(f"redirect URLs must be https:// URLs (at most 20; wildcards * and **): {bad[:3]}")
        out["uri_allow_list"] = ",".join(redirect_urls)
    return out


def smtp_env(svc: dict) -> dict:
    """GoTrue's relay settings (the password is a file, GOTRUE_SMTP_PASS); empty without SMTP, so Auth's own
    no-op mailer stays in place."""
    smtp = smtp_of(svc)
    if not smtp or "egress" not in (svc.get("components") or []):
        return {}
    return {"GOTRUE_SMTP_HOST": smtp["host"], "GOTRUE_SMTP_PORT": str(smtp["port"]), "GOTRUE_SMTP_USER": smtp["user"],
            "GOTRUE_SMTP_ADMIN_EMAIL": smtp["from"], **({"GOTRUE_SMTP_SENDER_NAME": smtp["sender_name"]}
                                                       if smtp.get("sender_name") else {})}


def auth_env(svc: dict) -> dict:
    """Non-secret GoTrue settings. Default: public signup off and no SMTP (apps that create users through the
    admin API and confirm them in their own invitation flow); TOTP MFA on. With a relay (smtp_options), Auth
    sends its e-mails (invitations, password resets) through it."""
    s = svc.get("auth") or {}
    ext = s.get("external_url") or f"{public_url(svc)}/auth/v1"
    site = s.get("site_url") or "https://localhost"
    return {**smtp_env(svc),
            "GOTRUE_API_HOST": "0.0.0.0", "GOTRUE_API_PORT": "9999", "API_EXTERNAL_URL": ext, "GOTRUE_DB_DRIVER": "postgres",
            "GOTRUE_DB_MAX_POOL_SIZE": "10", "GOTRUE_SITE_URL": site, "GOTRUE_URI_ALLOW_LIST": s.get("uri_allow_list") or "",
            "GOTRUE_DISABLE_SIGNUP": "false" if s.get("signup") else "true", "GOTRUE_JWT_ADMIN_ROLES": "service_role",
            "GOTRUE_JWT_AUD": "authenticated", "GOTRUE_JWT_DEFAULT_GROUP_NAME": "authenticated",
            "GOTRUE_JWT_EXP": str(int(s.get("jwt_exp") or 3600)), "GOTRUE_JWT_ISSUER": ext,
            "GOTRUE_EXTERNAL_EMAIL_ENABLED": "true", "GOTRUE_EXTERNAL_ANONYMOUS_USERS_ENABLED": "false",
            "GOTRUE_EXTERNAL_PHONE_ENABLED": "false", "GOTRUE_MAILER_AUTOCONFIRM": "false",
            "GOTRUE_PASSWORD_MIN_LENGTH": str(int(s.get("password_min_length") or 6)),
            "GOTRUE_MFA_TOTP_ENROLL_ENABLED": "true", "GOTRUE_MFA_TOTP_VERIFY_ENABLED": "true",
            "GOTRUE_MFA_MAX_ENROLLED_FACTORS": "10", "GOTRUE_LOG_LEVEL": "info",
            # through the front door every request comes from the gateway: limit per visitor instead (the edge sets
            # X-Real-Ip from Cloudflare's Cf-Connecting-Ip on every request); internal calls carry none
            **({"GOTRUE_RATE_LIMIT_HEADER": "X-Real-Ip"} if public_host(svc) else {})}


def privileged_outputs(outputs: dict | None) -> list[str]:
    """The outputs of a binding that give more than public access (a missing table means the defaults)."""
    outs = outputs if outputs is not None else {o: True for o in DEFAULT_OUTPUTS}
    return sorted(o for o in outs if o not in PUBLIC_OUTPUTS)


def parse_outputs(name: str, raw) -> tuple[dict, list[str]]:
    """[bindings.NAME] outputs = {secret_key = "OTHER_NAME", anon_key = true, ...} -> {output: env name}."""
    bad, out = [], {o: f"{name}_{o.upper()}" for o in DEFAULT_OUTPUTS}
    if raw is None:
        return out, bad
    if not isinstance(raw, dict):
        return out, [f"binding {name}: outputs must be a table"]
    env_re = re.compile(r"^[A-Z][A-Z0-9_]{0,62}$")
    for k, v in raw.items():
        if k not in OUTPUTS:
            bad.append(f"binding {name}: unknown output {k!r} (known: {', '.join(OUTPUTS)})")
        elif v is False:
            out.pop(k, None)
        elif v is True:
            out[k] = f"{name}_{k.upper()}"
        elif isinstance(v, str) and env_re.match(v) and v != CA_BUNDLE:
            out[k] = v
        else:
            bad.append(f"binding {name}: output {k} must be true, false or an environment variable name")
    if len(set(out.values())) != len(out):
        bad.append(f"binding {name}: two outputs share a name")
    return out, bad


# --------------------------------------------------------------------------- keys (OpenSSL + stdlib)

def keygen(p, ctx) -> dict:
    """Every credential of one data plane. ES256 signing key for Auth, its public JWKS for the Data API, the
    legacy HS256 secret (Supabase still accepts it), role JWTs for the gateway, and the opaque API keys."""
    jwt_secret = b64u(secrets.token_bytes(30))[:40]
    pem = p.run(["openssl", "genpkey", "-algorithm", "EC", "-pkeyopt", "ec_paramgen_curve:P-256"]).stdout
    d, x, y = parse_ec_text(p.run(["openssl", "pkey", "-noout", "-text"], input=pem).stdout)
    kid = str(uuid.uuid4())
    pub = {"kty": "EC", "kid": kid, "use": "sig", "key_ops": ["verify"], "alg": "ES256", "ext": True, "crv": "P-256",
           "x": b64u(x), "y": b64u(y)}
    oct_key = {"kty": "oct", "k": b64u(jwt_secret.encode()), "alg": "HS256"}
    jwt_keys = [{**pub, "key_ops": ["sign", "verify"], "d": b64u(d)}, oct_key]
    tmp = Path(tempfile.mkdtemp(prefix="paas-sbkey-"))  # root's own /tmp: the run tree is the broker's too
    try:
        os.chmod(tmp, 0o700)
        kf = tmp / "k.pem"
        p.write_atomic(kf, pem, mode=0o600)
        now = int(time.time())
        exp = now + 5 * 365 * 24 * 3600          # as upstream: 5 years (these JWTs only ever reach the gateway)

        def es256(payload: dict) -> str:
            head = b64u(json.dumps({"alg": "ES256", "typ": "JWT", "kid": kid}, separators=(",", ":")).encode())
            body = b64u(json.dumps(payload, separators=(",", ":")).encode())
            der = p.run(["openssl", "dgst", "-sha256", "-sign", str(kf)], input=f"{head}.{body}".encode(), binary=True).stdout
            return f"{head}.{body}.{b64u(der_to_p1363(der))}"
        keys = {"jwt_secret": jwt_secret, "jwt_keys": json.dumps(jwt_keys, separators=(",", ":")),
                "jwks": json.dumps({"keys": [pub, oct_key]}, separators=(",", ":")), "kid": kid,
                "anon_key": hs256_jwt({"role": "anon", "iss": "supabase", "iat": now, "exp": exp}, jwt_secret),
                "service_role_key": hs256_jwt({"role": "service_role", "iss": "supabase", "iat": now, "exp": exp}, jwt_secret),
                "anon_key_asymmetric": es256({"role": "anon", "iss": "supabase", "iat": now, "exp": exp}),
                "service_role_key_asymmetric": es256({"role": "service_role", "iss": "supabase", "iat": now, "exp": exp}),
                "publishable_key": opaque_key("sb_publishable_"), "secret_key": opaque_key("sb_secret_"),
                "created": p.iso()}
    finally:
        shutil.rmtree(tmp, ignore_errors=True)
    return keys


# --------------------------------------------------------------------------- service records and secrets

def cname(svc: dict, comp: str) -> str:
    return f"{svc['container']}-{comp}"


def volumes(svc: dict) -> dict:
    return {"data": svc["volume"], "config": f"{svc['container']}-config", "tls": f"{svc['container']}-tls",
            "storage": f"{svc['container']}-storage", "functions": f"{svc['container']}-functions"}


def public_network(svc: dict) -> str:
    """The network the front door uses to reach this plane: only the gateway and the edge proxy join it, so the
    edge never sees the engine, Auth or Storage directly."""
    return f"{svc['network']}-pub"


def public_gw_ip(svc: dict) -> str | None:
    sub = (svc.get("public") or {}).get("subnet")
    return sub.replace(".0/24", f".{COMPONENTS['gw']['octet']}") if sub else None


def egress_network(svc: dict) -> str:
    """The one network with a route out; only the egress component joins it (besides the plane's own)."""
    return f"{svc['network']}-egress"


def keys_of(S, p, ctx, svc: dict) -> dict:
    return json.loads(S._open(p, ctx, S.secret_dir(ctx) / svc["name"] / "keys.age"))


def role_password(S, p, ctx, svc: dict, role: str) -> str:
    if role == "supabase_admin":
        return S._open(p, ctx, S.secret_dir(ctx) / svc["name"] / "admin.age").strip()
    return S._open(p, ctx, S.secret_dir(ctx) / svc["name"] / "roles" / f"{role}.age").strip()


def runtime_dir(ctx, svc: dict) -> Path:
    return ctx.run / "svc" / svc["name"]


def fed(ctx, svc: dict) -> bool:
    return (runtime_dir(ctx, svc) / "rest" / "postgrest.conf").exists()


def materialize(S, p, ctx, svc: dict) -> dict:
    """Docker-free (boot path, before dockerd): every component's files on tmpfs, owned by its uid, 0400."""
    keys = keys_of(S, p, ctx, svc)
    db_ip = svc["ip"]

    def url(role):
        return f"postgres://{role}:{role_password(S, p, ctx, svc, role)}@{db_ip}:5432/postgres?sslmode=disable"
    files = {
        "auth": {"GOTRUE_DB_DATABASE_URL": url("supabase_auth_admin"), "GOTRUE_JWT_SECRET": keys["jwt_secret"],
                 "GOTRUE_JWT_KEYS": keys["jwt_keys"],
                 **({"GOTRUE_SMTP_PASS": smtp_password(S, p, ctx, svc)} if smtp_env(svc) else {})},
        "rest": {"db_uri": url("authenticator"), "jwks": keys["jwks"], "postgrest.conf": postgrest_conf()},
        "gw": {"envoy.yaml": render_envoy(), "cds.yaml": render_cds(svc),
               "lds.yaml": render_lds(keys, public_url(svc))},
        "tls": {"Caddyfile": render_caddyfile(svc)},
    }
    if "storage" in svc.get("components", []):
        files["storage"] = {"DATABASE_URL": url("supabase_storage_admin"), "AUTH_JWT_SECRET": keys["jwt_secret"],
                            "JWT_JWKS": keys["jwks"], "ANON_KEY": keys["anon_key"], "SERVICE_KEY": keys["service_role_key"]}
    if "egress" in svc.get("components", []):
        files["egress"] = {"envoy.json": render_egress(svc)}
    if "functions" in svc.get("components", []):
        import supabase_functions as _fx
        files["functions"] = {"index.ts": _fx.ROUTER_TS, "functions.json": json.dumps(functions_conf(svc)),
                              "env.json": json.dumps(functions_env(S, p, ctx, svc, keys)), "jwks.json": keys["jwks"]}
    base = runtime_dir(ctx, svc)
    for x in (*(base / comp for comp in files), base / "engine-certs", base, base.parent):       # before anything is written into them
        safefs.not_dockers(x, ctx.host_uid(0))
    write_engine_certs(ctx, svc)
    # a service's runtime files are not the broker's (excluded, so private: no ACL). Every
    # directory on a descriptor: up to 0.23 they were chmodded (and the components' chowned, after an is_symlink
    # check) by name in the run tree, which the broker writes, so a link it left there gave its target a 0711 or the
    # component's group
    p.ensure_dir(base.parent, 0o711, private=True)
    p.ensure_dir(base, 0o711, private=True, expect_uid=0)
    written = {}
    for comp, items in files.items():
        if comp not in svc.get("components", []):
            continue
        d = base / comp
        owner = ctx.host_uid(COMPONENTS[comp]["uid"])
        # root-owned, group = the component: it may list (Envoy watches its config directory) and read its
        # files, never replace them; nobody else can even list them
        p.ensure_dir(d, 0o750, uid=0, gid=owner, private=True, expect_uid=0)
        for fname, val in items.items():
            p.write_atomic(d / fname, val, mode=0o400, uid=owner)
        if comp == "auth" and "GOTRUE_SMTP_PASS" not in items:
            (d / "GOTRUE_SMTP_PASS").unlink(missing_ok=True)       # relay removed: its password leaves tmpfs too
        written[comp] = sorted(items)
    return written


def probe_function(svc: dict, fn: str, token: str, wait: int = 30) -> dict:
    """Call a function once (GET, as a visitor: the plane's own anon token) on the functions part: any answer that is not
    the router's own proves the bundle loaded and the function ran. Nothing a function does on GET without its secret is
    assumed. Up to 0.25 it was called without a token, so one that asks for a token (the default) was always reported as
    not started: the answer was the router's 401."""
    import urllib.request
    url = f"http://{component_ip(svc, 'functions')}:{COMPONENTS['functions']['port']}/{fn}"
    end, last = time.time() + wait, None
    here = urllib.request.build_opener(urllib.request.ProxyHandler({}))         # a container of this server: whatever http_proxy says
    while time.time() < end:
        try:
            with here.open(urllib.request.Request(url, headers={"Authorization": f"Bearer {token}"}), timeout=20) as r:
                return {"booted": r.headers.get("x-paas-router") != "1", "status": r.status}
        except urllib.error.HTTPError as e:
            return {"booted": e.headers.get("x-paas-router") != "1", "status": e.code}
        except OSError as e:
            last = str(e)
            time.sleep(1)
    return {"booted": False, "status": None, "error": last}


HOST_CA_BUNDLE = "/etc/ssl/certs/ca-certificates.crt"


def write_engine_certs(ctx, svc: dict) -> str | None:
    """The engine's CA list when the plane has a public name: the host's public CAs plus the plane's own CA (once
    the TLS part has made it). Replaced atomically inside a mounted directory, so the engine sees updates."""
    if ctx is None or not public_host(svc):
        return None
    d = runtime_dir(ctx, svc) / "engine-certs"
    # /run/paas is the broker's to write, and the broker is uid 0 too: an owner check proves nothing there. Every
    # step is opened without following a link, the modes are set on the opened directories and the list is
    # replaced inside the one opened (0.21.0 ran chmod and wrote ".ca-certificates.crt.tmp" by name)
    trees = {Path(ctx.run)}
    for path, mode in ((runtime_dir(ctx, svc), 0o711), (d, 0o755)):
        fd = safefs.open_dir(path, trees)
        try:
            os.fchmod(fd, mode)
        finally:
            os.close(fd)
    ca = Path(ctx.state / "services" / svc["name"] / "ca.crt")
    body = safefs.read_text(Path(HOST_CA_BUNDLE)) + ("\n" + safefs.read_bounded(ca, 1 << 20).decode() if ca.exists() else "")
    safefs.write_atomic(d / "ca-certificates.crt", body, trees, mode=0o644)
    return str(d)


def functions_conf(svc: dict) -> dict:
    """What the router may run: name -> bundle digest, entrypoint, verify_jwt, limits (never secrets)."""
    out = {}
    for name, f in sorted((svc.get("edge_functions") or {}).items()):
        if FUNCTION_NAME_RE.match(name):
            out[name] = {"sha256": f["sha256"], "entrypoint": f["entrypoint"], "verify_jwt": bool(f.get("verify_jwt", True)),
                         "memory_mb": int(f.get("memory_mb") or 150), "timeout_s": int(f.get("timeout_s") or 150)}
    return {"functions": out}


def functions_env(S, p, ctx, svc: dict, keys: dict) -> dict:
    """The platform's values every function gets (as on the platform) and each function's own secrets (sealed by
    `pctl service functions`). The router passes a function only its own."""
    common = {"SUPABASE_URL": f"http://{component_ip(svc, 'gw')}:{COMPONENTS['gw']['port']}",
              "SUPABASE_PUBLIC_URL": public_url(svc), "SUPABASE_ANON_KEY": keys["anon_key"],
              "SUPABASE_SERVICE_ROLE_KEY": keys["service_role_key"],
              "SUPABASE_PUBLISHABLE_KEYS": json.dumps({"default": keys["publishable_key"]}),
              "SUPABASE_SECRET_KEYS": json.dumps({"default": keys["secret_key"]})}
    f = S.secret_dir(ctx) / svc["name"] / "functions.env.age"
    own = json.loads(S._open(p, ctx, f)) if f.exists() else {}
    return {"common": common, "functions": {n: v for n, v in own.items() if n in (svc.get("edge_functions") or {})}}


def bind_outputs(S, p, ctx, svc: dict, outputs: dict) -> dict:
    keys = keys_of(S, p, ctx, svc)
    # with a public name, apps use the same URL as browsers (Supabase's cookie names derive from it); bound apps
    # resolve it to the plane's TLS part inside the host (bound_hosts), so nothing leaves the server
    vals = {"url": public_url(svc) if public_host(svc) else api_url(svc), "publishable_key": keys["publishable_key"],
            "secret_key": keys["secret_key"],
            # the names apps know from the hosted platform: the legacy HS256 JWTs, which the gateway accepts as an
            # apikey. The asymmetric JWTs are the gateway's internal tokens (sent upstream after it translates a
            # publishable or secret key) and are refused as an apikey (401).
            "anon_key": keys["anon_key"], "service_role_key": keys["service_role_key"],
            "db_url": f"postgres://postgres:{role_password(S, p, ctx, svc, 'postgres')}@{svc['ip']}:5432/postgres?sslmode=disable"}
    return {env: vals[o] for o, env in outputs.items()}


def bound_hosts(svc: dict) -> list[str]:
    """extra_hosts entries for an app bound to this plane: its public name, inside."""
    return [f"{public_host(svc)}:{component_ip(svc, 'tls')}"] if public_host(svc) and "tls" in (svc.get("components") or []) else []


def ca_cert(S, ctx, svc: dict) -> str:
    f = S.state_dir(ctx) / svc["name"] / "ca.crt"
    return safefs.read_text(f) if f.exists() else ""


# --------------------------------------------------------------------------- containers

def engine_args(p, svc: dict, mem: int, name: str | None = None, network: str | None = None,
                vols: dict | None = None, certs: str | None = None) -> list[str]:
    """The engine as a service (name None) or as a throw-away instance (drills: its own name, no network).
    With a public name, pg_net reaches the plane's own API inside: the name resolves to the plane's TLS part and the
    engine's CA list (`certs`, a directory: public CAs + the plane's CA) trusts it."""
    from services import pg_settings
    e, v, net = ENGINE, vols or volumes(svc), network or svc["network"]
    # the image's own preload list (pg_cron, pgsodium, vault, ...) and listen settings stay; sizing is the platform's
    settings = {k: val for k, val in pg_settings(mem // 2**20, svc.get("planner")).items()
                if k not in ("shared_preload_libraries", "pg_stat_statements.track", "auto_explain.log_min_duration",
                             "auto_explain.log_format", "listen_addresses", "password_encryption")}
    args = ["docker", "run", "-d", "--name", name or svc["container"], "--hostname", svc["name"]]
    if name is None:
        args += ["--restart", "unless-stopped", "--network", net, "--ip", svc["ip"]]
    else:
        args += ["--network", net, "--label", "paas.drill=true"]
    args += ["--user", f"{e['uid']}:{e['gid']}", "--read-only", "--cap-drop", "ALL", "--security-opt", "no-new-privileges:true",
             "--memory", str(mem), "--memory-swap", str(mem), "--cpus", str(svc["cpus"]), "--pids-limit", "512",
             "--stop-timeout", "120", "--label", "paas.platform=true", "--label", "paas.stateful=supabase",
             "--label", f"paas.service-name={svc['name']}", *logshare.flags(f"paas/svc/{svc['name']}"),
             "--tmpfs", f"/var/run/postgresql:uid={e['uid']},gid={e['gid']},mode=0775", "--tmpfs", "/tmp", "--shm-size", "128m",
             "-v", f"{v['data']}:{e['data']}", "-v", f"{v['config']}:{e['config']}", *(["-v", f"{v['scratch']}:/restore"] if v.get("scratch") else []),
             "--health-cmd", "pg_isready -q -U postgres -h /var/run/postgresql", "--health-interval", "10s", *making.SOON, "--health-retries", "6",
             # pg_net's only way out is the egress component's allowlist (absent: no route at all, as before)
             *(sum((["-e", f"{k}={val}"] for k, val in proxy_env(svc).items()), []) if name is None else []),
             *(["--add-host", f"{public_host(svc)}:{component_ip(svc, 'tls')}", "-v", f"{certs}:/etc/ssl/certs:ro"]
               if name is None and certs and public_host(svc) else []),
             # the record's, as for every engine: a release that pins a newer one changes no service by itself (svcupdate.py)
             svc.get("image") or e["image"], "postgres", "-c", "config_file=/etc/postgresql/postgresql.conf"]
    for k, val in settings.items():
        args += ["-c", f"{k}={val}"]
    return args


def component_args(p, ctx, svc: dict, comp: str, mem: int) -> list[str]:
    c = COMPONENTS[comp]
    rdir = runtime_dir(ctx, svc)
    base = ["docker", "run", "-d", "--name", cname(svc, comp), "--hostname", f"{svc['name']}-{comp}", "--restart", "unless-stopped",
            "--network", svc["network"], "--ip", component_ip(svc, comp), "--user", f"{c['uid']}:{c['uid']}", "--read-only",
            "--cap-drop", "ALL", "--security-opt", "no-new-privileges:true", "--memory", str(mem), "--memory-swap", str(mem),
            "--cpus", "0.5", "--pids-limit", "128", "--label", "paas.platform=true", "--label", "paas.stateful=supabase",
            "--label", f"paas.service-name={svc['name']}", "--label", f"paas.service-component={comp}",
            *logshare.flags(f"paas/svc/{svc['name']}/{comp}"), "--tmpfs", "/tmp:size=16m",
            *(SOCKET_BUFFERS if comp != "egress" else [])]                    # its other end is the internet, where a buffer is speed
    if comp == "auth":
        env = []
        for k, v in auth_env(svc).items():
            env += ["-e", f"{k}={v}"]
        names = ["GOTRUE_DB_DATABASE_URL", "GOTRUE_JWT_SECRET", "GOTRUE_JWT_KEYS"]
        relay = []
        if smtp_env(svc):
            names.append("GOTRUE_SMTP_PASS")
            # the relay's real name points at the egress part, the plane's only way out (one fixed TCP route)
            relay = ["--add-host", f"{smtp_of(svc)['host']}:{component_ip(svc, 'egress')}"]
        # secrets are files; this one-line shell exports them (names are fixed, values never on a command line)
        return base + env + relay + ["-v", f"{rdir}/auth:/run/secrets:ro",
                                     "--health-cmd", "wget -q --spider http://127.0.0.1:9999/health", "--health-interval", "5s", *making.SOON,
                                     "--health-retries", "12", "--entrypoint", "/bin/sh", c["image"], "-c",
                                     f'for k in {" ".join(names)}; do export "$k=$(cat /run/secrets/$k)"; done; exec auth']
    if comp == "storage":
        env = []
        for k, v in storage_env(svc).items():               # Storage never calls out (no imgproxy, no webhooks)
            env += ["-e", f"{k}={v}"]
        keys = ("DATABASE_URL", "AUTH_JWT_SECRET", "JWT_JWKS", "ANON_KEY", "SERVICE_KEY")
        return base + env + ["-v", f"{rdir}/storage:/run/secrets:ro", "-v", f"{volumes(svc)['storage']}:{STORAGE_DIR}",
                             "--health-cmd", "wget -q --spider http://127.0.0.1:5000/status", "--health-interval", "5s", *making.SOON,
                             "--health-retries", "24", "--entrypoint", "/bin/sh", c["image"], "-c",
                             f'for k in {" ".join(keys)}; do export "$k=$(cat /run/secrets/$k)"; done; '
                             f'exec node --max-old-space-size={int(mem * STORAGE_HEAP) >> 20} dist/start/server.js']
    if comp == "functions":
        env = []
        for k, v in {"HOME": "/tmp", "DENO_DIR": "/tmp/deno", **proxy_env(svc)}.items():   # out only via the allowlist
            env += ["-e", f"{k}={v}"]
        return base + env + ["-v", f"{rdir}/functions:/etc/paas-functions:ro", "-v", f"{volumes(svc)['functions']}:{FUNCTIONS_DIR}:ro",
                             "--health-cmd", "bash -c '</dev/tcp/127.0.0.1/9000'", "--health-interval", "5s", *making.SOON,
                             "--health-retries", "12", "--entrypoint", "edge-runtime", c["image"], "start",
                             "--main-service", "/etc/paas-functions", "--port", str(c["port"]),
                             "--user-worker-request-idle-timeout", "150000", "--graceful-exit-timeout", "15"]
    if comp == "egress":
        return base + ["-v", f"{rdir}/egress:/etc/envoy:ro", "--health-cmd", "bash -c '</dev/tcp/127.0.0.1/3128'",
                       "--health-interval", "5s", *making.SOON, "--health-retries", "12", "--entrypoint", "/usr/local/bin/envoy", c["image"],
                       "-c", "/etc/envoy/envoy.json", *ENVOY_ARGS]
    if comp == "rest":
        # the image has no shell, and `docker run --health-cmd` always needs one: readiness is probed with
        # `docker exec ... postgrest --ready` instead (component_ready)
        return base + ["-v", f"{rdir}/rest:/run/secrets:ro", c["image"], "postgrest", "/run/secrets/postgrest.conf"]
    if comp == "gw":
        return base + ["-v", f"{rdir}/gw:/etc/envoy:ro", "--health-cmd", "bash -c '</dev/tcp/127.0.0.1/8000'",
                       "--health-interval", "5s", *making.SOON, "--health-retries", "12", "--entrypoint", "/usr/local/bin/envoy", c["image"],
                       "-c", "/etc/envoy/envoy.yaml", *ENVOY_ARGS]
    return base + ["-v", f"{rdir}/tls:/etc/caddy:ro", "-v", f"{volumes(svc)['tls']}:/data", "--tmpfs", "/config:size=4m",
                   "-e", f"GOMEMLIMIT={TLS_HEAP}", "--sysctl", "net.ipv4.ip_unprivileged_port_start=443", "--ulimit", f"nofile={TLS_FILES}:{TLS_FILES}",
                   "--health-cmd", "nc -z 127.0.0.1 443", "--health-interval", "5s", *making.SOON, "--health-retries", "12",
                   c["image"], "caddy", "run", "--config", "/etc/caddy/Caddyfile", "--adapter", "caddyfile"]


def component_ready(p, svc: dict, comp: str) -> bool:
    cn = cname(svc, comp)
    if comp == "rest":
        return p.run(["docker", "exec", cn, "postgrest", "--ready", "/run/secrets/postgrest.conf"], check=False, timeout=20).returncode == 0
    return p.run(["docker", "inspect", "-f", "{{.State.Health.Status}}", cn], check=False).stdout.strip() == "healthy"


def wait_ready(p, svc: dict, comp: str, wait: int = 120) -> bool:
    end = time.time() + wait
    while time.time() < end:
        if component_ready(p, svc, comp):
            return True
        if p.run(["docker", "inspect", "-f", "{{.State.Running}}", cname(svc, comp)], check=False).stdout.strip() == "false":
            return False
        time.sleep(1)
    return False


def wait_healthy(p, container: str, wait: int = 120) -> bool:
    end = time.time() + wait
    while time.time() < end:
        h = p.run(["docker", "inspect", "-f", "{{.State.Health.Status}}", container], check=False).stdout.strip()
        if h == "healthy":
            return True
        if h == "" and p.run(["docker", "inspect", "-f", "{{.State.Running}}", container], check=False).stdout.strip() == "false":
            return False
        time.sleep(1)
    return False


def start_components(S, p, ctx, svc: dict, only: list[str] | None = None) -> None:
    materialize(S, p, ctx, svc)
    mems = memory_split(p, svc["memory"], svc["components"])
    for comp in ORDER:
        if comp not in svc["components"] or (only and comp not in only):
            continue
        cn, mem = cname(svc, comp), str(mems[comp])
        st = p.run(["docker", "inspect", "-f", "{{.State.Running}} {{.HostConfig.Memory}}", cn], check=False)
        runs, _, has = st.stdout.strip().partition(" ")
        made = st.returncode != 0
        if made or runs != "true":
            with making.way(p, cn, {svc["network"]: component_ip(svc, comp), public_network(svc): public_gw_ip(svc) if comp == "gw" else None}):
                if made := made or not making.started(p, cn):
                    making.named(p, component_args(p, ctx, svc, comp, mems[comp]))
                    if comp == "egress":
                        ensure_egress_network(p, svc)
                        p.run(["docker", "network", "connect", egress_network(svc), cn])
        if not made and has.isdigit() and 0 < int(has) < mems[comp]:        # made by a release that gave this part less: more of it needs no new container
            p.run(["docker", "update", "--memory", mem, "--memory-swap", mem, cn], check=False)
        if comp == "gw" and public_gw_ip(svc):
            ensure_public_network(p, svc)
        if not wait_ready(p, svc, comp, 120):
            raise SupabaseError(f"{svc['name']}/{comp} not healthy (journalctl CONTAINER_TAG=paas/svc/{svc['name']}/{comp})")
    if "tls" in svc["components"] and (only is None or "tls" in only):
        record_ca(S, p, ctx, svc)
        write_engine_certs(ctx, svc)


def ensure_public_network(p, svc: dict) -> None:
    """Internal network (no route out) with the gateway at a fixed address the front door dials."""
    net, ip = public_network(svc), public_gw_ip(svc)
    r = p.run(["docker", "network", "inspect", net], check=False)
    if r.returncode != 0:
        sub = svc["public"]["subnet"]
        p.run(["docker", "network", "create", "--internal", *making.subnet(sub), "--label", "paas.platform=true",
               "--label", f"paas.service-name={svc['name']}", "--label", "paas.public=true", net])
        r = p.run(["docker", "network", "inspect", net])
    attached = json.loads(r.stdout)[0].get("Containers") or {}
    if not any(c.get("Name") == cname(svc, "gw") for c in attached.values()):
        with making.way(p, cname(svc, "gw"), {net: ip}):
            p.run(["docker", "network", "connect", "--ip", ip, net, cname(svc, "gw")])


def ensure_egress_network(p, svc: dict) -> None:
    net = egress_network(svc)
    if p.run(["docker", "network", "inspect", net], check=False).returncode != 0:
        p.run(["docker", "network", "create", "--label", "paas.platform=true", "--label", f"paas.service-name={svc['name']}",
               "--label", "paas.egress=true", net])


def record_ca(S, p, ctx, svc: dict) -> str:
    for _ in range(30):
        r = p.run(["docker", "exec", cname(svc, "tls"), "cat", "/data/caddy/pki/authorities/local/root.crt"], check=False)
        if r.returncode == 0 and "BEGIN CERTIFICATE" in r.stdout:
            pem = r.stdout.strip() + "\n"
            f = S.state_dir(ctx) / svc["name"] / "ca.crt"
            if not f.exists() or safefs.read_text(f) != pem:
                if f.exists():                   # apps that run trust the former one, and read it only when they start
                    import stale
                    stale.ask(p, ctx, svc["name"], "the certificate")
                p.write_atomic(f, pem, mode=0o644)
            return pem
        time.sleep(1)
    raise SupabaseError(f"{svc['name']}: the TLS component published no CA certificate")


def stop_components(p, svc: dict, comps: list[str] | None = None) -> None:
    for comp in reversed(ORDER):
        if comp in (comps or svc.get("components") or []):
            p.run(["docker", "stop", "-t", "30", cname(svc, comp)], check=False)


def remove_components(p, svc: dict) -> None:
    for comp in COMPONENTS:
        p.run(["docker", "rm", "-f", cname(svc, comp)], check=False)


# --------------------------------------------------------------------------- engine initialisation

def init_engine(p, svc: dict, vols: dict, admin_pw: str, name: str, wait: int = 600) -> None:
    """First start of the engine image: Supabase's own init (roles, schemas, extensions, its migrations) on an
    empty data volume, with no network. Then stopped; the service runs it with the platform's settings."""
    e = ENGINE
    for vol in (vols["data"], vols["config"]):
        p.run(["docker", "run", "--rm", "--label", "paas.step=true", "--network", "none", "--cap-drop", "ALL", "--cap-add", "CHOWN", "-v", f"{vol}:/d",
               "--entrypoint", "chown", e["image"], f"{e['uid']}:{e['gid']}", "/d"])
    p.run(["docker", "rm", "-f", name], check=False)
    making.named(p, ["docker", "run", "-d", "--name", name, "--network", "none", "--user", f"{e['uid']}:{e['gid']}", "--read-only",
                    "--cap-drop", "ALL", "--security-opt", "no-new-privileges:true", "--memory", "768m",
                    "--tmpfs", f"/var/run/postgresql:uid={e['uid']},gid={e['gid']},mode=0775", "--tmpfs", "/tmp",
                    "-v", f"{vols['data']}:{e['data']}", "-v", f"{vols['config']}:{e['config']}",
                    "-e", "POSTGRES_PASSWORD", "-e", "POSTGRES_DB=postgres", "-e", "PGDATABASE=postgres", "-e", "POSTGRES_HOST=/var/run/postgresql",
                    "-e", "PGPORT=5432", "-e", "POSTGRES_PORT=5432", "-e", "PGPASSWORD",
                    "--label", "paas.platform=true", e["image"], "postgres", "-c", "config_file=/etc/postgresql/postgresql.conf",
                    "-c", "listen_addresses="], env={**os.environ, "POSTGRES_PASSWORD": admin_pw, "PGPASSWORD": admin_pw})
    try:
        end, done = time.time() + wait, False
        while time.time() < end:
            logs = p.run(["docker", "logs", name], check=False)
            text = (logs.stdout or "") + (logs.stderr or "")
            if "PostgreSQL init process complete; ready for start up." in text:
                done = True
                break
            if p.run(["docker", "inspect", "-f", "{{.State.Running}}", name], check=False).stdout.strip() == "false":
                break
            time.sleep(2)
        if not done:
            tail = "\n".join(text.splitlines()[-8:])
            raise SupabaseError(f"engine initialisation did not complete:\n{tail[-600:]}")
        # let the final server come up once (proves the initialised cluster starts), then stop it cleanly
        for _ in range(60):
            if p.run(["docker", "exec", name, "pg_isready", "-q", "-h", "/var/run/postgresql"], check=False).returncode == 0:
                break
            time.sleep(1)
    finally:
        p.run(["docker", "stop", "-t", "60", name], check=False)
        p.run(["docker", "rm", "-f", name], check=False)


def psql(p, container: str, sql: str = "", args: list[str] | None = None, timeout: int = 600, check: bool = True,
         user: str = "supabase_admin", db: str = "postgres", env: dict | None = None):
    return p.run(["docker", "exec", "-i", *(sum((["-e", k] for k in (env or {})), [])), container, "psql", "-X", "-q",
                  "-v", "ON_ERROR_STOP=1", "-h", "/var/run/postgresql", "-U", user, "-d", db, "-At", "-F", "\t", *(args or [])],
                 input=sql, timeout=timeout, check=check, env={**os.environ, **(env or {})} if env else None)


def set_role_passwords(S, p, ctx, svc: dict, container: str | None = None) -> None:
    stmts = []
    for role in role_secrets(svc):
        pw = role_password(S, p, ctx, svc, role)
        if not re.fullmatch(r"[A-Za-z0-9_-]{16,}", pw):
            raise SupabaseError("unexpected password format")
        stmts.append(f'ALTER ROLE "{role}" WITH LOGIN PASSWORD \'{pw}\';')
    psql(p, container or svc["container"], "\n".join(stmts))


def last_words(r) -> str:
    """Why a part of the plane ended: its own last line. Before it stand a hundred, one for each migration."""
    text = (r.stderr or r.stdout or "").strip()
    with contextlib.suppress(ValueError, KeyError, TypeError, IndexError):
        return str(json.loads(text.splitlines()[-1])["msg"])
    return text[-400:]


def auth_migrate(p, svc: dict, container: str, network_ok: bool = True) -> str:
    """Auth's own schema migrations (GoTrue `migrate`) against an engine reached on its loopback (trust)."""
    c = COMPONENTS["auth"]
    r = p.run(["docker", "run", "--rm", "--label", "paas.step=true", "--network", f"container:{container}", "--user", f"{c['uid']}:{c['uid']}", "--read-only",
               "--cap-drop", "ALL", "--memory", "256m", "-e", "GOTRUE_DB_DRIVER=postgres",
               "-e", "GOTRUE_DB_DATABASE_URL=postgres://supabase_auth_admin@127.0.0.1:5432/postgres?sslmode=disable",
               "-e", "API_EXTERNAL_URL=http://localhost", "-e", "GOTRUE_SITE_URL=http://localhost", "-e", "GOTRUE_JWT_SECRET=migrate-only-" + secrets.token_hex(16),
               "-e", "GOTRUE_API_HOST=127.0.0.1", "--entrypoint", "auth", c["image"], "migrate"], timeout=600, check=False)
    if r.returncode != 0:
        raise SupabaseError(f"auth migrate failed: {last_words(r)}")
    return psql(p, container, "SELECT coalesce(max(version), '') FROM auth.schema_migrations").stdout.strip()


# --------------------------------------------------------------------------- schema migrations (the app's own SQL)

# The ledger travels with the data (schema `paas` is a user schema: dumped, restored, fingerprinted). The Data API
# exposes only public and graphql_public, and nothing is granted to API roles.
LEDGER_SQL = """CREATE SCHEMA IF NOT EXISTS paas AUTHORIZATION supabase_admin;
REVOKE ALL ON SCHEMA paas FROM PUBLIC;
CREATE TABLE IF NOT EXISTS paas.migrations (name text PRIMARY KEY, sha256 text NOT NULL,
  applied_at timestamptz NOT NULL DEFAULT now(), applied_by text NOT NULL, mode text NOT NULL);
REVOKE ALL ON paas.migrations FROM PUBLIC;"""
MIGRATION_NAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.-]{0,120}\.sql$")
TXN_CONTROL_RE = re.compile(r"^[ \t]*(begin|start\s+transaction|commit|end|rollback)\b", re.I | re.M)


def migration_plan(files: list, applied: dict) -> tuple[list, list]:
    """(pending [(path, sha256)], problems). Files apply in name order; an applied file must never change."""
    import hashlib
    pending, problems = [], []
    for f in sorted(files, key=lambda x: x.name):
        if not MIGRATION_NAME_RE.match(f.name):
            problems.append(f"{f.name}: unexpected file name")
            continue
        sha = hashlib.sha256(safefs.read_bytes(f)).hexdigest()
        if f.name in applied:
            if applied[f.name] != sha:
                problems.append(f"{f.name}: changed after it was applied (ledger {applied[f.name][:12]}, file {sha[:12]})")
            continue
        pending.append((f, sha))
    return pending, problems


def migrate(p, svc: dict, files: list, dry_run: bool = False, baseline: bool = False, by: str = "cli") -> dict:
    """Apply the app's SQL files in name order as `postgres` (the role the hosted SQL editor uses), each recorded
    in paas.migrations with its sha256. A file that manages its own transactions (BEGIN/COMMIT) runs as written;
    any other file runs in one transaction. baseline=True records files as applied without running them (a
    database imported with these migrations already in it)."""
    cn = svc["container"]
    psql(p, cn, LEDGER_SQL)
    applied = {}
    for line in psql(p, cn, "SELECT name, sha256 FROM paas.migrations ORDER BY name").stdout.splitlines():
        if "\t" in line:
            n, h = line.split("\t", 1)
            applied[n] = h
    pending, problems = migration_plan(files, applied)
    out = {"service": svc["name"], "already_applied": len(applied), "pending": [f.name for f, _ in pending],
           "problems": problems, "applied": [], "mode": "baseline" if baseline else "apply"}
    if problems:
        raise SupabaseError("; ".join(problems))
    if dry_run or not pending:
        return out
    for f, sha in pending:
        t0 = time.time()
        if not baseline:
            sql = safefs.read_text(f)
            args = [] if TXN_CONTROL_RE.search(sql) else ["--single-transaction"]
            r = psql(p, cn, sql, args=args, user="postgres", check=False, timeout=1800)
            if r.returncode != 0:
                tail = (r.stderr or r.stdout or "").strip().splitlines()[-3:]
                raise SupabaseError(f"{f.name} failed after {len(out['applied'])} file(s) applied in this run: {' | '.join(tail)[:600]}. "
                                    "Not recorded; what the file itself committed stays (restore point: the backup taken first)")
        psql(p, cn, "INSERT INTO paas.migrations(name, sha256, applied_by, mode) VALUES "
                    f"({_lit(f.name)}, {_lit(sha)}, {_lit(by)}, {_lit(out['mode'])})")
        out["applied"].append({"name": f.name, "ms": int((time.time() - t0) * 1000)})
    psql(p, cn, "NOTIFY pgrst, 'reload schema'")
    return out


# --------------------------------------------------------------------------- inventory, fingerprints, restore

INVENTORY_RELATIONS = ("auth.schema_migrations", "auth.users", "auth.mfa_factors", "auth.identities", "cron.job",
                       "vault.secrets", "vault.decrypted_secrets", "storage.objects", "storage.buckets")
INVENTORY_SQL = r"""
SELECT jsonb_build_object(
  'server_version', current_setting('server_version'),
  'extensions', (SELECT coalesce(jsonb_agg(jsonb_build_object('name', e.extname, 'schema', n.nspname, 'version', e.extversion)
                 ORDER BY e.extname), '[]') FROM pg_extension e JOIN pg_namespace n ON n.oid = e.extnamespace),
  'auth_migration', {auth_migration},
  'auth_users', {auth_users},
  'mfa_factors', {mfa_factors},
  'identities', {identities},
  'cron_jobs', {cron_jobs},
  'vault_secrets', {vault_secrets},
  'vault_digest', {vault_digest},
  'storage_objects', {storage_objects},
  'storage_buckets', {storage_buckets},
  'user_schemas', (SELECT coalesce(jsonb_agg(nspname ORDER BY nspname), '[]') FROM pg_namespace
                   WHERE nspname !~ '^pg_' AND nspname <> 'information_schema' AND nspname NOT IN ({internal})),
  'roles', {roles}
)::text"""

# The roles a Supabase-format dump carries: every role except pg_* and the engine's reserved ones, with their
# attributes, memberships and per-role settings. Read from pg_roles, which a hosted project's `postgres` user can
# read (pg_authid it cannot). Passwords are not part of it: the dump, like the Supabase CLI's, carries none, so a
# custom LOGIN role arrives without one and is listed for the operator to set.
ROLES_INVENTORY_SQL = r"""(SELECT jsonb_build_object(
   'roles', (SELECT coalesce(jsonb_object_agg(rolname, format('super=%s inherit=%s createrole=%s createdb=%s login=%s repl=%s bypassrls=%s conn=%s until=%s',
       rolsuper, rolinherit, rolcreaterole, rolcreatedb, rolcanlogin, rolreplication, rolbypassrls, rolconnlimit,
       coalesce(rolvaliduntil::text, '-'))), '{{}}') FROM pg_roles WHERE rolname !~ '^pg_' AND rolname !~ {reserved}),
   'memberships', (SELECT coalesce(jsonb_agg(format('%s>%s admin=%s', r.rolname, m.rolname, a.admin_option) ORDER BY 1), '[]')
       FROM pg_auth_members a JOIN pg_roles r ON r.oid = a.roleid JOIN pg_roles m ON m.oid = a.member
       WHERE m.rolname !~ '^pg_' AND m.rolname !~ {reserved}),
   'settings', (SELECT coalesce(jsonb_agg(format('%s/%s %s', m.rolname, coalesce(d.datname, '*'), s.setconfig::text) ORDER BY 1), '[]')
       FROM pg_db_role_setting s JOIN pg_roles m ON m.oid = s.setrole LEFT JOIN pg_database d ON d.oid = s.setdatabase
       WHERE m.rolname !~ '^pg_' AND m.rolname !~ {reserved}),
   'login_roles', (SELECT coalesce(jsonb_agg(rolname ORDER BY 1), '[]') FROM pg_roles
       WHERE rolcanlogin AND rolname !~ '^pg_' AND rolname !~ {reserved})))"""


def inventory_sql(present=INVENTORY_RELATIONS) -> str:
    """Relations are resolved when a statement is parsed, so a missing one (a plane without Auth, a project
    without Storage) must be left out of the text, not guarded at run time."""
    have = set(present)

    def count(rel):
        return f"(SELECT count(*) FROM {rel})" if rel in have else "0"
    return INVENTORY_SQL.format(
        auth_migration="(SELECT max(version) FROM auth.schema_migrations)" if "auth.schema_migrations" in have else "NULL",
        auth_users=count("auth.users"), mfa_factors=count("auth.mfa_factors"), identities=count("auth.identities"),
        cron_jobs=("(SELECT coalesce(jsonb_agg(jsonb_build_object('name', jobname, 'schedule', schedule, 'active', active, "
                   "'command_md5', md5(command), 'database', database, 'username', username) ORDER BY jobid), '[]') FROM cron.job)")
        if "cron.job" in have else "NULL",
        vault_secrets=count("vault.secrets"), storage_objects=count("storage.objects"), storage_buckets=count("storage.buckets"),
        # names and a digest of each value (never a value): proves every secret came back readable and unchanged
        vault_digest=("(SELECT md5(coalesce(string_agg(name || ':' || md5(coalesce(decrypted_secret, '<unreadable>')), ',' "
                      "ORDER BY name), '')) FROM vault.decrypted_secrets)") if "vault.decrypted_secrets" in have else "NULL",
        internal=", ".join(f"'{x}'" for x in INTERNAL_SCHEMAS if "*" not in x),
        roles=ROLES_INVENTORY_SQL.format(reserved=_lit("^(" + "|".join(RESERVED_ROLES) + ")$")))


def inventory(sess) -> dict:
    arr = ", ".join(_lit(r) for r in INVENTORY_RELATIONS)
    present = [r for r in (sess.q(f"SELECT string_agg(r, ',') FROM unnest(ARRAY[{arr}]) r WHERE to_regclass(r) IS NOT NULL") or "").split(",") if r]
    return json.loads(sess.q(inventory_sql(present)))


def _ns_list(items: list[str]) -> str:
    """pg_dump-style schema patterns ('pg_*') -> a SQL predicate on n.nspname excluding them."""
    cond = "n.nspname NOT IN (" + ", ".join(_lit(x) for x in items if "*" not in x) + ")"
    for x in items:
        if "*" in x:
            cond += " AND n.nspname !~ " + _lit("^" + re.escape(x).replace("\\*", ".*") + "$")
    return cond


def data_scope_sql(storage: bool = False) -> str:
    """Tables whose rows a Supabase-format restore carries (and so must match exactly afterwards)."""
    excl = ", ".join(f"('{t.split('.')[0]}', '{t.split('.')[1]}')" for t in DATA_EXCLUDED_TABLES)
    return f"{_ns_list(data_excluded(storage))} AND (n.nspname, c.relname) NOT IN ({excl})"


def schema_scope_sql() -> str:
    """Schemas a Supabase-format restore recreates from the dump (internal ones come from the engine and Auth)."""
    return _ns_list(INTERNAL_SCHEMAS)


TABLES_SQL = """SELECT format('%I.%I', n.nspname, c.relname) FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace
WHERE c.relkind = 'r' AND {scope} ORDER BY 1"""
TABLE_FP_SQL = ("SELECT count(*)::text || ':' || coalesce(sum(('x' || left(md5(r::text), 16))::bit(64)::bigint), 0)::text "
                "FROM {table} AS r")


class Session(pgrights.Session):
    Error = SupabaseError


def local_session(container: str, user: str = "supabase_admin") -> Session:
    return Session(["docker", "exec", "-i", container, "psql", "-X", "-q", "-At", "-h", "/var/run/postgresql", "-U", user,
                    "-d", "postgres"])


def _lit(s: str) -> str:
    return "'" + s.replace("'", "''") + "'"


# --------------------------------------------------------------------------- scoped schema proof

def _scope_on(col: str, items: list[str]) -> str:
    return _ns_list(items).replace("n.nspname", col)


def schema_fp_sql(sections: dict | None = None, storage: bool = False) -> str:
    """Schema fingerprint of the schemas a Supabase-format restore recreates from its dump (not the platform's
    internal ones, which come from the engine image and Auth's migrations). Strict sections must match after a
    restore; 'extensions' and 'database' are reported, not required (a hosted project differs there)."""
    from services import _section
    return "SELECT jsonb_build_object(" + ", ".join(f"'{k}', {_section(v)}" for k, v in (sections or proof_sections(storage)).items()) + ")::text"


def _acl(col: str, kind: str, owner: str) -> str:
    return f"(SELECT string_agg(a::text, ',' ORDER BY a::text) FROM unnest(coalesce({col}, acldefault({kind}::\"char\", {owner}))) a)"


def schema_sections() -> dict:
    """{section: SELECT ... AS x}: one row per object; also used to explain a difference line by line."""
    ns = f"n.nspname !~ '^pg_' AND n.nspname <> 'information_schema' AND {schema_scope_sql()}"
    sch = f"schemaname !~ '^pg_' AND schemaname <> 'information_schema' AND {_scope_on('schemaname', INTERNAL_SCHEMAS)}"
    sections = {
        "columns": f"""SELECT format('%I.%I.%I %s notnull=%s default=%s', n.nspname, c.relname, a.attname, format_type(a.atttypid, a.atttypmod),
            a.attnotnull, coalesce(pg_get_expr(d.adbin, d.adrelid), '')) AS x FROM pg_attribute a JOIN pg_class c ON c.oid = a.attrelid
            JOIN pg_namespace n ON n.oid = c.relnamespace LEFT JOIN pg_attrdef d ON d.adrelid = a.attrelid AND d.adnum = a.attnum
            WHERE a.attnum > 0 AND NOT a.attisdropped AND c.relkind IN ('r', 'p', 'v', 'm', 'f') AND {ns}""",
        # a CHECK expression is re-deparsed after a dump/restore: nested AND groups lose their parentheses
        # ('((a AND b) AND c)' -> '(a AND b AND c)'), so CHECK text is compared without parentheses or spaces
        "constraints": f"""SELECT format('%I.%I %I %s', n.nspname, c.relname, co.conname, CASE WHEN co.contype = 'c'
            THEN 'CHECK~' || regexp_replace(pg_get_constraintdef(co.oid), '[()[:space:]]', '', 'g') ELSE pg_get_constraintdef(co.oid) END) AS x
            FROM pg_constraint co JOIN pg_class c ON c.oid = co.conrelid JOIN pg_namespace n ON n.oid = c.relnamespace WHERE {ns}""",
        "indexes": f"SELECT format('%s.%s %s', schemaname, indexname, indexdef) AS x FROM pg_indexes WHERE {sch}",
        "views": f"""SELECT format('%I.%I %s %s', n.nspname, c.relname, c.relkind, md5(pg_get_viewdef(c.oid))) AS x FROM pg_class c
            JOIN pg_namespace n ON n.oid = c.relnamespace WHERE c.relkind IN ('v', 'm') AND {ns}""",
        "functions": f"""SELECT format('%I.%I(%s) %s %s %s %s', n.nspname, p.proname, pg_get_function_identity_arguments(p.oid), p.prokind,
            l.lanname, p.prosecdef, md5(coalesce(p.prosrc, ''))) AS x FROM pg_proc p JOIN pg_namespace n ON n.oid = p.pronamespace
            JOIN pg_language l ON l.oid = p.prolang WHERE {ns}""",
        "triggers": f"""SELECT pg_get_triggerdef(t.oid) AS x FROM pg_trigger t JOIN pg_class c ON c.oid = t.tgrelid
            JOIN pg_namespace n ON n.oid = c.relnamespace WHERE NOT t.tgisinternal AND {ns}""",
        "types": f"""SELECT format('%I.%I %s %s %s', n.nspname, t.typname, t.typtype, format_type(t.typbasetype, t.typtypmod),
            (SELECT string_agg(e.enumlabel, ',' ORDER BY e.enumsortorder) FROM pg_enum e WHERE e.enumtypid = t.oid)) AS x
            FROM pg_type t JOIN pg_namespace n ON n.oid = t.typnamespace WHERE t.typtype IN ('e', 'd') AND {ns}""",
        "policies": f"""SELECT format('%s.%s %s %s %s %s %s|%s', schemaname, tablename, policyname, permissive, roles::text, cmd,
            coalesce(qual, ''), coalesce(with_check, '')) AS x FROM pg_policies WHERE {sch}""",
        "row_security": f"""SELECT format('%I.%I rls=%s force=%s', n.nspname, c.relname, c.relrowsecurity, c.relforcerowsecurity) AS x
            FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace WHERE c.relkind IN ('r', 'p') AND {ns}""",
        # effective privileges: an ACL that equals the built-in default is the same as none (pg_dump omits both)
        "privileges": f"""SELECT format('%I.%I %s owner=%s acl=%s', n.nspname, c.relname, c.relkind, pg_get_userbyid(c.relowner),
            {_acl("c.relacl", "CASE WHEN c.relkind = 'S' THEN 's' ELSE 'r' END", "c.relowner")}) AS x FROM pg_class c
            JOIN pg_namespace n ON n.oid = c.relnamespace WHERE c.relkind IN ('r', 'p', 'v', 'm', 'S', 'f') AND {ns}
            UNION ALL SELECT format('schema %I owner=%s acl=%s', n.nspname, pg_get_userbyid(n.nspowner), {_acl("n.nspacl", "'n'", "n.nspowner")})
            FROM pg_namespace n WHERE {ns}
            UNION ALL SELECT format('function %I.%I(%s) owner=%s acl=%s', n.nspname, p.proname, pg_get_function_identity_arguments(p.oid),
            pg_get_userbyid(p.proowner), {_acl("p.proacl", "'f'", "p.proowner")}) FROM pg_proc p JOIN pg_namespace n ON n.oid = p.pronamespace
            WHERE {ns}
            UNION ALL SELECT format('default %s %s %s acl=%s', pg_get_userbyid(d.defaclrole), coalesce(n.nspname, '(all)'), d.defaclobjtype,
            d.defaclacl::text) FROM pg_default_acl d LEFT JOIN pg_namespace n ON n.oid = d.defaclnamespace
            WHERE pg_get_userbyid(d.defaclrole) <> 'supabase_admin' AND (d.defaclnamespace = 0 OR ({ns}))""",
        "extensions": "SELECT format('%s %s', extname, extversion) AS x FROM pg_extension",
        "database": """SELECT format('owner=%s encoding=%s', pg_get_userbyid(datdba), pg_encoding_to_char(encoding)) AS x
            FROM pg_database WHERE datname = current_database()""",
    }
    return sections


def proof_sections(storage: bool = False) -> dict:
    """What a copy's schema is compared by: the sections above with their expressions written alike, and what the project
    added to the platform's own schemas."""
    return schemaproof.loosened({**schema_sections(), _own.SECTION: _own.section_sql(storage)})


INFORMATIONAL_SECTIONS = ("extensions", "database")
SEQ_SQL = """SELECT coalesce(jsonb_object_agg(format('%I.%I', schemaname, sequencename), coalesce(last_value::text, 'unset')), '{}')::text
FROM pg_sequences WHERE schemaname !~ '^pg_'"""


def fp_definition(storage: bool = False, sections: dict | None = None) -> dict:
    from services import fp_definition as _d
    # the data scope is part of what was measured: a table that leaves the scope must not look like lost content
    return _d(sections or proof_sections(storage), TABLES_SQL.format(scope=f"n.nspname !~ '^pg_' AND {data_scope_sql(storage)}") + TABLE_FP_SQL, SEQ_SQL)


def fingerprint(q, storage: bool = False, sections: dict | None = None) -> dict:
    """Content of every table the restore carries, one query per table (a table the role cannot read is named,
    not fatal); the scoped schema; the carried sequences. Same queries on source and restored copy."""
    from services import FP_SET
    q(FP_SET)
    # object names render relative to the search_path (supabase_admin has auth on it, postgres does not): pinned,
    # so a hosted source read as postgres and the copy read as supabase_admin describe objects the same way
    q("SET search_path = pg_catalog")
    tables = [t for t in q(TABLES_SQL.format(scope=f"n.nspname !~ '^pg_' AND {data_scope_sql(storage)}"), many=True) if t]
    data, unreadable = {}, []
    for t in tables:
        try:
            data[t] = q(TABLE_FP_SQL.format(table=t))
        except SupabaseError as e:
            unreadable.append(f"{t}: {str(e)[:100]}")
    seqs = {k: v for k, v in json.loads(q(SEQ_SQL)).items() if _carried_schema(k.split(".", 1)[0].strip('"'), storage)}
    return {"data": data, "schema": json.loads(q(schema_fp_sql(sections, storage))), "sequences": seqs, "unreadable": unreadable}


def _carried_schema(schema: str, storage: bool = False) -> bool:
    for x in data_excluded(storage):
        if re.fullmatch(re.escape(x).replace("\\*", ".*"), schema):
            return False
    return True


def compare(want: dict, got: dict) -> dict:
    dw, dg = want.get("data") or {}, got.get("data") or {}
    missing = sorted(set(dw) - set(dg))
    differ = sorted(t for t in dw if t in dg and dg[t] != dw[t])
    extra = sorted(t for t in set(dg) - set(dw) if dg[t].split(":")[0] != "0")
    sw, sg = want.get("schema") or {}, got.get("schema") or {}
    sch_bad = sorted(k for k in set(sw) | set(sg) if sw.get(k) != sg.get(k) and k not in INFORMATIONAL_SECTIONS)
    info = sorted(k for k in INFORMATIONAL_SECTIONS if sw.get(k) != sg.get(k))
    qw, qg = want.get("sequences") or {}, got.get("sequences") or {}
    seq_bad = sorted(k for k in set(qw) | set(qg) if qw.get(k) != qg.get(k))
    return {"tables": len(dw), "rows": sum(int(v.split(":")[0]) for v in dw.values()),
            "content_identical": not (missing or differ or extra) and not want.get("unreadable"),
            "missing_tables": missing[:10], "different_tables": differ[:10], "unexpected_rows_in": extra[:10],
            "unreadable_at_source": (want.get("unreadable") or [])[:10],
            "schema_identical": not sch_bad, "different_schema_sections": sch_bad, "differs_informational": info,
            "sequences_identical": not seq_bad, "different_sequences": seq_bad[:10]}


# --------------------------------------------------------------------------- dumps, restore

def _dump_cmd(kind: str, prefix: list[str], snapshot: str | None, storage: bool = False,
              role: str | None = "postgres") -> list[str]:
    """role: what the dump switches to (SET ROLE); None dumps as the connecting user itself (a read-only export
    role that holds pg_read_all_data and BYPASSRLS but cannot become postgres)."""
    env = dump_env_for(kind, storage)
    if role:
        env["DUMP_ROLE"] = role
    if snapshot and kind != "roles":
        env["SNAPSHOT"] = snapshot
    flags = sum((["-e", f"{k}={v}"] for k, v in env.items()), [])       # schema lists, not secrets
    script = dict(DUMPS)[kind] or _own.dump_script(kind, storage)
    return [*prefix[:2], *flags, *prefix[2:], "sh", "-c", script]


def scratch_volume(p, name: str) -> str:
    e = ENGINE
    p.run(["docker", "volume", "create", "--label", "paas.platform=true", "--label", "paas.scratch=true", name])
    p.run(["docker", "run", "--rm", "--label", "paas.step=true", "--network", "none", "--cap-drop", "ALL", "--cap-add", "CHOWN", "-v", f"{name}:/d",
           "--entrypoint", "chown", e["image"], f"{e['uid']}:{e['gid']}", "/d"])
    return name


def _to_scratch(scratch: str, fname: str) -> list[str]:
    e = ENGINE
    return ["docker", "run", "--rm", "--label", "paas.step=true", "-i", "--network", "none", "--user", f"{e['uid']}:{e['gid']}", "--read-only", "--cap-drop", "ALL",
            "-v", f"{scratch}:/restore", "--entrypoint", "sh", e["image"], "-c", f"umask 077; cat > /restore/{fname}"]


def _from_scratch(scratch: str, fname: str) -> list[str]:
    e = ENGINE
    return ["docker", "run", "--rm", "--label", "paas.step=true", "--network", "none", "--user", f"{e['uid']}:{e['gid']}", "--read-only", "--cap-drop", "ALL",
            "-v", f"{scratch}:/restore:ro", "--entrypoint", "cat", e["image"], f"/restore/{fname}"]


def restore_into(p, container: str, scratch: str, inventory: dict, kinds=RESTORE_ORDER) -> dict:
    """Supabase-format restore into a running engine whose Auth schema is migrated: the source's extensions,
    then roles, schema and data in ONE transaction (all or nothing), from a helper sharing the engine's loopback."""
    stmts, missing = [], []
    for ext in inventory.get("extensions") or []:
        n, s = ext["name"], ext["schema"]
        if n != "plpgsql" and re.fullmatch(r"[a-z0-9_-]+", n) and re.fullmatch(r"[a-z0-9_]+", s):
            stmts.append(f'CREATE EXTENSION IF NOT EXISTS "{n}" WITH SCHEMA "{s}"')
    if stmts:
        r = psql(p, container, "\n".join(f"DO $x$ BEGIN EXECUTE {_lit(st)}; EXCEPTION WHEN OTHERS THEN "
                                          f"RAISE WARNING 'paas-ext-missing %', {_lit(st)}; END $x$;" for st in stmts), check=False)
        missing = [x.split("paas-ext-missing", 1)[1].strip() for x in (r.stderr or "").splitlines() if "paas-ext-missing" in x]
    e, t0 = ENGINE, time.time()
    r = p.run(["docker", "run", "--rm", "--label", "paas.step=true", "--network", f"container:{container}", "--user", f"{e['uid']}:{e['gid']}", "--read-only",
               "--cap-drop", "ALL", "--memory", "512m", "-v", f"{scratch}:/restore:ro", "--entrypoint", "psql", e["image"],
               "-X", "-q", "-v", "ON_ERROR_STOP=1", "--single-transaction", "-h", "127.0.0.1", "-U", "supabase_admin", "-d", "postgres",
               "-f", "/restore/roles.sql", "-c", RESTORE_PRELUDE,
               *sum((["-f", f"/restore/{k}.sql"] for k in RESTORE_ORDER if k in kinds and k not in ("roles", "own")), []),
               "-c", RESTORE_POSTLUDE, *(["-f", "/restore/own.sql"] if "own" in kinds else [])], timeout=7200, check=False)
    if r.returncode != 0:
        err = "\n".join(x for x in (r.stderr or "").splitlines() if "ERROR" in x)[-600:]
        raise SupabaseError(f"restore failed and was rolled back (nothing applied): {err or (r.stderr or '')[-400:]}")
    psql(p, container, "NOTIFY pgrst, 'reload schema';", check=False)
    return {"seconds": round(time.time() - t0, 1), "extensions_unavailable": missing,
            "not_made": _own.failed(r.stderr or ""),
            "warnings": len([x for x in (r.stderr or "").splitlines() if "WARNING" in x])}


def inventory_checks(src: dict, dst: dict, not_carried: tuple = ()) -> dict:
    """not_carried: counts the operator explicitly accepted to leave behind (--accept); reported, not compared."""
    keys = tuple(k for k in ("auth_users", "mfa_factors", "identities", "vault_secrets", "storage_objects", "storage_buckets")
                 if k not in not_carried)
    counts = {k: [src.get(k), dst.get(k)] for k in keys}
    if "vault_secrets" in keys and src.get("vault_digest") is not None and "vault_digest" in dst:
        counts["vault_digest"] = [src.get("vault_digest"), dst.get("vault_digest")]
    def jobs(inv):
        return sorted((json.dumps(j, sort_keys=True) for j in (inv.get("cron_jobs") or [])))
    return {"counts": counts, "counts_equal": all(a == b for a, b in counts.values()),
            "cron_jobs": [j.get("name") for j in (dst.get("cron_jobs") or [])], "cron_jobs_equal": jobs(src) == jobs(dst),
            "auth_migration": [src.get("auth_migration"), dst.get("auth_migration")], **roles_checks(src, dst),
            **({"not_carried": {k: src.get(k) for k in not_carried}} if not_carried else {})}


def roles_checks(src: dict, dst: dict) -> dict:
    """Every role the source carried came back with the same attributes, memberships and settings. None (not
    False) when the source recorded no roles: a backup taken before roles were recorded proves nothing either way.
    Roles only the restored side has are listed, not failed: the engine image may create ones a host never had."""
    a, b = src.get("roles"), dst.get("roles") or {}
    if not isinstance(a, dict):
        return {"roles_equal": None}
    ra, rb = a.get("roles") or {}, b.get("roles") or {}
    missing = sorted(set(ra) - set(rb))
    different = sorted(r for r in ra if r in rb and ra[r] != rb[r])
    lost_m = sorted(set(a.get("memberships") or []) - set(b.get("memberships") or []))
    lost_s = sorted(set(a.get("settings") or []) - set(b.get("settings") or []))
    return {"roles_equal": not (missing or different or lost_m or lost_s), "roles": len(ra),
            "missing_roles": missing[:10], "different_roles": different[:10], "missing_memberships": lost_m[:10],
            "missing_role_settings": lost_s[:10], "extra_roles": sorted(set(rb) - set(ra))[:10],
            "login_roles_without_password": a.get("login_roles") or []}


# --------------------------------------------------------------------------- backup and drill

def _store_cmd(name: str, kind: str, env: dict) -> list[str]:
    """A backup is encrypted as a whole. An export is not, and the dump of the Vault has its secrets as they are: there it is encrypted by itself."""
    return ["restic", "backup", "--stdin", "--stdin-filename", f"services/{name}/{kind}.sql", "--tag", f"svc:{name}", "--tag", f"sb:{kind}",
            *(["--tag", openrepo.SEALED] if kind == "vault" and resticcmd.export_dir(env) else []), "--json"]


def backup(S, p, ctx, svc: dict, env: dict | None = None) -> dict:
    """Supabase-format role/schema/data dumps of one consistent snapshot, streamed into the encrypted restic
    repository, with the inventory and the content/schema proof taken inside that same snapshot."""
    name, env = svc["name"], env or {**os.environ, **p.backup_env(ctx)}
    prefix = ["docker", "exec", "-e", "PGHOST=/var/run/postgresql", "-e", "PGUSER=supabase_admin", "-e", "PGDATABASE=postgres",
              svc["container"]]
    sess = local_session(svc["container"])
    parts, fp, fp_err, at = {}, None, None, p.iso()
    storage = "storage" in (svc.get("components") or [])
    try:
        sess.q("BEGIN ISOLATION LEVEL REPEATABLE READ, READ ONLY")
        snap = sess.q("SELECT pg_export_snapshot()")
        if not re.fullmatch(r"[0-9A-F-]+", snap or ""):
            raise SupabaseError(f"unexpected snapshot id {snap[:40]!r}")
        inv = inventory(sess)
        for kind, _ in DUMPS:
            digest, size, out = S._pipe(_dump_cmd(kind, prefix, snap, storage), _store_cmd(name, kind, env), dst_env=env)
            parts[kind] = {"bytes": size, "sha256": digest,
                           "snapshot": next((json.loads(x)["snapshot_id"] for x in out.decode().splitlines() if '"summary"' in x), None)}
        try:
            fp = fingerprint(sess.q, storage)
        except SupabaseError as e:
            fp_err = str(e)[:200]
    finally:
        sess.close()
    files = None
    if storage:
        # the files after the snapshot: an object's bytes never change in place (a new version is a new file),
        # so every object the dump names is in this copy unless it was deleted in between (a drill names it)
        root = storage_root(p, svc)
        r = p.run(["restic", "backup", "--json", "--tag", f"svc:{name}", "--tag", "sb:files", str(root)], env=env, timeout=7200)
        files = {"path": str(root), "objects": inv.get("storage_objects"),
                 "snapshot": next((json.loads(x)["snapshot_id"] for x in r.stdout.splitlines() if '"summary"' in x), None)}
        import planeparts
        try:
            if gone := planeparts.files_gone(sys.modules[__name__], p, svc):     # listed and not there: no failure of this backup, and not to be silent about
                files["gone"] = {"count": len(gone), "names": planeparts.names(gone)}
        except (SupabaseError, OSError) as e:
            files["gone_unknown"] = str(e)[:200]
    bundles = bundles_of(svc)
    if bundles:                                   # the deployed functions: the service's record names them, this is their code
        root = functions_root(p, svc)
        r = p.run(["restic", "backup", "--json", "--tag", f"svc:{name}", "--tag", "sb:functions", str(root)], env=env, timeout=1800)
        bundles = {"path": str(root), "bundles": bundles,
                   "snapshot": next((json.loads(x)["snapshot_id"] for x in r.stdout.splitlines() if '"summary"' in x), None)}
    counts = {t: int(v.split(":")[0]) for t, v in ((fp or {}).get("data") or {}).items()}
    return {"database": "postgres", "at": at, "format": "supabase", "bytes": sum(x["bytes"] for x in parts.values()), "parts": parts,
            "snapshot": parts["data"]["snapshot"], "sha256": parts["data"]["sha256"], "inventory": inv, "tables": counts,
            "fingerprint": fp, "fingerprint_def": fp_definition(storage) if fp else None, "fingerprint_error": fp_err,
            "consistent": fp is not None and (not storage or bool((files or {}).get("snapshot"))),
            **({"storage": True, "files": files} if storage else {}), **({"functions": bundles} if bundles else {})}


def seal_root_key(S, p, ctx, svc: dict) -> None:
    """The root key of the Vault (pgsodium), which an engine makes for itself on its config volume: a sealed copy on this server,
    so that losing the volume does not make the Vault unreadable."""
    key = p.run(["docker", "run", "--rm", "--label", "paas.step=true", "--network", "none", "--user", f"{ENGINE['uid']}:{ENGINE['gid']}", "--cap-drop", "ALL",
                 "-v", f"{volumes(svc)['config']}:/c:ro", "--entrypoint", "cat", ENGINE["image"], "/c/pgsodium_root.key"], check=False).stdout.strip()
    if key:
        S._seal(p, ctx, S.secret_dir(ctx) / svc["name"] / "pgsodium_root.key.age", key)


def bundles_of(svc: dict) -> dict:
    """{function: sha256 of its bundle}, as deployed."""
    return {fn: f["sha256"] for fn, f in functions_conf(svc)["functions"].items()} if "functions" in (svc.get("components") or []) else {}


def functions_root(p, svc: dict) -> Path:
    return Path(json.loads(p.run(["docker", "volume", "inspect", volumes(svc)["functions"]]).stdout)[0]["Mountpoint"])


def bundles_missing(root: Path, bundles: dict) -> list[str]:
    """The functions whose code is not there, or is not what was deployed: the router refuses to run those."""
    bad = []
    for fn, sha in sorted(bundles.items()):
        try:
            if hashlib.sha256(safefs.read_bytes(root / f"{fn}.eszip")).hexdigest() != sha:
                bad.append(fn)
        except OSError:
            bad.append(fn)
    return bad


def fresh_engine(S, p, ctx, svc: dict, tag: str, mem: int = 768 * 2**20, vols: dict | None = None,
                 admin: str | None = None) -> dict:
    """An isolated engine (no network, its own volumes) initialised exactly like the service's, Auth migrated. With
    `vols` (made by the caller) it is the service's own data that is being put back (`service restore`)."""
    if vols is None:
        vols = {"data": f"{tag}", "config": f"{tag}-config"}
        for v in vols.values():
            p.run(["docker", "volume", "create", "--label", "paas.drill=true", v])
    init_engine(p, svc, vols, admin or S._password(), name=f"{tag}-init")
    # restored jobs must not run in the copy: they would change the rows being compared
    making.named(p, engine_args(p, svc, mem, name=tag, network="none", vols=vols) + ["-c", "cron.launch_active_jobs=off"])
    if not wait_healthy(p, tag, 180):
        raise SupabaseError("isolated engine did not become healthy")
    auth_v = auth_migrate(p, svc, tag) if "auth" in svc.get("components", ORDER) else None
    storage_v = storage_migrate(p, svc, tag) if "storage" in svc.get("components", ()) else None
    return {"auth_migration": auth_v, "storage_migrations": storage_v}


def drill(S, p, ctx, svc: dict, item: dict, tag: str, env: dict | None = None, vols: dict | None = None,
          admin: str | None = None) -> dict:
    """Restore the latest Supabase-format backup into a fresh isolated engine and prove it. With `vols`, that engine
    runs on the service's own new volumes and stays as it is: `service restore` is this same function."""
    name, env = svc["name"], env or {**os.environ, **p.backup_env(ctx)}
    scratch = scratch_volume(p, f"{tag}-restore")
    eng = fresh_engine(S, p, ctx, svc, tag, vols=vols, admin=admin)
    integrity = {}
    for kind, part in item["parts"].items():
        digest, _n, _ = S._pipe(["restic", "dump", part["snapshot"] or "latest", f"/services/{name}/{kind}.sql"],
                                _to_scratch(scratch, f"{kind}.sql"), src_env=env)
        integrity[kind] = digest == part["sha256"]
    if not all(integrity.values()):
        return {"database": "postgres", "proof": "content", "ok": False, "dump_integrity": integrity}
    res = restore_into(p, tag, scratch, item.get("inventory") or {}, kinds=tuple(item["parts"]))
    storage = bool(item.get("storage"))
    from services import apply_comparability, comparable
    now = proof_sections(storage)
    used = schemaproof.as_measured(item.get("fingerprint_def"), now, schema_sections())
    sess = local_session(tag)
    try:
        got = fingerprint(sess.q, storage, used)
        inv = inventory(sess)
        objects = json.loads(sess.q(OBJECTS_SQL)) if storage else []
    finally:
        sess.close()
    cmp = schemaproof.judge(apply_comparability(compare(item["fingerprint"], got), comparable(item.get("fingerprint_def"), fp_definition(storage, used))),
                            used, now) if item.get("fingerprint") else {"note": "backup had no fingerprint"}
    if "own" not in item["parts"]:
        cmp["not_in_backup"] = _own.NOT_IN_BACKUP
    invc = inventory_checks(item.get("inventory") or {}, inv, not_carried=() if storage else ("storage_objects", "storage_buckets"))
    files = None
    if storage:
        files = {"objects": len(objects), "complete": False, "problems": ["no files snapshot"]}
        snap = (item.get("files") or {}).get("snapshot")
        if snap:
            # on disk (restored files can be large) and root's own: up to 0.22 below the state tree, where a link the
            # broker left at tmp/ took the restore wherever it pointed
            tmp = Path(tempfile.mkdtemp(dir=os.environ.get("PAAS_DRILL_TMP", "/var/tmp"), prefix=f"{tag}-files-"))
            try:
                rr = p.run(["restic", "restore", snap, "--target", str(tmp)], env=env, timeout=7200, check=False)
                files = check_files(tmp / item["files"]["path"].lstrip("/"), objects) if rr.returncode == 0 else \
                    {"objects": len(objects), "complete": False, "problems": [f"restic restore: {(rr.stderr or '')[-200:]}"]}
            finally:
                shutil.rmtree(tmp, ignore_errors=True)
    fns = None
    if (item.get("functions") or {}).get("bundles"):
        tmp = Path(tempfile.mkdtemp(dir=os.environ.get("PAAS_DRILL_TMP", "/var/tmp"), prefix=f"{tag}-files-"))
        try:
            fns = {"functions": len(item["functions"]["bundles"]), "missing": functions_back(p, env, item, tmp)}
        finally:
            shutil.rmtree(tmp, ignore_errors=True)
    good = bool(item.get("fingerprint")) and cmp["content_identical"] and invc["counts_equal"] \
        and invc["cron_jobs_equal"] and invc["roles_equal"] is not False and (files is None or files["complete"]) and not (fns or {}).get("missing")
    return schemaproof.verdict({
            "database": "postgres", "proof": "content", "format": "supabase", **cmp, "inventory": invc,
            "restore_seconds": res["seconds"], "extensions_unavailable": res["extensions_unavailable"], "not_made": res["not_made"],
            "auth_migration_restored_on": eng["auth_migration"], "dump_integrity": integrity,
            "rows_restored": sum(int(v.split(":")[0]) for v in got["data"].values()),
            **({"files": files} if files is not None else {}), **({"functions": fns} if fns else {})}, good)


def functions_back(p, env: dict, item: dict, root: Path) -> list[str]:
    """The backup's function bundles into `root`; the names of those that are not in it as they were deployed."""
    f = item["functions"]
    if f.get("snapshot"):
        resticcmd.put_tree(p, env, f["snapshot"], f["path"], str(root))
    return bundles_missing(root, f["bundles"])


# --------------------------------------------------------------------------- Storage files

# What the front door may let through to a plane's public name (pctl service expose): named sets of path prefixes
# ("read": GET and HEAD only). Everything else (the Data API, Auth's admin API, Storage's management API) stays
# inside the host.
PUBLIC_PATHS = {
    "auth": {"allow": ["/auth/v1/"], "deny": ["/auth/v1/admin"]},
    "storage-public": {"allow": ["/storage/v1/object/public/"], "deny": []},
    "storage-signed": {"allow": ["/storage/v1/object/sign/", "/storage/v1/object/upload/sign/"], "deny": []},
    "storage": {"allow": ["/storage/v1/"], "deny": []},
    "rest": {"allow": ["/rest/v1/"], "deny": []},
    # The Data API for reading only (GET, HEAD), as the anon key and RLS allow: what a build on a CI runner needs to
    # prerender public pages, without letting the internet write through the Data API
    "rest-read": {"allow": [], "read": ["/rest/v1/"], "deny": []},
    "functions": {"allow": ["/functions/v1/"], "deny": []},
}
PUBLIC_PATHS_DEFAULT = ["auth", "storage-public", "storage-signed"]

OBJECTS_SQL = """SELECT coalesce(jsonb_agg(jsonb_build_object('bucket', bucket_id, 'name', name, 'version', version,
  'size', (metadata->>'size')::bigint, 'mimetype', metadata->>'mimetype', 'cache_control', metadata->>'cacheControl',
  'etag', metadata->>'eTag') ORDER BY bucket_id, name), '[]')::text FROM storage.objects"""


def object_relpath(obj: dict) -> str:
    """Where Storage's file backend keeps an object: <bucket dir>/<tenant>/<bucket>/<name>[/<version>]
    (storage-api src/storage/backend/file.ts + locator.ts, v1.98.7; version separator '/'). Refuses anything that
    could leave the volume (absolute names, '.' or '..' segments, NUL)."""
    parts = [STORAGE_TENANT, STORAGE_TENANT, str(obj["bucket"]), *str(obj["name"]).split("/")]
    if obj.get("version"):
        parts.append(str(obj["version"]))
    for x in parts:
        if x in ("", ".", "..") or "\x00" in x or "\\" in x:
            raise SupabaseError(f"unsafe object path {obj['bucket']}/{obj['name']!r}")
    return "/".join(parts)


def storage_root(p, svc: dict) -> Path:
    return Path(json.loads(p.run(["docker", "volume", "inspect", volumes(svc)["storage"]]).stdout)[0]["Mountpoint"])


def _safe_join(root: Path, rel: str) -> Path:
    out = (root / rel).resolve()
    if root.resolve() not in out.parents:
        raise SupabaseError(f"object path leaves the storage volume: {rel!r}")
    return out


def _object_dir(root: Path, parts: list[str], uid: int) -> int:
    """A descriptor of the directory an object goes to, made where it is missing. Storage runs while an import writes, and the volume is its own: each
    directory is opened below the one before without following a link, so one that takes a directory's place meanwhile is refused (R15-130)."""
    fd, whole = os.open(root, safefs.DIR_FLAGS), False
    try:
        for seg in parts:
            made = False
            with contextlib.suppress(FileExistsError):
                os.mkdir(seg, 0o755, dir_fd=fd)
                made = True
            try:
                below = os.open(seg, safefs.DIR_FLAGS, dir_fd=fd)
            except OSError as e:
                if e.errno in (errno.ELOOP, errno.ENOTDIR):
                    raise SupabaseError(f"no directory inside the storage volume, or a link: {seg[:80]!r} of {'/'.join(parts)[:200]!r}") from e
                raise
            os.close(fd)
            fd = below
            if made:
                os.fchown(fd, uid, uid)
        whole = True
        return fd
    finally:
        if not whole:
            os.close(fd)


def write_object(root: Path, rel: str, src, uid: int, meta: dict) -> tuple[str, int]:
    """Write one object as Storage itself would: temp file, metadata as user.supabase.* xattrs, then rename.
    Directories and file belong to the Storage component's uid. Returns (sha256, size)."""
    *way, name = rel.split("/")
    if any(x in ("", ".", "..") or "\x00" in x for x in (*way, name)):
        raise SupabaseError(f"object path leaves the storage volume: {rel!r}")
    tmp = f".paas-{secrets.token_hex(8)}.tmp"
    h, n = hashlib.sha256(), 0
    at = _object_dir(root, way, uid)
    try:
        with open(os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC, 0o600, dir_fd=at), "wb") as out:
            while chunk := src.read(1 << 20):
                h.update(chunk)
                n += len(chunk)
                out.write(chunk)
            out.flush()
            for key, attr in (("mimetype", "user.supabase.content-type"), ("cache_control", "user.supabase.cache-control")):
                if meta.get(key):
                    os.setxattr(out.fileno(), attr, str(meta[key]).encode())
            os.fchmod(out.fileno(), 0o644)
            os.fchown(out.fileno(), uid, uid)
            os.fsync(out.fileno())
        os.replace(tmp, name, src_dir_fd=at, dst_dir_fd=at)
    finally:
        with contextlib.suppress(FileNotFoundError):
            os.unlink(tmp, dir_fd=at)
        os.close(at)
    return h.hexdigest(), n


def _near(host: str) -> bool:
    """Is this this server, or an address that no proxy on the way out is for?"""
    import ipaddress
    try:
        return not ipaddress.ip_address(host).is_global
    except ValueError:
        return host == "localhost"


def _http(url: str, headers: dict, timeout: int = 120):
    """These requests carry a service key. What is asked at a private address never goes through the proxy that http_proxy
    names, which would read that key (R15-132); a hosted project is asked as the environment says."""
    import urllib.request
    from urllib.parse import urlsplit
    direct = [urllib.request.ProxyHandler({})] if _near(urlsplit(url).hostname or "") else []
    return urllib.request.build_opener(*direct).open(urllib.request.Request(url, headers=headers), timeout=timeout)


def _key_headers(key: str) -> dict:
    """An opaque sb_secret_ key goes as apikey only; a legacy JWT also as the bearer (both accepted by Supabase)."""
    h = {"apikey": key}
    if key.count(".") == 2:
        h["Authorization"] = f"Bearer {key}"
    return h


def copy_objects(p, ctx, svc: dict, source_api: dict, objects: list) -> dict:
    """Every object the restored rows name, fetched from the source's Storage API and written into this plane's
    file volume. A source object whose size or ETag no longer matches its row changed after the snapshot: reported."""
    from urllib.parse import quote
    root, uid = storage_root(p, svc), ctx.host_uid(COMPONENTS["storage"]["uid"])
    digests, problems, total = {}, [], 0
    for obj in objects:
        key = f"{obj['bucket']}/{obj['name']}"
        url = f"{source_api['url'].rstrip('/')}/storage/v1/object/authenticated/{quote(obj['bucket'])}/{quote(obj['name'])}"
        try:
            with _http(url, _key_headers(source_api["key"])) as r:
                etag = (r.headers.get("ETag") or "").strip('"')
                sha, n = write_object(root, object_relpath(obj), r, uid, obj)
        except Exception as e:            # one bad object must not hide the others
            problems.append(f"{key}: {type(e).__name__}: {str(e)[:120]}")
            continue
        if obj.get("size") is not None and n != int(obj["size"]):
            problems.append(f"{key}: {n} bytes, the row says {obj['size']} (changed after the snapshot?)")
        elif obj.get("etag") and etag and etag != str(obj["etag"]).strip('"'):
            problems.append(f"{key}: ETag differs from the row (changed after the snapshot?)")
        digests[key] = sha
        total += n
    return {"objects": len(objects), "copied": len(digests), "bytes": total, "problems": problems, "_sha256": digests}


def prove_objects(S, p, ctx, svc: dict, objects: list, want: dict) -> dict:
    """Read every object back through this plane's Storage API: same bytes (SHA-256) and the row's content type."""
    from urllib.parse import quote
    keys = keys_of(S, p, ctx, svc)
    base = f"http://{component_ip(svc, 'storage')}:{COMPONENTS['storage']['port']}"
    bad = []
    for obj in objects:
        key = f"{obj['bucket']}/{obj['name']}"
        try:
            with _http(f"{base}/object/authenticated/{quote(obj['bucket'])}/{quote(obj['name'])}",
                       {"Authorization": f"Bearer {keys['service_role_key']}"}) as r:
                h = hashlib.sha256()
                while chunk := r.read(1 << 20):
                    h.update(chunk)
                ctype = r.headers.get("Content-Type") or ""
        except Exception as e:
            bad.append(f"{key}: {type(e).__name__}: {str(e)[:100]}")
            continue
        if want.get(key) and h.hexdigest() != want[key]:
            bad.append(f"{key}: bytes differ")
        elif obj.get("mimetype") and ctype.split(";")[0].strip() != str(obj["mimetype"]).split(";")[0].strip():
            bad.append(f"{key}: served as {ctype!r}, the row says {obj['mimetype']!r}")
    return {"objects": len(objects), "identical": not bad and len(want) == len(objects), "problems": bad[:20]}


def check_files(root: Path, objects: list) -> dict:
    """Offline proof (drills): every object the database lists has its file, with the row's size and type."""
    bad = []
    for obj in objects:
        key = f"{obj['bucket']}/{obj['name']}"
        try:
            f = _safe_join(root, object_relpath(obj))
            st = f.stat()
            ctype = os.getxattr(f, "user.supabase.content-type").decode() if obj.get("mimetype") else None
        except (OSError, SupabaseError) as e:
            bad.append(f"{key}: {type(e).__name__}")
            continue
        if obj.get("size") is not None and st.st_size != int(obj["size"]):
            bad.append(f"{key}: {st.st_size} bytes, the row says {obj['size']}")
        elif obj.get("mimetype") and ctype != obj["mimetype"]:
            bad.append(f"{key}: type {ctype!r}, the row says {obj['mimetype']!r}")
    return {"objects": len(objects), "complete": not bad, "problems": bad[:20]}


def storage_migrate(p, svc: dict, container: str) -> str:
    """Storage's own schema migrations against an engine reached on its loopback (a drill's fresh engine)."""
    c = COMPONENTS["storage"]
    pw = secrets.token_urlsafe(24)
    psql(p, container, f"ALTER ROLE supabase_storage_admin WITH LOGIN PASSWORD '{pw}';")
    r = p.run(["docker", "run", "--rm", "--label", "paas.step=true", "--network", f"container:{container}", "--user", f"{c['uid']}:{c['uid']}", "--read-only",
               "--cap-drop", "ALL", "--memory", "256m", "--tmpfs", "/tmp", "-e", "DATABASE_URL", "-e", "NODE_ENV=production",
               *sum((["-e", f"{k}={v}"] for k, v in storage_env(svc).items() if k not in ("NODE_ENV",)), []),
               "-e", "AUTH_JWT_SECRET=migrate-only", "--entrypoint", "node", c["image"], "dist/scripts/migrate-call.js"],
              timeout=600, check=False,
              env={**os.environ, "DATABASE_URL": f"postgres://supabase_storage_admin:{pw}@127.0.0.1:5432/postgres?sslmode=disable"})
    psql(p, container, "ALTER ROLE supabase_storage_admin WITH PASSWORD NULL;", check=False)
    if r.returncode != 0:
        raise SupabaseError(f"storage migrate failed: {last_words(r)}")
    return psql(p, container, "SELECT count(*) FROM storage.migrations").stdout.strip()


# --------------------------------------------------------------------------- import from a hosted project


def _import_app_name() -> str:
    """application_name the import shows in the source database's pg_stat_activity (product id, never typed here)."""
    from product import PRODUCT
    return f"{PRODUCT['id']}-import"

def parse_pg_url(url: str) -> dict:
    from urllib.parse import unquote, urlsplit
    u = urlsplit(url.strip())
    if u.scheme not in ("postgres", "postgresql") or not u.hostname or not u.username or u.password is None:
        raise SupabaseError("expected postgresql://USER:PASSWORD@HOST:PORT/DATABASE (the project's Session pooler string)")
    q = dict(x.split("=", 1) for x in u.query.split("&") if "=" in x)
    return {"PGHOST": u.hostname, "PGPORT": str(u.port or 5432), "PGUSER": unquote(u.username), "PGPASSWORD": unquote(u.password),
            "PGDATABASE": (u.path or "/postgres").lstrip("/") or "postgres", "PGSSLMODE": q.get("sslmode", "require"),
            "PGCONNECT_TIMEOUT": "15", "PGAPPNAME": _import_app_name()}


def _remote_prefix(names: list[str], network: str = "bridge") -> list[str]:
    e = ENGINE
    flags = sum((["-e", k] for k in names), [])                       # values come from our environment, never argv
    return ["docker", "run", *flags, "--rm", "--label", "paas.step=true", "-i", "--network", network, "--user", f"{e['uid']}:{e['gid']}", "--read-only",
            "--cap-drop", "ALL", "--security-opt", "no-new-privileges:true", "--memory", "512m", "--tmpfs", "/tmp", e["image"]]


# ------------------------------------------------------------------ scheduled jobs: held until a cutover

def jobs_hold(p, svc: dict) -> None:
    """pg_cron keeps its jobs but launches none (ALTER SYSTEM: survives restarts)."""
    psql(p, svc["container"], "ALTER SYSTEM SET cron.launch_active_jobs = off;\nSELECT pg_reload_conf();")


def jobs_release(p, svc: dict) -> None:
    psql(p, svc["container"], "ALTER SYSTEM RESET cron.launch_active_jobs;\nSELECT pg_reload_conf();")


def jobs_state(p, svc: dict) -> dict:
    """{'held': bool, 'active_jobs': n}; held means pg_cron launches nothing on this plane."""
    # two statements: a relation is resolved when a statement is parsed, so one that names cron.job fails as a whole
    # on a plane without pg_cron, and the flag (off: held) would read as "not held"
    out = psql(p, svc["container"], "SELECT current_setting('cron.launch_active_jobs', true), to_regclass('cron.job') IS NOT NULL",
               check=False)
    flag, _, has = (getattr(out, "stdout", "") or "").strip().partition("\t")
    n = "0"
    if has.strip() == "t":
        n = (getattr(psql(p, svc["container"], "SELECT count(*) FROM cron.job WHERE active", check=False), "stdout", "") or "").strip()
    return {"held": flag.strip() == "off", "active_jobs": int(n) if n.isdigit() else 0}


def import_hosted(S, p, ctx, svc: dict, source_url: str, dry_run: bool = False, accept: tuple = (),
                  network: str = "bridge", source_api: dict | None = None, sequence_gap: int | None = None) -> dict:
    """See _import_hosted. The scratch volume holds the source's dumps in plain text, so it is removed however the
    import ends, and by the next reconcile when it was killed (making.py). A proven import ends with the catch-up baseline (the
    copy's row hashes, taken before anything else writes to it): what `pctl service catch-up` later compares, to
    carry over what the source took while its app was still writing there."""
    import supabase_catchup as _cu
    S._undo(p, ctx, "import", svc["name"])
    scratch = f"paas-import-{svc['name']}-{secrets.token_hex(3)}"
    making.begin(p, ctx, "import", svc["name"], f"service-{svc['name']}", volumes=[scratch])
    try:
        report = _import_hosted(S, p, ctx, svc, source_url, dry_run, accept, network, scratch, source_api)
    finally:
        with contextlib.suppress(S.ServiceError):      # written down, and tried again at the next reconcile
            S._undo(p, ctx, "import", svc["name"])
    if report.get("ok") and not dry_run:
        report["catch_up_baseline"] = _cu.baseline(p, ctx, svc, _cu.DEFAULT_SEQUENCE_GAP if sequence_gap is None else sequence_gap)
    return report


def source_api_url(conn: dict) -> str | None:
    """A hosted project's API URL from its pooler user (postgres.<ref> or <role>.<ref>), as the dashboard shows it."""
    m = re.fullmatch(r"[a-z_][a-z0-9_]*\.([a-z0-9]{20})", conn.get("PGUSER") or "")
    return f"https://{m.group(1)}.supabase.co" if m else None


# tmpfs: a temporary login's URL never reaches a disk. Root's own: up to 0.23 it was /run/paas/import, in the run
# tree the broker writes, chmodded by name
IMPORT_LOGIN_DIR = Path("/run/paas-import")


def scram_verifier(password: str, salt: bytes | None = None, iterations: int = 4096) -> str:
    """PostgreSQL's stored form of a password (RFC 5802/7677, as pg_authid keeps it): what CREATE ROLE ... PASSWORD
    accepts in place of the password, so the password itself never leaves this machine."""
    import hmac
    salt = salt if salt is not None else secrets.token_bytes(16)
    salted = hashlib.pbkdf2_hmac("sha256", password.encode(), salt, iterations)
    stored = hashlib.sha256(hmac.new(salted, b"Client Key", hashlib.sha256).digest()).digest()
    server = hmac.new(salted, b"Server Key", hashlib.sha256).digest()
    b = lambda x: base64.b64encode(x).decode()                       # noqa: E731
    return f"SCRAM-SHA-256${iterations}:{b(salt)}${b(stored)}:{b(server)}"


def import_login_sql(role: str, verifier: str, valid_until: str) -> dict:
    """What a hosted project's owner runs (SQL editor, as postgres) to let one import read everything, and to take it
    back. Read-only by construction: pg_read_all_data (SELECT on every table, USAGE on every schema), BYPASSRLS so
    row-level security hides nothing, and Vault's decrypted view; no write privilege, no membership in postgres."""
    if not re.fullmatch(EXPORT_ROLE_RE, role) or not verifier.startswith("SCRAM-SHA-256$") or "'" in verifier + valid_until:
        raise SupabaseError("bad export role, verifier or expiry")
    vault = (f"DO $paas$ DECLARE f regprocedure; BEGIN\n"
             f"  IF to_regclass('vault.decrypted_secrets') IS NOT NULL THEN\n"
             f"    EXECUTE 'GRANT SELECT ON vault.decrypted_secrets TO {role}';\n"
             f"    FOR f IN SELECT p.oid::regprocedure FROM pg_proc p JOIN pg_namespace n ON n.oid = p.pronamespace\n"
             f"             WHERE n.nspname = 'vault' AND p.proname = '_crypto_aead_det_decrypt' LOOP\n"
             f"      EXECUTE format('GRANT EXECUTE ON FUNCTION %s TO {role}', f);\n"
             f"    END LOOP;\n  END IF; END $paas$;")
    create = (f"CREATE ROLE {role} LOGIN BYPASSRLS CONNECTION LIMIT 8 VALID UNTIL '{valid_until}' PASSWORD '{verifier}';\n"
              f"GRANT pg_read_all_data TO {role};\n{vault}")
    drop = (f"DO $paas$ DECLARE f regprocedure; BEGIN\n"
            f"  IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = '{role}') THEN RETURN; END IF;\n"
            f"  IF to_regclass('vault.decrypted_secrets') IS NOT NULL THEN\n"
            f"    EXECUTE 'REVOKE SELECT ON vault.decrypted_secrets FROM {role}';\n"
            f"    FOR f IN SELECT p.oid::regprocedure FROM pg_proc p JOIN pg_namespace n ON n.oid = p.pronamespace\n"
            f"             WHERE n.nspname = 'vault' AND p.proname = '_crypto_aead_det_decrypt' LOOP\n"
            f"      EXECUTE format('REVOKE EXECUTE ON FUNCTION %s FROM {role}', f);\n"
            f"    END LOOP;\n  END IF;\n"
            f"  EXECUTE 'REVOKE pg_read_all_data FROM {role}';\n"
            f"  EXECUTE 'DROP ROLE {role}';\nEND $paas$;")
    return {"create_sql": create, "drop_sql": drop}


def import_login(p, ctx, name: str, source_host: str, ref: str, hours: int = 6, out_dir: Path | None = None) -> dict:
    """A temporary read-only login for importing a hosted project into plane NAME. The password is made here and
    written only to a root-only file on tmpfs (the --source-url-file of the import); the SQL to run on the source
    carries its SCRAM verifier, never the password. The login expires by itself (VALID UNTIL) even if never dropped."""
    import datetime as _dt
    from urllib.parse import quote
    if not re.fullmatch(r"[a-z0-9-]+(\.[a-z0-9-]+)*\.pooler\.supabase\.com", source_host or ""):
        raise SupabaseError("--source-host: the project's Session pooler host (aws-N-<region>.pooler.supabase.com, "
                            "from the dashboard's Connect panel)")
    if not re.fullmatch(r"[a-z0-9]{20}", ref or ""):
        raise SupabaseError("--source-ref: the project's 20-character reference")
    if not 1 <= int(hours) <= 24:
        raise SupabaseError("--hours: 1 to 24")
    role = f"paas_export_{secrets.token_hex(4)}"
    password = secrets.token_urlsafe(32)
    until = (_dt.datetime.now(_dt.timezone.utc) + _dt.timedelta(hours=int(hours))).strftime("%Y-%m-%dT%H:%M:%SZ")
    out_dir = out_dir or IMPORT_LOGIN_DIR
    import safefs
    try:
        safefs.ensure_dir(out_dir, 0o700)
        url_file = out_dir / f"{name}.url"
        url = f"postgresql://{role}.{ref}:{quote(password, safe='')}@{source_host}:5432/postgres?sslmode=require\n"
        safefs.write_atomic(url_file, url, {out_dir}, mode=0o600)
    except safefs.LinkRefused as e:
        raise SupabaseError(e.strerror) from e
    sql = import_login_sql(role, scram_verifier(password), until)
    ctx.event("service.import_login", service=name, role=role, source_ref=ref, valid_until=until, by=ctx.actor or "cli")
    return {"service": name, "role": role, "source_ref": ref, "valid_until": until, "url_file": str(url_file), **sql,
            "next": [f"run create_sql on the source project (SQL editor), then: pctl service import {name} "
                     f"--source-url-file {url_file}", "after the cutover: run drop_sql there and remove the file"]}


def source_dump_role(conn: dict) -> str | None:
    """postgres (or its pooler form postgres.<ref>) dumps as postgres, as the CLI does; a paas_export_* role dumps
    as itself. Any other user is refused: its own CREATE ROLE and grants would travel in the roles dump."""
    base = (conn.get("PGUSER") or "").split(".", 1)[0]
    if base == "postgres":
        return "postgres"
    if re.fullmatch(EXPORT_ROLE_RE, base):
        return None
    raise SupabaseError(f"source user {base!r}: use postgres, or a temporary read-only role named paas_export_<x> "
                        "(pg_read_all_data, BYPASSRLS, SELECT on vault.decrypted_secrets)")


def _import_hosted(S, p, ctx, svc: dict, source_url: str, dry_run: bool, accept: tuple, network: str, scratch: str,
                   source_api: dict | None = None) -> dict:
    """Copy a hosted Supabase project's database into this (empty) data plane and prove the copy.
    The source is only read (one REPEATABLE READ snapshot); nothing is written there. network: where the dump
    client runs: the default bridge (internet egress, a hosted project) or a named network (a self-hosted source
    on this machine, e.g. a compose stack or a rehearsal copy)."""
    if svc["kind"] != "supabase":
        raise SupabaseError("import needs a supabase service")
    if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,63}", network) or network in ("host", "none") or network.startswith("container:"):
        raise SupabaseError(f"source network {network!r} is not allowed")
    conn = parse_pg_url(source_url)
    dump_role = source_dump_role(conn)
    host = conn["PGHOST"]
    t0, name = time.time(), svc["name"]
    sess = Session(_remote_prefix(list(conn), network) + ["psql", "-X", "-q", "-At"], env=conn)
    report = {"source_host": host, "source_network": network, "target": name, "dry_run": dry_run, "ts": p.iso()}
    # with a Storage component the bucket and object rows travel in the data dump and the files beside them
    storage = "storage" in (svc.get("components") or []) and "storage" not in accept
    objects: list = []
    try:
        sess.q("BEGIN ISOLATION LEVEL REPEATABLE READ, READ ONLY")
        snap = sess.q("SELECT pg_export_snapshot()")
        src_inv = inventory(sess)
        tgt_sess = local_session(svc["container"])
        try:
            tgt_inv = inventory(tgt_sess)
            user_tables = int(tgt_sess.q(f"SELECT count(*) FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace "
                                         f"WHERE c.relkind = 'r' AND {schema_scope_sql()} AND n.nspname !~ '^pg_'"))
        finally:
            tgt_sess.close()
        report["source"] = {k: src_inv.get(k) for k in ("server_version", "auth_migration", "auth_users", "mfa_factors",
                                                        "identities", "vault_secrets", "storage_objects", "storage_buckets",
                                                        "user_schemas")}
        report["source"]["cron_jobs"] = [j["name"] for j in (src_inv.get("cron_jobs") or [])]
        report["source"]["extensions"] = [f"{x['name']} {x['version']}" for x in src_inv.get("extensions") or []]
        blockers = []
        if user_tables or (tgt_inv.get("auth_users") or 0) or tgt_inv.get("cron_jobs"):
            blockers.append(f"target {name} is not empty ({user_tables} app tables, {tgt_inv.get('auth_users')} users, "
                            f"{len(tgt_inv.get('cron_jobs') or [])} cron jobs): an import never overwrites data; create a fresh service")
        if str(src_inv.get("auth_migration") or "") > str(tgt_inv.get("auth_migration") or ""):
            blockers.append(f"source Auth schema {src_inv.get('auth_migration')} is newer than this data plane's "
                            f"{tgt_inv.get('auth_migration')}: update the auth component first")
        has_storage = (src_inv.get("storage_objects") or 0) or (src_inv.get("storage_buckets") or 0)
        if has_storage and "storage" not in accept and not storage:
            blockers.append(f"{src_inv.get('storage_buckets') or 0} Storage buckets and {src_inv.get('storage_objects') or 0} objects: "
                            "this data plane has no Storage component, so neither files nor bucket settings can be carried "
                            "(create it with --storage, or pass --accept storage to move without them)")
        if storage and (src_inv.get("storage_objects") or 0) and not (source_api or {}).get("key"):
            blockers.append(f"{src_inv['storage_objects']} Storage objects: their bytes come through the source's Storage API, "
                            "which needs the project's secret (service role) key (--source-key-file)")
        report["source"]["storage_api"] = (source_api or {}).get("url")
        report["blockers"] = blockers
        if dry_run or blockers:
            report["ok"] = not blockers
            return report
        # stream each dump of the source snapshot into a scratch volume, then a copy into restic (encrypted)
        env = {**os.environ, **p.backup_env(ctx)}
        resticcmd.ensure_repository(p, env)       # an import may be what uses it first: a new server, the first of a month
        scratch_volume(p, scratch)
        parts = {}
        for kind, _ in DUMPS:
            digest, size, _ = S._pipe(_dump_cmd(kind, _remote_prefix(list(conn), network), snap, storage, dump_role),
                                      _to_scratch(scratch, f"{kind}.sql"), src_env={**os.environ, **conn})
            d2, _, out = S._pipe(_from_scratch(scratch, f"{kind}.sql"),
                                 ["restic", "backup", "--stdin", "--stdin-filename", f"services/{name}/import/{kind}.sql",
                                  "--tag", f"svc:{name}", "--tag", "sb-import", "--tag", f"sb:{kind}", "--json"], dst_env=env)
            parts[kind] = {"bytes": size, "sha256": digest, "copy_identical": d2 == digest,
                           "snapshot": next((json.loads(x)["snapshot_id"] for x in out.decode().splitlines() if '"summary"' in x), None)}
        src_fp = fingerprint(sess.q, storage)
        if storage and src_inv.get("storage_objects"):
            objects = json.loads(sess.q(OBJECTS_SQL))          # the rows of this same snapshot
    finally:
        sess.close()
    report["dumps"] = parts
    if not all(x["copy_identical"] for x in parts.values()):
        raise SupabaseError("the encrypted copy of the source dump differs from what was read: stopped before restoring")
    stop_components(p, svc, ["tls", "gw", "rest", "auth"])            # no request reaches a half-restored database
    # Imported jobs stay HELD after the import: the source keeps running its own jobs until the cutover, and the
    # same job running in two places is a duplicate side effect. They start only on `pctl service jobs NAME
    # --resume` (the cutover step), never by themselves; a held copy still answers every query.
    jobs_hold(p, svc)
    try:
        try:
            report["restore"] = restore_into(p, svc["container"], scratch, src_inv, kinds=tuple(parts))
        finally:
            start_components(S, p, ctx, svc)
        sess = local_session(svc["container"])
        try:
            got = fingerprint(sess.q, storage)
            dst_inv = inventory(sess)
        finally:
            sess.close()
        if objects:
            copied = copy_objects(p, ctx, svc, source_api, objects)
            report["storage"] = {**{k: v for k, v in copied.items() if not k.startswith("_")},
                                 "proof": prove_objects(S, p, ctx, svc, objects, copied["_sha256"])}
    finally:
        report["jobs"] = jobs_state(p, svc)
    report["proof"] = compare(src_fp, got)
    report["inventory"] = inventory_checks(src_inv, dst_inv, not_carried=tuple(
        k for k in ("storage_objects", "storage_buckets") if not storage))
    st = report.get("storage")
    report["ok"] = report["proof"]["content_identical"] and report["proof"]["schema_identical"] and report["inventory"]["counts_equal"] \
        and report["inventory"]["cron_jobs_equal"] and report["inventory"]["roles_equal"] is True \
        and (st is None or (not st["problems"] and st["proof"]["identical"]))
    report["seconds"] = round(time.time() - t0, 1)
    return report
