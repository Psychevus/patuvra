#!/bin/sh
# On the primary, as root: the table the takeover harness (tools/dr/dr.py) writes into, in a database of its own
# (drtest) on a PostgreSQL service with point-in-time recovery on. Only on a disposable server.
#   dr-setup.sh [SERVICE]          default: main
set -eu
c="paas-svc-${1:-main}"
docker exec -i -e PGOPTIONS=-cclient_min_messages=warning "$c" psql -U postgres -v ON_ERROR_STOP=1 -qAt <<'SQL'
SELECT 'CREATE DATABASE drtest' WHERE NOT EXISTS (SELECT 1 FROM pg_database WHERE datname = 'drtest')\gexec
SQL
docker exec -e PGOPTIONS=-cclient_min_messages=warning "$c" psql -U postgres -d drtest -v ON_ERROR_STOP=1 -qAtc \
  "CREATE TABLE IF NOT EXISTS dr_log (id bigserial PRIMARY KEY, token text UNIQUE NOT NULL,
                                      at timestamptz NOT NULL DEFAULT clock_timestamp())"
echo "drtest.dr_log ready on $c"
