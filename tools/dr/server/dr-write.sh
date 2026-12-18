#!/bin/sh
# One write for the takeover harness: exits 0 only once PostgreSQL has committed it (psql -c commits, then exits).
#   dr-write.sh TOKEN [SERVICE]    TOKEN: p-N or s-N, as dr.py makes them
set -eu
printf '%s' "${1:-}" | grep -Eqx '[ps]-[0-9]{1,12}' || { echo "dr-write: a token is p-N or s-N" >&2; exit 2; }
exec docker exec "paas-svc-${2:-main}" psql -U postgres -d drtest -v ON_ERROR_STOP=1 -qAtc \
  "INSERT INTO dr_log (token) VALUES ('$1')"
