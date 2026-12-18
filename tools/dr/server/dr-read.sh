#!/bin/sh
# Every token this server's drtest.dr_log holds, one per line (the harness's read, after the promotion).
#   dr-read.sh [SERVICE]
set -eu
exec docker exec "paas-svc-${1:-main}" psql -U postgres -d drtest -v ON_ERROR_STOP=1 -qAtc \
  "SELECT token FROM dr_log ORDER BY id"
