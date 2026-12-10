#!/usr/bin/env bash
# Install browser-test tooling in the PoC VM only (never on production): Playwright + Chromium + axe-core.
set -euo pipefail
apt-get install -y -qq python3-venv >/dev/null
[[ -x /opt/uitest/bin/python ]] || python3 -m venv /opt/uitest
/opt/uitest/bin/pip install -q "playwright==1.48.0"
/opt/uitest/bin/playwright install --with-deps chromium >/dev/null
[[ -f /opt/uitest/axe.min.js ]] || curl -fsSL -o /opt/uitest/axe.min.js https://cdnjs.cloudflare.com/ajax/libs/axe-core/4.10.2/axe.min.js
systemctl enable --now paas-console.socket >/dev/null
# fixture the Data page checks need: one PostgreSQL service with data, a backup and a proven drill
# (synthetic rows only; idempotent, an existing 'main' service is kept as it is)
if ! pctl service list 2>/dev/null | grep -q '^postgres main '; then
  pctl service create postgres main --memory 256m >/dev/null
  for _ in $(seq 1 30); do docker exec paas-svc-main pg_isready -U postgres -q && break; sleep 1; done
  docker exec -i paas-svc-main psql -X -q -U postgres -c "CREATE DATABASE shop_production" >/dev/null
  docker exec -i paas-svc-main psql -X -q -U postgres -d shop_production -c "CREATE TABLE orders(id bigserial primary key,
    customer int not null, total numeric(10,2)); INSERT INTO orders(customer,total) SELECT g%500, (g%997)/7.0
    FROM generate_series(1,40000) g; CREATE INDEX ON orders(customer);" >/dev/null
  pctl service backup main >/dev/null
  pctl service drill main >/dev/null
fi
pctl net --probe >/dev/null 2>&1 || true          # the Platform page's lanes read the cached probe
pctl situation >/dev/null 2>&1 || true            # the Situation page reads the briefing a privileged run cached
echo "ui tooling ready: playwright $(/opt/uitest/bin/pip show playwright 2>/dev/null | awk '/^Version/{print $2}'), axe $(head -c 60 /opt/uitest/axe.min.js | grep -o '4\.[0-9.]*')"
